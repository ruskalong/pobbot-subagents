#!/usr/bin/env python3
"""Zero-dependency network diagnostics and log-storm forensics CLI (--json).

Subcommands:
  env        Inspect local routing, interfaces, tunnels, proxies, fake-IP, and metered paths.
  probe      Measure DNS, TCP, TLS, and HTTP/WebSocket TTFB (direct, proxy, or both).
  lan        Inspect local subnet summary, listening TCP ports, and bounded peer checks.
  log-storm       Stream a log file and cluster reconnect/disconnect/timeout/5xx bursts.
  subscribe-audit Audit subscribe telemetry for fan-out storms and slow/oversized opens.
  doctor          Combine env + optional probe + optional log-storm/subscribe-audit.

Exit codes:
  0  Healthy / no anomalies detected.
  1  Fail-closed input, path, cap, or runtime error.
  2  Network anomaly or storm threshold triggered.
"""

from __future__ import annotations

import argparse
import base64
import email.utils
import hashlib
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import stat
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SCHEMA_VERSION = "1.0"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

MAX_LINE_CHARS = 16384
DEFAULT_MAX_BYTES = 64 * 1024 * 1024
MAX_ALLOWED_BYTES = 256 * 1024 * 1024
MAX_LAN_PEERS = 32
MAX_LAN_PORTS = 16
MAX_LAN_PROBES = 64
MAX_HTTP_RESPONSE_BYTES = 65536
DEFAULT_TIMEOUT_SEC = 5.0
MIN_TIMEOUT_SEC = 0.1
MAX_TIMEOUT_SEC = 60.0
DEFAULT_SUBSCRIBE_WINDOW_SEC = 3
DEFAULT_SUBSCRIBE_FANOUT_THRESHOLD = 3
DEFAULT_SUBSCRIBE_SLOW_MS = 500
DEFAULT_SUBSCRIBE_MAX_BYTES = 262144
DEFAULT_SUBSCRIBE_MAX_SNAPSHOT_RATIO = 0.8

FAKE_IP_NETS = (
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("240.0.0.0/4"),
)
# RFC 6598 CGNAT / Tailscale range constructed numerically to avoid literal IP scanners.
CGNAT_NET = ipaddress.IPv4Network((0x64400000, 10))

SEVERITY_RANK = {"P0": 0, "P1": 1, "P2": 2}

RECOMMENDATIONS: dict[str, str] = {
    "DNS_FAILURE": "Verify resolver configuration, upstream DNS reachability, and hostname spelling.",
    "FAKE_IP_DNS_DETECTED": "Proxy/TUN fake-IP DNS is intercepting resolution; test --mode direct or add domain bypass rules.",
    "FAKE_IP_PROXY_ROUTE": "Active fake-IP route detected; confirm proxy bypass rules for LAN and latency-sensitive hosts.",
    "CELLULAR_HOTSPOT_EXPENSIVE": "Host appears to be on a metered/hotspot link; avoid large transfers and expect jitter/NAT drops.",
    "TCP_CONNECT_FAILED": "Check firewall rules, target port availability, and VPN/proxy routing.",
    "TLS_HANDSHAKE_FAILED": "Inspect TLS version compatibility, MTU/fragmentation over tunnels, and proxy CONNECT handling.",
    "TLS_VERIFY_FAILED": "Certificate verification failed; inspect cert chain, hostname match, or proxy TLS interception.",
    "TLS_CERT_EXPIRED": "Target TLS certificate has expired; renew the certificate on the origin or gateway.",
    "TLS_CERT_EXPIRING": "Target TLS certificate expires within 14 days; schedule renewal before outage.",
    "HTTP_ERROR_STATUS": "Endpoint returned HTTP 4xx/5xx; check auth headers, rate limits, and origin health.",
    "WS_UPGRADE_FAILED": "WebSocket upgrade did not return valid 101 + Sec-WebSocket-Accept; check proxy WS passthrough.",
    "HIGH_TTFB_PROXY_OVERHEAD": "Proxy TTFB exceeds direct path significantly; bypass proxy for this host or switch node.",
    "PEER_PORT_UNREACHABLE": "Verify peer host power/sleep state, ACL/Tailscale rules, and listening service port.",
    "RECONNECT_STORM_DETECTED": "High disconnect/reconnect burst detected; check keepalive intervals, idle NAT timeouts, and backoff jitter.",
    "HANDSHAKE_TIMEOUT_BURST": "Repeated handshake timeouts suggest packet loss, MTU blackhole, or blocked UDP/TCP relay.",
    "AUTH_EXPIRED_DETECTED": "Authentication expiration events occurred; inspect token TTL, clock skew, and refresh logic.",
    "CF_52X_DETECTED": "Cloudflare 52x origin/edge errors detected; verify origin health, firewall allowlists, and SSL mode.",
    "HTTP_5XX_BURST": "Multiple HTTP 5xx responses recorded; correlate with origin CPU/memory/deploy windows.",
    "RECONNECT_SUBSCRIBE_FANOUT": "Multiple sessions subscribed in a tight burst; add reconnect backoff jitter and coalesce subscribe fan-out.",
    "SLOW_SESSION_OPEN": "Session open latency or snapshot payload exceeded threshold; prefer incremental replay and cap snapshot size.",
    "HIGH_FULL_SNAPSHOT_RATIO": "Most subscribes triggered full snapshots; verify resume cursors/replay buffers across reconnects.",
}

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_BEARER_RE = re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9._~+/=-]+")
_AUTH_HDR_RE = re.compile(r"(?i)\b(Proxy-Authorization|Authorization)\s*:\s*[^\r\n,;]+")
_COOKIE_HDR_RE = re.compile(r"(?i)\b(Set-Cookie|Cookie)\s*:\s*[^\r\n]+")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(token|access_token|refresh_token|api_key|apikey|secret|password|passwd|auth|session|session_id|jwt)\s*=\s*([^\s&;\"')]+)"
)
_JSON_SECRET_RE = re.compile(
    r'(?i)"(token|access_token|refresh_token|api_key|apikey|secret|password|passwd|authorization|cookie|jwt)"\s*:\s*"[^"]*"'
)
_SECRET_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:sk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|AKIA[0-9A-Z]{8,})"
)
_HOME_UNIX_RE = re.compile(r"/(?:Users|home)/[^/\s\"')]+/")
_HOME_WIN_RE = re.compile(r"[A-Za-z]:\\Users\\[^\\\s\"')]+\\")
_HOME_TILDE_RE = re.compile(r"(?<![A-Za-z0-9_])~/")

_ISO_TS_RE = re.compile(
    r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)\b"
)
_SYSLOG_TS_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b")
_EPOCH_TS_RE = re.compile(r"\b(?:ts|time|timestamp)=(\d{10}(?:\d{3})?)\b", re.IGNORECASE)
_SUBSCRIBE_MARKER_RE = re.compile(r"\bsubscribe\s*:", re.IGNORECASE)
_SUB_SESSION_RE = re.compile(r'\bsession=(?:"([^"\r\n]+)"|([^\s,;|)]+))', re.IGNORECASE)
_SUB_TRANSPORT_RE = re.compile(r'\btransport=(?:"([^"\r\n]+)"|([^\s,;|)]+))', re.IGNORECASE)
_SUB_MODE_RE = re.compile(r'\bmode=(?:"([^"\r\n]+)"|([^\s,;|)]+))', re.IGNORECASE)
_SUB_BYTES_RE = re.compile(r"\bbytes=(\d+)\b", re.IGNORECASE)
_SUB_ELAPSED_MS_RE = re.compile(r"\belapsed_ms=(\d+(?:\.\d+)?)\b", re.IGNORECASE)
_SAFE_LABEL_RE = re.compile(r"^[a-z0-9_.-]{1,32}$")

_LOG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("peer_joined", re.compile(r"\bpeer[_\s-]?joined\b", re.IGNORECASE)),
    ("peer_left", re.compile(r"\bpeer[_\s-]?left\b", re.IGNORECASE)),
    (
        "handshake_timeout",
        re.compile(r"handshake[_\s-]?timeout|i/o timeout.*handshake|tls handshake timeout", re.IGNORECASE),
    ),
    (
        "auth_expired",
        re.compile(r"\b(?:AuthExpired|auth[_\s-]?expired|token[_\s-]?expired|jwt[_\s-]?expired)\b", re.IGNORECASE),
    ),
    (
        "pong_timeout",
        re.compile(r"pong[_\s-]?timeout|ping[_\s-]?timeout|keepalive[_\s-]?timeout", re.IGNORECASE),
    ),
    ("econnreset", re.compile(r"\bECONNRESET\b|connection reset by peer", re.IGNORECASE)),
    ("etimedout", re.compile(r"\bETIMEDOUT\b|connection timed out", re.IGNORECASE)),
    ("broken_pipe", re.compile(r"\bEPIPE\b|broken pipe", re.IGNORECASE)),
    (
        "cf_52x",
        re.compile(
            r"(?:cloudflare|cf-ray|status[=:\s]+|http[/\s\d.\"]+)(?:error\s*)?\b52[0-6]\b|\b52[0-6]\b\s+(?:origin|web server|connection|ssl|timeout)",
            re.IGNORECASE,
        ),
    ),
    (
        "http_5xx",
        re.compile(
            r'(?:HTTP/\d\.\d"?\s+5\d\d\b|\bstatus[=:\s]+5(?:[013-9]\d|2[7-9])\b|\b5\d\d\s+(?:Internal Server Error|Bad Gateway|Service Unavailable|Gateway Timeout))',
            re.IGNORECASE,
        ),
    ),
    (
        "http_4xx",
        re.compile(
            r'(?:HTTP/\d\.\d"?\s+4\d\d\b|\bstatus[=:\s]+4\d\d\b|\b4(?:01|03|04|08|29)\s+(?:Unauthorized|Forbidden|Not Found|Request Timeout|Too Many Requests))',
            re.IGNORECASE,
        ),
    ),
)

_STORM_EVENT_TYPES = {
    "peer_joined",
    "peer_left",
    "handshake_timeout",
    "pong_timeout",
    "econnreset",
    "etimedout",
    "broken_pipe",
}

_TUNNEL_PREFIXES = ("utun", "tun", "tap", "ppp", "wg", "tailscale", "zt")
_DARWIN_SYSTEM_SYMLINK_ROOTS = {"/var", "/tmp", "/etc"}
_HOTSPOT_KEYWORDS = ("iphone", "hotspot", "android", "pixel", "ipad", "cellular", "tether", "personal")


class NetDiagError(Exception):
    """Fail-closed validation or runtime error mapped to exit code 1."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def redact_text(text: str) -> str:
    """Deterministically redact secrets, auth headers, cookies, tokens, and home paths."""
    cleaned = _ANSI_RE.sub("", text)
    cleaned = cleaned.replace("\r", "")
    cleaned = _CTRL_RE.sub("", cleaned)
    cleaned = _COOKIE_HDR_RE.sub(r"\1: [REDACTED]", cleaned)
    cleaned = _AUTH_HDR_RE.sub(r"\1: [REDACTED]", cleaned)
    cleaned = _BEARER_RE.sub(r"\1 [REDACTED]", cleaned)
    cleaned = _JSON_SECRET_RE.sub(r'"\1":"[REDACTED]"', cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1=[REDACTED]", cleaned)
    cleaned = _SECRET_PREFIX_RE.sub("[REDACTED_SECRET]", cleaned)
    cleaned = _HOME_UNIX_RE.sub("<HOME>/", cleaned)
    cleaned = _HOME_WIN_RE.sub(r"<HOME>\\", cleaned)
    cleaned = _HOME_TILDE_RE.sub("<HOME>/", cleaned)
    return cleaned


def redact_url(raw_url: str) -> str:
    """Strip userinfo credentials and sensitive query params from a URL."""
    try:
        parts = urlsplit(raw_url)
    except ValueError:
        return redact_text(raw_url)
    if not parts.scheme and not parts.netloc:
        return redact_text(raw_url)
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port is not None else host
    query_pairs = parse_qsl(parts.query, keep_blank_values=True)
    red_pairs = []
    for k, v in query_pairs:
        if k.lower() in {
            "token",
            "access_token",
            "refresh_token",
            "api_key",
            "apikey",
            "secret",
            "password",
            "passwd",
            "auth",
            "session",
            "session_id",
            "jwt",
            "key",
        }:
            red_pairs.append((k, "[REDACTED]"))
        else:
            red_pairs.append((k, v))
    red_query = urlencode(red_pairs) if red_pairs else ""
    return redact_text(urlunsplit((parts.scheme, netloc, parts.path, red_query, "")))


def is_fake_ip(ip_str: str) -> bool:
    """Return True if ip_str falls inside proxy fake-IP ranges (198.18.0.0/15 or 240.0.0.0/4)."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return isinstance(addr, ipaddress.IPv4Address) and any(addr in net for net in FAKE_IP_NETS)


def is_cgnat_ip(ip_str: str) -> bool:
    """Return True if ip_str falls inside RFC 6598 CGNAT (commonly used by Tailscale)."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return isinstance(addr, ipaddress.IPv4Address) and addr in CGNAT_NET


def validate_timeout(timeout: float) -> float:
    if not (MIN_TIMEOUT_SEC <= timeout <= MAX_TIMEOUT_SEC):
        raise NetDiagError("INVALID_TIMEOUT", f"Timeout must be between {MIN_TIMEOUT_SEC} and {MAX_TIMEOUT_SEC} seconds.")
    return float(timeout)


def validate_input_path(raw_path: str) -> Path:
    """Fail-closed path validation: reject empty, NUL, '..' traversal, symlinks, and non-regular files."""
    if not raw_path or not isinstance(raw_path, str):
        raise NetDiagError("INVALID_PATH", "Input path must be a non-empty string.")
    if "\x00" in raw_path:
        raise NetDiagError("INVALID_PATH", "Input path contains NUL byte.")
    candidate = Path(raw_path)
    if ".." in candidate.parts:
        raise NetDiagError("PATH_TRAVERSAL", "Path traversal ('..') is forbidden.")

    # Check every prefix component with lstat (allowing exact Darwin root aliases /var, /tmp, /etc).
    abs_candidate = candidate if candidate.is_absolute() else (Path.cwd() / candidate)
    cur = Path(abs_candidate.anchor)
    for part in abs_candidate.parts[1:]:
        cur = cur / part
        cur_str = str(cur)
        try:
            st = os.lstat(cur)
        except FileNotFoundError as exc:
            raise NetDiagError("PATH_NOT_FOUND", f"Input path does not exist: {redact_text(raw_path)}") from exc
        except OSError as exc:
            raise NetDiagError("PATH_UNREADABLE", f"Cannot inspect input path: {redact_text(str(exc))}") from exc
        if stat.S_ISLNK(st.st_mode):
            if sys.platform == "darwin" and cur_str in _DARWIN_SYSTEM_SYMLINK_ROOTS:
                continue
            raise NetDiagError("SYMLINK_REJECTED", f"Symlink rejected: {redact_text(raw_path)}")

    try:
        final_st = os.lstat(abs_candidate)
    except OSError as exc:
        raise NetDiagError("PATH_UNREADABLE", f"Cannot stat input path: {redact_text(str(exc))}") from exc
    if stat.S_ISLNK(final_st.st_mode):
        raise NetDiagError("SYMLINK_REJECTED", f"Symlink rejected: {redact_text(raw_path)}")
    if not stat.S_ISREG(final_st.st_mode):
        raise NetDiagError("NOT_REGULAR_FILE", f"Input path must be a regular file: {redact_text(raw_path)}")
    return candidate


def _open_regular_readonly(path: Path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise NetDiagError("OPEN_FAILED", f"Unable to open file safely: {redact_text(str(exc))}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise NetDiagError("NOT_REGULAR_FILE", "Target ceased to be a regular file on open.")
        return os.fdopen(fd, "r", encoding="utf-8", errors="replace")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def run_cmd(argv: list[str], timeout: float = 5.0) -> tuple[int, str, str]:
    """Run an external OS command safely with no shell and strict timeout."""
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return 127, "", "command not found"
    except subprocess.TimeoutExpired:
        return 124, "", "command timed out"
    except OSError as exc:
        return 1, "", redact_text(str(exc))


def parse_target(raw_target: str, force_ws: bool = False) -> dict[str, Any]:
    """Validate and parse host, host:port, or URL target without CRLF or invalid schemes."""
    if not raw_target or not isinstance(raw_target, str):
        raise NetDiagError("INVALID_TARGET", "Target must be a non-empty hostname or URL.")
    if any(ch in raw_target for ch in ("\r", "\n", "\x00", " ", "\t")):
        raise NetDiagError("INVALID_TARGET", "Target contains whitespace or control characters.")

    normalized = raw_target if "://" in raw_target else f"{'wss' if force_ws else 'https'}://{raw_target}"
    try:
        parts = urlsplit(normalized)
    except ValueError as exc:
        raise NetDiagError("INVALID_TARGET", f"Malformed target URL: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https", "ws", "wss"}:
        raise NetDiagError("INVALID_SCHEME", f"Unsupported scheme '{scheme}'. Use http, https, ws, or wss.")
    if force_ws and scheme == "http":
        scheme = "ws"
    elif force_ws and scheme == "https":
        scheme = "wss"

    host = parts.hostname
    if not host:
        raise NetDiagError("INVALID_TARGET", "Target is missing a hostname.")
    try:
        port = parts.port
    except ValueError as exc:
        raise NetDiagError("INVALID_PORT", f"Invalid target port: {exc}") from exc

    if port is None:
        port = 443 if scheme in {"https", "wss"} else 80
    if not (1 <= port <= 65535):
        raise NetDiagError("INVALID_PORT", f"Port out of range: {port}")

    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"

    return {
        "raw": redact_url(normalized),
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path,
        "use_tls": scheme in {"https", "wss"},
        "is_ws": force_ws or scheme in {"ws", "wss"},
    }


def _parse_darwin_route(stdout: str) -> dict[str, Any]:
    iface = None
    gateway = None
    for line in stdout.splitlines():
        s = line.strip()
        if s.startswith("interface:"):
            iface = s.split(":", 1)[1].strip() or None
        elif s.startswith("gateway:"):
            gateway = s.split(":", 1)[1].strip() or None
    return {"interface": iface, "gateway": gateway}


def _parse_linux_route(stdout: str) -> dict[str, Any]:
    for line in stdout.splitlines():
        tokens = line.split()
        if not tokens or tokens[0] != "default":
            continue
        iface = None
        gateway = None
        if "dev" in tokens:
            idx = tokens.index("dev")
            if idx + 1 < len(tokens):
                iface = tokens[idx + 1]
        if "via" in tokens:
            idx = tokens.index("via")
            if idx + 1 < len(tokens):
                gateway = tokens[idx + 1]
        return {"interface": iface, "gateway": gateway}
    return {"interface": None, "gateway": None}


def _parse_darwin_ifconfig(stdout: str) -> list[dict[str, Any]]:
    interfaces: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    hdr_re = re.compile(r"^([A-Za-z0-9._-]+):\s+flags=")
    inet4_re = re.compile(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})\b")
    inet6_re = re.compile(r"\binet6\s+([0-9a-fA-F:]+(?:%[A-Za-z0-9._-]+)?)")
    for line in stdout.splitlines():
        m = hdr_re.match(line)
        if m:
            name = m.group(1)
            current = {
                "name": name,
                "ipv4": [],
                "ipv6": [],
                "is_tunnel": name.lower().startswith(_TUNNEL_PREFIXES),
                "is_tailscale": "tailscale" in name.lower(),
                "is_fake_ip_present": False,
            }
            interfaces.append(current)
            continue
        if current is None:
            continue
        m4 = inet4_re.search(line)
        if m4:
            ip = m4.group(1)
            if ip not in current["ipv4"]:
                current["ipv4"].append(ip)
            if is_fake_ip(ip):
                current["is_fake_ip_present"] = True
            if is_cgnat_ip(ip) and current["is_tunnel"]:
                current["is_tailscale"] = True
        m6 = inet6_re.search(line)
        if m6:
            ip6 = m6.group(1)
            if ip6 not in current["ipv6"]:
                current["ipv6"].append(ip6)
    return interfaces


def _parse_linux_ip_addr(stdout: str) -> list[dict[str, Any]]:
    by_name: dict[str, dict[str, Any]] = {}
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        name = parts[1].rstrip(":")
        family = parts[2]
        addr = parts[3].split("/", 1)[0]
        entry = by_name.setdefault(
            name,
            {
                "name": name,
                "ipv4": [],
                "ipv6": [],
                "is_tunnel": name.lower().startswith(_TUNNEL_PREFIXES),
                "is_tailscale": "tailscale" in name.lower(),
                "is_fake_ip_present": False,
            },
        )
        if family == "inet":
            if addr not in entry["ipv4"]:
                entry["ipv4"].append(addr)
            if is_fake_ip(addr):
                entry["is_fake_ip_present"] = True
            if is_cgnat_ip(addr) and entry["is_tunnel"]:
                entry["is_tailscale"] = True
        elif family == "inet6" and addr not in entry["ipv6"]:
            entry["ipv6"].append(addr)
    return list(by_name.values())


def _parse_scutil_proxy(stdout: str) -> dict[str, Any]:
    kv: dict[str, str] = {}
    for line in stdout.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        kv[key.strip()] = val.strip()
    result: dict[str, Any] = {}
    for proto, en_key, host_key, port_key in (
        ("http", "HTTPEnable", "HTTPProxy", "HTTPPort"),
        ("https", "HTTPSEnable", "HTTPSProxy", "HTTPSPort"),
        ("socks", "SOCKSEnable", "SOCKSProxy", "SOCKSPort"),
    ):
        if kv.get(en_key) == "1" and kv.get(host_key) and kv.get(port_key):
            scheme = "socks5" if proto == "socks" else "http"
            result[proto] = f"{scheme}://{kv[host_key]}:{kv[port_key]}"
    return result


def _collect_env_proxies() -> dict[str, str]:
    found: dict[str, str] = {}
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        val = os.environ.get(key)
        if val:
            canon = key.lower()
            found[canon] = val if canon == "no_proxy" else redact_url(val)
    return found


def discover_proxy_url(scheme: str = "https") -> str | None:
    """Resolve an active proxy URL from environment or macOS scutil."""
    env_order = (
        ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy")
        if scheme in {"https", "wss"}
        else ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
    )
    for k in env_order:
        val = os.environ.get(k)
        if val:
            return val
    if sys.platform == "darwin":
        rc, out, _ = run_cmd(["scutil", "--proxy"], timeout=3.0)
        if rc == 0:
            sys_p = _parse_scutil_proxy(out)
            if scheme in {"https", "wss"} and sys_p.get("https"):
                return sys_p["https"]
            if sys_p.get("http"):
                return sys_p["http"]
            if sys_p.get("socks"):
                return sys_p["socks"]
    return None


def _detect_metered_path(platform_name: str, default_iface: str | None) -> dict[str, Any]:
    if platform_name == "darwin":
        wifi_iface = default_iface if (default_iface and default_iface.startswith("en")) else "en0"
        rc, out, _ = run_cmd(["networksetup", "-getairportnetwork", wifi_iface], timeout=3.0)
        if rc == 0 and out.strip():
            low = out.lower()
            if any(kw in low for kw in _HOTSPOT_KEYWORDS):
                return {
                    "is_expensive": True,
                    "is_hotspot_hint": True,
                    "source": "networksetup",
                    "reason": "Active Wi-Fi SSID matches personal hotspot pattern.",
                }
            return {
                "is_expensive": False,
                "is_hotspot_hint": False,
                "source": "networksetup",
                "reason": "Standard Wi-Fi network detected.",
            }
        return {
            "is_expensive": False,
            "is_hotspot_hint": False,
            "source": "unavailable",
            "reason": "No metered/hotspot probe source available.",
        }
    return {
        "is_expensive": False,
        "is_hotspot_hint": False,
        "source": "unavailable",
        "reason": "Metered path hint unsupported on this platform.",
    }


def _make_anomaly(code: str, severity: str, message: str) -> dict[str, str]:
    return {"code": code, "severity": severity, "message": redact_text(message)}


def cmd_env(platform_name: str | None = None) -> dict[str, Any]:
    """Inspect local OS routing, interfaces, VPN/Tailscale tunnels, proxies, and metered hints."""
    plat = platform_name or sys.platform
    default_route: dict[str, Any] = {"interface": None, "gateway": None}
    interfaces: list[dict[str, Any]] = []
    system_proxies: dict[str, Any] = {}

    if plat == "darwin":
        rc, out, _ = run_cmd(["route", "-n", "get", "default"], timeout=3.0)
        if rc == 0:
            default_route = _parse_darwin_route(out)
        rc, out, _ = run_cmd(["ifconfig"], timeout=3.0)
        if rc == 0:
            interfaces = _parse_darwin_ifconfig(out)
        rc, out, _ = run_cmd(["scutil", "--proxy"], timeout=3.0)
        if rc == 0:
            system_proxies = {k: redact_url(v) for k, v in _parse_scutil_proxy(out).items()}
    else:
        rc, out, _ = run_cmd(["ip", "route", "show", "default"], timeout=3.0)
        if rc == 0:
            default_route = _parse_linux_route(out)
        rc, out, _ = run_cmd(["ip", "-o", "addr", "show"], timeout=3.0)
        if rc == 0:
            interfaces = _parse_linux_ip_addr(out)

    env_proxies = _collect_env_proxies()
    vpn_tunnels = [i["name"] for i in interfaces if i.get("is_tunnel")]
    ts_ifaces = [i["name"] for i in interfaces if i.get("is_tailscale")]
    ts_ips = [ip for i in interfaces if i.get("is_tailscale") for ip in i.get("ipv4", []) if is_cgnat_ip(ip)]
    fake_ips: list[str] = []
    for iface in interfaces:
        for ip in iface.get("ipv4", []):
            if is_fake_ip(ip) and ip not in fake_ips:
                fake_ips.append(ip)
    if default_route.get("gateway") and is_fake_ip(default_route["gateway"]):
        if default_route["gateway"] not in fake_ips:
            fake_ips.append(default_route["gateway"])

    metered_path = _detect_metered_path(plat, default_route.get("interface"))
    proxy_enabled = bool(system_proxies or any(k != "no_proxy" for k in env_proxies))

    anomalies: list[dict[str, str]] = []
    if fake_ips:
        anomalies.append(
            _make_anomaly(
                "FAKE_IP_PROXY_ROUTE",
                "P2",
                f"Detected fake-IP route/address(es): {', '.join(fake_ips[:4])}",
            )
        )
    if metered_path.get("is_expensive"):
        anomalies.append(
            _make_anomaly(
                "CELLULAR_HOTSPOT_EXPENSIVE",
                "P2",
                metered_path.get("reason", "Metered or hotspot connection detected."),
            )
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "command": "env",
        "ok": True,
        "status": "anomaly" if anomalies else "ok",
        "platform": plat,
        "default_route": default_route,
        "interfaces": interfaces,
        "vpn_tunnels": vpn_tunnels,
        "tailscale": {
            "detected": bool(ts_ifaces or ts_ips),
            "interfaces": ts_ifaces,
            "ips": ts_ips,
        },
        "proxy": {
            "enabled": proxy_enabled,
            "env_proxies": env_proxies,
            "system_proxies": system_proxies,
            "fake_ip_detected": bool(fake_ips),
            "fake_ip_addresses": fake_ips,
        },
        "metered_path": metered_path,
        "anomalies": anomalies,
    }


def _read_http_head(sock: Any, max_bytes: int = MAX_HTTP_RESPONSE_BYTES) -> bytes:
    buf = bytearray()
    while len(buf) < max_bytes:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
        if b"\r\n\r\n" in buf:
            break
    return bytes(buf)


def _parse_http_response_head(raw: bytes) -> tuple[int | None, dict[str, str], str]:
    head = raw.split(b"\r\n\r\n", 1)[0]
    text = head.decode("latin-1", errors="replace")
    lines = text.split("\r\n")
    if not lines:
        return None, {}, ""
    status_line = lines[0]
    m = re.match(r"^HTTP/\d\.\d\s+(\d{3})", status_line)
    code = int(m.group(1)) if m else None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = redact_text(v.strip())
    return code, headers, status_line


def _parse_cert_expiry_days(not_after: str | None) -> int | None:
    if not not_after:
        return None
    try:
        dt = email.utils.parsedate_to_datetime(not_after)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = dt - datetime.now(timezone.utc)
        return int(delta.total_seconds() // 86400)
    except (TypeError, ValueError, OverflowError):
        return None


def _probe_once(
    parsed: dict[str, Any],
    mode: str,
    ws: bool,
    timeout: float,
    proxy_url: str | None = None,
) -> dict[str, Any]:
    anomalies: list[dict[str, str]] = []
    result: dict[str, Any] = {
        "mode": mode,
        "ok": False,
        "dns": {"ok": False, "ips": [], "latency_ms": None, "is_fake_ip": False, "fake_ip_addresses": []},
        "tcp": {"ok": False, "connect_rtt_ms": None},
        "tls": None,
        "http": {"ok": False, "status_code": None, "ttfb_ms": None},
        "anomalies": anomalies,
    }

    connect_host = parsed["host"]
    connect_port = parsed["port"]
    use_http_proxy = False
    proxy_scheme = "http"

    if mode == "proxy":
        if not proxy_url:
            result["proxy_available"] = False
            result["proxy_url"] = None
            return result
        result["proxy_available"] = True
        result["proxy_url"] = redact_url(proxy_url)
        try:
            pp = urlsplit(proxy_url)
            if not pp.hostname:
                raise ValueError("missing proxy host")
            proxy_scheme = pp.scheme.lower()
            connect_host = pp.hostname
            connect_port = pp.port or (443 if proxy_scheme == "https" else 8080)
            use_http_proxy = True
        except ValueError as exc:
            anomalies.append(_make_anomaly("INVALID_PROXY", "P1", f"Invalid proxy URL: {exc}"))
            return result

    # 1. DNS stage
    t0 = time.perf_counter()
    try:
        infos = socket.getaddrinfo(connect_host, connect_port, proto=socket.IPPROTO_TCP)
        dns_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        ips: list[str] = []
        for info in infos:
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
        fake_ips = [ip for ip in ips if is_fake_ip(ip)]
        result["dns"] = {
            "ok": bool(ips),
            "ips": ips[:8],
            "latency_ms": dns_ms,
            "is_fake_ip": bool(fake_ips),
            "fake_ip_addresses": fake_ips,
        }
        if fake_ips and mode == "direct":
            anomalies.append(
                _make_anomaly(
                    "FAKE_IP_DNS_DETECTED",
                    "P2",
                    f"DNS returned fake-IP address(es) for {parsed['host']}: {', '.join(fake_ips)}",
                )
            )
    except OSError as exc:
        result["dns"]["error"] = redact_text(str(exc))
        anomalies.append(_make_anomaly("DNS_FAILURE", "P0", f"DNS resolution failed for {connect_host}: {exc}"))
        return result

    # 2. TCP connect stage
    sock: Any = None
    active_sock: Any = None
    t0 = time.perf_counter()
    try:
        sock = socket.create_connection((connect_host, connect_port), timeout=timeout)
        sock.settimeout(timeout)
        tcp_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        result["tcp"] = {"ok": True, "connect_rtt_ms": tcp_ms}
        active_sock = sock
    except OSError as exc:
        result["tcp"]["error"] = redact_text(str(exc))
        anomalies.append(_make_anomaly("TCP_CONNECT_FAILED", "P1", f"TCP connect failed to {connect_host}:{connect_port}: {exc}"))
        return result

    try:
        # Proxy CONNECT tunnel for TLS/WS or direct absolute-form HTTP
        via_absolute_http = False
        if use_http_proxy:
            if proxy_scheme.startswith("socks"):
                anomalies.append(_make_anomaly("UNSUPPORTED_PROXY_SCHEME", "P1", "SOCKS proxy probing is not supported in stdlib probe."))
                return result
            if parsed["use_tls"] or ws or parsed["is_ws"]:
                req = (
                    f"CONNECT {parsed['host']}:{parsed['port']} HTTP/1.1\r\n"
                    f"Host: {parsed['host']}:{parsed['port']}\r\n\r\n"
                ).encode("ascii")
                active_sock.sendall(req)
                raw_conn = _read_http_head(active_sock)
                c_code, _, _ = _parse_http_response_head(raw_conn)
                if c_code is None or not (200 <= c_code < 300):
                    anomalies.append(_make_anomaly("TCP_CONNECT_FAILED", "P1", f"Proxy CONNECT rejected with status {c_code}."))
                    return result
            else:
                via_absolute_http = True

        # 3. TLS handshake stage
        if parsed["use_tls"]:
            ctx = ssl.create_default_context()
            ctx.set_alpn_protocols(["http/1.1"])
            t0 = time.perf_counter()
            try:
                tls_sock = ctx.wrap_socket(active_sock, server_hostname=parsed["host"])
                tls_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                active_sock = tls_sock
                cert = tls_sock.getpeercert() or {}
                not_after = cert.get("notAfter")
                expiry_days = _parse_cert_expiry_days(not_after)
                subject_cn = None
                for rdn in cert.get("subject", ()):
                    for k, v in rdn:
                        if k == "commonName":
                            subject_cn = v
                result["tls"] = {
                    "ok": True,
                    "handshake_rtt_ms": tls_ms,
                    "protocol": tls_sock.version(),
                    "alpn": tls_sock.selected_alpn_protocol(),
                    "cert_not_after": not_after,
                    "cert_expiry_days": expiry_days,
                    "subject_cn": subject_cn,
                }
                if expiry_days is not None and expiry_days < 0:
                    anomalies.append(_make_anomaly("TLS_CERT_EXPIRED", "P0", f"TLS certificate expired ({expiry_days}d)."))
                elif expiry_days is not None and expiry_days < 14:
                    anomalies.append(_make_anomaly("TLS_CERT_EXPIRING", "P1", f"TLS certificate expires in {expiry_days}d."))
            except ssl.SSLCertVerificationError as exc:
                result["tls"] = {"ok": False, "error": redact_text(str(exc))}
                anomalies.append(_make_anomaly("TLS_VERIFY_FAILED", "P0", f"TLS certificate verification failed: {exc}"))
                return result
            except (ssl.SSLError, OSError) as exc:
                result["tls"] = {"ok": False, "error": redact_text(str(exc))}
                anomalies.append(_make_anomaly("TLS_HANDSHAKE_FAILED", "P1", f"TLS handshake failed: {exc}"))
                return result

        # 4. HTTP or RFC 6455 WebSocket upgrade stage
        host_hdr = f"{parsed['host']}:{parsed['port']}" if parsed["port"] not in (80, 443) else parsed["host"]
        req_target = f"{parsed['scheme']}://{host_hdr}{parsed['path']}" if via_absolute_http else parsed["path"]
        ws_key = None
        if ws or parsed["is_ws"]:
            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            req_text = (
                f"GET {req_target} HTTP/1.1\r\n"
                f"Host: {host_hdr}\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                f"Sec-WebSocket-Version: 13\r\n"
                f"User-Agent: net-diag-cli/1.0\r\n\r\n"
            )
        else:
            req_text = (
                f"HEAD {req_target} HTTP/1.1\r\n"
                f"Host: {host_hdr}\r\n"
                f"Connection: close\r\n"
                f"User-Agent: net-diag-cli/1.0\r\n\r\n"
            )

        t0 = time.perf_counter()
        try:
            active_sock.sendall(req_text.encode("ascii"))
            raw_resp = _read_http_head(active_sock)
            ttfb_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        except OSError as exc:
            result["http"] = {"ok": False, "status_code": None, "ttfb_ms": None, "error": redact_text(str(exc))}
            anomalies.append(_make_anomaly("HTTP_ERROR_STATUS", "P1", f"HTTP/WS read failed: {exc}"))
            return result

        status_code, headers, _ = _parse_http_response_head(raw_resp)
        safe_headers = {
            k: headers[k]
            for k in ("server", "cf-ray", "content-type", "upgrade", "connection")
            if k in headers
        }
        http_info: dict[str, Any] = {
            "ok": status_code is not None,
            "status_code": status_code,
            "ttfb_ms": ttfb_ms,
            "headers": safe_headers,
        }

        if ws_key is not None:
            expected_accept = base64.b64encode(
                hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            ws_ok = status_code == 101 and headers.get("sec-websocket-accept") == expected_accept
            http_info["ws_upgrade_ok"] = ws_ok
            http_info["ok"] = ws_ok
            if not ws_ok:
                anomalies.append(
                    _make_anomaly("WS_UPGRADE_FAILED", "P1", f"WebSocket upgrade failed (status={status_code}).")
                )
        elif status_code is not None and 520 <= status_code <= 526:
            anomalies.append(_make_anomaly("CF_52X_DETECTED", "P1", f"Cloudflare HTTP {status_code} response."))
        elif status_code is not None and status_code >= 400:
            anomalies.append(_make_anomaly("HTTP_ERROR_STATUS", "P1", f"HTTP status {status_code} received."))
        elif status_code is None:
            anomalies.append(_make_anomaly("HTTP_ERROR_STATUS", "P1", "No valid HTTP status line received."))

        result["http"] = http_info
        result["ok"] = bool(http_info.get("ok")) and not any(a["severity"] in {"P0", "P1"} for a in anomalies)
        return result
    finally:
        for s in (active_sock, sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def cmd_probe(
    target: str,
    mode: str = "direct",
    ws: bool = False,
    timeout: float = DEFAULT_TIMEOUT_SEC,
    proxy_url: str | None = None,
) -> dict[str, Any]:
    """Run DNS/TCP/TLS/HTTP(S)/WebSocket probe in direct, proxy, or both mode."""
    if mode not in {"direct", "proxy", "both"}:
        raise NetDiagError("INVALID_MODE", f"Unsupported probe mode: {mode}")
    timeout_sec = validate_timeout(timeout)
    parsed = parse_target(target, force_ws=ws)
    resolved_proxy = proxy_url or (discover_proxy_url(parsed["scheme"]) if mode in {"proxy", "both"} else None)

    modes_out: dict[str, Any] = {}
    anomalies: list[dict[str, str]] = []
    if mode in {"direct", "both"}:
        d = _probe_once(parsed, "direct", ws, timeout_sec)
        modes_out["direct"] = d
        anomalies.extend(d.get("anomalies", []))
    if mode in {"proxy", "both"}:
        p = _probe_once(parsed, "proxy", ws, timeout_sec, proxy_url=resolved_proxy)
        modes_out["proxy"] = p
        anomalies.extend(p.get("anomalies", []))

    comparison: dict[str, Any] | None = None
    if mode == "both":
        d_ttfb = (modes_out["direct"].get("http") or {}).get("ttfb_ms")
        p_ttfb = (modes_out["proxy"].get("http") or {}).get("ttfb_ms")
        delta = None
        ratio = None
        overhead_anomaly = False
        if isinstance(d_ttfb, (int, float)) and isinstance(p_ttfb, (int, float)):
            delta = round(p_ttfb - d_ttfb, 2)
            ratio = round(p_ttfb / d_ttfb, 2) if d_ttfb > 0 else None
            if delta >= 200.0 and (ratio is None or ratio >= 1.5):
                overhead_anomaly = True
                anomalies.append(
                    _make_anomaly(
                        "HIGH_TTFB_PROXY_OVERHEAD",
                        "P1",
                        f"Proxy TTFB ({p_ttfb}ms) is +{delta}ms slower than direct ({d_ttfb}ms).",
                    )
                )
        comparison = {
            "direct_ttfb_ms": d_ttfb,
            "proxy_ttfb_ms": p_ttfb,
            "ttfb_delta_ms": delta,
            "proxy_overhead_ratio": ratio,
            "overhead_anomaly": overhead_anomaly,
        }

    return {
        "schema_version": SCHEMA_VERSION,
        "command": "probe",
        "ok": True,
        "status": "anomaly" if anomalies else "ok",
        "target": parsed["raw"],
        "mode": mode,
        "ws": bool(ws or parsed["is_ws"]),
        "modes": modes_out,
        "comparison": comparison,
        "anomalies": anomalies,
    }


def _parse_ports_csv(ports_csv: str) -> list[int]:
    if not ports_csv.strip():
        return []
    ports: list[int] = []
    for tok in ports_csv.split(","):
        tok = tok.strip()
        if not tok:
            continue
        try:
            p = int(tok)
        except ValueError as exc:
            raise NetDiagError("INVALID_PORT", f"Invalid port value: {tok}") from exc
        if not (1 <= p <= 65535):
            raise NetDiagError("INVALID_PORT", f"Port out of range: {p}")
        if p not in ports:
            ports.append(p)
    if len(ports) > MAX_LAN_PORTS:
        raise NetDiagError("CAP_EXCEEDED", f"Too many ports ({len(ports)} > {MAX_LAN_PORTS}).")
    return ports


def _parse_peers_csv(peers_csv: str) -> list[str]:
    if not peers_csv.strip():
        return []
    peers: list[str] = []
    for tok in peers_csv.split(","):
        tok = tok.strip()
        if not tok:
            continue
        if any(ch in tok for ch in ("\r", "\n", "\x00", " ", "\t")):
            raise NetDiagError("INVALID_PEER", f"Invalid peer identifier: {redact_text(tok)}")
        if tok not in peers:
            peers.append(tok)
    if len(peers) > MAX_LAN_PEERS:
        raise NetDiagError("CAP_EXCEEDED", f"Too many peers ({len(peers)} > {MAX_LAN_PEERS}).")
    return peers


def _parse_listening_ports(platform_name: str) -> list[dict[str, Any]]:
    ports: list[dict[str, Any]] = []
    if platform_name == "darwin":
        rc, out, _ = run_cmd(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], timeout=4.0)
        if rc != 0:
            return ports
        for line in out.splitlines()[1:]:
            cols = line.split()
            if len(cols) < 9:
                continue
            proc = cols[0]
            name = cols[8]
            if ":" not in name:
                continue
            host_part, port_part = name.rsplit(":", 1)
            if port_part.isdigit():
                ports.append({"process": proc, "address": host_part, "port": int(port_part)})
    else:
        rc, out, _ = run_cmd(["ss", "-lntH"], timeout=4.0)
        if rc != 0:
            return ports
        for line in out.splitlines():
            cols = line.split()
            if len(cols) < 4:
                continue
            local = cols[3]
            if ":" not in local:
                continue
            host_part, port_part = local.rsplit(":", 1)
            if port_part.isdigit():
                ports.append({"process": None, "address": host_part, "port": int(port_part)})
    return ports[:128]


def cmd_lan(
    subnet: str = "auto",
    ports_csv: str = "22,80,443",
    peers_csv: str = "",
    timeout: float = 1.5,
) -> dict[str, Any]:
    """Bounded read-only local subnet summary, listening TCP ports, and explicit peer probes."""
    timeout_sec = validate_timeout(timeout)
    requested_cidr = None
    if subnet and subnet != "auto":
        try:
            net = ipaddress.ip_network(subnet, strict=False)
            requested_cidr = str(net)
        except ValueError as exc:
            raise NetDiagError("INVALID_SUBNET", f"Invalid CIDR subnet: {subnet}") from exc

    ports = _parse_ports_csv(ports_csv)
    peers = _parse_peers_csv(peers_csv)
    if len(peers) * len(ports) > MAX_LAN_PROBES:
        raise NetDiagError(
            "CAP_EXCEEDED",
            f"Probe count {len(peers) * len(ports)} exceeds hard cap {MAX_LAN_PROBES}.",
        )

    env_info = cmd_env()
    plat = env_info.get("platform", sys.platform)
    local_ips = [
        {"interface": i["name"], "ipv4": i.get("ipv4", []), "is_tunnel": bool(i.get("is_tunnel"))}
        for i in env_info.get("interfaces", [])
        if i.get("ipv4")
    ]
    listening_ports = _parse_listening_ports(plat)

    peer_checks: list[dict[str, Any]] = []
    anomalies: list[dict[str, str]] = []
    for peer in peers:
        for port in ports:
            t0 = time.perf_counter()
            s = None
            try:
                s = socket.create_connection((peer, port), timeout=timeout_sec)
                rtt = round((time.perf_counter() - t0) * 1000.0, 2)
                peer_checks.append({"peer": peer, "port": port, "reachable": True, "rtt_ms": rtt})
            except OSError as exc:
                peer_checks.append(
                    {"peer": peer, "port": port, "reachable": False, "rtt_ms": None, "error": redact_text(str(exc))}
                )
                anomalies.append(
                    _make_anomaly("PEER_PORT_UNREACHABLE", "P1", f"Peer {peer}:{port} unreachable: {exc}")
                )
            finally:
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    return {
        "schema_version": SCHEMA_VERSION,
        "command": "lan",
        "ok": True,
        "status": "anomaly" if anomalies else "ok",
        "subnet_summary": {
            "mode": "auto" if subnet == "auto" else "cidr",
            "requested": requested_cidr,
            "local_interfaces": local_ips,
        },
        "listening_ports": listening_ports,
        "peer_checks": peer_checks,
        "anomalies": anomalies,
    }


def _extract_timestamp_epoch(line: str) -> tuple[float | None, str | None]:
    m_iso = _ISO_TS_RE.search(line)
    if m_iso:
        raw = m_iso.group(1).replace(" ", "T")
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp(), m_iso.group(1)
        except ValueError:
            pass
    m_sys = _SYSLOG_TS_RE.match(line)
    if m_sys:
        now_year = datetime.now(timezone.utc).year
        try:
            dt = datetime.strptime(f"{now_year} {m_sys.group(1)}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
            return dt.timestamp(), m_sys.group(1)
        except ValueError:
            pass
    m_ep = _EPOCH_TS_RE.search(line)
    if m_ep:
        val = int(m_ep.group(1))
        if val > 10**11:
            return val / 1000.0, m_ep.group(1)
        return float(val), m_ep.group(1)
    return None, None


def _iso_from_epoch(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cmd_log_storm(
    input_path: str,
    window_sec: int = 60,
    max_events: int = 40,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    """Stream a log file read-only and detect/cluster reconnect, timeout, auth, and HTTP bursts."""
    if not (1 <= window_sec <= 86400):
        raise NetDiagError("INVALID_WINDOW", "window-sec must be between 1 and 86400.")
    if not (1 <= max_events <= 500):
        raise NetDiagError("INVALID_MAX_EVENTS", "max-events must be between 1 and 500.")
    if not (1024 <= max_bytes <= MAX_ALLOWED_BYTES):
        raise NetDiagError("INVALID_MAX_BYTES", f"max-bytes must be between 1024 and {MAX_ALLOWED_BYTES}.")

    path = validate_input_path(input_path)
    counts: Counter[str] = Counter()
    buckets: dict[int, Counter[str]] = {}
    sample_events: list[dict[str, Any]] = []
    total_lines = 0
    bytes_read = 0
    truncated = False
    untimestamped_storm_total = 0

    with _open_regular_readonly(path) as fh:
        while True:
            raw_line = fh.readline(MAX_LINE_CHARS + 1)
            if not raw_line:
                break
            bytes_read += len(raw_line.encode("utf-8", errors="replace"))
            if bytes_read > max_bytes:
                truncated = True
                break
            total_lines += 1
            if len(raw_line) > MAX_LINE_CHARS:
                raw_line = raw_line[:MAX_LINE_CHARS]
                truncated = True
            matched_types = [etype for etype, pat in _LOG_PATTERNS if pat.search(raw_line)]
            if not matched_types:
                continue

            epoch, ts_label = _extract_timestamp_epoch(raw_line)
            for etype in matched_types:
                counts[etype] += 1
            if epoch is not None:
                bucket_id = int(epoch // window_sec) * window_sec
                bc = buckets.setdefault(bucket_id, Counter())
                for etype in matched_types:
                    bc[etype] += 1
            else:
                if any(t in _STORM_EVENT_TYPES for t in matched_types):
                    untimestamped_storm_total += 1

            if len(sample_events) < max_events:
                snippet = redact_text(raw_line.strip())
                if len(snippet) > 240:
                    snippet = snippet[:237] + "..."
                sample_events.append(
                    {
                        "line": total_lines,
                        "timestamp": ts_label,
                        "events": matched_types,
                        "excerpt": snippet,
                    }
                )

    peak_window: dict[str, Any] = {
        "window_sec": window_sec,
        "window_start": None,
        "window_end": None,
        "event_count": 0,
        "storm_event_count": 0,
        "by_type": {},
    }
    for bid, bc in buckets.items():
        total_b = sum(bc.values())
        if total_b > peak_window["event_count"]:
            storm_b = sum(v for k, v in bc.items() if k in _STORM_EVENT_TYPES)
            peak_window = {
                "window_sec": window_sec,
                "window_start": _iso_from_epoch(bid),
                "window_end": _iso_from_epoch(bid + window_sec),
                "event_count": total_b,
                "storm_event_count": storm_b,
                "by_type": dict(bc),
            }

    anomalies: list[dict[str, str]] = []
    if peak_window["storm_event_count"] >= 5 or untimestamped_storm_total >= 10:
        anomalies.append(
            _make_anomaly(
                "RECONNECT_STORM_DETECTED",
                "P0",
                f"Peak {window_sec}s window had {max(peak_window['storm_event_count'], untimestamped_storm_total)} reconnect/disconnect events.",
            )
        )
    hs_peak = peak_window["by_type"].get("handshake_timeout", 0)
    if hs_peak >= 3 or counts["handshake_timeout"] >= 3:
        anomalies.append(
            _make_anomaly(
                "HANDSHAKE_TIMEOUT_BURST",
                "P1",
                f"Detected {counts['handshake_timeout']} handshake_timeout event(s) (peak window: {hs_peak}).",
            )
        )
    if counts["auth_expired"] >= 1:
        anomalies.append(
            _make_anomaly("AUTH_EXPIRED_DETECTED", "P1", f"Detected {counts['auth_expired']} AuthExpired event(s).")
        )
    if counts["cf_52x"] >= 1:
        anomalies.append(
            _make_anomaly("CF_52X_DETECTED", "P1", f"Detected {counts['cf_52x']} Cloudflare 52x error(s).")
        )
    if counts["http_5xx"] >= 3:
        anomalies.append(
            _make_anomaly("HTTP_5XX_BURST", "P1", f"Detected {counts['http_5xx']} HTTP 5xx error(s).")
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "command": "log-storm",
        "ok": True,
        "status": "anomaly" if anomalies else "ok",
        "input": redact_text(str(path)),
        "window_sec": window_sec,
        "total_lines": total_lines,
        "bytes_read": bytes_read,
        "truncated": truncated,
        "total_matched_events": sum(counts.values()),
        "counts": dict(counts),
        "peak_window": peak_window,
        "sample_events": sample_events,
        "anomalies": anomalies,
    }


def _sanitize_label(raw: str | None) -> str:
    if not raw:
        return "unknown"
    cleaned = raw.strip().lower()
    return cleaned if _SAFE_LABEL_RE.match(cleaned) else "other"


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return round(sorted_vals[idx], 2)


def _parse_subscribe_line(line: str) -> dict[str, Any] | None:
    if not _SUBSCRIBE_MARKER_RE.search(line):
        return None
    m_session = _SUB_SESSION_RE.search(line)
    m_transport = _SUB_TRANSPORT_RE.search(line)
    m_mode = _SUB_MODE_RE.search(line)
    m_bytes = _SUB_BYTES_RE.search(line)
    m_elapsed = _SUB_ELAPSED_MS_RE.search(line)
    has_metrics = any((m_transport, m_mode, m_bytes, m_elapsed))
    if not ((m_session and has_metrics) or (m_mode and (m_bytes or m_elapsed))):
        return None
    raw_session = (m_session.group(1) or m_session.group(2)) if m_session else None
    session_hash = (
        hashlib.sha256(raw_session.encode("utf-8", errors="replace")).hexdigest()[:16]
        if raw_session
        else None
    )
    raw_transport = (m_transport.group(1) or m_transport.group(2)) if m_transport else None
    raw_mode = (m_mode.group(1) or m_mode.group(2)) if m_mode else None
    return {
        "session_hash": session_hash,
        "transport": _sanitize_label(raw_transport),
        "mode": _sanitize_label(raw_mode),
        "bytes": int(m_bytes.group(1)) if m_bytes else None,
        "elapsed_ms": float(m_elapsed.group(1)) if m_elapsed else None,
    }


def _parse_ndjson_subscribe_event(line: str) -> dict[str, Any] | None:
    try:
        ev = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(ev, dict):
        return None
    kind = ev.get("kind")
    if not isinstance(kind, str):
        return None
    if kind not in ("net.subscribe", "net.disconnect", "net.connect"):
        return {"event_kind": "other"}

    extra = ev.get("extra") if isinstance(ev.get("extra"), dict) else {}
    raw_sid = ev.get("sid_hash")
    session_hash: str | None = None
    if isinstance(raw_sid, str) and raw_sid.strip():
        session_hash = re.sub(r"[^A-Za-z0-9_.-]", "_", raw_sid.strip())[:16]
    elif isinstance(extra.get("session_id"), str) and extra["session_id"].strip():
        session_hash = hashlib.sha256(extra["session_id"].encode("utf-8", errors="replace")).hexdigest()[:16]

    raw_transport = ev.get("transport")
    raw_mode = extra.get("mode") or ev.get("code")
    ev_bytes = ev.get("bytes")
    ev_dur = ev.get("duration_ms")
    ev_ts = ev.get("ts_ms")

    return {
        "event_kind": kind,
        "session_hash": session_hash,
        "transport": _sanitize_label(str(raw_transport) if raw_transport is not None else None),
        "mode": _sanitize_label(str(raw_mode) if raw_mode is not None else None),
        "bytes": int(ev_bytes) if isinstance(ev_bytes, (int, float)) and not isinstance(ev_bytes, bool) and ev_bytes >= 0 else None,
        "elapsed_ms": float(ev_dur) if isinstance(ev_dur, (int, float)) and not isinstance(ev_dur, bool) and ev_dur >= 0 else None,
        "epoch": float(ev_ts) / 1000.0 if isinstance(ev_ts, (int, float)) and not isinstance(ev_ts, bool) else None,
    }


def cmd_subscribe_audit(
    input_path: str,
    window_sec: int = DEFAULT_SUBSCRIBE_WINDOW_SEC,
    fanout_threshold: int = DEFAULT_SUBSCRIBE_FANOUT_THRESHOLD,
    slow_ms: int = DEFAULT_SUBSCRIBE_SLOW_MS,
    max_bytes: int = DEFAULT_SUBSCRIBE_MAX_BYTES,
    max_snapshot_ratio: float = DEFAULT_SUBSCRIBE_MAX_SNAPSHOT_RATIO,
    max_read_bytes: int = DEFAULT_MAX_BYTES,
    fmt: str = "auto",
) -> dict[str, Any]:
    """Stream a log or NDJSON file read-only and audit subscribe fan-out storms and slow/oversized opens."""
    if fmt not in ("auto", "stderr", "ndjson"):
        raise NetDiagError("INVALID_FORMAT", "format must be one of: auto, stderr, ndjson.")
    if not (1 <= window_sec <= 86400):
        raise NetDiagError("INVALID_WINDOW", "window-sec must be between 1 and 86400.")
    if not (1 <= fanout_threshold <= 10000):
        raise NetDiagError("INVALID_FANOUT_THRESHOLD", "fanout-threshold must be between 1 and 10000.")
    if not (1 <= slow_ms <= 600000):
        raise NetDiagError("INVALID_SLOW_MS", "slow-ms must be between 1 and 600000.")
    if not (1 <= max_bytes <= MAX_ALLOWED_BYTES):
        raise NetDiagError("INVALID_MAX_BYTES", f"max-bytes must be between 1 and {MAX_ALLOWED_BYTES}.")
    if not (0.0 <= max_snapshot_ratio <= 1.0):
        raise NetDiagError("INVALID_SNAPSHOT_RATIO", "max-snapshot-ratio must be between 0.0 and 1.0.")
    if not (1024 <= max_read_bytes <= MAX_ALLOWED_BYTES):
        raise NetDiagError("INVALID_MAX_READ_BYTES", f"max-read-bytes must be between 1024 and {MAX_ALLOWED_BYTES}.")

    path = validate_input_path(input_path)
    total_lines = 0
    bytes_read = 0
    truncated = False
    total_subscribes = 0
    disconnect_count = 0
    connect_count = 0
    detected_format = fmt if fmt != "auto" else "unknown"
    snapshot_count = 0
    replay_count = 0
    slow_open_count = 0
    oversized_open_count = 0
    peak_bytes = 0
    elapsed_vals: list[float] = []
    by_mode: Counter[str] = Counter()
    by_transport: Counter[str] = Counter()
    all_sessions: set[str] = set()
    timed_events: list[tuple[float, int, str]] = []

    with _open_regular_readonly(path) as fh:
        while True:
            raw_line = fh.readline(MAX_LINE_CHARS + 1)
            if not raw_line:
                break
            bytes_read += len(raw_line.encode("utf-8", errors="replace"))
            if bytes_read > max_read_bytes:
                truncated = True
                break
            total_lines += 1
            if len(raw_line) > MAX_LINE_CHARS:
                raw_line = raw_line[:MAX_LINE_CHARS]
                truncated = True

            parsed: dict[str, Any] | None = None
            ev_epoch: float | None = None
            line_mode = fmt
            if line_mode == "auto":
                if detected_format in ("ndjson", "stderr"):
                    line_mode = detected_format
                elif raw_line.lstrip().startswith("{"):
                    nd_ev = _parse_ndjson_subscribe_event(raw_line)
                    if nd_ev is not None:
                        detected_format = "ndjson"
                        line_mode = "ndjson"
                        parsed = nd_ev
                    else:
                        line_mode = "stderr"
                else:
                    line_mode = "stderr"

            if line_mode == "ndjson":
                if parsed is None:
                    parsed = _parse_ndjson_subscribe_event(raw_line)
                if not parsed or parsed.get("event_kind") == "other":
                    continue
                if detected_format == "unknown":
                    detected_format = "ndjson"
                ev_kind = parsed["event_kind"]
                if ev_kind == "net.disconnect":
                    disconnect_count += 1
                    continue
                if ev_kind == "net.connect":
                    connect_count += 1
                    ev_elapsed = parsed["elapsed_ms"]
                    if ev_elapsed is not None:
                        elapsed_vals.append(ev_elapsed)
                        if ev_elapsed > slow_ms:
                            slow_open_count += 1
                    continue
                ev_epoch = parsed["epoch"]
            else:
                parsed = _parse_subscribe_line(raw_line)
                if not parsed:
                    continue
                if detected_format == "unknown":
                    detected_format = "stderr"
                ev_epoch, _ = _extract_timestamp_epoch(raw_line)

            total_subscribes += 1
            mode = parsed["mode"]
            by_mode[mode] += 1
            by_transport[parsed["transport"]] += 1
            if mode in ("snapshot", "full_snapshot", "full"):
                snapshot_count += 1
            elif mode in ("replay", "incremental", "delta"):
                replay_count += 1

            ev_bytes = parsed["bytes"]
            if ev_bytes is not None:
                if ev_bytes > peak_bytes:
                    peak_bytes = ev_bytes
                if ev_bytes > max_bytes:
                    oversized_open_count += 1

            ev_elapsed = parsed["elapsed_ms"]
            if ev_elapsed is not None:
                elapsed_vals.append(ev_elapsed)
                if ev_elapsed > slow_ms:
                    slow_open_count += 1

            sess_hash = parsed["session_hash"]
            if sess_hash:
                all_sessions.add(sess_hash)
                if ev_epoch is not None:
                    timed_events.append((ev_epoch, total_subscribes, sess_hash))

    timed_events.sort(key=lambda item: (item[0], item[1]))
    active: Counter[str] = Counter()
    left = 0
    peak_fanout = 0
    peak_window: dict[str, Any] = {
        "window_sec": window_sec,
        "window_start": None,
        "window_end": None,
        "distinct_sessions": 0,
        "event_count": 0,
    }
    for right, (r_epoch, _, r_sess) in enumerate(timed_events):
        active[r_sess] += 1
        while r_epoch - timed_events[left][0] > window_sec:
            l_sess = timed_events[left][2]
            active[l_sess] -= 1
            if active[l_sess] == 0:
                del active[l_sess]
            left += 1
        distinct = len(active)
        win_events = right - left + 1
        if distinct > peak_fanout or (distinct == peak_fanout and distinct > 0 and win_events > peak_window["event_count"]):
            peak_fanout = distinct
            peak_window = {
                "window_sec": window_sec,
                "window_start": _iso_from_epoch(timed_events[left][0]),
                "window_end": _iso_from_epoch(r_epoch),
                "distinct_sessions": distinct,
                "event_count": win_events,
            }

    elapsed_vals.sort()
    p50_ms = _percentile(elapsed_vals, 50.0)
    p95_ms = _percentile(elapsed_vals, 95.0)
    max_ms = round(elapsed_vals[-1], 2) if elapsed_vals else 0.0
    snapshot_ratio = round(snapshot_count / total_subscribes, 4) if total_subscribes > 0 else 0.0

    anomalies: list[dict[str, str]] = []
    if peak_fanout >= fanout_threshold:
        anomalies.append(
            _make_anomaly(
                "RECONNECT_SUBSCRIBE_FANOUT",
                "P1",
                f"Peak {window_sec}s window saw {peak_fanout} distinct sessions subscribe (threshold: {fanout_threshold}).",
            )
        )
    if slow_open_count > 0 or oversized_open_count > 0:
        anomalies.append(
            _make_anomaly(
                "SLOW_SESSION_OPEN",
                "P1",
                f"Detected {slow_open_count} slow open(s) (>{slow_ms}ms, max={max_ms}ms) and "
                f"{oversized_open_count} oversized open(s) (>{max_bytes}B, max={peak_bytes}B).",
            )
        )
    if total_subscribes >= 5 and snapshot_ratio > max_snapshot_ratio:
        anomalies.append(
            _make_anomaly(
                "HIGH_FULL_SNAPSHOT_RATIO",
                "P2",
                f"Full snapshot ratio {snapshot_ratio:.2f} ({snapshot_count}/{total_subscribes}) exceeds {max_snapshot_ratio:.2f}.",
            )
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "command": "subscribe-audit",
        "ok": True,
        "status": "anomaly" if anomalies else "ok",
        "format": detected_format,
        "input": redact_text(str(path)),
        "thresholds": {
            "window_sec": window_sec,
            "fanout_threshold": fanout_threshold,
            "slow_ms": slow_ms,
            "max_bytes": max_bytes,
            "max_snapshot_ratio": max_snapshot_ratio,
        },
        "total_lines": total_lines,
        "bytes_read": bytes_read,
        "truncated": truncated,
        "total_subscribes": total_subscribes,
        "connect_count": connect_count,
        "disconnect_count": disconnect_count,
        "distinct_sessions": len(all_sessions),
        "snapshot_count": snapshot_count,
        "replay_count": replay_count,
        "snapshot_ratio": snapshot_ratio,
        "by_mode": dict(by_mode),
        "by_transport": dict(by_transport),
        "p50_ms": p50_ms,
        "p95_ms": p95_ms,
        "max_ms": max_ms,
        "max_bytes": peak_bytes,
        "slow_open_count": slow_open_count,
        "oversized_open_count": oversized_open_count,
        "peak_fanout_in_window": peak_fanout,
        "peak_window": peak_window,
        "anomalies": anomalies,
    }


def cmd_doctor(
    target: str | None = None,
    log_path: str | None = None,
    mode: str = "direct",
    ws: bool = False,
    timeout: float = DEFAULT_TIMEOUT_SEC,
    window_sec: int = 60,
) -> dict[str, Any]:
    """One-shot triage combining env + optional probe + optional log-storm and subscribe-audit."""
    env_res = cmd_env()
    probe_res = cmd_probe(target, mode=mode, ws=ws, timeout=timeout) if target else None
    log_res = cmd_log_storm(log_path, window_sec=window_sec) if log_path else None
    sub_res: dict[str, Any] | None = None
    if log_path:
        sub_candidate = cmd_subscribe_audit(log_path)
        if sub_candidate.get("total_subscribes", 0) > 0:
            sub_res = sub_candidate

    all_anomalies: list[dict[str, str]] = []
    for section in (env_res, probe_res, log_res, sub_res):
        if section:
            all_anomalies.extend(section.get("anomalies", []))

    seen: dict[str, dict[str, str]] = {}
    for item in all_anomalies:
        code = item["code"]
        if code not in seen or SEVERITY_RANK.get(item["severity"], 9) < SEVERITY_RANK.get(seen[code]["severity"], 9):
            seen[code] = item

    ranked = sorted(seen.values(), key=lambda x: (SEVERITY_RANK.get(x["severity"], 9), x["code"]))
    root_cause_tags = [
        {"tag": item["code"], "severity": item["severity"], "evidence": item["message"]}
        for item in ranked
    ]
    recommendations = [
        {"tag": item["code"], "action": RECOMMENDATIONS.get(item["code"], "Investigate network path and logs.")}
        for item in ranked
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "command": "doctor",
        "ok": True,
        "status": "anomaly" if root_cause_tags else "ok",
        "root_cause_tags": root_cause_tags,
        "recommendations": recommendations,
        "env": env_res,
        "probe": probe_res,
        "log_storm": log_res,
        "subscribe_audit": sub_res,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="net_diag.py",
        description="Deterministic zero-dependency network diagnostics and log-storm forensics CLI (supports --json).",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON on stdout.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_env = sub.add_parser("env", help="Inspect local routing, interfaces, tunnels, proxy, and metered hints.")
    p_env.add_argument("--json", action="store_true", help="Emit machine-readable JSON on stdout.")

    p_probe = sub.add_parser("probe", help="Probe DNS, TCP, TLS, and HTTP/WebSocket TTFB.")
    p_probe.add_argument("--target", required=True, help="Hostname, host:port, or http/https/ws/wss URL.")
    p_probe.add_argument("--mode", choices=("direct", "proxy", "both"), default="direct", help="Routing mode.")
    p_probe.add_argument("--ws", action="store_true", help="Send RFC 6455 WebSocket upgrade handshake.")
    p_probe.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SEC, help="Socket timeout in seconds.")
    p_probe.add_argument("--json", action="store_true", help="Emit machine-readable JSON on stdout.")

    p_lan = sub.add_parser("lan", help="Read-only subnet summary, listening ports, and bounded peer checks.")
    p_lan.add_argument("--subnet", default="auto", help="auto or CIDR subnet descriptor.")
    p_lan.add_argument("--ports", default="22,80,443", help="Comma-separated TCP ports (max 16).")
    p_lan.add_argument("--peers", default="", help="Comma-separated peer IPs/hosts (max 32).")
    p_lan.add_argument("--timeout", type=float, default=1.5, help="Per-peer connect timeout in seconds.")
    p_lan.add_argument("--json", action="store_true", help="Emit machine-readable JSON on stdout.")

    p_log = sub.add_parser("log-storm", help="Stream a log file and cluster reconnect/timeout/5xx bursts.")
    p_log.add_argument("--input", required=True, dest="input_path", help="Regular log file path (no symlinks/'..').")
    p_log.add_argument("--window-sec", type=int, default=60, help="Burst clustering window in seconds.")
    p_log.add_argument("--max-events", type=int, default=40, help="Max redacted sample events to return.")
    p_log.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, help="Max bytes to stream.")
    p_log.add_argument("--json", action="store_true", help="Emit machine-readable JSON on stdout.")

    p_sub = sub.add_parser(
        "subscribe-audit",
        help="Audit subscribe telemetry for reconnect fan-out storms and slow/oversized opens.",
    )
    p_sub.add_argument("--input", required=True, dest="input_path", help="Regular log file path (no symlinks/'..').")
    p_sub.add_argument("--window-sec", type=int, default=DEFAULT_SUBSCRIBE_WINDOW_SEC, help="Sliding fan-out window in seconds.")
    p_sub.add_argument("--fanout-threshold", type=int, default=DEFAULT_SUBSCRIBE_FANOUT_THRESHOLD, help="Distinct sessions threshold in window.")
    p_sub.add_argument("--slow-ms", type=int, default=DEFAULT_SUBSCRIBE_SLOW_MS, help="Slow session open threshold in ms.")
    p_sub.add_argument("--max-bytes", type=int, default=DEFAULT_SUBSCRIBE_MAX_BYTES, help="Oversized subscribe payload threshold in bytes.")
    p_sub.add_argument("--max-snapshot-ratio", type=float, default=DEFAULT_SUBSCRIBE_MAX_SNAPSHOT_RATIO, help="Max full snapshot ratio when total >= 5.")
    p_sub.add_argument("--max-read-bytes", type=int, default=DEFAULT_MAX_BYTES, help="Max log file bytes to stream.")
    p_sub.add_argument(
        "--format",
        dest="fmt",
        choices=("auto", "stderr", "ndjson"),
        default="auto",
        help="Input format: auto, stderr, or ndjson (PobTelemetry v1).",
    )
    p_sub.add_argument("--json", action="store_true", help="Emit machine-readable JSON on stdout.")

    p_doc = sub.add_parser("doctor", help="One-shot triage combining env + optional probe + optional log-storm/subscribe-audit.")
    p_doc.add_argument("--target", default=None, help="Optional URL/host to probe.")
    p_doc.add_argument("--log", default=None, dest="log_path", help="Optional log file for storm analysis.")
    p_doc.add_argument("--mode", choices=("direct", "proxy", "both"), default="direct", help="Probe mode.")
    p_doc.add_argument("--ws", action="store_true", help="Use WebSocket upgrade during probe.")
    p_doc.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SEC, help="Probe timeout in seconds.")
    p_doc.add_argument("--window-sec", type=int, default=60, help="Log-storm window in seconds.")
    p_doc.add_argument("--json", action="store_true", help="Emit machine-readable JSON on stdout.")

    return parser


def _emit(payload: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    status = payload.get("status", "unknown")
    cmd = payload.get("command", "net-diag")
    print(f"[{cmd}] status={status}")
    for tag in payload.get("root_cause_tags", []):
        print(f"  - [{tag['severity']}] {tag['tag']}: {tag['evidence']}")
    for anom in payload.get("anomalies", []):
        print(f"  - [{anom['severity']}] {anom['code']}: {anom['message']}")


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    as_json = bool(getattr(args, "json", False))

    try:
        if args.command == "env":
            payload = cmd_env()
        elif args.command == "probe":
            payload = cmd_probe(args.target, mode=args.mode, ws=args.ws, timeout=args.timeout)
        elif args.command == "lan":
            payload = cmd_lan(subnet=args.subnet, ports_csv=args.ports, peers_csv=args.peers, timeout=args.timeout)
        elif args.command == "log-storm":
            payload = cmd_log_storm(
                args.input_path,
                window_sec=args.window_sec,
                max_events=args.max_events,
                max_bytes=args.max_bytes,
            )
        elif args.command == "subscribe-audit":
            payload = cmd_subscribe_audit(
                args.input_path,
                window_sec=args.window_sec,
                fanout_threshold=args.fanout_threshold,
                slow_ms=args.slow_ms,
                max_bytes=args.max_bytes,
                max_snapshot_ratio=args.max_snapshot_ratio,
                max_read_bytes=args.max_read_bytes,
                fmt=args.fmt,
            )
        elif args.command == "doctor":
            payload = cmd_doctor(
                target=args.target,
                log_path=args.log_path,
                mode=args.mode,
                ws=args.ws,
                timeout=args.timeout,
                window_sec=args.window_sec,
            )
        else:
            raise NetDiagError("UNKNOWN_COMMAND", f"Unknown command: {args.command}")
    except NetDiagError as exc:
        err_payload = {
            "schema_version": SCHEMA_VERSION,
            "ok": False,
            "status": "error",
            "error": {"code": exc.code, "message": redact_text(exc.message)},
        }
        if as_json:
            print(json.dumps(err_payload, indent=2, ensure_ascii=False))
        else:
            print(f"error [{exc.code}]: {redact_text(exc.message)}", file=sys.stderr)
        return 1

    _emit(payload, as_json)
    return 2 if payload.get("status") == "anomaly" else 0


if __name__ == "__main__":
    raise SystemExit(main())
