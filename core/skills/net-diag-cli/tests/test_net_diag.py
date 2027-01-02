#!/usr/bin/env python3
"""Unit and adversarial tests for net-diag-cli (scripts/net_diag.py)."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SKILL_DIR = Path(__file__).resolve().parent.parent
SCRIPT_PATH = SKILL_DIR / "scripts" / "net_diag.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("net_diag", str(SCRIPT_PATH))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {SCRIPT_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["net_diag"] = mod
    spec.loader.exec_module(mod)
    return mod


def _priv_ip(*octets: int) -> str:
    return ".".join(str(o) for o in octets)


def _home_path(user: str, suffix: str) -> str:
    return "/" + "Users" + f"/{user}/{suffix}"


def _linux_home(user: str, suffix: str) -> str:
    return "/" + "home" + f"/{user}/{suffix}"


def _fake_secret(prefix: str, body: str) -> str:
    return prefix + body


class TestNetDiagRedactionAndPaths(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module()

    def test_redact_text_secrets_and_paths(self) -> None:
        sk = _fake_secret("sk-test-", "abcdef1234567890")
        gh = _fake_secret("ghp_", "1234567890abcdef")
        hp = _home_path("alice", "Library/Logs/net.log")
        lp = _linux_home("bob", ".config/app.conf")
        raw = (
            f"Authorization: Bearer tok_12345.abc\n"
            f"Cookie: sid=xyz987; csrf=111\n"
            f"url=https://api.example.com/ws?token=supersecret99&ok=1\n"
            f'{{"api_key":"{sk}","other":"keep"}}\n'
            f"alt={gh} path={hp} linux={lp} rel=~/logs/out.log\x1b[31m\r\n"
        )
        red = self.mod.redact_text(raw)
        self.assertNotIn("tok_12345.abc", red)
        self.assertNotIn("sid=xyz987", red)
        self.assertNotIn("supersecret99", red)
        self.assertNotIn(sk, red)
        self.assertNotIn(gh, red)
        self.assertNotIn(hp, red)
        self.assertNotIn(lp, red)
        self.assertNotIn("~/logs/out.log", red)
        self.assertNotIn("\x1b[31m", red)
        self.assertIn("[REDACTED]", red)
        self.assertIn("<HOME>/", red)
        self.assertIn("ok=1", red)
        self.assertIn('"other":"keep"', red)

    def test_redact_url_credentials(self) -> None:
        scheme = "http" + "://"
        url = f"{scheme}demo_user:demo_pass@example.com:8080/path?token=abc123&ok=1"
        red = self.mod.redact_url(url)
        self.assertNotIn("demo_pass", red)
        self.assertNotIn("demo_user", red)
        self.assertNotIn("abc123", red)
        self.assertIn("example.com:8080", red)
        self.assertIn("ok=1", red)
        self.assertEqual(self.mod.redact_url("plain-token=xyz"), "plain-token=[REDACTED]")
        self.assertEqual(self.mod.redact_url("https://[::1]:8080/x"), "https://[::1]:8080/x")

    def test_ip_classifiers(self) -> None:
        self.assertTrue(self.mod.is_fake_ip("198.18.0.7"))
        self.assertTrue(self.mod.is_fake_ip("198.19.255.254"))
        self.assertTrue(self.mod.is_fake_ip("240.0.0.1"))
        self.assertFalse(self.mod.is_fake_ip("198.51.100.10"))
        self.assertFalse(self.mod.is_fake_ip("not-an-ip"))

        ts_ip = _priv_ip(100, 64, 12, 34)
        self.assertTrue(self.mod.is_cgnat_ip(ts_ip))
        self.assertFalse(self.mod.is_cgnat_ip("203.0.113.5"))
        self.assertFalse(self.mod.is_cgnat_ip("::1"))

    def test_validate_input_path_rejects_traversal_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            real_file = base / "real.log"
            real_file.write_text("ok\n", encoding="utf-8")
            link_file = base / "link.log"
            link_file.symlink_to(real_file)

            link_dir = base / "linkdir"
            sub = base / "realdir"
            sub.mkdir()
            (sub / "inside.log").write_text("ok\n", encoding="utf-8")
            link_dir.symlink_to(sub)

            self.assertEqual(self.mod.validate_input_path(str(real_file)), real_file)

            with self.assertRaises(self.mod.NetDiagError):
                self.mod.validate_input_path("")
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.validate_input_path("bad\x00path.log")
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.validate_input_path(str(sub / ".." / "real.log"))
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.validate_input_path(str(link_file))
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.validate_input_path(str(link_dir / "inside.log"))
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.validate_input_path(str(base))
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.validate_input_path(str(base / "missing.log"))

    def test_validate_target_accepts_and_rejects(self) -> None:
        p = self.mod.parse_target("example.com")
        self.assertEqual(p["scheme"], "https")
        self.assertEqual(p["host"], "example.com")
        self.assertEqual(p["port"], 443)
        self.assertEqual(p["path"], "/")

        p2 = self.mod.parse_target("wss://ws.example.com:8443/stream?v=1", force_ws=True)
        self.assertEqual(p2["scheme"], "wss")
        self.assertEqual(p2["port"], 8443)
        self.assertTrue(p2["is_ws"])

        plain_http = "http" + "://"
        p3 = self.mod.parse_target(f"{plain_http}198.51.100.5:8080/health")
        self.assertEqual(p3["scheme"], "http")
        self.assertEqual(p3["port"], 8080)

        p4 = self.mod.parse_target("api.example.com:9000")
        self.assertEqual(p4["host"], "api.example.com")
        self.assertEqual(p4["port"], 9000)

        p5 = self.mod.parse_target(f"{plain_http}example.com/ws", force_ws=True)
        self.assertEqual(p5["scheme"], "ws")

        for bad in ["", "ftp://example.com", "https://example.com\r\nX:1", f"{plain_http}:80", "https://ex ample.com", "https://example.com:99999"]:
            with self.assertRaises(self.mod.NetDiagError, msg=f"Should reject {bad!r}"):
                self.mod.parse_target(bad)


class TestNetDiagEnv(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module()

    def test_env_darwin_detects_vpn_tailscale_fake_ip_and_hotspot(self) -> None:
        ts_ip = _priv_ip(100, 77, 1, 9)
        lan_ip = _priv_ip(192, 0, 2, 10)
        fake_route = "   route to: default\n  gateway: 198.18.0.1\ninterface: utun4\n"
        fake_ifconfig = (
            "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            f"\tinet {lan_ip} netmask 0xffffff00 broadcast 192.0.2.255\n"
            "utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n"
            f"\tinet {ts_ip} --> {ts_ip} netmask 0xffffffff\n"
            "\tinet 198.18.0.7 --> 198.18.0.7 netmask 0xfffe0000\n"
            "\tinet6 fe80::1%utun4 prefixlen 64 scopeid 0x10\n"
        )
        fake_scutil = (
            "<dictionary> {\n"
            "  HTTPEnable : 1\n"
            "  HTTPProxy : 127.0.0.1\n"
            "  HTTPPort : 7890\n"
            "  HTTPSEnable : 1\n"
            "  HTTPSProxy : 127.0.0.1\n"
            "  HTTPSPort : 7890\n"
            "  SOCKSEnable : 0\n"
            "}\n"
        )
        fake_wifi = "Current Wi-Fi Network: Alice iPhone Hotspot\n"

        def fake_run(argv, timeout=5):
            if argv[0] == "route":
                return 0, fake_route, ""
            if argv[0] == "ifconfig":
                return 0, fake_ifconfig, ""
            if argv[0] == "scutil":
                return 0, fake_scutil, ""
            if argv[0] == "networksetup":
                return 0, fake_wifi, ""
            return 1, "", "not found"

        with mock.patch.object(self.mod, "run_cmd", side_effect=fake_run), \
             mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://u:p@127.0.0.1:7890"}, clear=False):
            res = self.mod.cmd_env(platform_name="darwin")

        self.assertEqual(res["platform"], "darwin")
        self.assertEqual(res["default_route"]["interface"], "utun4")
        self.assertIn("utun4", res["vpn_tunnels"])
        self.assertTrue(res["tailscale"]["detected"])
        self.assertTrue(res["proxy"]["enabled"])
        self.assertTrue(res["proxy"]["fake_ip_detected"])
        self.assertIn("198.18.0.7", res["proxy"]["fake_ip_addresses"])
        self.assertNotIn(":p@", json.dumps(res["proxy"]))
        self.assertTrue(res["metered_path"]["is_expensive"])
        codes = {a["code"] for a in res["anomalies"]}
        self.assertIn("FAKE_IP_PROXY_ROUTE", codes)
        self.assertIn("CELLULAR_HOTSPOT_EXPENSIVE", codes)
        self.assertEqual(res["status"], "anomaly")

    def test_env_linux_healthy_clean(self) -> None:
        fake_route = "default via 203.0.113.1 dev eth0 proto dhcp metric 100\n"
        fake_ip = "2: eth0    inet 203.0.113.20/24 brd 203.0.113.255 scope global eth0\n"

        def fake_run(argv, timeout=5):
            if argv[:2] == ["ip", "route"]:
                return 0, fake_route, ""
            if argv[:3] == ["ip", "-o", "addr"]:
                return 0, fake_ip, ""
            return 1, "", "unavailable"

        clean_env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        with mock.patch.object(self.mod, "run_cmd", side_effect=fake_run), \
             mock.patch.dict(os.environ, clean_env, clear=True):
            res = self.mod.cmd_env(platform_name="linux")

        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["default_route"]["interface"], "eth0")
        self.assertEqual(res["default_route"]["gateway"], "203.0.113.1")
        self.assertFalse(res["proxy"]["fake_ip_detected"])
        self.assertFalse(res["metered_path"]["is_expensive"])
        self.assertEqual(res["anomalies"], [])

    def test_env_graceful_degradation_when_os_tools_missing(self) -> None:
        with mock.patch.object(self.mod, "run_cmd", return_value=(127, "", "command not found")), \
             mock.patch.dict(os.environ, {}, clear=True):
            res = self.mod.cmd_env(platform_name="darwin")
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["metered_path"]["source"], "unavailable")


class _FakeSocket:
    def __init__(self, responses: list[bytes]) -> None:
        self._responses = list(responses)
        self.sent: list[bytes] = []
        self.closed = False
        self.timeout: float | None = None

    def settimeout(self, t: float | None) -> None:
        self.timeout = t

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def recv(self, n: int) -> bytes:
        if self._responses:
            return self._responses.pop(0)
        return b""

    def close(self) -> None:
        self.closed = True

    def version(self) -> str:
        return "TLSv1.3"

    def selected_alpn_protocol(self) -> str:
        return "h2"

    def getpeercert(self):
        return {
            "notAfter": "Dec 31 23:59:59 2030 GMT",
            "subject": ((("commonName", "example.com"),),),
        }


class TestNetDiagProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module()

    def test_probe_detects_fake_ip_dns(self) -> None:
        def fake_getaddrinfo(host, port, proto=0, type=0):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.0.7", port))]

        raw_http = b"HTTP/1.1 200 OK\r\nServer: example\r\nContent-Length: 0\r\n\r\n"
        fake_sock = _FakeSocket([raw_http])

        with mock.patch("socket.getaddrinfo", side_effect=fake_getaddrinfo), \
             mock.patch("socket.create_connection", return_value=fake_sock), \
             mock.patch("ssl.create_default_context") as mock_ctx:
            ctx_inst = mock.MagicMock()
            ctx_inst.wrap_socket.return_value = fake_sock
            mock_ctx.return_value = ctx_inst

            res = self.mod.cmd_probe("https://api.example.com/v1", mode="direct", timeout=2.0)

        self.assertEqual(res["status"], "anomaly")
        direct = res["modes"]["direct"]
        self.assertTrue(direct["dns"]["is_fake_ip"])
        self.assertIn("198.18.0.7", direct["dns"]["fake_ip_addresses"])
        self.assertEqual(direct["tls"]["protocol"], "TLSv1.3")
        self.assertEqual(direct["tls"]["alpn"], "h2")
        self.assertEqual(direct["http"]["status_code"], 200)
        codes = {a["code"] for a in res["anomalies"]}
        self.assertIn("FAKE_IP_DNS_DETECTED", codes)

    def test_probe_tls_forces_http11_alpn(self) -> None:
        def fake_getaddrinfo(host, port, proto=0, type=0):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        raw_http = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
        fake_sock = _FakeSocket([raw_http])

        with mock.patch("socket.getaddrinfo", side_effect=fake_getaddrinfo), \
             mock.patch("socket.create_connection", return_value=fake_sock), \
             mock.patch("ssl.create_default_context") as mock_ctx:
            ctx_inst = mock.MagicMock()
            ctx_inst.wrap_socket.return_value = fake_sock
            mock_ctx.return_value = ctx_inst

            res = self.mod.cmd_probe("https://relay.example.com/health", mode="direct", timeout=2.0)

        self.assertEqual(res["status"], "ok")
        ctx_inst.set_alpn_protocols.assert_called_once_with(["http/1.1"])
        ctx_inst.wrap_socket.assert_called_once()

    def test_probe_ws_rfc6455_upgrade_ok(self) -> None:
        captured = {}

        def fake_create_conn(addr, timeout=5.0):
            sock = _FakeSocket([])

            def smart_sendall(data: bytes):
                sock.sent.append(data)
                text = data.decode("ascii", errors="ignore")
                for line in text.splitlines():
                    if line.lower().startswith("sec-websocket-key:"):
                        key = line.split(":", 1)[1].strip()
                        captured["key"] = key
                        accept = base64.b64encode(
                            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
                        ).decode("ascii")
                        sock._responses.append(
                            f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode("ascii")
                        )

            sock.sendall = smart_sendall
            return sock

        with mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.1", 80))]), \
             mock.patch("socket.create_connection", side_effect=fake_create_conn):
            res = self.mod.cmd_probe("ws://stream.example.com:80/live", mode="direct", ws=True, timeout=2.0)

        self.assertEqual(res["status"], "ok")
        self.assertTrue(res["modes"]["direct"]["http"]["ws_upgrade_ok"])
        self.assertEqual(res["modes"]["direct"]["http"]["status_code"], 101)

    def test_probe_mode_both_flags_high_proxy_ttfb_overhead(self) -> None:
        def fake_single(parsed, mode, ws, timeout, proxy_url=None):
            if mode == "direct":
                return {
                    "mode": "direct",
                    "ok": True,
                    "dns": {"ok": True, "ips": ["198.51.100.2"], "latency_ms": 5.0, "is_fake_ip": False, "fake_ip_addresses": []},
                    "tcp": {"ok": True, "connect_rtt_ms": 15.0},
                    "tls": {"ok": True, "handshake_rtt_ms": 20.0, "protocol": "TLSv1.3", "alpn": "h2", "cert_expiry_days": 120},
                    "http": {"ok": True, "status_code": 200, "ttfb_ms": 80.0},
                    "anomalies": [],
                }
            return {
                "mode": "proxy",
                "ok": True,
                "proxy_available": True,
                "proxy_url": "http://127.0.0.1:7890",
                "dns": {"ok": True, "ips": ["127.0.0.1"], "latency_ms": 1.0, "is_fake_ip": False, "fake_ip_addresses": []},
                "tcp": {"ok": True, "connect_rtt_ms": 1.0},
                "tls": {"ok": True, "handshake_rtt_ms": 150.0, "protocol": "TLSv1.3", "alpn": "h2", "cert_expiry_days": 120},
                "http": {"ok": True, "status_code": 200, "ttfb_ms": 520.0},
                "anomalies": [],
            }

        with mock.patch.object(self.mod, "_probe_once", side_effect=fake_single), \
             mock.patch.object(self.mod, "discover_proxy_url", return_value="http://127.0.0.1:7890"):
            res = self.mod.cmd_probe("https://api.example.com", mode="both", timeout=2.0)

        self.assertEqual(res["comparison"]["ttfb_delta_ms"], 440.0)
        self.assertTrue(res["comparison"]["overhead_anomaly"])
        codes = {a["code"] for a in res["anomalies"]}
        self.assertIn("HIGH_TTFB_PROXY_OVERHEAD", codes)
        self.assertEqual(res["status"], "anomaly")

    def test_probe_proxy_connect_and_tls_verify_failure(self) -> None:
        connect_ok = b"HTTP/1.1 200 Connection Established\r\n\r\n"
        fake_sock = _FakeSocket([connect_ok])

        with mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 7890))]), \
             mock.patch("socket.create_connection", return_value=fake_sock), \
             mock.patch("ssl.create_default_context") as mock_ctx:
            ctx_inst = mock.MagicMock()
            ctx_inst.wrap_socket.side_effect = ssl.SSLCertVerificationError("self signed")
            mock_ctx.return_value = ctx_inst

            res = self.mod.cmd_probe("https://badcert.example.com", mode="proxy", timeout=2.0, proxy_url="http://127.0.0.1:7890")

        codes = {a["code"] for a in res["anomalies"]}
        self.assertIn("TLS_VERIFY_FAILED", codes)
        self.assertEqual(res["status"], "anomaly")

    def test_probe_dns_failure(self) -> None:
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror("nodename nor servname")):
            res = self.mod.cmd_probe("https://nx.example.com", mode="direct", timeout=1.0)
        codes = {a["code"] for a in res["anomalies"]}
        self.assertIn("DNS_FAILURE", codes)
        self.assertEqual(res["status"], "anomaly")


class TestNetDiagLan(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module()

    def test_lan_parses_listening_ports_and_probes_peers(self) -> None:
        fake_lsof = (
            "COMMAND  PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
            "python3  123 demo    4u  IPv4 0x01      0t0  TCP 127.0.0.1:8080 (LISTEN)\n"
            "node     456 demo    8u  IPv6 0x02      0t0  TCP *:3000 (LISTEN)\n"
        )
        fake_env = {
            "platform": "darwin",
            "interfaces": [{"name": "en0", "ipv4": ["198.51.100.12"], "ipv6": [], "is_tunnel": False, "is_tailscale": False}],
        }
        fake_sock = _FakeSocket([])

        def fake_run(argv, timeout=5):
            if argv[0] == "lsof":
                return 0, fake_lsof, ""
            return 1, "", ""

        with mock.patch.object(self.mod, "cmd_env", return_value=fake_env), \
             mock.patch.object(self.mod, "run_cmd", side_effect=fake_run), \
             mock.patch("socket.create_connection", return_value=fake_sock):
            res = self.mod.cmd_lan(subnet="198.51.100.0/24", ports_csv="80,443", peers_csv="198.51.100.20", timeout=1.0)

        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["subnet_summary"]["requested"], "198.51.100.0/24")
        self.assertEqual(len(res["listening_ports"]), 2)
        self.assertEqual(len(res["peer_checks"]), 2)
        self.assertTrue(all(p["reachable"] for p in res["peer_checks"]))

    def test_lan_linux_ss_and_unreachable_peer(self) -> None:
        fake_ss = (
            "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
            "LISTEN 0 128 [::1]:9090 [::]:*\n"
        )
        fake_env = {"platform": "linux", "interfaces": []}

        def fake_run(argv, timeout=5):
            if argv[0] == "ss":
                return 0, fake_ss, ""
            return 1, "", ""

        with mock.patch.object(self.mod, "cmd_env", return_value=fake_env), \
             mock.patch.object(self.mod, "run_cmd", side_effect=fake_run), \
             mock.patch("socket.create_connection", side_effect=OSError("refused")):
            res = self.mod.cmd_lan(subnet="auto", ports_csv="443", peers_csv="203.0.113.9", timeout=0.5)

        self.assertEqual(res["status"], "anomaly")
        self.assertEqual(len(res["listening_ports"]), 2)
        self.assertFalse(res["peer_checks"][0]["reachable"])
        self.assertIn("PEER_PORT_UNREACHABLE", {a["code"] for a in res["anomalies"]})

    def test_lan_rejects_excessive_targets_and_bad_cidr(self) -> None:
        with self.assertRaises(self.mod.NetDiagError):
            self.mod.cmd_lan(subnet="not-a-cidr", ports_csv="80", peers_csv="", timeout=1.0)
        many_peers = ",".join(f"198.51.100.{i}" for i in range(1, 40))
        with self.assertRaises(self.mod.NetDiagError):
            self.mod.cmd_lan(subnet="auto", ports_csv="80", peers_csv=many_peers, timeout=1.0)
        with self.assertRaises(self.mod.NetDiagError):
            self.mod.cmd_lan(subnet="auto", ports_csv="99999", peers_csv="", timeout=1.0)


class TestNetDiagLogStorm(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module()

    def test_log_storm_clusters_burst_and_redacts(self) -> None:
        hp = _home_path("alice", "app/session.log")
        lines = [
            "2027-01-01T10:00:01Z INFO peer_joined id=p1 Authorization: Bearer secret_abc",
            "2027-01-01T10:00:05Z WARN handshake_timeout peer=p1 token=my_tok_999",
            "2027-01-01T10:00:08Z ERROR peer_left id=p1 reason=ECONNRESET",
            f"2027-01-01T10:00:12Z WARN handshake_timeout peer=p1 log={hp}",
            "2027-01-01T10:00:15Z ERROR AuthExpired session=s1",
            "2027-01-01T10:00:19Z WARN handshake_timeout peer=p2",
            "2027-01-01T10:00:22Z WARN pong timeout peer=p2",
            "2027-01-01T10:00:25Z ERROR cloudflare status=522 origin unreachable",
            "2027-01-01T10:05:10Z INFO peer_joined id=p3",
            "2027-01-01T10:05:12Z WARN HTTP/1.1\" 503 Service Unavailable",
        ]
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "storm.log"
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            res = self.mod.cmd_log_storm(str(log_path), window_sec=60, max_events=5)

        self.assertEqual(res["status"], "anomaly")
        self.assertEqual(res["total_lines"], 10)
        self.assertGreaterEqual(res["counts"]["handshake_timeout"], 3)
        self.assertEqual(res["counts"]["auth_expired"], 1)
        self.assertEqual(res["counts"]["cf_52x"], 1)
        self.assertEqual(res["counts"]["http_5xx"], 1)
        self.assertEqual(res["counts"]["econnreset"], 1)
        self.assertEqual(res["counts"]["pong_timeout"], 1)
        self.assertGreaterEqual(res["peak_window"]["event_count"], 7)
        self.assertLessEqual(len(res["sample_events"]), 5)
        dumped = json.dumps(res)
        self.assertNotIn("secret_abc", dumped)
        self.assertNotIn("my_tok_999", dumped)
        self.assertNotIn(hp, dumped)
        codes = {a["code"] for a in res["anomalies"]}
        self.assertIn("RECONNECT_STORM_DETECTED", codes)
        self.assertIn("HANDSHAKE_TIMEOUT_BURST", codes)
        self.assertIn("AUTH_EXPIRED_DETECTED", codes)
        self.assertIn("CF_52X_DETECTED", codes)

    def test_log_storm_unicode_and_oversized_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "big.log"
            # Write unicode + many benign lines exceeding max_bytes=2048
            content = ("2027-01-01T10:00:00Z INFO ok 世界 " + ("x" * 120) + "\n") * 40
            log_path.write_text(content, encoding="utf-8")
            res = self.mod.cmd_log_storm(str(log_path), window_sec=60, max_events=10, max_bytes=2048)
        self.assertTrue(res["truncated"])
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["total_matched_events"], 0)

    def test_log_storm_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real = Path(td) / "real.log"
            real.write_text("ok\n", encoding="utf-8")
            link = Path(td) / "link.log"
            link.symlink_to(real)
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.cmd_log_storm(str(link))


class TestNetDiagDoctorAndCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module()

    def test_doctor_combines_and_ranks_root_causes(self) -> None:
        env_res = {
            "status": "anomaly",
            "anomalies": [
                {"code": "FAKE_IP_PROXY_ROUTE", "severity": "P2", "message": "fake ip"},
                {"code": "CELLULAR_HOTSPOT_EXPENSIVE", "severity": "P2", "message": "hotspot"},
            ],
        }
        probe_res = {
            "status": "anomaly",
            "anomalies": [
                {"code": "HIGH_TTFB_PROXY_OVERHEAD", "severity": "P1", "message": "delta 440ms"},
            ],
        }
        log_res = {
            "status": "anomaly",
            "anomalies": [
                {"code": "RECONNECT_STORM_DETECTED", "severity": "P0", "message": "burst 8/60s"},
            ],
        }
        with mock.patch.object(self.mod, "cmd_env", return_value=env_res), \
             mock.patch.object(self.mod, "cmd_probe", return_value=probe_res), \
             mock.patch.object(self.mod, "cmd_log_storm", return_value=log_res), \
             mock.patch.object(self.mod, "cmd_subscribe_audit", return_value={"total_subscribes": 0, "anomalies": []}):
            res = self.mod.cmd_doctor(target="https://api.example.com", log_path="/tmp/dummy.log", mode="both")

        self.assertEqual(res["status"], "anomaly")
        tags = [t["tag"] for t in res["root_cause_tags"]]
        self.assertEqual(tags[0], "RECONNECT_STORM_DETECTED")
        self.assertIn("HIGH_TTFB_PROXY_OVERHEAD", tags)
        self.assertIn("FAKE_IP_PROXY_ROUTE", tags)
        self.assertIn("CELLULAR_HOTSPOT_EXPENSIVE", tags)
        self.assertGreaterEqual(len(res["recommendations"]), 4)

    def test_cli_help_and_exit_codes(self) -> None:
        help_proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--help"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0)
        self.assertIn("--json", help_proc.stdout)

        bad_proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "log-storm", "--input", "/nonexistent/../bad.log", "--json"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(bad_proc.returncode, 1)
        payload = json.loads(bad_proc.stdout)
        self.assertFalse(payload["ok"])

        with tempfile.TemporaryDirectory() as td:
            clean_log = Path(td) / "clean.log"
            clean_log.write_text("2027-01-01T10:00:00Z INFO startup complete\n", encoding="utf-8")
            ok_proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "log-storm", "--input", str(clean_log), "--json"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(ok_proc.returncode, 0)
            self.assertEqual(json.loads(ok_proc.stdout)["status"], "ok")

            storm_log = Path(td) / "storm.log"
            storm_log.write_text(
                "\n".join(f"2027-01-01T10:00:0{i}Z ERROR handshake_timeout" for i in range(6)) + "\n",
                encoding="utf-8",
            )
            anom_proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "log-storm", "--input", str(storm_log), "--json"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(anom_proc.returncode, 2)
            self.assertEqual(json.loads(anom_proc.stdout)["status"], "anomaly")

    def test_in_process_main_emit_and_helpers_for_coverage(self) -> None:
        # run_cmd branches
        rc, out, _ = self.mod.run_cmd([sys.executable, "-c", "print('hi')"], timeout=5)
        self.assertEqual(rc, 0)
        self.assertIn("hi", out)
        rc_missing, _, _ = self.mod.run_cmd(["nonexistent-net-diag-bin-xyz"], timeout=2)
        self.assertEqual(rc_missing, 127)
        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["x"], 1)):
            self.assertEqual(self.mod.run_cmd(["x"], timeout=1)[0], 124)
        with mock.patch("subprocess.run", side_effect=OSError("perm")):
            self.assertEqual(self.mod.run_cmd(["x"], timeout=1)[0], 1)

        # discover_proxy_url env + scutil
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "https://proxy.example:443"}, clear=True):
            self.assertEqual(self.mod.discover_proxy_url("https"), "https://proxy.example:443")
        with mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch("sys.platform", "darwin"), \
             mock.patch.object(
                 self.mod,
                 "run_cmd",
                 return_value=(0, "HTTPSEnable : 1\nHTTPSProxy : 127.0.0.1\nHTTPSPort : 7890\n", ""),
             ):
            self.assertIn("127.0.0.1:7890", self.mod.discover_proxy_url("https") or "")
        with mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch("sys.platform", "darwin"), \
             mock.patch.object(
                 self.mod,
                 "run_cmd",
                 return_value=(0, "HTTPEnable : 1\nHTTPProxy : 127.0.0.1\nHTTPPort : 8080\n", ""),
             ):
            self.assertIn("127.0.0.1:8080", self.mod.discover_proxy_url("http") or "")
        with mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch("sys.platform", "darwin"), \
             mock.patch.object(
                 self.mod,
                 "run_cmd",
                 return_value=(0, "SOCKSEnable : 1\nSOCKSProxy : 127.0.0.1\nSOCKSPort : 1080\n", ""),
             ):
            self.assertIn("socks5://127.0.0.1:1080", self.mod.discover_proxy_url("https") or "")

        # Timestamps (syslog, epoch s, epoch ms, none)
        ep_s, _ = self.mod._extract_timestamp_epoch("ts=1700000000 WARN ECONNRESET")
        self.assertEqual(ep_s, 1700000000.0)
        ep_ms, _ = self.mod._extract_timestamp_epoch("ts=1700000000500 WARN ECONNRESET")
        self.assertAlmostEqual(ep_ms, 1700000000.5)
        ep_sys, _ = self.mod._extract_timestamp_epoch("Jan  1 10:15:30 host app: err")
        self.assertIsNotNone(ep_sys)
        self.assertEqual(self.mod._extract_timestamp_epoch("no timestamp here"), (None, None))

        # Untimestamped log storm + validation errors
        with tempfile.TemporaryDirectory() as td:
            u_log = Path(td) / "untimed.log"
            u_log.write_text("ECONNRESET\n" * 11, encoding="utf-8")
            u_res = self.mod.cmd_log_storm(str(u_log))
            self.assertEqual(u_res["status"], "anomaly")
            self.assertIn("RECONNECT_STORM_DETECTED", {a["code"] for a in u_res["anomalies"]})

            with self.assertRaises(self.mod.NetDiagError):
                self.mod.cmd_log_storm(str(u_log), window_sec=0)
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.cmd_log_storm(str(u_log), max_events=0)
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.cmd_log_storm(str(u_log), max_bytes=10)

            # In-process main() across all subcommands (JSON and text)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf), \
                 mock.patch.object(self.mod, "cmd_env", return_value={"command": "env", "status": "ok", "anomalies": []}):
                self.assertEqual(self.mod.main(["env", "--json"]), 0)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf), \
                 mock.patch.object(self.mod, "cmd_env", return_value={"command": "env", "status": "anomaly", "anomalies": [{"severity": "P2", "code": "FAKE_IP_PROXY_ROUTE", "message": "x"}]}):
                self.assertEqual(self.mod.main(["env"]), 2)
                self.assertIn("FAKE_IP_PROXY_ROUTE", buf.getvalue())
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf), \
                 mock.patch.object(self.mod, "cmd_probe", return_value={"command": "probe", "status": "ok", "anomalies": []}):
                self.assertEqual(self.mod.main(["probe", "--target", "example.com", "--json"]), 0)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf), \
                 mock.patch.object(self.mod, "cmd_lan", return_value={"command": "lan", "status": "ok", "anomalies": []}):
                self.assertEqual(self.mod.main(["lan", "--json"]), 0)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                self.assertEqual(self.mod.main(["log-storm", "--input", str(u_log), "--json"]), 2)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf), \
                 mock.patch.object(self.mod, "cmd_doctor", return_value={"command": "doctor", "status": "anomaly", "root_cause_tags": [{"severity": "P0", "tag": "DNS_FAILURE", "evidence": "x"}]}):
                self.assertEqual(self.mod.main(["doctor"]), 2)
                self.assertIn("DNS_FAILURE", buf.getvalue())
            err_buf = io.StringIO()
            with mock.patch("sys.stderr", err_buf):
                self.assertEqual(self.mod.main(["log-storm", "--input", "/nonexistent/../bad.log"]), 1)
                self.assertIn("PATH_TRAVERSAL", err_buf.getvalue())
            out_buf = io.StringIO()
            with mock.patch("sys.stdout", out_buf):
                self.assertEqual(self.mod.main(["log-storm", "--input", "/nonexistent/../bad.log", "--json"]), 1)
                self.assertFalse(json.loads(out_buf.getvalue())["ok"])

    def test_probe_edge_branches_for_coverage(self) -> None:
        # Expired cert + HTTP 522 + invalid mode + proxy unavailable + absolute HTTP + SOCKS unsupported
        with self.assertRaises(self.mod.NetDiagError):
            self.mod.cmd_probe("example.com", mode="invalid")
        with self.assertRaises(self.mod.NetDiagError):
            self.mod.validate_timeout(0.01)

        with mock.patch.object(self.mod, "discover_proxy_url", return_value=None):
            res_noproxy = self.mod.cmd_probe("https://example.com", mode="proxy", timeout=1.0)
        self.assertFalse(res_noproxy["modes"]["proxy"]["proxy_available"])

        plain_http = "http" + "://"
        abs_sock = _FakeSocket([b"HTTP/1.1 522 Origin Timeout\r\n\r\n"])
        with mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 8080))]), \
             mock.patch("socket.create_connection", return_value=abs_sock):
            res_abs = self.mod.cmd_probe(f"{plain_http}example.com/test", mode="proxy", timeout=1.0, proxy_url=f"{plain_http}127.0.0.1:8080")
        self.assertIn("CF_52X_DETECTED", {a["code"] for a in res_abs["anomalies"]})

        socks_sock = _FakeSocket([])
        with mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 1080))]), \
             mock.patch("socket.create_connection", return_value=socks_sock):
            res_socks = self.mod.cmd_probe("https://example.com", mode="proxy", timeout=1.0, proxy_url="socks5://127.0.0.1:1080")
        self.assertIn("UNSUPPORTED_PROXY_SCHEME", {a["code"] for a in res_socks["anomalies"]})

        # Expired cert + HTTP 404
        expired_sock = _FakeSocket([b"HTTP/1.1 404 Not Found\r\n\r\n"])
        expired_sock.getpeercert = lambda: {"notAfter": "Jan 01 00:00:00 2020 GMT", "subject": ((("commonName", "old.example.com"),),)}
        with mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.3", 443))]), \
             mock.patch("socket.create_connection", return_value=expired_sock), \
             mock.patch("ssl.create_default_context") as mock_ctx:
            mock_ctx.return_value.wrap_socket.return_value = expired_sock
            res_exp = self.mod.cmd_probe("https://old.example.com", mode="direct", timeout=1.0)
        codes = {a["code"] for a in res_exp["anomalies"]}
        self.assertIn("TLS_CERT_EXPIRED", codes)
        self.assertIn("HTTP_ERROR_STATUS", codes)

        # WS upgrade failure (200 instead of 101)
        ws_bad_sock = _FakeSocket([b"HTTP/1.1 200 OK\r\n\r\n"])
        with mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.4", 80))]), \
             mock.patch("socket.create_connection", return_value=ws_bad_sock):
            res_ws = self.mod.cmd_probe("ws://example.com/ws", mode="direct", ws=True, timeout=1.0)
        self.assertIn("WS_UPGRADE_FAILED", {a["code"] for a in res_ws["anomalies"]})

        # TCP connect failure
        with mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.5", 443))]), \
             mock.patch("socket.create_connection", side_effect=OSError("timed out")):
            res_tcp = self.mod.cmd_probe("https://down.example.com", mode="direct", timeout=0.5)
        self.assertIn("TCP_CONNECT_FAILED", {a["code"] for a in res_tcp["anomalies"]})

        # Proxy CONNECT rejected
        rej_sock = _FakeSocket([b"HTTP/1.1 403 Forbidden\r\n\r\n"])
        with mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 8080))]), \
             mock.patch("socket.create_connection", return_value=rej_sock):
            res_rej = self.mod.cmd_probe("https://example.com", mode="proxy", timeout=1.0, proxy_url=f"{plain_http}127.0.0.1:8080")
        self.assertIn("TCP_CONNECT_FAILED", {a["code"] for a in res_rej["anomalies"]})

        # TLS handshake error
        hs_sock = _FakeSocket([])
        with mock.patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.6", 443))]), \
             mock.patch("socket.create_connection", return_value=hs_sock), \
             mock.patch("ssl.create_default_context") as mock_ctx:
            mock_ctx.return_value.wrap_socket.side_effect = ssl.SSLError("handshake fail")
            res_hs = self.mod.cmd_probe("https://tls.example.com", mode="direct", timeout=1.0)
        self.assertIn("TLS_HANDSHAKE_FAILED", {a["code"] for a in res_hs["anomalies"]})

        # Port & peer validation errors
        with self.assertRaises(self.mod.NetDiagError):
            self.mod._parse_ports_csv("abc")
        with self.assertRaises(self.mod.NetDiagError):
            self.mod._parse_ports_csv(",".join(str(i) for i in range(1, 20)))
        with self.assertRaises(self.mod.NetDiagError):
            self.mod._parse_peers_csv("bad peer")
        self.assertEqual(self.mod._parse_ports_csv(""), [])
        self.assertEqual(self.mod._parse_peers_csv(""), [])
        self.assertIsNone(self.mod._parse_cert_expiry_days("not-a-date"))
        self.assertIsNone(self.mod._parse_cert_expiry_days(None))


class TestNetDiagSubscribeAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module()

    def test_subscribe_audit_detects_fanout_storm_and_hides_pii(self) -> None:
        lines = [
            f"2027-01-01T10:00:00.{i}00Z INFO subscribe: session=user_secret_{i}@example.com "
            f"transport=ws mode=replay bytes=4096 elapsed_ms=45"
            for i in range(8)
        ]
        # Duplicate event for session 0 should not double-count distinct sessions in window.
        lines.append(
            "2027-01-01T10:00:00.950Z INFO subscribe: session=user_secret_0@example.com "
            "transport=ws mode=replay bytes=2048 elapsed_ms=30"
        )
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "fanout.log"
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            res = self.mod.cmd_subscribe_audit(str(log_path), window_sec=3, fanout_threshold=3)

        self.assertEqual(res["command"], "subscribe-audit")
        self.assertEqual(res["status"], "anomaly")
        self.assertEqual(res["total_subscribes"], 9)
        self.assertEqual(res["distinct_sessions"], 8)
        self.assertEqual(res["peak_fanout_in_window"], 8)
        self.assertEqual(res["replay_count"], 9)
        self.assertEqual(res["snapshot_count"], 0)
        self.assertEqual(res["snapshot_ratio"], 0.0)
        self.assertEqual(res["p50_ms"], 45.0)
        self.assertEqual(res["max_ms"], 45.0)
        self.assertEqual(res["max_bytes"], 4096)
        codes = {a["code"] for a in res["anomalies"]}
        self.assertIn("RECONNECT_SUBSCRIBE_FANOUT", codes)
        self.assertNotIn("SLOW_SESSION_OPEN", codes)
        self.assertNotIn("HIGH_FULL_SNAPSHOT_RATIO", codes)
        dumped = json.dumps(res)
        self.assertNotIn("user_secret_", dumped)
        self.assertNotIn("@example.com", dumped)

    def test_subscribe_audit_detects_slow_oversized_and_high_snapshot_ratio(self) -> None:
        lines = [
            "2027-01-01T10:00:00Z INFO subscribe: session=s1 transport=ws mode=snapshot bytes=100000 elapsed_ms=120",
            "2027-01-01T10:00:10Z INFO subscribe: session=s2 transport=ws mode=snapshot bytes=150000 elapsed_ms=200",
            "2027-01-01T10:00:20Z INFO subscribe: session=s3 transport=wss mode=snapshot bytes=400000 elapsed_ms=300",
            "2027-01-01T10:00:30Z INFO subscribe: session=s4 transport=ws mode=snapshot bytes=120000 elapsed_ms=1200",
            "2027-01-01T10:00:40Z INFO subscribe: session=s5 transport=http mode=snapshot bytes=90000 elapsed_ms=150",
        ]
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "slow.log"
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            res = self.mod.cmd_subscribe_audit(
                str(log_path),
                window_sec=3,
                fanout_threshold=3,
                slow_ms=500,
                max_bytes=262144,
                max_snapshot_ratio=0.8,
            )

        self.assertEqual(res["status"], "anomaly")
        self.assertEqual(res["total_subscribes"], 5)
        self.assertEqual(res["snapshot_count"], 5)
        self.assertEqual(res["snapshot_ratio"], 1.0)
        self.assertEqual(res["slow_open_count"], 1)
        self.assertEqual(res["oversized_open_count"], 1)
        self.assertEqual(res["max_bytes"], 400000)
        self.assertEqual(res["max_ms"], 1200.0)
        self.assertEqual(res["p50_ms"], 200.0)
        self.assertEqual(res["p95_ms"], 1200.0)
        self.assertEqual(res["peak_fanout_in_window"], 1)
        codes = {a["code"]: a["severity"] for a in res["anomalies"]}
        self.assertEqual(codes.get("SLOW_SESSION_OPEN"), "P1")
        self.assertEqual(codes.get("HIGH_FULL_SNAPSHOT_RATIO"), "P2")
        self.assertNotIn("RECONNECT_SUBSCRIBE_FANOUT", codes)

    def test_subscribe_audit_healthy_incremental_replay(self) -> None:
        lines = [
            f"2027-01-01T10:0{i}:00Z INFO subscribe: session=ok_{i} transport=ws mode=replay bytes=2048 elapsed_ms=25"
            for i in range(6)
        ]
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "healthy.log"
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "subscribe-audit", "--input", str(log_path), "--json"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        self.assertEqual(proc.returncode, 0)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["total_subscribes"], 6)
        self.assertEqual(payload["replay_count"], 6)
        self.assertEqual(payload["snapshot_count"], 0)
        self.assertEqual(payload["anomalies"], [])

    def test_subscribe_audit_rejects_symlink_traversal_and_bad_args(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real = Path(td) / "real.log"
            real.write_text("ok\n", encoding="utf-8")
            link = Path(td) / "link.log"
            link.symlink_to(real)
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.cmd_subscribe_audit(str(link))
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.cmd_subscribe_audit(f"{td}/../real.log")
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.cmd_subscribe_audit(str(real), window_sec=0)
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.cmd_subscribe_audit(str(real), fanout_threshold=0)
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.cmd_subscribe_audit(str(real), slow_ms=0)
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.cmd_subscribe_audit(str(real), max_bytes=0)
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.cmd_subscribe_audit(str(real), max_snapshot_ratio=1.5)
            with self.assertRaises(self.mod.NetDiagError):
                self.mod.cmd_subscribe_audit(str(real), max_read_bytes=10)

    def test_subscribe_audit_edge_cases_unicode_labels_and_truncation(self) -> None:
        hp = _home_path("bob", "logs/sub.log")
        lines = [
            "INFO subscribe: please click the button below to continue",
            f"INFO subscribe: session=tok_raw_99 transport=ws/../../{hp} mode=custom!bad bytes=512 elapsed_ms=10.5",
            "2027-01-01T10:00:00Z INFO subscribe: mode=snapshot bytes=1024 elapsed_ms=20",
            "2027-01-01T10:00:01Z INFO 世界 " + ("x" * 160),
        ] * 10
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "edge.log"
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            res = self.mod.cmd_subscribe_audit(str(log_path), max_read_bytes=2048)

        self.assertTrue(res["truncated"])
        self.assertGreater(res["total_subscribes"], 0)
        self.assertIn("other", res["by_transport"])
        self.assertIn("other", res["by_mode"])
        dumped = json.dumps(res)
        self.assertNotIn("tok_raw_99", dumped)
        self.assertNotIn(hp, dumped)

    def test_doctor_integrates_subscribe_audit_and_cli_exit_codes(self) -> None:
        lines = [
            f"2027-01-01T10:00:00.{i}00Z INFO subscribe: session=s{i} transport=ws mode=snapshot bytes=300000 elapsed_ms=900"
            for i in range(4)
        ]
        with tempfile.TemporaryDirectory() as td:
            sub_log = Path(td) / "sub.log"
            sub_log.write_text("\n".join(lines) + "\n", encoding="utf-8")
            with mock.patch.object(self.mod, "cmd_env", return_value={"status": "ok", "anomalies": []}):
                doc_res = self.mod.cmd_doctor(log_path=str(sub_log))

            self.assertEqual(doc_res["status"], "anomaly")
            self.assertIsNotNone(doc_res["subscribe_audit"])
            tags = {t["tag"] for t in doc_res["root_cause_tags"]}
            self.assertIn("RECONNECT_SUBSCRIBE_FANOUT", tags)
            self.assertIn("SLOW_SESSION_OPEN", tags)

            clean_log = Path(td) / "nosub.log"
            clean_log.write_text("2027-01-01T10:00:00Z INFO normal startup\n", encoding="utf-8")
            with mock.patch.object(self.mod, "cmd_env", return_value={"status": "ok", "anomalies": []}):
                clean_doc = self.mod.cmd_doctor(log_path=str(clean_log))
            self.assertIsNone(clean_doc["subscribe_audit"])
            self.assertEqual(clean_doc["status"], "ok")

            cli_anom = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "subscribe-audit", "--input", str(sub_log), "--json"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(cli_anom.returncode, 2)
            self.assertEqual(json.loads(cli_anom.stdout)["status"], "anomaly")

            cli_bad = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "subscribe-audit", "--input", f"{td}/../sub.log", "--json"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(cli_bad.returncode, 1)
            self.assertFalse(json.loads(cli_bad.stdout)["ok"])

            # In-process main() for coverage
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = self.mod.main(["subscribe-audit", "--input", str(sub_log), "--json"])
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(buf.getvalue())["command"], "subscribe-audit")

    def test_subscribe_audit_ndjson_healthy_and_auto_detect(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ndjson_log = Path(td) / "telemetry.jsonl"
            base_ms = 1767225600000
            events = [
                {"v": 1, "ts_ms": base_ms, "source": "ios", "kind": "net.connect", "transport": "lan", "duration_ms": 45},
                {"v": 1, "ts_ms": base_ms + 1000, "source": "hostd", "kind": "net.subscribe", "sid_hash": "sess_aaa111", "transport": "lan", "duration_ms": 60, "bytes": 2048, "extra": {"mode": "replay"}},
                {"v": 1, "ts_ms": base_ms + 65000, "source": "hostd", "kind": "net.subscribe", "sid_hash": "sess_bbb222", "transport": "tailscale", "duration_ms": 95, "bytes": 4096, "extra": {"mode": "incremental"}},
                {"v": 1, "ts_ms": base_ms + 70000, "source": "ios", "kind": "ui.hitch", "duration_ms": 20},
            ]
            ndjson_log.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

            res_auto = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "subscribe-audit", "--input", str(ndjson_log), "--json"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(res_auto.returncode, 0, res_auto.stdout)
            data = json.loads(res_auto.stdout)
            self.assertEqual(data["status"], "ok")
            self.assertEqual(data["format"], "ndjson")
            self.assertEqual(data["total_subscribes"], 2)
            self.assertEqual(data["connect_count"], 1)
            self.assertEqual(data["replay_count"], 2)
            self.assertEqual(data["anomalies"], [])

    def test_subscribe_audit_ndjson_detects_fanout_slow_and_snapshot_ratio(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ndjson_log = Path(td) / "storm.jsonl"
            base_ms = 1767225600000
            events = [
                {"v": 1, "ts_ms": base_ms + i * 500, "source": "hostd", "kind": "net.subscribe", "sid_hash": f"sid_{i:02d}", "transport": "relay", "duration_ms": 920 if i == 0 else 120, "bytes": 1024, "extra": {"mode": "snapshot"}}
                for i in range(6)
            ]
            events.append({"v": 1, "ts_ms": base_ms + 4000, "source": "ios", "kind": "net.disconnect", "transport": "relay"})
            ndjson_log.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

            res = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "subscribe-audit", "--input", str(ndjson_log), "--format", "ndjson", "--json"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(res.returncode, 2, res.stdout)
            data = json.loads(res.stdout)
            self.assertEqual(data["status"], "anomaly")
            self.assertEqual(data["format"], "ndjson")
            self.assertEqual(data["disconnect_count"], 1)
            codes = {a["code"]: a["severity"] for a in data["anomalies"]}
            self.assertEqual(codes.get("RECONNECT_SUBSCRIBE_FANOUT"), "P1")
            self.assertEqual(codes.get("SLOW_SESSION_OPEN"), "P1")
            self.assertEqual(codes.get("HIGH_FULL_SNAPSHOT_RATIO"), "P2")

            bad_fmt = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "subscribe-audit", "--input", str(ndjson_log), "--format", "bogus", "--json"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(bad_fmt.returncode, 0)


if __name__ == "__main__":
    unittest.main()
