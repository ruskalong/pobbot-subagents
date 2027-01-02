#!/usr/bin/env python3
"""Deterministic stdlib CLI for Colab GPU FinOps gates, notebook checks, and artifact audits."""

from __future__ import annotations

import argparse
import ast
import datetime as dt
import hashlib
import hmac
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Callable

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_VIOLATION = 2

CHUNK_BYTES = 65536
DEFAULT_THRESHOLD_MB = 50.0
DEFAULT_MAX_NB_BYTES = 20 * 1024 * 1024
DEFAULT_MAX_TAR_MEMBERS = 50000
DEFAULT_MAX_TAR_BYTES = 20 * 1024 * 1024 * 1024

_OS_ROOT_ALIASES = ("/var", "/tmp", "/etc")
_TAR_SUFFIXES = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SAFE_ENV_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

_HOTSPOT_PORT_RE = re.compile(
    r"(?:iphone|ipad|tether|hotspot|cellular|wwan|bluetooth|android|rndis|modem|phone|\bpan\b)",
    re.IGNORECASE,
)
_HOTSPOT_IFACE_PREFIXES = ("pdp_ip", "wwan", "rmnet", "rndis", "usb", "bnep", "ppp")
_HOTSPOT_NAME_RE = re.compile(
    r"(?:iphone|ipad|hotspot|tether|androidap|pixel\s*\d|galaxy|oneplus|cellular|lte|5g)",
    re.IGNORECASE,
)

# Compiled leak detectors (pattern-only; zero literal sample PII, paths, or IPs).
_HOME_PATH_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9_])/(?:Users|home)/[A-Za-z0-9._-]+|"
    r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/]Users[\\/][A-Za-z0-9._-]+"
    r")"
)
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}))\b")
_EXAMPLE_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
_PRIVATE_IP_RE = re.compile(
    r"(?<![0-9.])(?:"
    r"192\.168\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|"
    r"100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|"
    r"10\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|"
    r"172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)"
    r")(?![0-9.])"
)
_SECRET_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9_-])sk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{12,}|"
    r"(?<![A-Za-z0-9_-])gh[pousr]_[A-Za-z0-9]{12,}|"
    r"(?<![A-Za-z0-9_-])github_pat_[A-Za-z0-9_]{12,}|"
    r"(?<![A-Za-z0-9_-])hf_[A-Za-z0-9]{16,}|"
    r"(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{16,}|"
    r"(?<![A-Za-z0-9_-])(?:AKIA|ASIA)[0-9A-Z]{12,}|"
    r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"-----BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY-----"
    r")"
)
_LEAK_DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("secret", _SECRET_RE),
    ("home_path", _HOME_PATH_RE),
    ("private_ip", _PRIVATE_IP_RE),
)

CommandRunner = Callable[[list[str]], tuple[int, str]]


class OpsError(RuntimeError):
    """Fail-closed operational, schema, or path-security error (exit 1)."""


def _emit(payload: dict[str, Any], as_json: bool) -> None:
    if as_json:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, sort_keys=False) + "\n")
    else:
        status = payload.get("status", "pass" if payload.get("ok") else "error")
        msg = payload.get("error") or payload.get("reason") or payload.get("action") or status
        sys.stdout.write(f"[{status}] {msg}\n")


def _has_traversal(raw: str) -> bool:
    if not raw or "\x00" in raw:
        return True
    parts = raw.replace("\\", "/").split("/")
    return any(p == ".." for p in parts)


def _normalize_os_root_alias(path: Path) -> Path:
    if sys.platform != "darwin" or not path.is_absolute():
        return path
    s = str(path)
    for alias in _OS_ROOT_ALIASES:
        if s == alias or s.startswith(alias + "/"):
            priv = Path("/private" + alias)
            if priv.exists() and Path(alias).is_symlink():
                return Path("/private" + s)
    return path


def _validate_path_no_symlinks(raw: str, *, must_exist: bool, expect_file: bool) -> Path:
    if _has_traversal(raw):
        raise OpsError("path_traversal_or_invalid")
    p = Path(raw)
    if not p.is_absolute():
        p = Path(os.getcwd()) / p
    p = _normalize_os_root_alias(p)

    # Walk each component via os.lstat so symlinks anywhere along the path fail closed.
    cur = Path(p.anchor) if p.is_absolute() else Path(".")
    for part in p.parts[1:] if p.is_absolute() else p.parts:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            if must_exist:
                raise OpsError("path_not_found")
            break
        except OSError as exc:
            raise OpsError(f"path_stat_failed:{type(exc).__name__}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise OpsError("symlink_rejected")

    if must_exist:
        try:
            st_final = os.lstat(p)
        except OSError as exc:
            raise OpsError(f"path_stat_failed:{type(exc).__name__}") from exc
        if stat.S_ISLNK(st_final.st_mode):
            raise OpsError("symlink_rejected")
        if expect_file and not stat.S_ISREG(st_final.st_mode):
            raise OpsError("not_a_regular_file")
    return p


def _require_non_negative_finite(val: float, name: str) -> float:
    if not math.isfinite(val) or val < 0.0:
        raise OpsError(f"invalid_{name}")
    return float(val)


def _default_runner(cmd: list[str]) -> tuple[int, str]:
    exe = shutil.which(cmd[0])
    if exe is None:
        return 127, ""
    try:
        proc = subprocess.run(
            [exe, *cmd[1:]],
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return proc.returncode, proc.stdout
    except (OSError, subprocess.SubprocessError):
        return 1, ""


def _parse_macos_ports(text: str) -> dict[str, str]:
    ports: dict[str, str] = {}
    current_port = ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Hardware Port:"):
            current_port = s.split(":", 1)[1].strip()
        elif s.startswith("Device:") and current_port:
            dev = s.split(":", 1)[1].strip()
            ports[dev] = current_port
    return ports


def _probe_macos(runner: CommandRunner) -> tuple[str | None, bool, list[str], str]:
    rc, route_out = runner(["route", "-n", "get", "default"])
    iface: str | None = None
    if rc == 0:
        for line in route_out.splitlines():
            s = line.strip()
            if s.startswith("interface:"):
                iface = s.split(":", 1)[1].strip() or None
                break
    if not iface:
        return None, False, [], "no_default_route"

    signals: list[str] = []
    if iface.lower().startswith(_HOTSPOT_IFACE_PREFIXES):
        signals.append("cellular_or_tether_interface")

    rc_hw, hw_out = runner(["networksetup", "-listallhardwareports"])
    if rc_hw == 0:
        port_name = _parse_macos_ports(hw_out).get(iface, "")
        if port_name and _HOTSPOT_PORT_RE.search(port_name):
            signals.append("hotspot_hardware_port")

    rc_sum, sum_out = runner(["ipconfig", "getsummary", iface])
    if rc_sum == 0 and sum_out:
        if re.search(r"\bIsExpensive\s*:\s*TRUE\b", sum_out, re.IGNORECASE):
            signals.append("nwpath_expensive")
        if re.search(r"\bInterfaceType\s*:\s*Cellular\b", sum_out, re.IGNORECASE):
            signals.append("cellular_interface_type")
        ssid_match = re.search(r"^\s*SSID\s*:\s*(.+)$", sum_out, re.MULTILINE)
        if ssid_match and _HOTSPOT_NAME_RE.search(ssid_match.group(1)):
            signals.append("hotspot_ssid_pattern")

    rc_nwi, nwi_out = runner(["scutil", "--nwi"])
    if rc_nwi == 0 and nwi_out:
        for line in nwi_out.splitlines():
            if iface in line:
                low = line.lower()
                if "expensive" in low and "nwpath_expensive" not in signals:
                    signals.append("scutil_expensive")
                if "cellular" in low and "cellular_interface_type" not in signals:
                    signals.append("scutil_cellular")

    is_metered = bool(signals)
    reason = ",".join(signals) if signals else "unmetered_interface"
    return iface, is_metered, signals, reason


def _parse_linux_default_iface(route_path: Path) -> str | None:
    try:
        text = route_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "00000000":
            return parts[0]
    return None


def _probe_linux(
    runner: CommandRunner,
    proc_route_path: Path | None = None,
) -> tuple[str | None, bool, list[str], str]:
    route_path = proc_route_path or Path("/proc/net/route")
    iface = _parse_linux_default_iface(route_path)
    if not iface:
        return None, False, [], "no_default_route"

    signals: list[str] = []
    if iface.lower().startswith(_HOTSPOT_IFACE_PREFIXES):
        signals.append("cellular_or_tether_interface")

    rc_m, m_out = runner(["nmcli", "-g", "GENERAL.METERED", "dev", "show", iface])
    if rc_m == 0:
        val = m_out.strip().lower()
        if val.startswith("yes"):
            signals.append("nmcli_metered")

    rc_d, d_out = runner(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "dev", "status"])
    if rc_d == 0:
        for line in d_out.splitlines():
            cols = line.split(":", 3)
            if len(cols) >= 4 and cols[0] == iface:
                if cols[1].lower() in ("gsm", "cdma", "bluetooth"):
                    signals.append("nmcli_mobile_type")
                if _HOTSPOT_NAME_RE.search(cols[3]):
                    signals.append("nmcli_hotspot_connection")
                break

    is_metered = bool(signals)
    reason = ",".join(signals) if signals else "unmetered_interface"
    return iface, is_metered, signals, reason


def check_network(
    transfer_mb: float,
    threshold_mb: float = DEFAULT_THRESHOLD_MB,
    *,
    platform_name: str | None = None,
    runner: CommandRunner | None = None,
    proc_route_path: Path | None = None,
) -> dict[str, Any]:
    transfer = _require_non_negative_finite(transfer_mb, "transfer_mb")
    threshold = _require_non_negative_finite(threshold_mb, "threshold_mb")
    plat = (platform_name or sys.platform).lower()
    run = runner or _default_runner

    if plat == "darwin":
        iface, is_metered, signals, reason = _probe_macos(run)
    elif plat.startswith("linux"):
        iface, is_metered, signals, reason = _probe_linux(run, proc_route_path=proc_route_path)
    else:
        iface, is_metered, signals, reason = None, False, [], f"unsupported_platform:{plat}"

    requires_approval = bool(is_metered and transfer > threshold)
    ok = not requires_approval
    return {
        "ok": ok,
        "status": "pass" if ok else "fail",
        "is_metered_or_hotspot": is_metered,
        "requires_user_approval": requires_approval,
        "transfer_mb": transfer,
        "threshold_mb": threshold,
        "interface": iface,
        "signals": signals,
        "reason": reason,
    }


def run_check_network(
    transfer_mb: float,
    threshold_mb: float = DEFAULT_THRESHOLD_MB,
    *,
    platform_name: str | None = None,
    runner: CommandRunner | None = None,
    proc_route_path: Path | None = None,
) -> tuple[dict[str, Any], int]:
    result = check_network(
        transfer_mb=transfer_mb,
        threshold_mb=threshold_mb,
        platform_name=platform_name,
        runner=runner,
        proc_route_path=proc_route_path,
    )
    return result, (EXIT_OK if result["ok"] else EXIT_VIOLATION)


def _load_notebook(raw_path: str, max_bytes: int) -> tuple[Path, dict[str, Any]]:
    path = _validate_path_no_symlinks(raw_path, must_exist=True, expect_file=True)
    size = os.lstat(path).st_size
    if size > max_bytes:
        raise OpsError("notebook_too_large")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OpsError(f"invalid_notebook_json:{type(exc).__name__}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("cells"), list):
        raise OpsError("invalid_notebook_schema")
    return path, data


def _cell_source_text(cell: dict[str, Any]) -> str:
    src = cell.get("source", "")
    if isinstance(src, list):
        return "".join(str(x) for x in src)
    return str(src)


def _strip_ipython_magics(source: str) -> tuple[str, bool]:
    """Return AST-parseable Python source preserving line numbers, plus cell-magic flag."""
    lines = source.splitlines()
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("%%"):
            return "", True
        break

    out: list[str] = []
    in_cont = False
    cont_indent = ""
    for line in lines:
        stripped = line.lstrip()
        indent = line[: len(line) - len(stripped)]
        if in_cont:
            in_cont = line.rstrip().endswith("\\")
            out.append(f"{cont_indent}pass" if cont_indent else "")
            continue
        if stripped.startswith(("!", "%")):
            in_cont = line.rstrip().endswith("\\")
            cont_indent = indent
            out.append(f"{indent}pass" if indent else "")
            continue
        out.append(line)
    return "\n".join(out), False


def _scan_text_leaks(text: str) -> list[tuple[int, str, int]]:
    """Return list of (line_no, category, count) without echoing matched values."""
    findings: list[tuple[int, str, int]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for category, pattern in _LEAK_DETECTORS:
            hits = len(pattern.findall(line))
            if hits:
                findings.append((lineno, category, hits))
        email_hits = 0
        for match in _EMAIL_RE.finditer(line):
            domain = match.group(2).lower()
            if domain not in _EXAMPLE_DOMAINS:
                email_hits += 1
        if email_hits:
            findings.append((lineno, "email", email_hits))
    return findings


def _dotted_name(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def _ast_has_unassign_guard(tree: ast.AST) -> bool:
    runtime_aliases: set[str] = set()
    unassign_aliases: set[str] = set()
    colab_aliases: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "google.colab.runtime":
                    runtime_aliases.add(alias.asname or "google.colab.runtime")
                elif alias.name == "google.colab":
                    colab_aliases.add(alias.asname or "google.colab")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                if mod == "google.colab" and alias.name == "runtime":
                    runtime_aliases.add(alias.asname or "runtime")
                elif mod == "google.colab.runtime" and alias.name == "unassign":
                    unassign_aliases.add(alias.asname or "unassign")

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        dotted = _dotted_name(node.func)
        if not dotted:
            continue
        if dotted in unassign_aliases:
            return True
        if dotted.endswith(".unassign"):
            prefix = dotted[: -len(".unassign")]
            if prefix in runtime_aliases:
                return True
            if prefix.endswith(".runtime") and prefix[: -len(".runtime")] in colab_aliases:
                return True
    return False


def _find_unassign_cell(cells: list[Any]) -> int | None:
    for idx, cell in enumerate(cells):
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        sanitized, is_cell_magic = _strip_ipython_magics(_cell_source_text(cell))
        if is_cell_magic or not sanitized.strip():
            continue
        try:
            tree = ast.parse(sanitized)
        except SyntaxError:
            continue
        if _ast_has_unassign_guard(tree):
            return idx
    return None


def validate_notebook(
    raw_path: str,
    *,
    max_bytes: int = DEFAULT_MAX_NB_BYTES,
    require_unassign: bool = False,
) -> tuple[dict[str, Any], int]:
    if max_bytes <= 0:
        raise OpsError("invalid_max_bytes")
    path, nb = _load_notebook(raw_path, max_bytes)
    cells = nb["cells"]

    code_cells = 0
    skipped_cell_magics = 0
    syntax_errors: list[dict[str, Any]] = []
    leak_findings: list[dict[str, Any]] = []
    leak_counts: dict[str, int] = {}

    for idx, cell in enumerate(cells):
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        code_cells += 1
        src = _cell_source_text(cell)

        for lineno, category, count in _scan_text_leaks(src):
            leak_findings.append(
                {
                    "cell_index": idx,
                    "line": lineno,
                    "category": category,
                    "count": count,
                }
            )
            leak_counts[category] = leak_counts.get(category, 0) + count

        sanitized, is_cell_magic = _strip_ipython_magics(src)
        if is_cell_magic:
            skipped_cell_magics += 1
            continue
        if not sanitized.strip():
            continue
        try:
            ast.parse(sanitized, filename=f"cell_{idx}.py")
        except SyntaxError as exc:
            syntax_errors.append(
                {
                    "cell_index": idx,
                    "line": exc.lineno or 1,
                    "message": exc.msg or "syntax error",
                }
            )

    unassign_idx = _find_unassign_cell(cells)
    has_unassign = unassign_idx is not None
    ok = (
        not syntax_errors
        and not leak_findings
        and (has_unassign if require_unassign else True)
    )
    payload = {
        "ok": ok,
        "status": "pass" if ok else "fail",
        "notebook": str(path),
        "code_cells": code_cells,
        "skipped_cell_magics": skipped_cell_magics,
        "syntax_errors": syntax_errors,
        "leak_findings": leak_findings,
        "leak_counts": leak_counts,
        "has_unassign_guard": has_unassign,
        "unassign_cell_index": unassign_idx,
    }
    return payload, (EXIT_OK if ok else EXIT_VIOLATION)


def _atomic_write_text(path: Path, text: str, mode: int) -> None:
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".part")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def inject_unassign(
    raw_path: str,
    *,
    env_var: str = "AUTO_UNASSIGN",
    check_only: bool = False,
    max_bytes: int = DEFAULT_MAX_NB_BYTES,
) -> tuple[dict[str, Any], int]:
    if not _SAFE_ENV_RE.fullmatch(env_var):
        raise OpsError("invalid_env_var")
    path, nb = _load_notebook(raw_path, max_bytes)
    existing_idx = _find_unassign_cell(nb["cells"])
    if existing_idx is not None:
        return (
            {
                "ok": True,
                "status": "pass",
                "action": "already_present",
                "modified": False,
                "notebook": str(path),
                "cell_index": existing_idx,
                "env_var": env_var,
            },
            EXIT_OK,
        )

    if check_only:
        return (
            {
                "ok": False,
                "status": "fail",
                "action": "would_inject",
                "modified": False,
                "notebook": str(path),
                "cell_index": None,
                "env_var": env_var,
            },
            EXIT_VIOLATION,
        )

    guard_lines = [
        "# FinOps safety guard: release Colab GPU runtime after artifacts are saved.\n",
        "import os\n",
        "\n",
        f'if os.environ.get("{env_var}", "1") == "1":\n',
        "    try:\n",
        "        from google.colab import runtime\n",
        "\n",
        "        runtime.unassign()\n",
        "    except ImportError:\n",
        "        pass\n",
    ]
    new_cell: dict[str, Any] = {
        "cell_type": "code",
        "execution_count": None,
        "id": "finops-auto-unassign",
        "metadata": {},
        "outputs": [],
        "source": guard_lines,
    }
    nb["cells"].append(new_cell)
    new_idx = len(nb["cells"]) - 1
    orig_mode = stat.S_IMODE(os.lstat(path).st_mode)
    serialized = json.dumps(nb, ensure_ascii=False, indent=1) + "\n"
    _atomic_write_text(path, serialized, orig_mode)

    return (
        {
            "ok": True,
            "status": "pass",
            "action": "injected",
            "modified": True,
            "notebook": str(path),
            "cell_index": new_idx,
            "env_var": env_var,
        },
        EXIT_OK,
    )


def _sha256_streaming(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


def _normalize_member_name(name: str) -> tuple[str, str | None]:
    if not name or "\x00" in name:
        return "", "invalid_name"
    if name.startswith(("/", "\\")) or _WIN_ABS_RE.match(name):
        return "", "absolute"
    unix = name.replace("\\", "/")
    parts = [p for p in unix.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        return "", "traversal"
    return "/".join(parts), None


def _looks_like_tar(path: Path) -> bool:
    low = path.name.lower()
    if any(low.endswith(sfx) for sfx in _TAR_SUFFIXES):
        return True
    try:
        return tarfile.is_tarfile(path)
    except OSError:
        return False


def verify_artifact(
    raw_path: str,
    *,
    expected_sha256: str | None = None,
    expected_members: list[str] | None = None,
    min_bytes: int = 1,
    max_members: int = DEFAULT_MAX_TAR_MEMBERS,
    max_total_bytes: int = DEFAULT_MAX_TAR_BYTES,
    skip_tar: bool = False,
) -> tuple[dict[str, Any], int]:
    if min_bytes < 0 or max_members < 0 or max_total_bytes < 0:
        raise OpsError("invalid_limit")
    if expected_sha256 is not None and not _HEX64_RE.fullmatch(expected_sha256):
        raise OpsError("invalid_sha256_hex")

    norm_expected: list[str] = []
    for raw_mem in expected_members or []:
        norm_m, err = _normalize_member_name(raw_mem)
        if err or not norm_m:
            raise OpsError("invalid_expected_member")
        norm_expected.append(norm_m)

    path = _validate_path_no_symlinks(raw_path, must_exist=True, expect_file=True)
    sha256_hex, size_bytes = _sha256_streaming(path)

    violations: list[dict[str, Any]] = []
    sha256_match: bool | None = None
    if expected_sha256 is not None:
        sha256_match = hmac.compare_digest(sha256_hex.lower(), expected_sha256.lower())
        if not sha256_match:
            violations.append({"kind": "sha256_mismatch", "detail": "digest mismatch"})

    if size_bytes < min_bytes:
        violations.append({"kind": "below_min_bytes", "detail": f"{size_bytes} < {min_bytes}"})

    tar_checked = False
    member_count = 0
    total_uncompressed = 0
    present_members: set[str] = set()

    if not skip_tar and _looks_like_tar(path):
        tar_checked = True
        try:
            with tarfile.open(path, mode="r:*") as tf:
                for member in tf:
                    member_count += 1
                    if member_count > max_members:
                        violations.append(
                            {"kind": "max_members_exceeded", "detail": f">{max_members}"}
                        )
                        break
                    if member.issym():
                        violations.append({"kind": "symlink", "detail": f"member #{member_count}"})
                        continue
                    if member.islnk():
                        violations.append({"kind": "hardlink", "detail": f"member #{member_count}"})
                        continue
                    if member.isdev() or member.isfifo() or member.ischr() or member.isblk():
                        violations.append({"kind": "special", "detail": f"member #{member_count}"})
                        continue

                    norm_name, err = _normalize_member_name(member.name)
                    if err:
                        violations.append({"kind": err, "detail": f"member #{member_count}"})
                        continue
                    if member.size < 0:
                        violations.append(
                            {"kind": "negative_size", "detail": f"member #{member_count}"}
                        )
                        continue
                    total_uncompressed += member.size
                    if total_uncompressed > max_total_bytes:
                        violations.append(
                            {"kind": "max_total_bytes_exceeded", "detail": f">{max_total_bytes}"}
                        )
                        break
                    if norm_name:
                        present_members.add(norm_name)
        except (tarfile.TarError, OSError, EOFError):
            violations.append({"kind": "corrupt_archive", "detail": "failed to read tar stream"})

    missing_members = [m for m in norm_expected if m not in present_members]
    if missing_members:
        violations.append(
            {"kind": "missing_members", "detail": f"{len(missing_members)} expected member(s)"}
        )

    ok = not violations
    return (
        {
            "ok": ok,
            "status": "pass" if ok else "fail",
            "path": str(path),
            "size_bytes": size_bytes,
            "sha256": sha256_hex,
            "sha256_match": sha256_match,
            "tar_checked": tar_checked,
            "member_count": member_count,
            "total_uncompressed_bytes": total_uncompressed,
            "violations": violations,
            "missing_members": missing_members,
        },
        EXIT_OK if ok else EXIT_VIOLATION,
    )


def _append_jsonl_nofollow(path: Path, line: str) -> None:
    if path.exists() and path.is_dir():
        raise OpsError("ledger_is_directory")
    if not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags | nofollow, 0o600)
    try:
        data = (line + "\n").encode("utf-8")
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OpsError("ledger_write_failed")
            written += n
        os.fsync(fd)
    finally:
        os.close(fd)


def log_finops(
    *,
    ledger_raw: str,
    run_id: str,
    provider: str,
    gpu: str,
    duration_sec: float,
    ccu_before: float,
    ccu_after: float,
    active_sessions_after: int,
    artifact_sha256: str,
    status: str,
    note: str = "",
) -> tuple[dict[str, Any], int]:
    if not _SAFE_ID_RE.fullmatch(run_id):
        raise OpsError("invalid_run_id")
    if not _SAFE_ID_RE.fullmatch(provider):
        raise OpsError("invalid_provider")
    gpu_clean = gpu.strip()
    if not gpu_clean or len(gpu_clean) > 64 or _CONTROL_CHAR_RE.search(gpu_clean):
        raise OpsError("invalid_gpu")
    dur = _require_non_negative_finite(duration_sec, "duration_sec")
    cb = _require_non_negative_finite(ccu_before, "ccu_before")
    ca = _require_non_negative_finite(ccu_after, "ccu_after")
    if active_sessions_after < 0:
        raise OpsError("invalid_active_sessions_after")
    sha_clean = artifact_sha256.strip().lower()
    if sha_clean and not _HEX64_RE.fullmatch(sha_clean):
        raise OpsError("invalid_artifact_sha256")
    if len(note) > 256 or _CONTROL_CHAR_RE.search(note):
        raise OpsError("invalid_note")

    ledger_path = _validate_path_no_symlinks(ledger_raw, must_exist=False, expect_file=True)

    # Scan note for PII/secrets before persisting or echoing.
    if note and _scan_text_leaks(note):
        return (
            {
                "ok": False,
                "status": "fail",
                "error": "note_contains_sensitive_pattern",
                "appended": False,
            },
            EXIT_VIOLATION,
        )

    # Fail-closed FinOps gate: completed runs require explicit 0 active sessions.
    if status == "completed" and active_sessions_after != 0:
        return (
            {
                "ok": False,
                "status": "fail",
                "error": "active_sessions_after_nonzero",
                "active_sessions_after": active_sessions_after,
                "appended": False,
            },
            EXIT_VIOLATION,
        )

    entry = {
        "logged_at": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        "run_id": run_id,
        "provider": provider,
        "gpu": gpu_clean,
        "duration_sec": round(dur, 3),
        "ccu_before": round(cb, 6),
        "ccu_after": round(ca, 6),
        "ccu_consumed": round(cb - ca, 6),
        "active_sessions_after": active_sessions_after,
        "artifact_sha256": sha_clean,
        "status": status,
        "note": note,
    }
    try:
        _append_jsonl_nofollow(ledger_path, json.dumps(entry, ensure_ascii=False))
    except OSError as exc:
        raise OpsError(f"ledger_open_or_write_failed:{type(exc).__name__}") from exc

    return (
        {
            "ok": True,
            "status": "pass",
            "appended": True,
            "ledger": str(ledger_path),
            "entry": entry,
        },
        EXIT_OK,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="colab_gpu_ops",
        description="Stdlib --json CLI for Colab GPU FinOps gates, notebook hygiene, and artifact checks.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_net = sub.add_parser("check-network", help="Zero-traffic metered/hotspot network gate.")
    p_net.add_argument("--transfer-mb", type=float, default=0.0)
    p_net.add_argument("--threshold-mb", type=float, default=DEFAULT_THRESHOLD_MB)
    p_net.add_argument("--json", action="store_true")

    p_val = sub.add_parser("validate-nb", help="AST, leak, and auto-unassign check for .ipynb.")
    p_val.add_argument("--notebook", required=True)
    p_val.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_NB_BYTES)
    p_val.add_argument("--require-unassign", action="store_true")
    p_val.add_argument("--json", action="store_true")

    p_inj = sub.add_parser("inject-unassign", help="Idempotently inject Colab auto-unassign cell.")
    p_inj.add_argument("--notebook", required=True)
    p_inj.add_argument("--env-var", default="AUTO_UNASSIGN")
    p_inj.add_argument("--check-only", action="store_true")
    p_inj.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_NB_BYTES)
    p_inj.add_argument("--json", action="store_true")

    p_ver = sub.add_parser("verify-artifact", help="Streaming SHA-256 and safe tar member audit.")
    p_ver.add_argument("--path", required=True)
    p_ver.add_argument("--sha256", default=None)
    p_ver.add_argument("--expected-member", action="append", default=[])
    p_ver.add_argument("--min-bytes", type=int, default=1)
    p_ver.add_argument("--max-members", type=int, default=DEFAULT_MAX_TAR_MEMBERS)
    p_ver.add_argument("--max-total-bytes", type=int, default=DEFAULT_MAX_TAR_BYTES)
    p_ver.add_argument("--skip-tar", action="store_true")
    p_ver.add_argument("--json", action="store_true")

    p_log = sub.add_parser("log-finops", help="Append-only JSONL FinOps session ledger.")
    p_log.add_argument("--ledger", required=True)
    p_log.add_argument("--run-id", required=True)
    p_log.add_argument("--provider", default="colab")
    p_log.add_argument("--gpu", required=True)
    p_log.add_argument("--duration-sec", type=float, required=True)
    p_log.add_argument("--ccu-before", type=float, required=True)
    p_log.add_argument("--ccu-after", type=float, required=True)
    p_log.add_argument("--active-sessions-after", type=int, required=True)
    p_log.add_argument("--artifact-sha256", default="")
    p_log.add_argument(
        "--status",
        choices=("completed", "failed", "aborted", "running"),
        default="completed",
    )
    p_log.add_argument("--note", default="")
    p_log.add_argument("--json", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    as_json = bool(getattr(args, "json", False))

    try:
        if args.command == "check-network":
            payload, code = run_check_network(
                transfer_mb=args.transfer_mb,
                threshold_mb=args.threshold_mb,
            )
        elif args.command == "validate-nb":
            payload, code = validate_notebook(
                args.notebook,
                max_bytes=args.max_bytes,
                require_unassign=args.require_unassign,
            )
        elif args.command == "inject-unassign":
            payload, code = inject_unassign(
                args.notebook,
                env_var=args.env_var,
                check_only=args.check_only,
                max_bytes=args.max_bytes,
            )
        elif args.command == "verify-artifact":
            payload, code = verify_artifact(
                args.path,
                expected_sha256=args.sha256,
                expected_members=args.expected_member,
                min_bytes=args.min_bytes,
                max_members=args.max_members,
                max_total_bytes=args.max_total_bytes,
                skip_tar=args.skip_tar,
            )
        elif args.command == "log-finops":
            payload, code = log_finops(
                ledger_raw=args.ledger,
                run_id=args.run_id,
                provider=args.provider,
                gpu=args.gpu,
                duration_sec=args.duration_sec,
                ccu_before=args.ccu_before,
                ccu_after=args.ccu_after,
                active_sessions_after=args.active_sessions_after,
                artifact_sha256=args.artifact_sha256,
                status=args.status,
                note=args.note,
            )
        else:
            raise OpsError("unknown_command")
    except OpsError as exc:
        _emit({"ok": False, "status": "error", "error": str(exc)}, as_json)
        return EXIT_ERROR

    _emit(payload, as_json)
    return code


if __name__ == "__main__":
    sys.exit(main())
