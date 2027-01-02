#!/usr/bin/env python3
"""Zero-dependency stdlib --json CLI for reversible local runtime/config mutations.

Subcommands:
  backup-config     Create a timestamped atomic config backup with SHA-256 verification.
  rollback-config   Atomically restore a backup file and verify SHA-256 match.
  patch-proxy-rule  Idempotently update/prepend a DOMAIN rule (and optional fake-ip-filter)
                    in a JS or YAML proxy config with backup, syntax check, and auto-rollback.
  atomic-install    Stage, chmod +x, and atomically replace a target binary with SHA-256 receipt.
  app-status        Check running PIDs via pgrep (redacting cmdlines) and optionally launch
                    an explicit .app bundle and re-verify running state.

Exit codes:
  0  Success / healthy
  1  Fail-closed invalid input, path/symlink/traversal error, or runtime error
  2  Health check failed or validation failed with automatic rollback triggered
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

MAX_CONFIG_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_BINARY_BYTES = 256 * 1024 * 1024  # 256 MiB
IO_CHUNK_SIZE = 65536
SUBPROCESS_TIMEOUT_SEC = 5
OPEN_TIMEOUT_SEC = 10

_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_POLICY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
_APP_NAME_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,128}$")

# Redaction patterns for error messages (never print raw secrets, URLs, or home names).
_REDACT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^\s'\"<>]+"), r"\1<REDACTED_URL>"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+"), r"\1 <REDACTED>"),
    (
        re.compile(
            r"""(?i)\b(password|passwd|secret|token|api[_-]?key|authorization|cookie)\b(\s*[:=]\s*)(?:'[^']*'|"[^"]*"|[^\s,;]+)""",
        ),
        r"\1\2<REDACTED>",
    ),
    (re.compile(r"(?:/Users/|/home/)[^/\s'\":]+"), "<HOME>"),
]

_DARWIN_SYSTEM_ALIASES = (
    ("/var", "/private/var"),
    ("/tmp", "/private/tmp"),
    ("/etc", "/private/etc"),
)


class SwitchboardError(Exception):
    """Fail-closed error mapped to exit code 1."""


def _redact_text(text: str) -> str:
    cleaned = text
    for pattern, repl in _REDACT_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return cleaned


def _utc_tag() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _normalize_system_alias(abs_path: str) -> str:
    if sys.platform != "darwin":
        return abs_path
    for alias, real in _DARWIN_SYSTEM_ALIASES:
        if abs_path == alias:
            return real
        prefix = alias + "/"
        if abs_path.startswith(prefix):
            return real + abs_path[len(alias):]
    return abs_path


def _check_no_symlink_components(abs_path: str, *, allow_missing_target: bool) -> None:
    parts = [p for p in Path(abs_path).parts if p != os.sep]
    current = Path(os.sep)
    for idx, part in enumerate(parts):
        current = current / part
        is_last = idx == len(parts) - 1
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            if is_last and allow_missing_target:
                return
            raise SwitchboardError(f"path does not exist: {_redact_text(str(current))}") from None
        except OSError as exc:
            raise SwitchboardError(f"cannot stat path: {_redact_text(str(exc))}") from None
        if stat.S_ISLNK(st.st_mode):
            role = "target" if is_last else "parent directory"
            raise SwitchboardError(f"symlink rejected in {role}")


def _validate_path(
    raw_path: str,
    *,
    must_exist: bool = False,
    allow_dir: bool = False,
    require_regular: bool = True,
) -> Path:
    if not raw_path or "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise SwitchboardError("invalid empty or control-character path")
    raw_parts = Path(raw_path).parts
    if ".." in raw_parts:
        raise SwitchboardError("path traversal ('..') is rejected")
    abs_str = os.path.abspath(raw_path)
    if ".." in Path(abs_str).parts:
        raise SwitchboardError("path traversal ('..') is rejected")
    norm_str = _normalize_system_alias(abs_str)
    _check_no_symlink_components(norm_str, allow_missing_target=not must_exist)
    target = Path(norm_str)
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        if must_exist:
            raise SwitchboardError("target path does not exist") from None
        parent = target.parent
        try:
            pst = os.lstat(parent)
        except OSError:
            raise SwitchboardError("parent directory does not exist") from None
        if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
            raise SwitchboardError("parent path must be a non-symlink directory")
        return target
    except OSError as exc:
        raise SwitchboardError(f"cannot inspect path: {_redact_text(str(exc))}") from None

    if stat.S_ISLNK(st.st_mode):
        raise SwitchboardError("symlink rejected in target")
    if allow_dir and stat.S_ISDIR(st.st_mode):
        return target
    if require_regular and not stat.S_ISREG(st.st_mode):
        raise SwitchboardError("target path must be a regular file")
    if not allow_dir and stat.S_ISDIR(st.st_mode):
        raise SwitchboardError("target path must be a file, not a directory")
    return target


def _open_regular_read(path: Path, max_bytes: int) -> tuple[int, int, int]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise SwitchboardError(f"cannot open file safely: {_redact_text(str(exc))}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SwitchboardError("path is not a regular file")
        if st.st_size > max_bytes:
            raise SwitchboardError(f"file exceeds size cap ({max_bytes} bytes)")
        return fd, int(st.st_size), stat.S_IMODE(st.st_mode)
    except Exception:
        os.close(fd)
        raise


def _sha256_file(path: Path, max_bytes: int = MAX_CONFIG_BYTES) -> tuple[str, int, int]:
    fd, size_bytes, mode = _open_regular_read(path, max_bytes)
    hasher = hashlib.sha256()
    total = 0
    try:
        with os.fdopen(fd, "rb") as handle:
            while True:
                chunk = handle.read(IO_CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise SwitchboardError(f"file exceeds size cap ({max_bytes} bytes)")
                hasher.update(chunk)
    except SwitchboardError:
        raise
    except OSError as exc:
        raise SwitchboardError(f"read failed: {_redact_text(str(exc))}") from None
    return hasher.hexdigest(), total, mode


def _read_bytes_safe(path: Path, max_bytes: int = MAX_CONFIG_BYTES) -> tuple[bytes, str, int]:
    fd, _, mode = _open_regular_read(path, max_bytes)
    chunks: list[bytes] = []
    hasher = hashlib.sha256()
    total = 0
    try:
        with os.fdopen(fd, "rb") as handle:
            while True:
                chunk = handle.read(IO_CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise SwitchboardError(f"file exceeds size cap ({max_bytes} bytes)")
                hasher.update(chunk)
                chunks.append(chunk)
    except SwitchboardError:
        raise
    except OSError as exc:
        raise SwitchboardError(f"read failed: {_redact_text(str(exc))}") from None
    return b"".join(chunks), hasher.hexdigest(), mode


def _fsync_parent_dir(path: Path) -> None:
    try:
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        # Best effort; some filesystems do not support directory fsync.
        pass


def _write_new_exclusive(path: Path, data: bytes, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags, mode & 0o777)
    except FileExistsError:
        raise SwitchboardError("destination staging/backup file already exists") from None
    except OSError as exc:
        raise SwitchboardError(f"cannot create file safely: {_redact_text(str(exc))}") from None
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(path, mode & 0o777)
    except Exception:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


def _atomic_write_bytes(dst: Path, data: bytes, mode: int) -> str:
    tmp_path = dst.parent / f".{dst.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    _write_new_exclusive(tmp_path, data, mode)
    try:
        os.replace(tmp_path, dst)
        _fsync_parent_dir(dst)
    except Exception as exc:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise SwitchboardError(f"atomic replace failed: {_redact_text(str(exc))}") from None
    return hashlib.sha256(data).hexdigest()


def _sanitize_tag(tag: str | None) -> str:
    if tag is None:
        return _utc_tag()
    if not _TAG_RE.match(tag) or ".." in tag:
        raise SwitchboardError("invalid backup tag (use alphanumeric, ., _, -; no '..' or leading '.')")
    return tag


def _validate_domain(domain: str) -> str:
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned or len(cleaned) > 253 or not _DOMAIN_RE.match(cleaned):
        raise SwitchboardError("invalid domain name")
    return cleaned


def _validate_policy(policy: str) -> str:
    cleaned = policy.strip()
    if not cleaned or not _POLICY_RE.match(cleaned):
        raise SwitchboardError("invalid policy name")
    return cleaned


def _validate_app_name(name: str) -> str:
    cleaned = name.strip()
    if not cleaned or ".." in cleaned or not _APP_NAME_RE.match(cleaned):
        raise SwitchboardError("invalid app/process name")
    return cleaned


def _validate_app_bundle(raw_path: str) -> Path:
    bundle = _validate_path(raw_path, must_exist=True, allow_dir=True, require_regular=False)
    if not bundle.is_dir():
        raise SwitchboardError("launch-path must be an existing .app directory")
    if not bundle.name.lower().endswith(".app"):
        raise SwitchboardError("launch-path must end with .app")
    return bundle


# --- Subcommand: backup-config ---


def cmd_backup_config(file_path: str, tag: str | None) -> tuple[int, dict[str, Any]]:
    src = _validate_path(file_path, must_exist=True, require_regular=True)
    safe_tag = _sanitize_tag(tag)
    backup_path = _validate_path(f"{src}.bak.{safe_tag}", must_exist=False, require_regular=True)

    data, sha_before, mode = _read_bytes_safe(src, MAX_CONFIG_BYTES)
    _write_new_exclusive(backup_path, data, mode)
    _fsync_parent_dir(backup_path)
    sha_after, size_after, _ = _sha256_file(backup_path, MAX_CONFIG_BYTES)
    if sha_after != sha_before:
        raise SwitchboardError("backup SHA-256 verification mismatch")

    return 0, {
        "status": "ok",
        "command": "backup-config",
        "file": str(src),
        "backup": str(backup_path),
        "tag": safe_tag,
        "sha256_before": sha_before,
        "sha256_after": sha_after,
        "sha256_match": True,
        "size_bytes": size_after,
        "mode": oct(mode),
    }


# --- Subcommand: rollback-config ---


def cmd_rollback_config(file_path: str, backup_path_raw: str) -> tuple[int, dict[str, Any]]:
    dst = _validate_path(file_path, must_exist=False, require_regular=True)
    bak = _validate_path(backup_path_raw, must_exist=True, require_regular=True)

    prev_sha: str | None = None
    target_mode: int | None = None
    if dst.exists():
        prev_sha, _, target_mode = _sha256_file(dst, MAX_CONFIG_BYTES)

    bak_bytes, bak_sha, bak_mode = _read_bytes_safe(bak, MAX_CONFIG_BYTES)
    restore_mode = target_mode if target_mode is not None else bak_mode
    _atomic_write_bytes(dst, bak_bytes, restore_mode)
    restored_sha, restored_size, _ = _sha256_file(dst, MAX_CONFIG_BYTES)
    if restored_sha != bak_sha:
        raise SwitchboardError("rollback SHA-256 verification mismatch")

    return 0, {
        "status": "ok",
        "command": "rollback-config",
        "file": str(dst),
        "backup": str(bak),
        "previous_sha256": prev_sha,
        "backup_sha256": bak_sha,
        "restored_sha256": restored_sha,
        "sha256_match": True,
        "size_bytes": restored_size,
        "mode": oct(restore_mode),
    }


# --- Syntax validation helpers (YAML & JS) ---


def _check_balanced_yaml(text: str) -> tuple[bool, str | None]:
    lines = text.splitlines()
    for line_no, raw_line in enumerate(lines, start=1):
        stripped_lead = raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]
        if "\t" in stripped_lead:
            return False, f"yaml_tab_indent_line_{line_no}"
        # Strip comments outside quotes while verifying balanced quotes and flow brackets.
        in_single = False
        in_double = False
        escaped = False
        brackets: list[str] = []
        i = 0
        while i < len(raw_line):
            ch = raw_line[i]
            if in_double:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_double = False
            elif in_single:
                if ch == "'":
                    if i + 1 < len(raw_line) and raw_line[i + 1] == "'":
                        i += 1
                    else:
                        in_single = False
            else:
                if ch == "#":
                    break
                if ch == '"':
                    in_double = True
                elif ch == "'":
                    in_single = True
                elif ch in "[{":
                    brackets.append(ch)
                elif ch == "]":
                    if not brackets or brackets.pop() != "[":
                        return False, f"yaml_unmatched_bracket_line_{line_no}"
                elif ch == "}":
                    if not brackets or brackets.pop() != "{":
                        return False, f"yaml_unmatched_brace_line_{line_no}"
            i += 1
        if in_single or in_double:
            return False, f"yaml_unclosed_quote_line_{line_no}"
        if brackets:
            return False, f"yaml_unclosed_flow_line_{line_no}"
    return True, None


def _check_balanced_js(text: str) -> tuple[bool, str | None]:
    stack: list[str] = []
    i = 0
    n = len(text)
    line_no = 1
    in_single = False
    in_double = False
    in_template = False
    in_line_comment = False
    in_block_comment = False
    escaped = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "\n":
            line_no += 1
            in_line_comment = False
            escaped = False
            i += 1
            continue
        if in_line_comment:
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_single:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            i += 1
            continue
        if in_template:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == "`":
                in_template = False
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "`":
            in_template = True
        elif ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            expected = {")": "(", "]": "[", "}": "{"}[ch]
            if not stack or stack.pop() != expected:
                return False, f"js_unmatched_delimiter_line_{line_no}"
        i += 1

    if in_block_comment:
        return False, "js_unclosed_block_comment"
    if in_single or in_double or in_template:
        return False, "js_unclosed_string_literal"
    if stack:
        return False, "js_unclosed_delimiter"
    return True, None


def _validate_js_content(text: str, check_path: Path | None = None) -> tuple[bool, str, str | None]:
    ok, reason = _check_balanced_js(text)
    if not ok:
        return False, "balanced", reason
    node_bin = shutil.which("node")
    if not node_bin:
        return True, "balanced", None
    tmp_path: Path | None = None
    try:
        target = check_path
        if target is None:
            fd, raw_tmp = tempfile.mkstemp(prefix="swb_check_", suffix=".js")
            tmp_path = Path(raw_tmp)
            os.chmod(tmp_path, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
            target = tmp_path
        proc = subprocess.run(
            [node_bin, "--check", str(target)],
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_TIMEOUT_SEC,
            shell=False,
            check=False,
        )
        if proc.returncode != 0:
            # Never emit raw node stderr lines (they may echo source lines with secrets).
            return False, "node+balanced", "js_syntax_check_failed"
        return True, "node+balanced", None
    except subprocess.TimeoutExpired:
        return False, "node+balanced", "js_syntax_check_timeout"
    except OSError:
        return True, "balanced", None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


# --- Patching helpers (YAML & JS) ---


def _yaml_quote_token(value: str, quote: str) -> str:
    if quote == "'":
        return "'" + value.replace("'", "''") + "'"
    if quote == '"':
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return value


def _patch_yaml_rules(lines: list[str], domain: str, policy: str) -> tuple[list[str], bool]:
    rule_pat = re.compile(
        rf"^(\s*-\s*)(['\"]?)DOMAIN,{re.escape(domain)},[^'\"\s#]+\2(\s*(?:#.*)?)$",
        re.IGNORECASE,
    )
    desired_rule = f"DOMAIN,{domain},{policy}"
    changed = False

    # Locate rules: section and update existing matching rule in place if found.
    rules_idx: int | None = None
    rules_indent = 0
    for idx, line in enumerate(lines):
        m = re.match(r"^(\s*)rules\s*:\s*(?:\[\s*\])?\s*(?:#.*)?$", line)
        if m:
            rules_idx = idx
            rules_indent = len(m.group(1))
            break

    if rules_idx is not None:
        end_idx = len(lines)
        item_indent = " " * (rules_indent + 2)
        item_quote = ""
        found_idx: int | None = None
        for idx in range(rules_idx + 1, len(lines)):
            line = lines[idx]
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent_len = len(line) - len(line.lstrip(" "))
            if indent_len <= rules_indent and not stripped.startswith("-"):
                end_idx = idx
                break
            if stripped.startswith("-"):
                if item_quote == "":
                    qm = re.match(r"^(\s*)-\s*(['\"])", line)
                    if qm:
                        item_indent = qm.group(1)
                        item_quote = qm.group(2)
                    else:
                        im = re.match(r"^(\s*)-\s*", line)
                        if im:
                            item_indent = im.group(1)
                rm = rule_pat.match(line)
                if rm:
                    found_idx = idx
                    quote = rm.group(2)
                    new_line = f"{rm.group(1)}{_yaml_quote_token(desired_rule, quote)}{rm.group(3)}"
                    if new_line != line:
                        lines[idx] = new_line
                        changed = True
                    break
        if found_idx is None:
            # Handle inline empty `rules: []`.
            header = lines[rules_idx]
            if re.search(r"rules\s*:\s*\[\s*\]", header):
                lines[rules_idx] = re.sub(r"rules\s*:\s*\[\s*\]", "rules:", header)
            entry = f"{item_indent}- {_yaml_quote_token(desired_rule, item_quote)}"
            lines.insert(rules_idx + 1, entry)
            changed = True
        return lines, changed

    # No rules: block present; append one.
    if lines and lines[-1].strip():
        lines.append("")
    lines.append("rules:")
    lines.append(f"  - {desired_rule}")
    return lines, True


def _patch_yaml_fake_ip(lines: list[str], domain: str) -> tuple[list[str], bool]:
    # Check existing fake-ip-filter block or inline flow list.
    for idx, line in enumerate(lines):
        m_inline = re.match(r"^(\s*fake-ip-filter\s*:\s*)\[(.*)\](\s*(?:#.*)?)$", line)
        if m_inline:
            inner = m_inline.group(2).strip()
            existing = [item.strip().strip("'\"") for item in inner.split(",") if item.strip()]
            if any(item.lower() == domain for item in existing):
                return lines, False
            quote = "'" if "'" in inner or not inner else ('"' if '"' in inner else "")
            entry = _yaml_quote_token(domain, quote)
            new_inner = f"{entry}, {inner}" if inner else entry
            lines[idx] = f"{m_inline.group(1)}[{new_inner}]{m_inline.group(3)}"
            return lines, True

        m_block = re.match(r"^(\s*)fake-ip-filter\s*:\s*(?:#.*)?$", line)
        if m_block:
            base_indent = len(m_block.group(1))
            item_indent = " " * (base_indent + 2)
            item_quote = ""
            for j in range(idx + 1, len(lines)):
                nxt = lines[j]
                stripped = nxt.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                indent_len = len(nxt) - len(nxt.lstrip(" "))
                if indent_len <= base_indent and not stripped.startswith("-"):
                    break
                im = re.match(r"^(\s*)-\s*(['\"]?)([^'\"#\n]+?)\2\s*(?:#.*)?$", nxt)
                if im:
                    if item_quote == "" and im.group(2):
                        item_quote = im.group(2)
                    item_indent = im.group(1)
                    if im.group(3).strip().lower() == domain:
                        return lines, False
            lines.insert(idx + 1, f"{item_indent}- {_yaml_quote_token(domain, item_quote)}")
            return lines, True

    # If dns: exists without fake-ip-filter, insert beneath dns:.
    for idx, line in enumerate(lines):
        m_dns = re.match(r"^(\s*)dns\s*:\s*(?:#.*)?$", line)
        if m_dns:
            ind = m_dns.group(1)
            lines.insert(idx + 1, f"{ind}  fake-ip-filter:")
            lines.insert(idx + 2, f"{ind}    - {domain}")
            return lines, True

    if lines and lines[-1].strip():
        lines.append("")
    lines.extend(["dns:", "  fake-ip-filter:", f"    - {domain}"])
    return lines, True


def _patch_yaml(text: str, domain: str, policy: str, fake_ip_filter: bool) -> tuple[str, bool, bool]:
    had_trailing_nl = text.endswith("\n")
    lines = text.splitlines()
    changed_rule = False
    changed_fake_ip = False
    lines, changed_rule = _patch_yaml_rules(lines, domain, policy)
    if fake_ip_filter:
        lines, changed_fake_ip = _patch_yaml_fake_ip(lines, domain)
    result = "\n".join(lines) + ("\n" if had_trailing_nl or lines else "")
    return result, changed_rule, changed_fake_ip


def _patch_js(text: str, domain: str, policy: str, fake_ip_filter: bool) -> tuple[str, bool, bool]:
    desired_rule = f"DOMAIN,{domain},{policy}"
    changed_rule = False
    changed_fake_ip = False

    # 1. Replace existing literal rule for the same domain in place (idempotent toggle).
    existing_rule_re = re.compile(
        rf"(['\"`])DOMAIN,{re.escape(domain)},[^'\"`\n]+\1",
        re.IGNORECASE,
    )
    if existing_rule_re.search(text):
        def _repl_rule(match: re.Match[str]) -> str:
            q = match.group(1)
            return f"{q}{desired_rule}{q}"

        new_text = existing_rule_re.sub(_repl_rule, text)
        changed_rule = new_text != text
        text = new_text
    else:
        # Detect config param in `function main(config)` if present.
        main_match = re.search(r"function\s+main\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)", text)
        if main_match:
            param = main_match.group(1)
            ret_re = re.compile(rf"^([ \t]*)return\s+{re.escape(param)}\s*;?\s*$", re.MULTILINE)
            ret_matches = list(ret_re.finditer(text))
            if ret_matches:
                target = ret_matches[-1]
                indent = target.group(1)
                snippet = (
                    f"{indent}// local-runtime-switchboard:rule:{domain}\n"
                    f"{indent}{param}.rules = Array.isArray({param}.rules) ? {param}.rules : [];\n"
                    f'{indent}{param}.rules.unshift("{desired_rule}");\n'
                )
                text = text[: target.start()] + snippet + text[target.start():]
                changed_rule = True
            else:
                text = (
                    text
                    + ("\n" if text and not text.endswith("\n") else "")
                    + f'// local-runtime-switchboard:rule:{domain}\n'
                    + f'const _swb_rule = "{desired_rule}";\n'
                )
                changed_rule = True
        else:
            # Plain JS snippet containing rules array literal or generic fallback.
            arr_re = re.compile(r"(\brules\s*=\s*\[)(\s*)")
            if arr_re.search(text):
                text = arr_re.sub(rf'\1\2"{desired_rule}", ', text, count=1)
                changed_rule = True
            else:
                text = (
                    text
                    + ("\n" if text and not text.endswith("\n") else "")
                    + f'// local-runtime-switchboard:rule:{domain}\n'
                    + f'const _swb_rule = "{desired_rule}";\n'
                )
                changed_rule = True

    # 2. Optionally ensure domain is listed in fake-ip-filter.
    if fake_ip_filter:
        fip_arr_re = re.compile(r"""(['"]fake-ip-filter['"]\s*:\s*\[)([^\]]*)(\])""")
        m_fip = fip_arr_re.search(text)
        if m_fip:
            inner = m_fip.group(2)
            if not re.search(rf"""['"`]{re.escape(domain)}['"`]""", inner, re.IGNORECASE):
                q = "'" if "'" in inner and '"' not in inner else '"'
                sep = ", " if inner.strip() else ""
                new_inner = f"{q}{domain}{q}{sep}{inner.strip()}"
                text = text[: m_fip.start(2)] + new_inner + text[m_fip.end(2):]
                changed_fake_ip = True
        else:
            marker = f"// local-runtime-switchboard:fake-ip-filter:{domain}"
            if marker not in text:
                main_match = re.search(r"function\s+main\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)", text)
                if main_match:
                    param = main_match.group(1)
                    ret_re = re.compile(rf"^([ \t]*)return\s+{re.escape(param)}\s*;?\s*$", re.MULTILINE)
                    ret_matches = list(ret_re.finditer(text))
                    if ret_matches:
                        target = ret_matches[-1]
                        indent = target.group(1)
                        snippet = (
                            f"{indent}{marker}\n"
                            f"{indent}{param}.dns = {param}.dns || {{}};\n"
                            f'{indent}{param}.dns["fake-ip-filter"] = Array.isArray({param}.dns["fake-ip-filter"]) ? {param}.dns["fake-ip-filter"] : [];\n'
                            f'{indent}if (!{param}.dns["fake-ip-filter"].includes("{domain}")) {param}.dns["fake-ip-filter"].unshift("{domain}");\n'
                        )
                        text = text[: target.start()] + snippet + text[target.start():]
                        changed_fake_ip = True
                else:
                    text = (
                        text
                        + ("\n" if text and not text.endswith("\n") else "")
                        + f'{marker}\nconst _swb_fake_ip_filter = "{domain}";\n'
                    )
                    changed_fake_ip = True

    return text, changed_rule, changed_fake_ip


# --- Subcommand: patch-proxy-rule ---


def _detect_format(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in (".yaml", ".yml"):
        return "yaml"
    if ext in (".js", ".mjs", ".cjs"):
        return "js"
    raise SwitchboardError("unsupported file extension (expected .yaml, .yml, .js, .mjs, or .cjs)")


def cmd_patch_proxy_rule(
    file_path: str,
    domain_raw: str,
    policy_raw: str,
    fake_ip_filter: bool,
    dry_run: bool,
) -> tuple[int, dict[str, Any]]:
    target = _validate_path(file_path, must_exist=True, require_regular=True)
    domain = _validate_domain(domain_raw)
    policy = _validate_policy(policy_raw)
    fmt = _detect_format(target)

    raw_bytes, sha_before, mode = _read_bytes_safe(target, MAX_CONFIG_BYTES)
    try:
        original_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SwitchboardError(f"config is not valid UTF-8: {_redact_text(str(exc))}") from None

    if fmt == "yaml":
        patched_text, changed_rule, changed_fake_ip = _patch_yaml(
            original_text, domain, policy, fake_ip_filter
        )
    else:
        patched_text, changed_rule, changed_fake_ip = _patch_js(
            original_text, domain, policy, fake_ip_filter
        )
    changed = changed_rule or changed_fake_ip
    patched_bytes = patched_text.encode("utf-8")
    patched_sha = hashlib.sha256(patched_bytes).hexdigest()

    if dry_run:
        if fmt == "yaml":
            valid_ok, val_reason = _check_balanced_yaml(patched_text)
            validator = "yaml-balanced"
        else:
            valid_ok, validator, val_reason = _validate_js_content(patched_text, None)
        code = 0 if valid_ok else 2
        return code, {
            "status": "ok" if valid_ok else "validation_failed",
            "command": "patch-proxy-rule",
            "file": str(target),
            "format": fmt,
            "domain": domain,
            "policy": policy,
            "fake_ip_filter": fake_ip_filter,
            "dry_run": True,
            "changed": changed,
            "changed_rule": changed_rule,
            "changed_fake_ip_filter": changed_fake_ip,
            "backup": None,
            "validation_ok": valid_ok,
            "syntax_validator": validator,
            "validation_error": val_reason,
            "rolled_back": False,
            "sha256_before": sha_before,
            "sha256_after": patched_sha,
        }

    # Live mutation: always back up first with a unique tag.
    backup_tag = f"{_utc_tag()}-{secrets.token_hex(3)}"
    _, bak_info = cmd_backup_config(str(target), backup_tag)
    backup_path = bak_info["backup"]

    if changed:
        _atomic_write_bytes(target, patched_bytes, mode)

    if fmt == "yaml":
        valid_ok, val_reason = _check_balanced_yaml(patched_text)
        validator = "yaml-balanced"
    else:
        valid_ok, validator, val_reason = _validate_js_content(patched_text, target)

    if not valid_ok:
        _, rb_info = cmd_rollback_config(str(target), backup_path)
        restored_sha = rb_info["restored_sha256"]
        return 2, {
            "status": "rolled_back",
            "command": "patch-proxy-rule",
            "file": str(target),
            "format": fmt,
            "domain": domain,
            "policy": policy,
            "fake_ip_filter": fake_ip_filter,
            "dry_run": False,
            "changed": changed,
            "changed_rule": changed_rule,
            "changed_fake_ip_filter": changed_fake_ip,
            "backup": backup_path,
            "validation_ok": False,
            "syntax_validator": validator,
            "validation_error": val_reason,
            "rolled_back": True,
            "sha256_before": sha_before,
            "sha256_after": restored_sha,
            "sha256_restored_match": restored_sha == sha_before,
        }

    final_sha, _, _ = _sha256_file(target, MAX_CONFIG_BYTES)
    return 0, {
        "status": "ok",
        "command": "patch-proxy-rule",
        "file": str(target),
        "format": fmt,
        "domain": domain,
        "policy": policy,
        "fake_ip_filter": fake_ip_filter,
        "dry_run": False,
        "changed": changed,
        "changed_rule": changed_rule,
        "changed_fake_ip_filter": changed_fake_ip,
        "backup": backup_path,
        "validation_ok": True,
        "syntax_validator": validator,
        "validation_error": None,
        "rolled_back": False,
        "sha256_before": sha_before,
        "sha256_after": final_sha,
    }


# --- Subcommand: atomic-install ---


def cmd_atomic_install(src_raw: str, dst_raw: str) -> tuple[int, dict[str, Any]]:
    src = _validate_path(src_raw, must_exist=True, require_regular=True)
    dst = _validate_path(dst_raw, must_exist=False, require_regular=True)

    staged = _validate_path(f"{dst}.new.{os.getpid()}", must_exist=False, require_regular=True)
    fd_src, expected_size, src_mode = _open_regular_read(src, MAX_BINARY_BYTES)
    install_mode = (src_mode & 0o777) | 0o700
    if src_mode & 0o044:
        install_mode |= 0o111

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd_dst = os.open(str(staged), flags, install_mode)
    except FileExistsError:
        os.close(fd_src)
        raise SwitchboardError("staging path already exists") from None
    except OSError as exc:
        os.close(fd_src)
        raise SwitchboardError(f"cannot create staging file: {_redact_text(str(exc))}") from None

    hasher = hashlib.sha256()
    copied = 0
    try:
        with os.fdopen(fd_src, "rb") as reader, os.fdopen(fd_dst, "wb") as writer:
            while True:
                chunk = reader.read(IO_CHUNK_SIZE)
                if not chunk:
                    break
                copied += len(chunk)
                if copied > MAX_BINARY_BYTES:
                    raise SwitchboardError(f"binary exceeds size cap ({MAX_BINARY_BYTES} bytes)")
                hasher.update(chunk)
                writer.write(chunk)
            writer.flush()
            os.fsync(writer.fileno())
        os.chmod(staged, install_mode)
        os.replace(staged, dst)
        _fsync_parent_dir(dst)
    except SwitchboardError:
        try:
            os.unlink(staged)
        except OSError:
            pass
        raise
    except OSError as exc:
        try:
            os.unlink(staged)
        except OSError:
            pass
        raise SwitchboardError(f"atomic install failed: {_redact_text(str(exc))}") from None

    src_sha = hasher.hexdigest()
    dst_sha, dst_size, dst_mode = _sha256_file(dst, MAX_BINARY_BYTES)
    if dst_sha != src_sha or dst_size != expected_size:
        raise SwitchboardError("installed binary SHA-256 verification mismatch")
    executable = bool(dst_mode & stat.S_IXUSR)

    return 0, {
        "status": "ok",
        "command": "atomic-install",
        "src": str(src),
        "dst": str(dst),
        "staged_path": str(staged),
        "src_sha256": src_sha,
        "dst_sha256": dst_sha,
        "sha256_match": True,
        "size_bytes": dst_size,
        "mode": oct(dst_mode),
        "executable": executable,
    }


# --- Subcommand: app-status ---


def _find_pids(name: str) -> list[int]:
    try:
        proc = subprocess.run(
            ["pgrep", "-fl", "--", name],
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_TIMEOUT_SEC,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise SwitchboardError("pgrep timed out") from None
    except OSError as exc:
        raise SwitchboardError(f"pgrep failed: {_redact_text(str(exc))}") from None

    if proc.returncode == 1:
        return []
    if proc.returncode != 0:
        raise SwitchboardError(f"pgrep exited with status {proc.returncode}")

    self_pid = os.getpid()
    parent_pid = os.getppid()
    pids: list[int] = []
    for line in proc.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if not parts:
            continue
        try:
            pid = int(parts[0])
        except ValueError:
            continue
        cmdline = parts[1] if len(parts) > 1 else ""
        if pid in (self_pid, parent_pid):
            continue
        if "runtime_switchboard.py" in cmdline and "runtime_switchboard.py" not in name:
            continue
        pids.append(pid)
    return sorted(set(pids))


def cmd_app_status(name_raw: str, launch_path: str | None, background: bool) -> tuple[int, dict[str, Any]]:
    name = _validate_app_name(name_raw)
    bundle: Path | None = None
    if launch_path is not None:
        bundle = _validate_app_bundle(launch_path)

    pids = _find_pids(name)
    running = bool(pids)
    launch_attempted = False
    launched = False

    if not running and bundle is not None:
        launch_attempted = True
        open_cmd = ["open", "-g", "-a", str(bundle)] if background else ["open", "-a", str(bundle)]
        try:
            lproc = subprocess.run(
                open_cmd,
                capture_output=True,
                text=True,
                timeout=OPEN_TIMEOUT_SEC,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise SwitchboardError("open timed out") from None
        except OSError as exc:
            raise SwitchboardError(f"open failed: {_redact_text(str(exc))}") from None
        launched = lproc.returncode == 0
        if launched:
            pids = _find_pids(name)
            if not pids:
                time.sleep(0.2)
                pids = _find_pids(name)
            running = bool(pids)

    code = 0 if running else 2
    return code, {
        "status": "ok" if running else "not_running",
        "command": "app-status",
        "name": name,
        "running": running,
        "pids": pids,
        "count": len(pids),
        "launch_attempted": launch_attempted,
        "launched": launched,
        "background": background if launch_attempted else False,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="runtime_switchboard.py",
        description="Deterministic stdlib --json CLI for reversible local runtime/config mutations.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_bak = sub.add_parser("backup-config", help="Create a timestamped atomic backup with SHA-256 receipt.")
    p_bak.add_argument("--file", required=True, help="Target config file path.")
    p_bak.add_argument("--tag", default=None, help="Optional safe suffix tag (defaults to UTC timestamp).")
    p_bak.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_rb = sub.add_parser("rollback-config", help="Atomically restore a backup over a target file.")
    p_rb.add_argument("--file", required=True, help="Target config file path.")
    p_rb.add_argument("--backup", required=True, help="Backup file path to restore.")
    p_rb.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_patch = sub.add_parser(
        "patch-proxy-rule",
        help="Safely update/prepend a DOMAIN rule in JS or YAML with backup and auto-rollback.",
    )
    p_patch.add_argument("--file", required=True, help="Path to JS or YAML proxy config file.")
    p_patch.add_argument("--domain", required=True, help="Domain name to match.")
    p_patch.add_argument("--policy", required=True, help="Policy target (e.g., DIRECT, PROXY, REJECT).")
    p_patch.add_argument(
        "--fake-ip-filter",
        action="store_true",
        help="Also ensure domain is listed in fake-ip-filter.",
    )
    p_patch.add_argument("--dry-run", action="store_true", help="Validate without creating backup or writing.")
    p_patch.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_inst = sub.add_parser("atomic-install", help="Stage, chmod +x, and atomically replace a binary.")
    p_inst.add_argument("--src", required=True, help="Source binary path.")
    p_inst.add_argument("--dst", required=True, help="Destination binary path.")
    p_inst.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_app = sub.add_parser("app-status", help="Check running PIDs and optionally launch a .app bundle.")
    p_app.add_argument("--name", required=True, help="App or process name to query.")
    p_app.add_argument("--launch-path", default=None, help="Optional .app bundle to launch if not running.")
    p_app.add_argument("--background", action="store_true", help="Pass -g to open when launching.")
    p_app.add_argument("--json", action="store_true", help="Emit JSON output.")

    return parser


def _emit(payload: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        print(json.dumps(payload))


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    as_json = bool(getattr(args, "json", False))
    try:
        if args.subcommand == "backup-config":
            code, payload = cmd_backup_config(args.file, args.tag)
        elif args.subcommand == "rollback-config":
            code, payload = cmd_rollback_config(args.file, args.backup)
        elif args.subcommand == "patch-proxy-rule":
            code, payload = cmd_patch_proxy_rule(
                args.file, args.domain, args.policy, args.fake_ip_filter, args.dry_run
            )
        elif args.subcommand == "atomic-install":
            code, payload = cmd_atomic_install(args.src, args.dst)
        elif args.subcommand == "app-status":
            code, payload = cmd_app_status(args.name, args.launch_path, args.background)
        else:
            raise SwitchboardError("unknown subcommand")
    except SwitchboardError as exc:
        _emit({"status": "error", "error": _redact_text(str(exc))}, as_json)
        return 1
    _emit(payload, as_json)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
