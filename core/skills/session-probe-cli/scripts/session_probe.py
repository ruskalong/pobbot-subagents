#!/usr/bin/env python3
"""Deterministic zero-dependency probe CLI replacing ad-hoc shell commands."""

from __future__ import annotations

import argparse
import ast
import fnmatch
import gzip
import json
import math
import os
import re
import shlex
import socket
import stat
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
TOOL_NAME = "session-probe-cli"
MAX_FILE_BYTES = 50 * 1024 * 1024  # 50 MiB
MAX_TAIL_BYTES = 4 * 1024 * 1024  # 4 MiB bounded tail window
MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per scanned source file
DEFAULT_TELEMETRY_DIR = "~/Library/Application Support/PobBot/telemetry"
TELEMETRY_FILE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\.jsonl$")
TELEMETRY_FAIL_RANK = {"none": 99, "p2": 1, "p1": 2, "p0": 3}
TELEMETRY_FINDING_RANK = {"P2": 1, "P1": 2, "P0": 3}
SKIP_DIRS = {"node_modules", ".git", "dist", "target", "__pycache__", ".venv", "venv"}
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".ico", ".avif", ".bmp"}
JS_EXTS = {".js", ".mjs", ".cjs"}
CSS_EXTS = {".css"}
HTML_EXTS = {".html", ".htm"}
SCAN_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".rs", ".go", ".swift", ".html", ".htm", ".sh"}
SEVERITY_ORDER = {"none": 99, "low": 1, "medium": 2, "high": 3}
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
TEXT_EXTS = {
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".json",
    ".jsonl",
    ".md",
    ".txt",
    ".py",
    ".rs",
    ".go",
    ".swift",
    ".css",
    ".html",
    ".htm",
    ".toml",
    ".yaml",
    ".yml",
    ".sh",
    ".sql",
}
REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-~+/=]{12,}"), r"\1 [REDACTED]"),
    (
        re.compile(
            r"""(?i)\b(api[_-]?key|secret|password|passwd|auth[_-]?token|access[_-]?token|private[_-]?key|token)\b(\s*[:=]\s*)(["']?)([^"'\s,;)}&]{6,})(\3)"""
        ),
        r"\1\2\3[REDACTED]\5",
    ),
)
RE_OTHER_USERS_HOME = re.compile(r"/Users/[^/\s'\"`]+(?=/|$|[\s'\"`,;:)])")
SHELL_PROBE_RE = re.compile(
    r"""(?:^|[;&|]\s*)(python3?\s+-c|node\s+-e|ls|find|grep|rg|cat|head|tail|wc|lsof|nc|stat|du)(?=\s|$)"""
)
EXIT_NONZERO_RE = re.compile(r"Command exited with code ([1-9]\d*)")
LOG_ERROR_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("traceback", re.compile(r"\bTraceback \(most recent call last\):")),
    ("fatal", re.compile(r"(?i)\b(?:fatal|critical)\b")),
    ("panic", re.compile(r"(?i)\bpanic(?:ked)?\b")),
    ("exception", re.compile(r"(?i)\b(?:exception|uncaught|unhandled)\b")),
    ("failed", re.compile(r"(?i)\b(?:failed|failure)\b")),
    ("error", re.compile(r"(?i)(?:^|[\s:\[\]()])error(?:$|[\s:\[\](),])|\berror\b")),
)
SCAN_RULES: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    (
        "SEC-SHELL-TRUE",
        "injection",
        "high",
        re.compile(r"\bsubprocess\.[A-Za-z_]+\([^)]*\bshell\s*=\s*True\b|\bos\.(?:system|popen)\s*\("),
    ),
    (
        "SEC-DYNAMIC-EVAL",
        "injection",
        "high",
        re.compile(r"(?<![.\w])(?:eval|exec)\s*\(|\bnew\s+Function\s*\("),
    ),
    (
        "SEC-DOM-XSS",
        "injection",
        "high",
        re.compile(r"\b(?:innerHTML|outerHTML)\s*=|\binsertAdjacentHTML\s*\(|\bdocument\.write\s*\(|\bdangerouslySetInnerHTML\b"),
    ),
    (
        "SEC-HARDCODED-SECRET",
        "secret_log_leak",
        "high",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
            r"|\bgithub_pat_[A-Za-z0-9_]{20,}"
            r"|\bgh[pousr]_[A-Za-z0-9]{16,}"
            r"|\bsk-[A-Za-z0-9_-]{16,}"
            r"|\bAIza[0-9A-Za-z_-]{20,}"
            r"|\bxox[baprs]-[0-9A-Za-z-]{10,}"
            r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
        ),
    ),
    (
        "SEC-SENSITIVE-LOG",
        "secret_log_leak",
        "medium",
        re.compile(
            r"(?i)\b(?:console\.(?:log|info|warn|error|debug)|print|logger\.(?:info|warn|error|debug)|println!)\s*\([^)]*\b(?:token|secret|password|passwd|api[_-]?key|authorization|cookie)\b"
        ),
    ),
    (
        "SEC-PLAIN-HTTP",
        "ssrf_redirect",
        "low",
        re.compile(r"\bhttp://(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|example\.com|www\.w3\.org|schema\.org)\b)[A-Za-z0-9.-]+"),
    ),
)
TYPECHECK_ERROR_RE = re.compile(
    r"(?:error\s+TS\d+:|error\[E\d+\]:|:\s*error(?::|\s*-)|\bERROR\b.*:)"
)


class ProbeError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def redact_path(path_str: str) -> str:
    out = path_str
    home = str(Path.home())
    if home:
        out = re.sub(re.escape(home), "$HOME", out)
    out = RE_OTHER_USERS_HOME.sub("/Users/[REDACTED]", out)
    return out


def redact_text(text: str) -> str:
    out = redact_path(text)
    for pat, repl in REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def has_traversal_segment(raw_path: str) -> bool:
    return ".." in re.split(r"[\\/]+", raw_path)


def validate_path(raw_path: str, *, expect_dir: bool = False, expect_file: bool = False) -> Path:
    if not raw_path or "\x00" in raw_path:
        raise ProbeError("E_INVALID_ARGS", "Path must be non-empty.")
    if has_traversal_segment(raw_path):
        raise ProbeError("E_PATH_TRAVERSAL", f"Path traversal '..' rejected: {redact_path(raw_path)}")
    candidate = Path(raw_path).expanduser()
    try:
        st = os.lstat(candidate)
    except FileNotFoundError:
        raise ProbeError("E_NOT_FOUND", f"Path not found: {redact_path(raw_path)}")
    except OSError as exc:
        raise ProbeError("E_IO_ERROR", f"Cannot access path: {redact_path(str(exc))}")
    if stat.S_ISLNK(st.st_mode):
        raise ProbeError("E_SYMLINK", f"Symlink path rejected: {redact_path(raw_path)}")
    resolved = candidate.resolve()
    if expect_dir and not resolved.is_dir():
        raise ProbeError("E_INVALID_ARGS", f"Expected directory: {redact_path(raw_path)}")
    if expect_file and not resolved.is_file():
        raise ProbeError("E_INVALID_ARGS", f"Expected file: {redact_path(raw_path)}")
    return resolved


def _is_within(child: Path, root: Path) -> bool:
    try:
        child.relative_to(root)
        return True
    except ValueError:
        return False


def classify_dist_type(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in JS_EXTS:
        return "js"
    if ext in CSS_EXTS:
        return "css"
    if ext in HTML_EXTS:
        return "html"
    if ext in IMAGE_EXTS:
        return "image"
    return "other"


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def measure_dist(target: str, max_gzip_kb: float) -> tuple[dict[str, Any], int]:
    t0 = time.perf_counter()
    if max_gzip_kb <= 0:
        raise ProbeError("E_INVALID_ARGS", "--max-gzip-kb must be > 0.")
    root = validate_path(target, expect_dir=True)
    by_type: dict[str, dict[str, int]] = {
        k: {"files": 0, "raw_bytes": 0, "gzip_bytes": 0}
        for k in ("js", "css", "html", "image", "other")
    }
    file_entries: list[dict[str, Any]] = []
    total_raw = 0
    total_gzip = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        kept: list[str] = []
        for d in sorted(dirnames):
            child = dp / d
            if child.is_symlink():
                if not _is_within(child.resolve(), root):
                    raise ProbeError("E_SYMLINK", f"Symlink escapes dist root: {redact_path(str(child))}")
                continue
            kept.append(d)
        dirnames[:] = kept

        for f in sorted(filenames):
            child = dp / f
            try:
                st = os.lstat(child)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                if not _is_within(child.resolve(), root):
                    raise ProbeError("E_SYMLINK", f"Symlink escapes dist root: {redact_path(str(child))}")
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_size > MAX_FILE_BYTES:
                raise ProbeError(
                    "E_FILE_TOO_LARGE",
                    f"File exceeds {MAX_FILE_BYTES} byte limit: {redact_path(str(child))}",
                )
            raw_bytes = child.read_bytes()
            gz_bytes = len(gzip.compress(raw_bytes, compresslevel=6))
            raw_len = len(raw_bytes)
            kind = classify_dist_type(child)
            by_type[kind]["files"] += 1
            by_type[kind]["raw_bytes"] += raw_len
            by_type[kind]["gzip_bytes"] += gz_bytes
            total_raw += raw_len
            total_gzip += gz_bytes
            file_entries.append(
                {
                    "path": os.path.relpath(child, root).replace(os.sep, "/"),
                    "type": kind,
                    "raw_bytes": raw_len,
                    "gzip_bytes": gz_bytes,
                }
            )

    file_entries.sort(key=lambda item: (-item["gzip_bytes"], -item["raw_bytes"], item["path"]))
    total_gzip_kb = round(total_gzip / 1024.0, 2)
    passed = total_gzip_kb <= max_gzip_kb
    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "command": "dist",
        "status": "pass" if passed else "fail",
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "target": redact_path(str(root)),
        "file_count": len(file_entries),
        "total_raw_bytes": total_raw,
        "total_gzip_bytes": total_gzip,
        "total_gzip_kb": total_gzip_kb,
        "max_gzip_kb": max_gzip_kb,
        "by_type": by_type,
        "largest_files": file_entries[:10],
    }
    return payload, 0 if passed else 2


def cmd_dist(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    return measure_dist(args.target, args.max_gzip_kb)


def probe_ports(ports_spec: str, host: str, timeout_ms: int) -> tuple[dict[str, Any], int]:
    t0 = time.perf_counter()
    if timeout_ms <= 0:
        raise ProbeError("E_INVALID_ARGS", "--timeout-ms must be > 0.")
    ports: list[int] = []
    for tok in ports_spec.split(","):
        tok = tok.strip()
        if not tok:
            continue
        try:
            port = int(tok)
        except ValueError:
            raise ProbeError("E_INVALID_ARGS", f"Invalid port: {tok}")
        if not (1 <= port <= 65535):
            raise ProbeError("E_INVALID_ARGS", f"Port out of range (1-65535): {port}")
        if port not in ports:
            ports.append(port)
    if not ports:
        raise ProbeError("E_INVALID_ARGS", "At least one port is required.")

    timeout_s = timeout_ms / 1000.0
    results: list[dict[str, Any]] = []
    open_ports: list[int] = []
    closed_ports: list[int] = []

    for port in ports:
        p0 = time.perf_counter()
        is_open = False
        try:
            with socket.create_connection((host, port), timeout=timeout_s):
                is_open = True
        except OSError:
            is_open = False
        latency_ms = round((time.perf_counter() - p0) * 1000.0, 2)
        results.append({"port": port, "open": is_open, "latency_ms": latency_ms})
        if is_open:
            open_ports.append(port)
        else:
            closed_ports.append(port)

    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "command": "ports",
        "status": "pass",
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "host": host,
        "timeout_ms": timeout_ms,
        "open_count": len(open_ports),
        "open_ports": open_ports,
        "closed_ports": closed_ports,
        "ports": results,
    }
    return payload, 0


def cmd_ports(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    return probe_ports(args.ports, args.host, args.timeout_ms)


def cmd_tree(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    t0 = time.perf_counter()
    if args.max_depth < 1:
        raise ProbeError("E_INVALID_ARGS", "--max-depth must be >= 1.")
    if args.top < 1:
        raise ProbeError("E_INVALID_ARGS", "--top must be >= 1.")
    root = validate_path(args.target, expect_dir=True)
    ext_filter: set[str] = set()
    if args.ext:
        for item in args.ext.split(","):
            norm = item.strip().lower()
            if not norm:
                continue
            if not norm.startswith("."):
                norm = "." + norm
            ext_filter.add(norm)

    dir_count = 0
    skipped_dirs = 0
    total_bytes = 0
    total_lines = 0
    by_ext: dict[str, dict[str, int]] = {}
    files: list[dict[str, Any]] = []

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        rel_dir = os.path.relpath(dp, root)
        depth = 0 if rel_dir == "." else len(Path(rel_dir).parts)

        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS:
                skipped_dirs += 1
                continue
            child = dp / d
            if child.is_symlink():
                if not _is_within(child.resolve(), root):
                    raise ProbeError("E_SYMLINK", f"Symlink escapes root: {redact_path(str(child))}")
                skipped_dirs += 1
                continue
            if depth + 1 >= args.max_depth:
                continue
            dir_count += 1
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for f in sorted(filenames):
            child = dp / f
            if child.is_symlink():
                if not _is_within(child.resolve(), root):
                    raise ProbeError("E_SYMLINK", f"Symlink escapes root: {redact_path(str(child))}")
                continue
            ext = child.suffix.lower() or "<none>"
            if ext_filter and ext not in ext_filter:
                continue
            st = child.stat()
            size = st.st_size
            lines = 0
            if ext in TEXT_EXTS and size <= 2 * 1024 * 1024:
                try:
                    raw = child.read_bytes()
                    if b"\x00" not in raw[:2048]:
                        lines = raw.count(b"\n") + (1 if raw and not raw.endswith(b"\n") else 0)
                except OSError:
                    lines = 0
            entry = by_ext.setdefault(ext, {"files": 0, "bytes": 0, "lines": 0})
            entry["files"] += 1
            entry["bytes"] += size
            entry["lines"] += lines
            total_bytes += size
            total_lines += lines
            files.append(
                {
                    "path": os.path.relpath(child, root).replace(os.sep, "/"),
                    "bytes": size,
                    "lines": lines,
                }
            )

    files.sort(key=lambda item: (-item["bytes"], item["path"]))
    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "command": "tree",
        "status": "pass",
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "target": redact_path(str(root)),
        "max_depth": args.max_depth,
        "file_count": len(files),
        "dir_count": dir_count,
        "skipped_dirs": skipped_dirs,
        "total_bytes": total_bytes,
        "total_lines": total_lines,
        "by_ext": dict(sorted(by_ext.items(), key=lambda kv: (-kv[1]["files"], kv[0]))),
        "largest_files": files[: args.top],
    }
    return payload, 0


def _is_image_path_arg(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    cleaned = val.strip().strip('"').strip("'").lower()
    return any(cleaned.endswith(ext) for ext in IMAGE_EXTS)


def _match_shell_probe_verbs(cmd: Any) -> list[str]:
    if not isinstance(cmd, str):
        return []
    cleaned = cmd.strip().strip('"').strip("'").replace('\\"', '"')
    return [re.sub(r"\s+", " ", m.group(1)) for m in SHELL_PROBE_RE.finditer(cleaned)]


def _is_shell_probe(cmd: Any) -> bool:
    return bool(_match_shell_probe_verbs(cmd))


def _is_nonzero_exit_content(content: str) -> bool:
    header = content.split("Command output:", 1)[0]
    return bool(EXIT_NONZERO_RE.search(header))


def _parse_antigravity_transcript(events: list[dict[str, Any]], path: Path, elapsed_ms: float) -> dict[str, Any]:
    tool_by_name: Counter[str] = Counter()
    probe_verbs: Counter[str] = Counter()
    models: Counter[str] = Counter()
    tool_calls_total = 0
    tool_failures = 0
    read_file_image_calls = 0
    media_items = 0
    shell_probes = 0
    command_calls = 0
    subagent_invocations = 0
    input_tokens = 0
    cache_read_tokens = 0
    output_tokens = 0

    for ev in events:
        if ev.get("model"):
            models[str(ev["model"])] += 1
        input_tokens += int(ev.get("input_tokens") or 0)
        cache_read_tokens += int(ev.get("cache_read_tokens") or 0)
        output_tokens += int(ev.get("output_tokens") or 0)

        media = ev.get("media")
        if isinstance(media, list):
            for m in media:
                if isinstance(m, dict) and str(m.get("mime_type", "")).startswith("image/"):
                    media_items += 1

        tcs = ev.get("tool_calls")
        if isinstance(tcs, list):
            for tc in tcs:
                if not isinstance(tc, dict):
                    continue
                name = str(tc.get("name") or "unknown")
                tool_calls_total += 1
                tool_by_name[name] += 1
                args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                if name == "read_file" and _is_image_path_arg(args.get("Path") or args.get("path")):
                    read_file_image_calls += 1
                elif name == "run_command":
                    command_calls += 1
                    verbs = _match_shell_probe_verbs(args.get("CommandLine") or args.get("command"))
                    if verbs:
                        shell_probes += 1
                        for v in set(verbs):
                            probe_verbs[v] += 1
                elif name == "invoke_subagent":
                    subagent_invocations += 1

        status = str(ev.get("status") or "").upper()
        content = str(ev.get("content") or "")
        if status in {"ERROR", "FAILED", "FAIL"}:
            tool_failures += 1
        elif ev.get("type") == "GENERIC" and _is_nonzero_exit_content(content):
            tool_failures += 1

    image_reads = read_file_image_calls + media_items
    failure_rate = round(tool_failures / tool_calls_total, 4) if tool_calls_total > 0 else 0.0
    total_prompt = input_tokens + cache_read_tokens
    cache_hit_rate = round(cache_read_tokens / total_prompt, 4) if total_prompt > 0 else 0.0
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "command": "session",
        "status": "pass",
        "elapsed_ms": elapsed_ms,
        "input": redact_path(str(path)),
        "format": "antigravity_transcript",
        "raw_tool_trace_present": True,
        "events_total": len(events),
        "tool_calls_total": tool_calls_total,
        "tool_failures": tool_failures,
        "tool_failure_rate": failure_rate,
        "image_reads": image_reads,
        "visual_checks": {
            "read_file_image_calls": read_file_image_calls,
            "media_items": media_items,
        },
        "shell_probes": shell_probes,
        "shell_probe_verbs": dict(probe_verbs.most_common()),
        "command_calls": command_calls,
        "subagent_invocations": subagent_invocations,
        "tool_calls_by_name": dict(tool_by_name.most_common()),
        "models_used": dict(models.most_common()),
        "budget_metrics": {
            "input_tokens": input_tokens,
            "cache_read_tokens": cache_read_tokens,
            "output_tokens": output_tokens,
            "cache_hit_rate": cache_hit_rate,
            "subagent_count": subagent_invocations,
        },
    }


def _parse_pobbot_session(events: list[dict[str, Any]], path: Path, elapsed_ms: float) -> dict[str, Any]:
    msg_user = 0
    msg_assistant = 0
    image_reads = 0
    tool_calls_total = 0
    tool_failures = 0
    shell_probes = 0
    raw_tool_trace = False
    bot_slug = ""
    acp_session_id = ""
    title = ""

    for ev in events:
        etype = ev.get("type")
        if etype == "meta":
            bot_slug = str(ev.get("bot_slug") or bot_slug)
            title = redact_text(str(ev.get("title") or title))
        elif etype == "binding":
            acp_session_id = str(ev.get("acp_session_id") or acp_session_id)
        elif etype == "rename":
            title = redact_text(str(ev.get("title") or title))
        elif etype == "user":
            msg_user += 1
            atts = ev.get("attachments")
            if isinstance(atts, list):
                for att in atts:
                    if isinstance(att, dict) and (
                        str(att.get("mime_type", "")).startswith("image/")
                        or _is_image_path_arg(att.get("path") or att.get("name"))
                    ):
                        image_reads += 1
        elif etype == "assistant":
            msg_assistant += 1
        elif etype in {"tool_call", "tool_result"}:
            raw_tool_trace = True
            if etype == "tool_call":
                tool_calls_total += 1
                if _is_shell_probe(ev.get("command") or ev.get("args")):
                    shell_probes += 1
            elif ev.get("error") or str(ev.get("status", "")).lower() in {"error", "fail", "failed"}:
                tool_failures += 1

    failure_rate = round(tool_failures / tool_calls_total, 4) if tool_calls_total > 0 else 0.0
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "command": "session",
        "status": "pass",
        "elapsed_ms": elapsed_ms,
        "input": redact_path(str(path)),
        "format": "pobbot_session",
        "raw_tool_trace_present": raw_tool_trace,
        "events_total": len(events),
        "bot_slug": bot_slug,
        "acp_session_id": acp_session_id,
        "title": title,
        "messages_user": msg_user,
        "messages_assistant": msg_assistant,
        "tool_calls_total": tool_calls_total,
        "tool_failures": tool_failures,
        "tool_failure_rate": failure_rate,
        "image_reads": image_reads,
        "shell_probes": shell_probes,
        "budget_metrics": {},
    }


def _parse_pobbot_audit(data: dict[str, Any], path: Path, elapsed_ms: float) -> dict[str, Any]:
    summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
    proposals = data.get("proposals") if isinstance(data.get("proposals"), list) else []
    by_cat: Counter[str] = Counter()
    by_sev: Counter[str] = Counter()
    for p in proposals:
        if isinstance(p, dict):
            by_cat[str(p.get("category") or "other")] += 1
            by_sev[str(p.get("severity") or "unknown")] += 1

    cache_hit_bps = summary.get("cache_hit_bps")
    fleet_bytes = summary.get("fleet_budget_bytes")
    fleet_cap = summary.get("fleet_budget_cap_bytes")
    budget_metrics = {
        "active_context_tokens": summary.get("active_context_tokens"),
        "effective_new_spend": summary.get("effective_new_spend"),
        "host_share_bps": summary.get("host_share_bps"),
        "cache_hit_bps": cache_hit_bps,
        "cache_hit_rate": round(cache_hit_bps / 10000.0, 4) if isinstance(cache_hit_bps, (int, float)) else None,
        "subagent_count": summary.get("subagent_count"),
        "rework_count": summary.get("rework_count"),
        "fleet_budget_bytes": fleet_bytes,
        "fleet_budget_cap_bytes": fleet_cap,
        "fleet_budget_utilization_pct": (
            round((fleet_bytes / fleet_cap) * 100.0, 1)
            if isinstance(fleet_bytes, (int, float)) and isinstance(fleet_cap, (int, float)) and fleet_cap > 0
            else None
        ),
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "command": "session",
        "status": "pass",
        "elapsed_ms": elapsed_ms,
        "input": redact_path(str(path)),
        "format": "pobbot_audit",
        "raw_tool_trace_present": False,
        "session_id": str(data.get("session_id") or ""),
        "synthesis_mode": str(data.get("synthesis_mode") or ""),
        "proposal_count": len(proposals),
        "proposals_by_category": dict(by_cat),
        "proposals_by_severity": dict(by_sev),
        "tool_calls_total": 0,
        "tool_failures": 0,
        "tool_failure_rate": 0.0,
        "image_reads": 0,
        "shell_probes": 0,
        "budget_metrics": budget_metrics,
    }


def cmd_session(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    t0 = time.perf_counter()
    path = validate_path(args.input, expect_file=True)
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ProbeError("E_INVALID_ARGS", f"Expected regular file: {redact_path(str(path))}")
    if st.st_size > MAX_FILE_BYTES:
        raise ProbeError(
            "E_FILE_TOO_LARGE",
            f"Session file exceeds {MAX_FILE_BYTES} byte limit: {redact_path(str(path))}",
        )
    raw = path.read_text(encoding="utf-8", errors="replace").strip()
    if not raw:
        raise ProbeError("E_INVALID_JSON", "Input file is empty.")

    if path.suffix.lower() == ".json":
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ProbeError("E_INVALID_JSON", f"Malformed JSON: {exc.msg}")
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if isinstance(obj, dict) and ("proposals" in obj or "summary" in obj):
            return _parse_pobbot_audit(obj, path, elapsed_ms), 0
        if isinstance(obj, list):
            events = [item for item in obj if isinstance(item, dict)]
        elif isinstance(obj, dict):
            events = [obj]
        else:
            raise ProbeError("E_INVALID_JSON", "JSON root must be an object or array.")
    else:
        events = []
        for idx, line in enumerate(raw.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                item = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ProbeError("E_INVALID_JSON", f"Malformed JSONL at line {idx}: {exc.msg}")
            if isinstance(item, dict):
                events.append(item)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    types = {str(e.get("type") or "") for e in events}
    if types & {"PLANNER_RESPONSE", "USER_INPUT", "GENERIC", "SYSTEM_MESSAGE"}:
        return _parse_antigravity_transcript(events, path, elapsed_ms), 0
    if types & {"meta", "binding", "user", "assistant", "rename"}:
        return _parse_pobbot_session(events, path, elapsed_ms), 0
    return _parse_antigravity_transcript(events, path, elapsed_ms), 0


def _classify_log_line(line: str) -> str | None:
    for kind, pat in LOG_ERROR_RULES:
        if pat.search(line):
            return kind
    return None


def tail_log(
    input_path: str,
    lines: int = 200,
    max_errors: int = 20,
    fail_on_error: bool = False,
) -> tuple[dict[str, Any], int]:
    t0 = time.perf_counter()
    if lines < 1:
        raise ProbeError("E_INVALID_ARGS", "--lines must be >= 1.")
    if max_errors < 1:
        raise ProbeError("E_INVALID_ARGS", "--max-errors must be >= 1.")
    path = validate_path(input_path, expect_file=True)
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ProbeError("E_INVALID_ARGS", f"Expected regular file: {redact_path(str(path))}")

    file_size = st.st_size
    truncated_bytes = file_size > MAX_TAIL_BYTES
    with path.open("rb") as fh:
        if truncated_bytes:
            fh.seek(file_size - MAX_TAIL_BYTES)
            raw = fh.read()
            # Drop potentially partial first line when seeking mid-file
            nl = raw.find(b"\n")
            if nl != -1:
                raw = raw[nl + 1 :]
        else:
            raw = fh.read()

    decoded = strip_ansi(raw.decode("utf-8", errors="replace"))
    all_lines = decoded.splitlines()
    window = all_lines[-lines:]
    counts_by_kind: Counter[str] = Counter()
    error_lines: list[dict[str, Any]] = []
    start_idx = len(all_lines) - len(window) + 1
    error_count = 0

    for offset, line in enumerate(window):
        kind = _classify_log_line(line)
        if kind is not None:
            error_count += 1
            counts_by_kind[kind] += 1
            if len(error_lines) < max_errors:
                error_lines.append(
                    {
                        "line": start_idx + offset if not truncated_bytes else None,
                        "kind": kind,
                        "text": redact_text(line.strip())[:240],
                    }
                )

    failed = fail_on_error and error_count > 0
    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "command": "log-tail",
        "status": "fail" if failed else "pass",
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "input": redact_path(str(path)),
        "total_bytes": file_size,
        "truncated_bytes": truncated_bytes,
        "tail_lines": len(window),
        "error_count": error_count,
        "counts_by_kind": dict(counts_by_kind),
        "error_lines": error_lines,
        "errors_truncated": error_count > max_errors,
    }
    return payload, 2 if failed else 0


def cmd_log_tail(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    payload, code = tail_log(
        args.input,
        lines=args.lines,
        max_errors=args.max_errors,
        fail_on_error=args.fail_on_error,
    )
    if args.ports:
        ports_payload, _ = probe_ports(args.ports, args.host, args.timeout_ms)
        payload["ports"] = {
            "open_count": ports_payload["open_count"],
            "open_ports": ports_payload["open_ports"],
            "closed_ports": ports_payload["closed_ports"],
        }
    return payload, code


def _matches_exclude(rel_path: str, excludes: list[str]) -> bool:
    base = os.path.basename(rel_path)
    return any(fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(base, pat) for pat in excludes)


def run_static_scan(
    target: str,
    exclude_csv: str = "",
    fail_on: str = "high",
    max_findings: int = 50,
) -> tuple[dict[str, Any], int]:
    t0 = time.perf_counter()
    if fail_on not in SEVERITY_ORDER:
        raise ProbeError("E_INVALID_ARGS", f"Invalid --fail-on value: {fail_on}")
    if max_findings < 1:
        raise ProbeError("E_INVALID_ARGS", "--max-findings must be >= 1.")
    root = validate_path(target, expect_dir=True)
    excludes = [p.strip() for p in exclude_csv.split(",") if p.strip()]
    threshold = SEVERITY_ORDER[fail_on]

    files_scanned = 0
    skipped_files = 0
    counts_by_severity: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    counts_by_category: Counter[str] = Counter()
    findings: list[dict[str, Any]] = []
    total_findings = 0
    blocking_count = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        kept: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS:
                continue
            child = dp / d
            if child.is_symlink():
                if not _is_within(child.resolve(), root):
                    raise ProbeError("E_SYMLINK", f"Symlink escapes scan root: {redact_path(str(child))}")
                continue
            kept.append(d)
        dirnames[:] = kept

        for f in sorted(filenames):
            child = dp / f
            try:
                st = os.lstat(child)
            except OSError:
                skipped_files += 1
                continue
            if stat.S_ISLNK(st.st_mode):
                if not _is_within(child.resolve(), root):
                    raise ProbeError("E_SYMLINK", f"Symlink escapes scan root: {redact_path(str(child))}")
                skipped_files += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                skipped_files += 1
                continue
            if child.suffix.lower() not in SCAN_EXTS:
                continue
            rel = os.path.relpath(child, root).replace(os.sep, "/")
            if excludes and _matches_exclude(rel, excludes):
                skipped_files += 1
                continue
            if st.st_size > MAX_SCAN_FILE_BYTES:
                skipped_files += 1
                continue
            try:
                raw = child.read_bytes()
            except OSError:
                skipped_files += 1
                continue
            if b"\x00" in raw[:2048]:
                skipped_files += 1
                continue
            files_scanned += 1
            text = raw.decode("utf-8", errors="replace")
            for lineno, line in enumerate(text.splitlines(), start=1):
                for rule_id, category, severity, pat in SCAN_RULES:
                    if pat.search(line):
                        total_findings += 1
                        counts_by_severity[severity] += 1
                        counts_by_category[category] += 1
                        if SEVERITY_ORDER[severity] >= threshold:
                            blocking_count += 1
                        if len(findings) < max_findings:
                            findings.append(
                                {
                                    "rule_id": rule_id,
                                    "category": category,
                                    "severity": severity,
                                    "file": rel,
                                    "line": lineno,
                                    "snippet": redact_text(line.strip())[:180],
                                }
                            )

    passed = blocking_count == 0
    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "command": "scan",
        "source": "builtin",
        "status": "pass" if passed else "fail",
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "target": redact_path(str(root)),
        "files_scanned": files_scanned,
        "skipped_files": skipped_files,
        "fail_on": fail_on,
        "total_findings": total_findings,
        "blocking_count": blocking_count,
        "truncated": total_findings > max_findings,
        "counts_by_severity": counts_by_severity,
        "counts_by_category": dict(counts_by_category),
        "findings": findings,
    }
    return payload, 0 if passed else 2


def ingest_scan_json(
    scan_json_path: str,
    fail_on: str = "high",
    max_findings: int = 50,
) -> tuple[dict[str, Any], int]:
    t0 = time.perf_counter()
    if fail_on not in SEVERITY_ORDER:
        raise ProbeError("E_INVALID_ARGS", f"Invalid --fail-on value: {fail_on}")
    if max_findings < 1:
        raise ProbeError("E_INVALID_ARGS", "--max-findings must be >= 1.")
    path = validate_path(scan_json_path, expect_file=True)
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ProbeError("E_INVALID_ARGS", f"Expected regular file: {redact_path(str(path))}")
    if st.st_size > MAX_FILE_BYTES:
        raise ProbeError("E_FILE_TOO_LARGE", f"Scan JSON exceeds {MAX_FILE_BYTES} bytes.")
    raw = path.read_text(encoding="utf-8", errors="replace").strip()
    if not raw:
        raise ProbeError("E_INVALID_JSON", "Scan JSON file is empty.")
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProbeError("E_INVALID_JSON", f"Malformed scan JSON: {exc.msg}")
    if not isinstance(obj, dict):
        raise ProbeError("E_INVALID_JSON", "Scan JSON root must be an object.")

    threshold = SEVERITY_ORDER[fail_on]
    raw_sev = obj.get("counts_by_severity") if isinstance(obj.get("counts_by_severity"), dict) else {}
    counts_by_severity = {
        "high": int(raw_sev.get("high") or 0),
        "medium": int(raw_sev.get("medium") or 0),
        "low": int(raw_sev.get("low") or 0),
    }
    blocking_count = sum(
        cnt for sev, cnt in counts_by_severity.items() if SEVERITY_ORDER.get(sev, 0) >= threshold
    )
    raw_findings = obj.get("findings") if isinstance(obj.get("findings"), list) else []
    redacted_findings: list[dict[str, Any]] = []
    for item in raw_findings[:max_findings]:
        if not isinstance(item, dict):
            continue
        redacted_findings.append(
            {
                "rule_id": str(item.get("rule_id") or ""),
                "category": str(item.get("category") or ""),
                "severity": str(item.get("severity") or ""),
                "file": redact_text(str(item.get("file") or "")),
                "line": item.get("line"),
                "snippet": redact_text(str(item.get("snippet") or ""))[:180],
            }
        )

    total_findings = int(obj.get("total_findings") if isinstance(obj.get("total_findings"), int) else len(raw_findings))
    passed = blocking_count == 0
    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "command": "scan",
        "source": "security-static-scan-json",
        "status": "pass" if passed else "fail",
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "input": redact_path(str(path)),
        "files_scanned": int(obj.get("files_scanned") or 0),
        "fail_on": fail_on,
        "total_findings": total_findings,
        "blocking_count": blocking_count,
        "truncated": total_findings > max_findings,
        "counts_by_severity": counts_by_severity,
        "counts_by_category": obj.get("counts_by_category") if isinstance(obj.get("counts_by_category"), dict) else {},
        "findings": redacted_findings,
    }
    return payload, 0 if passed else 2


def cmd_scan(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    if args.scan_json:
        return ingest_scan_json(args.scan_json, fail_on=args.fail_on, max_findings=args.max_findings)
    if args.target:
        return run_static_scan(
            args.target,
            exclude_csv=args.exclude,
            fail_on=args.fail_on,
            max_findings=args.max_findings,
        )
    raise ProbeError("E_INVALID_ARGS", "Specify either --target <dir> or --scan-json <file>.")


def parse_test_counts(raw_output: str) -> dict[str, Any]:
    text = strip_ansi(raw_output)

    # 1. Rust cargo test (aggregate across all test result lines)
    cargo_matches = re.findall(
        r"test result:\s*(?:ok|FAILED)\.\s*(\d+)\s+passed;\s*(\d+)\s+failed;\s*(\d+)\s+ignored",
        text,
    )
    if cargo_matches:
        passed = sum(int(m[0]) for m in cargo_matches)
        failed = sum(int(m[1]) for m in cargo_matches)
        skipped = sum(int(m[2]) for m in cargo_matches)
        return {
            "runner": "cargo-test",
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "total": passed + failed + skipped,
        }

    # 2. Python unittest
    ut_ran = re.search(r"Ran\s+(\d+)\s+tests?\s+in\s+[\d.]+s", text)
    if ut_ran:
        total = int(ut_ran.group(1))
        failed = 0
        skipped = 0
        m_fail = re.search(r"FAILED\s*\(([^)]+)\)", text)
        m_ok = re.search(r"OK\s*\(([^)]+)\)", text)
        detail = m_fail.group(1) if m_fail else (m_ok.group(1) if m_ok else "")
        if detail:
            for key, val in re.findall(r"(failures|errors|skipped|expected failures)=(\d+)", detail):
                n = int(val)
                if key in {"failures", "errors"}:
                    failed += n
                elif key == "skipped":
                    skipped += n
        passed = max(0, total - failed - skipped)
        return {
            "runner": "unittest",
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "total": total,
        }

    # 3. Vitest summary line: "Tests  24 passed | 1 failed | 2 skipped (27)"
    vt_match = re.search(r"(?m)^\s*Tests\s+([^\n]*\(\d+\))\s*$", text)
    if vt_match:
        seg = vt_match.group(1)
        passed = int(m.group(1)) if (m := re.search(r"(\d+)\s+passed", seg)) else 0
        failed = int(m.group(1)) if (m := re.search(r"(\d+)\s+failed", seg)) else 0
        skipped = int(m.group(1)) if (m := re.search(r"(\d+)\s+skipped", seg)) else 0
        total_m = re.search(r"\((\d+)\)", seg)
        total = int(total_m.group(1)) if total_m else (passed + failed + skipped)
        return {
            "runner": "vitest",
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "total": total,
        }

    # 4. Jest summary line: "Tests:  2 failed, 1 skipped, 15 passed, 18 total"
    jest_match = re.search(r"(?m)^\s*Tests:\s*([^\n]+)$", text)
    if jest_match:
        seg = jest_match.group(1)
        passed = int(m.group(1)) if (m := re.search(r"(\d+)\s+passed", seg)) else 0
        failed = int(m.group(1)) if (m := re.search(r"(\d+)\s+failed", seg)) else 0
        skipped = int(m.group(1)) if (m := re.search(r"(\d+)\s+(?:skipped|pending|todo)", seg)) else 0
        total_m = re.search(r"(\d+)\s+total", seg)
        total = int(total_m.group(1)) if total_m else (passed + failed + skipped)
        return {
            "runner": "jest",
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "total": total,
        }

    # 5. Node built-in test runner ("ℹ pass 12" or "# pass 12")
    node_tests = re.findall(r"(?m)^[ℹ#]\s+(tests|pass|fail|skipped|cancelled)\s+(\d+)\s*$", text)
    if node_tests:
        counts: dict[str, int] = {}
        for k, v in node_tests:
            counts[k] = int(v)
        passed = counts.get("pass", 0)
        failed = counts.get("fail", 0) + counts.get("cancelled", 0)
        skipped = counts.get("skipped", 0)
        total = counts.get("tests", passed + failed + skipped)
        return {
            "runner": "node-test",
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "total": total,
        }

    # 6. Python pytest summary ("12 passed, 2 failed, 3 skipped, 1 error in 1.23s")
    pt_match = re.search(r"(?m)=+\s*([^\n=]+?\bin\s+[\d.]+s[^\n=]*)=*\s*$", text)
    if not pt_match:
        pt_match = re.search(r"(?m)(\d+\s+(?:passed|failed|error|skipped)[^\n]*\bin\s+[\d.]+s)", text)
    if pt_match:
        seg = pt_match.group(1)
        passed = int(m.group(1)) if (m := re.search(r"(\d+)\s+passed", seg)) else 0
        failed = int(m.group(1)) if (m := re.search(r"(\d+)\s+failed", seg)) else 0
        errors = int(m.group(1)) if (m := re.search(r"(\d+)\s+errors?", seg)) else 0
        skipped = int(m.group(1)) if (m := re.search(r"(\d+)\s+skipped", seg)) else 0
        total_fail = failed + errors
        return {
            "runner": "pytest",
            "passed": passed,
            "failed": total_fail,
            "skipped": skipped,
            "total": passed + total_fail + skipped,
        }

    return {
        "runner": "unknown",
        "passed": 0,
        "failed": 0,
        "skipped": 0,
        "total": 0,
    }


def parse_typecheck_errors(raw_output: str, returncode: int, max_lines: int = 10) -> dict[str, Any]:
    clean = strip_ansi(raw_output)
    lines = [ln.strip() for ln in clean.splitlines() if ln.strip()]
    matched: list[str] = []
    error_count = 0
    for ln in lines:
        if TYPECHECK_ERROR_RE.search(ln):
            error_count += 1
            if len(matched) < max_lines:
                matched.append(redact_text(ln)[:220])
    if returncode != 0 and error_count == 0 and lines:
        error_count = 1
        matched = [redact_text(ln)[:220] for ln in lines[-min(3, len(lines)) :]]
    return {
        "error_count": error_count,
        "error_lines": matched,
    }


def run_safe_argv(cmd_str: str, cwd: Path, timeout_s: int) -> tuple[list[str], int, str, float]:
    try:
        argv = shlex.split(cmd_str)
    except ValueError as exc:
        raise ProbeError("E_INVALID_ARGS", f"Malformed command string: {exc}")
    if not argv:
        raise ProbeError("E_INVALID_ARGS", "Command string must be non-empty.")
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            argv,
            shell=False,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout_s,
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        raise ProbeError("E_TIMEOUT", f"Command timed out after {timeout_s}s: {redact_path(argv[0])}")
    except FileNotFoundError:
        raise ProbeError("E_EXEC_ERROR", f"Executable not found: {redact_path(argv[0])}")
    except OSError as exc:
        raise ProbeError("E_EXEC_ERROR", f"Failed to execute {redact_path(argv[0])}: {redact_text(str(exc))}")
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    return argv, proc.returncode, combined, elapsed_ms


def cmd_verify(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    t0 = time.perf_counter()
    if args.timeout_s <= 0:
        raise ProbeError("E_INVALID_ARGS", "--timeout-s must be > 0.")
    if args.test_cmd and args.test_log:
        raise ProbeError("E_INVALID_ARGS", "Pass either --test-cmd or --test-log, not both.")
    if args.scan_dir and args.scan_json:
        raise ProbeError("E_INVALID_ARGS", "Pass either --scan-dir or --scan-json, not both.")

    has_any = any(
        [
            args.typecheck_cmd,
            args.test_cmd,
            args.test_log,
            args.dist_dir,
            args.log,
            args.ports,
            args.scan_dir,
            args.scan_json,
        ]
    )
    if not has_any:
        raise ProbeError("E_INVALID_ARGS", "verify requires at least one check option.")

    cwd = validate_path(args.cwd, expect_dir=True)
    checks: dict[str, Any] = {}
    checks_run: list[str] = []
    failed_checks: list[str] = []

    if args.typecheck_cmd:
        checks_run.append("typecheck")
        argv, rc, out, ms = run_safe_argv(args.typecheck_cmd, cwd, args.timeout_s)
        tc_info = parse_typecheck_errors(out, rc)
        passed = rc == 0
        checks["typecheck"] = {
            "status": "pass" if passed else "fail",
            "executable": redact_path(argv[0]),
            "exit_code": rc,
            "elapsed_ms": ms,
            "error_count": tc_info["error_count"],
            "error_lines": tc_info["error_lines"],
        }
        if not passed:
            failed_checks.append("typecheck")

    if args.test_cmd:
        checks_run.append("tests")
        argv, rc, out, ms = run_safe_argv(args.test_cmd, cwd, args.timeout_s)
        counts = parse_test_counts(out)
        passed = rc == 0 and counts["failed"] == 0
        checks["tests"] = {
            "status": "pass" if passed else "fail",
            "source": "command",
            "executable": redact_path(argv[0]),
            "exit_code": rc,
            "elapsed_ms": ms,
            **counts,
        }
        if not passed:
            failed_checks.append("tests")
    elif args.test_log:
        checks_run.append("tests")
        tlog = validate_path(args.test_log, expect_file=True)
        st = os.lstat(tlog)
        if not stat.S_ISREG(st.st_mode):
            raise ProbeError("E_INVALID_ARGS", f"Expected regular file: {redact_path(str(tlog))}")
        if st.st_size > MAX_FILE_BYTES:
            raise ProbeError("E_FILE_TOO_LARGE", f"Test log exceeds {MAX_FILE_BYTES} bytes.")
        content = tlog.read_text(encoding="utf-8", errors="replace")
        counts = parse_test_counts(content)
        passed = counts["failed"] == 0 and counts["total"] > 0
        checks["tests"] = {
            "status": "pass" if passed else "fail",
            "source": "log",
            "input": redact_path(str(tlog)),
            **counts,
        }
        if not passed:
            failed_checks.append("tests")

    if args.dist_dir:
        checks_run.append("dist")
        d_payload, d_code = measure_dist(args.dist_dir, args.max_gzip_kb)
        checks["dist"] = {
            "status": d_payload["status"],
            "file_count": d_payload["file_count"],
            "total_raw_bytes": d_payload["total_raw_bytes"],
            "total_gzip_kb": d_payload["total_gzip_kb"],
            "max_gzip_kb": d_payload["max_gzip_kb"],
            "largest_files": d_payload["largest_files"][:5],
        }
        if d_code != 0:
            failed_checks.append("dist")

    if args.log:
        checks_run.append("log")
        l_payload, l_code = tail_log(
            args.log,
            lines=args.log_lines,
            max_errors=args.max_errors,
            fail_on_error=args.fail_on_log_error,
        )
        checks["log"] = {
            "status": l_payload["status"],
            "tail_lines": l_payload["tail_lines"],
            "error_count": l_payload["error_count"],
            "counts_by_kind": l_payload["counts_by_kind"],
            "error_lines": l_payload["error_lines"][:10],
        }
        if l_code != 0:
            failed_checks.append("log")

    if args.ports:
        checks_run.append("ports")
        p_payload, _ = probe_ports(args.ports, args.host, args.timeout_ms)
        checks["ports"] = {
            "status": "pass",
            "host": p_payload["host"],
            "open_count": p_payload["open_count"],
            "open_ports": p_payload["open_ports"],
            "closed_ports": p_payload["closed_ports"],
        }

    if args.scan_dir or args.scan_json:
        checks_run.append("scan")
        if args.scan_json:
            s_payload, s_code = ingest_scan_json(args.scan_json, fail_on=args.scan_fail_on)
        else:
            s_payload, s_code = run_static_scan(
                args.scan_dir,
                exclude_csv=args.scan_exclude,
                fail_on=args.scan_fail_on,
            )
        checks["scan"] = {
            "status": s_payload["status"],
            "source": s_payload["source"],
            "files_scanned": s_payload["files_scanned"],
            "fail_on": s_payload["fail_on"],
            "total_findings": s_payload["total_findings"],
            "blocking_count": s_payload["blocking_count"],
            "counts_by_severity": s_payload["counts_by_severity"],
            "findings": s_payload["findings"][:10],
        }
        if s_code != 0:
            failed_checks.append("scan")

    passed = len(failed_checks) == 0
    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "command": "verify",
        "status": "pass" if passed else "fail",
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "checks_run": checks_run,
        "failed_checks": failed_checks,
        "checks": checks,
    }
    return payload, 0 if passed else 2


SYMBOLS_SKIP_DIRS = {
    "target",
    ".build",
    "node_modules",
    ".git",
    "DerivedData",
    ".derivedData",
    "__pycache__",
    "build",
    "dist",
}
SYMBOL_EXT_TO_LANG: dict[str, str] = {
    ".rs": "rust",
    ".swift": "swift",
    ".js": "js",
    ".mjs": "js",
    ".ts": "js",
    ".tsx": "js",
    ".py": "py",
}
VALID_SYMBOL_LANGS = ("rust", "swift", "js", "py")

RE_RUST_MOD = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\b")
RE_RUST_STRUCT = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)\b")
RE_RUST_ENUM = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Za-z_][A-Za-z0-9_]*)\b")
RE_RUST_TRAIT = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?trait\s+([A-Za-z_][A-Za-z0-9_]*)\b")
RE_RUST_FN = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:default\s+)?(?:unsafe\s+)?(?:const\s+)?(?:async\s+)?"
    r"(?:extern\s+(?:\"[^\"]*\"\s+)?)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
RE_RUST_IMPL = re.compile(r"^\s*(?:unsafe\s+)?impl(?:\s*<[^>]*>)?\s+(.+?)(?:\s+where\b|\s*\{|$)")

_SWIFT_MODS = (
    r"(?:(?:public|internal|private|fileprivate|open|final|indirect|nonisolated|"
    r"distributed|static|class|override|mutating|nonmutating|convenience|required|"
    r"async|@objc|@[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?)\s+)*"
)
RE_SWIFT_FUNC = re.compile(rf"^\s*{_SWIFT_MODS}func\s+([A-Za-z_][A-Za-z0-9_]*)\b")
RE_SWIFT_TYPE = re.compile(
    rf"^\s*{_SWIFT_MODS}(struct|class|actor|enum|protocol|extension)\s+"
    r"(?!(?:func|var|let|subscript)\b)([A-Za-z_][A-Za-z0-9_.]*)\b"
)

RE_JS_FUNCTION = re.compile(
    r"^\s*(?:export\s+(?:default\s+)?)?(?:declare\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\b"
)
RE_JS_CLASS = re.compile(
    r"^\s*(?:export\s+(?:default\s+)?)?(?:declare\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b"
)
RE_JS_CONST = re.compile(
    r"^\s*(?:export\s+)?const\s+([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:\s*[^=\n]+)?\s*="
)

RE_PY_DEF_CLASS = re.compile(r"^([ \t]*)(?:async\s+)?(def|class)\s+([A-Za-z_][A-Za-z0-9_]*)\b")


def _read_regular_text_nofollow(path: Path, max_bytes: int) -> str | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            os.close(fd)
            return None
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return None
    if len(raw) > max_bytes or b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="replace")


def _strip_generics(text: str) -> str:
    out: list[str] = []
    depth = 0
    for ch in text:
        if ch == "<":
            depth += 1
        elif ch == ">" and depth > 0:
            depth -= 1
        elif depth == 0:
            out.append(ch)
    return re.sub(r"\s+", " ", "".join(out)).strip()


def _mask_c_like_source(text: str, lang: str) -> list[str]:
    """Blank comments and string interiors while preserving exact line boundaries."""
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        if ch == '"' or (lang == "js" and ch == "`"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if text[i + 1] == "\n" else " ")
                    i += 2
                    continue
                if c == quote:
                    out.append(quote)
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue
        if ch == "'":
            if lang == "rust":
                # Only mask single-char literals ('a', '\n'), not lifetimes ('a, 'static).
                if i + 2 < n and text[i + 2] == "'" and text[i + 1] != "\n":
                    out.append("' '")
                    i += 3
                    continue
                if i + 3 < n and text[i + 1] == "\\" and text[i + 3] == "'":
                    out.append("'  '")
                    i += 4
                    continue
                out.append(ch)
                i += 1
                continue
            if lang == "js":
                out.append(ch)
                i += 1
                while i < n:
                    c = text[i]
                    if c == "\\" and i + 1 < n:
                        out.append(" ")
                        out.append("\n" if text[i + 1] == "\n" else " ")
                        i += 2
                        continue
                    if c == "'":
                        out.append("'")
                        i += 1
                        break
                    out.append("\n" if c == "\n" else " ")
                    i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out).splitlines()


def _find_brace_end_line(
    masked_lines: list[str],
    start_idx: int,
    *,
    single_line_if_no_brace: bool = False,
) -> int:
    total = len(masked_lines)
    depth = 0
    seen_open = False
    max_sig_scan = min(total, start_idx + 25)

    for idx in range(start_idx, total):
        line = masked_lines[idx]
        for ch in line:
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                if seen_open:
                    depth -= 1
                    if depth <= 0:
                        return idx + 1
                elif idx > start_idx:
                    return start_idx + 1
            elif ch == ";" and not seen_open:
                return idx + 1
        if not seen_open:
            stripped = line.strip()
            continues = stripped.endswith(("=", "=>", "(", "[", ",", ":", "?", "->", "{", "\\")) or stripped.endswith(
                " where"
            )
            if single_line_if_no_brace and not continues:
                return idx + 1
            if idx + 1 < total:
                next_stripped = masked_lines[idx + 1].strip()
                if not continues and not next_stripped.startswith(("{", "->", "where", ",", ")")):
                    return idx + 1
            if idx + 1 >= max_sig_scan:
                return start_idx + 1
    return total


def _extract_rust_symbols(text: str, rel_file: str) -> list[dict[str, Any]]:
    masked = _mask_c_like_source(text, "rust")
    symbols: list[dict[str, Any]] = []
    for idx, line in enumerate(masked):
        if not line.strip():
            continue
        match_kind = ""
        name = ""
        m = RE_RUST_FN.match(line)
        if m:
            match_kind, name = "fn", m.group(1)
        elif m := RE_RUST_STRUCT.match(line):
            match_kind, name = "struct", m.group(1)
        elif m := RE_RUST_ENUM.match(line):
            match_kind, name = "enum", m.group(1)
        elif m := RE_RUST_TRAIT.match(line):
            match_kind, name = "trait", m.group(1)
        elif m := RE_RUST_MOD.match(line):
            match_kind, name = "mod", m.group(1)
        elif m := RE_RUST_IMPL.match(line):
            match_kind = "impl"
            name = _strip_generics(m.group(1).rstrip("{").strip())
        if match_kind and name:
            end_line = _find_brace_end_line(masked, idx)
            symbols.append(
                {
                    "file": rel_file,
                    "lang": "rust",
                    "kind": match_kind,
                    "name": name,
                    "start_line": idx + 1,
                    "end_line": end_line,
                }
            )
    return symbols


def _extract_swift_symbols(text: str, rel_file: str) -> list[dict[str, Any]]:
    masked = _mask_c_like_source(text, "swift")
    symbols: list[dict[str, Any]] = []
    for idx, line in enumerate(masked):
        if not line.strip():
            continue
        match_kind = ""
        name = ""
        m = RE_SWIFT_FUNC.match(line)
        if m:
            match_kind, name = "func", m.group(1)
        elif m := RE_SWIFT_TYPE.match(line):
            match_kind, name = m.group(1), m.group(2)
        if match_kind and name:
            end_line = _find_brace_end_line(masked, idx)
            symbols.append(
                {
                    "file": rel_file,
                    "lang": "swift",
                    "kind": match_kind,
                    "name": name,
                    "start_line": idx + 1,
                    "end_line": end_line,
                }
            )
    return symbols


def _extract_js_symbols(text: str, rel_file: str) -> list[dict[str, Any]]:
    masked = _mask_c_like_source(text, "js")
    symbols: list[dict[str, Any]] = []
    for idx, line in enumerate(masked):
        if not line.strip():
            continue
        match_kind = ""
        name = ""
        single_line = False
        m = RE_JS_FUNCTION.match(line)
        if m:
            match_kind, name = "function", m.group(1)
        elif m := RE_JS_CLASS.match(line):
            match_kind, name = "class", m.group(1)
        elif m := RE_JS_CONST.match(line):
            match_kind, name = "const", m.group(1)
            single_line = True
        if match_kind and name:
            end_line = _find_brace_end_line(masked, idx, single_line_if_no_brace=single_line)
            symbols.append(
                {
                    "file": rel_file,
                    "lang": "js",
                    "kind": match_kind,
                    "name": name,
                    "start_line": idx + 1,
                    "end_line": end_line,
                }
            )
    return symbols


def _extract_python_symbols_fallback(text: str, rel_file: str) -> list[dict[str, Any]]:
    lines = text.splitlines()
    total = len(lines)
    symbols: list[dict[str, Any]] = []
    for idx, line in enumerate(lines):
        m = RE_PY_DEF_CLASS.match(line)
        if not m:
            continue
        base_indent = len(m.group(1).expandtabs(4))
        kind = m.group(2)
        name = m.group(3)
        end_idx = idx
        for j in range(idx + 1, total):
            cur = lines[j]
            stripped = cur.strip()
            if not stripped:
                continue
            indent = len(cur[: len(cur) - len(cur.lstrip(" \t"))].expandtabs(4))
            if indent <= base_indent:
                break
            end_idx = j
        symbols.append(
            {
                "file": rel_file,
                "lang": "py",
                "kind": kind,
                "name": name,
                "start_line": idx + 1,
                "end_line": end_idx + 1,
            }
        )
    return symbols


def _extract_python_symbols(text: str, rel_file: str) -> list[dict[str, Any]]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return _extract_python_symbols_fallback(text, rel_file)

    symbols: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            kind = "def"
        elif isinstance(node, ast.ClassDef):
            kind = "class"
        else:
            continue
        start_line = int(node.lineno)
        end_line = int(node.end_lineno or start_line)
        symbols.append(
            {
                "file": rel_file,
                "lang": "py",
                "kind": kind,
                "name": node.name,
                "start_line": start_line,
                "end_line": max(start_line, end_line),
            }
        )
    return symbols


def index_symbols(
    root_arg: str,
    query: str = "",
    lang_spec: str = "",
    limit: int = 60,
) -> tuple[dict[str, Any], int]:
    t0 = time.perf_counter()
    if limit < 1:
        raise ProbeError("E_INVALID_ARGS", "--limit must be >= 1.")
    root = validate_path(root_arg, expect_dir=True)

    if lang_spec.strip():
        allowed_langs: set[str] = set()
        for raw in lang_spec.split(","):
            norm = raw.strip().lower()
            if not norm:
                continue
            if norm not in VALID_SYMBOL_LANGS:
                raise ProbeError(
                    "E_INVALID_ARGS",
                    f"Unsupported --lang value '{norm}'. Allowed: {','.join(VALID_SYMBOL_LANGS)}.",
                )
            allowed_langs.add(norm)
        if not allowed_langs:
            allowed_langs = set(VALID_SYMBOL_LANGS)
    else:
        allowed_langs = set(VALID_SYMBOL_LANGS)

    extractors = {
        "rust": _extract_rust_symbols,
        "swift": _extract_swift_symbols,
        "js": _extract_js_symbols,
        "py": _extract_python_symbols,
    }
    query_lower = query.strip().lower()

    skipped_dirs = 0
    skipped_symlinks = 0
    files_scanned = 0
    matched: list[dict[str, Any]] = []

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in SYMBOLS_SKIP_DIRS:
                skipped_dirs += 1
                continue
            child = dp / d
            try:
                st = os.lstat(child)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                skipped_symlinks += 1
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for f in sorted(filenames):
            child = dp / f
            try:
                st = os.lstat(child)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                skipped_symlinks += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            lang = SYMBOL_EXT_TO_LANG.get(child.suffix.lower())
            if not lang or lang not in allowed_langs:
                continue
            text = _read_regular_text_nofollow(child, MAX_SCAN_FILE_BYTES)
            if text is None:
                continue
            files_scanned += 1
            rel_file = os.path.relpath(child, root).replace(os.sep, "/")
            for sym in extractors[lang](text, rel_file):
                if query_lower and query_lower not in sym["name"].lower():
                    continue
                matched.append(sym)

    matched.sort(key=lambda s: (s["file"], s["start_line"], s["kind"], s["name"]))
    total_matched = len(matched)
    truncated = total_matched > limit

    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "command": "symbols",
        "status": "pass",
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "root": redact_path(str(root)),
        "query": query,
        "langs": sorted(allowed_langs),
        "limit": limit,
        "files_scanned": files_scanned,
        "skipped_dirs": skipped_dirs,
        "skipped_symlinks": skipped_symlinks,
        "total_matched": total_matched,
        "truncated": truncated,
        "symbols": matched[:limit],
    }
    return payload, 0


def _telemetry_percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return round(sorted_vals[idx], 2)


def _redact_obj(val: Any) -> Any:
    if isinstance(val, str):
        return redact_text(val)
    if isinstance(val, dict):
        return {redact_text(str(k)): _redact_obj(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_redact_obj(item) for item in val]
    return val


def cmd_telemetry(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    t0 = time.perf_counter()
    since_hours = float(args.since_hours)
    if not math.isfinite(since_hours) or since_hours <= 0:
        raise ProbeError("E_INVALID_ARGS", "--since-hours must be > 0.")

    now_ms = int(time.time() * 1000)
    cutoff_ms = now_ms - int(since_hours * 3600.0 * 1000.0)
    files_to_read: list[Path] = []
    dir_display = ""

    if args.input:
        path = validate_path(args.input, expect_file=True)
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            raise ProbeError("E_INVALID_ARGS", f"Expected regular file: {redact_path(str(path))}")
        if st.st_size > MAX_FILE_BYTES:
            raise ProbeError("E_FILE_TOO_LARGE", f"Telemetry file exceeds {MAX_FILE_BYTES} byte limit.")
        files_to_read.append(path)
        dir_display = redact_path(str(path))
    else:
        raw_dir = args.dir or DEFAULT_TELEMETRY_DIR
        if not raw_dir or "\x00" in raw_dir:
            raise ProbeError("E_INVALID_ARGS", "--dir must be non-empty.")
        if has_traversal_segment(raw_dir):
            raise ProbeError("E_PATH_TRAVERSAL", f"Path traversal '..' rejected: {redact_path(raw_dir)}")
        dir_path = Path(raw_dir).expanduser()
        dir_display = redact_path(str(dir_path))
        try:
            st = os.lstat(dir_path)
        except FileNotFoundError:
            empty_payload = {
                "schema_version": SCHEMA_VERSION,
                "tool": TOOL_NAME,
                "command": "telemetry",
                "ok": True,
                "status": "no_data",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "dir": dir_display,
                "since_hours": since_hours,
                "files_read": 0,
                "parse_errors": 0,
                "total_events": 0,
                "counts_by_source": {},
                "counts_by_kind": {},
                "open_p50_ms": 0.0,
                "open_p95_ms": 0.0,
                "open_p99_ms": 0.0,
                "hitch_count": 0,
                "hitch_max_ms": 0.0,
                "hitches_by_screen": {},
                "crash_count": 0,
                "hang_count": 0,
                "mem_peak_mb": 0.0,
                "error_rate": 0.0,
                "top_error_codes": [],
                "findings": [],
            }
            if args.trace_id:
                empty_payload["trace_id"] = redact_text(args.trace_id)
                empty_payload["trace_spans"] = []
            return empty_payload, 0
        except OSError as exc:
            raise ProbeError("E_IO_ERROR", f"Cannot access telemetry dir: {redact_text(str(exc))}")

        if stat.S_ISLNK(st.st_mode):
            raise ProbeError("E_SYMLINK", f"Symlink path rejected: {dir_display}")
        resolved_dir = dir_path.resolve()
        if not resolved_dir.is_dir():
            raise ProbeError("E_INVALID_ARGS", f"Expected directory: {dir_display}")

        cutoff_date = datetime.fromtimestamp(cutoff_ms / 1000.0, tz=timezone.utc).date() - timedelta(days=1)
        for entry in sorted(resolved_dir.iterdir(), key=lambda p: p.name):
            m = TELEMETRY_FILE_RE.match(entry.name)
            if not m:
                continue
            try:
                file_date = datetime.strptime(m.group(1), "%Y-%m-%d").date()
            except ValueError:
                continue
            if file_date < cutoff_date:
                continue
            try:
                est = os.lstat(entry)
            except OSError:
                continue
            if stat.S_ISLNK(est.st_mode) or not stat.S_ISREG(est.st_mode):
                continue
            if est.st_size > MAX_FILE_BYTES:
                raise ProbeError(
                    "E_FILE_TOO_LARGE",
                    f"Telemetry file exceeds {MAX_FILE_BYTES} byte limit: {redact_path(str(entry))}",
                )
            files_to_read.append(entry)

    parse_errors = 0
    total_events = 0
    counts_by_source: Counter[str] = Counter()
    counts_by_kind: Counter[str] = Counter()
    open_durations: list[float] = []
    hitch_count = 0
    hitch_max_ms = 0.0
    hitches_by_screen: Counter[str] = Counter()
    crash_count = 0
    hang_count = 0
    mem_peak_mb = 0.0
    error_count = 0
    error_codes: Counter[str] = Counter()
    disconnect_ts_ms: list[float] = []
    trace_spans: list[dict[str, Any]] = []

    for fpath in files_to_read:
        with fpath.open("r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    ev = json.loads(stripped)
                except json.JSONDecodeError:
                    parse_errors += 1
                    continue
                if not isinstance(ev, dict):
                    parse_errors += 1
                    continue
                ts_ms = ev.get("ts_ms")
                if not isinstance(ts_ms, (int, float)) or isinstance(ts_ms, bool):
                    parse_errors += 1
                    continue
                if float(ts_ms) < cutoff_ms:
                    continue
                if args.source and ev.get("source") != args.source:
                    continue
                if args.kind and ev.get("kind") != args.kind:
                    continue
                if args.trace_id and ev.get("trace_id") != args.trace_id:
                    continue

                total_events += 1
                source = str(ev.get("source") or "unknown")
                kind = str(ev.get("kind") or "unknown")
                counts_by_source[source] += 1
                counts_by_kind[kind] += 1

                dur = ev.get("duration_ms")
                dur_val = float(dur) if isinstance(dur, (int, float)) and not isinstance(dur, bool) and dur >= 0 else None

                if kind == "session.open" and dur_val is not None:
                    open_durations.append(dur_val)
                elif kind == "ui.hitch":
                    hitch_count += 1
                    if dur_val is not None and dur_val > hitch_max_ms:
                        hitch_max_ms = dur_val
                    extra = ev.get("extra") if isinstance(ev.get("extra"), dict) else {}
                    screen = redact_text(str(extra.get("screen") or "unknown"))[:80]
                    hitches_by_screen[screen] += 1
                elif kind == "crash.mx":
                    crash_count += 1
                elif kind == "hang.mx":
                    hang_count += 1
                elif kind == "mem.sample":
                    val = ev.get("value")
                    b_val = ev.get("bytes")
                    mem_mb: float | None = None
                    if isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 0:
                        mem_mb = float(val)
                    elif isinstance(b_val, (int, float)) and not isinstance(b_val, bool) and b_val >= 0:
                        mem_mb = float(b_val) / (1024.0 * 1024.0)
                    if mem_mb is not None and mem_mb > mem_peak_mb:
                        mem_peak_mb = mem_mb
                elif kind == "net.disconnect":
                    disconnect_ts_ms.append(float(ts_ms))

                level = str(ev.get("level") or "")
                status_val = ev.get("status")
                is_err = (
                    level == "error"
                    or kind in ("error.app", "net.http_err", "crash.mx", "hang.mx")
                    or (isinstance(status_val, (int, float)) and not isinstance(status_val, bool) and status_val >= 400)
                )
                if is_err:
                    error_count += 1
                    raw_code = ev.get("code")
                    if isinstance(raw_code, str) and raw_code.strip():
                        error_codes[redact_text(raw_code.strip())[:80]] += 1

                if args.trace_id:
                    span: dict[str, Any] = {
                        "ts_ms": ts_ms,
                        "source": source,
                        "kind": kind,
                        "level": level or "info",
                    }
                    if dur_val is not None:
                        span["duration_ms"] = dur_val
                    if status_val is not None:
                        span["status"] = status_val
                    if ev.get("code"):
                        span["code"] = redact_text(str(ev.get("code")))[:80]
                    if ev.get("transport"):
                        span["transport"] = str(ev.get("transport"))
                    if isinstance(ev.get("extra"), dict) and ev["extra"]:
                        span["extra"] = _redact_obj(ev["extra"])
                    trace_spans.append(span)

    open_durations.sort()
    open_p50_ms = _telemetry_percentile(open_durations, 50.0)
    open_p95_ms = _telemetry_percentile(open_durations, 95.0)
    open_p99_ms = _telemetry_percentile(open_durations, 99.0)
    hitch_max_ms = round(hitch_max_ms, 2)
    mem_peak_mb = round(mem_peak_mb, 2)
    error_rate = round(error_count / total_events, 4) if total_events > 0 else 0.0
    top_error_codes = [{"code": code, "count": cnt} for code, cnt in error_codes.most_common(10)]

    disconnect_ts_ms.sort()
    max_disconnect_60s = 0
    left = 0
    for right, r_ts in enumerate(disconnect_ts_ms):
        while r_ts - disconnect_ts_ms[left] > 60000.0:
            left += 1
        win_cnt = right - left + 1
        if win_cnt > max_disconnect_60s:
            max_disconnect_60s = win_cnt

    findings: list[dict[str, str]] = []
    if crash_count > 0 or hang_count > 0:
        findings.append({
            "severity": "P0",
            "rule": "CRASH_OR_HANG_DETECTED",
            "detail": f"Detected {crash_count} crash(es) and {hang_count} hang(s) in telemetry window.",
        })
    hitch_rate_hr = hitch_count / since_hours
    if hitch_rate_hr >= 10.0 or hitch_max_ms >= 250.0:
        findings.append({
            "severity": "P1",
            "rule": "HITCH_STORM",
            "detail": f"UI hitches: {hitch_count} ({hitch_rate_hr:.2f}/hr, max={hitch_max_ms}ms).",
        })
    if open_p95_ms >= 800.0:
        findings.append({
            "severity": "P1",
            "rule": "SLOW_SESSION_OPEN",
            "detail": f"session.open p95={open_p95_ms}ms exceeds 800ms threshold.",
        })
    if mem_peak_mb >= 350.0:
        findings.append({
            "severity": "P1",
            "rule": "HIGH_MEMORY_FOOTPRINT",
            "detail": f"Peak memory {mem_peak_mb}MB exceeds 350MB threshold.",
        })
    if max_disconnect_60s >= 5:
        findings.append({
            "severity": "P1",
            "rule": "RECONNECT_STORM",
            "detail": f"Peak 60s window saw {max_disconnect_60s} net.disconnect events (threshold: 5).",
        })
    if error_rate >= 0.05 and error_count >= 5:
        findings.append({
            "severity": "P2",
            "rule": "SILENT_ERROR_SPIKE",
            "detail": f"Error rate {error_rate:.4f} ({error_count}/{total_events}) exceeds 0.05.",
        })

    threshold = TELEMETRY_FAIL_RANK[args.fail_on]
    breached = any(TELEMETRY_FINDING_RANK[f["severity"]] >= threshold for f in findings)
    status = "no_data" if total_events == 0 else ("anomaly" if findings else "ok")

    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "command": "telemetry",
        "ok": True,
        "status": status,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "dir": dir_display,
        "since_hours": since_hours,
        "files_read": len(files_to_read),
        "parse_errors": parse_errors,
        "total_events": total_events,
        "counts_by_source": dict(counts_by_source),
        "counts_by_kind": dict(counts_by_kind),
        "open_p50_ms": open_p50_ms,
        "open_p95_ms": open_p95_ms,
        "open_p99_ms": open_p99_ms,
        "hitch_count": hitch_count,
        "hitch_max_ms": hitch_max_ms,
        "hitches_by_screen": dict(hitches_by_screen),
        "crash_count": crash_count,
        "hang_count": hang_count,
        "mem_peak_mb": mem_peak_mb,
        "error_rate": error_rate,
        "top_error_codes": top_error_codes,
        "findings": findings,
    }
    if args.trace_id:
        trace_spans.sort(key=lambda s: float(s["ts_ms"]))
        payload["trace_id"] = redact_text(args.trace_id)
        payload["trace_spans"] = trace_spans

    return payload, 2 if breached else 0


def _read_regular_file_text_nofollow(path: Path) -> str:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise ProbeError("E_SYMLINK", f"Symlink path rejected: {redact_path(str(path))}")
    if not stat.S_ISREG(st.st_mode):
        raise ProbeError("E_INVALID_ARGS", f"Expected regular file: {redact_path(str(path))}")
    if st.st_size > MAX_FILE_BYTES:
        raise ProbeError("E_FILE_TOO_LARGE", f"Telemetry file exceeds {MAX_FILE_BYTES} byte limit.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError as exc:
        raise ProbeError("E_IO_ERROR", f"Cannot read telemetry file: {redact_text(str(exc))}")


def _extract_event_duration_ms(ev: dict[str, Any]) -> float | None:
    extra = ev.get("extra") if isinstance(ev.get("extra"), dict) else {}
    for candidate in (
        ev.get("duration_ms"),
        extra.get("duration_ms"),
        extra.get("hang_ms"),
        extra.get("max_hang_ms"),
    ):
        if isinstance(candidate, (int, float)) and not isinstance(candidate, bool) and math.isfinite(candidate) and candidate >= 0:
            return float(candidate)
    return None


def _extract_event_delta_mb(ev: dict[str, Any]) -> float | None:
    extra = ev.get("extra") if isinstance(ev.get("extra"), dict) else {}
    for candidate in (
        ev.get("delta_mb"),
        ev.get("mem_delta_mb"),
        extra.get("delta_mb"),
        extra.get("mem_delta_mb"),
    ):
        if isinstance(candidate, (int, float)) and not isinstance(candidate, bool) and math.isfinite(candidate):
            return float(candidate)
    for b_cand in (ev.get("delta_bytes"), extra.get("delta_bytes")):
        if isinstance(b_cand, (int, float)) and not isinstance(b_cand, bool) and math.isfinite(b_cand):
            return float(b_cand) / (1024.0 * 1024.0)
    return None


def _load_hang_gate_events(args: argparse.Namespace) -> tuple[list[dict[str, Any]], int, str, str]:
    events: list[dict[str, Any]] = []
    parse_errors = 0
    if args.input:
        path = validate_path(args.input, expect_file=True)
        display = redact_path(str(path))
        raw = _read_regular_file_text_nofollow(path)
        stripped = raw.strip()
        if not stripped:
            return [], 0, display, "jsonl"
        # Try whole-file JSON first (array or /api/telemetry/events envelope)
        if stripped[0] == "[" or (stripped[0] == "{" and "\n" not in stripped):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ProbeError("E_INVALID_JSON", f"Malformed telemetry JSON: {redact_text(str(exc))}")
            if isinstance(parsed, list):
                for item in parsed:
                    if isinstance(item, dict):
                        events.append(item)
                    else:
                        parse_errors += 1
                return events, parse_errors, display, "json_array"
            if isinstance(parsed, dict):
                for key in ("events", "items", "data"):
                    if isinstance(parsed.get(key), list):
                        for item in parsed[key]:
                            if isinstance(item, dict):
                                events.append(item)
                            else:
                                parse_errors += 1
                        return events, parse_errors, display, "json_envelope"
                return [parsed], 0, display, "jsonl"
        # Multi-line: try envelope JSON first if valid dict with events/items/data
        if stripped[0] == "{":
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                for key in ("events", "items", "data"):
                    if isinstance(parsed.get(key), list):
                        for item in parsed[key]:
                            if isinstance(item, dict):
                                events.append(item)
                            else:
                                parse_errors += 1
                        return events, parse_errors, display, "json_envelope"
                return [parsed], 0, display, "jsonl"
        # Fallback: NDJSON / JSONL
        for raw_line in raw.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                parse_errors += 1
                continue
            if isinstance(item, dict):
                events.append(item)
            else:
                parse_errors += 1
        if not events and parse_errors > 0:
            raise ProbeError("E_INVALID_JSON", "Telemetry file contains zero valid JSON event objects.")
        return events, parse_errors, display, "jsonl"

    raw_dir = args.dir or DEFAULT_TELEMETRY_DIR
    if not raw_dir or "\x00" in raw_dir:
        raise ProbeError("E_INVALID_ARGS", "--dir must be non-empty.")
    if has_traversal_segment(raw_dir):
        raise ProbeError("E_PATH_TRAVERSAL", f"Path traversal '..' rejected: {redact_path(raw_dir)}")
    dir_path = Path(raw_dir).expanduser()
    display = redact_path(str(dir_path))
    try:
        st = os.lstat(dir_path)
    except FileNotFoundError:
        return [], 0, display, "dir"
    except OSError as exc:
        raise ProbeError("E_IO_ERROR", f"Cannot access telemetry dir: {redact_text(str(exc))}")
    if stat.S_ISLNK(st.st_mode):
        raise ProbeError("E_SYMLINK", f"Symlink path rejected: {display}")
    resolved_dir = dir_path.resolve()
    if not resolved_dir.is_dir():
        raise ProbeError("E_INVALID_ARGS", f"Expected directory: {display}")

    since_hours = float(args.since_hours) if args.since_hours > 0 else 24.0
    cutoff_ms = int(time.time() * 1000) - int(since_hours * 3600.0 * 1000.0)
    cutoff_date = datetime.fromtimestamp(cutoff_ms / 1000.0, tz=timezone.utc).date() - timedelta(days=1)
    for entry in sorted(resolved_dir.iterdir(), key=lambda p: p.name):
        m = TELEMETRY_FILE_RE.match(entry.name)
        if not m:
            continue
        try:
            file_date = datetime.strptime(m.group(1), "%Y-%m-%d").date()
        except ValueError:
            continue
        if file_date < cutoff_date:
            continue
        try:
            est = os.lstat(entry)
        except OSError:
            continue
        if stat.S_ISLNK(est.st_mode) or not stat.S_ISREG(est.st_mode):
            continue
        raw = _read_regular_file_text_nofollow(entry)
        for raw_line in raw.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                parse_errors += 1
                continue
            if isinstance(item, dict):
                events.append(item)
            else:
                parse_errors += 1
    return events, parse_errors, display, "dir"


_HANG_DURATION_KINDS = frozenset({
    "hang.mx",
    "ui.hitch",
    "main.hang",
    "frame.stall",
    "history.prepend",
    "scroll.prepend",
})


def cmd_hang_gate(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    t0 = time.perf_counter()
    max_hang_ms = float(args.max_hang_ms)
    max_delta_mb_limit = float(args.max_delta_mb)
    since_hours = float(args.since_hours)
    if not math.isfinite(max_hang_ms) or max_hang_ms <= 0:
        raise ProbeError("E_INVALID_ARGS", "--max-hang-ms must be a finite number > 0.")
    if not math.isfinite(max_delta_mb_limit) or max_delta_mb_limit <= 0:
        raise ProbeError("E_INVALID_ARGS", "--max-delta-mb must be a finite number > 0.")
    if not math.isfinite(since_hours) or since_hours < 0:
        raise ProbeError("E_INVALID_ARGS", "--since-hours must be a finite number >= 0.")

    raw_events, parse_errors, source_path, fmt = _load_hang_gate_events(args)
    cutoff_ms: float | None = None
    if since_hours > 0:
        cutoff_ms = float(int(time.time() * 1000) - int(since_hours * 3600.0 * 1000.0))

    total_events = 0
    hang_mx_count = 0
    hitch_hang_count = 0
    hang_samples: list[float] = []
    max_delta_mb = 0.0
    mem_samples_by_source: dict[str, list[float]] = defaultdict(list)
    mem_samples_by_session: dict[tuple[str, str], list[float]] = defaultdict(list)
    mem_samples_by_trace: dict[tuple[str, str], list[float]] = defaultdict(list)
    violations: list[dict[str, Any]] = []

    for ev in raw_events:
        ts_ms = ev.get("ts_ms")
        if cutoff_ms is not None and isinstance(ts_ms, (int, float)) and not isinstance(ts_ms, bool):
            if float(ts_ms) < cutoff_ms:
                continue
        if args.source and ev.get("source") != args.source:
            continue

        total_events += 1
        source = str(ev.get("source") or "unknown")
        kind = str(ev.get("kind") or "unknown")
        dur_ms = _extract_event_duration_ms(ev)
        is_hang_kind = kind in _HANG_DURATION_KINDS or kind.startswith("hang.")

        if kind == "hang.mx":
            hang_mx_count += 1
            if dur_ms is not None:
                hang_samples.append(dur_ms)
            violations.append({
                "rule_id": "HANG_MX_DETECTED",
                "severity": "P0",
                "kind": redact_text(kind)[:80],
                "measured": round(dur_ms, 2) if dur_ms is not None else 1,
                "threshold": 0,
                "detail": redact_text(
                    f"MetricKit hang.mx detected (source={source}"
                    + (f", duration_ms={dur_ms:.2f}" if dur_ms is not None else "")
                    + ")."
                ),
            })
        elif is_hang_kind and dur_ms is not None:
            hang_samples.append(dur_ms)
            if dur_ms >= max_hang_ms:
                hitch_hang_count += 1
                violations.append({
                    "rule_id": "HANG_DURATION_EXCEEDED",
                    "severity": "P1",
                    "kind": redact_text(kind)[:80],
                    "measured": round(dur_ms, 2),
                    "threshold": max_hang_ms,
                    "detail": redact_text(
                        f"{kind} duration {dur_ms:.2f}ms >= {max_hang_ms:.2f}ms threshold (source={source})."
                    ),
                })

        explicit_delta = _extract_event_delta_mb(ev)
        if explicit_delta is not None and explicit_delta > max_delta_mb:
            max_delta_mb = explicit_delta

        if kind == "mem.sample":
            val = ev.get("value")
            mb_val = ev.get("mb")
            b_val = ev.get("bytes")
            mem_mb: float | None = None
            if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val) and val >= 0:
                mem_mb = float(val)
            elif isinstance(mb_val, (int, float)) and not isinstance(mb_val, bool) and math.isfinite(mb_val) and mb_val >= 0:
                mem_mb = float(mb_val)
            elif isinstance(b_val, (int, float)) and not isinstance(b_val, bool) and math.isfinite(b_val) and b_val >= 0:
                mem_mb = float(b_val) / (1024.0 * 1024.0)
            if mem_mb is not None:
                mem_samples_by_source[source].append(mem_mb)
                extra = ev.get("extra") if isinstance(ev.get("extra"), dict) else {}
                sess_id = ev.get("session_id") or extra.get("session_id")
                trace_id = ev.get("trace_id")
                if isinstance(sess_id, str) and sess_id:
                    mem_samples_by_session[(source, sess_id)].append(mem_mb)
                elif isinstance(trace_id, str) and trace_id:
                    mem_samples_by_trace[(source, trace_id)].append(mem_mb)

    grouped_mem_checked = False
    for vals in mem_samples_by_session.values():
        if len(vals) >= 2:
            grouped_mem_checked = True
            delta = max(vals) - min(vals)
            if delta > max_delta_mb:
                max_delta_mb = delta
    for vals in mem_samples_by_trace.values():
        if len(vals) >= 2:
            grouped_mem_checked = True
            delta = max(vals) - min(vals)
            if delta > max_delta_mb:
                max_delta_mb = delta
    if not grouped_mem_checked:
        for vals in mem_samples_by_source.values():
            if len(vals) >= 2:
                delta = max(vals) - min(vals)
                if delta > max_delta_mb:
                    max_delta_mb = delta

    hang_samples.sort()
    p95_hang_ms = _telemetry_percentile(hang_samples, 95.0)
    max_hang_ms_seen = round(hang_samples[-1], 2) if hang_samples else 0.0
    max_delta_mb = round(max_delta_mb, 2)
    hang_count = hang_mx_count + hitch_hang_count

    if max_delta_mb >= max_delta_mb_limit:
        violations.append({
            "rule_id": "MEMORY_SPIKE_EXCEEDED",
            "severity": "P1",
            "kind": "mem.delta",
            "measured": max_delta_mb,
            "threshold": max_delta_mb_limit,
            "detail": f"Memory delta {max_delta_mb:.2f} MB >= {max_delta_mb_limit:.2f} MB limit.",
        })

    ok = not violations
    if total_events == 0:
        status = "no_data"
    else:
        status = "pass" if ok else "fail"

    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "command": "hang-gate",
        "ok": ok,
        "status": status,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "source_path": source_path,
        "format": fmt,
        "total_events": total_events,
        "parse_errors": parse_errors,
        "hang_count": hang_count,
        "hang_mx_count": hang_mx_count,
        "hitch_hang_count": hitch_hang_count,
        "p95_hang_ms": p95_hang_ms,
        "max_hang_ms": max_hang_ms_seen,
        "max_delta_mb": max_delta_mb,
        "thresholds": {
            "max_hang_ms": max_hang_ms,
            "max_delta_mb": max_delta_mb_limit,
        },
        "violations": violations,
    }
    return payload, 0 if ok else 2


def cmd_symbols(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    return index_symbols(args.root, args.query, args.lang, args.limit)


def emit_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))


def emit_error(code: str, message: str, use_json: bool) -> int:
    if use_json:
        emit_json(
            {
                "schema_version": SCHEMA_VERSION,
                "tool": TOOL_NAME,
                "status": "error",
                "error_code": code,
                "error": redact_text(message),
            }
        )
    else:
        print(f"ERROR [{code}]: {redact_text(message)}", file=sys.stderr)
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="session_probe.py",
        description="Deterministic stdlib --json probe CLI for dist budgets, ports, repo trees, and session telemetry.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_dist = sub.add_parser("dist", help="Measure dist/ raw and gzip bundle size budget.")
    p_dist.add_argument("--target", required=True, help="Path to build output directory.")
    p_dist.add_argument("--max-gzip-kb", type=float, default=250.0, help="Max allowed total gzip KB (default: 250).")
    p_dist.add_argument("--json", action="store_true", help="Emit compact JSON output.")

    p_ports = sub.add_parser("ports", help="Probe TCP ports via stdlib socket.")
    p_ports.add_argument("--ports", required=True, help="Comma-separated port list (e.g. 4173,5173,8787).")
    p_ports.add_argument("--host", default="127.0.0.1", help="Target host (default: 127.0.0.1).")
    p_ports.add_argument("--timeout-ms", type=int, default=150, help="Connect timeout in ms (default: 150).")
    p_ports.add_argument("--json", action="store_true", help="Emit compact JSON output.")

    p_tree = sub.add_parser("tree", help="Summarize directory tree, extensions, and largest files.")
    p_tree.add_argument("--target", required=True, help="Root directory to inspect.")
    p_tree.add_argument("--max-depth", type=int, default=3, help="Max directory depth (default: 3).")
    p_tree.add_argument("--ext", default="", help="Optional comma-separated extensions (e.g. .ts,.js,.md).")
    p_tree.add_argument("--top", type=int, default=10, help="Largest files Top-N (default: 10).")
    p_tree.add_argument("--json", action="store_true", help="Emit compact JSON output.")

    p_symbols = sub.add_parser("symbols", help="Index named symbols across Rust/Swift/JS/TS/Python files.")
    p_symbols.add_argument("--root", required=True, help="Root directory to index.")
    p_symbols.add_argument("--query", default="", help="Optional case-insensitive symbol name substring.")
    p_symbols.add_argument(
        "--lang",
        default="",
        help="Optional comma-separated languages: rust,swift,js,py.",
    )
    p_symbols.add_argument("--limit", type=int, default=60, help="Max matched symbols to emit (default: 60).")
    p_symbols.add_argument("--json", action="store_true", help="Emit compact JSON output.")

    p_session = sub.add_parser("session", help="Parse Antigravity transcript or PobBot session/audit logs.")
    p_session.add_argument("--input", required=True, help="Path to .jsonl or .json session/audit file.")
    p_session.add_argument("--json", action="store_true", help="Emit compact JSON output.")

    p_log = sub.add_parser("log-tail", help="Tail a log file and extract redacted error lines.")
    p_log.add_argument("--input", required=True, help="Path to log file.")
    p_log.add_argument("--lines", type=int, default=200, help="Trailing lines to inspect (default: 200).")
    p_log.add_argument("--max-errors", type=int, default=20, help="Max error lines to emit (default: 20).")
    p_log.add_argument("--fail-on-error", action="store_true", help="Exit 2 if any error line is found.")
    p_log.add_argument("--ports", default="", help="Optional comma-separated TCP ports to probe.")
    p_log.add_argument("--host", default="127.0.0.1", help="Target host for --ports (default: 127.0.0.1).")
    p_log.add_argument("--timeout-ms", type=int, default=150, help="Port probe timeout in ms (default: 150).")
    p_log.add_argument("--json", action="store_true", help="Emit compact JSON output.")

    p_scan = sub.add_parser("scan", help="Run lightweight static scan or ingest security-static-scan JSON.")
    p_scan.add_argument("--target", default="", help="Source directory to scan.")
    p_scan.add_argument("--scan-json", default="", help="Path to security-static-scan --json output file.")
    p_scan.add_argument("--exclude", default="", help="Comma-separated glob patterns to exclude.")
    p_scan.add_argument(
        "--fail-on",
        default="high",
        choices=("none", "low", "medium", "high"),
        help="Blocking severity threshold (default: high).",
    )
    p_scan.add_argument("--max-findings", type=int, default=50, help="Max findings to emit (default: 50).")
    p_scan.add_argument("--json", action="store_true", help="Emit compact JSON output.")

    p_verify = sub.add_parser("verify", help="Run unified deterministic acceptance gate (typecheck/tests/dist/log/scan).")
    p_verify.add_argument("--cwd", default=".", help="Working directory for command checks (default: .).")
    p_verify.add_argument("--timeout-s", type=int, default=120, help="Per-command timeout in seconds (default: 120).")
    p_verify.add_argument("--typecheck-cmd", default="", help="Typecheck command string (executed with shell=False).")
    p_verify.add_argument("--test-cmd", default="", help="Test command string (executed with shell=False).")
    p_verify.add_argument("--test-log", default="", help="Existing test output log to parse.")
    p_verify.add_argument("--dist-dir", default="", help="Build output directory for gzip budget check.")
    p_verify.add_argument("--max-gzip-kb", type=float, default=250.0, help="Max allowed total gzip KB (default: 250).")
    p_verify.add_argument("--log", default="", help="Log file to tail for error extraction.")
    p_verify.add_argument("--log-lines", type=int, default=200, help="Trailing log lines to inspect (default: 200).")
    p_verify.add_argument("--max-errors", type=int, default=20, help="Max log error lines to emit (default: 20).")
    p_verify.add_argument("--fail-on-log-error", action="store_true", help="Fail gate (exit 2) on log errors.")
    p_verify.add_argument("--ports", default="", help="Optional comma-separated TCP ports to probe.")
    p_verify.add_argument("--host", default="127.0.0.1", help="Target host for --ports (default: 127.0.0.1).")
    p_verify.add_argument("--timeout-ms", type=int, default=150, help="Port probe timeout in ms (default: 150).")
    p_verify.add_argument("--scan-dir", default="", help="Source directory for lightweight static scan.")
    p_verify.add_argument("--scan-json", default="", help="Existing security-static-scan --json report to ingest.")
    p_verify.add_argument("--scan-exclude", default="", help="Comma-separated globs to exclude from --scan-dir.")
    p_verify.add_argument(
        "--scan-fail-on",
        default="high",
        choices=("none", "low", "medium", "high"),
        help="Blocking severity threshold for scan check (default: high).",
    )
    p_verify.add_argument("--json", action="store_true", help="Emit compact JSON output.")

    p_tel = sub.add_parser("telemetry", help="Audit PobTelemetry v1 rolling NDJSON files for crashes, hitches, and latency.")
    p_tel.add_argument("--dir", default=DEFAULT_TELEMETRY_DIR, help="Telemetry directory containing YYYY-MM-DD.jsonl files.")
    p_tel.add_argument("--input", default="", help="Optional single NDJSON file override.")
    p_tel.add_argument("--since-hours", type=float, default=24.0, help="Lookback window in hours (default: 24).")
    p_tel.add_argument("--source", default="", help="Optional source filter (hostd|ios|cli|web).")
    p_tel.add_argument("--kind", default="", help="Optional event kind filter.")
    p_tel.add_argument("--trace-id", default="", help="Optional trace_id filter and span correlation.")
    p_tel.add_argument(
        "--fail-on",
        default="none",
        choices=("none", "p0", "p1", "p2"),
        help="Exit 2 when findings meet or exceed severity (default: none).",
    )
    p_tel.add_argument("--json", action="store_true", help="Emit compact JSON output.")

    p_hg = sub.add_parser(
        "hang-gate",
        help="Deterministic hang and memory-spike gate over telemetry JSON/JSONL or /api/telemetry/events exports.",
    )
    p_hg.add_argument("--input", default="", help="Path to telemetry JSONL, JSON array, or envelope JSON export.")
    p_hg.add_argument("--dir", default=DEFAULT_TELEMETRY_DIR, help="Fallback telemetry directory of YYYY-MM-DD.jsonl files.")
    p_hg.add_argument("--since-hours", type=float, default=0.0, help="Optional lookback filter in hours (0 = all for --input, 24 for --dir).")
    p_hg.add_argument("--source", default="", help="Optional source filter (e.g. ios|hostd|cli|web).")
    p_hg.add_argument("--max-hang-ms", type=float, default=250.0, help="Fail on any hang >= this threshold in ms (default: 250).")
    p_hg.add_argument("--max-delta-mb", type=float, default=60.0, help="Fail when memory delta >= this limit in MB (default: 60).")
    p_hg.add_argument("--json", action="store_true", help="Emit compact JSON output.")

    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    wants_json = "--json" in raw_argv
    parser = build_parser()
    try:
        args = parser.parse_args(raw_argv)
    except SystemExit as exc:
        if exc.code == 0:
            return 0
        return emit_error("E_INVALID_ARGS", "Invalid CLI arguments. Use --help for usage.", wants_json)

    handlers = {
        "dist": cmd_dist,
        "ports": cmd_ports,
        "tree": cmd_tree,
        "symbols": cmd_symbols,
        "session": cmd_session,
        "log-tail": cmd_log_tail,
        "scan": cmd_scan,
        "verify": cmd_verify,
        "telemetry": cmd_telemetry,
        "hang-gate": cmd_hang_gate,
    }
    try:
        payload, code = handlers[args.command](args)
    except ProbeError as err:
        return emit_error(err.code, err.message, args.json)
    except OSError as exc:
        return emit_error("E_IO_ERROR", str(exc), args.json)

    if args.json:
        emit_json(payload)
    else:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
