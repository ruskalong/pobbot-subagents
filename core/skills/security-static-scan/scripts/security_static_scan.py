#!/usr/bin/env python3
"""Deterministic zero-dependency static security scanner with --json output."""

from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import os
import re
import stat
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
TOOL_NAME = "security-static-scan"
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_SNIPPET_LEN = 180

SUPPORTED_EXTS = {
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".py",
    ".rs",
    ".html",
    ".htm",
}
DEFAULT_SKIP_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "build",
    "target",
    "__pycache__",
    ".venv",
    "venv",
    ".next",
    ".wrangler",
}
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}
CATEGORIES = (
    "auth_boundary",
    "injection",
    "ssrf_redirect",
    "secret_log_leak",
    "path_traversal",
)

# Secret redaction patterns (applied to every emitted snippet/message).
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

# Hardcoded secret detection patterns.
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "Private key header embedded in source"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"), "Possible GitHub fine-grained token"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "Possible GitHub token"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"), "Possible OpenAI/API secret key"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"), "Possible Google API key"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}"), "Possible Slack token"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "Possible AWS access key ID"),
    (
        re.compile(
            r"""(?i)\b(?:api[_-]?key|client[_-]?secret|app[_-]?secret|jwt[_-]?secret|password|passwd|auth[_-]?token)\b\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{16,})["']"""
        ),
        "Hardcoded credential literal assignment",
    ),
)

PLACEHOLDER_HINTS = re.compile(
    r"(?i)(your[_-]|example|placeholder|changeme|dummy|sample|replace[_-]|<[^>]+>|xxx+|test[_-]?key|0{8,})"
)

# Rule regexes
RE_CORS_ORIGIN_STAR = re.compile(
    r"""(?i)(?:["']access-control-allow-origin["']|access-control-allow-origin)\s*[:=]\s*["']\*["']"""
)
RE_CORS_CREDS_TRUE = re.compile(
    r"""(?i)(?:["']access-control-allow-credentials["']|access-control-allow-credentials)\s*[:=]\s*["']?true["']?|credentials\s*:\s*true"""
)
RE_PROTO_ACCESS = re.compile(
    r"""(?:\.__proto__\b|\[["'](?:__proto__|constructor|prototype)["']\]|\bObject\.setPrototypeOf\s*\(|\bconstructor\.prototype\b)"""
)
RE_PROTO_GUARD = re.compile(r"\b(?:Object\.hasOwn|hasOwnProperty)\b")
RE_FETCH_CREDS_INCLUDE = re.compile(r"""credentials\s*:\s*["']include["']""")
RE_FETCH_REDIRECT_SAFE = re.compile(r"""redirect\s*:\s*["'](?:error|manual)["']""")

RE_DOM_SINK = re.compile(
    r"""(?:\.(?:innerHTML|outerHTML)\s*=(?!=)|\.insertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\(|\bdangerouslySetInnerHTML\b)"""
)
RE_DOM_EMPTY_CLEAR = re.compile(r"""\.(?:innerHTML|outerHTML)\s*=(?!=)\s*["']\s*["']\s*(?:[;,)]|$)""")
RE_JS_EVAL = re.compile(r"""(?<!\.)\b(?:eval\s*\(|new\s+Function\s*\()""")
RE_PY_SHELL_TRUE = re.compile(r"""\bsubprocess\.\w+\([^)]*shell\s*=\s*True|\bos\.system\s*\(""")
RE_SQL_JS_TEMPLATE = re.compile(
    r"""`[^`]*(?:\bSELECT\b.+\bFROM\b|\bINSERT\s+INTO\b|\bUPDATE\s+\w+\s+SET\b|\bDELETE\s+FROM\b)[^`]*\$\{""",
    re.IGNORECASE,
)
RE_SQL_PY_CONCAT = re.compile(
    r"""(?i)\.execute\s*\(\s*(?:f["']|["'][^"']*(?:\bSELECT\b.+\bFROM\b|\bINSERT\s+INTO\b|\bUPDATE\s+\w+\s+SET\b|\bDELETE\s+FROM\b)[^"']*["']\s*(?:%|\+|\.format\())"""
)

RE_DYNAMIC_FETCH = re.compile(
    r"""(?:\bfetch\s*\(\s*(?:`[^`]*\$\{|["']https?://[^"']*["']\s*\+)|\brequests\.(?:get|post|put|patch|delete)\s*\(\s*(?:f["']|["']https?://[^"']*["']\s*\+)|\burllib\.request\.urlopen\s*\(\s*(?:f["']|["']https?://[^"']*["']\s*\+))"""
)
RE_SSRF_GUARD = re.compile(
    r"(?i)\b(?:allowed_?hosts?|allowlist|whitelist|allowed_?origins?|origin\s*===|hostname\s*===|new\s+URL\s*\()"
)
RE_UNVALIDATED_REDIRECT = re.compile(
    r"""(?:\bres\.redirect\s*\(\s*(?:req\.|ctx\.|params\.|query\.|body\.)|\bResponse\.redirect\s*\(\s*(?:url\.searchParams|req\.|request\.|params\.|query\.))"""
)
RE_HTTP_URL = re.compile(r"""["'`](http://([A-Za-z0-9._\-\[\]:]+)(?:[/?#"'`]|$))""", re.IGNORECASE)
SAFE_HTTP_HOSTS = {
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "::1",
    "[::1]",
    "www.w3.org",
    "w3.org",
    "schema.org",
    "xmlns.com",
    "example.com",
    "www.example.com",
    "example.org",
}

RE_LOG_CALL = re.compile(
    r"""(?:\bconsole\.(?:log|info|warn|error|debug)\s*\(|\bprint\s*\(|\blog(?:ger)?\.(?:info|warn|error|debug|critical)\s*\(|\b(?:println|eprintln)!\s*\()"""
)
RE_SENSITIVE_IDENT = re.compile(
    r"""(?i)\b(token|api[_-]?key|secret|password|passwd|authorization|set-?cookie|cookie|email)\b"""
)
RE_STATIC_ONLY_ARG = re.compile(r"""^\s*(?:["'][^"']*["'])\s*$""")

RE_PATH_CALL = re.compile(
    r"""(?:\b(?:fs\.)?(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|createReadStream)\s*\(|\b(?:path|os\.path)\.join\s*\(|\bopen\s*\(|\bstd::fs::(?:read|read_to_string|write)\s*\()"""
)
RE_PATH_TRAVERSAL_SEG = re.compile(r"""(?:\.\./|\.\.\\)""")
RE_PATH_USER_SRC = re.compile(r"""\b(?:req\.(?:query|params|body)|request\.(?:args|form|json)|sys\.argv|params\[|query\[)""")
RE_PATH_GUARD = re.compile(r"""\b(?:basename|normalize|resolve|realpath|startsWith|startswith|canonicalize)\b""")


class ScanError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: str
    file: str
    line: int
    snippet: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "remediation": self.remediation,
        }


RE_OTHER_USERS_HOME = re.compile(r"/Users/[^/\s'\"`]+(?=/|$|[\s'\"`,;:)])")
RE_PY_EVAL_EXEC = re.compile(r"""(?<!\.)\b(?:exec|eval)\s*\(""")
RE_PY_STR_COMMENT = re.compile(r'''("""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|#[^\n]*)''')


def _collect_python_eval_exec_lines(text: str) -> set[int]:
    """Return 1-based line numbers of real bare exec()/eval() calls in Python code."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        stripped = RE_PY_STR_COMMENT.sub(lambda m: "\n" * m.group(0).count("\n"), text)
        return {
            lineno
            for lineno, line in enumerate(stripped.splitlines(), start=1)
            if RE_PY_EVAL_EXEC.search(line)
        }
    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"exec", "eval"}:
            lines.add(node.lineno)
    return lines


def redact_path(path_str: str) -> str:
    out = path_str
    home = str(Path.home())
    if home:
        out = re.sub(re.escape(home), "$HOME", out)
    out = RE_OTHER_USERS_HOME.sub("/Users/[REDACTED]", out)
    return out


def redact_text(text: str) -> str:
    out = redact_path(text)
    for pattern, repl in REDACT_PATTERNS:
        out = pattern.sub(repl, out)
    out = out.strip()
    if len(out) > MAX_SNIPPET_LEN:
        out = out[: MAX_SNIPPET_LEN - 3] + "..."
    return out


def has_traversal_segment(raw_path: str) -> bool:
    parts = re.split(r"[\\/]+", raw_path)
    return ".." in parts


def validate_target_path(raw_target: str) -> Path:
    if not raw_target or "\x00" in raw_target:
        raise ScanError("E_INVALID_ARGS", "Target path must be non-empty.")
    if has_traversal_segment(raw_target):
        raise ScanError("E_PATH_TRAVERSAL", f"Path traversal '..' rejected: {redact_path(raw_target)}")
    candidate = Path(raw_target).expanduser()
    try:
        st = os.lstat(candidate)
    except FileNotFoundError:
        raise ScanError("E_NOT_FOUND", f"Target not found: {redact_path(raw_target)}")
    except OSError as exc:
        raise ScanError("E_IO_ERROR", f"Cannot stat target: {redact_path(str(exc))}")
    if stat.S_ISLNK(st.st_mode):
        raise ScanError("E_SYMLINK", f"Symlink target rejected: {redact_path(raw_target)}")
    return candidate.resolve()


def matches_exclude(rel_path: str, name: str, globs: list[str]) -> bool:
    norm = rel_path.replace(os.sep, "/")
    for pat in globs:
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(f"/{norm}", f"/{pat}"):
            return True
    return False


def collect_files(targets: list[Path], excludes: list[str]) -> tuple[list[tuple[Path, str]], int, int]:
    files: list[tuple[Path, str]] = []
    skipped_files = 0
    skipped_symlinks = 0
    seen: set[Path] = set()

    for target in targets:
        if target.is_file():
            if target not in seen:
                seen.add(target)
                files.append((target, redact_path(str(target))))
            continue
        if not target.is_dir():
            raise ScanError("E_INVALID_ARGS", f"Unsupported target type: {redact_path(str(target))}")

        root_resolved = target.resolve()
        for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
            dp = Path(dirpath)
            # Prune noise dirs and reject escaping symlinked dirs.
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                child = dp / dname
                rel_d = os.path.relpath(child, target)
                if dname in DEFAULT_SKIP_DIRS or matches_exclude(rel_d, dname, excludes):
                    continue
                if child.is_symlink():
                    real_child = child.resolve()
                    if not _is_within(real_child, root_resolved):
                        raise ScanError(
                            "E_SYMLINK",
                            f"Symlink directory escapes target root: {redact_path(str(child))}",
                        )
                    skipped_symlinks += 1
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                child = dp / fname
                rel_f = os.path.relpath(child, target)
                if matches_exclude(rel_f, fname, excludes):
                    continue
                if child.is_symlink():
                    real_child = child.resolve()
                    if not _is_within(real_child, root_resolved):
                        raise ScanError(
                            "E_SYMLINK",
                            f"Symlink file escapes target root: {redact_path(str(child))}",
                        )
                    skipped_symlinks += 1
                    continue
                if child.suffix.lower() not in SUPPORTED_EXTS:
                    skipped_files += 1
                    continue
                if child not in seen:
                    seen.add(child)
                    files.append((child, redact_path(str(child))))
    return files, skipped_files, skipped_symlinks


def _is_within(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def is_comment_line(stripped: str, ext: str) -> bool:
    if not stripped:
        return True
    if ext == ".py":
        return stripped.startswith("#")
    if ext in {".html", ".htm"}:
        return stripped.startswith("<!--")
    return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")


def _is_safe_http_host(host: str) -> bool:
    clean = host.lower().strip()
    if clean.startswith("["):
        clean = clean.split("]", 1)[0] + "]"
    elif ":" in clean:
        clean = clean.split(":", 1)[0]
    return clean in SAFE_HTTP_HOSTS or clean.endswith(".local")


def _extract_call_args(line: str, match_end: int) -> str:
    depth = 1
    idx = match_end
    while idx < len(line) and depth > 0:
        ch = line[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        idx += 1
    return line[match_end : idx - 1] if depth == 0 else line[match_end:]


def scan_file(path: Path, display_path: str) -> tuple[list[Finding], bool]:
    try:
        size = path.stat().st_size
    except OSError:
        return [], True
    if size > MAX_FILE_BYTES:
        return [], True
    try:
        raw = path.read_bytes()
    except OSError:
        return [], True
    if b"\x00" in raw[:4096]:
        return [], True
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    ext = path.suffix.lower()
    is_python = ext == ".py"
    is_js_ts = ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
    is_html = ext in {".html", ".htm"}

    findings: list[Finding] = []
    file_has_cors_creds = bool(RE_CORS_CREDS_TRUE.search(text))
    file_has_proto_guard = bool(RE_PROTO_GUARD.search(text))
    py_eval_exec_lines = _collect_python_eval_exec_lines(text) if is_python else set()
    in_block_comment = False

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        snippet = redact_text(line)

        # Always scan for hardcoded secrets, even inside comments.
        for sec_re, sec_msg in SECRET_PATTERNS:
            m = sec_re.search(line)
            if m:
                if m.lastindex and PLACEHOLDER_HINTS.search(m.group(1)):
                    continue
                findings.append(
                    Finding(
                        rule_id="SEC-HARDCODED-SECRET",
                        category="secret_log_leak",
                        severity="high",
                        file=display_path,
                        line=lineno,
                        snippet=snippet,
                        remediation=f"{sec_msg}. Move secrets to environment variables or a secret manager and rotate if exposed.",
                    )
                )
                break

        # Track block comments for non-Python files to suppress noisy comment hits.
        if not is_python and not is_html:
            if in_block_comment:
                if "*/" in stripped:
                    in_block_comment = False
                continue
            if stripped.startswith("/*") and "*/" not in stripped:
                in_block_comment = True
                continue
        if is_comment_line(stripped, ext):
            continue

        # 1. auth_boundary
        if RE_CORS_ORIGIN_STAR.search(line):
            if file_has_cors_creds:
                findings.append(
                    Finding(
                        rule_id="AUTH-CORS-WILDCARD-CREDS",
                        category="auth_boundary",
                        severity="high",
                        file=display_path,
                        line=lineno,
                        snippet=snippet,
                        remediation="Never combine Access-Control-Allow-Origin '*' with credentials; use an explicit origin allowlist.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id="AUTH-CORS-WILDCARD",
                        category="auth_boundary",
                        severity="low",
                        file=display_path,
                        line=lineno,
                        snippet=snippet,
                        remediation="Restrict Access-Control-Allow-Origin to explicit trusted origins for non-public APIs.",
                    )
                )

        if RE_PROTO_ACCESS.search(line) and not file_has_proto_guard:
            findings.append(
                Finding(
                    rule_id="AUTH-PROTO-ACCESS",
                    category="auth_boundary",
                    severity="high",
                    file=display_path,
                    line=lineno,
                    snippet=snippet,
                    remediation="Reject prototype keys (__proto__, constructor, prototype) and guard lookups with Object.hasOwn.",
                )
            )

        if RE_FETCH_CREDS_INCLUDE.search(line):
            win_end = min(len(lines), lineno + 10)
            window = "\n".join(lines[lineno - 1 : win_end])
            if not RE_FETCH_REDIRECT_SAFE.search(window):
                findings.append(
                    Finding(
                        rule_id="AUTH-FETCH-CREDS-REDIRECT",
                        category="auth_boundary",
                        severity="medium",
                        file=display_path,
                        line=lineno,
                        snippet=snippet,
                        remediation="Set redirect: 'error' or 'manual' on credentialed fetch calls to prevent cross-origin credential leaks.",
                    )
                )

        # 2. injection
        if (is_js_ts or is_html) and RE_DOM_SINK.search(line) and not RE_DOM_EMPTY_CLEAR.search(line):
            findings.append(
                Finding(
                    rule_id="INJ-DOM-SINK",
                    category="injection",
                    severity="high",
                    file=display_path,
                    line=lineno,
                    snippet=snippet,
                    remediation="Use textContent, safe DOM APIs, or strict HTML sanitization instead of raw HTML sinks.",
                )
            )

        if (is_js_ts or is_html) and RE_JS_EVAL.search(line):
            findings.append(
                Finding(
                    rule_id="INJ-EVAL-EXEC",
                    category="injection",
                    severity="high",
                    file=display_path,
                    line=lineno,
                    snippet=snippet,
                    remediation="Avoid eval/new Function; use JSON.parse or explicit dispatch tables.",
                )
            )

        if is_python and lineno in py_eval_exec_lines:
            findings.append(
                Finding(
                    rule_id="INJ-EVAL-EXEC",
                    category="injection",
                    severity="high",
                    file=display_path,
                    line=lineno,
                    snippet=snippet,
                    remediation="Avoid dynamic code execution; use safe data-driven dispatch or ast.literal_eval.",
                )
            )

        if is_python and RE_PY_SHELL_TRUE.search(line):
            findings.append(
                Finding(
                    rule_id="INJ-SUBPROCESS-SHELL",
                    category="injection",
                    severity="high",
                    file=display_path,
                    line=lineno,
                    snippet=snippet,
                    remediation="Pass an argv list to subprocess with shell=False instead of shell=True or os.system.",
                )
            )

        if (is_js_ts and RE_SQL_JS_TEMPLATE.search(line)) or (is_python and RE_SQL_PY_CONCAT.search(line)):
            findings.append(
                Finding(
                    rule_id="INJ-SQL-CONCAT",
                    category="injection",
                    severity="high",
                    file=display_path,
                    line=lineno,
                    snippet=snippet,
                    remediation="Use parameterized queries/prepared statements instead of string interpolation.",
                )
            )

        # 3. ssrf_redirect
        if RE_DYNAMIC_FETCH.search(line):
            win_start = max(0, lineno - 6)
            win_end = min(len(lines), lineno + 2)
            window = "\n".join(lines[win_start:win_end])
            if not RE_SSRF_GUARD.search(window):
                findings.append(
                    Finding(
                        rule_id="SSRF-DYNAMIC-FETCH",
                        category="ssrf_redirect",
                        severity="medium",
                        file=display_path,
                        line=lineno,
                        snippet=snippet,
                        remediation="Parse URLs and validate scheme and hostname against an explicit allowlist before fetching.",
                    )
                )

        if RE_UNVALIDATED_REDIRECT.search(line):
            win_start = max(0, lineno - 6)
            window = "\n".join(lines[win_start:lineno])
            if not RE_SSRF_GUARD.search(window):
                findings.append(
                    Finding(
                        rule_id="SSRF-UNVALIDATED-REDIRECT",
                        category="ssrf_redirect",
                        severity="medium",
                        file=display_path,
                        line=lineno,
                        snippet=snippet,
                        remediation="Validate redirect targets against relative paths or an explicit origin allowlist.",
                    )
                )

        for hm in RE_HTTP_URL.finditer(line):
            host = hm.group(2)
            if not _is_safe_http_host(host):
                findings.append(
                    Finding(
                        rule_id="SSRF-INSECURE-HTTP",
                        category="ssrf_redirect",
                        severity="medium",
                        file=display_path,
                        line=lineno,
                        snippet=snippet,
                        remediation="Use HTTPS for non-local external endpoints to prevent MITM tampering.",
                    )
                )
                break

        # 4. secret_log_leak (log statements)
        lm = RE_LOG_CALL.search(line)
        if lm:
            args = _extract_call_args(line, lm.end())
            if RE_SENSITIVE_IDENT.search(args) and not RE_STATIC_ONLY_ARG.match(args):
                # Avoid flagging purely static literal concatenation without dynamic interpolation.
                is_static_msg = (
                    re.fullmatch(r"""\s*(?:["'][^"']*["']\s*,?\s*)+""", args) is not None
                    and "${" not in args
                    and not re.match(r"""\s*f["']""", args)
                )
                if not is_static_msg:
                    findings.append(
                        Finding(
                            rule_id="SEC-LOG-SENSITIVE",
                            category="secret_log_leak",
                            severity="medium",
                            file=display_path,
                            line=lineno,
                            snippet=snippet,
                            remediation="Do not log credentials, tokens, cookies, or personal emails; emit redacted identifiers instead.",
                        )
                    )

        # 5. path_traversal
        if RE_PATH_CALL.search(line):
            win_start = max(0, lineno - 4)
            window = "\n".join(lines[win_start:lineno])
            if RE_PATH_TRAVERSAL_SEG.search(line):
                findings.append(
                    Finding(
                        rule_id="PATH-TRAVERSAL-LITERAL",
                        category="path_traversal",
                        severity="medium",
                        file=display_path,
                        line=lineno,
                        snippet=snippet,
                        remediation="Avoid '../' path concatenation; resolve against a fixed root and verify prefix containment.",
                    )
                )
            elif RE_PATH_USER_SRC.search(line) and not RE_PATH_GUARD.search(window):
                findings.append(
                    Finding(
                        rule_id="PATH-TRAVERSAL-INPUT",
                        category="path_traversal",
                        severity="medium",
                        file=display_path,
                        line=lineno,
                        snippet=snippet,
                        remediation="Normalize and verify user-supplied paths stay within an allowed base directory.",
                    )
                )

    return findings, False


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
        prog="security_static_scan.py",
        description="Deterministic zero-dependency static security scanner with --json output.",
    )
    parser.add_argument(
        "--target",
        action="append",
        required=True,
        help="File or directory to scan (repeatable).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Glob pattern to exclude (repeatable).",
    )
    parser.add_argument(
        "--severity",
        choices=("all", "high", "medium", "low"),
        default="all",
        help="Minimum finding severity to emit (default: all).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("high", "medium", "none"),
        default="high",
        help="Exit 2 when findings meet or exceed this severity (default: high).",
    )
    parser.add_argument(
        "--max-findings",
        type=int,
        default=200,
        help="Maximum findings returned in output (default: 200).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit compact structured JSON on stdout.",
    )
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

    t0 = time.perf_counter()
    if args.max_findings < 1:
        return emit_error("E_INVALID_ARGS", "--max-findings must be >= 1.", args.json)

    try:
        resolved_targets = [validate_target_path(t) for t in args.target]
        files, skipped_files, skipped_symlinks = collect_files(resolved_targets, args.exclude)
    except ScanError as err:
        return emit_error(err.code, err.message, args.json)

    all_findings: list[Finding] = []
    for fpath, display in files:
        found, skipped = scan_file(fpath, display)
        if skipped:
            skipped_files += 1
        else:
            all_findings.extend(found)

    min_rank = 0 if args.severity == "all" else SEVERITY_RANK[args.severity]
    filtered = [f for f in all_findings if SEVERITY_RANK[f.severity] >= min_rank]
    # Sort high -> medium -> low, then file, then line for deterministic output.
    filtered.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id))

    counts_by_severity = {"high": 0, "medium": 0, "low": 0}
    counts_by_category = {cat: 0 for cat in CATEGORIES}
    for f in filtered:
        counts_by_severity[f.severity] += 1
        counts_by_category[f.category] += 1

    # Blocking decision is evaluated against all findings meeting fail_on threshold.
    fail_threshold = None if args.fail_on == "none" else SEVERITY_RANK[args.fail_on]
    blocking_count = (
        0
        if fail_threshold is None
        else sum(1 for f in all_findings if SEVERITY_RANK[f.severity] >= fail_threshold)
    )
    status = "fail" if blocking_count > 0 else "pass"
    exit_code = 2 if blocking_count > 0 else 0

    truncated = len(filtered) > args.max_findings
    emitted = [f.to_dict() for f in filtered[: args.max_findings]]
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "status": status,
        "elapsed_ms": elapsed_ms,
        "targets": [redact_path(str(t)) for t in resolved_targets],
        "files_scanned": len(files),
        "skipped_files": skipped_files,
        "skipped_symlinks": skipped_symlinks,
        "fail_on": args.fail_on,
        "severity_filter": args.severity,
        "total_findings": len(filtered),
        "blocking_count": blocking_count,
        "truncated": truncated,
        "counts_by_severity": counts_by_severity,
        "counts_by_category": counts_by_category,
        "findings": emitted,
    }

    if args.json:
        emit_json(payload)
    else:
        print(
            f"{status.upper()} | files={len(files)} findings={len(filtered)} "
            f"(H={counts_by_severity['high']} M={counts_by_severity['medium']} L={counts_by_severity['low']}) "
            f"elapsed={elapsed_ms}ms"
        )
        for item in emitted:
            print(f"  [{item['severity'].upper()}] {item['rule_id']} {item['file']}:{item['line']}  {item['snippet']}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
