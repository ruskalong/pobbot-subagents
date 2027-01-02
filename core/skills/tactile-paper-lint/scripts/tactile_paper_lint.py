#!/usr/bin/env python3
"""Zero-dependency stdlib --json CLI for Web CSS/JS and SwiftUI Tactile Paper lint rules."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_POLICY = 2
SCHEMA_VERSION = 1

MAX_FILE_BYTES = 4 * 1024 * 1024

SKIP_DIRS = frozenset({
    ".git",
    "node_modules",
    ".build",
    "DerivedData",
    ".derivedData",
    "Tests",
    "dist",
    "build",
    "target",
    "__pycache__",
    ".venv",
    "venv",
})

CSS_EXTS = frozenset({".css", ".scss", ".less"})
JS_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"})
HTML_EXTS = frozenset({".html", ".htm"})
SWIFT_EXTS = frozenset({".swift"})
ALL_EXTS = CSS_EXTS | JS_EXTS | HTML_EXTS | SWIFT_EXTS

RULES = (
    "web-dark-hardcoded-white",
    "web-innerhtml-animation-wipe",
    "web-table-nowrap-unclamped",
    "swift-sheet-missing-interface-style",
)

DEFAULT_QR_ALLOW_SELECTORS = (
    ".pob-qr-frame",
    ".qr-frame",
    ".qr-code",
    ".qr-box",
    "[data-qr-frame]",
)

_ALLOW_ALL_RE = re.compile(r"tactile-paper-lint:\s*allow-all", re.IGNORECASE)
_ALLOW_DARK_WHITE_RE = re.compile(
    r"tactile-paper-lint:\s*allow(?:-dark-white|-web-dark-hardcoded-white)",
    re.IGNORECASE,
)
_ALLOW_INNERHTML_RE = re.compile(
    r"tactile-paper-lint:\s*allow(?:-innerhtml-wipe|-web-innerhtml-animation-wipe)",
    re.IGNORECASE,
)
_ALLOW_TABLE_NOWRAP_RE = re.compile(
    r"tactile-paper-lint:\s*allow(?:-table-nowrap|-web-table-nowrap-unclamped)",
    re.IGNORECASE,
)
_ALLOW_SHEET_STYLE_RE = re.compile(
    r"tactile-paper-lint:\s*allow(?:-sheet-interface-style|-swift-sheet-missing-interface-style)",
    re.IGNORECASE,
)

_DARK_MEDIA_RE = re.compile(r"@media\b[^{]*prefers-color-scheme\s*:\s*dark", re.IGNORECASE)
_DARK_SELECTOR_RE = re.compile(
    r"(?:\[data-(?:theme|color-scheme)\s*=\s*['\"]?dark['\"]?\]|"
    r"(?:^|[\s,+>~])(?::root|html|body)?\.(?:dark|theme-dark|pob-dark)(?=$|[\s,:>+~.\[#]))",
    re.IGNORECASE,
)
_WHITE_BG_DECL_RE = re.compile(
    r"(?<![A-Za-z0-9_-])background(?:-color)?\s*:\s*[^;{}]*?"
    r"(?:#(?:fff|ffffff|ffff|ffffffff)(?![0-9a-fA-F])|"
    r"rgb\(\s*255\s*,\s*255\s*,\s*255\s*\)|"
    r"rgba\(\s*255\s*,\s*255\s*,\s*255\s*,\s*1(?:\.0+)?\s*\))",
    re.IGNORECASE,
)
_TABLE_CELL_SEL_RE = re.compile(
    r"(?:^|[\s,+>~])(?:td|th)(?=$|[\s,+>~.:#\[])",
    re.IGNORECASE,
)
_NOWRAP_DECL_RE = re.compile(r"(?<![A-Za-z0-9_-])white-space\s*:\s*nowrap\b", re.IGNORECASE)
_MAX_WIDTH_DECL_RE = re.compile(r"(?<![A-Za-z0-9_-])max-width\s*:", re.IGNORECASE)
_OVERFLOW_CLAMP_RE = re.compile(
    r"(?<![A-Za-z0-9_-])overflow(?:-x)?\s*:\s*(?:hidden|clip|auto|scroll)\b",
    re.IGNORECASE,
)

_HTML_STYLE_RE = re.compile(r"<style\b[^>]*>(?P<body>.*?)</style>", re.IGNORECASE | re.DOTALL)
_HTML_SCRIPT_RE = re.compile(r"<script\b[^>]*>(?P<body>.*?)</script>", re.IGNORECASE | re.DOTALL)

_JS_FUNC_RE = re.compile(
    r"(?:\bfunction\s+(?P<fname>[A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)\s*\{|"
    r"\b(?:const|let|var)\s+(?P<vname>[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{|"
    r"(?P<mname>[A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)\s*\{)"
)
_INNERHTML_ASSIGN_RE = re.compile(r"(?P<target>[A-Za-z_$][A-Za-z0-9_$.]*)\.innerHTML\s*=")
_LIST_RENDER_NAME_RE = re.compile(
    r"(?:session|list|sidebar|thread|conversation|row|item|history|chat|feed|nav|badge|spinner)",
    re.IGNORECASE,
)
_ANIMATED_MARKER_RE = re.compile(
    r"(?:spinner|badge|pulse|animate|animation|loading|streaming|thinking|activity|indicator|typing|orbit|spin|dot)",
    re.IGNORECASE,
)

_PREF_COLOR_NIL_RE = re.compile(r"\.preferredColorScheme\s*\(\s*nil\s*\)")
_SHEET_OPEN_RE = re.compile(r"\.(?:sheet|fullScreenCover)\s*\(")
_SHEET_STYLE_PROP_RE = re.compile(
    r"(?:\.preferredColorScheme\s*\(\s*(?!nil\b)[^)]+\)|"
    r"\.environment\s*\(\s*\\\.(?:colorScheme|[A-Za-z0-9_]*[Tt]heme|[A-Za-z0-9_]*[Ii]nterfaceStyle)\b|"
    r"\boverrideUserInterfaceStyle\b|"
    r"\.[A-Za-z0-9_]*[Tt]heme\s*\()",
)


class LintError(Exception):
    """Fail-closed validation or I/O error (maps to exit code 1)."""


class _FailClosedParser(argparse.ArgumentParser):
    """Emit exit code 1 on CLI parse errors so exit 2 stays strictly policy-only."""

    def error(self, message: str) -> None:  # pragma: no cover - exercised via CLI
        raise LintError(f"argument error: {message}")


def _validate_safe_dir(raw: str) -> Path:
    if not raw or "\x00" in raw:
        raise LintError("invalid root path: empty or contains null byte")
    parts = re.split(r"[\\/]", raw)
    if ".." in parts:
        raise LintError(f"path traversal ('..') is forbidden: {raw}")
    path = Path(raw)
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise LintError(f"root path does not exist or is unreadable: {raw} ({exc})") from exc
    if stat.S_ISLNK(st.st_mode):
        raise LintError(f"symlink root is forbidden: {raw}")
    if not stat.S_ISDIR(st.st_mode):
        raise LintError(f"root path is not a directory: {raw}")
    return path.resolve()


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _line_allowed(raw_lines: list[str], line_no: int, pattern: re.Pattern[str]) -> bool:
    cur = raw_lines[line_no - 1] if 0 <= line_no - 1 < len(raw_lines) else ""
    prev = raw_lines[line_no - 2] if line_no >= 2 else ""
    return bool(
        pattern.search(cur)
        or pattern.search(prev)
        or _ALLOW_ALL_RE.search(cur)
        or _ALLOW_ALL_RE.search(prev)
    )


def _strip_css_comments(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i:i + 2] == "/*":
            end = text.find("*/", i + 2)
            if end == -1:
                out.append("\n" * text[i:].count("\n"))
                break
            chunk = text[i:end + 2]
            out.append("".join("\n" if ch == "\n" else " " for ch in chunk))
            i = end + 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _strip_c_style_comments(text: str, *, strip_strings: bool = False) -> str:
    """Strip // and /* */ comments (and optionally string literals) while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            nl = text.find("\n", i)
            if nl == -1:
                out.append(" " * (n - i))
                break
            out.append(" " * (nl - i))
            i = nl
        elif ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                out.append("".join("\n" if c == "\n" else " " for c in text[i:]))
                break
            chunk = text[i:end + 2]
            out.append("".join("\n" if c == "\n" else " " for c in chunk))
            i = end + 2
        elif ch in ('"', "'", "`"):
            quote = ch
            out.append(" " if strip_strings else ch)
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append("  " if strip_strings else text[i:i + 2])
                    i += 2
                    continue
                if c == quote:
                    out.append(" " if strip_strings else c)
                    i += 1
                    break
                if strip_strings:
                    out.append("\n" if c == "\n" else " ")
                else:
                    out.append(c)
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _find_matching_delim(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    i = open_idx
    n = len(text)
    while i < n:
        c = text[i]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def _parse_css_rules(
    css_text: str,
    base_offset: int = 0,
    in_dark_media: bool = False,
) -> list[dict[str, Any]]:
    """Recursively extract leaf CSS rules with selector, body, offsets, and dark-media flag."""
    rules: list[dict[str, Any]] = []
    i = 0
    n = len(css_text)
    header_start = 0
    while i < n:
        ch = css_text[i]
        if ch == ";":
            header_start = i + 1
            i += 1
            continue
        if ch == "{":
            selector = css_text[header_start:i].strip()
            close_idx = _find_matching_delim(css_text, i, "{", "}")
            body = css_text[i + 1:close_idx]
            sel_lower = selector.lower()
            if sel_lower.startswith("@media") or sel_lower.startswith("@supports") or sel_lower.startswith("@layer"):
                nested_dark = in_dark_media or bool(_DARK_MEDIA_RE.search(selector))
                rules.extend(_parse_css_rules(body, base_offset + i + 1, nested_dark))
            elif not sel_lower.startswith("@keyframes") and not sel_lower.startswith("@font-face"):
                rules.append({
                    "selector": selector,
                    "body": body,
                    "body_offset": base_offset + i + 1,
                    "in_dark_media": in_dark_media,
                })
            i = close_idx + 1
            header_start = i
            continue
        i += 1
    return rules


def _selector_is_qr_allowlisted(selector: str, allow_selectors: tuple[str, ...]) -> bool:
    sel_lower = selector.lower()
    return any(tok.lower() in sel_lower for tok in allow_selectors)


def _check_css_text(
    rel: str,
    raw_lines: list[str],
    full_text: str,
    css_chunk: str,
    chunk_offset: int,
    allow_qr: tuple[str, ...],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    clean_css = _strip_css_comments(css_chunk)
    rules = _parse_css_rules(clean_css, base_offset=chunk_offset, in_dark_media=False)

    for rule in rules:
        selector = rule["selector"]
        body = rule["body"]
        body_offset = rule["body_offset"]
        is_dark = rule["in_dark_media"] or bool(_DARK_SELECTOR_RE.search(selector))

        # Rule 1: web-dark-hardcoded-white
        if is_dark and not _selector_is_qr_allowlisted(selector, allow_qr):
            for wm in _WHITE_BG_DECL_RE.finditer(body):
                abs_off = body_offset + wm.start()
                line_no = _line_of_offset(full_text, abs_off)
                if _line_allowed(raw_lines, line_no, _ALLOW_DARK_WHITE_RE):
                    continue
                findings.append({
                    "rule_id": "web-dark-hardcoded-white",
                    "severity": "P1",
                    "blocking": True,
                    "file": rel,
                    "line": line_no,
                    "message": (
                        f"Hardcoded white background in dark-theme selector '{selector}' "
                        "(allowlist explicit QR frames like .pob-qr-frame)."
                    ),
                    "hint": (
                        "Replace hardcoded #fff/#ffffff/rgb(255,255,255) with a semantic dark "
                        "surface CSS variable (e.g. var(--surface-elevated))."
                    ),
                })

        # Rule 3: web-table-nowrap-unclamped
        parts = [p.strip() for p in selector.split(",") if p.strip()]
        if any(_TABLE_CELL_SEL_RE.search(p) for p in parts):
            nw = _NOWRAP_DECL_RE.search(body)
            if nw:
                has_max_w = bool(_MAX_WIDTH_DECL_RE.search(body))
                has_overflow = bool(_OVERFLOW_CLAMP_RE.search(body))
                if not (has_max_w and has_overflow):
                    abs_off = body_offset + nw.start()
                    line_no = _line_of_offset(full_text, abs_off)
                    if not _line_allowed(raw_lines, line_no, _ALLOW_TABLE_NOWRAP_RE):
                        missing = []
                        if not has_max_w:
                            missing.append("max-width")
                        if not has_overflow:
                            missing.append("overflow/overflow-x clamp")
                        findings.append({
                            "rule_id": "web-table-nowrap-unclamped",
                            "severity": "P1",
                            "blocking": True,
                            "file": rel,
                            "line": line_no,
                            "message": (
                                f"Table cell '{selector}' sets white-space: nowrap without "
                                f"{' and '.join(missing)}."
                            ),
                            "hint": (
                                "Add max-width together with overflow: hidden (or overflow-x: clip) "
                                "and text-overflow: ellipsis on nowrap td/th rules."
                            ),
                        })

    return findings


def _check_js_text(
    rel: str,
    raw_lines: list[str],
    full_text: str,
    js_chunk: str,
    chunk_offset: int,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    clean_js = _strip_c_style_comments(js_chunk, strip_strings=False)

    funcs: list[tuple[str, int, int]] = []
    for fm in _JS_FUNC_RE.finditer(clean_js):
        fname = fm.group("fname") or fm.group("vname") or fm.group("mname") or ""
        if fname in {"if", "for", "while", "switch", "catch"}:
            continue
        open_idx = fm.end() - 1
        end_idx = _find_matching_delim(clean_js, open_idx, "{", "}")
        funcs.append((fname, open_idx, end_idx))

    for im in _INNERHTML_ASSIGN_RE.finditer(clean_js):
        target = im.group("target")
        pos = im.start()
        abs_off = chunk_offset + pos
        line_no = _line_of_offset(full_text, abs_off)
        if _line_allowed(raw_lines, line_no, _ALLOW_INNERHTML_RE):
            continue

        enclosing: tuple[str, int, int] | None = None
        for fn in funcs:
            if fn[1] <= pos <= fn[2]:
                if enclosing is None or (fn[2] - fn[1]) < (enclosing[2] - enclosing[1]):
                    enclosing = fn

        fn_name = enclosing[0] if enclosing else ""
        scope_body = clean_js[enclosing[1]:enclosing[2] + 1] if enclosing else clean_js[max(0, pos - 400):pos + 400]
        rhs_window = clean_js[im.end():min(len(clean_js), im.end() + 300)]

        # Skip detached brand-new element construction (in-place keyed creation)
        root_var = target.split(".", 1)[0]
        if enclosing and re.search(
            rf"\b(?:const|let|var)\s+{re.escape(root_var)}\s*=\s*document\.createElement\s*\(",
            clean_js[enclosing[1]:pos],
        ):
            continue

        is_list_ctx = bool(_LIST_RENDER_NAME_RE.search(fn_name) or _LIST_RENDER_NAME_RE.search(target))
        has_anim_marker = bool(_ANIMATED_MARKER_RE.search(rhs_window) or _ANIMATED_MARKER_RE.search(scope_body))
        if not (is_list_ctx and has_anim_marker):
            continue

        findings.append({
            "rule_id": "web-innerhtml-animation-wipe",
            "severity": "P1",
            "blocking": True,
            "file": rel,
            "line": line_no,
            "message": (
                f"'{target}.innerHTML =' inside '{fn_name or rel}' wipes animated badge/spinner "
                "DOM nodes instead of patching in place."
            ),
            "hint": (
                "Patch existing keyed rows in place (textContent/classList/dataset) or mount only "
                "newly created document.createElement nodes to preserve CSS animations."
            ),
        })

    return findings


def _check_swift_text(
    rel: str,
    raw_lines: list[str],
    raw_text: str,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    clean = _strip_c_style_comments(raw_text, strip_strings=True)

    # Part A: .preferredColorScheme(nil)
    for pm in _PREF_COLOR_NIL_RE.finditer(clean):
        line_no = _line_of_offset(clean, pm.start())
        if _line_allowed(raw_lines, line_no, _ALLOW_SHEET_STYLE_RE):
            continue
        findings.append({
            "rule_id": "swift-sheet-missing-interface-style",
            "severity": "P1",
            "blocking": True,
            "file": rel,
            "line": line_no,
            "message": ".preferredColorScheme(nil) drops explicit Tactile Paper theme propagation.",
            "hint": "Pass the active theme's explicit ColorScheme or propagate interface style cleanly.",
        })

    # Part B: .sheet(...) / .fullScreenCover(...) missing interface style / theme propagation
    for sm in _SHEET_OPEN_RE.finditer(clean):
        open_paren = sm.end() - 1
        close_paren = _find_matching_delim(clean, open_paren, "(", ")")
        # Look for trailing closure `{` or `content: {` inside parens
        after = clean[close_paren + 1:]
        ws_len = len(after) - len(after.lstrip())
        closure_open = -1
        if close_paren + 1 + ws_len < len(clean) and clean[close_paren + 1 + ws_len] == "{":
            closure_open = close_paren + 1 + ws_len
        else:
            inner_brace = clean.find("{", open_paren, close_paren)
            if inner_brace != -1:
                closure_open = inner_brace
        if closure_open == -1:
            continue
        closure_end = _find_matching_delim(clean, closure_open, "{", "}")
        sheet_body = clean[closure_open:closure_end + 1]
        line_no = _line_of_offset(clean, sm.start())
        if _line_allowed(raw_lines, line_no, _ALLOW_SHEET_STYLE_RE):
            continue
        if _SHEET_STYLE_PROP_RE.search(sheet_body):
            continue
        findings.append({
            "rule_id": "swift-sheet-missing-interface-style",
            "severity": "P1",
            "blocking": True,
            "file": rel,
            "line": line_no,
            "message": "SwiftUI modal overlay (.sheet/.fullScreenCover) lacks theme or interface style propagation.",
            "hint": (
                "Attach .preferredColorScheme(theme.colorScheme), .environment(\\.colorScheme, ...), "
                "or your theme environment modifier inside the sheet content."
            ),
        })

    return findings


def run_scan(
    root_raw: str,
    allow_qr_selectors: tuple[str, ...] = DEFAULT_QR_ALLOW_SELECTORS,
) -> tuple[int, dict[str, Any]]:
    root = _validate_safe_dir(root_raw)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    symlinks_skipped = 0
    files_scanned = 0
    warnings: list[str] = []
    findings: list[dict[str, Any]] = []

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in dirnames:
            if dname in SKIP_DIRS or dname.endswith("Tests"):
                continue
            dpath = cur / dname
            st = os.lstat(dpath)
            if stat.S_ISLNK(st.st_mode):
                symlinks_skipped += 1
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in filenames:
            ext = Path(fname).suffix.lower()
            if ext not in ALL_EXTS:
                continue
            fpath = cur / fname
            rel = fpath.relative_to(root).as_posix()
            st = os.lstat(fpath)
            if stat.S_ISLNK(st.st_mode):
                symlinks_skipped += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_size > MAX_FILE_BYTES:
                warnings.append(f"skipped oversized file ({st.st_size} bytes): {rel}")
                continue
            try:
                fd = os.open(fpath, flags)
                with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as handle:
                    raw_text = handle.read()
            except OSError as exc:
                warnings.append(f"unreadable file skipped ({rel}): {exc}")
                continue

            files_scanned += 1
            raw_lines = raw_text.splitlines()
            if ext in CSS_EXTS:
                findings.extend(
                    _check_css_text(rel, raw_lines, raw_text, raw_text, 0, allow_qr_selectors)
                )
            elif ext in JS_EXTS:
                findings.extend(
                    _check_js_text(rel, raw_lines, raw_text, raw_text, 0)
                )
            elif ext in HTML_EXTS:
                for sm in _HTML_STYLE_RE.finditer(raw_text):
                    findings.extend(
                        _check_css_text(
                            rel,
                            raw_lines,
                            raw_text,
                            sm.group("body"),
                            sm.start("body"),
                            allow_qr_selectors,
                        )
                    )
                for scm in _HTML_SCRIPT_RE.finditer(raw_text):
                    findings.extend(
                        _check_js_text(
                            rel,
                            raw_lines,
                            raw_text,
                            scm.group("body"),
                            scm.start("body"),
                        )
                    )
            elif ext in SWIFT_EXTS:
                findings.extend(_check_swift_text(rel, raw_lines, raw_text))

    by_rule = {r: 0 for r in RULES}
    p1_count = 0
    p2_count = 0
    for f in findings:
        by_rule[f["rule_id"]] = by_rule.get(f["rule_id"], 0) + 1
        if f["severity"] == "P1":
            p1_count += 1
        else:
            p2_count += 1

    ok = p1_count == 0
    payload: dict[str, Any] = {
        "ok": ok,
        "status": "pass" if ok else "fail",
        "schema_version": SCHEMA_VERSION,
        "command": "scan",
        "root": str(root),
        "files_scanned": files_scanned,
        "symlinks_skipped": symlinks_skipped,
        "summary": {
            "total": len(findings),
            "p1_count": p1_count,
            "p2_count": p2_count,
            "by_rule": by_rule,
        },
        "findings": findings,
        "warnings": warnings,
    }
    return (EXIT_OK if ok else EXIT_POLICY), payload


def _emit(payload: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2))
        return
    status = payload.get("status", "unknown")
    if status == "error":
        print(f"status=error error={payload.get('error', '')}", file=sys.stderr)
        return
    summary = payload.get("summary", {})
    print(
        f"status={status} files={payload.get('files_scanned', 0)} "
        f"findings={summary.get('total', 0)} p1={summary.get('p1_count', 0)}"
    )
    for f in payload.get("findings", []):
        print(f"  [{f['severity']}] {f['rule_id']} {f['file']}:{f['line']} - {f['message']}")


def _build_parser() -> _FailClosedParser:
    parser = _FailClosedParser(
        prog="tactile_paper_lint.py",
        description="Deterministic Web CSS/JS and SwiftUI Tactile Paper lint CLI (--json).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    p_scan = sub.add_parser("scan", help="Scan a repository root for Tactile Paper UI regressions.")
    p_scan.add_argument("--root", required=True, help="Repository root directory to scan.")
    p_scan.add_argument(
        "--allow-qr-selector",
        action="append",
        default=[],
        help="Additional QR frame CSS selector allowlisted from web-dark-hardcoded-white.",
    )
    p_scan.add_argument("--json", action="store_true", help="Emit deterministic JSON output.")
    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    wants_json = "--json" in raw_argv
    parser = _build_parser()
    try:
        args = parser.parse_args(raw_argv)
        if args.command == "scan":
            allow_qr = DEFAULT_QR_ALLOW_SELECTORS + tuple(args.allow_qr_selector)
            rc, payload = run_scan(args.root, allow_qr_selectors=allow_qr)
            _emit(payload, args.json)
            return rc
        raise LintError(f"unsupported command: {args.command}")  # pragma: no cover
    except LintError as exc:
        err_payload = {
            "ok": False,
            "status": "error",
            "schema_version": SCHEMA_VERSION,
            "error": str(exc),
        }
        _emit(err_payload, wants_json)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
