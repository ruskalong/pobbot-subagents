#!/usr/bin/env python3
"""Zero-dependency stdlib --json CLI enforcing declarative cross-platform UI parity contracts."""

from __future__ import annotations

import argparse
import fnmatch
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

MAX_CONTRACT_BYTES = 4 * 1024 * 1024
MAX_SOURCE_BYTES = 4 * 1024 * 1024

SKIP_DIRS = frozenset({
    ".git",
    "node_modules",
    ".build",
    "DerivedData",
    ".derivedData",
    "dist",
    "build",
    "target",
    "__pycache__",
    ".venv",
    "venv",
})

ALLOWED_TOP_KEYS = frozenset({
    "schema_version",
    "name",
    "description",
    "forbidden_theme_hides",
    "required_prop_propagations",
    "cross_platform_pairs",
})
SECTION_KEYS = (
    "forbidden_theme_hides",
    "required_prop_propagations",
    "cross_platform_pairs",
)

CSS_EXTS = frozenset({".css", ".scss", ".less"})
HTML_EXTS = frozenset({".html", ".htm"})
WEB_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm", ".css", ".scss"})
SWIFT_EXTS = frozenset({".swift"})
DEFAULT_HIDE_EXTS = CSS_EXTS | HTML_EXTS | SWIFT_EXTS | frozenset({".js", ".ts", ".tsx", ".jsx"})

_CSS_HIDE_DECL_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:display\s*:\s*none|visibility\s*:\s*hidden|"
    r"opacity\s*:\s*0(?:\.0+)?(?=\s*(?:;|!important|\}|$)))",
    re.IGNORECASE,
)
_HTML_STYLE_RE = re.compile(r"<style\b[^>]*>(?P<body>.*?)</style>", re.IGNORECASE | re.DOTALL)
_THEME_IF_RE = re.compile(
    r"\bif\s+(?P<cond>[^{\n]{1,180})\{",
    re.IGNORECASE,
)
_THEME_COND_TOKEN_RE = re.compile(
    r"(?:!|\!=|==)\s*(?:isDark|isLight|darkMode|lightMode|colorScheme|\.dark|\.light|theme|pobTheme|appTheme)|"
    r"\b(?:isDark|isLight|darkMode|lightMode|colorScheme|theme|pobTheme|appTheme)\b",
    re.IGNORECASE,
)
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class GateError(Exception):
    """Fail-closed contract, path, or runtime error (exit code 1)."""


class _FailClosedParser(argparse.ArgumentParser):
    """Emit exit code 1 on argument parse errors so exit 2 stays strictly policy-only."""

    def error(self, message: str) -> None:  # pragma: no cover - exercised via CLI
        raise GateError(f"argument error: {message}")


def _validate_safe_path(raw: str, expect: str) -> Path:
    if not raw or "\x00" in raw:
        raise GateError(f"invalid {expect} path: empty or contains null byte")
    parts = re.split(r"[\\/]", raw)
    if ".." in parts:
        raise GateError(f"path traversal ('..') is forbidden: {raw}")
    path = Path(raw)
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise GateError(f"{expect} path does not exist or is unreadable: {raw} ({exc})") from exc
    if stat.S_ISLNK(st.st_mode):
        raise GateError(f"symlink {expect} path is forbidden: {raw}")
    if expect == "dir" and not stat.S_ISDIR(st.st_mode):
        raise GateError(f"expected directory path: {raw}")
    if expect == "file" and not stat.S_ISREG(st.st_mode):
        raise GateError(f"expected regular file path: {raw}")
    return path.resolve()


def _validate_rel_spec(spec: str) -> str:
    if not isinstance(spec, str) or not spec.strip() or "\x00" in spec:
        raise GateError(f"invalid relative file spec in contract: {spec!r}")
    norm = spec.strip().replace("\\", "/")
    if norm.startswith("/") or _WIN_DRIVE_RE.match(norm):
        raise GateError(f"absolute file path is forbidden in contract: {spec}")
    if ".." in norm.split("/"):
        raise GateError(f"path traversal ('..') is forbidden in contract: {spec}")
    return norm


def _read_regular_nofollow(path: Path, max_bytes: int) -> str:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise GateError(f"symlink file refused: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise GateError(f"non-regular file refused: {path}")
    if st.st_size > max_bytes:
        raise GateError(f"file exceeds size budget ({st.st_size} > {max_bytes}): {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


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


def _strip_comments(text: str, ext: str) -> str:
    """Strip /* */ and (for non-CSS) // comments while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    is_css = ext in CSS_EXTS
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if not is_css and ch == "/" and nxt == "/":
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
        elif not is_css and ch in ('"', "'", "`"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append(text[i:i + 2])
                    i += 2
                    continue
                out.append(c)
                i += 1
                if c == quote:
                    break
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _parse_css_rules(css_text: str, base_offset: int = 0) -> list[dict[str, Any]]:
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
                rules.extend(_parse_css_rules(body, base_offset + i + 1))
            elif not sel_lower.startswith("@keyframes") and not sel_lower.startswith("@font-face"):
                rules.append({
                    "selector": selector,
                    "body": body,
                    "body_offset": base_offset + i + 1,
                })
            i = close_idx + 1
            header_start = i
            continue
        i += 1
    return rules


def _is_glob(spec: str) -> bool:
    return any(ch in spec for ch in ("*", "?", "["))


def _walk_repo_files(root: Path) -> list[str]:
    rels: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur = Path(dirpath)
        kept: list[str] = []
        for dname in dirnames:
            if dname in SKIP_DIRS:
                continue
            st = os.lstat(cur / dname)
            if stat.S_ISLNK(st.st_mode):
                continue
            kept.append(dname)
        dirnames[:] = kept
        for fname in filenames:
            fpath = cur / fname
            st = os.lstat(fpath)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            rels.append(fpath.relative_to(root).as_posix())
    return rels


def _resolve_specs(
    root: Path,
    all_rels: list[str],
    specs: list[str] | None,
    default_exts: frozenset[str],
) -> tuple[list[str], list[str]]:
    """Return (matched_rels, missing_literal_specs)."""
    if not specs:
        return [r for r in all_rels if Path(r).suffix.lower() in default_exts], []
    matched: list[str] = []
    seen: set[str] = set()
    missing: list[str] = []
    for raw in specs:
        spec = _validate_rel_spec(raw)
        if _is_glob(spec):
            hits = [r for r in all_rels if fnmatch.fnmatch(r, spec)]
            for h in hits:
                if h not in seen:
                    seen.add(h)
                    matched.append(h)
        else:
            candidate = root / spec
            if not candidate.exists():
                missing.append(spec)
                continue
            st = os.lstat(candidate)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                missing.append(spec)
                continue
            resolved = candidate.resolve()
            try:
                rel = resolved.relative_to(root).as_posix()
            except ValueError as exc:
                raise GateError(f"path escapes repository root: {spec}") from exc
            if rel not in seen:
                seen.add(rel)
                matched.append(rel)
    return matched, missing


def _validate_str_list(obj: Any, field: str, *, allow_empty: bool = False) -> list[str]:
    if not isinstance(obj, list) or any(not isinstance(x, str) or not x.strip() for x in obj):
        raise GateError(f"field '{field}' must be a list of non-empty strings")
    if not allow_empty and not obj:
        raise GateError(f"field '{field}' must not be empty")
    return [x.strip() for x in obj]


def _extract_symbols(entry: dict[str, Any], keys: tuple[str, ...], field_label: str) -> list[str]:
    for key in keys:
        if key in entry:
            val = entry[key]
            if isinstance(val, str) and val.strip():
                return [val.strip()]
            return _validate_str_list(val, f"{field_label}.{key}")
    raise GateError(f"missing required symbols field ({'/'.join(keys)}) in {field_label}")


def _validate_contract(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise GateError("contract root must be a JSON object")
    unknown = set(data.keys()) - ALLOWED_TOP_KEYS
    if unknown:
        raise GateError(f"unknown top-level contract keys: {', '.join(sorted(unknown))}")
    if not any(k in data for k in SECTION_KEYS):
        raise GateError(
            "contract must define at least one of: " + ", ".join(SECTION_KEYS)
        )
    if "schema_version" in data and data["schema_version"] != SCHEMA_VERSION:
        raise GateError(f"unsupported schema_version: {data['schema_version']!r}")

    normalized: dict[str, Any] = {
        "forbidden_theme_hides": [],
        "required_prop_propagations": [],
        "cross_platform_pairs": [],
    }

    # 1. forbidden_theme_hides
    raw_hides = data.get("forbidden_theme_hides", [])
    if not isinstance(raw_hides, list):
        raise GateError("forbidden_theme_hides must be a list")
    for idx, item in enumerate(raw_hides):
        if not isinstance(item, dict):
            raise GateError(f"forbidden_theme_hides[{idx}] must be an object")
        cid = str(item.get("id") or f"forbidden_theme_hides[{idx}]")
        files = _validate_str_list(item["files"], f"{cid}.files", allow_empty=True) if "files" in item else None
        if files is not None:
            for f in files:
                _validate_rel_spec(f)
        selectors = _validate_str_list(item["selectors"], f"{cid}.selectors", allow_empty=True) if "selectors" in item else []
        symbols = _validate_str_list(item["symbols"], f"{cid}.symbols", allow_empty=True) if "symbols" in item else []
        if not selectors and not symbols:
            raise GateError(f"{cid} must specify non-empty 'selectors' and/or 'symbols'")
        normalized["forbidden_theme_hides"].append({
            "id": cid,
            "files": files,
            "selectors": selectors,
            "symbols": symbols,
            "hint": str(item.get("hint") or "Keep parity controls visible across all themes."),
        })

    # 2. required_prop_propagations
    raw_props = data.get("required_prop_propagations", [])
    if not isinstance(raw_props, list):
        raise GateError("required_prop_propagations must be a list")
    for idx, item in enumerate(raw_props):
        if not isinstance(item, dict):
            raise GateError(f"required_prop_propagations[{idx}] must be an object")
        cid = str(item.get("id") or f"required_prop_propagations[{idx}]")
        if "files" not in item:
            raise GateError(f"{cid} requires a non-empty 'files' list")
        files = _validate_str_list(item["files"], f"{cid}.files")
        for f in files:
            _validate_rel_spec(f)
        symbols = _extract_symbols(item, ("required_symbols", "symbols", "props"), cid)
        mode = str(item.get("match_mode", "all")).lower()
        if mode not in {"all", "any"}:
            raise GateError(f"{cid}.match_mode must be 'all' or 'any'")
        normalized["required_prop_propagations"].append({
            "id": cid,
            "files": files,
            "symbols": symbols,
            "match_mode": mode,
            "hint": str(item.get("hint") or "Propagate required UI props/environment bindings."),
        })

    # 3. cross_platform_pairs
    raw_pairs = data.get("cross_platform_pairs", [])
    if not isinstance(raw_pairs, list):
        raise GateError("cross_platform_pairs must be a list")
    for idx, item in enumerate(raw_pairs):
        if not isinstance(item, dict):
            raise GateError(f"cross_platform_pairs[{idx}] must be an object")
        cid = str(item.get("id") or f"cross_platform_pairs[{idx}]")
        pair_norm: dict[str, Any] = {
            "id": cid,
            "hint": str(item.get("hint") or "Ensure capability key/endpoint exists on both Web and iOS."),
        }
        for side in ("web", "ios"):
            if side not in item or not isinstance(item[side], dict):
                raise GateError(f"{cid} must define object '{side}'")
            side_obj = item[side]
            s_files = _validate_str_list(side_obj["files"], f"{cid}.{side}.files", allow_empty=True) if "files" in side_obj else None
            if s_files is not None:
                for f in s_files:
                    _validate_rel_spec(f)
            s_syms = _extract_symbols(
                side_obj,
                ("symbols", "keys", "endpoints", "symbol", "key", "endpoint"),
                f"{cid}.{side}",
            )
            s_mode = str(side_obj.get("match_mode", "all")).lower()
            if s_mode not in {"all", "any"}:
                raise GateError(f"{cid}.{side}.match_mode must be 'all' or 'any'")
            pair_norm[side] = {"files": s_files, "symbols": s_syms, "match_mode": s_mode}
        normalized["cross_platform_pairs"].append(pair_norm)

    return normalized


def _symbol_present(clean_text: str, symbol: str) -> bool:
    if symbol.startswith("re:"):
        pattern = symbol[3:]
        try:
            return bool(re.search(pattern, clean_text))
        except re.error as exc:
            raise GateError(f"invalid regex in contract symbol {symbol!r}: {exc}") from exc
    return symbol in clean_text


def _check_css_forbidden_hide(
    rel: str,
    full_text: str,
    css_chunk: str,
    chunk_offset: int,
    selectors: list[str],
    check_id: str,
    hint: str,
) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    clean_css = _strip_comments(css_chunk, ".css")
    rules = _parse_css_rules(clean_css, base_offset=chunk_offset)
    for rule in rules:
        sel = rule["selector"]
        body = rule["body"]
        hm = _CSS_HIDE_DECL_RE.search(body)
        if not hm:
            continue
        for target_sel in selectors:
            if target_sel in sel:
                line_no = _line_of_offset(full_text, rule["body_offset"] + hm.start())
                violations.append({
                    "rule_id": "forbidden-theme-hide",
                    "check_id": check_id,
                    "category": "forbidden_theme_hides",
                    "severity": "P1",
                    "file": rel,
                    "line": line_no,
                    "symbol": target_sel,
                    "message": f"Selector '{target_sel}' is hidden ('{hm.group(0).strip()}') in '{sel}'.",
                    "hint": hint,
                })
    return violations


def _check_code_forbidden_hide(
    rel: str,
    ext: str,
    raw_text: str,
    symbols: list[str],
    check_id: str,
    hint: str,
) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    clean = _strip_comments(raw_text, ext)
    reported: set[tuple[str, int]] = set()

    # 1. Theme-gated `if ... { ... Symbol ... }` blocks
    for im in _THEME_IF_RE.finditer(clean):
        cond = im.group("cond")
        if not _THEME_COND_TOKEN_RE.search(cond):
            continue
        open_idx = im.end() - 1
        end_idx = _find_matching_delim(clean, open_idx, "{", "}")
        body = clean[open_idx:end_idx + 1]
        for sym in symbols:
            pos = body.find(sym)
            if pos != -1:
                line_no = _line_of_offset(clean, open_idx + pos)
                key = (sym, line_no)
                if key not in reported:
                    reported.add(key)
                    violations.append({
                        "rule_id": "forbidden-theme-hide",
                        "check_id": check_id,
                        "category": "forbidden_theme_hides",
                        "severity": "P1",
                        "file": rel,
                        "line": line_no,
                        "symbol": sym,
                        "message": f"Symbol '{sym}' is conditionally hidden under theme guard 'if {cond.strip()}'.",
                        "hint": hint,
                    })

    # 2. Direct `.hidden()` or `.opacity(0)` chained on the symbol
    for sym in symbols:
        pat = re.compile(
            rf"{re.escape(sym)}\b[^\n;{{}}]{{0,120}}(?:\.hidden\s*\(\s*\)|\.opacity\s*\(\s*0(?:\.0+)?\s*\))"
        )
        for m in pat.finditer(clean):
            line_no = _line_of_offset(clean, m.start())
            key = (sym, line_no)
            if key not in reported:
                reported.add(key)
                violations.append({
                    "rule_id": "forbidden-theme-hide",
                    "check_id": check_id,
                    "category": "forbidden_theme_hides",
                    "severity": "P1",
                    "file": rel,
                    "line": line_no,
                    "symbol": sym,
                    "message": f"Symbol '{sym}' is explicitly hidden via .hidden()/.opacity(0).",
                    "hint": hint,
                })
    return violations


def run_check(contract_raw: str, root_raw: str) -> tuple[int, dict[str, Any]]:
    contract_path = _validate_safe_path(contract_raw, expect="file")
    root = _validate_safe_path(root_raw, expect="dir")

    try:
        raw_json = _read_regular_nofollow(contract_path, MAX_CONTRACT_BYTES)
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise GateError(f"malformed contract JSON: {exc}") from exc
    except OSError as exc:
        raise GateError(f"failed to read contract file: {exc}") from exc

    contract = _validate_contract(parsed)
    all_rels = _walk_repo_files(root)

    file_cache: dict[str, tuple[str, str]] = {}
    warnings: list[str] = []

    def load_file(rel: str) -> tuple[str, str] | None:
        if rel in file_cache:
            return file_cache[rel]
        fpath = root / rel
        ext = fpath.suffix.lower()
        try:
            raw = _read_regular_nofollow(fpath, MAX_SOURCE_BYTES)
        except (OSError, GateError) as exc:
            warnings.append(f"skipped unreadable file ({rel}): {exc}")
            return None
        clean = _strip_comments(raw, ext)
        file_cache[rel] = (raw, clean)
        return raw, clean

    checks_total = 0
    passed = 0
    failed = 0
    violations: list[dict[str, Any]] = []

    # 1. forbidden_theme_hides
    for entry in contract["forbidden_theme_hides"]:
        cid = entry["id"]
        hint = entry["hint"]
        matched, missing = _resolve_specs(root, all_rels, entry["files"], DEFAULT_HIDE_EXTS)
        for m in missing:
            checks_total += 1
            failed += 1
            violations.append({
                "rule_id": "forbidden-theme-hide",
                "check_id": cid,
                "category": "forbidden_theme_hides",
                "severity": "P1",
                "file": m,
                "line": 1,
                "symbol": (entry["selectors"] + entry["symbols"])[0],
                "message": f"Declared file '{m}' does not exist in repository root.",
                "hint": hint,
            })
        entry_violations: list[dict[str, Any]] = []
        for rel in matched:
            loaded = load_file(rel)
            if loaded is None:
                continue
            raw, _ = loaded
            ext = Path(rel).suffix.lower()
            if ext in CSS_EXTS and entry["selectors"]:
                entry_violations.extend(
                    _check_css_forbidden_hide(rel, raw, raw, 0, entry["selectors"], cid, hint)
                )
            elif ext in HTML_EXTS and entry["selectors"]:
                for sm in _HTML_STYLE_RE.finditer(raw):
                    entry_violations.extend(
                        _check_css_forbidden_hide(
                            rel, raw, sm.group("body"), sm.start("body"), entry["selectors"], cid, hint
                        )
                    )
            if ext not in CSS_EXTS and entry["symbols"]:
                entry_violations.extend(
                    _check_code_forbidden_hide(rel, ext, raw, entry["symbols"], cid, hint)
                )
        if entry_violations:
            checks_total += len(entry_violations)
            failed += len(entry_violations)
            violations.extend(entry_violations)
        elif not missing:
            checks_total += 1
            passed += 1

    # 2. required_prop_propagations
    for entry in contract["required_prop_propagations"]:
        cid = entry["id"]
        hint = entry["hint"]
        mode = entry["match_mode"]
        matched, missing = _resolve_specs(root, all_rels, entry["files"], DEFAULT_HIDE_EXTS)
        for m in missing:
            checks_total += 1
            failed += 1
            violations.append({
                "rule_id": "missing-prop-propagation",
                "check_id": cid,
                "category": "required_prop_propagations",
                "severity": "P1",
                "file": m,
                "line": 1,
                "symbol": entry["symbols"][0],
                "message": f"Required file '{m}' is missing from repository root.",
                "hint": hint,
            })
        if not matched and not missing:
            checks_total += 1
            failed += 1
            violations.append({
                "rule_id": "missing-prop-propagation",
                "check_id": cid,
                "category": "required_prop_propagations",
                "severity": "P1",
                "file": ",".join(entry["files"]),
                "line": 1,
                "symbol": entry["symbols"][0],
                "message": f"No files matched pattern(s): {', '.join(entry['files'])}.",
                "hint": hint,
            })
        for rel in matched:
            loaded = load_file(rel)
            if loaded is None:
                checks_total += 1
                failed += 1
                continue
            _, clean = loaded
            if mode == "all":
                for sym in entry["symbols"]:
                    checks_total += 1
                    if _symbol_present(clean, sym):
                        passed += 1
                    else:
                        failed += 1
                        violations.append({
                            "rule_id": "missing-prop-propagation",
                            "check_id": cid,
                            "category": "required_prop_propagations",
                            "severity": "P1",
                            "file": rel,
                            "line": 1,
                            "symbol": sym,
                            "message": f"Required symbol '{sym}' not propagated in '{rel}'.",
                            "hint": hint,
                        })
            else:
                checks_total += 1
                if any(_symbol_present(clean, sym) for sym in entry["symbols"]):
                    passed += 1
                else:
                    failed += 1
                    violations.append({
                        "rule_id": "missing-prop-propagation",
                        "check_id": cid,
                        "category": "required_prop_propagations",
                        "severity": "P1",
                        "file": rel,
                        "line": 1,
                        "symbol": " | ".join(entry["symbols"]),
                        "message": f"None of required symbols ({', '.join(entry['symbols'])}) found in '{rel}'.",
                        "hint": hint,
                    })

    # 3. cross_platform_pairs
    for entry in contract["cross_platform_pairs"]:
        cid = entry["id"]
        hint = entry["hint"]
        for side, default_exts in (("web", WEB_EXTS), ("ios", SWIFT_EXTS)):
            side_cfg = entry[side]
            matched, missing = _resolve_specs(root, all_rels, side_cfg["files"], default_exts)
            if missing or not matched:
                checks_total += 1
                failed += 1
                target_desc = ",".join(missing or side_cfg["files"] or [f"*{side}*"])
                violations.append({
                    "rule_id": "cross-platform-parity-gap",
                    "check_id": cid,
                    "category": "cross_platform_pairs",
                    "side": side,
                    "severity": "P1",
                    "file": target_desc,
                    "line": 1,
                    "symbol": side_cfg["symbols"][0],
                    "message": f"No {side} source files matched for parity check '{cid}' ({target_desc}).",
                    "hint": hint,
                })
                continue
            combined_chunks: list[str] = []
            for rel in matched:
                loaded = load_file(rel)
                if loaded is not None:
                    combined_chunks.append(loaded[1])
            combined = "\n".join(combined_chunks)
            if side_cfg["match_mode"] == "all":
                for sym in side_cfg["symbols"]:
                    checks_total += 1
                    if _symbol_present(combined, sym):
                        passed += 1
                    else:
                        failed += 1
                        violations.append({
                            "rule_id": "cross-platform-parity-gap",
                            "check_id": cid,
                            "category": "cross_platform_pairs",
                            "side": side,
                            "severity": "P1",
                            "file": matched[0],
                            "line": 1,
                            "symbol": sym,
                            "message": f"{side.upper()} side missing paired capability '{sym}' in check '{cid}'.",
                            "hint": hint,
                        })
            else:
                checks_total += 1
                if any(_symbol_present(combined, sym) for sym in side_cfg["symbols"]):
                    passed += 1
                else:
                    failed += 1
                    violations.append({
                        "rule_id": "cross-platform-parity-gap",
                        "check_id": cid,
                        "category": "cross_platform_pairs",
                        "side": side,
                        "severity": "P1",
                        "file": matched[0],
                        "line": 1,
                        "symbol": " | ".join(side_cfg["symbols"]),
                        "message": f"{side.upper()} side missing all paired capabilities in check '{cid}'.",
                        "hint": hint,
                    })

    ok = failed == 0
    payload: dict[str, Any] = {
        "ok": ok,
        "status": "pass" if ok else "fail",
        "schema_version": SCHEMA_VERSION,
        "command": "check",
        "contract": str(contract_path),
        "root": str(root),
        "checks_total": checks_total,
        "passed": passed,
        "failed": failed,
        "violations": violations,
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
    print(
        f"status={status} checks={payload.get('checks_total', 0)} "
        f"passed={payload.get('passed', 0)} failed={payload.get('failed', 0)}"
    )
    for v in payload.get("violations", []):
        print(f"  [{v['severity']}] {v['rule_id']} {v['file']}:{v['line']} ({v['symbol']}) - {v['message']}")


def _build_parser() -> _FailClosedParser:
    parser = _FailClosedParser(
        prog="ui_parity_gate.py",
        description="Declarative cross-platform UI parity gate CLI (--json).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    p_check = sub.add_parser("check", help="Evaluate a JSON parity contract against a repository root.")
    p_check.add_argument("--contract", required=True, help="Path to declarative parity-contract.json.")
    p_check.add_argument("--root", required=True, help="Repository root directory to inspect.")
    p_check.add_argument("--json", action="store_true", help="Emit deterministic JSON output.")
    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    wants_json = "--json" in raw_argv
    parser = _build_parser()
    try:
        args = parser.parse_args(raw_argv)
        if args.command == "check":
            rc, payload = run_check(args.contract, args.root)
            _emit(payload, args.json)
            return rc
        raise GateError(f"unsupported command: {args.command}")  # pragma: no cover
    except GateError as exc:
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
