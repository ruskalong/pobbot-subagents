#!/usr/bin/env python3
"""Zero-dependency CLI for bundle, archive, dependency, and size-regression audits."""

from __future__ import annotations

import argparse
import ast
import json
import math
import operator
import os
import re
import shutil
import stat
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_POLICY = 2

SCHEMA_VERSION = 1
CATEGORIES = ("binaries", "fonts", "assets", "extensions_watch", "symbols", "other")

MAX_TOP_LIMIT = 1000
MAX_ZIP_ENTRIES = 100_000
MAX_GZIP_FILE_BYTES = 50 * 1024 * 1024
MAX_JSON_BYTES = 32 * 1024 * 1024
MAX_SWIFT_FILE_BYTES = 4 * 1024 * 1024
MAX_TIMEOUT_SEC = 300.0
BYTES_PER_MB = 1024 * 1024
GZIP_CHUNK_BYTES = 65_536

IOS_MEM_SKIP_DIRS = frozenset({
    ".build", "DerivedData", ".derivedData", "Tests", "node_modules", ".git", "target",
})
IOS_MEM_RULES = (
    "IMAGE_CACHE_CEILING_EXCEEDED",
    "MISSING_MEMORY_WARNING_PURGE",
    "FULLRES_UIIMAGE_DECODE",
    "UNBOUNDED_VSTACK_MESSAGES",
    "ios-eager-vstack-uitextview-burst",
    "ios-mainactor-sync-io",
    "ios-spinner-reset-hazard",
    "ios-scroll-gesture-hijack",
    "ios-disappear-trim-self-hazard",
    "ios-dual-attributed-cache-hazard",
    "ios-observable-body-keystroke-leak",
)
_SAFE_BINOPS: dict[type[ast.operator], Any] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.LShift: operator.lshift,
}
_SAFE_UNARYOPS: dict[type[ast.unaryop], Any] = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
}
_SAFE_EXPR_RE = re.compile(r"^[0-9_\s+\-*()/<]+$")
_TYPE_DECL_RE = re.compile(
    r"\b(?P<kind>class|actor|struct|enum)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b[^{;\n]*\{"
)
_CONST_LIMIT_RE = re.compile(
    r"\b(?:static\s+)?let\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*totalCostLimit[A-Za-z0-9_]*)"
    r"\s*(?::\s*Int(?:64|32)?)?\s*=\s*(?P<expr>[^;\n{}]+)",
    re.IGNORECASE,
)
_ASSIGN_LIMIT_RE = re.compile(
    r"(?P<lhs>(?:[A-Za-z_][A-Za-z0-9_]*\.)*totalCostLimit)\s*=\s*(?P<rhs>[^;\n{}]+)"
)
_INIT_DEFAULT_LIMIT_RE = re.compile(
    r"\btotalCostLimit\s*:\s*Int(?:64|32)?\s*=\s*(?P<default>[A-Za-z0-9_.]+)"
)
_NSCACHE_UIIMAGE_RE = re.compile(r"\bNSCache\s*<[^>]*\bUIImage\b[^>]*>")
_IMAGE_NAME_RE = re.compile(r"(image|thumbnail|photo|avatar|bitmap)", re.IGNORECASE)
_UIIMAGE_DATA_RE = re.compile(r"\bUIImage\s*\(\s*data\s*:")
_FUNC_DECL_RE = re.compile(r"\bfunc\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(")
_ICON_FUNC_RE = re.compile(r"(icon|symbol|badge|favicon)", re.IGNORECASE)
_VSTACK_OPEN_RE = re.compile(r"(?<!Lazy)\bVStack\b(?:\s*\([^)]*\))?\s*\{")
_FOREACH_RE = re.compile(r"\bForEach\s*\(")
_MESSAGES_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])messages(?![A-Za-z0-9_])")
_TAIL_GUARD_FILE_RE = re.compile(r"\b(maxRenderedTailLimit|ChatTailWindowPolicy)\b")
_SLICE_CLAMP_RE = re.compile(r"\.(suffix|prefix)\s*\(")
_ALLOW_UIIMAGE_RE = re.compile(r"ios-mem-lint:\s*allow(?:-uiimage-data)?", re.IGNORECASE)
_ALLOW_EAGER_UITEXTVIEW_RE = re.compile(r"ios-mem-lint:\s*allow-eager-uitextview", re.IGNORECASE)
_ALLOW_SYNC_LAYOUT_RE = re.compile(r"ios-mem-lint:\s*allow-sync-layout", re.IGNORECASE)
_ALLOW_SYNC_IO_RE = re.compile(r"ios-mem-lint:\s*allow-sync-io", re.IGNORECASE)
_ALLOW_SPINNER_RESET_RE = re.compile(r"ios-mem-lint:\s*allow-spinner-reset", re.IGNORECASE)
_ALLOW_SCROLL_GESTURE_HIJACK_RE = re.compile(r"ios-mem-lint:\s*allow-scroll-gesture-hijack", re.IGNORECASE)
_ALLOW_DISAPPEAR_TRIM_SELF_RE = re.compile(r"ios-mem-lint:\s*allow-disappear-trim-self", re.IGNORECASE)
_ALLOW_DUAL_ATTRIBUTED_CACHE_RE = re.compile(r"ios-mem-lint:\s*allow-dual-attributed-cache", re.IGNORECASE)
_ALLOW_OBSERVABLE_BODY_KEYSTROKE_LEAK_RE = re.compile(
    r"ios-mem-lint:\s*allow-observable-body-keystroke-leak",
    re.IGNORECASE,
)
_DETAIL_VIEW_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*DetailView$")
_VIEW_CONFORM_RE = re.compile(r":\s*[^{;\n]*\bView\b")
_BODY_OR_POPOVER_PROP_RE = re.compile(
    r"\bvar\s+(?P<name>body|isComposerPopoverVisible)\b(?:\s*:\s*[^{\n=;]+)?\s*\{"
)
_VIEW_HELPER_PROP_RE = re.compile(
    r"\bvar\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:@ViewBuilder\s+)?(?:some\s+)?View\b\s*\{"
)
_VIEW_HELPER_FUNC_RE = re.compile(
    r"\bfunc\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\([^)]*\)\s*->\s*(?:some\s+)?View\b[^{;\n]*\{"
)
_COMPOSER_KEYSTROKE_PROP_RE = re.compile(
    r"\bcomposerState\.(?P<prop>runs|draftText|savedSelectedRange)\b"
)
_DRAG_ZERO_RE = re.compile(
    r"\bDragGesture\s*\([^)]*\bminimumDistance\s*:\s*(?:0(?:\.0+)?|\.zero)(?![0-9.])"
)
_SCROLL_CONTEXT_RE = re.compile(r"\b(?:ScrollView|List)\b|(?:BubbleRow|Conversation)")
_ON_DISAPPEAR_ANY_RE = re.compile(r"\.onDisappear\s*(?:\(\s*perform\s*:\s*)?\{")
_TRIM_KEEPING_ONLY_RE = re.compile(r"\btrimKeepingOnly\s*\(\s*activeSessionId\s*:\s*(?P<arg>[^,)\n]+)")
_SAFE_ACTIVE_SESSION_ARG_RE = re.compile(
    r"^(?:nil|(?:[A-Za-z_][A-Za-z0-9_]*\.)+(?:activeSessionId|selectedSessionId|currentSessionId))$"
)
_MEMBER_PROP_RE = re.compile(
    r"^\s*(?:(?:private|fileprivate|internal|public|open|static|nonisolated|weak|unowned|lazy)\s+)*"
    r"(?:var|let)\s+[A-Za-z_][A-Za-z0-9_]*\b(?P<rest>[^\n{]*)"
)
_NS_ATTR_STR_RE = re.compile(r"\bNSAttributedString\b")
_SWIFT_ATTR_STR_RE = re.compile(r"(?<!NS)\bAttributedString\b")
_DICT_OR_CACHE_RE = re.compile(r"(?:\[[^\]\n]+:[^\]\n]+\]|\bDictionary\s*<|\bNSCache\s*<)")
_CACHE_TYPE_NAME_RE = re.compile(
    r"(?:Cache|Entry|Store|Render|Markdown|RichText|Attributed|Bucket|Snapshot|Item)",
    re.IGNORECASE,
)
_UI_REP_DECL_RE = re.compile(
    r"\b(?:struct|class)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*:[^{;\n]*\bUIView(?:Controller)?Representable\b"
)
_TINY_RANGE_RE = re.compile(r"^\s*\(\s*0\s*\.\.<\s*([0-5])\b")
_PREPEND_FUNC_RE = re.compile(
    r"(prepend|loadOlder|loadMore|loadHistory|fetchOlder|insertOlder|mergeHistory|backfill)",
    re.IGNORECASE,
)
_LAYOUT_IF_NEEDED_RE = re.compile(r"\.layoutIfNeeded\s*\(")
_MAINACTOR_ATTR_RE = re.compile(r"@MainActor\b")
_NONISOLATED_RE = re.compile(r"\bnonisolated\b")
_DATA_CONTENTS_OF_RE = re.compile(r"\bData\s*\(\s*contentsOf\s*:")
_HISTORY_IO_FUNC_RE = re.compile(
    r"(history|message|msg|merge|prepend|older|segment|hydrate|load|fetch|sync|append|backfill|restore|refresh|reload|parse|render)",
    re.IGNORECASE,
)
_HISTORY_IO_BODY_RE = re.compile(r"\b(messages|segments|history)\b", re.IGNORECASE)
_BG_TASK_RE = re.compile(r"\b(?:Task\.detached|DispatchQueue\.global)\b")
_REPEAT_FOREVER_RE = re.compile(r"\.repeatForever\s*\(")
_ON_DISAPPEAR_RE = re.compile(r"\.onDisappear\s*\{")
_SPINNER_RESET_ASSIGN_RE = re.compile(
    r"\b(?:[A-Za-z_][A-Za-z0-9_]*)?(?:spin|animat|rotat|phase|angle|progress|loading)[A-Za-z0-9_]*\s*=\s*(?:false|0(?:\.0)?|\.zero)\b",
    re.IGNORECASE,
)
_CA_ANIM_GUARD_RE = re.compile(r"\b(?:CABasicAnimation|CAAnimation|TimelineView)\b")
_LIST_OPEN_RE = re.compile(r"\bList\b(?:\s*\([^)]*\))?\s*\{")
_APPKIT_ONLY_RE = re.compile(r"\b(?:canImport\s*\(\s*AppKit\s*\)|os\s*\(\s*macOS\s*\))")
_IOS_COND_RE = re.compile(r"\b(?:canImport\s*\(\s*UIKit\s*\)|os\s*\(\s*iOS\s*\))")

_CRATE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_TREE_PREFIX_RE = re.compile(r"^[\s│├└─|`+-]+")
_AR_SIZE_RE = re.compile(r"^\S+\s+\S+\s+(\d+)\s+[A-Za-z]{3}\s+\d+\s+(?:[\d:]+(?:\s+\d{4})?)\s+(.+)$")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")

_FONT_EXTS = frozenset({".ttf", ".otf", ".woff", ".woff2", ".ttc", ".eot"})
_BINARY_EXTS = frozenset({
    ".dylib", ".so", ".a", ".dll", ".exe", ".dex", ".wasm", ".node",
    ".bc", ".o", ".js", ".mjs", ".cjs", ".css",
})
_WEB_CODE_EXTS = frozenset({".js", ".mjs", ".cjs", ".css"})
_ASSET_EXTS = frozenset({
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".ico", ".icns",
    ".heic", ".heif", ".avif", ".bmp", ".tif", ".tiff", ".car", ".nib",
    ".storyboardc", ".mp3", ".wav", ".m4a", ".aac", ".ogg", ".flac",
    ".mp4", ".mov", ".webm", ".lottie", ".riv", ".pdf", ".strings",
    ".stringsdict", ".xcprivacy", ".tflite", ".onnx",
})
_SYMBOL_EXTS = frozenset({".dsym", ".symbols", ".bcsymbolmap", ".map", ".pdb", ".debug"})
_EXT_WATCH_MARKERS = ("/plugins/", "/watch/", "/extensions/", "/xpcservices/", ".appex/")
_SYMBOL_MARKERS = ("symbols/", "/symbols/", "bcsymbolmaps/", "/bcsymbolmaps/", ".dsym/")
_MACHO_MARKERS = ("/contents/macos/", ".framework/")


class AuditError(Exception):
    """Fail-closed validation, I/O, or tool execution error."""


class _FailClosedParser(argparse.ArgumentParser):
    """Emit exit code 1 on argument parsing errors so exit 2 stays strictly policy-only."""

    def error(self, message: str) -> None:  # pragma: no cover - exercised via CLI
        raise AuditError(f"argument error: {message}")


def _new_categories() -> dict[str, dict[str, int]]:
    return {cat: {"bytes": 0, "compressed_bytes": 0, "count": 0} for cat in CATEGORIES}


def _add_category(categories: dict[str, dict[str, int]], category: str, size: int, comp: int) -> None:
    bucket = categories.get(category)
    if bucket is None:
        bucket = categories["other"]
    bucket["bytes"] += size
    bucket["compressed_bytes"] += comp
    bucket["count"] += 1


def _has_traversal_part(raw: str) -> bool:
    if not raw or "\x00" in raw:
        return True
    normalized = raw.replace("\\", "/")
    return any(part == ".." for part in normalized.split("/"))


def validate_safe_path(raw_path: str, *, expect: str = "any") -> Path:
    """Validate path against empty/null bytes, '..' traversal, and symlink targets."""
    if _has_traversal_part(raw_path):
        raise AuditError(f"unsafe or traversal path rejected: {raw_path!r}")
    candidate = Path(raw_path)
    try:
        st = os.lstat(candidate)
    except OSError as exc:
        raise AuditError(f"path not accessible: {raw_path} ({exc.strerror or exc})") from exc
    if stat.S_ISLNK(st.st_mode):
        raise AuditError(f"symlink target rejected: {raw_path}")
    if expect == "file" and not stat.S_ISREG(st.st_mode):
        raise AuditError(f"expected regular file: {raw_path}")
    if expect == "dir" and not stat.S_ISDIR(st.st_mode):
        raise AuditError(f"expected directory: {raw_path}")
    return candidate


def _validate_zip_member(name: str) -> None:
    if not name or "\x00" in name:
        raise AuditError("archive contains empty or null entry name")
    if name.startswith(("/", "\\")) or _WIN_DRIVE_RE.match(name):
        raise AuditError(f"archive contains absolute path entry: {name}")
    normalized = name.replace("\\", "/")
    if any(part == ".." for part in normalized.split("/")):
        raise AuditError(f"archive contains path traversal entry: {name}")


def _is_within_root(target: Path, root_resolved: Path) -> bool:
    try:
        target.resolve(strict=False).relative_to(root_resolved)
        return True
    except (OSError, ValueError):
        return False


def _is_extensionless_binary(rel_posix: str) -> bool:
    lower = f"/{rel_posix.lower()}"
    base = rel_posix.rsplit("/", 1)[-1]
    if "." in base:
        return False
    if any(marker in lower for marker in _MACHO_MARKERS):
        return True
    parts = rel_posix.split("/")
    # Payload/Demo.app/Demo
    if len(parts) == 3 and parts[0].lower() == "payload" and parts[1].lower().endswith(".app"):
        return True
    # PlugIns/Widget.appex/Widget or Watch/WatchApp.app/WatchApp handled by extensions_watch first
    return False


def classify_component(rel_path: str) -> str:
    """Classify a bundle entry into one of the six canonical size categories."""
    posix = rel_path.replace("\\", "/").lstrip("./")
    lower = posix.lower()
    padded = f"/{lower}"
    ext = Path(posix).suffix.lower()

    if any(marker in lower for marker in _SYMBOL_MARKERS) or ext in _SYMBOL_EXTS:
        return "symbols"
    if any(marker in padded for marker in _EXT_WATCH_MARKERS):
        return "extensions_watch"
    if ext in _FONT_EXTS:
        return "fonts"
    if ext in _BINARY_EXTS or _is_extensionless_binary(posix):
        return "binaries"
    if ext in _ASSET_EXTS:
        return "assets"
    return "other"


def _streaming_gzip_size(path: Path, file_size: int) -> int | None:
    if file_size > MAX_GZIP_FILE_BYTES:
        return None
    compressor = zlib.compressobj(level=6, wbits=16 + zlib.MAX_WBITS)
    total = 0
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        while True:
            chunk = handle.read(GZIP_CHUNK_BYTES)
            if not chunk:
                break
            total += len(compressor.compress(chunk))
    total += len(compressor.flush())
    return total


def _run_subprocess(cmd: list[str], cwd: Path | None, timeout: float) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd is not None else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        raise AuditError(f"command timed out after {timeout:.1f}s: {cmd[0]}") from exc
    except OSError as exc:
        raise AuditError(f"failed to execute {cmd[0]}: {exc}") from exc


def _inspect_archive(target: Path, kind: str, top: int) -> dict[str, Any]:
    archive_bytes = os.lstat(target).st_size
    categories = _new_categories()
    components: list[dict[str, Any]] = []
    warnings: list[str] = []
    symlinks_skipped = 0
    total_bytes = 0
    total_comp = 0
    symbols_bytes = 0
    symbols_comp = 0

    try:
        with zipfile.ZipFile(target, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                raise AuditError(f"archive exceeds entry cap ({MAX_ZIP_ENTRIES})")
            for info in infos:
                _validate_zip_member(info.filename)
                if info.is_dir():
                    continue
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == stat.S_IFLNK:
                    symlinks_skipped += 1
                    continue
                size = max(0, int(info.file_size))
                comp = max(0, int(info.compress_size))
                cat = classify_component(info.filename)
                _add_category(categories, cat, size, comp)
                total_bytes += size
                total_comp += comp
                if cat == "symbols":
                    symbols_bytes += size
                    symbols_comp += comp
                components.append({
                    "path": info.filename,
                    "bytes": size,
                    "compressed_bytes": comp,
                    "gzip_bytes": None,
                    "category": cat,
                })
    except zipfile.BadZipFile as exc:
        raise AuditError(f"invalid or corrupted archive: {target.name} ({exc})") from exc
    except OSError as exc:
        raise AuditError(f"unable to read archive: {exc}") from exc

    components.sort(key=lambda item: (-item["bytes"], item["path"]))
    payload_bytes = total_bytes - symbols_bytes
    payload_comp = total_comp - symbols_comp
    symbols_ratio = round((symbols_bytes / total_bytes) * 100.0, 2) if total_bytes > 0 else 0.0
    if symbols_bytes > 0:
        warnings.append(
            f"Symbols/debug overhead detected: {symbols_bytes} bytes ({symbols_ratio:.2f}% of uncompressed archive)."
        )

    return {
        "status": "pass",
        "schema_version": SCHEMA_VERSION,
        "command": "inspect",
        "target": str(target),
        "kind": kind,
        "total_bytes": total_bytes,
        "total_compressed_bytes": total_comp,
        "archive_file_bytes": archive_bytes,
        "payload_bytes": payload_bytes,
        "payload_compressed_bytes": payload_comp,
        "symbols_overhead_bytes": symbols_bytes,
        "symbols_compressed_bytes": symbols_comp,
        "symbols_ratio_pct": symbols_ratio,
        "symbols_detected": symbols_bytes > 0,
        "web_code_bytes": 0,
        "web_code_gzip_bytes": 0,
        "file_count": len(components),
        "symlinks_skipped": symlinks_skipped,
        "categories": categories,
        "top_components": components[:top],
        "warnings": warnings,
        "degraded": False,
    }


def _inspect_directory(target: Path, kind: str, top: int) -> dict[str, Any]:
    root_resolved = target.resolve(strict=True)
    categories = _new_categories()
    components: list[dict[str, Any]] = []
    warnings: list[str] = []
    symlinks_skipped = 0
    total_bytes = 0
    symbols_bytes = 0
    web_code_bytes = 0
    web_code_gzip_bytes = 0

    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in dirnames:
            dpath = cur / dname
            st = os.lstat(dpath)
            if stat.S_ISLNK(st.st_mode):
                if not _is_within_root(dpath, root_resolved):
                    raise AuditError(f"escaping symlink directory rejected: {dpath.relative_to(target)}")
                symlinks_skipped += 1
            else:
                kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in filenames:
            fpath = cur / fname
            rel = fpath.relative_to(target).as_posix()
            st = os.lstat(fpath)
            if stat.S_ISLNK(st.st_mode):
                if not _is_within_root(fpath, root_resolved):
                    raise AuditError(f"escaping symlink entry rejected: {rel}")
                symlinks_skipped += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            size = max(0, int(st.st_size))
            ext = fpath.suffix.lower()
            gzip_bytes: int | None = None
            comp_bytes = size
            if ext in _WEB_CODE_EXTS:
                try:
                    gzip_bytes = _streaming_gzip_size(fpath, size)
                except OSError as exc:
                    warnings.append(f"gzip skipped for {rel}: {exc}")
                if gzip_bytes is not None:
                    web_code_bytes += size
                    web_code_gzip_bytes += gzip_bytes
                    comp_bytes = gzip_bytes
                else:
                    warnings.append(f"gzip skipped for oversized web asset: {rel}")

            cat = classify_component(rel)
            _add_category(categories, cat, size, comp_bytes)
            total_bytes += size
            if cat == "symbols":
                symbols_bytes += size
            components.append({
                "path": rel,
                "bytes": size,
                "compressed_bytes": comp_bytes,
                "gzip_bytes": gzip_bytes,
                "category": cat,
            })

    components.sort(key=lambda item: (-item["bytes"], item["path"]))
    total_comp = sum(b["compressed_bytes"] for b in categories.values())
    payload_bytes = total_bytes - symbols_bytes
    symbols_ratio = round((symbols_bytes / total_bytes) * 100.0, 2) if total_bytes > 0 else 0.0
    if symbols_bytes > 0:
        warnings.append(
            f"Symbols/sourcemap overhead detected: {symbols_bytes} bytes ({symbols_ratio:.2f}% of directory)."
        )

    return {
        "status": "pass",
        "schema_version": SCHEMA_VERSION,
        "command": "inspect",
        "target": str(target),
        "kind": kind,
        "total_bytes": total_bytes,
        "total_compressed_bytes": total_comp,
        "archive_file_bytes": total_bytes,
        "payload_bytes": payload_bytes,
        "payload_compressed_bytes": total_comp - categories["symbols"]["compressed_bytes"],
        "symbols_overhead_bytes": symbols_bytes,
        "symbols_compressed_bytes": categories["symbols"]["compressed_bytes"],
        "symbols_ratio_pct": symbols_ratio,
        "symbols_detected": symbols_bytes > 0,
        "web_code_bytes": web_code_bytes,
        "web_code_gzip_bytes": web_code_gzip_bytes,
        "file_count": len(components),
        "symlinks_skipped": symlinks_skipped,
        "categories": categories,
        "top_components": components[:top],
        "warnings": warnings,
        "degraded": False,
    }


def _parse_ar_verbose(output: str) -> list[dict[str, Any]]:
    members: list[dict[str, Any]] = []
    for line in output.splitlines():
        match = _AR_SIZE_RE.match(line.strip())
        if match:
            size = int(match.group(1))
            name = match.group(2).strip()
            if name in ("__.SYMDEF", "__.SYMDEF SORTED", "/"):
                continue
            members.append({
                "path": name,
                "bytes": size,
                "compressed_bytes": size,
                "gzip_bytes": None,
                "category": "binaries",
            })
    return members


def _inspect_static_lib(target: Path, top: int) -> dict[str, Any]:
    file_bytes = os.lstat(target).st_size
    categories = _new_categories()
    warnings: list[str] = []
    components: list[dict[str, Any]] = []
    degraded = False

    ar_bin = shutil.which("ar")
    if ar_bin is None:
        degraded = True
        warnings.append("ar tool not found; reporting archive file size only.")
    else:
        try:
            rc, out, err = _run_subprocess([ar_bin, "-tv", str(target)], cwd=None, timeout=30.0)
        except AuditError as exc:
            rc, out, err = 1, "", str(exc)
        if rc == 0:
            components = _parse_ar_verbose(out)
            if not components:
                degraded = True
                warnings.append("ar returned no parseable object members; reporting archive file size.")
        else:
            degraded = True
            detail = err.strip() or f"exit {rc}"
            warnings.append(f"ar inspection failed ({detail}); reporting archive file size only.")

    if not components:
        components = [{
            "path": target.name,
            "bytes": file_bytes,
            "compressed_bytes": file_bytes,
            "gzip_bytes": None,
            "category": "binaries",
        }]
    for item in components:
        _add_category(categories, "binaries", item["bytes"], item["bytes"])
    components.sort(key=lambda item: (-item["bytes"], item["path"]))

    return {
        "status": "pass",
        "schema_version": SCHEMA_VERSION,
        "command": "inspect",
        "target": str(target),
        "kind": "static_lib",
        "total_bytes": file_bytes,
        "total_compressed_bytes": file_bytes,
        "archive_file_bytes": file_bytes,
        "payload_bytes": file_bytes,
        "payload_compressed_bytes": file_bytes,
        "symbols_overhead_bytes": 0,
        "symbols_compressed_bytes": 0,
        "symbols_ratio_pct": 0.0,
        "symbols_detected": False,
        "web_code_bytes": 0,
        "web_code_gzip_bytes": 0,
        "file_count": len(components),
        "symlinks_skipped": 0,
        "categories": categories,
        "top_components": components[:top],
        "warnings": warnings,
        "degraded": degraded,
    }


def inspect_target(target: Path, top: int = 15) -> dict[str, Any]:
    """Inspect an archive (.ipa/.apk/.aab), directory (.app/dist), or static library (.a)."""
    if top < 1 or top > MAX_TOP_LIMIT:
        raise AuditError(f"--top must be between 1 and {MAX_TOP_LIMIT}")
    st = os.lstat(target)
    if stat.S_ISLNK(st.st_mode):
        raise AuditError(f"symlink target rejected: {target}")
    suffix = target.suffix.lower()
    if stat.S_ISDIR(st.st_mode):
        kind = "app" if suffix == ".app" else "dir"
        return _inspect_directory(target, kind=kind, top=top)
    if stat.S_ISREG(st.st_mode):
        if suffix in (".ipa", ".apk", ".aab"):
            return _inspect_archive(target, kind=suffix[1:], top=top)
        if suffix == ".a":
            return _inspect_static_lib(target, top=top)
        raise AuditError(f"unsupported file type for inspect: {target.name} (expected .ipa, .apk, .aab, .a, or dir)")
    raise AuditError(f"unsupported target path type: {target}")


def _validate_crate_token(token: str, label: str) -> str:
    if not _CRATE_RE.match(token):
        raise AuditError(f"invalid {label}: {token!r}")
    return token


def _norm_crate(name: str) -> str:
    return name.lower().replace("_", "-")


def _parse_cargo_tree(output: str) -> list[dict[str, str]]:
    seen: dict[str, dict[str, str]] = {}
    for raw_line in output.splitlines():
        cleaned = _TREE_PREFIX_RE.sub("", raw_line).strip()
        if not cleaned:
            continue
        parts = cleaned.split()
        name = parts[0]
        if not _CRATE_RE.match(name):
            continue
        version = parts[1] if len(parts) >= 2 and parts[1].startswith("v") else ""
        key = f"{_norm_crate(name)}@{version}"
        if key not in seen:
            seen[key] = {"name": name, "version": version}
    return sorted(seen.values(), key=lambda c: (c["name"].lower(), c["version"]))


def run_cargo_deps(
    manifest: str,
    package: str,
    target: str | None,
    forbid_csv: str,
    timeout: float = 60.0,
) -> tuple[int, dict[str, Any]]:
    """Audit Cargo normal dependency graph for forbidden heavy crates."""
    if not math.isfinite(timeout) or timeout <= 0 or timeout > MAX_TIMEOUT_SEC:
        raise AuditError(f"--timeout must be in (0, {MAX_TIMEOUT_SEC}]")
    manifest_path = validate_safe_path(manifest, expect="file")
    pkg = _validate_crate_token(package, "--package")
    triple = _validate_crate_token(target, "--target") if target else None

    forbidden: list[str] = []
    for raw_item in forbid_csv.split(",") if forbid_csv else []:
        item = raw_item.strip()
        if item:
            forbidden.append(_validate_crate_token(item, "--forbid crate"))
    forbid_keys = {_norm_crate(name) for name in forbidden}

    cargo_bin = shutil.which("cargo")
    if cargo_bin is None:
        raise AuditError("cargo executable not found on PATH")

    cmd = [
        cargo_bin, "tree",
        "--manifest-path", str(manifest_path),
        "-p", pkg,
        "--edges", "normal",
        "--prefix", "none",
        "--format", "{p}",
    ]
    if triple is not None:
        cmd.extend(["--target", triple])

    rc, out, err = _run_subprocess(cmd, cwd=manifest_path.parent, timeout=timeout)
    if rc != 0:
        detail = (err or out).strip().splitlines()
        msg = detail[-1] if detail else f"exit code {rc}"
        return EXIT_ERROR, {
            "status": "error",
            "schema_version": SCHEMA_VERSION,
            "command": "cargo-deps",
            "manifest": str(manifest_path),
            "package": pkg,
            "target": triple,
            "error": f"cargo tree failed: {msg}",
        }

    crates = _parse_cargo_tree(out)
    hits = [c for c in crates if _norm_crate(c["name"]) in forbid_keys]
    status = "fail" if hits else "pass"
    exit_code = EXIT_POLICY if hits else EXIT_OK
    return exit_code, {
        "status": status,
        "schema_version": SCHEMA_VERSION,
        "command": "cargo-deps",
        "manifest": str(manifest_path),
        "package": pkg,
        "target": triple,
        "crate_count": len(crates),
        "forbidden_list": sorted(forbidden),
        "forbidden_hits": hits,
        "crates": crates,
    }


def _load_inspect_json(raw_path: str, label: str) -> dict[str, Any]:
    path = validate_safe_path(raw_path, expect="file")
    size = os.lstat(path).st_size
    if size > MAX_JSON_BYTES:
        raise AuditError(f"{label} JSON exceeds max allowed size ({MAX_JSON_BYTES} bytes)")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            data = json.load(handle, parse_constant=lambda tok: (_ for _ in ()).throw(AuditError(f"non-finite JSON constant: {tok}")))
    except AuditError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuditError(f"invalid {label} JSON ({path.name}): {exc}") from exc

    if not isinstance(data, dict):
        raise AuditError(f"{label} JSON must be an object")
    total = data.get("total_bytes")
    if isinstance(total, bool) or not isinstance(total, (int, float)) or not math.isfinite(total) or total < 0:
        raise AuditError(f"{label} JSON missing valid non-negative 'total_bytes'")
    return data


def _extract_component_map(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    items = report.get("top_components")
    if not isinstance(items, list):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        path = item.get("path")
        size = item.get("bytes")
        if isinstance(path, str) and isinstance(size, (int, float)) and not isinstance(size, bool):
            out[path] = {"bytes": int(size), "category": str(item.get("category", "other"))}
    return out


def _extract_category_bytes(report: dict[str, Any]) -> dict[str, int]:
    cats = report.get("categories")
    if not isinstance(cats, dict):
        return {}
    out: dict[str, int] = {}
    for key, val in cats.items():
        if isinstance(val, dict) and isinstance(val.get("bytes"), (int, float)) and not isinstance(val.get("bytes"), bool):
            out[str(key)] = int(val["bytes"])
    return out


def run_ratchet(
    baseline_path: str,
    current_path: str,
    max_delta_mb: float = 1.0,
    max_delta_pct: float = 5.0,
) -> tuple[int, dict[str, Any]]:
    """Compare current inspect JSON against baseline JSON and flag size regressions."""
    if not math.isfinite(max_delta_mb) or max_delta_mb < 0.0:
        raise AuditError("--max-delta-mb must be a finite number >= 0")
    if not math.isfinite(max_delta_pct) or max_delta_pct < 0.0:
        raise AuditError("--max-delta-pct must be a finite number >= 0")

    base = _load_inspect_json(baseline_path, "baseline")
    cur = _load_inspect_json(current_path, "current")

    base_bytes = int(base["total_bytes"])
    cur_bytes = int(cur["total_bytes"])
    delta_bytes = cur_bytes - base_bytes
    delta_mb = round(delta_bytes / BYTES_PER_MB, 4)
    delta_pct = round((delta_bytes / base_bytes) * 100.0, 2) if base_bytes > 0 else 0.0

    exceeded_mb = delta_bytes > 0 and (delta_bytes / BYTES_PER_MB) > max_delta_mb
    exceeded_pct = delta_bytes > 0 and base_bytes > 0 and ((delta_bytes / base_bytes) * 100.0) > max_delta_pct
    regressed = exceeded_mb or exceeded_pct

    base_cats = _extract_category_bytes(base)
    cur_cats = _extract_category_bytes(cur)
    all_cats = sorted(set(base_cats) | set(cur_cats))
    category_deltas: list[dict[str, Any]] = []
    for cat in all_cats:
        b = base_cats.get(cat, 0)
        c = cur_cats.get(cat, 0)
        category_deltas.append({
            "category": cat,
            "baseline_bytes": b,
            "current_bytes": c,
            "delta_bytes": c - b,
        })
    category_deltas.sort(key=lambda x: (-x["delta_bytes"], x["category"]))

    base_comps = _extract_component_map(base)
    cur_comps = _extract_component_map(cur)
    offending: list[dict[str, Any]] = []
    for path, info in cur_comps.items():
        b_size = base_comps[path]["bytes"] if path in base_comps else 0
        c_size = info["bytes"]
        diff = c_size - b_size
        if diff > 0:
            offending.append({
                "path": path,
                "category": info["category"],
                "change": "grown" if path in base_comps else "added",
                "baseline_bytes": b_size,
                "current_bytes": c_size,
                "delta_bytes": diff,
                "delta_mb": round(diff / BYTES_PER_MB, 4),
            })
    offending.sort(key=lambda x: (-x["delta_bytes"], x["path"]))

    return (EXIT_POLICY if regressed else EXIT_OK), {
        "status": "fail" if regressed else "pass",
        "schema_version": SCHEMA_VERSION,
        "command": "ratchet",
        "baseline_bytes": base_bytes,
        "current_bytes": cur_bytes,
        "delta_bytes": delta_bytes,
        "delta_mb": delta_mb,
        "delta_pct": delta_pct,
        "max_delta_mb": max_delta_mb,
        "max_delta_pct": max_delta_pct,
        "exceeded_mb": exceeded_mb,
        "exceeded_pct": exceeded_pct,
        "category_deltas": category_deltas,
        "offending_components": offending[:15],
    }


def _eval_safe_byte_expr(raw: str) -> int | None:
    """Safely evaluate integer byte arithmetic (e.g. '24 * 1024 * 1024' or '48_000_000')."""
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > 128 or not _SAFE_EXPR_RE.match(cleaned):
        return None
    try:
        tree = ast.parse(cleaned, mode="eval")
    except SyntaxError:
        return None

    def _walk(node: ast.AST) -> int | None:
        if isinstance(node, ast.Expression):
            return _walk(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.UnaryOp) and type(node.op) in _SAFE_UNARYOPS:
            val = _walk(node.operand)
            return _SAFE_UNARYOPS[type(node.op)](val) if val is not None else None
        if isinstance(node, ast.BinOp) and type(node.op) in _SAFE_BINOPS:
            left = _walk(node.left)
            right = _walk(node.right)
            if left is None or right is None:
                return None
            if isinstance(node.op, ast.LShift) and (right < 0 or right > 40):
                return None
            if isinstance(node.op, ast.FloorDiv) and right == 0:
                return None
            return int(_SAFE_BINOPS[type(node.op)](left, right))
        return None

    result = _walk(tree)
    if result is None or result < 0 or result > (1 << 50):
        return None
    return result


def _mask_non_ios_blocks(text: str) -> str:
    """Blank out macOS/AppKit-only conditional compilation blocks while preserving line numbers."""
    lines = text.splitlines(keepends=True)
    # Stack entries: (active_non_ios, parent_saw_ios_only)
    stack: list[tuple[bool, bool]] = []
    out: list[str] = []
    for line in lines:
        stripped = line.lstrip()
        if stripped.startswith("#if "):
            cond = stripped[4:]
            has_appkit = bool(_APPKIT_ONLY_RE.search(cond))
            has_ios = bool(_IOS_COND_RE.search(cond))
            non_ios = has_appkit and not has_ios
            stack.append((non_ios, has_ios and not has_appkit))
            out.append("\n" if line.endswith("\n") else "")
            continue
        if stripped.startswith("#elseif "):
            cond = stripped[8:]
            has_appkit = bool(_APPKIT_ONLY_RE.search(cond))
            has_ios = bool(_IOS_COND_RE.search(cond))
            if stack:
                _, saw_ios = stack.pop()
                non_ios = has_appkit and not has_ios
                stack.append((non_ios, saw_ios or (has_ios and not has_appkit)))
            out.append("\n" if line.endswith("\n") else "")
            continue
        if stripped.startswith("#else"):
            if stack:
                _, saw_ios = stack.pop()
                stack.append((saw_ios, saw_ios))
            out.append("\n" if line.endswith("\n") else "")
            continue
        if stripped.startswith("#endif"):
            if stack:
                stack.pop()
            out.append("\n" if line.endswith("\n") else "")
            continue
        if any(entry[0] for entry in stack):
            out.append("\n" if line.endswith("\n") else "")
        else:
            out.append(line)
    return "".join(out)


def _strip_swift_comments_and_strings(text: str) -> str:
    """Replace Swift comments and string literal contents with spaces, preserving newlines."""
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        # Line comment
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Block comment (supports Swift nesting)
        if ch == "/" and nxt == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                c = text[i]
                nc = text[i + 1] if i + 1 < n else ""
                if c == "/" and nc == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif c == "*" and nc == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                elif c == "\n":
                    out.append("\n")
                    i += 1
                else:
                    out.append(" ")
                    i += 1
            continue
        # Multiline string literal
        if ch == '"' and text[i:i + 3] == '"""':
            out.append("   ")
            i += 3
            while i < n:
                if text[i:i + 3] == '"""':
                    out.append("   ")
                    i += 3
                    break
                if text[i] == "\\" and i + 1 < n:
                    out.append(" " if text[i + 1] != "\n" else " \n")
                    if text[i + 1] != "\n":
                        out.append(" ")
                    i += 2
                    continue
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        # Single-line string literal
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out.append("  " if text[i + 1] != "\n" else " \n")
                    i += 2
                    continue
                if text[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                if text[i] == "\n":
                    out.append("\n")
                    i += 1
                    break
                out.append(" ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _find_matching_delim(text: str, start_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for i in range(start_idx, len(text)):
        c = text[i]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return len(text)


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _should_skip_swift_dir(name: str) -> bool:
    return name in IOS_MEM_SKIP_DIRS or name.endswith("Tests")


def _extract_swift_types(clean_text: str) -> list[dict[str, Any]]:
    types: list[dict[str, Any]] = []
    for match in _TYPE_DECL_RE.finditer(clean_text):
        open_idx = match.end() - 1
        end_idx = _find_matching_delim(clean_text, open_idx, "{", "}")
        types.append({
            "kind": match.group("kind"),
            "name": match.group("name"),
            "start": match.start(),
            "open": open_idx,
            "end": end_idx,
            "line": _line_of_offset(clean_text, match.start()),
            "body": clean_text[open_idx:end_idx + 1],
        })
    return types


def _enclosing_type(types: list[dict[str, Any]], offset: int) -> dict[str, Any] | None:
    best: dict[str, Any] | None = None
    for t in types:
        if t["open"] <= offset <= t["end"]:
            if best is None or (t["end"] - t["start"]) < (best["end"] - best["start"]):
                best = t
    return best


def _is_image_cache_context(type_info: dict[str, Any] | None, clean_text: str) -> bool:
    body = type_info["body"] if type_info is not None else clean_text
    if "NSCache" not in body:
        return False
    if _NSCACHE_UIIMAGE_RE.search(body):
        return True
    name = type_info["name"] if type_info is not None else ""
    return bool(_IMAGE_NAME_RE.search(name))


def _resolve_limit_expr(
    rhs_raw: str,
    type_info: dict[str, Any] | None,
    local_consts: dict[str, tuple[int, str]],
    global_consts: dict[tuple[str, str], tuple[int, str]],
    init_defaults: dict[str, str],
) -> tuple[int, str] | None:
    rhs = rhs_raw.split("//", 1)[0].strip()
    if rhs.startswith("max("):
        return None
    direct = _eval_safe_byte_expr(rhs)
    if direct is not None:
        return direct, rhs
    ident = rhs.removeprefix("self.")
    if ident in init_defaults:
        rhs_ref = init_defaults[ident]
        ident = rhs_ref.removeprefix("self.")
        rhs = rhs_ref
    if "." in ident:
        owner, member = ident.rsplit(".", 1)
        if (owner, member) in global_consts:
            return global_consts[(owner, member)][0], ident
    if type_info is not None and (type_info["name"], ident) in global_consts:
        return global_consts[(type_info["name"], ident)][0], f"{type_info['name']}.{ident}"
    if ident in local_consts:
        return local_consts[ident][0], ident
    return None


def _check_missing_memory_warning(rel: str, clean_text: str, types: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for t in types:
        if t["kind"] not in ("class", "actor"):
            continue
        if not _is_image_cache_context(t, clean_text):
            continue
        if "didReceiveMemoryWarningNotification" not in t["body"]:
            findings.append({
                "rule": "MISSING_MEMORY_WARNING_PURGE",
                "severity": "P2",
                "blocking": False,
                "file": rel,
                "line": t["line"],
                "message": (
                    f"{t['kind']} '{t['name']}' holds an image NSCache without observing "
                    "didReceiveMemoryWarningNotification."
                ),
            })
    return findings


def _check_fullres_uiimage_decode(
    rel: str,
    raw_lines: list[str],
    clean_text: str,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    funcs: list[tuple[str, int, int]] = []
    for fm in _FUNC_DECL_RE.finditer(clean_text):
        brace_idx = clean_text.find("{", fm.end())
        if brace_idx == -1 or brace_idx - fm.end() > 200:
            continue
        end_idx = _find_matching_delim(clean_text, brace_idx, "{", "}")
        funcs.append((fm.group("name"), brace_idx, end_idx))

    for match in _UIIMAGE_DATA_RE.finditer(clean_text):
        line_no = _line_of_offset(clean_text, match.start())
        cur_raw = raw_lines[line_no - 1] if line_no - 1 < len(raw_lines) else ""
        prev_raw = raw_lines[line_no - 2] if line_no >= 2 else ""
        if _ALLOW_UIIMAGE_RE.search(cur_raw) or _ALLOW_UIIMAGE_RE.search(prev_raw):
            continue

        enclosing_fn: tuple[str, int, int] | None = None
        for fn in funcs:
            if fn[1] <= match.start() <= fn[2]:
                if enclosing_fn is None or (fn[2] - fn[1]) < (enclosing_fn[2] - enclosing_fn[1]):
                    enclosing_fn = fn

        if enclosing_fn is not None:
            fn_name, fn_start, fn_end = enclosing_fn
            if _ICON_FUNC_RE.search(fn_name):
                continue
            scope = clean_text[fn_start:fn_end + 1]
            if "CGImageSourceCreateThumbnailAtIndex" in scope:
                continue
        else:
            win_start = max(0, line_no - 31)
            win_end = min(len(raw_lines), line_no + 30)
            window_text = "\n".join(raw_lines[win_start:win_end])
            if "CGImageSourceCreateThumbnailAtIndex" in window_text:
                continue

        findings.append({
            "rule": "FULLRES_UIIMAGE_DECODE",
            "severity": "P2",
            "blocking": False,
            "file": rel,
            "line": line_no,
            "message": "UIImage(data:) decode without CGImageSourceCreateThumbnailAtIndex downsampling.",
        })
    return findings


def _check_unbounded_vstack_messages(rel: str, clean_text: str) -> list[dict[str, Any]]:
    if _TAIL_GUARD_FILE_RE.search(clean_text):
        return []
    findings: list[dict[str, Any]] = []
    seen_lines: set[int] = set()
    lazy_ranges: list[tuple[int, int]] = []
    for lm in re.finditer(r"\bLazyVStack\b(?:\s*\([^)]*\))?\s*\{", clean_text):
        open_idx = lm.end() - 1
        lazy_ranges.append((open_idx, _find_matching_delim(clean_text, open_idx, "{", "}")))

    for vm in _VSTACK_OPEN_RE.finditer(clean_text):
        v_open = vm.end() - 1
        v_end = _find_matching_delim(clean_text, v_open, "{", "}")
        for fm in _FOREACH_RE.finditer(clean_text, v_open, v_end):
            fe_pos = fm.start()
            # Ignore ForEach inside a nested LazyVStack within this VStack
            if any(lo <= fe_pos <= le and lo > v_open for lo, le in lazy_ranges):
                continue
            paren_open = fm.end() - 1
            paren_end = _find_matching_delim(clean_text, paren_open, "(", ")")
            fe_args = clean_text[paren_open:paren_end + 1]
            if not _MESSAGES_TOKEN_RE.search(fe_args):
                continue
            if _SLICE_CLAMP_RE.search(fe_args):
                continue
            line_no = _line_of_offset(clean_text, fe_pos)
            if line_no in seen_lines:
                continue
            seen_lines.add(line_no)
            findings.append({
                "rule": "UNBOUNDED_VSTACK_MESSAGES",
                "severity": "P2",
                "blocking": False,
                "file": rel,
                "line": line_no,
                "message": (
                    "Eager VStack iterates ForEach over 'messages' without "
                    "maxRenderedTailLimit or tail-window slicing."
                ),
            })
    return findings


def _line_allowed(raw_lines: list[str], line_no: int, pattern: re.Pattern[str]) -> bool:
    cur = raw_lines[line_no - 1] if 0 <= line_no - 1 < len(raw_lines) else ""
    prev = raw_lines[line_no - 2] if line_no >= 2 else ""
    return bool(pattern.search(cur) or pattern.search(prev))


def _check_eager_vstack_uitextview_burst(
    rel: str,
    raw_lines: list[str],
    clean_text: str,
    ui_rep_types: set[str],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_lines: set[int] = set()
    hint = (
        "Use LazyVStack/List with tail-windowing and avoid eager UITextView mounts "
        "or synchronous layoutIfNeeded() during history prepends."
    )

    lazy_ranges: list[tuple[int, int]] = []
    for lm in re.finditer(r"\bLazyVStack\b(?:\s*\([^)]*\))?\s*\{", clean_text):
        open_idx = lm.end() - 1
        lazy_ranges.append((open_idx, _find_matching_delim(clean_text, open_idx, "{", "}")))
    for lm in _LIST_OPEN_RE.finditer(clean_text):
        open_idx = lm.end() - 1
        lazy_ranges.append((open_idx, _find_matching_delim(clean_text, open_idx, "{", "}")))

    rep_pattern: re.Pattern[str] | None = None
    if ui_rep_types:
        names = "|".join(re.escape(n) for n in sorted(ui_rep_types, key=len, reverse=True))
        rep_pattern = re.compile(rf"\b(?:UITextView|UIViewRepresentable|{names})\b\s*[({{:]?")
    else:
        rep_pattern = re.compile(r"\b(?:UITextView|UIViewRepresentable)\b")

    for vm in _VSTACK_OPEN_RE.finditer(clean_text):
        v_open = vm.end() - 1
        v_end = _find_matching_delim(clean_text, v_open, "{", "}")
        for fm in _FOREACH_RE.finditer(clean_text, v_open, v_end):
            fe_pos = fm.start()
            if any(lo <= fe_pos <= le and lo > v_open for lo, le in lazy_ranges):
                continue
            paren_open = fm.end() - 1
            paren_end = _find_matching_delim(clean_text, paren_open, "(", ")")
            fe_args = clean_text[paren_open:paren_end + 1]
            if _TINY_RANGE_RE.match(fe_args):
                continue
            brace_open = clean_text.find("{", paren_end + 1)
            if brace_open == -1 or brace_open >= v_end:
                continue
            brace_end = _find_matching_delim(clean_text, brace_open, "{", "}")
            fe_body = clean_text[brace_open:brace_end + 1]
            if not rep_pattern.search(fe_body):
                continue
            line_no = _line_of_offset(clean_text, fe_pos)
            if line_no in seen_lines or _line_allowed(raw_lines, line_no, _ALLOW_EAGER_UITEXTVIEW_RE):
                continue
            seen_lines.add(line_no)
            findings.append({
                "rule": "ios-eager-vstack-uitextview-burst",
                "rule_id": "ios-eager-vstack-uitextview-burst",
                "severity": "P1",
                "blocking": True,
                "file": rel,
                "line": line_no,
                "message": "Eager VStack + ForEach mounts UITextView/UIViewRepresentable rows synchronously.",
                "hint": hint,
            })

    # Pattern B: synchronous layoutIfNeeded() inside prepend/history-load paths
    for fm in _FUNC_DECL_RE.finditer(clean_text):
        fn_name = fm.group("name")
        if not _PREPEND_FUNC_RE.search(fn_name):
            continue
        brace_open = clean_text.find("{", fm.end())
        if brace_open == -1 or brace_open - fm.end() > 200:
            continue
        brace_end = _find_matching_delim(clean_text, brace_open, "{", "}")
        for lm in _LAYOUT_IF_NEEDED_RE.finditer(clean_text, brace_open, brace_end):
            line_no = _line_of_offset(clean_text, lm.start())
            if line_no in seen_lines or _line_allowed(raw_lines, line_no, _ALLOW_SYNC_LAYOUT_RE):
                continue
            seen_lines.add(line_no)
            findings.append({
                "rule": "ios-eager-vstack-uitextview-burst",
                "rule_id": "ios-eager-vstack-uitextview-burst",
                "severity": "P1",
                "blocking": True,
                "file": rel,
                "line": line_no,
                "message": f"Synchronous layoutIfNeeded() inside history/prepend path '{fn_name}'.",
                "hint": hint,
            })

    return findings


def _is_offset_inside_bg_block(clean_text: str, scope_start: int, target_offset: int) -> bool:
    for bm in _BG_TASK_RE.finditer(clean_text, scope_start, target_offset):
        brace_open = clean_text.find("{", bm.end())
        if brace_open == -1 or brace_open > target_offset:
            continue
        brace_end = _find_matching_delim(clean_text, brace_open, "{", "}")
        if brace_open <= target_offset <= brace_end:
            return True
    return False


def _check_mainactor_sync_io(
    rel: str,
    raw_lines: list[str],
    clean_text: str,
    types: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    hint = (
        "Move Data(contentsOf:) off @MainActor into a detached/background Task or actor "
        "before merging history or messages."
    )
    mainactor_types: set[int] = set()
    for t in types:
        prefix_start = max(0, t["start"] - 160)
        if _MAINACTOR_ATTR_RE.search(clean_text[prefix_start:t["start"]]):
            mainactor_types.add(t["start"])

    funcs: list[tuple[str, int, int, int]] = []
    for fm in _FUNC_DECL_RE.finditer(clean_text):
        brace_open = clean_text.find("{", fm.end())
        if brace_open == -1 or brace_open - fm.end() > 240:
            continue
        brace_end = _find_matching_delim(clean_text, brace_open, "{", "}")
        funcs.append((fm.group("name"), fm.start(), brace_open, brace_end))

    for dm in _DATA_CONTENTS_OF_RE.finditer(clean_text):
        pos = dm.start()
        line_no = _line_of_offset(clean_text, pos)
        if _line_allowed(raw_lines, line_no, _ALLOW_SYNC_IO_RE):
            continue

        enclosing_fn: tuple[str, int, int, int] | None = None
        for fn in funcs:
            if fn[2] <= pos <= fn[3]:
                if enclosing_fn is None or (fn[3] - fn[2]) < (enclosing_fn[3] - enclosing_fn[2]):
                    enclosing_fn = fn
        if enclosing_fn is None:
            continue

        fn_name, fn_start, fn_open, fn_end = enclosing_fn
        fn_header = clean_text[max(0, fn_start - 120):fn_open]
        if _NONISOLATED_RE.search(fn_header):
            continue

        tinfo = _enclosing_type(types, pos)
        type_is_main = tinfo is not None and tinfo["start"] in mainactor_types
        fn_is_main = bool(_MAINACTOR_ATTR_RE.search(fn_header))
        if not (type_is_main or fn_is_main):
            continue

        fn_body = clean_text[fn_open:fn_end + 1]
        if not (_HISTORY_IO_FUNC_RE.search(fn_name) or _HISTORY_IO_BODY_RE.search(fn_body)):
            continue
        if _is_offset_inside_bg_block(clean_text, fn_open, pos):
            continue

        findings.append({
            "rule": "ios-mainactor-sync-io",
            "rule_id": "ios-mainactor-sync-io",
            "severity": "P1",
            "blocking": True,
            "file": rel,
            "line": line_no,
            "message": f"Synchronous Data(contentsOf:) inside @MainActor path '{fn_name}'.",
            "hint": hint,
        })

    return findings


def _check_spinner_reset_hazard(
    rel: str,
    raw_lines: list[str],
    clean_text: str,
    types: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    hint = (
        "Drive continuous spinners with GPU CABasicAnimation (or TimelineView) decoupled "
        "from live data refreshes and .onDisappear state resets."
    )
    scopes: list[tuple[int, int]] = []
    if types:
        for t in types:
            scopes.append((t["open"], t["end"]))
    else:
        scopes.append((0, len(clean_text)))

    seen_lines: set[int] = set()
    for s_open, s_end in scopes:
        body = clean_text[s_open:s_end + 1]
        rf_match = _REPEAT_FOREVER_RE.search(body)
        if not rf_match:
            continue
        if _CA_ANIM_GUARD_RE.search(body):
            continue
        rf_line = _line_of_offset(clean_text, s_open + rf_match.start())
        if _line_allowed(raw_lines, rf_line, _ALLOW_SPINNER_RESET_RE):
            continue
        for od in _ON_DISAPPEAR_RE.finditer(body):
            od_open = s_open + od.end() - 1
            od_end = _find_matching_delim(clean_text, od_open, "{", "}")
            od_body = clean_text[od_open:od_end + 1]
            if not _SPINNER_RESET_ASSIGN_RE.search(od_body):
                continue
            od_line = _line_of_offset(clean_text, od_open)
            if od_line in seen_lines or _line_allowed(raw_lines, od_line, _ALLOW_SPINNER_RESET_RE):
                continue
            seen_lines.add(od_line)
            findings.append({
                "rule": "ios-spinner-reset-hazard",
                "rule_id": "ios-spinner-reset-hazard",
                "severity": "P1",
                "blocking": True,
                "file": rel,
                "line": od_line,
                "message": "SwiftUI repeatForever spinner resets animation state in .onDisappear without CABasicAnimation.",
                "hint": hint,
            })

    return findings


def _check_scroll_gesture_hijack(
    rel: str,
    raw_lines: list[str],
    clean_text: str,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not (_SCROLL_CONTEXT_RE.search(rel) or _SCROLL_CONTEXT_RE.search(clean_text)):
        return findings
    hint = (
        "Avoid DragGesture(minimumDistance: 0) inside ScrollView/List/BubbleRow/Conversation "
        "views; it hijacks UIScrollView.panGestureRecognizer. Use a button style, tap gesture, "
        "or a non-zero minimumDistance."
    )
    for dm in _DRAG_ZERO_RE.finditer(clean_text):
        line_no = _line_of_offset(clean_text, dm.start())
        if _line_allowed(raw_lines, line_no, _ALLOW_SCROLL_GESTURE_HIJACK_RE):
            continue
        findings.append({
            "rule": "ios-scroll-gesture-hijack",
            "rule_id": "ios-scroll-gesture-hijack",
            "severity": "P1",
            "blocking": True,
            "file": rel,
            "line": line_no,
            "message": "DragGesture(minimumDistance: 0) inside scroll/conversation context hijacks scrolling.",
            "hint": hint,
        })
    return findings


def _check_disappear_trim_self_hazard(
    rel: str,
    raw_lines: list[str],
    clean_text: str,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    hint = (
        "Do not pass the exiting view's session ID to trimKeepingOnly(activeSessionId:) inside "
        ".onDisappear; on Split View switches pass the store's currently active session ID or nil."
    )
    seen_lines: set[int] = set()
    for od in _ON_DISAPPEAR_ANY_RE.finditer(clean_text):
        od_open = od.end() - 1
        od_end = _find_matching_delim(clean_text, od_open, "{", "}")
        od_line = _line_of_offset(clean_text, od.start())
        if _line_allowed(raw_lines, od_line, _ALLOW_DISAPPEAR_TRIM_SELF_RE):
            continue
        od_body = clean_text[od_open:od_end + 1]
        for tm in _TRIM_KEEPING_ONLY_RE.finditer(od_body):
            arg = tm.group("arg").strip()
            if _SAFE_ACTIVE_SESSION_ARG_RE.match(arg):
                continue
            call_line = _line_of_offset(clean_text, od_open + tm.start())
            if call_line in seen_lines or _line_allowed(raw_lines, call_line, _ALLOW_DISAPPEAR_TRIM_SELF_RE):
                continue
            seen_lines.add(call_line)
            findings.append({
                "rule": "ios-disappear-trim-self-hazard",
                "rule_id": "ios-disappear-trim-self-hazard",
                "severity": "P1",
                "blocking": True,
                "file": rel,
                "line": call_line,
                "message": (
                    f".onDisappear calls trimKeepingOnly(activeSessionId: {arg}), risking retaining "
                    "the exited session during Split View switches."
                ),
                "hint": hint,
            })
    return findings


def _top_level_member_lines(clean_text: str, open_brace: int, close_brace: int) -> list[tuple[int, str]]:
    """Return (line_no, line_text) pairs that start at depth 1 inside a Swift type body."""
    out: list[tuple[int, str]] = []
    depth = 0
    pos = open_brace
    end = min(close_brace, len(clean_text) - 1)
    line_no = _line_of_offset(clean_text, open_brace)
    while pos <= end:
        nl = clean_text.find("\n", pos, end + 1)
        if nl == -1:
            line = clean_text[pos:end + 1]
            next_pos = end + 1
        else:
            line = clean_text[pos:nl]
            next_pos = nl + 1
        if depth == 1:
            out.append((line_no, line))
        for ch in line:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
        pos = next_pos
        line_no += 1
    return out


def _check_dual_attributed_cache_hazard(
    rel: str,
    raw_lines: list[str],
    clean_text: str,
    types: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    hint = (
        "Store a single canonical attributed representation (either NSAttributedString or "
        "AttributedString) in passive render caches instead of duplicating both in memory."
    )
    for t in types:
        if t["kind"] == "enum":
            continue
        if _line_allowed(raw_lines, t["line"], _ALLOW_DUAL_ATTRIBUTED_CACHE_RE):
            continue
        ns_lines: list[int] = []
        swift_lines: list[int] = []
        ns_dict = False
        swift_dict = False
        for line_no, line in _top_level_member_lines(clean_text, t["open"], t["end"]):
            pm = _MEMBER_PROP_RE.match(line)
            if not pm:
                continue
            rest = pm.group("rest")
            has_ns = bool(_NS_ATTR_STR_RE.search(rest))
            has_swift = bool(_SWIFT_ATTR_STR_RE.search(rest))
            is_collection = bool(_DICT_OR_CACHE_RE.search(rest))
            if has_ns:
                ns_lines.append(line_no)
                if is_collection:
                    ns_dict = True
            if has_swift:
                swift_lines.append(line_no)
                if is_collection:
                    swift_dict = True
        if not (ns_lines and swift_lines):
            continue
        is_dual_dict = ns_dict and swift_dict
        is_cache_type = bool(_CACHE_TYPE_NAME_RE.search(t["name"])) or bool(_CACHE_TYPE_NAME_RE.search(rel))
        if not (is_dual_dict or is_cache_type):
            continue
        report_line = max(ns_lines[0], swift_lines[0])
        if _line_allowed(raw_lines, report_line, _ALLOW_DUAL_ATTRIBUTED_CACHE_RE):
            continue
        findings.append({
            "rule": "ios-dual-attributed-cache-hazard",
            "rule_id": "ios-dual-attributed-cache-hazard",
            "severity": "P1",
            "blocking": True,
            "file": rel,
            "line": report_line,
            "message": (
                f"Type '{t['name']}' stores both NSAttributedString and AttributedString "
                "simultaneously in a passive render cache/entry."
            ),
            "hint": hint,
        })
    return findings


def _check_observable_body_keystroke_leak(
    rel: str,
    raw_lines: list[str],
    clean_text: str,
    types: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    is_conv_detail_file = "conversationdetailview" in Path(rel).name.lower()
    detail_view_types = [
        t for t in types
        if t["kind"] == "struct"
        and _DETAIL_VIEW_NAME_RE.match(t["name"])
        and _VIEW_CONFORM_RE.search(clean_text[t["start"]:t["open"] + 1])
    ]
    if not is_conv_detail_file and not detail_view_types:
        return []

    scan_ranges = (
        [(0, len(clean_text))]
        if is_conv_detail_file
        else [(t["open"], t["end"]) for t in detail_view_types]
    )
    findings: list[dict[str, Any]] = []
    seen_scopes: set[tuple[int, int]] = set()
    seen_lines: set[int] = set()
    hint = (
        "Avoid reading high-frequency keystroke properties (composerState.runs, draftText, "
        "savedSelectedRange) inside DetailView body or view-body helpers; isolate keystroke "
        "subscriptions to a dedicated composer leaf view or derived non-keystroke flag."
    )

    for r_start, r_end in scan_ranges:
        for pat in (_BODY_OR_POPOVER_PROP_RE, _VIEW_HELPER_PROP_RE, _VIEW_HELPER_FUNC_RE):
            for sm in pat.finditer(clean_text, r_start, r_end):
                b_open = sm.end() - 1
                b_end = _find_matching_delim(clean_text, b_open, "{", "}")
                if (b_open, b_end) in seen_scopes:
                    continue
                seen_scopes.add((b_open, b_end))
                scope_name = sm.group("name")
                for km in _COMPOSER_KEYSTROKE_PROP_RE.finditer(clean_text, b_open, b_end):
                    line_no = _line_of_offset(clean_text, km.start())
                    if line_no in seen_lines or _line_allowed(
                        raw_lines, line_no, _ALLOW_OBSERVABLE_BODY_KEYSTROKE_LEAK_RE
                    ):
                        continue
                    seen_lines.add(line_no)
                    prop = km.group("prop")
                    findings.append({
                        "rule": "ios-observable-body-keystroke-leak",
                        "rule_id": "ios-observable-body-keystroke-leak",
                        "severity": "P1",
                        "blocking": True,
                        "file": rel,
                        "line": line_no,
                        "message": (
                            f"Direct read of high-frequency keystroke property 'composerState.{prop}' "
                            f"inside '{scope_name}'."
                        ),
                        "hint": hint,
                    })
    return findings


def run_ios_mem_lint(root_raw: str, max_image_cache_mb: float = 40.0) -> tuple[int, dict[str, Any]]:
    """Scan production Swift sources for deterministic iOS memory hazards."""
    if not math.isfinite(max_image_cache_mb) or max_image_cache_mb <= 0.0:
        raise AuditError("--max-image-cache-mb must be a finite number > 0")
    root = validate_safe_path(root_raw, expect="dir")

    symlinks_skipped = 0
    warnings: list[str] = []
    files_data: list[dict[str, Any]] = []
    global_consts: dict[tuple[str, str], tuple[int, str]] = {}
    ui_rep_types: set[str] = set()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in dirnames:
            if _should_skip_swift_dir(dname):
                continue
            dpath = cur / dname
            st = os.lstat(dpath)
            if stat.S_ISLNK(st.st_mode):
                symlinks_skipped += 1
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in filenames:
            if not fname.endswith(".swift"):
                continue
            fpath = cur / fname
            rel = fpath.relative_to(root).as_posix()
            st = os.lstat(fpath)
            if stat.S_ISLNK(st.st_mode):
                symlinks_skipped += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_size > MAX_SWIFT_FILE_BYTES:
                warnings.append(f"skipped oversized Swift file ({st.st_size} bytes): {rel}")
                continue
            try:
                fd = os.open(fpath, flags)
                with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as handle:
                    raw_text = handle.read()
            except OSError as exc:
                warnings.append(f"unreadable Swift file skipped ({rel}): {exc}")
                continue

            masked_text = _mask_non_ios_blocks(raw_text)
            clean_text = _strip_swift_comments_and_strings(masked_text)
            types = _extract_swift_types(clean_text)
            for rm in _UI_REP_DECL_RE.finditer(clean_text):
                ui_rep_types.add(rm.group("name"))

            local_consts: dict[str, tuple[int, str]] = {}
            for cm in _CONST_LIMIT_RE.finditer(clean_text):
                val = _eval_safe_byte_expr(cm.group("expr"))
                if val is None:
                    continue
                name = cm.group("name")
                raw_expr = cm.group("expr").strip()
                local_consts[name] = (val, raw_expr)
                owner = _enclosing_type(types, cm.start())
                if owner is not None:
                    global_consts[(owner["name"], name)] = (val, raw_expr)

            init_defaults: dict[str, str] = {}
            for im in _INIT_DEFAULT_LIMIT_RE.finditer(clean_text):
                init_defaults["totalCostLimit"] = im.group("default").strip()

            files_data.append({
                "rel": rel,
                "raw_lines": raw_text.splitlines(),
                "clean_text": clean_text,
                "types": types,
                "local_consts": local_consts,
                "init_defaults": init_defaults,
            })

    image_caches: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for info in files_data:
        rel = info["rel"]
        clean_text = info["clean_text"]
        types = info["types"]
        for am in _ASSIGN_LIMIT_RE.finditer(clean_text):
            tinfo = _enclosing_type(types, am.start())
            if not _is_image_cache_context(tinfo, clean_text):
                continue
            resolved = _resolve_limit_expr(
                am.group("rhs"),
                tinfo,
                info["local_consts"],
                global_consts,
                info["init_defaults"],
            )
            if resolved is None:
                continue
            byte_val, src_expr = resolved
            image_caches.append({
                "file": rel,
                "line": _line_of_offset(clean_text, am.start()),
                "type": tinfo["name"] if tinfo is not None else Path(rel).stem,
                "bytes": byte_val,
                "mb": round(byte_val / BYTES_PER_MB, 2),
                "source": src_expr,
            })

        findings.extend(_check_missing_memory_warning(rel, clean_text, types))
        findings.extend(_check_fullres_uiimage_decode(rel, info["raw_lines"], clean_text))
        findings.extend(_check_unbounded_vstack_messages(rel, clean_text))
        findings.extend(_check_eager_vstack_uitextview_burst(rel, info["raw_lines"], clean_text, ui_rep_types))
        findings.extend(_check_mainactor_sync_io(rel, info["raw_lines"], clean_text, types))
        findings.extend(_check_spinner_reset_hazard(rel, info["raw_lines"], clean_text, types))
        findings.extend(_check_scroll_gesture_hijack(rel, info["raw_lines"], clean_text))
        findings.extend(_check_disappear_trim_self_hazard(rel, info["raw_lines"], clean_text))
        findings.extend(_check_dual_attributed_cache_hazard(rel, info["raw_lines"], clean_text, types))
        findings.extend(_check_observable_body_keystroke_leak(rel, info["raw_lines"], clean_text, types))

    total_cache_bytes = sum(c["bytes"] for c in image_caches)
    total_cache_mb = round(total_cache_bytes / BYTES_PER_MB, 2)
    if total_cache_mb > max_image_cache_mb:
        findings.insert(0, {
            "rule": "IMAGE_CACHE_CEILING_EXCEEDED",
            "severity": "P1",
            "blocking": True,
            "file": str(root),
            "line": 1,
            "message": (
                f"Total image NSCache totalCostLimit ({total_cache_mb:.2f} MB across "
                f"{len(image_caches)} caches) exceeds ceiling ({max_image_cache_mb:.2f} MB)."
            ),
        })

    by_rule = {rule: 0 for rule in IOS_MEM_RULES}
    p1_count = 0
    p2_count = 0
    for f in findings:
        f.setdefault("rule_id", f["rule"])
        f.setdefault("hint", f["message"])
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1
        if f["severity"] == "P1":
            p1_count += 1
        else:
            p2_count += 1

    return (EXIT_POLICY if p1_count > 0 else EXIT_OK), {
        "status": "fail" if p1_count > 0 else "pass",
        "schema_version": SCHEMA_VERSION,
        "command": "ios-mem-lint",
        "root": str(root),
        "files_scanned": len(files_data),
        "symlinks_skipped": symlinks_skipped,
        "max_image_cache_mb": max_image_cache_mb,
        "total_image_cache_bytes": total_cache_bytes,
        "total_image_cache_mb": total_cache_mb,
        "image_caches": image_caches,
        "summary": {
            "total": len(findings),
            "p1_count": p1_count,
            "p2_count": p2_count,
            "by_rule": by_rule,
        },
        "findings": findings,
        "warnings": warnings,
    }


def _emit(payload: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2))
        return
    cmd = payload.get("command", "")
    status = payload.get("status", "unknown")
    if status == "error":
        print(f"status=error error={payload.get('error', '')}", file=sys.stderr)
        return
    if cmd == "inspect":
        print(
            f"status={status} kind={payload['kind']} total_bytes={payload['total_bytes']} "
            f"compressed={payload['total_compressed_bytes']} symbols={payload['symbols_overhead_bytes']} "
            f"files={payload['file_count']}"
        )
        for item in payload["top_components"][:10]:
            print(f"  {item['bytes']:>10d}  [{item['category']}] {item['path']}")
        for warn in payload.get("warnings", []):
            print(f"  [WARN] {warn}")
    elif cmd == "cargo-deps":
        print(
            f"status={status} package={payload['package']} crates={payload['crate_count']} "
            f"forbidden_hits={len(payload['forbidden_hits'])}"
        )
        for hit in payload["forbidden_hits"]:
            print(f"  [FORBID] {hit['name']} {hit['version']}")
    elif cmd == "ratchet":
        print(
            f"status={status} delta_bytes={payload['delta_bytes']} "
            f"delta_mb={payload['delta_mb']} delta_pct={payload['delta_pct']}%"
        )
        for item in payload["offending_components"][:10]:
            print(f"  +{item['delta_bytes']:>10d}  ({item['change']}) {item['path']}")
    elif cmd == "ios-mem-lint":
        s = payload["summary"]
        print(
            f"status={status} files={payload['files_scanned']} "
            f"image_cache_mb={payload['total_image_cache_mb']}/{payload['max_image_cache_mb']} "
            f"p1={s['p1_count']} p2={s['p2_count']}"
        )
        for f in payload["findings"][:20]:
            print(f"  [{f['severity']}] {f['rule']} {f['file']}:{f['line']} - {f['message']}")


def build_parser() -> argparse.ArgumentParser:
    parser = _FailClosedParser(
        prog="bundle_size_audit.py",
        description="Deterministic --json CLI for bundle inspection, Cargo dependency audits, and size ratchets.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect .ipa/.apk/.aab, .app/dist dir, or .a static library.")
    p_ins.add_argument("--path", required=True, help="Target archive, directory, or static library path.")
    p_ins.add_argument("--top", type=int, default=15, help="Number of largest components to emit (default: 15).")
    p_ins.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_dep = sub.add_parser("cargo-deps", help="Audit Cargo dependency graph for forbidden heavy crates.")
    p_dep.add_argument("--manifest", required=True, help="Path to Cargo.toml.")
    p_dep.add_argument("--package", required=True, help="Cargo package name.")
    p_dep.add_argument("--target", default=None, help="Optional Cargo target triple.")
    p_dep.add_argument("--forbid", default="", help="Comma-separated forbidden crate names.")
    p_dep.add_argument("--timeout", type=float, default=60.0, help="Subprocess timeout in seconds (default: 60).")
    p_dep.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_rat = sub.add_parser("ratchet", help="Compare current inspect JSON against a saved baseline JSON.")
    p_rat.add_argument("--baseline", required=True, help="Path to baseline inspect JSON.")
    p_rat.add_argument("--current", required=True, help="Path to current inspect JSON.")
    p_rat.add_argument("--max-delta-mb", type=float, default=1.0, help="Max allowed growth in MiB (default: 1.0).")
    p_rat.add_argument("--max-delta-pct", type=float, default=5.0, help="Max allowed growth in percent (default: 5.0).")
    p_rat.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_mem = sub.add_parser("ios-mem-lint", help="Scan Swift sources for static iOS memory hazards.")
    p_mem.add_argument("--root", required=True, help="Root directory of Swift production sources.")
    p_mem.add_argument(
        "--max-image-cache-mb",
        type=float,
        default=40.0,
        help="Maximum allowed cumulative image NSCache totalCostLimit in MiB (default: 40.0).",
    )
    p_mem.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in raw_argv
    parser = build_parser()
    try:
        args = parser.parse_args(raw_argv)
        if args.command == "inspect":
            target = validate_safe_path(args.path)
            payload = inspect_target(target, top=args.top)
            _emit(payload, args.json)
            return EXIT_OK
        if args.command == "cargo-deps":
            code, payload = run_cargo_deps(
                manifest=args.manifest,
                package=args.package,
                target=args.target,
                forbid_csv=args.forbid,
                timeout=args.timeout,
            )
            _emit(payload, args.json)
            return code
        if args.command == "ratchet":
            code, payload = run_ratchet(
                baseline_path=args.baseline,
                current_path=args.current,
                max_delta_mb=args.max_delta_mb,
                max_delta_pct=args.max_delta_pct,
            )
            _emit(payload, args.json)
            return code
        if args.command == "ios-mem-lint":
            code, payload = run_ios_mem_lint(
                root_raw=args.root,
                max_image_cache_mb=args.max_image_cache_mb,
            )
            _emit(payload, args.json)
            return code
        raise AuditError(f"unknown command: {args.command}")
    except AuditError as exc:
        _emit(
            {
                "status": "error",
                "schema_version": SCHEMA_VERSION,
                "error": str(exc),
            },
            as_json,
        )
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
