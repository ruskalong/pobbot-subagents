#!/usr/bin/env python3
"""Deterministic --json visual, layout, and log/command probe QC CLI (stdlib only)."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import selectors
import stat
import struct
import subprocess
import sys
import time
import zlib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_VIOLATION = 2

MAX_IMAGE_DIM = 16384
MAX_IMAGE_FILE_BYTES = 50 * 1024 * 1024
MAX_RAW_IMAGE_BYTES = 128 * 1024 * 1024
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_LOG_BYTES = 32 * 1024 * 1024
MAX_REPLAY_BYTES = 64 * 1024 * 1024
MAX_CMD_OUTPUT_BYTES = 256 * 1024
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

_IMAGE_EXT_RE = re.compile(r"\.(?:png|jpe?g|webp|bmp|heic|gif)$", re.IGNORECASE)
_SCREENSHOT_CMD_RE = re.compile(
    r"\b(?:screencapture|simctl\s+io\b[^\n]*\bscreenshot|screenshot)\b",
    re.IGNORECASE,
)
_PROBE_CATEGORY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("log_tail", re.compile(r"\b(?:tail|head|cat)\b[^\n]*\.(?:log|txt|jsonl)\b|\bjournalctl\b", re.IGNORECASE)),
    ("process_port", re.compile(r"\b(?:ps\s+aux|ps\s+-p|pgrep|lsof|ss\s+-|netstat)\b", re.IGNORECASE)),
    ("health_http", re.compile(r"\bcurl\b[^\n]*(?:127\.0\.0\.1|localhost|/health|/status|/api/)", re.IGNORECASE)),
    ("simulator_device", re.compile(r"\b(?:xcrun\s+simctl|xcodebuild\s+-showsdks|adb\s+devices)\b", re.IGNORECASE)),
    ("dir_listing", re.compile(r"\bls\s+-[a-zA-Z]*l[a-zA-Z]*\b[^\n]*(?:shot|screen|build|deriveddata|log)", re.IGNORECASE)),
    ("inline_script", re.compile(r"\b(?:python3?\s+-c|swift\s+-e|node\s+-e)\b", re.IGNORECASE)),
)

INTERACTIVE_ROLES = frozenset(
    {
        "button",
        "link",
        "tab",
        "toggle",
        "switch",
        "checkbox",
        "radio",
        "textfield",
        "searchfield",
        "menuitem",
        "slider",
        "combobox",
    }
)

DEFAULT_FORBID_PATTERNS = (
    r"\bFATAL\b",
    r"\bPANIC\b",
    r"\bEXC_BAD_ACCESS\b",
    r"\bSIGSEGV\b",
    r"Assertion failed",
    r"Traceback \(most recent call last\)",
)

_HOME_PATH_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9_])/(?:Users|home)/[A-Za-z0-9._-]+|"
    r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/]Users[\\/][A-Za-z0-9._-]+"
    r")"
)
_SECRET_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9_-])sk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{8,}|"
    r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{20,}|"
    r"(?<![A-Za-z0-9_-])gh[pousr]_[0-9A-Za-z]{8,}|"
    r"(?<![A-Za-z0-9_-])github_pat_[0-9A-Za-z_]{8,}|"
    r"(?<![A-Za-z0-9_-])(?:AKIA|ASIA)[0-9A-Z]{8,}|"
    r"(?<![A-Za-z0-9_-])xox[baprs]-[0-9A-Za-z-]{6,}|"
    r"Bearer\s+[A-Za-z0-9._~+/=-]{8,}|"
    r"-----BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY-----"
    r")"
)
_CRED_KV_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9])([A-Za-z0-9_-]*(?:api[_-]?key|secret|token|password|passwd))(["']?\s*[=:]\s*)(?:(["'])([^"'\r\n]{4,})\3|([^\s'"`,;}\]]{6,}))"""
)


class QcError(Exception):
    """Fail-closed operational or input error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = redact_text(message)


@dataclass(frozen=True)
class ImageData:
    width: int
    height: int
    rgb: bytes
    color_type: int
    bit_depth: int
    file_bytes: int
    sha256_16: str
    fmt: str


def redact_text(text: str) -> str:
    """Redact user home prefixes, secret tokens, and credential key-value pairs."""
    out = _HOME_PATH_RE.sub(
        lambda m: "/Users/[REDACTED]"
        if m.group(0).startswith("/Users/")
        else ("/home/[REDACTED]" if m.group(0).startswith("/home/") else f"{m.group(0)[:2]}\\Users\\[REDACTED]"),
        text,
    )
    home_env = os.environ.get("HOME", "").rstrip("/\\")
    if len(home_env) >= 4 and home_env in out:
        out = out.replace(home_env, "[REDACTED_HOME]")
    out = _SECRET_RE.sub("[REDACTED_SECRET]", out)

    def _kv_sub(m: re.Match[str]) -> str:
        key, sep, quote = m.group(1), m.group(2), m.group(3)
        if quote:
            return f"{key}{sep}{quote}[REDACTED]{quote}"
        return f"{key}{sep}[REDACTED]"

    out = _CRED_KV_RE.sub(_kv_sub, out)
    return out


def validate_glob_pattern(glob_pattern: str) -> str:
    """Fail-closed validation for glob patterns: forbids traversal and absolute paths."""
    if not glob_pattern or not isinstance(glob_pattern, str):
        raise QcError("E_INVALID_ARGS", "Glob pattern must be a non-empty string.")
    if "\x00" in glob_pattern:
        raise QcError("E_INVALID_ARGS", "Glob pattern contains NUL byte.")
    if glob_pattern.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", glob_pattern):
        raise QcError("E_PATH_TRAVERSAL", f"Absolute glob pattern is forbidden: {glob_pattern}")
    parts = re.split(r"[/\\]+", glob_pattern)
    if ".." in parts:
        raise QcError("E_PATH_TRAVERSAL", f"Glob pattern traversal ('..') is forbidden: {glob_pattern}")
    return glob_pattern


def iter_safe_glob_files(directory: Path, glob_pattern: str, *, max_bytes: int | None = None) -> list[Path]:
    """Enumerate regular non-symlink files matched by a validated glob contained inside directory."""
    safe_pattern = validate_glob_pattern(glob_pattern)
    dir_resolved = directory.resolve(strict=True)
    matched: list[Path] = []
    for entry in sorted(directory.glob(safe_pattern)):
        try:
            rel = entry.relative_to(directory)
        except ValueError as exc:
            raise QcError("E_PATH_TRAVERSAL", f"Glob match escapes target directory: {entry.name}") from exc

        cur = directory
        for part in rel.parts:
            cur = cur / part
            try:
                lst = os.lstat(cur)
            except OSError as exc:
                raise QcError("E_IO", f"Unable to stat path component {part!r}: {exc}") from exc
            if stat.S_ISLNK(lst.st_mode):
                raise QcError("E_SYMLINK", f"Symlink file inside target directory is forbidden: {entry.name}")

        try:
            entry.resolve(strict=False).relative_to(dir_resolved)
        except ValueError as exc:
            raise QcError("E_PATH_TRAVERSAL", f"Glob match resolves outside target directory: {entry.name}") from exc

        try:
            est = os.lstat(entry)
        except OSError as exc:
            raise QcError("E_IO", f"Unable to stat matched entry {entry.name}: {exc}") from exc
        if stat.S_ISDIR(est.st_mode):
            continue
        if not stat.S_ISREG(est.st_mode):
            raise QcError("E_INVALID_PATH", f"Non-regular file inside target directory is forbidden: {entry.name}")
        if max_bytes is not None and est.st_size > max_bytes:
            raise QcError(
                "E_FILE_TOO_LARGE",
                f"File exceeds limit ({est.st_size} > {max_bytes} bytes): {entry.name}",
            )
        matched.append(entry)
    return matched


def validate_input_path(
    raw_path: str,
    *,
    expect_dir: bool | None = None,
    base_dir: Path | None = None,
    max_bytes: int | None = None,
) -> Path:
    """Fail-closed path validation: blocks traversal, symlinks, missing files, and oversized inputs."""
    if not raw_path or not isinstance(raw_path, str):
        raise QcError("E_INVALID_PATH", "Path must be a non-empty string.")
    if "\x00" in raw_path:
        raise QcError("E_INVALID_PATH", "Path contains NUL byte.")

    p = Path(raw_path)
    if ".." in p.parts:
        raise QcError("E_PATH_TRAVERSAL", f"Path traversal ('..') is forbidden: {raw_path}")

    if base_dir is not None and not p.is_absolute():
        candidate = base_dir / p
    else:
        candidate = p

    # Check symlink on target and relative segments
    if candidate.is_symlink():
        raise QcError("E_SYMLINK", f"Symlink target is forbidden: {raw_path}")
    if base_dir is not None and not p.is_absolute():
        cur = base_dir
        for part in p.parts:
            cur = cur / part
            if cur.is_symlink():
                raise QcError("E_SYMLINK", f"Symlink component is forbidden: {raw_path}")
        try:
            candidate.resolve(strict=False).relative_to(base_dir.resolve(strict=False))
        except ValueError as exc:
            raise QcError("E_PATH_TRAVERSAL", f"Path escapes base directory: {raw_path}") from exc

    try:
        st = os.lstat(candidate)
    except FileNotFoundError as exc:
        raise QcError("E_NOT_FOUND", f"Path does not exist: {raw_path}") from exc
    except OSError as exc:
        raise QcError("E_IO", f"Unable to stat path {raw_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise QcError("E_SYMLINK", f"Symlink target is forbidden: {raw_path}")

    is_dir = stat.S_ISDIR(st.st_mode)
    is_reg = stat.S_ISREG(st.st_mode)

    if expect_dir is True and not is_dir:
        raise QcError("E_INVALID_PATH", f"Expected directory: {raw_path}")
    if expect_dir is False and not is_reg:
        raise QcError("E_INVALID_PATH", f"Expected regular file: {raw_path}")
    if not is_dir and not is_reg:
        raise QcError("E_INVALID_PATH", f"Non-regular file is forbidden: {raw_path}")

    if is_reg and max_bytes is not None and st.st_size > max_bytes:
        raise QcError("E_FILE_TOO_LARGE", f"File exceeds limit ({st.st_size} > {max_bytes} bytes): {raw_path}")

    return candidate


# ---------------------------------------------------------------------------
# Pure Stdlib PNG + BMP24 Image Decoder
# ---------------------------------------------------------------------------

def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _unfilter_scanlines(raw: bytes, height: int, stride: int, bpp: int) -> bytearray:
    expected = height * (stride + 1)
    if len(raw) < expected:
        raise QcError("E_IMAGE_DECODE", f"Truncated PNG scanline stream ({len(raw)} < {expected}).")
    out = bytearray(height * stride)
    mv = memoryview(raw)
    prev_off = -1
    src = 0
    dst = 0
    for _ in range(height):
        ftype = mv[src]
        src += 1
        if ftype == 0:
            out[dst : dst + stride] = mv[src : src + stride]
        elif ftype == 1:
            for i in range(stride):
                left = out[dst + i - bpp] if i >= bpp else 0
                out[dst + i] = (mv[src + i] + left) & 0xFF
        elif ftype == 2:
            if prev_off < 0:
                out[dst : dst + stride] = mv[src : src + stride]
            else:
                for i in range(stride):
                    out[dst + i] = (mv[src + i] + out[prev_off + i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                left = out[dst + i - bpp] if i >= bpp else 0
                up = out[prev_off + i] if prev_off >= 0 else 0
                out[dst + i] = (mv[src + i] + ((left + up) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                left = out[dst + i - bpp] if i >= bpp else 0
                up = out[prev_off + i] if prev_off >= 0 else 0
                up_left = out[prev_off + i - bpp] if (prev_off >= 0 and i >= bpp) else 0
                out[dst + i] = (mv[src + i] + _paeth(left, up, up_left)) & 0xFF
        else:
            raise QcError("E_IMAGE_DECODE", f"Unsupported PNG filter type: {ftype}")
        prev_off = dst
        src += stride
        dst += stride
    return out


def _blend_white(channel: int, alpha: int) -> int:
    if alpha >= 255:
        return channel
    if alpha <= 0:
        return 255
    return (channel * alpha + 255 * (255 - alpha)) // 255


def _decode_png(data: bytes, sha256_16: str) -> ImageData:
    if len(data) < 33 or not data.startswith(PNG_SIGNATURE):
        raise QcError("E_IMAGE_DECODE", "Invalid PNG signature or truncated header.")

    pos = 8
    width = height = bit_depth = color_type = interlace = 0
    seen_ihdr = False
    palette: bytes | None = None
    trns: bytes | None = None
    idat_parts: list[bytes] = []

    while pos + 8 <= len(data):
        chunk_len, chunk_type = struct.unpack(">I4s", data[pos : pos + 8])
        pos += 8
        if pos + chunk_len + 4 > len(data):
            raise QcError("E_IMAGE_DECODE", f"Truncated PNG chunk {chunk_type!r}.")
        chunk_data = data[pos : pos + chunk_len]
        pos += chunk_len + 4  # skip CRC

        if chunk_type == b"IHDR":
            if chunk_len != 13:
                raise QcError("E_IMAGE_DECODE", "Invalid IHDR chunk length.")
            width, height, bit_depth, color_type, comp, flt, interlace = struct.unpack(">IIBBBBB", chunk_data)
            if comp != 0 or flt != 0:
                raise QcError("E_IMAGE_DECODE", "Unsupported PNG compression or filter method.")
            seen_ihdr = True
        elif chunk_type == b"PLTE":
            palette = chunk_data
        elif chunk_type == b"tRNS":
            trns = chunk_data
        elif chunk_type == b"IDAT":
            idat_parts.append(chunk_data)
        elif chunk_type == b"IEND":
            break

    if not seen_ihdr or width <= 0 or height <= 0:
        raise QcError("E_IMAGE_DECODE", "Missing or invalid IHDR dimensions.")
    if width > MAX_IMAGE_DIM or height > MAX_IMAGE_DIM:
        raise QcError("E_IMAGE_DECODE", f"Image dimensions exceed {MAX_IMAGE_DIM}px limit: {width}x{height}.")
    if interlace != 0:
        raise QcError("E_IMAGE_DECODE", "Interlaced PNGs are not supported (convert to non-interlaced PNG).")
    if bit_depth not in (8, 16):
        raise QcError("E_IMAGE_DECODE", f"Unsupported PNG bit depth: {bit_depth} (supported: 8, 16).")
    if color_type not in (0, 2, 3, 4, 6):
        raise QcError("E_IMAGE_DECODE", f"Unsupported PNG color type: {color_type}.")
    if color_type == 3 and (bit_depth != 8 or palette is None or len(palette) < 3):
        raise QcError("E_IMAGE_DECODE", "Indexed PNG missing valid 8-bit PLTE palette.")
    if not idat_parts:
        raise QcError("E_IMAGE_DECODE", "PNG contains no IDAT pixel data.")

    channels_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    ch = channels_map[color_type]
    sample_bytes = bit_depth // 8
    bpp = ch * sample_bytes
    stride = width * bpp
    expected_decompressed = height * (stride + 1)
    if expected_decompressed > MAX_RAW_IMAGE_BYTES:
        raise QcError("E_IMAGE_DECODE", "Decompressed PNG exceeds safety memory cap.")

    try:
        decomp = zlib.decompressobj()
        raw = decomp.decompress(b"".join(idat_parts), MAX_RAW_IMAGE_BYTES + 1)
        if len(raw) > MAX_RAW_IMAGE_BYTES:
            raise QcError("E_IMAGE_DECODE", "Decompressed PNG exceeds safety memory cap.")
    except zlib.error as exc:
        raise QcError("E_IMAGE_DECODE", f"Failed to decompress PNG IDAT stream: {exc}") from exc

    pixels = _unfilter_scanlines(raw, height, stride, bpp)
    total_px = width * height
    rgb = bytearray(total_px * 3)

    if color_type == 2 and bit_depth == 8:
        rgb[:] = pixels[: total_px * 3]
    elif color_type == 6 and bit_depth == 8:
        di = 0
        for si in range(0, total_px * 4, 4):
            a = pixels[si + 3]
            if a == 255:
                rgb[di] = pixels[si]
                rgb[di + 1] = pixels[si + 1]
                rgb[di + 2] = pixels[si + 2]
            else:
                rgb[di] = _blend_white(pixels[si], a)
                rgb[di + 1] = _blend_white(pixels[si + 1], a)
                rgb[di + 2] = _blend_white(pixels[si + 2], a)
            di += 3
    elif color_type == 0 and bit_depth == 8:
        di = 0
        for si in range(total_px):
            g = pixels[si]
            rgb[di] = g
            rgb[di + 1] = g
            rgb[di + 2] = g
            di += 3
    elif color_type == 4 and bit_depth == 8:
        di = 0
        for si in range(0, total_px * 2, 2):
            g = _blend_white(pixels[si], pixels[si + 1])
            rgb[di] = g
            rgb[di + 1] = g
            rgb[di + 2] = g
            di += 3
    elif color_type == 3:
        assert palette is not None
        pal_count = len(palette) // 3
        di = 0
        for si in range(total_px):
            idx = pixels[si]
            if idx >= pal_count:
                raise QcError("E_IMAGE_DECODE", f"Palette index {idx} out of range ({pal_count}).")
            p_off = idx * 3
            a = trns[idx] if (trns is not None and idx < len(trns)) else 255
            rgb[di] = _blend_white(palette[p_off], a)
            rgb[di + 1] = _blend_white(palette[p_off + 1], a)
            rgb[di + 2] = _blend_white(palette[p_off + 2], a)
            di += 3
    else:
        # 16-bit grayscale, RGB, grayscale+alpha, RGBA -> take high byte of each 16-bit big-endian sample
        di = 0
        step = ch * 2
        for si in range(0, total_px * step, step):
            if color_type == 0:
                g = pixels[si]
                r, gr, b = g, g, g
            elif color_type == 2:
                r, gr, b = pixels[si], pixels[si + 2], pixels[si + 4]
            elif color_type == 4:
                g = _blend_white(pixels[si], pixels[si + 2])
                r, gr, b = g, g, g
            else:
                a = pixels[si + 6]
                r = _blend_white(pixels[si], a)
                gr = _blend_white(pixels[si + 2], a)
                b = _blend_white(pixels[si + 4], a)
            rgb[di] = r
            rgb[di + 1] = gr
            rgb[di + 2] = b
            di += 3

    return ImageData(
        width=width,
        height=height,
        rgb=bytes(rgb),
        color_type=color_type,
        bit_depth=bit_depth,
        file_bytes=len(data),
        sha256_16=sha256_16,
        fmt="png",
    )


def _decode_bmp24(data: bytes, sha256_16: str) -> ImageData:
    if len(data) < 54 or not data.startswith(b"BM"):
        raise QcError("E_IMAGE_DECODE", "Invalid BMP header.")
    pixel_offset = struct.unpack_from("<I", data, 10)[0]
    width, raw_height, planes, bpp, compression = struct.unpack_from("<iiHHI", data, 18)
    height = abs(raw_height)
    top_down = raw_height < 0
    if planes != 1 or bpp != 24 or compression != 0 or width <= 0 or height <= 0:
        raise QcError("E_IMAGE_DECODE", "Only uncompressed 24-bit BMP images are supported.")
    if width > MAX_IMAGE_DIM or height > MAX_IMAGE_DIM:
        raise QcError("E_IMAGE_DECODE", f"BMP dimensions exceed {MAX_IMAGE_DIM}px limit.")
    row_stride = (width * 3 + 3) & ~3
    if pixel_offset + row_stride * height > len(data):
        raise QcError("E_IMAGE_DECODE", "Truncated BMP pixel payload.")

    rgb = bytearray(width * height * 3)
    for y in range(height):
        src_y = y if top_down else (height - 1 - y)
        src_row = pixel_offset + src_y * row_stride
        dst_row = y * width * 3
        for x in range(width):
            so = src_row + x * 3
            do = dst_row + x * 3
            rgb[do] = data[so + 2]
            rgb[do + 1] = data[so + 1]
            rgb[do + 2] = data[so]

    return ImageData(
        width=width,
        height=height,
        rgb=bytes(rgb),
        color_type=2,
        bit_depth=8,
        file_bytes=len(data),
        sha256_16=sha256_16,
        fmt="bmp",
    )


def decode_image(path: Path, *, max_bytes: int = MAX_IMAGE_FILE_BYTES) -> ImageData:
    try:
        lst = os.lstat(path)
    except OSError as exc:
        raise QcError("E_IO", f"Unable to stat image {path.name}: {exc}") from exc
    if stat.S_ISLNK(lst.st_mode):
        raise QcError("E_SYMLINK", f"Symlink image is forbidden: {path.name}")
    if not stat.S_ISREG(lst.st_mode):
        raise QcError("E_INVALID_PATH", f"Non-regular image file is forbidden: {path.name}")
    if lst.st_size > max_bytes:
        raise QcError("E_FILE_TOO_LARGE", f"Image exceeds limit ({lst.st_size} > {max_bytes} bytes): {path.name}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise QcError("E_IO", f"Unable to open image {path.name}: {exc}") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise QcError("E_INVALID_PATH", f"Non-regular image file is forbidden: {path.name}")
        if fst.st_size > max_bytes:
            raise QcError("E_FILE_TOO_LARGE", f"Image exceeds limit ({fst.st_size} > {max_bytes} bytes): {path.name}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise QcError("E_FILE_TOO_LARGE", f"Image exceeds limit ({total} > {max_bytes} bytes): {path.name}")
            chunks.append(chunk)
        data = b"".join(chunks)
    except OSError as exc:
        raise QcError("E_IO", f"Unable to read image {path.name}: {exc}") from exc
    finally:
        os.close(fd)

    sha256_16 = hashlib.sha256(data).hexdigest()[:16]
    if data.startswith(PNG_SIGNATURE):
        return _decode_png(data, sha256_16)
    if data.startswith(b"BM"):
        return _decode_bmp24(data, sha256_16)
    raise QcError("E_IMAGE_DECODE", f"Unsupported image format for {path.name} (supported: PNG, 24-bit BMP).")


# ---------------------------------------------------------------------------
# Subcommand 1: inspect
# ---------------------------------------------------------------------------

def _auto_step(width: int, height: int, requested: int) -> int:
    if requested > 0:
        return requested
    pixels = width * height
    if pixels <= 65536:
        return 1
    return max(1, int(math.isqrt(pixels // 65536)))


def _srgb_to_rel_luma(v255: float) -> float:
    c = max(0.0, min(1.0, v255 / 255.0))
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((len(sorted_vals) - 1) * pct))))
    return sorted_vals[idx]


def _analyze_rect(img: ImageData, x0: int, y0: int, w: int, h: int, step: int) -> dict[str, Any]:
    rgb = img.rgb
    img_w = img.width
    buckets: Counter[tuple[int, int, int]] = Counter()
    bucket_sample: dict[tuple[int, int, int], tuple[int, int, int]] = {}
    lumas: list[float] = []
    edge_hits = 0
    edge_total = 0

    y_end = min(img.height, y0 + h)
    x_end = min(img.width, x0 + w)
    prev_row_luma: list[float] = []

    for y in range(max(0, y0), y_end, step):
        row_luma: list[float] = []
        row_base = y * img_w * 3
        prev_l: float | None = None
        col_idx = 0
        for x in range(max(0, x0), x_end, step):
            off = row_base + x * 3
            r = rgb[off]
            g = rgb[off + 1]
            b = rgb[off + 2]
            key = (r >> 3, g >> 3, b >> 3)
            buckets[key] += 1
            if key not in bucket_sample:
                bucket_sample[key] = (r, g, b)
            luma = 0.2126 * r + 0.7152 * g + 0.0722 * b
            lumas.append(luma)
            row_luma.append(luma)
            if prev_l is not None:
                edge_total += 1
                if abs(luma - prev_l) >= 24.0:
                    edge_hits += 1
            if col_idx < len(prev_row_luma):
                edge_total += 1
                if abs(luma - prev_row_luma[col_idx]) >= 24.0:
                    edge_hits += 1
            prev_l = luma
            col_idx += 1
        prev_row_luma = row_luma

    n = len(lumas)
    if n == 0:
        return {
            "sampled_pixels": 0,
            "dominant_color_hex": "#000000",
            "dominant_color_ratio": 1.0,
            "unique_buckets": 0,
            "luma_mean": 0.0,
            "luma_std": 0.0,
            "luma_p01": 0.0,
            "luma_p05": 0.0,
            "luma_p50": 0.0,
            "luma_p95": 0.0,
            "luma_p99": 0.0,
            "contrast_ratio_p95_p05": 1.0,
            "contrast_ratio_p99_p01": 1.0,
            "edge_density": 0.0,
        }

    dom_key, dom_count = buckets.most_common(1)[0]
    dr, dg, db = bucket_sample[dom_key]
    mean = sum(lumas) / n
    var = sum((lv - mean) ** 2 for lv in lumas) / n
    std = math.sqrt(var)
    sorted_l = sorted(lumas)
    p01 = _percentile(sorted_l, 0.01)
    p05 = _percentile(sorted_l, 0.05)
    p50 = _percentile(sorted_l, 0.50)
    p95 = _percentile(sorted_l, 0.95)
    p99 = _percentile(sorted_l, 0.99)
    rel_hi = _srgb_to_rel_luma(p95)
    rel_lo = _srgb_to_rel_luma(p05)
    contrast = (rel_hi + 0.05) / (rel_lo + 0.05)
    contrast_99 = (_srgb_to_rel_luma(p99) + 0.05) / (_srgb_to_rel_luma(p01) + 0.05)

    return {
        "sampled_pixels": n,
        "dominant_color_hex": f"#{dr:02x}{dg:02x}{db:02x}",
        "dominant_color_ratio": round(dom_count / n, 4),
        "unique_buckets": len(buckets),
        "luma_mean": round(mean, 2),
        "luma_std": round(std, 2),
        "luma_p01": round(p01, 2),
        "luma_p05": round(p05, 2),
        "luma_p50": round(p50, 2),
        "luma_p95": round(p95, 2),
        "luma_p99": round(p99, 2),
        "contrast_ratio_p95_p05": round(contrast, 2),
        "contrast_ratio_p99_p01": round(contrast_99, 2),
        "edge_density": round(edge_hits / edge_total, 4) if edge_total > 0 else 0.0,
    }


def _parse_size(raw: str) -> tuple[int, int]:
    m = re.fullmatch(r"\s*(\d+)\s*[xX]\s*(\d+)\s*", raw)
    if not m:
        raise QcError("E_INVALID_ARGS", f"Invalid WxH size format: {raw!r}")
    return int(m.group(1)), int(m.group(2))


def _parse_region(raw: str, width: int, height: int) -> tuple[str, tuple[int, int, int, int]]:
    if ":" not in raw:
        raise QcError("E_INVALID_ARGS", f"Region must be 'name:x,y,w,h': {raw!r}")
    name, coords_str = raw.split(":", 1)
    name = name.strip()
    parts = [p.strip() for p in coords_str.split(",")]
    if not name or len(parts) != 4:
        raise QcError("E_INVALID_ARGS", f"Region must be 'name:x,y,w,h': {raw!r}")
    try:
        vals = [float(p) for p in parts]
    except ValueError as exc:
        raise QcError("E_INVALID_ARGS", f"Non-numeric region coordinates: {raw!r}") from exc

    is_norm = any("." in p for p in parts) and all(0.0 <= v <= 1.0 for v in vals)
    if is_norm:
        x = int(round(vals[0] * width))
        y = int(round(vals[1] * height))
        w = max(1, int(round(vals[2] * width)))
        h = max(1, int(round(vals[3] * height)))
    else:
        x, y, w, h = (int(round(v)) for v in vals)
    if w <= 0 or h <= 0:
        raise QcError("E_INVALID_ARGS", f"Region width/height must be positive: {raw!r}")
    return name, (x, y, w, h)


def run_inspect(
    target: str,
    *,
    glob_pattern: str = "*.png",
    expect_size: str | None = None,
    size_tolerance: int = 0,
    min_bytes: int = 64,
    max_solid_ratio: float = 0.985,
    min_luma_std: float = 2.0,
    min_contrast: float | None = None,
    min_edge_density: float | None = None,
    regions: list[str] | None = None,
    sample_step: int = 0,
    flag_duplicates: bool = False,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    path = validate_input_path(target, base_dir=base_dir, max_bytes=MAX_IMAGE_FILE_BYTES)
    exp_wh = _parse_size(expect_size) if expect_size else None

    files: list[Path] = []
    if path.is_dir():
        files = iter_safe_glob_files(path, glob_pattern, max_bytes=MAX_IMAGE_FILE_BYTES)
        if not files:
            raise QcError("E_NOT_FOUND", f"No files matched {glob_pattern!r} in directory.")
    else:
        files = [path]

    items: list[dict[str, Any]] = []
    all_violations: list[dict[str, Any]] = []

    for fp in files:
        img = decode_image(fp)
        step = _auto_step(img.width, img.height, sample_step)
        stats = _analyze_rect(img, 0, 0, img.width, img.height, step)

        region_stats: dict[str, Any] = {}
        for rspec in regions or []:
            rname, (rx, ry, rw, rh) = _parse_region(rspec, img.width, img.height)
            r_step = _auto_step(rw, rh, sample_step)
            region_stats[rname] = _analyze_rect(img, rx, ry, rw, rh, r_step)

        metrics = {
            "width": img.width,
            "height": img.height,
            "aspect_ratio": round(img.width / img.height, 4),
            "format": img.fmt,
            "color_type": img.color_type,
            "bit_depth": img.bit_depth,
            "file_bytes": img.file_bytes,
            "sha256_16": img.sha256_16,
            "sample_step": step,
            **stats,
            "regions": region_stats,
        }

        violations: list[dict[str, Any]] = []
        if img.file_bytes < min_bytes:
            violations.append(
                {"rule": "file_too_small", "message": f"file_bytes {img.file_bytes} < min_bytes {min_bytes}"}
            )
        if exp_wh is not None:
            ew, eh = exp_wh
            if abs(img.width - ew) > size_tolerance or abs(img.height - eh) > size_tolerance:
                violations.append(
                    {
                        "rule": "size_mismatch",
                        "message": f"actual {img.width}x{img.height} != expected {ew}x{eh} (tol={size_tolerance})",
                    }
                )
        if stats["dominant_color_ratio"] > max_solid_ratio or stats["luma_std"] < min_luma_std:
            violations.append(
                {
                    "rule": "blank_or_solid_frame",
                    "message": (
                        f"dominant_color_ratio={stats['dominant_color_ratio']} (max {max_solid_ratio}), "
                        f"luma_std={stats['luma_std']} (min {min_luma_std})"
                    ),
                }
            )
        if min_contrast is not None and stats["contrast_ratio_p95_p05"] < min_contrast:
            violations.append(
                {
                    "rule": "low_contrast",
                    "message": f"contrast_ratio_p95_p05={stats['contrast_ratio_p95_p05']} < {min_contrast}",
                }
            )
        if min_edge_density is not None and stats["edge_density"] < min_edge_density:
            violations.append(
                {
                    "rule": "low_edge_density",
                    "message": f"edge_density={stats['edge_density']} < {min_edge_density}",
                }
            )

        item_status = "fail" if violations else "pass"
        items.append({"file": fp.name, "status": item_status, "metrics": metrics, "violations": violations})
        for v in violations:
            all_violations.append({"file": fp.name, **v})

    hash_groups: dict[str, list[str]] = {}
    for it in items:
        h = str(it["metrics"]["sha256_16"])
        hash_groups.setdefault(h, []).append(str(it["file"]))
    duplicate_groups = [
        {"sha256_16": h, "files": flist}
        for h, flist in hash_groups.items()
        if len(flist) >= 2
    ]
    if flag_duplicates:
        for grp in duplicate_groups:
            all_violations.append(
                {
                    "rule": "duplicate_frame",
                    "sha256_16": grp["sha256_16"],
                    "files": grp["files"],
                    "message": f"identical frame hash {grp['sha256_16']} across {', '.join(grp['files'])}",
                }
            )

    failed_count = sum(1 for it in items if it["status"] != "pass")
    return {
        "status": "fail" if all_violations else "pass",
        "command": "inspect",
        "checked_count": len(items),
        "failed_count": failed_count,
        "duplicate_groups": duplicate_groups,
        "violations_count": len(all_violations),
        "items": items,
        "violations": all_violations,
    }


# ---------------------------------------------------------------------------
# Subcommand 2: diff
# ---------------------------------------------------------------------------

def _parse_rect(raw: str) -> tuple[int, int, int, int]:
    parts = [p.strip() for p in raw.split(",")]
    if len(parts) != 4:
        raise QcError("E_INVALID_ARGS", f"Rect must be 'x,y,w,h': {raw!r}")
    try:
        x, y, w, h = (int(p) for p in parts)
    except ValueError as exc:
        raise QcError("E_INVALID_ARGS", f"Rect coordinates must be integers: {raw!r}") from exc
    if w <= 0 or h <= 0:
        raise QcError("E_INVALID_ARGS", f"Rect width/height must be positive: {raw!r}")
    return x, y, w, h


def run_diff(
    baseline: str,
    candidate: str,
    *,
    channel_tolerance: int = 8,
    max_diff_ratio: float | None = None,
    min_diff_ratio: float | None = None,
    ignore_rects: list[str] | None = None,
    grid: int = 4,
    sample_step: int = 0,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    p_base = validate_input_path(baseline, expect_dir=False, base_dir=base_dir, max_bytes=MAX_IMAGE_FILE_BYTES)
    p_cand = validate_input_path(candidate, expect_dir=False, base_dir=base_dir, max_bytes=MAX_IMAGE_FILE_BYTES)
    img_a = decode_image(p_base)
    img_b = decode_image(p_cand)

    parsed_ignores = [_parse_rect(r) for r in (ignore_rects or [])]
    violations: list[dict[str, Any]] = []

    if img_a.width != img_b.width or img_a.height != img_b.height:
        violations.append(
            {
                "rule": "dimension_mismatch",
                "message": f"baseline {img_a.width}x{img_a.height} != candidate {img_b.width}x{img_b.height}",
            }
        )
        return {
            "status": "fail",
            "command": "diff",
            "baseline": p_base.name,
            "candidate": p_cand.name,
            "dimension_match": False,
            "baseline_size": [img_a.width, img_a.height],
            "candidate_size": [img_b.width, img_b.height],
            "changed_pixel_ratio": 1.0,
            "mean_abs_diff": None,
            "rmse": None,
            "psnr_db": None,
            "changed_bbox": None,
            "top_hotspots": [],
            "violations_count": len(violations),
            "violations": violations,
        }

    w, h = img_a.width, img_a.height
    step = _auto_step(w, h, sample_step)
    grid_n = max(1, min(16, grid))
    cell_total = [[0] * grid_n for _ in range(grid_n)]
    cell_changed = [[0] * grid_n for _ in range(grid_n)]

    rgb_a = img_a.rgb
    rgb_b = img_b.rgb
    compared = 0
    changed = 0
    sum_abs = 0
    sum_sq = 0
    min_x, min_y = w, h
    max_x, max_y = -1, -1

    for y in range(0, h, step):
        row_off = y * w * 3
        gy = min(grid_n - 1, (y * grid_n) // h)
        for x in range(0, w, step):
            if parsed_ignores:
                masked = False
                for ix, iy, iw, ih in parsed_ignores:
                    if ix <= x < ix + iw and iy <= y < iy + ih:
                        masked = True
                        break
                if masked:
                    continue
            off = row_off + x * 3
            dr = abs(rgb_a[off] - rgb_b[off])
            dg = abs(rgb_a[off + 1] - rgb_b[off + 1])
            db = abs(rgb_a[off + 2] - rgb_b[off + 2])
            compared += 1
            sum_abs += dr + dg + db
            sum_sq += dr * dr + dg * dg + db * db
            gx = min(grid_n - 1, (x * grid_n) // w)
            cell_total[gy][gx] += 1
            if max(dr, dg, db) > channel_tolerance:
                changed += 1
                cell_changed[gy][gx] += 1
                if x < min_x:
                    min_x = x
                if y < min_y:
                    min_y = y
                if x > max_x:
                    max_x = x
                if y > max_y:
                    max_y = y

    changed_ratio = (changed / compared) if compared > 0 else 0.0
    mae = (sum_abs / (compared * 3)) if compared > 0 else 0.0
    rmse = math.sqrt(sum_sq / (compared * 3)) if compared > 0 else 0.0
    psnr = None if rmse == 0.0 else round(20.0 * math.log10(255.0 / rmse), 2)
    bbox = [min_x, min_y, max_x - min_x + 1, max_y - min_y + 1] if max_x >= 0 else None

    hotspots: list[dict[str, Any]] = []
    for gy in range(grid_n):
        for gx in range(grid_n):
            tot = cell_total[gy][gx]
            chg = cell_changed[gy][gx]
            if tot > 0 and chg > 0:
                hotspots.append({"cell": [gx, gy], "changed_ratio": round(chg / tot, 4), "changed_pixels": chg})
    hotspots.sort(key=lambda item: (-item["changed_ratio"], item["cell"]))

    if max_diff_ratio is not None and changed_ratio > max_diff_ratio:
        violations.append(
            {
                "rule": "diff_above_max",
                "message": f"changed_pixel_ratio={changed_ratio:.4f} > max_diff_ratio={max_diff_ratio:.4f}",
            }
        )
    if min_diff_ratio is not None and changed_ratio < min_diff_ratio:
        violations.append(
            {
                "rule": "diff_below_min",
                "message": f"changed_pixel_ratio={changed_ratio:.4f} < min_diff_ratio={min_diff_ratio:.4f}",
            }
        )

    return {
        "status": "fail" if violations else "pass",
        "command": "diff",
        "baseline": p_base.name,
        "candidate": p_cand.name,
        "dimension_match": True,
        "size": [w, h],
        "sample_step": step,
        "compared_pixels": compared,
        "changed_pixels": changed,
        "changed_pixel_ratio": round(changed_ratio, 6),
        "mean_abs_diff": round(mae, 3),
        "rmse": round(rmse, 3),
        "psnr_db": psnr,
        "changed_bbox": bbox,
        "top_hotspots": hotspots[:5],
        "violations_count": len(violations),
        "violations": violations,
    }


# ---------------------------------------------------------------------------
# Subcommand 3: layout
# ---------------------------------------------------------------------------

def _extract_rect_with_mode(node: dict[str, Any]) -> tuple[tuple[float, float, float, float], bool] | None:
    src = node.get("frame") or node.get("bounds") or node.get("rect") or node
    if isinstance(src, (list, tuple)) and len(src) == 4:
        try:
            return (float(src[0]), float(src[1]), float(src[2]), float(src[3])), False
        except (TypeError, ValueError):
            return None
    if isinstance(src, dict):
        x = src.get("x")
        y = src.get("y")
        w = src.get("width", src.get("w"))
        h = src.get("height", src.get("h"))
        if x is not None and y is not None and w is not None and h is not None:
            try:
                return (float(x), float(y), float(w), float(h)), False
            except (TypeError, ValueError):
                return None
        nx = src.get("nx")
        ny = src.get("ny")
        nw = src.get("nw")
        nh = src.get("nh")
        if nx is not None and ny is not None and nw is not None and nh is not None:
            try:
                fnx, fny, fnw, fnh = float(nx), float(ny), float(nw), float(nh)
                return (fnx - fnw / 2.0, fny - fnh / 2.0, fnw, fnh), True
            except (TypeError, ValueError):
                return None
    return None


def _node_label(node: dict[str, Any]) -> str:
    for key in ("label", "title", "text", "name"):
        val = node.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _is_visible(node: dict[str, Any]) -> bool:
    if node.get("visible") is False or node.get("hidden") is True:
        return False
    return True


def _overlap_ratio(a: tuple[float, float, float, float], b: tuple[float, float, float, float]) -> float:
    ax, ay, aw, ah = a
    bx, by, bw, bh = b
    ix = max(0.0, min(ax + aw, bx + bw) - max(ax, bx))
    iy = max(0.0, min(ay + ah, by + bh) - max(ay, by))
    inter = ix * iy
    if inter <= 0.0:
        return 0.0
    min_area = min(aw * ah, bw * bh)
    return (inter / min_area) if min_area > 0.0 else 0.0


def run_layout(
    input_path: str,
    *,
    viewport: str | None = None,
    tolerance_px: float = 1.0,
    min_target_px: float = 24.0,
    max_overlap_ratio: float = 0.15,
    require_labels: list[str] | None = None,
    flag_ellipsis: bool = False,
    min_confidence: float | None = None,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    if min_confidence is not None and not (0.0 <= min_confidence <= 1.0):
        raise QcError("E_INVALID_ARGS", f"--min-confidence must be within [0.0, 1.0]: {min_confidence}")
    path = validate_input_path(input_path, expect_dir=False, base_dir=base_dir, max_bytes=MAX_JSON_BYTES)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise QcError("E_INVALID_JSON", f"Failed to parse layout JSON: {exc}") from exc

    vp_w: float | None = None
    vp_h: float | None = None
    if viewport:
        iw, ih = _parse_size(viewport)
        vp_w, vp_h = float(iw), float(ih)
    elif isinstance(payload, dict):
        vp_obj = payload.get("viewport") or payload.get("bounds")
        if isinstance(vp_obj, dict):
            w_val = vp_obj.get("width", vp_obj.get("w"))
            h_val = vp_obj.get("height", vp_obj.get("h"))
            if w_val is not None and h_val is not None:
                vp_w, vp_h = float(w_val), float(h_val)

    sibling_groups: list[list[dict[str, Any]]] = []
    all_nodes: list[dict[str, Any]] = []

    def walk(items: list[Any]) -> None:
        group: list[dict[str, Any]] = []
        for raw in items:
            if not isinstance(raw, dict):
                continue
            all_nodes.append(raw)
            group.append(raw)
            kids = raw.get("children")
            if isinstance(kids, list) and kids:
                walk(kids)
        if group:
            sibling_groups.append(group)

    if isinstance(payload, list):
        walk(payload)
    elif isinstance(payload, dict):
        top_list = payload.get("nodes") or payload.get("elements") or payload.get("children")
        if isinstance(top_list, list):
            walk(top_list)
        else:
            walk([payload])
    else:
        raise QcError("E_INVALID_JSON", "Layout JSON root must be an object or array.")

    violations: list[dict[str, Any]] = []
    visible_nodes: list[dict[str, Any]] = []
    visible_labels: list[str] = []
    nodes_with_rect = 0
    overflow_count = 0
    zero_size_count = 0
    small_target_count = 0
    overlap_count = 0
    ellipsis_count = 0
    low_confidence_count = 0

    has_normalized = any(
        (res := _extract_rect_with_mode(node)) is not None and res[1]
        for node in all_nodes
        if _is_visible(node)
    )
    inferred_normalized_vp = False
    if vp_w is None and vp_h is None and has_normalized:
        vp_w, vp_h = 1.0, 1.0
        inferred_normalized_vp = True

    eff_tol = (
        min(0.01, tolerance_px / 100.0) if (inferred_normalized_vp and tolerance_px >= 1.0) else tolerance_px
    )

    def _resolved_rect(node: dict[str, Any]) -> tuple[float, float, float, float] | None:
        extracted = _extract_rect_with_mode(node)
        if extracted is None:
            return None
        (rx, ry, rw, rh), is_norm = extracted
        if is_norm and vp_w is not None and vp_h is not None and not inferred_normalized_vp:
            return rx * vp_w, ry * vp_h, rw * vp_w, rh * vp_h
        return rx, ry, rw, rh

    for idx, node in enumerate(all_nodes):
        if not _is_visible(node):
            continue
        visible_nodes.append(node)
        nid = str(node.get("id") or f"node_{idx}")
        role = str(node.get("role") or node.get("type") or "").lower().strip()
        label = _node_label(node)
        if label:
            visible_labels.append(label)

        if min_confidence is not None and "confidence" in node:
            try:
                conf_val = float(node["confidence"])
            except (TypeError, ValueError):
                conf_val = -1.0
            if conf_val < min_confidence:
                low_confidence_count += 1
                violations.append(
                    {
                        "rule": "low_ocr_confidence",
                        "node": nid,
                        "message": f"confidence={conf_val:.3f} < min_confidence={min_confidence:.3f}",
                    }
                )

        rect = _resolved_rect(node)
        if rect is not None:
            nodes_with_rect += 1
            x, y, w, h = rect
            if w <= 0.0 or h <= 0.0:
                zero_size_count += 1
                violations.append({"rule": "zero_size_visible", "node": nid, "message": f"size={w}x{h}"})
            else:
                if vp_w is not None and vp_h is not None:
                    if (
                        x < -eff_tol
                        or y < -eff_tol
                        or (x + w) > (vp_w + eff_tol)
                        or (y + h) > (vp_h + eff_tol)
                    ):
                        overflow_count += 1
                        violations.append(
                            {
                                "rule": "viewport_overflow",
                                "node": nid,
                                "message": f"rect=[{x:.4g},{y:.4g},{w:.4g},{h:.4g}] exceeds viewport {vp_w}x{vp_h}",
                            }
                        )
                if role in INTERACTIVE_ROLES and (w < min_target_px or h < min_target_px):
                    small_target_count += 1
                    violations.append(
                        {
                            "rule": "small_touch_target",
                            "node": nid,
                            "role": role,
                            "message": f"target {w}x{h} < min_target_px={min_target_px}",
                        }
                    )

        if flag_ellipsis and label and (label.endswith("...") or label.endswith("\u2026")):
            ellipsis_count += 1
            violations.append({"rule": "text_ellipsis_truncation", "node": nid, "message": f"label={redact_text(label)}"})

    # Check leaf sibling overlaps
    for group in sibling_groups:
        leaves: list[tuple[str, tuple[float, float, float, float]]] = []
        for idx, node in enumerate(group):
            if not _is_visible(node):
                continue
            if isinstance(node.get("children"), list) and node["children"]:
                continue
            rect = _resolved_rect(node)
            if rect is not None and rect[2] > 0 and rect[3] > 0:
                leaves.append((str(node.get("id") or f"leaf_{idx}"), rect))
        for i in range(len(leaves)):
            for j in range(i + 1, len(leaves)):
                ratio = _overlap_ratio(leaves[i][1], leaves[j][1])
                if ratio > max_overlap_ratio:
                    overlap_count += 1
                    violations.append(
                        {
                            "rule": "sibling_overlap",
                            "nodes": [leaves[i][0], leaves[j][0]],
                            "message": f"overlap_ratio={ratio:.3f} > {max_overlap_ratio:.3f}",
                        }
                    )

    missing_labels: list[str] = []
    for req in require_labels or []:
        if not any(req in lbl for lbl in visible_labels):
            missing_labels.append(req)
            violations.append({"rule": "missing_required_label", "message": f"required label not found: {req!r}"})

    return {
        "status": "fail" if violations else "pass",
        "command": "layout",
        "input": path.name,
        "viewport": [vp_w, vp_h] if (vp_w is not None and vp_h is not None) else None,
        "node_count": len(all_nodes),
        "visible_count": len(visible_nodes),
        "nodes_with_rect": nodes_with_rect,
        "overflow_count": overflow_count,
        "overlap_count": overlap_count,
        "small_target_count": small_target_count,
        "zero_size_count": zero_size_count,
        "ellipsis_count": ellipsis_count,
        "low_confidence_count": low_confidence_count,
        "missing_labels": missing_labels,
        "violations_count": len(violations),
        "violations": violations,
    }


# ---------------------------------------------------------------------------
# Subcommand 4: probe
# ---------------------------------------------------------------------------

def _parse_metric_spec(raw: str) -> tuple[str, re.Pattern[str], str, float]:
    # Format: name:regex:op:value (split from left once for name, from right twice for op:value)
    if ":" not in raw:
        raise QcError("E_INVALID_ARGS", f"Invalid --metric spec: {raw!r}")
    name, rest = raw.split(":", 1)
    parts = rest.rsplit(":", 2)
    if len(parts) != 3 or not name.strip():
        raise QcError("E_INVALID_ARGS", f"Metric spec must be 'name:regex:op:value': {raw!r}")
    regex_str, op, val_str = parts
    if op not in ("<=", "<", ">=", ">", "=="):
        raise QcError("E_INVALID_ARGS", f"Unsupported metric operator {op!r} (use <=, <, >=, >, ==).")
    try:
        pat = re.compile(regex_str)
    except re.error as exc:
        raise QcError("E_INVALID_ARGS", f"Invalid metric regex {regex_str!r}: {exc}") from exc
    try:
        threshold = float(val_str)
    except ValueError as exc:
        raise QcError("E_INVALID_ARGS", f"Non-numeric metric threshold: {val_str!r}") from exc
    return name.strip(), pat, op, threshold


def _compare_metric(actual: float, op: str, threshold: float) -> bool:
    if op == "<=":
        return actual <= threshold
    if op == "<":
        return actual < threshold
    if op == ">=":
        return actual >= threshold
    if op == ">":
        return actual > threshold
    return actual == threshold


def run_probe(
    *,
    logs: list[str] | None = None,
    cmd_json: str | None = None,
    cmd_argv: list[str] | None = None,
    timeout_sec: float = 15.0,
    expect_exit: int = 0,
    max_duration_ms: float | None = None,
    require_patterns: list[str] | None = None,
    forbid_patterns: list[str] | None = None,
    default_error_rules: bool = False,
    metric_specs: list[str] | None = None,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    if not logs and not cmd_json and not cmd_argv:
        raise QcError("E_INVALID_ARGS", "probe requires at least one --log or --cmd-json.")

    chunks: list[tuple[str, str]] = []
    for lp in logs or []:
        p = validate_input_path(lp, expect_dir=False, base_dir=base_dir, max_bytes=MAX_LOG_BYTES)
        try:
            chunks.append((p.name, p.read_text(encoding="utf-8", errors="replace")))
        except OSError as exc:
            raise QcError("E_IO", f"Unable to read log file {p.name}: {exc}") from exc

    argv: list[str] | None = cmd_argv
    if cmd_json is not None:
        try:
            parsed_cmd = json.loads(cmd_json)
        except json.JSONDecodeError as exc:
            raise QcError("E_INVALID_ARGS", f"Invalid --cmd-json JSON: {exc}") from exc
        if not isinstance(parsed_cmd, list) or not parsed_cmd or not all(isinstance(x, str) and x for x in parsed_cmd):
            raise QcError("E_INVALID_ARGS", "--cmd-json must be a non-empty JSON array of non-empty strings.")
        argv = parsed_cmd

    exit_code: int | None = None
    duration_ms: float | None = None
    output_truncated = False
    violations: list[dict[str, Any]] = []

    if argv is not None:
        t0 = time.monotonic()
        deadline = t0 + max(0.05, timeout_sec)
        try:
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
            )
        except OSError as exc:
            raise QcError("E_CMD_EXEC", f"Failed to execute command: {exc}") from exc

        captured: dict[str, bytearray] = {"out": bytearray(), "err": bytearray()}
        remaining_budget = MAX_CMD_OUTPUT_BYTES
        sel = selectors.DefaultSelector()
        try:
            assert proc.stdout is not None and proc.stderr is not None
            sel.register(proc.stdout, selectors.EVENT_READ, "out")
            sel.register(proc.stderr, selectors.EVENT_READ, "err")
            while sel.get_map():
                wait_s = deadline - time.monotonic()
                if wait_s <= 0:
                    proc.kill()
                    proc.wait(timeout=2)
                    raise QcError("E_CMD_TIMEOUT", f"Command timed out after {timeout_sec}s.")
                events = sel.select(timeout=min(wait_s, 0.2))
                for key, _ in events:
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    if remaining_budget > 0:
                        keep = chunk[:remaining_budget]
                        captured[key.data].extend(keep)
                        remaining_budget -= len(keep)
                        if len(keep) < len(chunk):
                            output_truncated = True
                    else:
                        output_truncated = True
            wait_s = deadline - time.monotonic()
            if wait_s <= 0:
                proc.kill()
                proc.wait(timeout=2)
                raise QcError("E_CMD_TIMEOUT", f"Command timed out after {timeout_sec}s.")
            exit_code = proc.wait(timeout=wait_s)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            proc.wait(timeout=2)
            raise QcError("E_CMD_TIMEOUT", f"Command timed out after {timeout_sec}s.") from exc
        finally:
            sel.close()
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()

        duration_ms = round((time.monotonic() - t0) * 1000.0, 2)
        out_str = bytes(captured["out"]).decode("utf-8", errors="replace")
        err_str = bytes(captured["err"]).decode("utf-8", errors="replace")
        combined_cmd_out = out_str + ("\n" + err_str if err_str else "")
        if output_truncated:
            combined_cmd_out += f"\n[OUTPUT_TRUNCATED_AT_{MAX_CMD_OUTPUT_BYTES}_BYTES]"
        chunks.append(("cmd_output", combined_cmd_out))

        if exit_code != expect_exit:
            violations.append(
                {"rule": "unexpected_exit_code", "message": f"exit_code={exit_code} != expect_exit={expect_exit}"}
            )
        if max_duration_ms is not None and duration_ms > max_duration_ms:
            violations.append(
                {"rule": "duration_exceeded", "message": f"duration_ms={duration_ms} > max_duration_ms={max_duration_ms}"}
            )

    compiled_req: list[tuple[str, re.Pattern[str]]] = []
    for raw_r in require_patterns or []:
        try:
            compiled_req.append((raw_r, re.compile(raw_r)))
        except re.error as exc:
            raise QcError("E_INVALID_ARGS", f"Invalid --require regex {raw_r!r}: {exc}") from exc

    all_forbid_raw = list(forbid_patterns or [])
    if default_error_rules:
        all_forbid_raw.extend(DEFAULT_FORBID_PATTERNS)
    compiled_forbid: list[tuple[str, re.Pattern[str]]] = []
    for raw_f in all_forbid_raw:
        try:
            compiled_forbid.append((raw_f, re.compile(raw_f)))
        except re.error as exc:
            raise QcError("E_INVALID_ARGS", f"Invalid --forbid regex {raw_f!r}: {exc}") from exc

    parsed_metrics = [_parse_metric_spec(ms) for ms in (metric_specs or [])]

    lines_scanned = 0
    full_text_parts: list[str] = []
    forbidden_matches: list[dict[str, Any]] = []

    for source_name, content in chunks:
        full_text_parts.append(content)
        for line_no, line in enumerate(content.splitlines(), start=1):
            lines_scanned += 1
            for pat_str, pat in compiled_forbid:
                if pat.search(line):
                    snippet = redact_text(line.strip())[:160]
                    item = {"source": source_name, "line": line_no, "pattern": pat_str, "snippet": snippet}
                    forbidden_matches.append(item)
                    violations.append({"rule": "forbidden_pattern", **item})

    combined_text = "\n".join(full_text_parts)
    missing_required: list[str] = []
    for pat_str, pat in compiled_req:
        if not pat.search(combined_text):
            missing_required.append(pat_str)
            violations.append({"rule": "missing_required_pattern", "pattern": pat_str})

    metrics: dict[str, float | None] = {}
    metric_violations: list[dict[str, Any]] = []
    for name, pat, op, threshold in parsed_metrics:
        matches = list(pat.finditer(combined_text))
        if not matches:
            metrics[name] = None
            mv = {"metric": name, "reason": "missing_metric", "expected": f"{op} {threshold}"}
            metric_violations.append(mv)
            violations.append({"rule": "metric_missing", **mv})
            continue
        last_match = matches[-1]
        try:
            val = float(last_match.group(1) if last_match.lastindex else last_match.group(0))
        except ValueError:
            metrics[name] = None
            mv = {"metric": name, "reason": "non_numeric_capture", "expected": f"{op} {threshold}"}
            metric_violations.append(mv)
            violations.append({"rule": "metric_invalid", **mv})
            continue
        metrics[name] = val
        if not _compare_metric(val, op, threshold):
            mv = {"metric": name, "actual": val, "expected": f"{op} {threshold}"}
            metric_violations.append(mv)
            violations.append({"rule": "metric_threshold_failed", **mv})

    return {
        "status": "fail" if violations else "pass",
        "command": "probe",
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "output_truncated": output_truncated,
        "lines_scanned": lines_scanned,
        "metrics": metrics,
        "missing_required": missing_required,
        "forbidden_matches": forbidden_matches[:20],
        "metric_violations": metric_violations,
        "violations_count": len(violations),
        "violations": violations[:50],
    }


# ---------------------------------------------------------------------------
# Subcommand 5: replay (offline JSONL/JSON session & transcript telemetry)
# ---------------------------------------------------------------------------

def _unwrap_tool_args(raw: Any) -> dict[str, Any] | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _clean_path_str(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        s = s[1:-1]
    return s


def run_replay(
    inputs: list[str],
    *,
    max_visual_reads: int | None = None,
    max_duplicate_images: int | None = None,
    max_ad_hoc_probes: int | None = None,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    if not inputs:
        raise QcError("E_INVALID_ARGS", "replay requires at least one --input path.")
    for label, bound in (
        ("--max-visual-reads", max_visual_reads),
        ("--max-duplicate-images", max_duplicate_images),
        ("--max-ad-hoc-probes", max_ad_hoc_probes),
    ):
        if bound is not None and bound < 0:
            raise QcError("E_INVALID_ARGS", f"{label} must be >= 0: {bound}")

    resolved_files = [
        validate_input_path(raw, expect_dir=False, base_dir=base_dir, max_bytes=MAX_REPLAY_BYTES)
        for raw in inputs
    ]

    total_lines = 0
    parsed_events = 0
    malformed_lines = 0
    tool_counts: Counter[str] = Counter()
    image_counts: Counter[str] = Counter()
    probe_cmd_counts: Counter[str] = Counter()
    probe_categories: dict[str, int] = {name: 0 for name, _ in _PROBE_CATEGORY_PATTERNS}
    image_reads = 0
    image_attachments = 0
    screenshot_commands = 0
    ad_hoc_probe_commands = 0
    visual_samples: list[str] = []
    probe_samples: list[str] = []

    def _record_visual(tag: str, raw_val: str) -> None:
        if len(visual_samples) < 10:
            visual_samples.append(redact_text(f"{tag}: {raw_val}")[:160])

    def _record_probe(cat: str, raw_cmd: str) -> None:
        if len(probe_samples) < 10:
            probe_samples.append(redact_text(f"[{cat}] {raw_cmd.strip()}")[:160])

    def _inspect_event(obj: Any) -> None:
        nonlocal image_reads, image_attachments, screenshot_commands, ad_hoc_probe_commands
        if not isinstance(obj, dict):
            return

        attachments = obj.get("attachments")
        if isinstance(attachments, list):
            for att in attachments:
                if isinstance(att, str):
                    cleaned = _clean_path_str(att)
                    if _IMAGE_EXT_RE.search(cleaned):
                        image_attachments += 1
                        image_counts[Path(cleaned).name] += 1
                        _record_visual("attachment", cleaned)

        tcalls = obj.get("tool_calls")
        candidates: list[dict[str, Any]] = []
        if isinstance(tcalls, list):
            candidates.extend(tc for tc in tcalls if isinstance(tc, dict))
        elif any(k in obj for k in ("args", "arguments", "input", "parameters")) and isinstance(
            obj.get("name") or obj.get("tool"), str
        ):
            candidates.append(obj)

        for tc in candidates:
            tname = tc.get("name") or tc.get("tool")
            if not isinstance(tname, str) or not tname.strip():
                continue
            tname = tname.strip()
            tool_counts[tname] += 1
            args = _unwrap_tool_args(
                tc.get("args") or tc.get("arguments") or tc.get("input") or tc.get("parameters")
            )
            if not isinstance(args, dict):
                continue

            raw_path = args.get("Path") or args.get("path") or args.get("AbsolutePath")
            if isinstance(raw_path, str):
                cleaned_p = _clean_path_str(raw_path)
                if _IMAGE_EXT_RE.search(cleaned_p):
                    image_reads += 1
                    image_counts[Path(cleaned_p).name] += 1
                    _record_visual(tname, cleaned_p)

            raw_cmd = args.get("CommandLine") or args.get("command") or args.get("cmd")
            if isinstance(raw_cmd, str) and raw_cmd.strip():
                cmd_s = _clean_path_str(raw_cmd)
                if _SCREENSHOT_CMD_RE.search(cmd_s):
                    screenshot_commands += 1
                    _record_visual("screenshot_cmd", cmd_s)
                matched_cats = [cname for cname, pat in _PROBE_CATEGORY_PATTERNS if pat.search(cmd_s)]
                if matched_cats:
                    ad_hoc_probe_commands += 1
                    for cname in matched_cats:
                        probe_categories[cname] += 1
                    norm_cmd = re.sub(r"\s+", " ", redact_text(cmd_s)).strip()[:140]
                    probe_cmd_counts[norm_cmd] += 1
                    _record_probe(matched_cats[0], cmd_s)

    for fp in resolved_files:
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise QcError("E_IO", f"Unable to read replay file {fp.name}: {exc}") from exc

        if fp.suffix.lower() == ".json":
            lines = text.splitlines()
            total_lines += len(lines)
            try:
                doc = json.loads(text)
            except json.JSONDecodeError as exc:
                raise QcError("E_INVALID_JSON", f"Failed to parse JSON file {fp.name}: {exc}") from exc
            parsed_events += 1
            if isinstance(doc, list):
                for item in doc:
                    _inspect_event(item)
            else:
                _inspect_event(doc)
        else:
            for line in text.splitlines():
                total_lines += 1
                s = line.strip()
                if not s:
                    continue
                try:
                    ev = json.loads(s)
                except json.JSONDecodeError:
                    malformed_lines += 1
                    continue
                parsed_events += 1
                _inspect_event(ev)

    if parsed_events == 0:
        raise QcError("E_INVALID_JSON", "No valid JSON events parsed from replay inputs.")

    duplicate_image_reads = sum(cnt - 1 for cnt in image_counts.values() if cnt > 1)
    duplicate_probe_commands = sum(cnt - 1 for cnt in probe_cmd_counts.values() if cnt > 1)
    total_visual_events = image_reads + image_attachments + screenshot_commands
    estimated_saved = max(0, (image_reads + image_attachments) * 19800)

    violations: list[dict[str, Any]] = []
    if max_visual_reads is not None and total_visual_events > max_visual_reads:
        violations.append(
            {
                "rule": "visual_reads_exceeded",
                "message": f"total_visual_events={total_visual_events} > max_visual_reads={max_visual_reads}",
            }
        )
    if max_duplicate_images is not None and duplicate_image_reads > max_duplicate_images:
        violations.append(
            {
                "rule": "duplicate_image_reads_exceeded",
                "message": f"duplicate_image_reads={duplicate_image_reads} > max_duplicate_images={max_duplicate_images}",
            }
        )
    if max_ad_hoc_probes is not None and ad_hoc_probe_commands > max_ad_hoc_probes:
        violations.append(
            {
                "rule": "ad_hoc_probes_exceeded",
                "message": f"ad_hoc_probe_commands={ad_hoc_probe_commands} > max_ad_hoc_probes={max_ad_hoc_probes}",
            }
        )

    return {
        "status": "fail" if violations else "pass",
        "command": "replay",
        "files_analyzed": [fp.name for fp in resolved_files],
        "total_lines": total_lines,
        "parsed_events": parsed_events,
        "malformed_lines": malformed_lines,
        "tool_calls_total": sum(tool_counts.values()),
        "top_tools": [{"tool": k, "count": v} for k, v in tool_counts.most_common(10)],
        "visual_signals": {
            "image_reads": image_reads,
            "image_attachments": image_attachments,
            "screenshot_commands": screenshot_commands,
            "total_visual_events": total_visual_events,
            "unique_image_count": len(image_counts),
            "duplicate_image_reads": duplicate_image_reads,
            "top_images": [{"file": k, "count": v} for k, v in image_counts.most_common(10)],
        },
        "probe_signals": {
            "ad_hoc_probe_commands": ad_hoc_probe_commands,
            "duplicate_probe_commands": duplicate_probe_commands,
            "categories": probe_categories,
        },
        "estimated_vision_tokens_saved": estimated_saved,
        "samples": {"visual": visual_samples, "probes": probe_samples},
        "violations_count": len(violations),
        "violations": violations,
    }


# ---------------------------------------------------------------------------
# Subcommand 6: suite
# ---------------------------------------------------------------------------

def run_suite(config_path: str, base_dir: str | None = None) -> dict[str, Any]:
    cfg_file = validate_input_path(config_path, expect_dir=False, max_bytes=MAX_JSON_BYTES)
    root = validate_input_path(base_dir, expect_dir=True) if base_dir else cfg_file.parent
    try:
        cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise QcError("E_INVALID_JSON", f"Failed to parse suite JSON: {exc}") from exc

    checks = cfg.get("checks") if isinstance(cfg, dict) else None
    if not isinstance(checks, list) or not checks:
        raise QcError("E_INVALID_ARGS", "Suite config must contain a non-empty 'checks' array.")

    results: list[dict[str, Any]] = []
    passed = 0
    failed = 0

    for idx, chk in enumerate(checks):
        if not isinstance(chk, dict):
            raise QcError("E_INVALID_ARGS", f"Suite check #{idx} must be an object.")
        name = str(chk.get("name") or f"check_{idx}")
        ctype = str(chk.get("type") or "")
        if ctype == "inspect":
            res = run_inspect(
                str(chk.get("target", "")),
                glob_pattern=str(chk.get("glob", "*.png")),
                expect_size=chk.get("expect_size"),
                size_tolerance=int(chk.get("size_tolerance", 0)),
                min_bytes=int(chk.get("min_bytes", 64)),
                max_solid_ratio=float(chk.get("max_solid_ratio", 0.985)),
                min_luma_std=float(chk.get("min_luma_std", 2.0)),
                min_contrast=chk.get("min_contrast"),
                min_edge_density=chk.get("min_edge_density"),
                regions=chk.get("regions"),
                sample_step=int(chk.get("sample_step", 0)),
                flag_duplicates=bool(chk.get("flag_duplicates", False)),
                base_dir=root,
            )
        elif ctype == "diff":
            res = run_diff(
                str(chk.get("baseline", "")),
                str(chk.get("candidate", "")),
                channel_tolerance=int(chk.get("channel_tolerance", 8)),
                max_diff_ratio=chk.get("max_diff_ratio"),
                min_diff_ratio=chk.get("min_diff_ratio"),
                ignore_rects=chk.get("ignore_rects"),
                grid=int(chk.get("grid", 4)),
                sample_step=int(chk.get("sample_step", 0)),
                base_dir=root,
            )
        elif ctype == "layout":
            res = run_layout(
                str(chk.get("input", "")),
                viewport=chk.get("viewport"),
                tolerance_px=float(chk.get("tolerance_px", 1.0)),
                min_target_px=float(chk.get("min_target_px", 24.0)),
                max_overlap_ratio=float(chk.get("max_overlap_ratio", 0.15)),
                require_labels=chk.get("require_labels"),
                flag_ellipsis=bool(chk.get("flag_ellipsis", False)),
                min_confidence=chk.get("min_confidence"),
                base_dir=root,
            )
        elif ctype == "probe":
            res = run_probe(
                logs=chk.get("logs"),
                cmd_argv=chk.get("cmd"),
                timeout_sec=float(chk.get("timeout", 15.0)),
                expect_exit=int(chk.get("expect_exit", 0)),
                max_duration_ms=chk.get("max_duration_ms"),
                require_patterns=chk.get("require"),
                forbid_patterns=chk.get("forbid"),
                default_error_rules=bool(chk.get("default_error_rules", False)),
                metric_specs=chk.get("metrics"),
                base_dir=root,
            )
        elif ctype == "replay":
            res = run_replay(
                [str(x) for x in (chk.get("inputs") or [])],
                max_visual_reads=chk.get("max_visual_reads"),
                max_duplicate_images=chk.get("max_duplicate_images"),
                max_ad_hoc_probes=chk.get("max_ad_hoc_probes"),
                base_dir=root,
            )
        else:
            raise QcError("E_INVALID_ARGS", f"Unknown suite check type {ctype!r} in {name!r}.")

        if res["status"] == "pass":
            passed += 1
        else:
            failed += 1
        results.append({"name": name, "type": ctype, "status": res["status"], "result": res})

    return {
        "status": "fail" if failed > 0 else "pass",
        "command": "suite",
        "config": cfg_file.name,
        "checks_total": len(results),
        "checks_passed": passed,
        "checks_failed": failed,
        "results": results,
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run.py",
        description="Deterministic --json visual screenshot, layout geometry, and log/command probe QC CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect PNG/BMP screenshot(s) for blank frames, size, contrast, edges, and regions.")
    p_ins.add_argument("--target", required=True, help="Image file or directory path.")
    p_ins.add_argument("--glob", default="*.png", help="Glob pattern when --target is a directory (default: *.png).")
    p_ins.add_argument("--expect-size", default=None, help="Expected WxH dimensions (e.g. 390x844).")
    p_ins.add_argument("--size-tolerance", type=int, default=0, help="Allowed pixel delta for --expect-size.")
    p_ins.add_argument("--min-bytes", type=int, default=64, help="Minimum file size in bytes.")
    p_ins.add_argument("--max-solid-ratio", type=float, default=0.985, help="Maximum dominant color ratio before flagging blank screen.")
    p_ins.add_argument("--min-luma-std", type=float, default=2.0, help="Minimum luminance standard deviation (0-255).")
    p_ins.add_argument("--min-contrast", type=float, default=None, help="Optional minimum WCAG p95/p05 contrast ratio.")
    p_ins.add_argument("--min-edge-density", type=float, default=None, help="Optional minimum edge gradient density.")
    p_ins.add_argument("--region", action="append", default=[], help="Named region 'name:x,y,w,h' (pixel or 0..1 normalized).")
    p_ins.add_argument("--sample-step", type=int, default=0, help="Pixel stride (0=auto <=65k samples, 1=exact full scan).")
    p_ins.add_argument("--flag-duplicates", action="store_true", help="Fail if identical frame hashes repeat in a directory batch.")
    p_ins.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_diff = sub.add_parser("diff", help="Compare baseline and candidate screenshots with ignore rects and hotspot localization.")
    p_diff.add_argument("--baseline", required=True, help="Baseline image path.")
    p_diff.add_argument("--candidate", required=True, help="Candidate image path.")
    p_diff.add_argument("--channel-tolerance", type=int, default=8, help="Max per-channel delta treated as unchanged (0-255).")
    p_diff.add_argument("--max-diff-ratio", type=float, default=None, help="Fail if changed pixel ratio exceeds this bound.")
    p_diff.add_argument("--min-diff-ratio", type=float, default=None, help="Fail if changed pixel ratio is below this bound.")
    p_diff.add_argument("--ignore-rect", action="append", default=[], help="Mask dynamic rect 'x,y,w,h' (repeatable).")
    p_diff.add_argument("--grid", type=int, default=4, help="NxN coarse hotspot grid size (default: 4).")
    p_diff.add_argument("--sample-step", type=int, default=0, help="Pixel stride (0=auto, 1=exact).")
    p_diff.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_lay = sub.add_parser("layout", help="Verify UI layout/accessibility JSON tree geometry, targets, overlaps, and labels.")
    p_lay.add_argument("--input", required=True, help="Path to JSON layout snapshot.")
    p_lay.add_argument("--viewport", default=None, help="Viewport WxH override (defaults to JSON root viewport/bounds).")
    p_lay.add_argument("--tolerance-px", type=float, default=1.0, help="Allowed viewport overflow tolerance in pixels.")
    p_lay.add_argument("--min-target-px", type=float, default=24.0, help="Minimum interactive target width/height.")
    p_lay.add_argument("--max-overlap-ratio", type=float, default=0.15, help="Maximum allowed leaf sibling overlap ratio.")
    p_lay.add_argument("--require-label", action="append", default=[], help="Required visible label substring (repeatable).")
    p_lay.add_argument("--flag-ellipsis", action="store_true", help="Flag visible labels ending with '...' or ellipsis.")
    p_lay.add_argument("--min-confidence", type=float, default=None, help="Minimum OCR node confidence in [0.0, 1.0].")
    p_lay.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_prb = sub.add_parser("probe", help="Scan logs or execute a direct argv command with regex/metric/redaction gates.")
    p_prb.add_argument("--log", action="append", default=[], help="Log file path to scan (repeatable).")
    p_prb.add_argument("--cmd-json", default=None, help="Direct argv command as JSON array (no shell=True).")
    p_prb.add_argument("--timeout", type=float, default=15.0, help="Command execution timeout in seconds.")
    p_prb.add_argument("--expect-exit", type=int, default=0, help="Expected exit code for --cmd-json.")
    p_prb.add_argument("--max-duration-ms", type=float, default=None, help="Maximum allowed command duration in ms.")
    p_prb.add_argument("--require", action="append", default=[], help="Required regex pattern (repeatable).")
    p_prb.add_argument("--forbid", action="append", default=[], help="Forbidden regex pattern (repeatable).")
    p_prb.add_argument("--default-error-rules", action="store_true", help="Add standard crash/panic/traceback forbid rules.")
    p_prb.add_argument("--metric", action="append", default=[], help="Metric gate 'name:regex:op:value' (repeatable).")
    p_prb.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_rep = sub.add_parser("replay", help="Analyze JSONL session/transcript logs and audit JSON for visual/probe hotspots.")
    p_rep.add_argument("--input", action="append", default=[], required=True, help="Session/transcript JSONL or audit JSON path (repeatable).")
    p_rep.add_argument("--max-visual-reads", type=int, default=None, help="Fail if total visual events exceed this bound.")
    p_rep.add_argument("--max-duplicate-images", type=int, default=None, help="Fail if repeated reads of the same image exceed this bound.")
    p_rep.add_argument("--max-ad-hoc-probes", type=int, default=None, help="Fail if ad-hoc command/log probes exceed this bound.")
    p_rep.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_ste = sub.add_parser("suite", help="Execute a declarative JSON QC suite combining inspect, diff, layout, probe, and replay.")
    p_ste.add_argument("--config", required=True, help="Path to suite JSON config.")
    p_ste.add_argument("--base-dir", default=None, help="Base directory for relative paths (default: config parent).")
    p_ste.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    return parser


def _emit(payload: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        status = payload.get("status", "unknown")
        cmd = payload.get("command", "qc")
        err = payload.get("error_code")
        if err:
            print(f"status={status} command={cmd} error={err}: {payload.get('message', '')}", file=sys.stderr)
        else:
            vcount = payload.get("violations_count", payload.get("checks_failed", 0))
            print(f"status={status} command={cmd} violations={vcount}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    as_json = bool(getattr(args, "json", False))

    try:
        if args.command == "inspect":
            report = run_inspect(
                args.target,
                glob_pattern=args.glob,
                expect_size=args.expect_size,
                size_tolerance=args.size_tolerance,
                min_bytes=args.min_bytes,
                max_solid_ratio=args.max_solid_ratio,
                min_luma_std=args.min_luma_std,
                min_contrast=args.min_contrast,
                min_edge_density=args.min_edge_density,
                regions=args.region,
                sample_step=args.sample_step,
                flag_duplicates=args.flag_duplicates,
            )
        elif args.command == "diff":
            report = run_diff(
                args.baseline,
                args.candidate,
                channel_tolerance=args.channel_tolerance,
                max_diff_ratio=args.max_diff_ratio,
                min_diff_ratio=args.min_diff_ratio,
                ignore_rects=args.ignore_rect,
                grid=args.grid,
                sample_step=args.sample_step,
            )
        elif args.command == "layout":
            report = run_layout(
                args.input,
                viewport=args.viewport,
                tolerance_px=args.tolerance_px,
                min_target_px=args.min_target_px,
                max_overlap_ratio=args.max_overlap_ratio,
                require_labels=args.require_label,
                flag_ellipsis=args.flag_ellipsis,
                min_confidence=args.min_confidence,
            )
        elif args.command == "probe":
            report = run_probe(
                logs=args.log,
                cmd_json=args.cmd_json,
                timeout_sec=args.timeout,
                expect_exit=args.expect_exit,
                max_duration_ms=args.max_duration_ms,
                require_patterns=args.require,
                forbid_patterns=args.forbid,
                default_error_rules=args.default_error_rules,
                metric_specs=args.metric,
            )
        elif args.command == "replay":
            report = run_replay(
                args.input,
                max_visual_reads=args.max_visual_reads,
                max_duplicate_images=args.max_duplicate_images,
                max_ad_hoc_probes=args.max_ad_hoc_probes,
            )
        elif args.command == "suite":
            report = run_suite(args.config, base_dir=args.base_dir)
        else:
            raise QcError("E_INVALID_ARGS", f"Unsupported command: {args.command}")
    except QcError as exc:
        err_payload = {
            "status": "error",
            "command": args.command,
            "error_code": exc.code,
            "message": exc.message,
        }
        _emit(err_payload, as_json)
        return EXIT_ERROR

    _emit(report, as_json)
    return EXIT_OK if report["status"] == "pass" else EXIT_VIOLATION


if __name__ == "__main__":
    sys.exit(main())
