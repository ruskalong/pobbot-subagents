#!/usr/bin/env python3
"""Deterministic, zero-dependency UI burst screenshot forensics CLI (--json).

Detects transient blank/white-screen flashes, vertical scroll shifts and
oscillation/direction reversals via 1D row-gradient cross-correlation, and
pixel-diff bounding boxes across ordered PNG burst sequences with zero LLM
vision tokens.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_VIOLATION = 2

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_PNG_BYTES = 50 * 1024 * 1024
MAX_PNG_PIXELS = 64 * 1000 * 1000
MAX_KEYFRAMES = 3
DEFAULT_ROI = (0.06, 0.16, 0.94, 0.78)
INK_DIFF_THRESHOLD = 24
PIXEL_DIFF_THRESHOLD = 16
SIPS_MIN_PIXELS = 250_000

_NATURAL_SPLIT_RE = re.compile(r"(\d+)")
_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\bsk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{12,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"(?i)\b(api[_-]?key|token|secret|password|passwd|auth)\s*([=:])\s*['\"]?[^\s'\",;]{6,}['\"]?"),
)


class ProbeError(ValueError):
    """Fail-closed validation or decoding error mapped to exit code 1."""


def redact_secrets(text: str) -> str:
    """Redact obvious secret/token patterns before printing any output."""
    out = text
    out = _SECRET_PATTERNS[0].sub("[REDACTED_PRIVATE_KEY]", out)
    out = _SECRET_PATTERNS[1].sub(r"\1 [REDACTED]", out)
    for pat in _SECRET_PATTERNS[2:8]:
        out = pat.sub("[REDACTED]", out)
    out = _SECRET_PATTERNS[8].sub(r"\1\2[REDACTED]", out)
    return out


def _natural_key(name: str) -> list[int | str]:
    parts = _NATURAL_SPLIT_RE.split(name.lower())
    return [int(p) if p.isdigit() else p for p in parts]


def _has_traversal(raw_path: str) -> bool:
    return ".." in Path(raw_path).parts


def _parse_roi(raw: str) -> tuple[float, float, float, float]:
    parts = [p.strip() for p in raw.split(",")]
    if len(parts) != 4:
        raise ProbeError(f"Invalid --roi '{raw}': expected 4 comma-separated floats x0,y0,x1,y1.")
    try:
        vals = tuple(float(p) for p in parts)
    except ValueError as exc:
        raise ProbeError(f"Invalid --roi '{raw}': non-numeric value.") from exc
    if any(not math.isfinite(v) for v in vals):
        raise ProbeError(f"Invalid --roi '{raw}': values must be finite.")
    x0, y0, x1, y1 = vals
    if not (0.0 <= x0 < x1 <= 1.0 and 0.0 <= y0 < y1 <= 1.0):
        raise ProbeError(f"Invalid --roi '{raw}': require 0 <= x0 < x1 <= 1 and 0 <= y0 < y1 <= 1.")
    return (x0, y0, x1, y1)


def _validate_args(args: argparse.Namespace) -> tuple[float, float, float, float]:
    if _has_traversal(args.frames_dir):
        raise ProbeError("Refusing path containing traversal segment '..'.")
    roi = _parse_roi(args.roi)
    if args.max_reversals < 0:
        raise ProbeError("--max-reversals must be >= 0.")
    if not (0.0 <= args.min_ink_ratio <= 1.0):
        raise ProbeError("--min-ink-ratio must be in [0.0, 1.0].")
    if not (0.0 < args.max_ink_drop <= 1.0):
        raise ProbeError("--max-ink-drop must be in (0.0, 1.0].")
    if args.min_shift_px < 0.0:
        raise ProbeError("--min-shift-px must be >= 0.")
    if args.max_shift_px <= 0:
        raise ProbeError("--max-shift-px must be > 0.")
    if not (0.0 <= args.min_corr <= 1.0):
        raise ProbeError("--min-corr must be in [0.0, 1.0].")
    if args.max_dim < 64:
        raise ProbeError("--max-dim must be >= 64.")
    return roi


def _list_png_frames(frames_dir_raw: str) -> tuple[Path, list[Path]]:
    target = Path(frames_dir_raw)
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise ProbeError(f"Frames directory unavailable: {frames_dir_raw} ({exc})") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ProbeError(f"Refusing symlink frames directory: {frames_dir_raw}")
    if not stat.S_ISDIR(st.st_mode):
        raise ProbeError(f"Path is not a directory: {frames_dir_raw}")

    entries: list[Path] = []
    try:
        names = sorted(os.listdir(target), key=_natural_key)
    except OSError as exc:
        raise ProbeError(f"Unable to list frames directory: {exc}") from exc

    for name in names:
        if not name.lower().endswith(".png"):
            continue
        p = target / name
        try:
            fst = os.lstat(p)
        except OSError as exc:
            raise ProbeError(f"Unable to stat frame '{name}': {exc}") from exc
        if stat.S_ISLNK(fst.st_mode):
            raise ProbeError(f"Refusing symlink frame inside burst directory: {name}")
        if not stat.S_ISREG(fst.st_mode):
            raise ProbeError(f"Refusing non-regular PNG entry: {name}")
        if fst.st_size == 0:
            raise ProbeError(f"Empty PNG file: {name}")
        if fst.st_size > MAX_PNG_BYTES:
            raise ProbeError(f"PNG file '{name}' exceeds size limit ({MAX_PNG_BYTES} bytes).")
        entries.append(p)

    if not entries:
        raise ProbeError(f"No .png frames found in directory: {frames_dir_raw}")
    return target.resolve(strict=True), entries


def _read_png_header(data: bytes, label: str) -> tuple[int, int, int, int, int]:
    if len(data) < 33 or not data.startswith(PNG_SIGNATURE):
        raise ProbeError(f"Invalid PNG signature: {label}")
    pos = 8
    ln, ctype = struct.unpack_from(">I4s", data, pos)
    if ctype != b"IHDR" or ln != 13 or pos + 12 + ln > len(data):
        raise ProbeError(f"Invalid or missing PNG IHDR chunk: {label}")
    chunk = data[pos + 8 : pos + 8 + ln]
    stored_crc = struct.unpack_from(">I", data, pos + 8 + ln)[0]
    calc_crc = zlib.crc32(ctype + chunk) & 0xFFFFFFFF
    if stored_crc != calc_crc:
        raise ProbeError(f"PNG IHDR CRC mismatch: {label}")
    width, height, bit_depth, color_type, comp, flt, interlace = struct.unpack(">IIBBBBB", chunk)
    if width == 0 or height == 0:
        raise ProbeError(f"Invalid zero PNG dimensions in {label}")
    if width * height > MAX_PNG_PIXELS:
        raise ProbeError(f"PNG dimensions {width}x{height} exceed pixel limit in {label}")
    if comp != 0 or flt != 0:
        raise ProbeError(f"Unsupported PNG compression/filter method in {label}")
    return width, height, bit_depth, color_type, interlace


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


def _unfilter_scanlines(raw: bytes, width: int, height: int, bpp: int) -> list[bytearray]:
    row_bytes = width * bpp
    expected = height * (1 + row_bytes)
    if len(raw) < expected:
        raise ProbeError("Truncated PNG scanline payload.")
    rows: list[bytearray] = []
    prev = bytearray(row_bytes)
    pos = 0
    for _ in range(height):
        ftype = raw[pos]
        pos += 1
        cur = bytearray(raw[pos : pos + row_bytes])
        pos += row_bytes
        if ftype == 0:
            pass
        elif ftype == 1:
            for i in range(bpp, row_bytes):
                cur[i] = (cur[i] + cur[i - bpp]) & 0xFF
        elif ftype == 2:
            for i in range(row_bytes):
                cur[i] = (cur[i] + prev[i]) & 0xFF
        elif ftype == 3:
            for i in range(row_bytes):
                left = cur[i - bpp] if i >= bpp else 0
                cur[i] = (cur[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(row_bytes):
                left = cur[i - bpp] if i >= bpp else 0
                up = prev[i]
                up_left = prev[i - bpp] if i >= bpp else 0
                cur[i] = (cur[i] + _paeth(left, up, up_left)) & 0xFF
        else:
            raise ProbeError(f"Unsupported PNG filter type {ftype}.")
        rows.append(cur)
        prev = cur
    return rows


def _decode_png_stdlib(data: bytes, label: str, max_dim: int) -> tuple[int, int, int, int, list[bytes]]:
    """Decode an 8-bit non-interlaced PNG to (native_w, native_h, w, h, luma_rows) using stdlib only."""
    width, height, bit_depth, color_type, interlace = _read_png_header(data, label)
    if bit_depth != 8 or interlace != 0:
        raise ProbeError(
            f"Stdlib decoder supports 8-bit non-interlaced PNGs only (got depth={bit_depth}, interlace={interlace}): {label}"
        )
    bpp_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    if color_type not in bpp_map:
        raise ProbeError(f"Unsupported PNG color type {color_type}: {label}")
    bpp = bpp_map[color_type]

    pos = 8
    idat_parts: list[bytes] = []
    palette: list[int] = []
    saw_iend = False
    while pos + 8 <= len(data):
        ln, ctype = struct.unpack_from(">I4s", data, pos)
        end = pos + 12 + ln
        if end > len(data):
            raise ProbeError(f"Truncated PNG chunk '{ctype.decode('latin1', 'replace')}': {label}")
        chunk = data[pos + 8 : pos + 8 + ln]
        stored_crc = struct.unpack_from(">I", data, pos + 8 + ln)[0]
        if (zlib.crc32(ctype + chunk) & 0xFFFFFFFF) != stored_crc:
            raise ProbeError(f"PNG CRC mismatch in chunk '{ctype.decode('latin1', 'replace')}': {label}")
        pos = end
        if ctype == b"IDAT":
            idat_parts.append(chunk)
        elif ctype == b"PLTE":
            if len(chunk) % 3 != 0:
                raise ProbeError(f"Invalid PNG PLTE length in {label}")
            palette = [(chunk[i] * 77 + chunk[i + 1] * 150 + chunk[i + 2] * 29) >> 8 for i in range(0, len(chunk), 3)]
        elif ctype == b"IEND":
            saw_iend = True
            break

    if not saw_iend or not idat_parts:
        raise ProbeError(f"Incomplete PNG stream (missing IDAT or IEND): {label}")
    if color_type == 3 and not palette:
        raise ProbeError(f"Indexed PNG missing PLTE chunk: {label}")

    expected_raw = height * (1 + width * bpp)
    try:
        dobj = zlib.decompressobj()
        raw = dobj.decompress(b"".join(idat_parts), expected_raw + 64)
        if len(raw) > expected_raw + 64 or dobj.unconsumed_tail:
            raise ProbeError(f"Decompressed PNG payload exceeds expected size: {label}")
    except zlib.error as exc:
        raise ProbeError(f"Failed to decompress PNG IDAT in {label}: {exc}") from exc

    rows = _unfilter_scanlines(raw, width, height, bpp)
    scale = max(1, int(math.ceil(max(width, height) / float(max_dim))))
    out_w = max(1, width // scale)
    out_h = max(1, height // scale)
    xs = [min(width - 1, x * scale) for x in range(out_w)]
    ys = [min(height - 1, y * scale) for y in range(out_h)]

    luma_rows: list[bytes] = []
    for y in ys:
        row = rows[y]
        out = bytearray(out_w)
        if color_type == 0:
            for xi, x in enumerate(xs):
                out[xi] = row[x]
        elif color_type == 4:
            for xi, x in enumerate(xs):
                out[xi] = row[x * 2]
        elif color_type == 3:
            plen = len(palette)
            for xi, x in enumerate(xs):
                idx = row[x]
                out[xi] = palette[idx] if idx < plen else 0
        else:
            step = 3 if color_type == 2 else 4
            for xi, x in enumerate(xs):
                off = x * step
                out[xi] = (row[off] * 77 + row[off + 1] * 150 + row[off + 2] * 29) >> 8
        luma_rows.append(bytes(out))

    return width, height, out_w, out_h, luma_rows


def _mask_shift(mask: int) -> int:
    if mask == 0:
        return 0
    return (mask & -mask).bit_length() - 1


def _parse_bmp_luma(raw: bytes, label: str) -> tuple[int, int, list[bytes]]:
    if len(raw) < 54 or raw[:2] != b"BM":
        raise ProbeError(f"Invalid BMP output while decoding {label}")
    offset = struct.unpack_from("<I", raw, 10)[0]
    w, h_signed, _planes, bpp, comp = struct.unpack_from("<iiHHI", raw, 18)
    h = abs(h_signed)
    if w <= 0 or h <= 0 or bpp not in (24, 32):
        raise ProbeError(f"Unsupported BMP geometry/depth ({w}x{h}, {bpp}bpp) for {label}")
    top_down = h_signed < 0
    row_stride = ((w * bpp + 31) // 32) * 4
    if offset + row_stride * h > len(raw):
        raise ProbeError(f"Truncated BMP pixel payload for {label}")

    r_shift, g_shift, b_shift = 16, 8, 0
    if bpp == 32 and comp == 3 and len(raw) >= 70:
        r_mask, g_mask, b_mask = struct.unpack_from("<III", raw, 54)
        if r_mask and g_mask and b_mask:
            r_shift = _mask_shift(r_mask)
            g_shift = _mask_shift(g_mask)
            b_shift = _mask_shift(b_mask)

    mv = memoryview(raw)[offset:]
    luma_rows: list[bytes] = []
    if bpp == 32:
        r_off, g_off, b_off = r_shift // 8, g_shift // 8, b_shift // 8
        for y in range(h):
            yy = y if top_down else (h - 1 - y)
            base = yy * row_stride
            row_bytes = mv[base : base + w * 4]
            r_ch = row_bytes[r_off::4]
            g_ch = row_bytes[g_off::4]
            b_ch = row_bytes[b_off::4]
            luma_rows.append(bytes((r * 77 + g * 150 + b * 29) >> 8 for r, g, b in zip(r_ch, g_ch, b_ch)))
    else:
        for y in range(h):
            yy = y if top_down else (h - 1 - y)
            base = yy * row_stride
            row_bytes = mv[base : base + w * 3]
            b_ch = row_bytes[0::3]
            g_ch = row_bytes[1::3]
            r_ch = row_bytes[2::3]
            luma_rows.append(bytes((r * 77 + g * 150 + b * 29) >> 8 for r, g, b in zip(r_ch, g_ch, b_ch)))
    return w, h, luma_rows


def _decode_batch_sips(
    unique_items: list[tuple[str, Path, bytes]],
    max_dim: int,
) -> dict[str, tuple[int, int, int, int, list[bytes]]]:
    sips_bin = shutil.which("sips")
    if not sips_bin:
        raise ProbeError("sips decoder requested but 'sips' is not available on this host.")

    headers: dict[str, tuple[int, int]] = {}
    for digest, path, data in unique_items:
        nw, nh, _bd, _ct, _il = _read_png_header(data, path.name)
        headers[digest] = (nw, nh)

    with tempfile.TemporaryDirectory(prefix="uiburst_") as tmpdir:
        def _convert(item: tuple[str, Path, bytes]) -> tuple[str, tuple[int, int, int, int, list[bytes]]]:
            digest, path, _data = item
            out_bmp = os.path.join(tmpdir, f"{digest}.bmp")
            proc = subprocess.run(
                [sips_bin, "-s", "format", "bmp", "-Z", str(max_dim), str(path), "--out", out_bmp],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if proc.returncode != 0 or not os.path.isfile(out_bmp):
                raise ProbeError(f"sips decode failed for {path.name}: {proc.stderr.strip() or proc.stdout.strip()}")
            bmp_raw = Path(out_bmp).read_bytes()
            dw, dh, luma_rows = _parse_bmp_luma(bmp_raw, path.name)
            nw, nh = headers[digest]
            return digest, (nw, nh, dw, dh, luma_rows)

        workers = min(8, max(1, len(unique_items)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return dict(pool.map(_convert, unique_items))


def _decode_batch_pil(
    unique_items: list[tuple[str, Path, bytes]],
    max_dim: int,
) -> dict[str, tuple[int, int, int, int, list[bytes]]]:
    try:
        from PIL import Image  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ProbeError("PIL decoder requested but Pillow is not installed.") from exc

    import io

    out: dict[str, tuple[int, int, int, int, list[bytes]]] = {}
    for digest, path, data in unique_items:
        nw, nh, _bd, _ct, _il = _read_png_header(data, path.name)
        with Image.open(io.BytesIO(data)) as img:
            gray = img.convert("L")
            if max(nw, nh) > max_dim:
                gray.thumbnail((max_dim, max_dim))
            dw, dh = gray.size
            raw = gray.tobytes()
        out[digest] = (nw, nh, dw, dh, [raw[y * dw : (y + 1) * dw] for y in range(dh)])
    return out


def _choose_decoder(
    requested: str,
    unique_items: list[tuple[str, Path, bytes]],
) -> str:
    if requested != "auto":
        return requested
    try:
        import PIL  # noqa: F401
        return "pil"
    except ImportError:
        pass
    first_data = unique_items[0][2]
    first_name = unique_items[0][1].name
    nw, nh, bd, _ct, il = _read_png_header(first_data, first_name)
    if shutil.which("sips") and (nw * nh >= SIPS_MIN_PIXELS or bd != 8 or il != 0):
        return "sips"
    return "stdlib"


def _compute_frame_features(
    luma_rows: list[bytes],
    width: int,
    height: int,
    roi_norm: tuple[float, float, float, float],
) -> dict[str, Any]:
    rx0 = max(0, min(width - 1, int(round(width * roi_norm[0]))))
    ry0 = max(0, min(height - 1, int(round(height * roi_norm[1]))))
    rx1 = max(rx0 + 1, min(width, int(round(width * roi_norm[2]))))
    ry1 = max(ry0 + 1, min(height, int(round(height * roi_norm[3]))))

    roi_rows = [luma_rows[y][rx0:rx1] for y in range(ry0, ry1)]
    roi_w = rx1 - rx0
    roi_h = ry1 - ry0

    # Dominant background via 16-level histogram sampled across ROI
    hist = [0] * 16
    sample_step_y = 2 if roi_h > 120 else 1
    sample_step_x = 2 if roi_w > 120 else 1
    total_samples = 0
    sum_v = 0
    sum_sq = 0
    sampled_vals: list[int] = []
    for y in range(0, roi_h, sample_step_y):
        row = roi_rows[y]
        for x in range(0, roi_w, sample_step_x):
            v = row[x]
            hist[v >> 4] += 1
            sum_v += v
            sum_sq += v * v
            total_samples += 1
            sampled_vals.append(v)

    dom_bucket = max(range(16), key=hist.__getitem__)
    dom_luma = dom_bucket * 16 + 8
    ink_count = sum(1 for v in sampled_vals if abs(v - dom_luma) >= INK_DIFF_THRESHOLD)
    ink_ratio = (ink_count / total_samples) if total_samples else 0.0
    mean_v = (sum_v / total_samples) if total_samples else 0.0
    variance = max(0.0, (sum_sq / total_samples) - (mean_v * mean_v)) if total_samples else 0.0

    # 1D horizontal row projection of vertical gradients inside ROI
    proj: list[float] = [0.0]
    inv_w = 1.0 / roi_w
    for y in range(1, roi_h):
        prev_r = roi_rows[y - 1]
        cur_r = roi_rows[y]
        diff_sum = 0
        for a, b in zip(prev_r, cur_r):
            diff_sum += abs(b - a)
        proj.append(diff_sum * inv_w)

    proj_mean = sum(proj) / len(proj) if proj else 0.0
    proj_var = sum((v - proj_mean) ** 2 for v in proj) / len(proj) if proj else 0.0

    return {
        "ink_ratio": ink_ratio,
        "luma_variance": variance,
        "dominant_bg_luma": dom_luma,
        "proj": proj,
        "proj_var": proj_var,
        "roi_ds": (rx0, ry0, rx1, ry1),
    }


def _pearson_overlap(p0: list[float], p1: list[float], shift: int) -> float:
    n = len(p0)
    if shift >= 0:
        a = p0[: n - shift]
        b = p1[shift:]
    else:
        a = p0[-shift:]
        b = p1[: n + shift]
    m = len(a)
    if m < 8:
        return 0.0
    ma = sum(a) / m
    mb = sum(b) / m
    num = 0.0
    da = 0.0
    db = 0.0
    for x, y in zip(a, b):
        vx = x - ma
        vy = y - mb
        num += vx * vy
        da += vx * vx
        db += vy * vy
    if da < 1e-6 or db < 1e-6:
        return 0.0
    return num / math.sqrt(da * db)


def _estimate_vertical_shift(
    f_prev: dict[str, Any],
    f_curr: dict[str, Any],
    max_shift_ds: int,
    scale_y: float,
    min_corr: float,
) -> tuple[float, float, bool, bool]:
    if f_prev["proj_var"] < 1e-3 or f_curr["proj_var"] < 1e-3:
        return 0.0, 0.0, True, True

    p0 = f_prev["proj"]
    p1 = f_curr["proj"]
    max_overlap_shift = max(1, int(len(p0) * 0.65))
    limit = min(max_shift_ds, max_overlap_shift)
    best_d = 0
    best_c = _pearson_overlap(p0, p1, 0)
    # Search in ascending |d| order so ties naturally favor the smallest plausible shift.
    for mag in range(1, limit + 1):
        for d in (-mag, mag):
            c = _pearson_overlap(p0, p1, d)
            if c > best_c + 1e-4:
                best_c = c
                best_d = d

    low_corr = best_c < min_corr
    if low_corr:
        return 0.0, round(best_c, 4), False, True
    return round(best_d * scale_y, 2), round(best_c, 4), False, False


def _compute_diff_bbox(
    rows_a: list[bytes],
    rows_b: list[bytes],
    width: int,
    height: int,
    scale_x: float,
    scale_y: float,
    native_w: int,
    native_h: int,
) -> tuple[float, list[int] | None]:
    min_x = width
    min_y = height
    max_x = -1
    max_y = -1
    diff_pixels = 0

    for y in range(height):
        ra = rows_a[y]
        rb = rows_b[y]
        if ra == rb:
            continue
        row_hit = False
        for x in range(width):
            if abs(ra[x] - rb[x]) > PIXEL_DIFF_THRESHOLD:
                diff_pixels += 1
                row_hit = True
                if x < min_x:
                    min_x = x
                if x > max_x:
                    max_x = x
        if row_hit:
            if y < min_y:
                min_y = y
            if y > max_y:
                max_y = y

    total = width * height
    if max_x < 0 or max_y < 0 or total == 0:
        return 0.0, None

    bbox = [
        max(0, int(math.floor(min_x * scale_x))),
        max(0, int(math.floor(min_y * scale_y))),
        min(native_w, int(math.ceil((max_x + 1) * scale_x))),
        min(native_h, int(math.ceil((max_y + 1) * scale_y))),
    ]
    return round(diff_pixels / total, 5), bbox


def _median(values: list[float]) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    mid = len(s) // 2
    if len(s) % 2 == 1:
        return s[mid]
    return 0.5 * (s[mid - 1] + s[mid])


def analyze_burst(
    frames_dir_raw: str,
    *,
    roi: tuple[float, float, float, float] = DEFAULT_ROI,
    max_reversals: int = 0,
    min_ink_ratio: float = 0.004,
    max_ink_drop: float = 0.80,
    min_shift_px: float = 2.0,
    max_shift_px: int = 160,
    min_corr: float = 0.25,
    max_dim: int = 640,
    decoder: str = "auto",
) -> dict[str, Any]:
    t0 = time.perf_counter()
    resolved_dir, frame_paths = _list_png_frames(frames_dir_raw)

    unique_map: dict[str, tuple[Path, bytes]] = {}
    frame_hashes: list[str] = []
    for path in frame_paths:
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise ProbeError(f"Failed reading frame '{path.name}': {exc}") from exc
        digest = hashlib.blake2b(raw, digest_size=16).hexdigest()
        frame_hashes.append(digest)
        if digest not in unique_map:
            unique_map[digest] = (path, raw)

    unique_items = [(d, p, b) for d, (p, b) in unique_map.items()]
    decoder_used = _choose_decoder(decoder, unique_items)

    if decoder_used == "sips":
        decoded = _decode_batch_sips(unique_items, max_dim)
    elif decoder_used == "pil":
        decoded = _decode_batch_pil(unique_items, max_dim)
    elif decoder_used == "stdlib":
        decoded = {d: _decode_png_stdlib(b, p.name, max_dim) for d, p, b in unique_items}
    else:
        raise ProbeError(f"Unsupported decoder: {decoder_used}")

    ref_nw, ref_nh, ref_dw, ref_dh, _ = next(iter(decoded.values()))
    for d, (nw, nh, dw, dh, _rows) in decoded.items():
        if nw != ref_nw or nh != ref_nh:
            fname = unique_map[d][0].name
            raise ProbeError(
                f"Mismatched frame dimensions for '{fname}': expected {ref_nw}x{ref_nh}, got {nw}x{nh}."
            )
        if dw != ref_dw or dh != ref_dh:
            raise ProbeError(f"Inconsistent downsampled size for '{unique_map[d][0].name}'.")

    scale_x = ref_nw / float(ref_dw)
    scale_y = ref_nh / float(ref_dh)

    features_by_hash = {
        d: _compute_frame_features(rows, ref_dw, ref_dh, roi)
        for d, (_nw, _nh, _dw, _dh, rows) in decoded.items()
    }

    ink_series = [features_by_hash[h]["ink_ratio"] for h in frame_hashes]
    non_blank_inks = [v for v in ink_series if v >= min_ink_ratio]
    baseline_ink = _median(non_blank_inks) if non_blank_inks else 0.0

    blank_flash_frames: list[dict[str, Any]] = []
    for idx, (path, h) in enumerate(zip(frame_paths, frame_hashes)):
        feat = features_by_hash[h]
        ink = feat["ink_ratio"]
        below_min = ink < min_ink_ratio
        drop_ratio = ((baseline_ink - ink) / baseline_ink) if baseline_ink > 0.0 else 0.0
        ink_dropped = baseline_ink > 0.0 and drop_ratio >= max_ink_drop
        if below_min or ink_dropped:
            if below_min and ink_dropped:
                reason = "both"
            elif below_min:
                reason = "below_min_ink"
            else:
                reason = "ink_drop"
            bg = int(feat["dominant_bg_luma"])
            blank_flash_frames.append(
                {
                    "index": idx,
                    "frame": path.name,
                    "path": str(path),
                    "ink_ratio": round(ink, 5),
                    "drop_ratio": round(max(0.0, drop_ratio), 5),
                    "luma_variance": round(feat["luma_variance"], 3),
                    "dominant_bg_rgb": [bg, bg, bg],
                    "reason": reason,
                }
            )

    dy_series_px: list[float] = []
    transitions: list[dict[str, Any]] = []
    reversal_transitions: list[dict[str, Any]] = []
    changed_pairs = 0
    last_sign = 0
    last_sig_dy = 0.0
    last_sig_idx = -1

    for idx in range(1, len(frame_paths)):
        h_prev = frame_hashes[idx - 1]
        h_curr = frame_hashes[idx]
        p_prev = frame_paths[idx - 1]
        p_curr = frame_paths[idx]

        if h_prev == h_curr:
            dy_series_px.append(0.0)
            transitions.append(
                {
                    "from_index": idx - 1,
                    "to_index": idx,
                    "from_frame": p_prev.name,
                    "to_frame": p_curr.name,
                    "dy_px": 0.0,
                    "correlation": 1.0,
                    "low_correlation": False,
                    "low_signal": False,
                    "identical": True,
                    "diff_ratio": 0.0,
                    "diff_bbox": None,
                }
            )
            continue

        dy_px, corr, low_signal, low_corr = _estimate_vertical_shift(
            features_by_hash[h_prev],
            features_by_hash[h_curr],
            max_shift_px,
            scale_y,
            min_corr,
        )
        rows_prev = decoded[h_prev][4]
        rows_curr = decoded[h_curr][4]
        diff_ratio, diff_bbox = _compute_diff_bbox(
            rows_prev, rows_curr, ref_dw, ref_dh, scale_x, scale_y, ref_nw, ref_nh
        )
        if diff_ratio > 0.0:
            changed_pairs += 1

        dy_series_px.append(dy_px)
        transitions.append(
            {
                "from_index": idx - 1,
                "to_index": idx,
                "from_frame": p_prev.name,
                "to_frame": p_curr.name,
                "dy_px": dy_px,
                "correlation": corr,
                "low_correlation": low_corr,
                "low_signal": low_signal,
                "identical": False,
                "diff_ratio": diff_ratio,
                "diff_bbox": diff_bbox,
            }
        )

        if not low_signal and not low_corr and abs(dy_px) >= min_shift_px:
            sign = 1 if dy_px > 0 else -1
            if last_sign != 0 and sign != last_sign:
                reversal_transitions.append(
                    {
                        "pair_idx": idx - 1,
                        "from_index": idx - 1,
                        "to_index": idx,
                        "from_frame": p_prev.name,
                        "to_frame": p_curr.name,
                        "from_path": str(p_prev),
                        "to_path": str(p_curr),
                        "prev_pair_idx": last_sig_idx,
                        "prev_dy_px": last_sig_dy,
                        "curr_dy_px": dy_px,
                        "swing_px": round(abs(dy_px - last_sig_dy), 2),
                    }
                )
            last_sign = sign
            last_sig_dy = dy_px
            last_sig_idx = idx - 1

    cum_y = [0.0]
    for dy in dy_series_px:
        cum_y.append(cum_y[-1] + dy)
    net_dy_px = round(cum_y[-1], 2)
    peak_to_peak_y_px = round(max(cum_y) - min(cum_y), 2)
    max_abs_dy_px = round(max((abs(v) for v in dy_series_px), default=0.0), 2)
    direction_reversals = len(reversal_transitions)

    violations: list[dict[str, Any]] = []
    if blank_flash_frames:
        violations.append(
            {
                "code": "blank_flash_detected",
                "count": len(blank_flash_frames),
                "message": f"Detected {len(blank_flash_frames)} blank/white-screen flash frame(s) in ROI.",
            }
        )
    if direction_reversals > max_reversals:
        violations.append(
            {
                "code": "scroll_oscillation_detected",
                "count": direction_reversals,
                "message": (
                    f"Detected {direction_reversals} vertical direction reversal(s) "
                    f"(allowed <= {max_reversals})."
                ),
            }
        )

    verdict = "fail" if violations else "pass"
    anomaly_keyframes: list[str] = []
    if verdict == "fail":
        if blank_flash_frames:
            worst_flash = min(blank_flash_frames, key=lambda item: (item["ink_ratio"], -item["drop_ratio"]))
            anomaly_keyframes.append(worst_flash["path"])
        if reversal_transitions:
            peak_rev = max(reversal_transitions, key=lambda item: item["swing_px"])
            for cand in (peak_rev["from_path"], peak_rev["to_path"]):
                if cand not in anomaly_keyframes and len(anomaly_keyframes) < MAX_KEYFRAMES:
                    anomaly_keyframes.append(cand)
        anomaly_keyframes = anomaly_keyframes[:MAX_KEYFRAMES]

    rx0, ry0, rx1, ry1 = features_by_hash[frame_hashes[0]]["roi_ds"]
    roi_px = [
        int(round(rx0 * scale_x)),
        int(round(ry0 * scale_y)),
        min(ref_nw, int(round(rx1 * scale_x))),
        min(ref_nh, int(round(ry1 * scale_y))),
    ]
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    # Strip internal path keys from reversal_transitions for compact JSON
    public_reversals = [
        {k: v for k, v in rev.items() if k not in ("from_path", "to_path")}
        for rev in reversal_transitions
    ]

    return {
        "status": verdict,
        "verdict": verdict,
        "command": "analyze",
        "frames_dir": redact_secrets(str(resolved_dir)),
        "decoder_used": decoder_used,
        "frame_count": len(frame_paths),
        "unique_frame_count": len(unique_items),
        "native_size": [ref_nw, ref_nh],
        "working_size": [ref_dw, ref_dh],
        "roi_norm": list(roi),
        "roi_px": roi_px,
        "metrics": {
            "baseline_ink_ratio": round(baseline_ink, 5),
            "min_ink_ratio": round(min(ink_series), 5),
            "max_ink_ratio": round(max(ink_series), 5),
            "dy_series_px": dy_series_px,
            "max_abs_dy_px": max_abs_dy_px,
            "net_dy_px": net_dy_px,
            "peak_to_peak_y_px": peak_to_peak_y_px,
            "direction_reversals": direction_reversals,
            "reversal_transitions": public_reversals,
            "changed_pairs": changed_pairs,
        },
        "blank_flash_frames": blank_flash_frames,
        "transitions": transitions,
        "anomaly_keyframes": anomaly_keyframes,
        "violations": violations,
        "elapsed_ms": elapsed_ms,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ui_burst_probe.py",
        description=(
            "Fast deterministic PNG burst forensics CLI (--json) for transient blank flashes, "
            "vertical scroll oscillation/reversals, and pixel-diff bounding boxes."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output on stdout.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    an = sub.add_parser(
        "analyze",
        help="Analyze an ordered directory of PNG burst frames and emit structured --json telemetry.",
    )
    an.add_argument("--frames-dir", required=True, help="Directory containing ordered .png burst frames.")
    an.add_argument(
        "--roi",
        default=",".join(str(v) for v in DEFAULT_ROI),
        help="Normalized ROI x0,y0,x1,y1 (default: 0.06,0.16,0.94,0.78).",
    )
    an.add_argument("--max-reversals", type=int, default=0, help="Max allowed vertical direction reversals (default: 0).")
    an.add_argument("--min-ink-ratio", type=float, default=0.004, help="Absolute minimum foreground ink ratio in ROI (default: 0.004).")
    an.add_argument("--max-ink-drop", type=float, default=0.80, help="Max allowed fractional ink drop vs median non-blank frame (default: 0.80).")
    an.add_argument("--min-shift-px", type=float, default=2.0, help="Ignore vertical shifts smaller than this px threshold for reversals (default: 2.0).")
    an.add_argument("--max-shift-px", type=int, default=160, help="Max working-resolution vertical shift search radius in px (default: 160).")
    an.add_argument("--min-corr", type=float, default=0.25, help="Minimum row-gradient Pearson correlation to count a shift (default: 0.25).")
    an.add_argument("--max-dim", type=int, default=640, help="Max working dimension for downsampled analysis (default: 640).")
    an.add_argument(
        "--decoder",
        choices=("auto", "stdlib", "sips", "pil"),
        default="auto",
        help="Image decode backend (default: auto).",
    )
    an.add_argument(
        "--fail-on-violation",
        action="store_true",
        help="Exit with code 2 when blank flashes or excessive reversals are detected.",
    )
    an.add_argument("--json", action="store_true", help="Emit structured JSON output on stdout.")
    return parser


def _emit(payload: dict[str, Any], as_json: bool) -> None:
    if as_json:
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        if payload.get("verdict") == "error":
            sys.stderr.write(f"error: {payload.get('error', 'unknown error')}\n")
        else:
            m = payload["metrics"]
            sys.stdout.write(
                f"verdict={payload['verdict']} frames={payload['frame_count']} "
                f"reversals={m['direction_reversals']} flashes={len(payload['blank_flash_frames'])} "
                f"net_dy_px={m['net_dy_px']} p2p_y_px={m['peak_to_peak_y_px']} "
                f"keyframes={len(payload['anomaly_keyframes'])} elapsed_ms={payload['elapsed_ms']}\n"
            )


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_ERROR

    as_json = bool(getattr(args, "json", False))
    try:
        roi = _validate_args(args)
        result = analyze_burst(
            args.frames_dir,
            roi=roi,
            max_reversals=args.max_reversals,
            min_ink_ratio=args.min_ink_ratio,
            max_ink_drop=args.max_ink_drop,
            min_shift_px=args.min_shift_px,
            max_shift_px=args.max_shift_px,
            min_corr=args.min_corr,
            max_dim=args.max_dim,
            decoder=args.decoder,
        )
    except ProbeError as exc:
        err_payload = {
            "status": "error",
            "verdict": "error",
            "command": getattr(args, "command", "analyze"),
            "error": redact_secrets(str(exc)),
        }
        _emit(err_payload, as_json=True)
        return EXIT_ERROR
    except Exception as exc:  # pragma: no cover - defensive fail-closed boundary
        err_payload = {
            "status": "error",
            "verdict": "error",
            "command": getattr(args, "command", "analyze"),
            "error": redact_secrets(f"Unexpected error: {exc}"),
        }
        _emit(err_payload, as_json=True)
        return EXIT_ERROR

    _emit(result, as_json=as_json)
    if result["verdict"] == "fail" and args.fail_on_violation:
        return EXIT_VIOLATION
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
