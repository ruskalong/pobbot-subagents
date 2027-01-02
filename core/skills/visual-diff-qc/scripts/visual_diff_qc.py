#!/usr/bin/env python3
"""Unified deterministic --json visual QC CLI (stdlib only; reuses scripts/run.py)."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
import re
import stat
import struct
import sys
import zlib
from collections import Counter, deque
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_RUN_PY = Path(__file__).resolve().parent / "run.py"


def _load_core() -> Any:
    spec = importlib.util.spec_from_file_location("_visual_diff_qc_core", _RUN_PY)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load core module: {_RUN_PY}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


core = _load_core()

EXIT_OK: int = core.EXIT_OK
EXIT_ERROR: int = core.EXIT_ERROR
EXIT_VIOLATION: int = core.EXIT_VIOLATION
QcError = core.QcError

_HEX_COLOR_RE = re.compile(r"^#?([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")


# ---------------------------------------------------------------------------
# Shared Helpers
# ---------------------------------------------------------------------------

def _parse_safe_margin(raw: str) -> tuple[float, float, float, float, bool]:
    """Parse 'top,right,bottom,left' safe margins.

    Returns (top, right, bottom, left, is_normalized).
    Normalized mode activates when any component contains '.' and all are in [0.0, 1.0).
    """
    parts = [p.strip() for p in raw.split(",")]
    if len(parts) != 4:
        raise QcError("E_INVALID_ARGS", f"--safe-margin must be 'top,right,bottom,left': {raw!r}")
    try:
        vals = [float(p) for p in parts]
    except ValueError as exc:
        raise QcError("E_INVALID_ARGS", f"Non-numeric --safe-margin value: {raw!r}") from exc
    if any(not math.isfinite(v) or v < 0.0 for v in vals):
        raise QcError("E_INVALID_ARGS", f"--safe-margin values must be finite and >= 0: {raw!r}")
    is_norm = any("." in p for p in parts) and all(0.0 <= v < 1.0 for v in vals)
    return vals[0], vals[1], vals[2], vals[3], is_norm


def _resolve_safe_margin_px(
    margin: tuple[float, float, float, float, bool],
    width: float,
    height: float,
) -> tuple[float, float, float, float]:
    top, right, bottom, left, is_norm = margin
    if is_norm:
        top *= height
        bottom *= height
        left *= width
        right *= width
    if left + right >= width or top + bottom >= height:
        raise QcError(
            "E_INVALID_ARGS",
            f"--safe-margin ({top},{right},{bottom},{left}) leaves no interior area in {width}x{height}.",
        )
    return top, right, bottom, left


def _clamp_crop(
    x: float,
    y: float,
    w: float,
    h: float,
    reason: str,
    *,
    bound_w: float | None = None,
    bound_h: float | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert floating rect to non-negative integer crop box clamped to optional viewport bounds."""
    ix = int(math.floor(x))
    iy = int(math.floor(y))
    iw = int(math.ceil(x + w)) - ix
    ih = int(math.ceil(y + h)) - iy

    if bound_w is not None and bound_h is not None:
        bw = max(1, int(math.ceil(bound_w)))
        bh = max(1, int(math.ceil(bound_h)))
        x0 = max(0, min(bw - 1, ix))
        y0 = max(0, min(bh - 1, iy))
        x1 = max(x0 + 1, min(bw, ix + max(1, iw)))
        y1 = max(y0 + 1, min(bh, iy + max(1, ih)))
        ix, iy, iw, ih = x0, y0, x1 - x0, y1 - y0
    else:
        ix = max(0, ix)
        iy = max(0, iy)
        iw = max(1, iw)
        ih = max(1, ih)

    crop: dict[str, Any] = {"x": ix, "y": iy, "w": iw, "h": ih, "reason": reason}
    if extra:
        crop.update(extra)
    return crop


def _redact_payload(obj: Any) -> Any:
    """Recursively redact strings in emitted JSON payloads."""
    if isinstance(obj, str):
        return core.redact_text(obj)
    if isinstance(obj, list):
        return [_redact_payload(v) for v in obj]
    if isinstance(obj, dict):
        return {k: _redact_payload(v) for k, v in obj.items()}
    return obj


def _parse_float_rect(raw: str, flag_name: str) -> tuple[float, float, float, float]:
    """Parse 'x,y,w,h' rect requiring finite coordinates and w > 0, h > 0."""
    parts = [p.strip() for p in raw.split(",")]
    if len(parts) != 4:
        raise QcError("E_INVALID_ARGS", f"{flag_name} must be 'x,y,w,h': {raw!r}")
    try:
        vals = [float(p) for p in parts]
    except ValueError as exc:
        raise QcError("E_INVALID_ARGS", f"Non-numeric {flag_name} coordinate: {raw!r}") from exc
    if any(not math.isfinite(v) for v in vals):
        raise QcError("E_INVALID_ARGS", f"{flag_name} coordinates must be finite: {raw!r}")
    if vals[2] <= 0.0 or vals[3] <= 0.0:
        raise QcError("E_INVALID_ARGS", f"{flag_name} width and height must be > 0: {raw!r}")
    return vals[0], vals[1], vals[2], vals[3]


def _is_grid_aligned(value: float, step: int, tol: float = 1e-4) -> bool:
    rem = abs(value) % step
    return rem <= tol or (step - rem) <= tol


def _validate_grid_step(grid_step: int | None) -> int | None:
    if grid_step is None:
        return None
    if grid_step < 1:
        raise QcError("E_INVALID_ARGS", f"--grid-step must be an integer >= 1: {grid_step}")
    return int(grid_step)


def _rect_intersection(
    a: tuple[float, float, float, float],
    b: tuple[float, float, float, float],
) -> tuple[float, float, float, float] | None:
    ax, ay, aw, ah = a
    bx, by, bw, bh = b
    x0 = max(ax, bx)
    y0 = max(ay, by)
    x1 = min(ax + aw, bx + bw)
    y1 = min(ay + ah, by + bh)
    if x1 <= x0 or y1 <= y0:
        return None
    return x0, y0, x1 - x0, y1 - y0


def _read_file_safe_bytes(path: Path, max_bytes: int) -> bytes:
    """Fail-closed regular-file byte reader rejecting symlinks, FIFOs, and oversized files."""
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
        return b"".join(chunks)
    except OSError as exc:
        raise QcError("E_IO", f"Unable to read image {path.name}: {exc}") from exc
    finally:
        os.close(fd)


def _compute_interior_alpha_holes(
    alpha: bytes | bytearray,
    width: int,
    bbox: tuple[int, int, int, int],
) -> tuple[int, list[int] | None, bool]:
    """Count alpha==0 pixels strictly enclosed inside alpha_bbox via exterior flood-fill."""
    bx, by, bw, bh = bbox
    if bw <= 2 or bh <= 2:
        return 0, None, True
    if bw * bh > 524288:
        return 0, None, False

    visited = bytearray(bw * bh)
    queue: deque[tuple[int, int]] = deque()

    def _enqueue(lx: int, ly: int) -> None:
        pos = ly * bw + lx
        if visited[pos]:
            return
        if alpha[(by + ly) * width + (bx + lx)] == 0:
            visited[pos] = 1
            queue.append((lx, ly))

    for lx in range(bw):
        _enqueue(lx, 0)
        _enqueue(lx, bh - 1)
    for ly in range(1, bh - 1):
        _enqueue(0, ly)
        _enqueue(bw - 1, ly)

    while queue:
        cx, cy = queue.popleft()
        if cx > 0:
            _enqueue(cx - 1, cy)
        if cx + 1 < bw:
            _enqueue(cx + 1, cy)
        if cy > 0:
            _enqueue(cx, cy - 1)
        if cy + 1 < bh:
            _enqueue(cx, cy + 1)

    holes = 0
    hx0, hy0 = bx + bw, by + bh
    hx1, hy1 = -1, -1
    for ly in range(1, bh - 1):
        row_v = ly * bw
        row_a = (by + ly) * width + bx
        for lx in range(1, bw - 1):
            if not visited[row_v + lx] and alpha[row_a + lx] == 0:
                holes += 1
                gx = bx + lx
                gy = by + ly
                if gx < hx0:
                    hx0 = gx
                if gy < hy0:
                    hy0 = gy
                if gx > hx1:
                    hx1 = gx
                if gy > hy1:
                    hy1 = gy
    hole_bbox = [hx0, hy0, hx1 - hx0 + 1, hy1 - hy0 + 1] if holes > 0 else None
    return holes, hole_bbox, True


def _analyze_alpha_channel(path: Path) -> tuple[dict[str, Any], dict[str, list[int] | None]]:
    """Pure-stdlib PNG alpha channel analyzer (RGBA, Gray+Alpha, PLTE+tRNS, RGB/Gray tRNS)."""
    data = _read_file_safe_bytes(path, core.MAX_IMAGE_FILE_BYTES)
    empty_aux: dict[str, list[int] | None] = {"transparent_bbox": None, "hole_bbox": None, "border_bbox": None}
    if not data.startswith(core.PNG_SIGNATURE):
        return (
            {
                "has_alpha": False,
                "alpha_source": "none",
                "total_pixels": 0,
                "transparent_pixels": 0,
                "fully_transparent_pixels": 0,
                "semi_transparent_pixels": 0,
                "transparent_ratio": 0.0,
                "opaque_ratio": 1.0,
                "alpha_min": 255,
                "alpha_max": 255,
                "alpha_bbox": None,
                "transparent_border_pixels": 0,
                "edge_bleed_ratio": 0.0,
                "interior_alpha_holes": 0,
                "alpha_holes_exact": True,
            },
            empty_aux,
        )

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
        pos += chunk_len + 4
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
    if width > core.MAX_IMAGE_DIM or height > core.MAX_IMAGE_DIM:
        raise QcError("E_IMAGE_DECODE", f"Image dimensions exceed {core.MAX_IMAGE_DIM}px limit.")
    if interlace != 0:
        raise QcError("E_IMAGE_DECODE", "Interlaced PNGs are not supported.")
    if bit_depth not in (8, 16) or color_type not in (0, 2, 3, 4, 6):
        raise QcError("E_IMAGE_DECODE", f"Unsupported PNG format: color_type={color_type}, bit_depth={bit_depth}.")
    if not idat_parts:
        raise QcError("E_IMAGE_DECODE", "PNG contains no IDAT pixel data.")

    total_px = width * height
    if color_type == 6:
        alpha_source = "rgba"
        has_alpha = True
    elif color_type == 4:
        alpha_source = "gray_alpha"
        has_alpha = True
    elif color_type == 3 and trns is not None:
        alpha_source = "plte_trns"
        has_alpha = True
    elif color_type in (0, 2) and trns is not None:
        alpha_source = "color_key_trns"
        has_alpha = True
    else:
        return (
            {
                "has_alpha": False,
                "alpha_source": "none",
                "total_pixels": total_px,
                "transparent_pixels": 0,
                "fully_transparent_pixels": 0,
                "semi_transparent_pixels": 0,
                "transparent_ratio": 0.0,
                "opaque_ratio": 1.0,
                "alpha_min": 255,
                "alpha_max": 255,
                "alpha_bbox": [0, 0, width, height],
                "transparent_border_pixels": 0,
                "edge_bleed_ratio": 0.0,
                "interior_alpha_holes": 0,
                "alpha_holes_exact": True,
            },
            empty_aux,
        )

    channels_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    ch = channels_map[color_type]
    sample_bytes = bit_depth // 8
    bpp = ch * sample_bytes
    stride = width * bpp
    expected_decompressed = height * (stride + 1)
    if expected_decompressed > core.MAX_RAW_IMAGE_BYTES:
        raise QcError("E_IMAGE_DECODE", "Decompressed PNG exceeds safety memory cap.")

    try:
        decomp = zlib.decompressobj()
        raw = decomp.decompress(b"".join(idat_parts), core.MAX_RAW_IMAGE_BYTES + 1)
        if len(raw) > core.MAX_RAW_IMAGE_BYTES:
            raise QcError("E_IMAGE_DECODE", "Decompressed PNG exceeds safety memory cap.")
    except zlib.error as exc:
        raise QcError("E_IMAGE_DECODE", f"Failed to decompress PNG IDAT stream: {exc}") from exc

    pixels = core._unfilter_scanlines(raw, height, stride, bpp)
    alpha = bytearray(total_px)

    if color_type == 6 and bit_depth == 8:
        for i in range(total_px):
            alpha[i] = pixels[i * 4 + 3]
    elif color_type == 6 and bit_depth == 16:
        for i in range(total_px):
            alpha[i] = pixels[i * 8 + 6]
    elif color_type == 4 and bit_depth == 8:
        for i in range(total_px):
            alpha[i] = pixels[i * 2 + 1]
    elif color_type == 4 and bit_depth == 16:
        for i in range(total_px):
            alpha[i] = pixels[i * 4 + 2]
    elif color_type == 3:
        assert palette is not None and trns is not None
        trns_len = len(trns)
        for i in range(total_px):
            idx = pixels[i]
            alpha[i] = trns[idx] if idx < trns_len else 255
    elif color_type == 0:
        assert trns is not None
        if len(trns) < 2:
            raise QcError("E_IMAGE_DECODE", "Invalid grayscale tRNS chunk length.")
        key_val = struct.unpack(">H", trns[:2])[0]
        if bit_depth == 8:
            key8 = key_val & 0xFF
            for i in range(total_px):
                alpha[i] = 0 if pixels[i] == key8 else 255
        else:
            for i in range(total_px):
                val = (pixels[i * 2] << 8) | pixels[i * 2 + 1]
                alpha[i] = 0 if val == key_val else 255
    else:  # color_type == 2 with tRNS
        assert trns is not None
        if len(trns) < 6:
            raise QcError("E_IMAGE_DECODE", "Invalid RGB tRNS chunk length.")
        kr, kg, kb = struct.unpack(">HHH", trns[:6])
        if bit_depth == 8:
            kr8, kg8, kb8 = kr & 0xFF, kg & 0xFF, kb & 0xFF
            for i in range(total_px):
                off = i * 3
                alpha[i] = 0 if (pixels[off] == kr8 and pixels[off + 1] == kg8 and pixels[off + 2] == kb8) else 255
        else:
            for i in range(total_px):
                off = i * 6
                vr = (pixels[off] << 8) | pixels[off + 1]
                vg = (pixels[off + 2] << 8) | pixels[off + 3]
                vb = (pixels[off + 4] << 8) | pixels[off + 5]
                alpha[i] = 0 if (vr == kr and vg == kg and vb == kb) else 255

    transparent = 0
    fully_transparent = 0
    semi_transparent = 0
    alpha_min = 255
    alpha_max = 0
    ax0, ay0, ax1, ay1 = width, height, -1, -1
    tx0, ty0, tx1, ty1 = width, height, -1, -1
    bx0, by0, bx1, by1 = width, height, -1, -1
    border_total = 0
    border_transparent = 0

    for y in range(height):
        is_border_y = y == 0 or y == height - 1
        row_off = y * width
        for x in range(width):
            a = alpha[row_off + x]
            if a < alpha_min:
                alpha_min = a
            if a > alpha_max:
                alpha_max = a
            if a > 0:
                if x < ax0:
                    ax0 = x
                if y < ay0:
                    ay0 = y
                if x > ax1:
                    ax1 = x
                if y > ay1:
                    ay1 = y
            if a < 255:
                transparent += 1
                if a == 0:
                    fully_transparent += 1
                else:
                    semi_transparent += 1
                if x < tx0:
                    tx0 = x
                if y < ty0:
                    ty0 = y
                if x > tx1:
                    tx1 = x
                if y > ty1:
                    ty1 = y
            if is_border_y or x == 0 or x == width - 1:
                border_total += 1
                if a < 255:
                    border_transparent += 1
                    if x < bx0:
                        bx0 = x
                    if y < by0:
                        by0 = y
                    if x > bx1:
                        bx1 = x
                    if y > by1:
                        by1 = y

    alpha_bbox = (ax0, ay0, ax1 - ax0 + 1, ay1 - ay0 + 1) if ax1 >= 0 else None
    transparent_bbox = [tx0, ty0, tx1 - tx0 + 1, ty1 - ty0 + 1] if tx1 >= 0 else None
    border_bbox = [bx0, by0, bx1 - bx0 + 1, by1 - by0 + 1] if bx1 >= 0 else None

    holes = 0
    hole_bbox: list[int] | None = None
    holes_exact = True
    if alpha_bbox is not None and fully_transparent > 0:
        holes, hole_bbox, holes_exact = _compute_interior_alpha_holes(alpha, width, alpha_bbox)

    t_ratio = round(transparent / total_px, 6) if total_px > 0 else 0.0
    o_ratio = round(max(0.0, 1.0 - transparent / total_px), 6) if total_px > 0 else 1.0
    bleed_ratio = round(border_transparent / border_total, 6) if border_total > 0 else 0.0

    return (
        {
            "has_alpha": True,
            "alpha_source": alpha_source,
            "total_pixels": total_px,
            "transparent_pixels": transparent,
            "fully_transparent_pixels": fully_transparent,
            "semi_transparent_pixels": semi_transparent,
            "transparent_ratio": t_ratio,
            "opaque_ratio": o_ratio,
            "alpha_min": alpha_min,
            "alpha_max": alpha_max,
            "alpha_bbox": list(alpha_bbox) if alpha_bbox is not None else None,
            "transparent_border_pixels": border_transparent,
            "edge_bleed_ratio": bleed_ratio,
            "interior_alpha_holes": holes,
            "alpha_holes_exact": holes_exact,
        },
        {
            "transparent_bbox": transparent_bbox,
            "hole_bbox": hole_bbox,
            "border_bbox": border_bbox,
        },
    )


def _content_bbox_from_rgb(img: Any, tol: int = 8) -> list[int] | None:
    """Detect tight content bounding box relative to dominant border color for opaque images."""
    w, h = int(img.width), int(img.height)
    rgb = img.rgb
    border_buckets: Counter[tuple[int, int, int]] = Counter()
    border_sample: dict[tuple[int, int, int], tuple[int, int, int]] = {}
    for x in range(w):
        for y in (0, h - 1):
            off = (y * w + x) * 3
            r, g, b = rgb[off], rgb[off + 1], rgb[off + 2]
            key = (r >> 3, g >> 3, b >> 3)
            border_buckets[key] += 1
            border_sample.setdefault(key, (r, g, b))
    for y in range(1, h - 1):
        for x in (0, w - 1):
            off = (y * w + x) * 3
            r, g, b = rgb[off], rgb[off + 1], rgb[off + 2]
            key = (r >> 3, g >> 3, b >> 3)
            border_buckets[key] += 1
            border_sample.setdefault(key, (r, g, b))
    if not border_buckets:
        return None
    br, bg, bb = border_sample[border_buckets.most_common(1)[0][0]]
    x0, y0, x1, y1 = w, h, -1, -1
    for y in range(h):
        row_off = y * w * 3
        for x in range(w):
            off = row_off + x * 3
            if abs(rgb[off] - br) > tol or abs(rgb[off + 1] - bg) > tol or abs(rgb[off + 2] - bb) > tol:
                if x < x0:
                    x0 = x
                if y < y0:
                    y0 = y
                if x > x1:
                    x1 = x
                if y > y1:
                    y1 = y
    if x1 < 0:
        return None
    return [x0, y0, x1 - x0 + 1, y1 - y0 + 1]


# ---------------------------------------------------------------------------
# 1. inspect (wraps core.run_inspect + safe-margin & failing_crops)
# ---------------------------------------------------------------------------

def _margin_strip_metrics(
    img: Any,
    x0: int,
    y0: int,
    w: int,
    h: int,
    step: int,
) -> dict[str, Any]:
    stats = core._analyze_rect(img, x0, y0, w, h, step)
    non_dominant = round(max(0.0, 1.0 - float(stats["dominant_color_ratio"])), 4)
    return {
        "rect": [x0, y0, w, h],
        "dominant_color_hex": stats["dominant_color_hex"],
        "dominant_color_ratio": stats["dominant_color_ratio"],
        "non_dominant_ratio": non_dominant,
        "edge_density": stats["edge_density"],
        "luma_std": stats["luma_std"],
    }


def run_inspect_v2(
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
    safe_margin: str | None = None,
    safe_margin_max_edge_density: float = 0.05,
    safe_margin_max_nonbg_ratio: float = 0.15,
    check_alpha: bool = False,
    require_alpha: bool = False,
    expect_opaque_bg: bool = False,
    max_transparent_ratio: float | None = None,
    forbid_alpha_holes: bool = False,
    grid_step: int | None = None,
) -> dict[str, Any]:
    if not (0.0 <= safe_margin_max_edge_density <= 1.0):
        raise QcError("E_INVALID_ARGS", "--safe-margin-max-edge-density must be in [0.0, 1.0].")
    if not (0.0 <= safe_margin_max_nonbg_ratio <= 1.0):
        raise QcError("E_INVALID_ARGS", "--safe-margin-max-nonbg-ratio must be in [0.0, 1.0].")
    if max_transparent_ratio is not None and not (0.0 <= max_transparent_ratio <= 1.0):
        raise QcError("E_INVALID_ARGS", "--max-transparent-ratio must be in [0.0, 1.0].")
    validated_grid = _validate_grid_step(grid_step)
    parsed_margin = _parse_safe_margin(safe_margin) if safe_margin else None

    report = core.run_inspect(
        target,
        glob_pattern=glob_pattern,
        expect_size=expect_size,
        size_tolerance=size_tolerance,
        min_bytes=min_bytes,
        max_solid_ratio=max_solid_ratio,
        min_luma_std=min_luma_std,
        min_contrast=min_contrast,
        min_edge_density=min_edge_density,
        regions=regions,
        sample_step=sample_step,
        flag_duplicates=flag_duplicates,
    )

    failing_crops: list[dict[str, Any]] = []
    target_path = core.validate_input_path(target, max_bytes=core.MAX_IMAGE_FILE_BYTES)
    file_map: dict[str, Path] = {}
    if target_path.is_dir():
        for entry in core.iter_safe_glob_files(target_path, glob_pattern, max_bytes=core.MAX_IMAGE_FILE_BYTES):
            file_map[entry.name] = entry
    else:
        file_map[target_path.name] = target_path

    def _add_item_violation(item_obj: dict[str, Any], fname_s: str, viol_obj: dict[str, Any], crop_obj: dict[str, Any] | None = None) -> None:
        item_obj["violations"].append(viol_obj)
        item_obj["status"] = "fail"
        report["violations"].append({"file": fname_s, **viol_obj})
        if crop_obj is not None:
            failing_crops.append(crop_obj)

    for item in report["items"]:
        fname = item["file"]
        m = item["metrics"]
        w, h = int(m["width"]), int(m["height"])

        # Existing item-level violations -> full-image crop hint
        for v in item["violations"]:
            failing_crops.append(
                _clamp_crop(0, 0, w, h, str(v["rule"]), bound_w=w, bound_h=h, extra={"file": fname})
            )

        # Region-level WCAG contrast gate (catches low-contrast buttons/labels in high-contrast frames)
        if min_contrast is not None and regions:
            region_metrics = m.get("regions") or {}
            for rspec in regions:
                rname, (rx, ry, rw, rh) = core._parse_region(rspec, w, h)
                rm = region_metrics.get(rname)
                if isinstance(rm, dict) and float(rm.get("contrast_ratio_p95_p05", 21.0)) < min_contrast:
                    rc = float(rm["contrast_ratio_p95_p05"])
                    crop = _clamp_crop(rx, ry, rw, rh, "low_region_contrast", bound_w=w, bound_h=h, extra={"file": fname, "region": rname})
                    _add_item_violation(
                        item,
                        fname,
                        {
                            "rule": "low_region_contrast",
                            "region": rname,
                            "contrast_ratio_p95_p05": rc,
                            "min_contrast": min_contrast,
                            "crop": {"x": crop["x"], "y": crop["y"], "w": crop["w"], "h": crop["h"]},
                            "message": f"region {rname!r} contrast_ratio_p95_p05={rc} < {min_contrast}",
                        },
                        crop,
                    )

        img_cache: Any = None
        if fname in file_map:
            alpha_info, alpha_aux = _analyze_alpha_channel(file_map[fname])
            if not alpha_info["has_alpha"] and alpha_info["total_pixels"] == 0:
                alpha_info["total_pixels"] = w * h
                alpha_info["alpha_bbox"] = [0, 0, w, h]
            m["alpha"] = alpha_info

            if require_alpha and not alpha_info["has_alpha"]:
                crop = _clamp_crop(0, 0, w, h, "missing_alpha_channel", bound_w=w, bound_h=h, extra={"file": fname})
                _add_item_violation(
                    item,
                    fname,
                    {"rule": "missing_alpha_channel", "message": "image has no alpha channel"},
                    crop,
                )

            if expect_opaque_bg and alpha_info["transparent_pixels"] > 0:
                if alpha_info["transparent_border_pixels"] > 0:
                    bb = alpha_aux["border_bbox"] or [0, 0, w, h]
                    crop = _clamp_crop(bb[0], bb[1], bb[2], bb[3], "transparent_edge_bleed", bound_w=w, bound_h=h, extra={"file": fname})
                    _add_item_violation(
                        item,
                        fname,
                        {
                            "rule": "transparent_edge_bleed",
                            "transparent_border_pixels": alpha_info["transparent_border_pixels"],
                            "edge_bleed_ratio": alpha_info["edge_bleed_ratio"],
                            "crop": {"x": crop["x"], "y": crop["y"], "w": crop["w"], "h": crop["h"]},
                            "message": (
                                f"transparent_border_pixels={alpha_info['transparent_border_pixels']} "
                                f"(edge_bleed_ratio={alpha_info['edge_bleed_ratio']})"
                            ),
                        },
                        crop,
                    )
                if alpha_info["interior_alpha_holes"] > 0:
                    hb = alpha_aux["hole_bbox"] or [0, 0, w, h]
                    crop = _clamp_crop(hb[0], hb[1], hb[2], hb[3], "unexpected_alpha_hole", bound_w=w, bound_h=h, extra={"file": fname})
                    _add_item_violation(
                        item,
                        fname,
                        {
                            "rule": "unexpected_alpha_hole",
                            "interior_alpha_holes": alpha_info["interior_alpha_holes"],
                            "crop": {"x": crop["x"], "y": crop["y"], "w": crop["w"], "h": crop["h"]},
                            "message": f"interior_alpha_holes={alpha_info['interior_alpha_holes']}",
                        },
                        crop,
                    )
                if alpha_info["transparent_border_pixels"] == 0 and alpha_info["interior_alpha_holes"] == 0:
                    tb = alpha_aux["transparent_bbox"] or [0, 0, w, h]
                    crop = _clamp_crop(tb[0], tb[1], tb[2], tb[3], "semi_transparent_bg", bound_w=w, bound_h=h, extra={"file": fname})
                    _add_item_violation(
                        item,
                        fname,
                        {
                            "rule": "semi_transparent_bg",
                            "transparent_pixels": alpha_info["transparent_pixels"],
                            "crop": {"x": crop["x"], "y": crop["y"], "w": crop["w"], "h": crop["h"]},
                            "message": f"transparent_pixels={alpha_info['transparent_pixels']} in opaque-expected image",
                        },
                        crop,
                    )
            elif forbid_alpha_holes and alpha_info["interior_alpha_holes"] > 0:
                hb = alpha_aux["hole_bbox"] or [0, 0, w, h]
                crop = _clamp_crop(hb[0], hb[1], hb[2], hb[3], "unexpected_alpha_hole", bound_w=w, bound_h=h, extra={"file": fname})
                _add_item_violation(
                    item,
                    fname,
                    {
                        "rule": "unexpected_alpha_hole",
                        "interior_alpha_holes": alpha_info["interior_alpha_holes"],
                        "crop": {"x": crop["x"], "y": crop["y"], "w": crop["w"], "h": crop["h"]},
                        "message": f"interior_alpha_holes={alpha_info['interior_alpha_holes']}",
                    },
                    crop,
                )

            if max_transparent_ratio is not None and alpha_info["transparent_ratio"] > max_transparent_ratio:
                tb = alpha_aux["transparent_bbox"] or [0, 0, w, h]
                crop = _clamp_crop(tb[0], tb[1], tb[2], tb[3], "transparent_ratio_exceeded", bound_w=w, bound_h=h, extra={"file": fname})
                _add_item_violation(
                    item,
                    fname,
                    {
                        "rule": "transparent_ratio_exceeded",
                        "transparent_ratio": alpha_info["transparent_ratio"],
                        "max_transparent_ratio": max_transparent_ratio,
                        "crop": {"x": crop["x"], "y": crop["y"], "w": crop["w"], "h": crop["h"]},
                        "message": f"transparent_ratio={alpha_info['transparent_ratio']} > {max_transparent_ratio}",
                    },
                    crop,
                )

            if validated_grid is not None:
                size_mis: list[str] = []
                if w % validated_grid != 0:
                    size_mis.append("width")
                if h % validated_grid != 0:
                    size_mis.append("height")
                if alpha_info["has_alpha"] and alpha_info["transparent_pixels"] > 0 and alpha_info["alpha_bbox"] is not None:
                    content_bbox = list(alpha_info["alpha_bbox"])
                else:
                    if img_cache is None:
                        img_cache = core.decode_image(file_map[fname])
                    content_bbox = _content_bbox_from_rgb(img_cache)
                bbox_mis: list[str] = []
                if content_bbox is not None:
                    for key_name, val in zip(("x", "y", "w", "h"), content_bbox):
                        if val % validated_grid != 0:
                            bbox_mis.append(key_name)
                misaligned_fields = size_mis + [f"bbox.{k}" for k in bbox_mis]
                m["grid_alignment"] = {
                    "grid_step": validated_grid,
                    "content_bbox": content_bbox,
                    "image_size_aligned": not size_mis,
                    "bbox_aligned": not bbox_mis,
                    "misaligned_fields": misaligned_fields,
                }
                if misaligned_fields:
                    cb = content_bbox if (bbox_mis and content_bbox is not None) else [0, 0, w, h]
                    crop = _clamp_crop(
                        cb[0],
                        cb[1],
                        cb[2],
                        cb[3],
                        "grid_misalignment",
                        bound_w=w,
                        bound_h=h,
                        extra={"file": fname, "grid_step": validated_grid, "misaligned_fields": misaligned_fields},
                    )
                    _add_item_violation(
                        item,
                        fname,
                        {
                            "rule": "grid_misalignment",
                            "grid_step": validated_grid,
                            "content_bbox": content_bbox,
                            "misaligned_fields": misaligned_fields,
                            "crop": {"x": crop["x"], "y": crop["y"], "w": crop["w"], "h": crop["h"]},
                            "message": f"grid_step={validated_grid} misaligned: {', '.join(misaligned_fields)}",
                        },
                        crop,
                    )

        if parsed_margin is not None and fname in file_map:
            top_f, right_f, bottom_f, left_f = _resolve_safe_margin_px(parsed_margin, float(w), float(h))
            t = int(round(top_f))
            r = int(round(right_f))
            b = int(round(bottom_f))
            lf = int(round(left_f))
            if img_cache is None:
                img_cache = core.decode_image(file_map[fname])

            strips: list[tuple[str, int, int, int, int]] = []
            if t > 0:
                strips.append(("top", 0, 0, w, t))
            if r > 0:
                strips.append(("right", w - r, 0, r, h))
            if b > 0:
                strips.append(("bottom", 0, h - b, w, b))
            if lf > 0:
                strips.append(("left", 0, 0, lf, h))

            margin_report: dict[str, Any] = {}
            for sname, sx, sy, sw, sh in strips:
                s_step = core._auto_step(sw, sh, sample_step)
                sm = _margin_strip_metrics(img_cache, sx, sy, sw, sh, s_step)
                margin_report[sname] = sm
                intruded = (
                    sm["non_dominant_ratio"] > safe_margin_max_nonbg_ratio
                    or sm["edge_density"] > safe_margin_max_edge_density
                )
                sm["intruded"] = intruded
                if intruded:
                    crop = _clamp_crop(
                        sx,
                        sy,
                        sw,
                        sh,
                        "safe_margin_intrusion",
                        bound_w=w,
                        bound_h=h,
                        extra={"file": fname, "margin": sname},
                    )
                    _add_item_violation(
                        item,
                        fname,
                        {
                            "rule": "safe_margin_intrusion",
                            "margin": sname,
                            "crop": {"x": crop["x"], "y": crop["y"], "w": crop["w"], "h": crop["h"]},
                            "message": (
                                f"{sname} margin non_dominant_ratio={sm['non_dominant_ratio']} "
                                f"(max {safe_margin_max_nonbg_ratio}), edge_density={sm['edge_density']} "
                                f"(max {safe_margin_max_edge_density})"
                            ),
                        },
                        crop,
                    )

            m["safe_margins"] = margin_report

    # Keep parameter referenced cleanly
    _ = check_alpha
    report["failed_count"] = sum(1 for it in report["items"] if it["status"] != "pass")
    report["violations_count"] = len(report["violations"])
    report["failing_crops"] = failing_crops
    report["status"] = "fail" if report["violations"] else "pass"
    return report


# ---------------------------------------------------------------------------
# 2. layout (adds --safe-margin, --min-touch-px, and failing_crops)
# ---------------------------------------------------------------------------

_HUD_ROLES = frozenset({"hud", "status_bar", "overlay_hud"})
_PLAYABLE_ROLES = frozenset({"playable", "canvas", "content", "viewport_content"})
_OVERLAY_ROLES = frozenset(
    {
        "modal",
        "popover",
        "dialog",
        "alertdialog",
        "sheet",
        "drawer",
        "overlay",
        "dropdown",
        "menu",
        "tooltip",
    }
)


def _node_tags(node: dict[str, Any]) -> set[str]:
    raw_tags = node.get("tags")
    if isinstance(raw_tags, list):
        return {str(t).lower().strip() for t in raw_tags if isinstance(t, str)}
    return set()


def _is_hud_node(node: dict[str, Any], role: str) -> bool:
    return bool(node.get("hud") is True or role in _HUD_ROLES or "hud" in _node_tags(node))


def _is_overlay_node(node: dict[str, Any], role: str) -> bool:
    tags = _node_tags(node)
    return bool(
        node.get("modal") is True
        or node.get("overlay") is True
        or node.get("popover") is True
        or role in _OVERLAY_ROLES
        or bool(tags & _OVERLAY_ROLES)
    )


def _is_overlay_visible(node: dict[str, Any]) -> bool:
    if node.get("open") is False or node.get("is_open") is False:
        return False
    return bool(core._is_visible(node))


def _evaluate_modal_stack(
    overlays: list[dict[str, Any]],
    *,
    vp_w: float | None,
    vp_h: float | None,
    tolerance_px: float = 1.0,
    max_overlap_px: float = 0.0,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int, int]:
    """Check independent visible overlays for simultaneous overlap and viewport clipping."""
    violations: list[dict[str, Any]] = []
    failing_crops: list[dict[str, Any]] = []
    overlap_count = 0
    overflow_count = 0

    parent_map: dict[str, str] = {}
    for item in overlays:
        pid = item.get("parent_id")
        if pid:
            parent_map[item["id"]] = pid

    def _is_ancestor(maybe_anc: str, node_id: str) -> bool:
        cur = parent_map.get(node_id)
        seen: set[str] = set()
        while cur and cur not in seen:
            if cur == maybe_anc:
                return True
            seen.add(cur)
            cur = parent_map.get(cur)
        return False

    for item in overlays:
        x, y, w, h = item["rect"]
        nid = item["id"]
        if vp_w is not None and vp_h is not None:
            ov_left = max(0.0, -x)
            ov_top = max(0.0, -y)
            ov_right = max(0.0, (x + w) - vp_w)
            ov_bottom = max(0.0, (y + h) - vp_h)
            ov_sides = [
                sname
                for sname, sval in (
                    ("left", ov_left),
                    ("top", ov_top),
                    ("right", ov_right),
                    ("bottom", ov_bottom),
                )
                if sval > tolerance_px
            ]
            if ov_sides:
                overflow_count += 1
                crop = _clamp_crop(
                    x,
                    y,
                    w,
                    h,
                    "modal_viewport_overflow",
                    bound_w=vp_w,
                    bound_h=vp_h,
                    extra={"node": nid, "overflow_sides": ov_sides},
                )
                violations.append(
                    {
                        "rule": "modal_viewport_overflow",
                        "node": nid,
                        "role": item["role"],
                        "overflow_sides": ov_sides,
                        "overflow_px": {
                            "left": round(ov_left, 4),
                            "top": round(ov_top, 4),
                            "right": round(ov_right, 4),
                            "bottom": round(ov_bottom, 4),
                        },
                        "crop": {"x": crop["x"], "y": crop["y"], "w": crop["w"], "h": crop["h"]},
                        "message": (
                            f"overlay {nid!r} rect=[{x:.4g},{y:.4g},{w:.4g},{h:.4g}] "
                            f"exceeds viewport {vp_w}x{vp_h} ({','.join(ov_sides)})"
                        ),
                    }
                )
                failing_crops.append(crop)

    for i in range(len(overlays)):
        for j in range(i + 1, len(overlays)):
            a = overlays[i]
            b = overlays[j]
            if _is_ancestor(a["id"], b["id"]) or _is_ancestor(b["id"], a["id"]):
                continue
            inter = _rect_intersection(a["rect"], b["rect"])
            if inter is None:
                continue
            ix, iy, iw, ih = inter
            if iw <= max_overlap_px or ih <= max_overlap_px:
                continue
            overlap_count += 1
            crop = _clamp_crop(
                ix,
                iy,
                iw,
                ih,
                "modal_stack_overlap",
                bound_w=vp_w,
                bound_h=vp_h,
                extra={"overlays": [a["id"], b["id"]]},
            )
            violations.append(
                {
                    "rule": "modal_stack_overlap",
                    "overlays": [a["id"], b["id"]],
                    "roles": [a["role"], b["role"]],
                    "overlap_bbox": {"x": crop["x"], "y": crop["y"], "w": crop["w"], "h": crop["h"]},
                    "overlap_area_px": round(iw * ih, 2),
                    "message": (
                        f"independent overlays {a['id']!r} and {b['id']!r} overlap "
                        f"({iw:.1f}x{ih:.1f}px)"
                    ),
                }
            )
            failing_crops.append(crop)

    return violations, failing_crops, overlap_count, overflow_count


def run_modal_stack(
    input_path: str,
    *,
    viewport: str | None = None,
    tolerance_px: float = 1.0,
    max_overlap_px: float = 0.0,
) -> dict[str, Any]:
    if tolerance_px < 0.0 or max_overlap_px < 0.0:
        raise QcError("E_INVALID_ARGS", "--tolerance-px and --max-overlap-px must be >= 0.")
    path = core.validate_input_path(input_path, expect_dir=False, max_bytes=core.MAX_JSON_BYTES)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise QcError("E_INVALID_JSON", f"Failed to parse modal-stack JSON: {exc}") from exc

    vp_w: float | None = None
    vp_h: float | None = None
    if viewport:
        iw, ih = core._parse_size(viewport)
        vp_w, vp_h = float(iw), float(ih)
    elif isinstance(payload, dict):
        vp_obj = payload.get("viewport") or payload.get("bounds")
        if isinstance(vp_obj, dict):
            w_val = vp_obj.get("width", vp_obj.get("w"))
            h_val = vp_obj.get("height", vp_obj.get("h"))
            if w_val is not None and h_val is not None:
                vp_w, vp_h = float(w_val), float(h_val)

    raw_items: list[tuple[dict[str, Any], str | None]] = []
    explicit_overlay_list = False

    def _walk_tree(items: list[Any], parent_id: str | None = None) -> None:
        for idx, raw in enumerate(items):
            if not isinstance(raw, dict):
                continue
            nid = str(raw.get("id") or f"overlay_{len(raw_items)}_{idx}")
            eff_parent = str(raw.get("parent_id") or raw.get("owner_id") or parent_id or "") or None
            raw_items.append((raw, eff_parent))
            kids = raw.get("children")
            if isinstance(kids, list) and kids:
                _walk_tree(kids, nid)

    if isinstance(payload, list):
        explicit_overlay_list = True
        _walk_tree(payload)
    elif isinstance(payload, dict):
        for key in ("overlays", "modals", "popovers"):
            val = payload.get(key)
            if isinstance(val, list):
                explicit_overlay_list = True
                _walk_tree(val)
        if not explicit_overlay_list:
            top_list = payload.get("nodes") or payload.get("elements") or payload.get("children")
            if isinstance(top_list, list):
                _walk_tree(top_list)
            else:
                raise QcError("E_INVALID_JSON", "Modal-stack JSON must contain a list of overlays or nodes.")
    else:
        raise QcError("E_INVALID_JSON", "Modal-stack JSON root must be an object or array.")

    visible_overlays: list[dict[str, Any]] = []
    for idx, (node, parent_id) in enumerate(raw_items):
        if not _is_overlay_visible(node):
            continue
        role = str(node.get("role") or node.get("type") or "").lower().strip()
        if not explicit_overlay_list and not _is_overlay_node(node, role):
            continue
        extracted = core._extract_rect_with_mode(node)
        if extracted is None:
            continue
        (rx, ry, rw, rh), is_norm = extracted
        if is_norm and vp_w is not None and vp_h is not None:
            rx, ry, rw, rh = rx * vp_w, ry * vp_h, rw * vp_w, rh * vp_h
        if rw <= 0.0 or rh <= 0.0:
            continue
        nid = str(node.get("id") or f"overlay_{idx}")
        visible_overlays.append(
            {
                "id": nid,
                "role": role or "overlay",
                "parent_id": parent_id,
                "rect": (rx, ry, rw, rh),
            }
        )

    violations, failing_crops, overlap_count, overflow_count = _evaluate_modal_stack(
        visible_overlays,
        vp_w=vp_w,
        vp_h=vp_h,
        tolerance_px=tolerance_px,
        max_overlap_px=max_overlap_px,
    )
    return {
        "status": "fail" if violations else "pass",
        "command": "modal-stack",
        "input": path.name,
        "viewport": [vp_w, vp_h] if (vp_w is not None and vp_h is not None) else None,
        "total_overlay_candidates": len(raw_items),
        "visible_overlay_count": len(visible_overlays),
        "overlap_count": overlap_count,
        "viewport_overflow_count": overflow_count,
        "failing_crops": failing_crops,
        "violations_count": len(violations),
        "violations": violations,
    }


def run_layout_v2(
    input_path: str,
    *,
    viewport: str | None = None,
    tolerance_px: float = 1.0,
    min_target_px: float = 24.0,
    max_overlap_ratio: float = 0.15,
    require_labels: list[str] | None = None,
    flag_ellipsis: bool = False,
    min_confidence: float | None = None,
    safe_margin: str | None = None,
    grid_step: int | None = None,
    hud_rects: list[str] | None = None,
    playable_rects: list[str] | None = None,
    check_modal_stack: bool = False,
) -> dict[str, Any]:
    parsed_margin = _parse_safe_margin(safe_margin) if safe_margin else None
    validated_grid = _validate_grid_step(grid_step)
    explicit_hud = [_parse_float_rect(r, "--hud-rect") for r in (hud_rects or [])]
    explicit_playable = [_parse_float_rect(r, "--playable-rect") for r in (playable_rects or [])]

    if min_confidence is not None and not (0.0 <= min_confidence <= 1.0):
        raise QcError("E_INVALID_ARGS", f"--min-confidence must be within [0.0, 1.0]: {min_confidence}")
    path = core.validate_input_path(input_path, expect_dir=False, max_bytes=core.MAX_JSON_BYTES)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise QcError("E_INVALID_JSON", f"Failed to parse layout JSON: {exc}") from exc

    vp_w: float | None = None
    vp_h: float | None = None
    if viewport:
        iw, ih = core._parse_size(viewport)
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

    has_normalized = any(
        (res := core._extract_rect_with_mode(node)) is not None and res[1]
        for node in all_nodes
        if core._is_visible(node)
    )
    inferred_normalized_vp = False
    if vp_w is None and vp_h is None and has_normalized:
        vp_w, vp_h = 1.0, 1.0
        inferred_normalized_vp = True

    eff_tol = (
        min(0.01, tolerance_px / 100.0) if (inferred_normalized_vp and tolerance_px >= 1.0) else tolerance_px
    )

    resolved_margin: tuple[float, float, float, float] | None = None
    if parsed_margin is not None:
        if vp_w is None or vp_h is None:
            raise QcError("E_INVALID_ARGS", "--safe-margin requires a known viewport (--viewport or JSON viewport).")
        resolved_margin = _resolve_safe_margin_px(parsed_margin, vp_w, vp_h)

    def _resolved_rect(node: dict[str, Any]) -> tuple[float, float, float, float] | None:
        extracted = core._extract_rect_with_mode(node)
        if extracted is None:
            return None
        (rx, ry, rw, rh), is_norm = extracted
        if is_norm and vp_w is not None and vp_h is not None and not inferred_normalized_vp:
            return rx * vp_w, ry * vp_h, rw * vp_w, rh * vp_h
        return rx, ry, rw, rh

    violations: list[dict[str, Any]] = []
    failing_crops: list[dict[str, Any]] = []
    visible_nodes: list[dict[str, Any]] = []
    visible_labels: list[str] = []
    hud_zones: list[tuple[str, tuple[float, float, float, float]]] = [
        (f"hud_rect_{i}", rect) for i, rect in enumerate(explicit_hud)
    ]
    playable_zones: list[tuple[str, tuple[float, float, float, float]]] = [
        (f"playable_rect_{i}", rect) for i, rect in enumerate(explicit_playable)
    ]
    hud_occlusions: list[dict[str, Any]] = []
    nodes_with_rect = 0
    overflow_count = 0
    safe_margin_violation_count = 0
    zero_size_count = 0
    small_target_count = 0
    overlap_count = 0
    ellipsis_count = 0
    low_confidence_count = 0
    grid_misalignment_count = 0

    for idx, node in enumerate(all_nodes):
        if not core._is_visible(node):
            continue
        visible_nodes.append(node)
        nid = str(node.get("id") or f"node_{idx}")
        role = str(node.get("role") or node.get("type") or "").lower().strip()
        is_hud = _is_hud_node(node, role)
        tags = _node_tags(node)
        label = core._node_label(node)
        if label:
            visible_labels.append(label)

        rect = _resolved_rect(node)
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
                if rect is not None:
                    failing_crops.append(
                        _clamp_crop(rect[0], rect[1], rect[2], rect[3], "low_ocr_confidence", bound_w=vp_w, bound_h=vp_h, extra={"node": nid})
                    )

        if rect is not None:
            nodes_with_rect += 1
            x, y, w, h = rect
            if w <= 0.0 or h <= 0.0:
                zero_size_count += 1
                violations.append({"rule": "zero_size_visible", "node": nid, "message": f"size={w}x{h}"})
                failing_crops.append(
                    _clamp_crop(x, y, max(1.0, w), max(1.0, h), "zero_size_visible", bound_w=vp_w, bound_h=vp_h, extra={"node": nid})
                )
            else:
                if is_hud:
                    hud_zones.append((nid, rect))
                elif role in core.INTERACTIVE_ROLES or role in _PLAYABLE_ROLES or "playable" in tags:
                    playable_zones.append((nid, rect))

                if validated_grid is not None:
                    mis_edges = [
                        ename
                        for ename, eval_v in (("x", x), ("y", y), ("w", w), ("h", h))
                        if not _is_grid_aligned(eval_v, validated_grid)
                    ]
                    if mis_edges:
                        grid_misalignment_count += 1
                        crop = _clamp_crop(
                            x,
                            y,
                            w,
                            h,
                            "grid_misalignment",
                            bound_w=vp_w,
                            bound_h=vp_h,
                            extra={"node": nid, "grid_step": validated_grid, "misaligned_edges": mis_edges},
                        )
                        violations.append(
                            {
                                "rule": "grid_misalignment",
                                "node": nid,
                                "grid_step": validated_grid,
                                "misaligned_edges": mis_edges,
                                "rect": [round(x, 4), round(y, 4), round(w, 4), round(h, 4)],
                                "crop": {"x": crop["x"], "y": crop["y"], "w": crop["w"], "h": crop["h"]},
                                "message": f"node {nid!r} misaligned to grid_step={validated_grid} ({','.join(mis_edges)})",
                            }
                        )
                        failing_crops.append(crop)

                if vp_w is not None and vp_h is not None:
                    ov_left = max(0.0, -x)
                    ov_top = max(0.0, -y)
                    ov_right = max(0.0, (x + w) - vp_w)
                    ov_bottom = max(0.0, (y + h) - vp_h)
                    ov_sides = [
                        sname
                        for sname, sval in (
                            ("left", ov_left),
                            ("top", ov_top),
                            ("right", ov_right),
                            ("bottom", ov_bottom),
                        )
                        if sval > eff_tol
                    ]
                    if ov_sides:
                        overflow_count += 1
                        crop = _clamp_crop(
                            x,
                            y,
                            w,
                            h,
                            "viewport_overflow",
                            bound_w=vp_w,
                            bound_h=vp_h,
                            extra={"node": nid, "overflow_sides": ov_sides},
                        )
                        violations.append(
                            {
                                "rule": "viewport_overflow",
                                "node": nid,
                                "overflow_sides": ov_sides,
                                "overflow_px": {
                                    "left": round(ov_left, 4),
                                    "top": round(ov_top, 4),
                                    "right": round(ov_right, 4),
                                    "bottom": round(ov_bottom, 4),
                                },
                                "crop": {"x": crop["x"], "y": crop["y"], "w": crop["w"], "h": crop["h"]},
                                "message": f"rect=[{x:.4g},{y:.4g},{w:.4g},{h:.4g}] exceeds viewport {vp_w}x{vp_h} ({','.join(ov_sides)})",
                            }
                        )
                        failing_crops.append(crop)

                    if resolved_margin is not None:
                        mt, mr, mb, ml = resolved_margin
                        sides: list[str] = []
                        if y < (mt - eff_tol):
                            sides.append("top")
                        if (x + w) > (vp_w - mr + eff_tol):
                            sides.append("right")
                        if (y + h) > (vp_h - mb + eff_tol):
                            sides.append("bottom")
                        if x < (ml - eff_tol):
                            sides.append("left")
                        if sides:
                            safe_margin_violation_count += 1
                            crop = _clamp_crop(
                                x,
                                y,
                                w,
                                h,
                                "safe_margin_violation",
                                bound_w=vp_w,
                                bound_h=vp_h,
                                extra={"node": nid, "sides": sides},
                            )
                            violations.append(
                                {
                                    "rule": "safe_margin_violation",
                                    "node": nid,
                                    "sides": sides,
                                    "crop": {"x": crop["x"], "y": crop["y"], "w": crop["w"], "h": crop["h"]},
                                    "message": (
                                        f"rect=[{x:.4g},{y:.4g},{w:.4g},{h:.4g}] violates safe margin "
                                        f"({','.join(sides)})"
                                    ),
                                }
                            )
                            failing_crops.append(crop)

                if role in core.INTERACTIVE_ROLES and (w < min_target_px or h < min_target_px):
                    small_target_count += 1
                    violations.append(
                        {
                            "rule": "small_touch_target",
                            "node": nid,
                            "role": role,
                            "message": f"target {w}x{h} < min_touch_px={min_target_px}",
                        }
                    )
                    failing_crops.append(
                        _clamp_crop(x, y, w, h, "small_touch_target", bound_w=vp_w, bound_h=vp_h, extra={"node": nid})
                    )

        if flag_ellipsis and label and (label.endswith("...") or label.endswith("\u2026")):
            ellipsis_count += 1
            violations.append({"rule": "text_ellipsis_truncation", "node": nid, "message": f"label={core.redact_text(label)}"})
            if rect is not None:
                failing_crops.append(
                    _clamp_crop(rect[0], rect[1], rect[2], rect[3], "text_ellipsis_truncation", bound_w=vp_w, bound_h=vp_h, extra={"node": nid})
                )

    for hud_id, h_rect in hud_zones:
        for tgt_id, t_rect in playable_zones:
            inter = _rect_intersection(h_rect, t_rect)
            if inter is None:
                continue
            ix, iy, iw, ih = inter
            ov_area = iw * ih
            t_area = t_rect[2] * t_rect[3]
            covered_ratio = round(ov_area / t_area, 4) if t_area > 0 else 0.0
            crop = _clamp_crop(
                ix,
                iy,
                iw,
                ih,
                "hud_occlusion",
                bound_w=vp_w,
                bound_h=vp_h,
                extra={"hud": hud_id, "target": tgt_id},
            )
            occ = {
                "hud": hud_id,
                "target": tgt_id,
                "bbox": {"x": crop["x"], "y": crop["y"], "w": crop["w"], "h": crop["h"]},
                "overlap_area_px": round(ov_area, 2),
                "target_covered_ratio": covered_ratio,
            }
            hud_occlusions.append(occ)
            violations.append(
                {
                    "rule": "hud_occlusion",
                    "hud": hud_id,
                    "target": tgt_id,
                    "bbox": occ["bbox"],
                    "overlap_area_px": occ["overlap_area_px"],
                    "target_covered_ratio": covered_ratio,
                    "message": f"HUD {hud_id!r} occludes {tgt_id!r} ({occ['bbox']['w']}x{occ['bbox']['h']}px)",
                }
            )
            failing_crops.append(crop)

    for group in sibling_groups:
        leaves: list[tuple[str, tuple[float, float, float, float]]] = []
        for idx, node in enumerate(group):
            if not core._is_visible(node):
                continue
            if isinstance(node.get("children"), list) and node["children"]:
                continue
            rect = _resolved_rect(node)
            if rect is not None and rect[2] > 0 and rect[3] > 0:
                leaves.append((str(node.get("id") or f"leaf_{idx}"), rect))
        for i in range(len(leaves)):
            for j in range(i + 1, len(leaves)):
                a = leaves[i][1]
                b = leaves[j][1]
                ratio = core._overlap_ratio(a, b)
                if ratio > max_overlap_ratio:
                    overlap_count += 1
                    violations.append(
                        {
                            "rule": "sibling_overlap",
                            "nodes": [leaves[i][0], leaves[j][0]],
                            "message": f"overlap_ratio={ratio:.3f} > {max_overlap_ratio:.3f}",
                        }
                    )
                    ux0 = min(a[0], b[0])
                    uy0 = min(a[1], b[1])
                    ux1 = max(a[0] + a[2], b[0] + b[2])
                    uy1 = max(a[1] + a[3], b[1] + b[3])
                    failing_crops.append(
                        _clamp_crop(
                            ux0,
                            uy0,
                            ux1 - ux0,
                            uy1 - uy0,
                            "sibling_overlap",
                            bound_w=vp_w,
                            bound_h=vp_h,
                            extra={"nodes": [leaves[i][0], leaves[j][0]]},
                        )
                    )

    missing_labels: list[str] = []
    for req in require_labels or []:
        if not any(req in lbl for lbl in visible_labels):
            missing_labels.append(req)
            violations.append({"rule": "missing_required_label", "message": f"required label not found: {req!r}"})

    modal_overlap_count = 0
    modal_overflow_count = 0
    if check_modal_stack:
        overlay_entries: list[dict[str, Any]] = []
        for idx, node in enumerate(visible_nodes):
            if not _is_overlay_visible(node):
                continue
            role = str(node.get("role") or node.get("type") or "").lower().strip()
            if not _is_overlay_node(node, role):
                continue
            rect = _resolved_rect(node)
            if rect is None or rect[2] <= 0.0 or rect[3] <= 0.0:
                continue
            nid = str(node.get("id") or f"overlay_{idx}")
            pid = str(node.get("parent_id") or node.get("owner_id") or "") or None
            overlay_entries.append({"id": nid, "role": role or "overlay", "parent_id": pid, "rect": rect})
        m_viols, m_crops, modal_overlap_count, modal_overflow_count = _evaluate_modal_stack(
            overlay_entries,
            vp_w=vp_w,
            vp_h=vp_h,
            tolerance_px=eff_tol,
            max_overlap_px=0.0,
        )
        violations.extend(m_viols)
        failing_crops.extend(m_crops)

    return {
        "status": "fail" if violations else "pass",
        "command": "layout",
        "input": path.name,
        "viewport": [vp_w, vp_h] if (vp_w is not None and vp_h is not None) else None,
        "node_count": len(all_nodes),
        "visible_count": len(visible_nodes),
        "nodes_with_rect": nodes_with_rect,
        "overflow_count": overflow_count,
        "crop_out_of_bounds_count": overflow_count,
        "safe_margin_violation_count": safe_margin_violation_count,
        "grid_misalignment_count": grid_misalignment_count,
        "hud_occlusion_count": len(hud_occlusions),
        "hud_occlusions": hud_occlusions,
        "overlap_count": overlap_count,
        "modal_overlap_count": modal_overlap_count,
        "modal_overflow_count": modal_overflow_count,
        "small_target_count": small_target_count,
        "zero_size_count": zero_size_count,
        "ellipsis_count": ellipsis_count,
        "low_confidence_count": low_confidence_count,
        "missing_labels": missing_labels,
        "failing_crops": failing_crops,
        "violations_count": len(violations),
        "violations": violations,
    }


# ---------------------------------------------------------------------------
# 3. diff (wraps core.run_diff + diff_ratio alias, diff_bboxes & failing_crops)
# ---------------------------------------------------------------------------

def _compute_diff_bboxes(
    baseline: str,
    candidate: str,
    *,
    channel_tolerance: int,
    ignore_rects: list[str] | None,
    sample_step: int,
) -> list[dict[str, Any]]:
    """Compute exact 8-connected tight bounding boxes for changed pixel regions."""
    p_base = core.validate_input_path(baseline, expect_dir=False, max_bytes=core.MAX_IMAGE_FILE_BYTES)
    p_cand = core.validate_input_path(candidate, expect_dir=False, max_bytes=core.MAX_IMAGE_FILE_BYTES)
    img_a = core.decode_image(p_base)
    img_b = core.decode_image(p_cand)
    if img_a.width != img_b.width or img_a.height != img_b.height:
        return [
            {
                "x": 0,
                "y": 0,
                "w": img_a.width,
                "h": img_a.height,
                "changed_pixels": img_a.width * img_a.height,
                "reason": "dimension_mismatch",
            }
        ]

    w, h = img_a.width, img_a.height
    step = core._auto_step(w, h, sample_step)
    parsed_ignores = [core._parse_rect(r) for r in (ignore_rects or [])]
    xs = list(range(0, w, step))
    ys = list(range(0, h, step))
    gw, gh = len(xs), len(ys)
    mask = bytearray(gw * gh)
    rgb_a = img_a.rgb
    rgb_b = img_b.rgb

    any_changed = False
    for gy, y in enumerate(ys):
        row_off = y * w * 3
        m_row = gy * gw
        for gx, x in enumerate(xs):
            if parsed_ignores:
                masked = False
                for ix, iy, iw, ih in parsed_ignores:
                    if ix <= x < ix + iw and iy <= y < iy + ih:
                        masked = True
                        break
                if masked:
                    continue
            off = row_off + x * 3
            if (
                abs(rgb_a[off] - rgb_b[off]) > channel_tolerance
                or abs(rgb_a[off + 1] - rgb_b[off + 1]) > channel_tolerance
                or abs(rgb_a[off + 2] - rgb_b[off + 2]) > channel_tolerance
            ):
                mask[m_row + gx] = 1
                any_changed = True

    if not any_changed:
        return []

    visited = bytearray(gw * gh)
    boxes: list[dict[str, Any]] = []
    for sy in range(gh):
        for sx in range(gw):
            start_idx = sy * gw + sx
            if not mask[start_idx] or visited[start_idx]:
                continue
            stack = [(sx, sy)]
            visited[start_idx] = 1
            min_x = max_x = xs[sx]
            min_y = max_y = ys[sy]
            count = 0
            while stack:
                cx, cy = stack.pop()
                count += 1
                px = xs[cx]
                py = ys[cy]
                if px < min_x:
                    min_x = px
                if px > max_x:
                    max_x = px
                if py < min_y:
                    min_y = py
                if py > max_y:
                    max_y = py
                for dy in (-1, 0, 1):
                    ny = cy + dy
                    if 0 <= ny < gh:
                        n_row = ny * gw
                        for dx in (-1, 0, 1):
                            if dx == 0 and dy == 0:
                                continue
                            nx = cx + dx
                            if 0 <= nx < gw:
                                nidx = n_row + nx
                                if mask[nidx] and not visited[nidx]:
                                    visited[nidx] = 1
                                    stack.append((nx, ny))
            boxes.append(
                {
                    "x": min_x,
                    "y": min_y,
                    "w": max_x - min_x + 1,
                    "h": max_y - min_y + 1,
                    "changed_pixels": count,
                    "reason": "diff_region",
                }
            )

    boxes.sort(key=lambda b: (-b["changed_pixels"], b["y"], b["x"]))
    return boxes[:20]


def run_diff_v2(
    baseline: str,
    candidate: str,
    *,
    channel_tolerance: int = 8,
    max_diff_ratio: float | None = None,
    min_diff_ratio: float | None = None,
    ignore_rects: list[str] | None = None,
    grid: int = 4,
    sample_step: int = 0,
) -> dict[str, Any]:
    report = core.run_diff(
        baseline,
        candidate,
        channel_tolerance=channel_tolerance,
        max_diff_ratio=max_diff_ratio,
        min_diff_ratio=min_diff_ratio,
        ignore_rects=ignore_rects,
        grid=grid,
        sample_step=sample_step,
    )
    report["diff_ratio"] = report["changed_pixel_ratio"]

    if not report.get("dimension_match", True):
        bw, bh = report["baseline_size"]
        diff_bboxes = [
            {"x": 0, "y": 0, "w": bw, "h": bh, "changed_pixels": bw * bh, "reason": "dimension_mismatch"}
        ]
        failing_crops = [{"x": 0, "y": 0, "w": bw, "h": bh, "reason": "dimension_mismatch"}]
    else:
        diff_bboxes = _compute_diff_bboxes(
            baseline,
            candidate,
            channel_tolerance=channel_tolerance,
            ignore_rects=ignore_rects,
            sample_step=sample_step,
        )
        failing_crops = []
        if report["status"] == "fail":
            w, h = report["size"]
            for bb in diff_bboxes:
                failing_crops.append(
                    _clamp_crop(
                        bb["x"],
                        bb["y"],
                        bb["w"],
                        bb["h"],
                        bb["reason"],
                        bound_w=w,
                        bound_h=h,
                        extra={"changed_pixels": bb["changed_pixels"]},
                    )
                )
            if not failing_crops and report.get("changed_bbox"):
                bx, by, bw, bh = report["changed_bbox"]
                failing_crops.append(_clamp_crop(bx, by, bw, bh, "diff_bbox", bound_w=w, bound_h=h))

    report["diff_bboxes"] = diff_bboxes
    report["failing_crops"] = failing_crops
    return report


# ---------------------------------------------------------------------------
# 4. contrast (WCAG 2.1 color contrast ratio CLI)
# ---------------------------------------------------------------------------

def _parse_hex_color(raw: str) -> tuple[str, tuple[int, int, int]]:
    if not isinstance(raw, str):
        raise QcError("E_INVALID_ARGS", f"Color must be a hex string: {raw!r}")
    m = _HEX_COLOR_RE.fullmatch(raw.strip())
    if not m:
        raise QcError("E_INVALID_ARGS", f"Invalid hex color {raw!r} (expected #RGB or #RRGGBB).")
    hex_digits = m.group(1).lower()
    if len(hex_digits) == 3:
        hex_digits = "".join(ch * 2 for ch in hex_digits)
    r = int(hex_digits[0:2], 16)
    g = int(hex_digits[2:4], 16)
    b = int(hex_digits[4:6], 16)
    return f"#{hex_digits}", (r, g, b)


def _wcag_rel_luma(rgb: tuple[int, int, int]) -> float:
    def _chan(v: int) -> float:
        c = v / 255.0
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * _chan(rgb[0]) + 0.7152 * _chan(rgb[1]) + 0.0722 * _chan(rgb[2])


def _wcag_contrast_ratio(fg_rgb: tuple[int, int, int], bg_rgb: tuple[int, int, int]) -> float:
    l1 = _wcag_rel_luma(fg_rgb)
    l2 = _wcag_rel_luma(bg_rgb)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


_CSS_NAMED_COLORS: dict[str, tuple[int, int, int, float]] = {
    "white": (255, 255, 255, 1.0),
    "black": (0, 0, 0, 1.0),
    "transparent": (0, 0, 0, 0.0),
    "red": (255, 0, 0, 1.0),
    "green": (0, 128, 0, 1.0),
    "blue": (0, 0, 255, 1.0),
    "gray": (128, 128, 128, 1.0),
    "grey": (128, 128, 128, 1.0),
    "silver": (192, 192, 192, 1.0),
    "navy": (0, 0, 128, 1.0),
    "yellow": (255, 255, 0, 1.0),
    "orange": (255, 165, 0, 1.0),
    "purple": (128, 0, 128, 1.0),
    "teal": (0, 128, 128, 1.0),
}
_HEX_ANY_RE = re.compile(r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
_RGB_FUNC_RE = re.compile(r"^rgba?\(\s*([^)]+?)\s*\)$", re.IGNORECASE)
_HSL_FUNC_RE = re.compile(r"^hsla?\(\s*([^)]+?)\s*\)$", re.IGNORECASE)
_DATA_THEME_RE = re.compile(r"""\[data-theme\s*=\s*["']?([^"'\]]+)["']?\]""", re.IGNORECASE)
_DATA_UI_THEME_RE = re.compile(r"""\[data-ui-theme\s*=\s*["']?([^"'\]]+)["']?\]""", re.IGNORECASE)
_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)

_BG_PRIMARY_TOKENS = (
    "--bg",
    "--bg-primary",
    "--bg-page",
    "--bg-surface",
    "--surface",
    "--surface-primary",
    "--canvas",
    "--background",
    "--paper-bg",
)
_BG_CARD_TOKENS = ("--bg-card", "--surface-card", "--card-bg", "--bg-elevated", "--surface-elevated")
_TEXT_TOKENS = (
    "--text",
    "--text-primary",
    "--text-secondary",
    "--text-muted",
    "--fg",
    "--fg-primary",
    "--fg-secondary",
    "--fg-muted",
    "--ink",
    "--ink-primary",
    "--ink-secondary",
    "--ink-muted",
    "--color-text",
    "--color-fg",
)
_EXPLICIT_SEMANTIC_PAIRS = (
    ("--accent-fg", "--accent-bg"),
    ("--on-accent", "--accent"),
    ("--accent-text", "--accent-bg"),
    ("--btn-primary-fg", "--btn-primary-bg"),
    ("--button-primary-fg", "--button-primary-bg"),
    ("--primary-fg", "--primary-bg"),
    ("--btn-fg", "--btn-bg"),
    ("--button-fg", "--button-bg"),
    ("--badge-fg", "--badge-bg"),
    ("--pill-fg", "--pill-bg"),
    ("--chip-fg", "--chip-bg"),
    ("--danger-fg", "--danger-bg"),
    ("--error-fg", "--error-bg"),
    ("--success-fg", "--success-bg"),
    ("--warning-fg", "--warning-bg"),
    ("--card-fg", "--card-bg"),
    ("--surface-fg", "--surface-bg"),
)


def _strip_css_comments(css_text: str) -> str:
    return _CSS_COMMENT_RE.sub("", css_text)


def _parse_css_blocks(css_text: str) -> list[tuple[str, str, dict[str, str]]]:
    """Parse CSS blocks into (media_context, selector, declarations) tuples."""
    cleaned = _strip_css_comments(css_text)
    results: list[tuple[str, str, dict[str, str]]] = []
    n = len(cleaned)

    def _parse_decls(body: str) -> dict[str, str]:
        decls: dict[str, str] = {}
        for part in body.split(";"):
            part = part.strip()
            if not part or ":" not in part:
                continue
            prop, val = part.split(":", 1)
            prop_k = prop.strip()
            val_s = re.sub(r"\s*!important\s*$", "", val.strip(), flags=re.IGNORECASE)
            if prop_k and val_s:
                decls[prop_k] = val_s
        return decls

    def _walk(start: int, end: int, media_ctx: str) -> None:
        i = start
        while i < end:
            while i < end and cleaned[i].isspace():
                i += 1
            if i >= end:
                break
            brace = cleaned.find("{", i, end)
            semi = cleaned.find(";", i, end)
            if brace == -1:
                break
            if semi != -1 and semi < brace:
                i = semi + 1
                continue
            header = " ".join(cleaned[i:brace].split())
            depth = 1
            j = brace + 1
            while j < end and depth > 0:
                ch = cleaned[j]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                j += 1
            body_start = brace + 1
            body_end = j - 1 if depth == 0 else end
            if header.startswith("@media"):
                sub_media = f"{media_ctx} & {header}" if media_ctx else header
                _walk(body_start, body_end, sub_media)
            elif header.startswith("@"):
                pass
            else:
                decls = _parse_decls(cleaned[body_start:body_end])
                if decls:
                    for sel in header.split(","):
                        sel_clean = " ".join(sel.split())
                        if sel_clean:
                            results.append((media_ctx, sel_clean, decls))
            i = j

    _walk(0, n, "")
    return results


def _parse_css_alpha(raw: str) -> float | None:
    s = raw.strip()
    if s.endswith("%"):
        try:
            return max(0.0, min(1.0, float(s[:-1]) / 100.0))
        except ValueError:
            return None
    try:
        return max(0.0, min(1.0, float(s)))
    except ValueError:
        return None


def _hsl_to_rgb(h: float, s: float, l: float) -> tuple[int, int, int]:
    h = (h % 360.0) / 360.0
    s = max(0.0, min(1.0, s))
    l = max(0.0, min(1.0, l))
    if s == 0.0:
        v = int(round(l * 255))
        return v, v, v
    q = l * (1.0 + s) if l < 0.5 else l + s - l * s
    p = 2.0 * l - q

    def _hue2rgb(t: float) -> float:
        if t < 0.0:
            t += 1.0
        if t > 1.0:
            t -= 1.0
        if t < 1.0 / 6.0:
            return p + (q - p) * 6.0 * t
        if t < 0.5:
            return q
        if t < 2.0 / 3.0:
            return p + (q - p) * (2.0 / 3.0 - t) * 6.0
        return p

    return (
        int(round(_hue2rgb(h + 1.0 / 3.0) * 255)),
        int(round(_hue2rgb(h) * 255)),
        int(round(_hue2rgb(h - 1.0 / 3.0) * 255)),
    )


def _parse_css_color(raw: str) -> tuple[int, int, int, float] | None:
    s = raw.strip()
    if not s:
        return None
    low = s.lower()
    if low in _CSS_NAMED_COLORS:
        return _CSS_NAMED_COLORS[low]
    m_hex = _HEX_ANY_RE.fullmatch(s)
    if m_hex:
        h = m_hex.group(1)
        if len(h) == 3:
            return int(h[0] * 2, 16), int(h[1] * 2, 16), int(h[2] * 2, 16), 1.0
        if len(h) == 4:
            return int(h[0] * 2, 16), int(h[1] * 2, 16), int(h[2] * 2, 16), int(h[3] * 2, 16) / 255.0
        if len(h) == 6:
            return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), 1.0
        return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), int(h[6:8], 16) / 255.0

    m_rgb = _RGB_FUNC_RE.fullmatch(s)
    if m_rgb:
        inner = m_rgb.group(1).replace("/", " ").replace(",", " ")
        toks = [t for t in inner.split() if t]
        if len(toks) in (3, 4):
            try:
                rgb_vals = []
                for t in toks[:3]:
                    if t.endswith("%"):
                        rgb_vals.append(int(round(max(0.0, min(100.0, float(t[:-1]))) * 2.55)))
                    else:
                        rgb_vals.append(int(round(max(0.0, min(255.0, float(t))))))
                alpha = _parse_css_alpha(toks[3]) if len(toks) == 4 else 1.0
                if alpha is not None:
                    return rgb_vals[0], rgb_vals[1], rgb_vals[2], alpha
            except ValueError:
                return None

    m_hsl = _HSL_FUNC_RE.fullmatch(s)
    if m_hsl:
        inner = m_hsl.group(1).replace("/", " ").replace(",", " ")
        toks = [t for t in inner.split() if t]
        if len(toks) in (3, 4):
            try:
                h_str = toks[0].lower().replace("deg", "")
                h_val = float(h_str)
                s_val = float(toks[1].rstrip("%")) / 100.0
                l_val = float(toks[2].rstrip("%")) / 100.0
                alpha = _parse_css_alpha(toks[3]) if len(toks) == 4 else 1.0
                if alpha is not None:
                    r, g, b = _hsl_to_rgb(h_val, s_val, l_val)
                    return r, g, b, alpha
            except ValueError:
                return None
    return None


def _composite_rgba(fg: tuple[int, int, int, float], bg_rgb: tuple[int, int, int]) -> tuple[int, int, int]:
    a = fg[3]
    if a >= 0.999:
        return fg[0], fg[1], fg[2]
    return (
        int(round(fg[0] * a + bg_rgb[0] * (1.0 - a))),
        int(round(fg[1] * a + bg_rgb[1] * (1.0 - a))),
        int(round(fg[2] * a + bg_rgb[2] * (1.0 - a))),
    )


def _rgb_to_hex(rgb: tuple[int, int, int]) -> str:
    return f"#{rgb[0]:02x}{rgb[1]:02x}{rgb[2]:02x}"


def _split_var_args(content: str) -> tuple[str, str | None]:
    depth = 0
    for idx, ch in enumerate(content):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            return content[:idx].strip(), content[idx + 1 :].strip()
    return content.strip(), None


def _resolve_css_value(
    raw: str,
    theme_vars: dict[str, str],
    *,
    seen: frozenset[str] = frozenset(),
) -> tuple[str | None, list[str], list[str]]:
    """Resolve nested var(--x[, fallback]). Returns (resolved_str_or_None, missing_vars, fallback_vars)."""
    val = raw.strip()
    missing_vars: list[str] = []
    fallback_vars: list[str] = []

    if "var(" not in val:
        return val, missing_vars, fallback_vars

    out: list[str] = []
    i = 0
    n = len(val)
    while i < n:
        idx = val.find("var(", i)
        if idx == -1:
            out.append(val[i:])
            break
        out.append(val[i:idx])
        depth = 1
        j = idx + 4
        while j < n and depth > 0:
            if val[j] == "(":
                depth += 1
            elif val[j] == ")":
                depth -= 1
            j += 1
        if depth != 0:
            return None, missing_vars + ["<malformed_var>"], fallback_vars
        inner = val[idx + 4 : j - 1]
        var_name, fallback = _split_var_args(inner)
        if not var_name.startswith("--") or var_name in seen:
            return None, missing_vars + [var_name or "<cycle>"], fallback_vars
        if var_name in theme_vars:
            sub_val, sub_miss, sub_fb = _resolve_css_value(
                theme_vars[var_name], theme_vars, seen=seen | {var_name}
            )
            missing_vars.extend(sub_miss)
            fallback_vars.extend(sub_fb)
            if sub_val is None:
                if fallback is not None:
                    fb_val, fb_miss, fb_fb = _resolve_css_value(fallback, theme_vars, seen=seen | {var_name})
                    missing_vars.extend(fb_miss)
                    fallback_vars.extend([var_name] + fb_fb)
                    if fb_val is None:
                        return None, missing_vars, fallback_vars
                    out.append(fb_val)
                else:
                    return None, missing_vars, fallback_vars
            else:
                out.append(sub_val)
        elif fallback is not None:
            fb_val, fb_miss, fb_fb = _resolve_css_value(fallback, theme_vars, seen=seen | {var_name})
            missing_vars.extend(fb_miss)
            fallback_vars.extend([var_name] + fb_fb)
            if fb_val is None:
                return None, missing_vars, fallback_vars
            out.append(fb_val)
        else:
            missing_vars.append(var_name)
            return None, missing_vars, fallback_vars
        i = j

    return "".join(out).strip(), missing_vars, fallback_vars


_DEFAULT_QR_FRAME_SELECTORS: tuple[str, ...] = (
    ".qr-frame",
    ".qr-code",
    ".qr-box",
    "[data-qr-frame]",
    ".pob-qr-frame",
)


def _match_qr_selector(selector: str, qr_selectors: tuple[str, ...]) -> str | None:
    """Return the matched QR frame selector token if selector targets a QR frame."""
    for tok in qr_selectors:
        if not tok:
            continue
        if tok[-1].isalnum() or tok[-1] in "_-":
            if re.search(re.escape(tok) + r"(?![A-Za-z0-9_-])", selector):
                return tok
        elif tok in selector:
            return tok
    return None


def _classify_theme_scope(
    media_ctx: str,
    selector: str,
    qr_selectors: tuple[str, ...] = _DEFAULT_QR_FRAME_SELECTORS,
) -> tuple[str | None, str | None, str | None]:
    """Return (data_theme, data_ui_theme, matched_qr_selector) for a CSS selector."""
    matched_qr = _match_qr_selector(selector, qr_selectors)
    m_dt = _DATA_THEME_RE.search(selector)
    dt = m_dt.group(1).strip().lower() if m_dt else None
    if dt is None and "prefers-color-scheme" in media_ctx.lower() and "dark" in media_ctx.lower():
        dt = "dark"
    m_ui = _DATA_UI_THEME_RE.search(selector)
    ui = m_ui.group(1).strip().lower() if m_ui else None
    return dt, ui, matched_qr


def run_css_theme_matrix_contrast(
    css_files: list[str],
    *,
    min_ratio: float = 4.5,
    qr_selectors: list[str] | None = None,
) -> dict[str, Any]:
    if not css_files:
        raise QcError("E_INVALID_ARGS", "--css-theme-matrix requires at least one CSS file.")
    if not (1.0 <= min_ratio <= 21.0):
        raise QcError("E_INVALID_ARGS", f"--min-ratio must be within [1.0, 21.0]: {min_ratio}")

    custom_qr: list[str] = []
    for raw_sel in qr_selectors or []:
        cleaned = str(raw_sel).strip()
        if not cleaned:
            raise QcError("E_INVALID_ARGS", "--qr-selector must be a non-empty CSS selector.")
        if cleaned not in custom_qr:
            custom_qr.append(cleaned)
    active_qr_selectors = tuple(custom_qr + [s for s in _DEFAULT_QR_FRAME_SELECTORS if s not in custom_qr])

    resolved_files = [
        core.validate_input_path(fp, expect_dir=False, max_bytes=core.MAX_JSON_BYTES)
        for fp in css_files
    ]
    blocks: list[tuple[str, str, dict[str, str]]] = []
    for fp in resolved_files:
        try:
            text = fp.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise QcError("E_IO", f"Failed to read CSS file {fp.name}: {exc}") from exc
        blocks.extend(_parse_css_blocks(text))

    base_vars: dict[str, str] = {}
    dt_vars: dict[str, dict[str, str]] = {}
    ui_vars: dict[str, dict[str, str]] = {}
    combo_vars: dict[tuple[str, str], dict[str, str]] = {}
    qr_rules_by_sel: dict[str, list[tuple[str | None, str | None, dict[str, str]]]] = {}

    for media_ctx, selector, decls in blocks:
        dt, ui, matched_qr = _classify_theme_scope(media_ctx, selector, active_qr_selectors)
        custom_props = {k: v for k, v in decls.items() if k.startswith("--")}
        if matched_qr is not None:
            qr_rules_by_sel.setdefault(matched_qr, []).append((dt, ui, decls))
        if custom_props:
            is_root_like = any(
                tok in selector for tok in (":root", "html", "body", "[data-theme", "[data-ui-theme")
            )
            if dt and ui:
                combo_vars.setdefault((dt, ui), {}).update(custom_props)
            elif dt:
                dt_vars.setdefault(dt, {}).update(custom_props)
            elif ui:
                ui_vars.setdefault(ui, {}).update(custom_props)
            elif is_root_like:
                base_vars.update(custom_props)

    theme_matrix: list[tuple[str, str | None, str | None, dict[str, str]]] = []
    theme_matrix.append(("default", None, None, dict(base_vars)))

    all_dts = sorted(set(dt_vars.keys()) | {k[0] for k in combo_vars.keys()})
    all_uis = sorted(set(ui_vars.keys()) | {k[1] for k in combo_vars.keys()})

    for dt in all_dts:
        merged = dict(base_vars)
        merged.update(dt_vars.get(dt, {}))
        theme_matrix.append((f"theme:{dt}", dt, None, merged))
    for ui in all_uis:
        merged = dict(base_vars)
        merged.update(ui_vars.get(ui, {}))
        theme_matrix.append((f"ui:{ui}", None, ui, merged))
    for dt in all_dts:
        for ui in all_uis:
            merged = dict(base_vars)
            merged.update(ui_vars.get(ui, {}))
            merged.update(dt_vars.get(dt, {}))
            merged.update(combo_vars.get((dt, ui), {}))
            theme_matrix.append((f"theme:{dt}+ui:{ui}", dt, ui, merged))

    results: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []
    qr_frame_checks = 0

    for theme_name, dt, ui, tvars in theme_matrix:
        # 1. Check all custom props for undefined var(--...) with no fallback or cycle
        resolved_colors: dict[str, tuple[int, int, int, float]] = {}
        unresolved_tokens: set[str] = set()
        for prop, raw_val in sorted(tvars.items()):
            res_str, missing, _fallbacks = _resolve_css_value(raw_val, tvars)
            if res_str is None:
                unresolved_tokens.add(prop)
                violations.append(
                    {
                        "rule": "undefined_css_var",
                        "theme": theme_name,
                        "token": prop,
                        "missing_vars": missing,
                        "message": f"[{theme_name}] {prop}: unresolved CSS var(s) {', '.join(missing)}",
                    }
                )
                continue
            parsed = _parse_css_color(res_str)
            if parsed is not None:
                resolved_colors[prop] = parsed

        # Build candidate semantic pairs for this theme
        candidate_pairs: list[tuple[str, str, str]] = []
        primary_bg_tok = next((t for t in _BG_PRIMARY_TOKENS if t in resolved_colors), None)
        card_bg_toks = [t for t in _BG_CARD_TOKENS if t in resolved_colors and t != primary_bg_tok]

        if primary_bg_tok is not None:
            for txt_tok in _TEXT_TOKENS:
                if txt_tok in resolved_colors:
                    candidate_pairs.append((f"{theme_name}:{txt_tok}/{primary_bg_tok}", txt_tok, primary_bg_tok))
            for card_bg in card_bg_toks:
                for txt_tok in ("--text", "--text-primary", "--text-muted", "--fg", "--fg-primary", "--ink"):
                    if txt_tok in resolved_colors:
                        candidate_pairs.append((f"{theme_name}:{txt_tok}/{card_bg}", txt_tok, card_bg))

        for fg_tok, bg_tok in _EXPLICIT_SEMANTIC_PAIRS:
            if fg_tok in resolved_colors and bg_tok in resolved_colors:
                candidate_pairs.append((f"{theme_name}:{fg_tok}/{bg_tok}", fg_tok, bg_tok))

        # Generic --<prefix>-fg / --<prefix>-text paired with --<prefix>-bg / --<prefix>-surface
        for tok in sorted(resolved_colors.keys()):
            for suffix in ("-fg", "-text"):
                if tok.endswith(suffix):
                    prefix = tok[: -len(suffix)]
                    for bg_suf in ("-bg", "-surface"):
                        bg_cand = prefix + bg_suf
                        if bg_cand in resolved_colors:
                            candidate_pairs.append((f"{theme_name}:{tok}/{bg_cand}", tok, bg_cand))

        seen_pairs: set[tuple[str, str]] = set()
        fallback_canvas = (15, 23, 42) if dt == "dark" else (255, 255, 255)
        if primary_bg_tok is not None:
            fallback_canvas = _composite_rgba(resolved_colors[primary_bg_tok], fallback_canvas)

        for pair_id, fg_tok, bg_tok in candidate_pairs:
            if (fg_tok, bg_tok) in seen_pairs:
                continue
            seen_pairs.add((fg_tok, bg_tok))
            bg_rgb = _composite_rgba(resolved_colors[bg_tok], fallback_canvas)
            fg_rgb = _composite_rgba(resolved_colors[fg_tok], bg_rgb)
            ratio = _wcag_contrast_ratio(fg_rgb, bg_rgb)
            ratio_r = round(ratio, 2)
            passed = ratio >= min_ratio
            fg_hex = _rgb_to_hex(fg_rgb)
            bg_hex = _rgb_to_hex(bg_rgb)
            results.append(
                {
                    "id": pair_id,
                    "theme": theme_name,
                    "fg_token": fg_tok,
                    "bg_token": bg_tok,
                    "fg": fg_hex,
                    "bg": bg_hex,
                    "ratio": ratio_r,
                    "aa_normal": ratio >= 4.5,
                    "aa_large": ratio >= 3.0,
                    "aaa_normal": ratio >= 7.0,
                    "aaa_large": ratio >= 4.5,
                    "passed": passed,
                }
            )
            if not passed:
                violations.append(
                    {
                        "rule": "contrast_below_min",
                        "id": pair_id,
                        "theme": theme_name,
                        "fg_token": fg_tok,
                        "bg_token": bg_tok,
                        "fg": fg_hex,
                        "bg": bg_hex,
                        "ratio": ratio_r,
                        "min_ratio": min_ratio,
                        "message": f"{pair_id} ({fg_hex} on {bg_hex}) ratio={ratio_r:.2f} < {min_ratio:.2f}",
                    }
                )

        # 2. Enforce QR frame light-surface rule across every resolved theme
        for qr_sel, qr_rules in qr_rules_by_sel.items():
            qr_frame_checks += 1
            eff_qr_decls: dict[str, str] = {}
            for q_dt, q_ui, q_decls in qr_rules:
                if (q_dt is None or q_dt == dt) and (q_ui is None or q_ui == ui):
                    eff_qr_decls.update(q_decls)
            raw_qr_bg = eff_qr_decls.get("background-color") or eff_qr_decls.get("background")
            raw_qr_fg = eff_qr_decls.get("color")

            qr_bg_rgb: tuple[int, int, int] | None = None
            if raw_qr_bg is not None:
                res_bg, miss_bg, _ = _resolve_css_value(raw_qr_bg, tvars)
                if res_bg is None:
                    violations.append(
                        {
                            "rule": "undefined_css_var",
                            "theme": theme_name,
                            "selector": qr_sel,
                            "missing_vars": miss_bg,
                            "message": f"[{theme_name}] {qr_sel} background unresolved: {', '.join(miss_bg)}",
                        }
                    )
                else:
                    parsed_bg = _parse_css_color(res_bg.split()[0])
                    if parsed_bg is not None:
                        qr_bg_rgb = _composite_rgba(parsed_bg, fallback_canvas)
            else:
                qr_bg_rgb = fallback_canvas

            if qr_bg_rgb is not None:
                qr_luma = _wcag_rel_luma(qr_bg_rgb)
                qr_ink_rgb = (0, 0, 0)
                if raw_qr_fg is not None:
                    res_fg, miss_fg, _ = _resolve_css_value(raw_qr_fg, tvars)
                    if res_fg is None:
                        violations.append(
                            {
                                "rule": "undefined_css_var",
                                "theme": theme_name,
                                "selector": qr_sel,
                                "missing_vars": miss_fg,
                                "message": f"[{theme_name}] {qr_sel} color unresolved: {', '.join(miss_fg)}",
                            }
                        )
                    else:
                        parsed_fg = _parse_css_color(res_fg)
                        if parsed_fg is not None:
                            qr_ink_rgb = _composite_rgba(parsed_fg, qr_bg_rgb)
                qr_ratio_dark = _wcag_contrast_ratio((0, 0, 0), qr_bg_rgb)
                qr_ratio_fg = _wcag_contrast_ratio(qr_ink_rgb, qr_bg_rgb)
                qr_bg_hex = _rgb_to_hex(qr_bg_rgb)
                qr_fg_hex = _rgb_to_hex(qr_ink_rgb)
                qr_ok = qr_luma >= 0.7 and qr_ratio_dark >= min_ratio and qr_ratio_fg >= min_ratio
                results.append(
                    {
                        "id": f"{theme_name}:{qr_sel}",
                        "theme": theme_name,
                        "selector": qr_sel,
                        "fg": qr_fg_hex,
                        "bg": qr_bg_hex,
                        "ratio": round(min(qr_ratio_dark, qr_ratio_fg), 2),
                        "bg_relative_luminance": round(qr_luma, 4),
                        "passed": qr_ok,
                    }
                )
                if not qr_ok:
                    violations.append(
                        {
                            "rule": "qr_frame_light_surface_violation",
                            "theme": theme_name,
                            "selector": qr_sel,
                            "fg": qr_fg_hex,
                            "bg": qr_bg_hex,
                            "bg_relative_luminance": round(qr_luma, 4),
                            "ratio": round(min(qr_ratio_dark, qr_ratio_fg), 2),
                            "min_ratio": min_ratio,
                            "message": (
                                f"[{theme_name}] {qr_sel} must maintain a light surface "
                                f"(bg={qr_bg_hex}, luma={qr_luma:.3f}, contrast={min(qr_ratio_dark, qr_ratio_fg):.2f})"
                            ),
                        }
                    )

    return {
        "status": "fail" if violations else "pass",
        "command": "contrast",
        "mode": "css_theme_matrix",
        "css_files": [fp.name for fp in resolved_files],
        "themes_checked": len(theme_matrix),
        "themes": [t[0] for t in theme_matrix],
        "qr_frame_checks": qr_frame_checks,
        "checked_count": len(results),
        "failed_count": len(violations),
        "min_ratio": min_ratio,
        "pairs": results,
        "violations_count": len(violations),
        "violations": violations,
    }


def run_contrast(
    *,
    fg: str | None = None,
    bg: str | None = None,
    pairs_file: str | None = None,
    css_theme_matrix: list[str] | None = None,
    min_ratio: float | None = None,
    qr_selectors: list[str] | None = None,
) -> dict[str, Any]:
    if css_theme_matrix:
        if fg is not None or bg is not None or pairs_file is not None:
            raise QcError(
                "E_INVALID_ARGS",
                "--css-theme-matrix cannot be combined with --fg/--bg or --pairs-file.",
            )
        return run_css_theme_matrix_contrast(
            css_theme_matrix,
            min_ratio=4.5 if min_ratio is None else min_ratio,
            qr_selectors=qr_selectors,
        )
    if min_ratio is not None and not (1.0 <= min_ratio <= 21.0):
        raise QcError("E_INVALID_ARGS", f"--min-ratio must be within [1.0, 21.0]: {min_ratio}")

    raw_pairs: list[dict[str, Any]] = []
    if fg is not None or bg is not None:
        if not fg or not bg:
            raise QcError("E_INVALID_ARGS", "Both --fg and --bg are required for single-pair contrast checks.")
        raw_pairs.append({"id": "pair_0", "fg": fg, "bg": bg})

    if pairs_file is not None:
        pf = core.validate_input_path(pairs_file, expect_dir=False, max_bytes=core.MAX_JSON_BYTES)
        try:
            doc = json.loads(pf.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise QcError("E_INVALID_JSON", f"Failed to parse --pairs-file JSON: {exc}") from exc
        entries = doc.get("pairs") if isinstance(doc, dict) else doc
        if not isinstance(entries, list) or not entries:
            raise QcError("E_INVALID_JSON", "--pairs-file must contain a non-empty list of {fg, bg} objects.")
        for idx, item in enumerate(entries):
            if not isinstance(item, dict) or "fg" not in item or "bg" not in item:
                raise QcError("E_INVALID_ARGS", f"Pair entry #{idx} must be an object with 'fg' and 'bg'.")
            raw_pairs.append(
                {
                    "id": str(item.get("id") or item.get("name") or f"pair_{idx}"),
                    "fg": item["fg"],
                    "bg": item["bg"],
                    "min_ratio": item.get("min_ratio"),
                    "large_text": bool(item.get("large_text", False)),
                }
            )

    if not raw_pairs:
        raise QcError("E_INVALID_ARGS", "contrast requires --fg/--bg or --pairs-file.")

    results: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []
    for item in raw_pairs:
        fg_hex, fg_rgb = _parse_hex_color(str(item["fg"]))
        bg_hex, bg_rgb = _parse_hex_color(str(item["bg"]))
        ratio = _wcag_contrast_ratio(fg_rgb, bg_rgb)
        ratio_r = round(ratio, 2)
        aa_normal = ratio >= 4.5
        aa_large = ratio >= 3.0
        aaa_normal = ratio >= 7.0
        aaa_large = ratio >= 4.5

        item_min = item.get("min_ratio")
        gate = float(item_min) if item_min is not None else min_ratio
        passed = True if gate is None else (ratio >= gate)
        if not passed:
            violations.append(
                {
                    "rule": "contrast_below_min",
                    "id": item["id"],
                    "fg": fg_hex,
                    "bg": bg_hex,
                    "ratio": ratio_r,
                    "min_ratio": gate,
                    "message": f"{item['id']} ({fg_hex} on {bg_hex}) ratio={ratio_r:.2f} < {gate:.2f}",
                }
            )
        results.append(
            {
                "id": item["id"],
                "fg": fg_hex,
                "bg": bg_hex,
                "ratio": ratio_r,
                "aa_normal": aa_normal,
                "aa_large": aa_large,
                "aaa_normal": aaa_normal,
                "aaa_large": aaa_large,
                "passed": passed,
            }
        )

    out: dict[str, Any] = {
        "status": "fail" if violations else "pass",
        "command": "contrast",
        "checked_count": len(results),
        "failed_count": len(violations),
        "min_ratio": min_ratio,
        "pairs": results,
        "violations_count": len(violations),
        "violations": violations,
    }
    if len(results) == 1:
        only = results[0]
        out.update(
            {
                "fg": only["fg"],
                "bg": only["bg"],
                "ratio": only["ratio"],
                "aa_normal": only["aa_normal"],
                "aa_large": only["aa_large"],
                "aaa_normal": only["aaa_normal"],
                "aaa_large": only["aaa_large"],
            }
        )
    return out


# ---------------------------------------------------------------------------
# 5. replay (extends core replay with Antigravity `media` image arrays)
# ---------------------------------------------------------------------------

def _media_item_key(item: dict[str, Any]) -> tuple[str, str] | None:
    mime = str(item.get("mime_type") or item.get("mimeType") or "").lower()
    raw_uri = str(item.get("uri") or item.get("path") or item.get("url") or "").strip()
    is_image = mime.startswith("image/") or bool(raw_uri and core._IMAGE_EXT_RE.search(raw_uri))
    if not is_image:
        return None
    if raw_uri.startswith("data:"):
        digest = hashlib.sha256(raw_uri.encode("utf-8", errors="ignore")).hexdigest()[:12]
        return f"data_image_{digest}", f"data:{mime or 'image/*'};sha256={digest}"
    if raw_uri:
        parsed = urlparse(raw_uri)
        p_str = parsed.path if parsed.scheme == "file" else raw_uri
        cleaned = core._clean_path_str(p_str)
        return Path(cleaned).name or cleaned, cleaned
    return f"media_{mime or 'image'}", mime or "image"


def run_replay_v2(
    inputs: list[str],
    *,
    max_visual_reads: int | None = None,
    max_duplicate_images: int | None = None,
    max_ad_hoc_probes: int | None = None,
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
        core.validate_input_path(raw, expect_dir=False, max_bytes=core.MAX_REPLAY_BYTES)
        for raw in inputs
    ]

    total_lines = 0
    parsed_events = 0
    malformed_lines = 0
    tool_counts: Counter[str] = Counter()
    image_counts: Counter[str] = Counter()
    probe_cmd_counts: Counter[str] = Counter()
    probe_categories: dict[str, int] = {name: 0 for name, _ in core._PROBE_CATEGORY_PATTERNS}
    image_reads = 0
    image_attachments = 0
    media_images = 0
    screenshot_commands = 0
    ad_hoc_probe_commands = 0
    visual_samples: list[str] = []
    probe_samples: list[str] = []

    def _rec_vis(tag: str, val: str) -> None:
        if len(visual_samples) < 10:
            visual_samples.append(core.redact_text(f"{tag}: {val}")[:160])

    def _rec_probe(cat: str, cmd: str) -> None:
        if len(probe_samples) < 10:
            probe_samples.append(core.redact_text(f"[{cat}] {cmd.strip()}")[:160])

    def _inspect_event(obj: Any) -> None:
        nonlocal image_reads, image_attachments, media_images, screenshot_commands, ad_hoc_probe_commands
        if not isinstance(obj, dict):
            return

        media = obj.get("media")
        if isinstance(media, list):
            for mitem in media:
                if isinstance(mitem, dict):
                    mk = _media_item_key(mitem)
                    if mk is not None:
                        key_name, disp = mk
                        media_images += 1
                        image_counts[key_name] += 1
                        _rec_vis("media", disp)

        attachments = obj.get("attachments")
        if isinstance(attachments, list):
            for att in attachments:
                if isinstance(att, str):
                    cleaned = core._clean_path_str(att)
                    if core._IMAGE_EXT_RE.search(cleaned):
                        image_attachments += 1
                        image_counts[Path(cleaned).name] += 1
                        _rec_vis("attachment", cleaned)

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
            args = core._unwrap_tool_args(
                tc.get("args") or tc.get("arguments") or tc.get("input") or tc.get("parameters")
            )
            if not isinstance(args, dict):
                continue

            raw_path = args.get("Path") or args.get("path") or args.get("AbsolutePath")
            if isinstance(raw_path, str):
                cleaned_p = core._clean_path_str(raw_path)
                if core._IMAGE_EXT_RE.search(cleaned_p):
                    image_reads += 1
                    image_counts[Path(cleaned_p).name] += 1
                    _rec_vis(tname, cleaned_p)

            raw_cmd = args.get("CommandLine") or args.get("command") or args.get("cmd")
            if isinstance(raw_cmd, str) and raw_cmd.strip():
                cmd_s = core._clean_path_str(raw_cmd)
                if core._SCREENSHOT_CMD_RE.search(cmd_s):
                    screenshot_commands += 1
                    _rec_vis("screenshot_cmd", cmd_s)
                matched_cats = [cname for cname, pat in core._PROBE_CATEGORY_PATTERNS if pat.search(cmd_s)]
                if matched_cats:
                    ad_hoc_probe_commands += 1
                    for cname in matched_cats:
                        probe_categories[cname] += 1
                    norm_cmd = re.sub(r"\s+", " ", core.redact_text(cmd_s)).strip()[:140]
                    probe_cmd_counts[norm_cmd] += 1
                    _rec_probe(matched_cats[0], cmd_s)

    for fp in resolved_files:
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise QcError("E_IO", f"Unable to read replay file {fp.name}: {exc}") from exc

        if fp.suffix.lower() == ".json":
            total_lines += len(text.splitlines())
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
    total_visual_events = image_reads + image_attachments + media_images + screenshot_commands
    estimated_saved = max(0, (image_reads + image_attachments + media_images) * 19800)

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
            "media_images": media_images,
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
# CLI Entrypoint
# ---------------------------------------------------------------------------

class _QcArgumentParser(argparse.ArgumentParser):
    """Ensure invalid CLI flags exit with EXIT_ERROR (1), never EXIT_VIOLATION (2)."""

    def error(self, message: str) -> Any:  # type: ignore[override]
        raise QcError("E_INVALID_ARGS", message)


def build_parser() -> argparse.ArgumentParser:
    parser = _QcArgumentParser(
        prog="visual_diff_qc.py",
        description="Deterministic stdlib --json visual regression, layout geometry, WCAG contrast, and replay QC CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect screenshot(s) for size, safe margins, blank/duplicate frames, OLED contrast, and regions.")
    p_ins.add_argument("--target", required=True, help="Image file or directory path.")
    p_ins.add_argument("--glob", default="*.png", help="Glob pattern when --target is a directory (default: *.png).")
    p_ins.add_argument("--expect-size", default=None, help="Expected WxH dimensions (e.g. 390x844).")
    p_ins.add_argument("--size-tolerance", type=int, default=0, help="Allowed pixel delta for --expect-size.")
    p_ins.add_argument("--min-bytes", type=int, default=64, help="Minimum file size in bytes.")
    p_ins.add_argument("--max-solid-ratio", type=float, default=0.985, help="Maximum dominant color ratio before flagging blank screen.")
    p_ins.add_argument("--min-luma-std", type=float, default=2.0, help="Minimum luminance standard deviation (0-255).")
    p_ins.add_argument("--min-contrast", type=float, default=None, help="Minimum WCAG p95/p05 contrast ratio.")
    p_ins.add_argument("--min-edge-density", type=float, default=None, help="Minimum edge gradient density.")
    p_ins.add_argument("--safe-margin", default=None, help="Safe margin strips 'top,right,bottom,left' (px or 0..1 normalized).")
    p_ins.add_argument("--safe-margin-max-edge-density", type=float, default=0.05, help="Max allowed edge density inside safe margin.")
    p_ins.add_argument("--safe-margin-max-nonbg-ratio", type=float, default=0.15, help="Max allowed non-dominant color ratio inside safe margin.")
    p_ins.add_argument("--region", action="append", default=[], help="Named region 'name:x,y,w,h' (pixel or 0..1 normalized).")
    p_ins.add_argument("--sample-step", type=int, default=0, help="Pixel stride (0=auto <=65k samples, 1=exact full scan).")
    p_ins.add_argument("--flag-duplicates", action="store_true", help="Fail if identical frame hashes repeat in a directory batch.")
    p_ins.add_argument("--check-alpha", action="store_true", help="Explicitly inspect PNG alpha channel metrics.")
    p_ins.add_argument("--require-alpha", action="store_true", help="Fail if the image lacks an alpha channel (or tRNS transparency).")
    p_ins.add_argument("--expect-opaque-bg", action="store_true", help="Fail on transparent border bleed, interior alpha holes, or transparency.")
    p_ins.add_argument("--max-transparent-ratio", type=float, default=None, help="Fail if transparent pixel ratio exceeds threshold (0.0-1.0).")
    p_ins.add_argument("--forbid-alpha-holes", action="store_true", help="Fail if alpha==0 holes are enclosed inside alpha_bbox.")
    p_ins.add_argument("--grid-step", type=int, default=None, help="Require image size and content bbox aligned to N-pixel grid.")
    p_ins.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_lay = sub.add_parser("layout", help="Check element overlap, clipping, safe margins, grid alignment, HUD occlusion, and touch targets.")
    p_lay.add_argument("--input", required=True, help="Path to JSON layout snapshot.")
    p_lay.add_argument("--viewport", default=None, help="Viewport WxH override (defaults to JSON root viewport/bounds).")
    p_lay.add_argument("--tolerance-px", type=float, default=1.0, help="Allowed overflow tolerance in pixels.")
    p_lay.add_argument("--safe-margin", default=None, help="Safe margin inset 'top,right,bottom,left' (px or 0..1 normalized).")
    p_lay.add_argument("--grid-step", type=int, default=None, help="Require visible node x,y,w,h aligned to N-pixel grid.")
    p_lay.add_argument("--hud-rect", action="append", default=[], help="HUD occlusion rect 'x,y,w,h' (repeatable).")
    p_lay.add_argument("--playable-rect", action="append", default=[], help="Playable/content zone rect 'x,y,w,h' (repeatable).")
    p_lay.add_argument("--min-target-px", type=float, default=24.0, help="Minimum interactive target width/height (alias: --min-touch-px).")
    p_lay.add_argument("--min-touch-px", dest="min_touch_px", type=float, default=None, help="Minimum interactive touch target size in px.")
    p_lay.add_argument("--max-overlap-ratio", type=float, default=0.15, help="Maximum allowed leaf sibling overlap ratio.")
    p_lay.add_argument("--require-label", action="append", default=[], help="Required visible label substring (repeatable).")
    p_lay.add_argument("--flag-ellipsis", action="store_true", help="Flag visible labels ending with '...' or ellipsis.")
    p_lay.add_argument("--min-confidence", type=float, default=None, help="Minimum OCR node confidence in [0.0, 1.0].")
    p_lay.add_argument("--check-modal-stack", action="store_true", help="Flag overlapping independent modals/popovers and modal viewport clipping.")
    p_lay.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_ms = sub.add_parser("modal-stack", help="Check visible overlay/modal/popover rects for simultaneous overlap and viewport clipping.")
    p_ms.add_argument("--input", required=True, help="Path to JSON list/object of visible overlay rects or UI tree nodes.")
    p_ms.add_argument("--viewport", default=None, help="Viewport WxH override (defaults to JSON root viewport/bounds).")
    p_ms.add_argument("--tolerance-px", type=float, default=1.0, help="Allowed viewport overflow tolerance in pixels.")
    p_ms.add_argument("--max-overlap-px", type=float, default=0.0, help="Maximum tolerated overlap width/height in pixels (default: 0.0).")
    p_ms.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_diff = sub.add_parser("diff", help="Pixel diff baseline vs candidate with ignore rects, RMSE/PSNR, and failing_crops.")
    p_diff.add_argument("--baseline", required=True, help="Baseline image path.")
    p_diff.add_argument("--candidate", required=True, help="Candidate image path.")
    p_diff.add_argument("--channel-tolerance", type=int, default=8, help="Max per-channel delta treated as unchanged (0-255).")
    p_diff.add_argument("--max-diff-ratio", type=float, default=None, help="Fail if changed pixel ratio exceeds this bound.")
    p_diff.add_argument("--min-diff-ratio", type=float, default=None, help="Fail if changed pixel ratio is below this bound.")
    p_diff.add_argument("--ignore-rect", action="append", default=[], help="Mask dynamic rect 'x,y,w,h' (repeatable).")
    p_diff.add_argument("--grid", type=int, default=4, help="NxN coarse hotspot grid size (default: 4).")
    p_diff.add_argument("--sample-step", type=int, default=0, help="Pixel stride (0=auto, 1=exact).")
    p_diff.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_con = sub.add_parser("contrast", help="Calculate WCAG 2.1 contrast ratio for --fg/--bg, --pairs-file JSON, or --css-theme-matrix CSS.")
    p_con.add_argument("--fg", default=None, help="Foreground hex color (e.g. #111827 or #333).")
    p_con.add_argument("--bg", default=None, help="Background hex color (e.g. #ffffff or #fff).")
    p_con.add_argument("--pairs-file", default=None, help="JSON file containing a list of {fg, bg} pairs.")
    p_con.add_argument(
        "--css-theme-matrix",
        nargs="+",
        action="extend",
        default=[],
        help="One or more CSS files to audit across multi-theme custom properties and QR frame light-surface rules.",
    )
    p_con.add_argument(
        "--qr-selector",
        action="append",
        default=[],
        help="Custom CSS selector(s) to enforce QR light-surface contrast under --css-theme-matrix (repeatable; defaults: .qr-frame, .qr-code, .qr-box, [data-qr-frame], .pob-qr-frame).",
    )
    p_con.add_argument("--min-ratio", type=float, default=None, help="Fail with exit 2 if any pair ratio < threshold (default 4.5 for CSS matrix).")
    p_con.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_rep = sub.add_parser("replay", help="Offline analysis of JSONL/JSON session logs for visual reads, media images, and duplicates.")
    p_rep.add_argument("--input", action="append", default=[], required=True, help="Session/transcript JSONL or audit JSON path (repeatable).")
    p_rep.add_argument("--max-visual-reads", type=int, default=None, help="Fail if total visual events exceed this bound.")
    p_rep.add_argument("--max-duplicate-images", type=int, default=None, help="Fail if repeated reads of the same image exceed this bound.")
    p_rep.add_argument("--max-ad-hoc-probes", type=int, default=None, help="Fail if ad-hoc command/log probes exceed this bound.")
    p_rep.add_argument("--json", action="store_true", help="Emit structured JSON output.")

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

    p_ste = sub.add_parser("suite", help="Execute a declarative JSON QC suite combining checks.")
    p_ste.add_argument("--config", required=True, help="Path to suite JSON config.")
    p_ste.add_argument("--base-dir", default=None, help="Base directory for relative paths (default: config parent).")
    p_ste.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in raw_argv
    cmd_hint = raw_argv[0] if raw_argv and not raw_argv[0].startswith("-") else "qc"
    parser = build_parser()

    try:
        args = parser.parse_args(raw_argv)
        as_json = bool(getattr(args, "json", as_json))
        cmd_hint = str(args.command)
        if args.command == "inspect":
            report = run_inspect_v2(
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
                safe_margin=args.safe_margin,
                safe_margin_max_edge_density=args.safe_margin_max_edge_density,
                safe_margin_max_nonbg_ratio=args.safe_margin_max_nonbg_ratio,
                check_alpha=args.check_alpha,
                require_alpha=args.require_alpha,
                expect_opaque_bg=args.expect_opaque_bg,
                max_transparent_ratio=args.max_transparent_ratio,
                forbid_alpha_holes=args.forbid_alpha_holes,
                grid_step=args.grid_step,
            )
        elif args.command == "layout":
            eff_touch = args.min_touch_px if args.min_touch_px is not None else args.min_target_px
            report = run_layout_v2(
                args.input,
                viewport=args.viewport,
                tolerance_px=args.tolerance_px,
                min_target_px=eff_touch,
                max_overlap_ratio=args.max_overlap_ratio,
                require_labels=args.require_label,
                flag_ellipsis=args.flag_ellipsis,
                min_confidence=args.min_confidence,
                safe_margin=args.safe_margin,
                grid_step=args.grid_step,
                hud_rects=args.hud_rect,
                playable_rects=args.playable_rect,
                check_modal_stack=args.check_modal_stack,
            )
        elif args.command == "modal-stack":
            report = run_modal_stack(
                args.input,
                viewport=args.viewport,
                tolerance_px=args.tolerance_px,
                max_overlap_px=args.max_overlap_px,
            )
        elif args.command == "diff":
            report = run_diff_v2(
                args.baseline,
                args.candidate,
                channel_tolerance=args.channel_tolerance,
                max_diff_ratio=args.max_diff_ratio,
                min_diff_ratio=args.min_diff_ratio,
                ignore_rects=args.ignore_rect,
                grid=args.grid,
                sample_step=args.sample_step,
            )
        elif args.command == "contrast":
            report = run_contrast(
                fg=args.fg,
                bg=args.bg,
                pairs_file=args.pairs_file,
                css_theme_matrix=args.css_theme_matrix or None,
                min_ratio=args.min_ratio,
                qr_selectors=args.qr_selector or None,
            )
        elif args.command == "replay":
            report = run_replay_v2(
                args.input,
                max_visual_reads=args.max_visual_reads,
                max_duplicate_images=args.max_duplicate_images,
                max_ad_hoc_probes=args.max_ad_hoc_probes,
            )
        elif args.command == "probe":
            report = core.run_probe(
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
        elif args.command == "suite":
            report = core.run_suite(args.config, base_dir=args.base_dir)
        else:
            raise QcError("E_INVALID_ARGS", f"Unsupported command: {args.command}")
    except QcError as exc:
        err_payload = {
            "status": "error",
            "command": cmd_hint,
            "error_code": exc.code,
            "message": core.redact_text(exc.message),
        }
        core._emit(err_payload, as_json)
        return EXIT_ERROR

    core._emit(_redact_payload(report), as_json)
    return EXIT_OK if report["status"] == "pass" else EXIT_VIOLATION


if __name__ == "__main__":
    sys.exit(main())
