#!/usr/bin/env python3
"""Deterministic iOS simulator screenshot matrix runner (Python 3 stdlib only)."""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path
from typing import Any

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
VERSION = "1.1.0"

FORM_FACTOR_PRESETS: dict[str, dict[str, Any]] = {
    "phone": {
        "form_factor": "phone",
        "preset_group": "phone",
        "device_family": "iPhone",
        "preferred_devices": [
            "iPhone 16 Pro",
            "iPhone 16",
            "iPhone 15 Pro",
            "iPhone 15",
            "iPhone 14",
            "iPhone SE",
        ],
        "orientation": "portrait",
        "split_ratio": None,
        "size_class": {"horizontal": "compact", "vertical": "regular"},
        "viewport_pt": {"width": 393, "height": 852},
        "scale": 3,
        "viewport_px": {"width": 1179, "height": 2556},
        "safe_area_pt": {"top": 59, "right": 0, "bottom": 34, "left": 0},
        "bounds_check": {
            "min_touch_pt": 44,
            "max_horizontal_overflow_px": 0,
            "expected_aspect": round(393 / 852, 4),
        },
    },
    "ipad-landscape": {
        "form_factor": "ipad-landscape",
        "preset_group": "ipad-landscape",
        "device_family": "iPad",
        "preferred_devices": [
            "iPad Pro 13-inch",
            "iPad Pro (12.9-inch)",
            "iPad Pro 11-inch",
            "iPad Air 13-inch",
            "iPad Air 11-inch",
            "iPad",
        ],
        "orientation": "landscape",
        "split_ratio": None,
        "size_class": {"horizontal": "regular", "vertical": "regular"},
        "viewport_pt": {"width": 1366, "height": 1024},
        "scale": 2,
        "viewport_px": {"width": 2732, "height": 2048},
        "safe_area_pt": {"top": 24, "right": 0, "bottom": 20, "left": 0},
        "bounds_check": {
            "min_touch_pt": 44,
            "max_horizontal_overflow_px": 0,
            "expected_aspect": round(1366 / 1024, 4),
        },
    },
    "ipad-split-half": {
        "form_factor": "ipad-split-half",
        "preset_group": "ipad-split",
        "device_family": "iPad",
        "preferred_devices": [
            "iPad Pro 13-inch",
            "iPad Pro (12.9-inch)",
            "iPad Pro 11-inch",
            "iPad Air 13-inch",
            "iPad Air 11-inch",
            "iPad",
        ],
        "orientation": "landscape",
        "split_ratio": "1/2",
        "size_class": {"horizontal": "regular", "vertical": "regular"},
        "viewport_pt": {"width": 678, "height": 1024},
        "scale": 2,
        "viewport_px": {"width": 1356, "height": 2048},
        "safe_area_pt": {"top": 24, "right": 0, "bottom": 20, "left": 0},
        "bounds_check": {
            "min_touch_pt": 44,
            "max_horizontal_overflow_px": 0,
            "expected_aspect": round(678 / 1024, 4),
        },
    },
    "ipad-split-third": {
        "form_factor": "ipad-split-third",
        "preset_group": "ipad-split",
        "device_family": "iPad",
        "preferred_devices": [
            "iPad Pro 13-inch",
            "iPad Pro (12.9-inch)",
            "iPad Pro 11-inch",
            "iPad Air 13-inch",
            "iPad Air 11-inch",
            "iPad",
        ],
        "orientation": "landscape",
        "split_ratio": "1/3",
        "size_class": {"horizontal": "compact", "vertical": "regular"},
        "viewport_pt": {"width": 438, "height": 1024},
        "scale": 2,
        "viewport_px": {"width": 876, "height": 2048},
        "safe_area_pt": {"top": 24, "right": 0, "bottom": 20, "left": 0},
        "bounds_check": {
            "min_touch_pt": 44,
            "max_horizontal_overflow_px": 0,
            "expected_aspect": round(438 / 1024, 4),
        },
    },
}

FORM_FACTOR_ALIASES: dict[str, list[str]] = {
    "phone": ["phone"],
    "ipad-landscape": ["ipad-landscape"],
    "ipad-split": ["ipad-split-half", "ipad-split-third"],
    "ipad-split-half": ["ipad-split-half"],
    "ipad-split-third": ["ipad-split-third"],
}


def _validate_safe_path(raw: str, label: str, *, must_exist: bool = False) -> tuple[Path | None, str | None]:
    if not raw or "\x00" in raw:
        return None, f"invalid empty path for {label}"
    parts = raw.replace("\\", "/").split("/")
    if ".." in parts:
        return None, f"path traversal ('..') is forbidden for {label}: {raw}"
    path = Path(raw)
    try:
        os.lstat(path)
        exists = True
    except OSError:
        exists = False
    if exists and path.is_symlink():
        return None, f"symlink is forbidden for {label}: {raw}"
    if must_exist and not exists:
        return None, f"{label} not found: {raw}"
    return path, None


def expand_form_factors(raw_factors: list[str]) -> tuple[list[dict[str, Any]], list[str]]:
    expanded: list[dict[str, Any]] = []
    invalid: list[str] = []
    seen: set[str] = set()
    for name in raw_factors:
        key = name.strip().lower()
        if not key:
            continue
        targets = FORM_FACTOR_ALIASES.get(key)
        if not targets:
            invalid.append(name)
            continue
        for t in targets:
            if t not in seen:
                seen.add(t)
                expanded.append(dict(FORM_FACTOR_PRESETS[t]))
    return expanded, invalid


def match_device_for_preset(
    devices: list[dict[str, Any]], preset: dict[str, Any]
) -> dict[str, Any] | None:
    family = str(preset["device_family"]).lower()
    family_devices = [d for d in devices if family in d["name"].lower()]
    if not family_devices:
        return None
    for preferred in preset.get("preferred_devices", []):
        pref_l = preferred.lower()
        for d in family_devices:
            if pref_l in d["name"].lower():
                return d
    return family_devices[0]


def _build_bounds_manifest_entry(
    *,
    cell_id: str,
    preset: dict[str, Any],
    screenshot: str,
    appearance: str,
    locale: str | None,
    device_name: str,
    udid: str | None,
) -> dict[str, Any]:
    vp_pt = preset["viewport_pt"]
    sa = preset["safe_area_pt"]
    bc = preset["bounds_check"]
    safe_margin_str = f"{sa['top']},{sa['right']},{sa['bottom']},{sa['left']}"
    return {
        "cell_id": cell_id,
        "form_factor": preset["form_factor"],
        "preset_group": preset["preset_group"],
        "device_family": preset["device_family"],
        "device_name": device_name,
        "udid": udid,
        "appearance": appearance,
        "locale": locale,
        "orientation": preset["orientation"],
        "split_ratio": preset["split_ratio"],
        "size_class": dict(preset["size_class"]),
        "viewport_pt": dict(vp_pt),
        "viewport_px": dict(preset["viewport_px"]),
        "safe_area_pt": dict(sa),
        "min_touch_pt": bc["min_touch_pt"],
        "max_horizontal_overflow_px": bc["max_horizontal_overflow_px"],
        "expected_aspect": bc["expected_aspect"],
        "screenshot": screenshot,
        "visual_diff_qc_args": [
            "layout",
            "--viewport",
            f"{vp_pt['width']}x{vp_pt['height']}",
            "--safe-margin",
            safe_margin_str,
            "--min-touch-px",
            str(bc["min_touch_pt"]),
            "--json",
        ],
    }


def _parse_csv(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def _safe_slug(text: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", text.strip())
    return slug.strip("_") or "item"


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _unfilter_scanlines(
    raw: bytes, width: int, height: int, bpp: int, stride: int
) -> list[bytes]:
    expected = height * (stride + 1)
    if len(raw) < expected:
        raise ValueError(f"truncated PNG data: got {len(raw)}, expected {expected}")
    rows: list[bytes] = []
    pos = 0
    prev = bytes(stride)
    for _ in range(height):
        flt = raw[pos]
        pos += 1
        line = bytearray(raw[pos : pos + stride])
        pos += stride
        if flt == 0:
            pass
        elif flt == 1:
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 0xFF
        elif flt == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif flt == 3:
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                up = prev[i]
                line[i] = (line[i] + ((left + up) >> 1)) & 0xFF
        elif flt == 4:
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                up = prev[i]
                up_left = prev[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + _paeth_predictor(left, up, up_left)) & 0xFF
        else:
            raise ValueError(f"unsupported PNG filter type: {flt}")
        row = bytes(line)
        rows.append(row)
        prev = row
    return rows


def _analyze_pixels_pil(path: Path) -> dict[str, Any] | None:
    try:
        from PIL import Image  # type: ignore
    except Exception:
        return None
    with Image.open(path) as img:
        rgb = img.convert("RGB")
        width, height = rgb.size
        if width <= 0 or height <= 0:
            return {"status": "error", "error": "empty image dimensions"}
        # Sample on a bounded grid for determinism and speed.
        step_x = max(1, width // 64)
        step_y = max(1, height // 64)
        pixels: list[tuple[int, int, int]] = []
        px = rgb.load()
        for y in range(0, height, step_y):
            for x in range(0, width, step_x):
                r, g, b = px[x, y]
                pixels.append((int(r), int(g), int(b)))
    return _summarize_sampled_colors(
        width=width,
        height=height,
        bit_depth=8,
        color_type=2,
        pixels=pixels,
        decoder="pillow",
    )


def _summarize_sampled_colors(
    width: int,
    height: int,
    bit_depth: int,
    color_type: int,
    pixels: list[tuple[int, int, int]],
    decoder: str,
) -> dict[str, Any]:
    total = len(pixels)
    if total == 0:
        return {"status": "error", "error": "no pixels sampled", "decoder": decoder}
    counts: dict[tuple[int, int, int], int] = {}
    luma_sum = 0.0
    luma_sq = 0.0
    for r, g, b in pixels:
        key = (r, g, b)
        counts[key] = counts.get(key, 0) + 1
        luma = 0.2126 * r + 0.7152 * g + 0.0722 * b
        luma_sum += luma
        luma_sq += luma * luma
    mean_luma = luma_sum / total
    variance = max(0.0, (luma_sq / total) - (mean_luma * mean_luma))
    std_luma = variance ** 0.5
    top_color, top_count = max(counts.items(), key=lambda kv: kv[1])
    dominant_ratio = top_count / total
    unique_colors = len(counts)
    if unique_colors == 1 or dominant_ratio >= 0.995:
        status = "blank"
    elif std_luma < 2.0 and unique_colors <= 4:
        status = "near_uniform"
    else:
        status = "ok"
    return {
        "status": status,
        "decoder": decoder,
        "width": width,
        "height": height,
        "bit_depth": bit_depth,
        "color_type": color_type,
        "sampled_pixels": total,
        "unique_colors": unique_colors,
        "dominant_color": list(top_color),
        "dominant_ratio": round(dominant_ratio, 4),
        "luma_mean": round(mean_luma, 2),
        "luma_std": round(std_luma, 2),
    }


def analyze_png(path: Path) -> dict[str, Any]:
    """Inspect a PNG screenshot for blank or single-color frames (stdlib-first)."""
    if not path.is_file():
        return {"status": "error", "error": f"file not found: {path}"}
    data = path.read_bytes()
    if len(data) < 33 or data[:8] != PNG_SIGNATURE:
        return {"status": "error", "error": "not a valid PNG file"}

    pil_result = _analyze_pixels_pil(path)
    if pil_result is not None:
        return pil_result

    # Pure stdlib PNG chunk parser.
    pos = 8
    width = height = bit_depth = color_type = interlace = 0
    ihdr_seen = False
    palette: list[tuple[int, int, int]] = []
    idat = bytearray()
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        chunk_type = data[pos + 4 : pos + 8]
        chunk_start = pos + 8
        chunk_end = chunk_start + length
        if chunk_end + 4 > len(data):
            return {"status": "error", "error": "truncated PNG chunk"}
        chunk_data = data[chunk_start:chunk_end]
        pos = chunk_end + 4
        if chunk_type == b"IHDR":
            if length != 13:
                return {"status": "error", "error": "invalid IHDR length"}
            width, height, bit_depth, color_type, compression, flt_method, interlace = (
                struct.unpack(">IIBBBBB", chunk_data)
            )
            if compression != 0 or flt_method != 0:
                return {"status": "error", "error": "unsupported PNG compression/filter"}
            ihdr_seen = True
        elif chunk_type == b"PLTE":
            palette = [
                (chunk_data[i], chunk_data[i + 1], chunk_data[i + 2])
                for i in range(0, len(chunk_data) - 2, 3)
            ]
        elif chunk_type == b"IDAT":
            idat.extend(chunk_data)
        elif chunk_type == b"IEND":
            break

    if not ihdr_seen or width <= 0 or height <= 0:
        return {"status": "error", "error": "missing or invalid PNG IHDR"}
    if interlace != 0:
        return {
            "status": "error",
            "error": "interlaced PNG requires Pillow for pixel inspection",
            "width": width,
            "height": height,
        }
    if bit_depth != 8:
        return {
            "status": "error",
            "error": f"unsupported PNG bit depth without Pillow: {bit_depth}",
            "width": width,
            "height": height,
        }

    channels_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    if color_type not in channels_map:
        return {"status": "error", "error": f"unsupported PNG color type: {color_type}"}
    bpp = channels_map[color_type]
    stride = width * bpp

    try:
        raw = zlib.decompress(bytes(idat))
        rows = _unfilter_scanlines(raw, width, height, bpp, stride)
    except Exception as exc:
        return {"status": "error", "error": f"PNG decode failed: {exc}"}

    step_x = max(1, width // 64)
    step_y = max(1, height // 64)
    pixels: list[tuple[int, int, int]] = []
    for y in range(0, height, step_y):
        row = rows[y]
        for x in range(0, width, step_x):
            idx = x * bpp
            if color_type == 0:
                g = row[idx]
                pixels.append((g, g, g))
            elif color_type == 2:
                pixels.append((row[idx], row[idx + 1], row[idx + 2]))
            elif color_type == 3:
                pi = row[idx]
                if pi < len(palette):
                    pixels.append(palette[pi])
                else:
                    pixels.append((pi, pi, pi))
            elif color_type == 4:
                g = row[idx]
                pixels.append((g, g, g))
            elif color_type == 6:
                pixels.append((row[idx], row[idx + 1], row[idx + 2]))

    return _summarize_sampled_colors(
        width=width,
        height=height,
        bit_depth=bit_depth,
        color_type=color_type,
        pixels=pixels,
        decoder="stdlib",
    )


def discover_simulators(
    simctl_json_path: Path | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """Return available iOS simulators from simctl JSON or a provided snapshot."""
    raw_text: str
    if simctl_json_path is not None:
        raw_text = simctl_json_path.read_text(encoding="utf-8")
    else:
        try:
            proc = subprocess.run(
                ["xcrun", "simctl", "list", "devices", "--json"],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
        except FileNotFoundError:
            return [], "xcrun not found on this host"
        except subprocess.TimeoutExpired:
            return [], "xcrun simctl list devices timed out"
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip() or f"exit {proc.returncode}"
            return [], f"xcrun simctl failed: {err}"
        raw_text = proc.stdout

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return [], f"invalid simctl JSON: {exc}"

    devices_by_runtime = payload.get("devices", {})
    found: list[dict[str, Any]] = []
    if isinstance(devices_by_runtime, dict):
        for runtime, items in sorted(devices_by_runtime.items()):
            if "iOS" not in runtime:
                continue
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                if not item.get("isAvailable", False):
                    continue
                udid = str(item.get("udid", "")).strip()
                name = str(item.get("name", "")).strip()
                if not udid or not name:
                    continue
                runtime_label = runtime.rsplit(".", 1)[-1]
                found.append(
                    {
                        "name": name,
                        "udid": udid,
                        "runtime": runtime_label,
                        "runtime_id": runtime,
                        "state": str(item.get("state", "Unknown")),
                    }
                )
    found.sort(key=lambda d: (d["name"], d["runtime_id"], d["udid"]))
    return found, None


def filter_devices(
    devices: list[dict[str, Any]], selectors: list[str], max_devices: int
) -> list[dict[str, Any]]:
    if selectors:
        lowered = [s.lower() for s in selectors]
        selected = [
            d
            for d in devices
            if any(
                sel == d["udid"].lower()
                or sel == d["name"].lower()
                or sel in d["name"].lower()
                for sel in lowered
            )
        ]
    else:
        selected = list(devices)
    if max_devices > 0:
        selected = selected[:max_devices]
    return selected


def _run_cmd(cmd: list[str], timeout: int = 60) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, check=False, timeout=timeout
        )
    except Exception as exc:
        return False, str(exc)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip() or f"exit {proc.returncode}"
        return False, detail
    return True, proc.stdout.strip()


def _build_launch_args(locale: str | None) -> list[str]:
    if not locale:
        return []
    lang = locale.replace("_", "-")
    return ["-AppleLanguages", f"({lang})", "-AppleLocale", locale]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Auto-discover iOS simulators, capture screenshot matrices across "
            "appearances/locales, detect blank frames, and emit JSON reports."
        )
    )
    parser.add_argument(
        "--devices",
        default="",
        help="Comma-separated simulator names or UDIDs (default: all available iOS).",
    )
    parser.add_argument(
        "--form-factors",
        default="",
        help=(
            "Comma-separated canonical form-factor presets "
            "(phone,ipad-landscape,ipad-split,ipad-split-half,ipad-split-third)."
        ),
    )
    parser.add_argument(
        "--appearances",
        default="light,dark",
        help="Comma-separated appearances to capture (light,dark).",
    )
    parser.add_argument(
        "--locales",
        default="",
        help="Optional comma-separated locales (e.g. en_US,zh_Hans).",
    )
    parser.add_argument(
        "--app-bundle-id",
        default="",
        help="Optional app bundle ID to launch before each screenshot.",
    )
    parser.add_argument(
        "--wait-seconds",
        type=float,
        default=1.5,
        help="Seconds to wait after launch or appearance change (default: 1.5).",
    )
    parser.add_argument(
        "--out-dir",
        default="",
        help="Directory for screenshots (default: creates a temporary directory).",
    )
    parser.add_argument(
        "--max-devices",
        type=int,
        default=0,
        help="Optional maximum number of simulators to include (0 = unlimited).",
    )
    parser.add_argument(
        "--simctl-json",
        default="",
        help="Optional path to a saved `xcrun simctl list devices --json` snapshot.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Plan matrix cells without booting simulators or capturing screenshots.",
    )
    parser.add_argument(
        "--shutdown",
        action="store_true",
        help="Shutdown simulators booted by this run during cleanup.",
    )
    parser.add_argument(
        "--allow-blank",
        action="store_true",
        help="Do not treat blank/single-color frames as a non-zero exit condition.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output to stdout.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    appearances = [a.lower() for a in _parse_csv(args.appearances)]
    if not appearances:
        appearances = ["light", "dark"]
    invalid_apps = [a for a in appearances if a not in {"light", "dark"}]
    if invalid_apps:
        err_msg = f"unsupported appearances: {', '.join(invalid_apps)}"
        if args.json:
            print(json.dumps({"tool": "ios-visual-matrix", "ok": False, "error": err_msg}))
        else:
            print(f"error: {err_msg}", file=sys.stderr)
        return 2

    locales_raw = _parse_csv(args.locales)
    locales: list[str | None] = locales_raw if locales_raw else [None]
    selectors = _parse_csv(args.devices)
    requested_form_factors = [f.lower() for f in _parse_csv(args.form_factors)]
    expanded_presets, invalid_ff = expand_form_factors(requested_form_factors)
    if invalid_ff:
        err_msg = (
            f"unsupported form-factors: {', '.join(invalid_ff)} "
            f"(supported: {', '.join(sorted(FORM_FACTOR_ALIASES.keys()))})"
        )
        if args.json:
            print(json.dumps({"tool": "ios-visual-matrix", "ok": False, "error": err_msg}))
        else:
            print(f"error: {err_msg}", file=sys.stderr)
        return 2

    simctl_json_path: Path | None = None
    if args.simctl_json:
        simctl_json_path, path_err = _validate_safe_path(args.simctl_json, "--simctl-json", must_exist=True)
        if path_err:
            if args.json:
                print(json.dumps({"tool": "ios-visual-matrix", "ok": False, "error": path_err}))
            else:
                print(f"error: {path_err}", file=sys.stderr)
            return 1

    devices, discover_err = discover_simulators(simctl_json_path)

    out_dir_created = False
    if args.out_dir:
        safe_out, out_err = _validate_safe_path(args.out_dir, "--out-dir", must_exist=False)
        if out_err or safe_out is None:
            if args.json:
                print(json.dumps({"tool": "ios-visual-matrix", "ok": False, "error": out_err}))
            else:
                print(f"error: {out_err}", file=sys.stderr)
            return 1
        out_dir = safe_out
    else:
        out_dir = Path(tempfile.mkdtemp(prefix="ios-sim-matrix-"))
        out_dir_created = True
    if not args.dry_run:
        out_dir.mkdir(parents=True, exist_ok=True)

    selected = filter_devices(devices, selectors, max(0, args.max_devices))
    results: list[dict[str, Any]] = []
    matrix_plan: list[dict[str, Any]] = []
    bounds_entries: list[dict[str, Any]] = []
    booted_by_run: list[str] = []
    shutdown_udids: list[str] = []

    if discover_err and not args.dry_run:
        report = {
            "tool": "ios-visual-matrix",
            "version": VERSION,
            "dry_run": args.dry_run,
            "out_dir": str(out_dir),
            "devices_discovered": 0,
            "devices_selected": 0,
            "form_factors": requested_form_factors,
            "expanded_presets": expanded_presets,
            "matrix_count": 0,
            "matrix_plan": [],
            "bounds_check_manifest": {"schema_version": 1, "entries": []},
            "results": [],
            "summary": {"ok": 0, "blank": 0, "near_uniform": 0, "error": 1, "planned": 0},
            "shutdown_udids": [],
            "error": discover_err,
            "ok": False,
        }
        _emit(report, args.json)
        return 1

    # Build execution units: either preset-driven (--form-factors) or device-driven (legacy)
    units: list[tuple[dict[str, Any] | None, dict[str, Any] | None]] = []
    if expanded_presets:
        for preset in expanded_presets:
            matched = match_device_for_preset(selected, preset)
            units.append((matched, preset))
    else:
        for dev in selected:
            units.append((dev, None))

    try:
        for dev, preset in units:
            ff_slug = preset["form_factor"] if preset else None
            if dev is None and preset is not None:
                fallback_name = preset["preferred_devices"][0]
                for app_mode in appearances:
                    for loc in locales:
                        loc_slug = _safe_slug(loc) if loc else "default"
                        fname = f"{_safe_slug(ff_slug or 'preset')}_{_safe_slug(fallback_name)}_{app_mode}_{loc_slug}.png"
                        shot_path = out_dir / fname
                        cell_id = f"{ff_slug}:{app_mode}:{loc_slug}"
                        plan_item = {
                            "cell_id": cell_id,
                            "form_factor": ff_slug,
                            "preset_group": preset["preset_group"],
                            "device_family": preset["device_family"],
                            "matched_device": False,
                            "device_name": fallback_name,
                            "udid": None,
                            "runtime": None,
                            "appearance": app_mode,
                            "locale": loc,
                            "orientation": preset["orientation"],
                            "split_ratio": preset["split_ratio"],
                            "size_class": dict(preset["size_class"]),
                            "viewport_pt": dict(preset["viewport_pt"]),
                            "viewport_px": dict(preset["viewport_px"]),
                            "safe_area_pt": dict(preset["safe_area_pt"]),
                            "screenshot": str(shot_path),
                        }
                        matrix_plan.append(plan_item)
                        bounds_entries.append(
                            _build_bounds_manifest_entry(
                                cell_id=cell_id,
                                preset=preset,
                                screenshot=str(shot_path),
                                appearance=app_mode,
                                locale=loc,
                                device_name=fallback_name,
                                udid=None,
                            )
                        )
                        results.append(
                            {
                                "cell_id": cell_id,
                                "form_factor": ff_slug,
                                "device_name": fallback_name,
                                "udid": None,
                                "runtime": None,
                                "appearance": app_mode,
                                "locale": loc,
                                "screenshot": str(shot_path),
                                "status": "planned" if args.dry_run else "error",
                                "frame_check": None,
                                "error": None
                                if args.dry_run
                                else f"no available {preset['device_family']} simulator found for preset '{ff_slug}'",
                            }
                        )
                continue

            assert dev is not None
            udid = dev["udid"]
            if not args.dry_run and dev.get("state") != "Booted" and udid not in booted_by_run:
                ok_boot, boot_err = _run_cmd(["xcrun", "simctl", "boot", udid], timeout=90)
                if not ok_boot:
                    for app_mode in appearances:
                        for loc in locales:
                            results.append(
                                {
                                    "form_factor": ff_slug,
                                    "device_name": dev["name"],
                                    "udid": udid,
                                    "runtime": dev["runtime"],
                                    "appearance": app_mode,
                                    "locale": loc,
                                    "screenshot": None,
                                    "status": "error",
                                    "frame_check": None,
                                    "error": f"boot failed: {boot_err}",
                                }
                            )
                    continue
                booted_by_run.append(udid)
                _run_cmd(["xcrun", "simctl", "bootstatus", udid, "-b"], timeout=120)

            for app_mode in appearances:
                for loc in locales:
                    loc_slug = _safe_slug(loc) if loc else "default"
                    prefix = f"{_safe_slug(ff_slug)}_" if ff_slug else ""
                    fname = (
                        f"{prefix}{_safe_slug(dev['name'])}_{_safe_slug(dev['runtime'])}"
                        f"_{app_mode}_{loc_slug}.png"
                    )
                    shot_path = out_dir / fname
                    cell_id = f"{ff_slug or _safe_slug(dev['name'])}:{app_mode}:{loc_slug}"

                    if preset is not None:
                        matrix_plan.append(
                            {
                                "cell_id": cell_id,
                                "form_factor": ff_slug,
                                "preset_group": preset["preset_group"],
                                "device_family": preset["device_family"],
                                "matched_device": True,
                                "device_name": dev["name"],
                                "udid": udid,
                                "runtime": dev["runtime"],
                                "appearance": app_mode,
                                "locale": loc,
                                "orientation": preset["orientation"],
                                "split_ratio": preset["split_ratio"],
                                "size_class": dict(preset["size_class"]),
                                "viewport_pt": dict(preset["viewport_pt"]),
                                "viewport_px": dict(preset["viewport_px"]),
                                "safe_area_pt": dict(preset["safe_area_pt"]),
                                "screenshot": str(shot_path),
                            }
                        )
                        bounds_entries.append(
                            _build_bounds_manifest_entry(
                                cell_id=cell_id,
                                preset=preset,
                                screenshot=str(shot_path),
                                appearance=app_mode,
                                locale=loc,
                                device_name=dev["name"],
                                udid=udid,
                            )
                        )

                    if args.dry_run:
                        cell_out: dict[str, Any] = {
                            "device_name": dev["name"],
                            "udid": udid,
                            "runtime": dev["runtime"],
                            "appearance": app_mode,
                            "locale": loc,
                            "screenshot": str(shot_path),
                            "status": "planned",
                            "frame_check": None,
                            "error": None,
                        }
                        if preset is not None:
                            cell_out["cell_id"] = cell_id
                            cell_out["form_factor"] = ff_slug
                            cell_out["viewport_pt"] = dict(preset["viewport_pt"])
                            cell_out["orientation"] = preset["orientation"]
                            cell_out["split_ratio"] = preset["split_ratio"]
                        results.append(cell_out)
                        continue

                    ok_ui, ui_err = _run_cmd(
                        ["xcrun", "simctl", "ui", udid, "appearance", app_mode],
                        timeout=30,
                    )
                    if not ok_ui:
                        results.append(
                            {
                                "form_factor": ff_slug,
                                "device_name": dev["name"],
                                "udid": udid,
                                "runtime": dev["runtime"],
                                "appearance": app_mode,
                                "locale": loc,
                                "screenshot": str(shot_path),
                                "status": "error",
                                "frame_check": None,
                                "error": f"appearance failed: {ui_err}",
                            }
                        )
                        continue

                    if args.app_bundle_id:
                        _run_cmd(
                            ["xcrun", "simctl", "terminate", udid, args.app_bundle_id],
                            timeout=20,
                        )
                        launch_cmd = [
                            "xcrun",
                            "simctl",
                            "launch",
                            udid,
                            args.app_bundle_id,
                        ] + _build_launch_args(loc)
                        ok_launch, launch_err = _run_cmd(launch_cmd, timeout=60)
                        if not ok_launch:
                            results.append(
                                {
                                    "form_factor": ff_slug,
                                    "device_name": dev["name"],
                                    "udid": udid,
                                    "runtime": dev["runtime"],
                                    "appearance": app_mode,
                                    "locale": loc,
                                    "screenshot": str(shot_path),
                                    "status": "error",
                                    "frame_check": None,
                                    "error": f"launch failed: {launch_err}",
                                }
                            )
                            continue

                    if args.wait_seconds > 0:
                        time.sleep(args.wait_seconds)

                    ok_shot, shot_err = _run_cmd(
                        ["xcrun", "simctl", "io", udid, "screenshot", str(shot_path)],
                        timeout=45,
                    )
                    if not ok_shot:
                        results.append(
                            {
                                "form_factor": ff_slug,
                                "device_name": dev["name"],
                                "udid": udid,
                                "runtime": dev["runtime"],
                                "appearance": app_mode,
                                "locale": loc,
                                "screenshot": str(shot_path),
                                "status": "error",
                                "frame_check": None,
                                "error": f"screenshot failed: {shot_err}",
                            }
                        )
                        continue

                    frame_check = analyze_png(shot_path)
                    cell_status = frame_check.get("status", "error")
                    cell_error = frame_check.get("error")
                    cell_live: dict[str, Any] = {
                        "device_name": dev["name"],
                        "udid": udid,
                        "runtime": dev["runtime"],
                        "appearance": app_mode,
                        "locale": loc,
                        "screenshot": str(shot_path),
                        "status": cell_status,
                        "frame_check": frame_check,
                        "error": cell_error,
                    }
                    if preset is not None:
                        cell_live["cell_id"] = cell_id
                        cell_live["form_factor"] = ff_slug
                        cell_live["viewport_pt"] = dict(preset["viewport_pt"])
                        cell_live["orientation"] = preset["orientation"]
                        cell_live["split_ratio"] = preset["split_ratio"]
                    results.append(cell_live)
    finally:
        if args.shutdown and not args.dry_run:
            for udid in booted_by_run:
                ok_sd, _ = _run_cmd(["xcrun", "simctl", "shutdown", udid], timeout=45)
                if ok_sd:
                    shutdown_udids.append(udid)
        if args.dry_run and out_dir_created and out_dir.exists():
            try:
                out_dir.rmdir()
            except OSError:
                pass

    summary = {"ok": 0, "blank": 0, "near_uniform": 0, "error": 0, "planned": 0}
    for item in results:
        key = item["status"]
        summary[key] = summary.get(key, 0) + 1

    has_fail = summary["error"] > 0 or (not args.allow_blank and summary["blank"] > 0)
    report: dict[str, Any] = {
        "tool": "ios-visual-matrix",
        "version": VERSION,
        "dry_run": args.dry_run,
        "out_dir": str(out_dir),
        "devices_discovered": len(devices),
        "devices_selected": len(selected),
        "form_factors": requested_form_factors,
        "expanded_presets": expanded_presets,
        "appearances": appearances,
        "locales": locales_raw,
        "matrix_count": len(results),
        "matrix_plan": matrix_plan,
        "bounds_check_manifest": {"schema_version": 1, "entries": bounds_entries},
        "results": results,
        "summary": summary,
        "shutdown_udids": shutdown_udids,
        "warning": discover_err if args.dry_run and discover_err else None,
        "ok": not has_fail,
    }
    _emit(report, args.json)
    return 1 if has_fail else 0


def _emit(report: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, indent=2, sort_keys=False))
        return
    print(
        f"ios-visual-matrix (dry_run={report['dry_run']}): "
        f"{report['devices_selected']}/{report['devices_discovered']} devices, "
        f"{report['matrix_count']} cells, summary={report['summary']}"
    )
    if report.get("warning"):
        print(f"warning: {report['warning']}", file=sys.stderr)
    if report.get("error"):
        print(f"error: {report['error']}", file=sys.stderr)
    for cell in report.get("results", []):
        print(
            f"  [{cell['status']}] {cell['device_name']} ({cell['runtime']}) "
            f"{cell['appearance']} locale={cell['locale'] or 'default'} -> {cell['screenshot']}"
        )


if __name__ == "__main__":
    raise SystemExit(main())
