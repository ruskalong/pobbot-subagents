"""TDD tests for visual-diff-qc v3 gates: crop OOB, alpha, grid, contrast, HUD occlusion, diff_bboxes."""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
SCRIPT_PATH = SKILL_DIR / "scripts" / "visual_diff_qc.py"

sys.path.insert(0, str(SKILL_DIR / "tests"))
from test_visual_diff_qc import make_png, make_ui_rgb_png  # noqa: E402


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def _png_chunk(ctype: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
    return struct.pack(">I4s", len(payload), ctype) + payload + struct.pack(">I", crc)


def make_rgba_png(
    width: int,
    height: int,
    pixel_fn,
    *,
    bit_depth: int = 8,
) -> bytes:
    rows: list[bytes] = []
    for y in range(height):
        row = bytearray()
        for x in range(width):
            r, g, b, a = pixel_fn(x, y)
            if bit_depth == 8:
                row.extend((r, g, b, a))
            else:
                row.extend(struct.pack(">HHHH", r << 8, g << 8, b << 8, a << 8))
        rows.append(bytes(row))
    return make_png(width, height, rows, color_type=6, bit_depth=bit_depth)


def make_gray_alpha_png(width: int, height: int, pixel_fn) -> bytes:
    rows: list[bytes] = []
    for y in range(height):
        row = bytearray()
        for x in range(width):
            g, a = pixel_fn(x, y)
            row.extend((g, a))
        rows.append(bytes(row))
    return make_png(width, height, rows, color_type=4, bit_depth=8)


def make_indexed_trns_png(
    width: int,
    height: int,
    palette: list[tuple[int, int, int]],
    trns: list[int],
    index_fn,
) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 3, 0, 0, 0)
    plte = b"".join(bytes(c) for c in palette)
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        for x in range(width):
            raw.append(index_fn(x, y))
    idat = zlib.compress(bytes(raw))
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"PLTE", plte)
        + _png_chunk(b"tRNS", bytes(trns))
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def make_rgb_trns_png(
    width: int,
    height: int,
    key_rgb: tuple[int, int, int],
    pixel_fn,
) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    trns = struct.pack(">HHH", key_rgb[0], key_rgb[1], key_rgb[2])
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        for x in range(width):
            r, g, b = pixel_fn(x, y)
            raw.extend((r, g, b))
    idat = zlib.compress(bytes(raw))
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"tRNS", trns)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def make_bmp24(width: int, height: int, rgb: tuple[int, int, int] = (20, 40, 80)) -> bytes:
    row_stride = (width * 3 + 3) & ~3
    pixel_size = row_stride * height
    file_size = 54 + pixel_size
    header = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, 54)
    dib = struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, pixel_size, 2835, 2835, 0, 0)
    b, g, r = rgb[2], rgb[1], rgb[0]
    alt = bytes([240, 240, 240])
    rows = bytearray()
    for y in range(height):
        for x in range(width):
            rows.extend(alt if (x + y) % 2 == 0 else bytes([b, g, r]))
        rows.extend(b"\x00" * (row_stride - width * 3))
    return header + dib + bytes(rows)


class TestVisualDiffQcV3Gates(unittest.TestCase):
    def test_alpha_rgba_hole_and_border_bleed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Clean RGBA sprite: transparent outside, opaque 16x16 box aligned to 8px grid
            sprite_p = root / "sprite.png"
            sprite_p.write_bytes(
                make_rgba_png(
                    32,
                    32,
                    lambda x, y: (30, 120, 200, 255) if (8 <= x < 24 and 8 <= y < 24) else (0, 0, 0, 0),
                )
            )
            p_ok = run_cli(
                "inspect",
                "--target",
                str(sprite_p),
                "--check-alpha",
                "--require-alpha",
                "--grid-step",
                "8",
                "--json",
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            d_ok = json.loads(p_ok.stdout)
            alpha = d_ok["items"][0]["metrics"]["alpha"]
            self.assertTrue(alpha["has_alpha"])
            self.assertEqual(alpha["alpha_source"], "rgba")
            self.assertEqual(alpha["alpha_bbox"], [8, 8, 16, 16])
            self.assertEqual(alpha["interior_alpha_holes"], 0)
            self.assertGreater(alpha["transparent_border_pixels"], 0)
            self.assertTrue(d_ok["items"][0]["metrics"]["grid_alignment"]["bbox_aligned"])

            # --expect-opaque-bg rejects transparent border
            p_bleed = run_cli("inspect", "--target", str(sprite_p), "--expect-opaque-bg", "--json")
            self.assertEqual(p_bleed.returncode, 2, p_bleed.stdout)
            d_bleed = json.loads(p_bleed.stdout)
            self.assertTrue(any(v["rule"] == "transparent_edge_bleed" for v in d_bleed["violations"]))

            # --max-transparent-ratio rejects sprite (75% transparent)
            p_ratio = run_cli("inspect", "--target", str(sprite_p), "--max-transparent-ratio", "0.2", "--json")
            self.assertEqual(p_ratio.returncode, 2, p_ratio.stdout)
            self.assertTrue(any(v["rule"] == "transparent_ratio_exceeded" for v in json.loads(p_ratio.stdout)["violations"]))

            # Sprite with interior alpha hole fails --forbid-alpha-holes
            hole_p = root / "hole.png"
            hole_p.write_bytes(
                make_rgba_png(
                    32,
                    32,
                    lambda x, y: (
                        (0, 0, 0, 0)
                        if (14 <= x < 18 and 14 <= y < 18)
                        else ((40, 100, 180, 255) if (6 <= x < 26 and 6 <= y < 26) else (0, 0, 0, 0))
                    ),
                )
            )
            p_hole = run_cli("inspect", "--target", str(hole_p), "--forbid-alpha-holes", "--json")
            self.assertEqual(p_hole.returncode, 2, p_hole.stdout)
            d_hole = json.loads(p_hole.stdout)
            self.assertEqual(d_hole["items"][0]["metrics"]["alpha"]["interior_alpha_holes"], 16)
            self.assertTrue(any(v["rule"] == "unexpected_alpha_hole" for v in d_hole["violations"]))
            hole_crops = [c for c in d_hole["failing_crops"] if c["reason"] == "unexpected_alpha_hole"]
            self.assertEqual(len(hole_crops), 1)
            self.assertEqual((hole_crops[0]["x"], hole_crops[0]["y"], hole_crops[0]["w"], hole_crops[0]["h"]), (14, 14, 4, 4))

            # RGB opaque PNG reports has_alpha=False and fails --require-alpha
            rgb_p = root / "opaque.png"
            rgb_p.write_bytes(make_ui_rgb_png(32, 32))
            p_rgb_ok = run_cli("inspect", "--target", str(rgb_p), "--expect-opaque-bg", "--json")
            self.assertEqual(p_rgb_ok.returncode, 0, p_rgb_ok.stdout)
            self.assertFalse(json.loads(p_rgb_ok.stdout)["items"][0]["metrics"]["alpha"]["has_alpha"])
            p_rgb_req = run_cli("inspect", "--target", str(rgb_p), "--require-alpha", "--json")
            self.assertEqual(p_rgb_req.returncode, 2, p_rgb_req.stdout)
            self.assertTrue(any(v["rule"] == "missing_alpha_channel" for v in json.loads(p_rgb_req.stdout)["violations"]))

            # Invalid --max-transparent-ratio -> exit 1
            p_bad = run_cli("inspect", "--target", str(rgb_p), "--max-transparent-ratio", "1.5", "--json")
            self.assertEqual(p_bad.returncode, 1)
            self.assertEqual(json.loads(p_bad.stdout)["error_code"], "E_INVALID_ARGS")

    def test_alpha_gray_alpha_indexed_trns_rgb_trns_and_bmp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Grayscale+Alpha (color_type=4)
            ga_p = root / "ga.png"
            ga_p.write_bytes(
                make_gray_alpha_png(20, 20, lambda x, y: (120, 255) if (4 <= x < 16 and 4 <= y < 16) else (0, 128))
            )
            p_ga = run_cli("inspect", "--target", str(ga_p), "--check-alpha", "--expect-opaque-bg", "--json")
            self.assertEqual(p_ga.returncode, 2, p_ga.stdout)
            alpha_ga = json.loads(p_ga.stdout)["items"][0]["metrics"]["alpha"]
            self.assertEqual(alpha_ga["alpha_source"], "gray_alpha")
            self.assertGreater(alpha_ga["semi_transparent_pixels"], 0)

            # Indexed PLTE + tRNS (color_type=3)
            idx_p = root / "idx.png"
            idx_p.write_bytes(
                make_indexed_trns_png(
                    16,
                    16,
                    [(255, 0, 0), (0, 180, 0)],
                    [0, 255],
                    lambda x, y: 1 if (4 <= x < 12 and 4 <= y < 12) else 0,
                )
            )
            p_idx = run_cli("inspect", "--target", str(idx_p), "--require-alpha", "--json")
            self.assertEqual(p_idx.returncode, 0, p_idx.stdout)
            alpha_idx = json.loads(p_idx.stdout)["items"][0]["metrics"]["alpha"]
            self.assertEqual(alpha_idx["alpha_source"], "plte_trns")
            self.assertEqual(alpha_idx["alpha_bbox"], [4, 4, 8, 8])

            # RGB with tRNS color key
            trns_p = root / "rgb_trns.png"
            trns_p.write_bytes(
                make_rgb_trns_png(
                    16,
                    16,
                    (255, 0, 255),
                    lambda x, y: (20, 40, 200) if (2 <= x < 14 and 2 <= y < 14) else (255, 0, 255),
                )
            )
            p_trns = run_cli("inspect", "--target", str(trns_p), "--require-alpha", "--json")
            self.assertEqual(p_trns.returncode, 0, p_trns.stdout)
            alpha_trns = json.loads(p_trns.stdout)["items"][0]["metrics"]["alpha"]
            self.assertEqual(alpha_trns["alpha_source"], "color_key_trns")
            self.assertEqual(alpha_trns["alpha_bbox"], [2, 2, 12, 12])

            # 16-bit RGBA
            rgba16_p = root / "rgba16.png"
            rgba16_p.write_bytes(
                make_rgba_png(
                    16,
                    16,
                    lambda x, y: (10, 200, 30, 255) if (4 <= x < 12 and 4 <= y < 12) else (0, 0, 0, 0),
                    bit_depth=16,
                )
            )
            p_16 = run_cli("inspect", "--target", str(rgba16_p), "--require-alpha", "--json")
            self.assertEqual(p_16.returncode, 0, p_16.stdout)
            self.assertEqual(json.loads(p_16.stdout)["items"][0]["metrics"]["alpha"]["alpha_bbox"], [4, 4, 8, 8])

            # BMP reports has_alpha=False cleanly
            bmp_p = root / "plain.bmp"
            bmp_p.write_bytes(make_bmp24(16, 16))
            p_bmp = run_cli("inspect", "--target", str(bmp_p), "--check-alpha", "--json")
            self.assertEqual(p_bmp.returncode, 0, p_bmp.stdout)
            self.assertFalse(json.loads(p_bmp.stdout)["items"][0]["metrics"]["alpha"]["has_alpha"])

    def test_grid_alignment_inspect_and_layout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Off-grid sprite bbox [5, 7, 17, 13] with grid-step 4
            off_p = root / "offgrid.png"
            off_p.write_bytes(
                make_rgba_png(
                    32,
                    32,
                    lambda x, y: (20, 200, 80, 255) if (5 <= x < 22 and 7 <= y < 20) else (0, 0, 0, 0),
                )
            )
            p_off = run_cli("inspect", "--target", str(off_p), "--grid-step", "4", "--json")
            self.assertEqual(p_off.returncode, 2, p_off.stdout)
            d_off = json.loads(p_off.stdout)
            ga = d_off["items"][0]["metrics"]["grid_alignment"]
            self.assertFalse(ga["bbox_aligned"])
            self.assertEqual(ga["content_bbox"], [5, 7, 17, 13])
            self.assertTrue(any(v["rule"] == "grid_misalignment" for v in d_off["violations"]))
            self.assertTrue(any(c["reason"] == "grid_misalignment" for c in d_off["failing_crops"]))

            # Invalid grid-step -> exit 1
            p_bad_g = run_cli("inspect", "--target", str(off_p), "--grid-step", "0", "--json")
            self.assertEqual(p_bad_g.returncode, 1)
            self.assertEqual(json.loads(p_bad_g.stdout)["error_code"], "E_INVALID_ARGS")

            # Layout grid alignment
            lay_p = root / "lay.json"
            lay_p.write_text(
                json.dumps(
                    {
                        "viewport": {"w": 320, "h": 240},
                        "nodes": [
                            {"id": "aligned_btn", "role": "button", "frame": {"x": 16, "y": 16, "w": 96, "h": 48}},
                            {"id": "off_btn", "role": "button", "frame": {"x": 17, "y": 80, "w": 98, "h": 48}},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            p_lay = run_cli("layout", "--input", str(lay_p), "--grid-step", "8", "--json")
            self.assertEqual(p_lay.returncode, 2, p_lay.stdout)
            d_lay = json.loads(p_lay.stdout)
            self.assertEqual(d_lay["grid_misalignment_count"], 1)
            crops = [c for c in d_lay["failing_crops"] if c["reason"] == "grid_misalignment"]
            self.assertEqual(len(crops), 1)
            self.assertEqual(crops[0]["node"], "off_btn")

    def test_layout_crop_oob_exact_overflow_px_and_hud_occlusion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            lay_p = root / "hud_lay.json"
            lay_p.write_text(
                json.dumps(
                    {
                        "viewport": {"w": 400, "h": 300},
                        "nodes": [
                            {"id": "top_hud", "role": "hud", "frame": {"x": 0, "y": 0, "w": 400, "h": 48}},
                            {"id": "hud_badge", "role": "button", "tags": ["hud"], "frame": {"x": 320, "y": 8, "w": 64, "h": 32}},
                            {"id": "play_btn", "role": "button", "frame": {"x": 100, "y": 32, "w": 80, "h": 48}},
                            {"id": "oob_card", "role": "text", "frame": {"x": 380, "y": 280, "w": 40, "h": 35}},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            p_fail = run_cli(
                "layout",
                "--input",
                str(lay_p),
                "--hud-rect",
                "0,260,400,40",
                "--playable-rect",
                "0,40,400,200",
                "--json",
            )
            self.assertEqual(p_fail.returncode, 2, p_fail.stdout)
            d = json.loads(p_fail.stdout)
            self.assertEqual(d["crop_out_of_bounds_count"], 1)
            self.assertGreaterEqual(d["hud_occlusion_count"], 2)  # top_hud x playable_rect AND top_hud x play_btn
            self.assertTrue(len(d["hud_occlusions"]) >= 2)

            # Verify exact overflow_px on oob_card
            oob_v = [v for v in d["violations"] if v["rule"] == "viewport_overflow"][0]
            self.assertEqual(oob_v["overflow_px"]["right"], 20.0)
            self.assertEqual(oob_v["overflow_px"]["bottom"], 15.0)
            self.assertIn("right", oob_v["overflow_sides"])
            self.assertIn("bottom", oob_v["overflow_sides"])

            # Verify hud_occlusion bbox for top_hud x play_btn: [100, 32, 80, 16]
            occ_boxes = [
                (o["bbox"]["x"], o["bbox"]["y"], o["bbox"]["w"], o["bbox"]["h"])
                for o in d["hud_occlusions"]
                if o["target"] == "play_btn"
            ]
            self.assertEqual(occ_boxes, [(100, 32, 80, 16)])

            # Non-overlapping HUD and playable zone passes
            clean_p = root / "clean_hud.json"
            clean_p.write_text(
                json.dumps(
                    {
                        "viewport": {"w": 400, "h": 300},
                        "nodes": [
                            {"id": "top_hud", "role": "hud", "frame": {"x": 0, "y": 0, "w": 400, "h": 40}},
                            {"id": "play_btn", "role": "button", "frame": {"x": 100, "y": 80, "w": 80, "h": 48}},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            p_ok = run_cli(
                "layout",
                "--input",
                str(clean_p),
                "--hud-rect",
                "0,260,400,40",
                "--playable-rect",
                "0,40,400,220",
                "--json",
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout)
            d_ok = json.loads(p_ok.stdout)
            self.assertEqual(d_ok["hud_occlusion_count"], 0)
            self.assertEqual(d_ok["hud_occlusions"], [])

            # Invalid --hud-rect -> exit 1
            p_bad = run_cli("layout", "--input", str(clean_p), "--hud-rect", "0,0,-5,10", "--json")
            self.assertEqual(p_bad.returncode, 1)
            self.assertEqual(json.loads(p_bad.stdout)["error_code"], "E_INVALID_ARGS")

    def test_region_contrast_low_contrast_selected_button(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # High global contrast (black & white), but button region is low-contrast gray on light gray
            btn_p = root / "btn.png"
            btn_p.write_bytes(
                make_rgba_png(
                    100,
                    60,
                    lambda x, y: (
                        (180, 180, 180, 255)
                        if (10 <= x < 50 and 10 <= y < 30 and x % 2 == 0)
                        else (
                            (215, 215, 215, 255)
                            if (10 <= x < 50 and 10 <= y < 30)
                            else ((10, 10, 10, 255) if y >= 45 else (255, 255, 255, 255))
                        )
                    ),
                )
            )
            p_fail = run_cli(
                "inspect",
                "--target",
                str(btn_p),
                "--min-contrast",
                "4.5",
                "--region",
                "selected_btn:10,10,40,20",
                "--json",
            )
            self.assertEqual(p_fail.returncode, 2, p_fail.stdout)
            d = json.loads(p_fail.stdout)
            self.assertTrue(any(v["rule"] == "low_region_contrast" and v["region"] == "selected_btn" for v in d["violations"]))
            crops = [c for c in d["failing_crops"] if c["reason"] == "low_region_contrast"]
            self.assertEqual(len(crops), 1)
            self.assertEqual((crops[0]["x"], crops[0]["y"], crops[0]["w"], crops[0]["h"]), (10, 10, 40, 20))

    def test_diff_exact_multiple_diff_bboxes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_p = root / "base.png"
            cand_p = root / "cand.png"
            base_p.write_bytes(make_ui_rgb_png(100, 80))

            # Paint two disjoint changed rectangles: [10, 12, 8, 6] and [70, 50, 12, 10]
            rows: list[bytes] = []
            base_rows = []
            for y in range(80):
                row = bytearray()
                for x in range(100):
                    if (10 <= x < 18 and 12 <= y < 18) or (70 <= x < 82 and 50 <= y < 60):
                        row.extend((250, 10, 10))
                    elif y < 16:
                        row.extend((20, 24, 32))
                    elif x % 20 == 0 or y % 20 == 0:
                        row.extend((180, 185, 195))
                    else:
                        row.extend((245, 247, 250))
                rows.append(bytes(row))
            cand_p.write_bytes(make_png(100, 80, rows, color_type=2, bit_depth=8))

            # Recreate exact base_p without block
            for y in range(80):
                row = bytearray()
                for x in range(100):
                    if y < 16:
                        row.extend((20, 24, 32))
                    elif x % 20 == 0 or y % 20 == 0:
                        row.extend((180, 185, 195))
                    else:
                        row.extend((245, 247, 250))
                base_rows.append(bytes(row))
            base_p.write_bytes(make_png(100, 80, base_rows, color_type=2, bit_depth=8))

            p_diff = run_cli(
                "diff",
                "--baseline",
                str(base_p),
                "--candidate",
                str(cand_p),
                "--max-diff-ratio",
                "0.001",
                "--sample-step",
                "1",
                "--json",
            )
            self.assertEqual(p_diff.returncode, 2, p_diff.stdout)
            d = json.loads(p_diff.stdout)
            bboxes = d["diff_bboxes"]
            self.assertEqual(len(bboxes), 2)
            # Largest first: [70, 50, 12, 10] (120px), then [10, 12, 8, 6] (48px)
            self.assertEqual((bboxes[0]["x"], bboxes[0]["y"], bboxes[0]["w"], bboxes[0]["h"], bboxes[0]["changed_pixels"]), (70, 50, 12, 10, 120))
            self.assertEqual((bboxes[1]["x"], bboxes[1]["y"], bboxes[1]["w"], bboxes[1]["h"], bboxes[1]["changed_pixels"]), (10, 12, 8, 6, 48))
            self.assertEqual(len(d["failing_crops"]), 2)
            self.assertEqual((d["failing_crops"][0]["x"], d["failing_crops"][0]["y"]), (70, 50))

            # Identical images -> empty diff_bboxes
            p_same = run_cli("diff", "--baseline", str(base_p), "--candidate", str(base_p), "--json")
            self.assertEqual(p_same.returncode, 0, p_same.stdout)
            self.assertEqual(json.loads(p_same.stdout)["diff_bboxes"], [])

    def test_security_v3_symlink_traversal_and_malformed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            good = root / "good.png"
            good.write_bytes(make_ui_rgb_png(24, 24))
            sym = root / "sym.png"
            sym.symlink_to(good)
            p_sym = run_cli("inspect", "--target", str(sym), "--check-alpha", "--grid-step", "4", "--json")
            self.assertEqual(p_sym.returncode, 1)
            self.assertEqual(json.loads(p_sym.stdout)["error_code"], "E_SYMLINK")

            p_trav = run_cli("inspect", "--target", str(root / ".." / "x.png"), "--check-alpha", "--json")
            self.assertEqual(p_trav.returncode, 1)
            self.assertEqual(json.loads(p_trav.stdout)["error_code"], "E_PATH_TRAVERSAL")

            bad_png = root / "bad.png"
            bad_png.write_bytes(b"\x89PNG\r\n\x1a\ncorrupt")
            p_bad = run_cli("inspect", "--target", str(bad_png), "--check-alpha", "--json")
            self.assertEqual(p_bad.returncode, 1)
            self.assertEqual(json.loads(p_bad.stdout)["error_code"], "E_IMAGE_DECODE")

            # Circular sprite must NOT trigger false-positive interior alpha holes
            circ_p = root / "circle.png"
            circ_p.write_bytes(
                make_rgba_png(
                    32,
                    32,
                    lambda x, y: (
                        (20, 140, 220, 255)
                        if ((x - 15.5) ** 2 + (y - 15.5) ** 2) <= 10.0 ** 2
                        else (0, 0, 0, 0)
                    ),
                )
            )
            p_circ = run_cli("inspect", "--target", str(circ_p), "--forbid-alpha-holes", "--json")
            self.assertEqual(p_circ.returncode, 0, p_circ.stdout)
            self.assertEqual(json.loads(p_circ.stdout)["items"][0]["metrics"]["alpha"]["interior_alpha_holes"], 0)

            # Semi-transparent interior pixel fails --expect-opaque-bg as semi_transparent_bg
            semi_p = root / "semi.png"
            semi_p.write_bytes(
                make_rgba_png(
                    24,
                    24,
                    lambda x, y: (50, 50, 50, 180) if (8 <= x < 16 and 8 <= y < 16) else (240, 240, 240, 255),
                )
            )
            p_semi = run_cli("inspect", "--target", str(semi_p), "--expect-opaque-bg", "--json")
            self.assertEqual(p_semi.returncode, 2, p_semi.stdout)
            self.assertTrue(any(v["rule"] == "semi_transparent_bg" for v in json.loads(p_semi.stdout)["violations"]))

            # Opaque RGB sprite with --grid-step detects content bbox off-grid
            rgb_off = root / "rgb_off.png"
            rgb_off.write_bytes(make_ui_rgb_png(32, 32, block_rect=(5, 7, 10, 10), block_color=(20, 20, 200)))
            p_rgb_grid = run_cli("inspect", "--target", str(rgb_off), "--grid-step", "8", "--json")
            self.assertEqual(p_rgb_grid.returncode, 2, p_rgb_grid.stdout)
            self.assertFalse(json.loads(p_rgb_grid.stdout)["items"][0]["metrics"]["grid_alignment"]["bbox_aligned"])

            # Invalid layout --grid-step and --playable-rect -> exit 1
            lay_p = root / "lay_ok.json"
            lay_p.write_text(json.dumps({"viewport": {"w": 100, "h": 100}, "nodes": []}), encoding="utf-8")
            for bad_args in (
                ["layout", "--input", str(lay_p), "--grid-step", "-2", "--json"],
                ["layout", "--input", str(lay_p), "--playable-rect", "bad", "--json"],
            ):
                p_err = run_cli(*bad_args)
                self.assertEqual(p_err.returncode, 1, p_err.stdout)
                self.assertEqual(json.loads(p_err.stdout)["error_code"], "E_INVALID_ARGS")


class TestVisualDiffQcV3InProcess(unittest.TestCase):
    """In-process coverage tests exercising all v3 code paths directly."""

    @classmethod
    def setUpClass(cls) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("visual_diff_qc_v3_mod", SCRIPT_PATH)
        assert spec is not None and spec.loader is not None
        cls.mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = cls.mod
        spec.loader.exec_module(cls.mod)

    def _call_main(self, args: list[str]) -> tuple[int, str, str]:
        import contextlib
        import io

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = self.mod.main(args)
        return rc, out.getvalue(), err.getvalue()

    def test_inprocess_v3_alpha_grid_contrast_hud_diff_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # RGBA sprite with hole
            hole_p = root / "hole.png"
            hole_p.write_bytes(
                make_rgba_png(
                    24,
                    24,
                    lambda x, y: (
                        (0, 0, 0, 0)
                        if (10 <= x < 14 and 10 <= y < 14)
                        else ((30, 90, 180, 255) if (5 <= x < 19 and 5 <= y < 19) else (0, 0, 0, 0))
                    ),
                )
            )
            rc, out, _ = self._call_main([
                "inspect", "--target", str(hole_p), "--check-alpha", "--require-alpha",
                "--expect-opaque-bg", "--max-transparent-ratio", "0.1", "--grid-step", "4", "--json",
            ])
            self.assertEqual(rc, 2, out)
            self.assertTrue(any(v["rule"] == "unexpected_alpha_hole" for v in json.loads(out)["violations"]))

            # forbid-alpha-holes standalone path + semi_transparent_bg
            rc_h, out_h, _ = self._call_main(["inspect", "--target", str(hole_p), "--forbid-alpha-holes", "--json"])
            self.assertEqual(rc_h, 2, out_h)
            semi_p = root / "semi.png"
            semi_p.write_bytes(make_rgba_png(20, 20, lambda x, y: (50, 50, 50, 180) if (6 <= x < 14 and 6 <= y < 14) else (240, 240, 240, 255)))
            rc_s, out_s, _ = self._call_main(["inspect", "--target", str(semi_p), "--expect-opaque-bg", "--json"])
            self.assertEqual(rc_s, 2, out_s)
            self.assertTrue(any(v["rule"] == "semi_transparent_bg" for v in json.loads(out_s)["violations"]))

            # Gray+Alpha, Indexed+tRNS, RGB+tRNS, 16-bit RGBA, RGB opaque + grid + region contrast
            ga_p = root / "ga.png"
            ga_p.write_bytes(make_gray_alpha_png(16, 16, lambda x, y: (30, 255) if (4 <= x < 12 and 4 <= y < 12) else (255, 128)))
            self.assertEqual(self._call_main(["inspect", "--target", str(ga_p), "--check-alpha", "--json"])[0], 0)

            idx_p = root / "idx.png"
            idx_p.write_bytes(make_indexed_trns_png(16, 16, [(255, 0, 0), (0, 180, 0)], [0, 255], lambda x, y: 1 if (4 <= x < 12 and 4 <= y < 12) else 0))
            self.assertEqual(self._call_main(["inspect", "--target", str(idx_p), "--require-alpha", "--json"])[0], 0)

            trns_p = root / "rgb_trns.png"
            trns_p.write_bytes(make_rgb_trns_png(16, 16, (255, 0, 255), lambda x, y: (20, 40, 200) if (2 <= x < 14 and 2 <= y < 14) else (255, 0, 255)))
            self.assertEqual(self._call_main(["inspect", "--target", str(trns_p), "--require-alpha", "--json"])[0], 0)

            rgba16_p = root / "rgba16.png"
            rgba16_p.write_bytes(make_rgba_png(16, 16, lambda x, y: (10, 200, 30, 255) if (4 <= x < 12 and 4 <= y < 12) else (0, 0, 0, 0), bit_depth=16))
            self.assertEqual(self._call_main(["inspect", "--target", str(rgba16_p), "--require-alpha", "--json"])[0], 0)

            rgb_p = root / "rgb.png"
            rgb_p.write_bytes(make_ui_rgb_png(40, 40, block_rect=(5, 7, 10, 10), block_color=(180, 180, 180)))
            rc_rg, out_rg, _ = self._call_main([
                "inspect", "--target", str(rgb_p), "--require-alpha", "--grid-step", "8",
                "--min-contrast", "4.5", "--region", "low:5,7,10,10", "--json",
            ])
            self.assertEqual(rc_rg, 2, out_rg)

            # BMP non-PNG alpha branch
            bmp_p = root / "plain.bmp"
            bmp_p.write_bytes(make_bmp24(16, 16))
            rc_b, out_b, _ = self._call_main(["inspect", "--target", str(bmp_p), "--check-alpha", "--json"])
            self.assertEqual(rc_b, 0, out_b)

            # Invalid alpha/grid args
            for bad_args in (
                ["inspect", "--target", str(rgb_p), "--max-transparent-ratio", "2.0", "--json"],
                ["inspect", "--target", str(rgb_p), "--grid-step", "0", "--json"],
            ):
                self.assertEqual(self._call_main(bad_args)[0], 1)

            # Grayscale tRNS + 16-bit Gray+Alpha + 16-bit RGB tRNS branches
            gray_trns = root / "g_trns.png"
            ihdr = struct.pack(">IIBBBBB", 8, 8, 8, 0, 0, 0, 0)
            raw = b"".join(b"\x00" + bytes([0 if (x == 0 or y == 0) else 200 for x in range(8)]) for y in range(8))
            gray_trns.write_bytes(
                b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"tRNS", struct.pack(">H", 0))
                + _png_chunk(b"IDAT", zlib.compress(raw)) + _png_chunk(b"IEND", b"")
            )
            self.assertEqual(self._call_main(["inspect", "--target", str(gray_trns), "--require-alpha", "--json"])[0], 0)

            ga16 = root / "ga16.png"
            ga16_rows = [b"".join(struct.pack(">HH", 200 << 8, (255 if 2 <= x < 6 else 0) << 8) for x in range(8)) for _ in range(8)]
            ga16.write_bytes(make_png(8, 8, ga16_rows, color_type=4, bit_depth=16))
            self.assertEqual(self._call_main(["inspect", "--target", str(ga16), "--require-alpha", "--json"])[0], 0)

            # Layout: HUD occlusion, grid misalignment, overflow_px + invalid rect errors
            lay = root / "lay.json"
            lay.write_text(
                json.dumps({
                    "viewport": {"w": 300, "h": 200},
                    "nodes": [
                        {"id": "h1", "role": "hud", "frame": {"x": 0, "y": 0, "w": 300, "h": 40}},
                        {"id": "b1", "role": "button", "frame": {"x": 15, "y": 24, "w": 80, "h": 32}},
                        {"id": "o1", "role": "text", "frame": {"x": 280, "y": 190, "w": 40, "h": 30}},
                    ],
                }),
                encoding="utf-8",
            )
            rc_l, out_l, _ = self._call_main([
                "layout", "--input", str(lay), "--grid-step", "8",
                "--hud-rect", "0,180,300,20", "--playable-rect", "0,20,300,170", "--json",
            ])
            self.assertEqual(rc_l, 2, out_l)
            dl = json.loads(out_l)
            self.assertGreaterEqual(dl["hud_occlusion_count"], 2)
            self.assertGreaterEqual(dl["grid_misalignment_count"], 1)
            self.assertEqual(dl["crop_out_of_bounds_count"], 1)

            for bad_r in ("1,2", "a,b,c,d", "nan,0,10,10", "0,0,0,10"):
                with self.assertRaises(self.mod.QcError):
                    self.mod._parse_float_rect(bad_r, "--hud-rect")

            # Diff: two disjoint components, ignore-rect, dimension mismatch
            base = root / "base.png"
            cand = root / "cand.png"
            base.write_bytes(make_ui_rgb_png(60, 40))
            cand.write_bytes(make_ui_rgb_png(60, 40, block_rect=(10, 10, 8, 6), block_color=(240, 20, 20)))
            rc_d, out_d, _ = self._call_main([
                "diff", "--baseline", str(base), "--candidate", str(cand),
                "--max-diff-ratio", "0.001", "--sample-step", "1", "--json",
            ])
            self.assertEqual(rc_d, 2, out_d)
            self.assertEqual(len(json.loads(out_d)["diff_bboxes"]), 1)
            rc_di, out_di, _ = self._call_main([
                "diff", "--baseline", str(base), "--candidate", str(cand),
                "--ignore-rect", "8,8,12,10", "--max-diff-ratio", "0.001", "--json",
            ])
            self.assertEqual(rc_di, 0, out_di)
            self.assertEqual(json.loads(out_di)["diff_bboxes"], [])


if __name__ == "__main__":
    unittest.main()
