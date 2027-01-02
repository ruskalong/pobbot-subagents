"""Adversarial red-green unit tests for visual-diff-qc (scripts/run.py)."""

from __future__ import annotations

import json
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
SCRIPT_PATH = SKILL_DIR / "scripts" / "run.py"


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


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


def make_png(
    width: int,
    height: int,
    rows: list[bytes],
    *,
    color_type: int = 2,
    bit_depth: int = 8,
    filter_modes: list[int] | None = None,
    palette: bytes | None = None,
    trns: bytes | None = None,
    interlace: int = 0,
) -> bytes:
    """Build a valid PNG byte stream in pure stdlib Python for deterministic tests."""
    bpp_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    bpp = max(1, bpp_map[color_type] * (bit_depth // 8))
    raw_scanlines = bytearray()
    prev_row = bytes(len(rows[0])) if rows else b""

    for idx, row in enumerate(rows):
        mode = filter_modes[idx % len(filter_modes)] if filter_modes else 0
        raw_scanlines.append(mode)
        if mode == 0:
            raw_scanlines.extend(row)
        elif mode == 1:
            for i, val in enumerate(row):
                left = row[i - bpp] if i >= bpp else 0
                raw_scanlines.append((val - left) & 0xFF)
        elif mode == 2:
            for i, val in enumerate(row):
                up = prev_row[i]
                raw_scanlines.append((val - up) & 0xFF)
        elif mode == 3:
            for i, val in enumerate(row):
                left = row[i - bpp] if i >= bpp else 0
                up = prev_row[i]
                raw_scanlines.append((val - ((left + up) // 2)) & 0xFF)
        elif mode == 4:
            for i, val in enumerate(row):
                left = row[i - bpp] if i >= bpp else 0
                up = prev_row[i]
                up_left = prev_row[i - bpp] if i >= bpp else 0
                raw_scanlines.append((val - _paeth_predictor(left, up, up_left)) & 0xFF)
        prev_row = row

    ihdr = struct.pack(">IIBBBBB", width, height, bit_depth, color_type, 0, 0, interlace)
    out = bytearray(b"\x89PNG\r\n\x1a\n")
    out.extend(_png_chunk(b"IHDR", ihdr))
    if palette is not None:
        out.extend(_png_chunk(b"PLTE", palette))
    if trns is not None:
        out.extend(_png_chunk(b"tRNS", trns))
    out.extend(_png_chunk(b"IDAT", zlib.compress(bytes(raw_scanlines))))
    out.extend(_png_chunk(b"IEND", b""))
    return bytes(out)


def make_ui_rgb_png(
    width: int = 80,
    height: int = 60,
    *,
    bg: tuple[int, int, int] = (248, 248, 248),
    header: tuple[int, int, int] = (28, 32, 38),
    accent: tuple[int, int, int] = (15, 118, 220),
    block_rect: tuple[int, int, int, int] | None = None,
    block_color: tuple[int, int, int] = (220, 40, 40),
    filter_modes: list[int] | None = None,
) -> bytes:
    """Create a synthetic UI-like PNG with header, cards, text-like stripes, and optional diff block."""
    rows: list[bytes] = []
    for y in range(height):
        row = bytearray()
        for x in range(width):
            if block_rect is not None:
                bx, by, bw, bh = block_rect
                if bx <= x < bx + bw and by <= y < by + bh:
                    row.extend(block_color)
                    continue
            if y < 12:
                color = header
            elif 18 <= y < 28 and 8 <= x < width - 8 and ((x + y) % 3 == 0):
                color = accent
            elif 34 <= y < 50 and 10 <= x < width - 10 and (x % 4 == 0 or y % 4 == 0):
                color = (40, 44, 52)
            else:
                color = bg
            row.extend(color)
        rows.append(bytes(row))
    return make_png(width, height, rows, color_type=2, bit_depth=8, filter_modes=filter_modes)


def make_solid_png(width: int = 40, height: int = 40, rgb: tuple[int, int, int] = (255, 255, 255)) -> bytes:
    row = bytes(rgb) * width
    return make_png(width, height, [row] * height, color_type=2, bit_depth=8)


def make_bmp24(width: int, height: int, pixels: list[list[tuple[int, int, int]]]) -> bytes:
    """Create an uncompressed 24-bit bottom-up BMP byte stream."""
    row_stride = (width * 3 + 3) & ~3
    pad = row_stride - width * 3
    body = bytearray()
    for y in range(height - 1, -1, -1):
        for x in range(width):
            r, g, b = pixels[y][x]
            body.extend((b, g, r))
        body.extend(b"\x00" * pad)
    file_size = 54 + len(body)
    file_header = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, 54)
    dib_header = struct.pack("<IIIHHIIIIII", 40, width, height, 1, 24, 0, len(body), 2835, 2835, 0, 0)
    return file_header + dib_header + bytes(body)


def run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


class TestVisualDiffQcCli(unittest.TestCase):
    def test_executable_and_help_advertises_json(self) -> None:
        self.assertTrue(SCRIPT_PATH.is_file(), f"missing script: {SCRIPT_PATH}")
        self.assertTrue(SCRIPT_PATH.stat().st_mode & stat.S_IXUSR, "run.py must be executable")
        for args in (["--help"], ["inspect", "--help"], ["diff", "--help"], ["layout", "--help"], ["probe", "--help"], ["suite", "--help"]):
            proc = run_cli(*args)
            self.assertEqual(proc.returncode, 0, f"{args} failed: {proc.stderr}")
            self.assertIn("--json", proc.stdout)

    def test_inspect_rich_ui_png_all_filters_and_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # RGB with all 5 PNG filter modes
            rgb_path = root / "ui_rgb.png"
            rgb_path.write_bytes(make_ui_rgb_png(80, 60, filter_modes=[0, 1, 2, 3, 4]))

            # RGBA
            rgba_rows = []
            for y in range(24):
                row = bytearray()
                for x in range(32):
                    c = (20, 20, 20, 255) if (x + y) % 2 == 0 else (240, 240, 240, 255)
                    row.extend(c)
                rgba_rows.append(bytes(row))
            rgba_path = root / "ui_rgba.png"
            rgba_path.write_bytes(make_png(32, 24, rgba_rows, color_type=6, filter_modes=[1, 4]))

            # Grayscale (color_type=0)
            gray_rows = [bytes([20 if (x + y) % 2 == 0 else 230 for x in range(20)]) for y in range(20)]
            gray_path = root / "ui_gray.png"
            gray_path.write_bytes(make_png(20, 20, gray_rows, color_type=0, filter_modes=[2]))

            # Grayscale + Alpha (color_type=4)
            ga_rows = []
            for y in range(20):
                row = bytearray()
                for x in range(20):
                    row.extend((15, 255) if y < 10 else (240, 255))
                ga_rows.append(bytes(row))
            ga_path = root / "ui_ga.png"
            ga_path.write_bytes(make_png(20, 20, ga_rows, color_type=4, filter_modes=[3]))

            # Indexed palette + tRNS (color_type=3)
            palette = bytes([255, 255, 255, 20, 30, 40, 0, 120, 220])
            idx_rows = [bytes([(x + y) % 3 for x in range(24)]) for y in range(24)]
            idx_path = root / "ui_indexed.png"
            idx_path.write_bytes(make_png(24, 24, idx_rows, color_type=3, palette=palette, trns=bytes([255, 255, 200])))

            # 16-bit RGB
            rgb16_rows = []
            for y in range(16):
                row = bytearray()
                for x in range(16):
                    val = 1000 if (x + y) % 2 == 0 else 62000
                    row.extend(struct.pack(">HHH", val, val, val))
                rgb16_rows.append(bytes(row))
            rgb16_path = root / "ui_16bit.png"
            rgb16_path.write_bytes(make_png(16, 16, rgb16_rows, color_type=2, bit_depth=16))

            # BMP 24-bit
            bmp_pixels = [
                [(20, 20, 20) if (x + y) % 2 == 0 else (240, 240, 240) for x in range(20)]
                for y in range(20)
            ]
            bmp_path = root / "ui.bmp"
            bmp_path.write_bytes(make_bmp24(20, 20, bmp_pixels))

            proc = run_cli(
                "inspect",
                "--target",
                str(rgb_path),
                "--expect-size",
                "80x60",
                "--min-contrast",
                "4.5",
                "--min-edge-density",
                "0.01",
                "--region",
                "header:0,0,80,12",
                "--region",
                "body:0.0,0.2,1.0,0.8",
                "--sample-step",
                "1",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "pass")
            self.assertEqual(payload["checked_count"], 1)
            item = payload["items"][0]
            self.assertEqual(item["metrics"]["width"], 80)
            self.assertEqual(item["metrics"]["height"], 60)
            self.assertGreaterEqual(item["metrics"]["contrast_ratio_p95_p05"], 4.5)
            self.assertIn("header", item["metrics"]["regions"])
            self.assertIn("body", item["metrics"]["regions"])
            self.assertLess(item["metrics"]["regions"]["header"]["luma_mean"], 60.0)

            # Batch directory scan of all PNGs
            batch = run_cli("inspect", "--target", str(root), "--glob", "*.png", "--json")
            self.assertEqual(batch.returncode, 0, batch.stdout + batch.stderr)
            batch_data = json.loads(batch.stdout)
            self.assertEqual(batch_data["status"], "pass")
            self.assertEqual(batch_data["checked_count"], 6)

            # BMP inspect
            bmp_proc = run_cli("inspect", "--target", str(bmp_path), "--expect-size", "20x20", "--json")
            self.assertEqual(bmp_proc.returncode, 0, bmp_proc.stdout + bmp_proc.stderr)
            self.assertEqual(json.loads(bmp_proc.stdout)["status"], "pass")

    def test_inspect_catches_blank_screen_and_size_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blank = Path(tmp) / "blank.png"
            blank.write_bytes(make_solid_png(40, 40, (255, 255, 255)))

            proc = run_cli(
                "inspect",
                "--target",
                str(blank),
                "--expect-size",
                "80x60",
                "--min-contrast",
                "3.0",
                "--json",
            )
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "fail")
            rules = {v["rule"] for v in payload["items"][0]["violations"]}
            self.assertIn("blank_or_solid_frame", rules)
            self.assertIn("size_mismatch", rules)
            self.assertIn("low_contrast", rules)

    def test_diff_detects_localized_change_and_respects_ignore_rect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "base.png"
            cand = root / "cand.png"
            base.write_bytes(make_ui_rgb_png(80, 60))
            # Change a 10x10 block at (60, 40)
            cand.write_bytes(make_ui_rgb_png(80, 60, block_rect=(60, 40, 10, 10), block_color=(230, 30, 30)))

            # Without ignore rect: fails tight --max-diff-ratio and locates bbox
            proc_fail = run_cli(
                "diff",
                "--baseline",
                str(base),
                "--candidate",
                str(cand),
                "--max-diff-ratio",
                "0.005",
                "--sample-step",
                "1",
                "--json",
            )
            self.assertEqual(proc_fail.returncode, 2, proc_fail.stdout + proc_fail.stderr)
            data_fail = json.loads(proc_fail.stdout)
            self.assertEqual(data_fail["status"], "fail")
            self.assertTrue(data_fail["dimension_match"])
            self.assertEqual(data_fail["changed_bbox"], [60, 40, 10, 10])
            self.assertGreater(data_fail["changed_pixel_ratio"], 0.015)
            self.assertTrue(data_fail["top_hotspots"])

            # Interaction check (--min-diff-ratio) passes because change occurred
            proc_changed = run_cli(
                "diff",
                "--baseline",
                str(base),
                "--candidate",
                str(cand),
                "--min-diff-ratio",
                "0.01",
                "--sample-step",
                "1",
                "--json",
            )
            self.assertEqual(proc_changed.returncode, 0, proc_changed.stdout + proc_changed.stderr)

            # With --ignore-rect covering the changed block: diff becomes 0 and passes!
            proc_masked = run_cli(
                "diff",
                "--baseline",
                str(base),
                "--candidate",
                str(cand),
                "--ignore-rect",
                "60,40,10,10",
                "--max-diff-ratio",
                "0.0",
                "--sample-step",
                "1",
                "--json",
            )
            self.assertEqual(proc_masked.returncode, 0, proc_masked.stdout + proc_masked.stderr)
            masked_data = json.loads(proc_masked.stdout)
            self.assertEqual(masked_data["changed_pixel_ratio"], 0.0)
            self.assertIsNone(masked_data["changed_bbox"])

            # Identical images fail --min-diff-ratio
            proc_no_change = run_cli(
                "diff",
                "--baseline",
                str(base),
                "--candidate",
                str(base),
                "--min-diff-ratio",
                "0.01",
                "--json",
            )
            self.assertEqual(proc_no_change.returncode, 2)

            # Dimension mismatch fails with exit 2
            other = root / "other.png"
            other.write_bytes(make_ui_rgb_png(40, 30))
            proc_dim = run_cli("diff", "--baseline", str(base), "--candidate", str(other), "--json")
            self.assertEqual(proc_dim.returncode, 2)
            self.assertFalse(json.loads(proc_dim.stdout)["dimension_match"])

    def test_layout_passes_clean_tree_and_catches_geometry_defects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clean_layout = {
                "viewport": {"width": 390, "height": 844},
                "children": [
                    {"id": "nav", "role": "header", "label": "Settings", "frame": {"x": 0, "y": 0, "w": 390, "h": 56}},
                    {"id": "btn_save", "role": "button", "label": "Save", "frame": {"x": 20, "y": 80, "w": 120, "h": 44}},
                    {"id": "btn_cancel", "role": "button", "label": "Cancel", "frame": {"x": 160, "y": 80, "w": 120, "h": 44}},
                    {"id": "hidden_bad", "role": "button", "visible": False, "frame": {"x": -99, "y": 0, "w": 0, "h": 0}},
                ],
            }
            clean_path = root / "clean.json"
            clean_path.write_text(json.dumps(clean_layout), encoding="utf-8")

            proc_ok = run_cli(
                "layout",
                "--input",
                str(clean_path),
                "--min-target-px",
                "44",
                "--require-label",
                "Settings",
                "--require-label",
                "Save",
                "--flag-ellipsis",
                "--json",
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
            ok_data = json.loads(proc_ok.stdout)
            self.assertEqual(ok_data["status"], "pass")
            self.assertEqual(ok_data["visible_count"], 3)

            broken_layout = {
                "viewport": {"width": 390, "height": 844},
                "nodes": [
                    {"id": "overflow_card", "role": "group", "label": "Long Title...", "x": 300, "y": 20, "width": 140, "height": 40},
                    {"id": "tiny_btn", "role": "button", "label": "OK", "bounds": [10, 100, 18, 18]},
                    {"id": "overlap_a", "role": "button", "label": "Primary", "x": 20, "y": 200, "width": 100, "height": 44},
                    {"id": "overlap_b", "role": "button", "label": "Secondary", "x": 40, "y": 200, "width": 100, "height": 44},
                    {"id": "ghost", "role": "text", "label": "Ghost", "x": 10, "y": 300, "width": 0, "height": 20},
                ],
            }
            broken_path = root / "broken.json"
            broken_path.write_text(json.dumps(broken_layout), encoding="utf-8")

            proc_bad = run_cli(
                "layout",
                "--input",
                str(broken_path),
                "--min-target-px",
                "44",
                "--require-label",
                "MustExist",
                "--flag-ellipsis",
                "--json",
            )
            self.assertEqual(proc_bad.returncode, 2, proc_bad.stdout + proc_bad.stderr)
            bad_data = json.loads(proc_bad.stdout)
            self.assertEqual(bad_data["status"], "fail")
            rules = {v["rule"] for v in bad_data["violations"]}
            self.assertIn("viewport_overflow", rules)
            self.assertIn("small_touch_target", rules)
            self.assertIn("sibling_overlap", rules)
            self.assertIn("zero_size_visible", rules)
            self.assertIn("missing_required_label", rules)
            self.assertIn("text_ellipsis_truncation", rules)

    def test_probe_log_cmd_metrics_and_secret_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_sk = "sk-" + "live-" + "AbCdEf1234567890"
            fake_gh = "ghp_" + "9876543210abcdef"
            fake_home = "/" + "Users" + "/alice/secret.env"
            log_file = root / "run.log"
            log_file.write_text(
                "\n".join(
                    [
                        "INFO startup complete",
                        "METRIC rss_mb=128.5 latency_ms=42",
                        f"ERROR token={fake_sk} gh={fake_gh} path={fake_home}",
                        "TEST SUCCEEDED",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            # Passing probe with metric assertions
            proc_ok = run_cli(
                "probe",
                "--log",
                str(log_file),
                "--require",
                "TEST SUCCEEDED",
                "--metric",
                "rss_mb:rss_mb=([0-9.]+):<=:256",
                "--metric",
                "latency_ms:latency_ms=([0-9.]+):<:100",
                "--json",
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
            ok_data = json.loads(proc_ok.stdout)
            self.assertEqual(ok_data["status"], "pass")
            self.assertEqual(ok_data["metrics"]["rss_mb"], 128.5)
            self.assertEqual(ok_data["metrics"]["latency_ms"], 42.0)

            # Failing probe must redact secrets and home paths in matched snippet
            proc_fail = run_cli(
                "probe",
                "--log",
                str(log_file),
                "--forbid",
                "ERROR",
                "--metric",
                "rss_mb:rss_mb=([0-9.]+):<=:64",
                "--json",
            )
            self.assertEqual(proc_fail.returncode, 2, proc_fail.stdout + proc_fail.stderr)
            self.assertNotIn(fake_sk, proc_fail.stdout)
            self.assertNotIn(fake_gh, proc_fail.stdout)
            self.assertNotIn("alice", proc_fail.stdout)
            fail_data = json.loads(proc_fail.stdout)
            self.assertEqual(fail_data["status"], "fail")
            self.assertGreaterEqual(len(fail_data["forbidden_matches"]), 1)
            self.assertGreaterEqual(len(fail_data["metric_violations"]), 1)

            # Direct argv command execution (no shell=True)
            cmd_json = json.dumps([sys.executable, "-c", "print('READY p99=18')"])
            proc_cmd = run_cli(
                "probe",
                "--cmd-json",
                cmd_json,
                "--expect-exit",
                "0",
                "--max-duration-ms",
                "10000",
                "--require",
                "READY",
                "--metric",
                "p99:p99=([0-9]+):<=:50",
                "--default-error-rules",
                "--json",
            )
            self.assertEqual(proc_cmd.returncode, 0, proc_cmd.stdout + proc_cmd.stderr)
            self.assertEqual(json.loads(proc_cmd.stdout)["metrics"]["p99"], 18.0)

            # Command timeout fails closed (exit 1)
            cmd_slow = json.dumps([sys.executable, "-c", "import time; time.sleep(5)"])
            proc_to = run_cli("probe", "--cmd-json", cmd_slow, "--timeout", "0.2", "--json")
            self.assertEqual(proc_to.returncode, 1)
            self.assertEqual(json.loads(proc_to.stdout)["error_code"], "E_CMD_TIMEOUT")

    def test_suite_runs_mixed_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            img_a = root / "a.png"
            img_b = root / "b.png"
            img_a.write_bytes(make_ui_rgb_png(64, 48))
            img_b.write_bytes(make_ui_rgb_png(64, 48))
            layout_p = root / "tree.json"
            layout_p.write_text(
                json.dumps({"viewport": {"width": 390, "height": 844}, "nodes": [{"id": "b1", "role": "button", "label": "Go", "x": 10, "y": 10, "width": 80, "height": 44}]}),
                encoding="utf-8",
            )
            log_p = root / "app.log"
            log_p.write_text("BOOT OK score=95\n", encoding="utf-8")

            cfg_p = root / "suite.json"
            cfg_p.write_text(
                json.dumps(
                    {
                        "checks": [
                            {"name": "screen_a", "type": "inspect", "target": "a.png", "expect_size": "64x48"},
                            {"name": "no_regression", "type": "diff", "baseline": "a.png", "candidate": "b.png", "max_diff_ratio": 0.0},
                            {"name": "layout_ok", "type": "layout", "input": "tree.json", "require_labels": ["Go"]},
                            {"name": "boot_log", "type": "probe", "logs": ["app.log"], "require": ["BOOT OK"], "metrics": ["score:score=([0-9]+):>=:90"]},
                        ]
                    }
                ),
                encoding="utf-8",
            )

            proc = run_cli("suite", "--config", str(cfg_p), "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["status"], "pass")
            self.assertEqual(data["checks_passed"], 4)
            self.assertEqual(data["checks_failed"], 0)

    def test_security_symlink_traversal_and_corrupt_inputs_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_img = root / "real.png"
            real_img.write_bytes(make_ui_rgb_png(32, 32))
            sym_img = root / "escape.png"
            sym_img.symlink_to(real_img)

            # Symlink target rejected fail-closed
            proc_sym = run_cli("inspect", "--target", str(sym_img), "--json")
            self.assertEqual(proc_sym.returncode, 1)
            self.assertEqual(json.loads(proc_sym.stdout)["error_code"], "E_SYMLINK")

            # Traversal segment rejected fail-closed
            proc_trav = run_cli("inspect", "--target", "../escape.png", "--json", cwd=root)
            self.assertEqual(proc_trav.returncode, 1)
            self.assertEqual(json.loads(proc_trav.stdout)["error_code"], "E_PATH_TRAVERSAL")

            # Corrupt PNG rejected fail-closed
            corrupt = root / "corrupt.png"
            corrupt.write_bytes(b"\x89PNG\r\n\x1a\n" + b"garbage_bytes")
            proc_corrupt = run_cli("inspect", "--target", str(corrupt), "--json")
            self.assertEqual(proc_corrupt.returncode, 1)
            self.assertEqual(json.loads(proc_corrupt.stdout)["error_code"], "E_IMAGE_DECODE")

            # Interlaced PNG rejected fail-closed
            interlaced = root / "interlaced.png"
            interlaced.write_bytes(make_png(8, 8, [bytes(24)] * 8, color_type=2, interlace=1))
            proc_int = run_cli("inspect", "--target", str(interlaced), "--json")
            self.assertEqual(proc_int.returncode, 1)
            self.assertEqual(json.loads(proc_int.stdout)["error_code"], "E_IMAGE_DECODE")

            # Missing file rejected fail-closed
            proc_missing = run_cli("layout", "--input", str(root / "nope.json"), "--json")
            self.assertEqual(proc_missing.returncode, 1)
            self.assertEqual(json.loads(proc_missing.stdout)["error_code"], "E_NOT_FOUND")

            # Invalid --cmd-json rejected fail-closed
            proc_bad_cmd = run_cli("probe", "--cmd-json", '"not-a-list"', "--json")
            self.assertEqual(proc_bad_cmd.returncode, 1)
            self.assertEqual(json.loads(proc_bad_cmd.stdout)["error_code"], "E_INVALID_ARGS")


class TestVisualDiffQcInProcess(unittest.TestCase):
    """In-process tests exercising CLI main(), human output, decoders, and edge branches."""

    @classmethod
    def setUpClass(cls) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("visual_diff_qc_run", SCRIPT_PATH)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules["visual_diff_qc_run"] = mod
        spec.loader.exec_module(mod)
        cls.mod = mod

    def _call_main(self, argv: list[str]) -> tuple[int, str, str]:
        import contextlib
        import io

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            code = self.mod.main(argv)
        return code, out_buf.getvalue(), err_buf.getvalue()

    def test_in_process_inspect_variants_and_human_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # RGB, RGBA with partial/zero alpha, 16-bit gray/GA/RGBA, top-down BMP, and large auto-step image
            ui_path = root / "ui.png"
            ui_path.write_bytes(make_ui_rgb_png(80, 60, filter_modes=[0, 1, 2, 3, 4]))

            rgba_rows = []
            for y in range(16):
                row = bytearray()
                for x in range(16):
                    a = 0 if x < 4 else (128 if x < 10 else 255)
                    row.extend((10, 40, 200, a))
                rgba_rows.append(bytes(row))
            rgba_p = root / "rgba_alpha.png"
            rgba_p.write_bytes(make_png(16, 16, rgba_rows, color_type=6, filter_modes=[0, 1, 2, 3, 4]))

            # 16-bit grayscale, GA, and RGBA
            g16_rows = [
                b"".join(struct.pack(">H", 0 if (x + y) % 2 == 0 else 65535) for x in range(8))
                for y in range(8)
            ]
            (root / "g16.png").write_bytes(make_png(8, 8, g16_rows, color_type=0, bit_depth=16))

            ga16_rows = [
                b"".join(struct.pack(">HH", 0 if x < 4 else 65535, 32768 if y < 4 else 65535) for x in range(8))
                for y in range(8)
            ]
            (root / "ga16.png").write_bytes(make_png(8, 8, ga16_rows, color_type=4, bit_depth=16))

            rgba16_rows = [
                b"".join(struct.pack(">HHHH", 1000, 30000, 60000, 65535 if (x + y) % 2 == 0 else 16000) for x in range(8))
                for y in range(8)
            ]
            (root / "rgba16.png").write_bytes(make_png(8, 8, rgba16_rows, color_type=6, bit_depth=16))

            # Grayscale 8-bit, GA 8-bit, Indexed + tRNS
            (root / "g8.png").write_bytes(
                make_png(12, 12, [bytes([10 if (x + y) % 2 == 0 else 245 for x in range(12)]) for y in range(12)], color_type=0)
            )
            (root / "ga8.png").write_bytes(
                make_png(
                    12,
                    12,
                    [b"".join(bytes((10, 255)) if y < 6 else bytes((240, 128)) for _ in range(12)) for y in range(12)],
                    color_type=4,
                )
            )
            pal = bytes([255, 255, 255, 10, 20, 30, 0, 100, 200])
            (root / "idx.png").write_bytes(
                make_png(12, 12, [bytes([(x + y) % 3 for x in range(12)]) for y in range(12)], color_type=3, palette=pal, trns=bytes([255, 200, 128]))
            )

            # BMP 24-bit
            bmp_p = root / "pic.bmp"
            bmp_p.write_bytes(
                make_bmp24(
                    12,
                    12,
                    [[(15, 15, 15) if (x + y) % 2 == 0 else (240, 240, 240) for x in range(12)] for y in range(12)],
                )
            )

            # Batch inspect in JSON and human mode
            code, out, _ = self._call_main(
                [
                    "inspect",
                    "--target",
                    str(root),
                    "--glob",
                    "*.png",
                    "--region",
                    "top:0.0,0.0,1.0,0.5",
                    "--region",
                    "corner:0,0,4,4",
                    "--json",
                ]
            )
            self.assertEqual(code, 0, out)
            self.assertEqual(json.loads(out)["checked_count"], 8)

            code_h, out_h, _ = self._call_main(["inspect", "--target", str(bmp_p), "--expect-size", "12x12"])
            self.assertEqual(code_h, 0)
            self.assertIn("status=pass", out_h)

            # Trigger file_too_small, low_edge_density, low_contrast, size_mismatch
            blank_p = root / "blank.png"
            blank_p.write_bytes(make_solid_png(20, 20, (240, 240, 240)))
            code_v, out_v, _ = self._call_main(
                [
                    "inspect",
                    "--target",
                    str(blank_p),
                    "--min-bytes",
                    "9999",
                    "--expect-size",
                    "100x100",
                    "--min-contrast",
                    "4.5",
                    "--min-edge-density",
                    "0.1",
                    "--json",
                ]
            )
            self.assertEqual(code_v, 2)
            rules = {v["rule"] for v in json.loads(out_v)["violations"]}
            self.assertEqual(rules, {"file_too_small", "size_mismatch", "blank_or_solid_frame", "low_contrast", "low_edge_density"})

    def test_in_process_diff_layout_probe_suite_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a = root / "a.png"
            b = root / "b.png"
            c = root / "c.png"
            a.write_bytes(make_ui_rgb_png(60, 40))
            b.write_bytes(make_ui_rgb_png(60, 40, block_rect=(40, 20, 10, 10), block_color=(240, 20, 20)))
            c.write_bytes(make_ui_rgb_png(30, 20))

            # Diff pass, fail max, fail min, dimension mismatch, ignore-rect
            code, out, _ = self._call_main(["diff", "--baseline", str(a), "--candidate", str(b), "--max-diff-ratio", "0.001", "--json"])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(out)["changed_bbox"], [40, 20, 10, 10])

            code, out, _ = self._call_main(["diff", "--baseline", str(a), "--candidate", str(b), "--ignore-rect", "40,20,10,10", "--max-diff-ratio", "0.0", "--json"])
            self.assertEqual(code, 0)
            self.assertIsNone(json.loads(out)["psnr_db"])

            code, _, _ = self._call_main(["diff", "--baseline", str(a), "--candidate", str(a), "--min-diff-ratio", "0.01", "--json"])
            self.assertEqual(code, 2)

            code, out, _ = self._call_main(["diff", "--baseline", str(a), "--candidate", str(c), "--json"])
            self.assertEqual(code, 2)
            self.assertFalse(json.loads(out)["dimension_match"])

            # Layout: list root, dict single node, explicit --viewport, ellipsis, overlaps, overflow
            list_layout = root / "list.json"
            list_layout.write_text(
                json.dumps(
                    [
                        {"id": "b1", "role": "button", "label": "Save", "x": 10, "y": 10, "width": 60, "height": 44},
                        {"id": "b2", "role": "link", "title": "Truncated\u2026", "rect": [12, 12, 16, 16]},
                        {"id": "b3", "role": "text", "text": "Out", "bounds": {"x": 380, "y": 10, "w": 40, "h": 20}},
                        {"id": "b4", "role": "text", "name": "Zero", "x": 0, "y": 0, "width": 0, "height": 10},
                        {"id": "b5", "hidden": True, "x": -100, "y": -100, "width": 5, "height": 5},
                    ]
                ),
                encoding="utf-8",
            )
            code, out, _ = self._call_main(
                ["layout", "--input", str(list_layout), "--viewport", "390x844", "--min-target-px", "44", "--require-label", "Missing", "--flag-ellipsis", "--json"]
            )
            self.assertEqual(code, 2)
            lay_rules = {v["rule"] for v in json.loads(out)["violations"]}
            self.assertIn("viewport_overflow", lay_rules)
            self.assertIn("small_touch_target", lay_rules)
            self.assertIn("sibling_overlap", lay_rules)
            self.assertIn("zero_size_visible", lay_rules)
            self.assertIn("text_ellipsis_truncation", lay_rules)
            self.assertIn("missing_required_label", lay_rules)

            # Probe: all comparison ops, missing metric, missing required, exit mismatch, duration exceeded, redaction
            log_p = root / "m.log"
            tok = "Bearer " + "AbCdEfGh12345678"
            log_p.write_text(f"OK a=10 b=20 c=30\nFATAL {tok} api_key=secretvalue1234\n", encoding="utf-8")
            code, out, _ = self._call_main(
                [
                    "probe",
                    "--log",
                    str(log_p),
                    "--default-error-rules",
                    "--require",
                    "NOT_PRESENT",
                    "--metric",
                    "m_gt:a=([0-9]+):>:5",
                    "--metric",
                    "m_ge:b=([0-9]+):>=:20",
                    "--metric",
                    "m_eq:c=([0-9]+):==:30",
                    "--metric",
                    "m_miss:zzz=([0-9]+):<=:1",
                    "--json",
                ]
            )
            self.assertEqual(code, 2)
            self.assertNotIn("AbCdEfGh12345678", out)
            self.assertNotIn("secretvalue1234", out)
            pdata = json.loads(out)
            self.assertEqual(pdata["metrics"]["m_gt"], 10.0)
            self.assertEqual(pdata["metrics"]["m_ge"], 20.0)
            self.assertEqual(pdata["metrics"]["m_eq"], 30.0)
            self.assertIsNone(pdata["metrics"]["m_miss"])

            # Probe cmd-json with unexpected exit & duration exceeded
            code, out, _ = self._call_main(
                [
                    "probe",
                    "--cmd-json",
                    json.dumps([sys.executable, "-c", "import sys; print('hi'); sys.exit(3)"]),
                    "--expect-exit",
                    "0",
                    "--max-duration-ms",
                    "0.001",
                    "--json",
                ]
            )
            self.assertEqual(code, 2)
            cmd_rules = {v["rule"] for v in json.loads(out)["violations"]}
            self.assertIn("unexpected_exit_code", cmd_rules)

            # Suite with both pass and fail checks
            suite_p = root / "suite.json"
            suite_p.write_text(
                json.dumps(
                    {
                        "checks": [
                            {"name": "c_ins", "type": "inspect", "target": "a.png", "expect_size": "60x40"},
                            {"name": "c_diff_fail", "type": "diff", "baseline": "a.png", "candidate": "b.png", "max_diff_ratio": 0.0},
                            {"name": "c_lay_fail", "type": "layout", "input": "list.json", "viewport": "390x844"},
                            {"name": "c_probe_ok", "type": "probe", "logs": ["m.log"], "require": ["OK"]},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            code, out, _ = self._call_main(["suite", "--config", str(suite_p), "--json"])
            self.assertEqual(code, 2)
            sdata = json.loads(out)
            self.assertEqual(sdata["checks_passed"], 2)
            self.assertEqual(sdata["checks_failed"], 2)

            # Error branches (human stderr + JSON)
            bad_json = root / "bad.json"
            bad_json.write_text("{not json", encoding="utf-8")
            code_e, _, err_e = self._call_main(["layout", "--input", str(bad_json)])
            self.assertEqual(code_e, 1)
            self.assertIn("E_INVALID_JSON", err_e)

            # Invalid size, invalid region, invalid rect, invalid metric, unsupported image, empty dir
            empty_dir = root / "empty"
            empty_dir.mkdir()
            for bad_argv, expected_code in (
                (["inspect", "--target", str(empty_dir), "--json"], "E_NOT_FOUND"),
                (["inspect", "--target", str(a), "--expect-size", "badsize", "--json"], "E_INVALID_ARGS"),
                (["inspect", "--target", str(a), "--region", "broken", "--json"], "E_INVALID_ARGS"),
                (["diff", "--baseline", str(a), "--candidate", str(b), "--ignore-rect", "1,2,0,4", "--json"], "E_INVALID_ARGS"),
                (["probe", "--json"], "E_INVALID_ARGS"),
                (["probe", "--log", str(log_p), "--metric", "badspec", "--json"], "E_INVALID_ARGS"),
                (["probe", "--log", str(log_p), "--metric", "x:a:!=:1", "--json"], "E_INVALID_ARGS"),
                (["probe", "--log", str(log_p), "--require", "[unclosed", "--json"], "E_INVALID_ARGS"),
                (["suite", "--config", str(bad_json), "--json"], "E_INVALID_JSON"),
            ):
                c_err, o_err, _ = self._call_main(bad_argv)
                self.assertEqual(c_err, 1, f"expected 1 for {bad_argv}, got {c_err}: {o_err}")
                self.assertEqual(json.loads(o_err)["error_code"], expected_code)

            # Unsupported format file
            txt_img = root / "not_img.png"
            txt_img.write_text("plain text", encoding="utf-8")
            c_fmt, o_fmt, _ = self._call_main(["inspect", "--target", str(txt_img), "--json"])
            self.assertEqual(c_fmt, 1)
            self.assertEqual(json.loads(o_fmt)["error_code"], "E_IMAGE_DECODE")

            # Auto-step check on large dimension calculation
            self.assertGreater(self.mod._auto_step(1920, 1080, 0), 1)
            self.assertEqual(self.mod._auto_step(100, 100, 3), 3)

    def test_inprocess_oled_contrast_and_duplicate_frames(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Sparse OLED-like image: 96% pure black, 4% pure white foreground
            w, h = 50, 50
            rows: list[bytes] = []
            for y in range(h):
                row = bytearray()
                for x in range(w):
                    if 20 <= y < 22 and 0 <= x < 50:
                        row.extend((255, 255, 255))
                    else:
                        row.extend((0, 0, 0))
                rows.append(bytes(row))
            oled_bytes = make_png(w, h, rows, color_type=2, bit_depth=8)
            (root / "01_oled.png").write_bytes(oled_bytes)
            (root / "02_oled_dup.png").write_bytes(oled_bytes)
            (root / "03_other.png").write_bytes(make_ui_rgb_png(50, 50))

            code, out, _ = self._call_main(["inspect", "--target", str(root), "--json"])
            self.assertEqual(code, 0, out)
            data = json.loads(out)
            self.assertEqual(len(data["duplicate_groups"]), 1)
            self.assertEqual(data["duplicate_groups"][0]["files"], ["01_oled.png", "02_oled_dup.png"])
            oled_metrics = data["items"][0]["metrics"]
            self.assertIn("contrast_ratio_p99_p01", oled_metrics)
            self.assertGreater(oled_metrics["contrast_ratio_p99_p01"], 10.0)
            self.assertEqual(oled_metrics["luma_p01"], 0.0)
            self.assertGreater(oled_metrics["luma_p99"], 200.0)

            # Duplicate flagging policy gate -> exit 2
            code_dup, out_dup, _ = self._call_main(
                ["inspect", "--target", str(root), "--flag-duplicates", "--json"]
            )
            self.assertEqual(code_dup, 2, out_dup)
            dup_data = json.loads(out_dup)
            self.assertTrue(any(v["rule"] == "duplicate_frame" for v in dup_data["violations"]))

    def test_inprocess_layout_normalized_ocr_and_confidence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ocr_clean = root / "ocr_clean.json"
            ocr_clean.write_text(
                json.dumps(
                    [
                        {"text": "11:11", "confidence": 1.0, "nx": 0.18, "ny": 0.04, "nw": 0.10, "nh": 0.02},
                        {"text": "Sessions", "confidence": 0.9, "nx": 0.50, "ny": 0.15, "nw": 0.80, "nh": 0.04},
                        {"text": "Agents", "confidence": 0.85, "nx": 0.50, "ny": 0.30, "nw": 0.40, "nh": 0.04},
                    ]
                ),
                encoding="utf-8",
            )
            code, out, _ = self._call_main(
                [
                    "layout",
                    "--input",
                    str(ocr_clean),
                    "--require-label",
                    "Sessions",
                    "--min-confidence",
                    "0.8",
                    "--json",
                ]
            )
            self.assertEqual(code, 0, out)
            data = json.loads(out)
            self.assertEqual(data["nodes_with_rect"], 3)
            self.assertEqual(data["viewport"], [1.0, 1.0])
            self.assertEqual(data["low_confidence_count"], 0)

            # With explicit pixel viewport scaling
            code_vp, out_vp, _ = self._call_main(
                ["layout", "--input", str(ocr_clean), "--viewport", "390x844", "--json"]
            )
            self.assertEqual(code_vp, 0, out_vp)
            data_vp = json.loads(out_vp)
            self.assertEqual(data_vp["viewport"], [390.0, 844.0])
            self.assertEqual(data_vp["nodes_with_rect"], 3)

            # Failing OCR: overflow + overlap + low confidence
            ocr_bad = root / "ocr_bad.json"
            ocr_bad.write_text(
                json.dumps(
                    [
                        {"text": "Clipped", "confidence": 0.95, "nx": 0.96, "ny": 0.10, "nw": 0.20, "nh": 0.04},
                        {"text": "OverlapA", "confidence": 0.90, "nx": 0.50, "ny": 0.50, "nw": 0.30, "nh": 0.10},
                        {"text": "OverlapB", "confidence": 0.25, "nx": 0.52, "ny": 0.50, "nw": 0.30, "nh": 0.10},
                    ]
                ),
                encoding="utf-8",
            )
            code_bad, out_bad, _ = self._call_main(
                ["layout", "--input", str(ocr_bad), "--min-confidence", "0.5", "--json"]
            )
            self.assertEqual(code_bad, 2, out_bad)
            bad_data = json.loads(out_bad)
            self.assertEqual(bad_data["nodes_with_rect"], 3)
            self.assertGreaterEqual(bad_data["overflow_count"], 1)
            self.assertGreaterEqual(bad_data["overlap_count"], 1)
            self.assertEqual(bad_data["low_confidence_count"], 1)

            # Invalid confidence range -> fail-closed exit 1
            c_inv, o_inv, _ = self._call_main(
                ["layout", "--input", str(ocr_clean), "--min-confidence", "1.5", "--json"]
            )
            self.assertEqual(c_inv, 1)
            self.assertEqual(json.loads(o_inv)["error_code"], "E_INVALID_ARGS")

    def test_inprocess_replay_signals_redaction_and_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_home = "/" + "Users" + "/alice"
            fake_bearer = "Bearer " + "tok_" + "AbCdEf1234567890"
            fake_sk = "sk-" + "live-" + "ZzYyXx9876543210"
            transcript_p = root / "transcript.jsonl"
            transcript_lines = [
                json.dumps(
                    {
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [
                            {"name": "read_file", "args": {"Path": f"{fake_home}/shots/01_home.png"}},
                            {"name": "read_file", "args": {"Path": f"{fake_home}/shots/01_home.png"}},
                            {
                                "name": "run_command",
                                "args": {
                                    "CommandLine": f"curl -sS -H 'Authorization: {fake_bearer}' http://127.0.0.1:3093/api/health"
                                },
                            },
                            {
                                "name": "run_command",
                                "args": {
                                    "CommandLine": f"tail -n 20 {fake_home}/app.log # {fake_sk}"
                                },
                            },
                            {
                                "name": "run_command",
                                "args": {
                                    "CommandLine": f"tail -n 20 {fake_home}/app.log # {fake_sk}"
                                },
                            },
                            {
                                "name": "run_command",
                                "args": {
                                    "CommandLine": f"xcrun simctl io booted screenshot {fake_home}/shots/02.png"
                                },
                            },
                            {
                                "name": "run_command",
                                "args": {"CommandLine": "ps aux | grep daemon; lsof -iTCP:3093"},
                            },
                            {
                                "name": "run_command",
                                "args": {"CommandLine": f"ls -la {fake_home}/shots"},
                            },
                        ],
                    }
                ),
                "{malformed line",
            ]
            transcript_p.write_text("\n".join(transcript_lines) + "\n", encoding="utf-8")

            session_p = root / "session.jsonl"
            session_p.write_text(
                "\n".join(
                    [
                        json.dumps({"type": "meta", "session_id": "s1"}),
                        json.dumps(
                            {
                                "type": "user",
                                "text": "check screen",
                                "attachments": [f"{fake_home}/att/screen_a.png", f"{fake_home}/att/screen_b.jpg"],
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            audit_p = root / "audit.json"
            audit_p.write_text(
                json.dumps({"schema_version": 1, "summary": {"effective_new_spend": 1000}}),
                encoding="utf-8",
            )

            code, out, _ = self._call_main(
                [
                    "replay",
                    "--input",
                    str(transcript_p),
                    "--input",
                    str(session_p),
                    "--input",
                    str(audit_p),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, out)
            self.assertNotIn("alice", out)
            self.assertNotIn("AbCdEf1234567890", out)
            self.assertNotIn("ZzYyXx9876543210", out)

            rep = json.loads(out)
            self.assertEqual(rep["command"], "replay")
            self.assertEqual(rep["malformed_lines"], 1)
            self.assertEqual(rep["tool_calls_total"], 8)
            vs = rep["visual_signals"]
            self.assertEqual(vs["image_reads"], 2)
            self.assertEqual(vs["image_attachments"], 2)
            self.assertEqual(vs["screenshot_commands"], 1)
            self.assertEqual(vs["duplicate_image_reads"], 1)
            ps = rep["probe_signals"]
            self.assertGreaterEqual(ps["ad_hoc_probe_commands"], 5)
            self.assertGreaterEqual(ps["duplicate_probe_commands"], 1)
            self.assertGreater(rep["estimated_vision_tokens_saved"], 0)

            # Policy gates fail -> exit 2
            code_v, out_v, _ = self._call_main(
                [
                    "replay",
                    "--input",
                    str(transcript_p),
                    "--max-visual-reads",
                    "1",
                    "--max-duplicate-images",
                    "0",
                    "--max-ad-hoc-probes",
                    "1",
                    "--json",
                ]
            )
            self.assertEqual(code_v, 2, out_v)
            vdata = json.loads(out_v)
            rules = {v["rule"] for v in vdata["violations"]}
            self.assertIn("visual_reads_exceeded", rules)
            self.assertIn("duplicate_image_reads_exceeded", rules)
            self.assertIn("ad_hoc_probes_exceeded", rules)

            # Suite integration for replay
            suite_p = root / "replay_suite.json"
            suite_p.write_text(
                json.dumps(
                    {
                        "checks": [
                            {
                                "name": "replay_gate",
                                "type": "replay",
                                "inputs": ["transcript.jsonl"],
                                "max_duplicate_images": 0,
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            c_ste, o_ste, _ = self._call_main(["suite", "--config", str(suite_p), "--json"])
            self.assertEqual(c_ste, 2, o_ste)

            # Fail-closed checks: symlink, traversal, broken JSON, negative bound
            sym = root / "link.jsonl"
            sym.symlink_to(transcript_p)
            c_sym, o_sym, _ = self._call_main(["replay", "--input", str(sym), "--json"])
            self.assertEqual(c_sym, 1)
            self.assertEqual(json.loads(o_sym)["error_code"], "E_SYMLINK")

            c_trav, o_trav, _ = self._call_main(["replay", "--input", str(root / ".." / "x.jsonl"), "--json"])
            self.assertEqual(c_trav, 1)
            self.assertEqual(json.loads(o_trav)["error_code"], "E_PATH_TRAVERSAL")

            bad_jsonl = root / "broken.jsonl"
            bad_jsonl.write_text("not json at all\n", encoding="utf-8")
            c_bad, o_bad, _ = self._call_main(["replay", "--input", str(bad_jsonl), "--json"])
            self.assertEqual(c_bad, 1)
            self.assertEqual(json.loads(o_bad)["error_code"], "E_INVALID_JSON")

            c_neg, o_neg, _ = self._call_main(
                ["replay", "--input", str(transcript_p), "--max-visual-reads", "-1", "--json"]
            )
            self.assertEqual(c_neg, 1)
            self.assertEqual(json.loads(o_neg)["error_code"], "E_INVALID_ARGS")


if __name__ == "__main__":
    unittest.main()
