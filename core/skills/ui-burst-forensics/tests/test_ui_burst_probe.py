#!/usr/bin/env python3
"""Adversarial unit & CLI tests for core/skills/ui-burst-forensics/scripts/ui_burst_probe.py."""

from __future__ import annotations

import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1]
SCRIPT_PATH = SKILL_DIR / "scripts" / "ui_burst_probe.py"


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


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


def _encode_png(
    width: int,
    height: int,
    rows_bytes: list[bytes],
    *,
    color_type: int = 6,
    bit_depth: int = 8,
    interlace: int = 0,
    filter_type: int = 0,
    palette: bytes | None = None,
    corrupt_crc: bool = False,
) -> bytes:
    bpp_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    bpp = bpp_map[color_type]
    raw = bytearray()
    prev = bytes(len(rows_bytes[0])) if rows_bytes else b""
    for row in rows_bytes:
        ft = filter_type
        raw.append(ft)
        if ft == 0:
            raw.extend(row)
        elif ft == 1:
            out = bytearray(len(row))
            for i, val in enumerate(row):
                left = row[i - bpp] if i >= bpp else 0
                out[i] = (val - left) & 0xFF
            raw.extend(out)
        elif ft == 2:
            raw.extend(((val - prev[i]) & 0xFF) for i, val in enumerate(row))
        elif ft == 3:
            out = bytearray(len(row))
            for i, val in enumerate(row):
                left = row[i - bpp] if i >= bpp else 0
                up = prev[i]
                out[i] = (val - ((left + up) >> 1)) & 0xFF
            raw.extend(out)
        elif ft == 4:
            out = bytearray(len(row))
            for i, val in enumerate(row):
                left = row[i - bpp] if i >= bpp else 0
                up = prev[i]
                up_left = prev[i - bpp] if i >= bpp else 0
                out[i] = (val - _paeth(left, up, up_left)) & 0xFF
            raw.extend(out)
        else:
            raise ValueError(f"unsupported filter {ft}")
        prev = row

    ihdr = struct.pack(">IIBBBBB", width, height, bit_depth, color_type, 0, 0, interlace)
    ihdr_chunk = _png_chunk(b"IHDR", ihdr)
    if corrupt_crc:
        ihdr_chunk = ihdr_chunk[:-4] + struct.pack(">I", 0xDEADBEEF)
    parts = [b"\x89PNG\r\n\x1a\n", ihdr_chunk]
    if palette is not None:
        parts.append(_png_chunk(b"PLTE", palette))
    parts.append(_png_chunk(b"IDAT", zlib.compress(bytes(raw))))
    parts.append(_png_chunk(b"IEND", b""))
    return b"".join(parts)


def _make_canvas_rgba(
    width: int,
    height: int,
    bg: tuple[int, int, int, int] = (255, 255, 255, 255),
    bars: list[tuple[int, int, int, int, tuple[int, int, int, int]]] | None = None,
) -> list[bytes]:
    px = bytearray(bg) * (width * height)
    for x0, y0, x1, y1, color in bars or []:
        cx0 = max(0, x0)
        cx1 = min(width, x1)
        cy0 = max(0, y0)
        cy1 = min(height, y1)
        row_seg = bytes(color) * max(0, cx1 - cx0)
        for y in range(cy0, cy1):
            start = (y * width + cx0) * 4
            px[start : start + len(row_seg)] = row_seg
    stride = width * 4
    return [bytes(px[y * stride : (y + 1) * stride]) for y in range(height)]


def _scroll_pattern_bars(offset_y: int) -> list[tuple[int, int, int, int, tuple[int, int, int, int]]]:
    """Asymmetric horizontal bars so cross-correlation yields an unambiguous shift peak."""
    specs = [
        (16, 40, 100, 46, (20, 20, 20, 255)),
        (16, 58, 72, 62, (40, 60, 180, 255)),
        (16, 78, 108, 88, (30, 30, 30, 255)),
        (16, 112, 92, 117, (120, 40, 40, 255)),
        (16, 134, 106, 140, (25, 90, 50, 255)),
        (16, 162, 84, 174, (15, 15, 15, 255)),
        (16, 195, 104, 199, (60, 60, 60, 255)),
    ]
    return [(x0, y0 + offset_y, x1, y1 + offset_y, col) for x0, y0, x1, y1, col in specs]


def _write_frame(
    path: Path,
    width: int,
    height: int,
    bars: list[tuple[int, int, int, int, tuple[int, int, int, int]]] | None,
    *,
    bg: tuple[int, int, int, int] = (255, 255, 255, 255),
    filter_type: int = 0,
) -> Path:
    rows = _make_canvas_rgba(width, height, bg=bg, bars=bars)
    path.write_bytes(_encode_png(width, height, rows, color_type=6, filter_type=filter_type))
    return path


def _load_module():
    spec = importlib.util.spec_from_file_location("ui_burst_probe_mod", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class UiBurstProbeCliTests(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT_PATH), *args],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    def test_help_advertises_json_on_root_and_subcommand(self) -> None:
        root_help = self._run("--help")
        self.assertEqual(root_help.returncode, 0)
        self.assertIn("analyze", root_help.stdout)
        self.assertIn("--json", root_help.stdout)

        sub_help = self._run("analyze", "--help")
        self.assertEqual(sub_help.returncode, 0)
        self.assertIn("--json", sub_help.stdout)
        self.assertIn("--frames-dir", sub_help.stdout)
        self.assertIn("--fail-on-violation", sub_help.stdout)

    def test_monotonic_scroll_passes_with_zero_keyframes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "burst"
            bdir.mkdir()
            for idx, dy in enumerate([0, -10, -20, -30, -40]):
                _write_frame(bdir / f"frame_{idx:04d}.png", 120, 240, _scroll_pattern_bars(dy))

            proc = self._run(
                "analyze",
                "--frames-dir",
                str(bdir),
                "--decoder",
                "stdlib",
                "--fail-on-violation",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "pass")
            self.assertEqual(payload["verdict"], "pass")
            self.assertEqual(payload["decoder_used"], "stdlib")
            self.assertEqual(payload["frame_count"], 5)
            self.assertEqual(payload["metrics"]["direction_reversals"], 0)
            self.assertEqual(payload["blank_flash_frames"], [])
            self.assertEqual(payload["anomaly_keyframes"], [])
            self.assertEqual(len(payload["metrics"]["dy_series_px"]), 4)
            for val in payload["metrics"]["dy_series_px"]:
                self.assertLessEqual(val, -8.0)
                self.assertGreaterEqual(val, -12.0)
            self.assertAlmostEqual(payload["metrics"]["net_dy_px"], -40.0, delta=2.0)
            self.assertEqual(payload["metrics"]["changed_pairs"], 4)
            bbox = payload["transitions"][0]["diff_bbox"]
            self.assertIsNotNone(bbox)
            self.assertEqual(len(bbox), 4)
            self.assertLess(bbox[0], bbox[2])
            self.assertLess(bbox[1], bbox[3])

    def test_identical_frames_dedup_and_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "static"
            bdir.mkdir()
            bars = _scroll_pattern_bars(0)
            for idx in range(4):
                _write_frame(bdir / f"f_{idx:02d}.png", 120, 240, bars)

            proc = self._run("analyze", "--frames-dir", str(bdir), "--decoder", "stdlib", "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["verdict"], "pass")
            self.assertEqual(payload["unique_frame_count"], 1)
            self.assertEqual(payload["metrics"]["dy_series_px"], [0.0, 0.0, 0.0])
            self.assertEqual(payload["metrics"]["changed_pairs"], 0)
            self.assertTrue(all(t["identical"] and t["diff_bbox"] is None for t in payload["transitions"]))

    def test_white_screen_flash_detected_and_exit_2_on_fail_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "flash"
            bdir.mkdir()
            for idx in range(5):
                bars = [] if idx == 2 else _scroll_pattern_bars(0)
                _write_frame(bdir / f"frame_{idx:04d}.png", 120, 240, bars)

            proc_soft = self._run("analyze", "--frames-dir", str(bdir), "--decoder", "stdlib", "--json")
            self.assertEqual(proc_soft.returncode, 0)
            payload = json.loads(proc_soft.stdout)
            self.assertEqual(payload["status"], "fail")
            self.assertEqual(payload["verdict"], "fail")
            self.assertEqual(len(payload["blank_flash_frames"]), 1)
            self.assertEqual(payload["blank_flash_frames"][0]["frame"], "frame_0002.png")
            self.assertIn(payload["blank_flash_frames"][0]["reason"], ("below_min_ink", "both"))
            self.assertEqual(payload["metrics"]["direction_reversals"], 0)
            self.assertGreaterEqual(len(payload["anomaly_keyframes"]), 1)
            self.assertLessEqual(len(payload["anomaly_keyframes"]), 3)
            self.assertTrue(any(p.endswith("frame_0002.png") for p in payload["anomaly_keyframes"]))

            proc_hard = self._run(
                "analyze",
                "--frames-dir",
                str(bdir),
                "--decoder",
                "stdlib",
                "--fail-on-violation",
                "--json",
            )
            self.assertEqual(proc_hard.returncode, 2)

    def test_relative_ink_drop_flash_without_total_blank(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "drop"
            bdir.mkdir()
            heavy_bars = [
                (10, y, 110, y + 12, (20, 20, 20, 255))
                for y in range(44, 180, 18)
            ]
            tiny_bar = [(10, 100, 30, 106, (20, 20, 20, 255))]
            for idx in range(5):
                _write_frame(bdir / f"f_{idx:02d}.png", 120, 240, tiny_bar if idx == 2 else heavy_bars)

            proc = self._run(
                "analyze",
                "--frames-dir",
                str(bdir),
                "--min-ink-ratio",
                "0.004",
                "--max-ink-drop",
                "0.80",
                "--decoder",
                "stdlib",
                "--fail-on-violation",
                "--json",
            )
            self.assertEqual(proc.returncode, 2, proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertEqual(len(payload["blank_flash_frames"]), 1)
            self.assertEqual(payload["blank_flash_frames"][0]["frame"], "f_02.png")
            self.assertEqual(payload["blank_flash_frames"][0]["reason"], "ink_drop")
            self.assertGreaterEqual(payload["blank_flash_frames"][0]["drop_ratio"], 0.80)

    def test_vertical_oscillation_reversals_and_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "osc"
            bdir.mkdir()
            for idx, offset in enumerate([0, 18, 0, 16]):
                _write_frame(bdir / f"frame_{idx:04d}.png", 120, 240, _scroll_pattern_bars(offset))

            proc = self._run(
                "analyze",
                "--frames-dir",
                str(bdir),
                "--decoder",
                "stdlib",
                "--fail-on-violation",
                "--json",
            )
            self.assertEqual(proc.returncode, 2, proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["verdict"], "fail")
            self.assertEqual(payload["metrics"]["direction_reversals"], 2)
            self.assertGreaterEqual(payload["metrics"]["peak_to_peak_y_px"], 14.0)
            self.assertLessEqual(len(payload["anomaly_keyframes"]), 3)
            self.assertGreaterEqual(len(payload["anomaly_keyframes"]), 2)

            proc_allow = self._run(
                "analyze",
                "--frames-dir",
                str(bdir),
                "--max-reversals",
                "2",
                "--decoder",
                "stdlib",
                "--fail-on-violation",
                "--json",
            )
            self.assertEqual(proc_allow.returncode, 0, proc_allow.stdout)
            self.assertEqual(json.loads(proc_allow.stdout)["verdict"], "pass")

    def test_combined_flash_and_oscillation_caps_keyframes_at_three(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "both"
            bdir.mkdir()
            offsets = [0, 18, 0, 18, 0]
            for idx, offset in enumerate(offsets):
                bars = [] if idx == 4 else _scroll_pattern_bars(offset)
                _write_frame(bdir / f"frame_{idx:04d}.png", 120, 240, bars)

            proc = self._run("analyze", "--frames-dir", str(bdir), "--decoder", "stdlib", "--json")
            self.assertEqual(proc.returncode, 0)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["verdict"], "fail")
            self.assertLessEqual(len(payload["anomaly_keyframes"]), 3)
            self.assertEqual(len(payload["anomaly_keyframes"]), len(set(payload["anomaly_keyframes"])))

    def test_natural_sort_order_and_single_frame(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "nat"
            bdir.mkdir()
            _write_frame(bdir / "frame_2.png", 120, 240, _scroll_pattern_bars(0))
            _write_frame(bdir / "frame_10.png", 120, 240, _scroll_pattern_bars(-15))
            proc = self._run("analyze", "--frames-dir", str(bdir), "--decoder", "stdlib", "--json")
            self.assertEqual(proc.returncode, 0)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["transitions"][0]["from_frame"], "frame_2.png")
            self.assertEqual(payload["transitions"][0]["to_frame"], "frame_10.png")
            self.assertLess(payload["metrics"]["dy_series_px"][0], -10.0)

        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "single"
            sdir.mkdir()
            _write_frame(sdir / "only.png", 120, 240, _scroll_pattern_bars(0))
            proc = self._run("analyze", "--frames-dir", str(sdir), "--decoder", "stdlib", "--json")
            self.assertEqual(proc.returncode, 0)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["frame_count"], 1)
            self.assertEqual(payload["metrics"]["dy_series_px"], [])
            self.assertEqual(payload["verdict"], "pass")

    def test_all_png_filters_and_color_types_stdlib(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for ft in (0, 1, 2, 3, 4):
                bdir = Path(tmp) / f"flt_{ft}"
                bdir.mkdir()
                _write_frame(bdir / "a.png", 80, 160, _scroll_pattern_bars(0), filter_type=ft)
                _write_frame(bdir / "b.png", 80, 160, _scroll_pattern_bars(-8), filter_type=ft)
                proc = self._run("analyze", "--frames-dir", str(bdir), "--decoder", "stdlib", "--json")
                self.assertEqual(proc.returncode, 0, f"filter {ft}: {proc.stdout} {proc.stderr}")
                payload = json.loads(proc.stdout)
                self.assertAlmostEqual(payload["metrics"]["dy_series_px"][0], -8.0, delta=2.0)

            # Grayscale (0), RGB (2), Indexed (3), Gray+Alpha (4)
            color_specs = [
                (0, [bytes([255 if (y < 50 or y > 62) else 20 for _ in range(60)]) for y in range(120)], None),
                (2, [bytes([255, 255, 255] if (y < 50 or y > 62) else [20, 20, 20]) * 60 for y in range(120)], None),
                (3, [bytes([0 if (y < 50 or y > 62) else 1 for _ in range(60)]) for y in range(120)], bytes([255, 255, 255, 10, 10, 10])),
                (4, [bytes([255, 255] if (y < 50 or y > 62) else [20, 255]) * 60 for y in range(120)], None),
            ]
            for ctype, rows, pal in color_specs:
                bdir = Path(tmp) / f"ct_{ctype}"
                bdir.mkdir()
                (bdir / "0.png").write_bytes(_encode_png(60, 120, rows, color_type=ctype, palette=pal))
                (bdir / "1.png").write_bytes(_encode_png(60, 120, rows, color_type=ctype, palette=pal))
                proc = self._run("analyze", "--frames-dir", str(bdir), "--decoder", "stdlib", "--json")
                self.assertEqual(proc.returncode, 0, f"color_type {ctype}: {proc.stdout} {proc.stderr}")
                payload = json.loads(proc.stdout)
                self.assertEqual(payload["verdict"], "pass")

    def test_adversarial_fail_closed_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Missing directory
            p = self._run("analyze", "--frames-dir", str(root / "missing"), "--json")
            self.assertEqual(p.returncode, 1)
            self.assertEqual(json.loads(p.stdout)["verdict"], "error")

            # File instead of directory
            f = root / "not_a_dir.png"
            f.write_bytes(b"nope")
            p = self._run("analyze", "--frames-dir", str(f), "--json")
            self.assertEqual(p.returncode, 1)

            # Empty directory
            empty = root / "empty"
            empty.mkdir()
            p = self._run("analyze", "--frames-dir", str(empty), "--json")
            self.assertEqual(p.returncode, 1)

            # Symlink directory
            real = root / "real"
            real.mkdir()
            _write_frame(real / "0.png", 60, 120, _scroll_pattern_bars(0))
            symdir = root / "symdir"
            symdir.symlink_to(real)
            p = self._run("analyze", "--frames-dir", str(symdir), "--json")
            self.assertEqual(p.returncode, 1)

            # Symlink frame inside directory
            symframe_dir = root / "symframe"
            symframe_dir.mkdir()
            (symframe_dir / "0.png").symlink_to(real / "0.png")
            p = self._run("analyze", "--frames-dir", str(symframe_dir), "--json")
            self.assertEqual(p.returncode, 1)

            # Traversal segment '..'
            p = self._run("analyze", "--frames-dir", str(real / ".." / "real"), "--json")
            self.assertEqual(p.returncode, 1)

            # Corrupt PNG
            corrupt = root / "corrupt"
            corrupt.mkdir()
            (corrupt / "0.png").write_bytes(b"not a png at all")
            p = self._run("analyze", "--frames-dir", str(corrupt), "--decoder", "stdlib", "--json")
            self.assertEqual(p.returncode, 1)

            # Bad CRC PNG
            badcrc = root / "badcrc"
            badcrc.mkdir()
            rows = _make_canvas_rgba(40, 80)
            (badcrc / "0.png").write_bytes(_encode_png(40, 80, rows, corrupt_crc=True))
            p = self._run("analyze", "--frames-dir", str(badcrc), "--decoder", "stdlib", "--json")
            self.assertEqual(p.returncode, 1)

            # Interlaced PNG rejected by stdlib decoder
            inter = root / "interlaced"
            inter.mkdir()
            (inter / "0.png").write_bytes(_encode_png(40, 80, rows, interlace=1))
            p = self._run("analyze", "--frames-dir", str(inter), "--decoder", "stdlib", "--json")
            self.assertEqual(p.returncode, 1)

            # Mismatched dimensions
            mismatch = root / "mismatch"
            mismatch.mkdir()
            _write_frame(mismatch / "0.png", 60, 120, _scroll_pattern_bars(0))
            _write_frame(mismatch / "1.png", 80, 120, _scroll_pattern_bars(0))
            p = self._run("analyze", "--frames-dir", str(mismatch), "--decoder", "stdlib", "--json")
            self.assertEqual(p.returncode, 1)

            # Invalid ROI & numeric bounds
            for bad_args in (
                ("--roi", "0.5,0.2,0.4,0.8"),
                ("--roi", "0.1,0.2,1.5,0.8"),
                ("--roi", "0.1,0.2,0.8"),
                ("--max-reversals", "-1"),
                ("--min-ink-ratio", "1.5"),
                ("--max-ink-drop", "0"),
                ("--min-shift-px", "-2"),
                ("--max-shift-px", "0"),
                ("--min-corr", "1.5"),
                ("--max-dim", "16"),
            ):
                p = self._run("analyze", "--frames-dir", str(real), *bad_args, "--json")
                self.assertEqual(p.returncode, 1, f"expected exit 1 for {bad_args}")

    def test_secret_redaction_and_decompression_bomb_guard(self) -> None:
        mod = _load_module()
        fake_key = "sk-" + "proj-" + ("A" * 24)
        fake_gh = "ghp_" + ("B" * 20)
        fake_bearer = "Bearer " + "tok_" + ("C" * 18)
        msg = f"failed reading {fake_key} and {fake_gh} with {fake_bearer}"
        redacted = mod.redact_secrets(msg)
        self.assertNotIn(fake_key, redacted)
        self.assertNotIn(fake_gh, redacted)
        self.assertNotIn("tok_" + ("C" * 18), redacted)
        self.assertIn("[REDACTED]", redacted)

        # Oversized PNG header (> 64 MP) must fail closed before inflating
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "bomb"
            bdir.mkdir()
            ihdr = struct.pack(">IIBBBBB", 20000, 20000, 8, 6, 0, 0, 0)
            payload = (
                b"\x89PNG\r\n\x1a\n"
                + _png_chunk(b"IHDR", ihdr)
                + _png_chunk(b"IDAT", zlib.compress(b"\x00"))
                + _png_chunk(b"IEND", b"")
            )
            (bdir / "0.png").write_bytes(payload)
            p = self._run("analyze", "--frames-dir", str(bdir), "--decoder", "stdlib", "--json")
            self.assertEqual(p.returncode, 1)
            self.assertIn("exceed", json.loads(p.stdout)["error"].lower())


    def test_sips_decoder_fast_path(self) -> None:
        if os.name == "posix" and Path("/usr/bin/sips").is_file():
            with tempfile.TemporaryDirectory() as tmp:
                bdir = Path(tmp) / "sips_burst"
                bdir.mkdir()
                for idx, offset in enumerate([0, -12, -24]):
                    _write_frame(bdir / f"f_{idx:02d}.png", 120, 240, _scroll_pattern_bars(offset))
                proc = self._run("analyze", "--frames-dir", str(bdir), "--decoder", "sips", "--json")
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                payload = json.loads(proc.stdout)
                self.assertEqual(payload["decoder_used"], "sips")
                self.assertEqual(payload["verdict"], "pass")
                self.assertEqual(payload["metrics"]["direction_reversals"], 0)
                for dy in payload["metrics"]["dy_series_px"]:
                    self.assertLess(dy, -8.0)

    def test_flat_blank_transition_does_not_fabricate_reversals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "flat"
            bdir.mkdir()
            _write_frame(bdir / "0.png", 120, 240, _scroll_pattern_bars(0))
            _write_frame(bdir / "1.png", 120, 240, _scroll_pattern_bars(18))
            _write_frame(bdir / "2.png", 120, 240, [])
            _write_frame(bdir / "3.png", 120, 240, _scroll_pattern_bars(0))
            proc = self._run("analyze", "--frames-dir", str(bdir), "--decoder", "stdlib", "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertEqual(len(payload["blank_flash_frames"]), 1)
            self.assertTrue(payload["transitions"][1]["low_signal"])
            self.assertTrue(payload["transitions"][2]["low_signal"])
            self.assertEqual(payload["metrics"]["direction_reversals"], 0)

    def test_non_json_output_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "txt"
            bdir.mkdir()
            _write_frame(bdir / "0.png", 80, 160, _scroll_pattern_bars(0))
            _write_frame(bdir / "1.png", 80, 160, _scroll_pattern_bars(-8))
            proc = self._run("analyze", "--frames-dir", str(bdir), "--decoder", "stdlib")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("verdict=pass", proc.stdout)

    def test_pixel_diff_bbox_encloses_moved_region(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "bbox"
            bdir.mkdir()
            _write_frame(bdir / "0.png", 100, 200, [(20, 50, 40, 70, (10, 10, 10, 255))])
            _write_frame(bdir / "1.png", 100, 200, [(50, 80, 70, 100, (10, 10, 10, 255))])
            proc = self._run("analyze", "--frames-dir", str(bdir), "--decoder", "stdlib", "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout)
            bbox = json.loads(proc.stdout)["transitions"][0]["diff_bbox"]
            self.assertEqual(bbox, [20, 50, 70, 100])


if __name__ == "__main__":
    unittest.main()
