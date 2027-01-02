"""TDD adversarial unit tests for visual-diff-qc unified entrypoint (scripts/visual_diff_qc.py)."""

from __future__ import annotations

import json
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
SCRIPT_PATH = SKILL_DIR / "scripts" / "visual_diff_qc.py"
RUN_PATH = SKILL_DIR / "scripts" / "run.py"

sys.path.insert(0, str(SKILL_DIR / "tests"))
from test_visual_diff_qc import make_png, make_solid_png, make_ui_rgb_png  # noqa: E402


def run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def make_margin_png(
    width: int = 100,
    height: int = 80,
    *,
    margin: tuple[int, int, int, int] = (12, 12, 12, 12),
    intrude_top: bool = False,
) -> bytes:
    """Create a PNG with clean outer safe margin and high-contrast inner content."""
    top, right, bottom, left = margin
    rows: list[bytes] = []
    for y in range(height):
        row = bytearray()
        for x in range(width):
            in_safe = left <= x < (width - right) and top <= y < (height - bottom)
            if intrude_top and 2 <= y < min(top, 10) and 20 <= x < 80 and (x % 2 == 0):
                row.extend((210, 30, 30))
            elif in_safe and ((x // 4 + y // 4) % 2 == 0):
                row.extend((25, 30, 40))
            else:
                row.extend((248, 248, 248))
        rows.append(bytes(row))
    return make_png(width, height, rows, color_type=2, bit_depth=8)


class TestVisualDiffQcEntrypoint(unittest.TestCase):
    def test_executable_and_help_advertises_json(self) -> None:
        self.assertTrue(SCRIPT_PATH.is_file(), f"missing entrypoint: {SCRIPT_PATH}")
        self.assertTrue(SCRIPT_PATH.stat().st_mode & stat.S_IXUSR, "visual_diff_qc.py must be executable")
        for sub_args in (
            ["--help"],
            ["inspect", "--help"],
            ["layout", "--help"],
            ["diff", "--help"],
            ["contrast", "--help"],
            ["replay", "--help"],
            ["probe", "--help"],
            ["suite", "--help"],
        ):
            proc = run_cli(*sub_args)
            self.assertEqual(proc.returncode, 0, f"{sub_args} failed: {proc.stderr}")
            self.assertIn("--json", proc.stdout)

    def test_inspect_safe_margin_and_failing_crops(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            clean_p = root / "clean.png"
            clean_p.write_bytes(make_margin_png(100, 80, margin=(12, 12, 12, 12), intrude_top=False))
            bad_p = root / "intrude.png"
            bad_p.write_bytes(make_margin_png(100, 80, margin=(12, 12, 12, 12), intrude_top=True))

            p_ok = run_cli(
                "inspect",
                "--target",
                str(clean_p),
                "--expect-size",
                "100x80",
                "--safe-margin",
                "12,12,12,12",
                "--min-contrast",
                "4.5",
                "--json",
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            d_ok = json.loads(p_ok.stdout)
            self.assertEqual(d_ok["status"], "pass")
            self.assertEqual(d_ok["failing_crops"], [])
            self.assertIn("contrast_ratio_p99_p01", d_ok["items"][0]["metrics"])
            self.assertIn("safe_margins", d_ok["items"][0]["metrics"])

            p_bad = run_cli(
                "inspect",
                "--target",
                str(bad_p),
                "--safe-margin",
                "12,12,12,12",
                "--json",
            )
            self.assertEqual(p_bad.returncode, 2, p_bad.stdout + p_bad.stderr)
            d_bad = json.loads(p_bad.stdout)
            self.assertEqual(d_bad["status"], "fail")
            self.assertTrue(any(v["rule"] == "safe_margin_intrusion" for v in d_bad["violations"]))
            self.assertGreaterEqual(len(d_bad["failing_crops"]), 1)
            crop = d_bad["failing_crops"][0]
            for key in ("x", "y", "w", "h", "reason"):
                self.assertIn(key, crop)
            self.assertEqual(crop["y"], 0)
            self.assertEqual(crop["h"], 12)

            # Invalid safe-margin format -> exit 1
            p_err = run_cli("inspect", "--target", str(clean_p), "--safe-margin", "12,12", "--json")
            self.assertEqual(p_err.returncode, 1)
            self.assertEqual(json.loads(p_err.stdout)["error_code"], "E_INVALID_ARGS")

            # Margins exceeding image dimensions -> exit 1
            p_oob = run_cli("inspect", "--target", str(clean_p), "--safe-margin", "50,50,50,50", "--json")
            self.assertEqual(p_oob.returncode, 1)
            self.assertEqual(json.loads(p_oob.stdout)["error_code"], "E_INVALID_ARGS")

            # Duplicate frame detection + blank screen failing_crops
            dup_dir = root / "dups"
            dup_dir.mkdir()
            solid = make_solid_png(40, 40)
            (dup_dir / "a.png").write_bytes(solid)
            (dup_dir / "b.png").write_bytes(solid)
            p_dup = run_cli("inspect", "--target", str(dup_dir), "--flag-duplicates", "--json")
            self.assertEqual(p_dup.returncode, 2)
            d_dup = json.loads(p_dup.stdout)
            self.assertTrue(any(v["rule"] == "duplicate_frame" for v in d_dup["violations"]))
            self.assertTrue(any(v["rule"] == "blank_or_solid_frame" for v in d_dup["violations"]))
            self.assertGreaterEqual(len(d_dup["failing_crops"]), 1)

    def test_layout_safe_margin_touch_target_overlap_and_failing_crops(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            clean_json = root / "clean.json"
            clean_json.write_text(
                json.dumps(
                    {
                        "viewport": {"w": 390, "h": 844},
                        "nodes": [
                            {"id": "hdr", "role": "text", "label": "Home", "frame": {"x": 20, "y": 56, "w": 200, "h": 32}},
                            {"id": "cta", "role": "button", "label": "Go", "frame": {"x": 20, "y": 720, "w": 350, "h": 48}},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            p_ok = run_cli(
                "layout",
                "--input",
                str(clean_json),
                "--safe-margin",
                "48,16,34,16",
                "--min-touch-px",
                "44",
                "--json",
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            d_ok = json.loads(p_ok.stdout)
            self.assertEqual(d_ok["status"], "pass")
            self.assertEqual(d_ok["safe_margin_violation_count"], 0)
            self.assertEqual(d_ok["failing_crops"], [])

            bad_json = root / "bad.json"
            bad_json.write_text(
                json.dumps(
                    {
                        "viewport": {"w": 390, "h": 844},
                        "nodes": [
                            {"id": "notch_hit", "role": "text", "label": "Title", "frame": {"x": 20, "y": 10, "w": 120, "h": 24}},
                            {"id": "clip_right", "role": "text", "label": "Edge", "frame": {"x": 360, "y": 120, "w": 80, "h": 24}},
                            {"id": "tiny_btn", "role": "button", "label": "X", "frame": {"x": 20, "y": 200, "w": 20, "h": 20}},
                            {"id": "ov_a", "role": "text", "label": "A", "frame": {"x": 40, "y": 300, "w": 100, "h": 40}},
                            {"id": "ov_b", "role": "text", "label": "B", "frame": {"x": 80, "y": 310, "w": 100, "h": 40}},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            p_bad = run_cli(
                "layout",
                "--input",
                str(bad_json),
                "--safe-margin",
                "48,16,34,16",
                "--min-touch-px",
                "44",
                "--json",
            )
            self.assertEqual(p_bad.returncode, 2, p_bad.stdout + p_bad.stderr)
            d_bad = json.loads(p_bad.stdout)
            self.assertEqual(d_bad["status"], "fail")
            self.assertEqual(d_bad["safe_margin_violation_count"], 2)  # notch_hit + clip_right
            self.assertEqual(d_bad["overflow_count"], 1)
            self.assertEqual(d_bad["small_target_count"], 1)
            self.assertEqual(d_bad["overlap_count"], 1)
            crops = d_bad["failing_crops"]
            self.assertGreaterEqual(len(crops), 4)
            reasons = {c["reason"] for c in crops}
            self.assertIn("safe_margin_violation", reasons)
            self.assertIn("viewport_overflow", reasons)
            self.assertIn("small_touch_target", reasons)
            self.assertIn("sibling_overlap", reasons)
            for crop in crops:
                self.assertGreaterEqual(crop["x"], 0)
                self.assertGreaterEqual(crop["y"], 0)
                self.assertGreaterEqual(crop["w"], 1)
                self.assertGreaterEqual(crop["h"], 1)

            # Invalid safe margin -> exit 1
            p_err = run_cli("layout", "--input", str(clean_json), "--safe-margin", "-1,0,0,0", "--json")
            self.assertEqual(p_err.returncode, 1)
            self.assertEqual(json.loads(p_err.stdout)["error_code"], "E_INVALID_ARGS")

    def test_diff_hotspots_and_failing_crops(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_p = root / "base.png"
            cand_p = root / "cand.png"
            base_p.write_bytes(make_ui_rgb_png(80, 60))
            cand_p.write_bytes(make_ui_rgb_png(80, 60, block_rect=(42, 32, 16, 16), block_color=(220, 30, 30)))

            p_fail = run_cli(
                "diff",
                "--baseline",
                str(base_p),
                "--candidate",
                str(cand_p),
                "--max-diff-ratio",
                "0.01",
                "--grid",
                "4",
                "--json",
            )
            self.assertEqual(p_fail.returncode, 2, p_fail.stdout + p_fail.stderr)
            d_fail = json.loads(p_fail.stdout)
            self.assertEqual(d_fail["status"], "fail")
            self.assertAlmostEqual(d_fail["diff_ratio"], d_fail["changed_pixel_ratio"], places=6)
            self.assertIsNotNone(d_fail["rmse"])
            self.assertIsNotNone(d_fail["psnr_db"])
            self.assertGreaterEqual(len(d_fail["failing_crops"]), 1)
            crop = d_fail["failing_crops"][0]
            for k in ("x", "y", "w", "h", "reason"):
                self.assertIn(k, crop)
            self.assertGreaterEqual(crop["x"], 0)
            self.assertGreaterEqual(crop["y"], 0)

            # Masking the changed block with --ignore-rect -> pass (exit 0)
            p_pass = run_cli(
                "diff",
                "--baseline",
                str(base_p),
                "--candidate",
                str(cand_p),
                "--ignore-rect",
                "40,30,20,20",
                "--max-diff-ratio",
                "0.001",
                "--json",
            )
            self.assertEqual(p_pass.returncode, 0, p_pass.stdout + p_pass.stderr)
            d_pass = json.loads(p_pass.stdout)
            self.assertEqual(d_pass["diff_ratio"], 0.0)
            self.assertEqual(d_pass["failing_crops"], [])

    def test_contrast_single_and_batch_and_errors(self) -> None:
        # High contrast black on white -> pass
        p_bw = run_cli("contrast", "--fg", "#000000", "--bg", "#FFFFFF", "--min-ratio", "7.0", "--json")
        self.assertEqual(p_bw.returncode, 0, p_bw.stdout + p_bw.stderr)
        d_bw = json.loads(p_bw.stdout)
        self.assertEqual(d_bw["status"], "pass")
        self.assertAlmostEqual(d_bw["ratio"], 21.0, places=2)
        self.assertTrue(d_bw["aa_normal"])
        self.assertTrue(d_bw["aa_large"])
        self.assertTrue(d_bw["aaa_normal"])

        # Mid gray on white fails AA normal (4.5) with 3-digit hex support
        p_low = run_cli("contrast", "--fg", "#999", "--bg", "#fff", "--min-ratio", "4.5", "--json")
        self.assertEqual(p_low.returncode, 2, p_low.stdout + p_low.stderr)
        d_low = json.loads(p_low.stdout)
        self.assertEqual(d_low["status"], "fail")
        self.assertLess(d_low["ratio"], 4.5)
        self.assertFalse(d_low["aa_normal"])
        self.assertFalse(d_low["aaa_normal"])

        # No --min-ratio -> informational exit 0
        p_info = run_cli("contrast", "--fg", "#aaa", "--bg", "#fff", "--json")
        self.assertEqual(p_info.returncode, 0)
        self.assertFalse(json.loads(p_info.stdout)["aa_normal"])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pairs_p = root / "pairs.json"
            pairs_p.write_text(
                json.dumps(
                    [
                        {"id": "primary", "fg": "#111827", "bg": "#ffffff"},
                        {"id": "muted", "fg": "#c0c0c0", "bg": "#ffffff"},
                    ]
                ),
                encoding="utf-8",
            )
            p_batch = run_cli("contrast", "--pairs-file", str(pairs_p), "--min-ratio", "4.5", "--json")
            self.assertEqual(p_batch.returncode, 2, p_batch.stdout + p_batch.stderr)
            d_batch = json.loads(p_batch.stdout)
            self.assertEqual(d_batch["checked_count"], 2)
            self.assertEqual(d_batch["failed_count"], 1)
            self.assertTrue(d_batch["pairs"][0]["passed"])
            self.assertFalse(d_batch["pairs"][1]["passed"])

            # Symlink & invalid hex & traversal -> exit 1
            sym = root / "link.json"
            sym.symlink_to(pairs_p)
            p_sym = run_cli("contrast", "--pairs-file", str(sym), "--json")
            self.assertEqual(p_sym.returncode, 1)
            self.assertEqual(json.loads(p_sym.stdout)["error_code"], "E_SYMLINK")

            p_hex = run_cli("contrast", "--fg", "not-a-hex", "--bg", "#fff", "--json")
            self.assertEqual(p_hex.returncode, 1)
            self.assertEqual(json.loads(p_hex.stdout)["error_code"], "E_INVALID_ARGS")

            p_trav = run_cli("contrast", "--pairs-file", str(root / ".." / "x.json"), "--json")
            self.assertEqual(p_trav.returncode, 1)
            self.assertEqual(json.loads(p_trav.stdout)["error_code"], "E_PATH_TRAVERSAL")

    def test_replay_detects_media_images_and_redacts_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_home = "/" + "Users" + "/bob"
            fake_tok = "ghp_" + "AbCdEf1234567890"
            tr_p = root / "transcript.jsonl"
            lines = [
                json.dumps(
                    {
                        "type": "GENERIC",
                        "content": "Showing binary file of type image/jpeg",
                        "media": [{"mime_type": "image/jpeg", "uri": f"file://{fake_home}/ref/a.jpg"}],
                    }
                ),
                json.dumps(
                    {
                        "type": "GENERIC",
                        "content": "Showing binary file of type image/jpeg",
                        "media": [{"mime_type": "image/jpeg", "uri": f"file://{fake_home}/ref/a.jpg"}],
                    }
                ),
                json.dumps(
                    {
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [
                            {"name": "read_file", "args": {"Path": f"\"{fake_home}/shots/b.png\""}},
                            {"name": "run_command", "args": {"CommandLine": f"tail -n 10 {fake_home}/app.log # {fake_tok}"}},
                        ],
                    }
                ),
            ]
            tr_p.write_text("\n".join(lines) + "\n", encoding="utf-8")

            p_rep = run_cli("replay", "--input", str(tr_p), "--json")
            self.assertEqual(p_rep.returncode, 0, p_rep.stdout + p_rep.stderr)
            self.assertNotIn("bob", p_rep.stdout)
            self.assertNotIn("AbCdEf1234567890", p_rep.stdout)
            data = json.loads(p_rep.stdout)
            vs = data["visual_signals"]
            self.assertEqual(vs["image_reads"], 1)
            self.assertEqual(vs["media_images"], 2)
            self.assertEqual(vs["duplicate_image_reads"], 1)
            self.assertEqual(vs["total_visual_events"], 3)

            p_gate = run_cli("replay", "--input", str(tr_p), "--max-duplicate-images", "0", "--json")
            self.assertEqual(p_gate.returncode, 2)
            self.assertTrue(any(v["rule"] == "duplicate_image_reads_exceeded" for v in json.loads(p_gate.stdout)["violations"]))

    def test_security_fail_closed_symlink_and_traversal_all_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_png = root / "real.png"
            real_png.write_bytes(make_ui_rgb_png(32, 32))
            sym_png = root / "sym.png"
            sym_png.symlink_to(real_png)

            for args in (
                ["inspect", "--target", str(sym_png), "--json"],
                ["inspect", "--target", str(root / ".." / "missing.png"), "--json"],
                ["diff", "--baseline", str(sym_png), "--candidate", str(real_png), "--json"],
                ["diff", "--baseline", str(root / ".." / "a.png"), "--candidate", str(real_png), "--json"],
                ["layout", "--input", str(sym_png), "--json"],
                ["layout", "--input", str(root / ".." / "l.json"), "--json"],
                ["replay", "--input", str(sym_png), "--json"],
                ["replay", "--input", str(root / ".." / "r.jsonl"), "--json"],
            ):
                proc = run_cli(*args)
                self.assertEqual(proc.returncode, 1, f"{args}: expected 1, got {proc.returncode}: {proc.stdout}")
                payload = json.loads(proc.stdout)
                self.assertEqual(payload["status"], "error")
                self.assertIn(payload["error_code"], ("E_SYMLINK", "E_PATH_TRAVERSAL"))

    def test_backward_compat_run_py_still_intact(self) -> None:
        self.assertTrue(RUN_PATH.is_file())
        proc = subprocess.run(
            [sys.executable, str(RUN_PATH), "--help"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--json", proc.stdout)


class TestVisualDiffQcV2InProcess(unittest.TestCase):
    """In-process coverage tests exercising all branches of visual_diff_qc.py."""

    @classmethod
    def setUpClass(cls) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("visual_diff_qc_mod", SCRIPT_PATH)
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

    def test_inprocess_inspect_layout_diff_contrast_replay_probe_suite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            clean_png = root / "clean.png"
            clean_png.write_bytes(make_margin_png(100, 80, margin=(10, 10, 10, 10), intrude_top=False))
            bad_png = root / "bad.png"
            bad_png.write_bytes(make_margin_png(100, 80, margin=(10, 10, 10, 10), intrude_top=True))
            # inspect with normalized safe margin and directory mode
            rc, out, _ = self._call_main(["inspect", "--target", str(root), "--safe-margin", "0.1,0.1,0.1,0.1", "--json"])
            self.assertEqual(rc, 2, out)
            d = json.loads(out)
            self.assertGreaterEqual(len(d["failing_crops"]), 1)
            # invalid safe margin thresholds
            rc_e, out_e, _ = self._call_main(["inspect", "--target", str(clean_png), "--safe-margin-max-edge-density", "1.5", "--json"])
            self.assertEqual(rc_e, 1)
            self.assertEqual(json.loads(out_e)["error_code"], "E_INVALID_ARGS")
            rc_e2, _, _ = self._call_main(["inspect", "--target", str(clean_png), "--safe-margin-max-nonbg-ratio", "-0.1", "--json"])
            self.assertEqual(rc_e2, 1)
            # invalid CLI flag exits with 1 (never 2)
            rc_flag, out_flag, _ = self._call_main(["inspect", "--unknown-flag-xyz", "--json"])
            self.assertEqual(rc_flag, 1)
            self.assertEqual(json.loads(out_flag)["error_code"], "E_INVALID_ARGS")

            # diff: same size fail, ignored pass, dimension mismatch fail
            other_sz = root / "other_sz.png"
            other_sz.write_bytes(make_ui_rgb_png(60, 40))
            rc_dm, out_dm, _ = self._call_main(["diff", "--baseline", str(clean_png), "--candidate", str(other_sz), "--json"])
            self.assertEqual(rc_dm, 2)
            self.assertEqual(json.loads(out_dm)["failing_crops"][0]["reason"], "dimension_mismatch")

            rc_df, out_df, _ = self._call_main(["diff", "--baseline", str(clean_png), "--candidate", str(bad_png), "--max-diff-ratio", "0.0001", "--json"])
            self.assertEqual(rc_df, 2)
            self.assertGreaterEqual(len(json.loads(out_df)["failing_crops"]), 1)

            rc_dp, out_dp, _ = self._call_main(["diff", "--baseline", str(clean_png), "--candidate", str(clean_png), "--max-diff-ratio", "0.01", "--json"])
            self.assertEqual(rc_dp, 0)
            self.assertEqual(json.loads(out_dp)["diff_ratio"], 0.0)

            # layout: full matrix (children, hidden, zero-size, ellipsis, low-conf, missing label, safe margin all sides, overlap, tiny touch)
            lay = root / "lay.json"
            lay.write_text(
                json.dumps(
                    {
                        "viewport": {"w": 400, "h": 800},
                        "nodes": [
                            {"id": "hidden", "visible": False, "frame": {"x": -99, "y": -99, "w": 10, "h": 10}},
                            {"id": "container", "frame": {"x": 20, "y": 40, "w": 360, "h": 700}, "children": [
                                {"id": "top_hit", "text": "Truncated...", "confidence": 0.2, "frame": {"x": 4, "y": 4, "w": 100, "h": 20}},
                                {"id": "zero", "frame": {"x": 50, "y": 100, "w": 0, "h": 10}},
                                {"id": "btn", "role": "button", "frame": {"x": 30, "y": 770, "w": 20, "h": 20}},
                                {"id": "ov1", "frame": {"x": 100, "y": 200, "w": 80, "h": 40}},
                                {"id": "ov2", "frame": {"x": 120, "y": 210, "w": 80, "h": 40}},
                                {"id": "right_hit", "frame": {"x": 360, "y": 300, "w": 60, "h": 30}},
                            ]},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            rc_l, out_l, _ = self._call_main([
                "layout", "--input", str(lay), "--safe-margin", "20,20,20,20",
                "--min-touch-px", "44", "--min-confidence", "0.5", "--flag-ellipsis",
                "--require-label", "MissingLabel", "--json",
            ])
            self.assertEqual(rc_l, 2, out_l)
            dl = json.loads(out_l)
            self.assertGreaterEqual(dl["safe_margin_violation_count"], 2)
            self.assertGreaterEqual(dl["overflow_count"], 1)
            self.assertEqual(dl["zero_size_count"], 1)
            self.assertEqual(dl["ellipsis_count"], 1)
            self.assertEqual(dl["low_confidence_count"], 1)
            self.assertEqual(dl["small_target_count"], 1)
            self.assertEqual(dl["overlap_count"], 1)
            self.assertEqual(dl["missing_labels"], ["MissingLabel"])
            self.assertGreaterEqual(len(dl["failing_crops"]), 6)

            # layout error cases: missing viewport with --safe-margin, bad json, normalized ocr
            no_vp = root / "novp.json"
            no_vp.write_text(json.dumps([{"id": "a", "frame": {"x": 10, "y": 10, "w": 50, "h": 20}}]), encoding="utf-8")
            rc_nvp, _, _ = self._call_main(["layout", "--input", str(no_vp), "--safe-margin", "10,10,10,10", "--json"])
            self.assertEqual(rc_nvp, 1)

            norm_ocr = root / "norm.json"
            norm_ocr.write_text(json.dumps([{"text": "Hi", "nx": 0.5, "ny": 0.5, "nw": 0.2, "nh": 0.1}]), encoding="utf-8")
            rc_n, out_n, _ = self._call_main(["layout", "--input", str(norm_ocr), "--viewport", "390x844", "--safe-margin", "0.05,0.05,0.05,0.05", "--json"])
            self.assertEqual(rc_n, 0, out_n)

            # contrast single, batch object, error cases
            rc_c1, out_c1, _ = self._call_main(["contrast", "--fg", "#111", "--bg", "#fff", "--min-ratio", "4.5", "--json"])
            self.assertEqual(rc_c1, 0)
            self.assertTrue(json.loads(out_c1)["aa_normal"])
            pairs_obj = root / "pairs_obj.json"
            pairs_obj.write_text(json.dumps({"pairs": [{"id": "a", "fg": "#000000", "bg": "#ffffff"}, {"id": "b", "fg": "#cccccc", "bg": "#ffffff", "min_ratio": 4.5}]}), encoding="utf-8")
            rc_c2, out_c2, _ = self._call_main(["contrast", "--pairs-file", str(pairs_obj), "--json"])
            self.assertEqual(rc_c2, 2)
            self.assertEqual(json.loads(out_c2)["failed_count"], 1)
            rc_c3, _, _ = self._call_main(["contrast", "--fg", "#000", "--json"])
            self.assertEqual(rc_c3, 1)
            rc_c4, _, _ = self._call_main(["contrast", "--fg", "#000", "--bg", "#fff", "--min-ratio", "25", "--json"])
            self.assertEqual(rc_c4, 1)
            rc_c5, _, _ = self._call_main(["contrast", "--json"])
            self.assertEqual(rc_c5, 1)

            # replay: media (file://, data:, empty uri), attachments, tool_calls, probe cmds, json file, gates, errors
            fake_home = "/" + "Users" + "/carol"
            rep_f = root / "rep.jsonl"
            rep_lines = [
                json.dumps({"type": "GENERIC", "media": [
                    {"mime_type": "image/png", "uri": f"file://{fake_home}/a.png"},
                    {"mime_type": "image/png", "uri": "data:image/png;base64,AAAA"},
                    {"mime_type": "image/jpeg"},
                    {"mime_type": "text/plain", "uri": "x.txt"},
                ]}),
                json.dumps({"type": "USER", "attachments": [f"{fake_home}/b.png"]}),
                json.dumps({"type": "PLANNER", "tool_calls": [
                    {"name": "read_file", "args": {"Path": f"{fake_home}/a.png"}},
                    {"name": "run_command", "args": {"CommandLine": f"xcrun simctl io booted screenshot {fake_home}/s.png; tail -n 5 {fake_home}/x.log"}},
                ]}),
                "{bad json",
            ]
            rep_f.write_text("\n".join(rep_lines) + "\n", encoding="utf-8")
            rc_r, out_r, _ = self._call_main(["replay", "--input", str(rep_f), "--max-visual-reads", "1", "--max-duplicate-images", "0", "--max-ad-hoc-probes", "0", "--json"])
            self.assertEqual(rc_r, 2, out_r)
            self.assertNotIn("carol", out_r)
            dr = json.loads(out_r)
            self.assertEqual(dr["visual_signals"]["media_images"], 3)
            self.assertEqual(dr["visual_signals"]["duplicate_image_reads"], 1)
            self.assertEqual(dr["malformed_lines"], 1)
            rep_json = root / "rep.json"
            rep_json.write_text(json.dumps([{"name": "read_file", "args": {"Path": f"{fake_home}/z.png"}}]), encoding="utf-8")
            rc_rj, out_rj, _ = self._call_main(["replay", "--input", str(rep_json), "--json"])
            self.assertEqual(rc_rj, 0, out_rj)

            # probe and suite pass-through
            log_f = root / "ok.log"
            log_f.write_text("TEST SUCCEEDED\n", encoding="utf-8")
            rc_p, out_p, _ = self._call_main(["probe", "--log", str(log_f), "--require", "TEST SUCCEEDED", "--json"])
            self.assertEqual(rc_p, 0, out_p)

            suite_f = root / "suite.json"
            suite_f.write_text(json.dumps({"checks": [{"name": "ok", "type": "probe", "logs": ["ok.log"], "require": ["TEST SUCCEEDED"]}]}), encoding="utf-8")
            rc_s, out_s, _ = self._call_main(["suite", "--config", str(suite_f), "--json"])
            self.assertEqual(rc_s, 0, out_s)


class TestSecurityHardeningRegressions(unittest.TestCase):
    """Regression tests for review-security P1/P2 findings."""

    @classmethod
    def setUpClass(cls) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("visual_diff_qc_sec_mod", SCRIPT_PATH)
        assert spec is not None and spec.loader is not None
        cls.mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = cls.mod
        spec.loader.exec_module(cls.mod)
        cls.core = cls.mod.core

    def test_glob_traversal_and_absolute_blocked_both_entrypoints(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sub = root / "shots"
            sub.mkdir()
            (sub / "ok.png").write_bytes(make_ui_rgb_png(20, 20))
            (root / "outside.png").write_bytes(make_ui_rgb_png(20, 20))

            for bad_glob in ("../*.png", "a/../*.png", "/tmp/*.png", "\\etc\\*.png", "C:\\foo\\*.png"):
                for entry_script in (SCRIPT_PATH, RUN_PATH):
                    proc = subprocess.run(
                        [sys.executable, str(entry_script), "inspect", "--target", str(sub), "--glob", bad_glob, "--json"],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 1, f"{entry_script.name} {bad_glob}: {proc.stdout}")
                    data = json.loads(proc.stdout)
                    self.assertEqual(data["error_code"], "E_PATH_TRAVERSAL")

            # Nested symlink inside subdirectory must be rejected via recursive glob
            nested = sub / "nested"
            nested.mkdir()
            (nested / "sym.png").symlink_to(root / "outside.png")
            for entry_script in (SCRIPT_PATH, RUN_PATH):
                proc = subprocess.run(
                    [sys.executable, str(entry_script), "inspect", "--target", str(sub), "--glob", "**/*.png", "--json"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(proc.returncode, 1, f"{entry_script.name} nested sym: {proc.stdout}")
                self.assertEqual(json.loads(proc.stdout)["error_code"], "E_SYMLINK")

    def test_redaction_quoted_kv_and_full_token_set(self) -> None:
        # Build all fake token literals dynamically so leak scanners never false-positive
        fake_google = "AIza" + "SyDummyKey0123456789ABCDEFGH"
        fake_gho = "gho_" + "AbCdEf0123456789GhIjKlMn"
        fake_ghs = "ghs_" + "ZzYyXx9876543210QpWoEiRu"
        fake_ghu = "ghu_" + "1234567890AbCdEfGhIjKlMn"
        fake_ghr = "ghr_" + "MnOpQrStUvWxYz0123456789"
        fake_pat = "github_pat_" + "11ABCDEFG_0123456789abcdef"
        fake_slack = "xoxb-" + "123456789-012345-AbCdEfGh"
        fake_aws = "AKIA" + "0123456789ABCDEF"
        fake_asia = "ASIA" + "FEDCBA9876543210"
        fake_home = "/" + "Users" + "/victim"

        sample = " | ".join(
            [
                'token="' + 'mySuperSecretTok1"',
                "api_" + "key='mySingleQuotedKey2'",
                '"access_' + 'token": "jsonBearerSecret3"',
                "pass" + "word=plainPassValue4",
                fake_google,
                fake_gho,
                fake_ghs,
                fake_ghu,
                fake_ghr,
                fake_pat,
                fake_slack,
                fake_aws,
                fake_asia,
                f"prefix path={fake_home}/docs/secret.png suffix",
            ]
        )
        redacted = self.core.redact_text(sample)
        for leak in (
            "mySuperSecretTok1",
            "mySingleQuotedKey2",
            "jsonBearerSecret3",
            "plainPassValue4",
            "SyDummyKey0123456789ABCDEFGH",
            "AbCdEf0123456789GhIjKlMn",
            "ZzYyXx9876543210QpWoEiRu",
            "1234567890AbCdEfGhIjKlMn",
            "MnOpQrStUvWxYz0123456789",
            "11ABCDEFG_0123456789abcdef",
            "123456789-012345-AbCdEfGh",
            "0123456789ABCDEF",
            "FEDCBA9876543210",
            "victim",
        ):
            self.assertNotIn(leak, redacted, f"Unredacted fragment leaked: {leak} in {redacted}")
        self.assertIn('token="[REDACTED]"', redacted)
        self.assertIn("api_" + "key='[REDACTED]'", redacted)
        self.assertIn("/Users/[REDACTED]", redacted)

    def test_fifo_and_oversized_image_fail_closed(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fifo_p = root / "pipe.png"
            os.mkfifo(fifo_p)
            p_fifo = run_cli("inspect", "--target", str(fifo_p), "--json")
            self.assertEqual(p_fifo.returncode, 1, p_fifo.stdout)
            self.assertEqual(json.loads(p_fifo.stdout)["error_code"], "E_INVALID_PATH")

            # Oversized sparse file (> 50 MB) rejected without reading into RAM
            big_p = root / "huge.png"
            with open(big_p, "wb") as fh:
                fh.seek(51 * 1024 * 1024)
                fh.write(b"\x00")
            p_big = run_cli("inspect", "--target", str(big_p), "--json")
            self.assertEqual(p_big.returncode, 1, p_big.stdout)
            self.assertEqual(json.loads(p_big.stdout)["error_code"], "E_FILE_TOO_LARGE")

            # diff also enforces max_bytes on oversized baseline
            small_p = root / "small.png"
            small_p.write_bytes(make_ui_rgb_png(20, 20))
            p_dbig = run_cli("diff", "--baseline", str(big_p), "--candidate", str(small_p), "--json")
            self.assertEqual(p_dbig.returncode, 1, p_dbig.stdout)
            self.assertEqual(json.loads(p_dbig.stdout)["error_code"], "E_FILE_TOO_LARGE")

    def test_probe_truncates_large_subprocess_output(self) -> None:
        cmd_json = json.dumps([sys.executable, "-c", "import sys; sys.stdout.write('A' * 600000)"])
        p = run_cli("probe", "--cmd-json", cmd_json, "--require", "OUTPUT_TRUNCATED_AT_", "--json")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        data = json.loads(p.stdout)
        self.assertTrue(data["output_truncated"])
        self.assertEqual(data["exit_code"], 0)


