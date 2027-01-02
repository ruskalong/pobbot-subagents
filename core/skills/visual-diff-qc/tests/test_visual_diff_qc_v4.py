#!/usr/bin/env python3
"""TDD tests for visual-diff-qc v4: CSS multi-theme contrast matrix & modal-stack overlap/clipping."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
SCRIPT_PATH = SKILL_DIR / "scripts" / "visual_diff_qc.py"


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


class TestCssThemeMatrixContrast(unittest.TestCase):
    def test_multi_theme_css_matrix_pass(self) -> None:
        css_base = """
        /* Base light paper tokens */
        :root {
          --bg: #ffffff;
          --bg-card: #f8fafc;
          --text: #111827;
          --text-muted: #4b5563;
          --accent-bg: #1d4ed8;
          --accent-fg: #ffffff;
        }
        .pob-qr-frame {
          background-color: #ffffff;
          color: #111827;
        }
        """
        css_themes = """
        html[data-theme="dark"] {
          --bg: #0f172a;
          --bg-card: #1e293b;
          --text: #f8fafc;
          --text-muted: #cbd5e1;
          --accent-bg: #60a5fa;
          --accent-fg: #0f172a;
        }
        [data-ui-theme="paper"] {
          --bg: #faf7f0;
          --bg-card: #f3ede0;
          --text: #1c1917;
          --text-muted: #57534e;
        }
        html[data-theme="dark"][data-ui-theme="paper"] {
          --bg: #181614;
          --bg-card: #24211e;
          --text: #f5f2eb;
          --text-muted: #c2bcb2;
        }
        [data-ui-theme="antigravity"] {
          --bg: #ffffff;
          --text: #0f172a;
          --text-muted: #475569;
        }
        [data-ui-theme="native"] {
          --bg: rgb(255, 255, 255);
          --text: hsl(220, 40%, 10%);
          --text-muted: rgba(15, 23, 42, 0.72);
        }
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f1 = root / "base.css"
            f2 = root / "themes.css"
            f1.write_text(css_base, encoding="utf-8")
            f2.write_text(css_themes, encoding="utf-8")

            p = run_cli("contrast", "--css-theme-matrix", str(f1), str(f2), "--json")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            d = json.loads(p.stdout)
            self.assertEqual(d["status"], "pass")
            self.assertEqual(d["mode"], "css_theme_matrix")
            self.assertGreaterEqual(d["themes_checked"], 5)
            self.assertGreater(d["checked_count"], 10)
            self.assertEqual(d["violations_count"], 0)
            self.assertGreaterEqual(d["qr_frame_checks"], 5)

    def test_dark_theme_low_contrast_fails_exit_2(self) -> None:
        css = """
        :root {
          --bg: #ffffff;
          --text: #111827;
          --text-muted: #4b5563;
        }
        html[data-theme="dark"] {
          --bg: #111827;
          --text: #f9fafb;
          --text-muted: #374151;
        }
        """
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "bad_dark.css"
            f.write_text(css, encoding="utf-8")
            p = run_cli("contrast", "--css-theme-matrix", str(f), "--json")
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            d = json.loads(p.stdout)
            self.assertEqual(d["status"], "fail")
            self.assertTrue(
                any(
                    v["rule"] == "contrast_below_min" and "dark" in v.get("theme", "")
                    for v in d["violations"]
                ),
                d["violations"],
            )

    def test_undefined_css_var_and_bad_fallback_fail_exit_2(self) -> None:
        css = """
        :root {
          --bg: #ffffff;
          --text: var(--nonexistent-ink);
          --text-muted: var(--missing-muted, #d1d5db);
          --cycle-a: var(--cycle-b);
          --cycle-b: var(--cycle-a);
          --accent-bg: #111827;
          --accent-fg: var(--cycle-a);
        }
        """
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "undef.css"
            f.write_text(css, encoding="utf-8")
            p = run_cli("contrast", "--css-theme-matrix", str(f), "--json")
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            d = json.loads(p.stdout)
            rules = {v["rule"] for v in d["violations"]}
            self.assertIn("undefined_css_var", rules)
            self.assertIn("contrast_below_min", rules)

    def test_pob_qr_frame_dark_surface_violation(self) -> None:
        css = """
        :root {
          --bg: #ffffff;
          --text: #111827;
        }
        html[data-theme="dark"] {
          --bg: #0b1120;
          --text: #f8fafc;
        }
        .pob-qr-frame {
          background-color: var(--bg);
          color: var(--text);
        }
        """
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "qr_dark.css"
            f.write_text(css, encoding="utf-8")
            p = run_cli("contrast", "--css-theme-matrix", str(f), "--json")
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            d = json.loads(p.stdout)
            self.assertTrue(
                any(v["rule"] == "qr_frame_light_surface_violation" for v in d["violations"]),
                d["violations"],
            )

    def test_generic_qr_frame_and_custom_qr_selector(self) -> None:
        css_pass = """
        :root {
          --bg: #ffffff;
          --text: #111827;
        }
        html[data-theme="dark"] {
          --bg: #0f172a;
          --text: #f8fafc;
        }
        .qr-frame {
          background-color: #ffffff;
          color: #111827;
        }
        [data-qr-frame] {
          background-color: #f8fafc;
          color: #0f172a;
        }
        """
        css_fail = """
        :root {
          --bg: #ffffff;
          --text: #111827;
        }
        html[data-theme="dark"] {
          --bg: #0b1120;
          --text: #f8fafc;
        }
        .qr-frame {
          background-color: var(--bg);
          color: var(--text);
        }
        .custom-qr-card {
          background-color: var(--bg);
          color: var(--text);
        }
        """
        with tempfile.TemporaryDirectory() as td:
            f_pass = Path(td) / "qr_pass.css"
            f_pass.write_text(css_pass, encoding="utf-8")
            p_ok = run_cli("contrast", "--css-theme-matrix", str(f_pass), "--json")
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            d_ok = json.loads(p_ok.stdout)
            self.assertEqual(d_ok["status"], "pass")
            self.assertGreaterEqual(d_ok["qr_frame_checks"], 4)
            selectors_ok = {item.get("selector") for item in d_ok["pairs"] if item.get("selector")}
            self.assertIn(".qr-frame", selectors_ok)
            self.assertIn("[data-qr-frame]", selectors_ok)

            f_fail = Path(td) / "qr_fail.css"
            f_fail.write_text(css_fail, encoding="utf-8")
            p_bad = run_cli(
                "contrast",
                "--css-theme-matrix",
                str(f_fail),
                "--qr-selector",
                ".custom-qr-card",
                "--json",
            )
            self.assertEqual(p_bad.returncode, 2, p_bad.stdout + p_bad.stderr)
            d_bad = json.loads(p_bad.stdout)
            qr_viols = [v for v in d_bad["violations"] if v["rule"] == "qr_frame_light_surface_violation"]
            viol_selectors = {v["selector"] for v in qr_viols}
            self.assertIn(".qr-frame", viol_selectors)
            self.assertIn(".custom-qr-card", viol_selectors)

    def test_css_matrix_security_symlink_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real.css"
            real.write_text(":root { --bg: #fff; --text: #000; }\n", encoding="utf-8")
            link = root / "link.css"
            os.symlink(real, link)

            p_sym = run_cli("contrast", "--css-theme-matrix", str(link), "--json")
            self.assertEqual(p_sym.returncode, 1, p_sym.stdout + p_sym.stderr)
            self.assertEqual(json.loads(p_sym.stdout)["error_code"], "E_SYMLINK")

            p_trav = run_cli("contrast", "--css-theme-matrix", "../real.css", "--json")
            self.assertEqual(p_trav.returncode, 1, p_trav.stdout + p_trav.stderr)
            self.assertEqual(json.loads(p_trav.stdout)["error_code"], "E_PATH_TRAVERSAL")


class TestModalStackAndLayoutOverlays(unittest.TestCase):
    def test_modal_stack_pass_single_non_overlapping_and_nested(self) -> None:
        payload = {
            "viewport": {"width": 1280, "height": 800},
            "overlays": [
                {"id": "settings_modal", "role": "modal", "x": 100, "y": 80, "w": 400, "h": 300, "visible": True},
                {
                    "id": "settings_tooltip",
                    "role": "popover",
                    "parent_id": "settings_modal",
                    "x": 140,
                    "y": 120,
                    "w": 180,
                    "h": 60,
                    "visible": True,
                },
                {"id": "toast_popover", "role": "popover", "x": 860, "y": 40, "w": 360, "h": 80, "visible": True},
                {"id": "closed_modal", "role": "modal", "x": 100, "y": 80, "w": 400, "h": 300, "visible": False},
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "ok_modals.json"
            f.write_text(json.dumps(payload), encoding="utf-8")
            p = run_cli("modal-stack", "--input", str(f), "--json")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            d = json.loads(p.stdout)
            self.assertEqual(d["status"], "pass")
            self.assertEqual(d["visible_overlay_count"], 3)
            self.assertEqual(d["overlap_count"], 0)
            self.assertEqual(d["viewport_overflow_count"], 0)

    def test_modal_stack_overlapping_independent_overlays_and_right_clip(self) -> None:
        payload = [
            {"id": "profile_modal", "role": "modal", "x": 200, "y": 100, "w": 360, "h": 280, "visible": True},
            {"id": "share_popover", "role": "popover", "x": 420, "y": 140, "w": 300, "h": 220, "visible": True},
            {"id": "menu_popover", "role": "menu", "x": 1100, "y": 60, "w": 240, "h": 160, "visible": True},
        ]
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "bad_modals.json"
            f.write_text(json.dumps(payload), encoding="utf-8")
            p = run_cli("modal-stack", "--input", str(f), "--viewport", "1280x800", "--json")
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            d = json.loads(p.stdout)
            self.assertEqual(d["status"], "fail")
            self.assertEqual(d["overlap_count"], 1)
            self.assertEqual(d["viewport_overflow_count"], 1)
            rules = {v["rule"] for v in d["violations"]}
            self.assertIn("modal_stack_overlap", rules)
            self.assertIn("modal_viewport_overflow", rules)
            ov = [v for v in d["violations"] if v["rule"] == "modal_viewport_overflow"][0]
            self.assertIn("right", ov["overflow_sides"])
            self.assertEqual(ov["overflow_px"]["right"], 60.0)
            self.assertGreaterEqual(len(d["failing_crops"]), 2)

    def test_layout_check_modal_stack_flag_in_ui_tree(self) -> None:
        tree = {
            "viewport": {"width": 390, "height": 844},
            "nodes": [
                {"id": "main_btn", "role": "button", "label": "Open", "x": 20, "y": 100, "w": 120, "h": 44},
                {"id": "modal_a", "role": "dialog", "x": 20, "y": 200, "w": 320, "h": 240},
                {"id": "popover_b", "role": "popover", "x": 200, "y": 260, "w": 220, "h": 140},
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "tree.json"
            f.write_text(json.dumps(tree), encoding="utf-8")
            p = run_cli("layout", "--input", str(f), "--check-modal-stack", "--json")
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            d = json.loads(p.stdout)
            self.assertEqual(d["status"], "fail")
            self.assertGreaterEqual(d["modal_overlap_count"], 1)
            self.assertTrue(any(v["rule"] == "modal_stack_overlap" for v in d["violations"]))
            self.assertTrue(any(v["rule"] == "modal_viewport_overflow" for v in d["violations"]))

    def test_modal_stack_security_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "m.json"
            fake_tok = "ghp_" + "AbCdEf1234567890"
            real.write_text(
                json.dumps(
                    {
                        "viewport": {"width": 300, "height": 300},
                        "overlays": [{"id": f"modal:{fake_tok}", "x": 250, "y": 10, "w": 100, "h": 50}],
                    }
                ),
                encoding="utf-8",
            )
            p_red = run_cli("modal-stack", "--input", str(real), "--json")
            self.assertEqual(p_red.returncode, 2)
            self.assertNotIn(fake_tok, p_red.stdout)

            link = root / "sym.json"
            os.symlink(real, link)
            p_sym = run_cli("modal-stack", "--input", str(link), "--json")
            self.assertEqual(p_sym.returncode, 1)
            self.assertEqual(json.loads(p_sym.stdout)["error_code"], "E_SYMLINK")

            p_trav = run_cli("modal-stack", "--input", "../m.json", "--json")
            self.assertEqual(p_trav.returncode, 1)
            self.assertEqual(json.loads(p_trav.stdout)["error_code"], "E_PATH_TRAVERSAL")


class TestVisualDiffQcV4InProcess(unittest.TestCase):
    def test_inprocess_css_helpers_and_modal_stack_edges(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("vdqc_v4_mod", SCRIPT_PATH)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        # Color parsing coverage: hex3/4/6/8, rgb%, rgba, hsl/hsla, named, invalid
        self.assertEqual(mod._parse_css_color("#fff"), (255, 255, 255, 1.0))
        self.assertEqual(mod._parse_css_color("#000f"), (0, 0, 0, 1.0))
        self.assertEqual(mod._parse_css_color("#112233ff"), (17, 34, 51, 1.0))
        self.assertEqual(mod._parse_css_color("rgb(100%, 0%, 0%)"), (255, 0, 0, 1.0))
        self.assertEqual(mod._parse_css_color("rgba(0, 0, 0, 50%)"), (0, 0, 0, 0.5))
        self.assertIsNotNone(mod._parse_css_color("hsl(0, 0%, 50%)"))
        self.assertIsNotNone(mod._parse_css_color("hsla(120deg 100% 25% / 0.8)"))
        self.assertIsNotNone(mod._parse_css_color("hsl(240, 100%, 50%)"))
        self.assertEqual(mod._parse_css_color("white"), (255, 255, 255, 1.0))
        self.assertIsNone(mod._parse_css_color("not-a-color"))
        self.assertIsNone(mod._parse_css_color(""))

        # Resolve CSS var with nested fallback & malformed var
        res_ok, miss_ok, fb_ok = mod._resolve_css_value("var(--missing, var(--alt, #111111))", {})
        self.assertEqual(res_ok, "#111111")
        self.assertEqual(miss_ok, [])
        self.assertIn("--missing", fb_ok)
        res_bad, miss_bad, _ = mod._resolve_css_value("var(--unclosed", {})
        self.assertIsNone(res_bad)
        self.assertTrue(miss_bad)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            css = root / "media.css"
            css.write_text(
                """
                @charset "utf-8";
                @keyframes pulse { from { opacity: 0; } to { opacity: 1; } }
                :root {
                  --bg: #ffffff;
                  --text: #111111;
                  --badge-bg: #111111;
                  --badge-fg: #ffffff;
                  --custom-bg: #1e293b;
                  --custom-fg: #f8fafc;
                }
                @media (prefers-color-scheme: dark) {
                  :root {
                    --bg: #0f172a;
                    --text: #f8fafc;
                  }
                }
                .pob-qr-frame {
                  background: var(--qr-missing);
                  color: var(--qr-fg-missing);
                }
                """,
                encoding="utf-8",
            )
            rep = mod.run_contrast(css_theme_matrix=[str(css)])
            self.assertEqual(rep["status"], "fail")
            self.assertTrue(any(v["rule"] == "undefined_css_var" for v in rep["violations"]))
            self.assertIn("theme:dark", rep["themes"])

            with self.assertRaises(mod.QcError):
                mod.run_contrast(fg="#000", bg="#fff", css_theme_matrix=[str(css)])
            with self.assertRaises(mod.QcError):
                mod.run_css_theme_matrix_contrast([], min_ratio=4.5)
            with self.assertRaises(mod.QcError):
                mod.run_css_theme_matrix_contrast([str(css)], min_ratio=99.0)

            # Modal stack in-process: normalized coords + tree nodes + error cases
            m_norm = root / "norm.json"
            m_norm.write_text(
                json.dumps(
                    {
                        "viewport": {"w": 1000, "h": 800},
                        "nodes": [
                            {"id": "bg", "role": "panel", "x": 0, "y": 0, "w": 1000, "h": 800},
                            {"id": "sheet1", "role": "sheet", "nx": 0.35, "ny": 0.35, "nw": 0.5, "nh": 0.5},
                            {"id": "sheet2", "role": "drawer", "nx": 0.7, "ny": 0.4, "nw": 0.8, "nh": 0.4},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            mrep = mod.run_modal_stack(str(m_norm))
            self.assertEqual(mrep["status"], "fail")
            self.assertEqual(mrep["overlap_count"], 1)
            self.assertEqual(mrep["viewport_overflow_count"], 1)

            bad_json = root / "bad.json"
            bad_json.write_text('{"viewport": {"w": 100, "h": 100}}', encoding="utf-8")
            with self.assertRaises(mod.QcError):
                mod.run_modal_stack(str(bad_json))
            with self.assertRaises(mod.QcError):
                mod.run_modal_stack(str(m_norm), tolerance_px=-1.0)


if __name__ == "__main__":
    unittest.main()
