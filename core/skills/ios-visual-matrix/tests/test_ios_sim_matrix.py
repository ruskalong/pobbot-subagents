#!/usr/bin/env python3
"""Deterministic stdlib unit tests for ios-visual-matrix CLI (mock simctl JSON & dry-run)."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parent.parent / "scripts" / "ios_sim_matrix.py"


class TestIosSimMatrix(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run(
            ["python3", str(CLI), *args],
            capture_output=True,
            text=True,
            timeout=15,
        )

    def test_help(self):
        r = self._run("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--simctl-json", r.stdout)

    def test_dry_run_with_mock_simctl_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            simctl = Path(tmp) / "simctl.json"
            simctl.write_text(
                json.dumps(
                    {
                        "devices": {
                            "com.apple.CoreSimulator.SimRuntime.iOS-18-0": [
                                {
                                    "name": "iPhone 16",
                                    "udid": "00000000-0000-0000-0000-000000000001",
                                    "state": "Shutdown",
                                    "isAvailable": True,
                                }
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            r = self._run(
                "--simctl-json",
                str(simctl),
                "--appearances",
                "light,dark",
                "--out-dir",
                str(Path(tmp) / "out"),
                "--dry-run",
                "--json",
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertIsInstance(payload, dict)
            self.assertIn("iPhone 16", json.dumps(payload))

    def test_form_factors_phone_ipad_landscape_and_split_plan_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            simctl = Path(tmp) / "simctl.json"
            simctl.write_text(
                json.dumps(
                    {
                        "devices": {
                            "com.apple.CoreSimulator.SimRuntime.iOS-18-0": [
                                {
                                    "name": "iPhone 16 Pro",
                                    "udid": "00000000-0000-0000-0000-000000000010",
                                    "state": "Shutdown",
                                    "isAvailable": True,
                                },
                                {
                                    "name": "iPad Pro 13-inch (M4)",
                                    "udid": "00000000-0000-0000-0000-000000000020",
                                    "state": "Shutdown",
                                    "isAvailable": True,
                                },
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            r = self._run(
                "--simctl-json",
                str(simctl),
                "--form-factors",
                "phone,ipad-landscape,ipad-split",
                "--appearances",
                "light,dark",
                "--out-dir",
                str(Path(tmp) / "out"),
                "--dry-run",
                "--json",
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertEqual(payload["form_factors"], ["phone", "ipad-landscape", "ipad-split"])
            expanded_ids = [p["form_factor"] for p in payload["expanded_presets"]]
            self.assertEqual(
                expanded_ids,
                ["phone", "ipad-landscape", "ipad-split-half", "ipad-split-third"],
            )
            # 4 presets x 2 appearances = 8 planned cells
            self.assertEqual(payload["matrix_count"], 8)
            self.assertEqual(len(payload["matrix_plan"]), 8)

            manifest = payload["bounds_check_manifest"]
            self.assertEqual(manifest["schema_version"], 1)
            self.assertEqual(len(manifest["entries"]), 8)

            by_ff = {entry["form_factor"]: entry for entry in manifest["entries"]}
            self.assertEqual(by_ff["phone"]["viewport_pt"], {"width": 393, "height": 852})
            self.assertEqual(by_ff["ipad-landscape"]["viewport_pt"], {"width": 1366, "height": 1024})
            self.assertEqual(by_ff["ipad-landscape"]["orientation"], "landscape")
            self.assertEqual(by_ff["ipad-split-half"]["split_ratio"], "1/2")
            self.assertEqual(by_ff["ipad-split-half"]["viewport_pt"], {"width": 678, "height": 1024})
            self.assertEqual(by_ff["ipad-split-third"]["split_ratio"], "1/3")
            self.assertEqual(by_ff["ipad-split-third"]["viewport_pt"], {"width": 438, "height": 1024})
            self.assertEqual(by_ff["ipad-split-third"]["size_class"]["horizontal"], "compact")
            self.assertIn("--viewport", by_ff["ipad-split-third"]["visual_diff_qc_args"])

            # Verify automatic device matching without passing --devices
            plan_by_ff = {c["form_factor"]: c for c in payload["matrix_plan"]}
            self.assertEqual(plan_by_ff["phone"]["udid"], "00000000-0000-0000-0000-000000000010")
            self.assertEqual(plan_by_ff["ipad-landscape"]["udid"], "00000000-0000-0000-0000-000000000020")
            self.assertEqual(plan_by_ff["ipad-split-half"]["udid"], "00000000-0000-0000-0000-000000000020")

    def test_form_factors_invalid_preset_returns_exit_2(self):
        r = self._run("--form-factors", "phone,smartwatch-99", "--dry-run", "--json")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        payload = json.loads(r.stdout)
        self.assertFalse(payload["ok"])
        self.assertIn("smartwatch-99", payload["error"])

    def test_form_factors_dry_run_without_matching_ipad_still_emits_plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            simctl = Path(tmp) / "simctl.json"
            simctl.write_text(
                json.dumps(
                    {
                        "devices": {
                            "com.apple.CoreSimulator.SimRuntime.iOS-18-0": [
                                {
                                    "name": "iPhone 16",
                                    "udid": "00000000-0000-0000-0000-000000000001",
                                    "state": "Shutdown",
                                    "isAvailable": True,
                                }
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            r = self._run(
                "--simctl-json",
                str(simctl),
                "--form-factors",
                "ipad-split-third",
                "--appearances",
                "light",
                "--dry-run",
                "--json",
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertEqual(payload["matrix_count"], 1)
            cell = payload["matrix_plan"][0]
            self.assertFalse(cell["matched_device"])
            self.assertIsNone(cell["udid"])
            self.assertEqual(cell["form_factor"], "ipad-split-third")

    def test_security_symlink_and_traversal_rejected(self):
        import os

        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real.json"
            real.write_text('{"devices":{}}', encoding="utf-8")
            link = Path(tmp) / "link.json"
            os.symlink(real, link)

            r_sym = self._run("--simctl-json", str(link), "--dry-run", "--json")
            self.assertEqual(r_sym.returncode, 1, r_sym.stdout + r_sym.stderr)
            self.assertFalse(json.loads(r_sym.stdout)["ok"])

            r_trav = self._run("--simctl-json", "../real.json", "--dry-run", "--json")
            self.assertEqual(r_trav.returncode, 1, r_trav.stdout + r_trav.stderr)
            self.assertFalse(json.loads(r_trav.stdout)["ok"])

    def test_inprocess_form_factors_and_helpers(self):
        import contextlib
        import importlib.util
        import io
        import struct
        import zlib
        from unittest import mock

        spec = importlib.util.spec_from_file_location("ios_sim_matrix_mod", CLI)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        # expand_form_factors & match_device_for_preset
        presets, invalid = mod.expand_form_factors(["phone", "ipad-landscape", "ipad-split", "bad"])
        self.assertEqual([p["form_factor"] for p in presets], ["phone", "ipad-landscape", "ipad-split-half", "ipad-split-third"])
        self.assertEqual(invalid, ["bad"])

        devices = [
            {"name": "iPhone 15", "udid": "U1", "runtime": "iOS-18-0", "runtime_id": "r1", "state": "Shutdown"},
            {"name": "iPad Air 11-inch", "udid": "U2", "runtime": "iOS-18-0", "runtime_id": "r1", "state": "Booted"},
        ]
        self.assertEqual(mod.match_device_for_preset(devices, presets[0])["udid"], "U1")
        self.assertEqual(mod.match_device_for_preset(devices, presets[1])["udid"], "U2")
        self.assertEqual(mod._build_launch_args("zh_Hans"), ["-AppleLanguages", "(zh-Hans)", "-AppleLocale", "zh_Hans"])
        self.assertEqual(mod._build_launch_args(None), [])

        # In-process PNG decode (blank + varied)
        def _mk_png(w, h, color_fn):
            raw = bytearray()
            for y in range(h):
                raw.append(0)
                for x in range(w):
                    raw.extend(color_fn(x, y))
            def _ch(t, d):
                return struct.pack(">I4s", len(d), t) + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
            ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
            return b"\x89PNG\r\n\x1a\n" + _ch(b"IHDR", ihdr) + _ch(b"IDAT", zlib.compress(bytes(raw))) + _ch(b"IEND", b"")

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            blank_p = t / "blank.png"
            blank_p.write_bytes(_mk_png(8, 8, lambda x, y: (255, 255, 255)))
            varied_p = t / "varied.png"
            varied_p.write_bytes(_mk_png(8, 8, lambda x, y: (x * 30, y * 30, (x + y) * 15)))
            with mock.patch.object(mod, "_analyze_pixels_pil", return_value=None):
                self.assertEqual(mod.analyze_png(blank_p)["status"], "blank")
                self.assertEqual(mod.analyze_png(varied_p)["status"], "ok")

            simctl = t / "simctl.json"
            simctl.write_text(
                json.dumps(
                    {
                        "devices": {
                            "com.apple.CoreSimulator.SimRuntime.iOS-18-0": [
                                {"name": "iPhone 16 Pro", "udid": "U-P", "state": "Booted", "isAvailable": True},
                                {"name": "iPad Pro 13-inch", "udid": "U-I", "state": "Shutdown", "isAvailable": True},
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = mod.main([
                    "--simctl-json", str(simctl),
                    "--form-factors", "phone,ipad-landscape,ipad-split",
                    "--appearances", "light",
                    "--dry-run", "--json",
                ])
            self.assertEqual(rc, 0)
            rep = json.loads(buf.getvalue())
            self.assertEqual(rep["matrix_count"], 4)
            self.assertEqual(len(rep["bounds_check_manifest"]["entries"]), 4)

            # Live mocked run covering boot/appearance/launch/screenshot/shutdown
            def _fake_cmd(cmd, timeout=60):
                if "screenshot" in cmd:
                    Path(cmd[-1]).write_bytes(varied_p.read_bytes())
                return True, ""

            buf2 = io.StringIO()
            with mock.patch.object(mod, "_run_cmd", side_effect=_fake_cmd), contextlib.redirect_stdout(buf2):
                rc2 = mod.main([
                    "--simctl-json", str(simctl),
                    "--form-factors", "phone,ipad-landscape",
                    "--appearances", "light",
                    "--app-bundle-id", "com.example.app",
                    "--wait-seconds", "0",
                    "--out-dir", str(t / "shots"),
                    "--shutdown", "--json",
                ])
            self.assertEqual(rc2, 0)
            rep2 = json.loads(buf2.getvalue())
            self.assertEqual(rep2["summary"]["ok"], 2)
            self.assertEqual(rep2["shutdown_udids"], ["U-I"])

            # Cover PNG filter types 1..4 + color types 0,3,4,6 + error cases + human output
            self.assertEqual(mod._paeth_predictor(10, 20, 15), 15)
            self.assertEqual(mod._paeth_predictor(50, 10, 10), 50)
            self.assertEqual(mod._paeth_predictor(10, 50, 10), 50)
            # Build 4x4 RGB PNG using filter types 0,1,2,3,4 across rows
            raw_flt = bytearray()
            for flt in (0, 1, 2, 3, 4):
                raw_flt.append(flt)
                raw_flt.extend([10, 20, 30, 40, 50, 60])
            def _ch2(t, d):
                return struct.pack(">I4s", len(d), t) + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
            flt_png = t / "flt.png"
            flt_png.write_bytes(
                b"\x89PNG\r\n\x1a\n"
                + _ch2(b"IHDR", struct.pack(">IIBBBBB", 2, 5, 8, 2, 0, 0, 0))
                + _ch2(b"IDAT", zlib.compress(bytes(raw_flt)))
                + _ch2(b"IEND", b"")
            )
            # Indexed (ct=3) + Gray (ct=0) + GrayAlpha (ct=4) + RGBA (ct=6)
            idx_png = t / "idx.png"
            idx_png.write_bytes(
                b"\x89PNG\r\n\x1a\n"
                + _ch2(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 3, 0, 0, 0))
                + _ch2(b"PLTE", bytes([10, 20, 30, 200, 100, 50]))
                + _ch2(b"IDAT", zlib.compress(bytes([0, 0, 1, 0, 1, 5])))
                + _ch2(b"IEND", b"")
            )
            gray_png = t / "gray.png"
            gray_png.write_bytes(
                b"\x89PNG\r\n\x1a\n"
                + _ch2(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 0, 0, 0, 0))
                + _ch2(b"IDAT", zlib.compress(bytes([0, 10, 200, 0, 200, 10])))
                + _ch2(b"IEND", b"")
            )
            ga_png = t / "ga.png"
            ga_png.write_bytes(
                b"\x89PNG\r\n\x1a\n"
                + _ch2(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 4, 0, 0, 0))
                + _ch2(b"IDAT", zlib.compress(bytes([0, 10, 255, 200, 255, 0, 200, 255, 10, 255])))
                + _ch2(b"IEND", b"")
            )
            rgba_png = t / "rgba.png"
            rgba_png.write_bytes(
                b"\x89PNG\r\n\x1a\n"
                + _ch2(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 6, 0, 0, 0))
                + _ch2(b"IDAT", zlib.compress(bytes([0, 10, 20, 30, 255, 200, 100, 50, 255, 0, 200, 100, 50, 255, 10, 20, 30, 255])))
                + _ch2(b"IEND", b"")
            )
            with mock.patch.object(mod, "_analyze_pixels_pil", return_value=None):
                for pp in (flt_png, idx_png, gray_png, ga_png, rgba_png):
                    self.assertIn(mod.analyze_png(pp)["status"], ("ok", "near_uniform"))
                self.assertEqual(mod.analyze_png(t / "missing.png")["status"], "error")
                bad_p = t / "bad.png"
                bad_p.write_bytes(b"not a png")
                self.assertEqual(mod.analyze_png(bad_p)["status"], "error")

            # Human output + error branches in main()
            buf_h = io.StringIO()
            with contextlib.redirect_stdout(buf_h):
                self.assertEqual(mod.main(["--simctl-json", str(simctl), "--devices", "iPhone 16 Pro", "--max-devices", "1", "--dry-run"]), 0)
            self.assertIn("ios-visual-matrix", buf_h.getvalue())

            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(mod.main(["--appearances", "neon", "--json"]), 2)
                self.assertEqual(mod.main(["--appearances", "neon"]), 2)
                self.assertEqual(mod.main(["--form-factors", "badff"]), 2)
                self.assertEqual(mod.main(["--simctl-json", "../x.json"]), 1)
                self.assertEqual(mod.main(["--out-dir", "../out", "--json"]), 1)
                self.assertEqual(mod.main(["--out-dir", "../out"]), 1)

            # Live failure paths (boot/appearance/launch/screenshot fail + missing device)
            def _fail_on(keyword):
                def _fn(cmd, timeout=60):
                    if keyword in cmd:
                        return False, f"{keyword} boom"
                    if "screenshot" in cmd:
                        Path(cmd[-1]).write_bytes(varied_p.read_bytes())
                    return True, ""
                return _fn

            for kw in ("boot", "appearance", "launch", "screenshot"):
                with mock.patch.object(mod, "_run_cmd", side_effect=_fail_on(kw)), contextlib.redirect_stdout(io.StringIO()):
                    rc_f = mod.main([
                        "--simctl-json", str(simctl),
                        "--form-factors", "ipad-landscape",
                        "--appearances", "light",
                        "--app-bundle-id", "com.example.app",
                        "--wait-seconds", "0",
                        "--out-dir", str(t / f"f_{kw}"),
                        "--json",
                    ])
                    self.assertEqual(rc_f, 1)

            # Cover discover_simulators error branches & _emit warning/error
            bad_j = t / "bad_simctl.json"
            bad_j.write_text("{not-json", encoding="utf-8")
            _, err_j = mod.discover_simulators(bad_j)
            self.assertIn("invalid simctl JSON", err_j or "")
            with mock.patch("subprocess.run", side_effect=FileNotFoundError("no xcrun")):
                _, err_nf = mod.discover_simulators(None)
                self.assertIn("xcrun not found", err_nf or "")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                mod._emit(
                    {"dry_run": True, "devices_selected": 0, "devices_discovered": 0, "matrix_count": 0, "summary": {}, "warning": "w", "error": "e", "results": []},
                    as_json=False,
                )


if __name__ == "__main__":
    unittest.main()
