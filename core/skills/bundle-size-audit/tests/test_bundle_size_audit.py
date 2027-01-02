"""Adversarial TDD unit tests for bundle-size-audit."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

SKILL_DIR = Path(__file__).resolve().parent.parent
SCRIPT_PATH = SKILL_DIR / "scripts" / "bundle_size_audit.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("bundle_size_audit", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["bundle_size_audit"] = mod
    spec.loader.exec_module(mod)
    return mod


def _run_cli(*args: str, timeout: int = 15) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _make_ipa(path: Path, include_symbols: bool = True, zip_slip: bool = False) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Payload/Demo.app/Demo", b"M" * 4096)
        zf.writestr("Payload/Demo.app/Fonts/Inter.ttf", b"F" * 2048)
        zf.writestr("Payload/Demo.app/Assets.car", b"A" * 1024)
        zf.writestr("Payload/Demo.app/PlugIns/Widget.appex/Widget", b"W" * 1500)
        zf.writestr("Payload/Demo.app/Watch/WatchApp.app/WatchApp", b"C" * 800)
        zf.writestr("Payload/Demo.app/README.txt", b"hello world\n")
        if include_symbols:
            zf.writestr("Symbols/00001111-2222.symbols", b"S" * 3072)
            zf.writestr("BCSymbolMaps/AAA.bcsymbolmap", b"B" * 512)
        if zip_slip:
            zf.writestr("../escape.bin", b"evil")
    return path


def _make_web_dist(root: Path) -> Path:
    dist = root / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "fonts").mkdir(parents=True)
    (dist / "assets" / "app.js").write_text(("console.log('bundle');\n" * 400), encoding="utf-8")
    (dist / "assets" / "style.css").write_text((".card{padding:8px;}\n" * 200), encoding="utf-8")
    (dist / "fonts" / "ui.woff2").write_bytes(b"\x00\x01" * 1024)
    (dist / "assets" / "hero.png").write_bytes(b"\x89PNG" * 600)
    (dist / "assets" / "app.js.map").write_text('{"version":3,"mappings":"AAAA"}', encoding="utf-8")
    (dist / "index.html").write_text("<!doctype html><title>Demo</title>", encoding="utf-8")
    return dist


class TestBundleSizeAudit(unittest.TestCase):
    def test_executable_and_help_advertises_json(self) -> None:
        self.assertTrue(SCRIPT_PATH.is_file(), f"missing script: {SCRIPT_PATH}")
        self.assertTrue(SCRIPT_PATH.stat().st_mode & stat.S_IXUSR, "script must be executable")
        proc = _run_cli("--help")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("inspect", proc.stdout)
        self.assertIn("cargo-deps", proc.stdout)
        self.assertIn("ratchet", proc.stdout)
        for sub in ("inspect", "cargo-deps", "ratchet"):
            sp = _run_cli(sub, "--help")
            self.assertEqual(sp.returncode, 0, sp.stderr)
            self.assertIn("--json", sp.stdout)

    def test_inspect_ipa_with_symbols_and_categories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ipa = _make_ipa(Path(tmp) / "Demo.ipa", include_symbols=True)
            proc = _run_cli("inspect", "--path", str(ipa), "--top", "5", "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["status"], "pass")
            self.assertEqual(data["kind"], "ipa")
            self.assertTrue(data["symbols_detected"])
            self.assertEqual(data["symbols_overhead_bytes"], 3072 + 512)
            self.assertEqual(data["total_bytes"], data["payload_bytes"] + data["symbols_overhead_bytes"])
            self.assertLessEqual(len(data["top_components"]), 5)
            cats = data["categories"]
            for key in ("binaries", "fonts", "assets", "extensions_watch", "symbols", "other"):
                self.assertIn(key, cats)
            self.assertEqual(cats["fonts"]["bytes"], 2048)
            self.assertEqual(cats["extensions_watch"]["bytes"], 1500 + 800)
            self.assertEqual(cats["binaries"]["bytes"], 4096)
            self.assertEqual(cats["assets"]["bytes"], 1024)
            self.assertEqual(cats["symbols"]["bytes"], 3072 + 512)
            self.assertGreater(data["total_compressed_bytes"], 0)
            self.assertTrue(any("Symbols" in w for w in data["warnings"]))

    def test_inspect_ipa_without_symbols(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ipa = _make_ipa(Path(tmp) / "Clean.ipa", include_symbols=False)
            proc = _run_cli("inspect", "--path", str(ipa), "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertFalse(data["symbols_detected"])
            self.assertEqual(data["symbols_overhead_bytes"], 0)
            self.assertEqual(data["payload_bytes"], data["total_bytes"])

    def test_inspect_apk_and_aab(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "app.apk"
            with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("classes.dex", b"D" * 2048)
                zf.writestr("res/font/main.otf", b"O" * 512)
                zf.writestr("res/drawable/bg.webp", b"P" * 256)
            proc = _run_cli("inspect", "--path", str(apk), "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["kind"], "apk")
            self.assertEqual(data["categories"]["binaries"]["bytes"], 2048)
            self.assertEqual(data["categories"]["fonts"]["bytes"], 512)
            self.assertEqual(data["categories"]["assets"]["bytes"], 256)

    def test_inspect_zip_slip_and_corrupt_archive_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = _make_ipa(Path(tmp) / "Slip.ipa", zip_slip=True)
            proc = _run_cli("inspect", "--path", str(bad), "--json")
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "error")

            corrupt = Path(tmp) / "Broken.apk"
            corrupt.write_bytes(b"not-a-zip-archive")
            proc2 = _run_cli("inspect", "--path", str(corrupt), "--json")
            self.assertEqual(proc2.returncode, 1)
            self.assertEqual(json.loads(proc2.stdout)["status"], "error")

    def test_inspect_web_dist_with_gzip_and_unicode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_web_dist(Path(tmp))
            (dist / "assets" / "note-caf\u00e9.svg").write_text("<svg></svg>", encoding="utf-8")
            proc = _run_cli("inspect", "--path", str(dist), "--top", "10", "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["kind"], "dir")
            self.assertGreater(data["web_code_bytes"], 0)
            self.assertGreater(data["web_code_gzip_bytes"], 0)
            self.assertLess(data["web_code_gzip_bytes"], data["web_code_bytes"])
            js_items = [c for c in data["top_components"] if c["path"].endswith("app.js")]
            self.assertEqual(len(js_items), 1)
            self.assertIsInstance(js_items[0]["gzip_bytes"], int)
            self.assertLess(js_items[0]["gzip_bytes"], js_items[0]["bytes"])
            self.assertEqual(data["categories"]["fonts"]["bytes"], 2048)
            self.assertGreater(data["categories"]["symbols"]["bytes"], 0)

    def test_inspect_app_bundle_and_internal_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "Demo.app"
            (app / "Contents" / "MacOS").mkdir(parents=True)
            (app / "Contents" / "MacOS" / "Demo").write_bytes(b"\xcf\xfa\xed\xfe" + b"X" * 1024)
            (app / "Contents" / "Resources").mkdir(parents=True)
            (app / "Contents" / "Resources" / "Font.ttf").write_bytes(b"F" * 512)
            # Internal relative symlink (common in macOS frameworks)
            link = app / "Contents" / "Resources" / "FontAlias.ttf"
            link.symlink_to("Font.ttf")
            proc = _run_cli("inspect", "--path", str(app), "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["kind"], "app")
            self.assertEqual(data["symlinks_skipped"], 1)
            self.assertEqual(data["categories"]["fonts"]["bytes"], 512)
            self.assertEqual(data["categories"]["binaries"]["bytes"], 1028)

    def test_inspect_escaping_internal_symlink_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = root / "outside.txt"
            secret.write_text("do-not-read", encoding="utf-8")
            bundle = root / "dist"
            bundle.mkdir()
            (bundle / "escape.js").symlink_to(secret)
            proc = _run_cli("inspect", "--path", str(bundle), "--json")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(json.loads(proc.stdout)["status"], "error")

    def test_inspect_static_lib_ar_parsing_and_degradation(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp:
            lib = Path(tmp) / "libdemo.a"
            lib.write_bytes(b"!<arch>\n" + b"Z" * 1024)

            # Mock successful ar -tv output (BSD format)
            bsd_out = "rw-r--r--   501/20   1234 Jan  1 00:00 core.o\nrw-r--r--   501/20    567 Jan  1 00:00 net.o\n"
            with mock.patch("shutil.which", return_value="/usr/bin/ar"), mock.patch.object(
                mod, "_run_subprocess", return_value=(0, bsd_out, "")
            ):
                res = mod.inspect_target(lib, top=10)
                self.assertEqual(res["kind"], "static_lib")
                self.assertFalse(res["degraded"])
                self.assertEqual(len(res["top_components"]), 2)
                self.assertEqual(res["top_components"][0]["path"], "core.o")
                self.assertEqual(res["top_components"][0]["bytes"], 1234)

            # Mock missing ar -> graceful degradation
            with mock.patch("shutil.which", return_value=None):
                res_deg = mod.inspect_target(lib, top=10)
                self.assertTrue(res_deg["degraded"])
                self.assertEqual(res_deg["total_bytes"], lib.stat().st_size)
                self.assertTrue(any("ar" in w for w in res_deg["warnings"]))

    def test_inspect_symlink_target_and_traversal_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real.ipa"
            _make_ipa(real)
            link = root / "link.ipa"
            link.symlink_to(real)

            proc_link = _run_cli("inspect", "--path", str(link), "--json")
            self.assertEqual(proc_link.returncode, 1)
            self.assertEqual(json.loads(proc_link.stdout)["status"], "error")

            proc_trav = _run_cli("inspect", "--path", f"{root}/../real.ipa", "--json")
            self.assertEqual(proc_trav.returncode, 1)
            self.assertEqual(json.loads(proc_trav.stdout)["status"], "error")

            proc_missing = _run_cli("inspect", "--path", str(root / "missing.ipa"), "--json")
            self.assertEqual(proc_missing.returncode, 1)

    def test_cargo_deps_forbidden_hit_and_miss(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "Cargo.toml"
            manifest.write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
            tree_hit = (
                "demo v0.1.0\n"
                "├── serde v1.0.215\n"
                "├── regex-automata v0.4.9\n"
                "└── tokio v1.41.0 (*)\n"
            )
            tree_clean = (
                "demo v0.1.0\n"
                "├── serde v1.0.215\n"
                "└── anyhow v1.0.93\n"
            )
            with mock.patch("shutil.which", return_value="/usr/bin/cargo"), mock.patch.object(
                mod, "_run_subprocess", return_value=(0, tree_hit, "")
            ):
                rc_hit, report_hit = mod.run_cargo_deps(
                    manifest=str(manifest),
                    package="demo",
                    target="aarch64-apple-ios",
                    forbid_csv="reqwest,rustls,regex_automata,tokio",
                    timeout=30.0,
                )
                self.assertEqual(rc_hit, 2)
                self.assertEqual(report_hit["status"], "fail")
                hit_names = {h["name"] for h in report_hit["forbidden_hits"]}
                self.assertEqual(hit_names, {"regex-automata", "tokio"})

            with mock.patch("shutil.which", return_value="/usr/bin/cargo"), mock.patch.object(
                mod, "_run_subprocess", return_value=(0, tree_clean, "")
            ):
                rc_ok, report_ok = mod.run_cargo_deps(
                    manifest=str(manifest),
                    package="demo",
                    target=None,
                    forbid_csv="reqwest,rustls,tokio",
                    timeout=30.0,
                )
                self.assertEqual(rc_ok, 0)
                self.assertEqual(report_ok["status"], "pass")
                self.assertEqual(report_ok["forbidden_hits"], [])
                self.assertEqual(report_ok["crate_count"], 3)

            # Error when cargo exits non-zero
            with mock.patch("shutil.which", return_value="/usr/bin/cargo"), mock.patch.object(
                mod, "_run_subprocess", return_value=(101, "", "package not found")
            ):
                rc_err, report_err = mod.run_cargo_deps(
                    manifest=str(manifest),
                    package="demo",
                    target=None,
                    forbid_csv="tokio",
                    timeout=30.0,
                )
                self.assertEqual(rc_err, 1)
                self.assertEqual(report_err["status"], "error")

    def test_cargo_deps_cli_validation_and_missing_cargo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "Cargo.toml"
            manifest.write_text("[package]\nname='x'\n", encoding="utf-8")
            proc_bad_pkg = _run_cli(
                "cargo-deps", "--manifest", str(manifest), "--package", "--inject", "--json"
            )
            self.assertEqual(proc_bad_pkg.returncode, 1)
            self.assertEqual(json.loads(proc_bad_pkg.stdout)["status"], "error")

            proc_trav = _run_cli(
                "cargo-deps", "--manifest", f"{tmp}/../Cargo.toml", "--package", "demo", "--json"
            )
            self.assertEqual(proc_trav.returncode, 1)

    def test_ratchet_pass_fail_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_path = root / "base.json"
            ok_path = root / "ok.json"
            bad_mb_path = root / "bad_mb.json"
            bad_pct_path = root / "bad_pct.json"

            base = {
                "total_bytes": 10 * 1024 * 1024,
                "categories": {
                    "binaries": {"bytes": 8 * 1024 * 1024},
                    "assets": {"bytes": 2 * 1024 * 1024},
                },
                "top_components": [
                    {"path": "App", "bytes": 8 * 1024 * 1024, "category": "binaries"},
                    {"path": "logo.png", "bytes": 2 * 1024 * 1024, "category": "assets"},
                ],
            }
            cur_ok = {
                "total_bytes": 10 * 1024 * 1024 + 256 * 1024,
                "categories": {
                    "binaries": {"bytes": 8 * 1024 * 1024 + 256 * 1024},
                    "assets": {"bytes": 2 * 1024 * 1024},
                },
                "top_components": [
                    {"path": "App", "bytes": 8 * 1024 * 1024 + 256 * 1024, "category": "binaries"},
                    {"path": "logo.png", "bytes": 2 * 1024 * 1024, "category": "assets"},
                ],
            }
            cur_bad_mb = {
                "total_bytes": 12 * 1024 * 1024,
                "categories": {
                    "binaries": {"bytes": 9 * 1024 * 1024},
                    "assets": {"bytes": 3 * 1024 * 1024},
                },
                "top_components": [
                    {"path": "App", "bytes": 9 * 1024 * 1024, "category": "binaries"},
                    {"path": "logo.png", "bytes": 2 * 1024 * 1024, "category": "assets"},
                    {"path": "video.mp4", "bytes": 1 * 1024 * 1024, "category": "assets"},
                ],
            }
            cur_bad_pct = {
                "total_bytes": int(10 * 1024 * 1024 * 1.08),
                "categories": {
                    "binaries": {"bytes": int(8 * 1024 * 1024 * 1.1)},
                    "assets": {"bytes": 2 * 1024 * 1024},
                },
                "top_components": [
                    {"path": "App", "bytes": int(8 * 1024 * 1024 * 1.1), "category": "binaries"},
                ],
            }

            base_path.write_text(json.dumps(base), encoding="utf-8")
            ok_path.write_text(json.dumps(cur_ok), encoding="utf-8")
            bad_mb_path.write_text(json.dumps(cur_bad_mb), encoding="utf-8")
            bad_pct_path.write_text(json.dumps(cur_bad_pct), encoding="utf-8")

            p_ok = _run_cli(
                "ratchet", "--baseline", str(base_path), "--current", str(ok_path),
                "--max-delta-mb", "1.0", "--max-delta-pct", "5.0", "--json",
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            self.assertEqual(json.loads(p_ok.stdout)["status"], "pass")

            p_bad_mb = _run_cli(
                "ratchet", "--baseline", str(base_path), "--current", str(bad_mb_path),
                "--max-delta-mb", "1.0", "--max-delta-pct", "50.0", "--json",
            )
            self.assertEqual(p_bad_mb.returncode, 2)
            bad_mb_data = json.loads(p_bad_mb.stdout)
            self.assertEqual(bad_mb_data["status"], "fail")
            self.assertTrue(bad_mb_data["exceeded_mb"])
            self.assertFalse(bad_mb_data["exceeded_pct"])
            off_paths = [c["path"] for c in bad_mb_data["offending_components"]]
            self.assertIn("App", off_paths)
            self.assertIn("video.mp4", off_paths)

            p_bad_pct = _run_cli(
                "ratchet", "--baseline", str(base_path), "--current", str(bad_pct_path),
                "--max-delta-mb", "5.0", "--max-delta-pct", "5.0", "--json",
            )
            self.assertEqual(p_bad_pct.returncode, 2)
            bad_pct_data = json.loads(p_bad_pct.stdout)
            self.assertTrue(bad_pct_data["exceeded_pct"])

            # Malformed JSON fails closed (exit 1)
            bad_json = root / "corrupt.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            p_err = _run_cli("ratchet", "--baseline", str(base_path), "--current", str(bad_json), "--json")
            self.assertEqual(p_err.returncode, 1)
            self.assertEqual(json.loads(p_err.stdout)["status"], "error")

            # Symlink input fails closed (exit 1)
            sym = root / "sym.json"
            sym.symlink_to(ok_path)
            p_sym = _run_cli("ratchet", "--baseline", str(sym), "--current", str(ok_path), "--json")
            self.assertEqual(p_sym.returncode, 1)

    def test_human_output_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ipa = _make_ipa(root / "Demo.ipa")
            p_ins = _run_cli("inspect", "--path", str(ipa))
            self.assertEqual(p_ins.returncode, 0, p_ins.stderr)
            self.assertIn("kind=ipa", p_ins.stdout)

            base = root / "b.json"
            cur = root / "c.json"
            base.write_text(json.dumps({"total_bytes": 1000, "categories": {}, "top_components": []}), encoding="utf-8")
            cur.write_text(json.dumps({"total_bytes": 900, "categories": {}, "top_components": []}), encoding="utf-8")
            p_rat = _run_cli("ratchet", "--baseline", str(base), "--current", str(cur))
            self.assertEqual(p_rat.returncode, 0, p_rat.stderr)
            self.assertIn("status=pass", p_rat.stdout)

    def test_ratchet_negative_threshold_and_zero_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "b.json"
            cur = root / "c.json"
            base.write_text(json.dumps({"total_bytes": 0, "categories": {}, "top_components": []}), encoding="utf-8")
            cur.write_text(json.dumps({"total_bytes": 512, "categories": {}, "top_components": []}), encoding="utf-8")
            p_zero = _run_cli(
                "ratchet", "--baseline", str(base), "--current", str(cur),
                "--max-delta-mb", "1.0", "--max-delta-pct", "5.0", "--json",
            )
            self.assertEqual(p_zero.returncode, 0, p_zero.stderr)

            p_neg = _run_cli(
                "ratchet", "--baseline", str(base), "--current", str(cur),
                "--max-delta-mb", "-1.0", "--json",
            )
            self.assertEqual(p_neg.returncode, 1)

    def test_in_process_cli_and_edge_branches(self) -> None:
        mod = _load_module()

        def call_main(*argv: str) -> tuple[int, str, str]:
            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = mod.main(list(argv))
            return rc, out.getvalue(), err.getvalue()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ipa = _make_ipa(root / "App.ipa", include_symbols=True)
            dist = _make_web_dist(root)
            app = root / "Mini.app"
            (app / "Contents" / "MacOS").mkdir(parents=True)
            (app / "Contents" / "MacOS" / "Mini").write_bytes(b"M" * 512)
            (app / "Contents" / "Resources").mkdir(parents=True)
            (app / "Contents" / "Resources" / "sub").mkdir()
            (app / "Contents" / "Resources" / "alias").symlink_to("sub")
            (app / "Contents" / "Resources" / "file.txt").write_text("ok", encoding="utf-8")
            (app / "Contents" / "Resources" / "file_alias.txt").symlink_to("file.txt")

            # Inspect IPA (json + human), dist, app
            rc, out, _ = call_main("inspect", "--path", str(ipa), "--json")
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["symbols_detected"])

            rc, out, _ = call_main("inspect", "--path", str(ipa))
            self.assertEqual(rc, 0)
            self.assertIn("kind=ipa", out)

            rc, out, _ = call_main("inspect", "--path", str(dist), "--json")
            self.assertEqual(rc, 0)
            self.assertGreater(json.loads(out)["web_code_gzip_bytes"], 0)

            rc, out, _ = call_main("inspect", "--path", str(app), "--json")
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["symlinks_skipped"], 2)

            # Unsupported extension, invalid --top, escaping dir symlink, corrupt zip, zip-slip
            txt = root / "note.txt"
            txt.write_text("hello", encoding="utf-8")
            rc, _, err = call_main("inspect", "--path", str(txt))
            self.assertEqual(rc, 1)
            self.assertIn("status=error", err)

            rc, out, _ = call_main("inspect", "--path", str(ipa), "--top", "0", "--json")
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(out)["status"], "error")

            bad_dir = root / "bad_dir"
            bad_dir.mkdir()
            outside_dir = root / "outside_dir"
            outside_dir.mkdir()
            (bad_dir / "esc").symlink_to(outside_dir)
            rc, out, _ = call_main("inspect", "--path", str(bad_dir), "--json")
            self.assertEqual(rc, 1)

            bad_file_dir = root / "bad_file_dir"
            bad_file_dir.mkdir()
            (bad_file_dir / "esc.js").symlink_to(txt)
            rc, out, _ = call_main("inspect", "--path", str(bad_file_dir), "--json")
            self.assertEqual(rc, 1)

            slip = _make_ipa(root / "Slip.ipa", zip_slip=True)
            rc, _, _ = call_main("inspect", "--path", str(slip), "--json")
            self.assertEqual(rc, 1)

            abs_zip = root / "Abs.ipa"
            with zipfile.ZipFile(abs_zip, "w") as zf:
                zf.writestr("/etc/passwd", b"x")
            rc, _, _ = call_main("inspect", "--path", str(abs_zip), "--json")
            self.assertEqual(rc, 1)

            broken = root / "Broken.ipa"
            broken.write_bytes(b"corrupt")
            rc, _, _ = call_main("inspect", "--path", str(broken), "--json")
            self.assertEqual(rc, 1)

            # Static lib: GNU ar format, missing symbol entries, failure, missing ar
            lib = root / "libx.a"
            lib.write_bytes(b"!<arch>\n" + b"0" * 200)
            gnu_out = (
                "rw-r--r-- 0/0   1234 Jan  1 12:34 2026 /\n"
                "rw-r--r-- 0/0   4096 Jan  1 12:34 2026 engine.o\n"
                "rw-r--r-- 0/0    512 Jan  1  2026 util.o\n"
            )
            with mock.patch("shutil.which", return_value="/usr/bin/ar"), mock.patch.object(
                mod, "_run_subprocess", return_value=(0, gnu_out, "")
            ):
                rc, out, _ = call_main("inspect", "--path", str(lib), "--json")
                self.assertEqual(rc, 0)
                data = json.loads(out)
                self.assertFalse(data["degraded"])
                self.assertEqual(data["file_count"], 2)

            with mock.patch("shutil.which", return_value="/usr/bin/ar"), mock.patch.object(
                mod, "_run_subprocess", return_value=(0, "garbage line\n", "")
            ):
                res = mod.inspect_target(lib)
                self.assertTrue(res["degraded"])

            with mock.patch("shutil.which", return_value="/usr/bin/ar"), mock.patch.object(
                mod, "_run_subprocess", return_value=(1, "", "bad archive")
            ):
                res = mod.inspect_target(lib)
                self.assertTrue(res["degraded"])

            # cargo-deps in-process (pass, forbid hit, missing cargo, bad timeout, human mode)
            manifest = root / "Cargo.toml"
            manifest.write_text('[package]\nname = "demo"\n', encoding="utf-8")
            with mock.patch("shutil.which", return_value="/usr/bin/cargo"), mock.patch.object(
                mod, "_run_subprocess", return_value=(0, "demo v0.1.0\n├── tokio v1.40.0\n", "")
            ):
                rc, out, _ = call_main(
                    "cargo-deps", "--manifest", str(manifest), "--package", "demo",
                    "--forbid", "tokio", "--json",
                )
                self.assertEqual(rc, 2)
                self.assertEqual(json.loads(out)["status"], "fail")

                rc, out, _ = call_main(
                    "cargo-deps", "--manifest", str(manifest), "--package", "demo",
                    "--forbid", "tokio",
                )
                self.assertEqual(rc, 2)
                self.assertIn("[FORBID] tokio", out)

            with mock.patch("shutil.which", return_value=None):
                rc, out, _ = call_main(
                    "cargo-deps", "--manifest", str(manifest), "--package", "demo", "--json"
                )
                self.assertEqual(rc, 1)

            rc, _, _ = call_main(
                "cargo-deps", "--manifest", str(manifest), "--package", "demo",
                "--timeout", "0", "--json",
            )
            self.assertEqual(rc, 1)

            # ratchet in-process (pass, regress, human, NaN JSON, invalid schema, bad thresholds)
            base_p = root / "b.json"
            cur_p = root / "c.json"
            nan_p = root / "nan.json"
            base_p.write_text(
                json.dumps({
                    "total_bytes": 1000,
                    "categories": {"binaries": {"bytes": 1000}},
                    "top_components": [{"path": "a.bin", "bytes": 1000, "category": "binaries"}],
                }),
                encoding="utf-8",
            )
            cur_p.write_text(
                json.dumps({
                    "total_bytes": 2500,
                    "categories": {"binaries": {"bytes": 2000}, "assets": {"bytes": 500}},
                    "top_components": [
                        {"path": "a.bin", "bytes": 2000, "category": "binaries"},
                        {"path": "b.png", "bytes": 500, "category": "assets"},
                    ],
                }),
                encoding="utf-8",
            )
            nan_p.write_text('{"total_bytes": NaN}', encoding="utf-8")

            rc, out, _ = call_main(
                "ratchet", "--baseline", str(base_p), "--current", str(cur_p),
                "--max-delta-mb", "0.001", "--max-delta-pct", "5.0",
            )
            self.assertEqual(rc, 2)
            self.assertIn("+      1000", out)

            rc, _, _ = call_main(
                "ratchet", "--baseline", str(base_p), "--current", str(nan_p), "--json"
            )
            self.assertEqual(rc, 1)

            rc, _, _ = call_main(
                "ratchet", "--baseline", str(base_p), "--current", str(cur_p),
                "--max-delta-pct", "-5", "--json",
            )
            self.assertEqual(rc, 1)

            bad_obj = root / "bad_obj.json"
            bad_obj.write_text('[]', encoding="utf-8")
            rc, _, _ = call_main(
                "ratchet", "--baseline", str(bad_obj), "--current", str(cur_p), "--json"
            )
            self.assertEqual(rc, 1)

            missing_total = root / "missing_total.json"
            missing_total.write_text('{"status": "pass"}', encoding="utf-8")
            rc, _, _ = call_main(
                "ratchet", "--baseline", str(missing_total), "--current", str(cur_p), "--json"
            )
            self.assertEqual(rc, 1)


class TestIosMemLint(unittest.TestCase):
    def test_help_advertises_ios_mem_lint(self) -> None:
        proc = _run_cli("--help")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("ios-mem-lint", proc.stdout)
        sp = _run_cli("ios-mem-lint", "--help")
        self.assertEqual(sp.returncode, 0, sp.stderr)
        self.assertIn("--root", sp.stdout)
        self.assertIn("--max-image-cache-mb", sp.stdout)
        self.assertIn("--json", sp.stdout)

    def test_image_cache_ceiling_exceeded_and_clean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Clean: 24 MB + 10 MB = 34 MB <= 40 MB (deduplicated inspector constant + skip AppKit)
            (root / "ThumbCache.swift").write_text(
                """
                import UIKit
                private final class AsyncThumbnailCache {
                    private let cache: NSCache<NSString, UIImage> = {
                        let c = NSCache<NSString, UIImage>()
                        c.totalCostLimit = 24 * 1024 * 1024
                        return c
                    }()
                    init() {
                        _ = NotificationCenter.default.addObserver(
                            forName: UIApplication.didReceiveMemoryWarningNotification,
                            object: nil, queue: .main
                        ) { _ in }
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "RawCache.swift").write_text(
                """
                import UIKit
                public final class RemoteRawImageCache {
                    public static let defaultTotalCostLimit: Int = 10 * 1024 * 1024
                    private let cache = NSCache<NSString, AnyObject>()
                    public init(totalCostLimit: Int = defaultTotalCostLimit) {
                        cache.totalCostLimit = totalCostLimit
                        _ = UIApplication.didReceiveMemoryWarningNotification
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "CrossPlatformCache.swift").write_text(
                """
                #if canImport(UIKit)
                import UIKit
                #elseif canImport(AppKit)
                import AppKit
                #endif
                public final class DualPlatformImageCache {
                    #if canImport(UIKit)
                    private let imageCache: NSCache<NSString, UIImage> = {
                        let c = NSCache<NSString, UIImage>()
                        c.totalCostLimit = 0 * 1024 * 1024
                        return c
                    }()
                    #elseif canImport(AppKit)
                    private let nsImageCache: NSCache<NSString, NSImage> = {
                        let c = NSCache<NSString, NSImage>()
                        c.totalCostLimit = 64 * 1024 * 1024
                        return c
                    }()
                    #endif
                    init() { _ = UIApplication.didReceiveMemoryWarningNotification }
                }
                """,
                encoding="utf-8",
            )
            p_ok = _run_cli("ios-mem-lint", "--root", str(root), "--max-image-cache-mb", "40", "--json")
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            data_ok = json.loads(p_ok.stdout)
            self.assertEqual(data_ok["status"], "pass")
            self.assertEqual(data_ok["summary"]["p1_count"], 0)
            self.assertAlmostEqual(data_ok["total_image_cache_mb"], 34.0, places=2)
            self.assertEqual(data_ok["summary"]["by_rule"]["IMAGE_CACHE_CEILING_EXCEEDED"], 0)

            # Custom tighter ceiling triggers P1 (exit 2)
            p_tight = _run_cli("ios-mem-lint", "--root", str(root), "--max-image-cache-mb", "20", "--json")
            self.assertEqual(p_tight.returncode, 2)
            data_tight = json.loads(p_tight.stdout)
            self.assertEqual(data_tight["status"], "fail")
            self.assertEqual(data_tight["summary"]["by_rule"]["IMAGE_CACHE_CEILING_EXCEEDED"], 1)

            # Add cross-type constant reference + underscore literal (24 MB + 45.78 MB)
            (root / "RemotePreview.swift").write_text(
                """
                import UIKit
                public enum RemotePreviewInspector {
                    public static let defaultTotalCostLimit: Int = 24 * 1024 * 1024
                }
                private final class RemotePreviewImageCache {
                    private let cache: NSCache<NSString, UIImage> = {
                        let c = NSCache<NSString, UIImage>()
                        c.totalCostLimit = RemotePreviewInspector.defaultTotalCostLimit
                        return c
                    }()
                    init() { _ = UIApplication.didReceiveMemoryWarningNotification }
                }
                """,
                encoding="utf-8",
            )
            (root / "LiteralCache.swift").write_text(
                """
                import UIKit
                final class ExtraImageCache {
                    let cache: NSCache<NSString, UIImage> = {
                        let c = NSCache<NSString, UIImage>()
                        c.totalCostLimit = 48_000_000
                        return c
                    }()
                    init() { _ = UIApplication.didReceiveMemoryWarningNotification }
                }
                """,
                encoding="utf-8",
            )
            p_over = _run_cli("ios-mem-lint", "--root", str(root), "--json")
            self.assertEqual(p_over.returncode, 2)
            data_over = json.loads(p_over.stdout)
            self.assertEqual(data_over["summary"]["by_rule"]["IMAGE_CACHE_CEILING_EXCEEDED"], 1)
            self.assertGreater(data_over["total_image_cache_mb"], 100.0)
            # Ensure RemotePreviewInspector constant counted once (24 MB), not twice (48 MB)
            preview_entries = [c for c in data_over["image_caches"] if c["file"] == "RemotePreview.swift"]
            self.assertEqual(len(preview_entries), 1)
            self.assertAlmostEqual(preview_entries[0]["mb"], 24.0, places=2)

    def test_missing_memory_warning_purge_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Caches.swift").write_text(
                """
                import UIKit
                final class LeakyImageCache {
                    private let cache = NSCache<NSString, UIImage>()
                }
                actor LeakyThumbnailActor {
                    private let cache = NSCache<NSString, AnyObject>()
                }
                final class SafeImageCache {
                    private let cache = NSCache<NSString, UIImage>()
                    init() {
                        _ = UIApplication.didReceiveMemoryWarningNotification
                    }
                }
                final class StringOnlyCache {
                    private let cache = NSCache<NSString, NSString>()
                }
                """,
                encoding="utf-8",
            )
            proc = _run_cli("ios-mem-lint", "--root", str(root), "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            hits = [f for f in data["findings"] if f["rule"] == "MISSING_MEMORY_WARNING_PURGE"]
            self.assertEqual(len(hits), 2)
            self.assertTrue(all(f["severity"] == "P2" and not f["blocking"] for f in hits))
            msgs = " ".join(f["message"] for f in hits)
            self.assertIn("LeakyImageCache", msgs)
            self.assertIn("LeakyThumbnailActor", msgs)
            self.assertNotIn("SafeImageCache", msgs)
            self.assertNotIn("StringOnlyCache", msgs)

    def test_fullres_uiimage_decode_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Decode.swift").write_text(
                """
                import UIKit
                import ImageIO
                func badDecode(_ data: Data) -> UIImage? {
                    return UIImage(data: data)
                }
                func goodDownsample(_ data: Data) -> UIImage? {
                    guard let src = CGImageSourceCreateWithData(data as CFData, nil),
                          let cg = CGImageSourceCreateThumbnailAtIndex(src, 0, nil) else {
                        return UIImage(data: data)
                    }
                    return UIImage(cgImage: cg)
                }
                func tinyIconImage(_ data: Data) -> UIImage? {
                    return UIImage(data: data)
                }
                func annotatedDecode(_ data: Data) -> UIImage? {
                    // ios-mem-lint: allow-uiimage-data
                    return UIImage(data: data)
                }
                func fakeComments() -> String {
                    // UIImage(data: ignored)
                    /* UIImage(data: ignored2) */
                    return "UIImage(data: ignored3)"
                }
                """,
                encoding="utf-8",
            )
            proc = _run_cli("ios-mem-lint", "--root", str(root), "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            hits = [f for f in data["findings"] if f["rule"] == "FULLRES_UIIMAGE_DECODE"]
            self.assertEqual(len(hits), 1, hits)
            self.assertEqual(hits[0]["severity"], "P2")
            self.assertEqual(hits[0]["line"], 5)

    def test_unbounded_vstack_messages_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "BadChat.swift").write_text(
                """
                import SwiftUI
                struct BadChatView: View {
                    var body: some View {
                        VStack(alignment: .leading) {
                            ForEach(Array(model.messages.enumerated()), id: \\.element.id) { _, msg in
                                Text(msg.text)
                            }
                        }
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "BadDirect.swift").write_text(
                """
                import SwiftUI
                struct BadDirectView: View {
                    var body: some View {
                        VStack {
                            ForEach(messages) { msg in Text(msg.text) }
                        }
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "GoodLazy.swift").write_text(
                """
                import SwiftUI
                struct GoodLazyView: View {
                    var body: some View {
                        LazyVStack {
                            ForEach(model.messages) { msg in Text(msg.text) }
                        }
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "GoodTailClamped.swift").write_text(
                """
                import SwiftUI
                struct GoodTailView: View {
                    static let maxRenderedTailLimit = 120
                    var body: some View {
                        VStack {
                            ForEach(model.messages) { msg in Text(msg.text) }
                        }
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "GoodFailedList.swift").write_text(
                """
                import SwiftUI
                struct FailedView: View {
                    var body: some View {
                        VStack {
                            ForEach(model.failedMessages) { msg in Text(msg.text) }
                        }
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "GoodSuffix.swift").write_text(
                """
                import SwiftUI
                struct SuffixView: View {
                    var body: some View {
                        VStack {
                            ForEach(model.messages.suffix(80)) { msg in Text(msg.text) }
                        }
                    }
                }
                """,
                encoding="utf-8",
            )
            proc = _run_cli("ios-mem-lint", "--root", str(root), "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            hits = [f for f in data["findings"] if f["rule"] == "UNBOUNDED_VSTACK_MESSAGES"]
            self.assertEqual({h["file"] for h in hits}, {"BadChat.swift", "BadDirect.swift"})
            self.assertTrue(all(h["severity"] == "P2" and not h["blocking"] for h in hits))

    def test_skips_ignored_dirs_and_rejects_unsafe_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "App"
            proj.mkdir()
            bad_swift = """
                import UIKit
                func leak(_ d: Data) -> UIImage? { UIImage(data: d) }
                final class HugeImageCache {
                    let c: NSCache<NSString, UIImage> = {
                        let x = NSCache<NSString, UIImage>()
                        x.totalCostLimit = 90 * 1024 * 1024
                        return x
                    }()
                }
            """
            for skip_dir in (
                ".build", "DerivedData", ".derivedData", "Tests",
                "FeatureTests", "node_modules", ".git", "target",
            ):
                d = proj / skip_dir
                d.mkdir()
                (d / "Ignored.swift").write_text(bad_swift, encoding="utf-8")

            # Clean unicode file in production dir
            (proj / "caf\u00e9_view.swift").write_text("import Foundation\nstruct Clean {}\n", encoding="utf-8")

            # Symlink file & dir pointing outside
            outside = root / "outside.swift"
            outside.write_text(bad_swift, encoding="utf-8")
            (proj / "link.swift").symlink_to(outside)
            out_dir = root / "out_dir"
            out_dir.mkdir()
            (out_dir / "Outside.swift").write_text(bad_swift, encoding="utf-8")
            (proj / "link_dir").symlink_to(out_dir)

            p_clean = _run_cli("ios-mem-lint", "--root", str(proj), "--json")
            self.assertEqual(p_clean.returncode, 0, p_clean.stdout + p_clean.stderr)
            data = json.loads(p_clean.stdout)
            self.assertEqual(data["files_scanned"], 1)
            self.assertEqual(data["symlinks_skipped"], 2)
            self.assertEqual(data["summary"]["total"], 0)

            # Reject symlink root
            sym_root = root / "sym_root"
            sym_root.symlink_to(proj)
            p_sym = _run_cli("ios-mem-lint", "--root", str(sym_root), "--json")
            self.assertEqual(p_sym.returncode, 1)

            # Reject '..' traversal
            p_trav = _run_cli("ios-mem-lint", "--root", f"{proj}/../App", "--json")
            self.assertEqual(p_trav.returncode, 1)

            # Reject invalid threshold
            p_bad_thr = _run_cli("ios-mem-lint", "--root", str(proj), "--max-image-cache-mb", "-1", "--json")
            self.assertEqual(p_bad_thr.returncode, 1)

            # Reject file instead of dir
            p_file = _run_cli("ios-mem-lint", "--root", str(outside), "--json")
            self.assertEqual(p_file.returncode, 1)

    def test_safe_expr_and_human_output_in_process(self) -> None:
        mod = _load_module()
        self.assertEqual(mod._eval_safe_byte_expr("24 * 1024 * 1024"), 24 * 1024 * 1024)
        self.assertEqual(mod._eval_safe_byte_expr("48_000_000"), 48_000_000)
        self.assertEqual(mod._eval_safe_byte_expr("(16 + 8) * 1024 * 1024"), 24 * 1024 * 1024)
        self.assertIsNone(mod._eval_safe_byte_expr("__import__('os').system('id')"))
        self.assertIsNone(mod._eval_safe_byte_expr("10 ** 100"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Big.swift").write_text(
                """
                import UIKit
                // line comment with /* nested */ and "string"
                /* outer /* inner */ still comment
                   next line */
                let doc = \"\"\"
                    multiline \\"escaped\\"
                    UIImage(data: ignored)
                \"\"\"
                let msg = "hello \\"world\\""
                #if os(iOS)
                final class BigImageCache {
                    static let defaultTotalCostLimit: Int = 50 << 20
                    let c: NSCache<NSString, UIImage> = {
                        let x = NSCache<NSString, UIImage>()
                        x.totalCostLimit = defaultTotalCostLimit
                        return x
                    }()
                }
                #else
                final class NonIosCache {
                    let c = NSCache<NSString, AnyObject>()
                }
                #endif
                #if canImport(UIKit)
                import UIKit
                #elseif canImport(AppKit)
                import AppKit
                #endif
                func badDecode(_ d: Data) -> UIImage? {
                    return UIImage(data: d)
                }
                func goodThumb(_ d: Data) -> UIImage? {
                    let _ = CGImageSourceCreateThumbnailAtIndex
                    return UIImage(data: d)
                }
                func tinyIcon(_ d: Data) -> UIImage? {
                    return UIImage(data: d)
                }
                func badChat() -> some View {
                    VStack {
                        ForEach(Array(model.messages.enumerated()), id: \\.element.id) { _, m in
                            Text(m.text)
                        }
                    }
                }
                func goodChat() -> some View {
                    VStack {
                        LazyVStack {
                            ForEach(model.messages) { m in Text(m.text) }
                        }
                        ForEach(model.messages.suffix(20)) { m in Text(m.text) }
                        ForEach(model.failedMessages) { m in Text(m.text) }
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "InitDefault.swift").write_text(
                """
                import UIKit
                final class RawImageCache {
                    static let defaultTotalCostLimit: Int = (10 * 1024 * 1024) // 1
                    let cache = NSCache<NSString, AnyObject>()
                    init(totalCostLimit: Int = defaultTotalCostLimit) {
                        cache.totalCostLimit = totalCostLimit
                        _ = UIApplication.didReceiveMemoryWarningNotification
                    }
                }
                final class GuardedVStack {
                    static let maxRenderedTailLimit = 100
                    var body: some View {
                        VStack { ForEach(model.messages) { m in Text(m.text) } }
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "OutsideFuncDecode.swift").write_text(
                """
                import UIKit
                let img = UIImage(data: Data())
                let okThumb = CGImageSourceCreateThumbnailAtIndex
                """,
                encoding="utf-8",
            )
            # Skipped dir + symlink file/dir + oversized file
            skip_dir = root / "DerivedData"
            skip_dir.mkdir()
            (skip_dir / "Skip.swift").write_text("let x = 1\n", encoding="utf-8")
            (root / "sym.swift").symlink_to(root / "Big.swift")
            (root / "sym_dir").symlink_to(skip_dir)
            (root / "Huge.swift").write_text("let x = 1\n" * 450_000, encoding="utf-8")

            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = mod.main(["ios-mem-lint", "--root", str(root)])
            self.assertEqual(rc, 2)
            self.assertIn("IMAGE_CACHE_CEILING_EXCEEDED", out.getvalue())
            self.assertIn("MISSING_MEMORY_WARNING_PURGE", out.getvalue())
            self.assertIn("FULLRES_UIIMAGE_DECODE", out.getvalue())
            self.assertIn("UNBOUNDED_VSTACK_MESSAGES", out.getvalue())

            out_j = io.StringIO()
            with contextlib.redirect_stdout(out_j):
                rc_j = mod.main(["ios-mem-lint", "--root", str(root), "--max-image-cache-mb", "100", "--json"])
            self.assertEqual(rc_j, 0)
            data_j = json.loads(out_j.getvalue())
            self.assertEqual(data_j["symlinks_skipped"], 2)
            self.assertTrue(any("oversized" in w for w in data_j["warnings"]))
            self.assertEqual(data_j["summary"]["by_rule"]["FULLRES_UIIMAGE_DECODE"], 1)
            self.assertEqual(data_j["summary"]["by_rule"]["UNBOUNDED_VSTACK_MESSAGES"], 1)

            # Edge expressions
            self.assertIsNone(mod._eval_safe_byte_expr("1 << 60"))
            self.assertIsNone(mod._eval_safe_byte_expr("10 // 0"))
            self.assertEqual(mod._eval_safe_byte_expr("1024 // 2"), 512)
            self.assertEqual(mod._eval_safe_byte_expr("+42"), 42)
            self.assertIsNone(mod._eval_safe_byte_expr("-1"))
            self.assertIsNone(mod._eval_safe_byte_expr("24 *"))
            self.assertIsNone(mod._eval_safe_byte_expr(""))
            self.assertIsNone(mod._resolve_limit_expr("max(1, totalCostLimit)", None, {}, {}, {}))

            # Invalid threshold in-process
            out_e = io.StringIO()
            with contextlib.redirect_stdout(out_e):
                rc_e = mod.main(["ios-mem-lint", "--root", str(root), "--max-image-cache-mb", "0", "--json"])
            self.assertEqual(rc_e, 1)


class TestIosHangAndAnimationLint(unittest.TestCase):
    def _run_lint(self, root: Path) -> tuple[int, dict]:
        mod = _load_module()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = mod.main(["ios-mem-lint", "--root", str(root), "--json"])
        return rc, json.loads(out.getvalue())

    def test_eager_vstack_uitextview_burst_detected_and_clean_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "MarkdownTextView.swift").write_text(
                """
                import SwiftUI
                import UIKit
                struct MarkdownTextView: UIViewRepresentable {
                    let text: String
                    func makeUIView(context: Context) -> UITextView { UITextView() }
                    func updateUIView(_ uiView: UITextView, context: Context) { uiView.text = text }
                }
                """,
                encoding="utf-8",
            )
            (root / "BadHistory.swift").write_text(
                """
                import SwiftUI
                struct BadHistoryView: View {
                    let items: [String]
                    var body: some View {
                        VStack {
                            ForEach(items, id: \\.self) { item in
                                MarkdownTextView(text: item)
                            }
                        }
                    }
                    func prependOlderMessages() {
                        tableView.layoutIfNeeded()
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "CleanHistory.swift").write_text(
                """
                import SwiftUI
                struct CleanHistoryView: View {
                    let items: [String]
                    var body: some View {
                        LazyVStack {
                            ForEach(items, id: \\.self) { item in
                                MarkdownTextView(text: item)
                            }
                        }
                    }
                    func renderStaticPair() -> some View {
                        VStack {
                            ForEach(0..<2, id: \\.self) { idx in
                                Text("\\(idx)")
                            }
                        }
                    }
                }
                """,
                encoding="utf-8",
            )
            rc, data = self._run_lint(root)
            self.assertEqual(rc, 2)
            hits = [f for f in data["findings"] if f.get("rule_id") == "ios-eager-vstack-uitextview-burst"]
            self.assertEqual(len(hits), 2, hits)
            for h in hits:
                self.assertEqual(h["file"], "BadHistory.swift")
                self.assertEqual(h["severity"], "P1")
                self.assertTrue(h.get("hint"))
                self.assertIsInstance(h["line"], int)
            self.assertEqual(data["summary"]["by_rule"]["ios-eager-vstack-uitextview-burst"], 2)

    def test_mainactor_sync_io_detected_and_background_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "BadMerge.swift").write_text(
                """
                import Foundation
                @MainActor
                final class ChatHistoryStore {
                    var messages: [String] = []
                    func mergeOlderHistory(url: URL) throws -> Data {
                        return try Data(contentsOf: url)
                    }
                    nonisolated func readOffMain(url: URL) throws -> Data {
                        return try Data(contentsOf: url)
                    }
                    func hydrateDetached(url: URL) {
                        Task.detached {
                            _ = try? Data(contentsOf: url)
                        }
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "AllowedSync.swift").write_text(
                """
                import Foundation
                @MainActor
                func loadHistorySegment(url: URL) throws -> Data {
                    // ios-mem-lint: allow-sync-io
                    return try Data(contentsOf: url)
                }
                """,
                encoding="utf-8",
            )
            rc, data = self._run_lint(root)
            self.assertEqual(rc, 2)
            hits = [f for f in data["findings"] if f.get("rule_id") == "ios-mainactor-sync-io"]
            self.assertEqual(len(hits), 1, hits)
            self.assertEqual(hits[0]["file"], "BadMerge.swift")
            self.assertEqual(hits[0]["severity"], "P1")
            self.assertTrue(hits[0].get("hint"))

    def test_spinner_reset_hazard_detected_and_cabasicanimation_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "BadSpinner.swift").write_text(
                """
                import SwiftUI
                struct BadSpinner: View {
                    @State private var spinning = false
                    var body: some View {
                        Circle()
                            .rotationEffect(.degrees(spinning ? 360 : 0))
                            .animation(.linear(duration: 1).repeatForever(autoreverses: false), value: spinning)
                            .onAppear { spinning = true }
                            .onDisappear { spinning = false }
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "GoodSpinner.swift").write_text(
                """
                import SwiftUI
                import QuartzCore
                struct GoodSpinner: View {
                    var body: some View {
                        Circle()
                            .animation(.linear(duration: 1).repeatForever(autoreverses: false), value: true)
                            .onDisappear { let _ = CABasicAnimation(keyPath: "transform.rotation.z") }
                    }
                }
                """,
                encoding="utf-8",
            )
            rc, data = self._run_lint(root)
            self.assertEqual(rc, 2)
            hits = [f for f in data["findings"] if f.get("rule_id") == "ios-spinner-reset-hazard"]
            self.assertEqual(len(hits), 1, hits)
            self.assertEqual(hits[0]["file"], "BadSpinner.swift")
            self.assertEqual(hits[0]["severity"], "P1")
            self.assertTrue(hits[0].get("hint"))

    def test_clean_repo_zero_new_hazards_exits_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Clean.swift").write_text(
                """
                import SwiftUI
                import UIKit
                struct CleanView: View {
                    let messages: [String]
                    var body: some View {
                        LazyVStack {
                            ForEach(messages, id: \\.self) { msg in
                                Text(msg)
                            }
                        }
                    }
                    // String literals must not trigger rules
                    let docs = "Data(contentsOf: url) UITextView repeatForever onDisappear"
                }
                """,
                encoding="utf-8",
            )
            rc, data = self._run_lint(root)
            self.assertEqual(rc, 0, data)
            self.assertEqual(data["status"], "pass")
            self.assertEqual(data["summary"]["total"], 0)

    def test_scroll_gesture_hijack_detected_and_clean_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "BadScrollBubble.swift").write_text(
                """
                import SwiftUI
                struct BadConversationView: View {
                    var body: some View {
                        ScrollView {
                            Text("Hi")
                                .gesture(DragGesture(minimumDistance: 0).onChanged { _ in })
                        }
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "BubbleRow.swift").write_text(
                """
                import SwiftUI
                struct BubbleRowView: View {
                    var body: some View {
                        Text("Row")
                            .simultaneousGesture(DragGesture(minimumDistance: 0.0))
                            .highPriorityGesture(DragGesture(minimumDistance: .zero))
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "CleanScroll.swift").write_text(
                """
                import SwiftUI
                struct CleanConversationList: View {
                    var body: some View {
                        List {
                            Text("Safe threshold")
                                .gesture(DragGesture(minimumDistance: 12))
                            Text("Safe fractional")
                                .gesture(DragGesture(minimumDistance: 0.5))
                            Text("Default distance")
                                .gesture(DragGesture())
                            Text("Explicitly allowed")
                                // ios-mem-lint: allow-scroll-gesture-hijack
                                .gesture(DragGesture(minimumDistance: 0))
                            Text("Inline allowed")
                                .gesture(DragGesture(minimumDistance: 0)) // ios-mem-lint: allow-scroll-gesture-hijack
                        }
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "StandaloneCanvas.swift").write_text(
                """
                import SwiftUI
                struct StandaloneCanvasView: View {
                    var body: some View {
                        Rectangle()
                            .gesture(DragGesture(minimumDistance: 0))
                    }
                }
                """,
                encoding="utf-8",
            )
            rc, data = self._run_lint(root)
            self.assertEqual(rc, 2)
            hits = [f for f in data["findings"] if f.get("rule_id") == "ios-scroll-gesture-hijack"]
            self.assertEqual(len(hits), 3, hits)
            files = sorted(h["file"] for h in hits)
            self.assertEqual(files, ["BadScrollBubble.swift", "BubbleRow.swift", "BubbleRow.swift"])
            for h in hits:
                self.assertEqual(h["severity"], "P1")
                self.assertTrue(h["blocking"])
                self.assertTrue(h.get("hint"))
                self.assertIsInstance(h["line"], int)
            self.assertEqual(data["summary"]["by_rule"]["ios-scroll-gesture-hijack"], 3)

    def test_disappear_trim_self_hazard_detected_and_clean_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "BadSplitView.swift").write_text(
                """
                import SwiftUI
                struct BadSessionDetail: View {
                    let sessionId: String
                    let cache: RenderCache
                    var body: some View {
                        Text(sessionId)
                            .onDisappear {
                                cache.trimKeepingOnly(activeSessionId: sessionId)
                            }
                    }
                }
                struct BadSplitRow: View {
                    let session: SessionModel
                    let cache: RenderCache
                    var body: some View {
                        Text("Row")
                            .onDisappear(perform: {
                                cache.trimKeepingOnly(activeSessionId: self.session.id)
                            })
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "CleanSplitView.swift").write_text(
                """
                import SwiftUI
                struct CleanSessionDetail: View {
                    let sessionId: String
                    let store: SessionStore
                    let cache: RenderCache
                    var body: some View {
                        Text(sessionId)
                            .onAppear {
                                cache.trimKeepingOnly(activeSessionId: sessionId)
                            }
                            .onDisappear {
                                cache.trimKeepingOnly(activeSessionId: store.activeSessionId)
                                cache.trimKeepingOnly(activeSessionId: nil)
                                // ios-mem-lint: allow-disappear-trim-self
                                cache.trimKeepingOnly(activeSessionId: sessionId)
                            }
                    }
                }
                """,
                encoding="utf-8",
            )
            rc, data = self._run_lint(root)
            self.assertEqual(rc, 2)
            hits = [f for f in data["findings"] if f.get("rule_id") == "ios-disappear-trim-self-hazard"]
            self.assertEqual(len(hits), 2, hits)
            for h in hits:
                self.assertEqual(h["file"], "BadSplitView.swift")
                self.assertEqual(h["severity"], "P1")
                self.assertTrue(h["blocking"])
                self.assertTrue(h.get("hint"))
            self.assertEqual(data["summary"]["by_rule"]["ios-disappear-trim-self-hazard"], 2)

    def test_dual_attributed_cache_hazard_detected_and_clean_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "BadDualCache.swift").write_text(
                """
                import Foundation
                final class PassiveMarkdownCache {
                    private var nsStorage: [String: NSAttributedString] = [:]
                    private var swiftStorage: [String: AttributedString] = [:]
                }
                struct CachedRenderEntry {
                    let nsText: NSAttributedString
                    let attributedText: AttributedString
                }
                """,
                encoding="utf-8",
            )
            (root / "CleanSingleCache.swift").write_text(
                """
                import Foundation
                final class CleanNSCache {
                    private var storage: [String: NSAttributedString] = [:]
                }
                final class CleanSwiftCache {
                    private var storage: [String: AttributedString] = [:]
                }
                struct AttributedConverter {
                    func convert(_ input: AttributedString) -> NSAttributedString {
                        return NSAttributedString(input)
                    }
                }
                // ios-mem-lint: allow-dual-attributed-cache
                struct AllowedDualEntry {
                    let nsText: NSAttributedString
                    let swiftText: AttributedString
                }
                """,
                encoding="utf-8",
            )
            rc, data = self._run_lint(root)
            self.assertEqual(rc, 2)
            hits = [f for f in data["findings"] if f.get("rule_id") == "ios-dual-attributed-cache-hazard"]
            self.assertEqual(len(hits), 2, hits)
            for h in hits:
                self.assertEqual(h["file"], "BadDualCache.swift")
                self.assertEqual(h["severity"], "P1")
                self.assertTrue(h["blocking"])
                self.assertTrue(h.get("hint"))
            self.assertEqual(data["summary"]["by_rule"]["ios-dual-attributed-cache-hazard"], 2)

    def test_observable_body_keystroke_leak_detected_and_clean_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "ChatConversationDetailView.swift").write_text(
                """
                import SwiftUI
                struct ChatConversationDetailView: View {
                    @ObservedObject var composerState: ComposerState
                    var isComposerPopoverVisible: Bool {
                        composerState.savedSelectedRange.length > 0
                    }
                    var body: some View {
                        VStack {
                            Text(composerState.draftText)
                            composerOverlay
                        }
                    }
                    private var composerOverlay: some View {
                        Text(String(composerState.runs.count))
                    }
                    @ViewBuilder
                    private func toolbarAccessory() -> some View {
                        Text(composerState.draftText)
                    }
                    func sendCurrentDraft() {
                        submit(composerState.draftText, runs: composerState.runs)
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "SessionDetailView.swift").write_text(
                """
                import SwiftUI
                struct SessionDetailView: View {
                    @ObservedObject var composerState: ComposerState
                    var body: some View {
                        Text(String(composerState.runs.count))
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "CleanConversationDetailView.swift").write_text(
                """
                import SwiftUI
                struct CleanConversationDetailView: View {
                    let hasDraft: Bool
                    let composerState: ComposerState
                    var body: some View {
                        VStack {
                            Text(hasDraft ? "Draft" : "Empty")
                            // ios-mem-lint: allow-observable-body-keystroke-leak
                            Text(composerState.draftText)
                            Text(String(composerState.runs.count)) // ios-mem-lint: allow-observable-body-keystroke-leak
                        }
                    }
                    var isComposerPopoverVisible: Bool {
                        hasDraft
                    }
                    let doc = "composerState.draftText composerState.runs composerState.savedSelectedRange"
                }
                """,
                encoding="utf-8",
            )
            (root / "ComposerLeafInput.swift").write_text(
                """
                import SwiftUI
                struct ComposerLeafInput: View {
                    let composerState: ComposerState
                    var body: some View {
                        Text(composerState.draftText)
                    }
                }
                """,
                encoding="utf-8",
            )
            rc, data = self._run_lint(root)
            self.assertEqual(rc, 2)
            hits = [f for f in data["findings"] if f.get("rule_id") == "ios-observable-body-keystroke-leak"]
            self.assertEqual(len(hits), 5, hits)
            files = sorted(h["file"] for h in hits)
            self.assertEqual(
                files,
                [
                    "ChatConversationDetailView.swift",
                    "ChatConversationDetailView.swift",
                    "ChatConversationDetailView.swift",
                    "ChatConversationDetailView.swift",
                    "SessionDetailView.swift",
                ],
            )
            for h in hits:
                self.assertEqual(h["severity"], "P1")
                self.assertTrue(h["blocking"])
                self.assertTrue(h.get("hint"))
                self.assertIsInstance(h["line"], int)
            self.assertEqual(data["summary"]["by_rule"]["ios-observable-body-keystroke-leak"], 5)


if __name__ == "__main__":
    unittest.main()
