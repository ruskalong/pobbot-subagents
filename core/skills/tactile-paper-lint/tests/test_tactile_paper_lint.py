#!/usr/bin/env python3
"""Unit and adversarial tests for tactile_paper_lint.py."""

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
from pathlib import Path
from typing import Any

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "tactile_paper_lint.py"


def _load_module() -> Any:
    spec = importlib.util.spec_from_file_location("tactile_paper_lint_mod", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class TestTactilePaperLint(unittest.TestCase):
    def _scan(self, root: Path, extra: list[str] | None = None) -> tuple[int, dict[str, Any]]:
        mod = _load_module()
        out = io.StringIO()
        argv = ["scan", "--root", str(root), *(extra or []), "--json"]
        with contextlib.redirect_stdout(out):
            rc = mod.main(argv)
        return rc, json.loads(out.getvalue())

    def test_executable_and_help_advertises_json(self) -> None:
        self.assertTrue(SCRIPT.exists(), f"missing script: {SCRIPT}")
        mode = os.lstat(SCRIPT).st_mode
        self.assertTrue(bool(mode & stat.S_IXUSR), "script must be executable")
        res = _run_cli(["--help"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("scan", res.stdout)
        res_sub = _run_cli(["scan", "--help"])
        self.assertEqual(res_sub.returncode, 0, res_sub.stderr)
        self.assertIn("--json", res_sub.stdout)

    def test_adversarial_paths_and_symlinks(self) -> None:
        mod = _load_module()
        # Traversal rejected -> exit 1
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = mod.main(["scan", "--root", "/tmp/../etc", "--json"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out.getvalue())["status"], "error")

        # Null byte rejected -> exit 1
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = mod.main(["scan", "--root", "/tmp/bad\x00dir", "--json"])
        self.assertEqual(rc, 1)

        # Bad CLI arg -> exit 1 (not 2)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = mod.main(["scan", "--unknown-flag", "--json"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out.getvalue())["status"], "error")

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            real_dir = base / "real"
            real_dir.mkdir()
            link_dir = base / "link_root"
            link_dir.symlink_to(real_dir)

            # Symlink root rejected -> exit 1
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = mod.main(["scan", "--root", str(link_dir), "--json"])
            self.assertEqual(rc, 1)

            # File as root rejected -> exit 1
            plain_file = base / "plain.css"
            plain_file.write_text("body {}", encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = mod.main(["scan", "--root", str(plain_file), "--json"])
            self.assertEqual(rc, 1)

            # Internal symlink file & dir skipped safely
            outside = base / "outside.css"
            outside.write_text("[data-theme='dark'] .x { background: #fff; }\n", encoding="utf-8")
            (real_dir / "linked.css").symlink_to(outside)
            outside_dir = base / "outside_dir"
            outside_dir.mkdir()
            (real_dir / "linked_sub").symlink_to(outside_dir)
            # Ignored dir should not be scanned
            nm = real_dir / "node_modules"
            nm.mkdir()
            (nm / "vendor.css").write_text("td { white-space: nowrap; }\n", encoding="utf-8")
            # Unicode filename cleanly scanned
            (real_dir / "主题_clean.css").write_text(
                "[data-theme='dark'] .card { background: var(--paper-bg); }\n",
                encoding="utf-8",
            )
            rc, data = self._scan(real_dir)
            self.assertEqual(rc, 0, data)
            self.assertGreaterEqual(data["symlinks_skipped"], 2)
            self.assertEqual(data["files_scanned"], 1)

    def test_web_dark_hardcoded_white_rule(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "theme.css").write_text(
                """
                .light-card { background: #ffffff; }
                [data-theme="dark"] .card {
                    background: #fff;
                }
                .dark .modal-body {
                    background-color: #FFFFFF;
                }
                @media (prefers-color-scheme: dark) {
                    .panel {
                        background: rgb(255, 255, 255);
                    }
                    .pob-qr-frame {
                        background: #ffffff;
                    }
                    .qr-frame {
                        background-color: #fff;
                    }
                    .allowed-box {
                        /* tactile-paper-lint: allow-dark-white */
                        background: #fff;
                    }
                    .commented-only {
                        /* background: #ffffff; */
                        background: var(--surface);
                    }
                }
                [data-theme="dark"] .pob-qr-frame {
                    background: #ffffff;
                }
                """,
                encoding="utf-8",
            )
            (root / "index.html").write_text(
                """
                <html><head><style>
                [data-theme='dark'] .inline-panel { background: rgba(255, 255, 255, 1); }
                </style></head><body></body></html>
                """,
                encoding="utf-8",
            )
            rc, data = self._scan(root)
            self.assertEqual(rc, 2, data)
            hits = [f for f in data["findings"] if f["rule_id"] == "web-dark-hardcoded-white"]
            self.assertEqual(len(hits), 4, hits)
            self.assertEqual(data["summary"]["by_rule"]["web-dark-hardcoded-white"], 4)
            for h in hits:
                self.assertEqual(h["severity"], "P1")
                self.assertTrue(h["blocking"])
                self.assertTrue(h["hint"])

    def test_web_innerhtml_animation_wipe_rule(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sessions.js").write_text(
                """
                function renderSessionList(sessions) {
                    sessionListEl.innerHTML = sessions.map((s) => (
                        `<li class="session-row"><span class="spinner"></span>${s.title}</li>`
                    )).join('');
                }
                function updateSidebarBadges(items) {
                    sidebarEl.innerHTML = items.map(i => `<div class="pulse-badge">${i}</div>`).join('');
                }
                function patchSessionRowInPlace(row, title, active) {
                    row.querySelector('.title').textContent = title;
                    row.classList.toggle('is-streaming', active);
                }
                function createDetachedSessionRow(title) {
                    const row = document.createElement('li');
                    row.innerHTML = `<span class="spinner"></span>${title}`;
                    return row;
                }
                function renderStaticAbout() {
                    aboutModal.innerHTML = '<p>Tactile Paper Reader</p>';
                }
                function renderAllowedSessionList(html) {
                    // tactile-paper-lint: allow-innerhtml-wipe
                    sessionListEl.innerHTML = '<div class="spinner"></div>' + html;
                }
                """,
                encoding="utf-8",
            )
            (root / "app.html").write_text(
                """
                <html><body><script>
                function refreshThreadList() {
                    threadList.innerHTML = '<div class="loading-indicator"></div>';
                }
                </script></body></html>
                """,
                encoding="utf-8",
            )
            rc, data = self._scan(root)
            self.assertEqual(rc, 2, data)
            hits = [f for f in data["findings"] if f["rule_id"] == "web-innerhtml-animation-wipe"]
            self.assertEqual(len(hits), 3, hits)
            self.assertEqual(data["summary"]["by_rule"]["web-innerhtml-animation-wipe"], 3)

    def test_web_table_nowrap_unclamped_rule(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "tables.css").write_text(
                """
                table td {
                    white-space: nowrap;
                }
                .metrics-table th {
                    white-space: nowrap;
                    max-width: 180px;
                }
                tr > td.col-name {
                    white-space: nowrap;
                    overflow: hidden;
                }
                .clamped-table td {
                    white-space: nowrap;
                    max-width: 240px;
                    overflow: hidden;
                    text-overflow: ellipsis;
                }
                .clamped-table th {
                    white-space: nowrap;
                    max-width: 12rem;
                    overflow-x: clip;
                }
                .status-pill {
                    white-space: nowrap;
                }
                .allowed-table td {
                    /* tactile-paper-lint: allow-table-nowrap */
                    white-space: nowrap;
                }
                """,
                encoding="utf-8",
            )
            rc, data = self._scan(root)
            self.assertEqual(rc, 2, data)
            hits = [f for f in data["findings"] if f["rule_id"] == "web-table-nowrap-unclamped"]
            self.assertEqual(len(hits), 3, hits)
            self.assertEqual(data["summary"]["by_rule"]["web-table-nowrap-unclamped"], 3)

    def test_swift_sheet_missing_interface_style_rule(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "BadSheets.swift").write_text(
                """
                import SwiftUI
                struct BadRootView: View {
                    @State private var showSheet = false
                    @State private var detail: String?
                    var body: some View {
                        Text("Root")
                            .preferredColorScheme(nil)
                            .sheet(isPresented: $showSheet) {
                                SettingsView()
                            }
                            .fullScreenCover(item: $detail) { item in
                                DetailView(title: item)
                            }
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "GoodSheets.swift").write_text(
                """
                import SwiftUI
                struct GoodRootView: View {
                    @State private var showSheet = false
                    @State private var showSecond = false
                    @State private var showAllowed = false
                    let theme: AppTheme
                    var body: some View {
                        Text("Root")
                            .preferredColorScheme(theme.colorScheme)
                            .sheet(isPresented: $showSheet) {
                                SettingsView()
                                    .preferredColorScheme(theme.colorScheme)
                            }
                            .sheet(isPresented: $showSecond) {
                                DetailView()
                                    .environment(\\.pobTheme, theme)
                            }
                            // tactile-paper-lint: allow-sheet-interface-style
                            .sheet(isPresented: $showAllowed) {
                                LegacySheet()
                            }
                    }
                    let note = ".preferredColorScheme(nil) .sheet(isPresented: $x) { A() }"
                }
                """,
                encoding="utf-8",
            )
            rc, data = self._scan(root)
            self.assertEqual(rc, 2, data)
            hits = [f for f in data["findings"] if f["rule_id"] == "swift-sheet-missing-interface-style"]
            self.assertEqual(len(hits), 3, hits)
            self.assertTrue(all(h["file"] == "BadSheets.swift" for h in hits))
            self.assertEqual(data["summary"]["by_rule"]["swift-sheet-missing-interface-style"], 3)

    def test_clean_repo_and_human_output_and_oversized_skip(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "clean.css").write_text(
                "[data-theme='dark'] .pob-qr-frame { background: #fff; }\n"
                "td { white-space: nowrap; max-width: 200px; overflow: hidden; }\n",
                encoding="utf-8",
            )
            (root / "clean.swift").write_text(
                "struct V: View { var body: some View { Text(\"ok\").sheet(isPresented: $a) { B().environment(\\.colorScheme, .dark) } } }\n",
                encoding="utf-8",
            )
            # Test human output pass
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = mod.main(["scan", "--root", str(root)])
            self.assertEqual(rc, 0)
            self.assertIn("status=pass", out.getvalue())

            # Test oversized warning path
            old_limit = mod.MAX_FILE_BYTES
            try:
                mod.MAX_FILE_BYTES = 10
                out_ov = io.StringIO()
                with contextlib.redirect_stdout(out_ov):
                    rc_ov = mod.main(["scan", "--root", str(root), "--json"])
                data_ov = json.loads(out_ov.getvalue())
                self.assertEqual(rc_ov, 0)
                self.assertGreaterEqual(len(data_ov["warnings"]), 1)
            finally:
                mod.MAX_FILE_BYTES = old_limit

            # Test custom --allow-qr-selector flag
            (root / "custom_qr.css").write_text(
                "[data-theme='dark'] .custom-scan-box { background: #fff; }\n",
                encoding="utf-8",
            )
            rc_qr, data_qr = self._scan(root, ["--allow-qr-selector", ".custom-scan-box"])
            self.assertEqual(rc_qr, 0, data_qr)

            # Test human output fail & error
            (root / "bad.css").write_text("td { white-space: nowrap; }\n", encoding="utf-8")
            out_fail = io.StringIO()
            with contextlib.redirect_stdout(out_fail):
                rc_fail = mod.main(["scan", "--root", str(root)])
            self.assertEqual(rc_fail, 2)
            self.assertIn("web-table-nowrap-unclamped", out_fail.getvalue())

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_err = mod.main(["scan", "--root", "/nonexistent/../bad"])
            self.assertEqual(rc_err, 1)
            self.assertIn("status=error", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
