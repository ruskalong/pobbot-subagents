#!/usr/bin/env python3
"""Unit and adversarial tests for ui_parity_gate.py."""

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

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "ui_parity_gate.py"


def _load_module() -> Any:
    spec = importlib.util.spec_from_file_location("ui_parity_gate_mod", SCRIPT)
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


class TestUiParityGate(unittest.TestCase):
    def _run_check(self, contract: Path, root: Path) -> tuple[int, dict[str, Any]]:
        mod = _load_module()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = mod.main(["check", "--contract", str(contract), "--root", str(root), "--json"])
        return rc, json.loads(out.getvalue())

    def test_executable_and_help_advertises_json(self) -> None:
        self.assertTrue(SCRIPT.exists(), f"missing script: {SCRIPT}")
        mode = os.lstat(SCRIPT).st_mode
        self.assertTrue(bool(mode & stat.S_IXUSR), "script must be executable")
        res = _run_cli(["--help"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("check", res.stdout)
        res_sub = _run_cli(["check", "--help"])
        self.assertEqual(res_sub.returncode, 0, res_sub.stderr)
        self.assertIn("--json", res_sub.stdout)
        self.assertIn("--contract", res_sub.stdout)
        self.assertIn("--root", res_sub.stdout)

    def test_full_passing_contract_all_three_categories(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            (repo / "web").mkdir(parents=True)
            (repo / "ios").mkdir(parents=True)
            (repo / "web" / "theme.css").write_text(
                """
                [data-theme="dark"] .share-qr-btn {
                    display: inline-flex;
                    color: var(--ink);
                    /* display: none; */
                }
                """,
                encoding="utf-8",
            )
            (repo / "web" / "api.js").write_text(
                """
                export async function pinSession(id) {
                    return fetch('/api/sessions/pin', { method: 'POST', body: id });
                }
                """,
                encoding="utf-8",
            )
            (repo / "ios" / "MessageRow.swift").write_text(
                """
                import SwiftUI
                struct MessageRow: View {
                    @Environment(\\.pobTheme) var theme
                    let usesPrecisionSelection: Bool
                    var body: some View {
                        ShareQRButton()
                            .foregroundStyle(theme.ink)
                    }
                }
                """,
                encoding="utf-8",
            )
            (repo / "ios" / "SessionAPI.swift").write_text(
                """
                import Foundation
                struct SessionAPI {
                    func pinSession(id: String) -> String {
                        return "/api/sessions/pin"
                    }
                }
                """,
                encoding="utf-8",
            )
            contract = base / "parity-contract.json"
            contract.write_text(
                json.dumps({
                    "schema_version": 1,
                    "forbidden_theme_hides": [
                        {
                            "id": "qr-btn-never-hidden",
                            "files": ["web/theme.css", "ios/MessageRow.swift"],
                            "selectors": [".share-qr-btn"],
                            "symbols": ["ShareQRButton"],
                            "hint": "Keep QR share button visible in all themes.",
                        }
                    ],
                    "required_prop_propagations": [
                        {
                            "id": "row-props",
                            "files": ["ios/MessageRow.swift"],
                            "required_symbols": [
                                "usesPrecisionSelection",
                                "@Environment(\\.pobTheme)",
                            ],
                            "hint": "Propagate selection and theme environment.",
                        }
                    ],
                    "cross_platform_pairs": [
                        {
                            "id": "pin-session-parity",
                            "web": {"files": ["web/*.js"], "symbols": ["/api/sessions/pin", "pinSession"]},
                            "ios": {"files": ["ios/*.swift"], "symbols": ["/api/sessions/pin", "pinSession"]},
                            "hint": "Pin session must exist on both Web and iOS.",
                        }
                    ],
                }),
                encoding="utf-8",
            )

            rc, data = self._run_check(contract, repo)
            self.assertEqual(rc, 0, data)
            self.assertTrue(data["ok"])
            self.assertEqual(data["status"], "pass")
            self.assertGreaterEqual(data["checks_total"], 3)
            self.assertEqual(data["passed"], data["checks_total"])
            self.assertEqual(data["failed"], 0)
            self.assertEqual(data["violations"], [])

    def test_forbidden_theme_hides_violations_css_and_swift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            (repo / "web").mkdir(parents=True)
            (repo / "ios").mkdir(parents=True)
            (repo / "web" / "theme.css").write_text(
                """
                [data-theme="dark"] .share-qr-btn {
                    display: none;
                }
                @media (prefers-color-scheme: dark) {
                    #export-btn {
                        visibility: hidden;
                    }
                }
                """,
                encoding="utf-8",
            )
            (repo / "ios" / "Toolbar.swift").write_text(
                """
                import SwiftUI
                struct ToolbarView: View {
                    let isDark: Bool
                    var body: some View {
                        if !isDark {
                            ShareQRButton()
                        }
                        ExportButton().hidden()
                    }
                }
                """,
                encoding="utf-8",
            )
            contract = base / "contract.json"
            contract.write_text(
                json.dumps({
                    "schema_version": 1,
                    "forbidden_theme_hides": [
                        {
                            "id": "no-hidden-controls",
                            "files": ["web/theme.css", "ios/Toolbar.swift"],
                            "selectors": [".share-qr-btn", "#export-btn"],
                            "symbols": ["ShareQRButton", "ExportButton"],
                        }
                    ],
                }),
                encoding="utf-8",
            )
            rc, data = self._run_check(contract, repo)
            self.assertEqual(rc, 2, data)
            self.assertFalse(data["ok"])
            self.assertEqual(data["failed"], 4)
            self.assertEqual(len(data["violations"]), 4)
            rules = {v["rule_id"] for v in data["violations"]}
            self.assertEqual(rules, {"forbidden-theme-hide"})

    def test_required_prop_propagations_missing_and_commented_and_any_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            (repo / "ios").mkdir(parents=True)
            (repo / "ios" / "BadRow.swift").write_text(
                """
                struct BadRow {
                    // usesPrecisionSelection
                    let title: String
                }
                """,
                encoding="utf-8",
            )
            (repo / "ios" / "AnyRow.swift").write_text(
                """
                struct AnyRow {
                    let themeMode = "paper"
                }
                """,
                encoding="utf-8",
            )
            contract = base / "contract.json"
            contract.write_text(
                json.dumps({
                    "schema_version": 1,
                    "required_prop_propagations": [
                        {
                            "id": "all-props",
                            "files": ["ios/BadRow.swift", "ios/Missing.swift"],
                            "required_symbols": ["usesPrecisionSelection", "@Environment(\\.pobTheme)"],
                        },
                        {
                            "id": "any-prop-pass",
                            "files": ["ios/AnyRow.swift"],
                            "required_symbols": ["re:themeMode\\s*=", "pobTheme"],
                            "match_mode": "any",
                        },
                        {
                            "id": "any-prop-fail",
                            "files": ["ios/AnyRow.swift"],
                            "required_symbols": ["missingOne", "missingTwo"],
                            "match_mode": "any",
                        },
                    ],
                }),
                encoding="utf-8",
            )
            rc, data = self._run_check(contract, repo)
            self.assertEqual(rc, 2, data)
            self.assertFalse(data["ok"])
            self.assertGreaterEqual(data["failed"], 4)
            self.assertGreaterEqual(data["passed"], 1)

    def test_cross_platform_pairs_asymmetry_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            (repo / "web").mkdir(parents=True)
            (repo / "ios").mkdir(parents=True)
            (repo / "web" / "api.js").write_text("const url = '/api/v1/export';\n", encoding="utf-8")
            (repo / "ios" / "API.swift").write_text("let archive = '/api/v1/archive'\n", encoding="utf-8")
            contract = base / "contract.json"
            contract.write_text(
                json.dumps({
                    "schema_version": 1,
                    "cross_platform_pairs": [
                        {
                            "id": "export-pair",
                            "web": {"files": ["web/api.js"], "symbols": ["/api/v1/export"]},
                            "ios": {"files": ["ios/API.swift"], "symbols": ["/api/v1/export"]},
                        },
                        {
                            "id": "archive-pair",
                            "web": {"files": ["web/api.js"], "symbols": ["/api/v1/archive"]},
                            "ios": {"files": ["ios/API.swift"], "symbols": ["/api/v1/archive"]},
                        },
                    ],
                }),
                encoding="utf-8",
            )
            rc, data = self._run_check(contract, repo)
            self.assertEqual(rc, 2, data)
            self.assertEqual(data["failed"], 2)
            sides = sorted(v.get("side", "") for v in data["violations"])
            self.assertEqual(sides, ["ios", "web"])

    def test_schema_validation_and_security_fail_closed(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            repo.mkdir()
            valid_contract = base / "valid.json"
            valid_contract.write_text(json.dumps({"forbidden_theme_hides": []}), encoding="utf-8")

            # 1. Malformed JSON -> exit 1
            bad_json = base / "bad.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            rc, data = self._run_check(bad_json, repo)
            self.assertEqual(rc, 1)
            self.assertEqual(data["status"], "error")

            # 2. Empty object / unknown top-level key -> exit 1
            for name, body in [
                ("empty.json", {}),
                ("array.json", []),
                ("unknown.json", {"unknown_key": []}),
                ("bad_entry.json", {"forbidden_theme_hides": [{"files": ["a.css"]}]}),
                ("bad_prop.json", {"required_prop_propagations": [{"files": [], "required_symbols": ["x"]}]}),
                ("bad_pair.json", {"cross_platform_pairs": [{"web": {"symbols": ["x"]}}]}),
                ("traversal_in_contract.json", {
                    "required_prop_propagations": [{"files": ["../outside.txt"], "required_symbols": ["x"]}]
                }),
                ("abs_in_contract.json", {
                    "required_prop_propagations": [{"files": ["/etc/passwd"], "required_symbols": ["x"]}]
                }),
            ]:
                p = base / name
                p.write_text(json.dumps(body), encoding="utf-8")
                rc, data = self._run_check(p, repo)
                self.assertEqual(rc, 1, f"{name} should fail closed: {data}")
                self.assertEqual(data["status"], "error")

            # 3. Symlink contract and symlink root rejected -> exit 1
            link_contract = base / "link.json"
            link_contract.symlink_to(valid_contract)
            rc, _ = self._run_check(link_contract, repo)
            self.assertEqual(rc, 1)

            link_repo = base / "link_repo"
            link_repo.symlink_to(repo)
            rc, _ = self._run_check(valid_contract, link_repo)
            self.assertEqual(rc, 1)

            # 4. Path traversal in CLI flags -> exit 1
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = mod.main(["check", "--contract", "/tmp/../bad.json", "--root", str(repo), "--json"])
            self.assertEqual(rc, 1)

            # 5. Human output mode pass/error
            out_h = io.StringIO()
            with contextlib.redirect_stdout(out_h):
                rc_h = mod.main(["check", "--contract", str(valid_contract), "--root", str(repo)])
            self.assertEqual(rc_h, 0)
            self.assertIn("status=pass", out_h.getvalue())

            err_h = io.StringIO()
            with contextlib.redirect_stderr(err_h):
                rc_e = mod.main(["check", "--contract", str(bad_json), "--root", str(repo)])
            self.assertEqual(rc_e, 1)
            self.assertIn("status=error", err_h.getvalue())


if __name__ == "__main__":
    unittest.main()
