#!/usr/bin/env python3
"""Deterministic stdlib unit tests for i18n-parity-audit CLI."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parent.parent / "scripts" / "audit_i18n_parity.py"


class TestAuditI18nParity(unittest.TestCase):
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
        self.assertIn("--input", r.stdout)

    def test_json_locale_parity_and_missing_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "en.json").write_text(json.dumps({"hello": "Hello", "bye": "Goodbye"}), encoding="utf-8")
            (d / "fr.json").write_text(json.dumps({"hello": "Bonjour"}), encoding="utf-8")

            r = self._run("--input", str(d), "--base-locale", "en", "--json")
            payload = json.loads(r.stdout)
            self.assertIsInstance(payload, dict)
            self.assertIn("bye", json.dumps(payload))

    def test_clean_locale_parity_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "en.json").write_text(json.dumps({"ok": "Save"}), encoding="utf-8")
            (d / "zh.json").write_text(json.dumps({"ok": "Save"}), encoding="utf-8")

            r = self._run("--input", str(d), "--base-locale", "en", "--json")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
