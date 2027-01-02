#!/usr/bin/env python3
"""Deterministic stdlib unit tests for ios-store-gate CLI."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parent.parent / "scripts" / "audit_ios_store_gate.py"


class TestAuditIosStoreGate(unittest.TestCase):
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
        self.assertIn("--project-dir", r.stdout)

    def test_minimal_project_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "Info.plist").write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<plist version="1.0"><dict>'
                '<key>CFBundleIdentifier</key><string>com.example.demo</string>'
                '</dict></plist>\n',
                encoding="utf-8",
            )
            r = self._run("--project-dir", str(d), "--json")
            payload = json.loads(r.stdout)
            self.assertIsInstance(payload, dict)

    def test_missing_dir_fails_closed(self):
        r = self._run("--project-dir", "/nonexistent-ios-proj-xyz", "--json")
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
