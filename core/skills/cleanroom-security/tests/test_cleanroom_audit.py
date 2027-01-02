#!/usr/bin/env python3
"""Deterministic stdlib unit tests for cleanroom-security CLI."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parent.parent / "scripts" / "cleanroom_audit.py"


class TestCleanroomAudit(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run(
            ["python3", str(CLI), *args],
            capture_output=True,
            text=True,
            timeout=20,
        )

    def test_help(self):
        r = self._run("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--target", r.stdout)

    def test_clean_target_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "pkg"
            target.mkdir()
            (target / "hello.py").write_text("print('hello')\n", encoding="utf-8")

            r = self._run("--target", str(target), "--json")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertIsInstance(payload, dict)

    def test_missing_target_fails_closed(self):
        r = self._run("--target", "/nonexistent-cleanroom-target-xyz", "--json")
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
