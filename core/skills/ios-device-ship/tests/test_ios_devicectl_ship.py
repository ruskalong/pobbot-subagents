#!/usr/bin/env python3
"""Deterministic stdlib unit tests for ios-device-ship CLI (dry-run only)."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parent.parent / "scripts" / "ios_devicectl_ship.sh"


class TestIosDevicectlShip(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run(
            ["bash", str(CLI), *args],
            capture_output=True,
            text=True,
            timeout=15,
        )

    def test_syntax_and_help(self):
        chk = subprocess.run(["bash", "-n", str(CLI)], capture_output=True, text=True, timeout=10)
        self.assertEqual(chk.returncode, 0, chk.stderr)

        r = self._run("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--dry-run", r.stdout)

    def test_dry_run_json_with_mock_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "Demo.xcodeproj"
            proj.mkdir()
            r = self._run(
                "--project",
                str(proj),
                "--scheme",
                "Demo",
                "--dry-run",
                "--skip-hotspot-check",
                "--json",
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertIsInstance(payload, dict)

    def test_missing_required_args_fails_closed(self):
        r = self._run("--dry-run", "--skip-hotspot-check")
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
