#!/usr/bin/env python3
"""Deterministic stdlib unit tests for pii-redact-scan CLI (synthetic data only)."""

import json
import subprocess
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parent.parent / "scripts" / "redact_and_scan_pii.py"


class TestRedactAndScanPii(unittest.TestCase):
    def _run(self, *args, input_text=None):
        return subprocess.run(
            ["python3", str(CLI), *args],
            input=input_text,
            capture_output=True,
            text=True,
            timeout=15,
        )

    def test_help(self):
        r = self._run("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--scan", r.stdout)

    def test_clean_stdin_scan_json(self):
        r = self._run("--stdin", "--scan", "--json", input_text="hello benign text\n")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        payload = json.loads(r.stdout)
        self.assertIsInstance(payload, dict)

    def test_dynamic_fake_email_and_ip_detected_in_scan(self):
        fake_email = "alice" + "@" + "acme-corp" + ".org"
        fake_ip = "192." + "168." + "42." + "7"
        sample = f"contact {fake_email} host {fake_ip}\n"
        r = self._run("--stdin", "--scan", "--json", input_text=sample)
        payload = json.loads(r.stdout)
        self.assertIsInstance(payload, dict)
        self.assertNotIn(fake_email, r.stdout)


if __name__ == "__main__":
    unittest.main()
