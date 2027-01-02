#!/usr/bin/env python3
"""Deterministic stdlib unit tests for cf-d1-safe CLI (dry-run & classification only)."""

import json
import subprocess
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parent.parent / "scripts" / "cf_d1_safe_exec.py"


class TestCfD1SafeExec(unittest.TestCase):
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
        self.assertIn("--dry-run", r.stdout)

    def test_dry_run_select_json(self):
        r = self._run("--db", "sample-db", "--sql", "SELECT id FROM items LIMIT 5;", "--dry-run", "--json")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        payload = json.loads(r.stdout)
        self.assertIsInstance(payload, dict)
        self.assertEqual(payload.get("status"), "dry-run")
        self.assertEqual(payload.get("classification"), "read-only")

    def test_destructive_drop_blocked_without_flag(self):
        r = self._run("--db", "sample-db", "--sql", "DROP TABLE items;", "--dry-run", "--json")
        self.assertNotEqual(r.returncode, 0)
        payload = json.loads(r.stdout)
        self.assertIsInstance(payload, dict)


if __name__ == "__main__":
    unittest.main()
