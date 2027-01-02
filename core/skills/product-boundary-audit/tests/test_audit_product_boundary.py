#!/usr/bin/env python3
"""Deterministic stdlib unit tests for product-boundary-audit CLI."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parent.parent / "scripts" / "audit_product_boundary.py"


class TestAuditProductBoundary(unittest.TestCase):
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
        self.assertIn("--boundary-doc", r.stdout)

    def test_clean_root_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# Small Tool\n", encoding="utf-8")
            (root / "app.py").write_text("def run():\n    return 0\n", encoding="utf-8")

            r = self._run("--root", str(root), "--json")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertIsInstance(payload, dict)

    def test_missing_root_fails_closed(self):
        r = self._run("--root", "/nonexistent-boundary-root-xyz", "--json")
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
