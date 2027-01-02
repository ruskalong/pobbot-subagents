#!/usr/bin/env python3
"""Deterministic stdlib unit tests for code-bloat-scan CLI."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parent.parent / "scripts" / "scan_code_bloat.py"


class TestScanCodeBloat(unittest.TestCase):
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
        self.assertIn("--max-file-lines", r.stdout)

    def test_small_repo_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")

            r = self._run("--root", str(root), "--json")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertIsInstance(payload, dict)

    def test_oversized_file_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "huge.py").write_text("\n".join(f"x_{i} = {i}" for i in range(50)) + "\n", encoding="utf-8")

            r = self._run("--root", str(root), "--max-file-lines", "10", "--hard-file-lines", "20", "--json")
            payload = json.loads(r.stdout)
            self.assertIsInstance(payload, dict)
            self.assertIn("huge.py", json.dumps(payload))


if __name__ == "__main__":
    unittest.main()
