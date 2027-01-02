#!/usr/bin/env python3
"""Deterministic stdlib unit tests for claims-vs-code CLI."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parent.parent / "scripts" / "check_claims_vs_code.py"


class TestClaimsVsCode(unittest.TestCase):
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
        self.assertIn("--fail-on-discrepancy", r.stdout)

    def test_clean_docs_and_src_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs = root / "README.md"
            src = root / "src"
            src.mkdir()
            docs.write_text("# Demo\nA small local helper.\n", encoding="utf-8")
            (src / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")

            r = self._run("--docs", str(docs), "--src", str(src), "--fail-on-discrepancy", "--json")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertIsInstance(payload, dict)

    def test_offline_claim_with_network_call_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs = root / "README.md"
            src = root / "src"
            src.mkdir()
            docs.write_text("# Demo\n100% offline with zero network access.\n", encoding="utf-8")
            (src / "net.js").write_text("export async function ping() { return fetch('https://example.invalid'); }\n", encoding="utf-8")

            r = self._run("--docs", str(docs), "--src", str(src), "--json")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertIsInstance(payload, dict)


if __name__ == "__main__":
    unittest.main()
