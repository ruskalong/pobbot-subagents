#!/usr/bin/env python3
"""Deterministic stdlib unit tests for agent-fleet-audit CLI."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parent.parent / "scripts" / "audit_agent_fleet.py"


class TestAuditAgentFleet(unittest.TestCase):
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
        self.assertIn("--agents-dir", r.stdout)

    def test_valid_agent_dir_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "dev-sample.md").write_text(
                '---\nname: dev-sample\ndescription: "Sample engineering specialist for deterministic fleet audit tests."\n---\n\n# Sample\n',
                encoding="utf-8",
            )
            r = self._run("--agents-dir", str(d), "--json")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertIsInstance(payload, dict)
            self.assertEqual(payload.get("status"), "pass")
            self.assertIn("fleet_bytes", payload)
            self.assertEqual(payload.get("agent_count"), 1)

    def test_oversized_description_and_missing_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            long_desc = "word " * 50
            (d / "dev-big.md").write_text(
                f'---\nname: dev-big\ndescription: "{long_desc.strip()}"\n---\n\n# Big\n',
                encoding="utf-8",
            )
            r = self._run("--agents-dir", str(d), "--max-desc-bytes", "80", "--json")
            self.assertNotEqual(r.returncode, 0)
            payload = json.loads(r.stdout)
            self.assertIsInstance(payload, dict)

        rm = self._run("--agents-dir", "/nonexistent-fleet-dir-xyz", "--json")
        self.assertNotEqual(rm.returncode, 0)


if __name__ == "__main__":
    unittest.main()
