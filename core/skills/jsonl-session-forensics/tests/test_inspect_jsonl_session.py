#!/usr/bin/env python3
"""Deterministic stdlib unit tests for jsonl-session-forensics CLI."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parent.parent / "scripts" / "inspect_jsonl_session.py"


class TestInspectJsonlSession(unittest.TestCase):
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
        for sub in ("summary", "timeline", "anomalies", "correlate"):
            self.assertIn(sub, r.stdout)

    def test_summary_timeline_and_anomalies_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "session.jsonl"
            rows = [
                {"seq": 1, "ts": "2026-01-01T00:00:00Z", "role": "user", "text": "hello"},
                {"seq": 2, "ts": "2026-01-01T00:00:01Z", "role": "assistant", "text": "world"},
            ]
            log.write_text("\n".join(json.dumps(x) for x in rows) + "\n", encoding="utf-8")

            for sub in ("summary", "timeline", "anomalies"):
                r = self._run(sub, str(log), "--json")
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                payload = json.loads(r.stdout)
                self.assertIsInstance(payload, (dict, list))

    def test_missing_file_fails_closed(self):
        r = self._run("summary", "/nonexistent-session-log.jsonl", "--json")
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
