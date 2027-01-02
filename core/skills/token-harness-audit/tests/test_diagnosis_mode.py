#!/usr/bin/env python3
"""Unit and adversarial tests for --mode diagnosis and --session-id resolution."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "analyze_session_tokens.py"
MAX_DIAGNOSIS_BYTES = 16384


def _write_jsonl(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


class TestDiagnosisMode(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def _make_fake_secret(self) -> str:
        # Build dynamically so static scanners never treat fixture literals as real leaks.
        return "sk-" + "TestFake" + "1234567890abcdef"

    def _make_fake_gh(self) -> str:
        return "ghp_" + "FakeToken" + "0123456789abcdef"

    def test_help_advertises_diagnosis_and_session_id(self) -> None:
        proc = self._run("--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("diagnosis", proc.stdout)
        self.assertIn("--session-id", proc.stdout)
        self.assertIn("--sessions-dir", proc.stdout)
        self.assertIn("--pricing-json", proc.stdout)

    def test_session_id_resolution_and_fail_closed_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sessions_dir = root / "sessions"
            sessions_dir.mkdir()
            sess_file = sessions_dir / "sess-alpha-01.jsonl"
            _write_jsonl(
                sess_file,
                [
                    {
                        "type": "meta",
                        "session_id": "sess-alpha-01",
                        "acp_session_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                        "created_at_ms": 1798600000000,
                        "updated_at_ms": 1798600060000,
                    },
                    {"type": "user", "seq": 1, "ts_ms": 1798600001000, "text": "Hello"},
                ],
            )
            # Happy path via --session-id + --sessions-dir
            proc = self._run(
                "--session-id",
                "sess-alpha-01",
                "--sessions-dir",
                str(sessions_dir),
                "--brain-root",
                str(root / "empty-brain"),
                "--mode",
                "diagnosis",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            raw_bytes = proc.stdout.strip().encode("utf-8")
            self.assertLessEqual(len(raw_bytes), MAX_DIAGNOSIS_BYTES)
            data = json.loads(proc.stdout)
            self.assertEqual(data["schema_version"], "session-diagnosis.v1")
            self.assertEqual(data["measurement_mode"], "estimated_only")
            self.assertFalse(data["truncated"])

            # Traversal & unsafe session IDs rejected fail-closed
            for bad_id in ("../secret", "sub/sess", "a\\b", ".hidden", "bad id", "a..b"):
                p = self._run("--session-id", bad_id, "--sessions-dir", str(sessions_dir), "--mode", "diagnosis", "--json")
                self.assertEqual(p.returncode, 1, f"Expected exit 1 for bad session-id={bad_id!r}")
                self.assertFalse(json.loads(p.stdout)["ok"])

            # Symlinked session file rejected
            sym_sess = sessions_dir / "sym-sess.jsonl"
            os.symlink(sess_file, sym_sess)
            p_sym = self._run("--session-id", "sym-sess", "--sessions-dir", str(sessions_dir), "--mode", "diagnosis", "--json")
            self.assertEqual(p_sym.returncode, 1)

            # Symlinked sessions dir rejected
            sym_dir = root / "sym-sessions"
            os.symlink(sessions_dir, sym_dir)
            p_sdir = self._run("--session-id", "sess-alpha-01", "--sessions-dir", str(sym_dir), "--mode", "diagnosis", "--json")
            self.assertEqual(p_sdir.returncode, 1)

            # Missing both or supplying both rejected
            p_none = self._run("--mode", "diagnosis", "--json")
            self.assertEqual(p_none.returncode, 1)
            p_both = self._run(
                "--input", str(sess_file), "--session-id", "sess-alpha-01", "--sessions-dir", str(sessions_dir), "--json"
            )
            self.assertEqual(p_both.returncode, 1)

    def _make_fake_mac_home(self) -> str:
        return "/" + "Users" + "/alice"

    def _make_fake_linux_home(self) -> str:
        return "/" + "home" + "/bob"

    def test_diagnosis_full_signal_matrix_and_redaction(self) -> None:
        fake_sk = self._make_fake_secret()
        fake_gh = self._make_fake_gh()
        fake_mac = self._make_fake_mac_home()
        fake_lin = self._make_fake_linux_home()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            brain = root / "brain"
            main_id = "11111111-1111-1111-1111-111111111111"
            sub1_id = "22222222-2222-2222-2222-222222222222"
            sub2_id = "33333333-3333-3333-3333-333333333333"
            sessions_dir = root / "sessions"
            sess_path = sessions_dir / "diag-01.jsonl"

            _write_jsonl(
                sess_path,
                [
                    {
                        "type": "meta",
                        "session_id": "diag-01",
                        "acp_session_id": main_id,
                        "created_at_ms": 1798600000000,
                        "updated_at_ms": 1798600900000,
                    },
                    {"type": "binding", "acp_session_id": main_id, "last_synced_seq": 30, "ts_ms": 1798600100000},
                    {"type": "binding", "acp_session_id": main_id, "last_synced_seq": 10, "ts_ms": 1798600200000},
                    {
                        "type": "user",
                        "seq": 1,
                        "ts_ms": 1798600001000,
                        "text": "Please run build and check tests",
                    },
                    {
                        "type": "user",
                        "seq": 2,
                        "ts_ms": 1798600050000,
                        "text": f"No, wait stop! That is wrong, key={fake_sk} path={fake_mac}/secret/file.txt and lots of extra trailing words to verify strict eighty character excerpt clipping",
                    },
                    {
                        "type": "user",
                        "seq": 3,
                        "ts_ms": 1798600080000,
                        "text": "不对，先停一下，换个方案重来",
                    },
                    {
                        "type": "assistant",
                        "seq": 4,
                        "stop_reason": "steered",
                        "ts_ms": 1798600085000,
                        "text": "steered turn",
                    },
                    {
                        "type": "assistant",
                        "seq": 5,
                        "stop_reason": "cancelled",
                        "ts_ms": 1798600090000,
                        "text": "cancelled turn",
                    },
                    {
                        "type": "compact",
                        "seq": 6,
                        "ts_ms": 1798600150000,
                        "pre_tokens": 180000,
                        "post_tokens": 42000,
                        "saved_pct": 76.7,
                        "archived_acp_session_ids": [main_id],
                    },
                    {
                        "type": "error",
                        "seq": 7,
                        "ts_ms": 1798600210000,
                        "exit_code": 1,
                        "message": f"Connection disconnected timeout while using {fake_gh} at {fake_lin}/work",
                    },
                ],
            )

            # Build main Antigravity transcript with:
            # - cache cliff between turn 1 & 2
            # - 20+ tool calls in one planner step (evolution_candidate)
            # - slow tool call >= 90s (evolution_candidate)
            # - consecutive failed run_command retries
            # - two subagent dispatches with same type_name (rework_loop)
            # - a CANCELED turn
            main_log = brain / main_id / ".system_generated" / "logs" / "transcript.jsonl"
            sub1_log = brain / sub1_id / ".system_generated" / "logs" / "transcript.jsonl"
            sub2_log = brain / sub2_id / ".system_generated" / "logs" / "transcript.jsonl"

            main_recs: list[dict] = [
                {
                    "type": "PLANNER_RESPONSE",
                    "step_index": 1,
                    "created_at": "2027-01-01T00:00:10Z",
                    "model": "Gemini Helium (High)",
                    "status": "DONE",
                    "input_tokens": 1000,
                    "cache_read_tokens": 9000,
                    "output_tokens": 200,
                    "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": "cargo test --lib"}},
                        {"name": "run_command", "args": {"CommandLine": "cargo test --lib"}},
                        {"name": "run_command", "args": {"CommandLine": "cargo build --release"}},
                    ],
                },
                {
                    "type": "GENERIC",
                    "step_index": 2,
                    "created_at": "2027-01-01T00:00:11Z",
                    "content": "Created At: 2027-01-01T00:00:11Z\nCompleted At: 2027-01-01T00:00:12Z\nCommand exited with code 1\n",
                },
                {
                    "type": "GENERIC",
                    "step_index": 3,
                    "created_at": "2027-01-01T00:00:13Z",
                    "content": "Created At: 2027-01-01T00:00:13Z\nCompleted At: 2027-01-01T00:00:15Z\nCommand exited with code 1\n",
                },
                {
                    "type": "GENERIC",
                    "step_index": 4,
                    "created_at": "2027-01-01T00:00:16Z",
                    "content": "Created At: 2027-01-01T00:00:16Z\nCompleted At: 2027-01-01T00:02:01Z\nCommand exited with code 0\n",
                },
                {
                    "type": "PLANNER_RESPONSE",
                    "step_index": 5,
                    "created_at": "2027-01-01T00:10:00Z",
                    "model": "Gemini Helium (High)",
                    "status": "DONE",
                    "input_tokens": 10000,
                    "cache_read_tokens": 500,
                    "output_tokens": 300,
                    "tool_calls": [
                        {"name": "invoke_subagent", "args": {"TypeName": "dev-rust", "Role": "fix 1", "Model": "Helium"}},
                        {"name": "invoke_subagent", "args": {"TypeName": "dev-rust", "Role": "fix 2", "Model": "Helium"}},
                    ],
                },
                {
                    "type": "GENERIC",
                    "step_index": 6,
                    "created_at": "2027-01-01T00:10:01Z",
                    "content": json.dumps({"conversationId": sub1_id}),
                },
                {
                    "type": "GENERIC",
                    "step_index": 7,
                    "created_at": "2027-01-01T00:10:02Z",
                    "content": json.dumps({"conversationId": sub2_id}),
                },
                {
                    "type": "PLANNER_RESPONSE",
                    "step_index": 8,
                    "created_at": "2027-01-01T00:11:00Z",
                    "model": "Gemini Neon (High)",
                    "status": "CANCELED",
                    "input_tokens": 2000,
                    "cache_read_tokens": 18000,
                    "output_tokens": 50,
                    "tool_calls": [{"name": "read_file", "args": {"Path": f"{fake_mac}/a_{i}.py"}} for i in range(21)],
                },
            ]
            for i in range(21):
                main_recs.append(
                    {
                        "type": "GENERIC",
                        "step_index": 9 + i,
                        "created_at": "2027-01-01T00:11:01Z",
                        "content": f"Created At: 2027-01-01T00:11:01Z\nCompleted At: 2027-01-01T00:11:01.{i:03d}Z\nfile content\n",
                    }
                )
            _write_jsonl(main_log, main_recs)

            _write_jsonl(
                sub1_log,
                [
                    {
                        "type": "PLANNER_RESPONSE",
                        "step_index": 1,
                        "created_at": "2027-01-01T00:10:05Z",
                        "model": "Gemini Helium (High)",
                        "status": "DONE",
                        "input_tokens": 4000,
                        "cache_read_tokens": 16000,
                        "output_tokens": 500,
                        "tool_calls": [],
                    }
                ],
            )
            _write_jsonl(
                sub2_log,
                [
                    {
                        "type": "PLANNER_RESPONSE",
                        "step_index": 1,
                        "created_at": "2027-01-01T00:10:20Z",
                        "model": "Gemini Helium (High)",
                        "status": "CANCELED",
                        "input_tokens": 3000,
                        "cache_read_tokens": 12000,
                        "output_tokens": 100,
                        "tool_calls": [],
                    }
                ],
            )

            proc = self._run(
                "--session-id",
                "diag-01",
                "--sessions-dir",
                str(sessions_dir),
                "--brain-root",
                str(brain),
                "--mode",
                "diagnosis",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            raw = proc.stdout.strip()
            self.assertLessEqual(len(raw.encode("utf-8")), MAX_DIAGNOSIS_BYTES)
            # Zero leaked secrets or raw home dirs
            self.assertNotIn(fake_sk, raw)
            self.assertNotIn(fake_gh, raw)
            self.assertNotIn(fake_mac, raw)
            self.assertNotIn(fake_lin, raw)

            d = json.loads(raw)
            self.assertEqual(d["schema_version"], "session-diagnosis.v1")
            self.assertEqual(d["measurement_mode"], "exact")
            self.assertFalse(d["truncated"])

            ov = d["overview"]
            self.assertEqual(ov["turn_count"], 5)
            self.assertEqual(ov["compaction_events"], 1)
            self.assertGreater(ov["context_peak_tokens"], 0)
            self.assertGreater(ov["duration_s"], 0)
            self.assertGreaterEqual(ov["prompt_cache_hit_rate"], 0.0)
            self.assertLessEqual(ov["prompt_cache_hit_rate"], 1.0)
            self.assertGreaterEqual(ov["total_rework_turns"], 1)

            # Cache cliffs
            self.assertGreaterEqual(len(d["cache_cliffs"]), 1)
            self.assertIn("drop_delta", d["cache_cliffs"][0])
            self.assertIn("likely_trigger", d["cache_cliffs"][0])
            self.assertIn("turn_index", d["cache_cliffs"][0])

            # Tool latency p50/p95
            lat = d["tool_call_latency_p50_p95"]
            self.assertGreater(lat["overall"]["p95_ms"], lat["overall"]["p50_ms"])
            self.assertGreaterEqual(lat["overall"]["error_count"], 2)
            self.assertTrue(any(t["tool_name"] == "run_command" for t in lat["by_tool"]))

            # Retry loops
            self.assertGreaterEqual(len(d["retry_loops"]), 1)
            self.assertEqual(d["retry_loops"][0]["tool_name"], "run_command")
            self.assertEqual(d["retry_loops"][0]["failure_count"], 2)
            self.assertEqual(d["retry_loops"][0]["loop_type"], "consecutive")

            # Rework loops
            self.assertGreaterEqual(len(d["rework_loops"]), 1)
            self.assertTrue(any(r["type_name"] == "dev-rust" and r["cycle_count"] == 2 for r in d["rework_loops"]))

            # User corrections <= 80 chars, redacted
            self.assertGreaterEqual(len(d["user_correction_signals"]), 3)
            for sig in d["user_correction_signals"]:
                self.assertLessEqual(len(sig["excerpt"]), 80)

            # Reconnect/cancel events
            kinds = {e["event_kind"] for e in d["reconnect_cancel_events"]}
            self.assertIn("reconnect_seq_regression", kinds)
            self.assertIn("cancel", kinds)
            self.assertTrue(kinds & {"disconnect", "timeout"})

            # Cost breakdown default usd_estimate strictly null
            self.assertEqual(len(d["cost_breakdown"]), 2)
            for row in d["cost_breakdown"]:
                self.assertIsNone(row["usd_estimate"])
                self.assertIn("input_tokens", row)
                self.assertIn("cached_input_tokens", row)
                self.assertIn("output_tokens", row)

            # Evolution candidates: >= 90s tool call AND >= 20 tool calls step
            evo = d["evolution_candidates"]
            self.assertTrue(all(e["kind"] == "skill_evolution" for e in evo))
            triggers = {e["trigger"] for e in evo}
            self.assertIn("duration_ge_90s", triggers)
            self.assertIn("tool_calls_ge_20", triggers)

            # Explicit --pricing-json populates usd_estimate
            pricing_path = root / "pricing.json"
            pricing_path.write_text(
                json.dumps(
                    {
                        "Gemini Helium (High)": {
                            "input_per_1m": 1.0,
                            "cached_input_per_1m": 0.1,
                            "output_per_1m": 4.0,
                        }
                    }
                ),
                encoding="utf-8",
            )
            p_price = self._run(
                "--session-id",
                "diag-01",
                "--sessions-dir",
                str(sessions_dir),
                "--brain-root",
                str(brain),
                "--mode",
                "diagnosis",
                "--pricing-json",
                str(pricing_path),
                "--json",
            )
            self.assertEqual(p_price.returncode, 0)
            dp = json.loads(p_price.stdout)
            by_m = {r["model"]: r["usd_estimate"] for r in dp["cost_breakdown"]}
            self.assertIsNotNone(by_m["Gemini Helium (High)"])
            self.assertGreater(by_m["Gemini Helium (High)"], 0.0)
            self.assertIsNone(by_m["Gemini Neon (High)"])

            # Text summary output
            p_txt = self._run(
                "--session-id",
                "diag-01",
                "--sessions-dir",
                str(sessions_dir),
                "--brain-root",
                str(brain),
                "--mode",
                "diagnosis",
            )
            self.assertEqual(p_txt.returncode, 0)
            self.assertIn("session-diagnosis.v1", p_txt.stdout)

    def test_oversized_log_enforces_16kib_cap_and_keeps_aggregates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sess_path = root / "huge.jsonl"
            records: list[dict] = [
                {
                    "type": "meta",
                    "session_id": "huge",
                    "acp_session_id": "99999999-9999-9999-9999-999999999999",
                    "created_at_ms": 1798600000000,
                    "updated_at_ms": 1798603600000,
                }
            ]
            for i in range(180):
                records.append(
                    {
                        "type": "user",
                        "seq": i * 2 + 1,
                        "ts_ms": 1798600000000 + i * 1000,
                        "text": f"No, wait stop! Retry step {i} because wrong output " + ("x" * 120),
                    }
                )
                records.append(
                    {
                        "type": "error",
                        "seq": i * 2 + 2,
                        "ts_ms": 1798600000500 + i * 1000,
                        "exit_code": 1,
                        "message": f"Connection timeout disconnected error #{i} " + ("detail " * 20),
                    }
                )
            _write_jsonl(sess_path, records)

            proc = self._run(
                "--input",
                str(sess_path),
                "--brain-root",
                str(root / "no-brain"),
                "--mode",
                "diagnosis",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            raw_bytes = proc.stdout.strip().encode("utf-8")
            self.assertLessEqual(len(raw_bytes), MAX_DIAGNOSIS_BYTES)
            data = json.loads(proc.stdout)
            self.assertTrue(data["truncated"])
            self.assertEqual(data["truncation"]["cap_bytes"], MAX_DIAGNOSIS_BYTES)
            self.assertEqual(data["truncation"]["final_bytes"], len(raw_bytes))
            self.assertTrue(data["truncation"]["dropped_counts"])
            self.assertEqual(data["overview"]["duration_s"], 3600.0)
            self.assertEqual(data["measurement_mode"], "estimated_only")

    def test_mixed_mode_and_windowed_retry_loops(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            brain = root / "brain"
            main_id = "aaaaaaaa-0000-0000-0000-000000000001"
            missing_sub = "bbbbbbbb-0000-0000-0000-000000000002"
            main_log = brain / main_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_jsonl(
                main_log,
                [
                    {
                        "type": "PLANNER_RESPONSE",
                        "step_index": 1,
                        "created_at": "2027-01-01T00:00:00Z",
                        "model": "Gemini Helium (Medium)",
                        "status": "DONE",
                        "input_tokens": 500,
                        "cache_read_tokens": 4500,
                        "output_tokens": 100,
                        "tool_calls": [
                            {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                            {"name": "read_file", "args": {"Path": "/tmp/foo.py"}},
                            {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                            {"name": "invoke_subagent", "args": {"TypeName": "qa-unit", "Role": "check"}},
                        ],
                    },
                    {
                        "type": "GENERIC",
                        "step_index": 2,
                        "content": "Created At: 2027-01-01T00:00:01Z\nCompleted At: 2027-01-01T00:00:02Z\nCommand exited with code 2\n",
                    },
                    {
                        "type": "GENERIC",
                        "step_index": 3,
                        "content": "Created At: 2027-01-01T00:00:03Z\nCompleted At: 2027-01-01T00:00:03.100Z\nok\n",
                    },
                    {
                        "type": "GENERIC",
                        "step_index": 4,
                        "content": "Created At: 2027-01-01T00:00:04Z\nCompleted At: 2027-01-01T00:00:06Z\nCommand exited with code 2\n",
                    },
                    {
                        "type": "GENERIC",
                        "step_index": 5,
                        "content": json.dumps({"conversationId": missing_sub}),
                    },
                ],
            )
            # Invoke via positional path argument
            proc = self._run(str(main_log), "--brain-root", str(brain), "--mode", "diagnosis", "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            d = json.loads(proc.stdout)
            self.assertEqual(d["measurement_mode"], "mixed")
            self.assertEqual(len(d["retry_loops"]), 1)
            self.assertEqual(d["retry_loops"][0]["loop_type"], "windowed")
            self.assertEqual(d["retry_loops"][0]["failure_count"], 2)

    def test_existing_environment_discovery_and_symlink_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "config"
            rules_dir = cfg / "rules"
            skills_dir = cfg / "skills"
            rules_dir.mkdir(parents=True)
            skills_dir.mkdir(parents=True)

            # Real rules (and non-.md / symlink / subdir that must be excluded)
            (rules_dir / "zeta-rule.md").write_text("# secret rule body", encoding="utf-8")
            (rules_dir / "alpha-rule.md").write_text("# another rule body", encoding="utf-8")
            (rules_dir / "notes.txt").write_text("ignore", encoding="utf-8")
            (rules_dir / "nested.md").mkdir()
            secret_target = root / "outside-secret.md"
            secret_target.write_text("SECRET", encoding="utf-8")
            os.symlink(secret_target, rules_dir / "linked-rule.md")

            # Real skills + incomplete skill + symlinked skill + symlinked SKILL.md
            (skills_dir / "beta-skill").mkdir()
            (skills_dir / "beta-skill" / "SKILL.md").write_text("# beta", encoding="utf-8")
            (skills_dir / "alpha-skill").mkdir()
            (skills_dir / "alpha-skill" / "SKILL.md").write_text("# alpha", encoding="utf-8")
            (skills_dir / "no-manifest").mkdir()
            outside_skill = root / "outside-skill"
            outside_skill.mkdir()
            (outside_skill / "SKILL.md").write_text("# outside", encoding="utf-8")
            os.symlink(outside_skill, skills_dir / "linked-skill")
            (skills_dir / "linked-manifest-skill").mkdir()
            os.symlink(secret_target, skills_dir / "linked-manifest-skill" / "SKILL.md")

            sess = root / "env.jsonl"
            _write_jsonl(
                sess,
                [
                    {"type": "meta", "session_id": "env-1", "created_at_ms": 1798600000000, "updated_at_ms": 1798600010000},
                ],
            )
            proc = self._run(
                "--input", str(sess),
                "--config-root", str(cfg),
                "--brain-root", str(root / "no-brain"),
                "--mode", "diagnosis",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            raw = proc.stdout.strip()
            self.assertLessEqual(len(raw.encode("utf-8")), MAX_DIAGNOSIS_BYTES)
            env = json.loads(raw)["existing_environment"]
            env_raw = json.dumps(env, ensure_ascii=False)
            self.assertNotIn(str(root), env_raw)
            self.assertNotIn(str(cfg), env_raw)
            self.assertNotIn("secret rule body", raw)
            self.assertEqual(env["rules"], ["alpha-rule.md", "zeta-rule.md"])
            self.assertEqual(env["skills"], ["alpha-skill", "beta-skill"])

            # Missing config root -> empty lists cleanly
            p_missing = self._run(
                "--input", str(sess),
                "--config-root", str(root / "does-not-exist"),
                "--brain-root", str(root / "no-brain"),
                "--mode", "diagnosis",
                "--json",
            )
            self.assertEqual(p_missing.returncode, 0, p_missing.stderr)
            self.assertEqual(json.loads(p_missing.stdout)["existing_environment"], {"rules": [], "skills": []})

            # Symlinked config root -> empty lists cleanly (fail-safe, never follows symlink)
            sym_cfg = root / "sym-config"
            os.symlink(cfg, sym_cfg)
            p_sym = self._run(
                "--input", str(sess),
                "--config-root", str(sym_cfg),
                "--brain-root", str(root / "no-brain"),
                "--mode", "diagnosis",
                "--json",
            )
            self.assertEqual(p_sym.returncode, 0, p_sym.stderr)
            self.assertEqual(json.loads(p_sym.stdout)["existing_environment"], {"rules": [], "skills": []})

            # Path traversal in --config-root rejected fail-closed
            p_trav = self._run(
                "--input", str(sess),
                "--config-root", str(cfg / ".." / "config"),
                "--mode", "diagnosis",
                "--json",
            )
            self.assertEqual(p_trav.returncode, 1)

    def test_existing_environment_entry_cap_40(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "config"
            rules_dir = cfg / "rules"
            skills_dir = cfg / "skills"
            rules_dir.mkdir(parents=True)
            skills_dir.mkdir(parents=True)
            for i in range(55):
                (rules_dir / f"rule-{i:02d}.md").write_text("# r", encoding="utf-8")
                sd = skills_dir / f"skill-{i:02d}"
                sd.mkdir()
                (sd / "SKILL.md").write_text("# s", encoding="utf-8")
            sess = root / "cap.jsonl"
            _write_jsonl(sess, [{"type": "meta", "session_id": "cap", "created_at_ms": 1798600000000}])
            proc = self._run("--input", str(sess), "--config-root", str(cfg), "--mode", "diagnosis", "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertLessEqual(len(proc.stdout.strip().encode("utf-8")), MAX_DIAGNOSIS_BYTES)
            env = json.loads(proc.stdout)["existing_environment"]
            self.assertEqual(len(env["rules"]), 40)
            self.assertEqual(len(env["skills"]), 40)
            self.assertEqual(env["rules"][0], "rule-00.md")
            self.assertEqual(env["skills"][0], "skill-00")

    def test_server_restart_excluded_from_rework_loops_and_classified_in_reconnect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            brain = root / "brain"
            main_id = "44444444-4444-4444-4444-444444444444"
            sub_restart = "55555555-5555-5555-5555-555555555555"
            sub_resumed = "66666666-6666-6666-6666-666666666666"
            sessions_dir = root / "sessions"
            sess_path = sessions_dir / "restart-01.jsonl"
            _write_jsonl(
                sess_path,
                [
                    {"type": "meta", "session_id": "restart-01", "acp_session_id": main_id, "created_at_ms": 1798675200000, "updated_at_ms": 1798675300000},
                    {"type": "assistant", "seq": 10, "stop_reason": "cancelled", "ts_ms": 1798675210000, "text": "Restarting host"},
                    {"type": "user", "seq": 11, "ts_ms": 1798675215000, "text": "[系统自动续接] daemon serve 已重启恢复（build abc123），请继续未完成任务。"},
                ],
            )
            _write_jsonl(
                brain / main_id / ".system_generated" / "logs" / "transcript.jsonl",
                [
                    {
                        "type": "PLANNER_RESPONSE",
                        "step_index": 1,
                        "created_at": "2027-01-01T00:00:00Z",
                        "model": "Gemini Helium (High)",
                        "status": "DONE",
                        "input_tokens": 500,
                        "cache_read_tokens": 4500,
                        "output_tokens": 100,
                        "tool_calls": [
                            {"name": "invoke_subagent", "args": {"TypeName": "dev-worker", "Role": "run 1"}},
                            {"name": "invoke_subagent", "args": {"TypeName": "dev-worker", "Role": "run 2"}},
                        ],
                    },
                    {"type": "GENERIC", "step_index": 2, "content": json.dumps({"conversationId": sub_restart})},
                    {"type": "GENERIC", "step_index": 3, "content": json.dumps({"conversationId": sub_resumed})},
                    {
                        "type": "PLANNER_RESPONSE",
                        "step_index": 4,
                        "created_at": "2027-01-01T00:00:10Z",
                        "model": "Gemini Helium (High)",
                        "status": "CANCELED",
                        "input_tokens": 300,
                        "cache_read_tokens": 4000,
                        "output_tokens": 20,
                        "tool_calls": [],
                    },
                    {
                        "type": "SYSTEM_MESSAGE",
                        "step_index": 5,
                        "created_at": "2027-01-01T00:00:15Z",
                        "content": "[Notice] All your subagents and background tasks have been stopped due to server restart.",
                    },
                ],
            )
            _write_jsonl(
                brain / sub_restart / ".system_generated" / "logs" / "transcript.jsonl",
                [
                    {
                        "type": "PLANNER_RESPONSE",
                        "step_index": 1,
                        "created_at": "2027-01-01T00:00:08Z",
                        "model": "Gemini Helium (High)",
                        "status": "CANCELED",
                        "input_tokens": 200,
                        "cache_read_tokens": 1800,
                        "output_tokens": 10,
                        "tool_calls": [],
                    }
                ],
            )
            _write_jsonl(
                brain / sub_resumed / ".system_generated" / "logs" / "transcript.jsonl",
                [
                    {
                        "type": "PLANNER_RESPONSE",
                        "step_index": 1,
                        "created_at": "2027-01-01T00:00:30Z",
                        "model": "Gemini Helium (High)",
                        "status": "DONE",
                        "input_tokens": 200,
                        "cache_read_tokens": 1800,
                        "output_tokens": 50,
                        "tool_calls": [],
                    }
                ],
            )
            proc = self._run(
                "--session-id", "restart-01",
                "--sessions-dir", str(sessions_dir),
                "--brain-root", str(brain),
                "--config-root", str(root / "no-cfg"),
                "--mode", "diagnosis",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            d = json.loads(proc.stdout)
            self.assertEqual(d["rework_loops"], [])
            self.assertEqual(d["overview"]["total_rework_turns"], 0)
            self.assertGreaterEqual(d["overview"]["restart_interrupt_count"], 1)
            kinds = {e["event_kind"] for e in d["reconnect_cancel_events"]}
            self.assertIn("server_restart", kinds)
            self.assertNotIn("cancel", kinds)
            # Auto-resume system message must NOT appear as a user correction signal
            self.assertEqual(d["user_correction_signals"], [])

    def test_user_correction_signals_precision_filters_approvals_and_features(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sess_path = root / "corr.jsonl"
            _write_jsonl(
                sess_path,
                [
                    {"type": "meta", "session_id": "corr", "created_at_ms": 1798600000000, "updated_at_ms": 1798600100000},
                    # Exploratory feature requests / approvals / quotes MUST be ignored
                    {"type": "user", "seq": 1, "ts_ms": 1798600001000, "text": "做个新功能，把报告导出成 PDF"},
                    {"type": "user", "seq": 2, "ts_ms": 1798600002000, "text": "可以的，按照你的建议继续推进吧"},
                    {"type": "user", "seq": 3, "ts_ms": 1798600003000, "text": "帮我启动本地服务然后发布线上"},
                    {"type": "user", "seq": 4, "ts_ms": 1798600004000, "text": "这个能否看全文，是不是你做了截断？"},
                    {"type": "user", "seq": 5, "ts_ms": 1798600005000, "text": "方案 A 好点，要不要都整合在一起？还是分开？"},
                    {"type": "user", "seq": 6, "ts_ms": 1798600006000, "text": "[Quote 1] 可以的修改下吧\n\n---\n[Quote 1]:\n> 不要这样写，这里有个崩溃 bug"},
                    {"type": "user", "seq": 7, "ts_ms": 1798600007000, "text": "[系统自动续接] daemon serve 已重启恢复，这里之前报错失败了"},
                    # Genuine defect / rejection / regression turns MUST be captured
                    {"type": "user", "seq": 8, "ts_ms": 1798600008000, "text": "点击诊断就会崩溃"},
                    {"type": "user", "seq": 9, "ts_ms": 1798600009000, "text": "不对，时间轴被遮挡而且发送消息总是不成功"},
                    {"type": "user", "seq": 10, "ts_ms": 1798600010000, "text": "消息闪烁并错位了，还是不行，回滚吧"},
                    {"type": "user", "seq": 11, "ts_ms": 1798600011000, "text": "That button is broken, wrong state, revert it."},
                ],
            )
            proc = self._run(
                "--input", str(sess_path),
                "--config-root", str(root / "no-cfg"),
                "--brain-root", str(root / "no-brain"),
                "--mode", "diagnosis",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            d = json.loads(proc.stdout)
            seqs = [s["seq"] for s in d["user_correction_signals"]]
            self.assertEqual(seqs, [8, 9, 10, 11])
            self.assertLessEqual(len(proc.stdout.strip().encode("utf-8")), MAX_DIAGNOSIS_BYTES)

    def test_distinct_successful_roles_produce_zero_rework_loops(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            brain = root / "brain"
            main_id = "77777777-7777-7777-7777-777777770001"
            roles = [
                ("77777777-7777-7777-7777-777777770011", "Relay P0 Fixer", 2, 1),
                ("77777777-7777-7777-7777-777777770012", "M4a Apple Shell Split", 3, 0),
                ("77777777-7777-7777-7777-777777770013", "iOS Memory Hardening", 2, 0),
                ("77777777-7777-7777-7777-777777770014", "Phase 1 Parser", 1, 0),
                ("77777777-7777-7777-7777-777777770015", "Phase 2 Renderer", 1, 0),
            ]
            main_recs: list[dict] = [
                {
                    "type": "PLANNER_RESPONSE",
                    "step_index": 1,
                    "created_at": "2027-01-01T01:00:00Z",
                    "model": "Gemini Helium (High)",
                    "status": "DONE",
                    "input_tokens": 500,
                    "cache_read_tokens": 4500,
                    "output_tokens": 100,
                    "tool_calls": [
                        {"name": "invoke_subagent", "args": {"TypeName": "dev-tool", "Role": role}}
                        for _, role, _, _ in roles
                    ],
                }
            ]
            for idx, (cid, _role, n_turns, n_fail_cmd) in enumerate(roles):
                main_recs.append({"type": "GENERIC", "step_index": 2 + idx, "content": json.dumps({"conversationId": cid})})
                sub_recs: list[dict] = []
                for t in range(n_turns):
                    tcs = [{"name": "run_command", "args": {"CommandLine": "cargo test"}}] if (t == 0 and n_fail_cmd) else []
                    sub_recs.append(
                        {
                            "type": "PLANNER_RESPONSE",
                            "step_index": t * 2 + 1,
                            "created_at": f"2027-01-01T01:0{idx}:{t * 5:02d}Z",
                            "model": "Gemini Helium (High)",
                            "status": "DONE",
                            "input_tokens": 300,
                            "cache_read_tokens": 2700,
                            "output_tokens": 50,
                            "tool_calls": tcs,
                        }
                    )
                    if tcs:
                        sub_recs.append(
                            {
                                "type": "GENERIC",
                                "step_index": t * 2 + 2,
                                "content": "Created At: 2027-01-01T01:00:01Z\nCompleted At: 2027-01-01T01:00:02Z\nCommand exited with code 1\n",
                            }
                        )
                _write_jsonl(brain / cid / ".system_generated" / "logs" / "transcript.jsonl", sub_recs)

            main_log = brain / main_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_jsonl(main_log, main_recs)
            proc = self._run(str(main_log), "--brain-root", str(brain), "--config-root", str(root / "no-cfg"), "--mode", "diagnosis", "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            d = json.loads(proc.stdout)
            self.assertEqual(d["rework_loops"], [])
            self.assertEqual(d["overview"]["total_rework_turns"], 0)
            self.assertEqual(d["overview"]["distinct_subagent_tasks"], 5)

    def test_same_role_retries_and_failure_retry_produce_rework_loops(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            brain = root / "brain"
            main_id = "88888888-8888-8888-8888-888888880001"
            sub_specs = [
                # 3 retries of the SAME normalized role (canceled -> error -> done)
                ("88888888-8888-8888-8888-888888880011", "dev-tool", "iOS Relay Fix", ["CANCELED"]),
                ("88888888-8888-8888-8888-888888880012", "dev-tool", "iOS Relay Fix (retry 2)", ["DONE", "ERROR"]),
                ("88888888-8888-8888-8888-888888880013", "dev-tool", "iOS Relay Fix #3", ["DONE", "DONE", "DONE"]),
                # Unrelated healthy milestone of a different type
                ("88888888-8888-8888-8888-888888880021", "qa-admin", "Task Zero", ["DONE"]),
                # Explicit error on different role immediately followed by same type -> retry_after_failure
                ("88888888-8888-8888-8888-888888880022", "qa-admin", "Task Alpha", ["ERROR"]),
                ("88888888-8888-8888-8888-888888880023", "qa-admin", "Task Beta", ["DONE", "DONE"]),
            ]
            main_recs: list[dict] = [
                {
                    "type": "PLANNER_RESPONSE",
                    "step_index": 1,
                    "created_at": "2027-01-01T02:00:00Z",
                    "model": "Gemini Helium (High)",
                    "status": "DONE",
                    "input_tokens": 500,
                    "cache_read_tokens": 4500,
                    "output_tokens": 100,
                    "tool_calls": [
                        {"name": "invoke_subagent", "args": {"TypeName": tname, "Role": role}}
                        for _, tname, role, _ in sub_specs
                    ],
                }
            ]
            for idx, (cid, _tname, _role, statuses) in enumerate(sub_specs):
                main_recs.append({"type": "GENERIC", "step_index": 2 + idx, "content": json.dumps({"conversationId": cid})})
                sub_recs = [
                    {
                        "type": "PLANNER_RESPONSE",
                        "step_index": t + 1,
                        "created_at": f"2027-01-01T02:{idx:02d}:{t * 5:02d}Z",
                        "model": "Gemini Helium (High)",
                        "status": st,
                        "input_tokens": 200,
                        "cache_read_tokens": 1800,
                        "output_tokens": 30,
                        "tool_calls": [],
                    }
                    for t, st in enumerate(statuses)
                ]
                _write_jsonl(brain / cid / ".system_generated" / "logs" / "transcript.jsonl", sub_recs)

            main_log = brain / main_id / ".system_generated" / "logs" / "transcript.jsonl"
            _write_jsonl(main_log, main_recs)
            proc = self._run(str(main_log), "--brain-root", str(brain), "--config-root", str(root / "no-cfg"), "--mode", "diagnosis", "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            d = json.loads(proc.stdout)
            loops = {r["type_name"]: r for r in d["rework_loops"]}
            self.assertEqual(set(loops.keys()), {"dev-tool", "qa-admin"})
            self.assertEqual(loops["dev-tool"]["cycle_count"], 3)
            # sub2 (2) + sub3 (3) + first bad (1) = 6
            self.assertEqual(loops["dev-tool"]["rework_turns"], 6)
            self.assertEqual(loops["dev-tool"]["signal"], "repeat_with_cancel")
            self.assertEqual(loops["qa-admin"]["cycle_count"], 2)
            # sub_beta (2) + sub_alpha bad (1) = 3
            self.assertEqual(loops["qa-admin"]["rework_turns"], 3)
            self.assertEqual(loops["qa-admin"]["signal"], "retry_after_failure")
            self.assertEqual(d["overview"]["total_rework_turns"], 9)
            # Unique successful milestones: iOS Relay Fix, Task Zero, Task Beta = 3
            self.assertEqual(d["overview"]["distinct_subagent_tasks"], 3)


if __name__ == "__main__":
    unittest.main()
