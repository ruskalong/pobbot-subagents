#!/usr/bin/env python3
"""Unit tests for session_probe.py."""

from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "session_probe.py"
sys.path.insert(0, str(SCRIPT_PATH.parent))
import session_probe as probe_mod  # type: ignore


def run_cli(*args: str) -> SimpleNamespace:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = probe_mod.main(list(args))
    return SimpleNamespace(returncode=rc, stdout=out.getvalue(), stderr=err.getvalue())


class TestSessionProbeCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_help_advertises_json_and_subcommands(self) -> None:
        res = run_cli("--help")
        self.assertEqual(res.returncode, 0)
        for token in ("dist", "ports", "tree", "session", "--json"):
            self.assertIn(token, res.stdout)

    def test_dist_pass_and_fail_budget(self) -> None:
        dist = self.root / "dist"
        (dist / "assets").mkdir(parents=True)
        (dist / "index.html").write_text("<html><body>hi</body></html>\n", encoding="utf-8")
        (dist / "assets" / "app.js").write_text("console.log('ok');\n" * 100, encoding="utf-8")
        (dist / "assets" / "style.css").write_text("body{margin:0}\n" * 20, encoding="utf-8")
        (dist / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n" + os.urandom(2048))
        (dist / "_headers").write_text("/*\n  X-Test: 1\n", encoding="utf-8")

        res_pass = run_cli("dist", "--target", str(dist), "--max-gzip-kb", "250", "--json")
        self.assertEqual(res_pass.returncode, 0, res_pass.stdout)
        data = json.loads(res_pass.stdout)
        self.assertEqual(data["status"], "pass")
        self.assertEqual(data["file_count"], 5)
        for kind in ("js", "css", "html", "image", "other"):
            self.assertIn(kind, data["by_type"])
            self.assertEqual(data["by_type"][kind]["files"], 1)
        self.assertGreater(data["total_raw_bytes"], 2048)
        self.assertGreater(data["total_gzip_kb"], 0)

        res_fail = run_cli("dist", "--target", str(dist), "--max-gzip-kb", "1", "--json")
        self.assertEqual(res_fail.returncode, 2)
        self.assertEqual(json.loads(res_fail.stdout)["status"], "fail")

    def test_dist_fail_closed_symlink_and_traversal(self) -> None:
        real = self.root / "real_dist"
        real.mkdir()
        link = self.root / "link_dist"
        os.symlink(real, link)

        res_sym = run_cli("dist", "--target", str(link), "--json")
        self.assertEqual(res_sym.returncode, 1)
        self.assertEqual(json.loads(res_sym.stdout)["error_code"], "E_SYMLINK")

        res_trav = run_cli("dist", "--target", f"{self.root}/../dist", "--json")
        self.assertEqual(res_trav.returncode, 1)
        self.assertEqual(json.loads(res_trav.stdout)["error_code"], "E_PATH_TRAVERSAL")

    def test_ports_detects_open_and_closed(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        open_port = srv.getsockname()[1]

        # Get an ephemeral closed port
        tmp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tmp_sock.bind(("127.0.0.1", 0))
        closed_port = tmp_sock.getsockname()[1]
        tmp_sock.close()

        try:
            res = run_cli(
                "ports",
                "--ports",
                f"{open_port},{closed_port}",
                "--host",
                "127.0.0.1",
                "--timeout-ms",
                "150",
                "--json",
            )
            self.assertEqual(res.returncode, 0, res.stdout)
            data = json.loads(res.stdout)
            self.assertEqual(data["status"], "pass")
            self.assertEqual(data["open_ports"], [open_port])
            self.assertEqual(data["closed_ports"], [closed_port])
            self.assertEqual(data["open_count"], 1)
        finally:
            srv.close()

    def test_ports_rejects_invalid_port(self) -> None:
        res = run_cli("ports", "--ports", "99999", "--json")
        self.assertEqual(res.returncode, 1)
        self.assertEqual(json.loads(res.stdout)["error_code"], "E_INVALID_ARGS")

    def test_tree_skips_noise_dirs_and_respects_depth_and_ext(self) -> None:
        (self.root / "src" / "sub" / "deep").mkdir(parents=True)
        (self.root / "node_modules" / "pkg").mkdir(parents=True)
        (self.root / ".git").mkdir()
        (self.root / "src" / "a.ts").write_text("export const a = 1;\nexport const b = 2;\n", encoding="utf-8")
        (self.root / "src" / "sub" / "b.js").write_text("const c = 3;\n", encoding="utf-8")
        (self.root / "src" / "sub" / "deep" / "c.ts").write_text("too deep\n", encoding="utf-8")
        (self.root / "README.md").write_text("# title\n", encoding="utf-8")
        (self.root / "ignore.txt").write_text("ignored\n", encoding="utf-8")
        (self.root / "node_modules" / "pkg" / "x.js").write_text("skip\n", encoding="utf-8")
        (self.root / ".git" / "config").write_text("skip\n", encoding="utf-8")

        res = run_cli(
            "tree",
            "--target",
            str(self.root),
            "--max-depth",
            "3",
            "--ext",
            ".ts,.js,.md",
            "--json",
        )
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["status"], "pass")
        self.assertEqual(data["file_count"], 3)
        self.assertEqual(data["total_lines"], 4)
        self.assertGreaterEqual(data["skipped_dirs"], 2)
        self.assertIn(".ts", data["by_ext"])
        self.assertIn(".js", data["by_ext"])
        self.assertIn(".md", data["by_ext"])

    def test_session_antigravity_transcript_metrics(self) -> None:
        fake_tok = "sk-" + "z" * 24
        transcript = self.root / "transcript.jsonl"
        events = [
            {
                "step_index": 0,
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "hello",
            },
            {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "model": "gemini-test",
                "input_tokens": 1000,
                "cache_read_tokens": 9000,
                "output_tokens": 200,
                "tool_calls": [
                    {"name": "read_file", "args": {"Path": "/tmp/shot.png"}},
                    {"name": "run_command", "args": {"CommandLine": "python3 -c 'print(1)'"}},
                    {"name": "run_command", "args": {"CommandLine": "ls -la /tmp"}},
                    {"name": "invoke_subagent", "args": {"Task": "work"}},
                ],
            },
            {
                "step_index": 2,
                "type": "GENERIC",
                "status": "DONE",
                "media": [{"mime_type": "image/png", "uri": f"{Path.home()}/img.png"}],
                "content": f"Command exited with code 1.\ntoken={fake_tok}",
            },
            {
                "step_index": 3,
                "type": "GENERIC",
                "status": "ERROR",
                "content": "boom",
            },
        ]
        transcript.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

        res = run_cli("session", "--input", str(transcript), "--json")
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["format"], "antigravity_transcript")
        self.assertEqual(data["tool_calls_total"], 4)
        self.assertEqual(data["tool_failures"], 2)
        self.assertAlmostEqual(data["tool_failure_rate"], 0.5, places=3)
        self.assertEqual(data["image_reads"], 2)
        self.assertEqual(data["shell_probes"], 2)
        self.assertEqual(data["budget_metrics"]["input_tokens"], 1000)
        self.assertEqual(data["budget_metrics"]["cache_read_tokens"], 9000)
        self.assertEqual(data["budget_metrics"]["output_tokens"], 200)
        self.assertAlmostEqual(data["budget_metrics"]["cache_hit_rate"], 0.9, places=3)
        self.assertNotIn(fake_tok, res.stdout)

    def test_session_pobbot_session_jsonl(self) -> None:
        home = str(Path.home())
        sess = self.root / "sess.jsonl"
        events = [
            {
                "type": "meta",
                "session_id": "s1",
                "bot_slug": "pob-main",
                "cwd": f"{home}/vault",
                "title": "Test session",
            },
            {"type": "user", "text": "hi", "attachments": [{"mime_type": "image/png", "path": "a.png"}]},
            {"type": "assistant", "text": "hello"},
        ]
        sess.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
        res = run_cli("session", "--input", str(sess), "--json")
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["format"], "pobbot_session")
        self.assertEqual(data["messages_user"], 1)
        self.assertEqual(data["messages_assistant"], 1)
        self.assertEqual(data["image_reads"], 1)
        self.assertFalse(data["raw_tool_trace_present"])
        self.assertNotIn(home, res.stdout)

    def test_session_pobbot_audit_json(self) -> None:
        audit = self.root / "audit.json"
        audit.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "session_id": "abc",
                    "summary": {
                        "active_context_tokens": 120000,
                        "effective_new_spend": 1500000,
                        "host_share_bps": 2000,
                        "cache_hit_bps": 9200,
                        "subagent_count": 7,
                        "rework_count": 5,
                        "fleet_budget_bytes": 18000,
                        "fleet_budget_cap_bytes": 28000,
                    },
                    "proposals": [
                        {"id": "p1", "category": "skill_evolution", "severity": "high", "title": "t1"},
                        {"id": "p2", "category": "context_hygiene", "severity": "medium", "title": "t2"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        res = run_cli("session", "--input", str(audit), "--json")
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["format"], "pobbot_audit")
        self.assertEqual(data["proposal_count"], 2)
        self.assertEqual(data["budget_metrics"]["effective_new_spend"], 1500000)
        self.assertAlmostEqual(data["budget_metrics"]["cache_hit_rate"], 0.92, places=3)
        self.assertEqual(data["budget_metrics"]["rework_count"], 5)
        self.assertFalse(data["raw_tool_trace_present"])

    def test_session_invalid_json_and_missing(self) -> None:
        bad = self.root / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        res_bad = run_cli("session", "--input", str(bad), "--json")
        self.assertEqual(res_bad.returncode, 1)
        self.assertEqual(json.loads(res_bad.stdout)["error_code"], "E_INVALID_JSON")

        res_missing = run_cli("session", "--input", str(self.root / "missing.jsonl"), "--json")
        self.assertEqual(res_missing.returncode, 1)
        self.assertEqual(json.loads(res_missing.stdout)["error_code"], "E_NOT_FOUND")

    def test_text_output_edge_errors_and_subprocess_smoke(self) -> None:
        dist = self.root / "dist"
        dist.mkdir()
        (dist / "index.html").write_text("<html></html>\n", encoding="utf-8")
        res_text = run_cli("dist", "--target", str(dist))
        self.assertEqual(res_text.returncode, 0)
        self.assertIn('"status": "pass"', res_text.stdout)

        # Invalid args error path
        self.assertEqual(run_cli("ports", "--ports", "abc", "--json").returncode, 1)
        self.assertEqual(run_cli("dist", "--target", str(dist), "--max-gzip-kb", "0", "--json").returncode, 1)
        self.assertEqual(run_cli("tree", "--target", str(dist), "--max-depth", "0", "--json").returncode, 1)

        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "dist", "--target", str(dist), "--json"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout)["status"], "pass")

    def test_regression_inline_home_and_full_token_redaction(self) -> None:
        home = str(Path.home())
        fake_pat = "github_" + "pat_" + "abcdefghij1234567890KLMN"
        fake_slack = "xoxb-" + "9876543210-secret"
        fake_asia = "ASIA" + "ABCDEF0123456789"
        fake_sk = "sk-" + "z" * 24
        fake_other_home = "/" + "Users/" + "alice/secret.txt"
        raw = (
            f'log {home}/notes/a.md and {fake_other_home} '
            f'token="quoted_tok_123" api_key=\'single_key_456\' '
            f"{fake_pat} {fake_slack} {fake_asia} {fake_sk}"
        )
        red = probe_mod.redact_text(raw)
        for leak in (home, "alice", "quoted_tok_123", "single_key_456", fake_pat, fake_slack, fake_asia, fake_sk):
            self.assertNotIn(leak, red)
        self.assertIn("$HOME/notes/a.md", red)
        self.assertIn("/" + "Users/[REDACTED]/secret.txt", red)

    def test_regression_file_size_limit_and_fifo_skip(self) -> None:
        orig_limit = probe_mod.MAX_FILE_BYTES
        probe_mod.MAX_FILE_BYTES = 16
        try:
            sess = self.root / "big.jsonl"
            sess.write_text('{"type":"user","text":"too big payload here"}\n', encoding="utf-8")
            res_sess = run_cli("session", "--input", str(sess), "--json")
            self.assertEqual(res_sess.returncode, 1)
            self.assertEqual(json.loads(res_sess.stdout)["error_code"], "E_FILE_TOO_LARGE")

            dist = self.root / "big_dist"
            dist.mkdir()
            (dist / "huge.js").write_text("x" * 32, encoding="utf-8")
            res_dist = run_cli("dist", "--target", str(dist), "--json")
            self.assertEqual(res_dist.returncode, 1)
            self.assertEqual(json.loads(res_dist.stdout)["error_code"], "E_FILE_TOO_LARGE")
        finally:
            probe_mod.MAX_FILE_BYTES = orig_limit

        # FIFO inside dist directory must be skipped safely without blocking
        if hasattr(os, "mkfifo"):
            fifo_dist = self.root / "fifo_dist"
            fifo_dist.mkdir()
            (fifo_dist / "index.html").write_text("<html></html>\n", encoding="utf-8")
            os.mkfifo(fifo_dist / "pipe.fifo")
            res_fifo = run_cli("dist", "--target", str(fifo_dist), "--json")
            self.assertEqual(res_fifo.returncode, 0, res_fifo.stdout)
            self.assertEqual(json.loads(res_fifo.stdout)["file_count"], 1)

    def test_session_ignores_nested_exit_code_in_command_output(self) -> None:
        transcript = self.root / "nested.jsonl"
        events = [
            {
                "step_index": 0,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "tool_calls": [
                    {"name": "run_command", "args": {"CommandLine": '"tail -n 2 other.jsonl"'}},
                    {"name": "read_file", "args": {"Path": '"/tmp/shot.png"'}},
                ],
            },
            {
                "step_index": 1,
                "type": "GENERIC",
                "status": "DONE",
                "media": [{"mime_type": "image/png", "uri": "/tmp/shot.png"}],
                "content": (
                    "Created At: 2026-12-31T17:29:17+08:00\n"
                    "Completed At: 2026-12-31T17:29:18+08:00\n"
                    "Command exited with code 0.\n\n"
                    "Command output:\n"
                    "90 GENERIC DONE Command exited with code 1. Traceback...\n"
                ),
            },
        ]
        transcript.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
        res = run_cli("session", "--input", str(transcript), "--json")
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["tool_failures"], 0)
        self.assertEqual(data["shell_probes"], 1)
        self.assertEqual(data["visual_checks"]["read_file_image_calls"], 1)
        self.assertEqual(data["visual_checks"]["media_items"], 1)
        self.assertEqual(data["shell_probe_verbs"]["tail"], 1)

    def test_help_lists_new_subcommands(self) -> None:
        res = run_cli("--help")
        self.assertEqual(res.returncode, 0)
        for token in ("verify", "log-tail", "scan", "dist", "ports", "tree", "session", "--json"):
            self.assertIn(token, res.stdout)

    def test_log_tail_extracts_errors_redacts_and_fails_on_error(self) -> None:
        home = str(Path.home())
        fake_sk = "sk-" + "a" * 24
        log_file = self.root / "app.log"
        lines = [f"INFO line {i}" for i in range(10)] + [
            f"ERROR failed to open {home}/secret.txt token={fake_sk}",
            "WARNING minor retry",
            "Traceback (most recent call last):",
            "FATAL unrecoverable crash",
            "INFO done",
        ]
        log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

        res_info = run_cli("log-tail", "--input", str(log_file), "--lines", "8", "--json")
        self.assertEqual(res_info.returncode, 0, res_info.stdout)
        data = json.loads(res_info.stdout)
        self.assertEqual(data["command"], "log-tail")
        self.assertEqual(data["status"], "pass")
        self.assertEqual(data["tail_lines"], 8)
        self.assertEqual(data["error_count"], 3)
        self.assertNotIn(home, res_info.stdout)
        self.assertNotIn(fake_sk, res_info.stdout)
        self.assertIn("$HOME/secret.txt", res_info.stdout)

        res_fail = run_cli("log-tail", "--input", str(log_file), "--lines", "8", "--fail-on-error", "--json")
        self.assertEqual(res_fail.returncode, 2)
        self.assertEqual(json.loads(res_fail.stdout)["status"], "fail")

    def test_log_tail_fail_closed_security(self) -> None:
        real = self.root / "real.log"
        real.write_text("ok\n", encoding="utf-8")
        link = self.root / "link.log"
        os.symlink(real, link)

        self.assertEqual(json.loads(run_cli("log-tail", "--input", str(link), "--json").stdout)["error_code"], "E_SYMLINK")
        self.assertEqual(
            json.loads(run_cli("log-tail", "--input", f"{self.root}/../real.log", "--json").stdout)["error_code"],
            "E_PATH_TRAVERSAL",
        )
        self.assertEqual(
            json.loads(run_cli("log-tail", "--input", str(real), "--lines", "0", "--json").stdout)["error_code"],
            "E_INVALID_ARGS",
        )
        if hasattr(os, "mkfifo"):
            fifo = self.root / "p.fifo"
            os.mkfifo(fifo)
            self.assertEqual(run_cli("log-tail", "--input", str(fifo), "--json").returncode, 1)

    def test_scan_builtin_detects_risks_and_redacts_secrets(self) -> None:
        src = self.root / "src"
        src.mkdir()
        fake_gh = "ghp_" + "A" * 24
        (src / "bad.py").write_text(
            f"import subprocess\nsubprocess.run('ls', shell=True)\nKEY = '{fake_gh}'\n",
            encoding="utf-8",
        )
        (src / "ui.js").write_text("el.innerHTML = userInput;\n", encoding="utf-8")
        fake_http = "http" + "://insecure.example-host.test/api"
        (src / "note.js").write_text(f"const url = '{fake_http}';\n", encoding="utf-8")
        (src / "skip.test.js").write_text("eval('1+1');\n", encoding="utf-8")

        res = run_cli(
            "scan",
            "--target",
            str(src),
            "--exclude",
            "*.test.js",
            "--fail-on",
            "high",
            "--json",
        )
        self.assertEqual(res.returncode, 2, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["command"], "scan")
        self.assertEqual(data["status"], "fail")
        self.assertEqual(data["source"], "builtin")
        rule_ids = {f["rule_id"] for f in data["findings"]}
        self.assertIn("SEC-SHELL-TRUE", rule_ids)
        self.assertIn("SEC-HARDCODED-SECRET", rule_ids)
        self.assertIn("SEC-DOM-XSS", rule_ids)
        self.assertIn("SEC-PLAIN-HTTP", rule_ids)
        self.assertNotIn("SEC-DYNAMIC-EVAL", rule_ids)
        self.assertNotIn(fake_gh, res.stdout)

        res_ok = run_cli("scan", "--target", str(src), "--fail-on", "none", "--json")
        self.assertEqual(res_ok.returncode, 0)
        self.assertEqual(json.loads(res_ok.stdout)["status"], "pass")

    def test_scan_ingests_security_static_scan_json(self) -> None:
        fake_tok = "sk-" + "b" * 24
        scan_json = self.root / "sec.json"
        scan_json.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "tool": "security-static-scan",
                    "status": "fail",
                    "files_scanned": 4,
                    "total_findings": 1,
                    "blocking_count": 1,
                    "counts_by_severity": {"high": 1, "medium": 0, "low": 0},
                    "counts_by_category": {"secret_log_leak": 1},
                    "findings": [
                        {
                            "rule_id": "SEC-SECRET-01",
                            "category": "secret_log_leak",
                            "severity": "high",
                            "file": f"{Path.home()}/repo/a.ts",
                            "line": 3,
                            "snippet": f"const k = '{fake_tok}'",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        res = run_cli("scan", "--scan-json", str(scan_json), "--fail-on", "high", "--json")
        self.assertEqual(res.returncode, 2, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["source"], "security-static-scan-json")
        self.assertEqual(data["blocking_count"], 1)
        self.assertNotIn(fake_tok, res.stdout)
        self.assertNotIn(str(Path.home()), res.stdout)

        res_bad = run_cli("scan", "--scan-json", str(self.root / "missing.json"), "--json")
        self.assertEqual(res_bad.returncode, 1)

    def test_test_count_parsers_all_runners(self) -> None:
        cases = [
            (
                "unittest",
                "...\n----------------------------------------------------------------------\nRan 17 tests in 0.042s\n\nOK (skipped=2)\n",
                15,
                0,
                2,
                17,
            ),
            (
                "unittest",
                "Ran 10 tests in 0.1s\n\nFAILED (failures=2, errors=1, skipped=1)\n",
                6,
                3,
                1,
                10,
            ),
            (
                "pytest",
                "====== 12 passed, 2 failed, 3 skipped, 1 error in 1.23s ======\n",
                12,
                3,
                3,
                18,
            ),
            (
                "vitest",
                "\x1b[32m Tests \x1b[39m 24 passed | 1 failed | 2 skipped (27)\n",
                24,
                1,
                2,
                27,
            ),
            (
                "jest",
                "Tests:       2 failed, 1 skipped, 15 passed, 18 total\n",
                15,
                2,
                1,
                18,
            ),
            (
                "node-test",
                "ℹ tests 14\nℹ pass 12\nℹ fail 1\nℹ skipped 1\n",
                12,
                1,
                1,
                14,
            ),
            (
                "cargo-test",
                (
                    "test result: ok. 8 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n"
                    "test result: FAILED. 3 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out\n"
                ),
                11,
                2,
                1,
                14,
            ),
        ]
        for expected_runner, sample, exp_pass, exp_fail, exp_skip, exp_total in cases:
            parsed = probe_mod.parse_test_counts(sample)
            self.assertEqual(parsed["runner"], expected_runner, sample)
            self.assertEqual(parsed["passed"], exp_pass, sample)
            self.assertEqual(parsed["failed"], exp_fail, sample)
            self.assertEqual(parsed["skipped"], exp_skip, sample)
            self.assertEqual(parsed["total"], exp_total, sample)

    def test_verify_unified_pass_and_fail(self) -> None:
        dist = self.root / "dist"
        dist.mkdir()
        (dist / "index.html").write_text("<html>ok</html>\n", encoding="utf-8")

        src = self.root / "src"
        src.mkdir()
        (src / "app.ts").write_text("export const ok = 1;\n", encoding="utf-8")

        log_file = self.root / "server.log"
        log_file.write_text("INFO server ready\nINFO request 200\n", encoding="utf-8")

        test_log = self.root / "test.log"
        test_log.write_text("Ran 5 tests in 0.01s\n\nOK\n", encoding="utf-8")

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        open_port = srv.getsockname()[1]
        try:
            res_ok = run_cli(
                "verify",
                "--cwd",
                str(self.root),
                "--typecheck-cmd",
                f"{sys.executable} -c 'print(\"typecheck ok\")'",
                "--test-log",
                str(test_log),
                "--dist-dir",
                str(dist),
                "--max-gzip-kb",
                "10",
                "--log",
                str(log_file),
                "--fail-on-log-error",
                "--ports",
                str(open_port),
                "--scan-dir",
                str(src),
                "--scan-fail-on",
                "high",
                "--json",
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stdout)
            data = json.loads(res_ok.stdout)
            self.assertEqual(data["command"], "verify")
            self.assertEqual(data["status"], "pass")
            self.assertEqual(data["failed_checks"], [])
            self.assertEqual(data["checks"]["tests"]["passed"], 5)
            self.assertEqual(data["checks"]["ports"]["open_ports"], [open_port])
            self.assertEqual(data["checks"]["scan"]["status"], "pass")
        finally:
            srv.close()

        log_file.write_text("INFO start\nERROR boom\n", encoding="utf-8")
        res_fail = run_cli(
            "verify",
            "--cwd",
            str(self.root),
            "--typecheck-cmd",
            f"{sys.executable} -c 'import sys; print(\"src/a.ts(1,1): error TS2322: bad\"); sys.exit(2)'",
            "--log",
            str(log_file),
            "--fail-on-log-error",
            "--json",
        )
        self.assertEqual(res_fail.returncode, 2, res_fail.stdout)
        fail_data = json.loads(res_fail.stdout)
        self.assertEqual(fail_data["status"], "fail")
        self.assertIn("typecheck", fail_data["failed_checks"])
        self.assertIn("log", fail_data["failed_checks"])
        self.assertEqual(fail_data["checks"]["typecheck"]["error_count"], 1)

    def test_verify_errors_and_timeout(self) -> None:
        res_empty = run_cli("verify", "--json")
        self.assertEqual(res_empty.returncode, 1)
        self.assertEqual(json.loads(res_empty.stdout)["error_code"], "E_INVALID_ARGS")

        link_cwd = self.root / "link_cwd"
        os.symlink(self.root, link_cwd)
        res_sym = run_cli("verify", "--cwd", str(link_cwd), "--dist-dir", str(self.root), "--json")
        self.assertEqual(res_sym.returncode, 1)
        self.assertEqual(json.loads(res_sym.stdout)["error_code"], "E_SYMLINK")

        res_to = run_cli(
            "verify",
            "--test-cmd",
            f"{sys.executable} -c 'import time; time.sleep(3)'",
            "--timeout-s",
            "1",
            "--json",
        )
        self.assertEqual(res_to.returncode, 1)
        self.assertEqual(json.loads(res_to.stdout)["error_code"], "E_TIMEOUT")

        res_missing = run_cli("verify", "--typecheck-cmd", "definitely-nonexistent-bin-xyz", "--json")
        self.assertEqual(res_missing.returncode, 1)
        self.assertEqual(json.loads(res_missing.stdout)["error_code"], "E_EXEC_ERROR")

        res_shell = run_cli(
            "verify",
            "--typecheck-cmd",
            f"{sys.executable} -c 'import sys; print(sys.argv[1])' 'ok;echo INJECTED'",
            "--json",
        )
        self.assertEqual(res_shell.returncode, 0, res_shell.stdout)
        tc = json.loads(res_shell.stdout)["checks"]["typecheck"]
        self.assertEqual(tc["status"], "pass")

    def test_verify_test_cmd_scan_json_and_symlink_escape(self) -> None:
        sec_json = self.root / "sec.json"
        sec_json.write_text(
            json.dumps(
                {
                    "tool": "security-static-scan",
                    "files_scanned": 2,
                    "total_findings": 0,
                    "counts_by_severity": {"high": 0, "medium": 0, "low": 0},
                    "findings": [],
                }
            ),
            encoding="utf-8",
        )
        res = run_cli(
            "verify",
            "--cwd",
            str(self.root),
            "--test-cmd",
            f"{sys.executable} -c 'print(\"Ran 3 tests in 0.01s\\n\\nOK\")'",
            "--scan-json",
            str(sec_json),
            "--json",
        )
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["checks"]["tests"]["passed"], 3)
        self.assertEqual(data["checks"]["scan"]["source"], "security-static-scan-json")

        # Symlink escaping scan root must fail-closed with E_SYMLINK
        outside = self.root / "outside.js"
        outside.write_text("export const x = 1;\n", encoding="utf-8")
        scan_dir = self.root / "scan_root"
        scan_dir.mkdir()
        os.symlink(outside, scan_dir / "escape.js")
        res_esc = run_cli("scan", "--target", str(scan_dir), "--json")
        self.assertEqual(res_esc.returncode, 1)
        self.assertEqual(json.loads(res_esc.stdout)["error_code"], "E_SYMLINK")

        # log-tail with --ports attaches open/closed port summary
        log_file = self.root / "srv.log"
        log_file.write_text("INFO booted\n", encoding="utf-8")
        tmp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tmp_sock.bind(("127.0.0.1", 0))
        closed_port = tmp_sock.getsockname()[1]
        tmp_sock.close()
        res_lp = run_cli("log-tail", "--input", str(log_file), "--ports", str(closed_port), "--json")
        self.assertEqual(res_lp.returncode, 0, res_lp.stdout)
        self.assertEqual(json.loads(res_lp.stdout)["ports"]["closed_ports"], [closed_port])


class TestTelemetrySubcommand(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def _today_file(self, subdir: Path) -> Path:
        from datetime import datetime, timezone
        name = datetime.now(timezone.utc).strftime("%Y-%m-%d") + ".jsonl"
        return subdir / name

    def test_telemetry_missing_dir_returns_no_data(self) -> None:
        missing = self.root / "does_not_exist"
        res = run_cli("telemetry", "--dir", str(missing), "--json")
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["command"], "telemetry")
        self.assertEqual(data["status"], "no_data")
        self.assertEqual(data["total_events"], 0)
        self.assertEqual(data["findings"], [])

    def test_telemetry_healthy_pass_and_malformed_lines(self) -> None:
        tdir = self.root / "telemetry"
        tdir.mkdir()
        now_ms = int(time.time() * 1000)
        lines = [
            json.dumps({"v": 1, "ts_ms": now_ms - 5000, "trace_id": "t1", "source": "ios", "kind": "session.open", "level": "info", "duration_ms": 120}),
            json.dumps({"v": 1, "ts_ms": now_ms - 4000, "trace_id": "t2", "source": "ios", "kind": "session.open", "level": "info", "duration_ms": 240}),
            json.dumps({"v": 1, "ts_ms": now_ms - 3000, "trace_id": "t3", "source": "hostd", "kind": "mem.sample", "level": "info", "value": 128.5}),
            json.dumps({"v": 1, "ts_ms": now_ms - 2000, "trace_id": "t4", "source": "cli", "kind": "ui.hitch", "level": "warn", "duration_ms": 40, "extra": {"screen": "ChatView"}}),
            "{not-valid-json",
            json.dumps(["not", "a", "dict"]),
            "",
        ]
        self._today_file(tdir).write_text("\n".join(lines) + "\n", encoding="utf-8")
        res = run_cli("telemetry", "--dir", str(tdir), "--fail-on", "p2", "--json")
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["total_events"], 4)
        self.assertEqual(data["parse_errors"], 2)
        self.assertEqual(data["open_p50_ms"], 120.0)
        self.assertEqual(data["open_p95_ms"], 240.0)
        self.assertEqual(data["mem_peak_mb"], 128.5)
        self.assertEqual(data["hitch_count"], 1)
        self.assertEqual(data["hitches_by_screen"], {"ChatView": 1})
        self.assertEqual(data["findings"], [])

    def test_telemetry_detects_all_anomalies_and_fail_on(self) -> None:
        tdir = self.root / "telemetry_anom"
        tdir.mkdir()
        now_ms = int(time.time() * 1000)
        events = [
            {"v": 1, "ts_ms": now_ms - 10000, "source": "ios", "kind": "crash.mx", "level": "error", "code": "EXC_BAD_ACCESS"},
            {"v": 1, "ts_ms": now_ms - 9500, "source": "ios", "kind": "ui.hitch", "level": "warn", "duration_ms": 310, "extra": {"screen": "Feed"}},
            {"v": 1, "ts_ms": now_ms - 9000, "source": "ios", "kind": "session.open", "level": "info", "duration_ms": 950},
            {"v": 1, "ts_ms": now_ms - 8500, "source": "hostd", "kind": "mem.sample", "level": "warn", "bytes": 400 * 1024 * 1024},
        ]
        # 5 net.disconnect events within 60s -> RECONNECT_STORM
        for i in range(5):
            events.append({"v": 1, "ts_ms": now_ms - 5000 + i * 1000, "source": "ios", "kind": "net.disconnect", "level": "error", "code": "E_CONN_RESET"})
        # 10 total error events out of ~14 -> SILENT_ERROR_SPIKE
        for i in range(4):
            events.append({"v": 1, "ts_ms": now_ms - 3000 + i * 100, "source": "web", "kind": "net.http_err", "level": "error", "status": 502, "code": "BAD_GATEWAY"})

        self._today_file(tdir).write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

        res_p0 = run_cli("telemetry", "--dir", str(tdir), "--fail-on", "p0", "--json")
        self.assertEqual(res_p0.returncode, 2, res_p0.stdout)
        data = json.loads(res_p0.stdout)
        self.assertEqual(data["status"], "anomaly")
        rules = {f["rule"]: f["severity"] for f in data["findings"]}
        self.assertEqual(rules["CRASH_OR_HANG_DETECTED"], "P0")
        self.assertEqual(rules["HITCH_STORM"], "P1")
        self.assertEqual(rules["SLOW_SESSION_OPEN"], "P1")
        self.assertEqual(rules["HIGH_MEMORY_FOOTPRINT"], "P1")
        self.assertEqual(rules["RECONNECT_STORM"], "P1")
        self.assertEqual(rules["SILENT_ERROR_SPIKE"], "P2")
        self.assertGreaterEqual(data["mem_peak_mb"], 400.0)
        self.assertGreaterEqual(data["error_rate"], 0.05)

        res_none = run_cli("telemetry", "--dir", str(tdir), "--fail-on", "none", "--json")
        self.assertEqual(res_none.returncode, 0, res_none.stdout)

    def test_telemetry_trace_correlation_filters_and_redacts(self) -> None:
        fpath = self.root / "single.jsonl"
        now_ms = int(time.time() * 1000)
        fake_tok = "sk-" + "testsecretvalue123456"
        fake_home = "/Users" + "/alice"
        events = [
            {"v": 1, "ts_ms": now_ms - 2000, "trace_id": "tr-abc", "source": "ios", "kind": "net.connect", "level": "info", "transport": "lan", "extra": {"token": fake_tok}},
            {"v": 1, "ts_ms": now_ms - 1000, "trace_id": "tr-abc", "source": "hostd", "kind": "session.open", "level": "info", "duration_ms": 55, "extra": {"path": fake_home + "/secret"}},
            {"v": 1, "ts_ms": now_ms - 500, "trace_id": "tr-other", "source": "cli", "kind": "error.app", "level": "error", "code": "E_OTHER"},
        ]
        fpath.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

        res = run_cli("telemetry", "--input", str(fpath), "--trace-id", "tr-abc", "--json")
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["total_events"], 2)
        self.assertEqual(len(data["trace_spans"]), 2)
        self.assertEqual(data["trace_spans"][0]["source"], "ios")
        self.assertNotIn(fake_tok, res.stdout)
        self.assertNotIn(fake_home, res.stdout)

    def test_telemetry_rejects_symlink_and_traversal(self) -> None:
        res_trav = run_cli("telemetry", "--dir", str(self.root / ".." / "x"), "--json")
        self.assertEqual(res_trav.returncode, 1)
        self.assertEqual(json.loads(res_trav.stdout)["error_code"], "E_PATH_TRAVERSAL")

        real_dir = self.root / "real"
        real_dir.mkdir()
        link_dir = self.root / "link"
        os.symlink(real_dir, link_dir)
        res_sym = run_cli("telemetry", "--dir", str(link_dir), "--json")
        self.assertEqual(res_sym.returncode, 1)
        self.assertEqual(json.loads(res_sym.stdout)["error_code"], "E_SYMLINK")


class TestHangGateCommand(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_hang_gate_pass_jsonl(self) -> None:
        fpath = self.root / "clean.jsonl"
        now_ms = int(time.time() * 1000)
        events = [
            {"v": 1, "ts_ms": now_ms - 4000, "source": "ios", "kind": "ui.hitch", "duration_ms": 120.0},
            {"v": 1, "ts_ms": now_ms - 3000, "source": "ios", "kind": "history.prepend", "duration_ms": 22.5, "extra": {"delta_mb": 14.0}},
            {"v": 1, "ts_ms": now_ms - 2000, "source": "ios", "kind": "mem.sample", "value": 100.0},
            {"v": 1, "ts_ms": now_ms - 1000, "source": "ios", "kind": "mem.sample", "value": 135.0},
        ]
        fpath.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
        res = run_cli("hang-gate", "--input", str(fpath), "--max-hang-ms", "250", "--max-delta-mb", "60", "--json")
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["command"], "hang-gate")
        self.assertTrue(data["ok"])
        self.assertEqual(data["status"], "pass")
        self.assertEqual(data["hang_count"], 0)
        self.assertEqual(data["p95_hang_ms"], 120.0)
        self.assertEqual(data["max_hang_ms"], 120.0)
        self.assertEqual(data["max_delta_mb"], 35.0)
        self.assertEqual(data["violations"], [])

    def test_hang_gate_fails_on_hang_mx_and_long_hitch_and_memory_spike(self) -> None:
        fpath = self.root / "bad_envelope.json"
        now_ms = int(time.time() * 1000)
        fake_tok = "sk-" + "supersecret9876543210"
        payload = {
            "events": [
                {"v": 1, "ts_ms": now_ms - 5000, "source": "ios", "kind": "hang.mx", "level": "error", "duration_ms": 480.0, "extra": {"note": fake_tok}},
                {"v": 1, "ts_ms": now_ms - 4000, "source": "ios", "kind": "ui.hitch", "level": "warn", "duration_ms": 265.0},
                {"v": 1, "ts_ms": now_ms - 3000, "source": "ios", "kind": "chat_exit", "level": "info", "extra": {"delta_mb": 64.5}},
            ]
        }
        fpath.write_text(json.dumps(payload), encoding="utf-8")
        res = run_cli("hang-gate", "--input", str(fpath), "--max-hang-ms", "250", "--max-delta-mb", "60", "--json")
        self.assertEqual(res.returncode, 2, res.stdout)
        data = json.loads(res.stdout)
        self.assertFalse(data["ok"])
        self.assertEqual(data["status"], "fail")
        self.assertEqual(data["hang_count"], 2)
        self.assertEqual(data["hang_mx_count"], 1)
        self.assertEqual(data["hitch_hang_count"], 1)
        self.assertEqual(data["max_hang_ms"], 480.0)
        self.assertEqual(data["p95_hang_ms"], 480.0)
        self.assertEqual(data["max_delta_mb"], 64.5)
        rule_ids = {v["rule_id"] for v in data["violations"]}
        self.assertIn("HANG_MX_DETECTED", rule_ids)
        self.assertIn("HANG_DURATION_EXCEEDED", rule_ids)
        self.assertIn("MEMORY_SPIKE_EXCEEDED", rule_ids)
        self.assertNotIn(fake_tok, res.stdout)

    def test_hang_gate_json_array_and_exact_threshold_boundaries(self) -> None:
        fpath = self.root / "boundary.json"
        now_ms = int(time.time() * 1000)
        events = [
            {"v": 1, "ts_ms": now_ms - 2000, "source": "ios", "kind": "ui.hitch", "duration_ms": 250.0},
            {"v": 1, "ts_ms": now_ms - 1000, "source": "ios", "kind": "mem.delta", "delta_bytes": 60 * 1024 * 1024},
        ]
        fpath.write_text(json.dumps(events), encoding="utf-8")
        res = run_cli("hang-gate", "--input", str(fpath), "--json")
        self.assertEqual(res.returncode, 2, res.stdout)
        data = json.loads(res.stdout)
        self.assertFalse(data["ok"])
        self.assertEqual(data["hang_count"], 1)
        self.assertEqual(data["max_delta_mb"], 60.0)

    def test_hang_gate_custom_thresholds_and_source_filter(self) -> None:
        fpath = self.root / "custom.jsonl"
        now_ms = int(time.time() * 1000)
        events = [
            {"v": 1, "ts_ms": now_ms - 3000, "source": "hostd", "kind": "hang.mx", "duration_ms": 999.0},
            {"v": 1, "ts_ms": now_ms - 2000, "source": "ios", "kind": "ui.hitch", "duration_ms": 180.0},
            {"v": 1, "ts_ms": now_ms - 1000, "source": "ios", "kind": "chat_exit", "extra": {"delta_mb": 42.0}},
        ]
        fpath.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
        # Filtering to ios ignores hostd hang.mx, passes default thresholds
        res_ok = run_cli("hang-gate", "--input", str(fpath), "--source", "ios", "--json")
        self.assertEqual(res_ok.returncode, 0, res_ok.stdout)
        # Tightening thresholds fails ios
        res_fail = run_cli(
            "hang-gate", "--input", str(fpath), "--source", "ios",
            "--max-hang-ms", "150", "--max-delta-mb", "40", "--json",
        )
        self.assertEqual(res_fail.returncode, 2, res_fail.stdout)
        data = json.loads(res_fail.stdout)
        self.assertEqual(data["hang_count"], 1)
        self.assertEqual(data["max_delta_mb"], 42.0)

    def test_hang_gate_rejects_bad_paths_and_malformed_json(self) -> None:
        res_trav = run_cli("hang-gate", "--input", str(self.root / ".." / "x.jsonl"), "--json")
        self.assertEqual(res_trav.returncode, 1)
        self.assertEqual(json.loads(res_trav.stdout)["error_code"], "E_PATH_TRAVERSAL")

        real = self.root / "real.jsonl"
        real.write_text("{}\n", encoding="utf-8")
        sym = self.root / "sym.jsonl"
        os.symlink(real, sym)
        res_sym = run_cli("hang-gate", "--input", str(sym), "--json")
        self.assertEqual(res_sym.returncode, 1)
        self.assertEqual(json.loads(res_sym.stdout)["error_code"], "E_SYMLINK")

        bad = self.root / "broken.json"
        bad.write_text("{not-json", encoding="utf-8")
        res_bad = run_cli("hang-gate", "--input", str(bad), "--json")
        self.assertEqual(res_bad.returncode, 1)
        self.assertEqual(json.loads(res_bad.stdout)["error_code"], "E_INVALID_JSON")


if __name__ == "__main__":
    unittest.main()
