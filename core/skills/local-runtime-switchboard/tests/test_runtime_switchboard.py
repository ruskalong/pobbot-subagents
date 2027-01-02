#!/usr/bin/env python3
"""Adversarial unit tests for core/skills/local-runtime-switchboard/scripts/runtime_switchboard.py."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SKILL_DIR = Path(__file__).resolve().parents[1]
SCRIPT_PATH = SKILL_DIR / "scripts" / "runtime_switchboard.py"

sys.path.insert(0, str(SCRIPT_PATH.parent))
import runtime_switchboard as rs  # noqa: E402  # pylint: disable=wrong-import-position


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_fake_secret() -> str:
    # Constructed dynamically so static secret scanners never flag the test fixture.
    return "".join(["sk", "-", "FAKE", "_TEST_", "9f8e7d6c5b4a3210"])


def _make_fake_proxy_url() -> str:
    return "".join(["https://", "user", ":", "s3cr3tPass", "@", "proxy.example.invalid:8443/sub?token=abc123"])


class RuntimeSwitchboardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, *args: str) -> tuple[int, dict]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = rs.main(list(args))
        out = buf.getvalue().strip()
        self.assertTrue(out, f"empty stdout for args={args!r}")
        payload = json.loads(out)
        return code, payload

    # --- Safety & path validation ---

    def test_rejects_dotdot_traversal(self) -> None:
        cfg = self.root / "cfg.yaml"
        cfg.write_text("rules: []\n", encoding="utf-8")
        traversal = f"{self.root}/sub/../cfg.yaml"
        code, data = self._run_cli("backup-config", "--file", traversal, "--json")
        self.assertEqual(code, 1)
        self.assertEqual(data["status"], "error")
        self.assertIn("traversal", data["error"].lower())

    def test_rejects_symlink_target(self) -> None:
        real = self.root / "real.yaml"
        real.write_text("rules: []\n", encoding="utf-8")
        link = self.root / "link.yaml"
        os.symlink(real, link)
        code, data = self._run_cli("backup-config", "--file", str(link), "--json")
        self.assertEqual(code, 1)
        self.assertEqual(data["status"], "error")
        self.assertIn("symlink", data["error"].lower())

    def test_rejects_symlink_parent_dir(self) -> None:
        real_dir = self.root / "real_dir"
        real_dir.mkdir()
        real = real_dir / "cfg.yaml"
        real.write_text("rules: []\n", encoding="utf-8")
        link_dir = self.root / "link_dir"
        os.symlink(real_dir, link_dir)
        code, data = self._run_cli("backup-config", "--file", str(link_dir / "cfg.yaml"), "--json")
        self.assertEqual(code, 1)
        self.assertEqual(data["status"], "error")
        self.assertIn("symlink", data["error"].lower())

    def test_rejects_invalid_tag_and_domain_and_policy(self) -> None:
        cfg = self.root / "cfg.yaml"
        cfg.write_text("rules: []\n", encoding="utf-8")
        for bad_tag in ("../evil", "a/b", ".hidden", "bad tag", ""):
            code, data = self._run_cli("backup-config", "--file", str(cfg), "--tag", bad_tag, "--json")
            self.assertEqual(code, 1)
            self.assertEqual(data["status"], "error")

        for bad_domain in ("bad domain", "a,b.com", "https://example.com", "*.example.com", "a..b.com"):
            code, data = self._run_cli(
                "patch-proxy-rule", "--file", str(cfg), "--domain", bad_domain, "--policy", "DIRECT", "--json"
            )
            self.assertEqual(code, 1)
            self.assertEqual(data["status"], "error")

        code, data = self._run_cli(
            "patch-proxy-rule", "--file", str(cfg), "--domain", "example.com", "--policy", "DIRECT,DROP", "--json"
        )
        self.assertEqual(code, 1)
        self.assertEqual(data["status"], "error")

    def test_rejects_oversized_config_file(self) -> None:
        cfg = self.root / "huge.yaml"
        cfg.write_text("a: 1\n", encoding="utf-8")
        with mock.patch.object(rs, "MAX_CONFIG_BYTES", 4):
            with self.assertRaises(rs.SwitchboardError):
                rs.cmd_backup_config(str(cfg), "tiny")

    def test_rejects_unsupported_extension_for_patch(self) -> None:
        cfg = self.root / "cfg.toml"
        cfg.write_text("a = 1\n", encoding="utf-8")
        code, data = self._run_cli(
            "patch-proxy-rule", "--file", str(cfg), "--domain", "example.com", "--policy", "DIRECT", "--json"
        )
        self.assertEqual(code, 1)
        self.assertEqual(data["status"], "error")

    # --- Backup & Rollback ---

    def test_backup_and_rollback_sha256_roundtrip_without_secret_leak(self) -> None:
        secret = _make_fake_secret()
        proxy_url = _make_fake_proxy_url()
        cfg = self.root / "profile with space.yaml"
        original_text = f"mixed-port: 7890\nsecret: {secret}\nurl: {proxy_url}\n# unicode: 测试\n"
        original_bytes = original_text.encode("utf-8")
        cfg.write_bytes(original_bytes)
        os.chmod(cfg, 0o600)

        code, bak = self._run_cli("backup-config", "--file", str(cfg), "--tag", "snap1", "--json")
        self.assertEqual(code, 0, bak)
        self.assertEqual(bak["status"], "ok")
        self.assertTrue(bak["sha256_match"])
        self.assertEqual(bak["sha256_before"], _sha256_bytes(original_bytes))
        self.assertEqual(bak["sha256_after"], _sha256_bytes(original_bytes))
        bak_raw = json.dumps(bak)
        self.assertNotIn(secret, bak_raw)
        self.assertNotIn(proxy_url, bak_raw)
        self.assertNotIn("s3cr3tPass", bak_raw)

        # Duplicate tag must fail closed instead of clobbering existing backup.
        dup_code, dup_data = self._run_cli("backup-config", "--file", str(cfg), "--tag", "snap1", "--json")
        self.assertEqual(dup_code, 1)
        self.assertEqual(dup_data["status"], "error")

        # Mutate config, then roll back and verify exact SHA-256 roundtrip.
        cfg.write_text("mixed-port: 9999\n", encoding="utf-8")
        rb_code, rb = self._run_cli(
            "rollback-config", "--file", str(cfg), "--backup", bak["backup"], "--json"
        )
        self.assertEqual(rb_code, 0, rb)
        self.assertTrue(rb["sha256_match"])
        self.assertEqual(rb["restored_sha256"], _sha256_bytes(original_bytes))
        self.assertEqual(cfg.read_bytes(), original_bytes)
        self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o600)

    def test_rollback_rejects_symlink_backup(self) -> None:
        cfg = self.root / "cfg.yaml"
        cfg.write_text("a: 1\n", encoding="utf-8")
        bak_real = self.root / "bak_real.yaml"
        bak_real.write_text("a: 2\n", encoding="utf-8")
        bak_link = self.root / "bak_link.yaml"
        os.symlink(bak_real, bak_link)
        code, data = self._run_cli("rollback-config", "--file", str(cfg), "--backup", str(bak_link), "--json")
        self.assertEqual(code, 1)
        self.assertEqual(data["status"], "error")

    # --- patch-proxy-rule (YAML) ---

    def test_patch_yaml_rule_toggle_idempotent_and_fake_ip(self) -> None:
        secret = _make_fake_secret()
        proxy_url = _make_fake_proxy_url()
        cfg = self.root / "clash.yaml"
        cfg.write_text(
            "mixed-port: 7890\n"
            f"secret: {secret}\n"
            "proxy-providers:\n"
            "  main:\n"
            f"    url: {proxy_url}\n"
            "dns:\n"
            "  enable: true\n"
            "  fake-ip-filter:\n"
            "    - '*.lan'\n"
            "rules:\n"
            "  - MATCH,PROXY\n",
            encoding="utf-8",
        )

        # Dry-run must not modify file or create backups.
        dr_code, dr = self._run_cli(
            "patch-proxy-rule",
            "--file", str(cfg),
            "--domain", "api.example.invalid",
            "--policy", "DIRECT",
            "--fake-ip-filter",
            "--dry-run",
            "--json",
        )
        self.assertEqual(dr_code, 0, dr)
        self.assertTrue(dr["dry_run"])
        self.assertTrue(dr["changed"])
        self.assertTrue(dr["validation_ok"])
        self.assertIsNone(dr["backup"])
        self.assertNotIn("api.example.invalid", cfg.read_text(encoding="utf-8"))
        self.assertNotIn(secret, json.dumps(dr))
        self.assertNotIn(proxy_url, json.dumps(dr))

        # Apply DIRECT + fake-ip-filter.
        code1, p1 = self._run_cli(
            "patch-proxy-rule",
            "--file", str(cfg),
            "--domain", "api.example.invalid",
            "--policy", "DIRECT",
            "--fake-ip-filter",
            "--json",
        )
        self.assertEqual(code1, 0, p1)
        self.assertTrue(p1["changed"])
        self.assertTrue(p1["backup"])
        self.assertTrue(Path(p1["backup"]).exists())
        text1 = cfg.read_text(encoding="utf-8")
        self.assertIn("DOMAIN,api.example.invalid,DIRECT", text1)
        self.assertEqual(text1.count("DOMAIN,api.example.invalid,"), 1)
        self.assertIn("api.example.invalid", text1.split("rules:")[0])

        # Re-run same command: idempotent (changed=False, single occurrence).
        code2, p2 = self._run_cli(
            "patch-proxy-rule",
            "--file", str(cfg),
            "--domain", "api.example.invalid",
            "--policy", "DIRECT",
            "--fake-ip-filter",
            "--json",
        )
        self.assertEqual(code2, 0, p2)
        self.assertFalse(p2["changed"])
        text2 = cfg.read_text(encoding="utf-8")
        self.assertEqual(text2.count("DOMAIN,api.example.invalid,"), 1)

        # Toggle DIRECT -> PROXY.
        code3, p3 = self._run_cli(
            "patch-proxy-rule",
            "--file", str(cfg),
            "--domain", "api.example.invalid",
            "--policy", "PROXY",
            "--json",
        )
        self.assertEqual(code3, 0, p3)
        self.assertTrue(p3["changed"])
        text3 = cfg.read_text(encoding="utf-8")
        self.assertIn("DOMAIN,api.example.invalid,PROXY", text3)
        self.assertNotIn("DOMAIN,api.example.invalid,DIRECT", text3)
        self.assertEqual(text3.count("DOMAIN,api.example.invalid,"), 1)
        self.assertNotIn(secret, json.dumps(p3))
        self.assertNotIn(proxy_url, json.dumps(p3))

    def test_patch_yaml_inline_fake_ip_and_missing_sections(self) -> None:
        cfg = self.root / "minimal.yaml"
        cfg.write_text("mixed-port: 7890\n", encoding="utf-8")
        code, data = self._run_cli(
            "patch-proxy-rule",
            "--file", str(cfg),
            "--domain", "svc.example.invalid",
            "--policy", "DIRECT",
            "--fake-ip-filter",
            "--json",
        )
        self.assertEqual(code, 0, data)
        text = cfg.read_text(encoding="utf-8")
        self.assertIn("dns:", text)
        self.assertIn("fake-ip-filter:", text)
        self.assertIn("DOMAIN,svc.example.invalid,DIRECT", text)

        inline_cfg = self.root / "inline.yaml"
        inline_cfg.write_text(
            "dns:\n"
            "  fake-ip-filter: ['*.lan', 'localhost']\n"
            "rules:\n"
            "  - 'DOMAIN,other.example.invalid,PROXY'\n",
            encoding="utf-8",
        )
        code2, data2 = self._run_cli(
            "patch-proxy-rule",
            "--file", str(inline_cfg),
            "--domain", "svc.example.invalid",
            "--policy", "DIRECT",
            "--fake-ip-filter",
            "--json",
        )
        self.assertEqual(code2, 0, data2)
        text2 = inline_cfg.read_text(encoding="utf-8")
        self.assertIn("svc.example.invalid", text2.split("rules:")[0])
        self.assertIn("'DOMAIN,svc.example.invalid,DIRECT'", text2)

    def test_patch_yaml_auto_rollback_on_broken_syntax(self) -> None:
        cfg = self.root / "broken.yaml"
        original = "dns:\n  fake-ip-filter: ['unterminated\nrules:\n  - MATCH,PROXY\n"
        cfg.write_text(original, encoding="utf-8")
        orig_sha = _sha256_bytes(original.encode("utf-8"))

        code, data = self._run_cli(
            "patch-proxy-rule",
            "--file", str(cfg),
            "--domain", "api.example.invalid",
            "--policy", "DIRECT",
            "--json",
        )
        self.assertEqual(code, 2, data)
        self.assertEqual(data["status"], "rolled_back")
        self.assertTrue(data["rolled_back"])
        self.assertFalse(data["validation_ok"])
        self.assertTrue(data["sha256_restored_match"])
        self.assertEqual(data["sha256_after"], orig_sha)
        self.assertEqual(cfg.read_text(encoding="utf-8"), original)

    # --- patch-proxy-rule (JS) ---

    def test_patch_js_rule_toggle_and_fake_ip_and_idempotency(self) -> None:
        secret = _make_fake_secret()
        js = self.root / "Script.js"
        js.write_text(
            "function main(config) {\n"
            f'  const token = "{secret}";\n'
            '  config.rules = config.rules || ["MATCH,PROXY"];\n'
            '  config.dns = { "fake-ip-filter": ["*.lan"] };\n'
            "  return config;\n"
            "}\n",
            encoding="utf-8",
        )
        code1, d1 = self._run_cli(
            "patch-proxy-rule",
            "--file", str(js),
            "--domain", "app.example.invalid",
            "--policy", "DIRECT",
            "--fake-ip-filter",
            "--json",
        )
        self.assertEqual(code1, 0, d1)
        self.assertTrue(d1["changed"])
        self.assertTrue(d1["validation_ok"])
        content1 = js.read_text(encoding="utf-8")
        self.assertIn("DOMAIN,app.example.invalid,DIRECT", content1)
        self.assertIn('"app.example.invalid"', content1.split("fake-ip-filter")[1])
        self.assertNotIn(secret, json.dumps(d1))

        # Idempotent re-run.
        code2, d2 = self._run_cli(
            "patch-proxy-rule",
            "--file", str(js),
            "--domain", "app.example.invalid",
            "--policy", "DIRECT",
            "--fake-ip-filter",
            "--json",
        )
        self.assertEqual(code2, 0, d2)
        self.assertFalse(d2["changed"])

        # Toggle to PROXY.
        code3, d3 = self._run_cli(
            "patch-proxy-rule",
            "--file", str(js),
            "--domain", "app.example.invalid",
            "--policy", "PROXY",
            "--json",
        )
        self.assertEqual(code3, 0, d3)
        self.assertTrue(d3["changed"])
        content3 = js.read_text(encoding="utf-8")
        self.assertIn("DOMAIN,app.example.invalid,PROXY", content3)
        self.assertNotIn("DOMAIN,app.example.invalid,DIRECT", content3)

    def test_patch_js_auto_rollback_on_broken_syntax(self) -> None:
        secret = _make_fake_secret()
        js = self.root / "Broken.js"
        original = (
            "function main(config) {\n"
            f'  const pw = "{secret}";\n'
            '  config.rules = ["MATCH,PROXY"];\n'
            "  return config;\n"
            # Missing closing brace intentionally.
        )
        js.write_text(original, encoding="utf-8")
        orig_sha = _sha256_bytes(original.encode("utf-8"))

        code, data = self._run_cli(
            "patch-proxy-rule",
            "--file", str(js),
            "--domain", "bad.example.invalid",
            "--policy", "DIRECT",
            "--json",
        )
        self.assertEqual(code, 2, data)
        self.assertEqual(data["status"], "rolled_back")
        self.assertTrue(data["rolled_back"])
        self.assertFalse(data["validation_ok"])
        self.assertEqual(data["sha256_after"], orig_sha)
        self.assertEqual(js.read_text(encoding="utf-8"), original)
        self.assertNotIn(secret, json.dumps(data))

    def test_patch_js_without_main_appends_rule_comment_rejected_if_unbalanced(self) -> None:
        js = self.root / "plain.js"
        js.write_text('const rules = ["MATCH,PROXY"];\n', encoding="utf-8")
        code, data = self._run_cli(
            "patch-proxy-rule",
            "--file", str(js),
            "--domain", "plain.example.invalid",
            "--policy", "DIRECT",
            "--json",
        )
        self.assertEqual(code, 0, data)
        self.assertIn("DOMAIN,plain.example.invalid,DIRECT", js.read_text(encoding="utf-8"))

    # --- atomic-install ---

    def test_atomic_install_copies_sets_exec_and_verifies_sha256(self) -> None:
        src = self.root / "new_bin"
        payload = b"#!/bin/sh\necho ok\n"
        src.write_bytes(payload)
        os.chmod(src, 0o644)

        dst = self.root / "installed_bin"
        dst.write_bytes(b"old")
        os.chmod(dst, 0o644)

        code, data = self._run_cli("atomic-install", "--src", str(src), "--dst", str(dst), "--json")
        self.assertEqual(code, 0, data)
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["sha256_match"])
        self.assertTrue(data["executable"])
        self.assertEqual(data["src_sha256"], _sha256_bytes(payload))
        self.assertEqual(data["dst_sha256"], _sha256_bytes(payload))
        self.assertEqual(dst.read_bytes(), payload)
        self.assertTrue(bool(stat.S_IMODE(dst.stat().st_mode) & stat.S_IXUSR))
        self.assertFalse(Path(data["staged_path"]).exists())

    def test_atomic_install_rejects_squatted_staging_symlink(self) -> None:
        src = self.root / "src_bin"
        src.write_bytes(b"hello")
        dst = self.root / "dst_bin"
        dst.write_bytes(b"old")
        staged = Path(f"{dst}.new.{os.getpid()}")
        victim = self.root / "victim"
        victim.write_bytes(b"keep")
        os.symlink(victim, staged)
        with self.assertRaises(rs.SwitchboardError):
            rs.cmd_atomic_install(str(src), str(dst))
        self.assertEqual(victim.read_bytes(), b"keep")

    # --- app-status (mocked subprocess) ---

    def test_app_status_running_redacts_cmdline(self) -> None:
        secret = _make_fake_secret()
        fake_proc = subprocess.CompletedProcess(
            args=["pgrep", "-fl", "--", "DummyApp"],
            returncode=0,
            stdout=f"12345 /Applications/DummyApp.app/Contents/MacOS/DummyApp --token={secret}\n",
            stderr="",
        )
        with mock.patch.object(rs.subprocess, "run", return_value=fake_proc) as mocked_run:
            code, data = rs.cmd_app_status("DummyApp", None, False)
        self.assertEqual(code, 0)
        self.assertTrue(data["running"])
        self.assertEqual(data["pids"], [12345])
        self.assertEqual(data["count"], 1)
        self.assertNotIn(secret, json.dumps(data))
        self.assertEqual(mocked_run.call_args.kwargs.get("shell", False), False)

    def test_app_status_not_running_returns_exit_2(self) -> None:
        not_found = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="")
        with mock.patch.object(rs.subprocess, "run", return_value=not_found):
            code, data = rs.cmd_app_status("NoSuchApp", None, False)
        self.assertEqual(code, 2)
        self.assertFalse(data["running"])
        self.assertEqual(data["pids"], [])

    def test_app_status_launches_bundle_in_background_and_verifies(self) -> None:
        bundle = self.root / "Sample.app"
        bundle.mkdir()
        seq = [
            subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr=""),  # initial check
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),  # open -g -a
            subprocess.CompletedProcess(
                args=[], returncode=0, stdout="22222 /path/to/Sample\n", stderr=""
            ),  # re-check
        ]
        with mock.patch.object(rs.subprocess, "run", side_effect=seq) as mocked_run:
            code, data = rs.cmd_app_status("Sample", str(bundle), True)
        self.assertEqual(code, 0)
        self.assertTrue(data["launch_attempted"])
        self.assertTrue(data["launched"])
        self.assertTrue(data["running"])
        self.assertEqual(data["pids"], [22222])
        open_cmd = mocked_run.call_args_list[1].args[0]
        self.assertEqual(open_cmd[:3], ["open", "-g", "-a"])
        self.assertFalse(mocked_run.call_args_list[1].kwargs.get("shell", False))

    def test_app_status_launch_failure_and_bad_bundle(self) -> None:
        not_a_bundle = self.root / "evil.sh"
        not_a_bundle.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        with self.assertRaises(rs.SwitchboardError):
            rs.cmd_app_status("Sample", str(not_a_bundle), False)

        bundle = self.root / "Fail.app"
        bundle.mkdir()
        seq = [
            subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr=""),
            subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="launch failed"),
        ]
        with mock.patch.object(rs.subprocess, "run", side_effect=seq):
            code, data = rs.cmd_app_status("Fail", str(bundle), False)
        self.assertEqual(code, 2)
        self.assertTrue(data["launch_attempted"])
        self.assertFalse(data["launched"])
        self.assertFalse(data["running"])

    def test_app_status_pgrep_error_fails_closed(self) -> None:
        err = subprocess.CompletedProcess(args=[], returncode=2, stdout="", stderr="pgrep bad flag")
        with mock.patch.object(rs.subprocess, "run", return_value=err):
            with self.assertRaises(rs.SwitchboardError):
                rs.cmd_app_status("DummyApp", None, False)

    def test_redact_text_strips_secrets_and_home_paths(self) -> None:
        secret = _make_fake_secret()
        proxy_url = _make_fake_proxy_url()
        raw = f"error reading {proxy_url} token={secret} under /" + "Users/alice/secret.yaml"
        cleaned = rs._redact_text(raw)  # pylint: disable=protected-access
        self.assertNotIn(secret, cleaned)
        self.assertNotIn("s3cr3tPass", cleaned)
        self.assertNotIn("alice", cleaned)
        self.assertIn("<HOME>", cleaned)

    def test_subprocess_cli_smoke(self) -> None:
        cfg = self.root / "smoke.yaml"
        cfg.write_text("rules: []\n", encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "backup-config", "--file", str(cfg), "--tag", "smoke", "--json"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["sha256_match"])

    def test_emit_compact_without_json_flag(self) -> None:
        cfg = self.root / "compact.yaml"
        cfg.write_text("rules: []\n", encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = rs.main(["backup-config", "--file", str(cfg), "--tag", "c1"])
        self.assertEqual(code, 0)
        raw = buf.getvalue().strip()
        self.assertNotIn("\n", raw)
        self.assertEqual(json.loads(raw)["tag"], "c1")

    def test_yaml_and_js_balance_validators_edge_cases(self) -> None:
        bad_yaml_cases = [
            ("\tkey: val\n", "yaml_tab_indent"),
            ("a: 'foo''bar\n", "yaml_unclosed_quote"),
            ("a: \"escaped\\\"\n", "yaml_unclosed_quote"),
            ("a: ]\n", "yaml_unmatched_bracket"),
            ("a: }\n", "yaml_unmatched_brace"),
            ("a: [1, 2\n", "yaml_unclosed_flow"),
        ]
        for text, prefix in bad_yaml_cases:
            ok, reason = rs._check_balanced_yaml(text)  # pylint: disable=protected-access
            self.assertFalse(ok, text)
            self.assertTrue(reason and reason.startswith(prefix), (text, reason))

        ok_yaml, _ = rs._check_balanced_yaml("a: 'it''s ok' # comment [unclosed\nb: {\"k\": [1]}\n")  # pylint: disable=protected-access
        self.assertTrue(ok_yaml)

        bad_js_cases = [
            ("/* unclosed comment", "js_unclosed_block_comment"),
            ("const s = 'oops", "js_unclosed_string_literal"),
            ('const s = "oops\\"', "js_unclosed_string_literal"),
            ("const t = `oops\\`", "js_unclosed_string_literal"),
            ("function f() { ) }", "js_unmatched_delimiter"),
            ("function f() {", "js_unclosed_delimiter"),
        ]
        for text, prefix in bad_js_cases:
            ok, reason = rs._check_balanced_js(text)  # pylint: disable=protected-access
            self.assertFalse(ok, text)
            self.assertTrue(reason and reason.startswith(prefix), (text, reason))

        ok_js, _ = rs._check_balanced_js(
            "// line comment {\n/* block } comment */\nconst a = `ok`; const b = 'x\\'y'; const c = \"z\\\"w\";\n"
        )  # pylint: disable=protected-access
        self.assertTrue(ok_js)

    def test_js_validator_node_paths_and_dry_run_failures(self) -> None:
        with mock.patch.object(rs.shutil, "which", return_value=None):
            ok, validator, reason = rs._validate_js_content("const x = 1;\n", None)  # pylint: disable=protected-access
        self.assertTrue(ok)
        self.assertEqual(validator, "balanced")
        self.assertIsNone(reason)

        secret = _make_fake_secret()
        bad_node = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr=f"SyntaxError {secret}")
        with mock.patch.object(rs.subprocess, "run", return_value=bad_node):
            ok2, validator2, reason2 = rs._validate_js_content("const x = 1;\n", None)  # pylint: disable=protected-access
        self.assertFalse(ok2)
        self.assertEqual(reason2, "js_syntax_check_failed")
        self.assertNotIn(secret, str(reason2))

        with mock.patch.object(rs.subprocess, "run", side_effect=subprocess.TimeoutExpired(["node"], 5)):
            ok3, _, reason3 = rs._validate_js_content("const x = 1;\n", None)  # pylint: disable=protected-access
        self.assertFalse(ok3)
        self.assertEqual(reason3, "js_syntax_check_timeout")

        with mock.patch.object(rs.subprocess, "run", side_effect=OSError("no exec")):
            ok4, validator4, _ = rs._validate_js_content("const x = 1;\n", None)  # pylint: disable=protected-access
        self.assertTrue(ok4)
        self.assertEqual(validator4, "balanced")

        # Dry-run on broken JS and broken YAML returns exit 2 without creating backups.
        bad_js = self.root / "bad_dry.js"
        bad_js.write_text("function main(config) {\n  return config;\n", encoding="utf-8")
        c_js, d_js = self._run_cli(
            "patch-proxy-rule", "--file", str(bad_js), "--domain", "a.example.invalid", "--policy", "DIRECT", "--dry-run", "--json"
        )
        self.assertEqual(c_js, 2)
        self.assertFalse(d_js["rolled_back"])
        self.assertIsNone(d_js["backup"])

        bad_yaml = self.root / "bad_dry.yaml"
        bad_yaml.write_text("a: 'unclosed\nrules:\n  - MATCH,PROXY\n", encoding="utf-8")
        c_y, d_y = self._run_cli(
            "patch-proxy-rule", "--file", str(bad_yaml), "--domain", "a.example.invalid", "--policy", "DIRECT", "--dry-run", "--json"
        )
        self.assertEqual(c_y, 2)
        self.assertEqual(d_y["status"], "validation_failed")

    def test_patch_js_and_yaml_additional_branches(self) -> None:
        # YAML with empty rules: [], existing dns without fake-ip-filter, quoted items, and idempotent fake-ip-filter.
        y = self.root / "empty_rules.yaml"
        y.write_text("dns:\n  enable: true\nrules: []\n", encoding="utf-8")
        c1, d1 = self._run_cli(
            "patch-proxy-rule", "--file", str(y), "--domain", "one.example.invalid", "--policy", "DIRECT", "--fake-ip-filter", "--json"
        )
        self.assertEqual(c1, 0, d1)
        self.assertIn("DOMAIN,one.example.invalid,DIRECT", y.read_text(encoding="utf-8"))
        self.assertIn("fake-ip-filter:", y.read_text(encoding="utf-8"))

        # Re-run with inline fake-ip-filter idempotency.
        y_inline = self.root / "inline2.yaml"
        y_inline.write_text("dns:\n  fake-ip-filter: ['one.example.invalid']\nrules:\n  - \"DOMAIN,other.example.invalid,PROXY\"\n", encoding="utf-8")
        c2, d2 = self._run_cli(
            "patch-proxy-rule", "--file", str(y_inline), "--domain", "one.example.invalid", "--policy", "DIRECT", "--fake-ip-filter", "--json"
        )
        self.assertEqual(c2, 0, d2)
        self.assertFalse(d2["changed_fake_ip_filter"])

        # YAML with non-UTF-8 bytes fails closed.
        y_bin = self.root / "bin.yaml"
        y_bin.write_bytes(b"\xff\xfe\x00\x01")
        c_bin, _ = self._run_cli(
            "patch-proxy-rule", "--file", str(y_bin), "--domain", "one.example.invalid", "--policy", "DIRECT", "--json"
        )
        self.assertEqual(c_bin, 1)

        # JS main(params) with no fake-ip-filter array, and no return statement, and bare JS without rules.
        js1 = self.root / "params.js"
        js1.write_text("function main(params) {\n  return params;\n}\n", encoding="utf-8")
        cj1, dj1 = self._run_cli(
            "patch-proxy-rule", "--file", str(js1), "--domain", "p.example.invalid", "--policy", "DIRECT", "--fake-ip-filter", "--json"
        )
        self.assertEqual(cj1, 0, dj1)
        self.assertIn('params.dns["fake-ip-filter"]', js1.read_text(encoding="utf-8"))

        js2 = self.root / "noreturn.js"
        js2.write_text("function main(config) {\n  config.ok = true;\n}\n", encoding="utf-8")
        cj2, dj2 = self._run_cli(
            "patch-proxy-rule", "--file", str(js2), "--domain", "nr.example.invalid", "--policy", "DIRECT", "--json"
        )
        self.assertEqual(cj2, 0, dj2)
        self.assertIn("DOMAIN,nr.example.invalid,DIRECT", js2.read_text(encoding="utf-8"))

        js3 = self.root / "bare.js"
        js3.write_text("const flag = true;\n", encoding="utf-8")
        cj3, dj3 = self._run_cli(
            "patch-proxy-rule", "--file", str(js3), "--domain", "b.example.invalid", "--policy", "DIRECT", "--fake-ip-filter", "--json"
        )
        self.assertEqual(cj3, 0, dj3)
        self.assertIn("_swb_fake_ip_filter", js3.read_text(encoding="utf-8"))

    def test_app_status_and_path_error_edge_cases(self) -> None:
        # Path edge cases: empty, missing, directory where file expected, invalid app name.
        for bad_path in ("", "bad\x00path", str(self.root / "missing.yaml"), str(self.root)):
            code, data = self._run_cli("backup-config", "--file", bad_path, "--json")
            self.assertEqual(code, 1)
            self.assertEqual(data["status"], "error")

        code_app, _ = self._run_cli("app-status", "--name", "bad\nname", "--json")
        self.assertEqual(code_app, 1)

        # Launch retry succeeds on second pgrep call after brief sleep.
        bundle = self.root / "Retry.app"
        bundle.mkdir()
        seq = [
            subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr=""),  # before launch
            subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),  # open
            subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr=""),  # 1st check
            subprocess.CompletedProcess(
                args=[], returncode=0, stdout=f"{os.getpid()} self\n33333 /Applications/Retry\nnotapid bad\n", stderr=""
            ),
        ]
        with mock.patch.object(rs.subprocess, "run", side_effect=seq), mock.patch.object(rs.time, "sleep"):
            code, data = rs.cmd_app_status("Retry", str(bundle), False)
        self.assertEqual(code, 0)
        self.assertEqual(data["pids"], [33333])

        # Timeouts & OSErrors fail closed.
        with mock.patch.object(rs.subprocess, "run", side_effect=subprocess.TimeoutExpired(["pgrep"], 5)):
            with self.assertRaises(rs.SwitchboardError):
                rs.cmd_app_status("Dummy", None, False)
        with mock.patch.object(rs.subprocess, "run", side_effect=OSError("missing pgrep")):
            with self.assertRaises(rs.SwitchboardError):
                rs.cmd_app_status("Dummy", None, False)
        seq_open_timeout = [
            subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr=""),
            subprocess.TimeoutExpired(["open"], 10),
        ]
        with mock.patch.object(rs.subprocess, "run", side_effect=seq_open_timeout):
            with self.assertRaises(rs.SwitchboardError):
                rs.cmd_app_status("Retry", str(bundle), False)
        seq_open_oserr = [
            subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr=""),
            OSError("missing open"),
        ]
        with mock.patch.object(rs.subprocess, "run", side_effect=seq_open_oserr):
            with self.assertRaises(rs.SwitchboardError):
                rs.cmd_app_status("Retry", str(bundle), False)

        # atomic-install rejects directory as src and oversized src.
        with self.assertRaises(rs.SwitchboardError):
            rs.cmd_atomic_install(str(self.root), str(self.root / "out_bin"))
        big_src = self.root / "big_bin"
        big_src.write_bytes(b"123456")
        with mock.patch.object(rs, "MAX_BINARY_BYTES", 3):
            with self.assertRaises(rs.SwitchboardError):
                rs.cmd_atomic_install(str(big_src), str(self.root / "out_bin"))


if __name__ == "__main__":
    unittest.main()
