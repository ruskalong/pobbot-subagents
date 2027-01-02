#!/usr/bin/env python3
"""Unit tests for security_static_scan.py."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "security_static_scan.py"
sys.path.insert(0, str(SCRIPT_PATH.parent))
import security_static_scan as scan_mod  # type: ignore


def run_cli(*args: str) -> SimpleNamespace:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = scan_mod.main(list(args))
    return SimpleNamespace(returncode=rc, stdout=out.getvalue(), stderr=err.getvalue())


class TestSecurityStaticScanCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write(self, rel: str, content: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_help_advertises_json(self) -> None:
        res = run_cli("--help")
        self.assertEqual(res.returncode, 0)
        self.assertIn("--json", res.stdout)
        self.assertIn("--fail-on", res.stdout)
        self.assertIn("--severity", res.stdout)

    def test_clean_code_passes_with_zero_findings(self) -> None:
        self.write(
            "clean.ts",
            "\n".join(
                [
                    "// Safe sample module",
                    "export function greet(name: string): string {",
                    "  const map = new Map<string, string>();",
                    "  map.set('hi', name);",
                    "  return map.get('hi') ?? '';",
                    "}",
                    "export function clear(el: HTMLElement): void {",
                    "  el.innerHTML = '';",
                    "}",
                    "export function parse(re: RegExp, input: string) {",
                    "  return re.exec(input);",
                    "}",
                    "const localUrl = 'http://localhost:8787/health';",
                    "console.log('Enter your email address');",
                    "console.log(localUrl);",
                ]
            )
            + "\n",
        )
        res = run_cli("--target", str(self.root), "--json")
        self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["status"], "pass")
        self.assertEqual(data["total_findings"], 0)
        self.assertEqual(data["files_scanned"], 1)

    def test_detects_all_five_rule_clusters_and_redacts_secrets(self) -> None:
        fake_sk = "sk-" + "AbCdEfGhIjKlMnOpQrStUvWx"
        fake_ghp = "ghp_" + "1234567890abcdefghijKLMNOPQR"
        fake_aiza = "AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
        fake_pem = "-----BEGIN " + "RSA PRIVATE KEY-----"

        self.write(
            "auth.js",
            "\n".join(
                [
                    "const headers = {",
                    "  'Access-Control-Allow-Origin': '*',",
                    "  'Access-Control-Allow-Credentials': 'true',",
                    "};",
                    "function assign(obj, k, v) { obj['__proto__'][k] = v; }",
                    "fetch('https://api.example.com/me', { credentials: 'include' });",
                ]
            ),
        )
        self.write(
            "inj.js",
            "\n".join(
                [
                    "el.innerHTML = userInput;",
                    "document.write(data);",
                    "const x = eval(code);",
                    "const fn = new Function('a', body);",
                    "const sql = `SELECT * FROM users WHERE id = ${uid}`;",
                ]
            ),
        )
        self.write(
            "inj.py",
            "\n".join(
                [
                    "import subprocess, os",
                    "subprocess.run(cmd, shell=True)",
                    "os.system(cmd)",
                    "exec(user_code)",
                    "cursor.execute(f'DELETE FROM items WHERE id = {item_id}')",
                    "path = os.path.join(base_dir, '../etc/passwd')",
                ]
            ),
        )
        self.write(
            "ssrf.js",
            "\n".join(
                [
                    "const r1 = fetch(`https://${host}/api`);",
                    "const r2 = fetch('http://api.insecure-host.example/v1');",
                    "res.redirect(req.query.next);",
                ]
            ),
        )
        self.write(
            "secrets.py",
            "\n".join(
                [
                    f'API_KEY = "{fake_sk}"',
                    f'GH_TOKEN = "{fake_ghp}"',
                    f'GOOGLE_KEY = "{fake_aiza}"',
                    f'KEY_HEADER = "{fake_pem}"',
                    "print(f'token={API_KEY}')",
                ]
            ),
        )
        self.write(
            "path.js",
            "const data = fs.readFileSync(path.join(root, '../secret.txt'), 'utf8');\n",
        )

        res = run_cli("--target", str(self.root), "--severity", "all", "--fail-on", "high", "--json")
        self.assertEqual(res.returncode, 2, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["status"], "fail")

        cats = set(data["counts_by_category"].keys())
        self.assertEqual(
            cats,
            {"auth_boundary", "injection", "ssrf_redirect", "secret_log_leak", "path_traversal"},
        )
        for cat in cats:
            self.assertGreater(data["counts_by_category"][cat], 0, f"missing findings for {cat}")

        # Verify zero raw secrets leak in JSON output
        for secret in (fake_sk, fake_ghp, fake_aiza, fake_pem):
            self.assertNotIn(secret, res.stdout)

        # Verify required fields on every finding
        for f in data["findings"]:
            for key in ("rule_id", "category", "severity", "file", "line", "snippet", "remediation"):
                self.assertIn(key, f)

    def test_severity_and_fail_on_gates(self) -> None:
        self.write("med.js", "fetch('http://plain.internal-service.net/data');\n")

        # fail-on high should pass (exit 0) when only medium findings exist
        res_pass = run_cli("--target", str(self.root), "--fail-on", "high", "--json")
        self.assertEqual(res_pass.returncode, 0, res_pass.stdout)
        d_pass = json.loads(res_pass.stdout)
        self.assertEqual(d_pass["status"], "pass")
        self.assertEqual(d_pass["counts_by_severity"]["medium"], 1)

        # fail-on medium should fail (exit 2)
        res_fail = run_cli("--target", str(self.root), "--fail-on", "medium", "--json")
        self.assertEqual(res_fail.returncode, 2)
        self.assertEqual(json.loads(res_fail.stdout)["status"], "fail")

        # fail-on none should always pass (exit 0)
        res_none = run_cli("--target", str(self.root), "--fail-on", "none", "--json")
        self.assertEqual(res_none.returncode, 0)

        # severity high filters out medium findings
        res_high = run_cli("--target", str(self.root), "--severity", "high", "--json")
        self.assertEqual(res_high.returncode, 0)
        self.assertEqual(json.loads(res_high.stdout)["total_findings"], 0)

    def test_max_findings_truncates(self) -> None:
        lines = [f"el{i}.innerHTML = user{i};" for i in range(10)]
        self.write("many.js", "\n".join(lines) + "\n")
        res = run_cli("--target", str(self.root), "--max-findings", "3", "--json")
        self.assertEqual(res.returncode, 2)
        data = json.loads(res.stdout)
        self.assertEqual(len(data["findings"]), 3)
        self.assertTrue(data["truncated"])
        self.assertEqual(data["total_findings"], 10)

    def test_exclude_glob(self) -> None:
        self.write("keep.js", "const a = 1;\n")
        self.write("vendor/bad.js", "eval(userCode);\n")
        res = run_cli("--target", str(self.root), "--exclude", "vendor/*", "--json")
        self.assertEqual(res.returncode, 0, res.stdout)
        self.assertEqual(json.loads(res.stdout)["total_findings"], 0)

    def test_fail_closed_symlink_target_and_escape(self) -> None:
        real_dir = self.root / "real"
        real_dir.mkdir()
        target_file = real_dir / "ok.js"
        target_file.write_text("const ok = 1;\n", encoding="utf-8")

        link_target = self.root / "link_to_ok.js"
        os.symlink(target_file, link_target)
        res_sym = run_cli("--target", str(link_target), "--json")
        self.assertEqual(res_sym.returncode, 1)
        self.assertEqual(json.loads(res_sym.stdout)["error_code"], "E_SYMLINK")

        # Symlink inside scanned directory escaping root
        outside = tempfile.NamedTemporaryFile(suffix=".js", delete=False)
        outside.write(b"const x = 1;\n")
        outside.close()
        try:
            escape_link = real_dir / "escape.js"
            os.symlink(outside.name, escape_link)
            res_esc = run_cli("--target", str(real_dir), "--json")
            self.assertEqual(res_esc.returncode, 1)
            self.assertEqual(json.loads(res_esc.stdout)["error_code"], "E_SYMLINK")
        finally:
            os.unlink(outside.name)

    def test_fail_closed_path_traversal_and_missing(self) -> None:
        res_trav = run_cli("--target", f"{self.root}/../something", "--json")
        self.assertEqual(res_trav.returncode, 1)
        self.assertEqual(json.loads(res_trav.stdout)["error_code"], "E_PATH_TRAVERSAL")

        res_missing = run_cli("--target", str(self.root / "nope"), "--json")
        self.assertEqual(res_missing.returncode, 1)
        self.assertEqual(json.loads(res_missing.stdout)["error_code"], "E_NOT_FOUND")

        res_bad_max = run_cli("--target", str(self.root), "--max-findings", "0", "--json")
        self.assertEqual(res_bad_max.returncode, 1)
        self.assertEqual(json.loads(res_bad_max.stdout)["error_code"], "E_INVALID_ARGS")

    def test_redacts_home_path_in_output(self) -> None:
        home = str(Path.home())
        # Use a temp dir under home only if root happens to be elsewhere; verify logic via direct import too
        sys.path.insert(0, str(SCRIPT_PATH.parent))
        import security_static_scan as mod  # type: ignore

        redacted = mod.redact_path(f"{home}/projects/demo/app.js")
        self.assertTrue(redacted.startswith("$HOME/"))
        self.assertNotIn(home, redacted)

    def test_supports_rust_and_html_and_multiple_targets(self) -> None:
        self.write("a.html", "<script>document.write(location.hash);</script>\n")
        self.write("b.rs", 'fn main() { println!("token={}", api_token); }\n')
        res = run_cli(
            "--target",
            str(self.root / "a.html"),
            "--target",
            str(self.root / "b.rs"),
            "--json",
        )
        self.assertEqual(res.returncode, 2)
        data = json.loads(res.stdout)
        self.assertEqual(data["files_scanned"], 2)
        rule_ids = {f["rule_id"] for f in data["findings"]}
        self.assertIn("INJ-DOM-SINK", rule_ids)
        self.assertIn("SEC-LOG-SENSITIVE", rule_ids)

    def test_text_output_and_subprocess_smoke(self) -> None:
        self.write("warn.js", "const a = 1;\n/* block\ncomment */\nel.innerHTML = x;\n")
        res = run_cli("--target", str(self.root))
        self.assertEqual(res.returncode, 2)
        self.assertIn("FAIL |", res.stdout)
        self.assertIn("INJ-DOM-SINK", res.stdout)

        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--target", str(self.root), "--json"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stdout)["status"], "fail")

    def test_regression_inline_home_and_quoted_secret_redaction(self) -> None:
        home = str(Path.home())
        other_user_path = "/" + "Users/" + "otherdev/keys.pem"
        msg = f"error reading {home}/secret/cfg.json and {other_user_path}"
        red = scan_mod.redact_text(msg)
        self.assertNotIn(home, red)
        self.assertNotIn("otherdev", red)
        self.assertIn("$HOME/secret/cfg.json", red)
        self.assertIn("/" + "Users/[REDACTED]/keys.pem", red)

        # Build fake tokens dynamically to avoid OSS leak scanner hits
        fake_pat = "github_" + "pat_" + "1234567890abcdefghijKLMN"
        fake_slack = "xoxb-" + "1234567890-abcdef"
        fake_asia = "ASIA" + "1234567890ABCDEF"
        sample = (
            f'token="my_quoted_secret" api_key=\'single_quoted_val\' '
            f"password: plain_secret_val {fake_pat} {fake_slack} {fake_asia}"
        )
        out = scan_mod.redact_text(sample)
        for leaked in (
            "my_quoted_secret",
            "single_quoted_val",
            "plain_secret_val",
            fake_pat,
            fake_slack,
            fake_asia,
        ):
            self.assertNotIn(leaked, out)

    def test_regression_python_ast_ignores_exec_in_string_but_catches_real_call(self) -> None:
        self.write(
            "safe_strings.py",
            'MSG = "Avoid exec(); use eval() safely"\n# exec(commented)\ndef ok():\n    return MSG\n',
        )
        res_clean = run_cli("--target", str(self.root / "safe_strings.py"), "--json")
        self.assertEqual(res_clean.returncode, 0, res_clean.stdout)
        self.assertEqual(json.loads(res_clean.stdout)["total_findings"], 0)

        self.write(
            "real_exec.py",
            'MSG = "Avoid exec()"\nexec(user_input)\n',
        )
        res_hit = run_cli("--target", str(self.root / "real_exec.py"), "--json")
        self.assertEqual(res_hit.returncode, 2, res_hit.stdout)
        findings = json.loads(res_hit.stdout)["findings"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "INJ-EVAL-EXEC")
        self.assertEqual(findings[0]["line"], 2)


if __name__ == "__main__":
    unittest.main()
