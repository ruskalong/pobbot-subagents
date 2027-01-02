"""Adversarial red-green unit and integration tests for tdd-coverage-gate."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

SKILL_DIR = Path(__file__).resolve().parent.parent
SCRIPT_PATH = SKILL_DIR / "scripts" / "measure_coverage.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("measure_coverage", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_cli(*args: str, env_override: dict[str, str] | None = None, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env_override:
        env.update(env_override)
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT_PATH), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        check=False,
    )


def _assert_base_schema(tc: unittest.TestCase, payload: dict) -> None:
    required_keys = {
        "ok",
        "passed",
        "language",
        "threshold_pct",
        "line_coverage_pct",
        "function_coverage_pct",
        "files",
        "uncovered_functions",
        "error_code",
    }
    tc.assertTrue(required_keys.issubset(payload.keys()), f"missing keys: {required_keys - set(payload.keys())}")
    tc.assertIsInstance(payload["ok"], bool)
    tc.assertIsInstance(payload["passed"], bool)
    tc.assertIsInstance(payload["files"], list)
    tc.assertIsInstance(payload["uncovered_functions"], list)


class TestTddCoverageGateCLI(unittest.TestCase):
    def test_executable_and_help_advertises_json(self) -> None:
        self.assertTrue(SCRIPT_PATH.is_file())
        self.assertTrue(SCRIPT_PATH.stat().st_mode & stat.S_IXUSR, "measure_coverage.py must be executable")
        root_help = _run_cli("--help")
        self.assertEqual(root_help.returncode, 0, root_help.stderr)
        self.assertIn("--json", root_help.stdout)
        self.assertIn("parse", root_help.stdout)

        parse_help = _run_cli("parse", "--help")
        self.assertEqual(parse_help.returncode, 0, parse_help.stderr)
        self.assertIn("--json", parse_help.stdout)
        self.assertIn("llvm-cov", parse_help.stdout)
        self.assertIn("go-cover", parse_help.stdout)
        self.assertIn("lcov", parse_help.stdout)
        self.assertIn("istanbul", parse_help.stdout)

    def test_python_pass_auto_detect_and_dogfood(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "sample_py"
            (repo / "pkg").mkdir(parents=True)
            (repo / "tests").mkdir()
            (repo / "pyproject.toml").write_text('[project]\nname = "sample"\n', encoding="utf-8")
            (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
            (repo / "pkg" / "calc.py").write_text(
                textwrap.dedent(
                    '''
                    """Tiny math helpers."""

                    def add(a: int, b: int) -> int:
                        """Add two integers."""
                        return a + b

                    def safe_div(a: float, b: float) -> float:
                        if b == 0:
                            raise ValueError("zero divisor")
                        return a / b

                    class Accumulator:
                        def __init__(self) -> None:
                            self.total = 0

                        def push(self, value: int) -> int:
                            self.total += value
                            return self.total
                    '''
                ).lstrip(),
                encoding="utf-8",
            )
            (repo / "tests" / "test_calc.py").write_text(
                textwrap.dedent(
                    """
                    import unittest
                    from pkg.calc import Accumulator, add, safe_div

                    class TestCalc(unittest.TestCase):
                        def test_all(self):
                            self.assertEqual(add(2, 3), 5)
                            self.assertEqual(safe_div(6, 2), 3.0)
                            with self.assertRaises(ValueError):
                                safe_div(1, 0)
                            acc = Accumulator()
                            self.assertEqual(acc.push(4), 4)
                    """
                ).lstrip(),
                encoding="utf-8",
            )

            proc = _run_cli("--lang", "auto", "--repo", str(repo), "--target", "pkg/calc.py", "--threshold", "85", "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            _assert_base_schema(self, payload)
            self.assertTrue(payload["ok"])
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["language"], "python")
            self.assertEqual(payload["line_coverage_pct"], 100.0)
            self.assertEqual(payload["function_coverage_pct"], 100.0)
            self.assertEqual(payload["uncovered_functions"], [])
            self.assertIsNone(payload["error_code"])

    def test_python_fail_below_threshold_lists_uncovered_functions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "low_cov_py"
            (repo / "tests").mkdir(parents=True)
            (repo / "engine.py").write_text(
                textwrap.dedent(
                    """
                    def covered_add(a, b):
                        return a + b

                    def uncovered_branchy(x):
                        if x > 10:
                            return x * 2
                        if x > 0:
                            return x + 1
                        return 0

                    def uncovered_dead():
                        a = 1
                        b = 2
                        return a + b
                    """
                ).lstrip(),
                encoding="utf-8",
            )
            (repo / "tests" / "test_engine.py").write_text(
                textwrap.dedent(
                    """
                    import unittest
                    from engine import covered_add

                    class TestEngine(unittest.TestCase):
                        def test_add(self):
                            self.assertEqual(covered_add(1, 2), 3)
                    """
                ).lstrip(),
                encoding="utf-8",
            )

            proc = _run_cli("--lang", "python", "--repo", str(repo), "--target", "engine.py", "--threshold", "85", "--json")
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            _assert_base_schema(self, payload)
            self.assertTrue(payload["ok"])
            self.assertFalse(payload["passed"])
            self.assertEqual(payload["error_code"], "E_COVERAGE_BELOW_THRESHOLD")
            self.assertLess(payload["line_coverage_pct"], 85.0)
            uncov_names = {f["name"] for f in payload["uncovered_functions"]}
            self.assertEqual(uncov_names, {"uncovered_branchy", "uncovered_dead"})
            self.assertTrue(len(payload["files"][0]["uncovered_lines"]) >= 5)

    def test_python_custom_test_cmd_and_exclude_ui_glue(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "custom_py"
            (repo / "app").mkdir(parents=True)
            (repo / "tests").mkdir()
            (repo / "app" / "core.py").write_text(
                "def greet(name):\n    return f'hello {name}'\n",
                encoding="utf-8",
            )
            (repo / "app" / "ui_view.py").write_text(
                "def render():\n    a = 1\n    b = 2\n    c = 3\n    return a + b + c\n",
                encoding="utf-8",
            )
            (repo / "tests" / "test_core.py").write_text(
                "import unittest\nfrom app.core import greet\nclass T(unittest.TestCase):\n    def test_g(self): self.assertEqual(greet('x'), 'hello x')\n",
                encoding="utf-8",
            )

            # Without --exclude: ui_view.py drags total below 85%
            proc_fail = _run_cli(
                "--lang", "python",
                "--repo", str(repo),
                "--target", "app",
                "--test-cmd", f"{sys.executable} -B -m unittest discover -s tests",
                "--threshold", "85",
                "--json",
            )
            self.assertEqual(proc_fail.returncode, 1)
            self.assertEqual(json.loads(proc_fail.stdout)["error_code"], "E_COVERAGE_BELOW_THRESHOLD")

            # With --exclude for UI view glue: core.py hits 100%
            proc_ok = _run_cli(
                "--lang", "python",
                "--repo", str(repo),
                "--target", "app",
                "--exclude", "*_view.py",
                "--test-cmd", f"{sys.executable} -B -m unittest discover -s tests",
                "--threshold", "85",
                "--json",
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout)
            payload = json.loads(proc_ok.stdout)
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["line_coverage_pct"], 100.0)
            self.assertEqual(payload["excluded_count"], 1)

    def test_python_test_failure_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "fail_test"
            (repo / "tests").mkdir(parents=True)
            (repo / "mod.py").write_text("def f():\n    return 1\n", encoding="utf-8")
            (repo / "tests" / "test_mod.py").write_text(
                "import unittest\nfrom mod import f\nclass T(unittest.TestCase):\n    def test_fail(self): self.assertEqual(f(), 99)\n",
                encoding="utf-8",
            )
            proc = _run_cli("--lang", "python", "--repo", str(repo), "--target", "mod.py", "--json")
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["ok"])
            self.assertFalse(payload["passed"])
            self.assertEqual(payload["error_code"], "E_TEST_FAILED")

    def test_python_unimported_target_reports_zero_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "unimported"
            (repo / "tests").mkdir(parents=True)
            (repo / "used.py").write_text("def ok():\n    return True\n", encoding="utf-8")
            (repo / "orphan.py").write_text("def never_called():\n    return 42\n", encoding="utf-8")
            (repo / "tests" / "test_used.py").write_text(
                "import unittest\nfrom used import ok\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertTrue(ok())\n",
                encoding="utf-8",
            )
            proc = _run_cli("--lang", "python", "--repo", str(repo), "--target", "orphan.py", "--json")
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertFalse(payload["passed"])
            self.assertEqual(payload["line_coverage_pct"], 0.0)
            self.assertEqual(payload["uncovered_functions"][0]["name"], "never_called")

    def test_parse_llvm_cov_pass_boundary_fail_and_malformed(self) -> None:
        fake_home_prefix = "/" + "Users" + "/demo_dev"
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            # Boundary 85.0%
            boundary_doc = {
                "data": [
                    {
                        "files": [
                            {
                                "filename": f"{fake_home_prefix}/repo/src/lib.rs",
                                "summary": {
                                    "lines": {"count": 20, "covered": 17, "percent": 85.0},
                                    "functions": {"count": 4, "covered": 3, "percent": 75.0},
                                },
                                "segments": [[10, 1, 0, True, True, False], [15, 1, 3, True, True, False]],
                            }
                        ],
                        "functions": [
                            {"name": "covered_fn", "count": 5, "filenames": [f"{fake_home_prefix}/repo/src/lib.rs"], "regions": [[1, 1, 5, 1, 5]]},
                            {"name": "missing_fn", "count": 0, "filenames": [f"{fake_home_prefix}/repo/src/lib.rs"], "regions": [[10, 1, 12, 1, 0]]},
                        ],
                        "totals": {
                            "lines": {"count": 20, "covered": 17, "percent": 85.0},
                            "functions": {"count": 4, "covered": 3, "percent": 75.0},
                        },
                    }
                ]
            }
            p_ok = d / "llvm_85.json"
            p_ok.write_text(json.dumps(boundary_doc), encoding="utf-8")
            res_ok = _run_cli("parse", "--format", "llvm-cov", "--input", str(p_ok), "--threshold", "85", "--json")
            self.assertEqual(res_ok.returncode, 0, res_ok.stdout)
            pay_ok = json.loads(res_ok.stdout)
            _assert_base_schema(self, pay_ok)
            self.assertTrue(pay_ok["ok"])
            self.assertTrue(pay_ok["passed"])
            self.assertEqual(pay_ok["line_coverage_pct"], 85.0)
            self.assertEqual(pay_ok["function_coverage_pct"], 75.0)
            self.assertNotIn(fake_home_prefix, res_ok.stdout)
            self.assertEqual(pay_ok["uncovered_functions"][0]["name"], "missing_fn")
            self.assertEqual(pay_ok["files"][0]["uncovered_lines"], [10])

            # Failing 84.0%
            boundary_doc["data"][0]["files"][0]["summary"]["lines"] = {"count": 25, "covered": 21, "percent": 84.0}
            boundary_doc["data"][0]["totals"]["lines"] = {"count": 25, "covered": 21, "percent": 84.0}
            p_fail = d / "llvm_84.json"
            p_fail.write_text(json.dumps(boundary_doc), encoding="utf-8")
            res_fail = _run_cli("parse", "--format", "llvm-cov", "--input", str(p_fail), "--threshold", "85", "--json")
            self.assertEqual(res_fail.returncode, 1)
            pay_fail = json.loads(res_fail.stdout)
            self.assertTrue(pay_fail["ok"])
            self.assertFalse(pay_fail["passed"])
            self.assertEqual(pay_fail["error_code"], "E_COVERAGE_BELOW_THRESHOLD")

            # Strict func threshold failure
            res_func_fail = _run_cli(
                "parse", "--format", "llvm-cov", "--input", str(p_ok),
                "--threshold", "85", "--func-threshold", "85", "--json",
            )
            self.assertEqual(res_func_fail.returncode, 1)
            self.assertEqual(json.loads(res_func_fail.stdout)["error_code"], "E_FUNC_COVERAGE_BELOW_THRESHOLD")

            # Malformed JSON
            p_bad = d / "bad.json"
            p_bad.write_text("{not valid json", encoding="utf-8")
            res_bad = _run_cli("parse", "--format", "llvm-cov", "--input", str(p_bad), "--json")
            self.assertEqual(res_bad.returncode, 1)
            self.assertEqual(json.loads(res_bad.stdout)["error_code"], "E_PARSE_ERROR")

            # Missing data array
            p_empty_data = d / "empty_data.json"
            p_empty_data.write_text('{"data": []}', encoding="utf-8")
            res_ed = _run_cli("parse", "--format", "llvm-cov", "--input", str(p_empty_data), "--json")
            self.assertEqual(res_ed.returncode, 1)
            self.assertEqual(json.loads(res_ed.stdout)["error_code"], "E_PARSE_ERROR")

    def test_parse_go_cover_pass_boundary_fail_and_malformed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            pass_txt = d / "go_pass.txt"
            pass_txt.write_text(
                textwrap.dedent(
                    """
                    example.com/pkg/math.go:5:     Add      100.0%
                    example.com/pkg/math.go:12:    Sub      100.0%
                    example.com/pkg/view.go:8:     Render   0.0%
                    total:                         (statements)    85.0%
                    """
                ).lstrip(),
                encoding="utf-8",
            )
            r_ok = _run_cli("parse", "--format", "go-cover", "--input", str(pass_txt), "--threshold", "85", "--json")
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout)
            p_ok = json.loads(r_ok.stdout)
            _assert_base_schema(self, p_ok)
            self.assertEqual(p_ok["line_coverage_pct"], 85.0)
            self.assertEqual(p_ok["uncovered_functions"][0]["name"], "Render")

            # Filter excludes view.go -> 100.0%
            r_filt = _run_cli("parse", "--format", "go-cover", "--input", str(pass_txt), "--exclude", "*view.go", "--json")
            self.assertEqual(r_filt.returncode, 0, r_filt.stdout)
            self.assertEqual(json.loads(r_filt.stdout)["line_coverage_pct"], 100.0)

            # Fail < 85%
            fail_txt = d / "go_fail.txt"
            fail_txt.write_text(
                "example.com/pkg/math.go:5:\tAdd\t100.0%\nexample.com/pkg/math.go:12:\tDiv\t0.0%\ntotal:\t(statements)\t60.0%\n",
                encoding="utf-8",
            )
            r_fail = _run_cli("parse", "--format", "go-cover", "--input", str(fail_txt), "--threshold", "85", "--json")
            self.assertEqual(r_fail.returncode, 1)
            self.assertEqual(json.loads(r_fail.stdout)["error_code"], "E_COVERAGE_BELOW_THRESHOLD")

            # Malformed
            bad_txt = d / "go_bad.txt"
            bad_txt.write_text("random prose without cover stats\n", encoding="utf-8")
            r_bad = _run_cli("parse", "--format", "go-cover", "--input", str(bad_txt), "--json")
            self.assertEqual(r_bad.returncode, 1)
            self.assertEqual(json.loads(r_bad.stdout)["error_code"], "E_PARSE_ERROR")

    def test_parse_lcov_pass_boundary_fail_and_malformed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            lcov_85 = d / "lcov_85.info"
            lines = ["TN:", "SF:src/core.js", "FN:1,run", "FN:10,unused", "FNDA:3,run", "FNDA:0,unused", "FNF:2", "FNH:1"]
            for i in range(1, 21):
                lines.append(f"DA:{i},{1 if i <= 17 else 0}")
            lines.extend(["LF:20", "LH:17", "end_of_record"])
            lcov_85.write_text("\n".join(lines) + "\n", encoding="utf-8")

            r_ok = _run_cli("parse", "--format", "lcov", "--input", str(lcov_85), "--threshold", "85", "--json")
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout)
            pay = json.loads(r_ok.stdout)
            _assert_base_schema(self, pay)
            self.assertEqual(pay["line_coverage_pct"], 85.0)
            self.assertEqual(pay["function_coverage_pct"], 50.0)
            self.assertEqual(pay["files"][0]["uncovered_lines"], [18, 19, 20])
            self.assertEqual(pay["uncovered_functions"][0]["name"], "unused")

            r_fail = _run_cli("parse", "--format", "lcov", "--input", str(lcov_85), "--threshold", "90", "--json")
            self.assertEqual(r_fail.returncode, 1)
            self.assertEqual(json.loads(r_fail.stdout)["error_code"], "E_COVERAGE_BELOW_THRESHOLD")

            bad = d / "bad.info"
            bad.write_text("not an lcov file\n", encoding="utf-8")
            r_bad = _run_cli("parse", "--format", "lcov", "--input", str(bad), "--json")
            self.assertEqual(r_bad.returncode, 1)
            self.assertEqual(json.loads(r_bad.stdout)["error_code"], "E_PARSE_ERROR")

    def test_parse_istanbul_pass_boundary_fail_and_malformed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            ist = {
                "total": {
                    "lines": {"total": 40, "covered": 34, "pct": 85.0},
                    "functions": {"total": 10, "covered": 9, "pct": 90.0},
                },
                "src/core.ts": {
                    "lines": {"total": 20, "covered": 20, "pct": 100.0},
                    "functions": {"total": 5, "covered": 5, "pct": 100.0},
                },
                "src/ui/Panel.tsx": {
                    "lines": {"total": 20, "covered": 14, "pct": 70.0},
                    "functions": {"total": 5, "covered": 4, "pct": 80.0},
                },
            }
            p_ist = d / "coverage-summary.json"
            p_ist.write_text(json.dumps(ist), encoding="utf-8")
            r_ok = _run_cli("parse", "--format", "istanbul", "--input", str(p_ist), "--threshold", "85", "--json")
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout)
            pay = json.loads(r_ok.stdout)
            _assert_base_schema(self, pay)
            self.assertEqual(pay["line_coverage_pct"], 85.0)
            self.assertEqual(pay["function_coverage_pct"], 90.0)

            r_fail = _run_cli("parse", "--format", "istanbul", "--input", str(p_ist), "--target", "src/ui/Panel.tsx", "--threshold", "85", "--json")
            self.assertEqual(r_fail.returncode, 1)
            pay_f = json.loads(r_fail.stdout)
            self.assertEqual(pay_f["line_coverage_pct"], 70.0)
            self.assertEqual(pay_f["error_code"], "E_COVERAGE_BELOW_THRESHOLD")

            p_bad = d / "bad_ist.json"
            p_bad.write_text('{"foo": "bar"}', encoding="utf-8")
            r_bad = _run_cli("parse", "--format", "istanbul", "--input", str(p_bad), "--json")
            self.assertEqual(r_bad.returncode, 1)
            self.assertEqual(json.loads(r_bad.stdout)["error_code"], "E_PARSE_ERROR")

    @unittest.skipUnless(shutil.which("go") is not None, "go not installed")
    def test_go_end_to_end_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "go_sample"
            repo.mkdir()
            (repo / "go.mod").write_text("module example.com/sample\n\ngo 1.22\n", encoding="utf-8")
            (repo / "math.go").write_text(
                "package sample\nfunc Add(a, b int) int { return a + b }\nfunc Sub(a, b int) int { return a - b }\n",
                encoding="utf-8",
            )
            (repo / "math_test.go").write_text(
                "package sample\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(2, 3) != 5 { t.Fatal(\"bad\") } }\n",
                encoding="utf-8",
            )
            proc_fail = _run_cli("--lang", "auto", "--repo", str(repo), "--threshold", "85", "--json", timeout=60)
            self.assertEqual(proc_fail.returncode, 1)
            pf = json.loads(proc_fail.stdout)
            self.assertTrue(pf["ok"])
            self.assertFalse(pf["passed"])
            self.assertEqual(pf["language"], "go")
            self.assertEqual(pf["line_coverage_pct"], 50.0)
            self.assertEqual(pf["uncovered_functions"][0]["name"], "Sub")

            (repo / "math_test.go").write_text(
                "package sample\nimport \"testing\"\nfunc TestAll(t *testing.T) { if Add(2, 3) != 5 || Sub(5, 2) != 3 { t.Fatal(\"bad\") } }\n",
                encoding="utf-8",
            )
            proc_ok = _run_cli("--lang", "go", "--repo", str(repo), "--threshold", "85", "--json", timeout=60)
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
            po = json.loads(proc_ok.stdout)
            self.assertTrue(po["passed"])
            self.assertEqual(po["line_coverage_pct"], 100.0)

    @unittest.skipUnless(shutil.which("node") is not None, "node not installed")
    def test_node_end_to_end_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "node_sample"
            repo.mkdir()
            (repo / "package.json").write_text('{"name": "sample", "type": "module"}\n', encoding="utf-8")
            (repo / "math.js").write_text(
                "export function add(a, b) { return a + b; }\nexport function unused(x) { return x * 2; }\n",
                encoding="utf-8",
            )
            (repo / "math.test.js").write_text(
                "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { add } from './math.js';\ntest('add', () => assert.equal(add(1, 2), 3));\n",
                encoding="utf-8",
            )
            proc_ok = _run_cli("--lang", "auto", "--repo", str(repo), "--target", "math.js", "--threshold", "50", "--json", timeout=60)
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
            pay = json.loads(proc_ok.stdout)
            self.assertTrue(pay["ok"])
            self.assertTrue(pay["passed"])
            self.assertEqual(pay["language"], "node")
            self.assertGreaterEqual(pay["line_coverage_pct"], 50.0)

    def test_rust_missing_tool_fails_closed_without_fake_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "rust_empty"
            repo.mkdir()
            (repo / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8")
            proc = _run_cli(
                "--lang", "rust",
                "--repo", str(repo),
                "--threshold", "85",
                "--json",
                env_override={"PATH": "/nonexistent"},
            )
            self.assertEqual(proc.returncode, 1)
            pay = json.loads(proc.stdout)
            self.assertFalse(pay["ok"])
            self.assertFalse(pay["passed"])
            self.assertTrue(pay.get("tool_missing"))
            self.assertEqual(pay["error_code"], "E_TOOL_MISSING")
            self.assertIn("cargo-llvm-cov", pay.get("install_hint", ""))

    def test_adversarial_symlink_traversal_empty_and_redaction(self) -> None:
        fake_secret = "sk-" + "live-" + "A1B2C3D4E5F6G7H8I9"
        fake_home = "/" + "Users" + "/private_alice"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_file = root / "real.json"
            real_file.write_text('{"data": []}', encoding="utf-8")
            sym_file = root / "sym.json"
            sym_file.symlink_to(real_file)

            # Symlink input rejected
            r_sym = _run_cli("parse", "--format", "llvm-cov", "--input", str(sym_file), "--json")
            self.assertEqual(r_sym.returncode, 1)
            self.assertEqual(json.loads(r_sym.stdout)["error_code"], "E_INVALID_PATH")

            # Traversal rejected on parse --input
            r_trav = _run_cli("parse", "--format", "llvm-cov", "--input", "../escape.json", "--json")
            self.assertEqual(r_trav.returncode, 1)
            self.assertEqual(json.loads(r_trav.stdout)["error_code"], "E_INVALID_PATH")

            # Traversal rejected on measure --target
            repo = root / "repo"
            repo.mkdir()
            (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
            r_mt = _run_cli("--lang", "python", "--repo", str(repo), "--target", "../outside.py", "--json")
            self.assertEqual(r_mt.returncode, 1)
            self.assertEqual(json.loads(r_mt.stdout)["error_code"], "E_INVALID_PATH")

            # Symlink --target rejected
            sym_t = repo / "link.py"
            sym_t.symlink_to(real_file)
            r_st = _run_cli("--lang", "python", "--repo", str(repo), "--target", "link.py", "--json")
            self.assertEqual(r_st.returncode, 1)
            self.assertEqual(json.loads(r_st.stdout)["error_code"], "E_INVALID_PATH")

            # Empty artifact rejected
            empty_f = root / "empty.info"
            empty_f.write_text("   \n", encoding="utf-8")
            r_emp = _run_cli("parse", "--format", "lcov", "--input", str(empty_f), "--json")
            self.assertEqual(r_emp.returncode, 1)
            self.assertEqual(json.loads(r_emp.stdout)["error_code"], "E_PARSE_ERROR")

            # Invalid threshold rejected
            r_thr = _run_cli("--lang", "python", "--repo", str(repo), "--threshold", "120", "--json")
            self.assertEqual(r_thr.returncode, 1)
            self.assertEqual(json.loads(r_thr.stdout)["error_code"], "E_INVALID_ARGS")

            # Secret and home-path redaction in error output
            leak_lcov = root / "leak.info"
            leak_lcov.write_text(
                f"SF:{fake_home}/proj/mod.js\nFN:1,tok_{fake_secret}\nFNDA:0,tok_{fake_secret}\nDA:1,0\nLF:1\nLH:0\nend_of_record\n",
                encoding="utf-8",
            )
            r_leak = _run_cli("parse", "--format", "lcov", "--input", str(leak_lcov), "--json")
            self.assertEqual(r_leak.returncode, 1)
            self.assertNotIn(fake_secret, r_leak.stdout)
            self.assertNotIn(fake_home, r_leak.stdout)
            self.assertIn("[REDACTED]", r_leak.stdout)


class TestTempDirHardeningAndRustLeakPrevention(unittest.TestCase):
    def test_stale_reaper_dead_pid_live_pid_mtime_and_symlink_safety(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as sandbox:
            tmp_root = Path(sandbox) / "tmp"
            tmp_root.mkdir()

            # Obtain a guaranteed-dead PID by spawning and waiting on a short-lived process.
            short = subprocess.Popen([sys.executable, "-c", "pass"])
            dead_pid = short.pid
            short.wait(timeout=10)

            # 1. Dead PID dir -> MUST be reaped
            dead_dir = tmp_root / "pob-cov-dead01"
            dead_dir.mkdir()
            (dead_dir / ".owner.pid").write_text(f"{dead_pid}\n", encoding="utf-8")
            (dead_dir / "rust-123_0.profraw").write_text("stale", encoding="utf-8")

            # 2. Live PID dir (current process) -> MUST be preserved
            live_dir = tmp_root / "pob-cov-live01"
            live_dir.mkdir()
            (live_dir / ".owner.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")

            # 3. Missing .owner.pid & fresh (< 1h) -> MUST be preserved
            fresh_orphan = tmp_root / "pob-cov-fresh01"
            fresh_orphan.mkdir()

            # 4. Missing .owner.pid & stale (> 1h) -> MUST be reaped
            stale_orphan = tmp_root / "pob-cov-old01"
            stale_orphan.mkdir()
            old_ts = time.time() - 7200
            os.utime(stale_orphan, (old_ts, old_ts))

            # 5. Unrelated directory without pob-cov- prefix -> MUST be untouched
            other_dir = tmp_root / "unrelated-dir"
            other_dir.mkdir()
            os.utime(other_dir, (old_ts, old_ts))

            # 6. Symlink with pob-cov- prefix pointing to victim dir -> MUST NEVER delete or follow
            victim_dir = Path(sandbox) / "victim"
            victim_dir.mkdir()
            victim_marker = victim_dir / "keep.txt"
            victim_marker.write_text("precious", encoding="utf-8")
            sym_dir = tmp_root / "pob-cov-symlink01"
            sym_dir.symlink_to(victim_dir)

            # 7. Fresh dir with symlinked .owner.pid pointing to dead pid file -> MUST NOT follow symlink
            dead_pid_file = Path(sandbox) / "dead.pid"
            dead_pid_file.write_text(f"{dead_pid}\n", encoding="utf-8")
            sym_pid_dir = tmp_root / "pob-cov-sympid01"
            sym_pid_dir.mkdir()
            (sym_pid_dir / ".owner.pid").symlink_to(dead_pid_file)

            reaped = mod.reap_stale_cov_tempdirs(tmp_root)
            self.assertIn("pob-cov-dead01", reaped)
            self.assertIn("pob-cov-old01", reaped)
            self.assertFalse(dead_dir.exists())
            self.assertFalse(stale_orphan.exists())

            self.assertTrue(live_dir.is_dir())
            self.assertTrue(fresh_orphan.is_dir())
            self.assertTrue(other_dir.is_dir())
            self.assertTrue(sym_dir.is_symlink())
            self.assertTrue(victim_marker.is_file())
            self.assertTrue(sym_pid_dir.is_dir())

    @unittest.skipUnless(os.name == "posix", "POSIX SIGTERM signal test")
    def test_sigterm_cleans_up_tempdir_and_child_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            tmp_root = Path(sandbox) / "tmp"
            tmp_root.mkdir()
            ready_file = Path(sandbox) / "ready.json"

            driver = textwrap.dedent(
                f"""
                import importlib.util, json, os, sys
                from pathlib import Path

                spec = importlib.util.spec_from_file_location("measure_coverage", {str(SCRIPT_PATH)!r})
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)

                ready_path = Path({str(ready_file)!r})
                tmp_root = Path({str(tmp_root)!r})
                child_script = (
                    "import json, os, time; "
                    "from pathlib import Path; "
                    "Path({str(ready_file)!r}).write_text("
                    "json.dumps({{'child_pid': os.getpid(), 'tmp_dir': os.environ['COV_TMP']}})); "
                    "time.sleep(30)"
                )
                with mod._managed_cov_tempdir(base_dir=tmp_root) as cov_tmp:
                    mod._run_subprocess(
                        [sys.executable, "-c", child_script],
                        cwd=tmp_root,
                        env={{"COV_TMP": str(cov_tmp)}},
                        timeout=30,
                    )
                """
            ).lstrip()

            proc = subprocess.Popen(
                [sys.executable, "-B", "-c", driver],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 10.0
                while not ready_file.is_file() and time.monotonic() < deadline:
                    if proc.poll() is not None:
                        out, err = proc.communicate(timeout=2)
                        self.fail(f"Driver exited prematurely ({proc.returncode}): {out} {err}")
                    time.sleep(0.05)
                self.assertTrue(ready_file.is_file(), "Child did not signal readiness in time")
                info = json.loads(ready_file.read_text(encoding="utf-8"))
                cov_tmp = Path(info["tmp_dir"])
                child_pid = int(info["child_pid"])

                self.assertTrue(cov_tmp.is_dir())
                self.assertTrue(cov_tmp.name.startswith("pob-cov-"))
                self.assertEqual((cov_tmp / ".owner.pid").read_text(encoding="utf-8").strip(), str(proc.pid))

                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=10)
                self.assertEqual(proc.returncode, -signal.SIGTERM)

                # Temp dir MUST be removed immediately by SIGTERM handler
                self.assertFalse(cov_tmp.exists(), f"Temp dir leaked after SIGTERM: {cov_tmp}")
                self.assertEqual(list(tmp_root.glob("pob-cov-*")), [])

                # Child process MUST also be dead (reaped with its process group)
                child_alive = True
                for _ in range(20):
                    try:
                        os.kill(child_pid, 0)
                        time.sleep(0.05)
                    except ProcessLookupError:
                        child_alive = False
                        break
                self.assertFalse(child_alive, f"Child PID {child_pid} survived parent SIGTERM")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        stream.close()

    @unittest.skipUnless(os.name == "posix", "POSIX process group timeout test")
    def test_subprocess_timeout_terminates_process_group(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            pid_file = root / "grandchild.pid"
            script = (
                "import os, subprocess, sys, time; "
                "from pathlib import Path; "
                "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
                f"Path({str(pid_file)!r}).write_text(str(gc.pid)); "
                "time.sleep(30)"
            )
            rc, _out, err = mod._run_subprocess([sys.executable, "-c", script], cwd=root, timeout=1)
            self.assertEqual(rc, 124)
            self.assertIn("timed out", err)
            if pid_file.is_file():
                gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
                gc_alive = True
                for _ in range(20):
                    try:
                        os.kill(gc_pid, 0)
                        time.sleep(0.05)
                    except ProcessLookupError:
                        gc_alive = False
                        break
                self.assertFalse(gc_alive, f"Grandchild PID {gc_pid} survived timeout killpg")

    @unittest.skipUnless(os.name == "posix", "POSIX KeyboardInterrupt process group test")
    def test_subprocess_keyboard_interrupt_terminates_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            ready_file = root / "kb_ready.json"
            caught_file = root / "kb_caught.txt"

            driver = textwrap.dedent(
                f"""
                import importlib.util, json, os, subprocess, sys, time
                from pathlib import Path

                spec = importlib.util.spec_from_file_location("measure_coverage", {str(SCRIPT_PATH)!r})
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)

                child_script = (
                    "import json, os, subprocess, sys, time; "
                    "from pathlib import Path; "
                    "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
                    "Path(os.environ['READY_FILE']).write_text("
                    "json.dumps({{'child_pid': os.getpid(), 'grandchild_pid': gc.pid}})); "
                    "time.sleep(30)"
                )
                try:
                    mod._run_subprocess(
                        [sys.executable, "-c", child_script],
                        cwd=Path({str(root)!r}),
                        env={{"READY_FILE": {str(ready_file)!r}}},
                        timeout=30,
                    )
                except KeyboardInterrupt:
                    Path({str(caught_file)!r}).write_text("caught", encoding="utf-8")
                """
            ).lstrip()

            proc = subprocess.Popen(
                [sys.executable, "-B", "-c", driver],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            pids_to_cleanup: list[int] = []
            try:
                deadline = time.monotonic() + 10.0
                while not ready_file.is_file() and time.monotonic() < deadline:
                    if proc.poll() is not None:
                        out, err = proc.communicate(timeout=2)
                        self.fail(f"Driver exited prematurely ({proc.returncode}): {out} {err}")
                    time.sleep(0.05)
                self.assertTrue(ready_file.is_file(), "Child did not signal readiness in time")
                info = json.loads(ready_file.read_text(encoding="utf-8"))
                child_pid = int(info["child_pid"])
                gc_pid = int(info["grandchild_pid"])
                pids_to_cleanup = [child_pid, gc_pid]

                proc.send_signal(signal.SIGINT)
                proc.wait(timeout=10)
                self.assertEqual(proc.returncode, 0)
                self.assertTrue(caught_file.is_file(), "Expected KeyboardInterrupt inside _run_subprocess")

                for label, target_pid in (("child", child_pid), ("grandchild", gc_pid)):
                    alive = True
                    for _ in range(20):
                        try:
                            os.kill(target_pid, 0)
                            time.sleep(0.05)
                        except ProcessLookupError:
                            alive = False
                            break
                    self.assertFalse(alive, f"{label} PID {target_pid} orphaned after KeyboardInterrupt")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        stream.close()
                for pid in pids_to_cleanup:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except OSError:
                        pass

    def test_rust_shared_target_dir_and_bounded_profraw_pattern(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            repo = root / "my_rust_repo"
            repo.mkdir()
            (repo / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
            cache_base = root / "cache_home"
            tmp_run_1 = root / "pob-cov-run1"
            tmp_run_2 = root / "pob-cov-run2"
            tmp_run_1.mkdir()
            tmp_run_2.mkdir()

            env1 = mod.build_rust_instrument_env(repo, tmp_run_1, base_env={}, cache_base=cache_base)
            env2 = mod.build_rust_instrument_env(repo, tmp_run_2, base_env={"RUSTFLAGS": "-D warnings"}, cache_base=cache_base)

            # Shared deterministic CARGO_TARGET_DIR outside tmp and outside repo working tree
            self.assertEqual(env1["CARGO_TARGET_DIR"], env2["CARGO_TARGET_DIR"])
            target_dir = Path(env1["CARGO_TARGET_DIR"])
            self.assertTrue(target_dir.is_dir())
            self.assertNotIn(str(tmp_run_1), str(target_dir))
            self.assertNotIn(str(repo), str(target_dir))
            self.assertEqual(list(repo.iterdir()), [repo / "Cargo.toml"])

            # Bounded %4m profraw pool inside ephemeral run temp dir
            self.assertEqual(env1["LLVM_PROFILE_FILE"], str(tmp_run_1 / "rust-%4m.profraw"))
            self.assertEqual(env2["LLVM_PROFILE_FILE"], str(tmp_run_2 / "rust-%4m.profraw"))
            self.assertIn("-C instrument-coverage", env1["RUSTFLAGS"])
            self.assertIn("-D warnings", env2["RUSTFLAGS"])
            self.assertIn("-C instrument-coverage", env2["RUSTFLAGS"])

            # Reject symlink cache_base fail-closed
            real_cache = root / "real_cache"
            real_cache.mkdir()
            sym_cache = root / "sym_cache"
            sym_cache.symlink_to(real_cache)
            with self.assertRaises(ValueError):
                mod.resolve_rust_cov_target_dir(repo, cache_base=sym_cache)

    def test_rust_fallback_uses_shared_target_and_cleans_ephemeral_tmp(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as sandbox:
            root = Path(sandbox)
            repo = root / "rust_proj"
            repo.mkdir()
            (repo / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
            xdg_cache = root / "xdg_cache"
            custom_tmp = root / "custom_tmp"
            custom_tmp.mkdir()

            observed_envs: list[dict[str, str]] = []
            observed_tmps: list[Path] = []
            fake_llvm_json = json.dumps(
                {
                    "data": [
                        {
                            "files": [
                                {
                                    "filename": str(repo / "src" / "lib.rs"),
                                    "summary": {
                                        "lines": {"count": 10, "covered": 9, "percent": 90.0},
                                        "functions": {"count": 2, "covered": 2, "percent": 100.0},
                                    },
                                }
                            ],
                            "functions": [],
                            "totals": {
                                "lines": {"count": 10, "covered": 9, "percent": 90.0},
                                "functions": {"count": 2, "covered": 2, "percent": 100.0},
                            },
                        }
                    ]
                }
            )

            def fake_run(cmd, *, cwd, env=None, timeout=300):
                if cmd[:2] == ["cargo", "test"] and "--no-run" in cmd:
                    assert env is not None
                    observed_envs.append(dict(env))
                    prof_path = Path(env["LLVM_PROFILE_FILE"])
                    observed_tmps.append(prof_path.parent)
                    self.assertTrue((prof_path.parent / ".owner.pid").is_file())
                    artifact = json.dumps(
                        {
                            "reason": "compiler-artifact",
                            "profile": {"test": True},
                            "executable": str(Path(env["CARGO_TARGET_DIR"]) / "debug" / "deps" / "demo-123"),
                        }
                    )
                    return 0, artifact + "\n", ""
                if cmd == ["cargo", "test"]:
                    assert env is not None
                    prof_dir = Path(env["LLVM_PROFILE_FILE"]).parent
                    (prof_dir / "rust-abc_0.profraw").write_bytes(b"raw")
                    return 0, "", ""
                if cmd[0] == "/usr/bin/llvm-profdata":
                    out_idx = cmd.index("-o") + 1
                    Path(cmd[out_idx]).write_bytes(b"merged")
                    return 0, "", ""
                if cmd[0] == "/usr/bin/llvm-cov":
                    return 0, fake_llvm_json, ""
                return 1, "", "unexpected"

            with (
                mock.patch.dict(os.environ, {"XDG_CACHE_HOME": str(xdg_cache), "TMPDIR": str(custom_tmp)}),
                mock.patch.object(mod.shutil, "which", side_effect=lambda x: "/usr/bin/cargo" if x == "cargo" else None),
                mock.patch.object(mod, "_cargo_subcommand_available", return_value=False),
                mock.patch.object(
                    mod,
                    "_find_llvm_tool",
                    side_effect=lambda name: [f"/usr/bin/{name}"],
                ),
                mock.patch.object(mod, "_run_subprocess", side_effect=fake_run),
            ):
                res = mod.run_rust_coverage(repo, [], [], None, 85.0, None)

            self.assertTrue(res["ok"], res)
            self.assertTrue(res["passed"], res)
            self.assertEqual(res["backend"], "rustc-instrument-coverage")
            self.assertEqual(len(observed_envs), 1)
            env_used = observed_envs[0]
            self.assertTrue(env_used["LLVM_PROFILE_FILE"].endswith("rust-%4m.profraw"))
            self.assertTrue(env_used["CARGO_TARGET_DIR"].startswith(str(xdg_cache / "pob-cov-target")))
            self.assertFalse(observed_tmps[0].exists(), "Run-specific pob-cov-* dir must be cleaned up after completion")
            self.assertEqual(list(custom_tmp.glob("pob-cov-*")), [])


if __name__ == "__main__":
    unittest.main()
