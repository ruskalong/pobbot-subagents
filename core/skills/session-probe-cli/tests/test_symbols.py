#!/usr/bin/env python3
"""Unit tests for the cross-language deterministic `symbols` subcommand."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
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


class TestSymbolsSubcommand(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _by_key(self, symbols: list[dict]) -> dict[tuple[str, str, str], dict]:
        return {(s["file"], s["kind"], s["name"]): s for s in symbols}

    def test_help_lists_symbols(self) -> None:
        res = run_cli("--help")
        self.assertEqual(res.returncode, 0)
        self.assertIn("symbols", res.stdout)

    def test_rust_symbols_and_brace_ranges(self) -> None:
        rs = self.root / "src" / "lib.rs"
        rs.parent.mkdir(parents=True)
        rs.write_text(
            "\n".join(
                [
                    "mod sub;",
                    "// fn commented_out() {}",
                    "/* struct InBlockComment {} */",
                    "pub mod core {",
                    "    pub struct Engine<'a> {",
                    "        name: &'a str,",
                    "    }",
                    "",
                    "    pub enum Mode {",
                    "        Fast,",
                    "        Safe,",
                    "    }",
                    "",
                    "    pub trait Runner {",
                    "        fn run(&self);",
                    "    }",
                    "",
                    "    impl<'a> Runner for Engine<'a> {",
                    "        fn run(&self) {",
                    '            let s = "} not a close";',
                    "            let _ = s;",
                    "        }",
                    "    }",
                    "}",
                    "",
                    "pub async fn boot_engine(flag: bool) -> bool {",
                    "    flag",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        res = run_cli("symbols", "--root", str(self.root), "--lang", "rust", "--json")
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["command"], "symbols")
        self.assertEqual(data["status"], "pass")
        self.assertFalse(data["truncated"])
        syms = self._by_key(data["symbols"])
        self.assertNotIn(("src/lib.rs", "fn", "commented_out"), syms)
        self.assertNotIn(("src/lib.rs", "struct", "InBlockComment"), syms)

        self.assertEqual(syms[("src/lib.rs", "mod", "sub")]["start_line"], 1)
        self.assertEqual(syms[("src/lib.rs", "mod", "sub")]["end_line"], 1)
        self.assertEqual(syms[("src/lib.rs", "mod", "core")]["start_line"], 4)
        self.assertEqual(syms[("src/lib.rs", "mod", "core")]["end_line"], 24)
        self.assertEqual(syms[("src/lib.rs", "struct", "Engine")]["start_line"], 5)
        self.assertEqual(syms[("src/lib.rs", "struct", "Engine")]["end_line"], 7)
        self.assertEqual(syms[("src/lib.rs", "enum", "Mode")]["start_line"], 9)
        self.assertEqual(syms[("src/lib.rs", "enum", "Mode")]["end_line"], 12)
        self.assertEqual(syms[("src/lib.rs", "trait", "Runner")]["start_line"], 14)
        self.assertEqual(syms[("src/lib.rs", "trait", "Runner")]["end_line"], 16)
        self.assertEqual(syms[("src/lib.rs", "impl", "Runner for Engine")]["start_line"], 18)
        self.assertEqual(syms[("src/lib.rs", "impl", "Runner for Engine")]["end_line"], 23)
        self.assertEqual(syms[("src/lib.rs", "fn", "run")]["lang"], "rust")
        self.assertEqual(syms[("src/lib.rs", "fn", "boot_engine")]["start_line"], 26)
        self.assertEqual(syms[("src/lib.rs", "fn", "boot_engine")]["end_line"], 28)

    def test_swift_symbols_and_brace_ranges(self) -> None:
        sw = self.root / "App.swift"
        sw.write_text(
            "\n".join(
                [
                    "public protocol Service {",
                    "    func start()",
                    "}",
                    "",
                    "public actor Store {",
                    "    private var items: [String] = []",
                    "    func add(_ item: String) {",
                    "        items.append(item)",
                    "    }",
                    "}",
                    "",
                    "final class Controller {",
                    "    class func make() -> Controller {",
                    "        return Controller()",
                    "    }",
                    "}",
                    "",
                    "struct Model {",
                    "    enum State {",
                    "        case idle",
                    "    }",
                    "}",
                    "",
                    "extension Model {",
                    "    func describe() -> String {",
                    '        return "ok"',
                    "    }",
                    "}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        res = run_cli("symbols", "--root", str(self.root), "--lang", "swift", "--json")
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        syms = self._by_key(data["symbols"])
        self.assertEqual(syms[("App.swift", "protocol", "Service")]["start_line"], 1)
        self.assertEqual(syms[("App.swift", "protocol", "Service")]["end_line"], 3)
        self.assertEqual(syms[("App.swift", "func", "start")]["start_line"], 2)
        self.assertEqual(syms[("App.swift", "func", "start")]["end_line"], 2)
        self.assertEqual(syms[("App.swift", "actor", "Store")]["start_line"], 5)
        self.assertEqual(syms[("App.swift", "actor", "Store")]["end_line"], 10)
        self.assertEqual(syms[("App.swift", "class", "Controller")]["start_line"], 12)
        self.assertEqual(syms[("App.swift", "class", "Controller")]["end_line"], 16)
        self.assertEqual(syms[("App.swift", "func", "make")]["start_line"], 13)
        self.assertEqual(syms[("App.swift", "func", "make")]["end_line"], 15)
        self.assertEqual(syms[("App.swift", "struct", "Model")]["start_line"], 18)
        self.assertEqual(syms[("App.swift", "struct", "Model")]["end_line"], 22)
        self.assertEqual(syms[("App.swift", "enum", "State")]["start_line"], 19)
        self.assertEqual(syms[("App.swift", "enum", "State")]["end_line"], 21)
        self.assertEqual(syms[("App.swift", "extension", "Model")]["start_line"], 24)
        self.assertEqual(syms[("App.swift", "extension", "Model")]["end_line"], 28)

    def test_js_ts_symbols_across_extensions(self) -> None:
        (self.root / "a.js").write_text(
            "export function greet(name) {\n  return `hi ${name}`;\n}\nconst BRACES = '{not block}';\n",
            encoding="utf-8",
        )
        (self.root / "b.mjs").write_text(
            "export class Helper {\n  run() {\n    return 1;\n  }\n}\n",
            encoding="utf-8",
        )
        (self.root / "c.ts").write_text(
            "export const computeSum = (a: number, b: number): number => {\n  return a + b;\n};\n",
            encoding="utf-8",
        )
        (self.root / "d.tsx").write_text(
            "export const Card = () => {\n  return <div>ok</div>;\n};\n",
            encoding="utf-8",
        )
        res = run_cli("symbols", "--root", str(self.root), "--lang", "js", "--json")
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        syms = self._by_key(data["symbols"])
        self.assertEqual(syms[("a.js", "function", "greet")]["start_line"], 1)
        self.assertEqual(syms[("a.js", "function", "greet")]["end_line"], 3)
        self.assertEqual(syms[("a.js", "const", "BRACES")]["start_line"], 4)
        self.assertEqual(syms[("a.js", "const", "BRACES")]["end_line"], 4)
        self.assertEqual(syms[("b.mjs", "class", "Helper")]["start_line"], 1)
        self.assertEqual(syms[("b.mjs", "class", "Helper")]["end_line"], 5)
        self.assertEqual(syms[("c.ts", "const", "computeSum")]["start_line"], 1)
        self.assertEqual(syms[("c.ts", "const", "computeSum")]["end_line"], 3)
        self.assertEqual(syms[("d.tsx", "const", "Card")]["start_line"], 1)
        self.assertEqual(syms[("d.tsx", "const", "Card")]["end_line"], 3)

    def test_python_symbols_ast_and_fallback(self) -> None:
        py_ok = self.root / "pkg" / "mod.py"
        py_ok.parent.mkdir(parents=True)
        py_ok.write_text(
            "\n".join(
                [
                    '"""Module doc',
                    "def fake_in_doc():",
                    "    pass",
                    '"""',
                    "class Service:",
                    "    def start(self):",
                    "        return 1",
                    "",
                    "async def fetch_data():",
                    "    return None",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        py_bad = self.root / "pkg" / "broken.py"
        py_bad.write_text(
            "\n".join(
                [
                    "def recovered_fn(:",
                    "    x = 1",
                    "    return x",
                    "",
                    "class AfterBad:",
                    "    pass",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        res = run_cli("symbols", "--root", str(self.root), "--lang", "py", "--json")
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        syms = self._by_key(data["symbols"])
        self.assertNotIn(("pkg/mod.py", "def", "fake_in_doc"), syms)
        self.assertEqual(syms[("pkg/mod.py", "class", "Service")]["start_line"], 5)
        self.assertEqual(syms[("pkg/mod.py", "class", "Service")]["end_line"], 7)
        self.assertEqual(syms[("pkg/mod.py", "def", "start")]["start_line"], 6)
        self.assertEqual(syms[("pkg/mod.py", "def", "start")]["end_line"], 7)
        self.assertEqual(syms[("pkg/mod.py", "def", "fetch_data")]["start_line"], 9)
        self.assertEqual(syms[("pkg/mod.py", "def", "fetch_data")]["end_line"], 10)
        self.assertEqual(syms[("pkg/broken.py", "def", "recovered_fn")]["start_line"], 1)
        self.assertEqual(syms[("pkg/broken.py", "def", "recovered_fn")]["end_line"], 3)
        self.assertEqual(syms[("pkg/broken.py", "class", "AfterBad")]["start_line"], 5)
        self.assertEqual(syms[("pkg/broken.py", "class", "AfterBad")]["end_line"], 6)

    def test_query_lang_limit_and_truncation(self) -> None:
        (self.root / "items.py").write_text(
            "def alpha_one():\n    return 1\n"
            "def alpha_two():\n    return 2\n"
            "def alpha_three():\n    return 3\n"
            "def beta_only():\n    return 4\n",
            encoding="utf-8",
        )
        (self.root / "items.rs").write_text("pub fn alpha_rust() {}\n", encoding="utf-8")

        res = run_cli(
            "symbols",
            "--root",
            str(self.root),
            "--query",
            "ALPHA",
            "--lang",
            "py,rust",
            "--limit",
            "2",
            "--json",
        )
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["total_matched"], 4)
        self.assertTrue(data["truncated"])
        self.assertEqual(len(data["symbols"]), 2)
        self.assertTrue(all("alpha" in s["name"].lower() for s in data["symbols"]))

        # Invalid lang / limit fail-closed with exit 1
        bad_lang = run_cli("symbols", "--root", str(self.root), "--lang", "cobol", "--json")
        self.assertEqual(bad_lang.returncode, 1)
        self.assertEqual(json.loads(bad_lang.stdout)["error_code"], "E_INVALID_ARGS")

        bad_limit = run_cli("symbols", "--root", str(self.root), "--limit", "0", "--json")
        self.assertEqual(bad_limit.returncode, 1)
        self.assertEqual(json.loads(bad_limit.stdout)["error_code"], "E_INVALID_ARGS")

    def test_skips_noisy_dirs_symlinks_and_rejects_traversal(self) -> None:
        noisy_dirs = [
            "target",
            ".build",
            "node_modules",
            ".git",
            "DerivedData",
            ".derivedData",
            "__pycache__",
            "build",
            "dist",
        ]
        for d in noisy_dirs:
            p = self.root / d / "hidden.py"
            p.parent.mkdir(parents=True)
            p.write_text("def should_not_appear():\n    pass\n", encoding="utf-8")

        good = self.root / "main.py"
        good.write_text("def visible_fn():\n    pass\n", encoding="utf-8")

        outside = self.root.parent / f"outside_{os.getpid()}.py"
        outside.write_text("def escaped_fn():\n    pass\n", encoding="utf-8")
        try:
            os.symlink(outside, self.root / "link_file.py")
            os.symlink(self.root.parent, self.root / "link_dir")
            res = run_cli("symbols", "--root", str(self.root), "--json")
            self.assertEqual(res.returncode, 0, res.stdout)
            data = json.loads(res.stdout)
            names = [s["name"] for s in data["symbols"]]
            self.assertEqual(names, ["visible_fn"])
            self.assertGreaterEqual(data["skipped_dirs"], len(noisy_dirs))
            self.assertGreaterEqual(data["skipped_symlinks"], 2)

            # Symlink root must fail-closed
            sym_root = self.root.parent / f"symroot_{os.getpid()}"
            os.symlink(self.root, sym_root)
            try:
                res_root = run_cli("symbols", "--root", str(sym_root), "--json")
                self.assertEqual(res_root.returncode, 1)
                self.assertEqual(json.loads(res_root.stdout)["error_code"], "E_SYMLINK")
            finally:
                sym_root.unlink(missing_ok=True)
        finally:
            outside.unlink(missing_ok=True)

        # Path traversal '..' rejected
        res_trav = run_cli("symbols", "--root", f"{self.root}/../{self.root.name}", "--json")
        self.assertEqual(res_trav.returncode, 1)
        self.assertEqual(json.loads(res_trav.stdout)["error_code"], "E_PATH_TRAVERSAL")

    def test_handles_unclosed_brace_and_binary_file(self) -> None:
        (self.root / "unclosed.rs").write_text("pub fn broken_fn() {\n    let x = 1;\n", encoding="utf-8")
        (self.root / "bin.py").write_bytes(b"def nope():\n\x00\x01\x02\n")
        res = run_cli("symbols", "--root", str(self.root), "--json")
        self.assertEqual(res.returncode, 0, res.stdout)
        data = json.loads(res.stdout)
        syms = self._by_key(data["symbols"])
        self.assertEqual(syms[("unclosed.rs", "fn", "broken_fn")]["start_line"], 1)
        self.assertEqual(syms[("unclosed.rs", "fn", "broken_fn")]["end_line"], 2)
        self.assertNotIn(("bin.py", "def", "nope"), syms)


if __name__ == "__main__":
    unittest.main()
