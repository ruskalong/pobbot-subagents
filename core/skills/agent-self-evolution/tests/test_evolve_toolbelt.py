#!/usr/bin/env python3
"""Deterministic stdlib unit tests for agent-self-evolution CLI."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parent.parent / "scripts" / "evolve_toolbelt.py"


class TestEvolveToolbelt(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run(
            ["python3", str(CLI), *args],
            capture_output=True,
            text=True,
            timeout=20,
        )

    def test_help(self):
        r = self._run("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        for sub in ("audit", "scaffold-skill", "validate-skill"):
            self.assertIn(sub, r.stdout)

    def test_scaffold_dry_run_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = self._run(
                "scaffold-skill",
                "--root",
                tmp,
                "--layer",
                "core",
                "--slug",
                "demo-check",
                "--script",
                "demo_check.py",
                "--class",
                "contract",
                "--dry-run",
                "--json",
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertIsInstance(payload, dict)
            self.assertIn("demo-check", json.dumps(payload))

    def test_validate_skill_missing_dir_fails_closed(self):
        r = self._run("validate-skill", "--skill-dir", "/nonexistent-skill-xyz", "--layer", "core", "--json")
        self.assertNotEqual(r.returncode, 0)

    def test_audit_emits_zero_script_qa_review_agents_and_scriptless_lint_skill_warnings(self):
        import os

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            (root / "core/agents").mkdir(parents=True)
            (root / "core/skills/clean-lint/scripts").mkdir(parents=True)
            (root / "core/skills/prose-gate").mkdir(parents=True)
            (root / "core/skills/prose-audit/scripts").mkdir(parents=True)
            (root / "tests").mkdir(parents=True)

            # Executable script in clean-lint
            good_script = root / "core/skills/clean-lint/scripts/run_clean_lint.py"
            good_script.write_text(
                "#!/usr/bin/env python3\nimport argparse\np=argparse.ArgumentParser()\np.add_argument('--json', action='store_true')\np.parse_args()\n",
                encoding="utf-8",
            )
            os.chmod(good_script, 0o755)
            (root / "core/skills/clean-lint/SKILL.md").write_text(
                '---\nname: clean-lint\ndescription: "Clean lint."\n---\n# clean-lint\n',
                encoding="utf-8",
            )
            (root / "tests/test_clean_lint.py").write_text("# run_clean_lint.py\n", encoding="utf-8")

            # Scriptless *-gate skill (no scripts/ dir at all)
            (root / "core/skills/prose-gate/SKILL.md").write_text(
                '---\nname: prose-gate\ndescription: "Prose gate."\n---\n# prose-gate\n',
                encoding="utf-8",
            )
            # Scriptless *-audit skill (scripts/ exists, only a non-script README.md)
            (root / "core/skills/prose-audit/SKILL.md").write_text(
                '---\nname: prose-audit\ndescription: "Prose audit."\n---\n# prose-audit\n',
                encoding="utf-8",
            )
            (root / "core/skills/prose-audit/scripts/README.md").write_text("# placeholder\n", encoding="utf-8")

            # Agents:
            # 1. qa-backed: bound to clean-lint (has executable script) -> OK
            (root / "core/agents/qa-backed.md").write_text(
                '---\nname: qa-backed\ndescription: "Backed QA."\nsubagent: true\nmainAgent: false\ntools: [read_file]\n---\n# QA Backed\n',
                encoding="utf-8",
            )
            # 2. qa-empty: zero scripts -> MUST warn zero_script_qa_review_agents
            (root / "core/agents/qa-empty.md").write_text(
                '---\nname: qa-empty\ndescription: "Empty QA."\nsubagent: true\nmainAgent: false\ntools: [read_file]\n---\n# QA Empty\nProse only.\n',
                encoding="utf-8",
            )
            # 3. review-empty: bound only to prose-gate (0 executable scripts) -> MUST warn zero_script_qa_review_agents
            (root / "core/agents/review-empty.md").write_text(
                '---\nname: review-empty\ndescription: "Empty Review."\nsubagent: true\nmainAgent: false\ntools: [read_file]\n---\n# Review Empty\n',
                encoding="utf-8",
            )
            # 4. review-direct-ref: directly references executable CLI script in prompt -> OK
            (root / "core/agents/review-direct-ref.md").write_text(
                '---\nname: review-direct-ref\ndescription: "Direct ref Review."\nsubagent: true\nmainAgent: false\ntools: [read_file]\n---\n# Review Direct\nRun `python3 core/skills/clean-lint/scripts/run_clean_lint.py --json`.\n',
                encoding="utf-8",
            )
            # 5. note-prose: non qa/review agent with 0 scripts -> NOT flagged by zero_script_qa_review_agents
            (root / "core/agents/note-prose.md").write_text(
                '---\nname: note-prose\ndescription: "Prose note."\nsubagent: true\nmainAgent: false\ntools: [read_file]\n---\n# Note\n',
                encoding="utf-8",
            )

            (root / "core/manifest.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "agents": [
                            "qa-backed",
                            "qa-empty",
                            "review-empty",
                            "review-direct-ref",
                            "note-prose",
                        ],
                        "skill_bindings": {
                            "clean-lint": ["qa-backed"],
                            "prose-gate": ["review-empty"],
                            "prose-audit": ["note-prose"],
                        },
                    }
                ),
                encoding="utf-8",
            )

            r = self._run("audit", "--core", str(root), "--json")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            rep = json.loads(r.stdout)
            self.assertEqual(rep["status"], "pass")
            self.assertEqual(rep["anomalies"]["zero_script_qa_review_agents"], ["qa-empty", "review-empty"])
            self.assertEqual(rep["anomalies"]["scriptless_lint_skill"], ["prose-audit", "prose-gate"])
            self.assertEqual(rep["summary"]["zero_script_qa_review_agents_count"], 2)
            self.assertEqual(rep["summary"]["scriptless_lint_skill_count"], 2)
            self.assertEqual(rep["summary"]["warnings_count"], 4)
            codes = {w["code"] for w in rep["warnings"]}
            self.assertEqual(codes, {"zero_script_qa_review_agents", "scriptless_lint_skill"})
            cand_kinds = {c["kind"] for c in rep["evolution_candidates"]}
            self.assertIn("zero_script_qa_review_agents", cand_kinds)
            self.assertIn("scriptless_lint_skill", cand_kinds)

    def test_inprocess_audit_and_validate_warnings(self):
        import contextlib
        import importlib.util
        import io
        import os

        spec = importlib.util.spec_from_file_location("evolve_toolbelt_mod", CLI)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            (root / "core/agents").mkdir(parents=True)
            (root / "core/skills/demo-lint").mkdir(parents=True)
            (root / "core/skills/demo-lint/SKILL.md").write_text(
                '---\nname: demo-lint\ndescription: "Demo lint."\n---\n# demo-lint\n',
                encoding="utf-8",
            )
            (root / "core/agents/qa-only.md").write_text(
                '---\nname: qa-only\ndescription: "QA only."\nsubagent: true\nmainAgent: false\ntools: [read_file]\n---\n# QA\n',
                encoding="utf-8",
            )
            (root / "core/manifest.json").write_text(
                json.dumps({"schema_version": 1, "agents": ["qa-only"], "skill_bindings": {"demo-lint": ["qa-only"]}}),
                encoding="utf-8",
            )
            rep = mod.run_audit(root)
            self.assertEqual(rep["status"], "pass")
            self.assertEqual(rep["anomalies"]["zero_script_qa_review_agents"], ["qa-only"])
            self.assertEqual(rep["anomalies"]["scriptless_lint_skill"], ["demo-lint"])
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                mod._print_human_audit(rep)
            self.assertIn("[WARN] zero_script_qa_review_agents", buf.getvalue())
            self.assertIn("[WARN] scriptless_lint_skill", buf.getvalue())

            # Scaffold + validate in-process
            sc = mod.run_scaffold_skill(
                root=root,
                layer="core",
                slug="check-demo",
                script_name="check_demo.py",
                pitfall_class="contract",
                bind_agents=["qa-only"],
                dry_run=False,
                force=False,
            )
            self.assertEqual(sc["status"], "pass")
            val = mod.run_validate_skill(
                skill_dir=root / "core/skills/check-demo",
                layer="core",
                run_tests=True,
            )
            self.assertEqual(val["status"], "pass")
            self.assertEqual(val["errors_count"], 0)
            self.assertTrue(os.access(root / "core/skills/check-demo/scripts/check_demo.py", os.X_OK))

            # Cover packs, shell scaffold, leak scanning, frontmatter errors, and main() CLI entrypoints
            (root / "packs/demo-pack/agents").mkdir(parents=True)
            (root / "packs/demo-pack/skills/pack-gate/scripts").mkdir(parents=True)
            (root / "packs/demo-pack/pack.json").write_text(
                json.dumps({"skill_bindings": {"pack-gate": ["qa-pack"]}}), encoding="utf-8"
            )
            (root / "packs/demo-pack/agents/qa-pack.md").write_text(
                '---\nname: qa-pack\ndescription: "Pack QA."\nskills:\n  - demo-lint\n---\n# Pack QA\n',
                encoding="utf-8",
            )
            (root / "packs/demo-pack/skills/pack-gate/SKILL.md").write_text(
                '---\nname: pack-gate\ndescription: "Pack gate."\n---\n# pack-gate\n',
                encoding="utf-8",
            )
            bad_sh = root / "packs/demo-pack/skills/pack-gate/scripts/bad_tool.sh"
            bad_sh.write_text("#!/usr/bin/env bash\nexit 2\n", encoding="utf-8")
            os.chmod(bad_sh, 0o644)

            # Shell scaffold in private layer + human/json main() paths
            for argv_list in (
                ["audit", "--core", str(root), "--json"],
                ["audit", "--core", str(root)],
                ["audit", "--core", str(root / "nope"), "--json"],
                ["audit", "--core", str(root / "nope")],
                [
                    "scaffold-skill", "--root", str(root), "--layer", "private",
                    "--slug", "shell-check", "--script", "run_shell.sh",
                    "--class", "e2e", "--bind-agent", "qa-only", "--json",
                ],
                [
                    "scaffold-skill", "--root", str(root), "--layer", "private",
                    "--slug", "shell-check", "--script", "run_shell.sh",
                    "--class", "e2e", "--dry-run",
                ],
                ["validate-skill", "--skill-dir", str(root / "skills/shell-check"), "--layer", "private", "--run-tests", "--json"],
                ["validate-skill", "--skill-dir", str(root / "skills/shell-check"), "--layer", "private"],
            ):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    mod.main(argv_list)

            # Cover leak scanner & validation edge findings (CJK, home path, email, IP, secret, bad frontmatter, syntax error)
            bad_skill = root / "core/skills/bad-leak"
            (bad_skill / "scripts").mkdir(parents=True)
            fake_home = "/" + "Users/alice/work"
            fake_tok = "ghp_" + "1234567890abcdef"
            fake_email = "alice@" + "corp.io"
            fake_ip = "192." + "168.1.9"
            (bad_skill / "SKILL.md").write_text(
                f'---\nname: wrong-name\ndescription: unquoted\n---\n\u4e2d\u6587 {fake_home} {fake_email} {fake_ip} {fake_tok}\n',
                encoding="utf-8",
            )
            bad_py = bad_skill / "scripts/broken.py"
            bad_py.write_text("def oops(:\n  pass\n", encoding="utf-8")
            os.chmod(bad_py, 0o644)
            v_bad = mod.run_validate_skill(bad_skill, layer="core", run_tests=False)
            self.assertEqual(v_bad["status"], "fail")
            rules = {f["rule"] for f in v_bad["findings"]}
            self.assertIn("leak_home_path", rules)
            self.assertIn("leak_personal_email", rules)
            self.assertIn("leak_private_ip", rules)
            self.assertIn("leak_secret_pattern", rules)
            self.assertIn("script_syntax_error", rules)


if __name__ == "__main__":
    unittest.main()
