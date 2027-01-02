#!/usr/bin/env python3
"""Adversarial unit and integration tests for git_safe_commit.py."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

SKILL_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = SKILL_DIR / "scripts"
SCRIPT_PATH = SCRIPTS_DIR / "git_safe_commit.py"

sys.path.insert(0, str(SCRIPTS_DIR))


def _run_git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_AUTHOR_EMAIL": "author@example.com",
            "GIT_COMMITTER_NAME": "Test Committer",
            "GIT_COMMITTER_EMAIL": "committer@example.com",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        shell=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
        env=env,
        check=check,
    )


def _init_repo(base: Path, with_commit: bool = True) -> Path:
    repo = base / "repo"
    repo.mkdir()
    _run_git(repo, "init", "-b", "main")
    _run_git(repo, "config", "user.name", "Test Author")
    _run_git(repo, "config", "user.email", "author@example.com")
    if with_commit:
        (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
        (repo / "src").mkdir()
        (repo / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
        (repo / "src" / "sibling.py").write_text("OTHER = 1\n", encoding="utf-8")
        _run_git(repo, "add", "--", "README.md", "src/app.py", "src/sibling.py")
        _run_git(repo, "commit", "-m", "initial commit")
    return repo


def _fake_github_token() -> str:
    return "gh" + "p_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"


def _fake_private_key() -> str:
    header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    footer = "-----END " + "RSA PRIVATE KEY-----"
    body = "MIIEowIBAAKCAQEA" + "0123456789ABCDEF" * 2
    return f"{header}\n{body}\n{footer}\n"


def _fake_aws_key() -> str:
    return "AK" + "IA" + "IOSFODNN7EXAMPLE"


def _fake_generic_secret() -> str:
    return "xK9#mP2$vL8@qR4!nT7^wZ3&yB5*cD6"


class TestGitSafeCommit(unittest.TestCase):
    def _invoke(self, argv: list[str]) -> tuple[int, dict[str, object]]:
        import git_safe_commit

        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = git_safe_commit.main(argv)
        raw = out.getvalue().strip()
        self.assertTrue(raw, f"Expected JSON stdout, stderr={err.getvalue()!r}")
        return code, json.loads(raw)

    def test_preflight_clean_repo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            code, data = self._invoke(
                ["preflight", "--repo", str(repo), "--allow", "src/app.py", "--json"]
            )
            self.assertEqual(code, 0)
            self.assertEqual(data["status"], "pass")
            self.assertTrue(data["clean"])
            self.assertEqual(data["allowed_dirty"], [])
            self.assertEqual(data["sibling_wip"], [])
            self.assertEqual(data["junk_artifacts"], [])
            self.assertEqual(data["already_staged_unexpected"], [])

    def test_preflight_classifies_allowed_sibling_junk_and_staged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            (repo / "src" / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            (repo / "src" / "sibling.py").write_text("OTHER = 2\n", encoding="utf-8")
            (repo / "coverage.profraw").write_text("junk", encoding="utf-8")
            (repo / "debug.log").write_text("log", encoding="utf-8")
            (repo / ".DS_Store").write_text("ds", encoding="utf-8")
            (repo / "docs").mkdir()
            (repo / "docs" / "caf\u00e9-notes.md").write_text("unicode\n", encoding="utf-8")

            code, data = self._invoke(
                ["preflight", "--repo", str(repo), "--allow", "src/app.py,docs/", "--json"]
            )
            self.assertEqual(code, 0)
            self.assertEqual(data["status"], "pass")
            self.assertEqual(data["allowed_dirty"], ["docs/caf\u00e9-notes.md", "src/app.py"])
            self.assertEqual(data["sibling_wip"], ["src/sibling.py"])
            self.assertEqual(
                data["junk_artifacts"],
                [".DS_Store", "coverage.profraw", "debug.log"],
            )
            self.assertEqual(data["already_staged_unexpected"], [])

    def test_preflight_fails_when_unexpected_already_staged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            (repo / "src" / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            (repo / "src" / "sibling.py").write_text("OTHER = 2\n", encoding="utf-8")
            (repo / "dump.profraw").write_text("raw", encoding="utf-8")
            _run_git(repo, "add", "--", "src/app.py", "src/sibling.py", "dump.profraw")

            code, data = self._invoke(
                ["preflight", "--repo", str(repo), "--allow", "src/app.py", "--json"]
            )
            self.assertEqual(code, 2)
            self.assertEqual(data["status"], "fail")
            self.assertEqual(data["allowed_staged"], ["src/app.py"])
            self.assertEqual(
                data["already_staged_unexpected"],
                ["dump.profraw", "src/sibling.py"],
            )

    def test_preflight_handles_staged_rename(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            _run_git(repo, "mv", "src/sibling.py", "src/renamed.py")
            code, data = self._invoke(
                ["preflight", "--repo", str(repo), "--allow", "src/renamed.py", "--json"]
            )
            self.assertEqual(code, 2)
            self.assertIn("src/sibling.py", data["already_staged_unexpected"])

    def test_allowlist_file_symlink_traversal_and_oversized(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = _init_repo(base)
            allow_file = base / "allow.txt"
            allow_file.write_text("# comment\n\nsrc/app.py\n./docs/\n", encoding="utf-8")

            code, data = self._invoke(
                ["preflight", "--repo", str(repo), "--allow", f"@{allow_file}", "--json"]
            )
            self.assertEqual(code, 0)
            self.assertEqual(data["allow"], ["src/app.py", "docs"])

            # External regular file without @ prefix
            code, data = self._invoke(
                ["preflight", "--repo", str(repo), "--allow", str(allow_file), "--json"]
            )
            self.assertEqual(code, 0)
            self.assertEqual(data["allow"], ["src/app.py", "docs"])

            # Symlink allowlist rejected fail-closed
            sym = base / "allow_sym.txt"
            sym.symlink_to(allow_file)
            code, data = self._invoke(
                ["preflight", "--repo", str(repo), "--allow", f"@{sym}", "--json"]
            )
            self.assertEqual(code, 1)
            self.assertEqual(data["status"], "error")

            # Traversal rejected fail-closed
            code, data = self._invoke(
                ["preflight", "--repo", str(repo), "--allow", "../escape.py", "--json"]
            )
            self.assertEqual(code, 1)
            self.assertEqual(data["status"], "error")

            # Empty allowlist rejected fail-closed
            empty_file = base / "empty.txt"
            empty_file.write_text("# only comment\n   \n", encoding="utf-8")
            code, data = self._invoke(
                ["preflight", "--repo", str(repo), "--allow", f"@{empty_file}", "--json"]
            )
            self.assertEqual(code, 1)

            # Oversized allowlist rejected fail-closed
            big_file = base / "big.txt"
            big_file.write_text("a.py\n" * 220_000, encoding="utf-8")
            code, data = self._invoke(
                ["preflight", "--repo", str(repo), "--allow", f"@{big_file}", "--json"]
            )
            self.assertEqual(code, 1)

    def test_repo_validation_rejects_symlink_and_non_git(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = _init_repo(base)
            sym_repo = base / "repo_link"
            sym_repo.symlink_to(repo)
            code, data = self._invoke(
                ["preflight", "--repo", str(sym_repo), "--allow", "src/app.py", "--json"]
            )
            self.assertEqual(code, 1)
            self.assertEqual(data["status"], "error")

            plain = base / "not_a_repo"
            plain.mkdir()
            code, data = self._invoke(
                ["preflight", "--repo", str(plain), "--allow", "src/app.py", "--json"]
            )
            self.assertEqual(code, 1)
            self.assertEqual(data["status"], "error")

    def test_verify_staged_passes_and_warns_product_features_index(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            (repo / "docs").mkdir()
            (repo / "docs" / "PRODUCT_FEATURES_INDEX.md").write_text("# Index\n", encoding="utf-8")
            _run_git(repo, "add", "--", "docs/PRODUCT_FEATURES_INDEX.md")
            _run_git(repo, "commit", "-m", "add feature index")

            (repo / "src" / "app.py").write_text("VALUE = 42\n", encoding="utf-8")
            _run_git(repo, "add", "--", "src/app.py")
            code, data = self._invoke(
                ["verify-staged", "--repo", str(repo), "--allow", "src/*.py", "--json"]
            )
            self.assertEqual(code, 0)
            self.assertEqual(data["status"], "pass")
            self.assertTrue(any("PRODUCT_FEATURES_INDEX" in w for w in data["warnings"]))

            # When feature doc is also staged, warning clears
            (repo / "docs" / "PRODUCT_FEATURES_INDEX.md").write_text(
                "# Index\n- updated\n", encoding="utf-8"
            )
            _run_git(repo, "add", "--", "docs/PRODUCT_FEATURES_INDEX.md")
            code, data = self._invoke(
                [
                    "verify-staged",
                    "--repo",
                    str(repo),
                    "--allow",
                    "src/*.py,docs/PRODUCT_FEATURES_INDEX.md",
                    "--json",
                ]
            )
            self.assertEqual(code, 0)
            self.assertFalse(any("PRODUCT_FEATURES_INDEX" in w for w in data["warnings"]))

    def test_verify_staged_blocks_unexpected_junk_max_files_and_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            (repo / "src" / "app.py").write_text("VALUE = 9\n", encoding="utf-8")
            (repo / "src" / "sibling.py").write_text("OTHER = 9\n", encoding="utf-8")
            (repo / "run.profraw").write_text("junk", encoding="utf-8")
            _run_git(repo, "add", "--", "src/app.py", "src/sibling.py", "run.profraw")

            code, data = self._invoke(
                ["verify-staged", "--repo", str(repo), "--allow", "src/app.py,run.profraw", "--json"]
            )
            self.assertEqual(code, 2)
            self.assertEqual(data["unexpected_staged_files"], ["src/sibling.py"])
            self.assertEqual(data["junk_staged_files"], ["run.profraw"])

            # Reset and test max-files
            _run_git(repo, "reset", "-q", "HEAD")
            (repo / "src" / "b.py").write_text("B = 1\n", encoding="utf-8")
            _run_git(repo, "add", "--", "src/app.py", "src/b.py")
            code, data = self._invoke(
                [
                    "verify-staged",
                    "--repo",
                    str(repo),
                    "--allow",
                    "src/",
                    "--max-files",
                    "1",
                    "--json",
                ]
            )
            self.assertEqual(code, 2)
            self.assertTrue(any(v["code"] == "MAX_FILES_EXCEEDED" for v in data["violations"]))

            # Invalid max-files
            code, _ = self._invoke(
                [
                    "verify-staged",
                    "--repo",
                    str(repo),
                    "--allow",
                    "src/",
                    "--max-files",
                    "0",
                    "--json",
                ]
            )
            self.assertEqual(code, 1)

            # Secret leaks must be blocked and REDACTED
            _run_git(repo, "reset", "-q", "HEAD")
            secrets = [
                _fake_github_token(),
                _fake_private_key(),
                _fake_aws_key(),
                f'api_key = "{_fake_generic_secret()}"\n',
            ]
            for idx, payload in enumerate(secrets):
                (repo / "src" / "app.py").write_text(f"# case {idx}\n{payload}\n", encoding="utf-8")
                _run_git(repo, "add", "--", "src/app.py")
                code, data = self._invoke(
                    ["verify-staged", "--repo", str(repo), "--allow", "src/app.py", "--json"]
                )
                self.assertEqual(code, 2, f"Expected secret block for case {idx}")
                serialized = json.dumps(data)
                for needle in (
                    _fake_github_token(),
                    _fake_aws_key(),
                    _fake_generic_secret(),
                    "MIIEowIBAAKCAQEA",
                ):
                    self.assertNotIn(needle, serialized)
                self.assertTrue(len(data["secret_findings"]) >= 1)

            # Placeholder value should NOT trigger secret leak
            (repo / "src" / "app.py").write_text(
                'api_key = "your_api_key_placeholder_value"\n', encoding="utf-8"
            )
            _run_git(repo, "add", "--", "src/app.py")
            code, data = self._invoke(
                ["verify-staged", "--repo", str(repo), "--allow", "src/app.py", "--json"]
            )
            self.assertEqual(code, 0)
            self.assertEqual(data["secret_findings"], [])

    def test_verify_staged_empty_and_deleted_allowed_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            code, data = self._invoke(
                ["verify-staged", "--repo", str(repo), "--allow", "src/app.py", "--json"]
            )
            self.assertEqual(code, 0)
            self.assertTrue(any("NO_STAGED_FILES" in w for w in data["warnings"]))

            _run_git(repo, "rm", "-q", "src/app.py")
            code, data = self._invoke(
                ["verify-staged", "--repo", str(repo), "--allow", "src/app.py", "--json"]
            )
            self.assertEqual(code, 0)
            self.assertEqual(data["staged_files"], ["src/app.py"])

    def test_commit_fails_closed_on_unexpected_staged_without_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            head_before = _run_git(repo, "rev-parse", "HEAD").stdout.strip()
            (repo / "src" / "app.py").write_text("VALUE = 10\n", encoding="utf-8")
            (repo / "src" / "sibling.py").write_text("OTHER = 10\n", encoding="utf-8")
            _run_git(repo, "add", "--", "src/sibling.py")

            code, data = self._invoke(
                [
                    "commit",
                    "--repo",
                    str(repo),
                    "--allow",
                    "src/app.py",
                    "--message",
                    "update app",
                    "--json",
                ]
            )
            self.assertEqual(code, 2)
            self.assertEqual(data["status"], "fail")
            self.assertFalse(data["committed"])
            self.assertEqual(_run_git(repo, "rev-parse", "HEAD").stdout.strip(), head_before)
            staged = _run_git(repo, "diff", "--cached", "--name-only").stdout.strip().splitlines()
            self.assertEqual(staged, ["src/sibling.py"])

    def test_commit_dry_run_does_not_mutate_index_or_head(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            head_before = _run_git(repo, "rev-parse", "HEAD").stdout.strip()
            (repo / "src" / "app.py").write_text("VALUE = 11\n", encoding="utf-8")
            (repo / "src" / "sibling.py").write_text("OTHER = 11\n", encoding="utf-8")
            (repo / "trace.profraw").write_text("raw", encoding="utf-8")

            code, data = self._invoke(
                [
                    "commit",
                    "--repo",
                    str(repo),
                    "--allow",
                    "src/app.py",
                    "--message",
                    "dry run test",
                    "--dry-run",
                    "--json",
                ]
            )
            self.assertEqual(code, 0)
            self.assertTrue(data["dry_run"])
            self.assertFalse(data["committed"])
            self.assertFalse(data["pushed"])
            self.assertTrue(data["push_forbidden"])
            self.assertEqual(data["would_stage"], ["src/app.py"])
            self.assertEqual(data["sibling_wip_preserved"], ["src/sibling.py"])
            self.assertEqual(data["junk_excluded"], ["trace.profraw"])
            self.assertEqual(_run_git(repo, "rev-parse", "HEAD").stdout.strip(), head_before)
            self.assertEqual(_run_git(repo, "diff", "--cached", "--name-only").stdout.strip(), "")

            # Dry-run blocks secret in worktree diff
            (repo / "src" / "app.py").write_text(f"TOKEN = '{_fake_github_token()}'\n", encoding="utf-8")
            code, data = self._invoke(
                [
                    "commit",
                    "--repo",
                    str(repo),
                    "--allow",
                    "src/app.py",
                    "--message",
                    "dry run secret",
                    "--dry-run",
                    "--json",
                ]
            )
            self.assertEqual(code, 2)
            self.assertNotIn(_fake_github_token(), json.dumps(data))

    def test_commit_stage_allowed_commits_only_allowlist_and_never_pushes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            remote = base / "remote.git"
            remote.mkdir()
            _run_git(remote, "init", "--bare")
            repo = _init_repo(base)
            _run_git(repo, "remote", "add", "origin", str(remote))
            head_before = _run_git(repo, "rev-parse", "HEAD").stdout.strip()

            (repo / "src" / "app.py").write_text("VALUE = 77\n", encoding="utf-8")
            (repo / "src" / "sibling.py").write_text("OTHER = 77\n", encoding="utf-8")
            (repo / "cov.profraw").write_text("raw-data", encoding="utf-8")
            _run_git(repo, "add", "--", "src/sibling.py", "cov.profraw")

            code, data = self._invoke(
                [
                    "commit",
                    "--repo",
                    str(repo),
                    "--allow",
                    "src/app.py",
                    "--message",
                    "feat: update app only",
                    "--stage-allowed",
                    "--json",
                ]
            )
            self.assertEqual(code, 0)
            self.assertEqual(data["status"], "pass")
            self.assertTrue(data["committed"])
            self.assertFalse(data["pushed"])
            self.assertTrue(data["push_forbidden"])
            self.assertEqual(data["unstaged_unexpected"], ["cov.profraw", "src/sibling.py"])
            self.assertEqual(data["committed_files"], ["src/app.py"])
            head_after = _run_git(repo, "rev-parse", "HEAD").stdout.strip()
            self.assertNotEqual(head_after, head_before)
            self.assertEqual(data["commit_sha"], head_after)

            # Only src/app.py in commit
            shown = _run_git(repo, "show", "--name-only", "--pretty=format:", "HEAD").stdout.strip().splitlines()
            self.assertEqual(shown, ["src/app.py"])

            # Sibling WIP and junk preserved in worktree
            self.assertEqual((repo / "src" / "sibling.py").read_text(encoding="utf-8"), "OTHER = 77\n")
            self.assertEqual((repo / "cov.profraw").read_text(encoding="utf-8"), "raw-data")

            # Remote has zero commits (never pushed!)
            remote_refs = _run_git(remote, "for-each-ref").stdout.strip()
            self.assertEqual(remote_refs, "")

    def test_commit_blocks_secret_and_rolls_back_staged_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            head_before = _run_git(repo, "rev-parse", "HEAD").stdout.strip()
            (repo / "src" / "app.py").write_text(f"TOK = '{_fake_github_token()}'\n", encoding="utf-8")

            code, data = self._invoke(
                [
                    "commit",
                    "--repo",
                    str(repo),
                    "--allow",
                    "src/app.py",
                    "--message",
                    "oops secret",
                    "--json",
                ]
            )
            self.assertEqual(code, 2)
            self.assertFalse(data["committed"])
            self.assertEqual(_run_git(repo, "rev-parse", "HEAD").stdout.strip(), head_before)
            self.assertEqual(_run_git(repo, "diff", "--cached", "--name-only").stdout.strip(), "")
            self.assertNotIn(_fake_github_token(), json.dumps(data))

    def test_commit_unborn_branch_stage_allowed_and_nothing_to_commit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td), with_commit=False)
            (repo / "keep.txt").write_text("keep\n", encoding="utf-8")
            (repo / "wip.txt").write_text("wip\n", encoding="utf-8")
            _run_git(repo, "add", "--", "wip.txt")

            code, data = self._invoke(
                [
                    "commit",
                    "--repo",
                    str(repo),
                    "--allow",
                    "keep.txt",
                    "--message",
                    "first commit",
                    "--stage-allowed",
                    "--json",
                ]
            )
            self.assertEqual(code, 0)
            self.assertTrue(data["committed"])
            self.assertEqual(data["committed_files"], ["keep.txt"])
            self.assertTrue((repo / "wip.txt").exists())

            # Calling commit again with no changes returns exit 2
            code, data = self._invoke(
                [
                    "commit",
                    "--repo",
                    str(repo),
                    "--allow",
                    "keep.txt",
                    "--message",
                    "empty commit",
                    "--json",
                ]
            )
            self.assertEqual(code, 2)
            self.assertFalse(data["committed"])

    def test_commit_rejects_bad_messages_and_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            for bad_msg in ("   ", "bad\x00msg", "x" * 20_000):
                code, data = self._invoke(
                    [
                        "commit",
                        "--repo",
                        str(repo),
                        "--allow",
                        "src/app.py",
                        "--message",
                        bad_msg,
                        "--json",
                    ]
                )
                self.assertEqual(code, 1)
                self.assertEqual(data["status"], "error")

            with mock.patch(
                "subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=["git"], timeout=30)
            ):
                code, data = self._invoke(
                    ["preflight", "--repo", str(repo), "--allow", "src/app.py", "--json"]
                )
                self.assertEqual(code, 1)
                self.assertIn("timed out", str(data["errors"][0]).lower())

    def test_cli_subprocess_json_and_human_output(self) -> None:
        self.assertTrue(SCRIPT_PATH.is_file())
        mode = os.lstat(SCRIPT_PATH).st_mode
        self.assertTrue(bool(mode & stat.S_IXUSR), "Script must be executable")
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            (repo / "src" / "app.py").write_text("VALUE = 3\n", encoding="utf-8")
            res = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "preflight",
                    "--repo",
                    str(repo),
                    "--allow",
                    "src/app.py",
                    "--json",
                ],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res.returncode, 0)
            parsed = json.loads(res.stdout)
            self.assertEqual(parsed["status"], "pass")

            # Human output (no --json)
            res_human = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "preflight",
                    "--repo",
                    str(repo),
                    "--allow",
                    "src/app.py",
                ],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res_human.returncode, 0)
            self.assertIn("PASS", res_human.stdout)

    def test_edge_cases_human_outputs_push_refusal_and_globs(self) -> None:
        import git_safe_commit

        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            # Direct refusal of git push
            with self.assertRaises(git_safe_commit.CliError):
                git_safe_commit._run_git(repo, ["push", "origin", "main"])

            # Invalid CLI flag returns JSON exit 1
            code, data = self._invoke(["--no-such-flag", "--json"])
            self.assertEqual(code, 1)
            self.assertEqual(data["status"], "error")

            # Human output for verify-staged and commit (dry-run & committed)
            (repo / "src" / "app.py").write_text("VALUE = 88\n", encoding="utf-8")
            _run_git(repo, "add", "--", "src/app.py")
            out_v = io.StringIO()
            with redirect_stdout(out_v):
                rc_v = git_safe_commit.main(
                    ["verify-staged", "--repo", str(repo), "--allow", "src/**"]
                )
            self.assertEqual(rc_v, 0)
            self.assertIn("staged=1", out_v.getvalue())

            # Custom --junk-globs disables default *.profraw rule
            (repo / "custom.profraw").write_text("keep\n", encoding="utf-8")
            code, data = self._invoke(
                [
                    "preflight",
                    "--repo",
                    str(repo),
                    "--allow",
                    "src/**,custom.profraw",
                    "--junk-globs",
                    "*.bak",
                    "--json",
                ]
            )
            self.assertEqual(code, 0)
            self.assertEqual(data["junk_artifacts"], [])
            self.assertIn("custom.profraw", data["allowed_dirty"])

            # Dry-run human output
            out_d = io.StringIO()
            with redirect_stdout(out_d):
                rc_d = git_safe_commit.main(
                    [
                        "commit",
                        "--repo",
                        str(repo),
                        "--allow",
                        "src/**",
                        "--message",
                        "dry human",
                        "--dry-run",
                    ]
                )
            self.assertEqual(rc_d, 0)
            self.assertIn("dry_run=true", out_d.getvalue())

            # Real commit human output
            out_c = io.StringIO()
            with redirect_stdout(out_c):
                rc_c = git_safe_commit.main(
                    [
                        "commit",
                        "--repo",
                        str(repo),
                        "--allow",
                        "src/**",
                        "--message",
                        "real human",
                    ]
                )
            self.assertEqual(rc_c, 0)
            self.assertIn("pushed=false", out_c.getvalue())

            # Commit max-files violation
            (repo / "src" / "a.py").write_text("A=1\n", encoding="utf-8")
            (repo / "src" / "b.py").write_text("B=1\n", encoding="utf-8")
            code, data = self._invoke(
                [
                    "commit",
                    "--repo",
                    str(repo),
                    "--allow",
                    "src/**",
                    "--message",
                    "too many",
                    "--max-files",
                    "1",
                    "--json",
                ]
            )
            self.assertEqual(code, 2)
            self.assertTrue(any(v["code"] == "MAX_FILES_EXCEEDED" for v in data["violations"]))

            # Verify-staged diff truncation warning
            (repo / "src" / "a.py").write_text("X = '" + "a" * 200 + "'\n", encoding="utf-8")
            _run_git(repo, "add", "--", "src/a.py")
            code, data = self._invoke(
                [
                    "verify-staged",
                    "--repo",
                    str(repo),
                    "--allow",
                    "src/**",
                    "--max-diff-bytes",
                    "50",
                    "--json",
                ]
            )
            self.assertEqual(code, 0)
            self.assertTrue(data["diff_truncated"])
            self.assertTrue(any("DIFF_SCAN_TRUNCATED" in w for w in data["warnings"]))


if __name__ == "__main__":
    unittest.main()
