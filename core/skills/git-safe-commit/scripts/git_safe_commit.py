#!/usr/bin/env python3
"""Zero-dependency stdlib --json CLI for safe local Git commits in shared repos.

Subcommands:
  preflight      Read-only status classification against allowlist and junk globs.
  verify-staged  Enforce allowlist, junk exclusion, file cap, and secret hygiene on staged diff.
  commit         Safely stage allowlist paths only, verify staged diff, and commit locally (never pushes).

Exit codes:
  0 = pass / clean / committed (or dry-run ok)
  1 = fail-closed invalid input, path/symlink violation, timeout, or runtime error
  2 = policy violation (unexpected staged files, junk, secret leak, file cap, nothing to commit)
"""

from __future__ import annotations

import argparse
import errno
import fnmatch
import json
import math
import os
import posixpath
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_POLICY = 2

DEFAULT_JUNK_GLOBS = (
    "*.profraw",
    "*.log",
    ".DS_Store",
    "*.tmp",
    "*.swp",
    "*.swo",
    "Thumbs.db",
    "__pycache__/*",
    "*.pyc",
)
DEFAULT_MAX_FILES = 40
DEFAULT_MAX_DIFF_BYTES = 2 * 1024 * 1024
MAX_ALLOWLIST_BYTES = 1024 * 1024
MAX_COMMIT_MESSAGE_BYTES = 16 * 1024
GIT_TIMEOUT_SEC = 30.0
BATCH_SIZE = 100

CODE_EXTENSIONS = {
    ".c",
    ".cc",
    ".cpp",
    ".cs",
    ".go",
    ".h",
    ".hpp",
    ".java",
    ".js",
    ".jsx",
    ".kt",
    ".mjs",
    ".py",
    ".rs",
    ".swift",
    ".ts",
    ".tsx",
}

_GLOB_META_CHARS = frozenset("*?[]")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

# Secret detection rules (match added diff lines only; raw values are never echoed).
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    ),
    ("api_sk_token", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
)
_GENERIC_SECRET_RE = re.compile(
    r"""(?i)\b(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|client[_-]?secret)\b"""
    r"""\s*[:=]\s*["']([^"'\s]{20,})["']"""
)
_PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "your_",
    "your-",
    "dummy",
    "sample",
    "redacted",
    "replace_me",
    "changeme",
    "process.env",
    "os.environ",
    "${",
    "<",
    ">",
)


class CliError(Exception):
    """Fail-closed CLI or input error (exit code 1)."""


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise CliError(message)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())


def _is_high_entropy_secret(value: str) -> bool:
    low = value.lower()
    if any(marker in low for marker in _PLACEHOLDER_MARKERS):
        return False
    classes = sum(
        (
            any(ch.islower() for ch in value),
            any(ch.isupper() for ch in value),
            any(ch.isdigit() for ch in value),
            any(not ch.isalnum() for ch in value),
        )
    )
    if classes < 3:
        return False
    return _shannon_entropy(value) >= 3.6


def _scan_text_line(file_path: str, line_no: int, text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for rule_name, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            findings.append(
                {
                    "file": file_path,
                    "line": line_no,
                    "rule": rule_name,
                    "preview": "[REDACTED]",
                }
            )
    for match in _GENERIC_SECRET_RE.finditer(text):
        candidate = match.group(1)
        if _is_high_entropy_secret(candidate):
            findings.append(
                {
                    "file": file_path,
                    "line": line_no,
                    "rule": "high_entropy_secret_assignment",
                    "preview": "[REDACTED]",
                }
            )
    return findings


def _scan_unified_diff(diff_text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    current_file = "<unknown>"
    line_no = 0
    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target.startswith("b/"):
                current_file = target[2:]
            elif target != "/dev/null":
                current_file = target
            continue
        if raw_line.startswith("@@ "):
            match = _HUNK_RE.match(raw_line)
            line_no = int(match.group(1)) if match else 0
            continue
        if raw_line.startswith("+"):
            findings.extend(_scan_text_line(current_file, line_no, raw_line[1:]))
            line_no += 1
    return findings


def _safe_read_regular_file(path: Path, max_bytes: int, label: str) -> bytes:
    """Open a regular non-symlink file safely with O_NOFOLLOW and strict byte cap."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise CliError(f"Cannot inspect {label}: {exc.strerror}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise CliError(f"Refusing symlink for {label}.")
    if not stat.S_ISREG(st.st_mode):
        raise CliError(f"Expected regular file for {label}.")
    if st.st_size > max_bytes:
        raise CliError(f"{label} exceeds max allowed size ({max_bytes} bytes).")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CliError(f"Refusing symlink for {label}.") from exc
        raise CliError(f"Cannot open {label}: {exc.strerror}") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise CliError(f"Expected regular file for {label}.")
        if fst.st_size > max_bytes:
            raise CliError(f"{label} exceeds max allowed size ({max_bytes} bytes).")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise CliError(f"{label} exceeds max allowed size ({max_bytes} bytes).")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _normalize_repo_rel_pattern(entry: str) -> str:
    cleaned = entry.strip()
    if "\x00" in cleaned or any(ord(ch) < 32 for ch in cleaned):
        raise CliError("Allowlist entry contains invalid control characters.")
    cleaned = cleaned.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if cleaned.startswith("/") or _DRIVE_PREFIX_RE.match(cleaned):
        raise CliError(f"Allowlist entry must be repo-relative: {entry!r}")
    parts = [p for p in cleaned.split("/") if p != ""]
    if not parts:
        return ""
    if any(p == ".." for p in parts):
        raise CliError(f"Allowlist entry must not contain '..' traversal: {entry!r}")
    return "/".join(parts)


def _is_inside_root(candidate: Path, root: Path) -> bool:
    try:
        candidate.resolve(strict=False).relative_to(root.resolve(strict=False))
        return True
    except ValueError:
        return False


def _parse_allow_spec(raw: str, repo_root: Path) -> list[str]:
    if not raw or not raw.strip():
        raise CliError("Allowlist (--allow) must not be empty.")
    spec = raw.strip()
    read_from_file = False
    file_target: Path | None = None

    if spec.startswith("@"):
        read_from_file = True
        file_str = spec[1:].strip()
        if not file_str or "\x00" in file_str:
            raise CliError("Invalid allowlist file path.")
        file_target = Path(file_str)
    elif "," not in spec:
        candidate = Path(spec)
        if not _is_inside_root(candidate, repo_root) and os.path.lexists(candidate):
            read_from_file = True
            file_target = candidate

    raw_entries: list[str] = []
    if read_from_file and file_target is not None:
        if not file_target.is_absolute() and ".." in file_target.parts:
            raise CliError("Relative allowlist file path must not contain '..'.")
        blob = _safe_read_regular_file(file_target, MAX_ALLOWLIST_BYTES, "allowlist file")
        try:
            text = blob.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CliError("Allowlist file must be valid UTF-8.") from exc
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for item in stripped.split(","):
                if item.strip():
                    raw_entries.append(item.strip())
    else:
        for item in spec.split(","):
            if item.strip():
                raw_entries.append(item.strip())

    normalized: list[str] = []
    seen: set[str] = set()
    for item in raw_entries:
        pat = _normalize_repo_rel_pattern(item)
        if pat and pat not in seen:
            seen.add(pat)
            normalized.append(pat)

    if not normalized:
        raise CliError("Allowlist (--allow) resolved to zero valid path patterns.")
    return normalized


def _parse_junk_globs(raw: str | None) -> list[str]:
    if raw is None:
        return list(DEFAULT_JUNK_GLOBS)
    globs = [item.strip().replace("\\", "/") for item in raw.split(",") if item.strip()]
    return globs


def _matches_allow(rel_path: str, patterns: list[str]) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    for pat in patterns:
        if norm == pat:
            return True
        if pat.endswith("/**"):
            prefix = pat[:-3]
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
        if not any(ch in _GLOB_META_CHARS for ch in pat):
            if norm.startswith(pat + "/"):
                return True
        elif fnmatch.fnmatchcase(norm, pat):
            return True
    return False


def _matches_junk(rel_path: str, junk_globs: list[str]) -> bool:
    norm = rel_path.replace("\\", "/")
    base = posixpath.basename(norm)
    for pat in junk_globs:
        if "/" in pat:
            if fnmatch.fnmatchcase(norm, pat) or fnmatch.fnmatchcase(norm, "*/" + pat):
                return True
        else:
            if fnmatch.fnmatchcase(base, pat):
                return True
    return False


def _git_env(read_only: bool) -> dict[str, str]:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    if read_only:
        env["GIT_OPTIONAL_LOCKS"] = "0"
    return env


def _run_git(
    repo: Path,
    args: list[str],
    *,
    read_only: bool = True,
    check: bool = True,
    timeout: float = GIT_TIMEOUT_SEC,
) -> subprocess.CompletedProcess[str]:
    if args and args[0] == "push":
        raise CliError("Refusing forbidden git push operation.")
    cmd = ["git", "-c", "core.quotepath=false", "-C", str(repo), *args]
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=_git_env(read_only),
        )
    except subprocess.TimeoutExpired as exc:
        raise CliError(f"Git command timed out after {timeout:.0f}s.") from exc
    except OSError as exc:
        raise CliError(f"Failed to execute git: {exc}") from exc

    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise CliError(f"git {args[0]} failed: {detail or f'exit {proc.returncode}'}")
    return proc


def _validate_repo(repo_raw: str) -> Path:
    if not repo_raw or "\x00" in repo_raw:
        raise CliError("Invalid --repo path.")
    repo_path = Path(repo_raw)
    try:
        st = os.lstat(repo_path)
    except OSError as exc:
        raise CliError(f"Cannot inspect --repo path: {exc.strerror}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise CliError("Refusing symlink for --repo path.")
    if not stat.S_ISDIR(st.st_mode):
        raise CliError("--repo must be an existing directory.")

    inside = _run_git(repo_path, ["rev-parse", "--is-inside-work-tree"], check=False)
    if inside.returncode != 0 or inside.stdout.strip() != "true":
        raise CliError("--repo is not inside a Git work tree.")
    top = _run_git(repo_path, ["rev-parse", "--show-toplevel"])
    return Path(top.stdout.strip())


def _has_head(repo: Path) -> bool:
    proc = _run_git(repo, ["rev-parse", "--verify", "HEAD"], check=False)
    return proc.returncode == 0


def _current_branch(repo: Path) -> str:
    proc = _run_git(repo, ["symbolic-ref", "--short", "HEAD"], check=False)
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    return "HEAD"


def _parse_porcelain_z(raw: str) -> tuple[set[str], set[str], set[str]]:
    """Parse `git status --porcelain=v1 -z -uall`.

    Returns (staged_paths, dirty_paths, untracked_paths).
    """
    tokens = raw.split("\x00")
    staged: set[str] = set()
    dirty: set[str] = set()
    untracked: set[str] = set()
    idx = 0
    while idx < len(tokens):
        entry = tokens[idx]
        idx += 1
        if not entry:
            continue
        if len(entry) < 4:
            continue
        xy = entry[:2]
        x, y = xy[0], xy[1]
        path = entry[3:]
        paths = [path]
        if ("R" in xy or "C" in xy) and idx < len(tokens) and tokens[idx]:
            paths.append(tokens[idx])
            idx += 1
        if xy == "??":
            dirty.add(path)
            untracked.add(path)
            continue
        if x not in (" ", "?", "!"):
            staged.update(paths)
        if y != " ":
            dirty.update(paths)
    return staged, dirty, untracked


def _parse_cached_name_status_z(raw: str) -> list[str]:
    tokens = raw.split("\x00")
    paths: set[str] = set()
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        idx += 1
        if not status:
            continue
        if status[0] in ("R", "C"):
            if idx + 1 < len(tokens):
                old_p = tokens[idx]
                new_p = tokens[idx + 1]
                idx += 2
                if old_p:
                    paths.add(old_p)
                if new_p:
                    paths.add(new_p)
        else:
            if idx < len(tokens):
                p = tokens[idx]
                idx += 1
                if p:
                    paths.add(p)
    return sorted(paths)


def _inspect_preflight(
    repo: Path,
    allow_patterns: list[str],
    junk_globs: list[str],
) -> tuple[dict[str, Any], set[str]]:
    status_proc = _run_git(repo, ["status", "--porcelain=v1", "-z", "-uall"])
    staged, dirty, untracked = _parse_porcelain_z(status_proc.stdout)

    allowed_staged: set[str] = set()
    already_staged_unexpected: set[str] = set()
    allowed_dirty: set[str] = set()
    sibling_wip: set[str] = set()
    junk_artifacts: set[str] = set()

    for path in staged:
        is_junk = _matches_junk(path, junk_globs)
        is_allowed = _matches_allow(path, allow_patterns)
        if is_junk:
            junk_artifacts.add(path)
            already_staged_unexpected.add(path)
        elif is_allowed:
            allowed_staged.add(path)
        else:
            already_staged_unexpected.add(path)

    for path in dirty:
        is_junk = _matches_junk(path, junk_globs)
        is_allowed = _matches_allow(path, allow_patterns)
        if is_junk:
            junk_artifacts.add(path)
        elif is_allowed:
            allowed_dirty.add(path)
        else:
            sibling_wip.add(path)

    violations: list[dict[str, str]] = []
    if already_staged_unexpected:
        violations.append(
            {
                "code": "UNEXPECTED_STAGED_FILES",
                "message": "Index contains staged files outside --allow or matching junk globs.",
            }
        )

    is_clean = not (staged or dirty)
    exit_code = EXIT_POLICY if violations else EXIT_OK
    payload: dict[str, Any] = {
        "status": "fail" if violations else "pass",
        "command": "preflight",
        "repo": str(repo),
        "branch": _current_branch(repo),
        "allow": allow_patterns,
        "junk_globs": junk_globs,
        "clean": is_clean,
        "allowed_dirty": sorted(allowed_dirty),
        "allowed_staged": sorted(allowed_staged),
        "sibling_wip": sorted(sibling_wip),
        "junk_artifacts": sorted(junk_artifacts),
        "already_staged_unexpected": sorted(already_staged_unexpected),
        "counts": {
            "allowed_dirty": len(allowed_dirty),
            "allowed_staged": len(allowed_staged),
            "sibling_wip": len(sibling_wip),
            "junk_artifacts": len(junk_artifacts),
            "already_staged_unexpected": len(already_staged_unexpected),
        },
        "violations": violations,
        "warnings": [],
        "errors": [],
        "exit_code": exit_code,
    }
    return payload, untracked


def _check_feature_index_warning(repo: Path, staged_files: list[str]) -> list[str]:
    doc_rel = "docs/PRODUCT_FEATURES_INDEX.md"
    doc_path = repo / doc_rel
    try:
        st = os.lstat(doc_path)
    except OSError:
        return []
    if not stat.S_ISREG(st.st_mode):
        return []
    has_code = any(posixpath.splitext(p)[1].lower() in CODE_EXTENSIONS for p in staged_files)
    if has_code and doc_rel not in staged_files:
        return [
            "PRODUCT_FEATURES_INDEX_NOT_UPDATED: Code changed while docs/PRODUCT_FEATURES_INDEX.md exists and is not staged."
        ]
    return []


def _verify_staged(
    repo: Path,
    allow_patterns: list[str],
    junk_globs: list[str],
    max_files: int,
    max_diff_bytes: int,
) -> dict[str, Any]:
    if max_files <= 0:
        raise CliError("--max-files must be a positive integer.")
    if max_diff_bytes <= 0:
        raise CliError("--max-diff-bytes must be a positive integer.")

    ns_proc = _run_git(repo, ["diff", "--cached", "--name-status", "-z", "--no-ext-diff"])
    staged_files = _parse_cached_name_status_z(ns_proc.stdout)

    unexpected = [p for p in staged_files if not _matches_allow(p, allow_patterns)]
    junk_staged = [p for p in staged_files if _matches_junk(p, junk_globs)]

    violations: list[dict[str, str]] = []
    warnings: list[str] = []

    if unexpected:
        violations.append(
            {
                "code": "UNEXPECTED_STAGED_FILES",
                "message": f"{len(unexpected)} staged file(s) fall outside --allow.",
            }
        )
    if junk_staged:
        violations.append(
            {
                "code": "JUNK_STAGED_FILES",
                "message": f"{len(junk_staged)} staged file(s) match --junk-globs.",
            }
        )
    if len(staged_files) > max_files:
        violations.append(
            {
                "code": "MAX_FILES_EXCEEDED",
                "message": f"Staged file count {len(staged_files)} exceeds --max-files {max_files}.",
            }
        )

    diff_truncated = False
    secret_findings: list[dict[str, Any]] = []
    if staged_files:
        diff_proc = _run_git(
            repo,
            ["diff", "--cached", "--unified=0", "--no-color", "--no-ext-diff"],
        )
        diff_text = diff_proc.stdout
        if len(diff_text.encode("utf-8", errors="replace")) > max_diff_bytes:
            diff_truncated = True
            diff_text = diff_text[:max_diff_bytes]
            warnings.append(
                f"DIFF_SCAN_TRUNCATED: Staged diff exceeded {max_diff_bytes} bytes; scan truncated."
            )
        secret_findings = _scan_unified_diff(diff_text)
        if secret_findings:
            violations.append(
                {
                    "code": "SECRET_LEAK_DETECTED",
                    "message": f"Detected {len(secret_findings)} potential secret(s) in staged diff.",
                }
            )
        warnings.extend(_check_feature_index_warning(repo, staged_files))
    else:
        warnings.append("NO_STAGED_FILES: Index has no staged changes.")

    exit_code = EXIT_POLICY if violations else EXIT_OK
    return {
        "status": "fail" if violations else "pass",
        "command": "verify-staged",
        "repo": str(repo),
        "branch": _current_branch(repo),
        "allow": allow_patterns,
        "junk_globs": junk_globs,
        "max_files": max_files,
        "staged_count": len(staged_files),
        "staged_files": staged_files,
        "unexpected_staged_files": unexpected,
        "junk_staged_files": junk_staged,
        "secret_findings": secret_findings,
        "diff_truncated": diff_truncated,
        "violations": violations,
        "warnings": warnings,
        "errors": [],
        "exit_code": exit_code,
    }


def _scan_worktree_for_dry_run(
    repo: Path,
    would_stage: list[str],
    untracked: set[str],
    max_diff_bytes: int,
) -> tuple[list[dict[str, Any]], bool]:
    findings: list[dict[str, Any]] = []
    truncated = False
    remaining = max_diff_bytes

    staged_diff = _run_git(repo, ["diff", "--cached", "--unified=0", "--no-color", "--no-ext-diff"]).stdout
    if staged_diff:
        chunk = staged_diff[:remaining]
        if len(staged_diff) > remaining:
            truncated = True
        findings.extend(_scan_unified_diff(chunk))
        remaining = max(0, remaining - len(chunk))

    tracked_candidates = [p for p in would_stage if p not in untracked]
    for i in range(0, len(tracked_candidates), BATCH_SIZE):
        if remaining <= 0:
            truncated = True
            break
        batch = tracked_candidates[i : i + BATCH_SIZE]
        wt_diff = _run_git(
            repo,
            ["diff", "--unified=0", "--no-color", "--no-ext-diff", "--", *batch],
        ).stdout
        chunk = wt_diff[:remaining]
        if len(wt_diff) > remaining:
            truncated = True
        findings.extend(_scan_unified_diff(chunk))
        remaining = max(0, remaining - len(chunk))

    for rel in would_stage:
        if rel not in untracked:
            continue
        if remaining <= 0:
            truncated = True
            break
        file_path = repo / rel
        try:
            blob = _safe_read_regular_file(file_path, remaining, f"untracked file {rel}")
        except CliError:
            # Skip symlinks/oversized untracked files in dry-run secret preview.
            truncated = True
            continue
        text = blob.decode("utf-8", errors="ignore")
        remaining = max(0, remaining - len(blob))
        for line_no, line in enumerate(text.splitlines(), start=1):
            findings.extend(_scan_text_line(rel, line_no, line))

    return findings, truncated


def _unstage_paths(repo: Path, paths: list[str], has_head: bool) -> None:
    if not paths:
        return
    for i in range(0, len(paths), BATCH_SIZE):
        batch = paths[i : i + BATCH_SIZE]
        if has_head:
            _run_git(repo, ["reset", "-q", "HEAD", "--", *batch], read_only=False)
        else:
            _run_git(repo, ["rm", "--cached", "-q", "--ignore-unmatch", "--", *batch], read_only=False)


def _stage_paths(repo: Path, paths: list[str]) -> None:
    if not paths:
        return
    for i in range(0, len(paths), BATCH_SIZE):
        batch = paths[i : i + BATCH_SIZE]
        _run_git(repo, ["add", "--", *batch], read_only=False)


def _validate_message(message: str) -> str:
    if "\x00" in message:
        raise CliError("Commit message must not contain NUL bytes.")
    cleaned = message.strip()
    if not cleaned:
        raise CliError("Commit message must not be empty.")
    if len(cleaned.encode("utf-8")) > MAX_COMMIT_MESSAGE_BYTES:
        raise CliError(f"Commit message exceeds {MAX_COMMIT_MESSAGE_BYTES} bytes.")
    return cleaned


def _execute_commit(
    repo: Path,
    allow_patterns: list[str],
    junk_globs: list[str],
    message: str,
    max_files: int,
    max_diff_bytes: int,
    stage_allowed: bool,
    dry_run: bool,
) -> dict[str, Any]:
    clean_msg = _validate_message(message)
    if max_files <= 0:
        raise CliError("--max-files must be a positive integer.")
    if max_diff_bytes <= 0:
        raise CliError("--max-diff-bytes must be a positive integer.")

    preflight, untracked = _inspect_preflight(repo, allow_patterns, junk_globs)
    unexpected_staged: list[str] = preflight["already_staged_unexpected"]
    allowed_dirty: list[str] = preflight["allowed_dirty"]
    allowed_staged: list[str] = preflight["allowed_staged"]
    sibling_wip: list[str] = preflight["sibling_wip"]
    junk_artifacts: list[str] = preflight["junk_artifacts"]

    base: dict[str, Any] = {
        "command": "commit",
        "repo": str(repo),
        "branch": preflight["branch"],
        "allow": allow_patterns,
        "dry_run": dry_run,
        "committed": False,
        "pushed": False,
        "push_forbidden": True,
        "commit_sha": None,
        "unstaged_unexpected": [],
        "committed_files": [],
        "would_stage": allowed_dirty,
        "would_unstage": unexpected_staged if stage_allowed else [],
        "sibling_wip_preserved": sibling_wip,
        "junk_excluded": junk_artifacts,
        "secret_findings": [],
        "violations": [],
        "warnings": [],
        "errors": [],
    }

    if unexpected_staged and not stage_allowed:
        base["status"] = "fail"
        base["violations"].append(
            {
                "code": "UNEXPECTED_STAGED_FILES",
                "message": (
                    "Unexpected files are already staged. Refusing to modify index; "
                    "pass --stage-allowed to unstage unintended entries safely."
                ),
            }
        )
        base["exit_code"] = EXIT_POLICY
        return base

    planned_files = sorted(set(allowed_staged) | set(allowed_dirty))
    if not planned_files:
        base["status"] = "fail"
        base["violations"].append(
            {
                "code": "NOTHING_TO_COMMIT",
                "message": "No allowed non-junk changes are staged or dirty.",
            }
        )
        base["exit_code"] = EXIT_POLICY
        return base

    if len(planned_files) > max_files:
        base["status"] = "fail"
        base["violations"].append(
            {
                "code": "MAX_FILES_EXCEEDED",
                "message": f"Planned file count {len(planned_files)} exceeds --max-files {max_files}.",
            }
        )
        base["exit_code"] = EXIT_POLICY
        return base

    if dry_run:
        findings, truncated = _scan_worktree_for_dry_run(repo, allowed_dirty, untracked, max_diff_bytes)
        base["secret_findings"] = findings
        if truncated:
            base["warnings"].append("DIFF_SCAN_TRUNCATED: Dry-run scan exceeded byte budget.")
        base["warnings"].extend(_check_feature_index_warning(repo, planned_files))
        if findings:
            base["status"] = "fail"
            base["violations"].append(
                {
                    "code": "SECRET_LEAK_DETECTED",
                    "message": f"Detected {len(findings)} potential secret(s) in planned commit diff.",
                }
            )
            base["exit_code"] = EXIT_POLICY
            return base
        base["status"] = "pass"
        base["exit_code"] = EXIT_OK
        return base

    has_head = _has_head(repo)
    if stage_allowed and unexpected_staged:
        _unstage_paths(repo, unexpected_staged, has_head)
        base["unstaged_unexpected"] = unexpected_staged

    newly_staged = [p for p in allowed_dirty if p not in allowed_staged]
    _stage_paths(repo, allowed_dirty)

    verify = _verify_staged(repo, allow_patterns, junk_globs, max_files, max_diff_bytes)
    base["secret_findings"] = verify["secret_findings"]
    base["warnings"].extend(verify["warnings"])

    if verify["exit_code"] != EXIT_OK or not verify["staged_files"]:
        # Atomic rollback of newly staged files on verification failure.
        _unstage_paths(repo, newly_staged, has_head)
        base["status"] = "fail"
        base["violations"] = verify["violations"] or [
            {"code": "NOTHING_TO_COMMIT", "message": "No files remained staged after verification."}
        ]
        base["exit_code"] = EXIT_POLICY
        return base

    _run_git(repo, ["commit", "-m", clean_msg], read_only=False)
    sha = _run_git(repo, ["rev-parse", "HEAD"]).stdout.strip()

    base["status"] = "pass"
    base["committed"] = True
    base["commit_sha"] = sha
    base["committed_files"] = verify["staged_files"]
    base["exit_code"] = EXIT_OK
    return base


def _format_human(payload: dict[str, Any]) -> str:
    status = str(payload.get("status", "error")).upper()
    cmd = payload.get("command", "git-safe-commit")
    lines = [f"[{status}] {cmd} (exit {payload.get('exit_code', EXIT_ERROR)})"]
    if cmd == "preflight":
        counts = payload.get("counts", {})
        lines.append(
            "  allowed_dirty={allowed_dirty} sibling_wip={sibling_wip} "
            "junk={junk_artifacts} unexpected_staged={already_staged_unexpected}".format(**counts)
        )
    elif cmd == "verify-staged":
        lines.append(
            f"  staged={payload.get('staged_count', 0)} "
            f"unexpected={len(payload.get('unexpected_staged_files', []))} "
            f"junk={len(payload.get('junk_staged_files', []))} "
            f"secrets={len(payload.get('secret_findings', []))}"
        )
    elif cmd == "commit":
        if payload.get("dry_run"):
            lines.append(f"  dry_run=true would_stage={len(payload.get('would_stage', []))} pushed=false")
        elif payload.get("committed"):
            lines.append(
                f"  commit={payload.get('commit_sha')} files={len(payload.get('committed_files', []))} pushed=false"
            )
    for err in payload.get("errors", []):
        lines.append(f"  error: {err}")
    for viol in payload.get("violations", []):
        lines.append(f"  violation [{viol.get('code')}]: {viol.get('message')}")
    for warn in payload.get("warnings", []):
        lines.append(f"  warning: {warn}")
    return "\n".join(lines)


def _emit(payload: dict[str, Any], as_json: bool) -> int:
    if as_json:
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(_format_human(payload) + "\n")
    return int(payload.get("exit_code", EXIT_ERROR))


def _build_parser() -> _SafeArgumentParser:
    parser = _SafeArgumentParser(
        prog="git_safe_commit.py",
        description=(
            "Safe local Git preflight, staged diff verification, and allowlist-only commit CLI "
            "(all subcommands support --json; exit 0=ok, 1=error, 2=policy violation)."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pre = sub.add_parser("preflight", help="Classify repo dirtiness against allowlist and junk globs.")
    p_pre.add_argument("--repo", required=True, help="Path to target Git repository.")
    p_pre.add_argument("--allow", required=True, help="CSV repo-relative paths/globs or @allowlist-file.")
    p_pre.add_argument("--junk-globs", default=None, help="CSV junk artifact globs.")
    p_pre.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_ver = sub.add_parser("verify-staged", help="Verify staged files against allowlist, junk, and secret rules.")
    p_ver.add_argument("--repo", required=True, help="Path to target Git repository.")
    p_ver.add_argument("--allow", required=True, help="CSV repo-relative paths/globs or @allowlist-file.")
    p_ver.add_argument("--junk-globs", default=None, help="CSV junk artifact globs.")
    p_ver.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES, help="Maximum allowed staged files.")
    p_ver.add_argument(
        "--max-diff-bytes",
        type=int,
        default=DEFAULT_MAX_DIFF_BYTES,
        help="Maximum staged diff bytes to scan for secrets.",
    )
    p_ver.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_com = sub.add_parser("commit", help="Safely stage allowlist paths and create a local commit (never pushes).")
    p_com.add_argument("--repo", required=True, help="Path to target Git repository.")
    p_com.add_argument("--allow", required=True, help="CSV repo-relative paths/globs or @allowlist-file.")
    p_com.add_argument("--message", required=True, help="Local commit message.")
    p_com.add_argument("--junk-globs", default=None, help="CSV junk artifact globs.")
    p_com.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES, help="Maximum allowed staged files.")
    p_com.add_argument(
        "--max-diff-bytes",
        type=int,
        default=DEFAULT_MAX_DIFF_BYTES,
        help="Maximum diff bytes to scan for secrets.",
    )
    p_com.add_argument(
        "--stage-allowed",
        action="store_true",
        help="Safely unstage unintended index entries outside --allow (preserving worktree) before staging allowlist.",
    )
    p_com.add_argument("--dry-run", action="store_true", help="Simulate commit without mutating index or HEAD.")
    p_com.add_argument("--json", action="store_true", help="Emit JSON output.")

    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in raw_argv
    command = raw_argv[0] if raw_argv and not raw_argv[0].startswith("-") else "unknown"
    try:
        parser = _build_parser()
        args = parser.parse_args(raw_argv)
        as_json = bool(getattr(args, "json", False))
        command = args.command

        repo = _validate_repo(args.repo)
        allow_patterns = _parse_allow_spec(args.allow, repo)
        junk_globs = _parse_junk_globs(args.junk_globs)

        if command == "preflight":
            payload, _ = _inspect_preflight(repo, allow_patterns, junk_globs)
        elif command == "verify-staged":
            payload = _verify_staged(repo, allow_patterns, junk_globs, args.max_files, args.max_diff_bytes)
        elif command == "commit":
            payload = _execute_commit(
                repo,
                allow_patterns,
                junk_globs,
                args.message,
                args.max_files,
                args.max_diff_bytes,
                bool(args.stage_allowed),
                bool(args.dry_run),
            )
        else:
            raise CliError(f"Unsupported command: {command}")
        return _emit(payload, as_json)
    except CliError as exc:
        return _emit(
            {
                "status": "error",
                "command": command,
                "errors": [str(exc)],
                "violations": [],
                "warnings": [],
                "exit_code": EXIT_ERROR,
            },
            as_json,
        )


if __name__ == "__main__":
    raise SystemExit(main())
