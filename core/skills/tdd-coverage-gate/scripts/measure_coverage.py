#!/usr/bin/env python3
"""Zero-dependency cross-language coverage gate CLI (python, rust, swift, go, node).

Supports two modes:
  1. Measurement mode (default):
     measure_coverage.py --lang <auto|python|rust|swift|go|node> --target <path> --threshold 85 --json
  2. Artifact parsing mode:
     measure_coverage.py parse --format <llvm-cov|go-cover|lcov|istanbul> --input <file> --threshold 85 --json

Exit codes:
  0  ok == true and passed == true (coverage >= threshold)
  1  fail-closed on threshold miss, test failure, missing toolchain, parse error, or invalid input
"""

from __future__ import annotations

import argparse
import ast
import atexit
import contextlib
import fnmatch
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_FAIL = 1

SUPPORTED_LANGS = ("auto", "python", "rust", "swift", "go", "node")
SUPPORTED_FORMATS = ("llvm-cov", "go-cover", "lcov", "istanbul")

COV_TMP_PREFIX = "pob-cov-"
COV_OWNER_PID_FILE = ".owner.pid"
COV_STALE_ORPHAN_AGE_SECS = 3600
RUST_LLVM_PROFILE_PATTERN = "rust-%4m.profraw"

_ACTIVE_TEMP_DIRS: set[Path] = set()
_ACTIVE_PROCS: set[subprocess.Popen[str]] = set()
_IN_SIGNAL_CLEANUP = False

DEFAULT_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".venv",
        "venv",
        "node_modules",
        "target",
        ".build",
        "dist",
        "build",
    }
)

# Dynamically assembled hygiene regexes so public source contains no literal path/token examples.
_UNIX_HOME_RE = re.compile(
    r"(?<![A-Za-z0-9_])/(" + "Users" + "|" + "home" + r")/[A-Za-z0-9._-]+"
)
_WIN_HOME_RE = re.compile(
    r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/]" + "Users" + r"[\\/][A-Za-z0-9._-]+"
)
_SECRET_RE = re.compile(
    r"(?:"
    + r"(?<![A-Za-z0-9-])" + "sk-" + r"(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{12,}|"
    + r"(?<![A-Za-z0-9-])" + "gh" + "p_" + r"[A-Za-z0-9]{12,}|"
    + r"(?<![A-Za-z0-9-])" + "github_" + "pat_" + r"[A-Za-z0-9_]{12,}|"
    + r"(?<![A-Za-z0-9-])(?:" + "AK" + "IA|" + "AS" + "IA" + r")[0-9A-Z]{12,}|"
    + r"(?<![A-Za-z0-9-])" + "xox" + r"[baprs]-[A-Za-z0-9-]{10,}|"
    + r"-----BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY-----|"
    + r"(?i:\bBearer\s+[A-Za-z0-9._~+/=-]{16,})|"
    + r"(?i:\b(?:api_key|apikey|access_token|auth_token|secret_key|password)\s*[:=]\s*['\"]?[^\s'\"]{8,})"
    + r")"
)

_GO_FUNC_LINE_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):\s+(?P<name>\S+)\s+(?P<pct>\d+(?:\.\d+)?)%\s*$"
)
_GO_TOTAL_LINE_RE = re.compile(
    r"^total:\s+\(statements\)\s+(?P<pct>\d+(?:\.\d+)?)%\s*$"
)
_NODE_TABLE_LINE_RE = re.compile(
    r"^[ℹ#\s]*(?:[│|]\s*)?(?P<file>[^│|]+?)\s*[│|]\s*(?P<line>\d+(?:\.\d+)?)\s*[│|]\s*(?P<branch>\d+(?:\.\d+)?)\s*[│|]\s*(?P<func>\d+(?:\.\d+)?)\s*[│|]\s*(?P<uncov>[^│|]*)$"
)


# ---------------------------------------------------------------------------
# Redaction & Path Safety
# ---------------------------------------------------------------------------

def redact_text(value: str) -> str:
    """Redact user home prefixes and obvious credential patterns from any output text."""
    out = _UNIX_HOME_RE.sub("~", value)
    out = _WIN_HOME_RE.sub("~", out)
    out = _SECRET_RE.sub("[REDACTED]", out)
    return out


def sanitize_display_path(raw_path: str, repo_root: Path | None = None) -> str:
    """Convert raw file path into a safe POSIX relative path without user home leakage."""
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned:
        return ""
    if repo_root is not None:
        try:
            p = Path(cleaned)
            if p.is_absolute():
                try:
                    return redact_text(p.relative_to(repo_root).as_posix())
                except ValueError:
                    pass
                try:
                    return redact_text(p.resolve(strict=False).relative_to(repo_root.resolve(strict=False)).as_posix())
                except (OSError, ValueError):
                    pass
        except OSError:
            pass
    return redact_text(cleaned)


def has_traversal_segment(raw: str) -> bool:
    """Reject explicit parent-directory traversal segments."""
    normalized = raw.replace("\\", "/")
    return ".." in [seg for seg in normalized.split("/") if seg]


def validate_input_path(raw: str, *, expect_dir: bool = False, expect_file: bool = False, label: str = "path") -> tuple[Path | None, str | None]:
    """Fail-closed validation for explicit CLI input paths (traversal, symlink, existence, type)."""
    if not raw or not raw.strip():
        return None, f"Empty {label}."
    if has_traversal_segment(raw):
        return None, f"Traversal segment ('..') rejected in {label}: {redact_text(raw)}"
    path = Path(raw)
    if path.is_symlink():
        return None, f"Symlink rejected for {label}: {redact_text(raw)}"
    if not path.exists():
        return None, f"Missing {label}: {redact_text(raw)}"
    if expect_dir and not path.is_dir():
        return None, f"Expected directory for {label}: {redact_text(raw)}"
    if expect_file and not path.is_file():
        return None, f"Expected regular file for {label}: {redact_text(raw)}"
    return path, None


def make_result(
    *,
    ok: bool,
    passed: bool,
    language: str,
    threshold_pct: float,
    line_coverage_pct: float | None = None,
    function_coverage_pct: float | None = None,
    files: list[dict[str, Any]] | None = None,
    uncovered_functions: list[dict[str, Any]] | None = None,
    error_code: str | None = None,
    error: str | None = None,
    tool_missing: bool = False,
    install_hint: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build strict normalized JSON output payload."""
    payload: dict[str, Any] = {
        "ok": ok,
        "passed": passed,
        "language": language,
        "threshold_pct": round(float(threshold_pct), 2),
        "line_coverage_pct": None if line_coverage_pct is None else round(float(line_coverage_pct), 2),
        "function_coverage_pct": None if function_coverage_pct is None else round(float(function_coverage_pct), 2),
        "files": files if files is not None else [],
        "uncovered_functions": uncovered_functions if uncovered_functions is not None else [],
        "error_code": error_code,
    }
    if error is not None:
        payload["error"] = redact_text(error)
    if tool_missing:
        payload["tool_missing"] = True
    if install_hint is not None:
        payload["install_hint"] = install_hint
    if extra:
        payload.update(extra)
    return payload


def _pct(covered: int, total: int) -> float | None:
    if total <= 0:
        return None
    return round((covered / total) * 100.0, 2)


def _matches_target(rel_path: str, targets: list[str], repo_root: Path | None = None) -> bool:
    if not targets:
        return True
    norm_path = rel_path.replace("\\", "/").lstrip("./")
    if repo_root is not None:
        try:
            p = Path(rel_path)
            if p.is_absolute():
                norm_path = p.resolve(strict=False).relative_to(repo_root.resolve(strict=False)).as_posix()
        except (OSError, ValueError):
            pass
    for raw_t in targets:
        t = raw_t.replace("\\", "/").lstrip("./").rstrip("/")
        if not t or t == ".":
            return True
        if repo_root is not None and Path(raw_t).is_absolute():
            try:
                t = Path(raw_t).resolve(strict=False).relative_to(repo_root.resolve(strict=False)).as_posix().rstrip("/")
            except (OSError, ValueError):
                t = Path(raw_t).as_posix().rstrip("/")
        if norm_path == t or norm_path.startswith(t + "/"):
            return True
        if fnmatch.fnmatch(norm_path, t) or fnmatch.fnmatch(Path(norm_path).name, t):
            return True
        if norm_path.endswith("/" + t) or ("/" + t + "/") in ("/" + norm_path + "/"):
            return True
    return False


def _matches_exclude(rel_path: str, excludes: list[str]) -> bool:
    if not excludes:
        return False
    norm_path = rel_path.replace("\\", "/").lstrip("./")
    base = Path(norm_path).name
    for raw_ex in excludes:
        ex = raw_ex.replace("\\", "/").lstrip("./").rstrip("/")
        if not ex:
            continue
        if norm_path == ex or norm_path.startswith(ex + "/"):
            return True
        if fnmatch.fnmatch(norm_path, ex) or fnmatch.fnmatch(base, ex):
            return True
    return False


def _filter_coverage_entries(
    files: list[dict[str, Any]],
    uncovered_funcs: list[dict[str, Any]],
    targets: list[str],
    excludes: list[str],
    repo_root: Path | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    kept_files: list[dict[str, Any]] = []
    kept_paths: set[str] = set()
    excluded_count = 0
    for item in files:
        fpath = str(item.get("path", ""))
        if _matches_exclude(fpath, excludes):
            excluded_count += 1
            continue
        if targets and not _matches_target(fpath, targets, repo_root=repo_root):
            continue
        kept_files.append(item)
        kept_paths.add(fpath)

    kept_funcs = [
        fn for fn in uncovered_funcs
        if (str(fn.get("path", "")) in kept_paths)
        or (not kept_paths and not targets and not _matches_exclude(str(fn.get("path", "")), excludes))
    ]
    return kept_files, kept_funcs, excluded_count


def _evaluate_pass(
    line_pct: float | None,
    func_pct: float | None,
    threshold_pct: float,
    func_threshold_pct: float | None = None,
) -> tuple[bool, str | None]:
    if line_pct is None:
        return False, "E_NO_COVERAGE_DATA"
    if line_pct < threshold_pct:
        return False, "E_COVERAGE_BELOW_THRESHOLD"
    if func_threshold_pct is not None and func_pct is not None and func_pct < func_threshold_pct:
        return False, "E_FUNC_COVERAGE_BELOW_THRESHOLD"
    return True, None


def _is_pid_alive(pid: int) -> bool:
    """Return True if a process with the given PID exists (fail-safe on EPERM)."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True


def _safe_rmtree(path: Path) -> bool:
    """Remove a real directory without ever following a top-level symlink."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return False
    shutil.rmtree(path, ignore_errors=True)
    return not path.exists()


def _resolve_tmp_root(base_dir: Path | None = None) -> Path:
    if base_dir is not None:
        return base_dir
    for env_key in ("TMPDIR", "TEMP", "TMP"):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            cand = Path(raw)
            try:
                st = os.lstat(cand)
            except OSError:
                continue
            if not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode):
                return cand
    return Path(tempfile.gettempdir())


def _read_owner_pid(entry_path: Path) -> int | None:
    """Read positive owner PID from a regular (non-symlink) .owner.pid marker."""
    owner_file = entry_path / COV_OWNER_PID_FILE
    try:
        st = os.lstat(owner_file)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    try:
        with open(owner_file, "r", encoding="utf-8") as fh:
            raw = fh.read(64).strip()
    except OSError:
        return None
    if not raw.isdigit():
        return None
    pid = int(raw)
    return pid if pid > 0 else None


def reap_stale_cov_tempdirs(
    tmp_root: Path | None = None,
    *,
    max_age_secs: float = COV_STALE_ORPHAN_AGE_SECS,
    now: float | None = None,
) -> list[str]:
    """Sweep stale pob-cov-* directories left behind by killed runs without touching live runs or symlinks."""
    base = _resolve_tmp_root(tmp_root)
    now_ts = time.time() if now is None else now
    reaped: list[str] = []
    try:
        names = os.listdir(base)
    except OSError:
        return reaped
    for name in names:
        if not name.startswith(COV_TMP_PREFIX):
            continue
        entry_path = base / name
        try:
            st = os.lstat(entry_path)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            continue
        owner_pid = _read_owner_pid(entry_path)
        should_reap = False
        if owner_pid is not None:
            if not _is_pid_alive(owner_pid):
                should_reap = True
        elif (now_ts - st.st_mtime) > max_age_secs:
            should_reap = True
        if should_reap and _safe_rmtree(entry_path):
            reaped.append(name)
    return reaped


def _terminate_process_group(proc: subprocess.Popen[str]) -> None:
    """Terminate an active child subprocess and its entire process group cleanly."""
    if proc.poll() is not None:
        return
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        except OSError:
            try:
                proc.terminate()
            except OSError:
                pass
        try:
            proc.wait(timeout=0.5)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
    else:
        try:
            proc.terminate()
            proc.wait(timeout=0.5)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=2.0)
            except Exception:
                pass


def _cleanup_active_resources() -> None:
    """Idempotent cleanup for active child process groups and ephemeral coverage temp dirs."""
    for proc in list(_ACTIVE_PROCS):
        try:
            _terminate_process_group(proc)
        finally:
            _ACTIVE_PROCS.discard(proc)
    for tmp_path in list(_ACTIVE_TEMP_DIRS):
        try:
            _safe_rmtree(tmp_path)
        finally:
            _ACTIVE_TEMP_DIRS.discard(tmp_path)


atexit.register(_cleanup_active_resources)


@contextlib.contextmanager
def _managed_cov_tempdir(base_dir: Path | None = None) -> Iterator[Path]:
    """Create a prefixed run temp dir with PID marker, pre-run stale reaping, and signal/atexit cleanup."""
    tmp_root = _resolve_tmp_root(base_dir)
    reap_stale_cov_tempdirs(tmp_root)
    tmp_path = Path(tempfile.mkdtemp(prefix=COV_TMP_PREFIX, dir=str(tmp_root)))
    _ACTIVE_TEMP_DIRS.add(tmp_path)
    try:
        (tmp_path / COV_OWNER_PID_FILE).write_text(f"{os.getpid()}\n", encoding="utf-8")
    except OSError:
        pass

    installed_signals: list[tuple[int, Any]] = []
    if threading.current_thread() is threading.main_thread():
        def _on_signal(signum: int, _frame: Any) -> None:
            global _IN_SIGNAL_CLEANUP
            if not _IN_SIGNAL_CLEANUP:
                _IN_SIGNAL_CLEANUP = True
                try:
                    _cleanup_active_resources()
                finally:
                    _IN_SIGNAL_CLEANUP = False
            signal.signal(signum, signal.SIG_DFL)
            signal.raise_signal(signum)

        for sig_name in ("SIGTERM", "SIGINT"):
            sig = getattr(signal, sig_name, None)
            if sig is None:
                continue
            try:
                prev = signal.getsignal(sig)
                signal.signal(sig, _on_signal)
                installed_signals.append((sig, prev))
            except (OSError, ValueError):
                pass
    try:
        yield tmp_path
    finally:
        for sig, prev in installed_signals:
            try:
                signal.signal(sig, prev)
            except (OSError, ValueError):
                pass
        _ACTIVE_TEMP_DIRS.discard(tmp_path)
        _safe_rmtree(tmp_path)


def resolve_rust_cov_target_dir(repo_root: Path, *, cache_base: Path | None = None) -> Path:
    """Resolve a deterministic, shared, out-of-repo CARGO_TARGET_DIR for instrumented Rust builds."""
    resolved_repo = str(repo_root.resolve(strict=False))
    repo_hash = hashlib.sha256(resolved_repo.encode("utf-8")).hexdigest()[:16]
    if cache_base is not None:
        if has_traversal_segment(str(cache_base)):
            raise ValueError(f"Traversal segment rejected in cache_base: {redact_text(str(cache_base))}")
        base = cache_base
    else:
        xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
        if xdg:
            if has_traversal_segment(xdg):
                raise ValueError(f"Traversal segment rejected in XDG_CACHE_HOME: {redact_text(xdg)}")
            xdg_path = Path(xdg)
            if xdg_path.is_symlink():
                raise ValueError(f"Symlink rejected in XDG_CACHE_HOME: {redact_text(xdg)}")
            base = xdg_path / "pob-cov-target"
        else:
            base = Path.home() / ".cache" / "pob-cov-target"

    if base.is_symlink():
        raise ValueError(f"Symlink rejected for coverage cache root: {redact_text(str(base))}")
    target_dir = base / repo_hash
    if target_dir.is_symlink():
        raise ValueError(f"Symlink rejected for coverage target dir: {redact_text(str(target_dir))}")
    target_dir.mkdir(parents=True, exist_ok=True)
    try:
        st = os.lstat(target_dir)
    except OSError as exc:
        raise ValueError(f"Failed to inspect coverage target dir: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Coverage target dir is not a real directory: {redact_text(str(target_dir))}")
    return target_dir


def build_rust_instrument_env(
    repo_root: Path,
    tmp_dir: Path,
    *,
    base_env: dict[str, str] | None = None,
    cache_base: Path | None = None,
) -> dict[str, str]:
    """Build deterministic env for rustc -C instrument-coverage with shared target dir and bounded profraw pool."""
    src_env = os.environ if base_env is None else base_env
    existing_flags = src_env.get("RUSTFLAGS", "").strip()
    if "-C instrument-coverage" in existing_flags:
        rustflags = existing_flags
    else:
        rustflags = f"{existing_flags} -C instrument-coverage".strip()
    cov_target_dir = resolve_rust_cov_target_dir(repo_root, cache_base=cache_base)
    return {
        "RUSTFLAGS": rustflags,
        "LLVM_PROFILE_FILE": str(tmp_dir / RUST_LLVM_PROFILE_PATTERN),
        "CARGO_TARGET_DIR": str(cov_target_dir),
    }


def _run_subprocess(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
    timeout: int = 300,
) -> tuple[int, str, str]:
    merged_env = os.environ.copy()
    merged_env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env:
        merged_env.update(env)
    proc: subprocess.Popen[str] | None = None
    try:
        popen_kwargs: dict[str, Any] = {
            "cwd": str(cwd),
            "env": merged_env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "shell": False,
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **popen_kwargs)
        _ACTIVE_PROCS.add(proc)
        out, err = proc.communicate(timeout=timeout)
        return proc.returncode, out or "", err or ""
    except subprocess.TimeoutExpired:
        if proc is not None:
            _terminate_process_group(proc)
        return 124, "", f"Command timed out after {timeout}s."
    except OSError as exc:
        return 127, "", f"Failed to execute command: {exc}"
    finally:
        if proc is not None:
            if proc.poll() is None:
                _terminate_process_group(proc)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None and not stream.closed:
                    try:
                        stream.close()
                    except OSError:
                        pass
            _ACTIVE_PROCS.discard(proc)


def _tail_text(text: str, max_lines: int = 20, max_chars: int = 1600) -> str:
    lines = [ln for ln in text.strip().splitlines() if ln.strip()]
    tail = "\n".join(lines[-max_lines:])
    if len(tail) > max_chars:
        tail = tail[-max_chars:]
    return redact_text(tail)


def _get_changed_files(repo_root: Path, git_ref: str) -> tuple[list[str], str | None]:
    if not shutil.which("git"):
        return [], "git executable not found for --changed-since."
    if git_ref.startswith("-"):
        return [], f"Invalid --changed-since ref: {git_ref}"
    rc, out, err = _run_subprocess(["git", "diff", "--name-only", git_ref], cwd=repo_root, timeout=30)
    if rc != 0:
        return [], f"git diff failed: {_tail_text(err or out, max_lines=5)}"
    changed = [line.strip().replace("\\", "/") for line in out.splitlines() if line.strip()]
    return changed, None


# ---------------------------------------------------------------------------
# Coverage Artifact Parsers (llvm-cov, go-cover, lcov, istanbul, node-spec)
# ---------------------------------------------------------------------------

def _expand_llvm_uncovered_lines(segments: Any) -> list[int]:
    """Extract sorted uncovered line numbers from llvm-cov segment array if present."""
    if not isinstance(segments, list) or not segments:
        return []
    uncovered: set[int] = set()
    for seg in segments:
        # llvm-cov segment tuple: [line, col, count, hasCount, isRegionEntry, isGapRegion]
        if isinstance(seg, list) and len(seg) >= 5:
            line_no, _col, count, has_count, is_region = seg[0], seg[1], seg[2], seg[3], seg[4]
            if isinstance(line_no, int) and has_count and is_region and count == 0:
                uncovered.add(line_no)
    return sorted(uncovered)


def parse_llvm_cov_json(
    text: str,
    *,
    language: str = "llvm-cov",
    threshold_pct: float = 85.0,
    func_threshold_pct: float | None = None,
    targets: list[str] | None = None,
    excludes: list[str] | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Parse llvm-cov JSON export (used by Rust cargo-llvm-cov and Swift codecov)."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        return make_result(
            ok=False,
            passed=False,
            language=language,
            threshold_pct=threshold_pct,
            error_code="E_PARSE_ERROR",
            error=f"Malformed llvm-cov JSON: {exc.msg}",
        )

    if not isinstance(doc, dict) or not isinstance(doc.get("data"), list) or not doc["data"]:
        return make_result(
            ok=False,
            passed=False,
            language=language,
            threshold_pct=threshold_pct,
            error_code="E_PARSE_ERROR",
            error="Invalid llvm-cov JSON: missing non-empty 'data' array.",
        )

    entry = doc["data"][0]
    if not isinstance(entry, dict) or not isinstance(entry.get("files"), list):
        return make_result(
            ok=False,
            passed=False,
            language=language,
            threshold_pct=threshold_pct,
            error_code="E_PARSE_ERROR",
            error="Invalid llvm-cov JSON: missing 'data[0].files' array.",
        )

    files: list[dict[str, Any]] = []
    for fobj in entry["files"]:
        if not isinstance(fobj, dict):
            continue
        raw_name = str(fobj.get("filename", ""))
        summary = fobj.get("summary")
        if not raw_name or not isinstance(summary, dict):
            continue
        lines_s = summary.get("lines") or {}
        funcs_s = summary.get("functions") or {}
        lines_total = int(lines_s.get("count", 0))
        lines_cov = int(lines_s.get("covered", 0))
        line_pct = float(lines_s.get("percent")) if isinstance(lines_s.get("percent"), (int, float)) else _pct(lines_cov, lines_total)
        funcs_total = int(funcs_s.get("count", 0))
        funcs_cov = int(funcs_s.get("covered", 0))
        func_pct = float(funcs_s.get("percent")) if isinstance(funcs_s.get("percent"), (int, float)) else _pct(funcs_cov, funcs_total)
        files.append(
            {
                "path": sanitize_display_path(raw_name, repo_root),
                "line_coverage_pct": None if line_pct is None else round(line_pct, 2),
                "lines_covered": lines_cov,
                "lines_total": lines_total,
                "function_coverage_pct": None if func_pct is None else round(func_pct, 2),
                "functions_covered": funcs_cov,
                "functions_total": funcs_total,
                "uncovered_lines": _expand_llvm_uncovered_lines(fobj.get("segments")),
            }
        )

    uncovered_funcs: list[dict[str, Any]] = []
    raw_funcs = entry.get("functions")
    if isinstance(raw_funcs, list):
        for fn in raw_funcs:
            if not isinstance(fn, dict):
                continue
            count = fn.get("count")
            if count == 0:
                filenames = fn.get("filenames") or []
                raw_fp = str(filenames[0]) if filenames else ""
                regions = fn.get("regions") or []
                line_no = None
                if regions and isinstance(regions[0], list) and regions[0] and isinstance(regions[0][0], int):
                    line_no = regions[0][0]
                uncovered_funcs.append(
                    {
                        "path": sanitize_display_path(raw_fp, repo_root),
                        "name": redact_text(str(fn.get("name", "<unknown>"))),
                        "line": line_no,
                    }
                )

    if not files:
        return make_result(
            ok=False,
            passed=False,
            language=language,
            threshold_pct=threshold_pct,
            error_code="E_PARSE_ERROR",
            error="llvm-cov JSON contained zero valid file coverage records.",
        )

    kept_files, kept_funcs, excluded_count = _filter_coverage_entries(
        files, uncovered_funcs, targets or [], excludes or [], repo_root=repo_root
    )
    if not kept_files:
        return make_result(
            ok=False,
            passed=False,
            language=language,
            threshold_pct=threshold_pct,
            error_code="E_NO_COVERAGE_DATA",
            error="No coverage records matched the provided --target / --exclude filters.",
            extra={"excluded_count": excluded_count},
        )

    tot_lines = sum(int(f["lines_total"]) for f in kept_files)
    cov_lines = sum(int(f["lines_covered"]) for f in kept_files)
    tot_funcs = sum(int(f["functions_total"]) for f in kept_files)
    cov_funcs = sum(int(f["functions_covered"]) for f in kept_files)

    # Use LLVM's exact totals summary if unfiltered and counters agree.
    line_pct = _pct(cov_lines, tot_lines)
    func_pct = _pct(cov_funcs, tot_funcs)
    if not targets and not excludes and isinstance(entry.get("totals"), dict):
        ts = entry["totals"]
        tl = ts.get("lines") or {}
        tf = ts.get("functions") or {}
        if isinstance(tl.get("percent"), (int, float)):
            line_pct = round(float(tl["percent"]), 2)
        if isinstance(tf.get("percent"), (int, float)):
            func_pct = round(float(tf["percent"]), 2)

    passed, err_code = _evaluate_pass(line_pct, func_pct, threshold_pct, func_threshold_pct)
    return make_result(
        ok=True,
        passed=passed,
        language=language,
        threshold_pct=threshold_pct,
        line_coverage_pct=line_pct,
        function_coverage_pct=func_pct,
        files=kept_files,
        uncovered_functions=kept_funcs,
        error_code=err_code,
        extra={"format": "llvm-cov", "excluded_count": excluded_count},
    )


def parse_go_cover_func(
    text: str,
    *,
    language: str = "go",
    threshold_pct: float = 85.0,
    func_threshold_pct: float | None = None,
    targets: list[str] | None = None,
    excludes: list[str] | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Parse output of `go tool cover -func=<coverprofile>`."""
    per_file: dict[str, list[dict[str, Any]]] = {}
    uncovered_funcs: list[dict[str, Any]] = []
    reported_total: float | None = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        mt = _GO_TOTAL_LINE_RE.match(line)
        if mt:
            reported_total = float(mt.group("pct"))
            continue
        mf = _GO_FUNC_LINE_RE.match(line)
        if mf:
            fp = sanitize_display_path(mf.group("file"), repo_root)
            line_no = int(mf.group("line"))
            name = mf.group("name")
            pct = float(mf.group("pct"))
            per_file.setdefault(fp, []).append({"name": name, "line": line_no, "pct": pct})
            if pct <= 0.0:
                uncovered_funcs.append({"path": fp, "name": name, "line": line_no})

    if not per_file and reported_total is None:
        return make_result(
            ok=False,
            passed=False,
            language=language,
            threshold_pct=threshold_pct,
            error_code="E_PARSE_ERROR",
            error="Input does not look like `go tool cover -func` output.",
        )

    files: list[dict[str, Any]] = []
    for fp in sorted(per_file.keys()):
        funcs = per_file[fp]
        tot_f = len(funcs)
        cov_f = sum(1 for f in funcs if f["pct"] > 0.0)
        avg_pct = sum(f["pct"] for f in funcs) / tot_f if tot_f else 0.0
        files.append(
            {
                "path": fp,
                "line_coverage_pct": round(avg_pct, 2),
                "lines_covered": None,
                "lines_total": None,
                "function_coverage_pct": _pct(cov_f, tot_f),
                "functions_covered": cov_f,
                "functions_total": tot_f,
                "uncovered_lines": [],
            }
        )

    kept_files, kept_funcs, excluded_count = _filter_coverage_entries(
        files, uncovered_funcs, targets or [], excludes or [], repo_root=repo_root
    )
    if (targets or excludes) and not kept_files:
        return make_result(
            ok=False,
            passed=False,
            language=language,
            threshold_pct=threshold_pct,
            error_code="E_NO_COVERAGE_DATA",
            error="No Go coverage entries matched the provided --target / --exclude filters.",
            extra={"excluded_count": excluded_count},
        )

    tot_funcs = sum(int(f["functions_total"]) for f in kept_files)
    cov_funcs = sum(int(f["functions_covered"]) for f in kept_files)
    func_pct = _pct(cov_funcs, tot_funcs)

    if len(kept_files) == len(files) and reported_total is not None and not targets and not excludes:
        line_pct = round(reported_total, 2)
    elif len(kept_files) == len(files) and reported_total is not None and excluded_count == 0:
        line_pct = round(reported_total, 2)
    elif kept_files:
        # Weighted average across functions when filtered subset is requested.
        all_pcts = [fn["pct"] for f in kept_files for fn in per_file.get(f["path"], [])]
        line_pct = round(sum(all_pcts) / len(all_pcts), 2) if all_pcts else None
    else:
        line_pct = round(reported_total, 2) if reported_total is not None else None

    passed, err_code = _evaluate_pass(line_pct, func_pct, threshold_pct, func_threshold_pct)
    return make_result(
        ok=True,
        passed=passed,
        language=language,
        threshold_pct=threshold_pct,
        line_coverage_pct=line_pct,
        function_coverage_pct=func_pct,
        files=kept_files,
        uncovered_functions=kept_funcs,
        error_code=err_code,
        extra={"format": "go-cover", "excluded_count": excluded_count},
    )


def parse_lcov(
    text: str,
    *,
    language: str = "lcov",
    threshold_pct: float = 85.0,
    func_threshold_pct: float | None = None,
    targets: list[str] | None = None,
    excludes: list[str] | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Parse standard LCOV info file."""
    files: list[dict[str, Any]] = []
    uncovered_funcs: list[dict[str, Any]] = []

    current_sf: str | None = None
    da_hits: dict[int, int] = {}
    lf: int | None = None
    lh: int | None = None
    fnf: int | None = None
    fnh: int | None = None
    fn_lines: dict[str, int | None] = {}
    fnda_hits: dict[str, int] = {}

    def flush_record() -> None:
        nonlocal current_sf, da_hits, lf, lh, fnf, fnh, fn_lines, fnda_hits
        if current_sf is None:
            return
        fp = sanitize_display_path(current_sf, repo_root)
        lines_total = lf if lf is not None else len(da_hits)
        lines_cov = lh if lh is not None else sum(1 for c in da_hits.values() if c > 0)
        uncov_lines = sorted(ln for ln, c in da_hits.items() if c == 0)

        funcs_total = fnf if fnf is not None else len(fnda_hits or fn_lines)
        if fnh is not None:
            funcs_cov = fnh
        elif fnda_hits:
            funcs_cov = sum(1 for c in fnda_hits.values() if c > 0)
        else:
            funcs_cov = 0

        for fname, hits in fnda_hits.items():
            if hits == 0:
                uncovered_funcs.append(
                    {"path": fp, "name": redact_text(fname), "line": fn_lines.get(fname)}
                )

        files.append(
            {
                "path": fp,
                "line_coverage_pct": _pct(lines_cov, lines_total),
                "lines_covered": lines_cov,
                "lines_total": lines_total,
                "function_coverage_pct": _pct(funcs_cov, funcs_total),
                "functions_covered": funcs_cov,
                "functions_total": funcs_total,
                "uncovered_lines": uncov_lines,
            }
        )
        current_sf = None
        da_hits = {}
        lf = None
        lh = None
        fnf = None
        fnh = None
        fn_lines = {}
        fnda_hits = {}

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("SF:"):
            if current_sf is not None:
                flush_record()
            current_sf = line[3:].strip()
        elif line.startswith("DA:") and current_sf is not None:
            parts = line[3:].split(",")
            if len(parts) >= 2:
                try:
                    da_hits[int(parts[0])] = int(parts[1])
                except ValueError:
                    pass
        elif line.startswith("LF:") and current_sf is not None:
            try:
                lf = int(line[3:].strip())
            except ValueError:
                pass
        elif line.startswith("LH:") and current_sf is not None:
            try:
                lh = int(line[3:].strip())
            except ValueError:
                pass
        elif line.startswith("FN:") and current_sf is not None:
            rest = line[3:]
            if "," in rest:
                ln_s, fname = rest.split(",", 1)
                try:
                    fn_lines[fname.strip()] = int(ln_s.strip())
                except ValueError:
                    fn_lines[fname.strip()] = None
        elif line.startswith("FNDA:") and current_sf is not None:
            rest = line[5:]
            if "," in rest:
                cnt_s, fname = rest.split(",", 1)
                try:
                    fnda_hits[fname.strip()] = int(cnt_s.strip())
                except ValueError:
                    pass
        elif line.startswith("FNF:") and current_sf is not None:
            try:
                fnf = int(line[4:].strip())
            except ValueError:
                pass
        elif line.startswith("FNH:") and current_sf is not None:
            try:
                fnh = int(line[4:].strip())
            except ValueError:
                pass
        elif line == "end_of_record":
            flush_record()

    if current_sf is not None:
        flush_record()

    if not files:
        return make_result(
            ok=False,
            passed=False,
            language=language,
            threshold_pct=threshold_pct,
            error_code="E_PARSE_ERROR",
            error="Invalid LCOV input: no SF records found.",
        )

    kept_files, kept_funcs, excluded_count = _filter_coverage_entries(
        files, uncovered_funcs, targets or [], excludes or [], repo_root=repo_root
    )
    if not kept_files:
        return make_result(
            ok=False,
            passed=False,
            language=language,
            threshold_pct=threshold_pct,
            error_code="E_NO_COVERAGE_DATA",
            error="No LCOV records matched the provided --target / --exclude filters.",
            extra={"excluded_count": excluded_count},
        )

    tot_lines = sum(int(f["lines_total"]) for f in kept_files)
    cov_lines = sum(int(f["lines_covered"]) for f in kept_files)
    tot_funcs = sum(int(f["functions_total"]) for f in kept_files)
    cov_funcs = sum(int(f["functions_covered"]) for f in kept_files)
    line_pct = _pct(cov_lines, tot_lines)
    func_pct = _pct(cov_funcs, tot_funcs)

    passed, err_code = _evaluate_pass(line_pct, func_pct, threshold_pct, func_threshold_pct)
    return make_result(
        ok=True,
        passed=passed,
        language=language,
        threshold_pct=threshold_pct,
        line_coverage_pct=line_pct,
        function_coverage_pct=func_pct,
        files=kept_files,
        uncovered_functions=kept_funcs,
        error_code=err_code,
        extra={"format": "lcov", "excluded_count": excluded_count},
    )


def parse_istanbul_json(
    text: str,
    *,
    language: str = "node",
    threshold_pct: float = 85.0,
    func_threshold_pct: float | None = None,
    targets: list[str] | None = None,
    excludes: list[str] | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Parse Istanbul / Vitest / Jest / c8 `coverage-summary.json`."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        return make_result(
            ok=False,
            passed=False,
            language=language,
            threshold_pct=threshold_pct,
            error_code="E_PARSE_ERROR",
            error=f"Malformed Istanbul JSON: {exc.msg}",
        )

    if not isinstance(doc, dict) or not doc:
        return make_result(
            ok=False,
            passed=False,
            language=language,
            threshold_pct=threshold_pct,
            error_code="E_PARSE_ERROR",
            error="Invalid Istanbul JSON: expected non-empty object.",
        )

    total_obj = doc.get("total")
    files: list[dict[str, Any]] = []
    for raw_key, entry in doc.items():
        if raw_key == "total" or not isinstance(entry, dict):
            continue
        lines_o = entry.get("lines")
        if not isinstance(lines_o, dict):
            continue
        lines_total = int(lines_o.get("total", 0))
        lines_cov = int(lines_o.get("covered", 0))
        line_pct = float(lines_o["pct"]) if isinstance(lines_o.get("pct"), (int, float)) else _pct(lines_cov, lines_total)
        funcs_o = entry.get("functions") if isinstance(entry.get("functions"), dict) else {}
        funcs_total = int(funcs_o.get("total", 0))
        funcs_cov = int(funcs_o.get("covered", 0))
        func_pct = float(funcs_o["pct"]) if isinstance(funcs_o.get("pct"), (int, float)) else _pct(funcs_cov, funcs_total)
        files.append(
            {
                "path": sanitize_display_path(raw_key, repo_root),
                "line_coverage_pct": None if line_pct is None else round(line_pct, 2),
                "lines_covered": lines_cov,
                "lines_total": lines_total,
                "function_coverage_pct": None if func_pct is None else round(func_pct, 2),
                "functions_covered": funcs_cov,
                "functions_total": funcs_total,
                "uncovered_lines": [],
            }
        )

    if not files and not (isinstance(total_obj, dict) and isinstance(total_obj.get("lines"), dict)):
        return make_result(
            ok=False,
            passed=False,
            language=language,
            threshold_pct=threshold_pct,
            error_code="E_PARSE_ERROR",
            error="Invalid Istanbul JSON: missing per-file or total 'lines' counters.",
        )

    excluded_count = 0
    if files:
        kept_files, _, excluded_count = _filter_coverage_entries(
            files, [], targets or [], excludes or [], repo_root=repo_root
        )
        if not kept_files:
            return make_result(
                ok=False,
                passed=False,
                language=language,
                threshold_pct=threshold_pct,
                error_code="E_NO_COVERAGE_DATA",
                error="No Istanbul coverage entries matched the provided --target / --exclude filters.",
                extra={"excluded_count": excluded_count},
            )
        tot_lines = sum(int(f["lines_total"]) for f in kept_files)
        cov_lines = sum(int(f["lines_covered"]) for f in kept_files)
        tot_funcs = sum(int(f["functions_total"]) for f in kept_files)
        cov_funcs = sum(int(f["functions_covered"]) for f in kept_files)
        line_pct = _pct(cov_lines, tot_lines)
        func_pct = _pct(cov_funcs, tot_funcs)
        if not targets and not excludes and isinstance(total_obj, dict):
            tl = total_obj.get("lines") or {}
            tf = total_obj.get("functions") or {}
            if isinstance(tl.get("pct"), (int, float)):
                line_pct = round(float(tl["pct"]), 2)
            if isinstance(tf.get("pct"), (int, float)):
                func_pct = round(float(tf["pct"]), 2)
    else:
        kept_files = []
        tl = total_obj["lines"]
        tf = total_obj.get("functions") or {}
        line_pct = round(float(tl["pct"]), 2) if isinstance(tl.get("pct"), (int, float)) else _pct(int(tl.get("covered", 0)), int(tl.get("total", 0)))
        func_pct = round(float(tf["pct"]), 2) if isinstance(tf.get("pct"), (int, float)) else _pct(int(tf.get("covered", 0)), int(tf.get("total", 0)))

    passed, err_code = _evaluate_pass(line_pct, func_pct, threshold_pct, func_threshold_pct)
    return make_result(
        ok=True,
        passed=passed,
        language=language,
        threshold_pct=threshold_pct,
        line_coverage_pct=line_pct,
        function_coverage_pct=func_pct,
        files=kept_files,
        uncovered_functions=[],
        error_code=err_code,
        extra={"format": "istanbul", "excluded_count": excluded_count},
    )


def parse_node_spec_coverage(
    text: str,
    *,
    threshold_pct: float = 85.0,
    func_threshold_pct: float | None = None,
    targets: list[str] | None = None,
    excludes: list[str] | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any] | None:
    """Parse Node.js `--test --experimental-test-coverage` spec coverage table if present."""
    files: list[dict[str, Any]] = []
    all_line: float | None = None
    all_func: float | None = None
    for raw_line in text.splitlines():
        m = _NODE_TABLE_LINE_RE.match(raw_line.strip())
        if not m:
            continue
        name = m.group("file").strip()
        if not name or name.lower() in ("file",):
            continue
        if set(name) <= {"-", "─", " "}:
            continue
        line_pct = float(m.group("line"))
        func_pct = float(m.group("func"))
        if name.lower() == "all files":
            all_line = line_pct
            all_func = func_pct
            continue
        uncov_raw = m.group("uncov").strip()
        uncov_lines: list[int] = []
        if uncov_raw:
            for part in uncov_raw.split(","):
                part = part.strip()
                if "-" in part:
                    bounds = part.split("-", 1)
                    try:
                        start, end = int(bounds[0]), int(bounds[1])
                        if 0 < start <= end and (end - start) <= 2000:
                            uncov_lines.extend(range(start, end + 1))
                    except ValueError:
                        pass
                else:
                    try:
                        uncov_lines.append(int(part))
                    except ValueError:
                        pass
        files.append(
            {
                "path": sanitize_display_path(name, repo_root),
                "line_coverage_pct": round(line_pct, 2),
                "lines_covered": None,
                "lines_total": None,
                "function_coverage_pct": round(func_pct, 2),
                "functions_covered": None,
                "functions_total": None,
                "uncovered_lines": sorted(set(uncov_lines)),
            }
        )

    if all_line is None and not files:
        return None

    kept_files, _, excluded_count = _filter_coverage_entries(
        files, [], targets or [], excludes or [], repo_root=repo_root
    )
    if (targets or excludes) and not kept_files:
        return make_result(
            ok=False,
            passed=False,
            language="node",
            threshold_pct=threshold_pct,
            error_code="E_NO_COVERAGE_DATA",
            error="No Node coverage rows matched the provided --target / --exclude filters.",
            extra={"excluded_count": excluded_count},
        )
    if len(kept_files) == len(files) and all_line is not None and not targets and not excludes:
        line_pct = round(all_line, 2)
        func_pct = round(all_func, 2) if all_func is not None else None
    elif kept_files:
        line_pct = round(sum(f["line_coverage_pct"] for f in kept_files) / len(kept_files), 2)
        func_pct = round(sum(f["function_coverage_pct"] for f in kept_files) / len(kept_files), 2)
    else:
        line_pct = round(all_line, 2) if all_line is not None else None
        func_pct = round(all_func, 2) if all_func is not None else None

    passed, err_code = _evaluate_pass(line_pct, func_pct, threshold_pct, func_threshold_pct)
    return make_result(
        ok=True,
        passed=passed,
        language="node",
        threshold_pct=threshold_pct,
        line_coverage_pct=line_pct,
        function_coverage_pct=func_pct,
        files=kept_files,
        uncovered_functions=[],
        error_code=err_code,
        extra={"format": "node-spec", "excluded_count": excluded_count},
    )


def _parse_tarpaulin_json(
    text: str,
    *,
    threshold_pct: float,
    func_threshold_pct: float | None,
    targets: list[str],
    excludes: list[str],
    repo_root: Path,
) -> dict[str, Any]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        return make_result(
            ok=False,
            passed=False,
            language="rust",
            threshold_pct=threshold_pct,
            error_code="E_PARSE_ERROR",
            error=f"Malformed tarpaulin JSON: {exc.msg}",
        )
    raw_files = doc.get("files") if isinstance(doc, dict) else None
    if not isinstance(raw_files, list) or not raw_files:
        return make_result(
            ok=False,
            passed=False,
            language="rust",
            threshold_pct=threshold_pct,
            error_code="E_PARSE_ERROR",
            error="Invalid tarpaulin JSON: missing 'files' array.",
        )

    files: list[dict[str, Any]] = []
    for fobj in raw_files:
        if not isinstance(fobj, dict):
            continue
        raw_path = fobj.get("path", "")
        if isinstance(raw_path, list):
            raw_path = "/".join(str(p) for p in raw_path)
        covered = int(fobj.get("covered", 0))
        coverable = int(fobj.get("coverable", 0))
        uncov: list[int] = []
        for tr in fobj.get("traces", []) or []:
            if isinstance(tr, dict):
                stats = tr.get("stats") or {}
                if isinstance(stats, dict) and stats.get("Line") == 0 and isinstance(tr.get("line"), int):
                    uncov.append(tr["line"])
        files.append(
            {
                "path": sanitize_display_path(str(raw_path), repo_root),
                "line_coverage_pct": _pct(covered, coverable),
                "lines_covered": covered,
                "lines_total": coverable,
                "function_coverage_pct": None,
                "functions_covered": None,
                "functions_total": None,
                "uncovered_lines": sorted(set(uncov)),
            }
        )

    kept_files, _, excluded_count = _filter_coverage_entries(files, [], targets, excludes, repo_root=repo_root)
    if not kept_files:
        return make_result(
            ok=False,
            passed=False,
            language="rust",
            threshold_pct=threshold_pct,
            error_code="E_NO_COVERAGE_DATA",
            error="No tarpaulin entries matched filters.",
            extra={"excluded_count": excluded_count},
        )
    tot = sum(int(f["lines_total"]) for f in kept_files)
    cov = sum(int(f["lines_covered"]) for f in kept_files)
    line_pct = _pct(cov, tot)
    passed, err_code = _evaluate_pass(line_pct, None, threshold_pct, func_threshold_pct)
    return make_result(
        ok=True,
        passed=passed,
        language="rust",
        threshold_pct=threshold_pct,
        line_coverage_pct=line_pct,
        function_coverage_pct=None,
        files=kept_files,
        uncovered_functions=[],
        error_code=err_code,
        extra={"format": "tarpaulin", "backend": "cargo-tarpaulin", "excluded_count": excluded_count},
    )


# ---------------------------------------------------------------------------
# Python Zero-Dep AST + sys.settrace Backend
# ---------------------------------------------------------------------------

def _is_docstring_expr(node: ast.stmt) -> bool:
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    )


def _is_ellipsis_expr(node: ast.stmt) -> bool:
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and node.value.value is Ellipsis
    )


def _is_type_checking_if(node: ast.If) -> bool:
    test = node.test
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return True
    return False


def _collect_py_executable_info(source: str) -> tuple[set[int], list[dict[str, Any]]]:
    """Return (executable_lines, functions_meta) for a Python source file using stdlib AST."""
    tree = ast.parse(source)
    exec_lines: set[int] = set()
    functions: list[dict[str, Any]] = []

    def walk_body(stmts: list[ast.stmt], owner_lines: set[int] | None, scope_prefix: str) -> None:
        for idx, stmt in enumerate(stmts):
            if idx == 0 and _is_docstring_expr(stmt):
                continue
            if _is_ellipsis_expr(stmt):
                continue
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                exec_lines.add(stmt.lineno)
                if owner_lines is not None:
                    owner_lines.add(stmt.lineno)
                fn_name = f"{scope_prefix}{stmt.name}"
                fn_body_lines: set[int] = set()
                walk_body(stmt.body, fn_body_lines, f"{fn_name}.")
                if fn_body_lines:
                    functions.append(
                        {
                            "name": fn_name,
                            "line": stmt.lineno,
                            "body_lines": sorted(fn_body_lines),
                        }
                    )
            elif isinstance(stmt, ast.ClassDef):
                exec_lines.add(stmt.lineno)
                if owner_lines is not None:
                    owner_lines.add(stmt.lineno)
                walk_body(stmt.body, None, f"{scope_prefix}{stmt.name}.")
            elif isinstance(stmt, ast.If):
                if _is_type_checking_if(stmt):
                    walk_body(stmt.orelse, owner_lines, scope_prefix)
                    continue
                exec_lines.add(stmt.lineno)
                if owner_lines is not None:
                    owner_lines.add(stmt.lineno)
                walk_body(stmt.body, owner_lines, scope_prefix)
                walk_body(stmt.orelse, owner_lines, scope_prefix)
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                exec_lines.add(stmt.lineno)
                if owner_lines is not None:
                    owner_lines.add(stmt.lineno)
                walk_body(stmt.body, owner_lines, scope_prefix)
                walk_body(stmt.orelse, owner_lines, scope_prefix)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                exec_lines.add(stmt.lineno)
                if owner_lines is not None:
                    owner_lines.add(stmt.lineno)
                walk_body(stmt.body, owner_lines, scope_prefix)
            elif isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
                walk_body(stmt.body, owner_lines, scope_prefix)
                for handler in stmt.handlers:
                    walk_body(handler.body, owner_lines, scope_prefix)
                walk_body(stmt.orelse, owner_lines, scope_prefix)
                walk_body(stmt.finalbody, owner_lines, scope_prefix)
            elif hasattr(ast, "Match") and isinstance(stmt, ast.Match):
                exec_lines.add(stmt.lineno)
                if owner_lines is not None:
                    owner_lines.add(stmt.lineno)
                for case in stmt.cases:
                    walk_body(case.body, owner_lines, scope_prefix)
            else:
                exec_lines.add(stmt.lineno)
                if owner_lines is not None:
                    owner_lines.add(stmt.lineno)

    walk_body(tree.body, None, "")
    return exec_lines, functions


def _discover_python_targets(repo_root: Path, targets: list[str], excludes: list[str]) -> tuple[list[Path], int]:
    found: list[Path] = []
    seen: set[Path] = set()
    excluded_count = 0

    def add_file(fp: Path, explicit: bool) -> None:
        nonlocal excluded_count
        if fp.is_symlink() or not fp.is_file() or fp.suffix != ".py":
            return
        try:
            rel = fp.resolve(strict=False).relative_to(repo_root.resolve(strict=False)).as_posix()
        except (OSError, ValueError):
            rel = fp.name
        if not explicit:
            parts = set(Path(rel).parts)
            if parts & DEFAULT_SKIP_DIRS:
                return
            if fp.name.startswith("test_") or fp.name.endswith("_test.py") or fp.name == "conftest.py":
                return
            if "tests" in parts or "test" in parts:
                return
        if _matches_exclude(rel, excludes):
            excluded_count += 1
            return
        rp = fp.resolve(strict=False)
        if rp not in seen:
            seen.add(rp)
            found.append(rp)

    if targets:
        for raw_t in targets:
            if has_traversal_segment(raw_t):
                continue
            cand = Path(raw_t)
            if not cand.is_absolute():
                cand = repo_root / cand
            if cand.is_symlink():
                continue
            if cand.is_file():
                add_file(cand, explicit=True)
            elif cand.is_dir():
                for py in sorted(cand.rglob("*.py")):
                    if any(p in DEFAULT_SKIP_DIRS for p in py.relative_to(cand).parts):
                        continue
                    add_file(py, explicit=False)
    else:
        for py in sorted(repo_root.rglob("*.py")):
            if any(p in DEFAULT_SKIP_DIRS for p in py.relative_to(repo_root).parts):
                continue
            add_file(py, explicit=False)

    return found, excluded_count


_PY_SITECUSTOMIZE_SRC = """
import atexit, json, os, sys, threading

_raw_targets = os.environ.get("_TDD_COV_TARGETS", "")
_out_path = os.environ.get("_TDD_COV_OUT", "")
_targets = set(json.loads(_raw_targets)) if _raw_targets else set()
_hits = {}
_real_cache = {}

def _norm(filename):
    val = _real_cache.get(filename)
    if val is None:
        try:
            val = os.path.realpath(filename)
        except OSError:
            val = filename
        _real_cache[filename] = val
    return val

def _local_trace(frame, event, arg):
    if event == "line":
        fn = _norm(frame.f_code.co_filename)
        bucket = _hits.get(fn)
        if bucket is None:
            _hits[fn] = {frame.f_lineno}
        else:
            bucket.add(frame.f_lineno)
    return _local_trace

def _global_trace(frame, event, arg):
    if event == "call":
        fn = _norm(frame.f_code.co_filename)
        if fn in _targets:
            return _local_trace
    return None

def _dump():
    if not _out_path:
        return
    try:
        prev = {}
        if os.path.isfile(_out_path):
            with open(_out_path, "r", encoding="utf-8") as f:
                prev = json.load(f)
        for k, vals in _hits.items():
            merged = set(prev.get(k, []))
            merged.update(vals)
            prev[k] = sorted(merged)
        with open(_out_path, "w", encoding="utf-8") as f:
            json.dump(prev, f)
    except OSError:
        pass

if _targets and _out_path:
    sys.settrace(_global_trace)
    threading.settrace(_global_trace)
    atexit.register(_dump)
"""

_PY_UNITTEST_RUNNER_SRC = """
import json, os, sys, threading, unittest

repo = sys.argv[1]
start_dir = sys.argv[2]
targets_json = sys.argv[3]
out_path = sys.argv[4]

targets = set(json.loads(targets_json))
hits = {}
real_cache = {}

def norm(filename):
    val = real_cache.get(filename)
    if val is None:
        try:
            val = os.path.realpath(filename)
        except OSError:
            val = filename
        real_cache[filename] = val
    return val

def local_trace(frame, event, arg):
    if event == "line":
        fn = norm(frame.f_code.co_filename)
        bucket = hits.get(fn)
        if bucket is None:
            hits[fn] = {frame.f_lineno}
        else:
            bucket.add(frame.f_lineno)
    return local_trace

def global_trace(frame, event, arg):
    if event == "call":
        fn = norm(frame.f_code.co_filename)
        if fn in targets:
            return local_trace
    return None

for p in (repo, os.path.join(repo, "src")):
    if os.path.isdir(p) and p not in sys.path:
        sys.path.insert(0, p)

sys.settrace(global_trace)
threading.settrace(global_trace)
try:
    top_dir = repo if (start_dir == repo or os.path.isfile(os.path.join(start_dir, "__init__.py"))) else start_dir
    suite = unittest.defaultTestLoader.discover(start_dir=start_dir, top_level_dir=top_dir)
    if suite.countTestCases() == 0:
        sys.stderr.write("No unittest cases discovered.\\n")
        sys.exit(2)
    runner = unittest.TextTestRunner(verbosity=1, stream=sys.stderr)
    result = runner.run(suite)
    exit_code = 0 if result.wasSuccessful() else 1
finally:
    sys.settrace(None)
    threading.settrace(None)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({k: sorted(v) for k, v in hits.items()}, f)

sys.exit(exit_code)
"""


def run_python_coverage(
    repo_root: Path,
    targets: list[str],
    excludes: list[str],
    test_cmd: str | None,
    threshold_pct: float,
    func_threshold_pct: float | None,
) -> dict[str, Any]:
    target_files, excluded_count = _discover_python_targets(repo_root, targets, excludes)
    if not target_files:
        return make_result(
            ok=False,
            passed=False,
            language="python",
            threshold_pct=threshold_pct,
            error_code="E_NO_COVERAGE_DATA",
            error="No target Python source files found for coverage measurement.",
            extra={"excluded_count": excluded_count},
        )

    real_targets = {os.path.realpath(str(fp)): fp for fp in target_files}
    with _managed_cov_tempdir() as tmp:
        hits_path = tmp / "hits.json"
        targets_json = json.dumps(sorted(real_targets.keys()))

        if test_cmd:
            try:
                cmd_argv = shlex.split(test_cmd)
            except ValueError as exc:
                return make_result(
                    ok=False,
                    passed=False,
                    language="python",
                    threshold_pct=threshold_pct,
                    error_code="E_INVALID_CMD",
                    error=f"Invalid --test-cmd: {exc}",
                )
            if not cmd_argv:
                return make_result(
                    ok=False,
                    passed=False,
                    language="python",
                    threshold_pct=threshold_pct,
                    error_code="E_INVALID_CMD",
                    error="Empty --test-cmd.",
                )
            (tmp / "sitecustomize.py").write_text(_PY_SITECUSTOMIZE_SRC, encoding="utf-8")
            existing_pp = os.environ.get("PYTHONPATH", "")
            pp_parts = [str(tmp), str(repo_root)]
            if (repo_root / "src").is_dir():
                pp_parts.append(str(repo_root / "src"))
            if existing_pp:
                pp_parts.append(existing_pp)
            env = {
                "PYTHONPATH": os.pathsep.join(pp_parts),
                "_TDD_COV_TARGETS": targets_json,
                "_TDD_COV_OUT": str(hits_path),
            }
            rc, out, err = _run_subprocess(cmd_argv, cwd=repo_root, env=env)
        else:
            runner_path = tmp / "runner.py"
            runner_path.write_text(_PY_UNITTEST_RUNNER_SRC, encoding="utf-8")
            start_dir = str(repo_root / "tests") if (repo_root / "tests").is_dir() else str(repo_root)
            rc, out, err = _run_subprocess(
                [sys.executable, "-B", str(runner_path), str(repo_root), start_dir, targets_json, str(hits_path)],
                cwd=repo_root,
            )

        if rc != 0:
            return make_result(
                ok=False,
                passed=False,
                language="python",
                threshold_pct=threshold_pct,
                error_code="E_TEST_FAILED",
                error=f"Tests failed with exit code {rc}: {_tail_text(err or out)}",
                extra={"backend": "stdlib-settrace", "test_exit_code": rc},
            )

        if not hits_path.is_file():
            return make_result(
                ok=False,
                passed=False,
                language="python",
                threshold_pct=threshold_pct,
                error_code="E_NO_COVERAGE_DATA",
                error="Test command succeeded but produced no Python trace coverage data.",
                extra={"backend": "stdlib-settrace"},
            )

        raw_hits: dict[str, list[int]] = json.loads(hits_path.read_text(encoding="utf-8"))

    files_report: list[dict[str, Any]] = []
    uncovered_funcs: list[dict[str, Any]] = []
    tot_lines = 0
    cov_lines = 0
    tot_funcs = 0
    cov_funcs = 0

    for real_fp in sorted(real_targets.keys()):
        fp = real_targets[real_fp]
        rel = sanitize_display_path(str(fp), repo_root)
        try:
            src = fp.read_text(encoding="utf-8")
            exec_lines, func_metas = _collect_py_executable_info(src)
        except (OSError, SyntaxError, UnicodeDecodeError) as exc:
            return make_result(
                ok=False,
                passed=False,
                language="python",
                threshold_pct=threshold_pct,
                error_code="E_PARSE_ERROR",
                error=f"Failed to parse target Python file {rel}: {exc}",
            )

        hit_set = set(raw_hits.get(real_fp, []))
        file_lines_total = len(exec_lines)
        file_lines_cov = len(exec_lines & hit_set)
        uncov_lines = sorted(exec_lines - hit_set)

        file_funcs_total = len(func_metas)
        file_funcs_cov = 0
        for fm in func_metas:
            body_set = set(fm["body_lines"])
            if body_set & hit_set:
                file_funcs_cov += 1
            else:
                uncovered_funcs.append({"path": rel, "name": fm["name"], "line": fm["line"]})

        tot_lines += file_lines_total
        cov_lines += file_lines_cov
        tot_funcs += file_funcs_total
        cov_funcs += file_funcs_cov

        files_report.append(
            {
                "path": rel,
                "line_coverage_pct": _pct(file_lines_cov, file_lines_total),
                "lines_covered": file_lines_cov,
                "lines_total": file_lines_total,
                "function_coverage_pct": _pct(file_funcs_cov, file_funcs_total),
                "functions_covered": file_funcs_cov,
                "functions_total": file_funcs_total,
                "uncovered_lines": uncov_lines,
            }
        )

    line_pct = _pct(cov_lines, tot_lines)
    func_pct = _pct(cov_funcs, tot_funcs)
    passed, err_code = _evaluate_pass(line_pct, func_pct, threshold_pct, func_threshold_pct)
    return make_result(
        ok=True,
        passed=passed,
        language="python",
        threshold_pct=threshold_pct,
        line_coverage_pct=line_pct,
        function_coverage_pct=func_pct,
        files=files_report,
        uncovered_functions=uncovered_funcs,
        error_code=err_code,
        extra={"backend": "stdlib-settrace", "excluded_count": excluded_count, "test_exit_code": 0},
    )


# ---------------------------------------------------------------------------
# Rust, Swift, Go, Node Backends
# ---------------------------------------------------------------------------

def _find_llvm_tool(name: str) -> list[str] | None:
    direct = shutil.which(name)
    if direct:
        return [direct]
    xcrun = shutil.which("xcrun")
    if xcrun:
        rc, out, _ = _run_subprocess([xcrun, "--find", name], cwd=Path.cwd(), timeout=10)
        if rc == 0 and out.strip():
            return [xcrun, name]
    return None


def _cargo_subcommand_available(sub: str, repo_root: Path) -> bool:
    if not shutil.which("cargo"):
        return False
    rc, _, _ = _run_subprocess(["cargo", sub, "--version"], cwd=repo_root, timeout=15)
    return rc == 0


def run_rust_coverage(
    repo_root: Path,
    targets: list[str],
    excludes: list[str],
    test_cmd: str | None,
    threshold_pct: float,
    func_threshold_pct: float | None,
) -> dict[str, Any]:
    if not shutil.which("cargo"):
        return make_result(
            ok=False,
            passed=False,
            language="rust",
            threshold_pct=threshold_pct,
            tool_missing=True,
            install_hint="cargo install cargo-llvm-cov",
            error_code="E_TOOL_MISSING",
            error="Rust cargo toolchain is not installed.",
        )

    with _managed_cov_tempdir() as tmp:
        # 1. Preferred: cargo-llvm-cov
        if _cargo_subcommand_available("llvm-cov", repo_root):
            out_json = tmp / "llvm-cov.json"
            cmd = ["cargo", "llvm-cov", "--json", "--output-path", str(out_json)]
            if test_cmd:
                try:
                    cmd = shlex.split(test_cmd)
                except ValueError as exc:
                    return make_result(
                        ok=False,
                        passed=False,
                        language="rust",
                        threshold_pct=threshold_pct,
                        error_code="E_INVALID_CMD",
                        error=f"Invalid --test-cmd: {exc}",
                    )
            rc, out, err = _run_subprocess(cmd, cwd=repo_root, timeout=600)
            if rc != 0:
                return make_result(
                    ok=False,
                    passed=False,
                    language="rust",
                    threshold_pct=threshold_pct,
                    error_code="E_TEST_FAILED",
                    error=f"cargo llvm-cov failed: {_tail_text(err or out)}",
                    extra={"backend": "cargo-llvm-cov", "test_exit_code": rc},
                )
            raw_text = out_json.read_text(encoding="utf-8") if out_json.is_file() else out
            res = parse_llvm_cov_json(
                raw_text,
                language="rust",
                threshold_pct=threshold_pct,
                func_threshold_pct=func_threshold_pct,
                targets=targets,
                excludes=excludes,
                repo_root=repo_root,
            )
            res["backend"] = "cargo-llvm-cov"
            return res

        # 2. Fallback: cargo-tarpaulin
        if _cargo_subcommand_available("tarpaulin", repo_root):
            rc, out, err = _run_subprocess(
                ["cargo", "tarpaulin", "--out", "Json", "--output-dir", str(tmp)],
                cwd=repo_root,
                timeout=600,
            )
            if rc != 0:
                return make_result(
                    ok=False,
                    passed=False,
                    language="rust",
                    threshold_pct=threshold_pct,
                    error_code="E_TEST_FAILED",
                    error=f"cargo tarpaulin failed: {_tail_text(err or out)}",
                    extra={"backend": "cargo-tarpaulin", "test_exit_code": rc},
                )
            tarp_file = tmp / "tarpaulin-report.json"
            if not tarp_file.is_file():
                return make_result(
                    ok=False,
                    passed=False,
                    language="rust",
                    threshold_pct=threshold_pct,
                    error_code="E_NO_COVERAGE_DATA",
                    error="cargo tarpaulin did not emit tarpaulin-report.json.",
                )
            return _parse_tarpaulin_json(
                tarp_file.read_text(encoding="utf-8"),
                threshold_pct=threshold_pct,
                func_threshold_pct=func_threshold_pct,
                targets=targets,
                excludes=excludes,
                repo_root=repo_root,
            )

        # 3. Fallback: RUSTFLAGS="-C instrument-coverage" + llvm-profdata + llvm-cov
        profdata_cmd = _find_llvm_tool("llvm-profdata")
        cov_cmd = _find_llvm_tool("llvm-cov")
        if profdata_cmd and cov_cmd:
            try:
                env = build_rust_instrument_env(repo_root, tmp)
            except (ValueError, OSError) as exc:
                return make_result(
                    ok=False,
                    passed=False,
                    language="rust",
                    threshold_pct=threshold_pct,
                    error_code="E_INVALID_PATH",
                    error=f"Invalid Rust coverage target directory: {exc}",
                )
            rc_build, out_build, err_build = _run_subprocess(
                ["cargo", "test", "--no-run", "--message-format=json"],
                cwd=repo_root,
                env=env,
                timeout=600,
            )
            if rc_build != 0:
                return make_result(
                    ok=False,
                    passed=False,
                    language="rust",
                    threshold_pct=threshold_pct,
                    error_code="E_TEST_FAILED",
                    error=f"Instrumented cargo build failed: {_tail_text(err_build or out_build)}",
                )
            test_bins: list[str] = []
            for line in out_build.splitlines():
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if (
                    msg.get("reason") == "compiler-artifact"
                    and isinstance(msg.get("profile"), dict)
                    and msg["profile"].get("test")
                    and isinstance(msg.get("executable"), str)
                ):
                    test_bins.append(msg["executable"])
            rc_test, out_test, err_test = _run_subprocess(
                ["cargo", "test"], cwd=repo_root, env=env, timeout=600
            )
            if rc_test != 0:
                return make_result(
                    ok=False,
                    passed=False,
                    language="rust",
                    threshold_pct=threshold_pct,
                    error_code="E_TEST_FAILED",
                    error=f"cargo test failed: {_tail_text(err_test or out_test)}",
                )
            profraws = sorted(str(p) for p in tmp.glob("*.profraw"))
            if test_bins and profraws:
                profdata = tmp / "merged.profdata"
                rc_m, out_m, err_m = _run_subprocess(
                    [*profdata_cmd, "merge", "-sparse", *profraws, "-o", str(profdata)],
                    cwd=repo_root,
                    timeout=120,
                )
                if rc_m == 0 and profdata.is_file():
                    export_cmd = [
                        *cov_cmd,
                        "export",
                        "-format=text",
                        f"-instr-profile={profdata}",
                        test_bins[0],
                    ]
                    for tb in test_bins[1:]:
                        export_cmd.extend(["-object", tb])
                    rc_e, out_e, err_e = _run_subprocess(export_cmd, cwd=repo_root, timeout=120)
                    if rc_e == 0 and out_e.strip():
                        res = parse_llvm_cov_json(
                            out_e,
                            language="rust",
                            threshold_pct=threshold_pct,
                            func_threshold_pct=func_threshold_pct,
                            targets=targets,
                            excludes=excludes,
                            repo_root=repo_root,
                        )
                        res["backend"] = "rustc-instrument-coverage"
                        return res

    return make_result(
        ok=False,
        passed=False,
        language="rust",
        threshold_pct=threshold_pct,
        tool_missing=True,
        install_hint="cargo install cargo-llvm-cov",
        error_code="E_TOOL_MISSING",
        error="Neither cargo-llvm-cov, cargo-tarpaulin, nor compatible llvm-cov/llvm-profdata is available.",
    )


def run_swift_coverage(
    repo_root: Path,
    targets: list[str],
    excludes: list[str],
    test_cmd: str | None,
    threshold_pct: float,
    func_threshold_pct: float | None,
) -> dict[str, Any]:
    if not shutil.which("swift"):
        return make_result(
            ok=False,
            passed=False,
            language="swift",
            threshold_pct=threshold_pct,
            tool_missing=True,
            install_hint="Install Swift toolchain / Xcode Command Line Tools.",
            error_code="E_TOOL_MISSING",
            error="swift executable is not installed.",
        )

    if test_cmd:
        try:
            cmd = shlex.split(test_cmd)
        except ValueError as exc:
            return make_result(
                ok=False,
                passed=False,
                language="swift",
                threshold_pct=threshold_pct,
                error_code="E_INVALID_CMD",
                error=f"Invalid --test-cmd: {exc}",
            )
    else:
        cmd = ["swift", "test", "--enable-code-coverage"]

    rc, out, err = _run_subprocess(cmd, cwd=repo_root, timeout=600)
    if rc != 0:
        return make_result(
            ok=False,
            passed=False,
            language="swift",
            threshold_pct=threshold_pct,
            error_code="E_TEST_FAILED",
            error=f"swift test failed: {_tail_text(err or out)}",
            extra={"backend": "swift-codecov", "test_exit_code": rc},
        )

    # Preferred: swift test --show-codecov-path
    rc_p, out_p, _ = _run_subprocess(["swift", "test", "--show-codecov-path"], cwd=repo_root, timeout=30)
    if rc_p == 0 and out_p.strip():
        codecov_json = Path(out_p.strip().splitlines()[-1])
        if codecov_json.is_file() and not codecov_json.is_symlink():
            res = parse_llvm_cov_json(
                codecov_json.read_text(encoding="utf-8"),
                language="swift",
                threshold_pct=threshold_pct,
                func_threshold_pct=func_threshold_pct,
                targets=targets,
                excludes=excludes,
                repo_root=repo_root,
            )
            res["backend"] = "swift-codecov"
            return res

    # Fallback: xcrun llvm-cov export on default.profdata + .xctest binary
    cov_cmd = _find_llvm_tool("llvm-cov")
    build_dir = repo_root / ".build"
    profdatas = sorted(build_dir.rglob("default.profdata")) if build_dir.is_dir() else []
    xctests = [p for p in build_dir.rglob("*.xctest") if p.is_dir()] if build_dir.is_dir() else []
    if cov_cmd and profdatas and xctests:
        xctest_bundle = xctests[0]
        macos_bin = xctest_bundle / "Contents" / "MacOS" / xctest_bundle.stem
        binary = macos_bin if macos_bin.is_file() else (xctest_bundle / xctest_bundle.stem)
        if binary.is_file():
            rc_e, out_e, err_e = _run_subprocess(
                [*cov_cmd, "export", "-format=text", f"-instr-profile={profdatas[0]}", str(binary)],
                cwd=repo_root,
                timeout=120,
            )
            if rc_e == 0 and out_e.strip():
                res = parse_llvm_cov_json(
                    out_e,
                    language="swift",
                    threshold_pct=threshold_pct,
                    func_threshold_pct=func_threshold_pct,
                    targets=targets,
                    excludes=excludes,
                    repo_root=repo_root,
                )
                res["backend"] = "xcrun-llvm-cov"
                return res
            return make_result(
                ok=False,
                passed=False,
                language="swift",
                threshold_pct=threshold_pct,
                error_code="E_NO_COVERAGE_DATA",
                error=f"llvm-cov export failed: {_tail_text(err_e or out_e)}",
            )

    return make_result(
        ok=False,
        passed=False,
        language="swift",
        threshold_pct=threshold_pct,
        error_code="E_NO_COVERAGE_DATA",
        error="No Swift codecov JSON or default.profdata found after swift test.",
    )


def run_go_coverage(
    repo_root: Path,
    targets: list[str],
    excludes: list[str],
    test_cmd: str | None,
    threshold_pct: float,
    func_threshold_pct: float | None,
) -> dict[str, Any]:
    if not shutil.which("go"):
        return make_result(
            ok=False,
            passed=False,
            language="go",
            threshold_pct=threshold_pct,
            tool_missing=True,
            install_hint="Install Go toolchain (https://go.dev/dl/).",
            error_code="E_TOOL_MISSING",
            error="go executable is not installed.",
        )

    with _managed_cov_tempdir() as tmp:
        cover_file = tmp / "cover.out"
        if test_cmd:
            try:
                cmd = shlex.split(test_cmd)
            except ValueError as exc:
                return make_result(
                    ok=False,
                    passed=False,
                    language="go",
                    threshold_pct=threshold_pct,
                    error_code="E_INVALID_CMD",
                    error=f"Invalid --test-cmd: {exc}",
                )
        else:
            pkg_args: list[str] = []
            for t in targets:
                tp = repo_root / t
                if tp.is_dir():
                    rel = t.lstrip("./").rstrip("/")
                    pkg_args.append(f"./{rel}/..." if rel else "./...")
            if not pkg_args:
                pkg_args = ["./..."]
            cmd = ["go", "test", f"-coverprofile={cover_file}", *pkg_args]

        rc, out, err = _run_subprocess(cmd, cwd=repo_root, timeout=600)
        if rc != 0:
            return make_result(
                ok=False,
                passed=False,
                language="go",
                threshold_pct=threshold_pct,
                error_code="E_TEST_FAILED",
                error=f"go test failed: {_tail_text(err or out)}",
                extra={"backend": "go-cover", "test_exit_code": rc},
            )

        if not cover_file.is_file():
            fallback_cover = repo_root / "coverage.out"
            if fallback_cover.is_file() and not fallback_cover.is_symlink():
                cover_file = fallback_cover
            else:
                return make_result(
                    ok=False,
                    passed=False,
                    language="go",
                    threshold_pct=threshold_pct,
                    error_code="E_NO_COVERAGE_DATA",
                    error="go test succeeded but produced no coverprofile file.",
                )

        rc_c, out_c, err_c = _run_subprocess(["go", "tool", "cover", f"-func={cover_file}"], cwd=repo_root, timeout=60)
        if rc_c != 0:
            return make_result(
                ok=False,
                passed=False,
                language="go",
                threshold_pct=threshold_pct,
                error_code="E_PARSE_ERROR",
                error=f"go tool cover failed: {_tail_text(err_c or out_c)}",
            )

        res = parse_go_cover_func(
            out_c,
            language="go",
            threshold_pct=threshold_pct,
            func_threshold_pct=func_threshold_pct,
            targets=targets,
            excludes=excludes,
            repo_root=repo_root,
        )
        res["backend"] = "go-cover"
        return res


def run_node_coverage(
    repo_root: Path,
    targets: list[str],
    excludes: list[str],
    test_cmd: str | None,
    threshold_pct: float,
    func_threshold_pct: float | None,
) -> dict[str, Any]:
    if test_cmd:
        try:
            cmd = shlex.split(test_cmd)
        except ValueError as exc:
            return make_result(
                ok=False,
                passed=False,
                language="node",
                threshold_pct=threshold_pct,
                error_code="E_INVALID_CMD",
                error=f"Invalid --test-cmd: {exc}",
            )
        rc, out, err = _run_subprocess(cmd, cwd=repo_root, timeout=600)
        if rc != 0:
            return make_result(
                ok=False,
                passed=False,
                language="node",
                threshold_pct=threshold_pct,
                error_code="E_TEST_FAILED",
                error=f"Node test command failed: {_tail_text(err or out)}",
                extra={"backend": "node-custom", "test_exit_code": rc},
            )
        summary_json = repo_root / "coverage" / "coverage-summary.json"
        lcov_file = repo_root / "coverage" / "lcov.info"
        if summary_json.is_file() and not summary_json.is_symlink():
            res = parse_istanbul_json(
                summary_json.read_text(encoding="utf-8"),
                language="node",
                threshold_pct=threshold_pct,
                func_threshold_pct=func_threshold_pct,
                targets=targets,
                excludes=excludes,
                repo_root=repo_root,
            )
            res["backend"] = "istanbul-summary"
            return res
        if lcov_file.is_file() and not lcov_file.is_symlink():
            res = parse_lcov(
                lcov_file.read_text(encoding="utf-8"),
                language="node",
                threshold_pct=threshold_pct,
                func_threshold_pct=func_threshold_pct,
                targets=targets,
                excludes=excludes,
                repo_root=repo_root,
            )
            res["backend"] = "node-lcov"
            return res
        combined = out + "\n" + err
        if "SF:" in combined and "end_of_record" in combined:
            res = parse_lcov(
                combined,
                language="node",
                threshold_pct=threshold_pct,
                func_threshold_pct=func_threshold_pct,
                targets=targets,
                excludes=excludes,
                repo_root=repo_root,
            )
            res["backend"] = "node-test-lcov"
            return res
        spec_res = parse_node_spec_coverage(
            combined,
            threshold_pct=threshold_pct,
            func_threshold_pct=func_threshold_pct,
            targets=targets,
            excludes=excludes,
            repo_root=repo_root,
        )
        if spec_res is not None:
            spec_res["backend"] = "node-test-spec"
            return spec_res
        return make_result(
            ok=False,
            passed=False,
            language="node",
            threshold_pct=threshold_pct,
            error_code="E_NO_COVERAGE_DATA",
            error="Node test command produced no coverage-summary.json, lcov.info, or Node coverage table.",
        )

    if not shutil.which("node"):
        return make_result(
            ok=False,
            passed=False,
            language="node",
            threshold_pct=threshold_pct,
            tool_missing=True,
            install_hint="Install Node.js >= 20 (https://nodejs.org/).",
            error_code="E_TOOL_MISSING",
            error="node executable is not installed.",
        )

    rc, out, err = _run_subprocess(
        ["node", "--test", "--experimental-test-coverage", "--test-reporter=lcov"],
        cwd=repo_root,
        timeout=300,
    )
    if rc == 0 and "SF:" in out:
        res = parse_lcov(
            out,
            language="node",
            threshold_pct=threshold_pct,
            func_threshold_pct=func_threshold_pct,
            targets=targets,
            excludes=excludes,
            repo_root=repo_root,
        )
        res["backend"] = "node-test-lcov"
        return res

    # Fallback check if coverage-summary.json already exists is intentionally NOT used blindly;
    # re-run without lcov reporter only if reporter flag wasn't recognized.
    rc2, out2, err2 = _run_subprocess(
        ["node", "--test", "--experimental-test-coverage"],
        cwd=repo_root,
        timeout=300,
    )
    if rc2 != 0:
        return make_result(
            ok=False,
            passed=False,
            language="node",
            threshold_pct=threshold_pct,
            error_code="E_TEST_FAILED",
            error=f"node --test failed: {_tail_text(err2 or out2 or err or out)}",
            extra={"backend": "node-test", "test_exit_code": rc2},
        )
    spec_res = parse_node_spec_coverage(
        out2 + "\n" + err2,
        threshold_pct=threshold_pct,
        func_threshold_pct=func_threshold_pct,
        targets=targets,
        excludes=excludes,
        repo_root=repo_root,
    )
    if spec_res is not None:
        spec_res["backend"] = "node-test-spec"
        return spec_res
    return make_result(
        ok=False,
        passed=False,
        language="node",
        threshold_pct=threshold_pct,
        error_code="E_NO_COVERAGE_DATA",
        error="node --test did not emit parseable coverage output.",
    )


# ---------------------------------------------------------------------------
# Language Detection & CLI
# ---------------------------------------------------------------------------

def detect_language(repo_root: Path, targets: list[str]) -> str | None:
    ext_map = {
        ".py": "python",
        ".rs": "rust",
        ".swift": "swift",
        ".go": "go",
        ".js": "node",
        ".mjs": "node",
        ".cjs": "node",
        ".ts": "node",
        ".tsx": "node",
        ".jsx": "node",
    }
    for t in targets:
        ext = Path(t).suffix.lower()
        if ext in ext_map:
            return ext_map[ext]

    if (repo_root / "Cargo.toml").is_file():
        return "rust"
    if (repo_root / "Package.swift").is_file():
        return "swift"
    if (repo_root / "go.mod").is_file():
        return "go"
    if (repo_root / "package.json").is_file():
        return "node"
    if (
        (repo_root / "pyproject.toml").is_file()
        or (repo_root / "setup.py").is_file()
        or (repo_root / "setup.cfg").is_file()
    ):
        return "python"
    for p in repo_root.iterdir():
        if p.is_file() and p.suffix == ".py":
            return "python"
    return None


def _print_report(report: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, indent=2))
        return
    status = "PASS" if (report["ok"] and report["passed"]) else "FAIL"
    line_s = f"{report['line_coverage_pct']}%" if report["line_coverage_pct"] is not None else "n/a"
    func_s = f"{report['function_coverage_pct']}%" if report["function_coverage_pct"] is not None else "n/a"
    print(
        f"status={status} lang={report['language']} line={line_s} func={func_s} "
        f"threshold={report['threshold_pct']}% error_code={report['error_code']}"
    )
    if report.get("error"):
        print(f"  error: {report['error']}", file=sys.stderr)
    if report.get("install_hint"):
        print(f"  install_hint: {report['install_hint']}", file=sys.stderr)
    for fn in report.get("uncovered_functions", [])[:20]:
        loc = f":{fn['line']}" if fn.get("line") is not None else ""
        print(f"  uncovered: {fn['path']}{loc} {fn['name']}")


def build_measure_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="measure_coverage.py",
        description=(
            "Zero-dependency cross-language coverage gate CLI with --json output.\n"
            "Also supports standalone artifact parsing: measure_coverage.py parse --format <llvm-cov|go-cover|lcov|istanbul> --input <file> --json"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--lang",
        default="auto",
        choices=SUPPORTED_LANGS,
        help="Target language (default: auto).",
    )
    parser.add_argument(
        "--repo",
        default=".",
        help="Repository root directory (default: current directory).",
    )
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        help="Target file, directory, or glob to measure (repeatable).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Glob or path prefix to exclude (e.g., pure UI/view-layout glue; repeatable).",
    )
    parser.add_argument(
        "--changed-since",
        default=None,
        help="Optional git ref; restrict targets to files changed since ref.",
    )
    parser.add_argument(
        "--test-cmd",
        default=None,
        help="Optional custom test command (executed with shell=False).",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=85.0,
        help="Minimum required line coverage percentage (default: 85.0).",
    )
    parser.add_argument(
        "--func-threshold",
        type=float,
        default=None,
        help="Optional minimum required function coverage percentage.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON report on stdout.",
    )
    return parser


def build_parse_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="measure_coverage.py parse",
        description="Deterministically parse coverage artifacts (llvm-cov, go-cover, lcov, istanbul) with --json output.",
    )
    parser.add_argument(
        "--format",
        required=True,
        choices=SUPPORTED_FORMATS,
        help="Coverage artifact format.",
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to coverage artifact file.",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="Optional repo root for normalizing relative file paths.",
    )
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        help="Filter parsed coverage entries to matching file/dir/glob (repeatable).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Exclude matching file/dir/glob from parsed report (repeatable).",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=85.0,
        help="Minimum required line coverage percentage (default: 85.0).",
    )
    parser.add_argument(
        "--func-threshold",
        type=float,
        default=None,
        help="Optional minimum required function coverage percentage.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON report on stdout.",
    )
    return parser


def _validate_threshold(val: float, label: str = "threshold") -> str | None:
    if val < 0.0 or val > 100.0:
        return f"Invalid --{label} value {val}: must be between 0.0 and 100.0."
    return None


def main_parse(argv: list[str]) -> int:
    as_json = "--json" in argv
    parser = build_parse_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        if exc.code == 0:
            return EXIT_OK
        if as_json:
            _print_report(
                make_result(
                    ok=False,
                    passed=False,
                    language="unknown",
                    threshold_pct=85.0,
                    error_code="E_INVALID_ARGS",
                    error="Invalid arguments passed to parse subcommand.",
                ),
                True,
            )
        return EXIT_FAIL

    thr_err = _validate_threshold(args.threshold, "threshold")
    if thr_err is None and args.func_threshold is not None:
        thr_err = _validate_threshold(args.func_threshold, "func-threshold")
    if thr_err:
        _print_report(
            make_result(
                ok=False,
                passed=False,
                language=args.format,
                threshold_pct=args.threshold,
                error_code="E_INVALID_ARGS",
                error=thr_err,
            ),
            args.json,
        )
        return EXIT_FAIL

    in_path, err = validate_input_path(args.input, expect_file=True, label="--input")
    if err or in_path is None:
        _print_report(
            make_result(
                ok=False,
                passed=False,
                language=args.format,
                threshold_pct=args.threshold,
                error_code="E_INVALID_PATH",
                error=err or "Invalid --input path.",
            ),
            args.json,
        )
        return EXIT_FAIL

    repo_root: Path | None = None
    if args.repo:
        repo_root, r_err = validate_input_path(args.repo, expect_dir=True, label="--repo")
        if r_err:
            _print_report(
                make_result(
                    ok=False,
                    passed=False,
                    language=args.format,
                    threshold_pct=args.threshold,
                    error_code="E_INVALID_PATH",
                    error=r_err,
                ),
                args.json,
            )
            return EXIT_FAIL

    try:
        raw_text = in_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        _print_report(
            make_result(
                ok=False,
                passed=False,
                language=args.format,
                threshold_pct=args.threshold,
                error_code="E_IO_ERROR",
                error=f"Unable to read input file: {exc}",
            ),
            args.json,
        )
        return EXIT_FAIL

    if not raw_text.strip():
        _print_report(
            make_result(
                ok=False,
                passed=False,
                language=args.format,
                threshold_pct=args.threshold,
                error_code="E_PARSE_ERROR",
                error="Coverage artifact file is empty.",
            ),
            args.json,
        )
        return EXIT_FAIL

    if args.format == "llvm-cov":
        report = parse_llvm_cov_json(
            raw_text,
            language="llvm-cov",
            threshold_pct=args.threshold,
            func_threshold_pct=args.func_threshold,
            targets=args.target,
            excludes=args.exclude,
            repo_root=repo_root,
        )
    elif args.format == "go-cover":
        report = parse_go_cover_func(
            raw_text,
            language="go",
            threshold_pct=args.threshold,
            func_threshold_pct=args.func_threshold,
            targets=args.target,
            excludes=args.exclude,
            repo_root=repo_root,
        )
    elif args.format == "lcov":
        report = parse_lcov(
            raw_text,
            language="lcov",
            threshold_pct=args.threshold,
            func_threshold_pct=args.func_threshold,
            targets=args.target,
            excludes=args.exclude,
            repo_root=repo_root,
        )
    else:
        report = parse_istanbul_json(
            raw_text,
            language="node",
            threshold_pct=args.threshold,
            func_threshold_pct=args.func_threshold,
            targets=args.target,
            excludes=args.exclude,
            repo_root=repo_root,
        )

    _print_report(report, args.json)
    return EXIT_OK if (report["ok"] and report["passed"]) else EXIT_FAIL


def main_measure(argv: list[str]) -> int:
    as_json = "--json" in argv
    parser = build_measure_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        if exc.code == 0:
            return EXIT_OK
        if as_json:
            _print_report(
                make_result(
                    ok=False,
                    passed=False,
                    language="unknown",
                    threshold_pct=85.0,
                    error_code="E_INVALID_ARGS",
                    error="Invalid arguments passed to measure_coverage.py.",
                ),
                True,
            )
        return EXIT_FAIL

    thr_err = _validate_threshold(args.threshold, "threshold")
    if thr_err is None and args.func_threshold is not None:
        thr_err = _validate_threshold(args.func_threshold, "func-threshold")
    if thr_err:
        _print_report(
            make_result(
                ok=False,
                passed=False,
                language=args.lang,
                threshold_pct=args.threshold,
                error_code="E_INVALID_ARGS",
                error=thr_err,
            ),
            args.json,
        )
        return EXIT_FAIL

    repo_root, r_err = validate_input_path(args.repo, expect_dir=True, label="--repo")
    if r_err or repo_root is None:
        _print_report(
            make_result(
                ok=False,
                passed=False,
                language=args.lang,
                threshold_pct=args.threshold,
                error_code="E_INVALID_PATH",
                error=r_err or "Invalid --repo path.",
            ),
            args.json,
        )
        return EXIT_FAIL

    for raw_t in args.target:
        if has_traversal_segment(raw_t):
            _print_report(
                make_result(
                    ok=False,
                    passed=False,
                    language=args.lang,
                    threshold_pct=args.threshold,
                    error_code="E_INVALID_PATH",
                    error=f"Traversal segment ('..') rejected in --target: {redact_text(raw_t)}",
                ),
                args.json,
            )
            return EXIT_FAIL
        cand = Path(raw_t) if Path(raw_t).is_absolute() else (repo_root / raw_t)
        if cand.is_symlink():
            _print_report(
                make_result(
                    ok=False,
                    passed=False,
                    language=args.lang,
                    threshold_pct=args.threshold,
                    error_code="E_INVALID_PATH",
                    error=f"Symlink rejected for --target: {redact_text(raw_t)}",
                ),
                args.json,
            )
            return EXIT_FAIL

    targets = list(args.target)
    if args.changed_since:
        changed, g_err = _get_changed_files(repo_root, args.changed_since)
        if g_err:
            _print_report(
                make_result(
                    ok=False,
                    passed=False,
                    language=args.lang,
                    threshold_pct=args.threshold,
                    error_code="E_GIT_ERROR",
                    error=g_err,
                ),
                args.json,
            )
            return EXIT_FAIL
        if targets:
            targets = [c for c in changed if _matches_target(c, targets, repo_root=repo_root)]
        else:
            targets = changed
        if not targets:
            _print_report(
                make_result(
                    ok=False,
                    passed=False,
                    language=args.lang,
                    threshold_pct=args.threshold,
                    error_code="E_NO_COVERAGE_DATA",
                    error=f"No changed files found since '{args.changed_since}'.",
                ),
                args.json,
            )
            return EXIT_FAIL

    lang = args.lang
    if lang == "auto":
        detected = detect_language(repo_root, targets)
        if not detected:
            _print_report(
                make_result(
                    ok=False,
                    passed=False,
                    language="auto",
                    threshold_pct=args.threshold,
                    error_code="E_LANG_DETECT",
                    error="Unable to auto-detect repository language; pass --lang explicitly.",
                ),
                args.json,
            )
            return EXIT_FAIL
        lang = detected

    if lang == "python":
        report = run_python_coverage(repo_root, targets, args.exclude, args.test_cmd, args.threshold, args.func_threshold)
    elif lang == "rust":
        report = run_rust_coverage(repo_root, targets, args.exclude, args.test_cmd, args.threshold, args.func_threshold)
    elif lang == "swift":
        report = run_swift_coverage(repo_root, targets, args.exclude, args.test_cmd, args.threshold, args.func_threshold)
    elif lang == "go":
        report = run_go_coverage(repo_root, targets, args.exclude, args.test_cmd, args.threshold, args.func_threshold)
    elif lang == "node":
        report = run_node_coverage(repo_root, targets, args.exclude, args.test_cmd, args.threshold, args.func_threshold)
    else:
        report = make_result(
            ok=False,
            passed=False,
            language=lang,
            threshold_pct=args.threshold,
            error_code="E_INVALID_ARGS",
            error=f"Unsupported language: {lang}",
        )

    _print_report(report, args.json)
    return EXIT_OK if (report["ok"] and report["passed"]) else EXIT_FAIL


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] == "parse":
        return main_parse(raw[1:])
    if raw and raw[0] == "measure":
        return main_measure(raw[1:])
    return main_measure(raw)


if __name__ == "__main__":
    sys.exit(main())
