#!/usr/bin/env python3
"""Deterministic AI-native CLI for self-evolving agent toolbelts (audit, scaffold-skill, validate-skill)."""

from __future__ import annotations

import argparse
import json
import os
import py_compile
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_FAIL = 1

VALID_PREFIXES = ("dev", "qa", "review", "design", "data", "find", "note", "ops", "team")
_SKILL_SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{0,63}$")
_SCRIPT_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}\.(?:py|sh)$")
_AGENT_SLUG_RE = re.compile(
    r"^(?:dev|qa|review|design|data|find|note|ops|team)-[a-z0-9]+(?:-[a-z0-9]+)*$"
)
_CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3040-\u30ff\uac00-\ud7af]")
_HOME_PATH_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9_])/(?:Users|home)/[A-Za-z0-9._-]+|"
    r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/]Users[\\/][A-Za-z0-9._-]+"
    r")"
)
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}))\b")
_PRIVATE_IP_RE = re.compile(
    r"(?<![0-9.])(?:"
    r"192\.168\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|"
    r"100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|"
    r"10\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|"
    r"172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)"
    r")(?![0-9.])"
)
_SECRET_PREFIX_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9_-])sk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{12,}|"
    r"(?<![A-Za-z0-9_-])ghp_[A-Za-z0-9]{12,}|"
    r"(?<![A-Za-z0-9_-])github_pat_[A-Za-z0-9_]{12,}|"
    r"(?<![A-Za-z0-9_-])(?:AKIA|ASIA)[0-9A-Z]{12,}|"
    r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"-----BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY-----"
    r")"
)
_EXAMPLE_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
_SKILL_SCRIPT_REF_RE = re.compile(
    r"(?:core|packs/[a-z0-9-]+)/skills/([a-z][a-z0-9-]*)/scripts/([A-Za-z0-9_.-]+)"
)
_ANY_CLI_SCRIPT_REF_RE = re.compile(
    r"skills/([a-z][a-z0-9-]*)/scripts/([A-Za-z0-9_.-]+\.(?:py|sh))\b"
)
_LINT_SKILL_SUFFIXES = ("-lint", "-gate", "-audit")
_QA_REVIEW_PREFIXES = ("qa-", "review-")
_SKIP_DIRS = frozenset({"__pycache__", "_archive", ".git", ".venv", "node_modules"})
_SKIP_FILES = frozenset({".DS_Store", ".gitkeep"})

PITFALL_CLASSES: dict[str, dict[str, str]] = {
    "contract": {
        "title": "Cross-Boundary Contract Drift",
        "remedy": "Automated cross-stack contract/enum/route parity scanner and schema round-trip assertions.",
        "adversarial_hint": "Detect mismatched enum values, missing fields, or route drift across boundaries.",
    },
    "fsm": {
        "title": "State-Machine & Live-State Desync",
        "remedy": "Explicit FSM transition-table and monotonic generation/backoff property checks.",
        "adversarial_hint": "Reject illegal state transitions, stale-generation overwrites, or unbounded retry loops.",
    },
    "visual": {
        "title": "Geometric, Visual & Focus Invariants",
        "remedy": "Headless dual-viewport DOM/pixel geometry, contrast ratio, and inactive-tab focus isolation checks.",
        "adversarial_hint": "Catch horizontal overflow, sticky-header overlap, low contrast, or background focus leaks.",
    },
    "platform": {
        "title": "Platform, OS & Shell Blind Spots",
        "remedy": "Adversarial cross-platform payload tests (newlines, globs, spaces, symlinks) and dependency/AST guards.",
        "adversarial_hint": "Verify safe handling of newline/CR payloads, quoting edge cases, and OS-specific constants.",
    },
    "e2e": {
        "title": "Silent Error Swallowing & Unwired Assets",
        "remedy": "Zero-silent-drop assertions and clean-room temporary-directory E2E execution proofs.",
        "adversarial_hint": "Fail closed on swallowed upstream errors, dead fallbacks, or unwired scripts.",
    },
    "security": {
        "title": "Boundary & Layer Leakage",
        "remedy": "Fail-closed allowlists, pre-extraction traversal/symlink guards, and OSS leak scanners.",
        "adversarial_hint": "Block path traversal ('..'), escaping symlinks, and private-to-public leakage.",
    },
    "bloat": {
        "title": "Accidental Coupling & Scope Bloat",
        "remedy": "Dependency-graph audits and clean archive-and-subtract gates before abstracting.",
        "adversarial_hint": "Detect disallowed external coupling, oversized modules, or heavy binary bloat.",
    },
}

_PREFIX_PRIORITY = {
    "review": 1,
    "qa": 2,
    "ops": 3,
    "data": 4,
    "design": 5,
    "dev": 6,
    "find": 7,
    "note": 8,
    "team": 9,
}


def _is_within_dir(target: Path, root_resolved: Path) -> bool:
    try:
        resolved = target.resolve(strict=False)
        resolved.relative_to(root_resolved)
        return True
    except (OSError, ValueError):
        return False


def _safe_rel(path: Path, root: Path) -> str:
    """Return POSIX path relative to root safely across OS symlinked temp roots (e.g., macOS /var -> /private/var)."""
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        pass
    try:
        root_res = root.resolve(strict=False)
        candidate = (path.parent.resolve(strict=False) / path.name) if path.is_symlink() else path.resolve(strict=False)
        return candidate.relative_to(root_res).as_posix()
    except (OSError, ValueError):
        return str(path)


def _has_symlink_component(base: Path, rel_parts: tuple[str, ...]) -> bool:
    cur = base
    if cur.is_symlink():
        return True
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def _redact_home_path(matched: str) -> str:
    if matched.startswith("/Users/"):
        return "/Users/[REDACTED]"
    if matched.startswith("/home/"):
        return "/home/[REDACTED]"
    return f"{matched[:2]}\\Users\\[REDACTED]"


def _unquote_double(raw: str) -> str | None:
    if len(raw) < 2 or not (raw.startswith('"') and raw.endswith('"')):
        return None
    try:
        val = json.loads(raw)
        return val if isinstance(val, str) else None
    except json.JSONDecodeError:
        return raw[1:-1].replace('\\"', '"').replace("\\\\", "\\")


def parse_frontmatter(text: str) -> tuple[dict[str, Any] | None, str, list[str]]:
    """Parse minimal YAML frontmatter (stdlib only) and return (parsed, body, errors)."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, text, ["missing opening YAML frontmatter delimiter '---'"]

    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return None, text, ["missing closing YAML frontmatter delimiter '---'"]

    fields: dict[str, str] = {}
    lists: dict[str, list[str]] = {}
    errors: list[str] = []
    current_list_key: str | None = None

    for line_no, raw_line in enumerate(lines[1:end_idx], start=2):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if raw_line.startswith((" ", "\t")) and stripped.startswith("- "):
            if current_list_key is not None:
                item = stripped[2:].strip().strip('"').strip("'")
                if item:
                    lists.setdefault(current_list_key, []).append(item)
            continue
        current_list_key = None
        if ":" not in raw_line:
            errors.append(f"line {line_no}: malformed frontmatter line")
            continue
        key, rest = raw_line.split(":", 1)
        key = key.strip()
        val = rest.strip()
        if not key:
            errors.append(f"line {line_no}: empty frontmatter key")
            continue
        if not val:
            current_list_key = key
            lists.setdefault(key, [])
            fields[key] = ""
            continue
        fields[key] = val
        if val.startswith("[") and val.endswith("]"):
            inner = val[1:-1].strip()
            items = (
                [part.strip().strip('"').strip("'") for part in inner.split(",") if part.strip()]
                if inner
                else []
            )
            lists[key] = items

    body = "\n".join(lines[end_idx + 1 :])
    return {"fields": fields, "lists": lists, "end_line": end_idx + 1}, body, errors


def strip_non_prose_for_english_gate(body: str) -> str:
    """Strip first H1, fenced/inline code, and quoted literals to verify pure-English instruction prose."""
    out_lines: list[str] = []
    in_fence = False
    seen_h1 = False
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if not seen_h1 and stripped.startswith("# "):
            seen_h1 = True
            continue
        cleaned = re.sub(r"`[^`]*`", "", line)
        cleaned = re.sub(r'"[^"]*"', "", cleaned)
        cleaned = re.sub(r"'[^']*'", "", cleaned)
        cleaned = re.sub(r"\u201c[^\u201d]*\u201d", "", cleaned)
        out_lines.append(cleaned)
    return "\n".join(out_lines)


def _scan_leaks(text: str, rel_path: str, strict_core: bool) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for match in _HOME_PATH_RE.finditer(line):
            findings.append(
                {
                    "severity": "error",
                    "rule": "leak_home_path",
                    "file": rel_path,
                    "line": line_no,
                    "message": f"Hardcoded user home path detected ({_redact_home_path(match.group(0))}).",
                }
            )
        if _SECRET_PREFIX_RE.search(line):
            findings.append(
                {
                    "severity": "error",
                    "rule": "leak_secret_pattern",
                    "file": rel_path,
                    "line": line_no,
                    "message": "Potential plaintext API key, token, or private key header detected.",
                }
            )
        if strict_core:
            if _PRIVATE_IP_RE.search(line):
                findings.append(
                    {
                        "severity": "error",
                        "rule": "leak_private_ip",
                        "file": rel_path,
                        "line": line_no,
                        "message": "Private RFC1918/CGNAT IP address detected in Public Core skill.",
                    }
                )
            for match in _EMAIL_RE.finditer(line):
                if match.group(2).lower() not in _EXAMPLE_DOMAINS:
                    findings.append(
                        {
                            "severity": "error",
                            "rule": "leak_personal_email",
                            "file": rel_path,
                            "line": line_no,
                            "message": "Non-example email address detected in Public Core skill.",
                        }
                    )
                    break
    return findings


def _run_help_probe(script_path: Path, timeout_sec: int = 5) -> tuple[bool, str, str]:
    """Run --help against a .py or .sh script with a strict timeout."""
    if script_path.suffix == ".py":
        cmd = [sys.executable, str(script_path), "--help"]
    elif script_path.suffix == ".sh":
        shell = shutil.which("bash") or shutil.which("sh") or "/bin/sh"
        cmd = [shell, str(script_path), "--help"]
    else:
        return True, "", ""

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, "", f"--help timed out after {timeout_sec}s"
    except OSError as exc:
        return False, "", f"failed to invoke --help: {exc}"

    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode != 0:
        return False, combined, f"--help exited with code {proc.returncode}"
    return True, combined, ""


def _check_script_syntax(script_path: Path, timeout_sec: int = 5) -> tuple[bool, str]:
    """Check Python or shell syntax without polluting the repository with __pycache__."""
    if script_path.suffix == ".py":
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_pyc = Path(tmp_dir) / f"{script_path.stem}.pyc"
            try:
                py_compile.compile(str(script_path), cfile=str(tmp_pyc), doraise=True)
            except py_compile.PyCompileError as exc:
                return False, f"Python syntax error: {exc.msg}"
            except OSError as exc:
                return False, f"Unable to compile script: {exc}"
        return True, ""

    if script_path.suffix == ".sh":
        shell = shutil.which("bash") or shutil.which("sh") or "/bin/sh"
        try:
            proc = subprocess.run(
                [shell, "-n", str(script_path)],
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return False, f"shell syntax check timed out after {timeout_sec}s"
        except OSError as exc:
            return False, f"failed to run shell syntax check: {exc}"
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            return False, f"shell syntax error: {err or f'exit {proc.returncode}'}"
        return True, ""

    return True, ""


def _collect_test_index(tests_dirs: list[Path]) -> list[tuple[Path, str]]:
    """Read test_*.py files from candidate test directories once for deterministic lookup."""
    indexed: list[tuple[Path, str]] = []
    seen: set[Path] = set()
    for tdir in tests_dirs:
        if not tdir.is_dir() or tdir.is_symlink():
            continue
        for tf in sorted(tdir.rglob("test_*.py")):
            if not tf.is_file() or tf.is_symlink():
                continue
            resolved = tf.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            try:
                content = tf.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            indexed.append((tf, content))
    return indexed


def _find_paired_tests(
    skill_slug: str,
    script_paths: list[Path],
    test_index: list[tuple[Path, str]],
) -> tuple[list[Path], dict[str, list[Path]]]:
    """Match paired unit test files to a skill and each of its scripts."""
    skill_tests: list[Path] = []
    per_script: dict[str, list[Path]] = {sp.name: [] for sp in script_paths}
    slug_variants = {skill_slug, skill_slug.replace("-", "_")}

    for tf, content in test_index:
        matched_skill = any(tok in content or tok in tf.name for tok in slug_variants)
        matched_any_script = False
        for sp in script_paths:
            if sp.name in content or sp.stem in content:
                per_script[sp.name].append(tf)
                matched_any_script = True
        if matched_skill or matched_any_script:
            skill_tests.append(tf)
    return skill_tests, per_script


def _collect_skill_scripts(skill_dir: Path) -> list[Path]:
    scripts_dir = skill_dir / "scripts"
    if not scripts_dir.is_dir() or scripts_dir.is_symlink():
        return []
    found: list[Path] = []
    for entry in sorted(scripts_dir.iterdir()):
        if entry.name in _SKIP_FILES or entry.name in _SKIP_DIRS:
            continue
        if entry.suffix in (".pyc", ".pyo"):
            continue
        if entry.is_symlink() or entry.is_file():
            found.append(entry)
    return found


def _collect_skill_rule_files(skill_dir: Path) -> list[Path]:
    rules_dir = skill_dir / "rules"
    if not rules_dir.is_dir() or rules_dir.is_symlink():
        return []
    found: list[Path] = []
    for entry in sorted(rules_dir.rglob("*")):
        if entry.is_file() and not entry.is_symlink() and entry.name not in _SKIP_FILES:
            found.append(entry)
    return found


# ---------------------------------------------------------------------------
# Subcommand 1: audit
# ---------------------------------------------------------------------------

def run_audit(core_dir: Path, fail_on_gaps: bool = False) -> dict[str, Any]:
    """Audit deterministic toolbelt coverage, unbound skills, and script/test hygiene."""
    core_resolved = core_dir.resolve()

    # Load manifest bindings
    bindings: dict[str, set[str]] = {}
    core_manifest_path = core_dir / "core" / "manifest.json"
    if core_manifest_path.is_file() and not core_manifest_path.is_symlink():
        try:
            cm = json.loads(core_manifest_path.read_text(encoding="utf-8"))
            raw_sb = cm.get("skill_bindings", {})
            if isinstance(raw_sb, dict):
                for sk, targets in raw_sb.items():
                    if isinstance(targets, list):
                        bindings.setdefault(str(sk), set()).update(str(t) for t in targets if isinstance(t, str))
        except (OSError, json.JSONDecodeError):
            pass

    packs_dir = core_dir / "packs"
    if packs_dir.is_dir() and not packs_dir.is_symlink():
        for pack_dir in sorted(p for p in packs_dir.iterdir() if p.is_dir() and not p.is_symlink()):
            pjson = pack_dir / "pack.json"
            if pjson.is_file() and not pjson.is_symlink():
                try:
                    pm = json.loads(pjson.read_text(encoding="utf-8"))
                    raw_sb = pm.get("skill_bindings", {})
                    if isinstance(raw_sb, dict):
                        for sk, targets in raw_sb.items():
                            if isinstance(targets, list):
                                bindings.setdefault(str(sk), set()).update(
                                    str(t) for t in targets if isinstance(t, str)
                                )
                except (OSError, json.JSONDecodeError):
                    pass

    # Collect agents (core + packs)
    agent_entries: list[tuple[str, str, Path]] = []
    core_agents_dir = core_dir / "core" / "agents"
    if core_agents_dir.is_dir():
        for md in sorted(core_agents_dir.glob("*.md")):
            if md.is_file() and not md.is_symlink():
                agent_entries.append((md.stem, "core", md))

    if packs_dir.is_dir() and not packs_dir.is_symlink():
        for pack_dir in sorted(p for p in packs_dir.iterdir() if p.is_dir() and not p.is_symlink()):
            pagents = pack_dir / "agents"
            if pagents.is_dir():
                for md in sorted(pagents.glob("*.md")):
                    if md.is_file() and not md.is_symlink():
                        agent_entries.append((md.stem, f"pack:{pack_dir.name}", md))

    # Collect skills (core + packs)
    skill_dirs: list[tuple[str, str, Path]] = []
    core_skills_dir = core_dir / "core" / "skills"
    if core_skills_dir.is_dir():
        for sd in sorted(core_skills_dir.iterdir()):
            if sd.is_dir() and not sd.is_symlink() and not sd.name.startswith(".") and sd.name not in _SKIP_DIRS:
                skill_dirs.append((sd.name, "core", sd))

    if packs_dir.is_dir() and not packs_dir.is_symlink():
        for pack_dir in sorted(p for p in packs_dir.iterdir() if p.is_dir() and not p.is_symlink()):
            pskills = pack_dir / "skills"
            if pskills.is_dir():
                for sd in sorted(pskills.iterdir()):
                    if sd.is_dir() and not sd.is_symlink() and not sd.name.startswith(".") and sd.name not in _SKIP_DIRS:
                        skill_dirs.append((sd.name, f"pack:{pack_dir.name}", sd))

    # Index tests
    candidate_test_dirs = [core_dir / "tests"]
    for _, _, sd in skill_dirs:
        if (sd / "tests").is_dir():
            candidate_test_dirs.append(sd / "tests")
    test_index = _collect_test_index(candidate_test_dirs)

    # Parse agents for frontmatter skills and direct script refs
    agent_frontmatter_skills: dict[str, set[str]] = {}
    agent_script_refs: dict[str, set[str]] = {}
    agent_cli_script_pairs: dict[str, set[tuple[str, str]]] = {}
    for slug, _, md_path in agent_entries:
        text = md_path.read_text(encoding="utf-8", errors="replace")
        parsed, _, _ = parse_frontmatter(text)
        fm_skills: set[str] = set()
        if parsed is not None:
            for key in ("skills", "associated_skills"):
                for item in parsed["lists"].get(key, []):
                    fm_skills.add(item)
                    bindings.setdefault(item, set()).add(slug)
        agent_frontmatter_skills[slug] = fm_skills

        refs: set[str] = set()
        for match in _SKILL_SCRIPT_REF_RE.finditer(text):
            refs.add(f"{match.group(1)}/{match.group(2)}")
        agent_script_refs[slug] = refs

        cli_pairs: set[tuple[str, str]] = set()
        for match in _ANY_CLI_SCRIPT_REF_RE.finditer(text):
            cli_pairs.add((match.group(1), match.group(2)))
        agent_cli_script_pairs[slug] = cli_pairs

    # Inspect skills & scripts
    skills_report: list[dict[str, Any]] = []
    skills_with_determinism: set[str] = set()
    skills_with_exec_scripts: set[str] = set()
    skill_exec_script_names: dict[str, set[str]] = {}
    unbound_skills: list[str] = []
    unbound_scripts: list[str] = []
    scripts_missing_tests: list[str] = []
    scripts_missing_exec_bit: list[str] = []
    scripts_failing_help: list[dict[str, str]] = []
    scriptless_lint_skill: list[str] = []
    total_scripts = 0

    for sk_slug, sk_layer, sk_dir in skill_dirs:
        has_skill_md = (sk_dir / "SKILL.md").is_file() and not (sk_dir / "SKILL.md").is_symlink()
        scripts = _collect_skill_scripts(sk_dir)
        rule_files = _collect_skill_rule_files(sk_dir)
        bound_agents = sorted(bindings.get(sk_slug, set()))
        is_unbound = len(bound_agents) == 0

        skill_tests, per_script_tests = _find_paired_tests(sk_slug, scripts, test_index)

        if scripts or rule_files:
            skills_with_determinism.add(sk_slug)
        if is_unbound:
            unbound_skills.append(sk_slug)

        exec_script_names: set[str] = set()
        script_details: list[dict[str, Any]] = []
        for sp in scripts:
            total_scripts += 1
            rel_sp = _safe_rel(sp, core_dir)
            is_sym = sp.is_symlink()
            is_exec = (not is_sym) and bool(sp.stat().st_mode & stat.S_IXUSR)
            if is_exec and sp.suffix in (".py", ".sh"):
                exec_script_names.add(sp.name)
            if not is_exec and sp.suffix in (".py", ".sh"):
                scripts_missing_exec_bit.append(rel_sp)

            help_ok, _, help_err = (False, "", "symlink script rejected") if is_sym else _run_help_probe(sp)
            if not help_ok:
                scripts_failing_help.append({"script": rel_sp, "error": help_err})

            matched_tests = [_safe_rel(t, core_dir) for t in per_script_tests.get(sp.name, [])]
            if not matched_tests:
                scripts_missing_tests.append(rel_sp)
            if is_unbound:
                unbound_scripts.append(rel_sp)

            script_details.append(
                {
                    "path": rel_sp,
                    "executable": is_exec,
                    "help_ok": help_ok,
                    "paired_tests": matched_tests,
                }
            )

        skill_exec_script_names[sk_slug] = exec_script_names
        if exec_script_names:
            skills_with_exec_scripts.add(sk_slug)
        elif sk_slug.endswith(_LINT_SKILL_SUFFIXES):
            scriptless_lint_skill.append(sk_slug)

        skills_report.append(
            {
                "slug": sk_slug,
                "layer": sk_layer,
                "has_skill_md": has_skill_md,
                "bound_agents": bound_agents,
                "is_unbound": is_unbound,
                "scripts": script_details,
                "executable_scripts_count": len(exec_script_names),
                "rule_files_count": len(rule_files),
                "paired_tests": [_safe_rel(t, core_dir) for t in skill_tests],
            }
        )

    # Reverse map agent -> bound skills
    agent_bound_skills: dict[str, list[str]] = {}
    for sk_slug, targets in bindings.items():
        for ag in targets:
            agent_bound_skills.setdefault(ag, []).append(sk_slug)

    agents_report: list[dict[str, Any]] = []
    script_backed_agents: list[str] = []
    prose_only_agents: list[str] = []
    zero_script_qa_review_agents: list[str] = []

    for slug, layer, md_path in agent_entries:
        bound = sorted(set(agent_bound_skills.get(slug, [])) | agent_frontmatter_skills.get(slug, set()))
        refs = sorted(agent_script_refs.get(slug, set()))
        has_det_skill = any(sk in skills_with_determinism for sk in bound)
        is_script_backed = has_det_skill or len(refs) > 0
        if is_script_backed:
            script_backed_agents.append(slug)
        else:
            prose_only_agents.append(slug)

        exec_cli_refs: set[str] = set()
        for sk in bound:
            for sp_name in skill_exec_script_names.get(sk, set()):
                exec_cli_refs.add(f"{sk}/{sp_name}")
        for ref_sk, ref_file in agent_cli_script_pairs.get(slug, set()):
            if ref_sk in skill_exec_script_names:
                if ref_file in skill_exec_script_names[ref_sk]:
                    exec_cli_refs.add(f"{ref_sk}/{ref_file}")
            else:
                exec_cli_refs.add(f"{ref_sk}/{ref_file}")

        if slug.startswith(_QA_REVIEW_PREFIXES) and len(exec_cli_refs) == 0:
            zero_script_qa_review_agents.append(slug)

        agents_report.append(
            {
                "slug": slug,
                "layer": layer,
                "path": md_path.relative_to(core_dir).as_posix(),
                "bound_skills": bound,
                "script_refs": refs,
                "executable_cli_scripts_count": len(exec_cli_refs),
                "classification": "script_backed" if is_script_backed else "prose_only",
            }
        )

    zero_script_qa_review_agents.sort()
    scriptless_lint_skill.sort()

    warnings: list[dict[str, Any]] = []
    for slug in zero_script_qa_review_agents:
        warnings.append(
            {
                "code": "zero_script_qa_review_agents",
                "severity": "warning",
                "target": slug,
                "message": f"QA/Review agent '{slug}' references 0 executable CLI scripts.",
                "recommended_action": (
                    f"Bind or reference at least one executable --json CLI script for '{slug}'."
                ),
            }
        )
    for sk_slug in scriptless_lint_skill:
        warnings.append(
            {
                "code": "scriptless_lint_skill",
                "severity": "warning",
                "target": sk_slug,
                "message": f"Lint/gate/audit skill '{sk_slug}' has no executable scripts/*.py or scripts/*.sh.",
                "recommended_action": (
                    f"Add an executable --json CLI script under scripts/ for '{sk_slug}' with paired tests."
                ),
            }
        )

    # Build prioritized evolution candidates
    candidates: list[dict[str, Any]] = []
    for broken in scripts_failing_help:
        candidates.append(
            {
                "priority": "P0",
                "kind": "broken_script_help",
                "target": broken["script"],
                "reason": broken["error"],
                "recommended_action": "Fix script syntax/CLI so --help exits 0 within 5s.",
            }
        )
    for no_exec in scripts_missing_exec_bit:
        candidates.append(
            {
                "priority": "P0",
                "kind": "missing_executable_bit",
                "target": no_exec,
                "reason": "Script lacks user executable permission (+x).",
                "recommended_action": f"Run chmod +x {no_exec} and re-validate.",
            }
        )
    for sk_slug in scriptless_lint_skill:
        candidates.append(
            {
                "priority": "P1",
                "kind": "scriptless_lint_skill",
                "target": sk_slug,
                "reason": "Lint/gate/audit skill is missing executable scripts/*.py or scripts/*.sh.",
                "recommended_action": f"Scaffold and test a deterministic --json CLI script in '{sk_slug}/scripts/'.",
            }
        )
    for slug in zero_script_qa_review_agents:
        candidates.append(
            {
                "priority": "P1",
                "kind": "zero_script_qa_review_agents",
                "target": slug,
                "reason": f"QA/Review agent '{slug}' references 0 executable CLI scripts.",
                "recommended_action": f"Bind a deterministic --json gate skill to '{slug}'.",
            }
        )
    for sk in unbound_skills:
        candidates.append(
            {
                "priority": "P1",
                "kind": "unbound_skill",
                "target": sk,
                "reason": "Skill exists on disk but is not bound to any agent in manifest/pack skill_bindings.",
                "recommended_action": f"Bind '{sk}' in core/manifest.json skill_bindings or archive if unused.",
            }
        )
    for untested in scripts_missing_tests:
        candidates.append(
            {
                "priority": "P1",
                "kind": "script_missing_tests",
                "target": untested,
                "reason": "Deterministic script has no paired unit test referencing it under tests/.",
                "recommended_action": "Add adversarial red-green unittest coverage under tests/.",
            }
        )

    sorted_prose = sorted(
        prose_only_agents,
        key=lambda s: (_PREFIX_PRIORITY.get(s.split("-", 1)[0], 99), s),
    )
    for slug in sorted_prose[:10]:
        prefix = slug.split("-", 1)[0]
        candidates.append(
            {
                "priority": "P2",
                "kind": "prose_only_agent",
                "target": slug,
                "reason": f"Agent '{slug}' ({prefix}-*) has no bound deterministic skill or script yet.",
                "recommended_action": (
                    "On next recurring check or pitfall, emit an Evolution Proposal and scaffold a --json script."
                ),
            }
        )

    total_agents = len(agent_entries)
    coverage_pct = round((len(script_backed_agents) / total_agents) * 100.0, 2) if total_agents > 0 else 0.0
    hard_errors = len(scripts_failing_help) + len(scripts_missing_exec_bit)
    gap_errors = len(unbound_skills) + len(scripts_missing_tests) if fail_on_gaps else 0
    status = "fail" if (hard_errors + gap_errors) > 0 else "pass"

    return {
        "status": status,
        "core_dir": str(core_dir),
        "summary": {
            "total_agents": total_agents,
            "script_backed_agents": len(script_backed_agents),
            "prose_only_agents": len(prose_only_agents),
            "toolbelt_coverage_pct": coverage_pct,
            "total_skills": len(skill_dirs),
            "unbound_skills_count": len(unbound_skills),
            "total_scripts": total_scripts,
            "scripts_missing_tests_count": len(scripts_missing_tests),
            "scripts_missing_exec_bit_count": len(scripts_missing_exec_bit),
            "scripts_failing_help_count": len(scripts_failing_help),
            "zero_script_qa_review_agents_count": len(zero_script_qa_review_agents),
            "scriptless_lint_skill_count": len(scriptless_lint_skill),
            "warnings_count": len(warnings),
            "hard_errors_count": hard_errors,
        },
        "warnings": warnings,
        "anomalies": {
            "unbound_skills": unbound_skills,
            "unbound_scripts": unbound_scripts,
            "scripts_missing_tests": scripts_missing_tests,
            "scripts_missing_exec_bit": scripts_missing_exec_bit,
            "scripts_failing_help": scripts_failing_help,
            "zero_script_qa_review_agents": zero_script_qa_review_agents,
            "scriptless_lint_skill": scriptless_lint_skill,
        },
        "evolution_candidates": candidates,
        "skills": skills_report,
        "agents": agents_report,
    }


# ---------------------------------------------------------------------------
# Subcommand 2: scaffold-skill
# ---------------------------------------------------------------------------

def _render_skill_md(
    slug: str,
    script_name: str,
    pitfall_class: str,
    layer: str,
    bind_agents: list[str],
) -> str:
    meta = PITFALL_CLASSES[pitfall_class]
    desc = f"Deterministic {meta['title'].lower()} verifier ({script_name}) with structured --json output and strict exit codes."
    if len(desc.encode("utf-8")) > 160:
        desc = f"Deterministic {pitfall_class} verifier ({script_name}) emitting --json findings and strict exit codes."
    layer_note = (
        "Public Core (`core/skills/`): domain-agnostic, pure English, zero personal paths or private terms."
        if layer == "core"
        else "Private Overlay (`skills/`): project-specific deterministic gate kept outside public OSS repos."
    )
    bindings_line = (
        f"- Candidate bindings: {', '.join(f'`{a}`' for a in bind_agents)}\n"
        if bind_agents
        else ""
    )
    return (
        f"---\n"
        f"name: {slug}\n"
        f'description: "{desc}"\n'
        f"---\n\n"
        f"# {slug}\n\n"
        f"Deterministic verifier for **{meta['title']}** (`{pitfall_class}`).\n\n"
        f"- Layer: {layer_note}\n"
        f"- Remedy: {meta['remedy']}\n"
        f"{bindings_line}\n"
        f"## Usage\n\n"
        f"```bash\n"
        f"python3 scripts/{script_name} --target <path> --json\n"
        f"```\n\n"
        f"## Flags\n\n"
        f"- `--target <path>`: Target file or directory to inspect (required).\n"
        f"- `--json`: Emit structured JSON report to stdout.\n\n"
        f"## Exit Codes\n\n"
        f"- `0`: All deterministic checks passed.\n"
        f"- `1`: One or more invariant violations or invalid target paths detected.\n"
    )


def _render_python_script(slug: str, script_name: str, pitfall_class: str) -> str:
    meta = PITFALL_CLASSES[pitfall_class]
    return f'''#!/usr/bin/env python3
"""Deterministic {meta["title"]} checker ({slug})."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_FAIL = 1
PITFALL_CLASS = "{pitfall_class}"


def run_check(target: Path) -> dict[str, Any]:
    """Run deterministic {pitfall_class} checks against target without mutating it."""
    findings: list[dict[str, Any]] = []

    if target.is_symlink():
        findings.append(
            {{
                "severity": "error",
                "rule": "{pitfall_class}_symlink_target",
                "path": str(target),
                "message": "Target path must not be a symlink.",
            }}
        )
    elif not target.exists():
        findings.append(
            {{
                "severity": "error",
                "rule": "{pitfall_class}_missing_target",
                "path": str(target),
                "message": "Target path does not exist.",
            }}
        )
    else:
        # TODO: Replace with domain-specific deterministic {pitfall_class} checks.
        # Hint: {meta["adversarial_hint"]}
        if target.is_dir():
            for entry in sorted(target.rglob("*")):
                if entry.is_symlink():
                    findings.append(
                        {{
                            "severity": "error",
                            "rule": "{pitfall_class}_symlink_entry",
                            "path": entry.relative_to(target).as_posix(),
                            "message": "Disallowed symlink detected inside target directory.",
                        }}
                    )

    errors_count = sum(1 for f in findings if f["severity"] == "error")
    return {{
        "status": "fail" if errors_count > 0 else "pass",
        "skill": "{slug}",
        "pitfall_class": PITFALL_CLASS,
        "target": str(target),
        "errors_count": errors_count,
        "findings": findings,
    }}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="{script_name}",
        description="Deterministic {meta["title"]} verifier with --json output.",
    )
    parser.add_argument("--target", required=True, help="Target file or directory to inspect.")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    report = run_check(Path(args.target))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"status={{report['status']}} errors={{report['errors_count']}} target={{report['target']}}")
        for f in report["findings"]:
            print(f"  [{{f['severity'].upper()}}] {{f['rule']}} ({{f['path']}}): {{f['message']}}")
    return EXIT_FAIL if report["errors_count"] > 0 else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
'''


def _render_shell_script(slug: str, script_name: str, pitfall_class: str) -> str:
    meta = PITFALL_CLASSES[pitfall_class]
    return f'''#!/usr/bin/env bash
set -euo pipefail

# Deterministic {meta["title"]} checker ({slug})

TARGET=""
JSON_MODE=0

usage() {{
  cat <<'EOF'
Usage: {script_name} --target <path> [--json] [--help]

Options:
  --target <path>  Target file or directory to inspect (required)
  --json           Emit structured JSON report to stdout
  --help           Show this help message
EOF
}}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      TARGET="${{2:-}}"
      shift 2
      ;;
    --json)
      JSON_MODE=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$TARGET" || -L "$TARGET" || ! -e "$TARGET" ]]; then
  if [[ "$JSON_MODE" -eq 1 ]]; then
    printf '{{"status":"fail","skill":"%s","pitfall_class":"%s","errors_count":1,"findings":[{{"severity":"error","rule":"{pitfall_class}_invalid_target"}}]}}\\n' "{slug}" "{pitfall_class}"
  else
    echo "status=fail errors=1" >&2
  fi
  exit 1
fi

if [[ "$JSON_MODE" -eq 1 ]]; then
  printf '{{"status":"pass","skill":"%s","pitfall_class":"%s","errors_count":0,"findings":[]}}\\n' "{slug}" "{pitfall_class}"
else
  echo "status=pass errors=0"
fi
exit 0
'''


def _render_unit_test(slug: str, script_name: str, pitfall_class: str, layer: str) -> str:
    rel_skill = f"core/skills/{slug}" if layer == "core" else f"skills/{slug}"
    cls_name = "".join(part.capitalize() for part in slug.split("-"))
    runner_expr = (
        '["bash", str(SCRIPT_PATH)'
        if script_name.endswith(".sh")
        else "[sys.executable, str(SCRIPT_PATH)"
    )
    return f'''"""Adversarial red-green unit tests for {slug} ({pitfall_class})."""

from __future__ import annotations

import json
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "{rel_skill}" / "scripts" / "{script_name}"


class Test{cls_name}(unittest.TestCase):
    def test_executable_and_help_advertises_json(self) -> None:
        self.assertTrue(SCRIPT_PATH.is_file(), f"missing script: {{SCRIPT_PATH}}")
        self.assertTrue(SCRIPT_PATH.stat().st_mode & stat.S_IXUSR, "script must be executable")
        proc = subprocess.run(
            {runner_expr}, "--help"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--json", proc.stdout)

    def test_clean_target_passes_with_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clean_dir = Path(tmp) / "fixture"
            clean_dir.mkdir()
            (clean_dir / "sample.txt").write_text("ok\\n", encoding="utf-8")
            proc = subprocess.run(
                {runner_expr}, "--target", str(clean_dir), "--json"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "pass")
            self.assertEqual(payload["errors_count"], 0)

    def test_adversarial_symlink_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside.txt"
            outside.write_text("secret\\n", encoding="utf-8")
            bad_link = root / "escape_link"
            bad_link.symlink_to(outside)
            proc = subprocess.run(
                {runner_expr}, "--target", str(bad_link), "--json"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "fail")
            self.assertGreaterEqual(payload["errors_count"], 1)


if __name__ == "__main__":
    unittest.main()
'''


def run_scaffold_skill(
    root: Path,
    layer: str,
    slug: str,
    script_name: str,
    pitfall_class: str,
    bind_agents: list[str],
    dry_run: bool,
    force: bool,
) -> dict[str, Any]:
    """Deterministically scaffold a lint-clean skill, --json CLI script, and paired adversarial unittest."""
    errors: list[str] = []

    if not _SKILL_SLUG_RE.match(slug) or ".." in slug or "/" in slug or "\\" in slug:
        errors.append(f"invalid --slug '{slug}': must match ^[a-z][a-z0-9-]{{0,63}}$ with no traversal segments")
    if not _SCRIPT_NAME_RE.match(script_name) or ".." in script_name or "/" in script_name or "\\" in script_name:
        errors.append(
            f"invalid --script '{script_name}': must match ^[a-z][a-z0-9_-]{{0,63}}\\.(py|sh)$ with no path separators"
        )
    if layer not in ("core", "private"):
        errors.append(f"invalid --layer '{layer}': must be 'core' or 'private'")
    if pitfall_class not in PITFALL_CLASSES:
        errors.append(f"invalid --class '{pitfall_class}': must be one of {', '.join(sorted(PITFALL_CLASSES))}")

    normalized_agents: list[str] = []
    for raw_ag in bind_agents:
        for item in raw_ag.split(","):
            ag = item.strip()
            if not ag:
                continue
            if not _AGENT_SLUG_RE.match(ag):
                errors.append(f"invalid --bind-agent '{ag}': must follow 9-prefix kebab-case grammar")
            elif ag not in normalized_agents:
                normalized_agents.append(ag)

    if not root.exists() or not root.is_dir():
        errors.append(f"root directory does not exist: {root}")
    elif root.is_symlink():
        errors.append(f"root directory must not be a symlink: {root}")

    if errors:
        return {"status": "fail", "errors": errors, "planned_files": []}

    root_resolved = root.resolve()
    skill_rel_parts = ("core", "skills", slug) if layer == "core" else ("skills", slug)
    test_rel_parts = ("tests", f"test_skill_{slug.replace('-', '_')}.py")

    if _has_symlink_component(root, skill_rel_parts) or _has_symlink_component(root, test_rel_parts):
        return {
            "status": "fail",
            "errors": ["target scaffold path traverses a symlink; refusing to write"],
            "planned_files": [],
        }

    skill_dir = root.joinpath(*skill_rel_parts)
    skill_md_path = skill_dir / "SKILL.md"
    script_path = skill_dir / "scripts" / script_name
    test_path = root.joinpath(*test_rel_parts)

    targets = [skill_md_path, script_path, test_path]
    for target in targets:
        if not _is_within_dir(target, root_resolved):
            return {
                "status": "fail",
                "errors": [f"target path escapes root directory: {target}"],
                "planned_files": [],
            }

    collisions = [t.relative_to(root).as_posix() for t in targets if t.exists() or t.is_symlink()]
    if collisions and not force:
        return {
            "status": "fail",
            "errors": [f"refusing to overwrite existing file(s) without --force: {', '.join(collisions)}"],
            "planned_files": [t.relative_to(root).as_posix() for t in targets],
        }

    skill_md_content = _render_skill_md(slug, script_name, pitfall_class, layer, normalized_agents)
    script_content = (
        _render_shell_script(slug, script_name, pitfall_class)
        if script_name.endswith(".sh")
        else _render_python_script(slug, script_name, pitfall_class)
    )
    test_content = _render_unit_test(slug, script_name, pitfall_class, layer)

    planned = [
        {"path": skill_md_path.relative_to(root).as_posix(), "kind": "doc", "executable": False},
        {"path": script_path.relative_to(root).as_posix(), "kind": "script", "executable": True},
        {"path": test_path.relative_to(root).as_posix(), "kind": "test", "executable": False},
    ]

    if not dry_run:
        script_path.parent.mkdir(parents=True, exist_ok=True)
        test_path.parent.mkdir(parents=True, exist_ok=True)
        skill_md_path.write_text(skill_md_content, encoding="utf-8")
        script_path.write_text(script_content, encoding="utf-8")
        os.chmod(script_path, 0o755)
        test_path.write_text(test_content, encoding="utf-8")

    result: dict[str, Any] = {
        "status": "pass",
        "dry_run": dry_run,
        "layer": layer,
        "slug": slug,
        "pitfall_class": pitfall_class,
        "skill_dir": skill_dir.relative_to(root).as_posix(),
        "planned_files": planned,
        "created_files": [] if dry_run else [p["path"] for p in planned],
        "errors": [],
    }
    if normalized_agents:
        result["recommended_manifest_binding"] = {slug: sorted(normalized_agents)}
    return result


# ---------------------------------------------------------------------------
# Subcommand 3: validate-skill
# ---------------------------------------------------------------------------

def _infer_repo_root_and_tests(skill_dir: Path, explicit_tests_dir: Path | None) -> tuple[Path, list[Path]]:
    """Auto-detect repo root and candidate test directories for a skill directory."""
    resolved = skill_dir.resolve()
    tests_dirs: list[Path] = []
    if explicit_tests_dir is not None:
        tests_dirs.append(explicit_tests_dir)
    if (resolved / "tests").is_dir():
        tests_dirs.append(resolved / "tests")

    repo_root = resolved.parent
    # <repo>/core/skills/<slug> -> repo_root is parents[2]
    if len(resolved.parents) >= 3 and resolved.parent.name == "skills" and resolved.parents[1].name == "core":
        repo_root = resolved.parents[2]
    # <repo>/packs/<pack>/skills/<slug> -> repo_root is parents[3]
    elif len(resolved.parents) >= 4 and resolved.parent.name == "skills" and resolved.parents[2].name == "packs":
        repo_root = resolved.parents[3]
    # <repo>/skills/<slug> -> repo_root is parents[1]
    elif len(resolved.parents) >= 2 and resolved.parent.name == "skills":
        repo_root = resolved.parents[1]

    if (repo_root / "tests").is_dir() and (repo_root / "tests") not in tests_dirs:
        tests_dirs.append(repo_root / "tests")
    return repo_root, tests_dirs


def run_validate_skill(
    skill_dir: Path,
    layer: str,
    tests_dir: Path | None = None,
    run_tests: bool = False,
) -> dict[str, Any]:
    """Formally validate a skill directory (frontmatter, English body, scripts, leaks, and paired tests)."""
    findings: list[dict[str, Any]] = []
    strict_core = layer == "core"

    def add(severity: str, rule: str, rel_file: str, message: str, line: int | None = None) -> None:
        item: dict[str, Any] = {
            "severity": severity,
            "rule": rule,
            "file": rel_file,
            "message": message,
        }
        if line is not None:
            item["line"] = line
        findings.append(item)

    if skill_dir.is_symlink():
        add("error", "skill_dir_symlink", str(skill_dir), "Skill directory must not be a symlink.")
        return {
            "status": "fail",
            "skill_dir": str(skill_dir),
            "layer": layer,
            "errors_count": 1,
            "warnings_count": 0,
            "scripts_checked": [],
            "paired_tests": [],
            "test_runs": [],
            "findings": findings,
        }

    if not skill_dir.is_dir():
        add("error", "skill_dir_missing", str(skill_dir), f"Skill directory not found: {skill_dir}")
        return {
            "status": "fail",
            "skill_dir": str(skill_dir),
            "layer": layer,
            "errors_count": 1,
            "warnings_count": 0,
            "scripts_checked": [],
            "paired_tests": [],
            "test_runs": [],
            "findings": findings,
        }

    slug = skill_dir.name
    if not _SKILL_SLUG_RE.match(slug):
        add("error", "invalid_skill_slug", slug, f"Skill directory name '{slug}' must match ^[a-z][a-z0-9-]{{0,63}}$.")

    # 1. SKILL.md frontmatter + English-body + leaks
    skill_md = skill_dir / "SKILL.md"
    if skill_md.is_symlink():
        add("error", "skill_md_symlink", "SKILL.md", "SKILL.md must not be a symlink.")
    elif not skill_md.is_file():
        add("error", "skill_md_missing", "SKILL.md", "Required file SKILL.md is missing.")
    else:
        md_text = skill_md.read_text(encoding="utf-8", errors="replace")
        findings.extend(_scan_leaks(md_text, "SKILL.md", strict_core=strict_core))
        parsed, body, fm_errors = parse_frontmatter(md_text)
        for err in fm_errors:
            add("error", "frontmatter_invalid", "SKILL.md", err)
        if parsed is not None:
            fields: dict[str, str] = parsed["fields"]
            raw_name = fields.get("name", "").strip().strip('"').strip("'")
            if not raw_name:
                add("error", "frontmatter_missing_name", "SKILL.md", "SKILL.md frontmatter missing 'name'.")
            elif raw_name != slug:
                add(
                    "error",
                    "frontmatter_name_mismatch",
                    "SKILL.md",
                    f"SKILL.md name '{raw_name}' does not match directory '{slug}'.",
                )

            raw_desc = fields.get("description", "").strip()
            if not raw_desc:
                add(
                    "error",
                    "frontmatter_missing_description",
                    "SKILL.md",
                    "SKILL.md frontmatter missing 'description'.",
                )
            else:
                unquoted = _unquote_double(raw_desc)
                if unquoted is None:
                    add(
                        "error",
                        "description_not_double_quoted",
                        "SKILL.md",
                        "SKILL.md 'description' must be double-quoted.",
                    )
                else:
                    desc_bytes = len(unquoted.encode("utf-8"))
                    if desc_bytes > 180:
                        add(
                            "warning",
                            "description_long",
                            "SKILL.md",
                            f"SKILL.md description is {desc_bytes} UTF-8 bytes (recommended <= 180 B).",
                        )
                    if strict_core and _CJK_RE.search(unquoted):
                        add(
                            "error",
                            "core_description_non_english",
                            "SKILL.md",
                            "Public Core SKILL.md description must be pure English.",
                        )

            if strict_core:
                prose_only = strip_non_prose_for_english_gate(body)
                if _CJK_RE.search(prose_only):
                    add(
                        "error",
                        "core_body_non_english",
                        "SKILL.md",
                        "Public Core SKILL.md instruction prose contains non-English CJK characters.",
                    )

    # 2. Check scripts/
    scripts_dir = skill_dir / "scripts"
    scripts_checked: list[dict[str, Any]] = []
    script_paths: list[Path] = []
    if scripts_dir.is_symlink():
        add("error", "scripts_dir_symlink", "scripts", "scripts/ directory must not be a symlink.")
    elif scripts_dir.is_dir():
        script_paths = _collect_skill_scripts(skill_dir)
        for sp in script_paths:
            rel_sp = f"scripts/{sp.name}"
            entry_info: dict[str, Any] = {
                "path": rel_sp,
                "symlink": sp.is_symlink(),
                "executable": False,
                "syntax_ok": False,
                "help_ok": False,
                "advertises_json": False,
            }
            if sp.is_symlink():
                add("error", "script_symlink", rel_sp, "Script file must not be a symlink.")
                scripts_checked.append(entry_info)
                continue

            is_exec = bool(sp.stat().st_mode & stat.S_IXUSR)
            entry_info["executable"] = is_exec
            if sp.suffix in (".py", ".sh") and not is_exec:
                add("error", "script_not_executable", rel_sp, "Script lacks executable bit (chmod +x required).")

            syn_ok, syn_err = _check_script_syntax(sp)
            entry_info["syntax_ok"] = syn_ok
            if not syn_ok:
                add("error", "script_syntax_error", rel_sp, syn_err)

            help_ok, help_out, help_err = _run_help_probe(sp, timeout_sec=5)
            entry_info["help_ok"] = help_ok
            if not help_ok:
                add("error", "script_help_failed", rel_sp, help_err)
            else:
                has_json_flag = "--json" in help_out
                entry_info["advertises_json"] = has_json_flag
                if sp.suffix in (".py", ".sh") and not has_json_flag:
                    add(
                        "warning",
                        "script_missing_json_flag",
                        rel_sp,
                        "--help output does not advertise '--json' flag.",
                    )

            try:
                src_text = sp.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                add("error", "script_unreadable", rel_sp, f"Unable to read script: {exc}")
            else:
                findings.extend(_scan_leaks(src_text, rel_sp, strict_core=strict_core))

            scripts_checked.append(entry_info)

    # 3. Scan any additional non-script text files inside skill_dir for leaks/symlinks
    for extra in sorted(skill_dir.rglob("*")):
        rel_parts = extra.relative_to(skill_dir).parts
        if any(p in _SKIP_DIRS for p in rel_parts):
            continue
        if extra.name in _SKIP_FILES or extra.suffix in (".pyc", ".pyo"):
            continue
        if extra == skill_md or (scripts_dir in extra.parents):
            continue
        rel_extra = extra.relative_to(skill_dir).as_posix()
        if extra.is_symlink():
            add("error", "skill_asset_symlink", rel_extra, "Skill asset must not be a symlink.")
            continue
        if extra.is_file():
            try:
                raw_bytes = extra.read_bytes()
                txt = raw_bytes.decode("utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            findings.extend(_scan_leaks(txt, rel_extra, strict_core=strict_core))

    # 4. Paired unit test check (+ optional execution)
    repo_root, candidate_test_dirs = _infer_repo_root_and_tests(skill_dir, tests_dir)
    test_index = _collect_test_index(candidate_test_dirs)
    paired_tests, per_script_tests = _find_paired_tests(slug, script_paths, test_index)

    paired_test_labels = [_safe_rel(t, repo_root) for t in paired_tests]

    if script_paths:
        for sp in script_paths:
            if not per_script_tests.get(sp.name):
                add(
                    "error" if strict_core else "warning",
                    "script_missing_paired_test",
                    f"scripts/{sp.name}",
                    f"No paired unit test found referencing '{sp.name}' or '{sp.stem}'.",
                )

    test_runs: list[dict[str, Any]] = []
    if run_tests:
        if not paired_tests:
            add("error", "no_paired_tests_to_run", slug, "--run-tests requested, but zero paired unit tests were found.")
        else:
            for tf in paired_tests:
                label = _safe_rel(tf, repo_root)
                try:
                    proc = subprocess.run(
                        [sys.executable, "-m", "unittest", str(tf)],
                        cwd=str(repo_root),
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                    )
                    passed = proc.returncode == 0
                    summary_out = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip().splitlines()
                    tail = summary_out[-1] if summary_out else ""
                except subprocess.TimeoutExpired:
                    passed = False
                    tail = "unittest timed out after 60s"
                except OSError as exc:
                    passed = False
                    tail = f"failed to run unittest: {exc}"

                test_runs.append({"test_file": label, "passed": passed, "summary": tail})
                if not passed:
                    add("error", "paired_test_failed", label, f"Paired test failed: {tail}")

    errors_count = sum(1 for f in findings if f["severity"] == "error")
    warnings_count = sum(1 for f in findings if f["severity"] == "warning")

    return {
        "status": "fail" if errors_count > 0 else "pass",
        "skill": slug,
        "skill_dir": str(skill_dir),
        "layer": layer,
        "errors_count": errors_count,
        "warnings_count": warnings_count,
        "scripts_checked": scripts_checked,
        "paired_tests": paired_test_labels,
        "test_runs": test_runs,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def _print_human_audit(report: dict[str, Any]) -> None:
    s = report["summary"]
    print(
        f"status={report['status']} agents={s['total_agents']} "
        f"script_backed={s['script_backed_agents']} prose_only={s['prose_only_agents']} "
        f"coverage={s['toolbelt_coverage_pct']}% skills={s['total_skills']} "
        f"unbound_skills={s['unbound_skills_count']} scripts={s['total_scripts']} "
        f"untested_scripts={s['scripts_missing_tests_count']} warnings={s.get('warnings_count', 0)} "
        f"hard_errors={s['hard_errors_count']}"
    )
    for warn in report.get("warnings", []):
        print(f"  [WARN] {warn['code']} -> {warn['target']}: {warn['message']}")
    for cand in report["evolution_candidates"]:
        print(f"  [{cand['priority']}] {cand['kind']} -> {cand['target']}: {cand['reason']}")


def _print_human_scaffold(report: dict[str, Any]) -> None:
    print(f"status={report['status']} dry_run={report.get('dry_run', False)}")
    for err in report.get("errors", []):
        print(f"  [ERROR] {err}", file=sys.stderr)
    for item in report.get("planned_files", []):
        if isinstance(item, dict):
            print(f"  + {item['path']} ({item['kind']})")
        else:
            print(f"  + {item}")


def _print_human_validate(report: dict[str, Any]) -> None:
    print(
        f"status={report['status']} skill={report.get('skill', '?')} "
        f"layer={report['layer']} errors={report['errors_count']} warnings={report['warnings_count']} "
        f"scripts={len(report['scripts_checked'])} paired_tests={len(report['paired_tests'])}"
    )
    for f in report["findings"]:
        loc = f":{f['line']}" if "line" in f else ""
        print(f"  [{f['severity'].upper()}] {f['file']}{loc} ({f['rule']}): {f['message']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evolve_toolbelt.py",
        description="Self-evolving agent toolbelt CLI (audit, scaffold-skill, validate-skill) with --json output.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser(
        "audit",
        help="Audit deterministic toolbelt coverage, unbound skills, and untested/broken scripts.",
    )
    p_audit.add_argument("--core", required=True, help="Path to atoms core repository root.")
    p_audit.add_argument(
        "--fail-on-gaps",
        action="store_true",
        help="Exit non-zero if any unbound skills or untested scripts are found.",
    )
    p_audit.add_argument("--json", action="store_true", help="Emit structured JSON report.")

    p_scaf = sub.add_parser(
        "scaffold-skill",
        help="Scaffold a lint-clean skill, --json CLI script, and paired adversarial unittest template.",
    )
    p_scaf.add_argument("--root", required=True, help="Target repository root directory.")
    p_scaf.add_argument("--layer", required=True, choices=("core", "private"), help="Target layer.")
    p_scaf.add_argument("--slug", required=True, help="Skill directory slug (lowercase kebab-case).")
    p_scaf.add_argument("--script", required=True, help="Script filename (.py or .sh).")
    p_scaf.add_argument(
        "--class",
        dest="pitfall_class",
        required=True,
        choices=tuple(PITFALL_CLASSES.keys()),
        help="Pitfall class from the 7-class playbook.",
    )
    p_scaf.add_argument(
        "--bind-agent",
        action="append",
        default=[],
        help="Agent slug(s) to bind (repeatable or comma-separated).",
    )
    p_scaf.add_argument("--dry-run", action="store_true", help="Preview files without writing to disk.")
    p_scaf.add_argument("--force", action="store_true", help="Allow overwriting existing scaffold targets.")
    p_scaf.add_argument("--json", action="store_true", help="Emit structured JSON report.")

    p_val = sub.add_parser(
        "validate-skill",
        help="Formally validate a skill directory (frontmatter, English body, scripts, leaks, paired tests).",
    )
    p_val.add_argument("--skill-dir", required=True, help="Path to the skill directory to validate.")
    p_val.add_argument(
        "--layer",
        default="core",
        choices=("core", "private"),
        help="Layer rules to enforce (default: core).",
    )
    p_val.add_argument("--tests-dir", default=None, help="Optional explicit tests directory to search.")
    p_val.add_argument(
        "--run-tests",
        action="store_true",
        help="Execute discovered paired unittest files and fail if any test fails.",
    )
    p_val.add_argument("--json", action="store_true", help="Emit structured JSON report.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "audit":
        core_path = Path(args.core)
        if not core_path.is_dir():
            err = {"status": "fail", "error": f"core directory not found: {args.core}"}
            if args.json:
                print(json.dumps(err, indent=2))
            else:
                print(err["error"], file=sys.stderr)
            return EXIT_FAIL
        report = run_audit(core_path, fail_on_gaps=bool(args.fail_on_gaps))
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            _print_human_audit(report)
        return EXIT_FAIL if report["status"] != "pass" else EXIT_OK

    if args.command == "scaffold-skill":
        report = run_scaffold_skill(
            root=Path(args.root),
            layer=args.layer,
            slug=args.slug,
            script_name=args.script,
            pitfall_class=args.pitfall_class,
            bind_agents=list(args.bind_agent),
            dry_run=bool(args.dry_run),
            force=bool(args.force),
        )
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            _print_human_scaffold(report)
        return EXIT_FAIL if report["status"] != "pass" else EXIT_OK

    if args.command == "validate-skill":
        report = run_validate_skill(
            skill_dir=Path(args.skill_dir),
            layer=args.layer,
            tests_dir=Path(args.tests_dir) if args.tests_dir else None,
            run_tests=bool(args.run_tests),
        )
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            _print_human_validate(report)
        return EXIT_FAIL if report["status"] != "pass" else EXIT_OK

    return EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
