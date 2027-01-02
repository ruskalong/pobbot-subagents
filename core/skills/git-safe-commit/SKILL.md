---
name: git-safe-commit
description: "Zero-dependency stdlib --json CLI for allowlist-only Git preflight, staged diff secret hygiene, and safe local commits without pushing."
---

# git-safe-commit

Deterministic Python 3.10+ stdlib-only CLI (`scripts/git_safe_commit.py`) for safe local commits in multi-session shared Git repositories. Enforces explicit allowlist scoping, junk artifact exclusion, secret scanning, and a strict no-push guarantee.

## CLI Invocation

```bash
# 1. Read-only status classification against allowlist and junk globs
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/git-safe-commit/scripts/git_safe_commit.py" \
  preflight --repo <dir> --allow <paths_csv_or_@file> [--junk-globs "*.profraw,*.log,.DS_Store"] --json

# 2. Verify staged files, junk exclusion, file cap, secret hygiene, and feature index doc warning
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/git-safe-commit/scripts/git_safe_commit.py" \
  verify-staged --repo <dir> --allow <paths_csv_or_@file> [--max-files 40] [--max-diff-bytes 2097152] --json

# 3. Stage ONLY allowlist paths, verify staged diff, and create a local commit (NEVER pushes)
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/git-safe-commit/scripts/git_safe_commit.py" \
  commit --repo <dir> --allow <paths_csv_or_@file> --message <msg> [--stage-allowed] [--dry-run] --json
```

## Allowlist Syntax

- Comma-separated repo-relative paths, directories, or globs: `src/app.py,docs/,tests/*.py`.
- File form: `@path/to/allowlist.txt` (UTF-8, one entry or CSV per line, `#` comments ignored; external regular file path also accepted).
- Rejects leading `/`, drive prefixes, `..` traversal, control characters, symlinks (`os.lstat` + `O_NOFOLLOW`), and oversized files.

## Safety Boundaries

- Zero external dependencies; never uses `shell=True`, `git add -A`, `git add .`, or `git push`.
- Fails closed on unexpected already-staged entries unless `--stage-allowed` is explicitly passed (unstages index only; preserves working tree WIP).
- Atomically unstages newly added files if `verify-staged` fails before committing.
- Redacts all secret findings as `[REDACTED]` in output; warns (non-blocking) if `docs/PRODUCT_FEATURES_INDEX.md` exists and code changed without staging it.
- Strict subprocess timeouts (`30s`) and NUL-delimited UTF-8 Git output (`core.quotepath=false`).

## Exit Codes

- `0`: Clean / policy passed / local commit succeeded (or dry-run passed).
- `1`: Fail-closed invalid input, symlink/path violation, timeout, or runtime error.
- `2`: Policy violation (`UNEXPECTED_STAGED_FILES`, `JUNK_STAGED_FILES`, `MAX_FILES_EXCEEDED`, `SECRET_LEAK_DETECTED`, `NOTHING_TO_COMMIT`).
