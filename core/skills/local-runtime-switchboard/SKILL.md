---
name: local-runtime-switchboard
description: "Zero-dependency stdlib --json CLI for atomic config backup/rollback, proxy rule patching with auto-rollback, binary install, and app status."
---

# local-runtime-switchboard

Deterministic Python 3.10+ stdlib-only CLI (`scripts/runtime_switchboard.py`) for reversible local runtime and config mutations with SHA-256 receipts, symlink/traversal guards, and automatic rollback on syntax failure.

## CLI Invocation

```bash
# 1. Create a timestamped atomic config backup with SHA-256 verification
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/local-runtime-switchboard/scripts/runtime_switchboard.py" \
  backup-config --file <path> [--tag <suffix>] --json

# 2. Atomically restore a backup over a target file and verify SHA-256 match
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/local-runtime-switchboard/scripts/runtime_switchboard.py" \
  rollback-config --file <path> --backup <backup_path> --json

# 3. Safely update or prepend a DOMAIN rule (and optional fake-ip-filter) with auto-rollback
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/local-runtime-switchboard/scripts/runtime_switchboard.py" \
  patch-proxy-rule --file <Script.js_or_yaml> --domain <domain> --policy <DIRECT|PROXY|...> \
  [--fake-ip-filter] [--dry-run] --json

# 4. Stage, set executable bit, and atomically replace a target binary
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/local-runtime-switchboard/scripts/runtime_switchboard.py" \
  atomic-install --src <binary> --dst <target_path> --json

# 5. Check running PIDs and optionally launch a validated .app bundle
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/local-runtime-switchboard/scripts/runtime_switchboard.py" \
  app-status --name <app_or_process> [--launch-path <app_bundle>] [--background] --json
```

## Safety Boundaries

- Zero external dependencies and never invokes `shell=True`; subprocess calls enforce strict timeouts.
- Rejects `..` traversal, symlinks (`os.lstat` + `O_NOFOLLOW`), non-regular files, and oversized files (`16 MiB` config, `256 MiB` binary).
- Uses exclusive staging files (`O_CREAT | O_EXCL | O_NOFOLLOW`), `fsync`, and `os.replace` for atomic writes and backups.
- Never prints file contents, proxy passwords, subscription URLs, raw `pgrep` command lines, or raw JS parser error lines.
- `patch-proxy-rule` always backs up before mutating (unless `--dry-run`) and automatically rolls back on YAML/JS syntax failure.

## Exit Codes

- `0`: Operation succeeded / application running.
- `1`: Fail-closed invalid input, path/symlink/traversal violation, cap exceeded, or runtime error.
- `2`: Health check failed (app not running / failed to start) or validation failed with automatic rollback triggered.
