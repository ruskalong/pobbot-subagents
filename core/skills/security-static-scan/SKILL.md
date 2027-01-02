---
name: security-static-scan
description: "Deterministic stdlib --json static security scanner for auth, injection, SSRF/redirect, secret/log leaks, and path traversal across JS/TS/Py/Rust/HTML."
---

# security-static-scan

**Canonical 1-Line Invocation** (no positional args — `--target` is required):
```bash
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/security-static-scan/scripts/security_static_scan.py" --target <path> --fail-on medium --json
```

**Required & Common Flags**:

| Flag | Required | Values / Default | Notes |
| --- | --- | --- | --- |
| `--target <path>` | **Yes** | File or dir (repeatable) | Never pass positional `<path>` |
| `--fail-on <lvl>` | No | `high` \| `medium` \| `none` (default: `high`) | Exit `2` if findings `>=` level |
| `--severity <lvl>` | No | `all` \| `high` \| `medium` \| `low` (default: `all`) | Minimum severity emitted |
| `--exclude <glob>` | No | Glob pattern (repeatable) | e.g., `--exclude "*.test.ts"` |
| `--max-findings <n>` | No | Integer (default: `200`) | Caps returned `findings[]` |
| `--json` | Recommended | Boolean flag | Compact JSON on stdout |

**Exit Code `0 / 1 / 2` Troubleshooting Matrix**:

| Exit | Meaning | Next Action |
| --- | --- | --- |
| `0` | Scan passed (`status == "pass"`, no findings `>= --fail-on`) | Proceed |
| `1` | CLI usage/flag/path error (`E_INVALID_ARGS`, `E_NOT_FOUND`, `E_SYMLINK`, `E_PATH_TRAVERSAL`, `E_IO_ERROR`) | Run `--help` **ONCE**; never blindly retry guessed flags |
| `2` | Blocking security findings (`status == "fail"`, `blocking_count > 0`) | Inspect JSON `findings[]` and fix/report; **do NOT re-run unchanged** |

Zero-dependency Python 3 stdlib CLI (`scripts/security_static_scan.py`) that replaces ad-hoc grep/review passes with deterministic `< 0.5s` `--json` static security gates across `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.py`, `.rs`, and `.html`.

- Pitfall Class: `security` (CORS/credentials misconfig, prototype pollution, DOM/eval/shell/SQL injection, unvalidated redirect/SSRF/plain HTTP, hardcoded secrets & sensitive logs, path traversal).
- Security & Hygiene: Pure stdlib (never uses `shell=True`), fail-closed on symlinks/`..` traversal/missing targets, redacts `$HOME` paths and all credential/token literals from emitted snippets.

## 1. Mandatory Pre-Flight Usage

Run **before** declaring any code review, PR audit, or release gate complete:
1. Run on changed source directories with `--fail-on high --json` as a blocking gate.
2. Escalate to `--fail-on medium --json` on auth, API, Worker, Durable Object, or CLI security boundaries.
3. Inspect `findings` (`rule_id`, `category`, `severity`, `file`, `line`, `snippet`, `remediation`) instead of re-reading entire source trees manually.

## 2. Rule Clusters

| Category | Key Checks |
| --- | --- |
| `auth_boundary` | Wildcard CORS with credentials, unguarded `__proto__`/`constructor` lookup, credentialed `fetch` missing `redirect: 'error'|'manual'` |
| `injection` | `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`dangerouslySetInnerHTML`, `eval`/`new Function`/`exec`, `subprocess.*shell=True`/`os.system`, SQL template/concat interpolation |
| `ssrf_redirect` | Dynamic `fetch`/`requests`/`urlopen` URL without allowlist guard, unvalidated `redirect`, non-local plain `http://` literals |
| `secret_log_leak` | Hardcoded keys/tokens/PEM headers (`sk-`, `ghp_`, `AIza`, `AKIA`, etc.) and `console`/`print`/`logger`/`println!` logging sensitive identifiers (`token`, `secret`, `password`, `api_key`, `authorization`, `cookie`, `email`) |
| `path_traversal` | `../` path concatenation or unguarded user input flowing into `fs.readFile`/`path.join`/`os.path.join`/`open`/`std::fs::read` |

## 3. CLI Commands (`scripts/security_static_scan.py`)

```bash
SCRIPT="${SECURITY_STATIC_SCAN_SCRIPT:-${POBBOT_ATOMS_DIR:-.}/core/skills/security-static-scan/scripts/security_static_scan.py}"

# Default blocking gate (fail on high severity)
python3 "$SCRIPT" --target ./src --json

# Multi-target strict gate with exclusions and finding cap
python3 "$SCRIPT" --target ./src --target ./server \
  --exclude "*.test.ts" --severity all --fail-on medium --max-findings 100 --json

# Report-only mode (always exit 0 on valid input)
python3 "$SCRIPT" --target ./src --fail-on none --json
```

## 4. Exit Codes & Output Contract

- `0`: `status == "pass"` (no findings meeting `--fail-on`).
- `1`: Fail-closed operational/input/security error (`status == "error"`, `error_code`: `E_SYMLINK`, `E_PATH_TRAVERSAL`, `E_NOT_FOUND`, `E_INVALID_ARGS`, `E_IO_ERROR`).
- `2`: Blocking risk findings found (`status == "fail"`, `blocking_count > 0`, redacted `findings` array).
