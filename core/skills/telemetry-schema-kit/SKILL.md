---
name: telemetry-schema-kit
description: "Read-only telemetry schema validator and JS/TS parity auditor (--json) enforcing privacy hygiene, zero PII keys, actionable triggers, and leak checks."
---

# telemetry-schema-kit

Read-only, zero-dependency Python 3 stdlib CLI auditor (`scripts/audit_telemetry_schema.py`) that validates telemetry event schemas and checks code-to-schema emission parity across `.js`, `.ts`, `.tsx`, and `.mjs` files.

- **Layer**: Public Core (`core/skills/telemetry-schema-kit/`): product-agnostic, pure English, zero personal paths, zero PII, zero third-party dependencies.
- **Pitfall Class**: `contract` (Telemetry Schema Hygiene, Privacy & Code Parity).
- **Candidate Binding**: `["design-money", "qa-admin"]`
- **Access Posture**: Strictly read-only (`read_only: true`, `mutations: 0`). Never mutates schema or source files.

## 1. Schema Format

See [examples/telemetry_schema.example.json](examples/telemetry_schema.example.json) for a generic example schema.

Top-level keys:
- `schema_version`: integer (`1`).
- `product`: non-empty product identifier string.
- `product_role`: `"traffic_magnet"` | `"activation"` | `"cash_conversion"` | `"retention"`.
- `privacy`:
  - `zero_cookie`: boolean (must be `true`).
  - `internal_filter`: boolean (must be `true`).
  - `bot_filter`: optional boolean (recommended `true`).
- `events`: non-empty array of event objects:
  - `name`: unique slug matching `^[a-z][a-z0-9_.-]{1,63}$`.
  - `horizon`: `"short"` | `"mid"` | `"long"`.
  - `intent`: `"preference"` | `"behavior"` | `"journey"` | `"conversion"`.
  - `decision_trigger`: non-empty actionable decision rule (rejects empty, short, or placeholder vanity triggers).
  - `allowed_meta_keys`: array of safe non-PII metadata keys. Rejects `email`, `ip`, `phone`, `name`, `address`, `token`, `password`, `transcript`, `cookie`, `device_id`, `imei`, `ssn`, and common compound PII variants.
  - `max_meta_bytes`: integer from `1` to `4096`.
  - `rate_cap`: `"<limit>/<window>"` (e.g. `"30/min"`, `"20/session"`) or `{ "limit": int, "window": str }`.

## 2. CLI Usage

```bash
SCRIPT="${POBBOT_ATOMS_DIR:-.}/core/skills/telemetry-schema-kit/scripts/audit_telemetry_schema.py"

# Validate telemetry schema rules and exit 2 on violations
python3 "$SCRIPT" validate-schema --schema /path/to/telemetry_schema.json --require-device-dims --fail-on-violation --json

# Validate schema plus JSON/JSONL sample events for required device dimensions
python3 "$SCRIPT" validate-schema --schema /path/to/telemetry_schema.json --samples /path/to/samples.jsonl --require-device-dims --fail-on-violation --json

# Check code-to-schema event parity, device dims, timeout lockouts, and cookie/credential leaks
python3 "$SCRIPT" check-parity --schema /path/to/telemetry_schema.json --src /path/to/src --require-device-dims --check-timeout-lockout /path/to/src --fail-on-violation --json

# Static scan for permanent unsupported/hostUnsupported=true latches in transient timeout handlers
python3 "$SCRIPT" check-timeout-lockout --src /path/to/src --fail-on-violation --json
python3 "$SCRIPT" --check-timeout-lockout /path/to/src --fail-on-violation --json
```

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Pass (no violations, or violations reported without `--fail-on-violation`). |
| `1` | Fail-closed input, security, or I/O error (missing file/dir, symlink, `..` traversal, malformed JSON, non-UTF-8, oversized file, invalid flags). |
| `2` | Policy violation detected while `--fail-on-violation` is enabled. |

## 3. Rules & Severities

### `validate-schema`

| Rule | Severity | Description |
| --- | --- | --- |
| `missing_privacy` / `privacy_zero_cookie` / `privacy_internal_filter` | `P0` | Missing privacy block or `zero_cookie` / `internal_filter` not `true`. |
| `pii_meta_key` | `P0` | Forbidden PII key declared in `allowed_meta_keys`. |
| `invalid_product` / `invalid_product_role` | `P1` | Missing `product` or invalid `product_role`. |
| `empty_events` / `invalid_event_entry` / `invalid_event_name` / `duplicate_event_name` | `P1` | Empty list, malformed event entry, invalid slug, or duplicate event name. |
| `invalid_horizon` / `invalid_intent` | `P1` | Invalid `horizon` or `intent` enum value. |
| `vanity_event_trigger` | `P1` | Missing, too-short, or placeholder `decision_trigger`. |
| `invalid_allowed_meta_keys` / `invalid_max_meta_bytes` / `invalid_rate_cap` | `P1` | Invalid metadata schema or rate cap definition. |
| `missing_device_dim` / `missing_sample_device_dim` | `P1` | Missing `device_model`, `os_version`, `app_build`, or `screen_class` when `--require-device-dims` is enabled. |
| `privacy_bot_filter` | `P2` | Optional `bot_filter` explicitly set to non-`true`. |

### `check-parity` & `check-timeout-lockout`

Scans `.js`, `.ts`, `.tsx`, and `.mjs` files (and `.swift`, `.kt`, `.py`, `.rs`, `.go` for `--check-timeout-lockout`) while skipping comments and common vendor/build directories.

| Rule | Severity | Description |
| --- | --- | --- |
| `cookie_leak` | `P0` | `document.cookie` access detected in source code. |
| `credentials_include_leak` | `P0` | `credentials: 'include'` (or double-quoted/backtick) detected in source code. |
| `timeout_permanent_lockout` | `P0` | Permanent `unsupported = true` / `hostUnsupported = true` latched inside a transient network timeout or unguarded catch handler. |
| `rogue_event` | `P1` | Undocumented event emitted in code but missing from `events[]`. |
| `unimplemented_event` | `P1` | Spec event declared in `events[]` but never emitted in code. |

## 4. JSON Output Schemas

### `validate-schema --json`

- `status`: `"pass"` | `"violation"` | `"fail"`
- `command`: `"validate-schema"`, `read_only`: `true`, `mutations`: `0`
- `schema_path`, `product`, `product_role`
- `summary`: `{ events_total, violations_count, p0_count, p1_count, p2_count, privacy_ok, pii_violations, vanity_violations }`
- `violations`: sorted array of `{ severity, rule, event, field, message }`

### `check-parity --json`

- `status`: `"pass"` | `"violation"` | `"fail"`
- `command`: `"check-parity"`, `read_only`: `true`, `mutations`: `0`
- `schema_path`, `src_dir`
- `summary`: `{ files_scanned, schema_events_count, emitted_events_count, rogue_events_count, unimplemented_events_count, cookie_leaks_count, credentials_include_leaks_count, violations_count, p0_count, p1_count }`
- `emitted_events`: sorted array of `{ name, count, locations }`
- `rogue_events`, `unimplemented_events`
- `violations`: sorted array of `{ severity, rule, event, file, line, location, message, preview }`

## 5. Safety Guarantees

- Fail-closed rejection of symlinks (`os.lstat` / `os.path.islink`) for `--schema`, `--src`, and every non-skipped file or directory inside `--src`.
- Fail-closed rejection of `..` traversal segments in `--schema` and `--src`.
- Bounded UTF-8 reads (`10 MiB` max per file).
- Secret redaction applied to emitted messages and code previews.
