---
name: session-probe-cli
description: "Deterministic stdlib --json CLI for verify gates, symbol indexing, log tailing, static scans, dist budgets, ports, trees, and session telemetry."
---

# session-probe-cli

Zero-dependency Python 3 stdlib CLI (`scripts/session_probe.py`) replacing repeated ad-hoc shell probes (`ls`/`du`/`gzip`/`tail`/`grep`/`rg`/`lsof`/`nc`/`python3 -c`) with compact, deterministic `--json` reports.

- Pitfall Class: `e2e`, `security` & `bloat` (symbol lookup churn, offline port retry loops, bundle size regressions, noisy tree listings, scattered verification commands).
- Security & Hygiene: Pure stdlib (NEVER uses `shell=True`; commands execute via `shlex.split` argv with explicit timeout), `O_NOFOLLOW`/symlink skip on walks, fail-closed on symlink roots, `..` traversal, FIFOs, and missing/malformed inputs, redacting user paths and credential literals.

## Canonical Quick Templates

```bash
ATOMS="${POBBOT_ATOMS_DIR:-.}"
SCRIPT="$ATOMS/core/skills/session-probe-cli/scripts/session_probe.py"

# Cross-language symbol index (Rust, Swift, JS/TS, Python; deterministic start/end lines)
python3 "$SCRIPT" symbols --root <dir> --query <kw> --json
python3 "$SCRIPT" symbols --root <dir> --lang rust,swift,js,py --limit 60 --json

# Local port readiness probe (run once before live HTTP checks)
python3 "$SCRIPT" ports --ports 4173,5173,8787 --host 127.0.0.1 --timeout-ms 150 --json

# Static log tail error extraction (immediate fallback when port is offline)
python3 "$SCRIPT" log-tail --input ./server.log --lines 200 --max-errors 20 --fail-on-error --json
```

## Offline Port Fast-Fallback Rule

**If a local server port is not listening (`open: false`, listed in `closed_ports`, or non-zero probe), immediately fall back to `log-tail` on static logs instead of retrying the same live HTTP or port probe in a loop.** Do not poll dead local ports across repeated tool calls; inspect the trailing log errors once, fix the root cause or report the offline service, and re-probe only after restarting it.

## 1. Mandatory Pre-Flight & Acceptance Workflow Rule

**All build, QA, and review flows MUST invoke a single deterministic `session_probe.py ... --json` summary call instead of chained ad-hoc shell probes.**

Use `session_probe.py` when:
1. Indexing named symbols (`symbols`) across `.rs` (`fn`/`struct`/`enum`/`trait`/`impl`/`mod`), `.swift` (`struct`/`class`/`actor`/`enum`/`protocol`/`func`/`extension`), `.js`/`.mjs`/`.ts`/`.tsx` (`function`/`class`/`const`), and `.py` (`def`/`class`) with exact line ranges, skipping `target`, `.build`, `node_modules`, `.git`, `DerivedData`, `.derivedData`, `__pycache__`, `build`, `dist`.
2. Running unified build/QA acceptance gates (`verify`) combining typecheck, unit test counts (`unittest`/`pytest`/`vitest`/`jest`/`node --test`/`cargo test`), `dist/` gzip budgets, log tail errors, TCP port readiness, and static scan summaries in **one** `--json` call.
3. Inspecting trailing runtime/server logs (`log-tail`) for errors/exceptions/tracebacks/fatals with path and secret redaction.
4. Summarizing static security risk (`scan`) via lightweight built-in rules or ingesting `security-static-scan --json` output (`--scan-json`).
5. Verifying frontend build output size (`dist`), checking local TCP ports (`ports`), summarizing repo trees (`tree`), or auditing session telemetry (`session`).

## 2. Full CLI Reference (`scripts/session_probe.py`)

```bash
# 1. Unified deterministic acceptance gate (exit 2 if any check fails)
python3 "$SCRIPT" verify \
  --cwd . \
  --typecheck-cmd "npx tsc --noEmit" \
  --test-cmd "npm test" \
  --dist-dir ./dist --max-gzip-kb 250 \
  --log ./server.log --fail-on-log-error \
  --ports 4173,8787 \
  --scan-dir ./src --scan-fail-on high \
  --json

# 2. Parse existing test log or security-static-scan JSON inside verify
python3 "$SCRIPT" verify --test-log ./test.log --scan-json ./sec.json --json

# 3. Cross-language symbol index with optional case-insensitive substring and limit
python3 "$SCRIPT" symbols --root ./src --query auth --lang rust,swift,js,py --limit 60 --json

# 4. Log tail error extraction (optional --ports probe, --fail-on-error -> exit 2)
python3 "$SCRIPT" log-tail --input ./server.log --lines 200 --max-errors 20 --fail-on-error --json

# 5. Lightweight static scan OR ingest security-static-scan --json
python3 "$SCRIPT" scan --target ./src --exclude "*.test.ts" --fail-on high --json
python3 "$SCRIPT" scan --scan-json ./sec.json --fail-on high --json

# 6. Standalone probes
python3 "$SCRIPT" dist --target ./dist --max-gzip-kb 250 --json
python3 "$SCRIPT" ports --ports 4173,5173,8787 --host 127.0.0.1 --timeout-ms 150 --json
python3 "$SCRIPT" tree --target ./src --max-depth 3 --ext .ts,.js,.md --json
python3 "$SCRIPT" session --input ./transcript.jsonl --json
python3 "$SCRIPT" telemetry [--dir <telemetry_dir>] [--input <file.jsonl>] [--since-hours 24] [--source <src>] [--kind <kind>] [--trace-id <id>] [--fail-on none|p0|p1|p2] --json
python3 "$SCRIPT" hang-gate [--input <events.json|jsonl>] [--dir <telemetry_dir>] [--since-hours 0] [--source <src>] [--max-hang-ms 250] [--max-delta-mb 60] --json
```

`hang-gate` ingests rolling NDJSON, JSON arrays, or `/api/telemetry/events` envelope JSON (`events`/`items`/`data`), checks `hang.mx == 0`, hang/hitch duration `< --max-hang-ms`, and memory delta `< --max-delta-mb`, returning `ok`, `p95_hang_ms`, `max_hang_ms`, `max_delta_mb`, and `violations[]` (exit `2` on fail).

## 3. Exit Codes & Output Contract

- `0`: `status == "pass"` (all requested checks/probes succeeded within threshold).
- `1`: Fail-closed operational/input/security error (`status == "error"`, `error_code`: `E_SYMLINK`, `E_PATH_TRAVERSAL`, `E_NOT_FOUND`, `E_INVALID_ARGS`, `E_INVALID_JSON`, `E_FILE_TOO_LARGE`, `E_TIMEOUT`, `E_EXEC_ERROR`, `E_IO_ERROR`).
- `2`: Gate/threshold failure (`status == "fail"`, `failed_checks` array populated for `verify`, or blocking threshold exceeded for `dist`, `log-tail --fail-on-error`, and `scan`).
