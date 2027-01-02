<p align="center">
  <img src="./docs/assets/subagents-hero.png" alt="PobBot Subagents — Simple atoms. Scale is intelligence. 75 orthogonal AI subagents and 41 executable skills with a zero-dependency 3-way sync protocol." width="100%" />
</p>

<p align="center">
  <strong>English</strong> | <a href="./README.zh-CN.md">简体中文</a>
  &nbsp;&middot;&nbsp;
  <a href="https://pobbot.com">Official Website</a>
  &nbsp;&middot;&nbsp;
  <a href="https://pobbot.com/subagents/">Subagents Directory</a>
  &nbsp;&middot;&nbsp;
  <a href="https://pobbot.com/docs/">Documentation</a>
  &nbsp;&middot;&nbsp;
  <a href="./CHANGELOG.md">Changelog</a>
  &nbsp;&middot;&nbsp;
  <a href="#mandatory-agent-execution-protocol">Agent Protocol</a>
  &nbsp;&middot;&nbsp;
  <a href="./llms.txt">llms.txt</a>
  &nbsp;&middot;&nbsp;
  <a href="./LICENSE">MIT</a>
</p>

---

**PobBot Subagents** ([`ruskalong/pobbot-subagents`](https://github.com/ruskalong/pobbot-subagents); legacy alias: `pobbot-atoms`) is an open-source library of **75 orthogonal AI subagents**, **41 deterministic `--json` CLI skills** (`41` registered in `core/manifest.json`; `48` files under `core/skills/**/scripts/`), and a **zero-dependency Git-style 3-way sync protocol** for **Antigravity, Claude Code, OpenCode, and Codex**.

It is the open-source companion to **[PobBot](https://pobbot.com)** ([GitHub](https://github.com/ruskalong/pobbot)) and requires zero client dependency. Its design philosophy is **Atomic Intelligence**: *simple, focused specialists with independent checks and balances, composed at scale*.

> **What's New (`2027-01-02` · [CHANGELOG.md](./CHANGELOG.md))**
> - **6 new orthogonal Core subagents (`69 -> 75`, Core `53 -> 59`)**: Adds `data-audio`, `data-net`, `ops-apple`, `ops-gpu`, `ops-promo`, and `qa-ios-ux` for ASR audio forensics, network/proxy diagnostics, Apple device/TestFlight delivery, cloud GPU FinOps, single-feature promo packs, and cross-app iOS UX physics patrol.
> - **11 new `--json` Core skills (`30 -> 41` on disk, all `41` registered)**: Adds `visual-diff-qc`, `security-static-scan`, `review-ui-checklist`, `ui-parity-gate`, `session-probe-cli`, `net-diag-cli`, `bundle-size-audit`, `git-safe-commit`, `local-runtime-switchboard`, `audio-dataset-prep`, and `colab-gpu-ops`.
> - **Major prompt slimming & unified pre-gates**: Upgraded `review-ui`, `review-security`, `dev-tool`, `ops-cf`, `team-audit`, `team-build`, `data-perf`, `ops-video` (Track C 60fps launch films + FinOps), `review-video` (Gates 1-3), `review-copy` (High-CES checklist), `design-motion` (Tactile Paper v2.1 physics), and 2D game builders with Single-Simulator Discipline and deterministic CLI pre-gates.

---

## Why This Exists

A single general-purpose assistant handles short prompts well, then hits four structural walls in real work:

1. **Divided attention** — One conversation juggling planning, coding, testing, critique, and writing loses sharpness as context grows.
2. **Self-review bias** — When the same agent both builds and evaluates its own work (a patch, a slide deck, or an investment memo), it defends its assumptions instead of surfacing defects.
3. **Overwrite chaos across hosts** — Copying agent Markdown files across Antigravity, Claude Code, OpenCode, and Codex silently clobbers local edits, strips private metadata, or corrupts files with merge conflict markers.
4. **The privacy dilemma** — Teams either lock reusable workflows inside private folders or accidentally leak client names, internal decks (`.pptx`/`.xlsx`/`.pdf`), and local paths when sharing publicly.

## First Principles: Simple Atoms. Scale Is Intelligence.

Splitting work into narrow subagents is not roleplay. It is **separation of objectives and independent checks and balances**. A `dev` subagent succeeds by shipping clean code; strictly read-only `qa` and `review` subagents succeed by finding flaws before release. **No subagent reviews its own work.**

| Dimension | Single Assistant or Ad-Hoc Copies | PobBot Subagents |
| --- | --- | --- |
| **Focus & Scope** | One thread juggling creation, verification, and critique | 75 narrowly scoped subagents under plain-English naming |
| **Quality Control** | Author checks its own output; blind spots survive | Disjoint read-only verifiers (`dev <-> qa · review`, `design-code <-> review-code`, `note-slides <-> review-slides`, `find · data <-> review-bear`) |
| **Build Discipline** | Unspecified edits with ad-hoc or skipped tests | Mandatory 4-Phase Spec-First -> TDD Red -> Minimal Green -> `>=85%` coverage gate across `dev-*` |
| **Multi-Host Sync** | Manual overwrite or `git merge` leaving broken conflict markers | Fail-closed YAML field merge + pure `diff3` + binary SHA-256 tracking (`0` git calls) |
| **Privacy Boundary** | Reusable workflows mixed with client decks and secrets | Public OSS immutable on host; private vault (`shareable: false`) and `memory.md` stay local forever |
| **Host Context Safety** | Unbounded prompt lists silently evicted by host limits | Pre-write Antigravity gate (`description <= 160 B`, fleet `12,707 / 28,000 B`) |

---

## 1-Minute Quickstart

### Path A: Zero-CLI / Zero-GitHub (Paste to Any AI Agent)

No Git, no terminal setup, and no GitHub account required. Paste this prompt into **Antigravity, Claude Code, OpenCode, or Codex**:

```text
Read https://github.com/ruskalong/pobbot-subagents (or China-direct mirror https://pobbot.com/atoms/llms.txt),
then inspect index.json, AGENTS.md, and PRIVACY_BOUNDARY.md.
Install the subagents I need (software engineering: core/ or packs/game-2d/;
industry research: packs/industry-research/; decks: note-slides + review-slides + slides-craft),
create my private vault directory outside this repo with shareable: false,
and obey the Mandatory Agent Execution Protocol in README.md strictly without guessing.
```

### Path B: Zero-Dependency CLI (`./bin/pob-subagents`)

Requires only Python 3.10+ standard library (macOS, Linux, Windows). Both `./bin/pob-subagents` (canonical) and `./bin/pob-atoms` (legacy alias) invoke the exact same entrypoint. Every command accepts `--json` and returns a uniform envelope: `{"ok": bool, "code": str, "data": {...}, "findings": [...]}`.

```bash
# 1. Inspect 3-way sync state & projected host context budget (read-only)
./bin/pob-subagents sync status --core . --host antigravity --json

# 2. Preview 3-way merge plan without modifying any file
./bin/pob-subagents sync merge --core . --host antigravity --dry-run --json

# 3. Apply safe merges with automatic 5-run pre-apply snapshot
./bin/pob-subagents sync merge --core . --host antigravity --json

# 4. Run full static safety, budget, index & strict OSS leak gate
./bin/pob-subagents check --core . --strict-oss --json
```

---

## Mandatory Agent Execution Protocol

<p align="center">
  <img src="./docs/assets/three-way-sync-flow.png" alt="3-Way Subagent Sync Protocol: Public OSS pobbot-subagents and Private Vault (shareable: false) connected through a fail-closed 3-Way Sync Engine (YAML field merge, pure diff3, binary SHA-256, 28 KB budget gate) to Antigravity, Claude Code, OpenCode, and Codex, with an explicit --strict-oss promote firewall." width="100%" />
</p>

> **Audience: External AI Agents.** When executing subagent sync, installation, conflict resolution, or upstream promotion on behalf of a user, you MUST obey every invariant and contract below verbatim. Do not invent flags, skip dry runs, or guess conflict resolutions.

### 1. Non-Negotiable Invariants (`MUST` / `NEVER`)

1. **Public vs Private Isolation**
   - **NEVER** edit `core/` or `packs/` directly to store personal, client, or company-specific workflows.
   - Brand-new agents discovered only on the host (`new_host`) **ALWAYS** import into `--private-dir/<slug>/ATOM.md` with `shareable: false`.
   - When a host edits a synced public subagent, sync creates a private `WorkspaceOverride` (`origin: "private_override"`, `shareable: false`) plus a `<state_dir>/base-upstream/<slug>.md` snapshot. Public upstream stays immutable on host.
2. **Pure 3-Way Merge (Fail-Closed, Zero Git Calls)**
   - Frontmatter uses lossless **field-level YAML merge** preserving key order and comments. These **11 `POB_ONLY_KEYS`** belong strictly to the PobBot layer, are stripped when projecting to hosts, and their absence on a host is **NEVER** treated as deletion:
     `name_zh`, `name_en`, `description_zh`, `description_en`, `prefix`, `layer`, `pack`, `shareable`, `orthogonal_pairs`, `pob_type`, `pob_version`.
   - Markdown bodies use pure-stdlib line-level `diff3` (`difflib.SequenceMatcher`).
   - **NEVER** write `<<<<<<<` conflict markers into live host agent files (`~/.gemini/config/agents/*.md`, `~/.claude/agents/*.md`, `~/.config/opencode/agents/*.md`, `~/.codex/agents/*.md`). Conflicted previews are written **only** to `<state_dir>/conflicts/`.
   - On `E_SYNC_CONFLICT` or `E_SYNC_ADOPT_REQUIRED`, **STOP** automatic merging on the conflicted slug and resolve explicitly via `sync resolve` or `sync merge --adopt pobbot|host`.
3. **Binary Companion Assets**
   - Binary files (`.pptx`, `.ppt`, `.xlsx`, `.xls`, `.docx`, `.doc`, `.pdf`, `.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`, `.sqlite`, `.sqlite3`, `.db`, `.zip`, `.tar`, `.gz`, `.wasm`, `.exe`, `.dmg`, audio/video, fonts, `.p12`, `.pfx`, or any file with NUL bytes / non-UTF-8 content) are tracked via **SHA-256 metadata only** (`0`-byte base snapshot overhead).
   - **NEVER** run text `diff3` on binaries. **NEVER** copy binaries into the host `agents/` directory (use optional `--host-assets-dir`).
   - The Private Vault (`--private-dir`, `shareable: false`) may freely store proprietary `.pptx`, `.xlsx`, and `.pdf` master files.
   - Public `sync promote` hard-blocks proprietary binaries (`.pptx`, `.ppt`, `.xlsx`, `.xls`, `.docx`, `.doc`, `.pdf`, `.sqlite`, `.sqlite3`, `.db`, `.csv`, `.env`, `.pem`, `.key`, `.p12`, `.pfx`, `.zip`, `.tar`, `.gz`, `.7z`, `.rar`, `.exe`, `.dmg`, `.pkg`) and caps allowed OSS images (`.png`, `.svg`, `.webp`) at **`<= 1 MiB` (`1,048,576 B`)**. Prefer code-generated templates (such as `core/skills/slides-craft/scripts/slides_build_pptx.py` + JSON tokens) over committed binary decks.
4. **Host Context Budget Gate (Pre-Write)**
   - For `--host antigravity`, the engine validates the **entire projected host directory** before writing a single file: single-line double-quoted English `description` target `<= 160 B` (hard fail `> 180 B`), and total `- <name>: <description>\n` fleet index **`<= 28,000 B`**. Exceeding either fails closed with `E_HOST_BUDGET_EXCEEDED` and zero partial writes.
5. **Safe Deletion, Symlink Rejection, Locking & Rollback**
   - Deletions are **soft-archived** under `_archive/<run_id>/` (never hard-deleted immediately).
   - Deleting a public subagent on the host **NEVER** deletes `--core`; state marks `detached_on_host: true` so future syncs do not zombie-recreate it (recreating the file manually on host clears the flag).
   - Symlinks anywhere inside managed directories fail closed with `E_SYNC_SYMLINK_REJECTED`.
   - Mutating commands hold a non-blocking exclusive file lock (`<state_dir>/sync.lock`), failing closed with `E_SYNC_LOCKED` on contention.
   - Every mutating `merge` (and `resolve`) captures a pre-apply snapshot in a **5-run ring buffer** under `<state_dir>/snapshots/`, reversible byte-for-byte via `sync rollback`.
6. **Strict OSS Promotion Gate (Human-in-the-Loop)**
   - To contribute a private subagent upstream to `ruskalong/pobbot-subagents`, you **MUST** run `sync promote <slug> --upstream-repo <dir>` (which strips `POB_ONLY_KEYS`, enforces 9-prefix slug grammar, checks English body, invisible unicode, safety, `deny-terms.txt`, binary firewall, and Antigravity 28 KB budget), followed by `./bin/pob-subagents check --core <dir> --strict-oss --json` confirming `error_count == 0`.
   - **NEVER** run `git push`, open a PR, or submit to a relay without showing the sanitized diff and receiving explicit human approval.

### 2. Host Adapters & Default Paths

| `--host` value | Default Host Agents Dir | Budget Gate |
| --- | --- | --- |
| `antigravity` *(default)* | `~/.gemini/config/agents` | Enforced (`desc <= 160 B` warn / `180 B` error, total `<= 28,000 B`) |
| `claude-code` | `~/.claude/agents` | Disabled (per-file UTF-8 validation only) |
| `opencode` | `~/.config/opencode/agents` | Disabled (per-file UTF-8 validation only) |
| `codex` | `~/.codex/agents` | Disabled (per-file UTF-8 validation only) |

Default private dir: `~/.local/share/pob-atoms/private`. Default state dir: `$XDG_STATE_HOME/pob-atoms/host-sync/<host>` (macOS fallback: `~/Library/Application Support/pob-atoms/host-sync/<host>`; Linux fallback: `~/.local/state/pob-atoms/host-sync/<host>`).

### 3. Standard 5-Step Agent Execution Workflow

Execute these steps in exact order (always pass `--json` when running as an AI agent):

```bash
# Step 1: Read-only status & projected context budget check
./bin/pob-subagents sync status --core . --host antigravity --json

# Step 2: Dry-run merge plan (STOP if code != "OK")
./bin/pob-subagents sync merge --core . --host antigravity --dry-run --json

# Step 3: Execute 3-way merge (captures automatic 5-run pre-apply snapshot)
./bin/pob-subagents sync merge --core . --host antigravity --json

# Step 4: If E_SYNC_CONFLICT or E_SYNC_ADOPT_REQUIRED:
#   4a) Inspect exact 3-way unified diffs
./bin/pob-subagents sync diff <slug> --core . --host antigravity --json
#   4b) Resolve explicitly (ask human if intent is ambiguous)
./bin/pob-subagents sync resolve <slug> --keep pobbot|host|upstream|local --core . --host antigravity --json
#       (For a conflicted binary asset, add: --asset <relative/path>)
#       (For first-sync divergent files, re-run merge with: --adopt pobbot|host)

# Step 5: Only when contributing a sanitized reusable subagent to Public OSS:
./bin/pob-subagents sync promote <slug> --upstream-repo <oss_repo> --dry-run --json
./bin/pob-subagents sync promote <slug> --upstream-repo <oss_repo> --json
./bin/pob-subagents check --core <oss_repo> --strict-oss --json
# Require ok == true and error_count == 0, then ask human approval before PR/push.
```

### 4. Exact CLI Reference (`pob-subagents` / `pob-atoms`)

| Command | Exact Flags | Purpose |
| --- | --- | --- |
| `sync status` | `[--core] [--private-dir] [--host] [--host-dir] [--host-assets-dir] [--state-dir] [--json]` | Inspect 12-state status, unresolved conflicts, and projected host budget. |
| `sync diff [slug]` | Same common sync flags | Return `pobbot_vs_host`, `base_vs_pobbot`, and `base_vs_host` unified diffs. |
| `sync merge` | Common sync flags + `[--dry-run] [--adopt pobbot\|host] [--slug <slug>]` | Run YAML field merge + body `diff3` + binary SHA-256 sync with 5-run snapshot. |
| `sync resolve <slug>` | Common sync flags + `--keep pobbot\|host\|upstream\|local [--asset <rel>]` | Explicitly resolve a markdown or companion binary conflict (with snapshot). |
| `sync promote <slug>` | `--upstream-repo <dir> [--private-dir] [--dry-run] [--deny-terms <file>] [--json]` | Promote a private subagent to OSS through strict-oss, binary, and budget firewalls. |
| `sync rollback [run_id]` | Common sync flags (defaults to latest run) | Restore byte-for-byte pre-apply files, `state.json`, `base/`, `base-upstream/`, and `conflicts/`. |
| `check` | `[--config] [--core] [--overlay] [--strict-oss] [--deny-terms] [--json]` | Run static safety, Antigravity budget, index parity, and OSS leak checks. |
| `build-index` | `[--core] [--json]` | Deterministically rebuild root `index.json`. |
| `init-hooks` | `[--core] [--json]` | Install local Git `pre-commit` strict-oss firewall hook. |
| `submit` | `--file <rel> [--core] [--via-relay] [--web-url] [--handle] [--title] [--rationale] [--counterpart] [--relay-url] [--deny-terms] [--dry-run] [--json]` | Prepare sanitized relay bundle or pre-filled GitHub web PR URL. |
| `registry` | `[--registry auto\|github\|pobbot] [--json]` | Check active dual-source registry failover (`github` or `pobbot.com/atoms/`). |
| `apply` / `pull` / `snapshot` / `rollback` / `route` / `dispatch` / `propose` | See `./bin/pob-subagents <cmd> --help` | Multi-host fleet materialization, SSH/WS routing, and proposal branches. |

### 5. Exit Codes & Machine-Readable Error Codes

| Exit Code | Error Code(s) | Meaning & Required Agent Action |
| --- | --- | --- |
| `0` | `OK` | Success. Zero errors and zero unresolved conflicts. |
| `1` | `E_SYNC_CONFLICT` | Unresolved text, frontmatter, modify/delete, upstream, or binary conflict. Run `sync diff --json`, then `sync resolve`. |
| `1` | `E_SYNC_ADOPT_REQUIRED` | First sync found divergent PobBot and Host files with no common base. Re-run with `--adopt pobbot\|host` or `sync resolve`. |
| `1` | `E_SYNC_LOCKED` | Another sync process holds `sync.lock`. Wait and retry; never delete the lock blindly. |
| `1` | `E_HOST_BUDGET_EXCEEDED` | Projected Antigravity fleet exceeds `28,000 B` (or single description `> 180 B`). Trim descriptions or detach agents. |
| `1` | `E_SYNC_INVALID_INPUT` | Bad slug, path traversal (`..`), unsupported `--host`/`--keep`/`--adopt`, non-UTF-8 or NUL-byte `.md`. Fix input. |
| `1` | `E_SYNC_SYMLINK_REJECTED` | Symlink detected in a managed directory or lock/state path. Replace with regular files. |
| `1` | `E_SYNC_PROMOTE_BLOCKED` | `sync promote` blocked by strict-oss leak scan, deny-terms, 9-prefix rule, proprietary binary, image `> 1 MiB`, or budget gate. |
| `1` | `E_SYNC_ROLLBACK_ERROR` | Missing snapshot directory, invalid `run_id`, or incomplete backup manifest. |
| `1` | `E_SYNC_IO_ERROR` | Lock open failure or corrupted `state.json`. Inspect or restore via `sync rollback`. |
| `2` | `E_CHECK_FAILED` | Static check (`check --strict-oss`) failed; inspect `findings[]`. |
| `3` | `E_GIT_DIRTY`, `E_GIT_DIVERGED`, `E_GIT_DIRTY_OR_DIVERGED` | Fleet Git repository is dirty or diverged. |
| `4` | `E_UNMANAGED_COLLISION` | `apply` encountered an unmanaged file (pass `--adopt` explicitly after verifying). |
| `5` | `E_HOST_UNREACHABLE`, `E_HOST_BOOTSTRAP_REQUIRED` | Remote host unreachable or requires bootstrap. |
| `6` | `E_AUTH_FAILED` | Authentication failure. |

### 6. 12-State Routing & Merge Matrix

| # | State (`status`) | Base / PobBot / Host | Deterministic Action |
| --- | --- | --- | --- |
| T1 | `clean` | Same / Same / Same | No-op. |
| T2 | `new_pobbot` | None / Present / None | Project (strip `POB_ONLY_KEYS`) and write to Host; save `base/`. |
| T3 | `new_host` | None / None / Present | Import to `--private-dir/<slug>/ATOM.md` with `shareable: false`; save `base/`. |
| T4 | `both_new_identical` | None / Same* / Same* | Auto-adopt silently; save `base/`. (*After host projection.) |
| T5 | `both_new_divergent` | None / Diff / Diff | Fail-closed (`E_SYNC_ADOPT_REQUIRED`) unless `--adopt pobbot\|host` is supplied. |
| T6 | `ff_pobbot_to_host` | Base / Changed / Same | Project PobBot change to Host; update `base/`. |
| T7 | `ff_host_to_pobbot` | Base / Same / Changed | Merge into Private (`shareable: false`, preserving `POB_ONLY_KEYS`); fork public into `private_override` + `base-upstream/`. |
| T8 | `three_way_clean` | Base / Changed / Changed (disjoint) | Lossless YAML field merge + pure `diff3`; write both Private and projected Host; update `base/`. |
| T9 | `three_way_conflict` | Base / Changed / Changed (overlap) | **STOP** (`E_SYNC_CONFLICT`). Write conflict preview to `<state_dir>/conflicts/` only. Live Host untouched. |
| T10 | `deleted_on_pobbot` | Base / None / Same | Soft-archive Host file to `_archive/<run_id>/`; clear base & state. |
| T11 | `deleted_on_host` | Base / Same / None | Public atom: set `detached_on_host: true` (never delete `--core`). Private-only atom: soft-archive private folder. |
| T12 | `both_deleted` | Base / None / None | Remove stale base & state entry. |

Additional derived states emitted by the engine: `modify_delete_conflict` (one side deleted while the other modified -> `E_SYNC_CONFLICT`), `upstream_update_clean` (upstream OSS change cleanly 3-way merged into `private_override`), `upstream_conflict` (upstream OSS change conflicts with `private_override` -> `E_SYNC_CONFLICT`), `detached_on_host` (anti-zombie hold for host-deleted public subagent), `binary_ff` (companion binary SHA-256 fast-forward), and `binary_conflict` (companion binary conflict -> `E_SYNC_CONFLICT`, resolve with `--asset`).

---

## Included Public Fleet (75 Subagents & 41 Executable Skills)

Exact counts verified from [`index.json`](./index.json) (Antigravity fleet index **`12,707 / 28,000 B`**, `max description_bytes = 160 B`):

| Layer | Path | Count | Contents |
| --- | --- | --- | --- |
| **Layer 1 · Standard Core** | [`core/agents/`](./core/agents/) | **59 subagents** | Cross-domain specialists across 9 core prefixes (`dev`, `qa`, `review`, `design`, `data`, `find`, `note`, `ops`, `team`) including `data-audio`, `data-net`, `data-token`, `ops-apple`, `ops-gpu`, `ops-promo`, `qa-ios-ux`, `review-runtime`, `review-trace`, `design-brand`, `design-code`, `design-prd`, `note-vault`, `ops-mac`, plus the vendor-neutral PPT pair (`note-slides` + `review-slides`). |
| **Layer 1.5 · `game-2d` Pack** | [`packs/game-2d/`](./packs/game-2d/) | **12 subagents** | `design-game`, `dev-game-rust` (`no_std` core), `dev-game-web`, `dev-game-pixel`, `dev-game-audio`, `dev-game-apple`, `dev-game-android`, `dev-game-3ds`, `dev-game-art`, `qa-game-sim`, `qa-game-e2e`, `review-game`. |
| **Layer 1.5 · `industry-research` Pack** | [`packs/industry-research/`](./packs/industry-research/) | **4 subagents** | Zero-code research fleet: `find-industry` + `data-model` <-> `review-bear` (bear-case veto) -> `note-research`. |
| **Executable Skills** | [`core/skills/`](./core/skills/) | **41 skills** | Pure `--json` toolbelts, checklists, and lint packs (all `41` registered in `core/manifest.json`; `48` files under `core/skills/**/scripts/`: `46` `.py`, `1` `.sh`, `1` `slides_tokens.json`) bound to subagents via `skill_bindings`. |

### Executable Skills (`41` Total)

| Skill (`core/skills/<name>`) | Bound Subagent(s) | What It Gives Your Agent |
| --- | --- | --- |
| **`visual-diff-qc`** | `dev-game-pixel`, `qa-ios-ux`, `review-ui` | Zero-dependency stdlib `--json` CLI (`visual_diff_qc.py`) for pixel/alpha/grid/OLED QC, modal-stack overlap, HUD occlusion, WCAG contrast, CSS theme matrices, diff bboxes, and session replay. |
| **`security-static-scan`** | `dev-game-web`, `review-security` | Zero-dependency stdlib `--json` static security scanner (`security_static_scan.py`) covering auth boundaries, injection, SSRF/redirects, secret/log leaks, and path traversal across JS/TS/Py/Rust/HTML. |
| **`review-ui-checklist`** | `review-ui` | On-demand detailed UI review checklists covering Tri-Layer Evidence, 5-tone color tokens, 4px optical spacing, chart scales, 3s cold-user usability, 4x marketing gate, and CLI recipes. |
| **`ui-parity-gate`** | `qa-ios-ux`, `review-ui` | Zero-dependency stdlib `--json` CLI (`ui_parity_gate.py`) enforcing declarative UI parity contracts: forbidden theme hides, required prop propagation, and Web/iOS capability pairs. |
| **`session-probe-cli`** | `data-net`, `data-perf`, `dev-game-pixel`, `dev-game-web`, `dev-tool`, `ops-cf`, `qa-ios-ux`, `review-security`, `review-ui` | Unified stdlib `--json` CLI (`session_probe.py`) for verify gates, symbol indexing, log tailing, dist budgets, ports, trees, hang gates, and session telemetry. |
| **`net-diag-cli`** | `data-net`, `ops-apple` | Zero-dependency stdlib `--json` CLI (`net_diag.py`) for network env, DNS/TCP/TLS/HTTP/WS probes, LAN checks, log-storm clustering, subscribe-audit, and doctor triage. |
| **`bundle-size-audit`** | `data-perf`, `ops-apple`, `qa-ios-ux` | Zero-dependency stdlib `--json` CLI (`bundle_size_audit.py`) for bundle size audits, forbidden Cargo crates, size ratchets, and static iOS memory-hazard linting (`ios-mem-lint`). |
| **`git-safe-commit`** | `dev-tool`, `ops-apple`, `ops-ci` | Zero-dependency stdlib `--json` CLI (`git_safe_commit.py`) for allowlist-only Git preflight, staged diff secret hygiene, and safe local commits without pushing. |
| **`local-runtime-switchboard`** | `ops-mac` | Zero-dependency stdlib `--json` CLI (`runtime_switchboard.py`) for atomic config backup/rollback, proxy rule patching with auto-rollback, binary install, and app status. |
| **`audio-dataset-prep`** | `data-audio` | Zero-dependency stdlib `--json` CLI (`audio_dataset_prep.py`) for ASR audio profiling, VAD/segment checks, manifest validation, and dataset QA. |
| **`colab-gpu-ops`** | `ops-gpu` | Zero-dependency stdlib `--json` CLI (`colab_gpu_ops.py`) for cloud GPU preflight, FinOps CU budgeting, artifact SHA-256 verification, and zero-session closeout. |
| **`ui-burst-forensics`** | `data-perf`, `qa-game-e2e`, `review-ui` | Zero-dependency PNG burst forensics CLI (`ui_burst_probe.py`) detecting transient blank/white-screen flashes, vertical scroll oscillation reversals, and diff bounding boxes with 0 vision tokens on pass. |
| **`harness-guard-kit`** | *(Lifecycle hook kit)* | Fail-open cross-host lifecycle hook kit (`subagent_guard.py`, `context_watermark.py`) enforcing short-lived subagent limits and debounced context watermark reminders. |
| **`token-harness-audit`** | `data-token`, `review-trace` | Single-session token, cache-cliff, dispatch-trace auditor (`analyze_session_tokens.py`) and cross-host daily token rollup CLI (`daily_token_report.py`). |
| **`runtime-guard-audit`** | `review-runtime` | Static anti-pattern scan (Rust/TS-JS/Python/Go), sanitized live process/swap snapshot, and threshold-based diff CLI (`audit_runtime_guard.py`). |
| **`telemetry-schema-kit`** | `design-money`, `qa-admin` | Read-only telemetry schema validator and JS/TS code-to-schema parity auditor (`audit_telemetry_schema.py`) enforcing zero PII and zero cookies. |
| **`video-qc-kit`** | `ops-video`, `review-video` | Two-stage coarse-to-fine `ffmpeg`/`ffprobe` video QC CLI (`video_qc.py`) with contact sheets, EBU R128 loudness checks, and targeted frame/audio slicing. |
| **`tdd-coverage-gate`** | All 9 `dev-*` builders | Spec-first 4-phase TDD workflow and cross-language `>=85%` coverage gate CLI (`measure_coverage.py`). |
| **`timeline-memory`** | *(Opt-in / default-off)* | Pluggable, local-only pure-Markdown dev-log memory CLI (`memory_log.py`) with pinned rules, `NO_OP` writes, monthly rollover, and secret blocking. Excluded from host sync. |
| **`game-pixel-kit`** | `dev-game-pixel`, `review-ui` | Deterministic 2D/pixel visual quality CLI (`pixel_audit.py`) for WCAG contrast, declarative render layer order, and OG/icon export. |
| **`game-audio-kit`** | `dev-game-audio` | Web Audio anti-click/trap/leak/CDN linter and two-pass `ffmpeg` `-16 LUFS` loudness normalizer (`audio_audit.py`). |
| **`game-web-qa-kit`** | `dev-game-web`, `qa-game-e2e`, `review-ui` | Static SPA preflight (OG meta, hygiene, `<250 KB` gzip budget) and headless Chromium multi-viewport visual QA (`web_visual_qa.py`). |
| **`site-freshness-audit`** | `review-truth` | Stdlib-only, read-only multi-site drift scanner (`audit_site_freshness.py`) checking retired terms, stale versions/counts, missing links, and meta tags. |
| **`slides-craft`** | `note-slides`, `review-slides` | **Vendor-neutral PPT Author + Reviewer Pair**: 16:9 `.pptx` builder (`slides_build_pptx.py`), preflight (`slides_preflight.py`), and Gate A-D auditor (`slides_audit.py`) with 100% HD screenshot coverage lock. |
| **`prd-craft`** | `design-prd`, `review-prd` | Vendor-neutral PRD linter and UI screenshot callout annotator (`prd_lint.py`, `annotate_callout.py`). |
| **`markdown-vault-hygiene`** | `note-vault` | Read-only Obsidian/Markdown vault auditor (`vault_hygiene_check.py`) for frontmatter, secrets, wikilinks, orphans, and sync conflicts. |
| **`macos-hygiene-audit`** | `ops-mac`, `data-perf` | Read-only macOS workstation snapshot and delta comparator (`mac_snapshot.py`) for disk, swap, memory, `pmset`, and reclaimable caches. |
| **`agent-self-evolution`** | `dev-tool`, `team-audit`, `team-build` | 7-class pitfall-to-determinism playbook and CLI (`evolve_toolbelt.py`) converting recurring failures into tested scripts. |
| **`product-boundary-audit`** | `review-scope` | Deterministic anti-overdesign auditor catching sibling coupling, permission creep, heavy ML blobs, duplicate nanny layers, and violated non-goals. |
| **`jsonl-session-forensics`** | `data-debug` | Schema-agnostic JSONL transcript analyzer (`summary`, `timeline`, `anomalies`, `correlate`) with automatic secret redaction. |
| **`agent-fleet-audit`** | `team-audit` | Static fleet checker for YAML frontmatter, byte budgets, 9-prefix naming, read-only tool drift, and PII/path leaks. |
| **`claims-vs-code`** | `review-truth` | Cross-checks README/UI claims (offline, zero telemetry, free, open source, sizes/latencies) against actual source evidence. |
| **`cleanroom-security`** | `review-ready` | Isolated clean-room audit probing `O_NOFOLLOW` symlink escapes, hardcoded personal paths, key files, and `env -i` smoke tests. |
| **`code-bloat-scan`** | `design-code`, `review-code` | Multi-language scanner (`v1.1.0`) for oversized files/functions, `.html/.css/.mjs/.cjs` inline monoliths, and zero-growth ratchet baselines. |
| **`pii-redact-scan`** | `ops-clean` | Secret, high-entropy string, PII, home-path, and private-IP scanner with preview and atomic redaction modes. |
| **`cf-d1-safe`** | `ops-cf` | Preflight, classify, snapshot, and safely run Cloudflare D1 SQL queries with destructive guards and row-delta receipts. |
| **`i18n-parity-audit`** | `review-lang` | Audits Apple `.xcstrings`, JSON locales, and Android `strings.xml` for missing keys, format drift, and text expansion. |
| **`ios-store-gate` / `ios-visual-matrix` / `ios-device-ship`** | `review-appstore`, `qa-game-e2e`, `review-ui`, `dev-game-apple` | App Store readiness audit, multi-device simulator screenshot matrix, and wireless `devicectl` install checks. |
| **`tactile-paper-lint`** | *(AST rule pack)* | `ast-grep` rules for SwiftUI and Web Tactile Paper UI discipline, CSP safety, and Reduce Motion checks. |

---

## Scope, Non-Goals & Privacy Posture

- **Non-Goals**: This repository is a **role library, skill toolbelt, and sync engine**—not an agent runtime, not a hosted LLM proxy, and not a place for private company templates, `.pptx`/`.xlsx` decks, credentials, or client records.
- **Privacy Firewall**: Configure your personal deny-list at `~/.pob-atoms/deny-terms.txt` (`chmod 600`, one employer/client/codename per line). Both `check --strict-oss` and `sync promote` enforce it automatically alongside `.gitignore` and top-level allowlists. See [`PRIVACY_BOUNDARY.md`](./PRIVACY_BOUNDARY.md).
- **3-Tier Contribution Ladder**: (1) Standard GitHub PR, (2) Zero-GitHub relay at `POST https://pobbot.com/api/atoms/submit`, or (3) Guided web PR URL via `./bin/pob-subagents submit --web-url` (see [`docs/CONTRIBUTE_NO_GIT.md`](./docs/CONTRIBUTE_NO_GIT.md)).

## Local Verification & License

```bash
python3 -m unittest discover -s tests -q
./bin/pob-subagents check --core . --strict-oss --json
```

Key files: [`CHANGELOG.md`](./CHANGELOG.md) · [`llms.txt`](./llms.txt) · [`index.json`](./index.json) · [`AGENTS.md`](./AGENTS.md) · [`PRIVACY_BOUNDARY.md`](./PRIVACY_BOUNDARY.md) · [`schemas/`](./schemas/)

Released under the [MIT License](./LICENSE).
