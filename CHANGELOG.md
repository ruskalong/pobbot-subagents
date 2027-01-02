# Changelog

All notable changes to **[PobBot Subagents](https://github.com/ruskalong/pobbot-subagents)** (`pobbot-subagents`; legacy alias: `pobbot-atoms`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), grouped chronologically by release date.

Quick links: [Official Website](https://pobbot.com) &middot; [Subagents Directory](https://pobbot.com/subagents/) &middot; [Documentation](https://pobbot.com/docs/) &middot; [README](./README.md)

---

## [2027-01-02]

Current public fleet snapshot (verified from `index.json`): **75 public subagents** (`59` Core + `16` Pack across `2` packs: `12` `game-2d` + `4` `industry-research`) and **41 Core skills on disk** (all `41` registered in `core/manifest.json`; `48` files under `core/skills/**/scripts/`: `46` `.py`, `1` `.sh`, and `1` `slides_tokens.json`, plus `2` hook templates under `core/skills/harness-guard-kit/templates/`), Antigravity index footprint **`12,707 / 28,000 B`** (`max description_bytes = 160 B`).

### Added — New Orthogonal Core Agents (`+6`, `53 -> 59`, total `69 -> 75`)

- `data-audio` — Strictly read-only ASR audio dataset and speech-quality forensics analyst backed by `audio-dataset-prep`.
- `data-net` — Strictly read-only network, VPN/utun, proxy, TLS/WS TTFB, LAN, and reconnect log-storm forensics specialist backed by `net-diag-cli`.
- `ops-apple` — Apple device (`devicectl`), TestFlight, and notarized macOS DMG delivery officer with mandatory zero-traffic `>50 MB` hotspot gate and layered cleanup.
- `ops-gpu` — Cloud GPU training and FinOps operator backed by `colab-gpu-ops` with SHA-256 artifact checks and zero-session closeout.
- `ops-promo` — Universal single-feature product promo producer (ZH + EN) for `3:4` magazine cards, `1:1` UI proofs, and lightweight clips with Dual-Lock publishing gated by `review-copy`.
- `qa-ios-ux` — Strictly read-only cross-app iOS Simulator/device UX & interaction physics patrol enforcing 5 UI Physics Laws, Single-Simulator Discipline, `xctrace`, `ios-mem-lint`, `ui-parity-gate`, and `hang-gate`.

### Added — Accompanying Zero-PII Core Skills (`+11`, `30 -> 41` on disk, all `41` registered)

- `visual-diff-qc` (`scripts/visual_diff_qc.py`, `scripts/run.py`) — Zero-dependency stdlib `--json` CLI for pixel/alpha/grid/OLED QC, modal-stack overlap, HUD occlusion, WCAG contrast, CSS theme matrices, diff bboxes, and session replay.
- `security-static-scan` (`scripts/security_static_scan.py`) — Zero-dependency stdlib `--json` static security scanner covering auth boundaries, injection, SSRF/redirects, secret/log leaks, and path traversal across JS/TS/Py/Rust/HTML.
- `review-ui-checklist` (`SKILL.md`) — On-demand detailed UI review checklists covering Tri-Layer Evidence, 5-tone color tokens, 4px optical spacing, chart scales, 3s cold-user usability, 4x marketing gate, and CLI recipes.
- `ui-parity-gate` (`scripts/ui_parity_gate.py`) — Zero-dependency stdlib `--json` CLI enforcing declarative UI parity contracts (forbidden theme hides, required prop propagation, Web/iOS capability pairs).
- `session-probe-cli` (`scripts/session_probe.py`) — Unified stdlib `--json` CLI for verify gates, symbol indexing, log tailing, dist budgets, ports, trees, hang gates, and session telemetry.
- `net-diag-cli` (`scripts/net_diag.py`) — Zero-dependency stdlib `--json` CLI for network env, DNS/TCP/TLS/HTTP/WS probes, LAN checks, log-storm clustering, subscribe-audit, and doctor triage.
- `bundle-size-audit` (`scripts/bundle_size_audit.py`) — Zero-dependency stdlib `--json` CLI for bundle size audits, forbidden Cargo crates, size ratchets, and static iOS memory-hazard linting (`ios-mem-lint`).
- `git-safe-commit` (`scripts/git_safe_commit.py`) — Zero-dependency stdlib `--json` CLI for allowlist-only Git preflight, staged diff secret hygiene, and safe local commits without pushing.
- `local-runtime-switchboard` (`scripts/runtime_switchboard.py`) — Zero-dependency stdlib `--json` CLI for atomic config backup/rollback, proxy rule patching with auto-rollback, binary install, and app status.
- `audio-dataset-prep` (`scripts/audio_dataset_prep.py`) — Zero-dependency stdlib `--json` CLI for ASR audio profiling, VAD/segment checks, manifest validation, and dataset QA.
- `colab-gpu-ops` (`scripts/colab_gpu_ops.py`) — Zero-dependency stdlib `--json` CLI for cloud GPU preflight, FinOps CU budgeting, artifact SHA-256 verification, and zero-session closeout.

### Changed — Upgraded Agents, Prompt Slimming & Strict-OSS Privacy Hardening

- **Prompt Slimming & Deterministic Pre-Gates**: Slimmed and upgraded `review-ui` (`16.5 KB -> 4.8 KB`, wired to `visual-diff-qc` + `review-ui-checklist`), `review-security` (`6.4 KB -> 4.0 KB`, wired to `security-static-scan`), `dev-tool` (`7.1 KB -> 3.9 KB`), `ops-cf` (`5.9 KB -> 3.5 KB`), `team-audit` (`9.4 KB -> 3.5 KB`), and `team-build` (`8.1 KB -> 4.1 KB`).
- **Capability Upgrades**: Upgraded `data-perf` (`ios_xctrace_profile.py` + `telemetry-schema-kit`), `ops-video` (Track C 60fps Warm-Paper Launch Film + FinOps guardrails), `review-video` (unified Gates 1-3 including Pre-Render Storyboard Audit & Track C), `review-copy` (High-CES Launch Note Checklist), `design-motion` (Tactile Paper v2.1 spring/squash/detent physics baseline), `dev-game-apple` (Single-Simulator Discipline & teardown), `dev-game-audio` (KV-cache read order), `dev-game-pixel` (`visual-diff-qc` pre-gate & preflight), and `dev-game-web` (preflight, contract lock & `security-static-scan` pre-return gate).
- **Catalog & Privacy Parity**: Updated `core/manifest.json` (`59` Core agents, `41` skills, complete `skill_bindings`), `core/i18n/subagents-i18n.json`, `index.json`, and `llms.txt` with `pob-atoms check --strict-oss` (`0` errors) and `evolve_toolbelt.py audit` (`0` hard errors, `46/75 = 61.33%` script-backed).

---

## [2026-12-31]

Current public fleet snapshot (verified from `index.json`): **69 public subagents** (`53` Core + `16` Pack across `2` packs: `12` `game-2d` + `4` `industry-research`) and **30 Core skills on disk** (`29` registered in `core/manifest.json` + `tactile-paper-lint`; `35` files under `core/skills/**/scripts/`: `33` `.py`, `1` `.sh`, and `1` `slides_tokens.json`, plus `2` hook templates under `core/skills/harness-guard-kit/templates/`), Antigravity index footprint **`11,749 / 28,000 B`** (`max description_bytes = 160 B`, `dev-game-rust`).

### Added — Burst-Frame Forensics Pre-Gate & CI Fixture Hardening

- `ui-burst-forensics` (`scripts/ui_burst_probe.py`) — Zero-dependency stdlib PNG burst forensics CLI (`--json`) detecting transient blank/white-screen flashes, 1D row-gradient vertical scroll oscillation reversals, and pixel-diff bounding boxes (`0` multimodal vision tokens on passing bursts; at most `3` `anomaly_keyframes` on fail). Bound in `core/manifest.json` to `data-perf`, `qa-game-e2e`, and `review-ui`.
- `data-perf` & `review-ui` — Added progressive-disclosure **Burst-Frame Forensics Pre-Gate** (`ui_burst_probe.py analyze --frames-dir <dir> --fail-on-violation --json`) before opening burst PNG screenshots.
- `game-web-qa-kit` tests (`tests/test_game_web_qa_kit.py`) — Replaced stub PNG header bytes with `_minimal_png_bytes()`, a valid 2x2 non-interlaced 8-bit RGB PNG stdlib fixture compatible with pinned `Pillow 13.0.0`.

### Added — Anti-Snowball & Code-Bloat Guardrails

- `harness-guard-kit` (`scripts/subagent_guard.py`, `scripts/context_watermark.py`, `templates/antigravity-hooks.json`, `templates/claude-code-hooks.json`) — Zero-dependency, fail-open cross-host lifecycle hook kit enforcing short-lived subagent limits (`35` turns / `180,000` prompt cutoff) and debounced context watermark reminders (`220,000` warn / `350,000` high with automatic reset below `120,000` after compaction). All four reviewed files are SHA-256 pinned in `atoms.manifest.json` under `reviewed_safety_exceptions`.
- `token-harness-audit` (`scripts/analyze_session_tokens.py`, `scripts/daily_token_report.py`) — Deterministic single-session token, cache-cliff, subagent-tree, dispatch-trace, and harness-waste auditor paired with a cross-host daily token rollup CLI (`auto|antigravity|claude|codex|pobbot`) featuring exact per-host accounting invariants, anti-`sender=` recursive subagent deduplication, timezone-offset filtering, low-cache warnings, and JSON/Markdown output.
- `code-bloat-scan` (`v1.1.0`) — Added `.html`, `.css`, `.mjs`, and `.cjs` scanning, inline `<script>`/`<style>` monolith diagnostics (`--max-inline-script-lines`, `--max-inline-style-lines`, default `150`, ignoring `src=` and JSON/importmap blocks), zero-growth JSON ratchet baselines (`--baseline` / `--write-baseline`), `--git-diff-only` pre-commit mode, `.wrangler` default ignore, security hardening (O(N) regex, symlink and null-byte fail-closed checks, atomic baseline writes), and relocated unit tests in `tests/test_skill_code_bloat_scan.py`.

### Added — New Orthogonal Core Agents (`+3`, `50 -> 53`, total `66 -> 69`)

- `data-token` — Strictly read-only session token, cache, and harness auditor. Runs deterministic JSONL scripts to diagnose token waste, cache drops, and intent alignment without edits.
- `review-runtime` — Strictly read-only runtime reliability and leak gatekeeper. Audits spawn/orphan storms, FD/memory leaks, retry loops, and process/swap snapshot diffs without edits.
- `review-trace` — Strictly read-only milestone trace and dispatch reviewer. Runs JSONL dispatch scripts to audit subagent routing, parallelism, duplicates, and split signals without edits.

### Added — Accompanying Core Skills (`+3`, total `+6` vs `653202f`: `24 -> 30` on disk)

- `runtime-guard-audit` (`scripts/audit_runtime_guard.py`) — Deterministic static anti-pattern scan (Rust/TS-JS/Python/Go), sanitized live process/swap snapshot, and threshold-based diff CLI with `--json`.
- `telemetry-schema-kit` (`scripts/audit_telemetry_schema.py`) — Read-only telemetry schema validator and JS/TS code-to-schema parity auditor (`--json`) enforcing zero PII, zero cookies, actionable triggers, and leak checks.
- `video-qc-kit` (`scripts/video_qc.py`) — Fast deterministic `ffmpeg`/`ffprobe` video QC CLI (`--json`) implementing a two-stage coarse-to-fine workflow (`inspect` contact sheet + EBU R128 loudness/cut checks, then targeted `zoom-frames` and `slice-audio`).

### Changed — Fleet Audit, i18n SSOT, Agents & Test Coverage

- `agent-fleet-audit` (`scripts/audit_agent_fleet.py`) — Added `--public-i18n` and `--private-i18n` flags to enforce 100% dual-layer `subagents-i18n.json` (`zh.title` & `en.title`) coverage.
- `core/i18n/subagents-i18n.json` — Expanded bilingual catalog entries for the new Core agents and skill bindings.
- Updated Core agent specifications:
  - `design-money` — Added Gate 0 Strategy-First Telemetry Charter backed by `telemetry-schema-kit`.
  - `qa-admin` — Added read-only `telemetry-schema-kit` `check-parity` leak gate.
  - `ops-video` & `review-video` — Adopted `video-qc-kit` two-stage coarse-to-fine QC protocol to replace ad-hoc full-resolution frame loops.
  - `review-ui` — Standardized Web and Desktop visual/geometry audits on the tri-layer evidence rule with `agent-browser` / `agent-desktop`.
  - `team-build` — Required dual-layer `subagents-i18n.json` SSOT registration and `audit_agent_fleet.py` parity check when onboarding agents.
  - `team-lead` — Tightened wording and preserved parallel isolation and independent verification boundaries.
- Tests & CI discovery — Added `tests/test_skill_code_bloat_scan.py`, `tests/test_skill_harness_guard_kit.py`, and `tests/test_skill_token_harness_audit.py` plus expanded `tests/test_skill_scripts_wave2.py` (automatically discovered by the existing `tests/test_skill_*.py` glob in `.github/workflows/ci.yml`).

---

## [2026-12-30]

Current public fleet snapshot (verified from `index.json`): **66 public subagents** (`50` Core + `16` Pack across `2` packs) and **24 `--json` Core skills** (`27` files under `core/skills/**/scripts/`: 26 executable scripts + 1 `slides_tokens.json`), Antigravity index footprint **`11,254 / 28,000 B`** (`max description_bytes = 160 B`).

### Added — New Orthogonal Agents (`+6`, `60 -> 66`)

- **Core (`+3`, `47 -> 50`)**
  - `review-idea` — Strictly read-only 0-to-1 product feasibility auditor. Stress-tests willingness to pay, competitors, bottlenecks, redlines, and unit economics into a `GO / PIVOT / NO-GO` memo.
  - `design-brand` — Read-only brand marketing-page art director. Upgrades visual clarity, typographic tension, and anti-template craft via specs without editing production code.
  - `design-code` — Strictly read-only Pre-Dev Agent-Native code architect. Designs module DAGs, parallel write slices, semantic comment templates, and self-contained unit-test seams before concurrent coding begins.
- **`packs/game-2d` (`+3`, `9 -> 12`)**
  - `dev-game-web` — Web & Tauri v2 2D game systems engineer. Owns pure-TS `src/sim/**`, routing, zero-cookie telemetry, HUD, `PlatformBridge`, and `<250 KB` gzipped Vite builds.
  - `dev-game-pixel` — Hi-Bit Canvas 2D pixel craft & reusable component engineer. Owns `src/render/**` sprites, declarative `layers.ts`, palettes, and OG/touch icons.
  - `dev-game-audio` — Web Audio & cozy game foley sound engineer. Owns offline `src/audio/**` and `public/sfx/**` with anti-click envelopes, `-16 LUFS` CC0 loudness compliance, and iOS/WeChat unlock.

### Added — New `--json` Core Skills (`+6`, `18 -> 24`)

- `timeline-memory` (`scripts/memory_log.py`) — Pluggable, local-only pure-Markdown timeline dev-log memory CLI with pinned rules, strict `NO_OP` writes, monthly archive rollover, secret blocking, and JSONL pre-filtering. Default-off and excluded from host sync and OSS promotion.
- `tdd-coverage-gate` (`scripts/measure_coverage.py`) — Spec-first 4-phase TDD workflow and cross-language `>=85%` automated coverage gate CLI for all `dev-*` agents.
- `game-pixel-kit` (`scripts/pixel_audit.py`) — Deterministic 2D/pixel visual quality CLI for WCAG contrast ratios, declarative render layer order, and OG/icon export.
- `game-audio-kit` (`scripts/audio_audit.py`) — Web Audio anti-click, range-trap, node-leak, and CDN URL linter plus two-pass `ffmpeg` `-16 LUFS` loudness normalizer.
- `game-web-qa-kit` (`scripts/web_visual_qa.py`) — Static SPA preflight (OG meta, hygiene, `<250 KB` gzip budget) and headless Chromium multi-viewport visual QA CLI.
- `site-freshness-audit` (`scripts/audit_site_freshness.py`) — Stdlib-only, read-only multi-site drift scanner auditing retired terms, stale versions/counts, missing cross-site links, meta tags, and optional live URLs.

### Changed — Upgraded Agents & Sync Isolation

- **Mandatory 4-Phase Spec-Driven TDD + `>=85%` Coverage Gate**: Rolled out across all 9 public `dev-*` builders (`dev-tool` and all 8 `dev-game-*` agents): **Spec-First -> TDD Red -> Minimal Green -> `>=85%` Coverage Gate**.
- `review-ui` — Added Hi-Bit Web Canvas & multi-viewport SPA verification (`game-web-qa-kit` and `game-pixel-kit` checks for static meta, runtime console/MIME zero-errors, pill-height jitter, WCAG contrast, and declarative Z-order).
- `review-truth` — Added Mode B read-only Multi-Site Freshness Sync powered by `site-freshness-audit` (registry-driven, zero hardcoded domains, `read_only: true`).
- `note-vault` — Added the **Verbatim-User-Intent Rule** for dev/work logs and timeline memory entries so concrete user requirements, edge cases, and follow-up hooks are preserved verbatim rather than over-compressed.
- `review-code` — Scoped explicitly to Post-Dev bloat, cohesion, missing Agent semantic anchors, and unit-test isolation regression audits (paired with Pre-Dev `design-code`).
- `design-arch`, `design-web-ia`, `team-lead` — Added handoff hooks for the `design-code` Pre-Dev gate and `design-brand` art direction.
- `pob_atoms/sync.py` — Added `memory.md` and `memory-archive` to `SKIP_NAMES` so local dev-log memory never leaks into host sync or upstream OSS promotion.

### Earlier [2026-12-30] Commits on `main`

- **`2ea0a0f` — CI & OSS Hardening**: Added pinned OSS CI gate, toolbelt audit, skill unit tests, and Dependabot configuration (`.github/workflows/ci.yml`, `.github/dependabot.yml`).
- **`808a4a4` — Core Expansion (`60` Subagents, `18` Skills)**: Added `design-prd`, `note-vault`, and `ops-mac` (`47` Core) alongside `prd-craft`, `markdown-vault-hygiene`, and `macos-hygiene-audit` skills and i18n catalog v4.
- **`49e37df` — Rename & 3-Way Host Sync Protocol**: Renamed repository to `pobbot-subagents` (keeping `pob-atoms` alias), shipped zero-dependency Git-style 3-way sync engine (`pob_atoms/sync.py`, `./bin/pob-subagents`), added `slides-craft` (`15` skills), `core/i18n/subagents-i18n.json`, refreshed hero/sync diagrams, and bilingual READMEs.
- **`e0ff584` — English Body Unification & Skill Bindings**: Unified agent bodies to English, introduced `skill_bindings` in `index.json`, and added `dev-tool`, `ops-ci`, `review-scope` plus 4 core skills (`agent-self-evolution`, `jsonl-session-forensics`, `product-boundary-audit`, `tactile-paper-lint`).

---

## [2026-12-29]

- **`b99e537` — Code Bloat Gate & First 10 Zero-PII Skills**: Promoted `review-code` and shipped 10 deterministic skill scripts: `agent-fleet-audit`, `cf-d1-safe`, `claims-vs-code`, `cleanroom-security`, `code-bloat-scan`, `i18n-parity-audit`, `ios-device-ship`, `ios-store-gate`, `ios-visual-matrix`, and `pii-redact-scan`.

---

## [2026-12-28]

- **`0fc1c74` — Core English Standardization & Pair Additions (`40` Core / `53` Total)**: Standardized core agent bodies to English and added `review-truth`, `team-lead`, `note-slides`, and `review-slides`.
- **`30e5a91` — Why-First Bilingual READMEs & Visuals**: Rewrote `README.md` and `README.zh-CN.md` around the 5-beat narrative arc, added initial architectural diagrams, and introduced `note-readme`.
- **`a9503f2` — Zero-CLI Install & Research Parity**: Documented zero-CLI agent installation, email OTP auth/submit contract, and China/HKEX parity in `packs/industry-research`.
- **`1a26bd1` — Initial Release**: Published `pobbot-atoms` with `35` Core subagents, `game-2d` (`9` agents) and `industry-research` (`4` agents) packs, JSON schemas, `AGENTS.md`, `PRIVACY_BOUNDARY.md`, `llms.txt`, and stdlib Python CLI.
