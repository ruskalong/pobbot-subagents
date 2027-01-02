---
name: agent-self-evolution
description: "7-class pitfall-to-determinism self-evolution playbook and CLI (audit, scaffold-skill, validate-skill) to turn recurring failures into tested scripts."
---

# agent-self-evolution

Domain-agnostic playbook and zero-dependency CLI (`scripts/evolve_toolbelt.py`) for turning recurring engineering pitfalls and manual verification checks into deterministic, tested, AI-native (`--json`) tools.

> Core rule: **Leave determinism to code; leave judgment to the model.** Never patch a recurring failure mode with prose-only warnings alone.

## 1. Seven-Class Pitfall-to-Determinism Playbook

Whenever a non-trivial failure escapes review/QA or a manual check repeats, classify it into one of these 7 failure classes and build the matching deterministic remedy:

| Class Key | Failure Class | Canonical Failure Modes | Deterministic Remedy |
| --- | --- | --- | --- |
| `contract` | **Cross-Boundary Contract Drift** | UI <-> API <-> FFI <-> DB/SQL enum mismatch, nullability drift, route/payload skew | Automated cross-stack contract/enum/route parity scanner & schema round-trip tests |
| `fsm` | **State-Machine & Live-State Desync** | Single-snapshot staleness, render-loop overriding user intent, reconnect backoff storms, monotonic generation races | Explicit FSM transition-table & property tests (never eyeball async state) |
| `visual` | **Geometric, Visual & Focus Invariants** | Sticky-header padding bleed, inverted figure-ground contrast, inactive-tab focus/keyboard leaks, mode-switch layout jitter, mobile overflow | Headless dual-viewport DOM/pixel geometry & contrast assertions (`0px` delta, `overflowX == 0`, contrast ratio, focus isolation) |
| `platform` | **Platform, OS & Shell Blind Spots** | Arch-dependent syscall constants (e.g., `O_NOFOLLOW`), POSIX `grep` splitting on `\n`, Windows `REG_EXPAND_SZ` flattening / verbatim `\\?\` paths / `.cmd` quoting / case-insensitive `PATH`, macOS bash 3.2 gaps, C-toolchain leaks in cross-platform deps | Adversarial cross-platform payload tests (`\n`, `\r`, `*`, `..`, symlinks, spaces), `cargo tree` / dependency gates, AST/regex static guards |
| `e2e` | **Silent Error Swallowing & Unwired Assets** | Swallowed upstream errors yielding blank UI, dead fallback branches, scripts written on disk but never wired or executed | Zero-silent-drop assertions & clean-room `/tmp` E2E execution proofs (real exit code + real output) |
| `security` | **Boundary & Layer Leakage** | Archive Tar-Slip/Zip-Slip, symlink escape, Public Core vs Private Overlay contamination, app-store executable-download violations | Fail-closed allowlists, pre-extraction manifest validation, unidirectional layer-isolation & OSS leak scanners |
| `bloat` | **Accidental Coupling & Scope Bloat** | Non-core modules dragging external repos, broad permissions, or heavy binaries into the core product | Dependency-graph audits + clean archive-and-subtract before abstracting |

## 2. Self-Evolution Protocol

### Trigger Conditions
Activate this protocol whenever an agent encounters:
1. Any non-trivial pitfall or regression that escaped prior checks.
2. Any manual check, scan, or contract verification performed `>= 2` times across tasks.
3. Any unguarded failure class spotted during architecture, code, QA, or incident review.

### Role-Safe Evolution Split (Orthogonal Write Discipline)
- **Read-Only Agents (`review-*`, `qa-*`, `data-*`, `design-*`, `team-audit`)**:
  - NEVER modify agent definitions or production code.
  - Emit a compact structured **`Evolution Proposal`** block in their report:
    ```yaml
    evolution_proposal:
      pitfall_class: contract|fsm|visual|platform|e2e|security|bloat
      target_layer: core|private
      skill_slug: "<kebab-case-slug>"
      script_name: "<snake_case_tool>.py"
      proposed_check: "<deterministic --json rule + exit-code contract>"
      red_green_repro: "<minimal failing input (red) -> expected passing input (green)>"
      candidate_bindings: ["<agent-slug>"]
    ```
- **Builder & Harness Agents (`team-build`, harness-owning `qa-*`, `dev-*`)**:
  1. Audit current toolbelt coverage with `evolve_toolbelt.py audit --core . --json`.
  2. Scaffold the skill, `--json` CLI script, and adversarial `unittest` template with `evolve_toolbelt.py scaffold-skill`.
  3. Implement the real deterministic check + red-green adversarial tests (proving failure before fix and pass after).
  4. Validate via `evolve_toolbelt.py validate-skill --skill-dir <path> --layer <core|private> --run-tests --json`.
  5. Bind the skill in `core/manifest.json` `skill_bindings` + rebuild `index.json` (Public Core) or mount in Private Overlay (`atoms/<slug>/scripts/` or repo `scripts/qa/`).

### Public Core vs Private Overlay Decision Gate
- **Promote to `Public Core` (`core/skills/<slug>/`)** ONLY if ALL hold:
  1. Domain-agnostic and reusable across unrelated repositories.
  2. Pure English `SKILL.md`, zero personal home paths (`/Users/<user>`, `/home/<user>`), zero emails/IPs/secrets, zero internal company/client/product names.
  3. Zero heavy bundled binaries; stdlib CLI emitting structured `--json` and strict exit codes.
  4. Passes `evolve_toolbelt.py validate-skill --layer core --run-tests --json` AND `./bin/pob-atoms check --core . --strict-oss --json`.
- **Keep in `Private Overlay` (private vault `atoms/` or repo `scripts/qa/`)** if tied to one product, proprietary schema/API, internal brand template, or private infrastructure. Private Overlay may reuse Public Core scripts downward, never upward without passing the Abstraction Ladder.

## 3. CLI Tool (`scripts/evolve_toolbelt.py`)

```bash
# 1. Audit deterministic toolbelt coverage, unbound skills, missing tests, and QA/lint warnings
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/agent-self-evolution/scripts/evolve_toolbelt.py" \
  audit --core . --json
```
- Deterministic `audit` warnings (in `warnings[]`, `anomalies`, and `summary`):
  - `zero_script_qa_review_agents`: flags any `qa-*` or `review-*` agent referencing `0` executable CLI scripts.
  - `scriptless_lint_skill`: flags any `*-lint`, `*-gate`, or `*-audit` skill missing executable `scripts/*.py` or `scripts/*.sh`.

```bash
# 2. Scaffold a new lint-clean skill, --json CLI script, and adversarial unittest template
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/agent-self-evolution/scripts/evolve_toolbelt.py" \
  scaffold-skill --root . --layer core --slug contract-enum-parity \
  --script check_enum_parity.py --class contract --bind-agent review-code --dry-run --json

# 3. Validate any skill directory before promotion (frontmatter, +x, syntax, --help, leaks, paired tests)
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/agent-self-evolution/scripts/evolve_toolbelt.py" \
  validate-skill --skill-dir core/skills/agent-self-evolution --layer core --run-tests --json
```

### Exit Codes
- `0`: Audit/scaffold/validation succeeded with zero hard errors.
- `1`: Hard error found (broken script, invalid slug/path traversal, symlink violation, syntax/`--help` failure, leak detected, or failing paired test).
- `2`: Invalid CLI arguments.
