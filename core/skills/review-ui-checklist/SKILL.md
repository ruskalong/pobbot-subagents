---
name: review-ui-checklist
description: "On-demand detailed UI review checklists, color tokens, 4px optical spacing, chart scales, marketing 4x gate, and CLI recipes for review-ui."
---

# UI & Visual Hierarchy Detailed Checklist (`review-ui-checklist`)

Load this skill **on demand** from `review-ui` after running the mandatory `visual-diff-qc` JSON pre-gate, whenever auditing deep multi-platform visuals, palette convergence, 4px optical spacing, charts, cold-user usability, 4x marketing composites, Canvas SPAs, iOS Simulator matrices, or burst frames.

## 1. Tri-Layer Evidence & Platform Toolbelt

**Mandatory Tri-Layer Evidence Rule**: NEVER judge UI quality from a layout-less text/accessibility snapshot alone. Collect (1) interactive structure tree, (2) measured layout geometry/computed styles, and (3) real rendered PNG screenshots inspected with `read_file` (prioritizing failing coordinates/anomalies flagged by `visual-diff-qc`).

### Web Pages — `agent-browser` (Preferred Default)
- Check availability first (`command -v agent-browser` or `PATH="$HOME/.local/bin:$PATH"`). If unavailable, run `npx -y agent-browser <cmd>` (or install `npm install -g agent-browser && agent-browser install` / `brew install agent-browser`).
- NEVER hand-write raw CDP / WebSocket boilerplate scripts when `agent-browser` can run the audit directly.
```bash
S=$(agent-browser session id --scope worktree --prefix ui-qa)
agent-browser --session "$S" set viewport 1440 900 && agent-browser --session "$S" open <url>
# 1) Interactive tree + 2) Layout geometry & computed styles
agent-browser --session "$S" snapshot -i
agent-browser --session "$S" eval "(() => ({ vw: innerWidth, sw: document.documentElement.scrollWidth, overflowX: document.documentElement.scrollWidth > innerWidth }))()"
agent-browser --session "$S" get box @e2 && agent-browser --session "$S" get styles @e2
# 3) Interactions & rendered PNG screenshots
agent-browser --session "$S" click @e2 && agent-browser --session "$S" drag @e3 @e4
agent-browser --session "$S" screenshot /tmp/ui-desktop-1440.png --full
agent-browser --session "$S" screenshot --annotate /tmp/ui-annotated.png
agent-browser --session "$S" set viewport 390 844 && agent-browser --session "$S" set media dark
agent-browser --session "$S" screenshot /tmp/ui-mobile-dark.png --full
agent-browser --session "$S" errors && agent-browser --session "$S" console && agent-browser --session "$S" a11y --json
agent-browser --session "$S" close
```
- Isolate state via `--session "$S"`, run `eval` (`getBoundingClientRect()` / `getComputedStyle()`) for overflow/alignment, use `diff screenshot --baseline <path>` for regressions, inspect flagged PNGs with `read_file`, and close the session.

### Native Desktop Apps (macOS / Windows / Linux) — `agent-desktop` & `cua-driver`
- Support both `agent-desktop` (background Rust CLI; check `command -v agent-desktop` / `PATH="$HOME/.local/bin:$PATH"`) and `cua-driver` (background accessibility tree + window capture without stealing focus).
```bash
agent-desktop list-windows --app "<App>"
agent-desktop snapshot --app "<App>" --skeleton -i --compact
agent-desktop get --property bounds @<snap_id>:e1
agent-desktop screenshot --app "<App>" /tmp/desktop-ui.png
```
- Combine accessibility/bounds geometry with real window PNG screenshots before signing off.

## 2. Core Visual & Color Audit Standards

### A. Low-Saturation Editorial Color Discipline
1. **Zero Neon Hex Sprawl**: Scan stylesheets and inline styles for scattered high-saturation hexes (raw Tailwind-600/700 bright greens, electric blues, harsh reds/yellows) or mixed visual languages across workspaces.
2. **Unified 5-Tone Token Sheet**: Converge onto one `:root` low-saturation editorial palette (`--tone-sage`, `--tone-slate`, `--tone-violet`, `--tone-ochre`, `--tone-rose`, each with soft `-bg` and `-bd` washes) plus 6 warm-neutral surface/ink tokens (`--bg-canvas`, `--paper`, `--paper-warm`, `--rule`, `--ink`, `--ink-secondary`, `--ink-muted`).
3. **Equal Visual Weight for Paired Entities**: Side-by-side comparison columns (e.g., Platform A vs. Platform B names/tags) share identical font size, weight, and pill geometry, differing only by restrained low-saturation hue — never pitch-black plain text on one side vs. faint grey bordered pills on the other.
4. **Max-1 Semantic Tint Per Table Row**: Auxiliary metadata (channels, geos, attribution chains, timestamps) stays neutral; reserve semantic color strictly for the single primary status or outcome column per row.

### B. Focal Scarcity, Chrome & Data-Visualization Clarity
1. **Single-Black-Anchor Rule**: Reserve solid dark fills (`#181817`) strictly for primary CTA buttons (and the single active crosshair timestamp pill on charts). Active sidebar items and filter tabs use soft warm-tinted elevated backgrounds (`#ecece6`) + dark ink.
2. **Chart Scale Separation (No Incomparable Single Y-Axis)**: NEVER plot metrics of wildly different magnitudes (impressions `8,500`, PV `120`, downloads `67`, paid orders `6`) on one shared Y-axis. Require **either**:
   - Multi-track pixel-aligned small multiples (shared X-axis & synchronized crosshair, dedicated Y-axis per family), AND
   - A dedicated Funnel / Rate (`%`) module where ratios share a comparable `0%-X%` axis.
3. **Inline Per-Dot Hover Callout Clarity**: Fixed top readout bars alone are NOT sufficient. Require every interactive line/trend chart to show at the hovered crosshair:
   - High-contrast dark date/time pill above the dashed crosshair line.
   - Highlighted white-ringed dot markers on every visible curve.
   - Individual color-coded white callout pills connected via thin leader lines to each dot, stating exact localized metric label + value (vertical collision-avoidance relaxation, left/right auto-flip, zero overlap/clipping).
4. **Pending / Incomplete Data Honesty**: Lagged external sources (e.g., 24-48h App Store settlement delay) MUST look distinct (muted tint, dashed right-tail curve, hollow rings, explicit pending pill such as `"待出账"` & subtitle cutoff note). FAIL any chart drawing an incomplete day as a solid cliff plunging to near-zero.
5. **Header & Panel Consistency**: Keep workspace-specific toggles out of the global sticky header; enforce unified panel heading typography (`h2.panel-title` + `.panel-sub`), consistent panel margins, and zero double-indented nested forms.

### C. Three-Law Optical Spacing Discipline (Anti-AI-Spacing Audit)
1. **4px Scale & Outside-In Hierarchy**: Enforce a strict **4px/4dp base grid** (`4 / 8 / 12 / 16 / 20 / 24 / 32`, rejecting scattered arbitrary values like `6 / 9 / 10 / 11 / 13 / 14 / 15 / 18` except hairline/micro `2px` title-to-subtitle coupling). Same level & kind = identical step; outside-in strictly decreasing (outer section > card padding > intra-group > micro gap).
2. **Proximity Principle (Group First, Space Second)**: Tight inside a group (`4-8px`), distinctly wider between sibling groups/sections (`20-32px`, `>= 2x-4x` ratio). Flag uniform `12px`/`16px` gaps where headers float equidistant from above and below.
3. **Effective Optical Spacing (Visible Edges, Not Code Tokens)**: Sum visible-edge whitespace in all 4 directions to catch:
   - Parent padding + child `contentPadding` / `margin` stacking.
   - Font `line-height` half-leading adding hidden `3-6px` above/below text.
   - Invisible `48dp` touch-target padding on `IconButton` / `Switch` / `TextButton` breaking optical alignment.
   - Nested corner radii (`R_outer ~ R_inner + padding`) and uneven top/bottom optical balance inside cards & modals.

### D. Contrast, Breakpoints & Interaction Ergonomics
1. **Light/Dark Contrast**: Catch white-on-white cards, low-contrast muted text, and invisible borders.
2. **Responsive Breakpoints**: Audit wide desktop (`1440px`), mid-width laptop (`1024-1180px`, folding 5-col KPI grids to 3 cols), and mobile (`375-390px` wrapping, truncation, `>= 44pt` tap targets, keyboard dismissal).

### E. Cold-User 3-Second Usability & Zero-Jargon Gate (Mandatory Veto)
Visual polish NEVER overrides broken usability. Any failure forces `FAIL` or `REVISE`:
1. **Above-the-Fold Primary Action (3-Second Discovery)**: Non-technical user spots the single primary action within 3 seconds without scrolling or completing a prerequisite form.
2. **Zero Internal / Engineering Jargon**: User-facing copy must NOT leak terms like `JSON`, `Schema`, `API`, `RPC`, `SQLite`, `AST`, engine names (`CoreML`), internal types, or dev-ops phrasing (`"回归重测"` / `"解析词单"`) outside an explicitly collapsed `Advanced / Developer` drawer.
3. **Progressive Disclosure & Empty-State Hiding**: Keep default visible controls minimal (`<= 4-5` on focused panels/dialogs). Auto-hide zero-count lists/logs/histories and tuck power-user toggles under `Advanced`.
4. **One-Shot Over Forced Multi-Step Wizard**: Reject multi-step engineering wizards (`1. Prepare -> 2. Parse/Import -> 3. Run -> 4. Confirm`) when `1 input + 1 button -> immediate result` works.

### F. Marketing Visuals & Hardware Screen-Composite 4x Magnification Gate
Crop and inspect at **4x magnification**. Any hit forces `FAIL` / `REVISE`:
1. Pure black, blank, or placeholder empty screen.
2. Screen composite clipping inner metal bezels or showing perspective drift.
3. Hard 90-degree rectangular black box cutting across a rear-facing or angled device.
4. Visible background feathering seams or color-banding discontinuities.
5. Orphaned headline words, awkward hyphen/bracket line breaks, or exposed engineering abbreviations.
6. Cross-locale mixing (e.g., English UI or mixed-language status bar inside a Chinese localized visual).

### G. Hi-Bit Web Canvas & Multi-Viewport SPA Gate
1. **Static Meta & Bundle Gate**:
   `python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/game-web-qa-kit/scripts/web_visual_qa.py" check-static-meta --dist ./dist --max-gzip-kb 250 --fail-on-violation --json`
   (Checks `1200x630` OG & `180x180` touch-icon, CSP hygiene, `< 250 KB` gzipped bundle.)
2. **Multi-Viewport SPA Visual & Runtime Audit**:
   `python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/game-web-qa-kit/scripts/web_visual_qa.py" audit --dist ./dist --routes / --viewports 1440x900,1024x768,390x844 --out-dir /tmp/web-qa --fail-on-violation --json`
   (Checks `contact_strip.png`, zero console/page/MIME errors, non-blank canvas, pill-height jitter `<= 2px`, mobile `.bottom-dock` containment.)
3. **Pixel Contrast & Declarative Z-Order**:
   `python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/game-pixel-kit/scripts/pixel_audit.py" palette-contrast --file src/render/palettes/palette.ts --min-ratio 4.5 --fail-on-violation --json`
   `python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/game-pixel-kit/scripts/pixel_audit.py" layer-order --file src/render/layers.ts --render-dir src/render --fail-on-violation --json`

### H. iOS Simulator Matrix & Burst-Frame Pre-Gate
- **iOS Simulator Matrix**:
  `python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/ios-visual-matrix/scripts/ios_sim_matrix.py" --app-bundle-id <id> --appearances light,dark --out-dir /tmp/sim-matrix --shutdown --json` (preview with `--dry-run`).
- **Burst-Frame Pre-Gate (`ui-burst-forensics`)**:
  `python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/ui-burst-forensics/scripts/ui_burst_probe.py" analyze --frames-dir <dir> --fail-on-violation --json`
  If `verdict == "pass"`, consume 0 vision tokens; if `verdict == "fail"`, inspect only `anomaly_keyframes`.

## 3. Unified Token Sheet Output Template
When color sprawl is found, output a copy-ready `:root` block covering the 5 semantic tones (`--tone-{sage,slate,violet,ochre,rose}` + `-bg`/`-bd` washes) and 6 warm neutrals (`--bg-canvas`, `--paper`, `--paper-warm`, `--rule`, `--ink`, `--ink-secondary`, `--ink-muted`) alongside a `Legacy Hex -> Token` replacement table.
