---
name: visual-diff-qc
description: "Deterministic stdlib --json CLI for pixel/alpha/grid/OLED QC, crop bounds, HUD occlusion, WCAG contrast, diff bboxes, and session replay."
---

# visual-diff-qc

Zero-dependency Python 3 stdlib CLI (`scripts/visual_diff_qc.py`, with `scripts/run.py` retained for 100% backward compatibility) that replaces repeated full-image visual eyeballing and ad-hoc log/command probing with deterministic `--json` PASS/FAIL gates.

- **Mandatory Invocation Protocol (CLI First, Local Crop Second)**: **MUST** run `scripts/visual_diff_qc.py ... --json` **BEFORE** reading any raw screenshot or initiating UI review. **ONLY** read local cropped regions listed in `failing_crops` (`[{x, y, w, h, reason}]`) when structured assertions fail (`status == "fail"`). Never bulk-load passing screenshots into vision context.
- **6 Required Gate Capabilities**:
  1. **Crop / viewport out-of-bounds** (`viewport_overflow` with `overflow_sides` & exact `overflow_px`, `safe_margin_violation`, `safe_margin_intrusion`).
  2. **Transparency / alpha channel** (PNG RGBA, grayscale+alpha, indexed `PLTE+tRNS`, RGB/gray `tRNS`, clean RGB/BMP reporting; `alpha_bbox`, `edge_bleed_ratio`, `transparent_border_pixels`, flood-filled `interior_alpha_holes`).
  3. **Pixel grid alignment** (`--grid-step N` for both `inspect` content bbox/dimensions and `layout` node coordinates/dimensions).
  4. **Contrast** (WCAG 2.1 `contrast` CLI + `inspect --min-contrast` global & per-`--region` low-contrast button/text detection).
  5. **HUD occlusion zones** (`layout --hud-rect` / `--playable-rect` + `role:"hud"` / `tags:["hud"]` node occlusion overlap bounding boxes in `hud_occlusions`).
  6. **Diff coordinate bounding boxes** (`diff` emits 8-connected tight `diff_bboxes: [{x, y, w, h, changed_pixels, reason}]` and populates `failing_crops` when failing).
- **Security & Hygiene**: Pure stdlib (no Pillow/NumPy), fail-closed on symlinks / `..` traversal / FIFOs / invalid flags / corrupt files, never uses `shell=True`, and redacts `$HOME` prefixes and secrets from all output.

## 1. Standard Entrypoint & Subcommands

```bash
SCRIPT="${VISUAL_DIFF_QC_SCRIPT:-${POBBOT_ATOMS_DIR:-.}/core/skills/visual-diff-qc/scripts/visual_diff_qc.py}"

# 1. inspect: size, safe margins, alpha channel, grid alignment, blank/duplicate frames, global & region contrast
python3 "$SCRIPT" inspect --target ./shots/ --glob "*.png" \
  --expect-size 390x844 --safe-margin 48,16,34,16 --flag-duplicates \
  --check-alpha --expect-opaque-bg --forbid-alpha-holes --max-transparent-ratio 0.0 \
  --grid-step 4 --min-contrast 4.5 --region "selected_btn:10,10,120,40" --json

# For transparent sprites / pixel-art assets:
python3 "$SCRIPT" inspect --target ./sprite.png \
  --require-alpha --forbid-alpha-holes --grid-step 8 --json

# 2. layout & modal-stack: viewport overflow, safe margins, grid alignment, HUD occlusion, modal/popover stack overlap & right-edge clipping
python3 "$SCRIPT" layout --input ./layout_snapshot.json \
  --viewport 390x844 --safe-margin 48,16,34,16 --grid-step 4 \
  --hud-rect 0,0,390,48 --playable-rect 0,48,390,740 \
  --min-touch-px 44 --require-label "Settings" --min-confidence 0.5 --flag-ellipsis --check-modal-stack --json

python3 "$SCRIPT" modal-stack --input ./visible_overlays.json --viewport 1280x800 --json

# 3. diff: baseline vs candidate pixel delta, RMSE/PSNR, ignore rects, tight diff_bboxes & failing_crops
python3 "$SCRIPT" diff --baseline before.png --candidate after.png \
  --ignore-rect 0,0,390,48 --max-diff-ratio 0.01 --sample-step 1 --grid 4 --json

# 4. contrast: WCAG 2.1 contrast ratio for --fg/--bg, --pairs-file JSON, or multi-theme --css-theme-matrix CSS
python3 "$SCRIPT" contrast --fg "#111827" --bg "#ffffff" --min-ratio 4.5 --json
python3 "$SCRIPT" contrast --pairs-file ./palette_pairs.json --min-ratio 4.5 --json
python3 "$SCRIPT" contrast --css-theme-matrix ./base.css ./themes.css --min-ratio 4.5 --json

# 5. replay: offline audit of JSONL/JSON session logs (tool_calls, attachments, Antigravity media images, duplicates)
python3 "$SCRIPT" replay --input ./transcript.jsonl --max-duplicate-images 0 --json

# Pass-through legacy subcommands (also available directly via scripts/run.py)
python3 "$SCRIPT" probe --log ./test.log --default-error-rules --require "TEST SUCCEEDED" --json
python3 "$SCRIPT" suite --config ./qc_suite.json --json
```

## 2. New Flags Summary

- `inspect`: `--check-alpha`, `--require-alpha`, `--expect-opaque-bg`, `--max-transparent-ratio <0..1>`, `--forbid-alpha-holes`, `--grid-step <N>=1` (plus region-level `low_region_contrast` under `--min-contrast` + `--region`).
- `layout` & `modal-stack`: `--grid-step <N>=1`, `--hud-rect x,y,w,h` (repeatable), `--playable-rect x,y,w,h` (repeatable), `--check-modal-stack`; `modal-stack --input <json> [--viewport WxH]` flags `>= 2` overlapping independent modals/popovers (`modal_stack_overlap`) and overlay viewport clipping (`modal_viewport_overflow`).
- `contrast`: `--css-theme-matrix <css-file...>` (with optional repeatable `--qr-selector <selector>`) parses `:root`, `[data-theme="dark"]`, `[data-ui-theme="..."]`, and `@media (prefers-color-scheme: dark)` custom properties, checks semantic fg/bg pairs, flags undefined `var(--...)` references (`undefined_css_var`), and enforces light-surface contrast on QR frame selectors (`.qr-frame`, `.qr-code`, `.qr-box`, `[data-qr-frame]`, custom `--qr-selector`, and legacy `.pob-qr-frame` → `qr_frame_light_surface_violation`) with exit `2` on `< 4.5:1`.
- `diff`: outputs tight 8-connected `diff_bboxes: [{x, y, w, h, changed_pixels, reason}]` alongside `changed_bbox`, `top_hotspots`, `diff_ratio`, and `failing_crops`.

## 3. Backward Compatibility

- `scripts/visual_diff_qc.py` is the canonical unified entrypoint and reuses `scripts/run.py` internally.
- `scripts/run.py` remains untouched and 100% compatible with existing callers, suites, and unit tests.

## 4. Exit Codes & Output Contract

- `0`: `status == "pass"` (all QC checks passed; `failing_crops: []`).
- `1`: Fail-closed operational/input/flag/security error (`status == "error"`, `error_code` set: `E_SYMLINK`, `E_PATH_TRAVERSAL`, `E_NOT_FOUND`, `E_IMAGE_DECODE`, `E_INVALID_JSON`, `E_INVALID_ARGS`, `E_FILE_TOO_LARGE`, `E_CMD_TIMEOUT`).
- `2`: Valid input evaluated cleanly with one or more QC assertions failing (`status == "fail"`, `violations_count > 0`, structured `violations`, and `failing_crops: [{x, y, w, h, reason}]` for targeted crop re-inspection).
