---
name: ui-burst-forensics
description: "Zero-dependency PNG burst forensics CLI (--json): detects transient blank/white-screen flashes, vertical scroll oscillation reversals, and diff bounding boxes."
---

# ui-burst-forensics

Zero-dependency Python 3 CLI (`scripts/ui_burst_probe.py`) for fast, deterministic inspection of ordered PNG screenshot bursts (`frame_0000.png .. frame_NNNN.png`) from any platform (iOS simulators, Web CDP/Playwright, Android `adb`, or desktop capture drivers).

It replaces multi-turn manual inspection of 15–30 burst frames with structured `--json` telemetry in `< 300ms` and **0 multimodal LLM vision tokens** on passing runs. When `verdict == "fail"`, it selects at most **3** `anomaly_keyframes` so reviewers only open the worst flash frame and/or peak oscillation reversal pair.

## Distinct Scope vs Sibling Visual Skills

- `ios-visual-matrix`: static device/locale grid capture and layout audits.
- `video-qc-kit`: MP4/container probing, EBU R128 loudness, contact sheets, and audio slicing.
- `ui-burst-forensics`: ordered N-frame PNG burst dynamics — blank flashes, vertical scroll shift/oscillation, direction reversals, and consecutive pixel-diff bounding boxes.

## CLI Invocation

```bash
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/ui-burst-forensics/scripts/ui_burst_probe.py" analyze \
  --frames-dir <dir> \
  [--roi 0.06,0.16,0.94,0.78] \
  [--max-reversals 0] \
  [--min-ink-ratio 0.004] \
  [--max-ink-drop 0.80] \
  [--min-shift-px 2.0] \
  [--max-shift-px 160] \
  [--min-corr 0.25] \
  [--max-dim 640] \
  [--decoder auto|stdlib|sips|pil] \
  [--fail-on-violation] \
  --json
```

### Decoder Backends (`--decoder auto`)

1. Optional Pillow (`pil`) accelerator when installed.
2. macOS built-in `sips` parallel BMP downsampler for large high-DPI captures.
3. Built-in pure-Python stdlib PNG decoder (`zlib` + `struct`) supporting 8-bit non-interlaced color types `0`, `2`, `3`, `4`, `6` and all 5 scanline filters (`0–4`) with zero third-party packages.

### Core Checks

1. **Transient Blank / White-Screen Flash Detector**: Inside `--roi` (default `0.06,0.16,0.94,0.78` to exclude status bars and bottom composers), computes dominant background luma, foreground `ink_ratio`, and grayscale variance. Flags any frame where `ink_ratio < min_ink_ratio` or fractional drop relative to median non-blank `ink_ratio` is `>= max_ink_drop`.
2. **1D Row-Gradient Cross-Correlation & Oscillation Detector**: Computes horizontal row projections of vertical luminance gradients inside `--roi`, searches vertical shifts in ascending `|dy|` order with a minimum overlap window, and measures `dy_series_px`, `max_abs_dy_px`, `net_dy_px`, `peak_to_peak_y_px`, and `direction_reversals` (`+ <-> -` sign flips exceeding `--min-shift-px` with correlation `>= min_corr`). Flat/blank frames never fabricate bogus reversals.
3. **Pixel-Diff Bounding Boxes**: Content-hash deduplicates (`blake2b`) identical consecutive frames and emits native-pixel `[x0, y0, x1, y1]` `diff_bbox` and `diff_ratio` for changed pairs.
4. **Token-Frugal Anomaly Keyframes**: Emits `[]` when `verdict == "pass"`, and at most 3 unique frame paths when `verdict == "fail"` (worst blank-flash frame plus peak oscillation reversal pair).

## Output Schema Highlights (`--json`)

- `status` / `verdict`: `"pass"`, `"fail"`, or `"error"`.
- `command`, `frames_dir`, `decoder_used`, `frame_count`, `unique_frame_count`, `native_size`, `working_size`, `roi_norm`, `roi_px`, `elapsed_ms`.
- `metrics`: `baseline_ink_ratio`, `min_ink_ratio`, `max_ink_ratio`, `dy_series_px[]`, `max_abs_dy_px`, `net_dy_px`, `peak_to_peak_y_px`, `direction_reversals`, `reversal_transitions[]`, `changed_pairs`.
- `blank_flash_frames[]`: `index`, `frame`, `path`, `ink_ratio`, `drop_ratio`, `luma_variance`, `dominant_bg_rgb`, `reason`.
- `transitions[]`: `from_index`, `to_index`, `from_frame`, `to_frame`, `dy_px`, `correlation`, `low_correlation`, `low_signal`, `identical`, `diff_ratio`, `diff_bbox`.
- `anomaly_keyframes[]`: `0` paths on pass; `1–3` paths on fail.
- `violations[]`: `code`, `count`, `message`.

## Exit Codes

- `0`: Clean `pass`, or policy violation reported without `--fail-on-violation`.
- `1`: Fail-closed error (missing/empty/symlink directory, symlink frame, `..` traversal, unreadable/corrupt/oversized PNG, mismatched dimensions, invalid flags).
- `2`: Violation detected while `--fail-on-violation` is set.

## Candidate Agent Bindings

Suggested `core/manifest.json` binding for `team-build`:
`{"ui-burst-forensics": ["data-perf", "qa-game-e2e", "review-ui"]}`
