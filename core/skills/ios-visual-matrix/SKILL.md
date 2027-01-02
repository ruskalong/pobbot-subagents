---
name: ios-visual-matrix
description: "Capture iOS simulator screenshot matrices and profile apps with xcrun xctrace flame summaries, hang thresholds, and JSON reports."
---

# iOS Visual Matrix

Zero-PII iOS simulator screenshot matrix runner and Apple `xcrun xctrace` profiler (Python 3 stdlib only; optional Pillow acceleration for image checks).

## Screenshot Matrix (`scripts/ios_sim_matrix.py`)

```sh
python3 scripts/ios_sim_matrix.py --dry-run --json
python3 scripts/ios_sim_matrix.py --form-factors phone,ipad-landscape,ipad-split --appearances light,dark --dry-run --json
python3 scripts/ios_sim_matrix.py --app-bundle-id com.example.app --form-factors phone,ipad-landscape,ipad-split --appearances light,dark --out-dir /tmp/sim-matrix --shutdown --json
```

- Presets (`--form-factors`): `phone` (`393x852@3x`), `ipad-landscape` (`1366x1024@2x`), `ipad-split` (`ipad-split-half` `1/2` `678x1024`, `ipad-split-third` `1/3` `438x1024`).
- Outputs: PNG per cell + JSON (`devices_discovered`, `form_factors`, `expanded_presets`, `matrix_count`, `matrix_plan`, `bounds_check_manifest`, `frame_check`, `shutdown_udids`, `summary`). Exits `0` pass, `1` error/blank frame, `2` invalid preset/appearance.

## xctrace Profiling & Flame Summary (`scripts/ios_xctrace_profile.py`)

```sh
# Parse exported xctrace XML (resolves <frame id/ref> deduplication)
python3 scripts/ios_xctrace_profile.py parse --xml /path/to/xctrace-export.xml --max-hangs 0 --max-main-thread-pct 55 --top 10 --json

# Preview live command plan (zero simulator required)
python3 scripts/ios_xctrace_profile.py record --pid 12345 --preset rapid-session-switch --dry-run --json

# Record live, export XML tables, summarize top frames, delete temp .trace (add --keep-trace to retain)
python3 scripts/ios_xctrace_profile.py record --pid 12345 --preset typing-scroll --duration 12 --max-hangs 0 --max-main-thread-pct 55 --json
```

- Presets (`--preset`): `typing-scroll` (`12s`), `attachment-burst` (`15s`), `rapid-session-switch` (`12s`), `custom` (`12s`) — all default to `Time Profiler` with `--duration`/`--template`/`--device` overrides.
- Outputs: JSON (`ok`, `potential_hangs`, `hang_risks`, `main_thread_ms`, `sample_duration_ms`, `main_thread_pct`, `wall_span_ms`, `total_samples`, `top_frames[{symbol,self_ms,weight_ms,pct}]`, `violations`).
- Exit codes: `0` pass, `1` runtime/XML/security error, `2` policy violation (`potential_hangs > max_hangs` or `main_thread_pct > max_main_thread_pct`).
