---
name: audio-dataset-prep
description: "Audio dataset prep CLI (--json): WAV export, filtering, PII scrub, anti-drift reels, gold merge, FunASR/Whisper/TTS JSONL split, and integrity gates."
---

# audio-dataset-prep

Zero-dependency Python 3 stdlib + `ffmpeg`/`ffprobe` CLI (`scripts/audio_dataset_prep.py`) for building anonymized, gold-labeled ASR and TTS fine-tuning datasets with fail-closed integrity checks. All paths are supplied via CLI flags with `os.lstat` symlink and `..` traversal rejection.

## Standard Pipeline SOP

1. **`export-wav`**: Convert raw audio into clean mono 16-bit PCM WAV (`--preset asr` for 16 kHz, `--preset tts` for 24 kHz) with anonymized IDs (`utt_00001.wav` or `spk_<role>_0001.wav`) and streaming SHA-256 content hashes.
2. **`filter`**: Gate by duration, RMS loudness, peak headroom, optional SNR, speaker allowlist/denylist, overlap exclusion, and exact audio SHA-256 deduplication.
3. **`scrub-pii`**: Redact emails, phones, IPv4 addresses, dates, POSIX/Windows paths, raw filenames, secret tokens, custom regex JSON rules, and lexicon terms. Drops raw path/date metadata keys and reports counts only (never logs matched raw values).
4. **`build-reel`**: Concatenate filtered WAVs into sample-accurate mono PCM before encoding `.m4a` listening reels (`--max-reel-min 20`, `--gap-ms 600`) with exact millisecond `review_manifest.json` and `ffprobe` drift verification.
5. **Parallel Multimodal Gold Refinement**: Split each reel into the `chunks_5min` windows recorded in `review_manifest.json`. Read each 5-minute window directly via `read_file` audio inspection in parallel batches, transcribing verbatim gold labels, marking `keep: true|false`, rejection `reason`, and optional `emotion`/`event` tags into `gold_reel_NNN.json`.
6. **`merge-gold`**: Validate 100% `utt_id` coverage (fail-closed unless `--allow-partial`), reject conflicts and unknown IDs, emit the gold master manifest plus formula-safe `review_queue.csv`, and report raw-vs-gold edit rate and corpus CER.
7. **`export-jsonl`**: Deterministically split train/val (`--val-ratio 0.15`, speaker-disjoint when `>= 2` speakers or SHA-256 hash-disjoint) into `funasr`, `whisper`, or `tts` JSONL (plus top-N `--ref-count 5` clearest reference prompt WAVs for TTS).
8. **`check-integrity`**: Run the fail-closed release gate before any training upload: mono PCM16 WAV headers, sample rate consistency, 1:1 JSONL-to-WAV existence (no orphans), **0** train/val SHA-256 overlap, **0** raw filename/date/PII/IP/path leaks, **0** symlinks, and **0** model weight files.

## CLI Recipes

Set `PREP="${POBBOT_ATOMS_DIR:-.}/core/skills/audio-dataset-prep/scripts/audio_dataset_prep.py"`.

```bash
# 1. Export clean WAVs (asr=16kHz | tts=24kHz)
python3 "$PREP" export-wav --input-dir <raw_dir> --out-dir <work>/01_wav \
  --preset asr --id-mode seq --anonymize-speaker --json

# 2. Filter quality, speaker policy, overlap, and exact SHA-256 duplicates
python3 "$PREP" filter --manifest <work>/01_wav/manifest.jsonl \
  --out-manifest <work>/02_filtered/manifest.jsonl \
  --dropped-manifest <work>/02_filtered/dropped.jsonl \
  --min-dur-ms 500 --max-dur-ms 30000 --min-rms-dbfs -45 --max-peak-dbfs -0.1 \
  --exclude-overlap --json

# 3. Scrub PII, dates, paths, filenames, IPs, custom patterns, and lexicon terms
python3 "$PREP" scrub-pii --manifest <work>/02_filtered/manifest.jsonl \
  --out-manifest <work>/03_clean/manifest.jsonl \
  --patterns-file <patterns.json> --lexicon-file <lexicon.txt> --json

# 4. Build anti-drift listening reels (.m4a + review_manifest.json)
python3 "$PREP" build-reel --manifest <work>/03_clean/manifest.jsonl \
  --audio-root <work>/01_wav --out-dir <work>/04_reels \
  --max-reel-min 20 --gap-ms 600 --drift-tolerance-ms 250 --json

# 5. Merge parallel gold_reel_*.json audits back into master + review_queue.csv
python3 "$PREP" merge-gold --manifest <work>/03_clean/manifest.jsonl \
  --gold <work>/05_gold --out-manifest <work>/05_gold/master.jsonl \
  --review-queue <work>/05_gold/review_queue.csv --json

# 6. Export disjoint train/val JSONL (funasr | whisper | tts)
python3 "$PREP" export-jsonl --manifest <work>/05_gold/master.jsonl \
  --audio-root <work>/01_wav --out-dir <work>/06_dataset_funasr \
  --format funasr --val-ratio 0.15 --split-by auto --json

python3 "$PREP" export-jsonl --manifest <work>/05_gold/master.jsonl \
  --audio-root <work>/01_wav --out-dir <work>/06_dataset_tts \
  --format tts --val-ratio 0.15 --ref-count 5 --json

# 7. Fail-closed dataset integrity gate
python3 "$PREP" check-integrity --dataset-dir <work>/06_dataset_funasr \
  --expected-sr 16000 --json
```

## Exit Codes

- `0`: `status: "pass"` (all checks succeeded).
- `1`: `status: "error"` (invalid input, missing binary, symlink/`..` traversal, schema conflict).
- `2`: `status: "fail"` (policy, drift, incomplete gold coverage, split leak, or integrity violation).
