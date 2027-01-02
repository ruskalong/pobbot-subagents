#!/usr/bin/env python3
"""Deterministic stdlib CLI for preparing, scrubbing, auditing, and exporting audio datasets."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import wave
from pathlib import Path
from typing import Any, Iterator

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_VIOLATION = 2

CHUNK_BYTES = 65536
PRESET_SAMPLE_RATES = {"asr": 16000, "tts": 24000}
DEFAULT_EXTENSIONS = (".wav", ".m4a", ".mp3", ".flac", ".ogg", ".aac", ".opus")
FORBIDDEN_WEIGHT_EXTS = frozenset(
    {
        ".bin",
        ".pt",
        ".pth",
        ".safetensors",
        ".onnx",
        ".gguf",
        ".ckpt",
        ".mlmodel",
        ".mlpackage",
        ".h5",
        ".pb",
        ".tflite",
        ".mnn",
        ".engine",
        ".model",
    }
)
FORBIDDEN_METADATA_FIELDS = frozenset(
    {
        "raw_path",
        "source_path",
        "orig_path",
        "file_path",
        "source_filename",
        "orig_filename",
        "raw_filename",
        "recording_date",
        "recorded_at",
    }
)
FUNASR_TAG_RE = re.compile(r"^(?:<\|[^|>]{1,24}\|>)+")
SAFE_ROLE_RE = re.compile(r"[^a-z0-9]+")
SAFE_REL_AUDIO_RE = re.compile(r"^[A-Za-z0-9_./-]+\.wav$")
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

# Compiled privacy/leak detectors (pattern-only; zero literal sample PII or IPs).
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(
    r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.])"
)
_DATE_RE = re.compile(
    r"(?<!\d)(?:(?:19|20)\d{2}[-/](?:0[1-9]|1[0-2])[-/](?:0[1-9]|[12]\d|3[01])"
    r"|(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])"
    r"|(?:19|20)\d{2}\u5e74\d{1,2}\u6708\d{1,2}\u65e5)(?!\d)"
)
_UNIX_PATH_RE = re.compile(r"(?<![A-Za-z0-9_:])/(?:[A-Za-z0-9_.-]+/){2,}[A-Za-z0-9_.-]+")
_WIN_PATH_RE = re.compile(r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\s]+\\)*[^\\/:*?\"<>|\s]+")
_FILENAME_RE = re.compile(
    r"\b[A-Za-z0-9_.-]+\.(?:wav|m4a|mp3|flac|ogg|aac|opus|jsonl|json|csv|txt|pdf|docx|png|jpg|jpeg|mp4|mov|log|md|sqlite|db)\b",
    re.IGNORECASE,
)
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?)?\d{3,4}[\s.-]?\d{4}(?!\d)"
)
_SECRET_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AIza[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})\b"
)


class PrepError(RuntimeError):
    """Fail-closed operational, schema, or path-security error (exit 1)."""


class PolicyViolationError(RuntimeError):
    """Policy, coverage, drift, or dataset-integrity violation (exit 2)."""


def _has_traversal(raw: str) -> bool:
    if not raw or "\x00" in raw:
        return True
    parts = Path(raw).parts
    return any(p == ".." for p in parts)


_OS_ROOT_ALIASES = ("/var", "/tmp", "/etc")


def _normalize_os_root_alias(path: Path) -> Path:
    """Resolve macOS standard top-level /var, /tmp, /etc aliases to /private/* only."""
    if sys.platform != "darwin" or not path.is_absolute():
        return path
    s = str(path)
    for alias in _OS_ROOT_ALIASES:
        if s == alias or s.startswith(alias + "/"):
            priv = Path("/private" + alias)
            if priv.exists() and Path(alias).is_symlink():
                return Path("/private" + s)
    return path


def _check_no_symlink_components(path: Path) -> None:
    """Walk every existing prefix of path using os.lstat and reject symlinks."""
    normalized = _normalize_os_root_alias(path)
    if normalized.is_absolute():
        cur = Path(normalized.anchor)
        rel_parts = normalized.parts[1:]
    else:
        cur = Path.cwd()
        rel_parts = normalized.parts
    for part in rel_parts:
        if not part or part == ".":
            continue
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            # Remaining suffix does not exist yet (e.g., output target).
            break
        except OSError as exc:
            raise PrepError(f"Unable to stat path component: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise PrepError(f"Symlink component rejected: {cur.name}")


def safe_path(
    raw: str,
    *,
    base_dir: Path | None = None,
    must_exist: bool = False,
    expect_file: bool = False,
    expect_dir: bool = False,
) -> Path:
    """Validate path against NUL bytes, '..' traversal, symlinks, and base escape."""
    if _has_traversal(raw):
        raise PrepError("Invalid path: empty, NUL byte, or '..' traversal rejected.")
    p = Path(raw)
    if base_dir is not None and not p.is_absolute():
        candidate = base_dir / p
    else:
        candidate = p
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate
    _check_no_symlink_components(candidate)
    resolved = candidate.resolve(strict=False)
    if base_dir is not None:
        base_resolved = base_dir.resolve(strict=False)
        if resolved != base_resolved and base_resolved not in resolved.parents:
            raise PrepError("Path escapes allowed base directory.")
    if must_exist:
        try:
            st = os.lstat(resolved)
        except OSError as exc:
            raise PrepError(f"Required path missing or unreadable: {resolved.name}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise PrepError(f"Symlink rejected: {resolved.name}")
        if expect_file and not stat.S_ISREG(st.st_mode):
            raise PrepError(f"Expected regular file: {resolved.name}")
        if expect_dir and not stat.S_ISDIR(st.st_mode):
            raise PrepError(f"Expected directory: {resolved.name}")
    return resolved


def ensure_safe_dir(raw_or_path: str | Path) -> Path:
    raw = str(raw_or_path)
    p = safe_path(raw)
    p.mkdir(parents=True, exist_ok=True)
    _check_no_symlink_components(p)
    return p


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def atomic_write_text(path: Path, text: str) -> None:
    ensure_safe_dir(path.parent)
    if path.exists() and path.is_symlink():
        raise PrepError(f"Refusing to overwrite symlink: {path.name}")
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".part", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    payload = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    atomic_write_text(path, payload)


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for idx, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise PrepError(f"Invalid JSONL at line {idx} in {path.name}: {exc.msg}") from exc
            if not isinstance(obj, dict):
                raise PrepError(f"Expected JSON object at line {idx} in {path.name}")
            rows.append(obj)
    return rows


def require_binary(name: str) -> str:
    found = shutil.which(name)
    if not found:
        raise PrepError(f"Required binary '{name}' not found in PATH.")
    return found


def run_tool(args: list[str], *, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            shell=False,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise PrepError(f"External command timed out after {timeout}s.") from exc
    except OSError as exc:
        raise PrepError(f"Failed to execute external command: {exc}") from exc
    if proc.returncode != 0:
        err_tail = (proc.stderr or proc.stdout or "").strip().splitlines()
        msg = err_tail[-1] if err_tail else f"exit {proc.returncode}"
        raise PrepError(f"External command failed: {msg}")
    return proc


def inspect_wav(path: Path) -> dict[str, Any]:
    """Read PCM WAV header and compute exact duration, RMS dBFS, and peak dBFS."""
    try:
        with wave.open(str(path), "rb") as wf:
            channels = wf.getnchannels()
            sample_width = wf.getsampwidth()
            sample_rate = wf.getframerate()
            num_frames = wf.getnframes()
            if channels <= 0 or sample_rate <= 0:
                raise PrepError(f"Invalid WAV parameters in {path.name}")
            sum_sq = 0.0
            total_samples = 0
            peak_int = 0
            while True:
                data = wf.readframes(16384)
                if not data:
                    break
                if sample_width == 2:
                    count = len(data) // 2
                    samples = struct.unpack(f"<{count}h", data[: count * 2])
                    for s in samples:
                        abs_s = -s if s < 0 else s
                        if abs_s > peak_int:
                            peak_int = abs_s
                        sum_sq += float(s) * float(s)
                    total_samples += count
                elif sample_width == 1:
                    for b in data:
                        s = b - 128
                        abs_s = -s if s < 0 else s
                        if abs_s > peak_int:
                            peak_int = abs_s
                        sum_sq += float(s) * float(s)
                    total_samples += len(data)
                else:
                    total_samples += len(data) // max(1, sample_width)
    except wave.Error as exc:
        raise PrepError(f"Corrupt or non-PCM WAV {path.name}: {exc}") from exc

    duration_ms = int(round((num_frames / float(sample_rate)) * 1000.0))
    full_scale = 32768.0 if sample_width == 2 else 128.0
    if total_samples > 0 and sample_width in (1, 2):
        rms = math.sqrt(sum_sq / float(total_samples)) / full_scale
        peak = float(peak_int) / full_scale
    else:
        rms = 0.0
        peak = 0.0
    rms_dbfs = round(20.0 * math.log10(max(rms, 1e-6)), 2)
    peak_dbfs = round(20.0 * math.log10(max(peak, 1e-6)), 2)
    return {
        "channels": channels,
        "sample_width": sample_width,
        "sample_rate": sample_rate,
        "num_frames": num_frames,
        "duration_ms": duration_ms,
        "rms_dbfs": rms_dbfs,
        "peak_dbfs": peak_dbfs,
    }


def _sanitize_role(raw: str) -> str:
    cleaned = SAFE_ROLE_RE.sub("", (raw or "").strip().lower())
    return cleaned[:24] if cleaned else "unknown"


def _load_input_records(manifest_path: Path) -> list[dict[str, Any]]:
    suffix = manifest_path.suffix.lower()
    if suffix == ".jsonl":
        return read_jsonl(manifest_path)
    if suffix == ".csv":
        with manifest_path.open("r", encoding="utf-8", newline="") as fh:
            return [dict(row) for row in csv.DictReader(fh)]
    raise PrepError("Input manifest must be .jsonl or .csv")


def _parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "y")
    return False


def _walk_audio_files(input_dir: Path, extensions: set[str]) -> list[Path]:
    files: list[Path] = []
    for root, dirnames, filenames in os.walk(input_dir, followlinks=False):
        root_p = Path(root)
        dirnames.sort()
        filenames.sort()
        for dname in dirnames:
            dp = root_p / dname
            if stat.S_ISLNK(os.lstat(dp).st_mode):
                raise PrepError(f"Symlink directory rejected: {dname}")
        for fname in filenames:
            fp = root_p / fname
            st = os.lstat(fp)
            if stat.S_ISLNK(st.st_mode):
                raise PrepError(f"Symlink file rejected: {fname}")
            if stat.S_ISREG(st.st_mode) and fp.suffix.lower() in extensions:
                files.append(fp)
    return files


def cmd_export_wav(args: argparse.Namespace) -> dict[str, Any]:
    if bool(args.input_dir) == bool(args.manifest):
        raise PrepError("Provide exactly one of --input-dir or --manifest.")
    sample_rate = args.sample_rate if args.sample_rate is not None else PRESET_SAMPLE_RATES[args.preset]
    if sample_rate < 8000 or sample_rate > 48000:
        raise PrepError("--sample-rate must be between 8000 and 48000.")

    out_dir = ensure_safe_dir(args.out_dir)
    wavs_dir = ensure_safe_dir(out_dir / "wavs")
    out_manifest = safe_path(args.out_manifest) if args.out_manifest else out_dir / "manifest.jsonl"
    exts = {e.strip().lower() if e.strip().startswith(".") else f".{e.strip().lower()}" for e in args.extensions.split(",") if e.strip()}

    items: list[dict[str, Any]] = []
    if args.input_dir:
        in_dir = safe_path(args.input_dir, must_exist=True, expect_dir=True)
        for fp in _walk_audio_files(in_dir, exts):
            items.append({"source": fp, "speaker": "unknown", "text": "", "overlap": False})
    else:
        m_path = safe_path(args.manifest, must_exist=True, expect_file=True)
        raw_rows = _load_input_records(m_path)
        for row in raw_rows:
            src_raw = str(row.get("path") or row.get("audio") or row.get("source_path") or "").strip()
            if not src_raw:
                raise PrepError("Manifest row missing path/audio/source_path.")
            src_p = safe_path(src_raw, base_dir=m_path.parent if not Path(src_raw).is_absolute() else None, must_exist=True, expect_file=True)
            items.append(
                {
                    "source": src_p,
                    "speaker": str(row.get("speaker") or row.get("role") or "unknown").strip(),
                    "text": str(row.get("text") or row.get("transcript") or ""),
                    "overlap": _parse_bool(row.get("overlap", False)),
                    "snr_db": row.get("snr_db"),
                }
            )

    ffmpeg = require_binary("ffmpeg")
    speaker_map: dict[str, str] = {}
    speaker_seq: dict[str, int] = {}
    emitted: list[dict[str, Any]] = []

    for idx, item in enumerate(items, start=1):
        src_p: Path = item["source"]
        raw_spk = item["speaker"] or "unknown"
        if args.anonymize_speaker:
            if raw_spk not in speaker_map:
                speaker_map[raw_spk] = f"spk_{len(speaker_map) + 1:02d}"
            speaker = speaker_map[raw_spk]
        else:
            speaker = _sanitize_role(raw_spk)

        if args.id_mode == "speaker":
            speaker_seq[speaker] = speaker_seq.get(speaker, 0) + 1
            utt_id = f"spk_{speaker}_{speaker_seq[speaker]:04d}"
        else:
            utt_id = f"utt_{idx:05d}"

        rel_wav = f"wavs/{utt_id}.wav"
        dst_p = wavs_dir / f"{utt_id}.wav"
        run_tool(
            [
                ffmpeg,
                "-nostdin",
                "-hide_banner",
                "-loglevel",
                "error",
                "-y",
                "-i",
                str(src_p),
                "-vn",
                "-ac",
                "1",
                "-ar",
                str(sample_rate),
                "-sample_fmt",
                "s16",
                "-c:a",
                "pcm_s16le",
                str(dst_p),
            ]
        )
        metrics = inspect_wav(dst_p)
        rec: dict[str, Any] = {
            "utt_id": utt_id,
            "wav": rel_wav,
            "speaker": speaker,
            "text": item["text"],
            "duration_ms": metrics["duration_ms"],
            "sample_rate": metrics["sample_rate"],
            "channels": metrics["channels"],
            "rms_dbfs": metrics["rms_dbfs"],
            "peak_dbfs": metrics["peak_dbfs"],
            "overlap": item["overlap"],
            "audio_sha256": sha256_file(dst_p),
            "source_sha256": sha256_file(src_p),
        }
        if item.get("snr_db") is not None and str(item.get("snr_db")).strip() != "":
            rec["snr_db"] = float(item["snr_db"])
        emitted.append(rec)

    write_jsonl(out_manifest, emitted)
    return {
        "status": "pass",
        "command": "export-wav",
        "preset": args.preset,
        "sample_rate": sample_rate,
        "id_mode": args.id_mode,
        "exported_count": len(emitted),
        "failed_count": 0,
        "out_dir": str(out_dir),
        "out_manifest": str(out_manifest),
        "errors": [],
    }


def _parse_csv_set(raw: str | None) -> set[str]:
    if not raw:
        return set()
    return {part.strip() for part in raw.split(",") if part.strip()}


def cmd_filter(args: argparse.Namespace) -> dict[str, Any]:
    in_manifest = safe_path(args.manifest, must_exist=True, expect_file=True)
    out_manifest = safe_path(args.out_manifest)
    dropped_manifest = safe_path(args.dropped_manifest) if args.dropped_manifest else None

    allow_spk = _parse_csv_set(args.allow_speakers)
    deny_spk = _parse_csv_set(args.deny_speakers)
    dedup_enabled = not args.no_dedup

    rows = read_jsonl(in_manifest)
    kept: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    reasons: dict[str, int] = {}
    seen_sha: set[str] = set()

    def _drop(row: dict[str, Any], reason: str) -> None:
        reasons[reason] = reasons.get(reason, 0) + 1
        if dropped_manifest is not None:
            item = dict(row)
            item["drop_reason"] = reason
            dropped.append(item)

    for row in rows:
        speaker = str(row.get("speaker") or "unknown").strip()
        dur_ms = int(row.get("duration_ms", 0))
        rms_dbfs = row.get("rms_dbfs")
        peak_dbfs = row.get("peak_dbfs")
        snr_db = row.get("snr_db")
        overlap = _parse_bool(row.get("overlap", False))
        sha = str(row.get("audio_sha256") or "").strip()

        if args.exclude_overlap and overlap:
            _drop(row, "overlap")
            continue
        if deny_spk and speaker in deny_spk:
            _drop(row, "speaker_denied")
            continue
        if allow_spk and speaker not in allow_spk:
            _drop(row, "speaker_not_allowed")
            continue
        if dur_ms < args.min_dur_ms:
            _drop(row, "duration_too_short")
            continue
        if dur_ms > args.max_dur_ms:
            _drop(row, "duration_too_long")
            continue
        if rms_dbfs is not None and float(rms_dbfs) < args.min_rms_dbfs:
            _drop(row, "rms_too_low")
            continue
        if peak_dbfs is not None and float(peak_dbfs) > args.max_peak_dbfs:
            _drop(row, "peak_too_high")
            continue
        if args.min_snr_db is not None and snr_db is not None and float(snr_db) < args.min_snr_db:
            _drop(row, "snr_too_low")
            continue
        if dedup_enabled and sha:
            if sha in seen_sha:
                _drop(row, "duplicate_sha256")
                continue
            seen_sha.add(sha)
        kept.append(row)

    write_jsonl(out_manifest, kept)
    if dropped_manifest is not None:
        write_jsonl(dropped_manifest, dropped)
    return {
        "status": "pass",
        "command": "filter",
        "input_count": len(rows),
        "kept_count": len(kept),
        "dropped_count": len(rows) - len(kept),
        "drop_reasons": reasons,
        "out_manifest": str(out_manifest),
        "dropped_manifest": str(dropped_manifest) if dropped_manifest else None,
    }


def _load_scrub_rules(
    *,
    patterns_file: Path | None,
    lexicon_file: Path | None,
    redact_token: str,
    strip_dates: bool,
    strip_paths: bool,
    strip_filenames: bool,
    strip_ips: bool,
) -> list[tuple[str, re.Pattern[str], str]]:
    rules: list[tuple[str, re.Pattern[str], str]] = [
        ("secret_token", _SECRET_RE, "[SECRET]"),
        ("email", _EMAIL_RE, "[EMAIL]"),
    ]
    if strip_ips:
        rules.append(("ipv4", _IPV4_RE, "[IP]"))
    if strip_dates:
        rules.append(("date", _DATE_RE, "[DATE]"))
    if strip_paths:
        rules.append(("unix_path", _UNIX_PATH_RE, "[PATH]"))
        rules.append(("win_path", _WIN_PATH_RE, "[PATH]"))
    if strip_filenames:
        rules.append(("filename", _FILENAME_RE, "[FILE]"))
    rules.append(("phone", _PHONE_RE, "[PHONE]"))

    if patterns_file is not None:
        try:
            raw_cfg = json.loads(patterns_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PrepError(f"Failed to parse patterns file: {exc}") from exc
        if isinstance(raw_cfg, dict):
            for label, pat in raw_cfg.items():
                try:
                    rules.append((str(label), re.compile(str(pat)), redact_token))
                except re.error as exc:
                    raise PrepError(f"Invalid regex for rule '{label}': {exc}") from exc
        elif isinstance(raw_cfg, list):
            for entry in raw_cfg:
                if not isinstance(entry, dict) or "regex" not in entry:
                    raise PrepError("Patterns list entries must contain 'regex'.")
                label = str(entry.get("label") or "custom")
                repl = str(entry.get("replacement") or redact_token)
                try:
                    rules.append((label, re.compile(str(entry["regex"])), repl))
                except re.error as exc:
                    raise PrepError(f"Invalid regex for rule '{label}': {exc}") from exc
        else:
            raise PrepError("Patterns file must be a JSON object or list.")

    if lexicon_file is not None:
        terms: list[str] = []
        with lexicon_file.open("r", encoding="utf-8") as fh:
            for line in fh:
                term = line.strip()
                if term and not term.startswith("#"):
                    terms.append(term)
        if terms:
            # Longest-first alternation prevents partial-prefix leaks.
            terms.sort(key=len, reverse=True)
            joined = "|".join(re.escape(t) for t in terms)
            rules.append(("lexicon", re.compile(joined), redact_token))

    return rules


def cmd_scrub_pii(args: argparse.Namespace) -> dict[str, Any]:
    in_manifest = safe_path(args.manifest, must_exist=True, expect_file=True)
    out_manifest = safe_path(args.out_manifest)
    patterns_path = safe_path(args.patterns_file, must_exist=True, expect_file=True) if args.patterns_file else None
    lexicon_path = safe_path(args.lexicon_file, must_exist=True, expect_file=True) if args.lexicon_file else None

    rules = _load_scrub_rules(
        patterns_file=patterns_path,
        lexicon_file=lexicon_path,
        redact_token=args.redact_token,
        strip_dates=not args.keep_dates,
        strip_paths=not args.keep_paths,
        strip_filenames=not args.keep_filenames,
        strip_ips=not args.keep_ips,
    )
    rows = read_jsonl(in_manifest)
    redaction_counts: dict[str, int] = {}
    records_modified = 0
    stripped_meta = 0
    cleaned_rows: list[dict[str, Any]] = []

    for row in rows:
        item = dict(row)
        modified = False
        for key in list(item.keys()):
            if key in FORBIDDEN_METADATA_FIELDS:
                item.pop(key, None)
                stripped_meta += 1
                modified = True
        raw_text = item.get(args.text_field)
        if isinstance(raw_text, str) and raw_text:
            text = raw_text
            for label, rx, repl in rules:
                text, count = rx.subn(repl, text)
                if count > 0:
                    redaction_counts[label] = redaction_counts.get(label, 0) + count
                    modified = True
            item[args.text_field] = text
        if modified:
            records_modified += 1
        cleaned_rows.append(item)

    write_jsonl(out_manifest, cleaned_rows)
    return {
        "status": "pass",
        "command": "scrub-pii",
        "records_total": len(rows),
        "records_modified": records_modified,
        "redaction_counts": redaction_counts,
        "stripped_metadata_fields": stripped_meta,
        "out_manifest": str(out_manifest),
    }


def _probe_duration_ms(ffprobe: str, audio_path: Path) -> float:
    proc = run_tool(
        [
            ffprobe,
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
            str(audio_path),
        ]
    )
    try:
        return float(proc.stdout.strip()) * 1000.0
    except ValueError as exc:
        raise PrepError(f"Unable to parse ffprobe duration for {audio_path.name}") from exc


def _build_5min_chunks(total_ms: int, window_ms: int = 300000) -> list[dict[str, int]]:
    chunks: list[dict[str, int]] = []
    start = 0
    while start < total_ms:
        end = min(total_ms, start + window_ms)
        chunks.append({"start_ms": start, "end_ms": end})
        start = end
    return chunks


def cmd_build_reel(args: argparse.Namespace) -> dict[str, Any]:
    in_manifest = safe_path(args.manifest, must_exist=True, expect_file=True)
    audio_root = safe_path(args.audio_root, must_exist=True, expect_dir=True) if args.audio_root else in_manifest.parent
    out_dir = ensure_safe_dir(args.out_dir)
    if args.max_reel_min <= 0:
        raise PrepError("--max-reel-min must be > 0.")
    if args.gap_ms < 0 or args.gap_ms > 10000:
        raise PrepError("--gap-ms must be between 0 and 10000.")

    rows = read_jsonl(in_manifest)
    if not rows:
        raise PrepError("Cannot build listening reels from an empty manifest.")

    max_reel_ms = int(round(args.max_reel_min * 60000.0))
    resolved_clips: list[dict[str, Any]] = []
    target_sr: int | None = args.sample_rate

    for row in rows:
        wav_rel = str(row.get("wav") or row.get("audio") or row.get("source") or "").strip()
        if not wav_rel:
            raise PrepError(f"Record '{row.get('utt_id', '?')}' missing wav path.")
        wav_p = safe_path(wav_rel, base_dir=audio_root, must_exist=True, expect_file=True)
        info = inspect_wav(wav_p)
        if info["channels"] != 1 or info["sample_width"] != 2:
            raise PrepError(f"Reel input must be mono 16-bit PCM WAV: {wav_p.name}")
        if target_sr is None:
            target_sr = info["sample_rate"]
        if info["sample_rate"] != target_sr:
            raise PrepError(f"Sample rate mismatch in {wav_p.name}: expected {target_sr}, got {info['sample_rate']}")
        resolved_clips.append(
            {
                "utt_id": str(row.get("utt_id") or wav_p.stem),
                "wav_path": wav_p,
                "speaker": str(row.get("speaker") or "unknown"),
                "raw_text": str(row.get("text") or ""),
                "audio_sha256": str(row.get("audio_sha256") or sha256_file(wav_p)),
                "num_frames": info["num_frames"],
                "duration_ms": info["duration_ms"],
            }
        )

    assert target_sr is not None
    # Partition greedily into reels bounded by max_reel_ms.
    batches: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    current_ms = 0
    for clip in resolved_clips:
        add_ms = clip["duration_ms"] + (args.gap_ms if current else 0)
        if current and current_ms + add_ms > max_reel_ms:
            batches.append(current)
            current = [clip]
            current_ms = clip["duration_ms"]
        else:
            current.append(clip)
            current_ms += add_ms
    if current:
        batches.append(current)

    ffmpeg = require_binary("ffmpeg")
    ffprobe = require_binary("ffprobe")
    gap_frames = int(round(target_sr * args.gap_ms / 1000.0))
    gap_bytes = b"\x00\x00" * gap_frames

    reels_meta: list[dict[str, Any]] = []
    drift_violations = 0

    for reel_idx, batch in enumerate(batches, start=1):
        reel_id = f"reel_{reel_idx:03d}"
        m4a_name = f"{reel_id}.m4a"
        m4a_path = out_dir / m4a_name
        clips_meta: list[dict[str, Any]] = []
        cursor_frames = 0

        fd, tmp_wav_name = tempfile.mkstemp(prefix=".reel_", suffix=".wav", dir=str(out_dir))
        os.close(fd)
        tmp_wav_path = Path(tmp_wav_name)
        try:
            with wave.open(str(tmp_wav_path), "wb") as out_wf:
                out_wf.setnchannels(1)
                out_wf.setsampwidth(2)
                out_wf.setframerate(target_sr)
                for c_idx, clip in enumerate(batch):
                    if c_idx > 0 and gap_frames > 0:
                        out_wf.writeframes(gap_bytes)
                        cursor_frames += gap_frames
                    start_ms = int(round(cursor_frames * 1000.0 / target_sr))
                    with wave.open(str(clip["wav_path"]), "rb") as in_wf:
                        while True:
                            chunk = in_wf.readframes(16384)
                            if not chunk:
                                break
                            out_wf.writeframes(chunk)
                    cursor_frames += clip["num_frames"]
                    end_ms = int(round(cursor_frames * 1000.0 / target_sr))
                    clips_meta.append(
                        {
                            "utt_id": clip["utt_id"],
                            "start_ms": start_ms,
                            "end_ms": end_ms,
                            "duration_ms": end_ms - start_ms,
                            "speaker": clip["speaker"],
                            "raw_text": clip["raw_text"],
                            "audio_sha256": clip["audio_sha256"],
                        }
                    )
            run_tool(
                [
                    ffmpeg,
                    "-nostdin",
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-y",
                    "-i",
                    str(tmp_wav_path),
                    "-c:a",
                    "aac",
                    "-b:a",
                    args.bitrate,
                    "-movflags",
                    "+faststart",
                    str(m4a_path),
                ]
            )
        finally:
            tmp_wav_path.unlink(missing_ok=True)

        expected_ms = int(round(cursor_frames * 1000.0 / target_sr))
        actual_ms = round(_probe_duration_ms(ffprobe, m4a_path), 2)
        drift_ms = round(abs(actual_ms - expected_ms), 2)
        drift_ok = drift_ms <= float(args.drift_tolerance_ms)
        if not drift_ok:
            drift_violations += 1
        reels_meta.append(
            {
                "reel_id": reel_id,
                "audio_file": m4a_name,
                "expected_duration_ms": expected_ms,
                "actual_duration_ms": actual_ms,
                "drift_ms": drift_ms,
                "drift_ok": drift_ok,
                "gap_ms": args.gap_ms,
                "sample_rate": target_sr,
                "chunks_5min": _build_5min_chunks(expected_ms),
                "clips": clips_meta,
            }
        )

    review_manifest_path = out_dir / "review_manifest.json"
    review_doc = {
        "schema_version": 1,
        "sample_rate": target_sr,
        "gap_ms": args.gap_ms,
        "drift_tolerance_ms": args.drift_tolerance_ms,
        "reel_count": len(reels_meta),
        "clip_count": len(resolved_clips),
        "reels": reels_meta,
    }
    atomic_write_text(review_manifest_path, json.dumps(review_doc, ensure_ascii=False, indent=2) + "\n")
    status = "pass" if drift_violations == 0 else "fail"
    return {
        "status": status,
        "command": "build-reel",
        "reel_count": len(reels_meta),
        "clip_count": len(resolved_clips),
        "drift_violations": drift_violations,
        "review_manifest": str(review_manifest_path),
    }


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def _load_gold_entries(gold_inputs: list[str]) -> dict[str, dict[str, Any]]:
    files: list[Path] = []
    for raw in gold_inputs:
        p = safe_path(raw, must_exist=True)
        if p.is_dir():
            for child in sorted(p.iterdir()):
                if child.name.endswith(".json"):
                    st = os.lstat(child)
                    if stat.S_ISLNK(st.st_mode):
                        raise PrepError(f"Symlink gold file rejected: {child.name}")
                    if stat.S_ISREG(st.st_mode):
                        files.append(child)
        elif p.is_file():
            files.append(p)
    if not files:
        raise PrepError("No gold JSON files found.")

    merged: dict[str, dict[str, Any]] = {}
    for fp in files:
        try:
            doc = json.loads(fp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PrepError(f"Invalid gold JSON {fp.name}: {exc}") from exc
        if isinstance(doc, list):
            items = doc
        elif isinstance(doc, dict):
            items = doc.get("items") or doc.get("clips") or doc.get("entries")
            if not isinstance(items, list):
                raise PrepError(f"Gold file {fp.name} missing list under items/clips/entries.")
        else:
            raise PrepError(f"Gold file {fp.name} must be a JSON list or object.")

        for entry in items:
            if not isinstance(entry, dict) or not entry.get("utt_id"):
                raise PrepError(f"Gold entry missing utt_id in {fp.name}")
            uid = str(entry["utt_id"])
            if uid in merged:
                raise PrepError(f"Duplicate utt_id '{uid}' across gold audit files.")
            merged[uid] = entry
    return merged


def cmd_merge_gold(args: argparse.Namespace) -> dict[str, Any]:
    in_manifest = safe_path(args.manifest, must_exist=True, expect_file=True)
    out_manifest = safe_path(args.out_manifest)
    rq_path = safe_path(args.review_queue) if args.review_queue else out_manifest.parent / "review_queue.csv"

    master_rows = read_jsonl(in_manifest)
    master_ids = {str(r.get("utt_id") or "") for r in master_rows}
    if "" in master_ids:
        raise PrepError("Master manifest contains a row without utt_id.")

    gold_map = _load_gold_entries(args.gold)
    unknown_ids = sorted(set(gold_map.keys()) - master_ids)
    missing_ids = sorted(master_ids - set(gold_map.keys()))

    if unknown_ids:
        raise PolicyViolationError(f"Gold audit contains {len(unknown_ids)} unknown utt_id(s).")
    if missing_ids and not args.allow_partial:
        raise PolicyViolationError(
            f"Incomplete gold coverage: {len(missing_ids)} of {len(master_ids)} utt_id(s) missing."
        )

    kept: list[dict[str, Any]] = []
    queue_rows: list[list[str]] = []
    drop_reasons: dict[str, int] = {}
    edited_count = 0
    total_edit_dist = 0
    total_ref_chars = 0

    for row in master_rows:
        uid = str(row["utt_id"])
        raw_text = str(row.get("text") or "")
        entry = gold_map.get(uid)
        if entry is None:
            queue_rows.append([uid, "missing", "unreviewed", "0", raw_text, ""])
            continue
        keep = _parse_bool(entry.get("keep", True))
        gold_text = str(entry.get("gold_text") if "gold_text" in entry else entry.get("text", raw_text))
        reason = str(entry.get("reason") or "")
        if not keep:
            rk = reason or "unspecified"
            drop_reasons[rk] = drop_reasons.get(rk, 0) + 1
            queue_rows.append([uid, "drop", rk, "0", raw_text, gold_text])
            continue

        dist = _levenshtein(raw_text.strip(), gold_text.strip())
        if raw_text.strip() != gold_text.strip():
            edited_count += 1
        total_edit_dist += dist
        total_ref_chars += max(1, len(gold_text.strip()))

        updated = dict(row)
        updated["raw_text"] = raw_text
        updated["text"] = gold_text
        updated["gold_verified"] = True
        updated["edit_distance"] = dist
        for opt_key in ("speaker", "emotion", "event", "notes", "confidence"):
            if opt_key in entry and entry[opt_key] is not None and str(entry[opt_key]) != "":
                updated[opt_key] = entry[opt_key]
        kept.append(updated)
        queue_rows.append([uid, "keep", reason, str(dist), raw_text, gold_text])

    write_jsonl(out_manifest, kept)
    ensure_safe_dir(rq_path.parent)
    fd, tmp_csv_name = tempfile.mkstemp(prefix=".rq_", suffix=".csv", dir=str(rq_path.parent))
    tmp_csv = Path(tmp_csv_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["utt_id", "action", "reason", "edit_distance", "raw_text", "gold_text"])
            for qr in queue_rows:
                writer.writerow([_csv_safe(v) for v in qr])
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_csv, rq_path)
    except Exception:
        tmp_csv.unlink(missing_ok=True)
        raise

    covered = len(master_ids) - len(missing_ids)
    coverage_pct = round((covered / max(1, len(master_ids))) * 100.0, 2)
    edit_rate_pct = round((edited_count / max(1, len(kept))) * 100.0, 2) if kept else 0.0
    avg_dist = round(total_edit_dist / max(1, len(kept)), 2) if kept else 0.0
    cer_pct = round((total_edit_dist / max(1, total_ref_chars)) * 100.0, 2) if kept else 0.0
    return {
        "status": "pass",
        "command": "merge-gold",
        "total_master": len(master_ids),
        "covered_count": covered,
        "missing_count": len(missing_ids),
        "coverage_pct": coverage_pct,
        "kept_count": len(kept),
        "dropped_count": sum(drop_reasons.values()),
        "drop_reasons": drop_reasons,
        "edited_count": edited_count,
        "edit_rate_pct": edit_rate_pct,
        "avg_char_edit_distance": avg_dist,
        "corpus_cer_pct": cer_pct,
        "out_manifest": str(out_manifest),
        "review_queue": str(rq_path),
    }


def _deterministic_key(seed: int, label: str) -> str:
    return hashlib.sha256(f"{seed}:{label}".encode("utf-8")).hexdigest()


def _split_records(
    rows: list[dict[str, Any]],
    *,
    split_by: str,
    val_ratio: float,
    seed: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    if len(rows) < 2:
        if split_by == "speaker":
            raise PolicyViolationError("Speaker-disjoint split requires at least 2 distinct speakers.")
        raise PolicyViolationError("Train/val split requires at least 2 records.")

    # Group by audio_sha256 so identical bytes can never cross splits.
    speakers = sorted({str(r.get("speaker") or "unknown") for r in rows})
    mode = split_by
    if mode == "auto":
        mode = "speaker" if len(speakers) >= 2 else "hash"

    if mode == "speaker":
        if len(speakers) < 2:
            raise PolicyViolationError("Speaker-disjoint split requires at least 2 distinct speakers.")
        # Check if any sha spans multiple speakers; disallow split leakage by merging groups.
        spk_by_sha: dict[str, set[str]] = {}
        for r in rows:
            spk_by_sha.setdefault(r["audio_sha256"], set()).add(str(r.get("speaker") or "unknown"))
        if any(len(s) > 1 for s in spk_by_sha.values()):
            raise PolicyViolationError("Identical audio_sha256 appears under multiple speakers; deduplicate first.")
        ranked_spk = sorted(speakers, key=lambda s: _deterministic_key(seed, s))
        target_val = max(1, int(round(len(rows) * val_ratio)))
        val_speakers: set[str] = set()
        val_total = 0
        counts = {s: sum(1 for r in rows if str(r.get("speaker") or "unknown") == s) for s in ranked_spk}
        for spk in ranked_spk:
            if len(val_speakers) >= len(ranked_spk) - 1:
                break
            if not val_speakers or val_total + counts[spk] <= target_val:
                val_speakers.add(spk)
                val_total += counts[spk]
        train_rows = [r for r in rows if str(r.get("speaker") or "unknown") not in val_speakers]
        val_rows = [r for r in rows if str(r.get("speaker") or "unknown") in val_speakers]
    else:
        sha_groups: dict[str, list[dict[str, Any]]] = {}
        for r in rows:
            sha_groups.setdefault(r["audio_sha256"], []).append(r)
        if len(sha_groups) < 2:
            raise PolicyViolationError("Hash-disjoint split requires at least 2 unique audio files.")
        ranked_shas = sorted(sha_groups.keys(), key=lambda h: _deterministic_key(seed, h))
        val_groups = max(1, min(len(ranked_shas) - 1, int(round(len(ranked_shas) * val_ratio))))
        val_sha_set = set(ranked_shas[:val_groups])
        val_rows = [r for r in rows if r["audio_sha256"] in val_sha_set]
        train_rows = [r for r in rows if r["audio_sha256"] not in val_sha_set]

    train_shas = {r["audio_sha256"] for r in train_rows}
    val_shas = {r["audio_sha256"] for r in val_rows}
    if train_shas & val_shas:
        raise PolicyViolationError("Train/val audio_sha256 overlap detected.")
    return train_rows, val_rows, mode


def _score_tts_ref(row: dict[str, Any], min_dur_ms: int, max_dur_ms: int) -> float:
    dur = float(row.get("duration_ms", 0))
    rms = float(row.get("rms_dbfs", -24.0))
    peak = float(row.get("peak_dbfs", -1.0))
    snr = float(row.get("snr_db", 15.0)) if row.get("snr_db") is not None else 15.0
    in_band = 1.0 if min_dur_ms <= dur <= max_dur_ms else 0.0
    dur_score = max(0.0, 1.0 - abs(dur - 6000.0) / 6000.0)
    rms_score = max(0.0, 1.0 - abs(rms - (-18.0)) / 18.0)
    headroom_score = min(1.0, max(0.0, (-peak) / 6.0))
    snr_score = min(1.0, max(0.0, snr / 30.0))
    return round(in_band * 2.0 + dur_score + rms_score + headroom_score + snr_score, 4)


def _format_record(row: dict[str, Any], fmt: str, args: argparse.Namespace) -> dict[str, Any]:
    text = str(row.get("text") or "").strip()
    if fmt == "funasr":
        emo = str(row.get("emotion") or "").strip()
        evt = str(row.get("event") or "").strip()
        emo_tag = f"<|{emo}|>" if emo else args.emotion_tag
        evt_tag = f"<|{evt}|>" if evt else args.event_tag
        prefix = f"{args.lang_tag}{emo_tag}{evt_tag}{args.itn_tag}"
        return {
            "key": row["utt_id"],
            "source": row["out_wav"],
            "source_len": int(row["duration_ms"]),
            "target": f"{prefix}{text}",
            "target_len": len(text),
            "speaker": row["speaker"],
            "audio_sha256": row["audio_sha256"],
        }
    if fmt == "whisper":
        return {
            "audio": row["out_wav"],
            "text": text,
            "duration_ms": int(row["duration_ms"]),
            "speaker": row["speaker"],
            "utt_id": row["utt_id"],
            "audio_sha256": row["audio_sha256"],
        }
    return {
        "audio": row["out_wav"],
        "text": text,
        "duration_ms": int(row["duration_ms"]),
        "sample_rate": int(row["sample_rate"]),
        "speaker": row["speaker"],
        "utt_id": row["utt_id"],
        "audio_sha256": row["audio_sha256"],
    }


def cmd_export_jsonl(args: argparse.Namespace) -> dict[str, Any]:
    if not (0.0 < args.val_ratio < 0.5):
        raise PrepError("--val-ratio must be strictly between 0.0 and 0.5.")
    in_manifest = safe_path(args.manifest, must_exist=True, expect_file=True)
    audio_root = safe_path(args.audio_root, must_exist=True, expect_dir=True) if args.audio_root else in_manifest.parent
    out_dir = ensure_safe_dir(args.out_dir)
    wavs_out = ensure_safe_dir(out_dir / "wavs")

    raw_rows = read_jsonl(in_manifest)
    prepared: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    sample_rates: set[int] = set()

    for idx, row in enumerate(raw_rows, start=1):
        wav_rel = str(row.get("wav") or row.get("audio") or row.get("source") or "").strip()
        if not wav_rel:
            raise PrepError(f"Row {idx} missing wav/audio path.")
        src_p = safe_path(wav_rel, base_dir=audio_root, must_exist=True, expect_file=True)
        info = inspect_wav(src_p)
        uid = str(row.get("utt_id") or f"utt_{idx:05d}")
        if uid in seen_ids:
            raise PrepError(f"Duplicate utt_id '{uid}' in manifest.")
        seen_ids.add(uid)
        sha = sha256_file(src_p)
        out_rel = f"wavs/{uid}.wav"
        dst_p = wavs_out / f"{uid}.wav"
        shutil.copyfile(src_p, dst_p)
        sample_rates.add(info["sample_rate"])
        rec = dict(row)
        rec.update(
            {
                "utt_id": uid,
                "out_wav": out_rel,
                "dst_path": dst_p,
                "speaker": str(row.get("speaker") or "unknown"),
                "duration_ms": info["duration_ms"],
                "sample_rate": info["sample_rate"],
                "rms_dbfs": info["rms_dbfs"],
                "peak_dbfs": info["peak_dbfs"],
                "audio_sha256": sha,
            }
        )
        prepared.append(rec)

    train_raw, val_raw, actual_split_by = _split_records(
        prepared,
        split_by=args.split_by,
        val_ratio=args.val_ratio,
        seed=args.seed,
    )
    train_out = [_format_record(r, args.format, args) for r in train_raw]
    val_out = [_format_record(r, args.format, args) for r in val_raw]
    write_jsonl(out_dir / "train.jsonl", train_out)
    write_jsonl(out_dir / "val.jsonl", val_out)

    ref_items: list[dict[str, Any]] = []
    if args.format == "tts" and args.ref_count > 0:
        refs_dir = ensure_safe_dir(out_dir / "refs")
        scored = sorted(
            train_raw,
            key=lambda r: (-_score_tts_ref(r, args.min_ref_dur_ms, args.max_ref_dur_ms), r["utt_id"]),
        )
        for r_idx, rec in enumerate(scored[: args.ref_count], start=1):
            ref_rel = f"refs/ref_{r_idx:02d}.wav"
            shutil.copyfile(rec["dst_path"], refs_dir / f"ref_{r_idx:02d}.wav")
            ref_items.append(
                {
                    "ref_wav": ref_rel,
                    "utt_id": rec["utt_id"],
                    "duration_ms": rec["duration_ms"],
                    "rms_dbfs": rec["rms_dbfs"],
                    "peak_dbfs": rec["peak_dbfs"],
                    "score": _score_tts_ref(rec, args.min_ref_dur_ms, args.max_ref_dur_ms),
                    "text": str(rec.get("text") or "").strip(),
                    "audio_sha256": rec["audio_sha256"],
                }
            )
        atomic_write_text(
            refs_dir / "refs_manifest.json",
            json.dumps({"refs": ref_items}, ensure_ascii=False, indent=2) + "\n",
        )

    expected_sr = next(iter(sample_rates)) if len(sample_rates) == 1 else None
    summary = {
        "schema_version": 1,
        "format": args.format,
        "split_by": actual_split_by,
        "val_ratio": args.val_ratio,
        "seed": args.seed,
        "sample_rate": expected_sr,
        "train_count": len(train_out),
        "val_count": len(val_out),
        "ref_count": len(ref_items),
    }
    atomic_write_text(out_dir / "split_summary.json", json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    return {
        "status": "pass",
        "command": "export-jsonl",
        "out_dir": str(out_dir),
        "format": args.format,
        "split_by": actual_split_by,
        "train_count": len(train_out),
        "val_count": len(val_out),
        "ref_count": len(ref_items),
        "expected_sr": expected_sr,
    }


def _scan_text_leaks(text: str) -> list[str]:
    hits: list[str] = []
    if _EMAIL_RE.search(text):
        hits.append("email")
    if _IPV4_RE.search(text):
        hits.append("ipv4")
    if _DATE_RE.search(text):
        hits.append("date")
    if _UNIX_PATH_RE.search(text) or _WIN_PATH_RE.search(text):
        hits.append("path")
    if _FILENAME_RE.search(text):
        hits.append("filename")
    if _PHONE_RE.search(text):
        hits.append("phone")
    if _SECRET_RE.search(text):
        hits.append("secret_token")
    return hits


def _iter_tree(root: Path) -> Iterator[Path]:
    for cur_root, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur = Path(cur_root)
        for d in dirnames:
            yield cur / d
        for f in filenames:
            yield cur / f


def cmd_check_integrity(args: argparse.Namespace) -> dict[str, Any]:
    ds_dir = safe_path(args.dataset_dir, must_exist=True, expect_dir=True)
    train_path = safe_path(args.train_jsonl, base_dir=ds_dir) if args.train_jsonl else ds_dir / "train.jsonl"
    val_path = safe_path(args.val_jsonl, base_dir=ds_dir) if args.val_jsonl else ds_dir / "val.jsonl"

    violations: list[dict[str, Any]] = []

    def add_v(check: str, target: str, detail: str) -> None:
        violations.append({"check": check, "target": target, "detail": detail})

    # 1. Tree hygiene: zero symlinks and zero model weight files.
    for entry in _iter_tree(ds_dir):
        rel = entry.relative_to(ds_dir).as_posix()
        st = os.lstat(entry)
        if stat.S_ISLNK(st.st_mode):
            add_v("symlink_found", rel, "Symlinks are forbidden inside dataset directories.")
            continue
        if stat.S_ISREG(st.st_mode) and entry.suffix.lower() in FORBIDDEN_WEIGHT_EXTS:
            add_v("model_weight_file", rel, f"Forbidden model weight extension '{entry.suffix.lower()}'.")

    if not train_path.is_file():
        add_v("missing_split_file", train_path.name, "train.jsonl missing.")
    if not val_path.is_file():
        add_v("missing_split_file", val_path.name, "val.jsonl missing.")

    expected_sr = args.expected_sr
    summary_path = ds_dir / "split_summary.json"
    if summary_path.is_file():
        summary_raw = summary_path.read_text(encoding="utf-8")
        for hit in _scan_text_leaks(summary_raw):
            add_v("leak_detected", "split_summary.json", f"Detected pattern '{hit}'.")
        if expected_sr is None:
            try:
                expected_sr = json.loads(summary_raw).get("sample_rate")
            except json.JSONDecodeError:
                add_v("invalid_summary", "split_summary.json", "Invalid JSON.")

    refs_manifest = ds_dir / "refs" / "refs_manifest.json"
    if refs_manifest.is_file():
        try:
            ref_doc = json.loads(refs_manifest.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            add_v("invalid_refs_manifest", "refs/refs_manifest.json", "Invalid JSON.")
        else:
            for r_idx, ref in enumerate(ref_doc.get("refs", []), start=1):
                for hit in _scan_text_leaks(str(ref.get("text") or "")):
                    add_v("leak_detected", f"refs[{r_idx}]", f"Detected pattern '{hit}'.")

    split_shas: dict[str, set[str]] = {"train": set(), "val": set()}
    referenced_wavs: set[str] = set()
    observed_srs: set[int] = set()
    total_rows = 0

    for split_name, sp_path in (("train", train_path), ("val", val_path)):
        if not sp_path.is_file():
            continue
        rows = read_jsonl(sp_path)
        for line_no, row in enumerate(rows, start=1):
            total_rows += 1
            audio_ref = str(row.get("audio") or row.get("source") or "").strip()
            raw_text = str(row.get("text") if "text" in row else row.get("target", ""))
            clean_text = FUNASR_TAG_RE.sub("", raw_text)
            loc = f"{split_name}.jsonl:{line_no}"

            if not audio_ref:
                add_v("missing_audio_field", loc, "Row missing 'audio'/'source' field.")
                continue
            if _has_traversal(audio_ref) or Path(audio_ref).is_absolute() or not SAFE_REL_AUDIO_RE.match(audio_ref):
                add_v("unsafe_audio_ref", loc, "Audio reference must be a clean relative anonymized .wav path.")
                continue
            if _DATE_RE.search(audio_ref):
                add_v("leak_detected", loc, "Audio reference contains date-like token.")

            for hit in _scan_text_leaks(clean_text):
                add_v("leak_detected", loc, f"Transcript contains pattern '{hit}'.")

            for key in row.keys():
                if key in FORBIDDEN_METADATA_FIELDS:
                    add_v("leak_detected", loc, f"Forbidden metadata key '{key}' present.")

            try:
                wav_p = safe_path(audio_ref, base_dir=ds_dir, must_exist=True, expect_file=True)
            except PrepError:
                add_v("missing_audio_file", loc, "Referenced WAV file missing or unsafe.")
                continue

            rel_norm = wav_p.relative_to(ds_dir).as_posix()
            referenced_wavs.add(rel_norm)
            try:
                info = inspect_wav(wav_p)
            except PrepError:
                add_v("corrupt_wav", loc, "Referenced WAV header/data invalid.")
                continue
            if info["channels"] != 1 or info["sample_width"] != 2 or info["num_frames"] <= 0:
                add_v("invalid_wav_format", loc, "Expected non-empty mono 16-bit PCM WAV.")
            observed_srs.add(info["sample_rate"])
            if expected_sr is not None and info["sample_rate"] != expected_sr:
                add_v("sample_rate_mismatch", loc, f"Expected {expected_sr} Hz, got {info['sample_rate']} Hz.")

            actual_sha = sha256_file(wav_p)
            declared_sha = str(row.get("audio_sha256") or "").strip()
            if declared_sha and declared_sha != actual_sha:
                add_v("sha256_mismatch", loc, "Declared audio_sha256 does not match WAV bytes.")
            split_shas[split_name].add(actual_sha)

    if expected_sr is None and len(observed_srs) > 1:
        add_v("mixed_sample_rates", "dataset", f"Observed multiple sample rates: {sorted(observed_srs)}.")

    overlap = split_shas["train"] & split_shas["val"]
    if overlap:
        add_v("train_val_overlap", "train/val", f"Detected {len(overlap)} overlapping audio_sha256 hash(es).")

    wavs_dir = ds_dir / "wavs"
    if wavs_dir.is_dir() and not wavs_dir.is_symlink():
        for wf in sorted(wavs_dir.iterdir()):
            if wf.is_file() and wf.suffix.lower() == ".wav":
                rel_w = wf.relative_to(ds_dir).as_posix()
                if rel_w not in referenced_wavs:
                    add_v("orphan_wav", rel_w, "WAV file in wavs/ is not referenced by train.jsonl or val.jsonl.")

    passed = len(violations) == 0
    return {
        "status": "pass" if passed else "fail",
        "command": "check-integrity",
        "dataset_dir": str(ds_dir),
        "total_rows": total_rows,
        "train_unique_audio": len(split_shas["train"]),
        "val_unique_audio": len(split_shas["val"]),
        "overlap_count": len(overlap),
        "observed_sample_rates": sorted(observed_srs),
        "violations_count": len(violations),
        "violations": violations,
    }


def _build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    parser = argparse.ArgumentParser(
        prog="audio_dataset_prep.py",
        description="Deterministic audio dataset preparation, scrubbing, reel audit, export, and integrity CLI (--json).",
        parents=[common],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_exp = sub.add_parser("export-wav", parents=[common], help="Convert audio to clean mono 16-bit PCM WAV.")
    p_exp.add_argument("--input-dir", help="Input audio directory (mutually exclusive with --manifest).")
    p_exp.add_argument("--manifest", help="Input .jsonl or .csv manifest.")
    p_exp.add_argument("--out-dir", required=True, help="Output directory for wavs/ and manifest.jsonl.")
    p_exp.add_argument("--out-manifest", help="Optional custom output manifest path.")
    p_exp.add_argument("--preset", choices=("asr", "tts"), default="asr", help="asr=16kHz, tts=24kHz.")
    p_exp.add_argument("--sample-rate", type=int, help="Override target sample rate (8000..48000).")
    p_exp.add_argument("--id-mode", choices=("seq", "speaker"), default="seq", help="Anonymized ID format.")
    p_exp.add_argument("--anonymize-speaker", action="store_true", help="Map raw speakers to spk_01, spk_02, ...")
    p_exp.add_argument("--extensions", default=",".join(DEFAULT_EXTENSIONS), help="Comma-separated input extensions.")

    p_flt = sub.add_parser("filter", parents=[common], help="Filter manifest by duration, loudness, speaker, overlap, and SHA-256 dedup.")
    p_flt.add_argument("--manifest", required=True)
    p_flt.add_argument("--out-manifest", required=True)
    p_flt.add_argument("--dropped-manifest")
    p_flt.add_argument("--min-dur-ms", type=int, default=500)
    p_flt.add_argument("--max-dur-ms", type=int, default=30000)
    p_flt.add_argument("--min-rms-dbfs", type=float, default=-45.0)
    p_flt.add_argument("--max-peak-dbfs", type=float, default=-0.1)
    p_flt.add_argument("--min-snr-db", type=float)
    p_flt.add_argument("--allow-speakers")
    p_flt.add_argument("--deny-speakers")
    p_flt.add_argument("--exclude-overlap", action="store_true")
    p_flt.add_argument("--no-dedup", action="store_true")

    p_scb = sub.add_parser("scrub-pii", parents=[common], help="Redact PII, raw dates, paths, filenames, IPs, and lexicon terms.")
    p_scb.add_argument("--manifest", required=True)
    p_scb.add_argument("--out-manifest", required=True)
    p_scb.add_argument("--text-field", default="text")
    p_scb.add_argument("--patterns-file")
    p_scb.add_argument("--lexicon-file")
    p_scb.add_argument("--redact-token", default="[REDACTED]")
    p_scb.add_argument("--keep-dates", action="store_true")
    p_scb.add_argument("--keep-paths", action="store_true")
    p_scb.add_argument("--keep-filenames", action="store_true")
    p_scb.add_argument("--keep-ips", action="store_true")

    p_rel = sub.add_parser("build-reel", parents=[common], help="Build anti-drift .m4a listening reels and review_manifest.json.")
    p_rel.add_argument("--manifest", required=True)
    p_rel.add_argument("--audio-root")
    p_rel.add_argument("--out-dir", required=True)
    p_rel.add_argument("--max-reel-min", type=float, default=20.0)
    p_rel.add_argument("--gap-ms", type=int, default=600)
    p_rel.add_argument("--sample-rate", type=int)
    p_rel.add_argument("--bitrate", default="96k")
    p_rel.add_argument("--drift-tolerance-ms", type=int, default=250)

    p_mrg = sub.add_parser("merge-gold", parents=[common], help="Merge gold listening-audit JSON files into master manifest and review_queue.csv.")
    p_mrg.add_argument("--manifest", required=True)
    p_mrg.add_argument("--gold", action="append", required=True, help="Gold JSON file or directory (repeatable).")
    p_mrg.add_argument("--out-manifest", required=True)
    p_mrg.add_argument("--review-queue")
    p_mrg.add_argument("--allow-partial", action="store_true")

    p_jsl = sub.add_parser("export-jsonl", parents=[common], help="Deterministic disjoint train/val split to funasr, whisper, or tts JSONL.")
    p_jsl.add_argument("--manifest", required=True)
    p_jsl.add_argument("--audio-root")
    p_jsl.add_argument("--out-dir", required=True)
    p_jsl.add_argument("--format", choices=("funasr", "whisper", "tts"), required=True)
    p_jsl.add_argument("--val-ratio", type=float, default=0.15)
    p_jsl.add_argument("--split-by", choices=("auto", "speaker", "hash"), default="auto")
    p_jsl.add_argument("--seed", type=int, default=42)
    p_jsl.add_argument("--lang-tag", default="<|zh|>")
    p_jsl.add_argument("--emotion-tag", default="<|NEUTRAL|>")
    p_jsl.add_argument("--event-tag", default="<|Speech|>")
    p_jsl.add_argument("--itn-tag", default="<|woitn|>")
    p_jsl.add_argument("--ref-count", type=int, default=5)
    p_jsl.add_argument("--min-ref-dur-ms", type=int, default=3000)
    p_jsl.add_argument("--max-ref-dur-ms", type=int, default=10000)

    p_chk = sub.add_parser("check-integrity", parents=[common], help="Fail-closed WAV, JSONL, overlap, leak, and weight-exclusion gate.")
    p_chk.add_argument("--dataset-dir", required=True)
    p_chk.add_argument("--train-jsonl")
    p_chk.add_argument("--val-jsonl")
    p_chk.add_argument("--expected-sr", type=int)

    return parser


_DISPATCH = {
    "export-wav": cmd_export_wav,
    "filter": cmd_filter,
    "scrub-pii": cmd_scrub_pii,
    "build-reel": cmd_build_reel,
    "merge-gold": cmd_merge_gold,
    "export-jsonl": cmd_export_jsonl,
    "check-integrity": cmd_check_integrity,
}


def _emit(payload: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"{payload.get('status', 'unknown').upper()} [{payload.get('command', '')}]")
        for key, value in payload.items():
            if key not in ("status", "command"):
                print(f"  {key}: {value}")


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    as_json = bool(getattr(args, "json", False))
    handler = _DISPATCH[args.command]
    try:
        result = handler(args)
    except PolicyViolationError as exc:
        _emit({"status": "fail", "command": args.command, "error": str(exc)}, as_json)
        return EXIT_VIOLATION
    except PrepError as exc:
        _emit({"status": "error", "command": args.command, "error": str(exc)}, as_json)
        return EXIT_ERROR
    _emit(result, as_json)
    return EXIT_OK if result.get("status") == "pass" else EXIT_VIOLATION


if __name__ == "__main__":
    raise SystemExit(main())
