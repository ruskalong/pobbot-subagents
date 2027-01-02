"""Unit and adversarial tests for the audio-dataset-prep CLI."""

from __future__ import annotations

import contextlib
import csv
import hashlib
import importlib.util
import io
import json
import math
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import wave
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1]
SCRIPT = SKILL_DIR / "scripts" / "audio_dataset_prep.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("audio_dataset_prep", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_CLI_MOD = _load_module()


def _write_sine_wav(
    path: Path,
    *,
    sample_rate: int = 16000,
    duration_ms: int = 1500,
    freq_hz: float = 440.0,
    amplitude: float = 0.25,
    channels: int = 1,
    sample_width: int = 2,
) -> None:
    """Create a deterministic PCM WAV file using stdlib only."""
    path.parent.mkdir(parents=True, exist_ok=True)
    total_frames = int(round(sample_rate * duration_ms / 1000.0))
    frames = bytearray()
    for idx in range(total_frames):
        val = amplitude * math.sin(2.0 * math.pi * freq_hz * idx / sample_rate)
        sample = max(-32767, min(32767, int(round(val * 32767.0))))
        if sample_width == 2:
            packed = struct.pack("<h", sample)
        else:
            packed = struct.pack("<B", max(0, min(255, 128 + (sample >> 8))))
        frames.extend(packed * channels)
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(sample_width)
        wf.setframerate(sample_rate)
        wf.writeframes(bytes(frames))


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _run_cli(*args: str) -> tuple[int, dict[str, object]]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = _CLI_MOD.main(list(args))
    out = buf.getvalue().strip()
    payload: dict[str, object] = {}
    if out:
        payload = json.loads(out)
    return rc, payload


def _run_subprocess(*args: str) -> tuple[int, dict[str, object]]:
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    payload: dict[str, object] = {}
    if proc.stdout.strip():
        payload = json.loads(proc.stdout)
    return proc.returncode, payload


def _read_jsonl(path: Path) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _write_jsonl(path: Path, rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


class AudioDatasetPrepTests(unittest.TestCase):
    def test_executable_and_help_advertises_json(self) -> None:
        self.assertTrue(SCRIPT.is_file(), "CLI script must exist")
        self.assertTrue(os.access(SCRIPT, os.X_OK), "CLI script must be executable")
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--help"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--json", proc.stdout)
        for sub in (
            "export-wav",
            "filter",
            "scrub-pii",
            "build-reel",
            "merge-gold",
            "export-jsonl",
            "check-integrity",
        ):
            self.assertIn(sub, proc.stdout)

    def test_export_wav_asr_and_tts_presets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "raw"
            _write_sine_wav(src / "session_alpha.wav", sample_rate=44100, duration_ms=1000, channels=2, freq_hz=330)
            _write_sine_wav(src / "session_beta.wav", sample_rate=22050, duration_ms=1200, channels=1, freq_hz=550)

            out_asr = root / "asr_out"
            rc, res = _run_cli(
                "export-wav",
                "--input-dir", str(src),
                "--out-dir", str(out_asr),
                "--preset", "asr",
                "--id-mode", "seq",
                "--json",
            )
            self.assertEqual(rc, 0, res)
            self.assertEqual(res["status"], "pass")
            self.assertEqual(res["sample_rate"], 16000)
            self.assertEqual(res["exported_count"], 2)
            rows = _read_jsonl(out_asr / "manifest.jsonl")
            self.assertEqual([r["utt_id"] for r in rows], ["utt_00001", "utt_00002"])
            for row in rows:
                wav_path = out_asr / str(row["wav"])
                self.assertTrue(wav_path.is_file())
                with wave.open(str(wav_path), "rb") as wf:
                    self.assertEqual(wf.getnchannels(), 1)
                    self.assertEqual(wf.getsampwidth(), 2)
                    self.assertEqual(wf.getframerate(), 16000)
                self.assertEqual(row["audio_sha256"], _sha256_file(wav_path))
                self.assertNotIn("session_alpha", json.dumps(row))
                self.assertNotIn("session_beta", json.dumps(row))

            # TTS preset with manifest and speaker mode + anonymization
            raw_manifest = root / "raw_manifest.jsonl"
            _write_jsonl(raw_manifest, [
                {"path": str(src / "session_alpha.wav"), "speaker": "HostA", "text": "hello world", "overlap": False},
                {"path": str(src / "session_beta.wav"), "speaker": "GuestB", "text": "second line", "overlap": True},
            ])
            out_tts = root / "tts_out"
            rc2, res2 = _run_cli(
                "export-wav",
                "--manifest", str(raw_manifest),
                "--out-dir", str(out_tts),
                "--preset", "tts",
                "--id-mode", "speaker",
                "--anonymize-speaker",
                "--json",
            )
            self.assertEqual(rc2, 0, res2)
            self.assertEqual(res2["sample_rate"], 24000)
            tts_rows = _read_jsonl(out_tts / "manifest.jsonl")
            self.assertTrue(str(tts_rows[0]["utt_id"]).startswith("spk_"))
            self.assertNotIn("HostA", json.dumps(tts_rows))
            self.assertNotIn("GuestB", json.dumps(tts_rows))
            self.assertTrue(tts_rows[1]["overlap"])

    def test_symlink_and_path_traversal_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "raw"
            _write_sine_wav(src / "real.wav", sample_rate=16000, duration_ms=1000)
            outside = root / "outside.wav"
            _write_sine_wav(outside, sample_rate=16000, duration_ms=1000)
            link_path = src / "link.wav"
            link_path.symlink_to(outside)

            rc, res = _run_cli(
                "export-wav",
                "--input-dir", str(src),
                "--out-dir", str(root / "out1"),
                "--json",
            )
            self.assertEqual(rc, 1, res)
            self.assertEqual(res["status"], "error")

            # Traversal with '..' in input path
            traversal = str(src / ".." / "raw")
            rc2, res2 = _run_cli(
                "export-wav",
                "--input-dir", traversal,
                "--out-dir", str(root / "out2"),
                "--json",
            )
            self.assertEqual(rc2, 1, res2)
            self.assertEqual(res2["status"], "error")

    def test_filter_rules_and_sha_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "in.jsonl"
            _write_jsonl(manifest, [
                {"utt_id": "u1", "duration_ms": 2000, "rms_dbfs": -20.0, "peak_dbfs": -3.0, "speaker": "spk_01", "overlap": False, "audio_sha256": "aaa", "snr_db": 20.0},
                {"utt_id": "u2", "duration_ms": 200, "rms_dbfs": -20.0, "peak_dbfs": -3.0, "speaker": "spk_01", "overlap": False, "audio_sha256": "bbb"},
                {"utt_id": "u3", "duration_ms": 40000, "rms_dbfs": -20.0, "peak_dbfs": -3.0, "speaker": "spk_01", "overlap": False, "audio_sha256": "ccc"},
                {"utt_id": "u4", "duration_ms": 2000, "rms_dbfs": -60.0, "peak_dbfs": -3.0, "speaker": "spk_01", "overlap": False, "audio_sha256": "ddd"},
                {"utt_id": "u5", "duration_ms": 2000, "rms_dbfs": -20.0, "peak_dbfs": 0.0, "speaker": "spk_01", "overlap": False, "audio_sha256": "eee"},
                {"utt_id": "u6", "duration_ms": 2000, "rms_dbfs": -20.0, "peak_dbfs": -3.0, "speaker": "spk_02", "overlap": False, "audio_sha256": "fff"},
                {"utt_id": "u7", "duration_ms": 2000, "rms_dbfs": -20.0, "peak_dbfs": -3.0, "speaker": "spk_01", "overlap": True, "audio_sha256": "ggg"},
                {"utt_id": "u8", "duration_ms": 2000, "rms_dbfs": -20.0, "peak_dbfs": -3.0, "speaker": "spk_01", "overlap": False, "audio_sha256": "aaa"},
                {"utt_id": "u9", "duration_ms": 2000, "rms_dbfs": -20.0, "peak_dbfs": -3.0, "speaker": "spk_01", "overlap": False, "audio_sha256": "hhh", "snr_db": 5.0},
                {"utt_id": "u10", "duration_ms": 2500, "rms_dbfs": -19.0, "peak_dbfs": -4.0, "speaker": "spk_03", "overlap": False, "audio_sha256": "iii"},
            ])
            out_kept = root / "kept.jsonl"
            out_drop = root / "dropped.jsonl"
            rc, res = _run_cli(
                "filter",
                "--manifest", str(manifest),
                "--out-manifest", str(out_kept),
                "--dropped-manifest", str(out_drop),
                "--min-dur-ms", "500",
                "--max-dur-ms", "30000",
                "--min-rms-dbfs", "-45",
                "--max-peak-dbfs", "-0.1",
                "--min-snr-db", "10",
                "--allow-speakers", "spk_01,spk_03",
                "--deny-speakers", "spk_02",
                "--exclude-overlap",
                "--json",
            )
            self.assertEqual(rc, 0, res)
            kept = _read_jsonl(out_kept)
            self.assertEqual([r["utt_id"] for r in kept], ["u1", "u10"])
            reasons = res["drop_reasons"]
            self.assertEqual(reasons["duration_too_short"], 1)
            self.assertEqual(reasons["duration_too_long"], 1)
            self.assertEqual(reasons["rms_too_low"], 1)
            self.assertEqual(reasons["peak_too_high"], 1)
            self.assertEqual(reasons["speaker_denied"], 1)
            self.assertEqual(reasons["overlap"], 1)
            self.assertEqual(reasons["duplicate_sha256"], 1)
            self.assertEqual(reasons["snr_too_low"], 1)
            self.assertEqual(len(_read_jsonl(out_drop)), 8)

    def test_scrub_pii_redacts_without_leaking_raw_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_email = "alice" + "@" + "example" + ".invalid"
            fake_phone = "138" + "0013" + "8000"
            fake_ip = "198" + "." + "51" + "." + "100" + "." + "42"
            fake_date = "2026" + "-" + "03" + "-" + "15"
            fake_path = "/" + "home" + "/" + "tester" + "/" + "audio" + "/" + "clip.wav"
            fake_secret = "sk-" + "A" * 24
            fake_term = "ConfidentialCodename"

            lexicon = root / "lexicon.txt"
            lexicon.write_text("# comment\n" + fake_term + "\n", encoding="utf-8")
            patterns = root / "patterns.json"
            patterns.write_text(json.dumps({"ticket_id": r"TKT-\d{4}"}), encoding="utf-8")

            manifest = root / "in.jsonl"
            _write_jsonl(manifest, [
                {
                    "utt_id": "utt_00001",
                    "text": f"Email {fake_email}, call {fake_phone}, host {fake_ip}, on {fake_date}, file {fake_path}, token {fake_secret}, project {fake_term}, ref TKT-1234, raw note_01.m4a",
                    "source_filename": "secret_recording.wav",
                    "recording_date": fake_date,
                },
                {
                    "utt_id": "utt_00002",
                    "text": "Clean neutral utterance for testing.",
                },
            ])
            out_manifest = root / "clean.jsonl"
            rc, res = _run_cli(
                "scrub-pii",
                "--manifest", str(manifest),
                "--out-manifest", str(out_manifest),
                "--lexicon-file", str(lexicon),
                "--patterns-file", str(patterns),
                "--json",
            )
            self.assertEqual(rc, 0, res)
            report_text = json.dumps(res)
            for forbidden in (fake_email, fake_phone, fake_ip, fake_date, fake_path, fake_secret, fake_term, "TKT-1234", "note_01.m4a"):
                self.assertNotIn(forbidden, report_text, f"Audit output leaked {forbidden}")
            cleaned = _read_jsonl(out_manifest)
            out_text = str(cleaned[0]["text"])
            for forbidden in (fake_email, fake_phone, fake_ip, fake_date, fake_path, fake_secret, fake_term, "TKT-1234", "note_01.m4a"):
                self.assertNotIn(forbidden, out_text, f"Cleaned transcript leaked {forbidden}")
            self.assertNotIn("source_filename", cleaned[0])
            self.assertNotIn("recording_date", cleaned[0])
            self.assertEqual(res["records_modified"], 1)
            self.assertGreaterEqual(res["stripped_metadata_fields"], 2)

    def test_build_reel_and_drift_check_and_merge_gold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wavs_dir = root / "wavs"
            rows = []
            for idx, (freq, dur) in enumerate([(300, 1200), (420, 1500), (540, 1000)], start=1):
                utt_id = f"utt_{idx:05d}"
                wp = wavs_dir / f"{utt_id}.wav"
                _write_sine_wav(wp, sample_rate=16000, duration_ms=dur, freq_hz=freq)
                rows.append({
                    "utt_id": utt_id,
                    "wav": f"wavs/{utt_id}.wav",
                    "speaker": f"spk_{(idx % 2) + 1:02d}",
                    "text": f"raw text {idx}",
                    "duration_ms": dur,
                    "sample_rate": 16000,
                    "audio_sha256": _sha256_file(wp),
                })
            master = root / "master.jsonl"
            _write_jsonl(master, rows)

            reel_dir = root / "reels"
            rc, res = _run_cli(
                "build-reel",
                "--manifest", str(master),
                "--audio-root", str(root),
                "--out-dir", str(reel_dir),
                "--max-reel-min", "0.05",  # ~3s forces multiple reels
                "--gap-ms", "500",
                "--json",
            )
            self.assertEqual(rc, 0, res)
            self.assertGreaterEqual(res["reel_count"], 2)
            rm = json.loads((reel_dir / "review_manifest.json").read_text(encoding="utf-8"))
            seen_ids = []
            for reel in rm["reels"]:
                self.assertTrue((reel_dir / reel["audio_file"]).is_file())
                self.assertTrue(reel["drift_ok"], reel)
                for clip in reel["clips"]:
                    seen_ids.append(clip["utt_id"])
            self.assertEqual(sorted(seen_ids), ["utt_00001", "utt_00002", "utt_00003"])

            # Fail closed on partial gold coverage
            gold_partial = root / "gold_reel_001.json"
            gold_partial.write_text(json.dumps({
                "items": [
                    {"utt_id": "utt_00001", "keep": True, "gold_text": "raw text 1 fixed"},
                ]
            }), encoding="utf-8")
            rc_part, res_part = _run_cli(
                "merge-gold",
                "--manifest", str(master),
                "--gold", str(gold_partial),
                "--out-manifest", str(root / "gold_out.jsonl"),
                "--json",
            )
            self.assertEqual(rc_part, 2, res_part)
            self.assertEqual(res_part["status"], "fail")

            # Full coverage merge
            gold_002 = root / "gold_reel_002.json"
            gold_002.write_text(json.dumps([
                {"utt_id": "utt_00002", "keep": False, "gold_text": "", "reason": "noise"},
                {"utt_id": "utt_00003", "keep": True, "gold_text": "raw text 3", "emotion": "HAPPY"},
            ]), encoding="utf-8")
            out_gold = root / "gold_master.jsonl"
            rq = root / "review_queue.csv"
            rc_ok, res_ok = _run_cli(
                "merge-gold",
                "--manifest", str(master),
                "--gold", str(gold_partial),
                "--gold", str(gold_002),
                "--out-manifest", str(out_gold),
                "--review-queue", str(rq),
                "--json",
            )
            self.assertEqual(rc_ok, 0, res_ok)
            self.assertEqual(res_ok["coverage_pct"], 100.0)
            self.assertEqual(res_ok["kept_count"], 2)
            self.assertEqual(res_ok["dropped_count"], 1)
            self.assertEqual(res_ok["edited_count"], 1)
            self.assertTrue(rq.is_file())
            with rq.open("r", encoding="utf-8") as fh:
                csv_rows = list(csv.DictReader(fh))
            self.assertEqual(len(csv_rows), 3)

    def test_export_jsonl_all_formats_and_check_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wavs_dir = root / "wavs"
            rows = []
            # 12 clips across 4 speakers (16 kHz)
            for idx in range(1, 13):
                utt_id = f"utt_{idx:05d}"
                wp = wavs_dir / f"{utt_id}.wav"
                dur = 3500 if idx <= 6 else 4500
                _write_sine_wav(wp, sample_rate=16000, duration_ms=dur, freq_hz=260 + idx * 30, amplitude=0.2)
                rows.append({
                    "utt_id": utt_id,
                    "wav": f"wavs/{utt_id}.wav",
                    "speaker": f"spk_{(idx % 4) + 1:02d}",
                    "text": f"sample transcript number {idx}",
                    "duration_ms": dur,
                    "sample_rate": 16000,
                    "rms_dbfs": -18.0,
                    "peak_dbfs": -3.0,
                    "snr_db": 22.0,
                    "audio_sha256": _sha256_file(wp),
                })
            master = root / "master.jsonl"
            _write_jsonl(master, rows)

            # 1. FunASR
            funasr_dir = root / "ds_funasr"
            rc, res = _run_cli(
                "export-jsonl",
                "--manifest", str(master),
                "--audio-root", str(root),
                "--out-dir", str(funasr_dir),
                "--format", "funasr",
                "--val-ratio", "0.25",
                "--split-by", "speaker",
                "--json",
            )
            self.assertEqual(rc, 0, res)
            train_f = _read_jsonl(funasr_dir / "train.jsonl")
            val_f = _read_jsonl(funasr_dir / "val.jsonl")
            self.assertTrue(train_f and val_f)
            self.assertIn("<|zh|><|NEUTRAL|><|Speech|><|woitn|>", str(train_f[0]["target"]))
            self.assertFalse({r["speaker"] for r in train_f} & {r["speaker"] for r in val_f})
            self.assertFalse({r["audio_sha256"] for r in train_f} & {r["audio_sha256"] for r in val_f})

            rc_chk, res_chk = _run_cli(
                "check-integrity",
                "--dataset-dir", str(funasr_dir),
                "--expected-sr", "16000",
                "--json",
            )
            self.assertEqual(rc_chk, 0, res_chk)
            self.assertEqual(res_chk["status"], "pass")

            # 2. Whisper
            whisper_dir = root / "ds_whisper"
            rc_w, res_w = _run_cli(
                "export-jsonl",
                "--manifest", str(master),
                "--audio-root", str(root),
                "--out-dir", str(whisper_dir),
                "--format", "whisper",
                "--val-ratio", "0.2",
                "--split-by", "hash",
                "--json",
            )
            self.assertEqual(rc_w, 0, res_w)
            rc_wchk, res_wchk = _run_cli("check-integrity", "--dataset-dir", str(whisper_dir), "--json")
            self.assertEqual(rc_wchk, 0, res_wchk)

            # 3. TTS (24kHz) + top-N reference prompt WAVs
            wavs_24 = root / "wavs_24"
            rows_24 = []
            for idx in range(1, 9):
                utt_id = f"utt_{idx:05d}"
                wp = wavs_24 / f"{utt_id}.wav"
                _write_sine_wav(wp, sample_rate=24000, duration_ms=4000 + idx * 500, freq_hz=280 + idx * 25, amplitude=0.2)
                rows_24.append({
                    "utt_id": utt_id,
                    "wav": f"wavs_24/{utt_id}.wav",
                    "speaker": "spk_01",
                    "text": f"voice line {idx}",
                    "duration_ms": 4000 + idx * 500,
                    "sample_rate": 24000,
                    "rms_dbfs": -18.0,
                    "peak_dbfs": -3.0,
                    "audio_sha256": _sha256_file(wp),
                })
            master_24 = root / "master_24.jsonl"
            _write_jsonl(master_24, rows_24)
            tts_dir = root / "ds_tts"
            rc_t, res_t = _run_cli(
                "export-jsonl",
                "--manifest", str(master_24),
                "--audio-root", str(root),
                "--out-dir", str(tts_dir),
                "--format", "tts",
                "--ref-count", "3",
                "--val-ratio", "0.25",
                "--json",
            )
            self.assertEqual(rc_t, 0, res_t)
            self.assertEqual(res_t["ref_count"], 3)
            refs = json.loads((tts_dir / "refs" / "refs_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(len(refs["refs"]), 3)
            for ref in refs["refs"]:
                self.assertTrue((tts_dir / ref["ref_wav"]).is_file())
            rc_tchk, res_tchk = _run_cli("check-integrity", "--dataset-dir", str(tts_dir), "--expected-sr", "24000", "--json")
            self.assertEqual(rc_tchk, 0, res_tchk)

            # Fail-closed checks:
            # (a) model weights file
            (whisper_dir / "model.safetensors").write_bytes(b"fake")
            rc_bad1, res_bad1 = _run_cli("check-integrity", "--dataset-dir", str(whisper_dir), "--json")
            self.assertEqual(rc_bad1, 2, res_bad1)
            (whisper_dir / "model.safetensors").unlink()

            # (b) train/val SHA-256 overlap
            w_train = _read_jsonl(whisper_dir / "train.jsonl")
            w_val = _read_jsonl(whisper_dir / "val.jsonl")
            w_val.append(dict(w_train[0]))
            _write_jsonl(whisper_dir / "val.jsonl", w_val)
            rc_bad2, res_bad2 = _run_cli("check-integrity", "--dataset-dir", str(whisper_dir), "--json")
            self.assertEqual(rc_bad2, 2, res_bad2)
            self.assertTrue(any(v["check"] == "train_val_overlap" for v in res_bad2["violations"]))

            # (c) PII / date leak in text
            w_val.pop()
            fake_date = "2026" + "-" + "04" + "-" + "01"
            fake_ip = "198" + "." + "51" + "." + "100" + "." + "9"
            w_val[0]["text"] = f"leaked {fake_date} {fake_ip}"
            _write_jsonl(whisper_dir / "val.jsonl", w_val)
            rc_bad3, res_bad3 = _run_cli("check-integrity", "--dataset-dir", str(whisper_dir), "--json")
            self.assertEqual(rc_bad3, 2, res_bad3)
            self.assertNotIn(fake_date, json.dumps(res_bad3))
            self.assertNotIn(fake_ip, json.dumps(res_bad3))

            # (d) Missing referenced WAV
            w_val[0]["text"] = "clean text"
            w_val[0]["audio"] = "wavs/utt_99999.wav"
            _write_jsonl(whisper_dir / "val.jsonl", w_val)
            rc_bad4, res_bad4 = _run_cli("check-integrity", "--dataset-dir", str(whisper_dir), "--json")
            self.assertEqual(rc_bad4, 2, res_bad4)
            self.assertTrue(any(v["check"] == "missing_audio_file" for v in res_bad4["violations"]))

    def test_explicit_speaker_split_fails_with_single_speaker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wp = root / "wavs" / "utt_00001.wav"
            _write_sine_wav(wp, sample_rate=16000, duration_ms=1000)
            master = root / "m.jsonl"
            _write_jsonl(master, [{
                "utt_id": "utt_00001", "wav": "wavs/utt_00001.wav",
                "speaker": "spk_01", "text": "only one", "duration_ms": 1000,
                "sample_rate": 16000, "audio_sha256": _sha256_file(wp),
            }])
            rc, res = _run_cli(
                "export-jsonl",
                "--manifest", str(master),
                "--audio-root", str(root),
                "--out-dir", str(root / "out"),
                "--format", "whisper",
                "--split-by", "speaker",
                "--json",
            )
            self.assertEqual(rc, 2, res)
            self.assertEqual(res["status"], "fail")

    def test_merge_gold_conflicts_and_unknown_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            master = root / "m.jsonl"
            _write_jsonl(master, [{"utt_id": "utt_00001", "text": "hi"}])
            g1 = root / "g1.json"
            g1.write_text(json.dumps([{"utt_id": "utt_00001", "keep": True, "gold_text": "hi"}]), encoding="utf-8")
            g2 = root / "g2.json"
            g2.write_text(json.dumps([{"utt_id": "utt_00001", "keep": False, "gold_text": ""}]), encoding="utf-8")
            rc_dup, _ = _run_cli("merge-gold", "--manifest", str(master), "--gold", str(g1), "--gold", str(g2), "--out-manifest", str(root / "o1.jsonl"), "--json")
            self.assertEqual(rc_dup, 1)

            g3 = root / "g3.json"
            g3.write_text(json.dumps([{"utt_id": "utt_99999", "keep": True, "gold_text": "ghost"}]), encoding="utf-8")
            rc_unk, _ = _run_cli("merge-gold", "--manifest", str(master), "--gold", str(g1), "--gold", str(g3), "--out-manifest", str(root / "o2.jsonl"), "--json")
            self.assertEqual(rc_unk, 2)

    def test_edge_cases_csv_gold_dir_subprocess_and_integrity_branches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "raw"
            _write_sine_wav(src / "a.wav", sample_rate=16000, duration_ms=1000, sample_width=1)
            _write_sine_wav(src / "b.wav", sample_rate=16000, duration_ms=1000)

            # CSV manifest input + list-style patterns + non-JSON emit
            csv_in = root / "input.csv"
            with csv_in.open("w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["path", "speaker", "text", "overlap", "snr_db"])
                w.writerow([str(src / "a.wav"), "Alpha", "ref ID-77", "yes", "18.5"])
                w.writerow([str(src / "b.wav"), "Beta", "=SUM(1,2)", "0", "22.0"])
            out_csv = root / "csv_out"
            rc_sub, res_sub = _run_subprocess(
                "export-wav",
                "--manifest", str(csv_in),
                "--out-dir", str(out_csv),
                "--preset", "asr",
                "--json",
            )
            self.assertEqual(rc_sub, 0, res_sub)
            self.assertEqual(res_sub["exported_count"], 2)

            # Scrub with list patterns JSON
            pat_list = root / "pat_list.json"
            pat_list.write_text(json.dumps([{"label": "id_code", "regex": r"ID-\d+", "replacement": "[ID]"}]), encoding="utf-8")
            scrub_out = root / "scrub_list.jsonl"
            rc_s, res_s = _run_cli(
                "scrub-pii",
                "--manifest", str(out_csv / "manifest.jsonl"),
                "--out-manifest", str(scrub_out),
                "--patterns-file", str(pat_list),
                "--json",
            )
            self.assertEqual(rc_s, 0, res_s)
            self.assertEqual(res_s["redaction_counts"]["id_code"], 1)

            # Non-JSON human output smoke
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_txt = _CLI_MOD.main([
                    "filter",
                    "--manifest", str(scrub_out),
                    "--out-manifest", str(root / "flt.jsonl"),
                    "--allow-speakers", "alpha",
                ])
            self.assertEqual(rc_txt, 0)
            self.assertIn("PASS [filter]", buf.getvalue())

            # Gold dir input + --allow-partial + CSV formula neutralization
            gold_dir = root / "gold_dir"
            gold_dir.mkdir()
            (gold_dir / "gold_reel_001.json").write_text(json.dumps({
                "clips": [{"utt_id": "utt_00001", "keep": True, "gold_text": "+formula"}]
            }), encoding="utf-8")
            rq = root / "rq_partial.csv"
            rc_p, res_p = _run_cli(
                "merge-gold",
                "--manifest", str(scrub_out),
                "--gold", str(gold_dir),
                "--out-manifest", str(root / "gp.jsonl"),
                "--review-queue", str(rq),
                "--allow-partial",
                "--json",
            )
            self.assertEqual(rc_p, 0, res_p)
            self.assertEqual(res_p["missing_count"], 1)
            self.assertIn("'+formula", rq.read_text(encoding="utf-8"))

            # Integrity: symlink, orphan WAV, corrupt WAV, sha mismatch, mixed SR
            ds = root / "bad_ds"
            (ds / "wavs").mkdir(parents=True)
            _write_sine_wav(ds / "wavs" / "utt_00001.wav", sample_rate=16000, duration_ms=1000)
            _write_sine_wav(ds / "wavs" / "utt_00002.wav", sample_rate=24000, duration_ms=1000)
            _write_sine_wav(ds / "wavs" / "orphan.wav", sample_rate=16000, duration_ms=500)
            (ds / "wavs" / "corrupt.wav").write_bytes(b"not a wav")
            outside = root / "ext.wav"
            _write_sine_wav(outside, sample_rate=16000, duration_ms=500)
            (ds / "wavs" / "sym.wav").symlink_to(outside)
            _write_jsonl(ds / "train.jsonl", [
                {"audio": "wavs/utt_00001.wav", "text": "clean", "audio_sha256": "deadbeef"},
                {"audio": "wavs/corrupt.wav", "text": "bad"},
                {"audio": "../escape.wav", "text": "esc"},
            ])
            _write_jsonl(ds / "val.jsonl", [
                {"audio": "wavs/utt_00002.wav", "text": "other", "source_filename": "raw.wav"},
            ])
            rc_bad, res_bad = _run_cli("check-integrity", "--dataset-dir", str(ds), "--json")
            self.assertEqual(rc_bad, 2, res_bad)
            checks = {v["check"] for v in res_bad["violations"]}
            self.assertTrue({"symlink_found", "orphan_wav", "corrupt_wav", "sha256_mismatch", "unsafe_audio_ref", "mixed_sample_rates", "leak_detected"}.issubset(checks), checks)

            # Error validation branches
            rc_e1, _ = _run_cli("export-wav", "--out-dir", str(root / "e1"), "--json")
            self.assertEqual(rc_e1, 1)
            rc_e2, _ = _run_cli("export-wav", "--input-dir", str(src), "--out-dir", str(root / "e2"), "--sample-rate", "4000", "--json")
            self.assertEqual(rc_e2, 1)
            rc_e3, _ = _run_cli("export-jsonl", "--manifest", str(scrub_out), "--out-dir", str(root / "e3"), "--format", "whisper", "--val-ratio", "0.8", "--json")
            self.assertEqual(rc_e3, 1)
            rc_e4, _ = _run_cli("build-reel", "--manifest", str(scrub_out), "--out-dir", str(root / "e4"), "--max-reel-min", "0", "--json")
            self.assertEqual(rc_e4, 1)


if __name__ == "__main__":
    unittest.main()
