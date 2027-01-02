#!/usr/bin/env python3
"""Unit tests for ios_xctrace_profile.py (zero simulator required)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

SKILL_DIR = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = SKILL_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

SCRIPT_PATH = SCRIPTS_DIR / "ios_xctrace_profile.py"


TIME_PROFILE_SAMPLE_XML = """<?xml version="1.0"?>
<trace-query-result>
  <node xpath='//table[@schema="time-profile"]'>
    <schema name="time-profile">
      <col><mnemonic>time</mnemonic><name>Sample Time</name></col>
      <col><mnemonic>thread</mnemonic><name>Thread</name></col>
      <col><mnemonic>weight</mnemonic><name>Weight</name></col>
      <col><mnemonic>stack</mnemonic><name>Backtrace</name></col>
    </schema>
    <row>
      <sample-time id="1" fmt="00:00.001.000">1000000</sample-time>
      <thread id="2" fmt="Main Thread 0x101 (DemoApp)">
        <tid id="3" fmt="0x101">257</tid>
      </thread>
      <weight id="4" fmt="2.00 ms">2000000</weight>
      <backtrace id="5">
        <frame id="6" name="MessageList.layoutCells()" addr="0x1001"/>
        <frame id="7" name="MessageList.body.getter" addr="0x1002"/>
        <frame id="8" name="UIApplicationMain" addr="0x1003"/>
      </backtrace>
    </row>
    <row>
      <sample-time id="9" fmt="00:00.003.000">3000000</sample-time>
      <thread ref="2"/>
      <weight id="10" fmt="2.00 ms">2000000</weight>
      <backtrace id="11">
        <frame ref="6"/>
        <frame ref="7"/>
        <frame ref="8"/>
      </backtrace>
    </row>
    <row>
      <sample-time id="12" fmt="00:00.005.000">5000000</sample-time>
      <thread id="13" fmt="Background Thread 0x202 (DemoApp)">
        <tid id="14" fmt="0x202">514</tid>
      </thread>
      <weight id="15" fmt="6.00 ms">6000000</weight>
      <backtrace id="16">
        <frame id="17" name="ImageDecoder.decode()" addr="0x2001"/>
        <frame id="18" name="DispatchQueue.asyncTask()" addr="0x2002"/>
      </backtrace>
    </row>
  </node>
  <node xpath='//table[@schema="potential-hangs"]'>
    <schema name="potential-hangs">
      <col><mnemonic>start</mnemonic><name>Start Time</name></col>
      <col><mnemonic>duration</mnemonic><name>Duration</name></col>
    </schema>
  </node>
  <node xpath='//table[@schema="hang-risks"]'>
    <schema name="hang-risks">
      <col><mnemonic>start</mnemonic><name>Start Time</name></col>
      <col><mnemonic>duration</mnemonic><name>Duration</name></col>
    </schema>
    <row>
      <start-time id="20" fmt="00:00.100.000">100000000</start-time>
      <duration id="21" fmt="120.00 ms">120000000</duration>
    </row>
  </node>
</trace-query-result>
"""

HANG_AND_HIGH_MAIN_XML = """<?xml version="1.0"?>
<trace-query-result>
  <node xpath='//table[@schema="time-profile"]'>
    <schema name="time-profile"/>
    <row>
      <sample-time fmt="00:00.001.000">1000000</sample-time>
      <thread id="2" fmt="Main Thread 0x101 (DemoApp)"/>
      <weight id="4" fmt="8.00 ms">8000000</weight>
      <backtrace id="5">
        <frame id="6" name="MarkdownParser.render()" addr="0x3001"/>
        <frame id="7" name="MarkdownParser.render()" addr="0x3001"/>
        <frame id="8" name="UIApplicationMain" addr="0x1003"/>
      </backtrace>
    </row>
    <row>
      <sample-time fmt="00:00.009.000">9000000</sample-time>
      <thread id="9" fmt="Worker Thread 0x303 (DemoApp)"/>
      <weight id="10" fmt="2.00 ms">2000000</weight>
      <backtrace id="11">
        <frame id="12" name="DiskCache.write()" addr="0x4001"/>
      </backtrace>
    </row>
  </node>
  <node xpath='//table[@schema="potential-hangs"]'>
    <schema name="potential-hangs"/>
    <row>
      <start-time fmt="00:00.200.000">200000000</start-time>
      <duration fmt="450.00 ms">450000000</duration>
    </row>
    <row>
      <start-time fmt="00:01.100.000">1100000000</start-time>
      <duration fmt="620.00 ms">620000000</duration>
    </row>
  </node>
</trace-query-result>
"""

TOC_FULL_XML = """<?xml version="1.0"?>
<trace-toc>
  <run number="1">
    <data>
      <table schema="time-profile"/>
      <table schema="potential-hangs"/>
      <table schema="hang-risks"/>
    </data>
  </run>
</trace-toc>
"""

TOC_ONLY_TIME_PROFILE_XML = """<?xml version="1.0"?>
<trace-toc>
  <run number="1">
    <data>
      <table schema="time-profile"/>
    </data>
  </run>
</trace-toc>
"""


class TestIosXctraceProfile(unittest.TestCase):
    def _import_mod(self):
        import ios_xctrace_profile as mod  # type: ignore

        return mod

    def _run_cli(self, *args: str) -> tuple[int, dict]:
        mod = self._import_mod()
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = mod.main(list(args))
        data = json.loads(buf.getvalue())
        return code, data

    def _run_subprocess(self, *args: str) -> tuple[int, dict]:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode, json.loads(proc.stdout)

    def _write_temp_xml(self, tmpdir: str, name: str, content: str) -> Path:
        path = Path(tmpdir) / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_parse_clean_pass_and_frame_ref_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = self._write_temp_xml(tmp, "clean.xml", TIME_PROFILE_SAMPLE_XML)
            code, data = self._run_subprocess(
                "parse", "--xml", str(xml_path), "--max-hangs", "0", "--max-main-thread-pct", "55", "--top", "4", "--json"
            )
        self.assertEqual(code, 0)
        self.assertTrue(data["ok"])
        self.assertEqual(data["potential_hangs"], 0)
        self.assertEqual(data["hang_risks"], 1)
        self.assertAlmostEqual(data["main_thread_ms"], 4.0)
        self.assertAlmostEqual(data["sample_duration_ms"], 10.0)
        self.assertAlmostEqual(data["main_thread_pct"], 40.0)
        self.assertAlmostEqual(data["wall_span_ms"], 4.0)
        self.assertEqual(data["total_samples"], 3)
        self.assertEqual(data["violations"], [])
        self.assertEqual(len(data["top_frames"]), 4)
        by_sym = {f["symbol"]: f for f in data["top_frames"]}
        self.assertAlmostEqual(by_sym["ImageDecoder.decode()"]["self_ms"], 6.0)
        self.assertAlmostEqual(by_sym["ImageDecoder.decode()"]["weight_ms"], 6.0)
        self.assertAlmostEqual(by_sym["ImageDecoder.decode()"]["pct"], 60.0)
        self.assertAlmostEqual(by_sym["MessageList.layoutCells()"]["self_ms"], 4.0)
        self.assertAlmostEqual(by_sym["MessageList.layoutCells()"]["weight_ms"], 4.0)
        self.assertAlmostEqual(by_sym["MessageList.body.getter"]["self_ms"], 0.0)
        self.assertAlmostEqual(by_sym["MessageList.body.getter"]["weight_ms"], 4.0)

    def test_parse_policy_violation_hangs_and_main_thread(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = self._write_temp_xml(tmp, "bad.xml", HANG_AND_HIGH_MAIN_XML)
            code, data = self._run_cli(
                "parse", "--xml", str(xml_path), "--max-hangs", "0", "--max-main-thread-pct", "55", "--json"
            )
        self.assertEqual(code, 2)
        self.assertFalse(data["ok"])
        self.assertEqual(data["potential_hangs"], 2)
        self.assertEqual(data["hang_risks"], 0)
        self.assertAlmostEqual(data["main_thread_pct"], 80.0)
        codes = {v["code"] for v in data["violations"]}
        self.assertEqual(codes, {"potential_hangs_exceeded", "main_thread_pct_exceeded"})
        # Recursive frame weight_ms must only be counted once per sample
        by_sym = {f["symbol"]: f for f in data["top_frames"]}
        self.assertAlmostEqual(by_sym["MarkdownParser.render()"]["self_ms"], 8.0)
        self.assertAlmostEqual(by_sym["MarkdownParser.render()"]["weight_ms"], 8.0)

    def test_parse_hang_only_violation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = self._write_temp_xml(tmp, "hang.xml", HANG_AND_HIGH_MAIN_XML)
            code, data = self._run_cli(
                "parse", "--xml", str(xml_path), "--max-hangs", "1", "--max-main-thread-pct", "90", "--json"
            )
        self.assertEqual(code, 2)
        self.assertEqual(len(data["violations"]), 1)
        self.assertEqual(data["violations"][0]["code"], "potential_hangs_exceeded")

    def test_parse_backtrace_ref_and_cycle_guard_and_unicode(self) -> None:
        xml = """<?xml version="1.0" encoding="utf-8"?>
<trace-query-result>
  <node xpath='//table[@schema="time-profile"]'>
    <schema name="time-profile"/>
    <row>
      <sample-time fmt="00:00.000.000">0</sample-time>
      <thread id="1" fmt="com.apple.main-thread"/>
      <weight id="2" fmt="1.50 ms"/>
      <backtrace id="3">
        <frame id="4" name="渲染消息气泡()"/>
        <frame id="5" ref="4"/>
        <frame id="6" ref="7"/>
        <frame id="7" ref="6"/>
        <frame id="8" addr="0xdead"/>
      </backtrace>
    </row>
    <row>
      <sample-time fmt="00:00.002.000">2000000</sample-time>
      <thread ref="1"/>
      <weight id="9" fmt="500 µs"/>
      <backtrace ref="3"/>
    </row>
  </node>
</trace-query-result>
"""
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = self._write_temp_xml(tmp, "unicode.xml", xml)
            code, data = self._run_cli("parse", "--xml", str(xml_path), "--max-main-thread-pct", "100", "--json")
        self.assertEqual(code, 0)
        self.assertAlmostEqual(data["sample_duration_ms"], 2.0)
        self.assertAlmostEqual(data["main_thread_pct"], 100.0)
        syms = {f["symbol"] for f in data["top_frames"]}
        self.assertIn("渲染消息气泡()", syms)
        self.assertIn("<unknown 0xdead>", syms)

    def test_parse_multi_node_scoped_ids_and_weight_units(self) -> None:
        xml = """<?xml version="1.0"?>
<trace-query-result>
  <node>
    <schema name="time-profile"/>
    <row>
      <thread id="1" fmt="Main Thread"/>
      <weight id="2" fmt="0.25 s"/>
      <backtrace id="3"><frame id="4" name="Alpha"/></backtrace>
    </row>
    <row>
      <thread id="5" fmt="Worker"/>
      <weight id="6" fmt="250000000 ns"/>
      <backtrace id="7"><frame id="8" name="Beta"/></backtrace>
    </row>
    <row>
      <thread ref="5"/>
      <weight id="9" fmt="0.5 s"/>
      <backtrace id="10"><frame id="11"/></backtrace>
    </row>
  </node>
  <node>
    <schema name="potential-hangs"/>
    <row><thread id="1" fmt="ReusedID"/></row>
  </node>
  <node>
    <schema name="hang-risks"/>
    <row><thread id="1" fmt="ReusedID2"/></row>
    <row><thread id="2" fmt="ReusedID3"/></row>
  </node>
</trace-query-result>
"""
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = self._write_temp_xml(tmp, "multinode.xml", xml)
            code, data = self._run_cli("parse", "--xml", str(xml_path), "--max-hangs", "1", "--max-main-thread-pct", "50", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(data["potential_hangs"], 1)
        self.assertEqual(data["hang_risks"], 2)
        self.assertAlmostEqual(data["main_thread_ms"], 250.0)
        self.assertAlmostEqual(data["sample_duration_ms"], 1000.0)
        self.assertAlmostEqual(data["main_thread_pct"], 25.0)

    def test_parse_empty_and_missing_weight_fallback(self) -> None:
        empty_xml = """<trace-query-result><node><schema name="time-profile"/></node></trace-query-result>"""
        fallback_xml = """<trace-query-result><node><schema name="time-profile"/>
          <row><thread fmt="Worker"/><backtrace><frame name="Tick"/></backtrace></row>
        </node></trace-query-result>"""
        with tempfile.TemporaryDirectory() as tmp:
            p1 = self._write_temp_xml(tmp, "empty.xml", empty_xml)
            code1, d1 = self._run_cli("parse", "--xml", str(p1), "--json")
            p2 = self._write_temp_xml(tmp, "fb.xml", fallback_xml)
            code2, d2 = self._run_cli("parse", "--xml", str(p2), "--json")
        self.assertEqual(code1, 0)
        self.assertEqual(d1["total_samples"], 0)
        self.assertEqual(d1["top_frames"], [])
        self.assertEqual(d1["main_thread_pct"], 0.0)
        self.assertEqual(code2, 0)
        self.assertAlmostEqual(d2["sample_duration_ms"], 1.0)
        self.assertEqual(d2["top_frames"][0]["symbol"], "Tick")

    def test_parse_duration_units_helper(self) -> None:
        mod = self._import_mod()
        self.assertAlmostEqual(mod.parse_duration_ms("1500000", "1.50 ms"), 1.5)
        self.assertAlmostEqual(mod.parse_duration_ms(None, "2.5 s"), 2500.0)
        self.assertAlmostEqual(mod.parse_duration_ms(None, "1.0 m"), 60000.0)
        self.assertAlmostEqual(mod.parse_duration_ms(None, "250 us"), 0.25)
        self.assertAlmostEqual(mod.parse_duration_ms(None, "500 µs"), 0.5)
        self.assertAlmostEqual(mod.parse_duration_ms(None, "100000 ns"), 0.1)
        self.assertAlmostEqual(mod.parse_duration_ms("bad", "bad"), 1.0)
        self.assertIsNone(mod.parse_optional_duration_ms(None, None))
        self.assertIsNone(mod.parse_optional_duration_ms("notnum", "also-bad"))

    def test_parse_security_and_error_cases(self) -> None:
        mod = self._import_mod()
        with tempfile.TemporaryDirectory() as tmp:
            bad_xml = self._write_temp_xml(tmp, "bad.xml", "<trace-query-result><unclosed>")
            c_bad, d_bad = self._run_cli("parse", "--xml", str(bad_xml), "--json")
            self.assertEqual(c_bad, 1)
            self.assertFalse(d_bad["ok"])

            dtd_xml = self._write_temp_xml(
                tmp, "dtd.xml", '<!DOCTYPE foo [<!ENTITY xxe "boom">]><trace-query-result/>'
            )
            c_dtd, d_dtd = self._run_cli("parse", "--xml", str(dtd_xml), "--json")
            self.assertEqual(c_dtd, 1)
            self.assertIn("DOCTYPE", d_dtd["error"])

            missing = Path(tmp) / "missing.xml"
            c_miss, _ = self._run_cli("parse", "--xml", str(missing), "--json")
            self.assertEqual(c_miss, 1)

            real = self._write_temp_xml(tmp, "real.xml", TIME_PROFILE_SAMPLE_XML)
            link = Path(tmp) / "link.xml"
            link.symlink_to(real)
            c_sym, d_sym = self._run_cli("parse", "--xml", str(link), "--json")
            self.assertEqual(c_sym, 1)
            self.assertIn("symlink", d_sym["error"].lower())

            c_trav, d_trav = self._run_cli("parse", "--xml", str(real) + "/../real.xml", "--json")
            self.assertEqual(c_trav, 1)
            self.assertIn("traversal", d_trav["error"].lower())

            with mock.patch.object(mod, "MAX_XML_BYTES", 32):
                c_big, d_big = self._run_cli("parse", "--xml", str(real), "--json")
            self.assertEqual(c_big, 1)
            self.assertIn("size", d_big["error"].lower())

    def test_record_dry_run_presets_and_overrides(self) -> None:
        for preset, expected_dur in (
            ("typing-scroll", 12.0),
            ("attachment-burst", 15.0),
            ("rapid-session-switch", 12.0),
            ("custom", 12.0),
        ):
            code, data = self._run_cli("record", "--pid", "4321", "--preset", preset, "--dry-run", "--json")
            self.assertEqual(code, 0)
            self.assertTrue(data["ok"])
            self.assertTrue(data["dry_run"])
            self.assertEqual(data["preset"], preset)
            self.assertEqual(data["duration_s"], expected_dur)
            self.assertEqual(data["template"], "Time Profiler")
            self.assertIn("record", data["commands"])
            self.assertIn("--attach", data["commands"]["record"])
            self.assertIn("4321", data["commands"]["record"])
            self.assertIn("time-profile", data["commands"]["export_schemas"])

        code, data = self._run_cli(
            "record",
            "--pid", "99",
            "--preset", "attachment-burst",
            "--duration", "7.5",
            "--template", "Animation Hitches",
            "--device", "00008110-AAAA",
            "--keep-trace",
            "--dry-run",
            "--json",
        )
        self.assertEqual(code, 0)
        self.assertEqual(data["time_limit"], "7.5s")
        self.assertEqual(data["template"], "Animation Hitches")
        self.assertTrue(data["keep_trace"])
        self.assertIn("--device", data["commands"]["record"])
        self.assertIn("00008110-AAAA", data["commands"]["record"])

    def test_record_validation_errors(self) -> None:
        for args in (
            ("record", "--pid", "0", "--dry-run", "--json"),
            ("record", "--pid", "12", "--duration", "-1", "--dry-run", "--json"),
            ("record", "--pid", "12", "--duration", "99999", "--dry-run", "--json"),
            ("record", "--pid", "12", "--template=-bad", "--dry-run", "--json"),
            ("record", "--pid", "12", "--device=-bad", "--dry-run", "--json"),
            ("record", "--pid", "12", "--max-hangs", "-1", "--dry-run", "--json"),
            ("record", "--pid", "12", "--max-main-thread-pct", "120", "--dry-run", "--json"),
            ("record", "--pid", "12", "--top", "0", "--dry-run", "--json"),
        ):
            code, data = self._run_cli(*args)
            self.assertEqual(code, 1, f"Expected exit 1 for {args}, got {code}: {data}")
            self.assertFalse(data["ok"])

    def test_record_live_success_and_cleanup(self) -> None:
        def fake_run(cmd, **_kwargs):
            if "record" in cmd:
                out_idx = cmd.index("--output") + 1
                trace_dir = Path(cmd[out_idx])
                trace_dir.mkdir(parents=True, exist_ok=True)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if "--toc" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=TOC_FULL_XML, stderr="")
            if "--xpath" in cmd:
                xp = cmd[cmd.index("--xpath") + 1]
                if "time-profile" in xp:
                    xml = """<trace-query-result><node><schema name="time-profile"/>
                      <row><thread id="1" fmt="Main Thread"/><weight id="2" fmt="3.00 ms">3000000</weight>
                      <backtrace id="3"><frame id="4" name="Scroll.tick()"/></backtrace></row>
                      <row><thread id="5" fmt="Worker"/><weight id="6" fmt="7.00 ms">7000000</weight>
                      <backtrace id="7"><frame id="8" name="Net.decode()"/></backtrace></row>
                    </node></trace-query-result>"""
                elif "potential-hangs" in xp:
                    xml = """<trace-query-result><node><schema name="potential-hangs"/></node></trace-query-result>"""
                else:
                    xml = """<trace-query-result><node><schema name="hang-risks"/><row/></node></trace-query-result>"""
                return subprocess.CompletedProcess(cmd, 0, stdout=xml, stderr="")
            raise AssertionError(f"Unexpected cmd: {cmd}")

        with mock.patch("subprocess.run", side_effect=fake_run):
            code, data = self._run_cli("record", "--pid", "555", "--duration", "5", "--json")
        self.assertEqual(code, 0)
        self.assertTrue(data["ok"])
        self.assertFalse(data["trace_kept"])
        self.assertIsNone(data["trace_path"])
        self.assertEqual(data["potential_hangs"], 0)
        self.assertEqual(data["hang_risks"], 1)
        self.assertAlmostEqual(data["main_thread_pct"], 30.0)

    def test_record_live_keep_trace_and_policy_fail(self) -> None:
        created: list[Path] = []

        def fake_run(cmd, **_kwargs):
            if "record" in cmd:
                trace_dir = Path(cmd[cmd.index("--output") + 1])
                trace_dir.mkdir(parents=True, exist_ok=True)
                created.append(trace_dir)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if "--toc" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=TOC_ONLY_TIME_PROFILE_XML, stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout=HANG_AND_HIGH_MAIN_XML, stderr="")

        with mock.patch("subprocess.run", side_effect=fake_run):
            code, data = self._run_cli(
                "record", "--pid", "777", "--keep-trace", "--max-hangs", "0", "--max-main-thread-pct", "55", "--json"
            )
        self.assertEqual(code, 2)
        self.assertFalse(data["ok"])
        self.assertTrue(data["trace_kept"])
        self.assertTrue(created[0].exists())
        # Clean up after test assertion
        import shutil

        shutil.rmtree(created[0], ignore_errors=True)
        shutil.rmtree(created[0].parent, ignore_errors=True)

    def test_record_live_failures_and_secret_redaction(self) -> None:
        fake_secret = "sk-" + "live9876543210abcdef"

        def fail_record(cmd, **_kwargs):
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=f"auth error token={fake_secret}")

        with mock.patch("subprocess.run", side_effect=fail_record):
            code, data = self._run_cli("record", "--pid", "10", "--json")
        self.assertEqual(code, 1)
        self.assertNotIn(fake_secret, data["error"])
        self.assertIn("[REDACTED]", data["error"])

        def fail_toc(cmd, **_kwargs):
            if "record" in cmd:
                Path(cmd[cmd.index("--output") + 1]).mkdir(parents=True, exist_ok=True)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="toc failed")

        with mock.patch("subprocess.run", side_effect=fail_toc):
            code, data = self._run_cli("record", "--pid", "10", "--json")
        self.assertEqual(code, 1)
        self.assertIn("toc", data["error"].lower())

        with mock.patch("subprocess.run", side_effect=FileNotFoundError("xcrun not found")):
            code, data = self._run_cli("record", "--pid", "10", "--json")
        self.assertEqual(code, 1)
        self.assertIn("xcrun", data["error"].lower())

        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["xcrun"], 10)):
            code, data = self._run_cli("record", "--pid", "10", "--json")
        self.assertEqual(code, 1)
        self.assertIn("timed out", data["error"].lower())

    def test_record_live_export_schema_failure(self) -> None:
        def fail_schema(cmd, **_kwargs):
            if "record" in cmd:
                Path(cmd[cmd.index("--output") + 1]).mkdir(parents=True, exist_ok=True)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if "--toc" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=TOC_ONLY_TIME_PROFILE_XML, stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="xpath error")

        with mock.patch("subprocess.run", side_effect=fail_schema):
            code, data = self._run_cli("record", "--pid", "10", "--json")
        self.assertEqual(code, 1)
        self.assertIn("time-profile", data["error"])


if __name__ == "__main__":
    unittest.main()
