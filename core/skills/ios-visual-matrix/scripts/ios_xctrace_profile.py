#!/usr/bin/env python3
"""Apple xcrun xctrace profiling & flame-summary CLI (Python 3.10+ stdlib only)."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

VERSION = "1.0.0"
MAX_XML_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_HANGS = 0
DEFAULT_MAX_MAIN_THREAD_PCT = 55.0
DEFAULT_TOP = 10
DEFAULT_TEMPLATE = "Time Profiler"
DEFAULT_DURATION_S = 12.0
MAX_DURATION_S = 3600.0
EXPORT_SCHEMAS = ("time-profile", "potential-hangs", "hang-risks")

PRESETS: dict[str, dict[str, Any]] = {
    "typing-scroll": {
        "duration_s": 12.0,
        "template": "Time Profiler",
        "description": "Measure main-thread responsiveness during rapid typing and list scrolling.",
    },
    "attachment-burst": {
        "duration_s": 15.0,
        "template": "Time Profiler",
        "description": "Profile image/attachment burst decoding, thumbnail rendering, and hang risks.",
    },
    "rapid-session-switch": {
        "duration_s": 12.0,
        "template": "Time Profiler",
        "description": "Profile main-thread churn, state teardown, and hang risks during rapid back-and-forth session switching.",
    },
    "custom": {
        "duration_s": 12.0,
        "template": "Time Profiler",
        "description": "Custom profiling session with explicit flags.",
    },
}

_MAIN_THREAD_RE = re.compile(r"\bmain[\s_-]*thread\b", re.IGNORECASE)
_DURATION_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*(ns|us|µs|μs|ms|s|m)\s*$", re.IGNORECASE)
_DTD_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SECRET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{12,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"(?i)\b(api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?([^\s'\";,&]{8,})"),
)
_UNIT_TO_MS = {
    "ns": 1e-6,
    "us": 1e-3,
    "µs": 1e-3,
    "μs": 1e-3,
    "ms": 1.0,
    "s": 1000.0,
    "m": 60_000.0,
}


class CliError(Exception):
    """Fail-closed CLI error mapped to exit code 1."""


def redact_secrets(text: str) -> str:
    """Redact common credential-like tokens from diagnostic strings."""
    cleaned = text
    for idx, pattern in enumerate(_SECRET_PATTERNS):
        if idx in (3, 4):
            cleaned = pattern.sub(lambda m: f"{m.group(1)}[REDACTED]", cleaned)
        else:
            cleaned = pattern.sub("[REDACTED]", cleaned)
    return cleaned


def _validate_safe_path(raw_path: str, label: str) -> Path:
    if not raw_path or _CTRL_RE.search(raw_path):
        raise CliError(f"Invalid {label}: empty or contains control characters.")
    if ".." in Path(raw_path).parts:
        raise CliError(f"Invalid {label}: path traversal ('..') is not allowed.")
    path = Path(raw_path)
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise CliError(f"Cannot access {label} '{path.name}': {redact_secrets(str(exc))}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise CliError(f"Invalid {label}: symlink inputs are rejected.")
    if not stat.S_ISREG(st.st_mode):
        raise CliError(f"Invalid {label}: expected a regular file.")
    if st.st_size > MAX_XML_BYTES:
        raise CliError(
            f"Invalid {label}: file size ({st.st_size} bytes) exceeds limit ({MAX_XML_BYTES} bytes)."
        )
    return path


def _validate_thresholds(max_hangs: int, max_main_thread_pct: float, top: int) -> None:
    if max_hangs < 0:
        raise CliError("Invalid --max-hangs: must be >= 0.")
    if not (0.0 <= max_main_thread_pct <= 100.0):
        raise CliError("Invalid --max-main-thread-pct: must be between 0 and 100.")
    if not (1 <= top <= 500):
        raise CliError("Invalid --top: must be between 1 and 500.")


def _validate_option_value(value: str, label: str) -> str:
    stripped = value.strip()
    if not stripped or len(stripped) > 128 or stripped.startswith("-") or _CTRL_RE.search(stripped):
        raise CliError(f"Invalid {label}: disallowed value.")
    return stripped


def _format_duration_arg(duration_s: float) -> str:
    if float(duration_s).is_integer():
        return f"{int(duration_s)}s"
    return f"{duration_s:g}s"


def parse_optional_duration_ms(text: str | None, fmt: str | None) -> float | None:
    """Parse an xctrace duration/weight value in nanoseconds text or human fmt string."""
    if text is not None:
        raw = text.strip()
        if raw:
            try:
                return int(raw) / 1_000_000.0
            except ValueError:
                pass
    if fmt is not None:
        match = _DURATION_RE.match(fmt)
        if match:
            val = float(match.group(1))
            unit = match.group(2).lower()
            return val * _UNIT_TO_MS[unit]
    return None


def parse_duration_ms(text: str | None, fmt: str | None) -> float:
    """Parse an xctrace weight value in ms, defaulting to 1.0 ms when unparseable."""
    parsed = parse_optional_duration_ms(text, fmt)
    return 1.0 if parsed is None else parsed


def _load_xml_root(xml_text: str) -> ET.Element:
    if _DTD_RE.search(xml_text):
        raise CliError("Unsafe XML rejected: DOCTYPE or ENTITY declarations are disallowed.")
    try:
        return ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise CliError(f"Malformed xctrace XML: {redact_secrets(str(exc))}") from exc


def _resolve_elem(
    elem: ET.Element,
    local_ids: dict[str, ET.Element],
    global_ids: dict[str, ET.Element],
) -> ET.Element:
    """Resolve chained ref='...' references with cycle detection."""
    current = elem
    seen: set[int] = set()
    while True:
        obj_id = id(current)
        if obj_id in seen:
            return current
        seen.add(obj_id)
        ref = current.attrib.get("ref")
        if not ref:
            return current
        target = local_ids.get(ref) or global_ids.get(ref)
        if target is None:
            return current
        current = target


def _frame_symbol(frame: ET.Element) -> str:
    name = (frame.attrib.get("name") or "").strip()
    if name:
        return name
    fmt = (frame.attrib.get("fmt") or "").strip()
    if fmt:
        return fmt
    addr = (frame.attrib.get("addr") or "").strip()
    if addr:
        return f"<unknown {addr}>"
    return "<unknown>"


def _is_main_thread(thread_elem: ET.Element | None) -> bool:
    if thread_elem is None:
        return False
    fmt = (thread_elem.attrib.get("fmt") or "").strip()
    if not fmt:
        return False
    return bool(_MAIN_THREAD_RE.search(fmt)) or fmt.lower() == "main"


def _index_elements(node: ET.Element) -> dict[str, ET.Element]:
    ids: dict[str, ET.Element] = {}
    for elem in node.iter():
        elem_id = elem.attrib.get("id")
        if elem_id:
            ids[elem_id] = elem
    return ids


def _schema_name_for_node(node: ET.Element) -> str:
    schema_elem = node.find("schema")
    if schema_elem is not None:
        return (schema_elem.attrib.get("name") or "").strip().lower()
    return (node.attrib.get("schema") or "").strip().lower()


def _parse_nodes_from_root(
    root: ET.Element,
    stats: dict[str, Any],
    frame_self: dict[str, float],
    frame_weight: dict[str, float],
) -> None:
    nodes = root.findall("node")
    if not nodes:
        nodes = [root]
    global_ids = _index_elements(root)

    for node in nodes:
        schema = _schema_name_for_node(node)
        local_ids = _index_elements(node)
        rows = node.findall("row")
        if schema in ("potential-hangs", "potential-hang"):
            stats["potential_hangs"] += len(rows)
            continue
        if schema in ("hang-risks", "hang-risk"):
            stats["hang_risks"] += len(rows)
            continue
        if schema != "time-profile":
            continue

        for row in rows:
            stats["total_samples"] += 1
            sample_time_elem = row.find("sample-time")
            if sample_time_elem is not None:
                resolved_st = _resolve_elem(sample_time_elem, local_ids, global_ids)
                st_ms = parse_optional_duration_ms(resolved_st.text, resolved_st.attrib.get("fmt"))
                if st_ms is not None:
                    stats["min_time_ms"] = st_ms if stats["min_time_ms"] is None else min(stats["min_time_ms"], st_ms)
                    stats["max_time_ms"] = st_ms if stats["max_time_ms"] is None else max(stats["max_time_ms"], st_ms)

            thread_elem = row.find("thread")
            resolved_thread = _resolve_elem(thread_elem, local_ids, global_ids) if thread_elem is not None else None
            is_main = _is_main_thread(resolved_thread)

            weight_elem = row.find("weight")
            resolved_weight = _resolve_elem(weight_elem, local_ids, global_ids) if weight_elem is not None else None
            weight_ms = (
                parse_duration_ms(resolved_weight.text, resolved_weight.attrib.get("fmt"))
                if resolved_weight is not None
                else 1.0
            )
            stats["total_weight_ms"] += weight_ms
            if is_main:
                stats["main_thread_ms"] += weight_ms

            bt_elem = row.find("backtrace")
            if bt_elem is None:
                continue
            resolved_bt = _resolve_elem(bt_elem, local_ids, global_ids)
            frames = resolved_bt.findall("frame")
            if not frames:
                continue
            seen_symbols: set[str] = set()
            for idx, frame_elem in enumerate(frames):
                resolved_frame = _resolve_elem(frame_elem, local_ids, global_ids)
                symbol = _frame_symbol(resolved_frame)
                if idx == 0:
                    frame_self[symbol] = frame_self.get(symbol, 0.0) + weight_ms
                if symbol not in seen_symbols:
                    seen_symbols.add(symbol)
                    frame_weight[symbol] = frame_weight.get(symbol, 0.0) + weight_ms


def parse_xctrace_xml_documents(
    xml_docs: list[str],
    *,
    max_hangs: int = DEFAULT_MAX_HANGS,
    max_main_thread_pct: float = DEFAULT_MAX_MAIN_THREAD_PCT,
    top: int = DEFAULT_TOP,
) -> dict[str, Any]:
    """Parse one or more xctrace export XML strings into a structured verdict."""
    _validate_thresholds(max_hangs, max_main_thread_pct, top)
    stats: dict[str, Any] = {
        "potential_hangs": 0,
        "hang_risks": 0,
        "total_samples": 0,
        "total_weight_ms": 0.0,
        "main_thread_ms": 0.0,
        "min_time_ms": None,
        "max_time_ms": None,
    }
    frame_self: dict[str, float] = {}
    frame_weight: dict[str, float] = {}

    for xml_text in xml_docs:
        root = _load_xml_root(xml_text)
        _parse_nodes_from_root(root, stats, frame_self, frame_weight)

    total_ms = stats["total_weight_ms"]
    main_ms = stats["main_thread_ms"]
    main_pct = round((main_ms / total_ms) * 100.0, 2) if total_ms > 0.0 else 0.0
    wall_span_ms = (
        round(stats["max_time_ms"] - stats["min_time_ms"], 2)
        if stats["min_time_ms"] is not None and stats["max_time_ms"] is not None
        else None
    )

    sorted_frames = sorted(
        frame_weight.items(),
        key=lambda item: (-item[1], -frame_self.get(item[0], 0.0), item[0]),
    )[:top]
    top_frames = [
        {
            "symbol": symbol,
            "self_ms": round(frame_self.get(symbol, 0.0), 2),
            "weight_ms": round(weight_ms, 2),
            "pct": round((weight_ms / total_ms) * 100.0, 2) if total_ms > 0.0 else 0.0,
        }
        for symbol, weight_ms in sorted_frames
    ]

    violations: list[dict[str, Any]] = []
    if stats["potential_hangs"] > max_hangs:
        violations.append(
            {
                "code": "potential_hangs_exceeded",
                "metric": "potential_hangs",
                "actual": stats["potential_hangs"],
                "threshold": max_hangs,
                "message": f"Potential hangs ({stats['potential_hangs']}) exceed max_hangs ({max_hangs}).",
            }
        )
    if main_pct > max_main_thread_pct:
        violations.append(
            {
                "code": "main_thread_pct_exceeded",
                "metric": "main_thread_pct",
                "actual": main_pct,
                "threshold": max_main_thread_pct,
                "message": (
                    f"Main thread CPU share ({main_pct}%) exceeds max_main_thread_pct ({max_main_thread_pct}%)."
                ),
            }
        )

    return {
        "ok": len(violations) == 0,
        "potential_hangs": stats["potential_hangs"],
        "hang_risks": stats["hang_risks"],
        "main_thread_ms": round(main_ms, 2),
        "sample_duration_ms": round(total_ms, 2),
        "main_thread_pct": main_pct,
        "wall_span_ms": wall_span_ms,
        "total_samples": stats["total_samples"],
        "top_frames": top_frames,
        "thresholds": {
            "max_hangs": max_hangs,
            "max_main_thread_pct": max_main_thread_pct,
            "top": top,
        },
        "violations": violations,
    }


def _extract_toc_schemas(toc_xml: str) -> list[str]:
    root = _load_xml_root(toc_xml)
    found: set[str] = set()
    for table in root.iter("table"):
        schema = (table.attrib.get("schema") or "").strip().lower()
        if schema in EXPORT_SCHEMAS:
            found.add(schema)
    return [schema for schema in EXPORT_SCHEMAS if schema in found]


def _build_record_plan(
    *,
    pid: int,
    duration_s: float,
    template: str,
    preset: str,
    device: str | None,
    trace_path: str,
) -> dict[str, Any]:
    time_limit = _format_duration_arg(duration_s)
    record_cmd = [
        "xcrun",
        "xctrace",
        "record",
        "--template",
        template,
        "--time-limit",
        time_limit,
    ]
    if device is not None:
        record_cmd.extend(["--device", device])
    record_cmd.extend(["--attach", str(pid), "--output", trace_path, "--no-prompt"])

    export_toc_cmd = ["xcrun", "xctrace", "export", "--input", trace_path, "--toc"]
    export_schemas = {
        schema: [
            "xcrun",
            "xctrace",
            "export",
            "--input",
            trace_path,
            "--xpath",
            f'/trace-toc/run[@number="1"]/data/table[@schema="{schema}"]',
        ]
        for schema in EXPORT_SCHEMAS
    }
    return {
        "preset": preset,
        "preset_description": PRESETS[preset]["description"],
        "time_limit": time_limit,
        "record": record_cmd,
        "export_toc": export_toc_cmd,
        "export_schemas": export_schemas,
    }


def _run_xctrace(cmd: list[str], timeout_s: float, step: str) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            cmd,
            shell=False,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except FileNotFoundError as exc:
        raise CliError(f"xcrun xctrace unavailable during {step}: {redact_secrets(str(exc))}") from exc
    except subprocess.TimeoutExpired as exc:
        raise CliError(f"xcrun xctrace {step} timed out after {int(timeout_s)}s.") from exc


def _cmd_parse(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    xml_path = _validate_safe_path(args.xml, "--xml")
    try:
        xml_text = xml_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CliError(f"Failed to read XML '{xml_path.name}': {redact_secrets(str(exc))}") from exc
    verdict = parse_xctrace_xml_documents(
        [xml_text],
        max_hangs=args.max_hangs,
        max_main_thread_pct=args.max_main_thread_pct,
        top=args.top,
    )
    return (0 if verdict["ok"] else 2), verdict


def _cmd_record(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    if args.pid <= 0:
        raise CliError("Invalid --pid: must be a positive integer.")
    _validate_thresholds(args.max_hangs, args.max_main_thread_pct, args.top)

    preset_cfg = PRESETS[args.preset]
    duration_s = float(args.duration) if args.duration is not None else float(preset_cfg["duration_s"])
    if not (0.0 < duration_s <= MAX_DURATION_S):
        raise CliError(f"Invalid --duration: must be between 0 and {int(MAX_DURATION_S)} seconds.")
    template = (
        _validate_option_value(args.template, "--template")
        if args.template is not None
        else str(preset_cfg["template"])
    )
    device = _validate_option_value(args.device, "--device") if args.device is not None else None

    if args.dry_run:
        trace_path = str(Path(tempfile.gettempdir()) / f"ios-xctrace-{args.pid}.trace")
        plan = _build_record_plan(
            pid=args.pid,
            duration_s=duration_s,
            template=template,
            preset=args.preset,
            device=device,
            trace_path=trace_path,
        )
        return 0, {
            "ok": True,
            "dry_run": True,
            "preset": plan["preset"],
            "preset_description": plan["preset_description"],
            "pid": args.pid,
            "device": device,
            "template": template,
            "duration_s": duration_s,
            "time_limit": plan["time_limit"],
            "keep_trace": bool(args.keep_trace),
            "trace_path": trace_path,
            "thresholds": {
                "max_hangs": args.max_hangs,
                "max_main_thread_pct": args.max_main_thread_pct,
                "top": args.top,
            },
            "commands": {
                "record": plan["record"],
                "export_toc": plan["export_toc"],
                "export_schemas": plan["export_schemas"],
            },
        }

    tmp_dir = Path(tempfile.mkdtemp(prefix="ios-xctrace-"))
    trace_path = tmp_dir / f"profile-{args.pid}.trace"
    plan = _build_record_plan(
        pid=args.pid,
        duration_s=duration_s,
        template=template,
        preset=args.preset,
        device=device,
        trace_path=str(trace_path),
    )

    try:
        rec = _run_xctrace(plan["record"], timeout_s=max(60.0, duration_s + 60.0), step="record")
        if rec.returncode != 0:
            detail = redact_secrets((rec.stderr or rec.stdout).strip())
            raise CliError(f"xcrun xctrace record failed (exit {rec.returncode}): {detail}")

        toc = _run_xctrace(plan["export_toc"], timeout_s=60.0, step="export --toc")
        if toc.returncode != 0:
            detail = redact_secrets((toc.stderr or toc.stdout).strip())
            raise CliError(f"xcrun xctrace export --toc failed (exit {toc.returncode}): {detail}")

        schemas = _extract_toc_schemas(toc.stdout)
        xml_docs: list[str] = []
        for schema in schemas:
            exp = _run_xctrace(plan["export_schemas"][schema], timeout_s=60.0, step=f"export {schema}")
            if exp.returncode != 0:
                detail = redact_secrets((exp.stderr or exp.stdout).strip())
                raise CliError(f"xcrun xctrace export {schema} failed (exit {exp.returncode}): {detail}")
            xml_docs.append(exp.stdout)

        verdict = parse_xctrace_xml_documents(
            xml_docs,
            max_hangs=args.max_hangs,
            max_main_thread_pct=args.max_main_thread_pct,
            top=args.top,
        )
        verdict["preset"] = args.preset
        verdict["pid"] = args.pid
        verdict["template"] = template
        verdict["duration_s"] = duration_s
        verdict["trace_kept"] = bool(args.keep_trace)
        verdict["trace_path"] = str(trace_path) if args.keep_trace else None
        return (0 if verdict["ok"] else 2), verdict
    finally:
        if not args.keep_trace:
            shutil.rmtree(tmp_dir, ignore_errors=True)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ios_xctrace_profile.py",
        description="Apple xcrun xctrace profiling & flame-summary CLI with --json output.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_parse = sub.add_parser("parse", help="Parse an xcrun xctrace export XML file.")
    p_parse.add_argument("--xml", required=True, help="Path to exported xctrace XML file.")
    p_parse.add_argument("--max-hangs", type=int, default=DEFAULT_MAX_HANGS, help="Max allowed potential hangs.")
    p_parse.add_argument(
        "--max-main-thread-pct",
        type=float,
        default=DEFAULT_MAX_MAIN_THREAD_PCT,
        help="Max allowed main-thread CPU share percentage.",
    )
    p_parse.add_argument("--top", type=int, default=DEFAULT_TOP, help="Number of top frames to emit.")
    p_parse.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_rec = sub.add_parser("record", help="Record a live trace via xcrun xctrace and summarize it.")
    p_rec.add_argument("--pid", type=int, required=True, help="Target process ID to attach.")
    p_rec.add_argument("--duration", type=float, default=None, help="Recording duration in seconds.")
    p_rec.add_argument("--template", type=str, default=None, help='Instruments template (default: "Time Profiler").')
    p_rec.add_argument(
        "--preset",
        choices=tuple(PRESETS.keys()),
        default="custom",
        help="Profiling preset (typing-scroll, attachment-burst, rapid-session-switch, custom).",
    )
    p_rec.add_argument("--device", type=str, default=None, help="Optional target device UDID or name.")
    p_rec.add_argument("--max-hangs", type=int, default=DEFAULT_MAX_HANGS, help="Max allowed potential hangs.")
    p_rec.add_argument(
        "--max-main-thread-pct",
        type=float,
        default=DEFAULT_MAX_MAIN_THREAD_PCT,
        help="Max allowed main-thread CPU share percentage.",
    )
    p_rec.add_argument("--top", type=int, default=DEFAULT_TOP, help="Number of top frames to emit.")
    p_rec.add_argument("--keep-trace", action="store_true", help="Keep the recorded .trace bundle after parsing.")
    p_rec.add_argument("--dry-run", action="store_true", help="Print xcrun xctrace command plan without recording.")
    p_rec.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "parse":
            exit_code, payload = _cmd_parse(args)
        else:
            exit_code, payload = _cmd_record(args)
    except CliError as exc:
        exit_code = 1
        payload = {"ok": False, "error": redact_secrets(str(exc))}

    json.dump(payload, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
