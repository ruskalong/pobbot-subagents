#!/usr/bin/env python3
"""Deterministic JSONL session token, cache-curve, subagent-tree, and harness-waste analyzer."""
# Owns: Read-only token accounting, cache-cliff detection, subagent-tree traversal, and waste diagnostics.
# Does Not Own: Session mutation, transcript repair, billing pricing estimation, or agent roster edits.
# Invariants: uncached + cached + cache_write == total_prompt; cache_hit_rate in [0.0, 1.0]; fail-closed I/O & redaction.

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import stat
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Constants, Redaction & Safe I/O Helpers
# ---------------------------------------------------------------------------

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
CONV_ID_RE = re.compile(r'"conversationId"\s*:\s*"([0-9a-fA-F-]{36})"')
LOG_URI_RE = re.compile(r'"logAbsoluteUri"\s*:\s*"file://([^"]+)"')
SENDER_UUID_RE = re.compile(r"\bsender=([0-9a-fA-F-]{36})\b")
CREATED_AT_RE = re.compile(r"^Created At:\s*(\S+)", re.MULTILINE)
COMPLETED_AT_RE = re.compile(r"^Completed At:\s*(\S+)", re.MULTILINE)
EXIT_CODE_RE = re.compile(r"(?:Command exited with code|Exit code[:\s]+)\s*(-?\d+)", re.IGNORECASE)

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_PEM]"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_PEM_HEADER]"),
    (re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE), r"\1 [REDACTED_TOKEN]"),
    (re.compile(r"\b(sk|pk|rk)-[A-Za-z0-9_-]{12,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_KEY]"),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd|credential)\s*([:=])\s*['\"]?([^\s'\",;}{]{4,})['\"]?"
        ),
        r"\1\2[REDACTED]",
    ),
]

_HOME_PATH_RE = re.compile(r"/(?:Users|home)/[^/\s\"'`,;)]+")
LARGE_TOOL_OUTPUT_BYTES = 16384
PROMPT_150K = 150_000
PROMPT_250K = 250_000
SEQUENTIAL_BURST_MAX_GAP_S = 90.0
TINY_DISPATCH_MAX_TURNS = 2
GIANT_SUBAGENT_MIN_TURNS = 80
GIANT_SUBAGENT_MIN_PEAK_PROMPT = PROMPT_250K
OVER_TIER_SHORT_MAX_TURNS = 5
LOW_COMPLEXITY_TYPE_PREFIXES = ("note-",)
LOW_COMPLEXITY_EXACT_TYPES = frozenset(
    {"ops-aso", "ops-promo", "ops-feishu", "ops-cf", "find-link", "review-copy", "qa-unit"}
)

DIAGNOSIS_SCHEMA_VERSION = "session-diagnosis.v1"
DIAGNOSIS_MAX_BYTES = 16384
DIAGNOSIS_EXCERPT_MAX_CHARS = 80
RETRY_WINDOW_EVENTS = 8
EVOLUTION_MIN_DURATION_S = 90.0
EVOLUTION_MIN_TOOL_CALLS = 20
CONFIG_ENV_MAX_ENTRIES = 40
RESTART_WINDOW_S = 180.0

_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_ENTRY_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_QUOTED_HISTORY_BLOCK_RE = re.compile(r"<quoted_room_history\b[\s\S]*?</quoted_room_history>", re.IGNORECASE)
_QUOTED_HISTORY_TAIL_RE = re.compile(r"<quoted_room_history\b[\s\S]*$", re.IGNORECASE)
_QUOTE_FOOTER_RE = re.compile(r"(?:\n|^)\s*---\s*(?:\n|\s+)\[Quote\s+\d+\]:[\s\S]*$", re.IGNORECASE)
_QUOTE_PREFIX_RE = re.compile(r"\[Quote\s+\d+\]\s*", re.IGNORECASE)
_AUTO_RESUME_USER_RE = re.compile(r"\[系统自动续接\]")
_SERVER_RESTART_NOTICE_RE = re.compile(
    r"(?i)(?:stopped\s+due\s+to\s+server\s+restart|subagents\s+and\s+background\s+tasks\s+have\s+been\s+stopped\s+due\s+to\s+server\s+restart|\[系统自动续接\])"
)
_CORRECTION_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:no,\s*wait|wait\s+stop|stop!|wrong|bug|broken|crash(?:ed|es|ing)?|fail(?:ed|s|ing)?|"
    r"regression|undo|revert|rollback|still\s+broken|not\s+working|doesn't\s+work|"
    r"scratch\s+that|fix\s+that|never\s+mind)\b"
    r"|不对|错了|崩了|崩溃|报错|失败|不成功|消失|遮挡|重改|回滚|还是不行|有问题|错位|闪烁|"
    r"先停|停一下|撤回|重来|改回|卡死|白屏|黑屏|闪退|打不开|没生效|不生效"
    r")"
)
_RECONNECT_CANCEL_RE = re.compile(
    r"(?i)(?:\b(?:disconnect(?:ed|ion)?|reconnect(?:ed|ing)?|cancel(?:l?ed|lation)?|restart(?:ed|ing)?|time(?:d\s*out|out)|abort(?:ed)?|broken pipe|connection reset|transport closed|sigterm|sigkill|killed)\b|断连|重连|取消|重启|超时)"
)


def _strip_quoted_context(text: str) -> str:
    """Remove quoted assistant blocks and room history wrappers before cue matching."""
    if not text:
        return ""
    cleaned = _QUOTED_HISTORY_BLOCK_RE.sub(" ", text)
    cleaned = _QUOTED_HISTORY_TAIL_RE.sub(" ", cleaned)
    cleaned = _QUOTE_FOOTER_RE.sub("", cleaned)
    cleaned = _QUOTE_PREFIX_RE.sub("", cleaned)
    return " ".join(cleaned.split())


class AuditInputError(Exception):
    """Fail-closed error for invalid CLI flags or unsafe/unreadable files."""


def redact_text(value: str, max_chars: int = 160) -> str:
    """Redact credentials and personal home prefixes, then normalize whitespace."""
    if not value:
        return ""
    out = value
    home_dir = os.environ.get("HOME", "")
    if home_dir and home_dir != "/":
        out = out.replace(home_dir, "$HOME")
    out = _HOME_PATH_RE.sub("$HOME", out)
    for pattern, repl in _SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    out = " ".join(out.split())
    if max_chars > 0 and len(out) > max_chars:
        out = out[: max(0, max_chars - 3)] + "..."
    return out


def validate_regular_file(path_str: str) -> Path:
    """Fail-closed check rejecting missing paths, traversal segments, symlinks, and directories."""
    if not path_str or "\x00" in path_str:
        raise AuditInputError("Input path is empty or contains invalid null byte.")
    raw = Path(path_str).expanduser()
    if ".." in raw.parts:
        raise AuditInputError(f"Path traversal segment '..' is not allowed: {redact_text(path_str, 200)}")
    try:
        st = os.lstat(raw)
    except OSError as exc:
        raise AuditInputError(f"Input file cannot be accessed: {redact_text(path_str, 200)} ({exc.strerror or exc})") from exc
    if stat.S_ISLNK(st.st_mode):
        raise AuditInputError(f"Symlink input rejected (fail-closed): {redact_text(path_str, 200)}")
    if stat.S_ISDIR(st.st_mode):
        raise AuditInputError(f"Directory input rejected (expected file): {redact_text(path_str, 200)}")
    if not stat.S_ISREG(st.st_mode):
        raise AuditInputError(f"Non-regular file rejected: {redact_text(path_str, 200)}")
    return raw


def safe_stat_size(path: Path) -> int | None:
    """Return regular file size via lstat without following symlinks."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    return int(st.st_size)


def safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return default
    return default


def unquote_arg(value: Any) -> Any:
    """Safely unwrap single or double JSON-encoded tool argument strings."""
    cur = value
    for _ in range(2):
        if not isinstance(cur, str):
            return cur
        stripped = cur.strip()
        if not stripped:
            return cur
        if (stripped.startswith('"') and stripped.endswith('"')) or (
            stripped.startswith("{") and stripped.endswith("}")
        ) or (stripped.startswith("[") and stripped.endswith("]")):
            try:
                cur = json.loads(stripped)
            except (json.JSONDecodeError, ValueError):
                return cur
        else:
            return cur
    return cur


def parse_timestamp_s(raw: Any) -> float | None:
    """Parse ISO-8601 strings or epoch s/ms/us/ns numbers into epoch seconds."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        val = float(raw)
        if val <= 0:
            return None
        if val > 1e16:
            return val / 1e9
        if val > 1e13:
            return val / 1e6
        if val > 1e11:
            return val / 1e3
        return val
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = dt.datetime.fromisoformat(text)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.timestamp()
    return None


def format_iso_utc(ts_s: float | None) -> str | None:
    if ts_s is None:
        return None
    return dt.datetime.fromtimestamp(ts_s, tz=dt.timezone.utc).isoformat().replace("+00:00", "Z")


def classify_model_tier(model_name: str | None) -> str:
    """Normalize a requested or actual model label into a coarse tier."""
    if not model_name:
        return "other"
    lower = model_name.lower()
    for tier in ("neon", "carbon", "helium", "hydrogen"):
        if tier in lower:
            return tier
    return "other"


def round_rate(numerator: int, denominator: int) -> float:
    if denominator <= 0:
        return 0.0
    rate = numerator / denominator
    return round(min(1.0, max(0.0, rate)), 6)


def round_pct(numerator: int, denominator: int) -> float:
    if denominator <= 0:
        return 0.0
    return round((numerator / denominator) * 100.0, 2)


def stream_jsonl_records(path: Path) -> list[dict[str, Any]]:
    """Stream JSONL objects from a validated regular file, skipping malformed lines."""
    records: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    obj = json.loads(stripped)
                except (json.JSONDecodeError, ValueError):
                    continue
                if isinstance(obj, dict):
                    records.append(obj)
    except OSError as exc:
        raise AuditInputError(f"Failed to read file: {redact_text(str(path), 200)} ({exc.strerror or exc})") from exc
    return records


# ---------------------------------------------------------------------------
# Normalized Data Models
# ---------------------------------------------------------------------------

@dataclass
class TurnRecord:
    conversation_id: str
    step_index: int
    ts_s: float | None
    model: str
    status: str
    uncached_input: int
    cached_input: int
    cache_write: int
    output: int
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    user_intent_idx: int = 0

    @property
    def total_prompt(self) -> int:
        return self.uncached_input + self.cached_input + self.cache_write

    @property
    def hit_rate(self) -> float:
        return round_rate(self.cached_input, self.total_prompt)


@dataclass
class ToolEvent:
    conversation_id: str
    step_index: int
    tool_name: str
    target_preview: str
    raw_path: str
    line_range: str
    command_preview: str
    output_bytes: int
    duration_ms: float | None
    exit_code: int | None
    next_uncached_input_delta: int = 0


@dataclass
class ConversationTrace:
    conversation_id: str
    source_path: Path | None
    depth: int = 0
    parent_id: str | None = None
    type_name: str = "main"
    role: str = ""
    requested_model: str = ""
    turns: list[TurnRecord] = field(default_factory=list)
    user_inputs: list[dict[str, Any]] = field(default_factory=list)
    checkpoints: list[dict[str, Any]] = field(default_factory=list)
    tool_events: list[ToolEvent] = field(default_factory=list)
    spawned_children: list[dict[str, Any]] = field(default_factory=list)
    referenced_ids: list[str] = field(default_factory=list)
    restart_events: list[dict[str, Any]] = field(default_factory=list)
    first_ts_s: float | None = None
    last_ts_s: float | None = None


@dataclass
class SessionMeta:
    acp_session_ids: list[str] = field(default_factory=list)
    users: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    bindings: list[dict[str, Any]] = field(default_factory=list)
    seq_regressions: list[dict[str, Any]] = field(default_factory=list)
    compacts: list[dict[str, Any]] = field(default_factory=list)
    stop_events: list[dict[str, Any]] = field(default_factory=list)
    restart_events: list[dict[str, Any]] = field(default_factory=list)
    created_at_s: float | None = None
    updated_at_s: float | None = None


# ---------------------------------------------------------------------------
# Adapters
# ---------------------------------------------------------------------------

def detect_format(records: list[dict[str, Any]]) -> str:
    """Detect session JSONL schema from parsed records."""
    for rec in records[:100]:
        rtype = rec.get("type")
        if rtype in ("meta", "binding") and "acp_session_id" in rec:
            return "pobbot_session"
        if rtype in ("PLANNER_RESPONSE", "USER_INPUT", "GENERIC", "SYSTEM_MESSAGE", "CHECKPOINT"):
            return "antigravity_transcript"
        if rtype == "assistant" and isinstance(rec.get("message"), dict) and "usage" in rec["message"]:
            return "claude_code"
        if rtype == "event_msg" and isinstance(rec.get("payload"), dict) and rec["payload"].get("type") == "token_count":
            return "codex_rollout"
        if rtype == "session_meta" and isinstance(rec.get("payload"), dict):
            return "codex_rollout"
        if rtype == "token_count":
            return "codex_rollout"
    for rec in records:
        if rec.get("type") == "meta" and ("session_id" in rec or "acp_session_id" in rec):
            return "pobbot_session"
    return "unknown"


def parse_pobbot_session(records: list[dict[str, Any]]) -> SessionMeta:
    """Extract ACP session bridges, user intents, errors, and binding seq regressions."""
    meta = SessionMeta()
    seen_ids: set[str] = set()
    prev_seq_by_id: dict[str, int] = {}

    for rec in records:
        rtype = rec.get("type")
        ts_s = parse_timestamp_s(rec.get("ts_ms") or rec.get("created_at_ms") or rec.get("timestamp"))
        if rtype == "meta":
            meta.created_at_s = parse_timestamp_s(rec.get("created_at_ms") or rec.get("created_at"))
            meta.updated_at_s = parse_timestamp_s(rec.get("updated_at_ms") or rec.get("updated_at"))
            acp_id = str(rec.get("acp_session_id") or "").strip()
            if acp_id and acp_id not in seen_ids:
                seen_ids.add(acp_id)
                meta.acp_session_ids.append(acp_id)
        elif rtype == "binding":
            acp_id = str(rec.get("acp_session_id") or "").strip()
            synced_seq = safe_int(rec.get("last_synced_seq"), default=-1)
            meta.bindings.append(
                {
                    "acp_session_id": acp_id,
                    "last_synced_seq": synced_seq,
                    "ts": format_iso_utc(ts_s),
                }
            )
            if acp_id and acp_id not in seen_ids:
                seen_ids.add(acp_id)
                meta.acp_session_ids.append(acp_id)
            if acp_id in prev_seq_by_id and synced_seq >= 0 and synced_seq < prev_seq_by_id[acp_id]:
                meta.seq_regressions.append(
                    {
                        "acp_session_id": acp_id,
                        "prev_seq": prev_seq_by_id[acp_id],
                        "new_seq": synced_seq,
                        "ts": format_iso_utc(ts_s),
                    }
                )
            if synced_seq >= 0:
                prev_seq_by_id[acp_id] = synced_seq
        elif rtype == "user":
            raw_text = str(rec.get("text") or "")
            seq = safe_int(rec.get("seq"), default=len(meta.users) + 1)
            is_auto_resume = bool(_AUTO_RESUME_USER_RE.search(raw_text))
            if is_auto_resume:
                meta.restart_events.append(
                    {
                        "seq": seq,
                        "ts_s": ts_s,
                        "ts": format_iso_utc(ts_s),
                        "source": "pobbot_auto_resume",
                        "detail": redact_text(raw_text, DIAGNOSIS_EXCERPT_MAX_CHARS),
                    }
                )
            unquoted_text = _strip_quoted_context(raw_text)
            meta.users.append(
                {
                    "seq": seq,
                    "ts_s": ts_s,
                    "ts": format_iso_utc(ts_s),
                    "redacted_preview": redact_text(raw_text, 120),
                    "match_text": redact_text(unquoted_text, 200),
                    "is_auto_resume": is_auto_resume,
                }
            )
        elif rtype == "error":
            meta.errors.append(
                {
                    "seq": safe_int(rec.get("seq"), default=-1),
                    "ts_s": ts_s,
                    "ts": format_iso_utc(ts_s),
                    "exit_code": rec.get("exit_code"),
                    "message": redact_text(str(rec.get("message") or rec.get("error") or ""), 200),
                }
            )
        elif rtype == "compact":
            meta.compacts.append(
                {
                    "seq": safe_int(rec.get("seq"), default=-1),
                    "ts_s": ts_s,
                    "ts": format_iso_utc(ts_s),
                    "pre_tokens": max(0, safe_int(rec.get("pre_tokens"), default=0)),
                    "post_tokens": max(0, safe_int(rec.get("post_tokens"), default=0)),
                }
            )
        elif rtype == "assistant":
            reason = str(rec.get("stop_reason") or "").strip().lower()
            if reason in ("steered", "cancelled", "canceled", "interrupted", "timeout", "disconnect", "disconnected", "error"):
                meta.stop_events.append(
                    {
                        "seq": safe_int(rec.get("seq"), default=-1),
                        "ts_s": ts_s,
                        "ts": format_iso_utc(ts_s),
                        "stop_reason": reason,
                    }
                )
    return meta


def _parse_generic_duration_ms(content: str) -> float | None:
    m_start = CREATED_AT_RE.search(content)
    m_end = COMPLETED_AT_RE.search(content)
    if not m_start or not m_end:
        return None
    t0 = parse_timestamp_s(m_start.group(1))
    t1 = parse_timestamp_s(m_end.group(1))
    if t0 is None or t1 is None or t1 < t0:
        return None
    return round((t1 - t0) * 1000.0, 2)


def _derive_conv_dir(transcript_path: Path) -> Path | None:
    # Expected layout: <brain>/<conv_id>/.system_generated/logs/transcript.jsonl
    if len(transcript_path.parents) >= 3 and transcript_path.parent.name == "logs":
        if transcript_path.parents[1].name == ".system_generated":
            return transcript_path.parents[2]
    return None


def parse_antigravity_transcript(
    records: list[dict[str, Any]],
    conversation_id: str,
    source_path: Path | None = None,
    depth: int = 0,
    parent_id: str | None = None,
    type_name: str = "main",
    role: str = "",
    requested_model: str = "",
) -> ConversationTrace:
    """Parse Antigravity transcript.jsonl using verified uncached/cache_read semantics."""
    trace = ConversationTrace(
        conversation_id=conversation_id,
        source_path=source_path,
        depth=depth,
        parent_id=parent_id,
        type_name=type_name,
        role=role,
        requested_model=requested_model,
    )
    conv_dir = _derive_conv_dir(source_path) if source_path is not None else None
    pending_tool_calls: list[tuple[dict[str, Any], int, float | None, int]] = []
    pending_tool_events: list[ToolEvent] = []
    prev_plan_uncached: int | None = None

    def track_ts(ts_s: float | None) -> None:
        if ts_s is None:
            return
        if trace.first_ts_s is None or ts_s < trace.first_ts_s:
            trace.first_ts_s = ts_s
        if trace.last_ts_s is None or ts_s > trace.last_ts_s:
            trace.last_ts_s = ts_s

    for idx, rec in enumerate(records):
        rtype = rec.get("type")
        step_index = safe_int(rec.get("step_index"), default=idx)
        ts_s = parse_timestamp_s(rec.get("created_at") or rec.get("timestamp"))
        track_ts(ts_s)

        if rtype == "USER_INPUT":
            pending_tool_calls = []
            raw_content = str(rec.get("content") or "")
            unquoted_content = _strip_quoted_context(raw_content)
            is_auto_resume = bool(_AUTO_RESUME_USER_RE.search(unquoted_content))
            if is_auto_resume:
                trace.restart_events.append(
                    {
                        "seq": step_index,
                        "ts_s": ts_s,
                        "ts": format_iso_utc(ts_s),
                        "source": "transcript_auto_resume",
                        "detail": redact_text(unquoted_content, DIAGNOSIS_EXCERPT_MAX_CHARS),
                    }
                )
            trace.user_inputs.append(
                {
                    "seq": step_index,
                    "ts_s": ts_s,
                    "ts": format_iso_utc(ts_s),
                    "redacted_preview": redact_text(raw_content, 120),
                    "match_text": redact_text(unquoted_content, 200),
                    "is_auto_resume": is_auto_resume,
                }
            )
        elif rtype == "CHECKPOINT":
            inp = max(0, safe_int(rec.get("input_tokens")))
            cr = max(0, safe_int(rec.get("cache_read_tokens")))
            out = max(0, safe_int(rec.get("output_tokens")))
            trace.checkpoints.append(
                {
                    "step_index": step_index,
                    "ts_s": ts_s,
                    "ts": format_iso_utc(ts_s),
                    "uncached_input": inp,
                    "cached_input": cr,
                    "output": out,
                }
            )
        elif rtype == "PLANNER_RESPONSE":
            # In Antigravity transcripts, input_tokens is uncached new input and cache_read_tokens is cache read.
            inp = max(0, safe_int(rec.get("input_tokens")))
            cr = max(0, safe_int(rec.get("cache_read_tokens")))
            out = max(0, safe_int(rec.get("output_tokens")))
            model = str(rec.get("model") or "unknown").strip() or "unknown"
            status = str(rec.get("status") or "DONE").strip() or "DONE"
            tcs = rec.get("tool_calls") if isinstance(rec.get("tool_calls"), list) else []

            if pending_tool_events:
                delta = inp - prev_plan_uncached if prev_plan_uncached is not None else inp
                for ev in pending_tool_events:
                    ev.next_uncached_input_delta = delta
                pending_tool_events = []

            prev_plan_uncached = inp
            parsed_tcs = [tc for tc in tcs if isinstance(tc, dict)]
            pending_tool_calls = [
                (tc, step_index, ts_s, call_idx)
                for call_idx, tc in enumerate(parsed_tcs)
            ]
            turn = TurnRecord(
                conversation_id=conversation_id,
                step_index=step_index,
                ts_s=ts_s,
                model=model,
                status=status,
                uncached_input=inp,
                cached_input=cr,
                cache_write=0,
                output=out,
                tool_calls=parsed_tcs,
            )
            trace.turns.append(turn)

            for tc in parsed_tcs:
                if tc.get("name") == "send_message":
                    args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                    recipient = str(unquote_arg(args.get("Recipient", "")) or "").strip()
                    if UUID_RE.match(recipient):
                        trace.referenced_ids.append(recipient)
        elif rtype == "GENERIC":
            content = str(rec.get("content") or "")
            if pending_tool_calls:
                tc, planner_step_index, planner_ts_s, call_order = pending_tool_calls.pop(0)
            else:
                tc, planner_step_index, planner_ts_s, call_order = {}, step_index, ts_s, 0
            tool_name = str(tc.get("name") or "unknown")
            args = tc.get("args") if isinstance(tc.get("args"), dict) else {}

            output_bytes = len(content.encode("utf-8", errors="replace"))
            if rec.get("truncated_fields") and conv_dir is not None:
                step_out = conv_dir / ".system_generated" / "steps" / str(step_index) / "output.txt"
                disk_bytes = safe_stat_size(step_out)
                if disk_bytes is not None and disk_bytes > output_bytes:
                    output_bytes = disk_bytes

            duration_ms = _parse_generic_duration_ms(content)
            exit_code: int | None = None
            m_exit = EXIT_CODE_RE.search(content)
            if m_exit:
                exit_code = safe_int(m_exit.group(1), default=0)

            raw_path = ""
            line_range = ""
            command_preview = ""
            target_preview = ""

            if tool_name == "read_file":
                raw_path = str(unquote_arg(args.get("Path", "")) or "")
                start_ln = unquote_arg(args.get("StartLine"))
                end_ln = unquote_arg(args.get("EndLine"))
                if start_ln is not None or end_ln is not None:
                    line_range = f"{start_ln or 1}-{end_ln or 'EOF'}"
                target_preview = redact_text(raw_path, 140)
            elif tool_name == "run_command":
                cmd = str(unquote_arg(args.get("CommandLine", "")) or "")
                command_preview = redact_text(cmd, 140)
                target_preview = command_preview
            elif tool_name == "invoke_subagent":
                sub_type = str(unquote_arg(args.get("TypeName", "")) or "").strip()
                sub_role = str(unquote_arg(args.get("Role", "")) or "").strip()
                sub_model = str(unquote_arg(args.get("Model", "")) or "").strip()
                target_preview = redact_text(f"{sub_type} ({sub_model})", 120)
                found_ids = CONV_ID_RE.findall(content)
                for cid in found_ids:
                    trace.spawned_children.append(
                        {
                            "conversation_id": cid,
                            "type_name": sub_type or "subagent",
                            "role": sub_role,
                            "requested_model": sub_model,
                            "parent_id": conversation_id,
                            "step_index": planner_step_index,
                            "ts_s": planner_ts_s,
                            "call_order": call_order,
                        }
                    )
                for uri in LOG_URI_RE.findall(content):
                    m_uuid = re.search(r"/brain/([0-9a-fA-F-]{36})/", uri)
                    if m_uuid and m_uuid.group(1) not in found_ids:
                        trace.referenced_ids.append(m_uuid.group(1))
            elif tool_name == "send_message":
                recipient = str(unquote_arg(args.get("Recipient", "")) or "").strip()
                target_preview = redact_text(f"recipient={recipient}", 100)
            else:
                target_preview = redact_text(content[:120], 100)

            ev = ToolEvent(
                conversation_id=conversation_id,
                step_index=step_index,
                tool_name=tool_name,
                target_preview=target_preview,
                raw_path=raw_path,
                line_range=line_range,
                command_preview=command_preview,
                output_bytes=output_bytes,
                duration_ms=duration_ms,
                exit_code=exit_code,
            )
            trace.tool_events.append(ev)
            pending_tool_events.append(ev)
        elif rtype == "SYSTEM_MESSAGE":
            content = str(rec.get("content") or "")
            if _SERVER_RESTART_NOTICE_RE.search(content):
                trace.restart_events.append(
                    {
                        "seq": step_index,
                        "ts_s": ts_s,
                        "ts": format_iso_utc(ts_s),
                        "source": "transcript_system_notice",
                        "detail": redact_text("stopped due to server restart", DIAGNOSIS_EXCERPT_MAX_CHARS),
                    }
                )
            for sender in SENDER_UUID_RE.findall(content):
                if UUID_RE.match(sender):
                    trace.referenced_ids.append(sender)

    return trace


def parse_claude_code(records: list[dict[str, Any]], source_path: Path) -> ConversationTrace:
    """Parse Claude Code JSONL transcripts."""
    trace = ConversationTrace(conversation_id=source_path.stem, source_path=source_path)
    for idx, rec in enumerate(records):
        rtype = rec.get("type")
        ts_s = parse_timestamp_s(rec.get("timestamp") or rec.get("created_at"))
        if ts_s is not None:
            trace.first_ts_s = ts_s if trace.first_ts_s is None else min(trace.first_ts_s, ts_s)
            trace.last_ts_s = ts_s if trace.last_ts_s is None else max(trace.last_ts_s, ts_s)

        if rtype == "user":
            msg = rec.get("message") if isinstance(rec.get("message"), dict) else {}
            content = msg.get("content", rec.get("content", ""))
            if isinstance(content, list):
                content = " ".join(str(b.get("text", "")) for b in content if isinstance(b, dict))
            trace.user_inputs.append(
                {
                    "seq": idx + 1,
                    "ts_s": ts_s,
                    "ts": format_iso_utc(ts_s),
                    "redacted_preview": redact_text(str(content), 120),
                }
            )
        elif rtype == "assistant":
            msg = rec.get("message") if isinstance(rec.get("message"), dict) else {}
            usage = msg.get("usage") if isinstance(msg.get("usage"), dict) else None
            if not usage:
                continue
            inp = max(0, safe_int(usage.get("input_tokens")))
            cr = max(0, safe_int(usage.get("cache_read_input_tokens")))
            cw = max(0, safe_int(usage.get("cache_creation_input_tokens")))
            out = max(0, safe_int(usage.get("output_tokens")))
            model = str(msg.get("model") or "claude").strip() or "claude"
            trace.turns.append(
                TurnRecord(
                    conversation_id=trace.conversation_id,
                    step_index=idx + 1,
                    ts_s=ts_s,
                    model=model,
                    status="DONE",
                    uncached_input=inp,
                    cached_input=cr,
                    cache_write=cw,
                    output=out,
                )
            )
    return trace


def parse_codex_rollout(records: list[dict[str, Any]], source_path: Path) -> ConversationTrace:
    """Parse Codex/OpenAI rollout JSONL where input_tokens INCLUDES cached_input_tokens."""
    trace = ConversationTrace(conversation_id=source_path.stem, source_path=source_path)
    model_name = "codex"
    last_total_snapshot: dict[str, int] | None = None
    saw_last_usage = False

    for idx, rec in enumerate(records):
        ts_s = parse_timestamp_s(rec.get("timestamp") or rec.get("created_at"))
        if ts_s is not None:
            trace.first_ts_s = ts_s if trace.first_ts_s is None else min(trace.first_ts_s, ts_s)
            trace.last_ts_s = ts_s if trace.last_ts_s is None else max(trace.last_ts_s, ts_s)

        rtype = rec.get("type")
        payload = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
        if rtype == "session_meta" and payload.get("model"):
            model_name = str(payload["model"])
            continue

        if rtype == "event_msg" and payload.get("type") == "user_message":
            trace.user_inputs.append(
                {
                    "seq": idx + 1,
                    "ts_s": ts_s,
                    "ts": format_iso_utc(ts_s),
                    "redacted_preview": redact_text(str(payload.get("message") or ""), 120),
                }
            )
            continue

        info: dict[str, Any] | None = None
        if rtype == "event_msg" and payload.get("type") == "token_count":
            raw_info = payload.get("info")
            if isinstance(raw_info, dict):
                info = raw_info
        elif rtype == "token_count":
            raw_info = rec.get("info")
            if isinstance(raw_info, dict):
                info = raw_info

        if not info:
            continue
        last_usage = info.get("last_token_usage")
        total_usage = info.get("total_token_usage")
        if isinstance(total_usage, dict):
            last_total_snapshot = {
                "input_tokens": max(0, safe_int(total_usage.get("input_tokens"))),
                "cached_input_tokens": max(0, safe_int(total_usage.get("cached_input_tokens"))),
                "output_tokens": max(0, safe_int(total_usage.get("output_tokens"))),
            }
        if isinstance(last_usage, dict):
            saw_last_usage = True
            total_in = max(0, safe_int(last_usage.get("input_tokens")))
            cached_in = max(0, safe_int(last_usage.get("cached_input_tokens")))
            uncached_in = max(0, total_in - cached_in)
            out = max(0, safe_int(last_usage.get("output_tokens")))
            trace.turns.append(
                TurnRecord(
                    conversation_id=trace.conversation_id,
                    step_index=idx + 1,
                    ts_s=ts_s,
                    model=model_name,
                    status="DONE",
                    uncached_input=uncached_in,
                    cached_input=cached_in,
                    cache_write=0,
                    output=out,
                )
            )

    if not saw_last_usage and last_total_snapshot is not None:
        total_in = last_total_snapshot["input_tokens"]
        cached_in = last_total_snapshot["cached_input_tokens"]
        trace.turns.append(
            TurnRecord(
                conversation_id=trace.conversation_id,
                step_index=1,
                ts_s=trace.last_ts_s,
                model=model_name,
                status="DONE",
                uncached_input=max(0, total_in - cached_in),
                cached_input=cached_in,
                cache_write=0,
                output=last_total_snapshot["output_tokens"],
            )
        )
    return trace


# ---------------------------------------------------------------------------
# TreeResolver
# ---------------------------------------------------------------------------

def _transcript_path_for(brain_root: Path, conv_id: str) -> Path:
    return brain_root / conv_id / ".system_generated" / "logs" / "transcript.jsonl"


def resolve_antigravity_tree(
    root_ids: list[str],
    brain_root: Path,
    max_depth: int,
    preloaded_root: ConversationTrace | None = None,
) -> tuple[list[ConversationTrace], list[str], list[str]]:
    """Recursively resolve subagent transcripts with cycle guard and max-depth limit."""
    traces: list[ConversationTrace] = []
    found_paths: list[str] = []
    missing_paths: list[str] = []
    visited: set[str] = set()

    queue: list[dict[str, Any]] = []
    if preloaded_root is not None:
        visited.add(preloaded_root.conversation_id)
        traces.append(preloaded_root)
        if preloaded_root.source_path is not None:
            found_paths.append(redact_text(str(preloaded_root.source_path), 240))
        _enqueue_children(preloaded_root, queue, visited, max_depth)
    else:
        for rid in root_ids:
            if rid and rid not in visited:
                visited.add(rid)
                queue.append(
                    {
                        "conversation_id": rid,
                        "depth": 0,
                        "parent_id": None,
                        "type_name": "main",
                        "role": "",
                        "requested_model": "",
                    }
                )

    while queue:
        item = queue.pop(0)
        cid = item["conversation_id"]
        depth = item["depth"]
        tpath = _transcript_path_for(brain_root, cid)
        if safe_stat_size(tpath) is None:
            missing_paths.append(redact_text(str(tpath), 240))
            continue
        found_paths.append(redact_text(str(tpath), 240))
        recs = stream_jsonl_records(tpath)
        trace = parse_antigravity_transcript(
            recs,
            conversation_id=cid,
            source_path=tpath,
            depth=depth,
            parent_id=item["parent_id"],
            type_name=item["type_name"],
            role=item["role"],
            requested_model=item["requested_model"],
        )
        traces.append(trace)
        _enqueue_children(trace, queue, visited, max_depth)

    return traces, found_paths, missing_paths


def _enqueue_children(
    trace: ConversationTrace,
    queue: list[dict[str, Any]],
    visited: set[str],
    max_depth: int,
) -> None:
    if trace.depth >= max_depth:
        return
    spawned_map: dict[str, dict[str, str]] = {}
    for ch in trace.spawned_children:
        cid = ch["conversation_id"]
        if cid and cid not in visited and cid not in spawned_map:
            spawned_map[cid] = ch
            visited.add(cid)
            queue.append(
                {
                    "conversation_id": cid,
                    "depth": trace.depth + 1,
                    "parent_id": trace.conversation_id,
                    "type_name": ch["type_name"],
                    "role": ch["role"],
                    "requested_model": ch["requested_model"],
                }
            )
    for ref_id in trace.referenced_ids:
        if ref_id and ref_id not in visited:
            visited.add(ref_id)
            queue.append(
                {
                    "conversation_id": ref_id,
                    "depth": trace.depth + 1,
                    "parent_id": trace.conversation_id,
                    "type_name": "linked",
                    "role": "",
                    "requested_model": "",
                }
            )


# ---------------------------------------------------------------------------
# Analyzers
# ---------------------------------------------------------------------------

def _summarize_turns(turns: list[TurnRecord]) -> dict[str, Any]:
    uncached = sum(t.uncached_input for t in turns)
    cached = sum(t.cached_input for t in turns)
    cwrite = sum(t.cache_write for t in turns)
    total_prompt = uncached + cached + cwrite
    output = sum(t.output for t in turns)
    return {
        "turns": len(turns),
        "uncached_input": uncached,
        "cached_input": cached,
        "cache_write": cwrite,
        "total_prompt": total_prompt,
        "output": output,
        "overall_cache_hit_rate": round_rate(cached, total_prompt),
        "effective_uncached_ratio": round_rate(uncached, total_prompt),
    }


def _compute_zero_cache_stats(turns: list[TurnRecord]) -> dict[str, Any]:
    """Count consecutive and total turns with 0% cache hit rate (total_prompt > 0)."""
    streaks: list[dict[str, Any]] = []
    cur_start: int | None = None
    cur_end: int | None = None
    cur_len = 0
    cur_uncached = 0
    total_zero = 0
    total_uncached = 0

    def flush() -> None:
        nonlocal cur_start, cur_end, cur_len, cur_uncached
        if cur_len > 0 and cur_start is not None and cur_end is not None:
            streaks.append(
                {
                    "start_step": cur_start,
                    "end_step": cur_end,
                    "length": cur_len,
                    "uncached_tokens": cur_uncached,
                }
            )
        cur_start = None
        cur_end = None
        cur_len = 0
        cur_uncached = 0

    for turn in turns:
        if turn.total_prompt > 0 and turn.cached_input == 0:
            total_zero += 1
            total_uncached += turn.uncached_input
            if cur_len == 0:
                cur_start = turn.step_index
            cur_end = turn.step_index
            cur_len += 1
            cur_uncached += turn.uncached_input
        else:
            flush()
    flush()

    max_streak = max((s["length"] for s in streaks), default=0)
    return {
        "max_streak": max_streak,
        "total_zero_cache_turns": total_zero,
        "uncached_tokens_total": total_uncached,
        "streaks": streaks,
    }


def build_subagent_zero_cache_summary(traces: list[ConversationTrace]) -> dict[str, Any]:
    """Aggregate zero-cache turn statistics across all subagent traces."""
    total_zero = 0
    total_uncached = 0
    max_streak_any = 0
    by_subagent: list[dict[str, Any]] = []

    for tr in traces:
        if tr.depth == 0:
            continue
        stats = _compute_zero_cache_stats(tr.turns)
        if stats["total_zero_cache_turns"] > 0:
            total_zero += stats["total_zero_cache_turns"]
            total_uncached += stats["uncached_tokens_total"]
            max_streak_any = max(max_streak_any, stats["max_streak"])
            by_subagent.append(
                {
                    "conversation_id": tr.conversation_id,
                    "type_name": redact_text(tr.type_name, 80),
                    "zero_cache_turns": stats["total_zero_cache_turns"],
                    "max_consecutive_streak": stats["max_streak"],
                    "uncached_tokens": stats["uncached_tokens_total"],
                }
            )
    by_subagent.sort(key=lambda x: (-x["zero_cache_turns"], -x["uncached_tokens"], x["conversation_id"]))
    return {
        "total_zero_cache_turns": total_zero,
        "uncached_tokens_total": total_uncached,
        "max_streak_any_subagent": max_streak_any,
        "by_subagent": by_subagent,
    }


def build_cache_curve(
    main_trace: ConversationTrace | None,
    cliff_drop: float,
    all_traces: list[ConversationTrace] | None = None,
) -> dict[str, Any]:
    """Compute per-turn hit-rate curve, cache cliffs, and zero-cache turn streaks."""
    subagent_zero = build_subagent_zero_cache_summary(all_traces or [])
    if main_trace is None:
        return {
            "main_turns": [],
            "cache_cliffs": [],
            "consecutive_zero_cache_turns": _compute_zero_cache_stats([]),
            "subagent_zero_cache_turns": subagent_zero,
        }
    checkpoint_ts = [cp["ts_s"] for cp in main_trace.checkpoints if cp.get("ts_s") is not None]
    checkpoint_steps = [cp["step_index"] for cp in main_trace.checkpoints]

    main_turns: list[dict[str, Any]] = []
    cache_cliffs: list[dict[str, Any]] = []
    prev: TurnRecord | None = None

    for turn in main_trace.turns:
        is_cliff = False
        if prev is not None and prev.total_prompt > 0 and turn.total_prompt > 0:
            drop = prev.hit_rate - turn.hit_rate
            if drop >= cliff_drop and (turn.total_prompt >= 500 or prev.hit_rate >= 0.5):
                is_cliff = True
                gap_s = (
                    round(turn.ts_s - prev.ts_s, 2)
                    if turn.ts_s is not None and prev.ts_s is not None
                    else None
                )
                crossed_ckpt = any(prev.step_index < cs < turn.step_index for cs in checkpoint_steps) or any(
                    prev.ts_s is not None and turn.ts_s is not None and prev.ts_s <= ct <= turn.ts_s
                    for ct in checkpoint_ts
                )
                if crossed_ckpt:
                    cause = "compaction_checkpoint"
                elif gap_s is not None and gap_s >= 300:
                    cause = "idle_ttl_expiry"
                elif turn.total_prompt - prev.total_prompt > prev.total_prompt * 0.25:
                    cause = "prompt_growth_spike"
                else:
                    cause = "prefix_mutation_or_rebind"
                cache_cliffs.append(
                    {
                        "step_index": turn.step_index,
                        "ts": format_iso_utc(turn.ts_s),
                        "prev_hit_rate": prev.hit_rate,
                        "hit_rate": turn.hit_rate,
                        "prev_total_prompt": prev.total_prompt,
                        "total_prompt": turn.total_prompt,
                        "uncached_spike": turn.uncached_input - prev.uncached_input,
                        "gap_seconds": gap_s,
                        "likely_cause": cause,
                    }
                )
        main_turns.append(
            {
                "step_index": turn.step_index,
                "ts": format_iso_utc(turn.ts_s),
                "total_prompt": turn.total_prompt,
                "uncached_input": turn.uncached_input,
                "cached_input": turn.cached_input,
                "hit_rate": turn.hit_rate,
                "status": turn.status,
                "is_cache_cliff": is_cliff,
            }
        )
        prev = turn

    return {
        "main_turns": main_turns,
        "cache_cliffs": cache_cliffs,
        "consecutive_zero_cache_turns": _compute_zero_cache_stats(main_trace.turns),
        "subagent_zero_cache_turns": subagent_zero,
    }


def build_user_intent_timeline(
    session_meta: SessionMeta | None,
    main_trace: ConversationTrace | None,
) -> list[dict[str, Any]]:
    """Slice main conversation turns into user intent segments."""
    intents_src: list[dict[str, Any]] = []
    if session_meta and session_meta.users:
        intents_src = session_meta.users
    elif main_trace and main_trace.user_inputs:
        intents_src = main_trace.user_inputs

    if not intents_src:
        return []

    segments: list[dict[str, Any]] = []
    for idx, u in enumerate(intents_src):
        segments.append(
            {
                "idx": idx,
                "seq": u.get("seq", idx + 1),
                "ts": u.get("ts"),
                "redacted_preview": u.get("redacted_preview", ""),
                "turn_range": None,
                "turns": 0,
                "subagents_spawned": 0,
                "uncached_input": 0,
                "cached_input": 0,
                "output": 0,
                "canceled_turns": 0,
                "interrupted_or_error": False,
                "_steps": [],
                "_ts_s": u.get("ts_s"),
            }
        )

    if main_trace is not None:
        # Assign each turn to the latest intent whose timestamp <= turn.ts + 2s (or step order fallback).
        intent_ts = [s["_ts_s"] for s in segments]
        all_have_ts = all(t is not None for t in intent_ts)
        for turn in main_trace.turns:
            seg_idx = 0
            if all_have_ts and turn.ts_s is not None:
                for i, its in enumerate(intent_ts):
                    if its is not None and its <= turn.ts_s + 2.0:
                        seg_idx = i
            else:
                for i, s in enumerate(segments):
                    if turn.step_index >= safe_int(s["seq"], default=0):
                        seg_idx = i
            turn.user_intent_idx = seg_idx
            seg = segments[seg_idx]
            seg["turns"] += 1
            seg["uncached_input"] += turn.uncached_input
            seg["cached_input"] += turn.cached_input
            seg["output"] += turn.output
            seg["_steps"].append(turn.step_index)
            if turn.status.upper() == "CANCELED":
                seg["canceled_turns"] += 1
                seg["interrupted_or_error"] = True
            for tc in turn.tool_calls:
                if tc.get("name") == "invoke_subagent":
                    seg["subagents_spawned"] += 1

    if session_meta and session_meta.errors:
        for err in session_meta.errors:
            ets = err.get("ts_s")
            target_idx = 0
            if ets is not None:
                for i, seg in enumerate(segments):
                    if seg["_ts_s"] is not None and seg["_ts_s"] <= ets:
                        target_idx = i
            segments[target_idx]["interrupted_or_error"] = True

    cleaned: list[dict[str, Any]] = []
    for seg in segments:
        steps = seg.pop("_steps")
        seg.pop("_ts_s")
        seg["turn_range"] = [min(steps), max(steps)] if steps else None
        cleaned.append(seg)
    return cleaned


def build_model_tier_breakdown(all_turns: list[TurnRecord]) -> dict[str, Any]:
    """Aggregate usage by exact model name and coarse tier."""
    by_model: dict[str, dict[str, int]] = defaultdict(
        lambda: {"calls": 0, "uncached_input": 0, "cached_input": 0, "output": 0}
    )
    by_tier: dict[str, dict[str, int]] = defaultdict(
        lambda: {"calls": 0, "uncached_input": 0, "cached_input": 0, "output": 0}
    )
    grand_uncached = sum(t.uncached_input for t in all_turns)

    for turn in all_turns:
        model = turn.model or "unknown"
        tier = classify_model_tier(model)
        for bucket in (by_model[model], by_tier[tier]):
            bucket["calls"] += 1
            bucket["uncached_input"] += turn.uncached_input
            bucket["cached_input"] += turn.cached_input
            bucket["output"] += turn.output

    def finalize(mapping: dict[str, dict[str, int]]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for key in sorted(mapping.keys()):
            val = mapping[key]
            out[key] = {
                **val,
                "share_of_uncached_pct": round_pct(val["uncached_input"], grand_uncached),
            }
        return out

    return {"by_model": finalize(by_model), "by_tier": finalize(by_tier)}


def _duplicate_reads_for_trace(trace: ConversationTrace) -> list[dict[str, Any]]:
    grouped: dict[str, list[ToolEvent]] = defaultdict(list)
    for ev in trace.tool_events:
        if ev.tool_name == "read_file" and ev.raw_path:
            grouped[ev.raw_path].append(ev)
    dups: list[dict[str, Any]] = []
    for raw_path, events in grouped.items():
        if len(events) >= 2:
            dups.append(
                {
                    "conversation_id": trace.conversation_id,
                    "path_preview": redact_text(raw_path, 140),
                    "read_count": len(events),
                    "line_ranges": [e.line_range or "full" for e in events],
                    "estimated_bytes": sum(e.output_bytes for e in events),
                }
            )
    return dups


def _failed_commands_for_trace(trace: ConversationTrace) -> list[dict[str, Any]]:
    grouped: dict[str, list[ToolEvent]] = defaultdict(list)
    for ev in trace.tool_events:
        if ev.tool_name == "run_command" and ev.exit_code is not None and ev.exit_code != 0:
            key = ev.command_preview or f"step_{ev.step_index}"
            grouped[key].append(ev)
    results: list[dict[str, Any]] = []
    for cmd_preview, events in grouped.items():
        results.append(
            {
                "conversation_id": trace.conversation_id,
                "command_preview": cmd_preview,
                "fail_count": len(events),
                "exit_codes": [int(e.exit_code) for e in events if e.exit_code is not None],
                "steps": [e.step_index for e in events],
                "is_retry_cluster": len(events) >= 2,
            }
        )
    return results


def build_subagent_tree(
    traces: list[ConversationTrace],
    grand_prompt: int,
    grand_uncached: int,
    dup_counts_by_cid: dict[str, int],
    fail_counts_by_cid: dict[str, int],
) -> list[dict[str, Any]]:
    """Build flat subagent tree list sorted by depth and prompt volume."""
    nodes: list[dict[str, Any]] = []
    for trace in traces:
        if trace.depth == 0:
            continue
        summary = _summarize_turns(trace.turns)
        actual_models = sorted({t.model for t in trace.turns if t.model})
        tier_src = trace.requested_model or (actual_models[0] if actual_models else "")
        canceled_count = sum(1 for t in trace.turns if t.status.upper() == "CANCELED")
        zero_cache_stats = _compute_zero_cache_stats(trace.turns)
        nodes.append(
            {
                "conversation_id": trace.conversation_id,
                "depth": trace.depth,
                "parent_id": trace.parent_id,
                "type_name": trace.type_name,
                "role": trace.role,
                "requested_model": trace.requested_model,
                "actual_models": actual_models,
                "model_tier": classify_model_tier(tier_src),
                "turns": summary["turns"],
                "canceled_turns": canceled_count,
                "uncached_input": summary["uncached_input"],
                "cached_input": summary["cached_input"],
                "output": summary["output"],
                "total_prompt": summary["total_prompt"],
                "share_of_grand_total_prompt_pct": round_pct(summary["total_prompt"], grand_prompt),
                "share_of_grand_total_uncached_pct": round_pct(summary["uncached_input"], grand_uncached),
                "cache_hit_rate": summary["overall_cache_hit_rate"],
                "zero_cache_turns": zero_cache_stats["total_zero_cache_turns"],
                "max_consecutive_zero_cache_turns": zero_cache_stats["max_streak"],
                "duplicate_file_read_count": dup_counts_by_cid.get(trace.conversation_id, 0),
                "failed_command_count": fail_counts_by_cid.get(trace.conversation_id, 0),
            }
        )
    nodes.sort(key=lambda n: (n["depth"], -n["total_prompt"], n["conversation_id"]))
    return nodes


def build_waste_diagnostics(
    main_trace: ConversationTrace | None,
    all_traces: list[ConversationTrace],
    session_meta: SessionMeta | None,
    top_n: int,
) -> tuple[dict[str, Any], dict[str, int], dict[str, int]]:
    """Compute canceled sunk tokens, tool bloat, duplicate reads, retries, pressure, and boundary checks."""
    def canceled_bucket(turns: list[TurnRecord]) -> dict[str, Any]:
        c_turns = [t for t in turns if t.status.upper() == "CANCELED"]
        return {
            "count": len(c_turns),
            "sunk_uncached_input": sum(t.uncached_input for t in c_turns),
            "sunk_cached_input": sum(t.cached_input for t in c_turns),
            "sunk_output": sum(t.output for t in c_turns),
            "steps": [
                {"conversation_id": t.conversation_id, "step_index": t.step_index}
                for t in c_turns
            ],
        }

    all_turns = [t for tr in all_traces for t in tr.turns]
    canceled_turns = {
        "main": canceled_bucket(main_trace.turns if main_trace else []),
        "total": canceled_bucket(all_turns),
    }

    acp_rebinds_and_errors = {
        "error_count": len(session_meta.errors) if session_meta else 0,
        "errors": session_meta.errors if session_meta else [],
        "rebind_count": len(session_meta.bindings) if session_meta else 0,
        "seq_regressions": session_meta.seq_regressions if session_meta else [],
        "bindings": session_meta.bindings if session_meta else [],
    }

    all_events = [ev for tr in all_traces for ev in tr.tool_events]
    top_bloat_events = sorted(
        all_events,
        key=lambda e: (-e.output_bytes, -e.next_uncached_input_delta, e.step_index),
    )[:top_n]
    top_tool_bloat = [
        {
            "conversation_id": e.conversation_id,
            "step_index": e.step_index,
            "tool_name": e.tool_name,
            "target_preview": e.target_preview,
            "output_bytes": e.output_bytes,
            "duration_ms": e.duration_ms,
            "next_uncached_input_delta": e.next_uncached_input_delta,
        }
        for e in top_bloat_events
    ]

    duplicate_file_reads: list[dict[str, Any]] = []
    dup_counts_by_cid: dict[str, int] = {}
    failed_command_retries: list[dict[str, Any]] = []
    fail_counts_by_cid: dict[str, int] = {}

    for tr in all_traces:
        dups = _duplicate_reads_for_trace(tr)
        duplicate_file_reads.extend(dups)
        dup_counts_by_cid[tr.conversation_id] = sum(d["read_count"] - 1 for d in dups)

        fails = _failed_commands_for_trace(tr)
        failed_command_retries.extend(fails)
        fail_counts_by_cid[tr.conversation_id] = sum(f["fail_count"] for f in fails)

    duplicate_file_reads.sort(key=lambda d: (-d["read_count"], -d["estimated_bytes"]))
    failed_command_retries.sort(key=lambda f: (-f["fail_count"], f["command_preview"]))

    # Compaction & context pressure
    main_peak = max((t.total_prompt for t in main_trace.turns), default=0) if main_trace else 0
    sub_peaks: list[dict[str, Any]] = []
    for tr in all_traces:
        if tr.depth == 0:
            continue
        peak = max((t.total_prompt for t in tr.turns), default=0)
        if peak > 0:
            sub_peaks.append({"conversation_id": tr.conversation_id, "type_name": tr.type_name, "peak_prompt": peak})
    sub_peaks.sort(key=lambda x: -x["peak_prompt"])

    turns_over_150k = sum(1 for t in all_turns if t.total_prompt >= PROMPT_150K)
    turns_over_250k = sum(1 for t in all_turns if t.total_prompt >= PROMPT_250K)
    est_resend_150k = sum(max(0, t.total_prompt - PROMPT_150K) for t in all_turns if t.total_prompt >= PROMPT_150K)
    est_resend_250k = sum(max(0, t.total_prompt - PROMPT_250K) for t in all_turns if t.total_prompt >= PROMPT_250K)
    all_ckpts = [cp for tr in all_traces for cp in tr.checkpoints]
    ckpt_tokens = {
        "uncached_input": sum(cp["uncached_input"] for cp in all_ckpts),
        "cached_input": sum(cp["cached_input"] for cp in all_ckpts),
        "output": sum(cp["output"] for cp in all_ckpts),
    }

    compaction_and_context_pressure = {
        "main_peak_prompt": main_peak,
        "subagent_top5_peaks": sub_peaks[:5],
        "turns_over_150k": turns_over_150k,
        "turns_over_250k": turns_over_250k,
        "estimated_resend_overhead_over_150k": est_resend_150k,
        "estimated_resend_overhead_over_250k": est_resend_250k,
        "checkpoint_count": len(all_ckpts),
        "checkpoint_tokens": ckpt_tokens,
    }

    # Main agent boundary checks (did orchestrator run heavy file reads / commands directly?)
    main_events = main_trace.tool_events if main_trace else []
    direct_reads = [e for e in main_events if e.tool_name == "read_file"]
    direct_cmds = [e for e in main_events if e.tool_name == "run_command"]
    heavy_direct = [e for e in (direct_reads + direct_cmds) if e.output_bytes >= LARGE_TOOL_OUTPUT_BYTES]
    heavy_direct.sort(key=lambda e: -e.output_bytes)
    main_agent_boundary_checks = {
        "direct_read_file_count": len(direct_reads),
        "direct_run_command_count": len(direct_cmds),
        "large_tool_output_count": len(heavy_direct),
        "total_direct_tool_bytes": sum(e.output_bytes for e in (direct_reads + direct_cmds)),
        "large_outputs": [
            {
                "step_index": e.step_index,
                "tool_name": e.tool_name,
                "target_preview": e.target_preview,
                "output_bytes": e.output_bytes,
            }
            for e in heavy_direct[:top_n]
        ],
    }

    waste = {
        "canceled_turns": canceled_turns,
        "acp_rebinds_and_errors": acp_rebinds_and_errors,
        "top_tool_bloat": top_tool_bloat,
        "duplicate_file_reads": duplicate_file_reads[:top_n],
        "failed_command_retries": failed_command_retries[:top_n],
        "compaction_and_context_pressure": compaction_and_context_pressure,
        "main_agent_boundary_checks": main_agent_boundary_checks,
    }
    return waste, dup_counts_by_cid, fail_counts_by_cid


# ---------------------------------------------------------------------------
# Orchestration & CLI
# ---------------------------------------------------------------------------

def _is_low_complexity_type(type_name: str) -> bool:
    normalized = type_name.strip().lower()
    if normalized in LOW_COMPLEXITY_EXACT_TYPES:
        return True
    return any(normalized.startswith(prefix) for prefix in LOW_COMPLEXITY_TYPE_PREFIXES)


def _child_dispatch_status(child_trace: ConversationTrace | None) -> str:
    if child_trace is None:
        return "missing"
    if not child_trace.turns:
        return "empty"
    canceled = sum(1 for t in child_trace.turns if t.status.upper() == "CANCELED")
    if canceled == len(child_trace.turns):
        return "canceled"
    if canceled > 0:
        return "has_canceled"
    return "done"


def analyze_dispatch_trace(
    all_traces: list[ConversationTrace],
    input_path_str: str,
    detected_format: str,
    measurement_mode: str,
    session_duration_s: float,
    sequential_gap_s: float = SEQUENTIAL_BURST_MAX_GAP_S,
) -> dict[str, Any]:
    """Pure analyzer producing dispatch timeline, parallelism, split, and routing diagnostics."""
    trace_by_id = {tr.conversation_id: tr for tr in all_traces}
    raw_spawns: list[dict[str, Any]] = []
    for tr in all_traces:
        for ch in tr.spawned_children:
            raw_spawns.append(
                {
                    "conversation_id": str(ch.get("conversation_id") or ""),
                    "parent_id": str(ch.get("parent_id") or tr.conversation_id),
                    "parent_depth": tr.depth,
                    "step_index": safe_int(ch.get("step_index"), default=0),
                    "ts_s": ch.get("ts_s") if isinstance(ch.get("ts_s"), (int, float)) else None,
                    "call_order": safe_int(ch.get("call_order"), default=0),
                    "type_name": redact_text(str(ch.get("type_name") or "subagent"), 80),
                    "role": redact_text(str(ch.get("role") or ""), 120),
                    "requested_model": redact_text(str(ch.get("requested_model") or ""), 100),
                }
            )

    raw_spawns.sort(
        key=lambda item: (
            item["ts_s"] is None,
            item["ts_s"] if item["ts_s"] is not None else 0.0,
            item["parent_depth"],
            item["step_index"],
            item["call_order"],
            item["conversation_id"],
        )
    )

    batch_id_map: dict[tuple[str, int], str] = {}
    batches: dict[str, list[dict[str, Any]]] = {}
    dispatch_timeline: list[dict[str, Any]] = []

    for sp in raw_spawns:
        batch_key = (sp["parent_id"], sp["step_index"])
        if batch_key not in batch_id_map:
            batch_id = f"batch_{len(batch_id_map) + 1}"
            batch_id_map[batch_key] = batch_id
            batches[batch_id] = []
        batch_id = batch_id_map[batch_key]

        child_trace = trace_by_id.get(sp["conversation_id"])
        child_turns = len(child_trace.turns) if child_trace is not None else 0
        child_prompt = sum(t.total_prompt for t in child_trace.turns) if child_trace is not None else 0
        actual_models = sorted({t.model for t in child_trace.turns if t.model}) if child_trace is not None else []
        tier_src = sp["requested_model"] or (actual_models[0] if actual_models else "")
        model_tier = classify_model_tier(tier_src)
        status = _child_dispatch_status(child_trace)

        event = {
            "step_index": sp["step_index"],
            "ts": format_iso_utc(sp["ts_s"]),
            "conversation_id": sp["conversation_id"],
            "type_name": sp["type_name"],
            "role": sp["role"],
            "requested_model": sp["requested_model"],
            "model_tier": model_tier,
            "turns": child_turns,
            "prompt_tokens": child_prompt,
            "status": status,
            "parallel_batch_id": batch_id,
        }
        dispatch_timeline.append(event)
        batches[batch_id].append(
            {
                "event": event,
                "parent_id": sp["parent_id"],
                "ts_s": sp["ts_s"],
            }
        )

    total_invocations = len(dispatch_timeline)
    batch_sizes = [len(items) for items in batches.values()]
    total_batches = len(batch_sizes)
    parallel_batches = sum(1 for sz in batch_sizes if sz >= 2)
    single_dispatch_batches = sum(1 for sz in batch_sizes if sz == 1)
    max_batch_concurrency = max(batch_sizes, default=0)
    avg_batch_size = round(total_invocations / total_batches, 2) if total_batches > 0 else 0.0

    # Detect short-interval contiguous single-dispatch bursts per parent.
    batches_by_parent: dict[str, list[tuple[str, list[dict[str, Any]]]]] = defaultdict(list)
    for bid, items in batches.items():
        batches_by_parent[items[0]["parent_id"]].append((bid, items))

    sequential_bursts: list[dict[str, Any]] = []
    for parent_id, p_batches in batches_by_parent.items():
        cur_run: list[tuple[str, dict[str, Any]]] = []
        gaps: list[float] = []

        def flush_burst() -> None:
            nonlocal cur_run, gaps
            if len(cur_run) >= 2:
                ts_vals = [entry["ts_s"] for _, entry in cur_run if entry["ts_s"] is not None]
                span_s = round(ts_vals[-1] - ts_vals[0], 2) if len(ts_vals) >= 2 else 0.0
                sequential_bursts.append(
                    {
                        "parent_id": parent_id,
                        "batch_ids": [bid for bid, _ in cur_run],
                        "step_indices": [entry["event"]["step_index"] for _, entry in cur_run],
                        "type_names": [entry["event"]["type_name"] for _, entry in cur_run],
                        "count": len(cur_run),
                        "span_seconds": span_s,
                        "max_gap_seconds": round(max(gaps), 2) if gaps else 0.0,
                    }
                )
            cur_run = []
            gaps = []

        for bid, items in p_batches:
            if len(items) != 1:
                flush_burst()
                continue
            entry = items[0]
            if not cur_run:
                cur_run.append((bid, entry))
                continue
            prev_ts = cur_run[-1][1]["ts_s"]
            cur_ts = entry["ts_s"]
            if prev_ts is not None and cur_ts is not None and 0.0 <= (cur_ts - prev_ts) <= sequential_gap_s:
                gaps.append(cur_ts - prev_ts)
                cur_run.append((bid, entry))
            else:
                flush_burst()
                cur_run.append((bid, entry))
        flush_burst()

    # Split signals grouped by type_name (invocations >= 2).
    total_subagent_prompt = sum(ev["prompt_tokens"] for ev in dispatch_timeline)
    by_type: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in dispatch_timeline:
        by_type[ev["type_name"]].append(ev)

    split_signals: list[dict[str, Any]] = []
    for type_name, events in by_type.items():
        if len(events) < 2:
            continue
        distinct_roles = sorted({ev["role"] for ev in events if ev["role"]})
        distinct_role_count = len(distinct_roles)
        invocations = len(events)
        if invocations >= 4 and distinct_role_count >= 2:
            signal_level = "strong"
        elif invocations >= 2 and distinct_role_count >= 2:
            signal_level = "watch"
        else:
            signal_level = "normal"
        type_prompt = sum(ev["prompt_tokens"] for ev in events)
        split_signals.append(
            {
                "type_name": type_name,
                "invocations": invocations,
                "share_of_invocations_pct": round_pct(invocations, total_invocations),
                "distinct_roles": distinct_roles,
                "distinct_role_count": distinct_role_count,
                "total_turns": sum(ev["turns"] for ev in events),
                "total_prompt_tokens": type_prompt,
                "share_of_subagent_prompt_pct": round_pct(type_prompt, total_subagent_prompt),
                "signal_level": signal_level,
            }
        )
    split_signals.sort(key=lambda s: (-s["invocations"], -s["total_prompt_tokens"], s["type_name"]))

    # Granularity and routing audit.
    tiny_dispatches = [
        {
            "conversation_id": ev["conversation_id"],
            "step_index": ev["step_index"],
            "type_name": ev["type_name"],
            "role": ev["role"],
            "turns": ev["turns"],
            "prompt_tokens": ev["prompt_tokens"],
            "model_tier": ev["model_tier"],
        }
        for ev in dispatch_timeline
        if ev["status"] != "missing" and ev["turns"] <= TINY_DISPATCH_MAX_TURNS
    ]

    giant_long_lived_subagents: list[dict[str, Any]] = []
    for tr in all_traces:
        if tr.depth == 0:
            continue
        turn_count = len(tr.turns)
        peak_prompt = max((t.total_prompt for t in tr.turns), default=0)
        reasons: list[str] = []
        if turn_count >= GIANT_SUBAGENT_MIN_TURNS:
            reasons.append("turns>=80")
        if peak_prompt >= GIANT_SUBAGENT_MIN_PEAK_PROMPT:
            reasons.append("peak_prompt>=250k")
        if reasons:
            actual_models = sorted({t.model for t in tr.turns if t.model})
            tier_src = tr.requested_model or (actual_models[0] if actual_models else "")
            giant_long_lived_subagents.append(
                {
                    "conversation_id": tr.conversation_id,
                    "type_name": redact_text(tr.type_name, 80),
                    "role": redact_text(tr.role, 120),
                    "turns": turn_count,
                    "peak_prompt": peak_prompt,
                    "total_prompt": sum(t.total_prompt for t in tr.turns),
                    "model_tier": classify_model_tier(tier_src),
                    "reasons": reasons,
                }
            )
    giant_long_lived_subagents.sort(key=lambda g: (-g["turns"], -g["peak_prompt"], g["conversation_id"]))

    by_type_role: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for ev in dispatch_timeline:
        by_type_role[(ev["type_name"], ev["role"])].append(ev)

    duplicate_role_dispatches = [
        {
            "type_name": type_name,
            "role": role,
            "count": len(events),
            "step_indices": [ev["step_index"] for ev in events],
            "conversation_ids": [ev["conversation_id"] for ev in events],
            "parallel_batch_ids": [ev["parallel_batch_id"] for ev in events],
        }
        for (type_name, role), events in sorted(by_type_role.items())
        if len(events) >= 2
    ]

    over_tiered_dispatches: list[dict[str, Any]] = []
    for ev in dispatch_timeline:
        if ev["model_tier"] != "neon":
            continue
        reasons = []
        if ev["status"] != "missing" and ev["turns"] <= OVER_TIER_SHORT_MAX_TURNS:
            reasons.append("short_task_on_neon")
        if _is_low_complexity_type(ev["type_name"]):
            reasons.append("low_complexity_role_on_neon")
        if reasons:
            over_tiered_dispatches.append(
                {
                    "conversation_id": ev["conversation_id"],
                    "step_index": ev["step_index"],
                    "type_name": ev["type_name"],
                    "role": ev["role"],
                    "requested_model": ev["requested_model"],
                    "model_tier": ev["model_tier"],
                    "turns": ev["turns"],
                    "prompt_tokens": ev["prompt_tokens"],
                    "reasons": reasons,
                }
            )

    return {
        "meta": {
            "input_path": redact_text(input_path_str, 240),
            "detected_format": detected_format,
            "measurement_mode": measurement_mode,
            "total_subagent_invocations": total_invocations,
            "unique_type_names": len(by_type),
            "session_duration_s": session_duration_s,
        },
        "dispatch_timeline": dispatch_timeline,
        "parallelism_audit": {
            "total_batches": total_batches,
            "parallel_batches": parallel_batches,
            "single_dispatch_batches": single_dispatch_batches,
            "max_batch_concurrency": max_batch_concurrency,
            "avg_batch_size": avg_batch_size,
            "sequential_bursts": sequential_bursts,
        },
        "split_signals": split_signals,
        "granularity_and_routing_audit": {
            "tiny_dispatches": tiny_dispatches,
            "giant_long_lived_subagents": giant_long_lived_subagents,
            "duplicate_role_dispatches": duplicate_role_dispatches,
            "over_tiered_dispatches": over_tiered_dispatches,
        },
    }


# ---------------------------------------------------------------------------
# Layer A Diagnosis Mode (session-diagnosis.v1)
# ---------------------------------------------------------------------------

def _default_sessions_dir() -> Path:
    env_dir = os.environ.get("POBBOT_SESSIONS_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "PobBot" / "sessions"
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else Path.home() / ".local" / "share"
    return base / "pobbot" / "sessions"


def resolve_session_id_path(session_id: str, sessions_dir_str: str | None) -> Path:
    """Resolve <sessions_dir>/<session_id>.jsonl safely with lstat and traversal guards."""
    sid = (session_id or "").strip()
    if not sid or "\x00" in sid or ".." in sid or "/" in sid or "\\" in sid or not _SAFE_SESSION_ID_RE.match(sid):
        raise AuditInputError(f"Invalid --session-id: {redact_text(session_id, 80)}")
    sessions_dir = Path(sessions_dir_str).expanduser() if sessions_dir_str else _default_sessions_dir()
    if ".." in sessions_dir.parts or "\x00" in str(sessions_dir):
        raise AuditInputError(f"Traversal segment not allowed in --sessions-dir: {redact_text(str(sessions_dir), 160)}")
    try:
        dir_st = os.lstat(sessions_dir)
    except OSError as exc:
        raise AuditInputError(
            f"Sessions directory cannot be accessed: {redact_text(str(sessions_dir), 160)} ({exc.strerror or exc})"
        ) from exc
    if stat.S_ISLNK(dir_st.st_mode):
        raise AuditInputError(f"Symlink sessions directory rejected (fail-closed): {redact_text(str(sessions_dir), 160)}")
    if not stat.S_ISDIR(dir_st.st_mode):
        raise AuditInputError(f"Sessions directory is not a directory: {redact_text(str(sessions_dir), 160)}")
    candidate = sessions_dir / f"{sid}.jsonl"
    validated = validate_regular_file(str(candidate))
    if validated.parent != sessions_dir:
        raise AuditInputError("Resolved session path escaped sessions directory.")
    return validated


def load_pricing_table(pricing_path_str: str | None) -> dict[str, dict[str, float]] | None:
    """Load explicit optional model pricing JSON (never fabricate USD without it)."""
    if not pricing_path_str:
        return None
    path = validate_regular_file(pricing_path_str)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise AuditInputError(f"Invalid --pricing-json file: {redact_text(str(exc), 160)}") from exc
    if not isinstance(raw, dict):
        raise AuditInputError("--pricing-json root must be a JSON object mapping model names to rate dicts.")
    table: dict[str, dict[str, float]] = {}
    for model, rates in raw.items():
        if not isinstance(model, str) or not isinstance(rates, dict):
            continue
        parsed: dict[str, float] = {}
        for key in ("input_per_1m", "cached_input_per_1m", "output_per_1m"):
            val = rates.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 0:
                parsed[key] = float(val)
        if parsed:
            table[model] = parsed
    return table


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(rank)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = rank - lo
    return round(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac, 2)


def build_tool_call_latency(all_traces: list[ConversationTrace], top_n: int) -> dict[str, Any]:
    """Compute overall and per-tool p50/p95 latencies, call counts, and error counts."""
    all_durations: list[float] = []
    total_count = 0
    total_errors = 0
    by_tool_durations: dict[str, list[float]] = defaultdict(list)
    by_tool_counts: dict[str, int] = defaultdict(int)
    by_tool_errors: dict[str, int] = defaultdict(int)

    for tr in all_traces:
        for ev in tr.tool_events:
            name = ev.tool_name or "unknown"
            total_count += 1
            by_tool_counts[name] += 1
            if ev.exit_code is not None and ev.exit_code != 0:
                total_errors += 1
                by_tool_errors[name] += 1
            if ev.duration_ms is not None and ev.duration_ms >= 0:
                all_durations.append(ev.duration_ms)
                by_tool_durations[name].append(ev.duration_ms)

    all_durations.sort()
    by_tool: list[dict[str, Any]] = []
    for name, count in by_tool_counts.items():
        durs = sorted(by_tool_durations.get(name, []))
        by_tool.append(
            {
                "tool_name": redact_text(name, 48),
                "p50_ms": _percentile(durs, 50.0),
                "p95_ms": _percentile(durs, 95.0),
                "count": count,
                "timed_count": len(durs),
                "error_count": by_tool_errors.get(name, 0),
            }
        )
    by_tool.sort(key=lambda item: (-item["p95_ms"], -item["count"], item["tool_name"]))
    return {
        "overall": {
            "p50_ms": _percentile(all_durations, 50.0),
            "p95_ms": _percentile(all_durations, 95.0),
            "count": total_count,
            "timed_count": len(all_durations),
            "error_count": total_errors,
        },
        "by_tool": by_tool[:top_n],
    }


def _tool_event_key(ev: ToolEvent) -> tuple[str, str]:
    preview = ev.command_preview or ev.target_preview or ev.raw_path or ev.tool_name
    return (ev.tool_name or "unknown", redact_text(preview, DIAGNOSIS_EXCERPT_MAX_CHARS))


def build_retry_loops(all_traces: list[ConversationTrace]) -> list[dict[str, Any]]:
    """Detect repeated consecutive or windowed failures of the same tool or command."""
    loops: list[dict[str, Any]] = []
    for tr in all_traces:
        failures_by_key: dict[tuple[str, str], list[tuple[int, ToolEvent]]] = defaultdict(list)
        for pos, ev in enumerate(tr.tool_events):
            if ev.exit_code is not None and ev.exit_code != 0:
                failures_by_key[_tool_event_key(ev)].append((pos, ev))
        for (tool_name, target_preview), entries in failures_by_key.items():
            if len(entries) < 2:
                continue
            max_consec = 1
            cur_consec = 1
            in_window = False
            for idx in range(1, len(entries)):
                gap = entries[idx][0] - entries[idx - 1][0]
                if gap == 1:
                    cur_consec += 1
                    max_consec = max(max_consec, cur_consec)
                else:
                    cur_consec = 1
                if gap <= RETRY_WINDOW_EVENTS:
                    in_window = True
            if max_consec < 2 and not in_window:
                continue
            loops.append(
                {
                    "conversation_id": tr.conversation_id,
                    "tool_name": redact_text(tool_name, 48),
                    "target_preview": target_preview,
                    "failure_count": len(entries),
                    "consecutive_max": max_consec,
                    "exit_codes": [int(e.exit_code) for _, e in entries if e.exit_code is not None][:8],
                    "steps": [e.step_index for _, e in entries][:8],
                    "loop_type": "consecutive" if max_consec >= 2 else "windowed",
                }
            )
    loops.sort(key=lambda item: (-item["failure_count"], -item["consecutive_max"], item["tool_name"]))
    return loops


def _open_dir_nofollow(path: Path, dir_fd: int | None = None) -> int | None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    target = str(path) if dir_fd is None else path.name
    try:
        return os.open(target, flags) if dir_fd is None else os.open(target, flags, dir_fd=dir_fd)
    except OSError:
        return None


def discover_existing_environment(config_root_str: str | None) -> dict[str, list[str]]:
    """Safely inventory rule basenames and skill slugs without reading contents or following symlinks."""
    if config_root_str is not None:
        if not config_root_str or "\x00" in config_root_str:
            raise AuditInputError("Invalid --config-root: empty or contains null byte.")
        cfg_root = Path(config_root_str).expanduser()
        if ".." in cfg_root.parts:
            raise AuditInputError("Path traversal segment '..' is not allowed in --config-root.")
    else:
        cfg_root = Path.home() / ".gemini" / "config"

    empty: dict[str, list[str]] = {"rules": [], "skills": []}
    cfg_fd = _open_dir_nofollow(cfg_root)
    if cfg_fd is None:
        return empty

    rules: list[str] = []
    skills: list[str] = []
    try:
        rules_fd = _open_dir_nofollow(Path("rules"), dir_fd=cfg_fd)
        if rules_fd is not None:
            try:
                for name in sorted(os.listdir(rules_fd)):
                    if not name.endswith(".md") or not _SAFE_ENTRY_NAME_RE.match(name):
                        continue
                    try:
                        st = os.stat(name, dir_fd=rules_fd, follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode):
                        rules.append(name)
                        if len(rules) >= CONFIG_ENV_MAX_ENTRIES:
                            break
            except OSError:
                pass
            finally:
                os.close(rules_fd)

        skills_fd = _open_dir_nofollow(Path("skills"), dir_fd=cfg_fd)
        if skills_fd is not None:
            try:
                for name in sorted(os.listdir(skills_fd)):
                    if not _SAFE_ENTRY_NAME_RE.match(name):
                        continue
                    try:
                        st = os.stat(name, dir_fd=skills_fd, follow_symlinks=False)
                    except OSError:
                        continue
                    if not stat.S_ISDIR(st.st_mode):
                        continue
                    sub_fd = _open_dir_nofollow(Path(name), dir_fd=skills_fd)
                    if sub_fd is None:
                        continue
                    try:
                        mst = os.stat("SKILL.md", dir_fd=sub_fd, follow_symlinks=False)
                        if stat.S_ISREG(mst.st_mode):
                            skills.append(name)
                            if len(skills) >= CONFIG_ENV_MAX_ENTRIES:
                                break
                    except OSError:
                        continue
                    finally:
                        os.close(sub_fd)
            except OSError:
                pass
            finally:
                os.close(skills_fd)
    finally:
        os.close(cfg_fd)

    return {"rules": rules, "skills": skills}


def _collect_restart_timestamps(
    session_meta: SessionMeta | None,
    all_traces: list[ConversationTrace],
) -> list[float]:
    timestamps: list[float] = []
    if session_meta:
        for ev in session_meta.restart_events:
            if ev.get("ts_s") is not None:
                timestamps.append(float(ev["ts_s"]))
    for tr in all_traces:
        for ev in tr.restart_events:
            if ev.get("ts_s") is not None:
                timestamps.append(float(ev["ts_s"]))
    return sorted(timestamps)


def _is_restart_interrupted(
    turn_ts_s: float | None,
    restart_ts_list: list[float],
    window_s: float = RESTART_WINDOW_S,
) -> bool:
    if turn_ts_s is None or not restart_ts_list:
        return False
    for r_ts in restart_ts_list:
        delta = r_ts - turn_ts_s
        if -10.0 <= delta <= window_s:
            return True
    return False


_NON_RESTART_CANCEL_STATUSES = ("CANCELED", "CANCELLED")
_NON_RESTART_ERROR_STATUSES = ("ERROR", "FAILED", "TIMEOUT", "DISCONNECTED")
_KEEP_TRAILING_NUMBER_PREV_WORDS = frozenset(
    {"phase", "milestone", "slice", "tab", "step", "batch", "stage", "part", "tier", "wave", "v", "m", "p", "l", "u", "q"}
)


def _normalize_rework_role(role: str) -> str:
    """Normalize a subagent role string so retry suffixes collapse while milestones stay distinct."""
    s = (role or "").strip().lower()
    if not s:
        return ""
    s = re.sub(r"\s*\((?:retry|attempt|round|pass|run|r)\s*#?\d+\)\s*$", "", s)
    s = re.sub(r"\s+(?:retry|attempt|round|pass|r)\s*#?\d+\s*$", "", s)
    match = re.match(r"^(.*\S)\s+(?:#(\d+)|(\d+))$", s)
    if match:
        prefix = match.group(1)
        prev_word = re.split(r"[\s\-_/()]+", prefix)[-1]
        if match.group(2) is not None or prev_word not in _KEEP_TRAILING_NUMBER_PREV_WORDS:
            s = prefix
    return re.sub(r"\s+", " ", s).strip()


def _classify_turn_interruptions(
    all_traces: list[ConversationTrace],
    restart_ts_list: list[float] | None = None,
) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
    """Return (non_restart_canceled, non_restart_error, restart_canceled) turn counts per conversation."""
    r_ts = restart_ts_list or []
    non_restart_canceled: dict[str, int] = {}
    non_restart_error: dict[str, int] = {}
    restart_canceled: dict[str, int] = {}
    for tr in all_traces:
        genuine_c = 0
        genuine_e = 0
        restart_c = 0
        for turn in tr.turns:
            st = turn.status.upper()
            if st in _NON_RESTART_CANCEL_STATUSES:
                if _is_restart_interrupted(turn.ts_s, r_ts):
                    restart_c += 1
                else:
                    genuine_c += 1
            elif st in _NON_RESTART_ERROR_STATUSES:
                if not _is_restart_interrupted(turn.ts_s, r_ts):
                    genuine_e += 1
        non_restart_canceled[tr.conversation_id] = genuine_c
        non_restart_error[tr.conversation_id] = genuine_e
        restart_canceled[tr.conversation_id] = restart_c
    return non_restart_canceled, non_restart_error, restart_canceled


def count_distinct_subagent_tasks(
    all_traces: list[ConversationTrace],
    subagent_tree: list[dict[str, Any]],
    restart_ts_list: list[float] | None = None,
) -> int:
    """Count unique successful milestone subagent dispatches (excluding restart-only and failed nodes)."""
    nr_canceled, nr_error, _r_canceled = _classify_turn_interruptions(all_traces, restart_ts_list)
    seen: set[tuple[str, str, str]] = set()
    for node in subagent_tree:
        cid = str(node["conversation_id"])
        if int(node.get("turns", 0)) <= 0:
            continue
        if nr_canceled.get(cid, 0) > 0 or nr_error.get(cid, 0) > 0:
            continue
        parent_id = str(node.get("parent_id") or "root")
        type_name = str(node.get("type_name") or "subagent")
        norm_role = _normalize_rework_role(str(node.get("role") or ""))
        seen.add((parent_id, type_name, norm_role if norm_role else cid))
    return len(seen)


def build_rework_loops(
    all_traces: list[ConversationTrace],
    subagent_tree: list[dict[str, Any]],
    restart_ts_list: list[float] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Detect subagent same-role retries, failure/cancel-triggered retries, and non-restart canceled turns."""
    non_restart_canceled_by_cid, non_restart_error_by_cid, restart_canceled_by_cid = _classify_turn_interruptions(
        all_traces, restart_ts_list
    )

    def non_restart_bad(cid: str) -> int:
        return non_restart_canceled_by_cid.get(cid, 0) + non_restart_error_by_cid.get(cid, 0)

    def is_clean_restart_only_node(node: dict[str, Any]) -> bool:
        cid = str(node["conversation_id"])
        return restart_canceled_by_cid.get(cid, 0) > 0 and non_restart_bad(cid) == 0

    first_ts_by_cid: dict[str, float] = {}
    spawn_order_by_cid: dict[str, tuple[int, int]] = {}
    for tr in all_traces:
        if tr.first_ts_s is not None:
            first_ts_by_cid[tr.conversation_id] = tr.first_ts_s
        for idx, sp in enumerate(tr.spawned_children):
            scid = str(sp.get("conversation_id") or "")
            if scid and scid not in spawn_order_by_cid:
                spawn_order_by_cid[scid] = (int(sp.get("step_index") or 0), idx)

    def node_sort_key(node: dict[str, Any]) -> tuple[float, int, int, str]:
        cid = str(node["conversation_id"])
        has_ts = 0 if cid in first_ts_by_cid else 1
        ts = first_ts_by_cid.get(cid, 0.0)
        step_idx, sp_idx = spawn_order_by_cid.get(cid, (10**9, 10**9))
        if has_ts == 0:
            return (ts, step_idx, sp_idx, cid)
        return (float("inf"), step_idx, sp_idx, cid)

    loops: list[dict[str, Any]] = []
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for node in subagent_tree:
        if is_clean_restart_only_node(node):
            continue
        key = (str(node.get("parent_id") or "root"), str(node.get("type_name") or "subagent"))
        grouped[key].append(node)

    covered_cids: set[str] = set()
    for (parent_id, type_name), raw_nodes in grouped.items():
        nodes = sorted(raw_nodes, key=node_sort_key)
        n_count = len(nodes)
        if n_count < 2:
            continue

        uf_parent = list(range(n_count))

        def find(x: int) -> int:
            while uf_parent[x] != x:
                uf_parent[x] = uf_parent[uf_parent[x]]
                x = uf_parent[x]
            return x

        def union(a: int, b: int) -> None:
            ra, rb = find(a), find(b)
            if ra != rb:
                if ra < rb:
                    uf_parent[rb] = ra
                else:
                    uf_parent[ra] = rb

        same_role_flags: set[int] = set()
        failure_retry_flags: set[int] = set()

        # Rule 1: Same (parent_id, type_name) AND same non-empty normalized role.
        role_first_idx: dict[str, int] = {}
        for idx, node in enumerate(nodes):
            norm_role = _normalize_rework_role(str(node.get("role") or ""))
            if not norm_role:
                continue
            if norm_role in role_first_idx:
                union(role_first_idx[norm_role], idx)
                same_role_flags.add(idx)
                same_role_flags.add(role_first_idx[norm_role])
            else:
                role_first_idx[norm_role] = idx

        # Rule 2: Explicit non-restart failure/cancel immediately followed by next same-(parent_id, type_name) dispatch.
        for idx in range(n_count - 1):
            cid_i = str(nodes[idx]["conversation_id"])
            if non_restart_bad(cid_i) > 0:
                union(idx, idx + 1)
                failure_retry_flags.add(idx)
                failure_retry_flags.add(idx + 1)

        clusters: dict[int, list[int]] = defaultdict(list)
        for idx in range(n_count):
            clusters[find(idx)].append(idx)

        for member_indices in clusters.values():
            if len(member_indices) < 2:
                continue
            cluster_nodes = [nodes[i] for i in sorted(member_indices)]
            first_cid = str(cluster_nodes[0]["conversation_id"])
            rework_turns = sum(int(n["turns"]) for n in cluster_nodes[1:]) + non_restart_bad(first_cid)
            has_cancel = any(non_restart_canceled_by_cid.get(str(n["conversation_id"]), 0) > 0 for n in cluster_nodes)
            has_fail = any(non_restart_error_by_cid.get(str(n["conversation_id"]), 0) > 0 for n in cluster_nodes)
            has_same_role = any(i in same_role_flags for i in member_indices)
            if has_same_role:
                signal = "repeat_with_cancel" if has_cancel else ("repeat_with_failure" if has_fail else "repeat_same_role")
            else:
                signal = "retry_after_cancel" if has_cancel else "retry_after_failure"
            loops.append(
                {
                    "kind": "subagent_repeat_cycle",
                    "type_name": redact_text(type_name, 48),
                    "role": redact_text(str(cluster_nodes[0].get("role") or ""), 64),
                    "parent_id": parent_id,
                    "cycle_count": len(cluster_nodes),
                    "rework_turns": rework_turns,
                    "conversation_ids": [str(n["conversation_id"]) for n in cluster_nodes][:6],
                    "signal": signal,
                }
            )
            covered_cids.update(str(n["conversation_id"]) for n in cluster_nodes)

    for node in subagent_tree:
        cid = str(node["conversation_id"])
        if cid in covered_cids:
            continue
        canceled = non_restart_canceled_by_cid.get(cid, 0)
        if canceled > 0:
            loops.append(
                {
                    "kind": "canceled_subagent_turns",
                    "type_name": redact_text(str(node.get("type_name") or "subagent"), 48),
                    "role": redact_text(str(node.get("role") or ""), 64),
                    "parent_id": str(node.get("parent_id") or "root"),
                    "cycle_count": 1,
                    "rework_turns": canceled,
                    "conversation_ids": [cid],
                    "signal": "canceled_turns",
                }
            )
            covered_cids.add(cid)

    main_canceled = sum(non_restart_canceled_by_cid.get(tr.conversation_id, 0) for tr in all_traces if tr.depth == 0)
    if main_canceled > 0:
        loops.append(
            {
                "kind": "canceled_main_turns",
                "type_name": "main",
                "parent_id": "root",
                "cycle_count": main_canceled,
                "rework_turns": main_canceled,
                "conversation_ids": [tr.conversation_id for tr in all_traces if tr.depth == 0][:1],
                "signal": "canceled_turns",
            }
        )

    loops.sort(key=lambda item: (-item["rework_turns"], -item["cycle_count"], item["type_name"]))
    total_rework_turns = sum(int(item["rework_turns"]) for item in loops)
    return loops, total_rework_turns


def build_user_correction_signals(
    session_meta: SessionMeta | None,
    main_trace: ConversationTrace | None,
) -> list[dict[str, Any]]:
    """Detect explicit defect/rejection/regression user turns with redacted <= 80-char excerpts."""
    signals: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    def add(source: str, seq: int, ts: str | None, signal: str, text: str) -> None:
        excerpt = redact_text(text, DIAGNOSIS_EXCERPT_MAX_CHARS)
        key = (source, seq, signal)
        if key in seen:
            return
        seen.add(key)
        signals.append(
            {
                "source": source,
                "seq": seq,
                "ts": ts,
                "signal": signal,
                "excerpt": excerpt,
            }
        )

    if session_meta:
        for u in session_meta.users:
            if u.get("is_auto_resume"):
                continue
            match_text = str(u.get("match_text") if u.get("match_text") is not None else u.get("redacted_preview") or "")
            if _CORRECTION_RE.search(match_text):
                add("user_message", int(u.get("seq", 0)), u.get("ts"), "correction_cue", str(u.get("redacted_preview") or match_text))
        for ev in session_meta.stop_events:
            if ev.get("stop_reason") == "steered":
                add("steered_turn", int(ev.get("seq", 0)), ev.get("ts"), "steered", "")

    if main_trace:
        for u in main_trace.user_inputs:
            if u.get("is_auto_resume"):
                continue
            match_text = str(u.get("match_text") if u.get("match_text") is not None else u.get("redacted_preview") or "")
            if _CORRECTION_RE.search(match_text):
                add("user_message", int(u.get("seq", 0)), u.get("ts"), "correction_cue", str(u.get("redacted_preview") or match_text))

    return signals


def _classify_reconnect_kind(text: str) -> str:
    lower = text.lower()
    if "server restart" in lower or "系统自动续接" in text:
        return "server_restart"
    if "time" in lower and "out" in lower or "超时" in text:
        return "timeout"
    if "disconnect" in lower or "reconnect" in lower or "broken pipe" in lower or "connection reset" in lower or "transport closed" in lower or "断连" in text or "重连" in text:
        return "disconnect"
    if "cancel" in lower or "abort" in lower or "取消" in text:
        return "cancel"
    if "restart" in lower or "sigterm" in lower or "sigkill" in lower or "重启" in text:
        return "restart"
    return "error"


def build_reconnect_cancel_events(
    session_meta: SessionMeta | None,
    all_traces: list[ConversationTrace],
    restart_ts_list: list[float] | None = None,
) -> list[dict[str, Any]]:
    """Collect disconnects, server restarts, cancellations, timeouts, and ACP seq regressions."""
    r_ts = restart_ts_list if restart_ts_list is not None else _collect_restart_timestamps(session_meta, all_traces)
    events: list[dict[str, Any]] = []
    if session_meta:
        for reg in session_meta.seq_regressions:
            events.append(
                {
                    "event_kind": "reconnect_seq_regression",
                    "source": "pobbot_binding",
                    "seq": safe_int(reg.get("new_seq"), default=-1),
                    "ts": reg.get("ts"),
                    "detail": f"seq {reg.get('prev_seq')}->{reg.get('new_seq')}",
                }
            )
        for rev in session_meta.restart_events:
            events.append(
                {
                    "event_kind": "server_restart",
                    "source": str(rev.get("source") or "pobbot_auto_resume"),
                    "seq": safe_int(rev.get("seq"), default=-1),
                    "ts": rev.get("ts"),
                    "detail": redact_text(str(rev.get("detail") or "server_restart"), DIAGNOSIS_EXCERPT_MAX_CHARS),
                }
            )
        for err in session_meta.errors:
            msg = str(err.get("message") or "")
            kind = _classify_reconnect_kind(msg) if _RECONNECT_CANCEL_RE.search(msg) else "error"
            events.append(
                {
                    "event_kind": kind,
                    "source": "pobbot_error",
                    "seq": safe_int(err.get("seq"), default=-1),
                    "ts": err.get("ts"),
                    "detail": redact_text(msg, DIAGNOSIS_EXCERPT_MAX_CHARS),
                }
            )
        for ev in session_meta.stop_events:
            reason = str(ev.get("stop_reason") or "")
            if reason == "steered":
                continue
            kind = _classify_reconnect_kind(reason)
            detail = reason
            if kind == "cancel" and _is_restart_interrupted(ev.get("ts_s"), r_ts):
                kind = "server_restart"
                detail = f"{reason}(server_restart)"
            events.append(
                {
                    "event_kind": kind,
                    "source": "pobbot_stop_reason",
                    "seq": safe_int(ev.get("seq"), default=-1),
                    "ts": ev.get("ts"),
                    "detail": redact_text(detail, DIAGNOSIS_EXCERPT_MAX_CHARS),
                }
            )

    for tr in all_traces:
        for rev in tr.restart_events:
            events.append(
                {
                    "event_kind": "server_restart",
                    "source": str(rev.get("source") or "transcript_system_notice"),
                    "seq": safe_int(rev.get("seq"), default=-1),
                    "ts": rev.get("ts"),
                    "detail": redact_text(str(rev.get("detail") or "server_restart"), DIAGNOSIS_EXCERPT_MAX_CHARS),
                }
            )
        for turn in tr.turns:
            st = turn.status.upper()
            if st in ("CANCELED", "CANCELLED", "TIMEOUT", "DISCONNECTED", "ERROR", "FAILED"):
                kind = _classify_reconnect_kind(st)
                detail = f"{tr.type_name}:{st}"
                if kind == "cancel" and _is_restart_interrupted(turn.ts_s, r_ts):
                    kind = "server_restart"
                    detail = f"{tr.type_name}:{st}(server_restart)"
                events.append(
                    {
                        "event_kind": kind,
                        "source": "transcript_turn",
                        "seq": turn.step_index,
                        "ts": format_iso_utc(turn.ts_s),
                        "detail": redact_text(detail, DIAGNOSIS_EXCERPT_MAX_CHARS),
                    }
                )
    return events


def build_cost_breakdown(
    all_turns: list[TurnRecord],
    pricing: dict[str, dict[str, float]] | None = None,
) -> list[dict[str, Any]]:
    """Group token usage by model; usd_estimate is strictly null unless explicit pricing is provided."""
    grouped: dict[str, dict[str, int]] = defaultdict(
        lambda: {"calls": 0, "input_tokens": 0, "cached_input_tokens": 0, "cache_write_tokens": 0, "output_tokens": 0}
    )
    for turn in all_turns:
        model = turn.model or "unknown"
        bucket = grouped[model]
        bucket["calls"] += 1
        bucket["input_tokens"] += turn.uncached_input
        bucket["cached_input_tokens"] += turn.cached_input
        bucket["cache_write_tokens"] += turn.cache_write
        bucket["output_tokens"] += turn.output

    rows: list[dict[str, Any]] = []
    for model, bucket in grouped.items():
        usd_estimate: float | None = None
        if pricing and model in pricing:
            rates = pricing[model]
            in_rate = rates.get("input_per_1m", 0.0)
            cr_rate = rates.get("cached_input_per_1m", 0.0)
            out_rate = rates.get("output_per_1m", 0.0)
            usd_estimate = round(
                ((bucket["input_tokens"] + bucket["cache_write_tokens"]) / 1_000_000.0) * in_rate
                + (bucket["cached_input_tokens"] / 1_000_000.0) * cr_rate
                + (bucket["output_tokens"] / 1_000_000.0) * out_rate,
                6,
            )
        rows.append(
            {
                "model": redact_text(model, 64),
                "tier": classify_model_tier(model),
                "calls": bucket["calls"],
                "input_tokens": bucket["input_tokens"],
                "cached_input_tokens": bucket["cached_input_tokens"],
                "cache_write_tokens": bucket["cache_write_tokens"],
                "output_tokens": bucket["output_tokens"],
                "usd_estimate": usd_estimate,
            }
        )
    rows.sort(
        key=lambda r: (-(r["input_tokens"] + r["cached_input_tokens"] + r["output_tokens"]), r["model"])
    )
    return rows


def build_evolution_candidates(all_traces: list[ConversationTrace]) -> list[dict[str, Any]]:
    """Flag steps, tool calls, or subagents taking >= 90s or >= 20 tool calls for skill evolution."""
    candidates: list[dict[str, Any]] = []
    for tr in all_traces:
        for ev in tr.tool_events:
            dur_s = round(ev.duration_ms / 1000.0, 2) if ev.duration_ms is not None else None
            if dur_s is not None and dur_s >= EVOLUTION_MIN_DURATION_S:
                candidates.append(
                    {
                        "kind": "skill_evolution",
                        "scope": "tool_call",
                        "conversation_id": tr.conversation_id,
                        "step_index": ev.step_index,
                        "tool_name": redact_text(ev.tool_name, 48),
                        "duration_s": dur_s,
                        "tool_call_count": 1,
                        "trigger": "duration_ge_90s",
                        "preview": redact_text(ev.target_preview, DIAGNOSIS_EXCERPT_MAX_CHARS),
                    }
                )
        for turn in tr.turns:
            tc_count = len(turn.tool_calls)
            if tc_count >= EVOLUTION_MIN_TOOL_CALLS:
                candidates.append(
                    {
                        "kind": "skill_evolution",
                        "scope": "planner_step",
                        "conversation_id": tr.conversation_id,
                        "step_index": turn.step_index,
                        "tool_name": redact_text(tr.type_name, 48),
                        "duration_s": None,
                        "tool_call_count": tc_count,
                        "trigger": "tool_calls_ge_20",
                        "preview": redact_text(f"{tc_count} tool calls in step {turn.step_index}", DIAGNOSIS_EXCERPT_MAX_CHARS),
                    }
                )
        if tr.depth > 0:
            sub_dur_s = (
                round(tr.last_ts_s - tr.first_ts_s, 2)
                if tr.first_ts_s is not None and tr.last_ts_s is not None and tr.last_ts_s >= tr.first_ts_s
                else None
            )
            sub_calls = len(tr.tool_events)
            hit_dur = sub_dur_s is not None and sub_dur_s >= EVOLUTION_MIN_DURATION_S
            hit_calls = sub_calls >= EVOLUTION_MIN_TOOL_CALLS
            if hit_dur or hit_calls:
                trigger = "both" if (hit_dur and hit_calls) else ("duration_ge_90s" if hit_dur else "tool_calls_ge_20")
                candidates.append(
                    {
                        "kind": "skill_evolution",
                        "scope": "subagent",
                        "conversation_id": tr.conversation_id,
                        "step_index": 0,
                        "tool_name": redact_text(tr.type_name, 48),
                        "duration_s": sub_dur_s,
                        "tool_call_count": sub_calls,
                        "trigger": trigger,
                        "preview": redact_text(tr.role or tr.type_name, DIAGNOSIS_EXCERPT_MAX_CHARS),
                    }
                )
    candidates.sort(key=lambda c: (-(c["tool_call_count"]), -(c["duration_s"] or 0.0), c["step_index"]))
    return candidates


def enforce_diagnosis_size_cap(payload: dict[str, Any], max_bytes: int = DIAGNOSIS_MAX_BYTES) -> dict[str, Any]:
    """Deterministically trim low-priority sample arrays to guarantee serialized JSON <= max_bytes."""
    def encoded_len(obj: dict[str, Any]) -> int:
        return len(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    dropped: dict[str, int] = {}
    payload["truncated"] = False
    payload["truncation"] = {"cap_bytes": max_bytes, "final_bytes": 0, "dropped_counts": dropped}

    if encoded_len(payload) <= max_bytes:
        for _ in range(3):
            size = encoded_len(payload)
            if payload["truncation"]["final_bytes"] == size:
                break
            payload["truncation"]["final_bytes"] = size
        if encoded_len(payload) <= max_bytes:
            return payload

    trim_order: list[tuple[str, str | None]] = [
        ("user_correction_signals", None),
        ("reconnect_cancel_events", None),
        ("evolution_candidates", None),
        ("cache_cliffs", None),
        ("retry_loops", None),
        ("rework_loops", None),
        ("tool_call_latency_p50_p95", "by_tool"),
        ("cost_breakdown", None),
    ]
    payload["truncated"] = True
    # Pass 1: cap each list to top representative items so no single category starves the others.
    balanced_caps: list[tuple[str, str | None, int]] = [
        ("user_correction_signals", None, 6),
        ("reconnect_cancel_events", None, 6),
        ("evolution_candidates", None, 6),
        ("cache_cliffs", None, 8),
        ("retry_loops", None, 6),
        ("rework_loops", None, 6),
        ("tool_call_latency_p50_p95", "by_tool", 8),
    ]
    for top_key, sub_key, cap in balanced_caps:
        container = payload[top_key] if sub_key is None else payload[top_key][sub_key]
        if not isinstance(container, list) or len(container) <= cap:
            continue
        removed = len(container) - cap
        del container[cap:]
        label = top_key if sub_key is None else f"{top_key}.{sub_key}"
        dropped[label] = dropped.get(label, 0) + removed
        payload["truncation"]["final_bytes"] = max_bytes
        if encoded_len(payload) <= max_bytes:
            break

    # Pass 2: if still over cap, trim lowest-priority lists further down to 0.
    for top_key, sub_key in trim_order:
        container = payload[top_key] if sub_key is None else payload[top_key][sub_key]
        if not isinstance(container, list) or not container:
            continue
        payload["truncation"]["final_bytes"] = max_bytes
        if encoded_len(payload) <= max_bytes:
            break
        label = top_key if sub_key is None else f"{top_key}.{sub_key}"
        while container:
            payload["truncation"]["final_bytes"] = max_bytes
            if encoded_len(payload) <= max_bytes:
                break
            remove_n = max(1, (len(container) + 1) // 2) if len(container) > 2 else 1
            del container[-remove_n:]
            dropped[label] = dropped.get(label, 0) + remove_n
        payload["truncation"]["final_bytes"] = max_bytes
        if encoded_len(payload) <= max_bytes:
            break

    # Converge final_bytes to exact serialized byte count.
    for _ in range(4):
        size = encoded_len(payload)
        if payload["truncation"]["final_bytes"] == size and size <= max_bytes:
            break
        payload["truncation"]["final_bytes"] = size
        if size > max_bytes:
            # Trim one last item if digit-width grew past cap.
            for top_key, sub_key in trim_order:
                container = payload[top_key] if sub_key is None else payload[top_key][sub_key]
                if isinstance(container, list) and container:
                    container.pop()
                    label = top_key if sub_key is None else f"{top_key}.{sub_key}"
                    dropped[label] = dropped.get(label, 0) + 1
                    break
    return payload


def build_diagnosis_report(
    input_path: Path,
    detected_format: str,
    measurement_mode: str,
    found_transcripts: list[str],
    missing_transcripts: list[str],
    duration_s: float,
    session_meta: SessionMeta | None,
    main_trace: ConversationTrace | None,
    all_traces: list[ConversationTrace],
    grand_summary: dict[str, Any],
    sub_traces: list[ConversationTrace],
    sub_turns: list[TurnRecord],
    subagent_tree: list[dict[str, Any]],
    cache_cliff_drop: float,
    top_n: int,
    pricing: dict[str, dict[str, float]] | None,
    existing_environment: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    """Assemble redacted, size-capped Layer A session-diagnosis.v1 report."""
    all_turns = [t for tr in all_traces for t in tr.turns]
    cache_curve = build_cache_curve(main_trace, cliff_drop=cache_cliff_drop, all_traces=all_traces)
    cache_cliffs = sorted(
        (
            {
                "turn_index": c["step_index"],
                "step_index": c["step_index"],
                "ts": c["ts"],
                "prev_hit_rate": c["prev_hit_rate"],
                "hit_rate": c["hit_rate"],
                "drop_delta": round(c["prev_hit_rate"] - c["hit_rate"], 6),
                "uncached_spike": c["uncached_spike"],
                "gap_seconds": c["gap_seconds"],
                "likely_trigger": c["likely_cause"],
            }
            for c in cache_curve["cache_cliffs"]
        ),
        key=lambda item: (-item["drop_delta"], -item["uncached_spike"], item["step_index"]),
    )
    tool_latency = build_tool_call_latency(all_traces, top_n=top_n)
    retry_loops = build_retry_loops(all_traces)
    restart_ts_list = _collect_restart_timestamps(session_meta, all_traces)
    rework_loops, total_rework_turns = build_rework_loops(all_traces, subagent_tree, restart_ts_list=restart_ts_list)
    distinct_subagent_tasks = count_distinct_subagent_tasks(all_traces, subagent_tree, restart_ts_list=restart_ts_list)
    user_corrections = build_user_correction_signals(session_meta, main_trace)
    reconnect_priority = {
        "reconnect_seq_regression": 0,
        "disconnect": 1,
        "server_restart": 2,
        "restart": 3,
        "timeout": 4,
        "error": 5,
        "cancel": 6,
    }
    reconnect_cancel = sorted(
        build_reconnect_cancel_events(session_meta, all_traces, restart_ts_list=restart_ts_list),
        key=lambda ev: (reconnect_priority.get(ev["event_kind"], 9), ev["seq"]),
    )
    restart_interrupt_count = sum(1 for ev in reconnect_cancel if ev["event_kind"] == "server_restart")
    cost_breakdown = build_cost_breakdown(all_turns, pricing=pricing)
    evolution_candidates = build_evolution_candidates(all_traces)

    context_peak = max((t.total_prompt for t in all_turns), default=0)
    if context_peak == 0 and session_meta and session_meta.compacts:
        context_peak = max((c["pre_tokens"] for c in session_meta.compacts), default=0)

    compaction_events = sum(len(tr.checkpoints) for tr in all_traces) + (
        len(session_meta.compacts) if session_meta else 0
    )

    payload: dict[str, Any] = {
        "schema_version": DIAGNOSIS_SCHEMA_VERSION,
        "measurement_mode": measurement_mode,
        "truncated": False,
        "truncation": {},
        "meta": {
            "input_path": redact_text(str(input_path), 160),
            "detected_format": detected_format,
            "linked_transcripts_found": len(found_transcripts),
            "linked_transcripts_missing": len(missing_transcripts),
        },
        "existing_environment": existing_environment if existing_environment is not None else {"rules": [], "skills": []},
        "overview": {
            "turn_count": len(all_turns),
            "main_turn_count": len(main_trace.turns) if main_trace else 0,
            "subagent_count": len(sub_traces),
            "subagent_turn_count": len(sub_turns),
            "context_peak_tokens": context_peak,
            "prompt_cache_hit_rate": grand_summary["overall_cache_hit_rate"],
            "total_prompt_tokens": grand_summary["total_prompt"],
            "uncached_input_tokens": grand_summary["uncached_input"],
            "cached_input_tokens": grand_summary["cached_input"],
            "output_tokens": grand_summary["output"],
            "compaction_events": compaction_events,
            "duration_s": duration_s,
            "distinct_subagent_tasks": distinct_subagent_tasks,
            "total_rework_turns": total_rework_turns,
            "restart_interrupt_count": restart_interrupt_count,
            "tool_call_count": tool_latency["overall"]["count"],
            "tool_error_count": tool_latency["overall"]["error_count"],
        },
        "cache_cliffs": cache_cliffs,
        "tool_call_latency_p50_p95": tool_latency,
        "retry_loops": retry_loops,
        "rework_loops": rework_loops,
        "user_correction_signals": user_corrections,
        "reconnect_cancel_events": reconnect_cancel,
        "cost_breakdown": cost_breakdown,
        "evolution_candidates": evolution_candidates,
    }
    return enforce_diagnosis_size_cap(payload, max_bytes=DIAGNOSIS_MAX_BYTES)


def analyze_path(
    input_path_str: str,
    brain_root_str: str | None,
    max_depth: int,
    top_n: int,
    cache_cliff_drop: float,
    mode: str = "full",
    pricing_path_str: str | None = None,
    config_root_str: str | None = None,
) -> dict[str, Any]:
    """Run full read-only token and harness diagnostics on a session/transcript JSONL."""
    if mode not in ("full", "trace", "diagnosis"):
        raise AuditInputError(f"Unsupported mode: {mode}")
    if max_depth < 0:
        raise AuditInputError("--max-depth must be >= 0.")
    if top_n <= 0:
        raise AuditInputError("--top-n must be > 0.")
    if not (0.0 < cache_cliff_drop <= 1.0):
        raise AuditInputError("--cache-cliff-drop must be in (0, 1].")

    pricing = load_pricing_table(pricing_path_str) if pricing_path_str else None
    existing_environment = discover_existing_environment(config_root_str) if mode == "diagnosis" else None

    input_path = validate_regular_file(input_path_str)
    brain_root = Path(brain_root_str).expanduser() if brain_root_str else Path.home() / ".gemini" / "antigravity-cli" / "brain"

    records = stream_jsonl_records(input_path)
    detected_format = detect_format(records)

    session_meta: SessionMeta | None = None
    all_traces: list[ConversationTrace] = []
    found_transcripts: list[str] = []
    missing_transcripts: list[str] = []

    if detected_format == "pobbot_session":
        session_meta = parse_pobbot_session(records)
        if session_meta.acp_session_ids:
            all_traces, found_transcripts, missing_transcripts = resolve_antigravity_tree(
                root_ids=session_meta.acp_session_ids,
                brain_root=brain_root,
                max_depth=max_depth,
            )
    elif detected_format == "antigravity_transcript":
        conv_dir = _derive_conv_dir(input_path)
        conv_id = conv_dir.name if conv_dir is not None else input_path.stem
        inferred_brain = conv_dir.parent if conv_dir is not None and not brain_root_str else brain_root
        root_trace = parse_antigravity_transcript(records, conversation_id=conv_id, source_path=input_path, depth=0)
        all_traces, found_transcripts, missing_transcripts = resolve_antigravity_tree(
            root_ids=[conv_id],
            brain_root=inferred_brain,
            max_depth=max_depth,
            preloaded_root=root_trace,
        )
    elif detected_format == "claude_code":
        trace = parse_claude_code(records, source_path=input_path)
        all_traces = [trace]
        found_transcripts = [redact_text(str(input_path), 240)]
    elif detected_format == "codex_rollout":
        trace = parse_codex_rollout(records, source_path=input_path)
        all_traces = [trace]
        found_transcripts = [redact_text(str(input_path), 240)]

    main_trace = next((t for t in all_traces if t.depth == 0), None)
    sub_traces = [t for t in all_traces if t.depth > 0]
    all_turns = [t for tr in all_traces for t in tr.turns]
    sub_turns = [t for tr in sub_traces for t in tr.turns]

    if found_transcripts and not missing_transcripts and all_turns:
        measurement_mode = "exact"
    elif found_transcripts and missing_transcripts and all_turns:
        measurement_mode = "mixed"
    elif found_transcripts and not missing_transcripts and detected_format != "pobbot_session" and records:
        measurement_mode = "exact"
    else:
        measurement_mode = "estimated_only"

    main_summary = _summarize_turns(main_trace.turns if main_trace else [])
    sub_summary = _summarize_turns(sub_turns)
    grand_summary = _summarize_turns(all_turns)

    ts_candidates: list[float] = []
    if session_meta:
        if session_meta.created_at_s is not None:
            ts_candidates.append(session_meta.created_at_s)
        if session_meta.updated_at_s is not None:
            ts_candidates.append(session_meta.updated_at_s)
    for tr in all_traces:
        if tr.first_ts_s is not None:
            ts_candidates.append(tr.first_ts_s)
        if tr.last_ts_s is not None:
            ts_candidates.append(tr.last_ts_s)
    duration_s = round(max(ts_candidates) - min(ts_candidates), 2) if len(ts_candidates) >= 2 else 0.0

    trace_audit = analyze_dispatch_trace(
        all_traces=all_traces,
        input_path_str=str(input_path),
        detected_format=detected_format,
        measurement_mode=measurement_mode,
        session_duration_s=duration_s,
    )
    if mode == "trace":
        return trace_audit

    waste_diagnostics, dup_counts_by_cid, fail_counts_by_cid = build_waste_diagnostics(
        main_trace=main_trace,
        all_traces=all_traces,
        session_meta=session_meta,
        top_n=top_n,
    )
    subagent_tree = build_subagent_tree(
        traces=all_traces,
        grand_prompt=grand_summary["total_prompt"],
        grand_uncached=grand_summary["uncached_input"],
        dup_counts_by_cid=dup_counts_by_cid,
        fail_counts_by_cid=fail_counts_by_cid,
    )
    if mode == "diagnosis":
        return build_diagnosis_report(
            input_path=input_path,
            detected_format=detected_format,
            measurement_mode=measurement_mode,
            found_transcripts=found_transcripts,
            missing_transcripts=missing_transcripts,
            duration_s=duration_s,
            session_meta=session_meta,
            main_trace=main_trace,
            all_traces=all_traces,
            grand_summary=grand_summary,
            sub_traces=sub_traces,
            sub_turns=sub_turns,
            subagent_tree=subagent_tree,
            cache_cliff_drop=cache_cliff_drop,
            top_n=top_n,
            pricing=pricing,
            existing_environment=existing_environment,
        )

    return {
        "meta": {
            "input_path": redact_text(str(input_path), 240),
            "detected_format": detected_format,
            "measurement_mode": measurement_mode,
            "linked_transcripts": {
                "found": found_transcripts,
                "missing": missing_transcripts,
            },
            "session_duration_s": duration_s,
            "total_turns": len(all_turns),
            "total_subagents": len(sub_traces),
        },
        "user_intent_timeline": build_user_intent_timeline(session_meta, main_trace),
        "token_summary": {
            "main": main_summary,
            "subagents_total": sub_summary,
            "grand_total": grand_summary,
        },
        "cache_curve": build_cache_curve(main_trace, cliff_drop=cache_cliff_drop, all_traces=all_traces),
        "subagent_tree": subagent_tree,
        "model_tier_breakdown": build_model_tier_breakdown(all_turns),
        "waste_diagnostics": waste_diagnostics,
        "trace_audit": trace_audit,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deterministic session token, cache-curve, subagent-tree, and harness-waste analyzer."
    )
    parser.add_argument("positional_input", nargs="?", default=None, help="Optional positional JSONL path.")
    parser.add_argument("--input", default=None, help="Path to session or transcript JSONL file.")
    parser.add_argument("--session-id", default=None, help="Session ID resolved inside --sessions-dir.")
    parser.add_argument("--sessions-dir", default=None, help="Optional directory containing <session-id>.jsonl files.")
    parser.add_argument("--pricing-json", default=None, help="Optional JSON model pricing table for usd_estimate.")
    parser.add_argument("--config-root", default=None, help="Optional config root for existing_environment inventory (default: ~/.gemini/config).")
    parser.add_argument("--brain-root", default=None, help="Optional Antigravity brain directory root.")
    parser.add_argument("--max-depth", type=int, default=4, help="Maximum subagent recursion depth (default: 4).")
    parser.add_argument("--top-n", type=int, default=10, help="Top-N entries for bloat/waste lists (default: 10).")
    parser.add_argument(
        "--cache-cliff-drop",
        type=float,
        default=0.35,
        help="Minimum cache hit-rate drop between consecutive turns to flag a cliff (default: 0.35).",
    )
    parser.add_argument(
        "--mode",
        choices=("full", "trace", "diagnosis"),
        default="full",
        help="Output mode: full (default), trace (compact dispatch audit), or diagnosis (<=16 KiB redacted summary).",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report to stdout.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        input_spec = args.input
        if input_spec and args.positional_input:
            raise AuditInputError("Provide either --input or a positional path, not both.")
        if not input_spec and args.positional_input:
            input_spec = args.positional_input
        if input_spec and args.session_id:
            raise AuditInputError("Provide either --input/path or --session-id, not both.")
        if not input_spec and not args.session_id:
            raise AuditInputError("Missing required input: provide --input <path> or --session-id <id>.")
        if args.session_id:
            resolved_path = resolve_session_id_path(args.session_id, args.sessions_dir)
            input_path_str = str(resolved_path)
        else:
            input_path_str = str(input_spec)

        report = analyze_path(
            input_path_str=input_path_str,
            brain_root_str=args.brain_root,
            max_depth=args.max_depth,
            top_n=args.top_n,
            cache_cliff_drop=args.cache_cliff_drop,
            mode=args.mode,
            pricing_path_str=args.pricing_json,
            config_root_str=args.config_root,
        )
    except AuditInputError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        if args.mode == "diagnosis":
            print(json.dumps(report, ensure_ascii=False, separators=(",", ":")))
        else:
            print(json.dumps(report, ensure_ascii=False, indent=2))
    elif args.mode == "diagnosis":
        ov = report["overview"]
        print(
            f"schema={report['schema_version']} mode={report['measurement_mode']} "
            f"truncated={str(report['truncated']).lower()} turns={ov['turn_count']} "
            f"peak={ov['context_peak_tokens']} hit_rate={ov['prompt_cache_hit_rate']} "
            f"cliffs={len(report['cache_cliffs'])} retries={len(report['retry_loops'])} "
            f"rework_turns={ov['total_rework_turns']} evo={len(report['evolution_candidates'])}"
        )
    elif args.mode == "trace":
        meta = report["meta"]
        pa = report["parallelism_audit"]
        print(
            f"format={meta['detected_format']} mode={meta['measurement_mode']} "
            f"invocations={meta['total_subagent_invocations']} "
            f"types={meta['unique_type_names']} batches={pa['total_batches']} "
            f"parallel={pa['parallel_batches']} bursts={len(pa['sequential_bursts'])} "
            f"splits={len(report['split_signals'])}"
        )
    else:
        meta = report["meta"]
        gt = report["token_summary"]["grand_total"]
        print(
            f"format={meta['detected_format']} mode={meta['measurement_mode']} "
            f"turns={meta['total_turns']} subagents={meta['total_subagents']} "
            f"prompt={gt['total_prompt']} uncached={gt['uncached_input']} "
            f"cached={gt['cached_input']} output={gt['output']} "
            f"hit_rate={gt['overall_cache_hit_rate']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
