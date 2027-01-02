#!/usr/bin/env python3
"""Read-only telemetry schema validator and source parity auditor with --json output."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap
MAX_META_BYTES_LIMIT = 4096
MAX_PREVIEW_LEN = 180

VALID_PRODUCT_ROLES = frozenset({"traffic_magnet", "activation", "cash_conversion", "retention"})
VALID_HORIZONS = frozenset({"short", "mid", "long"})
VALID_INTENTS = frozenset({"preference", "behavior", "journey", "conversion"})

EVENT_NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")
RATE_CAP_STR_RE = re.compile(r"^[1-9]\d*/(sec|s|min|m|hour|hr|h|day|d|session|page)$", re.IGNORECASE)

VANITY_TRIGGER_EXACT = frozenset(
    {
        "",
        "-",
        "...",
        "tbd",
        "todo",
        "fixme",
        "n/a",
        "na",
        "none",
        "null",
        "placeholder",
        "pending",
        "unknown",
        "vanity",
        "track everything",
        "just in case",
        "nice to have",
        "for reference",
        "dashboard only",
    }
)
VANITY_TRIGGER_SUBSTRINGS = (
    "tbd",
    "todo",
    "fixme",
    "placeholder",
    "just in case",
    "track everything",
    "nice to have",
    "for reference only",
    "dashboard only",
)

BANNED_PII_EXACT = frozenset(
    {
        "email",
        "e_mail",
        "ip",
        "phone",
        "name",
        "address",
        "token",
        "password",
        "passwd",
        "transcript",
        "cookie",
        "device_id",
        "deviceid",
        "imei",
        "ssn",
    }
)
BANNED_PII_TOKENS = frozenset(
    {
        "email",
        "ip",
        "phone",
        "address",
        "token",
        "password",
        "passwd",
        "transcript",
        "cookie",
        "imei",
        "ssn",
        "deviceid",
    }
)
BANNED_PII_COMPOUND_NAMES = frozenset(
    {
        "username",
        "fullname",
        "firstname",
        "lastname",
        "displayname",
        "realname",
        "legalname",
        "customername",
        "accountname",
        "authorname",
        "user_name",
        "full_name",
        "first_name",
        "last_name",
        "display_name",
        "real_name",
        "legal_name",
        "customer_name",
        "account_name",
        "author_name",
    }
)

SCANNED_EXTENSIONS = frozenset({".js", ".ts", ".tsx", ".mjs"})
TIMEOUT_SCANNED_EXTENSIONS = frozenset({".js", ".ts", ".tsx", ".mjs", ".swift", ".kt", ".py", ".rs", ".go"})
REQUIRED_DEVICE_DIMS = ("device_model", "os_version", "app_build", "screen_class")
_GLOBAL_DIM_FIELDS = ("common_meta_keys", "global_meta_keys", "required_dimensions", "device_dimensions")
IGNORED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "dist",
        "build",
        ".next",
        "coverage",
        "__pycache__",
        ".venv",
        "out",
    }
)

SECRET_PATTERNS = (
    re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE),
    re.compile(r"sk-[A-Za-z0-9_-]{12,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{12,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_-]{16,}"),
    re.compile(r"xox[bpars]-[A-Za-z0-9-]{10,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]+-----"),
    re.compile(
        r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|authorization)\b"
        r"(\s*[:=]\s*[\"']?)([^\"'\s,;]{4,})"
    ),
)

TRACK_CALL_RE = re.compile(r"\b(?:trackEvent|trackItemClick)\s*\(([^;]{0,300}?)\)")
FIRST_STR_RE = re.compile(r"^\s*([\"'])([a-z][a-z0-9_.-]{1,63})\1")
SECOND_STR_RE = re.compile(r"^\s*[^,\"'`()]+\s*,\s*([\"'])([a-z][a-z0-9_.-]{1,63})\1")
OBJ_EVENT_RE = re.compile(r"\b(?:event_type|event)\s*:\s*([\"'])([a-z][a-z0-9_.-]{1,63})\1")
DATA_TRACK_RE = re.compile(r"data-track\s*=\s*(?:\{\s*)?([\"'])([a-z][a-z0-9_.-]{1,63})\1(?:\s*\})?")
SHORT_E_RE = re.compile(r"(?:^|[{,\s])e\s*:\s*([\"'])([a-z][a-z0-9_.-]{1,63})\1")

COOKIE_LEAK_RE = re.compile(r"\bdocument\.cookie\b")
CREDENTIALS_INCLUDE_RE = re.compile(r"\bcredentials\s*:\s*([\"'`])include\1")

UNSUPPORTED_LATCH_RE = re.compile(
    r"(?:"
    r"\b(?:(?:this|self|state|store)\.)?"
    r"(?:hostUnsupported|host_unsupported|isHostUnsupported|is_host_unsupported|"
    r"unsupported|isUnsupported|is_unsupported|featureUnsupported|feature_unsupported)"
    r"\s*=\s*(?:true|True)\b|"
    r"\b(?:setHostUnsupported|setUnsupported|setFeatureUnsupported)\s*\(\s*(?:true|True)\s*\)"
    r")"
)
TRANSIENT_TIMEOUT_RE = re.compile(
    r"(?:timeout|timedout|timed_out|aborterror|timeouterror|etimedout|econnaborted|"
    r"econnreset|enetunreach|nsurlerrortimedout|urlerror\.timedout|\.timedout|"
    r"networkconnectionlost|notconnectedtointernet|deadlineexceeded|sockettimeoutexception|"
    r"abortsignal\.timeout|cancellationerror|transient)",
    re.IGNORECASE,
)
PERMANENT_UNSUPPORTED_GUARD_RE = re.compile(
    r"(?:\b(?:404|405|410|501)\b|not_implemented|notimplemented|unsupported_operation|"
    r"feature_unavailable|feature_unsupported|method_not_allowed|err_unsupported)",
    re.IGNORECASE,
)
BRACE_CATCH_HEADER_RE = re.compile(
    r"(?:\bcatch\b(?:\s*\([^)]*\)|\s+[^{]+?)?\s*\{|\.catch\s*\([^{]*=>\s*\{|\.catch\s*\(\s*function\s*\([^)]*\)\s*\{)"
)
PY_EXCEPT_RE = re.compile(r"^(\s*)except(?:\s+([^:]+))?\s*:")

SEVERITY_RANK = {"P0": 0, "P1": 1, "P2": 2}


class InputError(Exception):
    """Fail-closed input, security, or I/O error (exit code 1)."""


def redact_secrets(text: str) -> str:
    """Redact common secret patterns before emitting messages or previews."""
    out = text
    for idx, pattern in enumerate(SECRET_PATTERNS):
        if idx == len(SECRET_PATTERNS) - 1:
            out = pattern.sub(r"\1\2[REDACTED]", out)
        else:
            out = pattern.sub("[REDACTED]", out)
    return out


def make_preview(line: str) -> str:
    compact = " ".join(line.strip().split())
    redacted = redact_secrets(compact)
    if len(redacted) > MAX_PREVIEW_LEN:
        return redacted[: MAX_PREVIEW_LEN - 3] + "..."
    return redacted


def check_no_traversal(raw_path: str, label: str) -> None:
    if not raw_path or "\x00" in raw_path:
        raise InputError(f"Invalid empty or NUL path for {label}.")
    parts = raw_path.replace("\\", "/").split("/")
    if ".." in parts:
        raise InputError(f"Path traversal ('..') is forbidden for {label}: {raw_path}")


def ensure_not_symlink(path: Path, label: str) -> os.stat_result:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise InputError(f"Cannot access {label} '{path}': {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or os.path.islink(path):
        raise InputError(f"Symlink is forbidden for {label}: {path}")
    return st


def read_text_safe(path: Path, label: str) -> str:
    st = ensure_not_symlink(path, label)
    if not stat.S_ISREG(st.st_mode):
        raise InputError(f"Expected regular file for {label}: {path}")
    if st.st_size > MAX_FILE_BYTES:
        raise InputError(f"File exceeds {MAX_FILE_BYTES} bytes limit for {label}: {path}")
    try:
        with path.open("rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise InputError(f"Failed to read {label} '{path}': {exc}") from exc
    if len(raw) > MAX_FILE_BYTES:
        raise InputError(f"File exceeds {MAX_FILE_BYTES} bytes limit for {label}: {path}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"Non-UTF-8 content in {label} '{path}': {exc}") from exc


def load_schema(raw_path: str) -> tuple[Path, dict[str, Any]]:
    check_no_traversal(raw_path, "--schema")
    path = Path(raw_path)
    text = read_text_safe(path, "--schema")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(f"Malformed JSON in schema '{path}': {exc}") from exc
    if not isinstance(data, dict):
        raise InputError("Schema root must be a JSON object.")
    return path, data


def is_pii_meta_key(key: str) -> bool:
    normalized = key.strip().lower()
    if normalized in BANNED_PII_EXACT or normalized in BANNED_PII_COMPOUND_NAMES:
        return True
    if "device_id" in normalized:
        return True
    camel_split = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key.strip()).lower()
    tokens = [tok for tok in re.split(r"[^a-z0-9]+", camel_split) if tok]
    if any(tok in BANNED_PII_TOKENS for tok in tokens):
        return True
    return False


def is_vanity_trigger(trigger: str) -> bool:
    compact = " ".join(trigger.strip().split()).lower()
    if compact in VANITY_TRIGGER_EXACT:
        return True
    if len(compact) < 12 or len(compact.split()) < 3:
        return True
    return any(marker in compact for marker in VANITY_TRIGGER_SUBSTRINGS)


def is_valid_rate_cap(value: Any) -> bool:
    if isinstance(value, str):
        return bool(RATE_CAP_STR_RE.match(value.strip()))
    if isinstance(value, dict):
        limit = value.get("limit")
        window = value.get("window")
        return (
            isinstance(limit, int)
            and not isinstance(limit, bool)
            and limit > 0
            and isinstance(window, str)
            and bool(window.strip())
        )
    return False


def _load_sample_events(raw_path: str) -> list[dict[str, Any]]:
    check_no_traversal(raw_path, "--samples")
    path = Path(raw_path)
    text = read_text_safe(path, "--samples")
    stripped = text.strip()
    if not stripped:
        raise InputError(f"Empty sample file '{path}'.")
    if path.suffix.lower() == ".jsonl":
        items: list[dict[str, Any]] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError as exc:
                raise InputError(f"Malformed JSONL line {idx} in --samples '{path}': {exc}") from exc
            if not isinstance(obj, dict):
                raise InputError(f"Sample line {idx} in '{path}' must be a JSON object.")
            items.append(obj)
        return items
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(f"Malformed JSON in --samples '{path}': {exc}") from exc
    if isinstance(doc, dict) and isinstance(doc.get("events"), list):
        doc = doc["events"]
    if not isinstance(doc, list):
        raise InputError("--samples JSON must be an array of event objects or {\"events\": [...]}.")
    for idx, obj in enumerate(doc):
        if not isinstance(obj, dict):
            raise InputError(f"Sample entry #{idx} in '{path}' must be a JSON object.")
    return doc


def _extract_global_device_dims(schema: dict[str, Any]) -> set[str]:
    dims: set[str] = set()
    for key in _GLOBAL_DIM_FIELDS:
        val = schema.get(key)
        if isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.strip():
                    dims.add(item.strip())
    return dims


def _sample_has_dim(sample: dict[str, Any], dim: str) -> bool:
    containers: list[dict[str, Any]] = [sample]
    for nested_key in ("meta", "properties", "context", "device", "dimensions"):
        sub = sample.get(nested_key)
        if isinstance(sub, dict):
            containers.append(sub)
    for box in containers:
        val = box.get(dim)
        if isinstance(val, str) and val.strip():
            return True
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return True
    return False


def validate_schema_doc(
    schema: dict[str, Any],
    schema_path: Path,
    *,
    require_device_dims: bool = False,
    samples_path: str | None = None,
) -> dict[str, Any]:
    violations: list[dict[str, Any]] = []

    def add(severity: str, rule: str, field: str, message: str, event: str | None = None) -> None:
        violations.append(
            {
                "severity": severity,
                "rule": rule,
                "event": event,
                "field": field,
                "message": redact_secrets(message),
            }
        )

    global_dims = _extract_global_device_dims(schema)

    product = schema.get("product")
    if not isinstance(product, str) or not product.strip():
        add("P1", "invalid_product", "product", "Field 'product' must be a non-empty string.")
        product = ""

    product_role = schema.get("product_role")
    if not isinstance(product_role, str) or product_role not in VALID_PRODUCT_ROLES:
        allowed = ", ".join(sorted(VALID_PRODUCT_ROLES))
        add(
            "P1",
            "invalid_product_role",
            "product_role",
            f"Field 'product_role' must be one of: {allowed}.",
        )
        product_role = str(product_role) if product_role is not None else ""

    privacy = schema.get("privacy")
    privacy_ok = True
    if not isinstance(privacy, dict):
        add("P0", "missing_privacy", "privacy", "Field 'privacy' must be an object with privacy hygiene flags.")
        privacy_ok = False
    else:
        if privacy.get("zero_cookie") is not True:
            add("P0", "privacy_zero_cookie", "privacy.zero_cookie", "'privacy.zero_cookie' must be true.")
            privacy_ok = False
        if privacy.get("internal_filter") is not True:
            add(
                "P0",
                "privacy_internal_filter",
                "privacy.internal_filter",
                "'privacy.internal_filter' must be true.",
            )
            privacy_ok = False
        if "bot_filter" in privacy and privacy.get("bot_filter") is not True:
            add("P2", "privacy_bot_filter", "privacy.bot_filter", "'privacy.bot_filter' should be true.")
            privacy_ok = False

    events = schema.get("events")
    seen_names: set[str] = set()
    events_total = 0
    if not isinstance(events, list) or len(events) == 0:
        add("P1", "empty_events", "events", "Field 'events' must be a non-empty array.")
    else:
        events_total = len(events)
        for idx, item in enumerate(events):
            prefix = f"events[{idx}]"
            if not isinstance(item, dict):
                add("P1", "invalid_event_entry", prefix, "Each event entry must be an object.")
                continue

            raw_name = item.get("name")
            ev_name = raw_name if isinstance(raw_name, str) and raw_name.strip() else None
            if not isinstance(raw_name, str) or not EVENT_NAME_RE.match(raw_name):
                add(
                    "P1",
                    "invalid_event_name",
                    f"{prefix}.name",
                    "Event 'name' must match ^[a-z][a-z0-9_.-]{1,63}$.",
                    event=ev_name,
                )
            elif raw_name in seen_names:
                add(
                    "P1",
                    "duplicate_event_name",
                    f"{prefix}.name",
                    f"Duplicate event name '{raw_name}'.",
                    event=raw_name,
                )
            else:
                seen_names.add(raw_name)

            horizon = item.get("horizon")
            if not isinstance(horizon, str) or horizon not in VALID_HORIZONS:
                add(
                    "P1",
                    "invalid_horizon",
                    f"{prefix}.horizon",
                    f"Event 'horizon' must be one of: {', '.join(sorted(VALID_HORIZONS))}.",
                    event=ev_name,
                )

            intent = item.get("intent")
            if not isinstance(intent, str) or intent not in VALID_INTENTS:
                add(
                    "P1",
                    "invalid_intent",
                    f"{prefix}.intent",
                    f"Event 'intent' must be one of: {', '.join(sorted(VALID_INTENTS))}.",
                    event=ev_name,
                )

            trigger = item.get("decision_trigger")
            if not isinstance(trigger, str) or is_vanity_trigger(trigger):
                add(
                    "P1",
                    "vanity_event_trigger",
                    f"{prefix}.decision_trigger",
                    "Vanity event rejected: 'decision_trigger' must describe a concrete actionable rule.",
                    event=ev_name,
                )

            meta_keys = item.get("allowed_meta_keys")
            if not isinstance(meta_keys, list):
                add(
                    "P1",
                    "invalid_allowed_meta_keys",
                    f"{prefix}.allowed_meta_keys",
                    "Field 'allowed_meta_keys' must be an array of strings.",
                    event=ev_name,
                )
            else:
                for k_idx, meta_key in enumerate(meta_keys):
                    if not isinstance(meta_key, str) or not meta_key.strip():
                        add(
                            "P1",
                            "invalid_allowed_meta_keys",
                            f"{prefix}.allowed_meta_keys[{k_idx}]",
                            "Each meta key must be a non-empty string.",
                            event=ev_name,
                        )
                    elif is_pii_meta_key(meta_key):
                        add(
                            "P0",
                            "pii_meta_key",
                            f"{prefix}.allowed_meta_keys[{k_idx}]",
                            f"Forbidden PII meta key '{meta_key}'.",
                            event=ev_name,
                        )

            max_meta_bytes = item.get("max_meta_bytes")
            if (
                not isinstance(max_meta_bytes, int)
                or isinstance(max_meta_bytes, bool)
                or max_meta_bytes < 1
                or max_meta_bytes > MAX_META_BYTES_LIMIT
            ):
                add(
                    "P1",
                    "invalid_max_meta_bytes",
                    f"{prefix}.max_meta_bytes",
                    f"Field 'max_meta_bytes' must be an integer between 1 and {MAX_META_BYTES_LIMIT}.",
                    event=ev_name,
                )

            rate_cap = item.get("rate_cap")
            if not is_valid_rate_cap(rate_cap):
                add(
                    "P1",
                    "invalid_rate_cap",
                    f"{prefix}.rate_cap",
                    "Field 'rate_cap' must be '<limit>/<window>' or {'limit': int, 'window': str}.",
                    event=ev_name,
                )

            if require_device_dims:
                ev_keys: set[str] = set(global_dims)
                if isinstance(meta_keys, list):
                    ev_keys.update(k.strip() for k in meta_keys if isinstance(k, str) and k.strip())
                req_keys = item.get("required_meta_keys")
                if isinstance(req_keys, list):
                    ev_keys.update(k.strip() for k in req_keys if isinstance(k, str) and k.strip())
                missing_dims = [d for d in REQUIRED_DEVICE_DIMS if d not in ev_keys]
                if missing_dims:
                    add(
                        "P1",
                        "missing_device_dim",
                        f"{prefix}.allowed_meta_keys",
                        f"Missing required device dimensions: {', '.join(missing_dims)}.",
                        event=ev_name,
                    )

    samples_checked = 0
    if samples_path is not None:
        samples = _load_sample_events(samples_path)
        samples_checked = len(samples)
        if require_device_dims:
            for s_idx, sample in enumerate(samples):
                s_ev = sample.get("event") or sample.get("name") or sample.get("event_type")
                s_ev_str = str(s_ev) if isinstance(s_ev, str) and s_ev.strip() else None
                missing_s = [d for d in REQUIRED_DEVICE_DIMS if not _sample_has_dim(sample, d)]
                if missing_s:
                    add(
                        "P1",
                        "missing_sample_device_dim",
                        f"samples[{s_idx}]",
                        f"Sample event missing required device dimensions: {', '.join(missing_s)}.",
                        event=s_ev_str,
                    )

    violations.sort(key=lambda v: (SEVERITY_RANK.get(v["severity"], 9), v["rule"], v["field"]))
    p0_count = sum(1 for v in violations if v["severity"] == "P0")
    p1_count = sum(1 for v in violations if v["severity"] == "P1")
    p2_count = sum(1 for v in violations if v["severity"] == "P2")
    pii_count = sum(1 for v in violations if v["rule"] == "pii_meta_key")
    vanity_count = sum(1 for v in violations if v["rule"] == "vanity_event_trigger")
    device_dim_count = sum(
        1 for v in violations if v["rule"] in ("missing_device_dim", "missing_sample_device_dim")
    )

    return {
        "status": "pass" if not violations else "violation",
        "command": "validate-schema",
        "read_only": True,
        "mutations": 0,
        "schema_path": str(schema_path),
        "product": product,
        "product_role": product_role,
        "require_device_dims": require_device_dims,
        "samples_checked": samples_checked,
        "summary": {
            "events_total": events_total,
            "violations_count": len(violations),
            "p0_count": p0_count,
            "p1_count": p1_count,
            "p2_count": p2_count,
            "privacy_ok": privacy_ok,
            "pii_violations": pii_count,
            "vanity_violations": vanity_count,
            "device_dim_violations": device_dim_count,
        },
        "violations": violations,
    }


def strip_js_comments_preserve_lines(source: str) -> str:
    """Remove // and /* */ comments while preserving string literals and newlines."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_quote: str | None = None
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i < n and not (source[i] == "*" and (i + 1 < n and source[i + 1] == "/")):
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2 if i < n else 0
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def extract_events_from_line(line: str, schema_names: set[str]) -> list[str]:
    found: list[str] = []
    for match in TRACK_CALL_RE.finditer(line):
        args_text = match.group(1)
        m1 = FIRST_STR_RE.match(args_text)
        if m1:
            found.append(m1.group(2))
            continue
        m2 = SECOND_STR_RE.match(args_text)
        if m2:
            found.append(m2.group(2))
            continue
        obj_m = OBJ_EVENT_RE.search(args_text)
        if obj_m:
            found.append(obj_m.group(2))
            continue
        e_m = SHORT_E_RE.search(args_text)
        if e_m:
            found.append(e_m.group(2))

    for match in DATA_TRACK_RE.finditer(line):
        found.append(match.group(2))

    for match in OBJ_EVENT_RE.finditer(line):
        found.append(match.group(2))

    for match in SHORT_E_RE.finditer(line):
        val = match.group(2)
        if val in schema_names or any(sep in val for sep in ("_", "-", ".")):
            found.append(val)

    return list(dict.fromkeys(found))


def collect_source_files(
    src_dir: Path,
    *,
    extensions: frozenset[str] = SCANNED_EXTENSIONS,
    label: str = "--src",
) -> list[Path]:
    st = ensure_not_symlink(src_dir, label)
    if not stat.S_ISDIR(st.st_mode):
        raise InputError(f"Expected directory for {label}: {src_dir}")

    collected: list[Path] = []
    for root, dirs, files in os.walk(src_dir, followlinks=False):
        root_path = Path(root)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            if d in IGNORED_DIRS:
                continue
            d_path = root_path / d
            ensure_not_symlink(d_path, "source directory")
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for f in sorted(files):
            f_path = root_path / f
            if f_path.suffix.lower() not in extensions:
                if os.path.islink(f_path):
                    raise InputError(f"Symlink is forbidden inside {label}: {f_path}")
                continue
            ensure_not_symlink(f_path, "source file")
            collected.append(f_path)
    return collected


def _strip_py_comments_preserve_lines(source: str) -> str:
    out_lines: list[str] = []
    for line in source.splitlines():
        in_q: str | None = None
        i = 0
        cut = len(line)
        while i < len(line):
            ch = line[i]
            if in_q:
                if ch == "\\" and i + 1 < len(line):
                    i += 2
                    continue
                if ch == in_q:
                    in_q = None
            else:
                if ch in ("'", '"'):
                    in_q = ch
                elif ch == "#":
                    cut = i
                    break
            i += 1
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def _find_brace_block_end(text: str, open_brace_idx: int) -> int:
    depth = 1
    i = open_brace_idx + 1
    n = len(text)
    in_q: str | None = None
    while i < n and depth > 0:
        ch = text[i]
        if in_q:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_q:
                in_q = None
        else:
            if ch in ("'", '"', "`"):
                in_q = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
        i += 1
    return i


def _enclosing_if_condition(block_prefix: str) -> str:
    """Return the condition text of the innermost open `if (...)` before the latch, if any."""
    # Walk braces inside the catch block prefix to find any unclosed `if (...) {`
    stack: list[tuple[int, str]] = []
    i = 0
    n = len(block_prefix)
    while i < n:
        ch = block_prefix[i]
        if ch == "{":
            # Look backwards for `if (...)` or `else if (...)`
            hdr_start = max(0, block_prefix.rfind("\n", 0, i - 1) - 160)
            hdr = block_prefix[hdr_start:i]
            m_if = re.search(r"\bif\s*\(([^)]{0,240})\)\s*$", hdr, re.DOTALL)
            if not m_if:
                m_if = re.search(r"\bif\s+([^{;\n]{1,200})\s*$", hdr)
            stack.append((i, m_if.group(1) if m_if else ""))
        elif ch == "}" and stack:
            stack.pop()
        i += 1
    return " ".join(cond for _, cond in stack if cond)


def _scan_timeout_lockouts_in_text(rel: str, content: str, is_python: bool) -> list[dict[str, Any]]:
    cleaned = _strip_py_comments_preserve_lines(content) if is_python else strip_js_comments_preserve_lines(content)
    orig_lines = content.splitlines()
    findings: list[dict[str, Any]] = []
    seen_lines: set[int] = set()

    if is_python:
        clean_lines = cleaned.splitlines()
        i = 0
        while i < len(clean_lines):
            m_exc = PY_EXCEPT_RE.match(clean_lines[i])
            if not m_exc:
                i += 1
                continue
            base_indent = len(m_exc.group(1))
            exc_hdr = m_exc.group(2) or ""
            hdr_is_transient = bool(TRANSIENT_TIMEOUT_RE.search(exc_hdr))
            hdr_is_broad = (not exc_hdr.strip()) or bool(
                re.search(r"\b(?:Exception|BaseException|OSError|IOError)\b", exc_hdr)
            )
            j = i + 1
            block_lines: list[tuple[int, str]] = []
            while j < len(clean_lines):
                ln = clean_lines[j]
                if ln.strip():
                    cur_indent = len(ln) - len(ln.lstrip(" "))
                    if cur_indent <= base_indent:
                        break
                block_lines.append((j + 1, ln))
                j += 1
            for ln_no, ln_txt in block_lines:
                m_latch = UNSUPPORTED_LATCH_RE.search(ln_txt)
                if not m_latch or ln_no in seen_lines:
                    continue
                prior_ctx = "\n".join(t for num, t in block_lines if num < ln_no)
                if not hdr_is_transient and PERMANENT_UNSUPPORTED_GUARD_RE.search(prior_ctx):
                    continue
                if hdr_is_transient or hdr_is_broad or TRANSIENT_TIMEOUT_RE.search(prior_ctx):
                    seen_lines.add(ln_no)
                    orig = orig_lines[ln_no - 1] if ln_no - 1 < len(orig_lines) else ln_txt
                    findings.append(
                        {
                            "severity": "P0",
                            "rule": "timeout_permanent_lockout",
                            "event": None,
                            "file": rel,
                            "line": ln_no,
                            "location": f"{rel}:{ln_no}",
                            "symbol": m_latch.group(0).strip(),
                            "message": (
                                "Permanent unsupported flag set inside transient/broad network timeout handler."
                            ),
                            "preview": make_preview(orig),
                        }
                    )
            i = j
        return findings

    for m_catch in BRACE_CATCH_HEADER_RE.finditer(cleaned):
        header_txt = m_catch.group(0)
        open_idx = m_catch.end() - 1
        end_idx = _find_brace_block_end(cleaned, open_idx)
        body = cleaned[open_idx + 1 : max(open_idx + 1, end_idx - 1)]
        if not UNSUPPORTED_LATCH_RE.search(body):
            continue
        hdr_is_transient = bool(TRANSIENT_TIMEOUT_RE.search(header_txt))
        pre_window = cleaned[max(0, m_catch.start() - 400) : m_catch.start()]
        try_has_timeout = bool(TRANSIENT_TIMEOUT_RE.search(pre_window))

        for m_latch in UNSUPPORTED_LATCH_RE.finditer(body):
            abs_pos = open_idx + 1 + m_latch.start()
            ln_no = cleaned.count("\n", 0, abs_pos) + 1
            if ln_no in seen_lines:
                continue
            prefix_in_body = body[: m_latch.start()]
            enclosing_cond = _enclosing_if_condition(prefix_in_body)
            cond_is_transient = bool(TRANSIENT_TIMEOUT_RE.search(enclosing_cond))
            cond_is_perm = bool(PERMANENT_UNSUPPORTED_GUARD_RE.search(enclosing_cond))

            if cond_is_perm and not cond_is_transient and not hdr_is_transient:
                continue
            if hdr_is_transient or cond_is_transient or try_has_timeout or not cond_is_perm:
                seen_lines.add(ln_no)
                orig = orig_lines[ln_no - 1] if ln_no - 1 < len(orig_lines) else ""
                findings.append(
                    {
                        "severity": "P0",
                        "rule": "timeout_permanent_lockout",
                        "event": None,
                        "file": rel,
                        "line": ln_no,
                        "location": f"{rel}:{ln_no}",
                        "symbol": m_latch.group(0).strip(),
                        "message": (
                            "Permanent unsupported flag set inside transient/broad network timeout catch handler."
                        ),
                        "preview": make_preview(orig),
                    }
                )
    return findings


def check_timeout_lockout(raw_src: str) -> dict[str, Any]:
    check_no_traversal(raw_src, "--check-timeout-lockout")
    src_dir = Path(raw_src)
    files = collect_source_files(
        src_dir,
        extensions=TIMEOUT_SCANNED_EXTENSIONS,
        label="--check-timeout-lockout",
    )
    violations: list[dict[str, Any]] = []
    for f_path in files:
        rel = f_path.relative_to(src_dir).as_posix()
        content = read_text_safe(f_path, f"source file '{rel}'")
        violations.extend(
            _scan_timeout_lockouts_in_text(rel, content, is_python=(f_path.suffix.lower() == ".py"))
        )
    violations.sort(key=lambda v: (SEVERITY_RANK.get(v["severity"], 9), v["file"], v["line"]))
    return {
        "status": "pass" if not violations else "violation",
        "command": "check-timeout-lockout",
        "read_only": True,
        "mutations": 0,
        "src_dir": str(src_dir),
        "summary": {
            "files_scanned": len(files),
            "timeout_lockouts_count": len(violations),
            "violations_count": len(violations),
            "p0_count": len(violations),
            "p1_count": 0,
        },
        "violations": violations,
    }


def check_parity(
    schema: dict[str, Any],
    schema_path: Path,
    raw_src: str,
    *,
    require_device_dims: bool = False,
    timeout_lockout_dir: str | None = None,
) -> dict[str, Any]:
    check_no_traversal(raw_src, "--src")
    src_dir = Path(raw_src)
    files = collect_source_files(src_dir)

    raw_events = schema.get("events")
    schema_names: list[str] = []
    if isinstance(raw_events, list):
        for entry in raw_events:
            if isinstance(entry, dict) and isinstance(entry.get("name"), str) and entry["name"].strip():
                if entry["name"] not in schema_names:
                    schema_names.append(entry["name"])
    schema_set = set(schema_names)

    emitted_locations: dict[str, list[str]] = {}
    violations: list[dict[str, Any]] = []
    cookie_leaks = 0
    creds_leaks = 0

    for f_path in files:
        rel = f_path.relative_to(src_dir).as_posix()
        content = read_text_safe(f_path, f"source file '{rel}'")
        cleaned = strip_js_comments_preserve_lines(content)
        orig_lines = content.splitlines()
        clean_lines = cleaned.splitlines()

        for line_no, clean_line in enumerate(clean_lines, start=1):
            orig_line = orig_lines[line_no - 1] if line_no - 1 < len(orig_lines) else clean_line
            preview = make_preview(orig_line)
            loc = f"{rel}:{line_no}"

            for event_name in extract_events_from_line(clean_line, schema_set):
                emitted_locations.setdefault(event_name, []).append(loc)

            if COOKIE_LEAK_RE.search(clean_line):
                cookie_leaks += 1
                violations.append(
                    {
                        "severity": "P0",
                        "rule": "cookie_leak",
                        "event": None,
                        "file": rel,
                        "line": line_no,
                        "location": loc,
                        "message": "Forbidden 'document.cookie' access detected in telemetry scope.",
                        "preview": preview,
                    }
                )

            if CREDENTIALS_INCLUDE_RE.search(clean_line):
                creds_leaks += 1
                violations.append(
                    {
                        "severity": "P0",
                        "rule": "credentials_include_leak",
                        "event": None,
                        "file": rel,
                        "line": line_no,
                        "location": loc,
                        "message": (
                            'Forbidden "credentials: ' + "'include'" + '" detected in telemetry scope.'
                        ),
                        "preview": preview,
                    }
                )

    rogue_events = sorted(name for name in emitted_locations if name not in schema_set)
    unimplemented_events = sorted(name for name in schema_names if name not in emitted_locations)

    for rogue in rogue_events:
        first_loc = emitted_locations[rogue][0]
        rel, line_str = first_loc.rsplit(":", 1)
        violations.append(
            {
                "severity": "P1",
                "rule": "rogue_event",
                "event": rogue,
                "file": rel,
                "line": int(line_str),
                "location": first_loc,
                "message": f"Undocumented rogue event '{rogue}' emitted in code but missing from schema.",
                "preview": "",
            }
        )

    for missing in unimplemented_events:
        violations.append(
            {
                "severity": "P1",
                "rule": "unimplemented_event",
                "event": missing,
                "file": str(schema_path),
                "line": 0,
                "location": f"{schema_path}:0",
                "message": f"Unimplemented spec event '{missing}' declared in schema but not emitted in code.",
                "preview": "",
            }
        )

    device_dim_violations = 0
    if require_device_dims and isinstance(raw_events, list):
        global_dims = _extract_global_device_dims(schema)
        for idx, entry in enumerate(raw_events):
            if not isinstance(entry, dict):
                continue
            ev_name = entry.get("name") if isinstance(entry.get("name"), str) else None
            ev_keys = set(global_dims)
            for kfield in ("allowed_meta_keys", "required_meta_keys"):
                vals = entry.get(kfield)
                if isinstance(vals, list):
                    ev_keys.update(k.strip() for k in vals if isinstance(k, str) and k.strip())
            missing_dims = [d for d in REQUIRED_DEVICE_DIMS if d not in ev_keys]
            if missing_dims:
                device_dim_violations += 1
                violations.append(
                    {
                        "severity": "P1",
                        "rule": "missing_device_dim",
                        "event": ev_name,
                        "file": str(schema_path),
                        "line": idx,
                        "location": f"{schema_path}:events[{idx}]",
                        "message": f"Missing required device dimensions: {', '.join(missing_dims)}.",
                        "preview": "",
                    }
                )

    timeout_lockouts_count = 0
    if timeout_lockout_dir is not None:
        tl_report = check_timeout_lockout(timeout_lockout_dir)
        timeout_lockouts_count = len(tl_report["violations"])
        violations.extend(tl_report["violations"])

    violations.sort(key=lambda v: (SEVERITY_RANK.get(v["severity"], 9), v["rule"], v["location"], v["event"] or ""))
    emitted_summary = [
        {"name": name, "count": len(locs), "locations": locs}
        for name, locs in sorted(emitted_locations.items())
    ]

    p0_count = sum(1 for v in violations if v["severity"] == "P0")
    p1_count = sum(1 for v in violations if v["severity"] == "P1")

    return {
        "status": "pass" if not violations else "violation",
        "command": "check-parity",
        "read_only": True,
        "mutations": 0,
        "schema_path": str(schema_path),
        "src_dir": str(src_dir),
        "summary": {
            "files_scanned": len(files),
            "schema_events_count": len(schema_names),
            "emitted_events_count": len(emitted_locations),
            "rogue_events_count": len(rogue_events),
            "unimplemented_events_count": len(unimplemented_events),
            "cookie_leaks_count": cookie_leaks,
            "credentials_include_leaks_count": creds_leaks,
            "device_dim_violations": device_dim_violations,
            "timeout_lockouts_count": timeout_lockouts_count,
            "violations_count": len(violations),
            "p0_count": p0_count,
            "p1_count": p1_count,
        },
        "emitted_events": emitted_summary,
        "rogue_events": rogue_events,
        "unimplemented_events": unimplemented_events,
        "violations": violations,
    }


def print_human(report: dict[str, Any]) -> None:
    status = report["status"].upper()
    cmd = report["command"]
    summary = report.get("summary", {})
    print(f"[{status}] {cmd} | violations={summary.get('violations_count', 0)}")
    for v in report.get("violations", []):
        loc = v.get("location") or v.get("field") or ""
        print(f"  - [{v['severity']}] {v['rule']} ({loc}): {v['message']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit_telemetry_schema.py",
        description=(
            "Read-only telemetry schema validator, device-dimension enforcer, timeout-lockout scanner, "
            "and source parity auditor. All subcommands support --json for structured output."
        ),
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report on stdout.")
    parser.add_argument(
        "--check-timeout-lockout",
        default=None,
        help="Scan a source directory for permanent unsupported=true latches inside transient timeout catch handlers.",
    )
    parser.add_argument(
        "--fail-on-violation",
        action="store_true",
        help="Exit 2 when any policy violation is detected.",
    )
    subparsers = parser.add_subparsers(dest="command", required=False)

    p_val = subparsers.add_parser(
        "validate-schema",
        help="Validate telemetry schema privacy flags, enums, triggers, device dims, and PII hygiene (--json).",
    )
    p_val.add_argument("--schema", required=True, help="Path to telemetry schema JSON file.")
    p_val.add_argument(
        "--require-device-dims",
        action="store_true",
        help="Require device_model, os_version, app_build, and screen_class on every schema event (and --samples).",
    )
    p_val.add_argument(
        "--samples",
        default=None,
        help="Optional JSON/JSONL sample telemetry events file to validate with --require-device-dims.",
    )
    p_val.add_argument(
        "--fail-on-violation",
        action="store_true",
        help="Exit 2 when any policy violation is detected.",
    )
    p_val.add_argument("--json", action="store_true", help="Emit structured JSON report on stdout.")

    p_par = subparsers.add_parser(
        "check-parity",
        help="Check code-to-schema event parity, device dims, timeout lockouts, and cookie/credential leaks (--json).",
    )
    p_par.add_argument("--schema", required=True, help="Path to telemetry schema JSON file.")
    p_par.add_argument("--src", required=True, help="Source directory to scan (.js/.ts/.tsx/.mjs).")
    p_par.add_argument(
        "--require-device-dims",
        action="store_true",
        help="Require device_model, os_version, app_build, and screen_class on schema events.",
    )
    p_par.add_argument(
        "--check-timeout-lockout",
        default=None,
        help="Optional directory to scan for permanent unsupported=true latches inside timeout catch handlers.",
    )
    p_par.add_argument(
        "--fail-on-violation",
        action="store_true",
        help="Exit 2 when any parity or privacy violation is detected.",
    )
    p_par.add_argument("--json", action="store_true", help="Emit structured JSON report on stdout.")

    p_tl = subparsers.add_parser(
        "check-timeout-lockout",
        help="Scan source code for permanent unsupported/hostUnsupported=true latches in transient timeout handlers (--json).",
    )
    p_tl.add_argument("--src", required=True, help="Source directory to scan.")
    p_tl.add_argument(
        "--fail-on-violation",
        action="store_true",
        help="Exit 2 when any timeout-lockout violation is detected.",
    )
    p_tl.add_argument("--json", action="store_true", help="Emit structured JSON report on stdout.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    as_json = bool(getattr(args, "json", False))
    cmd = args.command or ("check-timeout-lockout" if args.check_timeout_lockout else None)
    if cmd is None:
        parser.error("a subcommand (validate-schema, check-parity, check-timeout-lockout) or --check-timeout-lockout is required.")

    try:
        if cmd == "check-timeout-lockout":
            target_dir = getattr(args, "src", None) or args.check_timeout_lockout
            report = check_timeout_lockout(target_dir)
        else:
            schema_path, schema = load_schema(args.schema)
            if cmd == "validate-schema":
                report = validate_schema_doc(
                    schema,
                    schema_path,
                    require_device_dims=bool(args.require_device_dims),
                    samples_path=args.samples,
                )
            else:
                report = check_parity(
                    schema,
                    schema_path,
                    args.src,
                    require_device_dims=bool(args.require_device_dims),
                    timeout_lockout_dir=args.check_timeout_lockout,
                )
    except InputError as exc:
        msg = redact_secrets(str(exc))
        if as_json:
            print(
                json.dumps(
                    {
                        "status": "fail",
                        "command": cmd,
                        "read_only": True,
                        "mutations": 0,
                        "error": msg,
                    },
                    indent=2,
                )
            )
        else:
            print(f"[FAIL] {cmd}: {msg}", file=sys.stderr)
        return 1

    if as_json:
        print(json.dumps(report, indent=2))
    else:
        print_human(report)

    if report["status"] == "violation" and args.fail_on_violation:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
