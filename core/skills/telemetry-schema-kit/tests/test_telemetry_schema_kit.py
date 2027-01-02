#!/usr/bin/env python3
"""Unit tests for telemetry-schema-kit (validate-schema, check-parity, security, redaction)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SKILL_DIR = Path(__file__).resolve().parent.parent
SCRIPT_PATH = SKILL_DIR / "scripts" / "audit_telemetry_schema.py"
EXAMPLE_SCHEMA = SKILL_DIR / "examples" / "telemetry_schema.example.json"


def _load_module():
    spec = importlib.util.spec_from_file_location("audit_telemetry_schema", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


def _make_fake_bearer() -> str:
    return "Bearer " + "tok_" + "9876543210abcdef"


def _make_fake_api_key() -> str:
    return "sk-" + "test" + "A1b2C3d4E5f6G7h8I9j0"


def _valid_schema(events: list[dict] | None = None, **overrides: object) -> dict:
    base: dict = {
        "schema_version": 1,
        "product": "demo-app",
        "product_role": "activation",
        "privacy": {
            "zero_cookie": True,
            "internal_filter": True,
            "bot_filter": True,
        },
        "events": events
        if events is not None
        else [
            {
                "name": "hero_cta_click",
                "horizon": "short",
                "intent": "preference",
                "decision_trigger": "If secondary CTA beats primary by 15% over 7 days, swap hero CTA placement.",
                "allowed_meta_keys": ["cta_slot", "variant"],
                "max_meta_bytes": 256,
                "rate_cap": "30/min",
            },
            {
                "name": "checkout_complete",
                "horizon": "long",
                "intent": "conversion",
                "decision_trigger": "Adjust pricing test allocation when cohort conversion shifts over 10%.",
                "allowed_meta_keys": ["plan_tier", "billing_cycle"],
                "max_meta_bytes": 256,
                "rate_cap": "5/session",
            },
        ],
    }
    base.update(overrides)
    return base


class TelemetrySchemaKitTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_json(self, rel_path: str, payload: object) -> Path:
        p = self.tmp_dir / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return p

    def _write_text(self, rel_path: str, content: str) -> Path:
        p = self.tmp_dir / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT_PATH), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_help_advertises_json_and_subcommands(self) -> None:
        res = self._run("--help")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--json", res.stdout)
        self.assertIn("validate-schema", res.stdout)
        self.assertIn("check-parity", res.stdout)

        for sub in ("validate-schema", "check-parity"):
            sub_res = self._run(sub, "--help")
            self.assertEqual(sub_res.returncode, 0, sub_res.stderr)
            self.assertIn("--json", sub_res.stdout)

    def test_validate_example_schema_passes(self) -> None:
        res = self._run("validate-schema", "--schema", str(EXAMPLE_SCHEMA), "--fail-on-violation", "--json")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["status"], "pass")
        self.assertTrue(data["read_only"])
        self.assertEqual(data["mutations"], 0)
        self.assertEqual(data["summary"]["events_total"], 4)
        self.assertEqual(data["summary"]["violations_count"], 0)
        self.assertTrue(data["summary"]["privacy_ok"])

    def test_validate_schema_human_output(self) -> None:
        res = self._run("validate-schema", "--schema", str(EXAMPLE_SCHEMA))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("PASS", res.stdout)

    def test_validate_schema_rejects_vanity_events(self) -> None:
        schema = _valid_schema(
            events=[
                {
                    "name": "vanity_empty",
                    "horizon": "short",
                    "intent": "behavior",
                    "decision_trigger": "",
                    "allowed_meta_keys": ["section"],
                    "max_meta_bytes": 128,
                    "rate_cap": "10/min",
                },
                {
                    "name": "vanity_placeholder",
                    "horizon": "mid",
                    "intent": "preference",
                    "decision_trigger": "TBD",
                    "allowed_meta_keys": ["section"],
                    "max_meta_bytes": 128,
                    "rate_cap": "10/min",
                },
                {
                    "name": "vanity_short",
                    "horizon": "long",
                    "intent": "journey",
                    "decision_trigger": "track it",
                    "allowed_meta_keys": ["section"],
                    "max_meta_bytes": 128,
                    "rate_cap": "10/min",
                },
            ]
        )
        schema_path = self._write_json("vanity.json", schema)

        res_strict = self._run("validate-schema", "--schema", str(schema_path), "--fail-on-violation", "--json")
        self.assertEqual(res_strict.returncode, 2, res_strict.stdout)
        data = json.loads(res_strict.stdout)
        self.assertEqual(data["status"], "violation")
        self.assertEqual(data["summary"]["vanity_violations"], 3)

        # Without --fail-on-violation, reports violation but exits 0.
        res_soft = self._run("validate-schema", "--schema", str(schema_path), "--json")
        self.assertEqual(res_soft.returncode, 0, res_soft.stdout)
        self.assertEqual(json.loads(res_soft.stdout)["status"], "violation")

    def test_validate_schema_rejects_pii_meta_keys(self) -> None:
        pii_keys = [
            "email",
            "ip",
            "phone",
            "name",
            "address",
            "token",
            "password",
            "transcript",
            "cookie",
            "device_id",
            "imei",
            "ssn",
            "user_email",
            "client_ip",
            "auth_token",
            "full_name",
        ]
        schema = _valid_schema(
            events=[
                {
                    "name": "pii_event",
                    "horizon": "short",
                    "intent": "behavior",
                    "decision_trigger": "Review weekly onboarding funnel conversion and adjust step ordering.",
                    "allowed_meta_keys": pii_keys,
                    "max_meta_bytes": 512,
                    "rate_cap": "10/min",
                }
            ]
        )
        schema_path = self._write_json("pii.json", schema)
        res = self._run("validate-schema", "--schema", str(schema_path), "--fail-on-violation", "--json")
        self.assertEqual(res.returncode, 2, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["summary"]["pii_violations"], len(pii_keys))
        rules = {v["rule"] for v in data["violations"]}
        self.assertIn("pii_meta_key", rules)

    def test_validate_schema_rejects_privacy_and_enum_violations(self) -> None:
        schema = _valid_schema(
            product="",
            product_role="growth_magic",
            privacy={"zero_cookie": False, "internal_filter": False, "bot_filter": False},
            events=[
                {
                    "name": "Bad Event",
                    "horizon": "forever",
                    "intent": "magic",
                    "decision_trigger": "When weekly ratio drops 10%, revisit the prompt wording.",
                    "allowed_meta_keys": "not-a-list",
                    "max_meta_bytes": 0,
                    "rate_cap": "",
                },
                {
                    "name": "dup_event",
                    "horizon": "short",
                    "intent": "behavior",
                    "decision_trigger": "When weekly ratio drops 10%, revisit the prompt wording.",
                    "allowed_meta_keys": ["ok_key"],
                    "max_meta_bytes": 99999,
                    "rate_cap": {"limit": -1, "window": ""},
                },
                {
                    "name": "dup_event",
                    "horizon": "short",
                    "intent": "behavior",
                    "decision_trigger": "When weekly ratio drops 10%, revisit the prompt wording.",
                    "allowed_meta_keys": [123],
                    "max_meta_bytes": 256,
                    "rate_cap": {"limit": 10, "window": "min"},
                },
            ],
        )
        schema_path = self._write_json("bad_enums.json", schema)
        res = self._run("validate-schema", "--schema", str(schema_path), "--fail-on-violation", "--json")
        self.assertEqual(res.returncode, 2, res.stdout)
        data = json.loads(res.stdout)
        rules = {v["rule"] for v in data["violations"]}
        self.assertIn("invalid_product", rules)
        self.assertIn("invalid_product_role", rules)
        self.assertIn("privacy_zero_cookie", rules)
        self.assertIn("privacy_internal_filter", rules)
        self.assertIn("privacy_bot_filter", rules)
        self.assertIn("invalid_event_name", rules)
        self.assertIn("invalid_horizon", rules)
        self.assertIn("invalid_intent", rules)
        self.assertIn("invalid_allowed_meta_keys", rules)
        self.assertIn("invalid_max_meta_bytes", rules)
        self.assertIn("invalid_rate_cap", rules)
        self.assertIn("duplicate_event_name", rules)
        self.assertFalse(data["summary"]["privacy_ok"])

    def test_validate_schema_empty_events_and_structured_rate_cap(self) -> None:
        empty_schema = _valid_schema(events=[])
        p_empty = self._write_json("empty_events.json", empty_schema)
        res = self._run("validate-schema", "--schema", str(p_empty), "--fail-on-violation", "--json")
        self.assertEqual(res.returncode, 2, res.stdout)
        self.assertIn("empty_events", {v["rule"] for v in json.loads(res.stdout)["violations"]})

        ok_structured = _valid_schema(
            events=[
                {
                    "name": "card_open",
                    "horizon": "mid",
                    "intent": "behavior",
                    "decision_trigger": "Archive cards below 3% open rate over a 30-day rolling window.",
                    "allowed_meta_keys": ["card_slot"],
                    "max_meta_bytes": 128,
                    "rate_cap": {"limit": 30, "window": "min"},
                }
            ]
        )
        p_ok = self._write_json("structured_cap.json", ok_structured)
        res_ok = self._run("validate-schema", "--schema", str(p_ok), "--fail-on-violation", "--json")
        self.assertEqual(res_ok.returncode, 0, res_ok.stdout)

    def test_validate_schema_fail_closed_invalid_inputs(self) -> None:
        # Missing file
        res_missing = self._run("validate-schema", "--schema", str(self.tmp_dir / "nope.json"), "--json")
        self.assertEqual(res_missing.returncode, 1)
        self.assertEqual(json.loads(res_missing.stdout)["status"], "fail")

        # Directory passed as schema
        d = self.tmp_dir / "adir"
        d.mkdir()
        res_dir = self._run("validate-schema", "--schema", str(d), "--json")
        self.assertEqual(res_dir.returncode, 1)

        # Malformed JSON
        bad_json = self._write_text("bad.json", "{not valid json")
        res_bad = self._run("validate-schema", "--schema", str(bad_json), "--json")
        self.assertEqual(res_bad.returncode, 1)

        # Non-object JSON root
        arr_json = self._write_json("arr.json", [1, 2, 3])
        res_arr = self._run("validate-schema", "--schema", str(arr_json), "--json")
        self.assertEqual(res_arr.returncode, 1)

        # Path traversal
        res_trav = self._run("validate-schema", "--schema", str(self.tmp_dir / ".." / "x.json"), "--json")
        self.assertEqual(res_trav.returncode, 1)

        # Symlink target
        real = self._write_json("real.json", _valid_schema())
        sym = self.tmp_dir / "link.json"
        os.symlink(real, sym)
        res_sym = self._run("validate-schema", "--schema", str(sym), "--json")
        self.assertEqual(res_sym.returncode, 1)

    def test_check_parity_pass_multiple_emit_styles(self) -> None:
        schema = _valid_schema(
            events=[
                {
                    "name": "hero_cta_click",
                    "horizon": "short",
                    "intent": "preference",
                    "decision_trigger": "Swap hero button copy when alternate variant leads by 15% over 7 days.",
                    "allowed_meta_keys": ["variant"],
                    "max_meta_bytes": 128,
                    "rate_cap": "30/min",
                },
                {
                    "name": "nav_item_click",
                    "horizon": "short",
                    "intent": "behavior",
                    "decision_trigger": "Reorder navigation items whose click share drops below 4% over 14 days.",
                    "allowed_meta_keys": ["slot"],
                    "max_meta_bytes": 128,
                    "rate_cap": "30/min",
                },
                {
                    "name": "pricing_tab_select",
                    "horizon": "mid",
                    "intent": "preference",
                    "decision_trigger": "Default the pricing table to the cycle selected by over 60% of users.",
                    "allowed_meta_keys": ["cycle"],
                    "max_meta_bytes": 128,
                    "rate_cap": "20/min",
                },
                {
                    "name": "trial_start",
                    "horizon": "long",
                    "intent": "conversion",
                    "decision_trigger": "Revise trial onboarding when 90-day activation lags target by 10%.",
                    "allowed_meta_keys": ["plan_tier"],
                    "max_meta_bytes": 256,
                    "rate_cap": "5/session",
                },
                {
                    "name": "guide_open",
                    "horizon": "mid",
                    "intent": "journey",
                    "decision_trigger": "Merge or rewrite guides with sub-5% completion across 30 days.",
                    "allowed_meta_keys": ["guide_slug"],
                    "max_meta_bytes": 256,
                    "rate_cap": "20/min",
                },
            ]
        )
        schema_path = self._write_json("parity_ok.json", schema)
        src = self.tmp_dir / "src"
        creds_tok = "credentials: " + "'include'"
        self._write_text(
            "src/tracker.ts",
            f"""
            // Commented out leak should be ignored: document.cookie = "x=1"
            /* Block comment trackEvent('ghost_ignored') {creds_tok} */
            export function run(ctx: any) {{
              trackEvent(ctx, 'hero_cta_click', {{ variant: 'a' }});
              trackItemClick('nav_item_click', {{ slot: 1 }});
              send({{ e: "trial_start", m: {{ plan_tier: "pro" }} }});
              emit({{ event_type: "guide_open" }});
            }}
            """,
        )
        self._write_text(
            "src/Pricing.tsx",
            """
            export const Pricing = () => (
              <button data-track="pricing_tab_select">Monthly</button>
            );
            """,
        )
        # Non-scanned extension should be ignored.
        self._write_text("src/notes.md", "document.cookie trackEvent('not_scanned')")
        # Ignored dir should not be walked.
        self._write_text("src/node_modules/pkg/index.js", "trackEvent('vendor_event'); document.cookie;")

        res = self._run(
            "check-parity",
            "--schema",
            str(schema_path),
            "--src",
            str(src),
            "--fail-on-violation",
            "--json",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["status"], "pass")
        self.assertEqual(data["summary"]["files_scanned"], 2)
        self.assertEqual(data["summary"]["violations_count"], 0)
        self.assertEqual(data["rogue_events"], [])
        self.assertEqual(data["unimplemented_events"], [])

    def test_check_parity_flags_rogue_event(self) -> None:
        schema_path = self._write_json("schema.json", _valid_schema())
        src = self.tmp_dir / "src_rogue"
        self._write_text(
            "src_rogue/app.js",
            """
            trackEvent('hero_cta_click');
            trackEvent('checkout_complete');
            trackEvent('undocumented_click');
            """,
        )
        res = self._run("check-parity", "--schema", str(schema_path), "--src", str(src), "--fail-on-violation", "--json")
        self.assertEqual(res.returncode, 2, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["rogue_events"], ["undocumented_click"])
        self.assertEqual(data["summary"]["rogue_events_count"], 1)
        self.assertIn("rogue_event", {v["rule"] for v in data["violations"]})

    def test_check_parity_flags_unimplemented_spec_event(self) -> None:
        schema_path = self._write_json("schema.json", _valid_schema())
        src = self.tmp_dir / "src_missing"
        self._write_text(
            "src_missing/app.mjs",
            "trackEvent('hero_cta_click');\n",
        )
        res = self._run("check-parity", "--schema", str(schema_path), "--src", str(src), "--fail-on-violation", "--json")
        self.assertEqual(res.returncode, 2, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["unimplemented_events"], ["checkout_complete"])
        self.assertEqual(data["summary"]["unimplemented_events_count"], 1)
        self.assertIn("unimplemented_event", {v["rule"] for v in data["violations"]})

    def test_check_parity_flags_cookie_and_credentials_leaks_and_redacts_secrets(self) -> None:
        schema_path = self._write_json("schema.json", _valid_schema())
        fake_bearer = _make_fake_bearer()
        fake_key = _make_fake_api_key()
        src = self.tmp_dir / "src_leak"
        creds_tok = "credentials: " + "'include'"
        self._write_text(
            "src_leak/beacon.ts",
            f"""
            trackEvent('hero_cta_click');
            trackEvent('checkout_complete');
            const auth = "{fake_bearer}";
            const key = "{fake_key}";
            const c = document.cookie + auth + key;
            fetch('/collect', {{ method: 'POST', {creds_tok}, body: c }});
            """,
        )
        res = self._run("check-parity", "--schema", str(schema_path), "--src", str(src), "--fail-on-violation", "--json")
        self.assertEqual(res.returncode, 2, res.stdout)
        self.assertNotIn(fake_bearer, res.stdout)
        self.assertNotIn(fake_key, res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["summary"]["cookie_leaks_count"], 1)
        self.assertEqual(data["summary"]["credentials_include_leaks_count"], 1)
        rules = {v["rule"] for v in data["violations"]}
        self.assertIn("cookie_leak", rules)
        self.assertIn("credentials_include_leak", rules)

    def test_check_parity_human_output_on_violation(self) -> None:
        schema_path = self._write_json("schema.json", _valid_schema())
        src = self.tmp_dir / "src_h"
        self._write_text("src_h/index.js", "const x = document.cookie;\n")
        res = self._run("check-parity", "--schema", str(schema_path), "--src", str(src), "--fail-on-violation")
        self.assertEqual(res.returncode, 2)
        self.assertIn("VIOLATION", res.stdout)

    def test_check_parity_fail_closed_symlink_and_traversal(self) -> None:
        schema_path = self._write_json("schema.json", _valid_schema())

        # Symlink inside src_dir
        src = self.tmp_dir / "src_sym"
        src.mkdir()
        outside = self._write_text("outside.js", "trackEvent('hero_cta_click');")
        os.symlink(outside, src / "link.js")
        res_sym = self._run("check-parity", "--schema", str(schema_path), "--src", str(src), "--json")
        self.assertEqual(res_sym.returncode, 1)
        self.assertEqual(json.loads(res_sym.stdout)["status"], "fail")

        # Symlink directory as --src
        sym_dir = self.tmp_dir / "src_dir_link"
        os.symlink(src, sym_dir)
        res_dir_sym = self._run("check-parity", "--schema", str(schema_path), "--src", str(sym_dir), "--json")
        self.assertEqual(res_dir_sym.returncode, 1)

        # Traversal in --src
        res_trav = self._run(
            "check-parity",
            "--schema",
            str(schema_path),
            "--src",
            str(self.tmp_dir / ".." / "x"),
            "--json",
        )
        self.assertEqual(res_trav.returncode, 1)

        # File passed as --src
        res_file = self._run("check-parity", "--schema", str(schema_path), "--src", str(outside), "--json")
        self.assertEqual(res_file.returncode, 1)

    def _run_main(self, *args: str) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = MOD.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_inprocess_validate_and_parity_paths(self) -> None:
        code, out, _ = self._run_main("validate-schema", "--schema", str(EXAMPLE_SCHEMA), "--fail-on-violation", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["status"], "pass")

        code_h, out_h, _ = self._run_main("validate-schema", "--schema", str(EXAMPLE_SCHEMA))
        self.assertEqual(code_h, 0)
        self.assertIn("PASS", out_h)

        # Missing privacy block, non-dict event entry, empty meta key, and invalid rate_cap type
        bad_schema = self._write_json(
            "bad_full.json",
            {
                "product": "demo",
                "product_role": "retention",
                "events": [
                    "not-an-object",
                    {
                        "name": "valid_evt",
                        "horizon": "short",
                        "intent": "behavior",
                        "decision_trigger": "Adjust layout when retention drops more than 5% week over week.",
                        "allowed_meta_keys": ["", "email"],
                        "max_meta_bytes": True,
                        "rate_cap": 123,
                    },
                    {
                        "name": "vanity_evt",
                        "horizon": "mid",
                        "intent": "preference",
                        "decision_trigger": "placeholder",
                        "allowed_meta_keys": ["slot", "userPhone", "device_id_hash"],
                        "max_meta_bytes": 128,
                        "rate_cap": "10/min",
                    },
                ],
            },
        )
        code_v, out_v, _ = self._run_main("validate-schema", "--schema", str(bad_schema), "--fail-on-violation", "--json")
        self.assertEqual(code_v, 2)
        v_rules = {v["rule"] for v in json.loads(out_v)["violations"]}
        self.assertIn("missing_privacy", v_rules)
        self.assertIn("invalid_event_entry", v_rules)
        self.assertIn("invalid_allowed_meta_keys", v_rules)
        self.assertIn("pii_meta_key", v_rules)
        self.assertIn("invalid_max_meta_bytes", v_rules)
        self.assertIn("invalid_rate_cap", v_rules)
        self.assertIn("vanity_event_trigger", v_rules)

        # In-process parity covering all emit forms, escaped strings, multiline comments, leaks, and redaction
        schema_path = self._write_json(
            "parity_inproc.json",
            _valid_schema(
                events=[
                    {
                        "name": "cta_primary",
                        "horizon": "short",
                        "intent": "preference",
                        "decision_trigger": "Swap button text when variant B beats variant A by 10% over 7 days.",
                        "allowed_meta_keys": ["variant"],
                        "max_meta_bytes": 128,
                        "rate_cap": {"limit": 20, "window": "min"},
                    },
                    {
                        "name": "item_pick",
                        "horizon": "short",
                        "intent": "behavior",
                        "decision_trigger": "Reorder top items when share falls below 3% across two weeks.",
                        "allowed_meta_keys": ["slot"],
                        "max_meta_bytes": 128,
                        "rate_cap": "20/min",
                    },
                    {
                        "name": "obj_evt",
                        "horizon": "mid",
                        "intent": "journey",
                        "decision_trigger": "Review journey step if completion drops more than 15% monthly.",
                        "allowed_meta_keys": ["step"],
                        "max_meta_bytes": 128,
                        "rate_cap": "20/min",
                    },
                    {
                        "name": "short_evt",
                        "horizon": "long",
                        "intent": "conversion",
                        "decision_trigger": "Adjust pricing experiment when 90-day conversion moves 10%.",
                        "allowed_meta_keys": ["tier"],
                        "max_meta_bytes": 128,
                        "rate_cap": "5/session",
                    },
                    {
                        "name": "attr_evt",
                        "horizon": "mid",
                        "intent": "behavior",
                        "decision_trigger": "Consolidate low-use cards below 2% share over 30 days.",
                        "allowed_meta_keys": ["card"],
                        "max_meta_bytes": 128,
                        "rate_cap": "20/min",
                    },
                    {
                        "name": "missing_evt",
                        "horizon": "long",
                        "intent": "conversion",
                        "decision_trigger": "Retire unused funnel branch if never fired over 90 days.",
                        "allowed_meta_keys": ["tier"],
                        "max_meta_bytes": 128,
                        "rate_cap": "5/session",
                    },
                ]
            ),
        )
        src = self.tmp_dir / "src_inproc"
        fake_bearer = _make_fake_bearer()
        fake_key = _make_fake_api_key()
        self._write_text(
            "src_inproc/app.ts",
            "\n".join(
                [
                    "/* line 1",
                    "   line 2 comment */",
                    "const escaped = \"hello \\\"world\\\" // not a comment\";",
                    "trackEvent('cta_primary', { variant: 'a' });",
                    "trackItemClick(ctx, 'item_pick');",
                    "trackItemClick({ event_type: 'obj_evt' });",
                    "trackEvent({ e: 'short_evt' });",
                    "const el = `<div data-track=\"attr_evt\"></div>`;",
                    "trackEvent('rogue_extra');",
                    f"const hdr = '{fake_bearer}'; const k = '{fake_key}';",
                    "const ck = document.cookie;",
                    "fetch('/t', { " + "credentials: " + "'include', body: hdr + k + ck });",
                ]
            ),
        )
        # Subdirectory and non-scanned regular file
        self._write_text("src_inproc/sub/readme.txt", "ignored")
        self._write_text("src_inproc/node_modules/x.js", "trackEvent('ignored_vendor');")

        code_p, out_p, _ = self._run_main(
            "check-parity",
            "--schema",
            str(schema_path),
            "--src",
            str(src),
            "--fail-on-violation",
            "--json",
        )
        self.assertEqual(code_p, 2)
        self.assertNotIn(fake_bearer, out_p)
        self.assertNotIn(fake_key, out_p)
        pdata = json.loads(out_p)
        self.assertEqual(pdata["rogue_events"], ["rogue_extra"])
        self.assertEqual(pdata["unimplemented_events"], ["missing_evt"])
        self.assertEqual(pdata["summary"]["cookie_leaks_count"], 1)
        self.assertEqual(pdata["summary"]["credentials_include_leaks_count"], 1)

        # Human output for parity violation
        code_ph, out_ph, _ = self._run_main("check-parity", "--schema", str(schema_path), "--src", str(src))
        self.assertEqual(code_ph, 0)
        self.assertIn("VIOLATION", out_ph)

        # Non-JSON error path and JSON error path
        code_e1, out_e1, _ = self._run_main("validate-schema", "--schema", str(self.tmp_dir / "missing.json"), "--json")
        self.assertEqual(code_e1, 1)
        self.assertEqual(json.loads(out_e1)["status"], "fail")
        code_e2, _, err_e2 = self._run_main("validate-schema", "--schema", str(self.tmp_dir / "missing.json"))
        self.assertEqual(code_e2, 1)
        self.assertIn("[FAIL]", err_e2)

    def test_inprocess_security_and_io_edges(self) -> None:
        # NUL and traversal
        with self.assertRaises(MOD.InputError):
            MOD.check_no_traversal("", "--schema")
        with self.assertRaises(MOD.InputError):
            MOD.check_no_traversal("a\x00b", "--schema")
        with self.assertRaises(MOD.InputError):
            MOD.check_no_traversal("a/../b", "--schema")

        # Long preview truncation + secret redaction
        long_line = "x" * 240 + " " + _make_fake_bearer()
        preview = MOD.make_preview(long_line)
        self.assertTrue(preview.endswith("..."))
        self.assertLessEqual(len(preview), MOD.MAX_PREVIEW_LEN)

        # Non-UTF-8 bytes
        bin_file = self.tmp_dir / "bad.bin"
        bin_file.write_bytes(b"\xff\xfe\x00\x01")
        with self.assertRaises(MOD.InputError):
            MOD.read_text_safe(bin_file, "bin")

        # Malformed JSON & non-object root & directory & symlink
        mal = self._write_text("mal.json", "{")
        with self.assertRaises(MOD.InputError):
            MOD.load_schema(str(mal))
        arr = self._write_json("arr.json", [1])
        with self.assertRaises(MOD.InputError):
            MOD.load_schema(str(arr))
        with self.assertRaises(MOD.InputError):
            MOD.read_text_safe(self.tmp_dir, "dir")
        sym_txt = self.tmp_dir / "sym.txt"
        os.symlink(mal, sym_txt)
        src_non_scanned = self.tmp_dir / "src_ns"
        src_non_scanned.mkdir()
        os.symlink(mal, src_non_scanned / "notes.md")
        with self.assertRaises(MOD.InputError):
            MOD.collect_source_files(src_non_scanned)
        with self.assertRaises(MOD.InputError):
            MOD.collect_source_files(mal)

        # Oversized file check (via stat mock and read mock)
        small = self._write_text("small.json", "{}")
        fake_st = os.stat_result((0o100644, 0, 0, 1, 0, 0, MOD.MAX_FILE_BYTES + 1, 0, 0, 0))
        with mock.patch("os.lstat", return_value=fake_st):
            with self.assertRaises(MOD.InputError):
                MOD.read_text_safe(small, "huge")

        # Read OSError path
        with mock.patch.object(Path, "open", side_effect=OSError("disk error")):
            with self.assertRaises(MOD.InputError):
                MOD.read_text_safe(small, "ioerr")

        # Stream grew larger than MAX_FILE_BYTES during read
        class _HugeBuf:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _n):
                return b"a" * (MOD.MAX_FILE_BYTES + 1)

        with mock.patch.object(Path, "open", return_value=_HugeBuf()):
            with self.assertRaises(MOD.InputError):
                MOD.read_text_safe(small, "grew")

    def test_require_device_dims_schema_and_samples(self) -> None:
        # Missing device dims should fail with exit 2 when --require-device-dims is set
        schema_missing = _valid_schema()
        p_missing = self._write_json("missing_dims.json", schema_missing)
        res_fail = self._run(
            "validate-schema",
            "--schema",
            str(p_missing),
            "--require-device-dims",
            "--fail-on-violation",
            "--json",
        )
        self.assertEqual(res_fail.returncode, 2, res_fail.stdout + res_fail.stderr)
        data = json.loads(res_fail.stdout)
        self.assertEqual(data["status"], "violation")
        self.assertGreaterEqual(data["summary"]["device_dim_violations"], 2)
        self.assertTrue(any(v["rule"] == "missing_device_dim" for v in data["violations"]))

        # Schema with global common_meta_keys containing all 4 dims passes
        schema_ok = _valid_schema(
            common_meta_keys=["device_model", "os_version", "app_build", "screen_class"]
        )
        p_ok = self._write_json("ok_dims.json", schema_ok)
        samples_ok = self._write_json(
            "samples_ok.json",
            [
                {
                    "event": "hero_cta_click",
                    "meta": {
                        "device_model": "iPhone17,1",
                        "os_version": "iOS 18.2",
                        "app_build": "2027.01.02.42",
                        "screen_class": "compact",
                    },
                }
            ],
        )
        res_ok = self._run(
            "validate-schema",
            "--schema",
            str(p_ok),
            "--samples",
            str(samples_ok),
            "--require-device-dims",
            "--fail-on-violation",
            "--json",
        )
        self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
        self.assertEqual(json.loads(res_ok.stdout)["status"], "pass")

        # Sample event missing app_build and screen_class fails exit 2
        samples_bad = self._write_text(
            "samples_bad.jsonl",
            json.dumps({"event": "hero_cta_click", "device_model": "iPad16,6", "os_version": "iPadOS 18.2"})
            + "\n",
        )
        res_sbad = self._run(
            "validate-schema",
            "--schema",
            str(p_ok),
            "--samples",
            str(samples_bad),
            "--require-device-dims",
            "--fail-on-violation",
            "--json",
        )
        self.assertEqual(res_sbad.returncode, 2, res_sbad.stdout + res_sbad.stderr)
        sdata = json.loads(res_sbad.stdout)
        self.assertTrue(any(v["rule"] == "missing_sample_device_dim" for v in sdata["violations"]))

    def test_check_timeout_lockout_detects_js_swift_py_and_allows_permanent_404(self) -> None:
        src_bad = self.tmp_dir / "bad_timeout_src"
        self._write_text(
            "bad_timeout_src/client.ts",
            """
            export async function probeHost(url: string) {
              try {
                await fetch(url, { signal: AbortSignal.timeout(3000) });
              } catch (err: any) {
                if (err?.name === 'AbortError' || /timeout/i.test(err?.message)) {
                  this.hostUnsupported = true;
                }
              }
            }
            """,
        )
        self._write_text(
            "bad_timeout_src/Bridge.swift",
            """
            func sync() async {
              do {
                try await request()
              } catch let err as URLError where err.code == .timedOut {
                self.unsupported = true
              }
            }
            """,
        )
        self._write_text(
            "bad_timeout_src/worker.py",
            """
            def poll():
                try:
                    call_host()
                except TimeoutError:
                    host_unsupported = True
            """,
        )

        # Standalone flag mode: --check-timeout-lockout <dir>
        res_flag = self._run("--check-timeout-lockout", str(src_bad), "--fail-on-violation", "--json")
        self.assertEqual(res_flag.returncode, 2, res_flag.stdout + res_flag.stderr)
        d_flag = json.loads(res_flag.stdout)
        self.assertEqual(d_flag["status"], "violation")
        self.assertEqual(d_flag["summary"]["timeout_lockouts_count"], 3)
        files_hit = {v["file"] for v in d_flag["violations"]}
        self.assertEqual(files_hit, {"client.ts", "Bridge.swift", "worker.py"})

        # Subcommand mode: check-timeout-lockout --src <dir>
        res_sub = self._run("check-timeout-lockout", "--src", str(src_bad), "--fail-on-violation", "--json")
        self.assertEqual(res_sub.returncode, 2, res_sub.stdout + res_sub.stderr)
        self.assertEqual(json.loads(res_sub.stdout)["summary"]["timeout_lockouts_count"], 3)

        # Clean code: retries on timeout, only sets hostUnsupported on explicit HTTP 404/501
        src_good = self.tmp_dir / "good_timeout_src"
        self._write_text(
            "good_timeout_src/client.ts",
            """
            export async function probeHost(url: string) {
              try {
                await fetch(url);
              } catch (err: any) {
                if (err?.name === 'AbortError' || err?.code === 'ETIMEDOUT') {
                  scheduleRetry();
                  return;
                }
                if (err?.status === 404 || err?.status === 501) {
                  this.hostUnsupported = true;
                }
              }
            }
            """,
        )
        res_good = self._run("--check-timeout-lockout", str(src_good), "--fail-on-violation", "--json")
        self.assertEqual(res_good.returncode, 0, res_good.stdout + res_good.stderr)
        self.assertEqual(json.loads(res_good.stdout)["status"], "pass")

        # Security: traversal and symlink rejected fail-closed (exit 1)
        res_trav = self._run("--check-timeout-lockout", "../bad_timeout_src", "--json")
        self.assertEqual(res_trav.returncode, 1)
        sym_dir = self.tmp_dir / "sym_src"
        os.symlink(src_good, sym_dir)
        res_sym = self._run("--check-timeout-lockout", str(sym_dir), "--json")
        self.assertEqual(res_sym.returncode, 1)

    def test_inprocess_device_dims_and_timeout_lockout_coverage(self) -> None:
        schema = _valid_schema()
        p_schema = self._write_json("s.json", schema)
        p_src = self.tmp_dir / "parity_tl"
        self._write_text(
            "parity_tl/app.ts",
            """
            trackEvent('hero_cta_click');
            trackEvent('checkout_complete');
            fetch('/x').catch((err) => {
              // broad catch latches unsupported without 404/501 check
              setHostUnsupported(true);
            });
            """,
        )
        rep = MOD.check_parity(
            schema,
            p_schema,
            str(p_src),
            require_device_dims=True,
            timeout_lockout_dir=str(p_src),
        )
        self.assertEqual(rep["status"], "violation")
        self.assertEqual(rep["summary"]["device_dim_violations"], 2)
        self.assertEqual(rep["summary"]["timeout_lockouts_count"], 1)

        # In-process validate_schema_doc with --samples dict wrapper and edge errors
        ok_schema = _valid_schema(common_meta_keys=["device_model", "os_version", "app_build", "screen_class"])
        s_wrap = self._write_json(
            "s_wrap.json",
            {
                "events": [
                    {
                        "name": "hero_cta_click",
                        "context": {
                            "device_model": "iPhone16,1",
                            "os_version": "18.2",
                            "app_build": 100,
                            "screen_class": "compact",
                        },
                    }
                ]
            },
        )
        v_ok = MOD.validate_schema_doc(ok_schema, p_schema, require_device_dims=True, samples_path=str(s_wrap))
        self.assertEqual(v_ok["status"], "pass")
        self.assertEqual(v_ok["samples_checked"], 1)

        # Empty/malformed samples fail closed
        empty_s = self._write_text("empty.json", "   ")
        with self.assertRaises(MOD.InputError):
            MOD._load_sample_events(str(empty_s))
        bad_jl = self._write_text("bad.jsonl", "{bad\n")
        with self.assertRaises(MOD.InputError):
            MOD._load_sample_events(str(bad_jl))
        bad_arr = self._write_json("bad_arr.json", [123])
        with self.assertRaises(MOD.InputError):
            MOD._load_sample_events(str(bad_arr))

        # Python safe permanent guard should not flag
        py_safe = """
def fetch():
    try:
        req()
    except Exception as err:
        # status 404 means endpoint permanently unsupported
        if getattr(err, "status", 0) == 404:
            host_unsupported = True
"""
        self.assertEqual(MOD._scan_timeout_lockouts_in_text("safe.py", py_safe, is_python=True), [])


if __name__ == "__main__":
    unittest.main()
