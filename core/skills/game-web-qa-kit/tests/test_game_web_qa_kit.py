"""Unit and adversarial tests for the game-web-qa-kit skill (web_visual_qa.py)."""

from __future__ import annotations

import gzip
import importlib.util
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import textwrap
import unittest
import urllib.error
import urllib.request
import zlib
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest import mock

SKILL_DIR = Path(__file__).resolve().parent.parent
SCRIPT_PATH = SKILL_DIR / "scripts" / "web_visual_qa.py"


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("web_visual_qa", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {SCRIPT_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["web_visual_qa"] = mod
    spec.loader.exec_module(mod)
    return mod


def _minimal_png_bytes(width: int = 2, height: int = 2, rgb: tuple[int, int, int] = (24, 32, 48)) -> bytes:
    """Build a valid minimal non-interlaced 8-bit RGB PNG using stdlib only."""
    def _chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    raw = b"".join(b"\x00" + bytes(rgb) * width for _ in range(height))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw)) + _chunk(b"IEND", b"")


def _make_valid_dist(root: Path, extra_js: str = "", html_extra: str = "", css: str = "body{margin:0}") -> Path:
    dist = root / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    (dist / "og-cover.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 64)
    (dist / "apple-touch-icon.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"1" * 32)
    (dist / "app.css").write_text(css, encoding="utf-8")
    (dist / "app.js").write_text(
        textwrap.dedent(
            """\
            export function startGame(canvas) {
              const ctx = canvas.getContext("2d");
              if (ctx) {
                ctx.fillStyle = "#112233";
                ctx.fillRect(0, 0, canvas.width, canvas.height);
              }
            }
            """
        )
        + extra_js,
        encoding="utf-8",
    )
    html = textwrap.dedent(
        f"""\
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1.0">
          <meta property="og:title" content="Sample Canvas Game">
          <meta property="og:description" content="Deterministic browser game demo.">
          <meta property="og:image" content="/og-cover.png">
          <link rel="apple-touch-icon" href="/apple-touch-icon.png">
          <link rel="stylesheet" href="/app.css">
        </head>
        <body>
          <canvas id="game" width="320" height="240"></canvas>
          <script type="module" src="/app.js"></script>
          {html_extra}
        </body>
        </html>
        """
    )
    (dist / "index.html").write_text(html, encoding="utf-8")
    return dist


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


class TestCliContractAndStaticMeta(unittest.TestCase):
    def test_script_exists_executable_and_help_advertises_json(self) -> None:
        self.assertTrue(SCRIPT_PATH.is_file(), "scripts/web_visual_qa.py must exist")
        mode = SCRIPT_PATH.stat().st_mode
        self.assertTrue(mode & stat.S_IXUSR, "scripts/web_visual_qa.py must be executable")
        proc = _run_cli("--help")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--json", proc.stdout)
        self.assertIn("check-static-meta", proc.stdout)
        self.assertIn("audit", proc.stdout)

        for sub in ("check-static-meta", "audit"):
            sub_proc = _run_cli(sub, "--help")
            self.assertEqual(sub_proc.returncode, 0, sub_proc.stderr)
            self.assertIn("--json", sub_proc.stdout)

    def test_check_static_meta_passes_valid_dist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_valid_dist(Path(tmp))
            proc = _run_cli("check-static-meta", "--dist", str(dist), "--fail-on-violation", "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["status"], "pass")
            self.assertEqual(data["command"], "check-static-meta")
            self.assertEqual(data["violations_count"], 0)
            self.assertTrue(data["meta_checks"]["viewport"]["ok"])
            self.assertTrue(data["meta_checks"]["og_title"]["ok"])
            self.assertTrue(data["meta_checks"]["og_description"]["ok"])
            self.assertTrue(data["meta_checks"]["og_image"]["ok"])
            self.assertTrue(data["meta_checks"]["og_image"]["exists"])
            self.assertGreater(data["meta_checks"]["og_image"]["bytes"], 0)
            self.assertTrue(data["meta_checks"]["apple_touch_icon"]["ok"])
            self.assertTrue(data["bundle"]["within_budget"])
            expected_gzip = sum(
                len(gzip.compress((dist / name).read_bytes(), mtime=0))
                for name in ("index.html", "app.css", "app.js")
            )
            self.assertEqual(data["bundle"]["gzip_bytes"], expected_gzip)

    def test_check_static_meta_gzip_budget_violation_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            random_blob = os.urandom(20000).hex()
            dist = _make_valid_dist(Path(tmp), extra_js=f"\nconst DATA = '{random_blob}';\n")
            proc = _run_cli(
                "check-static-meta",
                "--dist",
                str(dist),
                "--max-gzip-kb",
                "5",
                "--fail-on-violation",
                "--json",
            )
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["status"], "violation")
            self.assertFalse(data["bundle"]["within_budget"])
            codes = {v["code"] for v in data["violations"]}
            self.assertIn("gzip_budget_exceeded", codes)

            # Without --fail-on-violation, exit code must be 0
            proc_soft = _run_cli("check-static-meta", "--dist", str(dist), "--max-gzip-kb", "5", "--json")
            self.assertEqual(proc_soft.returncode, 0, proc_soft.stdout + proc_soft.stderr)
            self.assertEqual(json.loads(proc_soft.stdout)["status"], "violation")

    def test_check_static_meta_missing_og_image_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_valid_dist(Path(tmp))
            (dist / "og-cover.png").unlink()
            proc = _run_cli("check-static-meta", "--dist", str(dist), "--fail-on-violation", "--json")
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            self.assertFalse(data["meta_checks"]["og_image"]["ok"])
            self.assertFalse(data["meta_checks"]["og_image"]["exists"])
            codes = {v["code"] for v in data["violations"]}
            self.assertIn("missing_og_image_asset", codes)

    def test_check_static_meta_empty_apple_touch_icon_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_valid_dist(Path(tmp))
            (dist / "apple-touch-icon.png").write_bytes(b"")
            proc = _run_cli("check-static-meta", "--dist", str(dist), "--fail-on-violation", "--json")
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            self.assertFalse(data["meta_checks"]["apple_touch_icon"]["ok"])
            codes = {v["code"] for v in data["violations"]}
            self.assertIn("missing_apple_touch_icon_asset", codes)

    def test_check_static_meta_missing_meta_tags_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "dist"
            dist.mkdir()
            (dist / "index.html").write_text("<!doctype html><html><head></head><body></body></html>", encoding="utf-8")
            proc = _run_cli("check-static-meta", "--dist", str(dist), "--fail-on-violation", "--json")
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            for key in ("viewport", "og_title", "og_description", "og_image", "apple_touch_icon"):
                self.assertFalse(data["meta_checks"][key]["ok"])

    def test_check_static_meta_remote_og_and_icon_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "dist"
            dist.mkdir()
            html = textwrap.dedent(
                """\
                <!doctype html>
                <html><head>
                  <meta name="viewport" content="width=device-width, initial-scale=1">
                  <meta property="og:title" content="Remote Assets">
                  <meta property="og:description" content="Uses CDN URLs.">
                  <meta property="og:image" content="https://example.com/og-cover.png">
                  <link rel="apple-touch-icon precomposed" href="https://example.com/icon.png">
                </head><body></body></html>
                """
            )
            (dist / "index.html").write_text(html, encoding="utf-8")
            proc = _run_cli("check-static-meta", "--dist", str(dist), "--fail-on-violation", "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            self.assertTrue(data["meta_checks"]["og_image"]["remote"])
            self.assertTrue(data["meta_checks"]["apple_touch_icon"]["remote"])

    def test_check_static_meta_inline_onclick_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_valid_dist(Path(tmp), html_extra='<button onclick="start()">Play</button>')
            proc = _run_cli("check-static-meta", "--dist", str(dist), "--fail-on-violation", "--json")
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            rules = {f["rule"] for f in data["hygiene_findings"]}
            self.assertIn("inline_event_handler", rules)

    def test_check_static_meta_eval_new_function_and_inner_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_token = "ghp_" + "A" * 24
            extra_js = textwrap.dedent(
                f"""\
                // eval("ignored comment")
                /* new Function("ignored block comment") */
                const cfg = "{fake_token}";
                export function bad(el, src) {{
                  el.innerHTML = src;
                  const f = new Function("return 1");
                  return eval("1+1") + f() + cfg.length;
                }}
                """
            )
            dist = _make_valid_dist(Path(tmp), extra_js=extra_js)
            proc = _run_cli("check-static-meta", "--dist", str(dist), "--fail-on-violation", "--json")
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertNotIn(fake_token, proc.stdout)
            data = json.loads(proc.stdout)
            rules = {f["rule"]: f["severity"] for f in data["hygiene_findings"]}
            self.assertEqual(rules.get("eval_call"), "violation")
            self.assertEqual(rules.get("new_function"), "violation")
            self.assertEqual(rules.get("inner_html"), "warning")

    def test_symlink_and_traversal_rejection_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            dist = _make_valid_dist(base)

            # Symlinked dist directory
            link_dist = base / "dist-link"
            link_dist.symlink_to(dist)
            proc = _run_cli("check-static-meta", "--dist", str(link_dist), "--json")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["status"], "error")

            # Symlinked asset inside dist
            secret = base / "secret.png"
            secret.write_bytes(b"\x89PNG\r\n\x1a\n" + b"x" * 16)
            (dist / "og-cover.png").unlink()
            (dist / "og-cover.png").symlink_to(secret)
            proc_asset = _run_cli("check-static-meta", "--dist", str(dist), "--json")
            self.assertEqual(proc_asset.returncode, 1, proc_asset.stdout + proc_asset.stderr)
            self.assertEqual(json.loads(proc_asset.stdout)["status"], "error")

            # Traversal in --dist
            proc_trav = _run_cli("check-static-meta", "--dist", str(dist / ".." / "dist"), "--json")
            self.assertEqual(proc_trav.returncode, 1, proc_trav.stdout + proc_trav.stderr)
            self.assertEqual(json.loads(proc_trav.stdout)["status"], "error")

            # Missing dist
            proc_miss = _run_cli("check-static-meta", "--dist", str(base / "does-not-exist"), "--json")
            self.assertEqual(proc_miss.returncode, 1, proc_miss.stdout + proc_miss.stderr)

            # Invalid budget
            proc_bud = _run_cli("check-static-meta", "--dist", str(base), "--max-gzip-kb", "-1", "--json")
            self.assertEqual(proc_bud.returncode, 1, proc_bud.stdout + proc_bud.stderr)

            # Symlinked index.html
            dist2 = _make_valid_dist(base / "sub")
            real_index = base / "real_index.html"
            real_index.write_text((dist2 / "index.html").read_text(encoding="utf-8"), encoding="utf-8")
            (dist2 / "index.html").unlink()
            (dist2 / "index.html").symlink_to(real_index)
            proc_idx = _run_cli("check-static-meta", "--dist", str(dist2), "--json")
            self.assertEqual(proc_idx.returncode, 1, proc_idx.stdout + proc_idx.stderr)

    def test_og_image_traversal_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "outside.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"z" * 16)
            dist = base / "dist"
            dist.mkdir()
            html = textwrap.dedent(
                """\
                <!doctype html>
                <html><head>
                  <meta name="viewport" content="width=device-width, initial-scale=1">
                  <meta property="og:title" content="Test">
                  <meta property="og:description" content="Desc">
                  <meta property="og:image" content="/../outside.png">
                  <link rel="apple-touch-icon" href="/icon.png">
                </head><body></body></html>
                """
            )
            (dist / "index.html").write_text(html, encoding="utf-8")
            (dist / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"a" * 16)
            proc = _run_cli("check-static-meta", "--dist", str(dist), "--json")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["status"], "error")


class TestSpaStaticServer(unittest.TestCase):
    def test_spa_fallback_and_strict_mime_types(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            dist = _make_valid_dist(base)
            (dist / "manifest.webmanifest").write_text('{"name":"Demo"}', encoding="utf-8")
            (dist / "icon.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'></svg>", encoding="utf-8")
            outside = base / "secret.txt"
            outside.write_text("top-secret", encoding="utf-8")
            (dist / "leak.txt").symlink_to(outside)

            with mod.spa_static_server(dist) as url:
                self.assertTrue(url.startswith("http://127.0.0.1:"))

                # Root serves index.html
                with urllib.request.urlopen(f"{url}/") as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertTrue(resp.headers["Content-Type"].startswith("text/html"))
                    self.assertIn(b"Sample Canvas Game", resp.read())

                # Extensionless SPA route falls back to index.html
                with urllib.request.urlopen(f"{url}/levels/stage-2") as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertTrue(resp.headers["Content-Type"].startswith("text/html"))
                    self.assertIn(b"Sample Canvas Game", resp.read())

                # Strict MIME types
                expected_mimes = {
                    "/app.js": "text/javascript",
                    "/app.css": "text/css",
                    "/og-cover.png": "image/png",
                    "/icon.svg": "image/svg+xml",
                    "/manifest.webmanifest": "application/manifest+json",
                }
                for path, mime_prefix in expected_mimes.items():
                    with urllib.request.urlopen(f"{url}{path}") as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertTrue(
                            resp.headers["Content-Type"].startswith(mime_prefix),
                            f"{path}: got {resp.headers['Content-Type']}, expected {mime_prefix}",
                        )

                # Missing file WITH extension returns 404 (not index.html)
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"{url}/missing-chunk.js")
                self.assertEqual(ctx.exception.code, 404)

                # Symlink escape returns 403/404 (never serves secret)
                with self.assertRaises(urllib.error.HTTPError) as ctx_sym:
                    urllib.request.urlopen(f"{url}/leak.txt")
                self.assertIn(ctx_sym.exception.code, (403, 404))

                # Path traversal returns 400/403/404
                with self.assertRaises(urllib.error.HTTPError) as ctx_trav:
                    urllib.request.urlopen(f"{url}/../secret.txt")
                self.assertIn(ctx_trav.exception.code, (400, 403, 404))

            # Server must be shut down after exiting context manager
            with self.assertRaises((urllib.error.URLError, OSError)):
                urllib.request.urlopen(f"{url}/", timeout=1)


class TestAuditLogicAndMockedPlaywright(unittest.TestCase):
    def test_audit_validation_errors_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            # Missing both --url and --dist
            p1 = _run_cli("audit", "--out-dir", str(out_dir), "--json")
            self.assertEqual(p1.returncode, 1)
            self.assertEqual(json.loads(p1.stdout)["status"], "error")

            # Invalid URL scheme
            p2 = _run_cli("audit", "--url", "file:///etc/hosts", "--out-dir", str(out_dir), "--json")
            self.assertEqual(p2.returncode, 1)

            # Invalid viewport
            p3 = _run_cli(
                "audit",
                "--url",
                "http://127.0.0.1:8080",
                "--viewports",
                "bad-vp",
                "--out-dir",
                str(out_dir),
                "--json",
            )
            self.assertEqual(p3.returncode, 1)

            # Invalid route traversal
            p4 = _run_cli(
                "audit",
                "--url",
                "http://127.0.0.1:8080",
                "--routes",
                "/../admin",
                "--out-dir",
                str(out_dir),
                "--json",
            )
            self.assertEqual(p4.returncode, 1)

            # Symlinked out-dir
            real_out = Path(tmp) / "real_out"
            real_out.mkdir()
            link_out = Path(tmp) / "link_out"
            link_out.symlink_to(real_out)
            p5 = _run_cli(
                "audit",
                "--url",
                "http://127.0.0.1:8080",
                "--out-dir",
                str(link_out),
                "--json",
            )
            self.assertEqual(p5.returncode, 1)

    def test_audit_missing_playwright_returns_structured_error_exit_1(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_valid_dist(Path(tmp))
            out_dir = Path(tmp) / "out"
            with mock.patch.object(mod, "_import_playwright", return_value=None):
                rc, report = mod.run_audit(
                    url=None,
                    dist=str(dist),
                    routes=["/"],
                    viewports=["1440x900"],
                    out_dir=str(out_dir),
                    timeout_ms=5000,
                    fail_on_violation=True,
                )
            self.assertEqual(rc, 1)
            self.assertEqual(report["status"], "error")
            self.assertEqual(report["error_code"], "E_TOOL_MISSING")
            self.assertIn("playwright", report["install_hint"].lower())

    def test_mime_mismatch_helper_and_secret_redaction(self) -> None:
        mod = _load_module()
        self.assertIsNone(mod.check_mime_mismatch("http://127.0.0.1:8000/app.js", "text/javascript; charset=utf-8"))
        self.assertIsNone(mod.check_mime_mismatch("http://127.0.0.1:8000/app.js", "application/javascript"))
        self.assertIsNotNone(mod.check_mime_mismatch("http://127.0.0.1:8000/app.js", "text/html; charset=utf-8"))
        self.assertIsNotNone(mod.check_mime_mismatch("http://127.0.0.1:8000/style.css", "text/plain"))
        self.assertIsNotNone(mod.check_mime_mismatch("http://127.0.0.1:8000/og.png", "text/html"))
        self.assertIsNone(mod.check_mime_mismatch("http://127.0.0.1:8000/play", "text/html"))

        fake_bearer = "Bearer " + "x" * 20
        fake_sk = "sk-" + "live-" + "B" * 20
        fake_kv = "api_key=" + "C" * 16
        redacted = mod.redact_secrets(f"auth={fake_bearer} key={fake_sk} {fake_kv}")
        self.assertNotIn("x" * 20, redacted)
        self.assertNotIn("B" * 20, redacted)
        self.assertNotIn("C" * 16, redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_audit_with_mocked_playwright_captures_checks_and_violations(self) -> None:
        mod = _load_module()

        class FakeResponse:
            def __init__(self, url: str, status: int, content_type: str) -> None:
                self.url = url
                self.status = status
                self.headers = {"content-type": content_type}

        class FakeRequest:
            def __init__(self, url: str, failure: str = "net::ERR_FAILED") -> None:
                self.url = url
                self.failure = failure

        class FakePage:
            def __init__(self) -> None:
                self._handlers: dict[str, list] = {}
                self.current_url = ""

            def on(self, event: str, handler) -> None:
                self._handlers.setdefault(event, []).append(handler)

            def goto(self, url: str, wait_until: str = "networkidle", timeout: int = 15000) -> None:
                self.current_url = url
                for h in self._handlers.get("response", []):
                    h(FakeResponse(url + "/app.js", 200, "text/javascript"))
                if "/broken" in url:
                    for h in self._handlers.get("console", []):
                        h(SimpleNamespace(type="error", text="Uncaught boom Bearer " + "Z" * 18))
                    for h in self._handlers.get("pageerror", []):
                        h(RuntimeError("Page crash"))
                    for h in self._handlers.get("response", []):
                        h(FakeResponse(url + "/missing.png", 404, "text/html"))
                    for h in self._handlers.get("response", []):
                        h(FakeResponse(url + "/bad.js", 200, "text/html"))
                    for h in self._handlers.get("requestfailed", []):
                        h(FakeRequest(url + "/timeout.json"))

            def wait_for_timeout(self, ms: int) -> None:
                return None

            def screenshot(self, path: str, full_page: bool = True) -> None:
                Path(path).write_bytes(_minimal_png_bytes())

            def evaluate(self, script: str):
                if "/broken" in self.current_url:
                    return {
                        "horizontal_overflow": {"overflow": True, "scroll_width": 430, "inner_width": 390, "delta": 40},
                        "blank_canvas": {
                            "canvas_count": 1,
                            "blank_canvases": [{"index": 0, "width": 320, "height": 240, "reason": "zero_variance"}],
                            "unreadable_canvases": [],
                            "ok": False,
                        },
                        "sibling_pill_height_jitter": {
                            "ok": False,
                            "max_delta_px": 5.0,
                            "groups": [{"container": "header", "min_h": 32.0, "max_h": 37.0, "delta_px": 5.0, "count": 2}],
                        },
                        "dock_overflow": {
                            "present": True,
                            "ok": False,
                            "overflowing_items": [{"text": "Shop", "overflow_right_px": 14.0}],
                        },
                        "og_meta": {
                            "viewport": True,
                            "og_title": True,
                            "og_description": False,
                            "og_image": True,
                            "apple_touch_icon": True,
                            "ok": False,
                        },
                    }
                return {
                    "horizontal_overflow": {"overflow": False, "scroll_width": 1440, "inner_width": 1440, "delta": 0},
                    "blank_canvas": {"canvas_count": 1, "blank_canvases": [], "unreadable_canvases": [], "ok": True},
                    "sibling_pill_height_jitter": {"ok": True, "max_delta_px": 0.0, "groups": []},
                    "dock_overflow": {"present": True, "ok": True, "overflowing_items": []},
                    "og_meta": {
                        "viewport": True,
                        "og_title": True,
                        "og_description": True,
                        "og_image": True,
                        "apple_touch_icon": True,
                        "ok": True,
                    },
                }

        class FakeContext:
            def new_page(self) -> FakePage:
                return FakePage()

            def close(self) -> None:
                return None

        class FakeBrowser:
            def new_context(self, viewport: dict[str, int]) -> FakeContext:
                return FakeContext()

            def close(self) -> None:
                return None

        class FakePlaywrightCM:
            def __enter__(self):
                return SimpleNamespace(
                    chromium=SimpleNamespace(launch=lambda headless=True: FakeBrowser())
                )

            def __exit__(self, exc_type, exc, tb) -> None:
                return None

        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_valid_dist(Path(tmp))
            out_dir = Path(tmp) / "qa-out"
            with mock.patch.object(mod, "_import_playwright", return_value=lambda: FakePlaywrightCM()):
                rc, report = mod.run_audit(
                    url=None,
                    dist=str(dist),
                    routes=["/", "/broken"],
                    viewports=["1440x900", "390x844"],
                    out_dir=str(out_dir),
                    timeout_ms=5000,
                    fail_on_violation=True,
                )
            self.assertEqual(rc, 2)
            self.assertEqual(report["status"], "violation")
            self.assertEqual(len(report["results"]), 4)
            self.assertTrue((out_dir / "audit_report.json").is_file())
            # Secret in console error must be redacted
            report_text = json.dumps(report)
            self.assertNotIn("Z" * 18, report_text)
            broken_entry = next(r for r in report["results"] if r["route"] == "/broken" and r["viewport"] == "390x844")
            self.assertEqual(len(broken_entry["console_errors"]), 1)
            self.assertEqual(len(broken_entry["page_errors"]), 1)
            self.assertGreaterEqual(len(broken_entry["failed_requests"]), 3)
            self.assertFalse(broken_entry["checks"]["blank_canvas"]["ok"])
            self.assertTrue(broken_entry["checks"]["horizontal_overflow"]["overflow"])
            self.assertFalse(broken_entry["checks"]["sibling_pill_height_jitter"]["ok"])
            self.assertFalse(broken_entry["checks"]["dock_overflow"]["ok"])
            self.assertFalse(broken_entry["checks"]["og_meta"]["ok"])
            self.assertTrue(Path(broken_entry["screenshot"]).is_file())

    def test_contact_strip_optional_pillow(self) -> None:
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp:
            shots = [Path(tmp) / "a.png", Path(tmp) / "b.png"]
            for s in shots:
                s.write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 16)
            out_path = Path(tmp) / "contact_strip.png"
            # Without PIL installed/available
            with mock.patch.object(mod, "_import_pil_image", return_value=None):
                res, note = mod.build_contact_strip(shots, out_path)
            self.assertIsNone(res)
            self.assertIn("Pillow", note)

            # With fake PIL Image module
            saved = {}

            class FakeImg:
                def __init__(self, size=(200, 100)) -> None:
                    self.size = size
                    self.width, self.height = size

                def convert(self, mode):
                    return self

                def thumbnail(self, max_size):
                    self.size = (min(self.width, max_size[0]), min(self.height, max_size[1]))
                    self.width, self.height = self.size

                def paste(self, im, pos):
                    return None

                def save(self, path):
                    saved["path"] = str(path)
                    Path(path).write_bytes(b"\x89PNG\r\n\x1a\nstrip")

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return None

            fake_pil = SimpleNamespace(open=lambda p: FakeImg((400, 200)), new=lambda mode, size, color: FakeImg(size))
            with mock.patch.object(mod, "_import_pil_image", return_value=fake_pil):
                res, note = mod.build_contact_strip(shots, out_path)
            self.assertEqual(res, str(out_path))
            self.assertEqual(note, "")
            self.assertTrue(out_path.is_file())


if __name__ == "__main__":
    unittest.main()
