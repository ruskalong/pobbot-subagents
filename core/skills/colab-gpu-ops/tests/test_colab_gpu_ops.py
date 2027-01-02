#!/usr/bin/env python3
"""Adversarial red-green unit tests for colab-gpu-ops CLI."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SKILL_DIR = Path(__file__).resolve().parent.parent
SCRIPT_PATH = SKILL_DIR / "scripts" / "colab_gpu_ops.py"

sys.path.insert(0, str(SKILL_DIR / "scripts"))
import colab_gpu_ops as mod  # noqa: E402


def _fake_home_path() -> str:
    return "/" + "Users" + "/alice/work/data.wav"


def _fake_linux_home() -> str:
    return "/" + "home" + "/bob/secrets.txt"


def _fake_email() -> str:
    return "alice" + "@" + "acme-corp.test"


def _fake_example_email() -> str:
    return "alice" + "@" + "example.com"


def _fake_lan_ip() -> str:
    return ".".join(["192", "168", "1", "42"])


def _fake_cgnat_ip() -> str:
    return ".".join(["100", "64", "0", "9"])


def _fake_api_key() -> str:
    return "sk" + "-proj-" + "AbCdEf1234567890"


def _fake_hf_token() -> str:
    return "hf" + "_" + "a1b2c3d4e5f6g7h8i9j0k1l2"


def _fake_private_key_header() -> str:
    return "-----BEGIN " + "RSA PRIVATE KEY-----"


def _make_nb(cells: list[dict], *, metadata: dict | None = None) -> dict:
    return {
        "cells": cells,
        "metadata": metadata or {"kernelspec": {"name": "python3"}},
        "nbformat": 4,
        "nbformat_minor": 5,
    }


def _code_cell(source: str | list[str], cell_id: str | None = None) -> dict:
    cell: dict = {
        "cell_type": "code",
        "execution_count": None,
        "metadata": {},
        "outputs": [],
        "source": source,
    }
    if cell_id:
        cell["id"] = cell_id
    return cell


def _md_cell(source: str) -> dict:
    return {"cell_type": "markdown", "metadata": {}, "source": source}


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = mod.main(list(args))
    except SystemExit as exc:
        rc = exc.code if isinstance(exc.code, int) else 1
    return subprocess.CompletedProcess(
        args=[str(SCRIPT_PATH), *args],
        returncode=rc,
        stdout=out_buf.getvalue(),
        stderr=err_buf.getvalue(),
    )


def _run_cli_subprocess(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        capture_output=True,
        text=True,
        shell=False,
        timeout=20,
    )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class TestColabGpuOps(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_nb(self, name: str, data: dict) -> Path:
        p = self.tmp_dir / name
        p.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return p

    def _make_tar(
        self,
        name: str,
        entries: list[tuple[str, bytes, str]],
        mode: str = "w:gz",
    ) -> Path:
        """entries: list of (arcname, payload, kind) where kind in file|symlink|hardlink|dir|fifo."""
        p = self.tmp_dir / name
        with tarfile.open(p, mode) as tf:
            for arcname, payload, kind in entries:
                info = tarfile.TarInfo(name=arcname)
                if kind == "file":
                    info.size = len(payload)
                    tf.addfile(info, io.BytesIO(payload))
                elif kind == "dir":
                    info.type = tarfile.DIRTYPE
                    tf.addfile(info)
                elif kind == "symlink":
                    info.type = tarfile.SYMTYPE
                    info.linkname = payload.decode("utf-8")
                    tf.addfile(info)
                elif kind == "hardlink":
                    info.type = tarfile.LNKTYPE
                    info.linkname = payload.decode("utf-8")
                    tf.addfile(info)
                elif kind == "fifo":
                    info.type = tarfile.FIFOTYPE
                    tf.addfile(info)
        return p

    # --- Help & CLI basics ---
    def test_cli_script_exists_and_executable(self) -> None:
        self.assertTrue(SCRIPT_PATH.is_file(), "Script missing")
        st = os.lstat(SCRIPT_PATH)
        self.assertTrue(st.st_mode & stat.S_IXUSR, "Script must be executable")
        res = _run_cli_subprocess("--help")
        self.assertEqual(res.returncode, 0)
        for cmd in (
            "check-network",
            "validate-nb",
            "inject-unassign",
            "verify-artifact",
            "log-finops",
        ):
            self.assertIn(cmd, res.stdout)

        # Also test non-JSON text emit and unsupported platform.
        res_txt = _run_cli("check-network", "--transfer-mb", "0")
        self.assertEqual(res_txt.returncode, 0)
        self.assertIn("[pass]", res_txt.stdout)

        res_plat, code_plat = mod.run_check_network(
            transfer_mb=10.0,
            threshold_mb=50.0,
            platform_name="win32",
            runner=lambda cmd: (1, ""),
        )
        self.assertEqual(code_plat, 0)
        self.assertIn("unsupported_platform", res_plat["reason"])

    # --- 1. check-network ---
    def test_check_network_macos_wifi_unmetered_passes(self) -> None:
        import colab_gpu_ops as mod

        def fake_runner(cmd: list[str]) -> tuple[int, str]:
            if cmd[:3] == ["route", "-n", "get"]:
                return 0, "   interface: en0\n"
            if cmd[:2] == ["networksetup", "-listallhardwareports"]:
                return (
                    0,
                    "Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: aa:bb:cc:dd:ee:ff\n",
                )
            if cmd[:2] == ["ipconfig", "getsummary"]:
                return (
                    0,
                    "<dictionary> {\n  InterfaceType : WiFi\n  IsExpensive : FALSE\n}\n",
                )
            if cmd[:2] == ["scutil", "--nwi"]:
                return 0, "Network information\nIPv4 network interface information\n  en0 : flags 0x5\n"
            return 1, ""

        result = mod.check_network(
            transfer_mb=120.0,
            threshold_mb=50.0,
            platform_name="darwin",
            runner=fake_runner,
        )
        self.assertTrue(result["ok"])
        self.assertFalse(result["is_metered_or_hotspot"])
        self.assertFalse(result["requires_user_approval"])
        self.assertEqual(result["interface"], "en0")
        self.assertEqual(result["transfer_mb"], 120.0)

    def test_check_network_macos_expensive_over_threshold_exits_2(self) -> None:
        import colab_gpu_ops as mod

        def fake_runner(cmd: list[str]) -> tuple[int, str]:
            if cmd[:3] == ["route", "-n", "get"]:
                return 0, "   interface: en0\n"
            if cmd[:2] == ["networksetup", "-listallhardwareports"]:
                return 0, "Hardware Port: Wi-Fi\nDevice: en0\n"
            if cmd[:2] == ["ipconfig", "getsummary"]:
                return (
                    0,
                    "<dictionary> {\n  InterfaceType : WiFi\n  IsExpensive : TRUE\n}\n",
                )
            return 0, ""

        result, code = mod.run_check_network(
            transfer_mb=75.5,
            threshold_mb=50.0,
            platform_name="darwin",
            runner=fake_runner,
        )
        self.assertEqual(code, 2)
        self.assertFalse(result["ok"])
        self.assertTrue(result["is_metered_or_hotspot"])
        self.assertTrue(result["requires_user_approval"])
        self.assertEqual(result["interface"], "en0")
        self.assertIn("expensive", result["reason"].lower())

    def test_check_network_macos_hotspot_under_threshold_passes(self) -> None:
        import colab_gpu_ops as mod

        def fake_runner(cmd: list[str]) -> tuple[int, str]:
            if cmd[:3] == ["route", "-n", "get"]:
                return 0, "   interface: en5\n"
            if cmd[:2] == ["networksetup", "-listallhardwareports"]:
                return 0, "Hardware Port: iPhone USB\nDevice: en5\n"
            if cmd[:2] == ["ipconfig", "getsummary"]:
                return 0, "InterfaceType : Ethernet\nIsExpensive : FALSE\n"
            return 0, ""

        result, code = mod.run_check_network(
            transfer_mb=10.0,
            threshold_mb=50.0,
            platform_name="darwin",
            runner=fake_runner,
        )
        self.assertEqual(code, 0)
        self.assertTrue(result["ok"])
        self.assertTrue(result["is_metered_or_hotspot"])
        self.assertFalse(result["requires_user_approval"])

    def test_check_network_macos_hotspot_ssid_redacted(self) -> None:
        import colab_gpu_ops as mod

        def fake_runner(cmd: list[str]) -> tuple[int, str]:
            if cmd[:3] == ["route", "-n", "get"]:
                return 0, "   interface: en0\n"
            if cmd[:2] == ["networksetup", "-listallhardwareports"]:
                return 0, "Hardware Port: Wi-Fi\nDevice: en0\n"
            if cmd[:2] == ["ipconfig", "getsummary"]:
                return 0, "InterfaceType : WiFi\nSSID : Private-iPhone-999\nIsExpensive : FALSE\n"
            return 0, ""

        result, code = mod.run_check_network(
            transfer_mb=80.0,
            threshold_mb=50.0,
            platform_name="darwin",
            runner=fake_runner,
        )
        self.assertEqual(code, 2)
        self.assertTrue(result["is_metered_or_hotspot"])
        # Raw SSID must never leak into JSON output.
        self.assertNotIn("Private-iPhone-999", json.dumps(result))

    def test_check_network_macos_cellular_iface_and_scutil(self) -> None:
        import colab_gpu_ops as mod

        def fake_runner(cmd: list[str]) -> tuple[int, str]:
            if cmd[:3] == ["route", "-n", "get"]:
                return 0, "   interface: pdp_ip0\n"
            if cmd[:2] == ["networksetup", "-listallhardwareports"]:
                return 0, ""
            if cmd[:2] == ["ipconfig", "getsummary"]:
                return 1, ""
            if cmd[:2] == ["scutil", "--nwi"]:
                return 0, "pdp_ip0 : cellular expensive\n"
            return 1, ""

        result, code = mod.run_check_network(
            transfer_mb=60.0,
            threshold_mb=50.0,
            platform_name="darwin",
            runner=fake_runner,
        )
        self.assertEqual(code, 2)
        self.assertTrue(result["is_metered_or_hotspot"])

    def test_check_network_linux_metered_and_unmetered(self) -> None:
        import colab_gpu_ops as mod

        route_file = self.tmp_dir / "route"
        route_file.write_text(
            "Iface\tDestination\tGateway\tFlags\n"
            "wlan0\t00000000\t0101A8C0\t0003\n",
            encoding="utf-8",
        )

        def fake_nmcli_metered(cmd: list[str]) -> tuple[int, str]:
            if cmd[0] == "nmcli" and "METERED" in " ".join(cmd):
                return 0, "yes\n"
            if cmd[0] == "nmcli":
                return 0, "wlan0:wifi:connected:HotspotLink\n"
            return 1, ""

        result, code = mod.run_check_network(
            transfer_mb=100.0,
            threshold_mb=50.0,
            platform_name="linux",
            runner=fake_nmcli_metered,
            proc_route_path=route_file,
        )
        self.assertEqual(code, 2)
        self.assertTrue(result["is_metered_or_hotspot"])
        self.assertTrue(result["requires_user_approval"])
        self.assertEqual(result["interface"], "wlan0")

        def fake_nmcli_unmetered(cmd: list[str]) -> tuple[int, str]:
            if cmd[0] == "nmcli" and "METERED" in " ".join(cmd):
                return 0, "no\n"
            if cmd[0] == "nmcli":
                return 0, "wlan0:wifi:connected:Office\n"
            return 1, ""

        result2, code2 = mod.run_check_network(
            transfer_mb=100.0,
            threshold_mb=50.0,
            platform_name="linux",
            runner=fake_nmcli_unmetered,
            proc_route_path=route_file,
        )
        self.assertEqual(code2, 0)
        self.assertTrue(result2["ok"])
        self.assertFalse(result2["is_metered_or_hotspot"])

    def test_check_network_linux_usb_tether_iface(self) -> None:
        import colab_gpu_ops as mod

        route_file = self.tmp_dir / "route_usb"
        route_file.write_text(
            "Iface\tDestination\tGateway\tFlags\n"
            "usb0\t00000000\t0101A8C0\t0003\n",
            encoding="utf-8",
        )
        result, code = mod.run_check_network(
            transfer_mb=80.0,
            threshold_mb=50.0,
            platform_name="linux",
            runner=lambda cmd: (1, ""),
            proc_route_path=route_file,
        )
        self.assertEqual(code, 2)
        self.assertTrue(result["is_metered_or_hotspot"])

    def test_check_network_no_default_route_and_invalid_args(self) -> None:
        import colab_gpu_ops as mod

        result, code = mod.run_check_network(
            transfer_mb=10.0,
            threshold_mb=50.0,
            platform_name="darwin",
            runner=lambda cmd: (1, ""),
        )
        self.assertEqual(code, 0)
        self.assertTrue(result["ok"])
        self.assertIsNone(result["interface"])
        self.assertIn("no_default", result["reason"])

        res_bad = _run_cli("check-network", "--transfer-mb", "-5", "--json")
        self.assertEqual(res_bad.returncode, 1)
        payload = json.loads(res_bad.stdout)
        self.assertFalse(payload["ok"])

        res_nan = _run_cli("check-network", "--transfer-mb", "nan", "--json")
        self.assertEqual(res_nan.returncode, 1)

    def test_check_network_cli_smoke(self) -> None:
        res = _run_cli_subprocess(
            "check-network", "--transfer-mb", "1.0", "--threshold-mb", "50.0", "--json"
        )
        self.assertEqual(res.returncode, 0)
        data = json.loads(res.stdout)
        for key in (
            "ok",
            "is_metered_or_hotspot",
            "requires_user_approval",
            "transfer_mb",
            "interface",
            "reason",
        ):
            self.assertIn(key, data)
        # Exercise in-process CLI path as well.
        res_in = _run_cli("check-network", "--transfer-mb", "1.0", "--threshold-mb", "50.0", "--json")
        self.assertEqual(res_in.returncode, 0)

    # --- 2. validate-nb ---
    def test_validate_nb_clean_with_magics_and_unassign(self) -> None:
        nb = _make_nb(
            [
                _md_cell("# Training Notebook\nClean doc."),
                _code_cell(
                    [
                        "!nvidia-smi\n",
                        "%matplotlib inline\n",
                        "!pip install -q \\\n",
                        "  numpy\n",
                        "import math\n",
                        "x = math.sqrt(9)\n",
                        "if x > 2:\n",
                        "    %time print('ok')\n",
                        "    print('unicode: 你好')\n",
                    ]
                ),
                _code_cell(
                    [
                        "%%bash\n",
                        "echo hello world\n",
                    ]
                ),
                _code_cell(
                    [
                        "import os\n",
                        "if os.environ.get('AUTO_UNASSIGN', '1') == '1':\n",
                        "    try:\n",
                        "        from google.colab import runtime\n",
                        "        runtime.unassign()\n",
                        "    except ImportError:\n",
                        "        pass\n",
                    ]
                ),
            ]
        )
        nb_path = self._write_nb("clean.ipynb", nb)
        res = _run_cli("validate-nb", "--notebook", str(nb_path), "--require-unassign", "--json")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        data = json.loads(res.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["code_cells"], 3)
        self.assertEqual(data["syntax_errors"], [])
        self.assertEqual(data["leak_findings"], [])
        self.assertTrue(data["has_unassign_guard"])
        self.assertEqual(data["unassign_cell_index"], 3)

    def test_validate_nb_detects_syntax_error_and_leaks_without_echoing_raw(self) -> None:
        secret = _fake_api_key()
        hf_tok = _fake_hf_token()
        email = _fake_email()
        home_p = _fake_home_path()
        linux_p = _fake_linux_home()
        lan_ip = _fake_lan_ip()
        cgnat_ip = _fake_cgnat_ip()
        priv_hdr = _fake_private_key_header()

        nb = _make_nb(
            [
                _code_cell(
                    [
                        f"API = '{secret}'\n",
                        f"HF = '{hf_tok}'\n",
                        f"MAIL = '{email}'\n",
                        f"SAFE_MAIL = '{_fake_example_email()}'\n",
                        f"PATH_A = '{home_p}'\n",
                        f"PATH_B = '{linux_p}'\n",
                        f"HOST_A = '{lan_ip}'\n",
                        f"HOST_B = '{cgnat_ip}'\n",
                        f"KEY = '{priv_hdr}'\n",
                        "# from google.colab import runtime; runtime.unassign()\n",
                    ]
                ),
                _code_cell("def broken(\n"),
            ]
        )
        nb_path = self._write_nb("dirty.ipynb", nb)
        res = _run_cli("validate-nb", "--notebook", str(nb_path), "--json")
        self.assertEqual(res.returncode, 2)
        raw_out = res.stdout
        data = json.loads(raw_out)
        self.assertFalse(data["ok"])
        self.assertFalse(data["has_unassign_guard"])
        self.assertEqual(len(data["syntax_errors"]), 1)
        cats = {item["category"] for item in data["leak_findings"]}
        self.assertTrue({"secret", "email", "home_path", "private_ip"}.issubset(cats))
        # Ensure example.com was NOT flagged
        self.assertEqual(data["leak_counts"]["email"], 1)
        # Ensure zero raw sensitive values appear in output!
        for leaked in (secret, hf_tok, email, home_p, linux_p, lan_ip, cgnat_ip, priv_hdr):
            self.assertNotIn(leaked, raw_out)

    def test_validate_nb_require_unassign_and_invalid_inputs(self) -> None:
        nb_path = self._write_nb("no_guard.ipynb", _make_nb([_code_cell("x = 1\n")]))
        res = _run_cli("validate-nb", "--notebook", str(nb_path), "--require-unassign", "--json")
        self.assertEqual(res.returncode, 2)
        self.assertFalse(json.loads(res.stdout)["has_unassign_guard"])

        # Traversal rejected
        res_trav = _run_cli("validate-nb", "--notebook", str(self.tmp_dir / ".." / "x.ipynb"), "--json")
        self.assertEqual(res_trav.returncode, 1)

        # Symlink rejected
        link = self.tmp_dir / "sym.ipynb"
        link.symlink_to(nb_path)
        res_sym = _run_cli("validate-nb", "--notebook", str(link), "--json")
        self.assertEqual(res_sym.returncode, 1)

        # Invalid JSON rejected
        bad = self.tmp_dir / "bad.ipynb"
        bad.write_text("{not json", encoding="utf-8")
        res_bad = _run_cli("validate-nb", "--notebook", str(bad), "--json")
        self.assertEqual(res_bad.returncode, 1)

        # Missing cells rejected
        bad2 = self.tmp_dir / "bad2.ipynb"
        bad2.write_text("{}", encoding="utf-8")
        res_bad2 = _run_cli("validate-nb", "--notebook", str(bad2), "--json")
        self.assertEqual(res_bad2.returncode, 1)

        # Oversized notebook rejected
        res_big = _run_cli("validate-nb", "--notebook", str(nb_path), "--max-bytes", "5", "--json")
        self.assertEqual(res_big.returncode, 1)

    def test_validate_nb_detects_direct_unassign_import(self) -> None:
        nb_path = self._write_nb(
            "direct_unassign.ipynb",
            _make_nb(
                [
                    _code_cell(
                        "from google.colab.runtime import unassign\n"
                        "unassign()\n"
                    )
                ]
            ),
        )
        res = _run_cli("validate-nb", "--notebook", str(nb_path), "--require-unassign", "--json")
        self.assertEqual(res.returncode, 0)
        self.assertTrue(json.loads(res.stdout)["has_unassign_guard"])

        nb_dotted = self._write_nb(
            "dotted_unassign.ipynb",
            _make_nb(
                [
                    _code_cell(
                        "import google.colab\n"
                        "google.colab.runtime.unassign()\n"
                    )
                ]
            ),
        )
        res_d = _run_cli("validate-nb", "--notebook", str(nb_dotted), "--require-unassign", "--json")
        self.assertEqual(res_d.returncode, 0)
        self.assertTrue(json.loads(res_d.stdout)["has_unassign_guard"])

    def test_log_finops_creates_parent_and_rejects_dir_target(self) -> None:
        nested = self.tmp_dir / "nested" / "sub" / "finops.jsonl"
        res = _run_cli(
            "log-finops",
            "--ledger",
            str(nested),
            "--run-id",
            "run_nested",
            "--gpu",
            "A100",
            "--duration-sec",
            "120",
            "--ccu-before",
            "50",
            "--ccu-after",
            "48.2",
            "--active-sessions-after",
            "0",
            "--json",
        )
        self.assertEqual(res.returncode, 0)
        self.assertTrue(nested.is_file())

        dir_target = self.tmp_dir / "is_a_dir"
        dir_target.mkdir()
        res_dir = _run_cli(
            "log-finops",
            "--ledger",
            str(dir_target),
            "--run-id",
            "run_dir",
            "--gpu",
            "A100",
            "--duration-sec",
            "10",
            "--ccu-before",
            "10",
            "--ccu-after",
            "10",
            "--active-sessions-after",
            "0",
            "--json",
        )
        self.assertEqual(res_dir.returncode, 1)

    # --- 3. inject-unassign ---
    def test_inject_unassign_is_idempotent_and_atomic(self) -> None:
        nb_path = self._write_nb(
            "train.ipynb",
            _make_nb(
                [_code_cell("print('train')\n")],
                metadata={"custom_key": "preserve-me", "kernelspec": {"name": "python3"}},
            ),
        )
        # Check-only does not modify file
        res_chk = _run_cli("inject-unassign", "--notebook", str(nb_path), "--check-only", "--json")
        self.assertEqual(res_chk.returncode, 2)
        self.assertFalse(json.loads(res_chk.stdout)["modified"])
        self.assertEqual(len(json.loads(nb_path.read_text(encoding="utf-8"))["cells"]), 1)

        # First inject modifies file
        res1 = _run_cli("inject-unassign", "--notebook", str(nb_path), "--json")
        self.assertEqual(res1.returncode, 0, res1.stdout + res1.stderr)
        d1 = json.loads(res1.stdout)
        self.assertTrue(d1["ok"])
        self.assertTrue(d1["modified"])
        self.assertEqual(d1["action"], "injected")
        self.assertEqual(d1["cell_index"], 1)

        # Unknown metadata preserved & validate-nb passes
        after1 = json.loads(nb_path.read_text(encoding="utf-8"))
        self.assertEqual(after1["metadata"]["custom_key"], "preserve-me")
        self.assertEqual(len(after1["cells"]), 2)
        raw_bytes_1 = nb_path.read_bytes()

        res_val = _run_cli("validate-nb", "--notebook", str(nb_path), "--require-unassign", "--json")
        self.assertEqual(res_val.returncode, 0)

        # Second inject is a complete no-op
        res2 = _run_cli("inject-unassign", "--notebook", str(nb_path), "--json")
        self.assertEqual(res2.returncode, 0)
        d2 = json.loads(res2.stdout)
        self.assertFalse(d2["modified"])
        self.assertEqual(d2["action"], "already_present")
        self.assertEqual(nb_path.read_bytes(), raw_bytes_1)

        # Ensure no leftover .part files
        parts = list(self.tmp_dir.glob("*.part"))
        self.assertEqual(parts, [])

    def test_inject_unassign_rejects_bad_env_var_and_symlink(self) -> None:
        nb_path = self._write_nb("env.ipynb", _make_nb([_code_cell("a = 1\n")]))
        res_env = _run_cli(
            "inject-unassign",
            "--notebook",
            str(nb_path),
            "--env-var",
            "BAD';import os;'",
            "--json",
        )
        self.assertEqual(res_env.returncode, 1)

        sym = self.tmp_dir / "sym2.ipynb"
        sym.symlink_to(nb_path)
        res_sym = _run_cli("inject-unassign", "--notebook", str(sym), "--json")
        self.assertEqual(res_sym.returncode, 1)

    # --- 4. verify-artifact ---
    def test_verify_artifact_clean_tar_and_sha256(self) -> None:
        tar_path = self._make_tar(
            "model_out.tar.gz",
            [
                ("weights/adapter.safetensors", b"weights-payload", "file"),
                ("metrics.json", b'{"loss": 0.42}', "file"),
            ],
        )
        digest = _sha256_file(tar_path)
        res = _run_cli(
            "verify-artifact",
            "--path",
            str(tar_path),
            "--sha256",
            digest.upper(),
            "--expected-member",
            "weights/adapter.safetensors",
            "--expected-member",
            "metrics.json",
            "--min-bytes",
            "10",
            "--json",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        data = json.loads(res.stdout)
        self.assertTrue(data["ok"])
        self.assertTrue(data["sha256_match"])
        self.assertTrue(data["tar_checked"])
        self.assertEqual(data["member_count"], 2)
        self.assertEqual(data["violations"], [])
        self.assertEqual(data["missing_members"], [])

    def test_verify_artifact_rejects_traversal_abs_symlink_hardlink_fifo(self) -> None:
        cases = [
            ("trav.tar.gz", [("../escape.txt", b"x", "file")], "traversal"),
            ("abs.tar.gz", [("/etc/passwd", b"x", "file")], "absolute"),
            ("sym.tar.gz", [("link.txt", b"/etc/hosts", "symlink")], "symlink"),
            ("hard.tar.gz", [("hlink.txt", b"other.txt", "hardlink")], "hardlink"),
            ("fifo.tar.gz", [("pipe", b"", "fifo")], "special"),
            ("win.tar.gz", [("C:\\evil.exe", b"x", "file")], "absolute"),
        ]
        for fname, entries, expected_kind in cases:
            tp = self._make_tar(fname, entries)
            res = _run_cli("verify-artifact", "--path", str(tp), "--json")
            self.assertEqual(res.returncode, 2, f"{fname}: {res.stdout}")
            data = json.loads(res.stdout)
            self.assertFalse(data["ok"])
            kinds = {v["kind"] for v in data["violations"]}
            self.assertIn(expected_kind, kinds, f"{fname}: {kinds}")

    def test_verify_artifact_sha_mismatch_missing_member_corrupt_and_limits(self) -> None:
        tar_path = self._make_tar("small.tar.gz", [("a.txt", b"hello", "file")])
        res_sha = _run_cli(
            "verify-artifact",
            "--path",
            str(tar_path),
            "--sha256",
            "0" * 64,
            "--json",
        )
        self.assertEqual(res_sha.returncode, 2)
        self.assertFalse(json.loads(res_sha.stdout)["sha256_match"])

        res_miss = _run_cli(
            "verify-artifact",
            "--path",
            str(tar_path),
            "--expected-member",
            "missing.bin",
            "--json",
        )
        self.assertEqual(res_miss.returncode, 2)
        self.assertEqual(json.loads(res_miss.stdout)["missing_members"], ["missing.bin"])

        res_min = _run_cli(
            "verify-artifact",
            "--path",
            str(tar_path),
            "--min-bytes",
            "999999",
            "--json",
        )
        self.assertEqual(res_min.returncode, 2)

        res_lim = _run_cli(
            "verify-artifact",
            "--path",
            str(tar_path),
            "--max-members",
            "0",
            "--json",
        )
        self.assertEqual(res_lim.returncode, 2)

        res_bytes = _run_cli(
            "verify-artifact",
            "--path",
            str(tar_path),
            "--max-total-bytes",
            "2",
            "--json",
        )
        self.assertEqual(res_bytes.returncode, 2)

        # Invalid SHA format -> exit 1
        res_bad_sha = _run_cli("verify-artifact", "--path", str(tar_path), "--sha256", "xyz", "--json")
        self.assertEqual(res_bad_sha.returncode, 1)

        # Corrupt tarball -> exit 2
        corrupt = self.tmp_dir / "corrupt.tar.gz"
        corrupt.write_bytes(b"not a real gzip tar")
        res_cor = _run_cli("verify-artifact", "--path", str(corrupt), "--json")
        self.assertEqual(res_cor.returncode, 2)

        # Non-tar binary with --skip-tar -> exit 0
        blob = self.tmp_dir / "model.bin"
        blob.write_bytes(b"binary-bytes")
        res_blob = _run_cli(
            "verify-artifact",
            "--path",
            str(blob),
            "--sha256",
            _sha256_file(blob),
            "--skip-tar",
            "--json",
        )
        self.assertEqual(res_blob.returncode, 0)
        self.assertFalse(json.loads(res_blob.stdout)["tar_checked"])

        # Symlink target rejected
        sym = self.tmp_dir / "sym.tar.gz"
        sym.symlink_to(tar_path)
        res_sym = _run_cli("verify-artifact", "--path", str(sym), "--json")
        self.assertEqual(res_sym.returncode, 1)

    # --- 5. log-finops ---
    def test_log_finops_append_and_fail_closed_active_sessions(self) -> None:
        ledger = self.tmp_dir / "finops.jsonl"
        sha = "a" * 64

        # Completed with active sessions > 0 MUST fail closed (exit 2) and NOT append.
        res_fail = _run_cli(
            "log-finops",
            "--ledger",
            str(ledger),
            "--run-id",
            "run_001",
            "--provider",
            "colab",
            "--gpu",
            "L4",
            "--duration-sec",
            "600",
            "--ccu-before",
            "100.0",
            "--ccu-after",
            "98.5",
            "--active-sessions-after",
            "1",
            "--artifact-sha256",
            sha,
            "--status",
            "completed",
            "--json",
        )
        self.assertEqual(res_fail.returncode, 2)
        d_fail = json.loads(res_fail.stdout)
        self.assertFalse(d_fail["ok"])
        self.assertFalse(d_fail["appended"])
        self.assertFalse(ledger.exists())

        # Completed with active sessions == 0 succeeds and appends.
        res_ok = _run_cli(
            "log-finops",
            "--ledger",
            str(ledger),
            "--run-id",
            "run_001",
            "--provider",
            "colab",
            "--gpu",
            "L4",
            "--duration-sec",
            "600",
            "--ccu-before",
            "100.0",
            "--ccu-after",
            "98.5",
            "--active-sessions-after",
            "0",
            "--artifact-sha256",
            sha,
            "--status",
            "completed",
            "--json",
        )
        self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
        d_ok = json.loads(res_ok.stdout)
        self.assertTrue(d_ok["ok"])
        self.assertTrue(d_ok["appended"])
        self.assertEqual(d_ok["entry"]["ccu_consumed"], 1.5)

        # Failed run can still be logged with active sessions > 0 (e.g., incident log)
        res_inc = _run_cli(
            "log-finops",
            "--ledger",
            str(ledger),
            "--run-id",
            "run_002",
            "--provider",
            "colab",
            "--gpu",
            "T4",
            "--duration-sec",
            "30",
            "--ccu-before",
            "98.5",
            "--ccu-after",
            "98.4",
            "--active-sessions-after",
            "1",
            "--status",
            "aborted",
            "--note",
            "manual stop requested",
            "--json",
        )
        self.assertEqual(res_inc.returncode, 0)
        lines = [json.loads(line) for line in ledger.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["run_id"], "run_001")
        self.assertEqual(lines[1]["status"], "aborted")

    def test_log_finops_rejects_symlink_traversal_secret_note_and_bad_values(self) -> None:
        real_file = self.tmp_dir / "real.jsonl"
        real_file.write_text("", encoding="utf-8")
        sym = self.tmp_dir / "sym.jsonl"
        sym.symlink_to(real_file)

        res_sym = _run_cli(
            "log-finops",
            "--ledger",
            str(sym),
            "--run-id",
            "run_sym",
            "--gpu",
            "L4",
            "--duration-sec",
            "10",
            "--ccu-before",
            "10",
            "--ccu-after",
            "9.9",
            "--active-sessions-after",
            "0",
            "--json",
        )
        self.assertEqual(res_sym.returncode, 1)

        res_trav = _run_cli(
            "log-finops",
            "--ledger",
            str(self.tmp_dir / ".." / "escape.jsonl"),
            "--run-id",
            "run_t",
            "--gpu",
            "L4",
            "--duration-sec",
            "10",
            "--ccu-before",
            "10",
            "--ccu-after",
            "9.9",
            "--active-sessions-after",
            "0",
            "--json",
        )
        self.assertEqual(res_trav.returncode, 1)

        # Bad run-id
        res_id = _run_cli(
            "log-finops",
            "--ledger",
            str(real_file),
            "--run-id",
            "bad id/with spaces",
            "--gpu",
            "L4",
            "--duration-sec",
            "10",
            "--ccu-before",
            "10",
            "--ccu-after",
            "9.9",
            "--active-sessions-after",
            "0",
            "--json",
        )
        self.assertEqual(res_id.returncode, 1)

        # Secret inside --note rejected
        res_sec = _run_cli(
            "log-finops",
            "--ledger",
            str(real_file),
            "--run-id",
            "run_sec",
            "--gpu",
            "L4",
            "--duration-sec",
            "10",
            "--ccu-before",
            "10",
            "--ccu-after",
            "9.9",
            "--active-sessions-after",
            "0",
            "--note",
            _fake_api_key(),
            "--json",
        )
        self.assertEqual(res_sec.returncode, 2)
        self.assertNotIn(_fake_api_key(), res_sec.stdout)

        # Bad artifact SHA-256
        res_sha = _run_cli(
            "log-finops",
            "--ledger",
            str(real_file),
            "--run-id",
            "run_sha",
            "--gpu",
            "L4",
            "--duration-sec",
            "10",
            "--ccu-before",
            "10",
            "--ccu-after",
            "9.9",
            "--active-sessions-after",
            "0",
            "--artifact-sha256",
            "short",
            "--json",
        )
        self.assertEqual(res_sha.returncode, 1)


if __name__ == "__main__":
    unittest.main()
