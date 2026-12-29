"""Unit tests for the non-destructive ``sec-audit setup`` command and helpers."""
from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_ROOT = Path(__file__).resolve().parent.parent
_AUDIT = _ROOT / "audit"
if str(_AUDIT) not in sys.path:
    sys.path.insert(0, str(_AUDIT))

import audit as CLI  # noqa: E402
from lib import common as C  # noqa: E402
from lib import device as D  # noqa: E402
from lib import frida_setup as FS  # noqa: E402
from lib import mobsf as M  # noqa: E402
from lib import zap as Z  # noqa: E402


def _capture(fn, *args, **kwargs) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fn(*args, **kwargs)
    return rc, buf.getvalue()


class TestSetupCommand(unittest.TestCase):
    """Tests for ``setup doctor``, ``setup env``, and ``setup services``."""

    def test_parser_setup_subactions_and_global_position(self):
        p = CLI.build_parser()
        for action in ("doctor", "env", "services"):
            a1 = p.parse_args(["--strict", "setup", action])
            a2 = p.parse_args(["setup", action, "--strict"])
            self.assertEqual(a1.cmd, "setup")
            self.assertEqual(a1.setup_action, action)
            self.assertTrue(a1.strict)
            self.assertEqual(a2.setup_action, action)
            self.assertTrue(a2.strict)

    def test_setup_doctor_all_pass(self):
        with tempfile.TemporaryDirectory() as td:
            fake_java = Path(td) / "java"
            fake_java.write_text("")
            fake_sdk = Path(td) / "sdk"
            fake_sdk.mkdir()
            fake_zap = Path(td) / "zap.sh"
            fake_zap.write_text("")
            cfg = {"device": {"emulator_default": "Root"}, "mobsf": {"enabled": True}}
            with (
                mock.patch.object(C, "java_bin", return_value=str(fake_java)),
                mock.patch.object(C, "get_android_sdk", return_value=fake_sdk),
                mock.patch.object(C, "which", side_effect=lambda b: f"/usr/bin/{b}"),
                mock.patch.object(C, "tool", return_value=str(fake_zap)),
                mock.patch.object(D, "emulator_status", return_value={
                    "emulator_bin": "/sdk/emulator",
                    "avds": ["Root"],
                    "target_avd": "Root",
                    "target_avd_found": True,
                    "devices": ["emulator-5554"],
                    "running_emulators": ["emulator-5554"],
                }),
                mock.patch.object(FS, "check_availability", return_value={
                    "frida_bin": "/venv/bin/frida",
                    "frida_bin_exists": True,
                    "module_importable": True,
                    "version": "16.5.0",
                    "error": "",
                    "cached_servers": ["frida-server-16.5.0-android-x86_64"],
                }),
                mock.patch.object(M, "check_reachability", return_value={
                    "enabled": True,
                    "reachable": True,
                    "api_url": "http://127.0.0.1:8000",
                }),
                mock.patch.object(Z, "check_reachability", return_value={
                    "host": "127.0.0.1",
                    "api_port": 8090,
                    "api_reachable": True,
                    "api_version": "2.15.0",
                }),
                mock.patch("lib.preflight.detect_tool_version", return_value="2.15.0"),
            ):
                rc, out = _capture(CLI._run_setup, "doctor", cfg)
            self.assertEqual(rc, 0)
            self.assertIn("[PASS] jdk", out)
            self.assertIn("[PASS] android_sdk", out)
            self.assertIn("[PASS] emulator_avd", out)
            self.assertIn("[PASS] docker", out)
            self.assertIn("[PASS] frida", out)
            self.assertIn("[PASS] mobsf_api", out)
            self.assertIn("[PASS] zap_api", out)
            self.assertIn("0 fail", out)

    def test_setup_doctor_missing_core_fails(self):
        cfg = {"device": {"emulator_default": "Root"}}
        with (
            mock.patch.object(C, "java_bin", return_value="/missing/java"),
            mock.patch.object(C, "get_android_sdk", return_value=None),
            mock.patch.object(C, "which", return_value=None),
            mock.patch.object(C, "tool", return_value="/missing/zap.sh"),
            mock.patch.object(D, "emulator_status", return_value={
                "emulator_bin": None,
                "avds": [],
                "target_avd": "Root",
                "target_avd_found": False,
                "devices": [],
                "running_emulators": [],
            }),
            mock.patch.object(FS, "check_availability", return_value={
                "frida_bin": "/venv/bin/frida",
                "frida_bin_exists": False,
                "module_importable": False,
                "version": "",
                "error": "No module named frida",
                "cached_servers": [],
            }),
            mock.patch.object(M, "check_reachability", return_value={
                "enabled": False,
                "reachable": False,
                "api_url": "",
            }),
            mock.patch.object(Z, "check_reachability", return_value={
                "host": "127.0.0.1",
                "api_port": 8090,
                "api_reachable": False,
                "api_version": "",
            }),
        ):
            rc, out = _capture(CLI._run_setup, "doctor", cfg)
        self.assertEqual(rc, 1)
        self.assertIn("[FAIL] jdk", out)
        self.assertIn("[FAIL] adb", out)
        self.assertIn("[FAIL] frida", out)

    def test_setup_env_reports_without_leaking_keys(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env").write_text("MOBSF_API_KEY=super-secret-value\n")
            apks = root / "apks"
            apks.mkdir()
            with (
                mock.patch.object(C, "ROOT", root),
                mock.patch.object(C, "apks_dir", return_value=apks),
                mock.patch.object(M, "check_reachability", return_value={
                    "enabled": True,
                    "api_key_env": "MOBSF_API_KEY",
                    "env_key_set": True,
                    "key_file": str(root / ".mobsf_key"),
                    "key_file_exists": False,
                    "pinned": True,
                    "digest_problem": "",
                }),
                mock.patch.object(Z, "check_reachability", return_value={
                    "api_key_env": "ZAP_API_KEY",
                    "env_key_set": False,
                    "key_file": str(root / ".zap_key"),
                    "key_file_exists": True,
                }),
            ):
                rc, out = _capture(CLI._run_setup, "env", {"device": {"preference": "emulator"}})
        self.assertEqual(rc, 0)
        self.assertIn("[PASS] .env", out)
        self.assertIn("[PASS] MOBSF_API_KEY", out)
        self.assertIn("[PASS] ZAP_API_KEY", out)
        self.assertIn("[PASS] mobsf.image_digest", out)
        self.assertNotIn("super-secret-value", out)

    def test_setup_env_missing_env_and_bad_digest(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with (
                mock.patch.object(C, "ROOT", root),
                mock.patch.object(C, "apks_dir", return_value=root / "missing-apks"),
                mock.patch.object(M, "check_reachability", return_value={
                    "enabled": True,
                    "api_key_env": "MOBSF_API_KEY",
                    "env_key_set": False,
                    "key_file": str(root / ".mobsf_key"),
                    "key_file_exists": False,
                    "pinned": False,
                    "digest_problem": "must start with sha256:",
                }),
                mock.patch.object(Z, "check_reachability", return_value={
                    "api_key_env": "ZAP_API_KEY",
                    "env_key_set": False,
                    "key_file": str(root / ".zap_key"),
                    "key_file_exists": False,
                }),
            ):
                rc, out = _capture(CLI._run_setup, "env", {})
        self.assertEqual(rc, 1)
        self.assertIn("[WARN] .env", out)
        self.assertIn("[FAIL] mobsf.image_digest", out)

    def test_setup_services_all_up(self):
        with (
            mock.patch.object(M, "check_reachability", return_value={
                "enabled": True,
                "container": "mobsf-audit",
                "container_state": "running",
                "api_url": "http://127.0.0.1:8000",
                "api_status": 200,
                "reachable": True,
            }),
            mock.patch.object(Z, "check_reachability", return_value={
                "host": "127.0.0.1",
                "api_port": 8090,
                "proxy_port": 8090,
                "api_reachable": True,
                "api_version": "2.15.0",
                "api_error": "",
                "proxy_reachable": True,
            }),
        ):
            rc, out = _capture(CLI._run_setup, "services", {})
        self.assertEqual(rc, 0)
        self.assertIn("[PASS] mobsf_container", out)
        self.assertIn("[PASS] mobsf_api", out)
        self.assertIn("[PASS] zap_api", out)
        self.assertIn("[PASS] zap_proxy", out)

    def test_setup_services_unreachable_fails(self):
        with (
            mock.patch.object(M, "check_reachability", return_value={
                "enabled": True,
                "container": "mobsf-audit",
                "container_state": "exited",
                "api_url": "http://127.0.0.1:8000",
                "api_status": 0,
                "reachable": False,
            }),
            mock.patch.object(Z, "check_reachability", return_value={
                "host": "127.0.0.1",
                "api_port": 8090,
                "proxy_port": 8090,
                "api_reachable": False,
                "api_version": "",
                "api_error": "connection refused",
                "proxy_reachable": False,
            }),
        ):
            rc, out = _capture(CLI._run_setup, "services", {})
        self.assertEqual(rc, 1)
        self.assertIn("./sec-audit mobsf start", out)
        self.assertIn("./sec-audit zap start", out)
        self.assertIn("[FAIL] mobsf_api", out)
        self.assertIn("[FAIL] zap_api", out)
        self.assertIn("[FAIL] zap_proxy", out)

    def test_device_emulator_status_helper(self):
        with (
            mock.patch.object(D, "_emulator_bin", return_value="/sdk/emulator"),
            mock.patch.object(D, "emulator_avds", return_value=["Root", "Pixel"]),
            mock.patch.object(D, "list_devices", return_value=[{"serial": "emulator-5554"}, {"serial": "usb1"}]),
            mock.patch.object(D, "is_emulator", side_effect=lambda s: s.startswith("emulator-")),
        ):
            st = D.emulator_status("Root")
        self.assertTrue(st["target_avd_found"])
        self.assertEqual(st["running_emulators"], ["emulator-5554"])
        with (
            mock.patch.object(D, "_emulator_bin", return_value=None),
            mock.patch.object(D, "emulator_avds", return_value=["Pixel"]),
            mock.patch.object(D, "list_devices", return_value=[]),
        ):
            st2 = D.emulator_status("Root")
        self.assertFalse(st2["target_avd_found"])

    def test_frida_check_availability_helper(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cache = root / ".frida"
            cache.mkdir(parents=True)
            (cache / "frida-server-16.5.0-android-x86_64").write_text("")
            fake_bin = root / "frida"
            fake_bin.write_text("")
            with (
                mock.patch.object(C, "ROOT", root),
                mock.patch.object(C, "venv_bin", return_value=str(fake_bin)),
                mock.patch.object(FS, "_installed_version", return_value="16.5.0"),
            ):
                info = FS.check_availability()
        self.assertTrue(info["frida_bin_exists"])
        self.assertTrue(info["module_importable"])
        self.assertEqual(info["cached_servers"], ["frida-server-16.5.0-android-x86_64"])

    def test_mobsf_check_reachability_helper(self):
        with tempfile.TemporaryDirectory() as td:
            kf = Path(td) / "mobsf.key"
            kf.write_text("dummy")
            cfg = {"mobsf": {"enabled": True, "container": "mobsf-test", "api_url": "http://127.0.0.1:8000", "api_key_env": "TEST_MOBSF_KEY_SETUP"}}
            with (
                mock.patch.dict(os.environ, {"TEST_MOBSF_KEY_SETUP": ""}, clear=False),
                mock.patch.object(M, "key_file", return_value=kf) as kf_mock,
                mock.patch.object(C, "which", return_value="/usr/bin/docker"),
                mock.patch.object(M, "_container_state", return_value="running"),
                mock.patch.object(M, "_api_status", return_value=200) as api_mock,
                mock.patch.object(M, "digest_problem", return_value=""),
                mock.patch.object(M, "is_pinned", return_value=True),
            ):
                info = M.check_reachability(cfg)
            kf_mock.assert_called_once_with(cfg=cfg)
            api_mock.assert_called_once_with(cfg=cfg)
        self.assertTrue(info["reachable"])
        self.assertTrue(info["key_file_exists"])
        self.assertFalse(info["env_key_set"])
        self.assertEqual(info["container_state"], "running")

    def test_zap_check_reachability_helper(self):
        with tempfile.TemporaryDirectory() as td:
            kf = Path(td) / "zap.key"
            kf.write_text("dummy")
            resp = mock.MagicMock(status_code=200)
            resp.json.return_value = {"version": "2.15.0"}
            cfg = {"zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8090, "api_key_env": "TEST_ZAP_KEY_SETUP"}}
            with (
                mock.patch.dict(os.environ, {"TEST_ZAP_KEY_SETUP": "k"}, clear=False),
                mock.patch.object(Z, "key_file", return_value=kf),
                mock.patch.object(Z, "_get", return_value=resp) as get_mock,
                mock.patch.object(Z, "is_proxy_reachable", return_value=True),
            ):
                info = Z.check_reachability(cfg)
            get_mock.assert_called_once_with("/core/view/version/", cfg=cfg, timeout=5)
        self.assertTrue(info["api_reachable"])
        self.assertEqual(info["api_version"], "2.15.0")
        self.assertTrue(info["proxy_reachable"])
        self.assertTrue(info["env_key_set"])


if __name__ == "__main__":
    unittest.main()
