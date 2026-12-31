"""CLI surface and tool resolution: argparse validation and help examples, global option position, target selection, package scoping, and the vendored/SDK tool lookup fallbacks."""

import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
import audit as A  # noqa: E402
from lib import common as C
from lib import device as DEV
from lib import frida_setup as FS
from lib import zap as Z


class TestTargetSelection(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG
        self.temp_dir = tempfile.TemporaryDirectory()
        self.apks = Path(self.temp_dir.name) / "apks"
        self.apks.mkdir()

    def tearDown(self):
        C.CONFIG = self.old_config
        self.temp_dir.cleanup()

    def test_targets_returns_sorted_apk_files(self):
        (self.apks / "b.apk").write_text("")
        (self.apks / "a.apk").write_text("")
        (self.apks / "notes.txt").write_text("")
        C.CONFIG = {"paths": {"apks": str(self.apks)}}
        args = type("Args", (), {"apk": None})()
        self.assertEqual([p.name for p in A.targets(args)], ["a.apk", "b.apk"])

    def test_targets_missing_directory_is_empty(self):
        C.CONFIG = {"paths": {"apks": str(self.apks / "missing")}}
        args = type("Args", (), {"apk": None})()
        self.assertEqual(A.targets(args), [])


class TestPkgScoping(unittest.TestCase):
    def test_pkg_only_accepted_by_dynamic_and_all(self):
        p = A.build_parser()
        for cmd in ("inventory", "static", "sca", "mobsf", "report"):
            with self.assertRaises(SystemExit):
                p.parse_args([cmd, "--pkg", "com.example.x"])
        for cmd in ("dynamic", "all"):
            args = p.parse_args([cmd, "--pkg", "com.example.x"])
            self.assertEqual(args.pkg, "com.example.x")

    def test_pkg_requires_single_target(self):
        # apks/ ships several fixtures: one global override cannot apply to
        # them all without cross-app data clears and mis-attributed results.
        self.assertEqual(A.main(["dynamic", "--pkg", "com.example.x"]), 2)
        self.assertEqual(A.main(["all", "--pkg", "com.example.x", "--skip", "dynamic"]), 2)


class TestToolingHygiene(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_install_uses_configured_flags(self):
        C.CONFIG = {"device": {"install_flags": "-r -t"}}
        calls = []

        def fake_adb(*args, **kwargs):
            calls.append(args)
            return CompletedProcess(args, 0, "Success\n", "")

        with mock.patch.object(DEV, "adb", fake_adb):
            self.assertTrue(DEV.install("emulator-5554", Path("/tmp/test.apk")))
        self.assertNotIn("-d", calls[0])
        self.assertIn("-r", calls[0])
        self.assertIn("-t", calls[0])

    def test_explicit_downgrade_adds_dash_d(self):
        C.CONFIG = {"device": {"install_flags": "-r -t"}}
        calls = []

        def fake_adb(*args, **kwargs):
            calls.append(args)
            return CompletedProcess(args, 0, "Success\n", "")

        with mock.patch.object(DEV, "adb", fake_adb):
            self.assertTrue(DEV.install("emulator-5554", Path("/tmp/test.apk"),
                                        downgrade=True))
        self.assertIn("-d", calls[0])

    def test_install_uses_split_apks_from_sibling_folder(self):
        C.CONFIG = {"device": {"install_flags": "-r -t"}}
        calls = []

        def fake_adb(*args, **kwargs):
            calls.append(args)
            return CompletedProcess(args, 0, "Success\n", "")

        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "com.app.example.apk"
            apk.write_text("")
            split_dir = Path(td) / "com.app.example"
            split_dir.mkdir()
            (split_dir / "config.arm64-v8a.apk").write_text("")
            (split_dir / "config.en.apk").write_text("")

            with mock.patch.object(DEV, "adb", fake_adb):
                self.assertTrue(DEV.install("emulator-5554", apk))
        self.assertEqual(len(calls), 1)
        args = calls[0]
        self.assertEqual(args[0], "-s")
        self.assertEqual(args[1], "emulator-5554")
        self.assertEqual(args[2], "install-multiple")
        self.assertIn("-r", args)
        self.assertIn("-t", args)
        self.assertNotIn("-d", args)
        self.assertEqual(list(args)[list(args).index("install-multiple") + 1:],
                         ["-r", "-t", str(apk),
                          str(split_dir / "config.arm64-v8a.apk"),
                          str(split_dir / "config.en.apk")])

    def test_install_uses_split_folder_base_apk_without_duplicating_target(self):
        C.CONFIG = {"device": {"install_flags": "-r -t"}}
        calls = []
        warnings = []

        def fake_adb(*args, **kwargs):
            calls.append(args)
            return CompletedProcess(args, 0, "Success\n", "")

        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "com.app.example.apk"
            apk.write_text("target-apk")
            split_dir = Path(td) / "com.app.example"
            split_dir.mkdir()
            (split_dir / "base.apk").write_text("stale-base")
            (split_dir / "split_config.arm64_v8a.apk").write_text("")
            (split_dir / "split_config.xxhdpi.apk").write_text("")

            with mock.patch.object(DEV, "adb", fake_adb), \
                 mock.patch.object(C, "warn", side_effect=warnings.append):
                self.assertTrue(DEV.install("emulator-5554", apk))
        self.assertEqual(len(calls), 1)
        args = calls[0]
        self.assertEqual(args[2], "install-multiple")
        self.assertEqual(list(args)[list(args).index("install-multiple") + 1:],
                         ["-r", "-t",
                          str(apk),
                          str(split_dir / "split_config.arm64_v8a.apk"),
                          str(split_dir / "split_config.xxhdpi.apk")])
        self.assertTrue(any("differs from com.app.example.apk" in w for w in warnings))

    def test_install_excludes_bundletool_base_master_and_filters_multi_abi(self):
        C.CONFIG = {"device": {"install_flags": "-r -t"}}
        calls = []

        def fake_adb(*args, **kwargs):
            calls.append(args)
            if args[2:] == ("shell", "getprop", "ro.product.cpu.abilist"):
                return CompletedProcess(args, 0, "arm64-v8a,armeabi-v7a,armeabi\n", "")
            return CompletedProcess(args, 0, "Success\n", "")

        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "com.app.example.apk"
            apk.write_text("base")
            split_dir = Path(td) / "com.app.example"
            split_dir.mkdir()
            (split_dir / "base-master.apk").write_text("base")
            (split_dir / "base-arm64_v8a.apk").write_text("")
            (split_dir / "base-armeabi_v7a.apk").write_text("")
            (split_dir / "base-x86_64.apk").write_text("")
            (split_dir / "base-xxhdpi.apk").write_text("")
            (split_dir / "feature-master.apk").write_text("")
            (split_dir / "feature-arm64_v8a.apk").write_text("")
            (split_dir / "feature-armeabi_v7a.apk").write_text("")

            with mock.patch.object(DEV, "adb", fake_adb):
                self.assertTrue(DEV.install("emulator-5554", apk))
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][2:], ("shell", "getprop", "ro.product.cpu.abilist"))
        install_args = calls[1]
        self.assertEqual(install_args[2], "install-multiple")
        self.assertEqual(
            list(install_args)[list(install_args).index("install-multiple") + 1:],
            ["-r", "-t",
             str(apk),
             str(split_dir / "base-arm64_v8a.apk"),
             str(split_dir / "base-xxhdpi.apk"),
             str(split_dir / "feature-arm64_v8a.apk"),
             str(split_dir / "feature-master.apk")],
        )

    def test_install_ignores_empty_split_folder(self):
        C.CONFIG = {"device": {"install_flags": "-r -t"}}
        calls = []

        def fake_adb(*args, **kwargs):
            calls.append(args)
            return CompletedProcess(args, 0, "Success\n", "")

        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "com.app.example.apk"
            apk.write_text("")
            (Path(td) / "com.app.example").mkdir()

            with mock.patch.object(DEV, "adb", fake_adb):
                self.assertTrue(DEV.install("emulator-5554", apk))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][2], "install")
        self.assertIn(str(apk), calls[0])

    def test_install_ignores_base_only_split_folder(self):
        C.CONFIG = {"device": {"install_flags": "-r -t"}}
        calls = []

        def fake_adb(*args, **kwargs):
            calls.append(args)
            return CompletedProcess(args, 0, "Success\n", "")

        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "com.app.example.apk"
            apk.write_text("")
            split_dir = Path(td) / "com.app.example"
            split_dir.mkdir()
            (split_dir / "base.apk").write_text("")

            with mock.patch.object(DEV, "adb", fake_adb):
                self.assertTrue(DEV.install("emulator-5554", apk))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][2], "install")
        self.assertIn(str(apk), calls[0])

    def test_install_ignores_split_folder_for_non_apk(self):
        C.CONFIG = {"device": {"install_flags": "-r -t"}}
        calls = []

        def fake_adb(*args, **kwargs):
            calls.append(args)
            return CompletedProcess(args, 0, "Success\n", "")

        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "com.app.example.aab"
            bundle.write_text("")
            split_dir = Path(td) / "com.app.example"
            split_dir.mkdir()
            (split_dir / "base.apk").write_text("")

            with mock.patch.object(DEV, "adb", fake_adb):
                self.assertTrue(DEV.install("emulator-5554", bundle))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][2], "install")
        self.assertIn(str(bundle), calls[0])

    def test_committed_config_has_no_host_paths_or_live_key(self):
        raw = (ROOT / "audit" / "config.json").read_text()
        cfg = json.loads(raw)
        self.assertFalse(any("/home/user" in str(v) for v in cfg["tools"].values()))
        self.assertNotIn("api_key", cfg["mobsf"])
        self.assertNotIn("api_key", cfg["zap"])
        self.assertNotIn("nvd_api_key", cfg.get("scan", {}))
        self.assertIn(cfg["zap"]["mode"], Z.VALID_MODES)
        self.assertEqual(cfg["zap"]["scope"], "observed")
        self.assertEqual(cfg["zap"]["port"], 8090)
        self.assertEqual(cfg["zap"]["proxy_port"], 8090)
        self.assertNotIn("f9d53f83003b0b57b075c2a15dabe9be4799a6e2f8937186eaf6e1a16d72f635", raw)

    def test_env_file_loads_keys_without_overriding_environment(self):
        with tempfile.TemporaryDirectory() as td:
            env_file = Path(td) / ".env"
            env_file.write_text("# comment\nSECAUDIT_TEST_KEY=from_file\nSECAUDIT_TEST_KEEP=file\nEMPTY_KEY=\n")
            os.environ["SECAUDIT_TEST_KEEP"] = "from_env"
            try:
                C.load_env(env_file)
                self.assertEqual(os.environ["SECAUDIT_TEST_KEY"], "from_file")
                self.assertEqual(os.environ["SECAUDIT_TEST_KEEP"], "from_env")
                self.assertNotIn("EMPTY_KEY", os.environ)
            finally:
                os.environ.pop("SECAUDIT_TEST_KEY", None)
                os.environ.pop("SECAUDIT_TEST_KEEP", None)

    def test_java_env_is_derived_from_resolved_binary(self):
        java = Path(C.java_bin())
        env = C.java_env()
        if java.is_file() and java.parent.name == "bin":
            self.assertEqual(env["JAVA_HOME"], str(java.parent.parent))
        else:
            self.assertEqual(env, {})

    def test_frida_checksum_verification(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "artifact.xz"
            path.write_bytes(b"verified content")
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertTrue(FS._verify_sha256(path, digest))
            self.assertTrue(FS._verify_sha256(path, "sha256:" + digest))
            self.assertFalse(FS._verify_sha256(path, "0" * 64))

    def test_mobsf_api_key_env_and_fallback(self):
        """MobSF API key resolves from environment or key file;
        config.json api_key fallback is deliberately absent (no secrets in config)."""
        from lib import mobsf as M

        with tempfile.TemporaryDirectory() as td:
            kf = Path(td) / "api-key"
            C.CONFIG = {"mobsf": {"api_url": "http://127.0.0.1:8000",
                                  "api_key_env": "TEST_MOBSF_KEY",
                                  "api_key": "ignored_config_token",
                                  "data_dir": td}}
            with mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "env_token"}):
                url, headers = M._api()
                self.assertEqual(headers["Authorization"], "env_token")

            # Without env var and without key file: empty (config fallback is absent)
            with mock.patch.dict(os.environ, {}, clear=True):
                os.environ.pop("TEST_MOBSF_KEY", None)
                url, headers = M._api()
                self.assertEqual(headers["Authorization"], "")

                # With key file present: generated key is used
                kf.write_text("file_token\n")
                url, headers = M._api()
                self.assertEqual(headers["Authorization"], "file_token")

    def test_zap_api_key_ignores_config_key(self):
        """ZAP API key resolves from env or ephemeral token, ignoring config.json."""
        from lib import zap as Z

        with tempfile.TemporaryDirectory() as td:
            kf = Path(td) / "api-key"
            with mock.patch.object(Z, "key_file", return_value=kf):
                C.CONFIG = {"zap": {"api_key_env": "TEST_ZAP_KEY", "api_key": "ignored_zap_token"}}
                with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "env_zap_key"}):
                    self.assertEqual(Z._api_key(), "env_zap_key")

                with mock.patch.dict(os.environ, {}, clear=True):
                    os.environ.pop("TEST_ZAP_KEY", None)
                    Z._EPHEMERAL_KEY = ""
                    key = Z._api_key()
                    self.assertNotEqual(key, "ignored_zap_token")
                    self.assertTrue(len(key) >= 16)

                    kf.write_text("zap_file_token\n")
                    self.assertEqual(Z._api_key(), "zap_file_token")

                    # Whitespace-only environment variable falls through to key file
                    with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "   "}):
                        self.assertEqual(Z._api_key(), "zap_file_token")

                    # Invalid characters abort
                    with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "bad key with spaces"}):
                        with self.assertRaises((SystemExit, C.StageUnavailable)):
                            Z._api_key()

    def test_preflight_honours_custom_config(self):
        """preflight.run() preserves C.CONFIG instead of resetting to defaults."""
        from lib import preflight

        old_cfg = C.CONFIG
        try:
            with tempfile.TemporaryDirectory() as td:
                custom_apk_dir = Path(td) / "custom_apks"
                custom_apk_dir.mkdir()
                (custom_apk_dir / "test.apk").write_text("fake apk")

                C.CONFIG = {"paths": {"apks": str(custom_apk_dir)}}
                with mock.patch("requests.get") as mock_get, \
                     mock.patch.object(preflight.D, "list_devices", return_value=[]), \
                     mock.patch.object(preflight.D, "emulator_avds", return_value=[]):
                    mock_resp = mock.MagicMock()
                    mock_resp.status_code = 200
                    mock_resp.text = '{"version":"2.17.0"}'
                    mock_get.return_value = mock_resp
                    preflight.run()
                self.assertEqual(C.CONFIG.get("paths", {}).get("apks"), str(custom_apk_dir))
                checks_dict = {name: (status, detail) for name, status, detail in preflight.CHECKS}
                self.assertIn("apks/ directory", checks_dict)
                self.assertEqual(checks_dict["apks/ directory"][0], "PASS")
                self.assertIn(str(custom_apk_dir), checks_dict["apks/ directory"][1])
                self.assertIn("ZAP API", checks_dict)
                self.assertEqual(checks_dict["ZAP API"][0], "PASS")
                self.assertIn("ZAP proxy", checks_dict)
                self.assertEqual(checks_dict["ZAP proxy"][0], "PASS")
        finally:
            C.CONFIG = old_cfg

    def test_preflight_warns_while_the_mobsf_image_is_floating(self):
        from lib import preflight

        old_cfg = C.CONFIG
        try:
            with tempfile.TemporaryDirectory() as td:
                custom_apk_dir = Path(td) / "custom_apks"
                custom_apk_dir.mkdir()
                C.CONFIG = {"paths": {"apks": str(custom_apk_dir)},
                            "mobsf": {"enabled": True,
                                      "api_url": "http://127.0.0.1:8000",
                                      "image": "opensecurity/mobile-security-framework-mobsf:latest",
                                      "image_digest": ""}}
                with mock.patch("requests.get"), \
                     mock.patch("lib.mobsf._api_status", return_value=200), \
                     mock.patch.object(preflight.D, "list_devices", return_value=[]), \
                     mock.patch.object(preflight.D, "emulator_avds", return_value=[]), \
                     mock.patch.object(C, "warn") as warn:
                    preflight.run()
                self.assertTrue(
                    any("floating" in str(c) for c in warn.call_args_list),
                    "preflight must say the MobSF image is floating without a digest")
        finally:
            C.CONFIG = old_cfg

    def test_preflight_is_quiet_when_the_mobsf_image_is_pinned(self):
        from lib import preflight

        old_cfg = C.CONFIG
        try:
            with tempfile.TemporaryDirectory() as td:
                custom_apk_dir = Path(td) / "custom_apks"
                custom_apk_dir.mkdir()
                C.CONFIG = {"paths": {"apks": str(custom_apk_dir)},
                            "mobsf": {"enabled": True,
                                      "api_url": "http://127.0.0.1:8000",
                                      "image_digest": "sha256:" + "ab" * 32}}
                with mock.patch("requests.get"), \
                     mock.patch("lib.mobsf._api_status", return_value=200), \
                     mock.patch.object(preflight.D, "list_devices", return_value=[]), \
                     mock.patch.object(preflight.D, "emulator_avds", return_value=[]), \
                     mock.patch.object(C, "warn") as warn:
                    preflight.run()
                self.assertFalse(any("floating" in str(c) for c in warn.call_args_list))
        finally:
            C.CONFIG = old_cfg

    def test_preflight_names_a_malformed_mobsf_digest(self):
        from lib import preflight

        old_cfg = C.CONFIG
        try:
            with tempfile.TemporaryDirectory() as td:
                custom_apk_dir = Path(td) / "custom_apks"
                custom_apk_dir.mkdir()
                C.CONFIG = {"paths": {"apks": str(custom_apk_dir)},
                            "mobsf": {"enabled": True,
                                      "api_url": "http://127.0.0.1:8000",
                                      "image_digest": "v3.9"}}
                with mock.patch("requests.get"), \
                     mock.patch("lib.mobsf._api_status", return_value=200), \
                     mock.patch.object(preflight.D, "list_devices", return_value=[]), \
                     mock.patch.object(preflight.D, "emulator_avds", return_value=[]), \
                     mock.patch.object(C, "warn") as warn:
                    preflight.run()
                warns = [str(c) for c in warn.call_args_list]
                self.assertTrue(any("malformed" in w for w in warns))
                self.assertFalse(any("floating (:latest moves" in w for w in warns))
        finally:
            C.CONFIG = old_cfg

    def test_preflight_checks_zap_proxy_port_split_override(self):
        from lib import preflight

        def fake_get_missing(url, params=None, timeout=None):
            resp = mock.MagicMock()
            resp.status_code = 200
            if url.endswith("/core/view/version/"):
                resp.text = '{"version":"2.17.0"}'
                resp.json.return_value = {"version": "2.17.0"}
            elif url.endswith("/network/view/getLocalServers/"):
                resp.text = '{"getLocalServers":[]}'
                resp.json.return_value = {"getLocalServers": []}
            return resp

        split_cfg = {"zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8085, "api_key_env": "PREFLIGHT_ZAP_KEY"}}
        with mock.patch.dict(os.environ, {"PREFLIGHT_ZAP_KEY": "preflight_tok"}), \
             mock.patch.object(preflight.D, "list_devices", return_value=[]), \
             mock.patch.object(preflight.D, "emulator_avds", return_value=[]), \
             mock.patch.object(Z, "is_proxy_reachable", return_value=True), \
             mock.patch("requests.get", side_effect=fake_get_missing):
            preflight.run(cfg=split_cfg)
        checks_dict = {name: (status, detail) for name, status, detail in preflight.CHECKS}
        self.assertEqual(checks_dict["ZAP API"][0], "PASS")
        self.assertEqual(checks_dict["ZAP proxy"][0], "FAIL")
        self.assertIn("not configured on ZAP", checks_dict["ZAP proxy"][1])

        def fake_get_active(url, params=None, timeout=None):
            resp = mock.MagicMock()
            resp.status_code = 200
            if url.endswith("/core/view/version/"):
                resp.text = '{"version":"2.17.0"}'
                resp.json.return_value = {"version": "2.17.0"}
            elif url.endswith("/network/view/getLocalServers/"):
                resp.json.return_value = {"getLocalServers": [
                    {"address": "127.0.0.1", "port": 8085, "proxy": True, "api": False, "enabled": True}
                ]}
            return resp

        with mock.patch.dict(os.environ, {"PREFLIGHT_ZAP_KEY": "preflight_tok"}), \
             mock.patch.object(preflight.D, "list_devices", return_value=[]), \
             mock.patch.object(preflight.D, "emulator_avds", return_value=[]), \
             mock.patch.object(Z, "is_proxy_reachable", return_value=True), \
             mock.patch("requests.get", side_effect=fake_get_active):
            preflight.run(cfg=split_cfg)
        checks_dict = {name: (status, detail) for name, status, detail in preflight.CHECKS}
        self.assertEqual(checks_dict["ZAP API"][0], "PASS")
        self.assertEqual(checks_dict["ZAP proxy"][0], "PASS")
        self.assertIn("127.0.0.1:8085", checks_dict["ZAP proxy"][1])

    def test_preflight_always_emits_zap_proxy_row_on_probe_error(self):
        from lib import preflight
        import requests

        split_cfg = C.load_config()
        split_cfg["zap"]["port"] = 8090
        split_cfg["zap"]["proxy_port"] = 8085
        split_cfg["zap"]["api_key_env"] = "PREFLIGHT_ZAP_KEY"

        with mock.patch.dict(os.environ, {"PREFLIGHT_ZAP_KEY": "preflight_tok"}), \
             mock.patch.object(preflight.D, "list_devices", return_value=[]), \
             mock.patch.object(preflight.D, "emulator_avds", return_value=[]), \
             mock.patch("requests.get", side_effect=requests.ConnectionError("down")), \
             mock.patch.object(Z, "is_proxy_reachable", side_effect=RuntimeError("probe boom")):
            preflight.run(cfg=split_cfg)
        checks_dict = {name: (status, detail) for name, status, detail in preflight.CHECKS}
        self.assertEqual(checks_dict["ZAP API"][0], "FAIL")
        self.assertEqual(checks_dict["ZAP proxy"][0], "FAIL")
        self.assertIn("unknown", checks_dict["ZAP proxy"][1])

    def test_preflight_handles_invalid_zap_key(self):
        """preflight.run() records FAIL on invalid ZAP API key instead of crashing."""
        from lib import preflight

        old_cfg = C.CONFIG
        try:
            C.load_config()
            zap_cfg = C.CONFIG.get("zap", {})
            env_var = zap_cfg.get("api_key_env", "ZAP_API_KEY")
            with mock.patch.dict(os.environ, {env_var: "invalid key with spaces"}):
                with mock.patch.object(preflight.D, "list_devices", return_value=[]), \
                     mock.patch.object(preflight.D, "emulator_avds", return_value=[]):
                    code = preflight.run()
            self.assertEqual(code, 1)
            checks_dict = {name: (status, detail) for name, status, detail in preflight.CHECKS}
            self.assertIn("ZAP API", checks_dict)
            self.assertEqual(checks_dict["ZAP API"][0], "FAIL")
            self.assertIn("invalid", checks_dict["ZAP API"][1].lower())
        finally:
            C.CONFIG = old_cfg

    def test_preflight_tool_versions_manifest_and_mismatch_warning(self):
        from lib import preflight

        manifest_file = C.AUDIT / "tool_versions.json"
        self.assertTrue(manifest_file.exists(), "audit/tool_versions.json must exist")
        manifest = C.read_json(manifest_file)
        self.assertIsInstance(manifest, dict)
        for expected_key in ("apktool", "jadx", "dependency-check", "zap"):
            self.assertIn(expected_key, manifest)

        with mock.patch("lib.preflight.detect_tool_version", return_value="99.99.99"), \
             mock.patch.object(preflight.D, "list_devices", return_value=[]), \
             mock.patch.object(preflight.D, "emulator_avds", return_value=[]), \
             mock.patch("requests.get", side_effect=OSError("skip network")):
            warnings = []
            with mock.patch.object(C, "warn", side_effect=warnings.append):
                preflight.run()
            self.assertTrue(
                any("tool version mismatch for apktool" in w for w in warnings),
                f"Expected mismatch warning, got: {warnings}",
            )


class TestToolResolutionFallback(unittest.TestCase):
    """``C.tool`` config layering and the library-call path.

    Resolution order is: supplied config -> loaded global ``CONFIG`` ->
    committed ``audit/config.json`` -> PATH, and a tool key explicitly set to
    ``""`` (the documented opt-out) forces the PATH lookup. Stage entry points
    are also called as a library with a partial config (or none), so tool
    resolution must not depend on an unrelated earlier ``load_config()`` call.
    """

    def setUp(self):
        self.old_config = C.CONFIG

    def tearDown(self):
        C.CONFIG = self.old_config

    def _committed_apktool(self) -> str:
        raw = json.loads((ROOT / "audit" / "config.json").read_text(encoding="utf-8"))["tools"]["apktool"]
        return str(ROOT / raw) if raw else (C.which("apktool") or "apktool")

    def test_committed_tool_defaults_used_when_global_config_empty(self):
        C.CONFIG = C.Config()
        self.assertEqual(Path(C.tool("apktool")).resolve(), Path(self._committed_apktool()).resolve())

    def test_partial_config_omitting_tool_still_gets_committed_default(self):
        C.CONFIG = C.Config()
        cfg = C.Config({"paths": {"work": "work"}})
        self.assertEqual(Path(C.tool("apktool", cfg=cfg)).resolve(), Path(self._committed_apktool()).resolve())

    def test_explicit_tool_config_overrides_committed_default(self):
        cfg = C.Config({"tools": {"apktool": "tools/custom/apktool.jar"}})
        self.assertEqual(
            C.tool("apktool", cfg=cfg),
            str(ROOT / "tools" / "custom" / "apktool.jar"),
        )

    def test_explicit_empty_string_forces_path_lookup(self):
        # README documents "" as "resolve from JAVA_HOME / PATH"; it must not
        # fall through to the committed vendored path or the global config.
        C.CONFIG = C.Config({"tools": {"apktool": "tools/apktool/apktool.jar"}})
        cfg = C.Config({"tools": {"apktool": ""}})
        got = C.tool("apktool", cfg=cfg)
        self.assertEqual(got, C.which("apktool") or "apktool")
        self.assertNotEqual(got, str(ROOT / "tools" / "apktool" / "apktool.jar"))

    def test_unreadable_committed_config_falls_back_to_path(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "config.json").write_text("not json {", encoding="utf-8")
            with mock.patch.object(C, "AUDIT", Path(td)):
                C.CONFIG = C.Config()
                self.assertEqual(C._committed_tool_paths(), {})
                self.assertEqual(C.tool("apktool"), C.which("apktool") or "apktool")

    def test_committed_config_is_reread_not_cached(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_file = Path(td) / "config.json"
            cfg_file.write_text(json.dumps({"tools": {"apktool": "tools/a/apktool.jar"}}), encoding="utf-8")
            with mock.patch.object(C, "AUDIT", Path(td)):
                C.CONFIG = C.Config()
                self.assertEqual(C.tool("apktool"), str(ROOT / "tools" / "a" / "apktool.jar"))
                cfg_file.write_text(json.dumps({"tools": {"apktool": "tools/b/apktool.jar"}}), encoding="utf-8")
                self.assertEqual(C.tool("apktool"), str(ROOT / "tools" / "b" / "apktool.jar"))

    def test_path_lookup_resolves_real_binary(self):
        C.CONFIG = C.Config()
        sh = C.which("sh")
        self.assertIsNotNone(sh)
        self.assertEqual(C.tool("sh"), sh)

    def test_decode_resolves_vendored_apktool_with_cold_global_config(self):
        # End-to-end pin for the library path: static_decode.decode() is called
        # with cfg=None while _ACTIVE_CFG holds a partial config and the global
        # CONFIG was never loaded.
        from lib import static_common, static_decode

        with tempfile.TemporaryDirectory() as td:
            partial = C.Config({"paths": {"work": td}})
            token = static_common._ACTIVE_CFG.set(partial)
            try:
                C.CONFIG = C.Config()
                with mock.patch.object(C, "run", return_value=CompletedProcess([], 0, "", "")) as run_mock:
                    out = static_decode.decode(Path(td) / "x.apk", Path(td) / "ap")
                self.assertIsNotNone(out)
                cmd = run_mock.call_args[0][0]
                self.assertIn(str(ROOT / "tools" / "apktool" / "apktool.jar"), cmd)
            finally:
                static_common._ACTIVE_CFG.reset(token)


class TestSdkToolPortabilityResolution(unittest.TestCase):
    """Verify Android SDK build tool and platform jar discovery portability."""

    def test_sdk_tool_discovery_with_custom_sdk_path(self):
        with tempfile.TemporaryDirectory() as tmp_sdk:
            sdk_path = Path(tmp_sdk)
            bt_dir = sdk_path / "build-tools" / "35.0.0"
            bt_dir.mkdir(parents=True)
            fake_tool = bt_dir / "portable_test_tool"
            fake_tool.write_text("#!/bin/sh\nexit 0\n")
            fake_tool.chmod(0o755)

            plat_dir = sdk_path / "platforms" / "android-35"
            plat_dir.mkdir(parents=True)
            fake_jar = plat_dir / "android.jar"
            fake_jar.write_bytes(b"PK")

            with mock.patch.dict(os.environ, {"ANDROID_HOME": str(sdk_path), "ANDROID_SDK_ROOT": str(sdk_path)}):
                with mock.patch.dict(C.CONFIG, {"tools": {}}):
                    found_tool = C.find_sdk_tool("portable_test_tool")
                    self.assertEqual(found_tool, str(fake_tool))

                    platforms = sorted(sdk_path.glob("platforms/android-*/android.jar"))
                    self.assertTrue(len(platforms) > 0)
                    self.assertEqual(platforms[-1], fake_jar)

    def test_java_bin_resolution(self):
        java_exe = C.java_bin()
        self.assertTrue(Path(java_exe).exists(), f"Resolved java executable does not exist: {java_exe}")
        java_dir = Path(java_exe).parent
        has_javac = (java_dir / "javac").exists() or C.which("javac") is not None
        self.assertTrue(has_javac, "javac must be discoverable alongside java or on system PATH")


class TestCliInputValidation(unittest.TestCase):
    """CLI input validation catches invalid arguments early."""

    def test_non_apk_extension_warns(self):
        """An existing file not ending in .apk produces an advisory warning."""
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "test.zip"
            f.write_bytes(b"PK")
            with mock.patch.object(C, "warn") as mw:
                A._validate_cli_args(argparse.Namespace(apk=str(f), duration=None, jobs=None, config=None))
            mw.assert_called_once()
            self.assertIn(".apk", mw.call_args[0][0])

    def test_apk_extension_ok_case_insensitive(self):
        with tempfile.TemporaryDirectory() as td:
            for name in ("test.apk", "TEST.APK"):
                f = Path(td) / name
                f.write_bytes(b"PK")
                with mock.patch.object(C, "warn") as mw:
                    A._validate_cli_args(argparse.Namespace(apk=str(f), duration=None, jobs=None, config=None))
                mw.assert_not_called()

    def test_empty_or_missing_apk_dies(self):
        for bad in ("", "   ", "/nonexistent/missing.apk"):
            with self.assertRaises(SystemExit):
                A._validate_cli_args(argparse.Namespace(apk=bad, duration=None, jobs=None, config=None))

    def test_apk_directory_dies(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(SystemExit):
                A._validate_cli_args(argparse.Namespace(apk=td, duration=None, jobs=None, config=None))

    def test_empty_pkg_dies(self):
        for bad in ("", "   "):
            with self.assertRaises(SystemExit):
                A._validate_cli_args(argparse.Namespace(apk=None, pkg=bad, duration=None, jobs=None, config=None))

    def test_duration_bounds(self):
        with self.assertRaises(SystemExit):
            A._validate_cli_args(argparse.Namespace(apk=None, duration=0, jobs=None, config=None))
        A._validate_cli_args(argparse.Namespace(apk=None, duration=1, jobs=None, config=None))

    def test_jobs_bounds(self):
        for bad in (0, -1):
            with self.assertRaises(SystemExit):
                A._validate_cli_args(argparse.Namespace(apk=None, duration=None, jobs=bad, config=None))
        for good in (1, 4):
            A._validate_cli_args(argparse.Namespace(apk=None, duration=None, jobs=good, config=None))

    def test_config_validation_rejects_bad_and_accepts_valid_json(self):
        for bad in ("", "   ", "/nonexistent/config.json"):
            with self.assertRaises(SystemExit):
                A._validate_cli_args(argparse.Namespace(apk=None, duration=None, jobs=None, config=bad))
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(SystemExit):
                A._validate_cli_args(argparse.Namespace(apk=None, duration=None, jobs=None, config=td))
            bad_json = Path(td) / "bad.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(SystemExit):
                A._validate_cli_args(argparse.Namespace(apk=None, duration=None, jobs=None, config=str(bad_json)))
            non_obj = Path(td) / "list.json"
            non_obj.write_text("[1, 2, 3]", encoding="utf-8")
            with self.assertRaises(SystemExit):
                A._validate_cli_args(argparse.Namespace(apk=None, duration=None, jobs=None, config=str(non_obj)))
            good_cfg = Path(td) / "good.json"
            good_cfg.write_text('{"paths": {"apks": "apks"}}', encoding="utf-8")
            with mock.patch.object(Path, "read_text", side_effect=OSError("EACCES")):
                with self.assertRaises(SystemExit):
                    A._validate_cli_args(argparse.Namespace(apk=None, duration=None, jobs=None, config=str(good_cfg)))
            A._validate_cli_args(argparse.Namespace(apk=None, duration=None, jobs=None, config=str(good_cfg)))

    def test_dir_override_validation(self):
        for bad in ("", "   "):
            with self.assertRaises(SystemExit):
                A._validate_cli_args(argparse.Namespace(apk=None, duration=None, jobs=None, config=None, work_dir=bad))
            with self.assertRaises(SystemExit):
                A._validate_cli_args(argparse.Namespace(apk=None, duration=None, jobs=None, config=None, reports_dir=bad))
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "notadir"
            f.write_text("x", encoding="utf-8")
            with self.assertRaises(SystemExit):
                A._validate_cli_args(argparse.Namespace(apk=None, duration=None, jobs=None, config=None, work_dir=str(f)))
            with self.assertRaises(SystemExit):
                A._validate_cli_args(argparse.Namespace(apk=None, duration=None, jobs=None, config=None, reports_dir=str(f)))

    def test_no_args_ok(self):
        self.assertIsNone(
            A._validate_cli_args(argparse.Namespace(apk=None, duration=None, jobs=None, config=None)))


class TestCliHelpExamples(unittest.TestCase):
    """CLI help output includes actionable usage examples that match parser flags."""

    def test_help_contains_examples_and_key_subcommands(self):
        help_text = A.build_parser().format_help()
        self.assertIn("examples", help_text.lower())
        for subcmd in ("preflight", "static", "dynamic", "report", "all", "clean"):
            self.assertIn(subcmd, help_text)

    def test_help_examples_parse_cleanly(self):
        import shlex

        parser = A.build_parser()
        epilog = parser.epilog or ""
        commands: list[str] = []
        for line in epilog.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("examples"):
                continue
            if stripped.startswith("./sec-audit "):
                commands.append(stripped)
            elif not stripped.startswith("#") and commands:
                commands[-1] = f"{commands[-1]} {stripped}"

        parsed_by_cmd: list[argparse.Namespace] = []
        for cmd in commands:
            tokens = shlex.split(cmd, comments=True)
            self.assertEqual(tokens[0], "./sec-audit")
            parsed = parser.parse_args(tokens[1:])
            self.assertTrue(getattr(parsed, "cmd", None))
            parsed_by_cmd.append(parsed)

        self.assertEqual(len(parsed_by_cmd), 7)
        by_cmd = [(p.cmd, p) for p in parsed_by_cmd]
        dyn = next(p for c, p in by_cmd if c == "dynamic")
        self.assertEqual(dyn.duration, 60)
        self.assertTrue(dyn.unpin)
        all_skip = next(p for c, p in by_cmd if c == "all" and p.skip)
        self.assertEqual(all_skip.skip, ["mobsf", "sca"])
        all_jobs = next(p for c, p in by_cmd if c == "all" and p.jobs == 4)
        self.assertEqual(all_jobs.jobs, 4)
        rep = next(p for c, p in by_cmd if c == "report")
        self.assertEqual(rep.format, "sarif")
        self.assertEqual(rep.fail_on, "high")
        cl = next(p for c, p in by_cmd if c == "clean")
        self.assertTrue(cl.yes)

    def test_pdf_is_an_accepted_opt_in_format(self):
        from io import StringIO

        parser = A.build_parser()
        for cmd in ("report", "all"):
            args = parser.parse_args([cmd, "--format", "pdf"])
            self.assertEqual(args.format, "pdf")
        # The parser help states the backend requirement so a missing optional
        # dependency is never a surprise.
        for cmd in ("report", "all"):
            buf = StringIO()
            with mock.patch("sys.stdout", buf), self.assertRaises(SystemExit) as cm:
                parser.parse_args([cmd, "--help"])
            self.assertEqual(cm.exception.code, 0)
            self.assertIn("pdf is opt-in", buf.getvalue())

    def test_main_help_exits_zero_with_examples(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            with self.assertRaises(SystemExit) as cm:
                A.main(["--help"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("examples", out.getvalue().lower())


class TestCliGlobalOptionPosition(unittest.TestCase):
    """Global CLI options take effect before or after the stage command.

    argparse copies a sub-parser's parse results over the parent namespace,
    so without suppressed sub-parser defaults a global given before the
    command is overwritten by the sub-parser's own default value.  These
    tests latch the position-independent behaviour and the dispatches that
    depend on it.
    """

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="secaudit-test-cliglob-"))
        self.old_config = dict(C.CONFIG)
        self.old_env = dict(os.environ)
        os.environ["SECAUDIT_WORK_DIR"] = str(self.root / "work")
        os.environ["SECAUDIT_REPORTS_DIR"] = str(self.root / "reports")
        C.load_config()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.old_env)
        C.CONFIG.clear()
        C.CONFIG.update(self.old_config)
        shutil.rmtree(self.root, ignore_errors=True)

    def test_prefix_position_preserves_path_overrides(self):
        parser = A.build_parser()
        args = parser.parse_args(
            ["--work-dir", "/tmp/prefix-work", "--reports-dir", "/tmp/prefix-reports",
             "--config", "/tmp/prefix-config.json", "clean", "--yes"])
        self.assertEqual(args.work_dir, "/tmp/prefix-work")
        self.assertEqual(args.reports_dir, "/tmp/prefix-reports")
        self.assertEqual(args.config, "/tmp/prefix-config.json")
        self.assertTrue(args.yes)

    def test_suffix_position_preserves_path_overrides(self):
        parser = A.build_parser()
        args = parser.parse_args(
            ["clean", "--yes", "--work-dir", "/tmp/suffix-work",
             "--reports-dir", "/tmp/suffix-reports", "--config", "/tmp/suffix-config.json"])
        self.assertEqual(args.work_dir, "/tmp/suffix-work")
        self.assertEqual(args.reports_dir, "/tmp/suffix-reports")
        self.assertEqual(args.config, "/tmp/suffix-config.json")

    def test_prefix_position_preserves_strict(self):
        parser = A.build_parser()
        self.assertTrue(parser.parse_args(["--strict", "clean", "--yes"]).strict)
        self.assertTrue(parser.parse_args(["--strict", "static", "--no-decompile"]).strict)
        # The suffix position remains accepted as well.
        self.assertTrue(parser.parse_args(["clean", "--yes", "--strict"]).strict)

    def test_no_global_given_keeps_defaults(self):
        args = A.build_parser().parse_args(["static"])
        self.assertIsNone(args.work_dir)
        self.assertIsNone(args.config)
        self.assertIsNone(args.reports_dir)
        self.assertFalse(args.strict)

    def test_strict_prefix_dispatches_with_exit_2_on_stage_unavailable(self):
        apk = self.root / "sample.apk"
        apk.write_bytes(b"PK")
        with mock.patch("lib.static.analyse_apk",
                        side_effect=C.StageUnavailable("apktool missing")):
            self.assertEqual(A.main(["--strict", "static", "--apk", str(apk)]), 2)
            # Same flag in suffix position still reaches the dispatcher.
            self.assertEqual(A.main(["static", "--apk", str(apk), "--strict"]), 2)
            status = C.read_json(C.workdir_for(apk) / "static.status.json")
            self.assertEqual(status.get("status"), "not_run")

    def test_work_dir_prefix_reaches_stage_configuration(self):
        apk = self.root / "sample.apk"
        apk.write_bytes(b"PK")
        alt_work = self.root / "alt-work"
        self.assertEqual(
            A.main(["--work-dir", str(alt_work), "clean", "--apk", str(apk), "--yes"]), 0)
        self.assertEqual(C.CONFIG["paths"]["work"], str(alt_work))
        self.assertEqual(os.environ["SECAUDIT_WORK_DIR"], str(alt_work))

    def test_nested_service_subcommands_accept_globals_in_both_positions(self):
        parser = A.build_parser()
        work = str(self.root / "nested-work")
        cfg_path = str(self.root / "nested-config.json")
        reports = str(self.root / "nested-reports")
        out = str(self.root / "nested-zap-out")
        # Each nested service sub-command and the start alias accept every
        # global before and after the command, at both nesting depths.
        for tokens in (
            ["--work-dir", work, "mobsf", "status"],
            ["mobsf", "status", "--work-dir", work],
            ["--work-dir", work, "zap", "export", "--out", out],
            ["zap", "export", "--out", out, "--work-dir", work],
            ["--work-dir", work, "start", "zap"],
            ["start", "mobsf", "--work-dir", work],
            ["--config", cfg_path, "mobsf", "stop"],
            ["mobsf", "stop", "--config", cfg_path],
            ["--config", cfg_path, "zap", "start"],
            ["zap", "start", "--config", cfg_path],
            ["--reports-dir", reports, "mobsf", "start"],
            ["mobsf", "start", "--reports-dir", reports],
        ):
            with self.subTest(tokens=tokens):
                args = parser.parse_args(tokens)
                if "--work-dir" in tokens:
                    self.assertEqual(args.work_dir, work)
                if "--config" in tokens:
                    self.assertEqual(args.config, cfg_path)
                if "--reports-dir" in tokens:
                    self.assertEqual(args.reports_dir, reports)
        for tokens in (
            ["--strict", "mobsf", "stop"],
            ["mobsf", "stop", "--strict"],
            ["--strict", "zap", "start"],
            ["zap", "start", "--strict"],
        ):
            with self.subTest(tokens=tokens):
                self.assertTrue(parser.parse_args(tokens).strict)

    def test_nested_service_globals_do_not_clobber_leaf_flags(self):
        # The export leaf's own flags keep working next to the globals, in
        # either order, and the alias keeps its positional service name.
        parser = A.build_parser()
        apk = str(self.root / "nested.apk")
        work = str(self.root / "nested-work")
        for tokens in (
            ["zap", "export", "--apk", apk, "--work-dir", work],
            ["zap", "export", "--work-dir", work, "--apk", apk],
        ):
            with self.subTest(tokens=tokens):
                args = parser.parse_args(tokens)
                self.assertEqual(args.apk, apk)
                self.assertEqual(args.work_dir, work)
                self.assertEqual(args.zap_action, "export")
        self.assertEqual(parser.parse_args(["start", "zap"]).service, "zap")
        self.assertEqual(parser.parse_args(["start", "mobsf"]).service, "mobsf")

    def test_nested_strict_dispatches_with_exit_2_on_stage_unavailable(self):
        # A prefix or suffix --strict on a nested service sub-command reaches
        # main()'s dispatch: an unavailable service exits 2, and without the
        # flag the same failure is tolerated (exit 0).  The start alias shares
        # the zap code path, so it is latched too.
        cases = (
            (["mobsf", "start", "--strict"], "mobsf", "start", 2),
            (["mobsf", "start"], "mobsf", "start", 0),
            (["--strict", "mobsf", "stop"], "mobsf", "stop", 2),
            (["zap", "start", "--strict"], "zap", "start", 2),
            (["zap", "start"], "zap", "start", 0),
            (["--strict", "zap", "start"], "zap", "start", 2),
            (["start", "zap", "--strict"], "zap", "start", 2),
        )
        for tokens, _service, _action, expected in cases:
            with self.subTest(tokens=tokens):
                with mock.patch("lib.mobsf.start", side_effect=C.StageUnavailable("docker missing")), \
                     mock.patch("lib.mobsf.stop", side_effect=C.StageUnavailable("docker missing")), \
                     mock.patch("lib.mobsf.status", return_value=0), \
                     mock.patch("lib.zap.start", side_effect=C.StageUnavailable("zap.sh missing")):
                    self.assertEqual(A.main(tokens), expected)

    def test_nested_zap_export_work_dir_reaches_stage_configuration(self):
        from lib import zap as Z

        out_dir = self.root / "zap-out"
        for prefix in (True, False):
            with self.subTest(prefix=prefix):
                alt_work = self.root / ("nested-alt-work-" + ("pre" if prefix else "suf"))
                tokens = (["--work-dir", str(alt_work), "zap", "export", "--out", str(out_dir)]
                          if prefix else
                          ["zap", "export", "--out", str(out_dir), "--work-dir", str(alt_work)])
                with mock.patch.object(Z, "export_capture", return_value=True) as export:
                    self.assertEqual(A.main(tokens), 0)
                    export.assert_called_once_with(mock.ANY, out_dir, cfg=mock.ANY,
                                                   base=None)
                    self.assertEqual(C.CONFIG["paths"]["work"], str(alt_work))

    def test_mobsf_lifecycle_rejects_apk_override(self):
        parser = A.build_parser()
        apk = self.root / "sample.apk"
        apk.write_bytes(b"PK")
        for tokens in (["mobsf", "stop", "--apk", str(apk)],
                       ["mobsf", "start", "--apk", "/nonexistent/x.apk"],
                       ["mobsf", "status", "--apk", str(apk)]):
            with self.subTest(tokens=tokens):
                with self.assertRaises(SystemExit):
                    A._validate_cli_args(parser.parse_args(tokens))
        # The scan form (no lifecycle action) still accepts --apk.
        args = parser.parse_args(["mobsf", "--apk", str(apk)])
        A._validate_cli_args(args)
        self.assertEqual(args.apk, str(apk))

    def test_clean_still_refuses_without_yes_off_a_tty(self):
        apk = self.root / "sample.apk"
        apk.write_bytes(b"PK")
        pkg_dir = C.work_dir() / C.slugify(apk.stem)
        (pkg_dir / "apktool").mkdir(parents=True)
        (pkg_dir / "apktool" / "res").write_text("x", encoding="utf-8")

        class _NoTty:
            def isatty(self):
                return False

        with mock.patch("sys.__stdin__", _NoTty()):
            self.assertEqual(A.main(["clean", "--apk", str(apk)]), 1)
        self.assertTrue((pkg_dir / "apktool").is_dir(),
                        "an unconfirmed clean must not delete anything")
        # With --yes the same scope is reclaimed.
        self.assertEqual(A.main(["clean", "--apk", str(apk), "--yes"]), 0)
        self.assertFalse((pkg_dir / "apktool").exists())

    def test_clean_skips_symlinked_slug_and_leaves_external_tree(self):
        from lib import clean as CL

        work_root = self.root / "work"
        external_pkg = self.root / "external" / "com.example"
        (external_pkg / "apktool").mkdir(parents=True)
        (external_pkg / "apktool" / "keep.txt").write_text("keep", encoding="utf-8")
        (external_pkg / "dynamic").mkdir(parents=True)
        (external_pkg / "dynamic" / "events.json").write_text("keep", encoding="utf-8")
        (external_pkg / "dynamic" / "findings.json").write_text("{}", encoding="utf-8")
        work_root.mkdir(parents=True, exist_ok=True)
        (work_root / "com.example").symlink_to(external_pkg, target_is_directory=True)

        real_pkg = work_root / "com.real"
        (real_pkg / "apktool").mkdir(parents=True)
        (real_pkg / "apktool" / "res.txt").write_text("x" * 32, encoding="utf-8")
        (real_pkg / "dynamic").mkdir(parents=True)
        (real_pkg / "dynamic" / "events.json").write_text("scratch", encoding="utf-8")
        (real_pkg / "dynamic" / "findings.json").write_text("{}", encoding="utf-8")
        (real_pkg / "static.json").write_text("{}", encoding="utf-8")

        target_names = [d.name for d in CL.targets([])]
        self.assertNotIn("com.example", target_names)
        self.assertIn("com.real", target_names)
        self.assertEqual(CL.size_of(work_root / "com.example"), 0)
        self.assertEqual(CL.clean_dir(work_root / "com.example"), 0)
        self.assertTrue((external_pkg / "apktool" / "keep.txt").exists())
        self.assertTrue((external_pkg / "dynamic" / "events.json").exists())

        # Positive control: a real package directory still cleans normally,
        # reclaiming intermediates while preserving results.
        self.assertGreater(CL.clean_dir(real_pkg), 0)
        self.assertFalse((real_pkg / "apktool").exists())
        self.assertFalse((real_pkg / "dynamic" / "events.json").exists())
        self.assertTrue((real_pkg / "dynamic" / "findings.json").exists())
        self.assertTrue((real_pkg / "static.json").exists())

    def test_clean_skips_symlinked_reclaimable_dynamic_and_scratch(self):
        from lib import clean as CL

        work_root = self.root / "work"
        external_apktool = self.root / "external-apktool"
        external_apktool.mkdir(parents=True)
        (external_apktool / "keep.txt").write_text("keep", encoding="utf-8")
        external_dynamic = self.root / "external-dynamic"
        external_dynamic.mkdir(parents=True)
        (external_dynamic / "events.json").write_text("keep", encoding="utf-8")

        pkg = work_root / "com.sym"
        pkg.mkdir(parents=True)
        (pkg / "apktool").symlink_to(external_apktool, target_is_directory=True)
        (pkg / "dynamic").symlink_to(external_dynamic, target_is_directory=True)
        (pkg / "jadx").mkdir()
        (pkg / "jadx" / "A.java").write_text("y" * 16, encoding="utf-8")
        (pkg / "static.json").write_text("{}", encoding="utf-8")

        self.assertEqual(CL.size_of(pkg), 16)
        CL.clean_dir(pkg)
        self.assertTrue((external_apktool / "keep.txt").exists())
        self.assertTrue((external_dynamic / "events.json").exists())
        self.assertTrue((pkg / "apktool").is_symlink())
        self.assertTrue((pkg / "dynamic").is_symlink())
        self.assertFalse((pkg / "jadx").exists())
        self.assertTrue((pkg / "static.json").exists())

        scratch_pkg = work_root / "com.scratch"
        (scratch_pkg / "dynamic").mkdir(parents=True)
        external_events = self.root / "external-events.json"
        external_events.write_text("keep", encoding="utf-8")
        (scratch_pkg / "dynamic" / "events.json").symlink_to(external_events)
        (scratch_pkg / "dynamic" / "findings.json").write_text("{}", encoding="utf-8")
        self.assertEqual(CL.size_of(scratch_pkg), 0)
        CL.clean_dir(scratch_pkg)
        self.assertTrue(external_events.exists())
        self.assertTrue((scratch_pkg / "dynamic" / "events.json").is_symlink())
        self.assertTrue((scratch_pkg / "dynamic" / "findings.json").exists())

    def test_version_flag_prints_version_and_exits_zero(self):
        expected = f"secaudit {C.package_version()}"
        for tokens in (["--version"], ["static", "--version"]):
            with self.subTest(tokens=tokens):
                out = io.StringIO()
                with mock.patch("sys.stdout", out), self.assertRaises(SystemExit) as cm:
                    A.main(tokens)
                self.assertEqual(cm.exception.code, 0)
                self.assertEqual(out.getvalue().strip(), expected)

    def test_quiet_verbose_and_log_format_position_independent(self):
        parser = A.build_parser()
        defaults = parser.parse_args(["static"])
        self.assertFalse(defaults.quiet)
        self.assertFalse(defaults.verbose)
        self.assertIsNone(defaults.log_format)

        for tokens in (
            ["--quiet", "static"],
            ["-q", "static"],
            ["static", "--quiet"],
            ["static", "-q"],
            ["--quiet", "mobsf", "status"],
            ["mobsf", "status", "--quiet"],
            ["--quiet", "zap", "export"],
            ["zap", "export", "-q"],
        ):
            with self.subTest(tokens=tokens):
                self.assertTrue(parser.parse_args(tokens).quiet)

        for tokens in (
            ["--verbose", "static"],
            ["-v", "static"],
            ["static", "--verbose"],
            ["static", "-v"],
            ["--verbose", "start", "zap"],
            ["start", "zap", "-v"],
        ):
            with self.subTest(tokens=tokens):
                self.assertTrue(parser.parse_args(tokens).verbose)

        for tokens in (
            ["--log-format", "json", "static"],
            ["static", "--log-format", "json"],
            ["--log-format", "json", "mobsf", "status"],
            ["mobsf", "status", "--log-format", "json"],
        ):
            with self.subTest(tokens=tokens):
                self.assertEqual(parser.parse_args(tokens).log_format, "json")

    def test_quiet_and_verbose_mutually_exclusive(self):
        err = io.StringIO()
        with mock.patch("sys.stderr", err), self.assertRaises(SystemExit) as cm:
            A.main(["--quiet", "--verbose", "clean", "--yes"])
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("cannot be used together", err.getvalue())

    def test_log_format_json_and_quiet_dispatch_restore_state(self):
        apk = self.root / "sample.apk"
        apk.write_bytes(b"PK")
        before_fmt = C.get_log_format()
        before_verb = C.get_verbosity()

        out_json = io.StringIO()
        with mock.patch("sys.stdout", out_json):
            self.assertEqual(A.main(["--log-format", "json", "clean", "--apk", str(apk), "--yes"]), 0)
        recs = [json.loads(line) for line in out_json.getvalue().splitlines()]
        self.assertTrue(any(r["level"] == "log" and "command: clean" in r["msg"] for r in recs))
        self.assertFalse(any(r["level"] == "debug" for r in recs))
        self.assertEqual(C.get_log_format(), before_fmt)
        self.assertEqual(C.get_verbosity(), before_verb)

        out_quiet = io.StringIO()
        with mock.patch("sys.stdout", out_quiet):
            self.assertEqual(A.main(["-q", "--log-format", "json", "clean", "--apk", str(apk), "--yes"]), 0)
        quiet_recs = [json.loads(line) for line in out_quiet.getvalue().splitlines()]
        self.assertFalse(any(r["level"] in ("log", "info", "ok", "debug") for r in quiet_recs))
        self.assertEqual(C.get_verbosity(), before_verb)

        out_verbose = io.StringIO()
        with mock.patch("sys.stdout", out_verbose):
            self.assertEqual(A.main(["-v", "--log-format", "json", "clean", "--apk", str(apk), "--yes"]), 0)
        verb_recs = [json.loads(line) for line in out_verbose.getvalue().splitlines()]
        self.assertTrue(any(r["level"] == "debug" and r["module"] == "cli" for r in verb_recs))
        self.assertEqual(C.get_verbosity(), before_verb)

    def test_pyproject_console_script_entry_point(self):
        import subprocess
        import tomllib

        pyproject = tomllib.loads((Path(C.ROOT) / "pyproject.toml").read_text(encoding="utf-8"))
        target = pyproject["project"]["scripts"]["sec-audit"]
        self.assertEqual(target, "audit.audit:main")
        mod_name, attr_name = target.split(":", 1)
        code = (
            f"import importlib; "
            f"fn = getattr(importlib.import_module({mod_name!r}), {attr_name!r}); "
            f"assert callable(fn); fn(['--version'])"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(C.ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), f"secaudit {C.package_version()}")


if __name__ == "__main__":
    unittest.main()


class TestCoverageProfileFlag(unittest.TestCase):
    """--coverage-profile selects an assessment profile for the coverage gate."""

    def setUp(self):
        # A.main() mutates the module-level CONFIG shim and the
        # SECAUDIT_WORK_DIR/SECAUDIT_REPORTS_DIR environment overrides, so the
        # snapshot/restore guards below follow TestCliGlobalOptionPosition.
        self.old_config = dict(C.CONFIG)
        self.old_env = dict(os.environ)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.old_env)
        C.CONFIG.clear()
        C.CONFIG.update(self.old_config)

    def test_accepted_by_report_and_all_only(self):
        p = A.build_parser()
        for cmd in ("report", "all"):
            args = p.parse_args([cmd, "--coverage-profile", "android_static"])
            self.assertEqual(args.coverage_profile, "android_static")
        # The flag stays off by default: profiles are opt-in, and the fixed
        # six-stage gate remains the default behaviour.
        for cmd in ("report", "all"):
            self.assertIsNone(p.parse_args([cmd]).coverage_profile)
        for cmd in ("static", "sca", "dynamic", "inventory"):
            with self.assertRaises(SystemExit):
                p.parse_args([cmd, "--coverage-profile", "android_static"])

    def test_compare_snapshot_doc_carries_the_selected_profile(self):
        # The --compare path builds its current-run JSON doc separately from
        # the rendered report; with a profile selected it must carry the same
        # sanitized profile record, not silently drop it.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk = root / "app.apk"
            apk.write_bytes(b"PK")
            work = root / "work" / "app"
            work.mkdir(parents=True)
            (work / "apk.path").write_text(str(apk))
            C.write_json(work / "inventory.json", {"package": "app", "sha256": "abc"})
            prev = root / "prev.json"
            prev.write_text('{"findings": []}', encoding="utf-8")
            with mock.patch("lib.report.run", return_value=0), \
                 mock.patch.object(A, "targets", return_value=[apk]), \
                 mock.patch("lib.report.build_json_report_doc",
                            return_value={"findings": [], "metadata": {}}) as mock_doc, \
                 mock.patch("lib.report.compare_reports",
                            return_value={"current_package": "app",
                                          "previous_package": "app"}), \
                 mock.patch("lib.report.format_compare_text", return_value=""):
                rc = A.main(["report", "--apk", str(apk), "--compare", str(prev),
                             "--coverage-profile", "android_static",
                             "--work-dir", str(root / "work"),
                             "--reports-dir", str(root / "reports")])
            self.assertEqual(rc, 0)
            profile = mock_doc.call_args.kwargs["coverage_profile"]
            self.assertIsNotNone(profile)
            self.assertEqual(profile["name"], "android_static")
            self.assertEqual(profile["required"], ["inventory", "static", "sbom"])


class TestShellCompletions(unittest.TestCase):
    """Static shell completion scripts generated from the live parser tree.

    The scripts must stay derived from ``build_parser()`` — every subcommand,
    option, and choice asserted here is walked from the parser independently,
    so the generated completions can never drift from the real CLI surface.
    """

    def _parser_words(self, parser: argparse.ArgumentParser) -> set[str]:
        """Every subcommand name, option string, and choice in the parser tree."""
        words: set[str] = set()
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                for name, child in action.choices.items():
                    words.add(str(name))
                    words |= self._parser_words(child)
            else:
                words.update(action.option_strings)
                if action.choices:
                    words.update(str(c) for c in action.choices)
        return words

    def test_completion_cli_prints_script_without_config_or_targets(self):
        # The command must be pure parser introspection: no config load, no
        # apks/ discovery, and no stage import may sit on its path.
        out = io.StringIO()
        with mock.patch("sys.stdout", out), \
             mock.patch.object(C, "load_config", side_effect=AssertionError("config load")), \
             mock.patch.object(A, "targets", side_effect=AssertionError("apks discovery")):
            rc = A.main(["--quiet", "completion", "bash"])
        self.assertEqual(rc, 0)
        script = out.getvalue()
        self.assertIn("# sec-audit bash completion", script)
        self.assertIn("complete -F _sec_audit -o default sec-audit", script)

    def test_completion_rejects_unknown_shell(self):
        with self.assertRaises(SystemExit) as ctx:
            A.build_parser().parse_args(["completion", "powershell"])
        self.assertEqual(ctx.exception.code, 2)

    def test_every_parser_word_appears_in_each_script(self):
        words = self._parser_words(A.build_parser())
        self.assertIn("completion", words)
        self.assertIn("zap", words)
        scripts = {shell: A._completion_script(shell) for shell in ("bash", "zsh", "fish")}
        for shell, script in scripts.items():
            with self.subTest(shell=shell):
                for word in sorted(words):
                    if shell == "fish":
                        if word.startswith("--"):
                            self.assertIn(f"-l {word[2:]}", script, word)
                        elif word.startswith("-") and len(word) == 2:
                            self.assertIn(f"-s {word[1:]}", script, word)
                        else:
                            self.assertIn(word, script, word)
                    else:
                        self.assertIn(word, script, word)

    def test_bash_script_is_valid_and_functional(self):
        script = A._completion_script("bash")
        self.assertTrue(script.endswith("complete -F _sec_audit -o default sec-audit\n"))
        with tempfile.TemporaryDirectory() as td:
            comp = Path(td) / "comp.bash"
            comp.write_text(script, encoding="utf-8")
            driver = Path(td) / "driver.sh"
            driver.write_text(
                f"source '{comp}'\n"
                "check() {\n"
                "  local expected=\"$1\"; shift\n"
                "  local -a words=(\"$@\")\n"
                "  COMPREPLY=()\n"
                "  COMP_WORDS=(\"${words[@]}\")\n"
                "  COMP_CWORD=$(( ${#words[@]} - 1 ))\n"
                "  _sec_audit\n"
                "  case \"${COMPREPLY[*]}\" in\n"
                "    *\"$expected\"*) echo OK ;;\n"
                "    *) echo \"MISS:$expected:${COMPREPLY[*]}\" ;;\n"
                "  esac\n"
                "}\n"
                'check static "sec-audit" ""\n'
                'check "auto" "sec-audit" "static" "--platform" ""\n'
                'check status "sec-audit" "mobsf" ""\n'
                'check fish "sec-audit" "completion" ""\n'
                'check "--unpin" "sec-audit" "dynamic" "--"\n'
                'check "--out" "sec-audit" "zap" "export" "--"\n',
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["bash", str(driver)], capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("MISS:", proc.stdout, proc.stdout)
            self.assertEqual(proc.stdout.count("OK"), 6, proc.stdout)

    def test_zsh_script_structure_and_fallback_registration(self):
        script = A._completion_script("zsh")
        self.assertTrue(script.startswith("#compdef sec-audit\n"))
        # Nested leaf commands carry their own flag helpers, and the script
        # registers itself both via fpath autoloading and direct sourcing.
        self.assertIn("_sec_audit_flags_zap_export", script)
        self.assertIn("_sec_audit_flags_mobsf_start", script)
        self.assertIn('if [ "$funcstack[1]" = "_sec_audit" ]; then', script)
        self.assertIn("compdef _sec_audit sec-audit", script)
        self.assertIn("_describe -t commands 'command' cmds", script)
        self.assertIn("_values", script)
        zsh = shutil.which("zsh")
        if zsh:
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "comp.zsh"
                p.write_text(script, encoding="utf-8")
                proc = subprocess.run([zsh, "-n", str(p)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_fish_script_structure_and_single_argument_candidates(self):
        script = A._completion_script("fish")
        self.assertIn("complete -c sec-audit -f", script)
        # Candidate lists are one quoted argument (fish -a takes a single
        # space-separated list), not one quoted token per candidate.
        self.assertIn("-a 'auto android ios'", script)
        self.assertIn("-a 'bash zsh fish'", script)
        self.assertIn("-a 'mobsf zap'", script)
        # Nested subcommands are emitted per name with their own description.
        self.assertIn(" -a start -d 'create/start the local MobSF container'", script)
        self.assertIn(" -a export -d 'export passive alerts to JSON'", script)
        self.assertIn("-n '__fish_use_subcommand'", script)
        # Depth-2 leaf flags are scoped by a condition naming both the parent
        # and the child command; assert the scoping exists without pinning the
        # inner-quote escaping style.
        self.assertTrue(
            any(
                "-n" in line and "zap" in line and "export" in line
                for line in script.splitlines()
            ),
            "expected zap-export nested scoping conditions",
        )
        fish = shutil.which("fish")
        if fish:
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "comp.fish"
                p.write_text(script, encoding="utf-8")
                proc = subprocess.run([fish, "-n", str(p)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_completion_script_header_carries_generation_note(self):
        for shell in ("bash", "zsh", "fish"):
            with self.subTest(shell=shell):
                script = A._completion_script(shell)
                header = "\n".join(script.splitlines()[:2])
                self.assertIn("sec-audit completion", header)
                self.assertIn("do not edit", header)
