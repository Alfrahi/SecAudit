"""Unit tests for SecAudit core library modules."""
import argparse
import ast
import copy
import hashlib
import io
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from subprocess import CompletedProcess
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))

import audit as A  # noqa: E402
from lib import common as C
from lib import coverage as COV
from lib import device as DEV
from lib import dynamic as D
from lib import frida_setup as FS
from lib import inventory as INV
from lib import report as R
from lib import rules_code as RC
from lib import rules_manifest as RM
from lib import precision as P
from lib import mobsf as M
from lib import secrets as SEC
from lib import static as S
from lib import zap as Z


class TestCommon(unittest.TestCase):
    def test_slugify(self):
        self.assertEqual(C.slugify("com.example.app-123!"), "com.example.app-123")
        self.assertEqual(C.slugify("My Test App"), "My_Test_App")

    def test_redact(self):
        sample = 'password = "SuperSecretPassword123!"'
        redacted = C.redact(sample)
        self.assertNotIn("SuperSecretPassword123!", redacted)

    def test_redact_masks_provider_api_tokens(self):
        # Native secret token shapes must never reach a report verbatim,
        # which is why the patterns live in common._redact_patterns.
        for token in ("ghp_" + "A" * 36, "github_pat_" + "B" * 22,
                      "xoxb-" + "c" * 18, "AIza" + "D" * 30):
            redacted = C.redact(token)
            self.assertIn("[REDACTED]", redacted)
            self.assertNotIn(token, redacted)

    def test_redact_masks_json_style_and_pem_secrets(self):
        """JSON key/value pairs, prefixed credentials, and PEM bodies are masked."""
        json_cases = [
            '{"api_key": "abcdef1234567890abcdef"}',
            "{'password': 'hunter2hunter2'}",
            'config: {"access_token": "eyJhbGciOiJIUzI1NiJ9"}',
            '{"client_secret": "abcdef1234567890"}',
            '  refresh_token: "abcdef1234567890abcdef"',
            '{"password": "it\'s-a-secret-value"}',
            '{"client_secret": "abc\\"def123456"}',
            'MOBSF_API_KEY=my_super_secret_mobsf_key',
            'ZAP_API_KEY = "zap-secret-token"',
            'NVD_API_KEY: \'nvd-token-123\'',
            'db_password = "it\'s-secret"',
            'secret_key = "abc\\"def123"',
            '{"db_password": "secret_db_pass"}',
            '{"secret_key": "secret_key_val"}',
            'password = "abc\'def-pass"',
            r'password = C:\secrets\path123',
            'token=abc,def123',
            'api_key: abc;def123',
        ]
        for sample in json_cases:
            out = C.redact(sample)
            self.assertIn("[REDACTED]", out, f"not redacted: {sample!r}")
            self.assertNotIn("secret_key_val", out)
            self.assertNotIn("my_super_secret", out)
            self.assertNotIn("zap-secret-token", out)
            self.assertNotIn("nvd-token-123", out)
            self.assertNotIn(r"C:\secrets\path123", out)
            self.assertNotIn("def123", out)
        pem = ("-----BEGIN RSA PRIVATE KEY-----\n"
               "MIIEowIBAAKCAQEAxyz1234567890\n"
               "-----END RSA PRIVATE KEY-----")
        out = C.redact(pem)
        self.assertIn("[REDACTED]", out)
        self.assertNotIn("MIIEowIBAAKCAQEAxyz1234567890", out)
        # the key type survives so a reader still knows what leaked
        self.assertIn("-----BEGIN RSA PRIVATE KEY-----", out)

    def test_redact_masks_escaped_json_secrets(self):
        """Credentials inside escaped JSON (a Java/Kotlin string literal) are
        masked too - the backslashes must not break the key anchor, and the
        surrounding structure must survive so the evidence stays readable."""
        wrapper = 'String k = "{\\"api_key\\": \\"top-secret-value\\"}";'
        out = C.redact(wrapper)
        self.assertIn("[REDACTED]", out)
        self.assertNotIn("top-secret-value", out)
        # structural evidence preserved (closing escaped quote and brace kept)
        self.assertIn('\\"[REDACTED]\\"}";', out)
        for sample in (
            'String b = "{\\\\"api_key\\\\": \\\\"top-secret-value\\\\"}";',
            'String s = "password=\\"hunter2secret\\"";',
            "val t = '{\"access_token\": \"tok_live_9988776655\"}'",
            ('password = "abc"'),
            ('{"api key":"top-secret-value"}'),
        ):
            red = C.redact(sample)
            self.assertIn("[REDACTED]", red, f"not redacted: {sample!r}")
        self.assertNotIn("hunter2secret", C.redact('String s = "password=\\"hunter2secret\\"";'))
        # values containing escaped quotes are still fully masked
        self.assertNotIn("def123456",
                         C.redact('{"client_secret": "abc\\"def123456"}'))
        # an unescaped string whose value holds an escaped quote must not be
        # split at the escaped quote (the strict pattern requires an escaped
        # opening quote; the greedy pattern masks the whole value)
        for sample in ('password = "abc\\" def123456"',
                       'password = "abc\\", def123456"',
                       'String k = "{\\"api_key\\": \\"abc\\\\\\" def123456\\"}";'):
            out = C.redact(sample)
            self.assertIn("[REDACTED]", out, f"not redacted: {sample!r}")
            self.assertNotIn("def123456", out)
        # single-quoted assignment values containing an escaped quote must be
        # masked in full, not split at the backslash and leaked after it
        for sample in (
            "password = 'abc\\'def-pass'",
            "db_password = 'it\\'s-secret'",
            "secret_key = 'abc\\'def123'",
        ):
            out = C.redact(sample)
            self.assertIn("[REDACTED]", out, f"not redacted: {sample!r}")
            self.assertNotIn("def-pass", out)
            self.assertNotIn("s-secret", out)
            self.assertNotIn("def123", out)

    def test_run_uses_isolated_child_env_verbatim(self):
        """A child_env()-built environment must not be re-merged over host secrets."""
        cfg = C.Config({"plugins": {"inherit_env": False}})
        isolated = C.child_env(cfg)
        isolated["SAFE_CHILD_ONLY"] = "1"
        with mock.patch.dict(os.environ, {"MOBSF_API_KEY": "host-secret-key",
                                          "NVD_API_KEY": "host-nvd-key"}), \
             mock.patch("lib.common.subprocess.run",
                        return_value=CompletedProcess([], 0, "", "")) as mrun:
            C.run(["echo", "ok"], env=isolated)
        child_env = mrun.call_args.kwargs["env"]
        self.assertEqual(child_env.get("SECAUDIT_PLUGIN_ISOLATED"), "1")
        self.assertEqual(child_env.get("SAFE_CHILD_ONLY"), "1")
        self.assertNotIn("MOBSF_API_KEY", child_env)
        self.assertNotIn("NVD_API_KEY", child_env)

        # A partial overlay keeps the historical overlay semantics.
        with mock.patch.dict(os.environ, {"HOST_MARKER": "1"}), \
             mock.patch("lib.common.subprocess.run",
                        return_value=CompletedProcess([], 0, "", "")) as mrun_partial:
            C.run(["echo", "ok"], env={"JAVA_HOME": "/tmp/java"})
        partial_env = mrun_partial.call_args.kwargs["env"]
        self.assertEqual(partial_env.get("JAVA_HOME"), "/tmp/java")
        self.assertEqual(partial_env.get("HOST_MARKER"), "1")

    def test_redact_leaves_non_secret_json_alone(self):
        """Over-redaction is a real cost: ordinary keys keep their values."""
        for sample in ('{"app_name": "My Cool Application"}',
                       '{"count": 42, "enabled": true}',
                       '{"url": "https://example.com/api"}'):
            self.assertEqual(C.redact(sample), sample)

    def test_max_sev(self):
        self.assertEqual(C.max_sev(["info", "medium", "low"]), "medium")
        self.assertEqual(C.max_sev(["high", "critical", "medium"]), "critical")

    def test_sdk_tool_resolution(self):
        # Even if Android SDK is absent, find_sdk_tool should return None or string, not crash
        tool = C.find_sdk_tool("nonexistent_binary_xyz")
        self.assertIsNone(tool)

    def test_default_config_sets_dynamic_uninstall_after(self):
        with tempfile.TemporaryDirectory() as td:
            orig_config = copy.deepcopy(C.CONFIG)
            try:
                cfg = C.load_config(Path(td) / "missing.json")
                self.assertTrue(cfg["dynamic"]["uninstall_after"])
            finally:
                C.CONFIG.clear()
                C.CONFIG.update(orig_config)


class TestScaCommandBuilder(unittest.TestCase):
    """dependency-check's `-s/--scan` is a *repeatable* option.

    Giving several values to one flag makes the CLI consume only the last
    one and treat the rest as positional arguments, silently scanning
    N-1 of the N bundled libraries a stage just extracted.
    """

    def _command_for(self, targets):
        from lib import sca as SCA

        seen = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = list(cmd)
            return CompletedProcess(cmd, 0, "", "")

        with tempfile.TemporaryDirectory() as td:
            script = Path(td) / "dependency-check.sh"
            script.write_text("#!/bin/sh\nexit 0\n")
            with mock.patch.object(C, "tool", return_value=str(script)), \
                 mock.patch.object(C, "run", fake_run):
                SCA._run_dc(targets, Path(td) / "out", "proj")
        return seen.get("cmd", [])

    def test_each_target_gets_its_own_scan_flag(self):
        targets = [Path("a.jar"), Path("b.jar"), Path("c.jar")]
        cmd = self._command_for(targets)
        scan_idx = [i for i, a in enumerate(cmd) if a == "-s"]
        # one flag per target, never one flag holding all of them
        self.assertEqual(len(scan_idx), len(targets))
        values = [cmd[i + 1] for i in scan_idx]
        self.assertEqual(values, [str(t) for t in targets])

    def test_single_target_still_works(self):
        cmd = self._command_for([Path("solo.jar")])
        self.assertEqual(cmd.count("-s"), 1)
        self.assertEqual(cmd[cmd.index("-s") + 1], "solo.jar")

    def test_sca_report_parsing_structure(self):
        from lib import sca as SCA

        with tempfile.TemporaryDirectory() as td:
            rep = Path(td) / "dependency-check-report.json"
            rep.write_text(json.dumps({
                "dependencies": [
                    {
                        "fileName": "vuln-lib-1.0.jar",
                        "filePath": "/path/vuln-lib-1.0.jar",
                        "version": "1.0",
                        "vulnerabilities": [
                            {
                                "name": "CVE-2023-1234",
                                "description": "Sample vulnerability",
                                "cvssv3": {"baseScore": 8.5},
                                "cwes": ["CWE-79"],
                                "references": [{"name": "https://example.com/ref"}],
                            }
                        ],
                    }
                ]
            }), encoding="utf-8")
            findings = SCA._parse(rep, Path("app.apk"))
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f["rule_id"], "SCA-CVE")
            self.assertEqual(f["severity"], "high")
            self.assertEqual(f["dependency"], "vuln-lib-1.0.jar")
            self.assertEqual(f["version"], "1.0")
            self.assertEqual(f["cve"], "CVE-2023-1234")
            self.assertEqual(f["cvss"], 8.5)


class TestStaticPinningAndSecureFlag(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.src_dir = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_has_code_pinning_directory_search(self):
        # Verify that passing a DIRECTORY does not raise IsADirectoryError and detects pattern
        sub_dir = self.src_dir / "com" / "example"
        sub_dir.mkdir(parents=True)
        java_file = sub_dir / "NetworkClient.java"
        java_file.write_text("import okhttp3.CertificatePinner;\npublic class NetworkClient {}")

        self.assertTrue(S._has_code_pinning(self.src_dir))

    def test_has_code_pinning_absent(self):
        sub_dir = self.src_dir / "com" / "example"
        sub_dir.mkdir(parents=True)
        java_file = sub_dir / "NetworkClient.java"
        java_file.write_text("public class NetworkClient { void connect() {} }")

        self.assertFalse(S._has_code_pinning(self.src_dir))

    def test_has_flag_secure_directory_search(self):
        sub_dir = self.src_dir / "com" / "example"
        sub_dir.mkdir(parents=True)
        java_file = sub_dir / "SecureActivity.java"
        java_file.write_text("getWindow().setFlags(FLAG_SECURE, FLAG_SECURE);")

        self.assertTrue(S._has_flag_secure(self.src_dir))

    def test_has_flag_secure_absent(self):
        sub_dir = self.src_dir / "com" / "example"
        sub_dir.mkdir(parents=True)
        java_file = sub_dir / "NormalActivity.java"
        java_file.write_text("public class NormalActivity {}")

        self.assertFalse(S._has_flag_secure(self.src_dir))


class TestZapProxy(unittest.TestCase):
    def test_set_and_clear_proxy(self):
        # Mock device.adb
        from lib import device as D

        adb_calls = []

        def mock_adb(*args, **kwargs):
            adb_calls.append(args)
            from subprocess import CompletedProcess
            return CompletedProcess(args, 0, "", "")

        orig_adb = D.adb
        try:
            D.adb = mock_adb
            # Test setting proxy
            success = Z.set_proxy_on_device("emulator-5554", host="10.0.2.2", port=8090)
            self.assertTrue(success)
            self.assertEqual(len(adb_calls), 1)
            self.assertIn("settings", adb_calls[0])
            self.assertIn("put", adb_calls[0])
            self.assertIn("10.0.2.2:8090", adb_calls[0])

            # Test clearing proxy
            adb_calls.clear()
            cleared = Z.clear_proxy_on_device("emulator-5554")
            self.assertTrue(cleared)
            self.assertEqual(len(adb_calls), 1)
            self.assertIn("settings", adb_calls[0])
            self.assertIn("delete", adb_calls[0])
        finally:
            D.adb = orig_adb

    def test_port_resolution_defaults_and_overrides(self):
        loaded = C.load_config()
        self.assertEqual(Z.api_port(loaded), 8090)
        self.assertEqual(Z.proxy_port(loaded), 8090)
        self.assertEqual(Z.api_port({}), 8090)
        self.assertEqual(Z.proxy_port({}), 8090)

        # Overriding only zap.port keeps proxy_port aligned on the same port.
        self.assertEqual(Z.api_port({"zap": {"port": 9090}}), 9090)
        self.assertEqual(Z.proxy_port({"zap": {"port": 9090}}), 9090)

        with tempfile.TemporaryDirectory() as td:
            custom_path = Path(td) / "custom.json"
            custom_path.write_text('{"zap": {"port": 9090}}', encoding="utf-8")
            custom_loaded = C.load_config(custom_path)
            self.assertEqual(Z.api_port(custom_loaded), 9090)
            self.assertEqual(Z.proxy_port(custom_loaded), 9090)

            split_path = Path(td) / "split.json"
            split_path.write_text('{"zap": {"port": 9090, "proxy_port": 9091}}', encoding="utf-8")
            split_loaded = C.load_config(split_path)
            self.assertEqual(Z.api_port(split_loaded), 9090)
            self.assertEqual(Z.proxy_port(split_loaded), 9091)

        # Default port of set_proxy_on_device matches default Z.proxy_port(loaded).
        from lib import device as D
        from subprocess import CompletedProcess

        adb_calls = []
        with mock.patch.object(D, "adb", side_effect=lambda *a, **k: (adb_calls.append(a), CompletedProcess(a, 0, "", ""))[1]):
            self.assertTrue(Z.set_proxy_on_device("emulator-5554"))
        self.assertIn(f"10.0.2.2:{Z.proxy_port(loaded)}", adb_calls[0])

    def test_get_and_restore_proxy_on_device(self):
        from lib import device as D
        from subprocess import CompletedProcess

        with mock.patch.object(D, "adb", return_value=CompletedProcess([], 0, "null\n", "")):
            self.assertEqual(Z.get_proxy_on_device("emulator-5554"), "")
        with mock.patch.object(D, "adb", return_value=CompletedProcess([], 0, ":0\n", "")):
            self.assertEqual(Z.get_proxy_on_device("emulator-5554"), "")
        for malformed in ("10.0.2.2:8080;id\n", "10.0.2.2:99999\n", "10.0.2.2:0\n"):
            with mock.patch.object(D, "adb", return_value=CompletedProcess([], 0, malformed, "")):
                self.assertIsNone(Z.get_proxy_on_device("emulator-5554"), malformed)
        with mock.patch.object(D, "adb", return_value=CompletedProcess([], 1, "", "offline")):
            self.assertIsNone(Z.get_proxy_on_device("emulator-5554"))
        with mock.patch.object(D, "adb", return_value=CompletedProcess([], 0, "10.0.2.2:8888\n", "")):
            self.assertEqual(Z.get_proxy_on_device("emulator-5554"), "10.0.2.2:8888")
        with mock.patch.object(D, "adb", return_value=CompletedProcess([], 0, "[::1]:8090\n", "")):
            self.assertEqual(Z.get_proxy_on_device("emulator-5554"), "[::1]:8090")

        adb_calls = []
        with mock.patch.object(D, "adb", side_effect=lambda *a, **k: (adb_calls.append(a), CompletedProcess(a, 0, "", ""))[1]):
            self.assertTrue(Z.restore_proxy_on_device("emulator-5554", "10.0.2.2:8888"))
            self.assertTrue(Z.restore_proxy_on_device("emulator-5554", ""))
            self.assertTrue(Z.restore_proxy_on_device("emulator-5554", "host:99999"))
        self.assertIn("put", adb_calls[0])
        self.assertIn("10.0.2.2:8888", adb_calls[0])
        self.assertIn("delete", adb_calls[1])
        self.assertIn("delete", adb_calls[2])

    def test_zap_ipv6_url_address_compat_and_float_port(self):
        self.assertFalse(Z._addresses_compatible("127.0.0.1", "::1"))
        self.assertFalse(Z._addresses_compatible("127.0.0.1", "::"))
        self.assertFalse(Z._addresses_compatible("::1", "127.0.0.1"))
        for addr in ("127.0.0.1", "localhost", "0.0.0.0", "::"):
            self.assertTrue(Z._addresses_compatible(addr, "127.0.0.1"), addr)
        for addr in ("::1", "[::1]", "::"):
            self.assertTrue(Z._addresses_compatible(addr, "::1"), addr)

        v6_cfg = {"zap": {"host": "[::1]", "port": 8090}}
        self.assertEqual(Z.zap_host(v6_cfg), "::1")
        self.assertEqual(Z._probe_host("[::1]"), "::1")
        self.assertEqual(Z._url("/core/view/version/", cfg=v6_cfg), "http://[::1]:8090/JSON/core/view/version/")

        for bad_port in (9090.5, True):
            with mock.patch.object(C, "warn") as mock_warn:
                self.assertEqual(Z.api_port({"zap": {"port": bad_port}}), 8090)
                self.assertEqual(Z.proxy_port({"zap": {"port": 9090, "proxy_port": bad_port}}), 9090)
                self.assertEqual(mock_warn.call_count, 2)

    def test_ensure_proxy_listener_rejects_result_fail_and_retries_tcp(self):
        cfg = {"zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8085, "api_key_env": "TEST_ZAP_KEY"}}

        def fake_get_fail(url, params=None, timeout=None):
            resp = mock.MagicMock()
            resp.status_code = 200
            if url.endswith("/network/view/getLocalServers/"):
                resp.json.return_value = {"getLocalServers": []}
            elif url.endswith("/network/action/addLocalServer/"):
                resp.json.return_value = {"Result": "FAIL", "message": "port busy"}
            return resp

        with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "tok"}), \
             mock.patch("requests.get", side_effect=fake_get_fail), \
             mock.patch.object(C, "warn") as mock_warn:
            self.assertFalse(Z.ensure_proxy_listener(cfg))
            self.assertTrue(any("port busy" in str(a) for call in mock_warn.call_args_list for a in call[0]))

        def fake_get_present(url, params=None, timeout=None):
            resp = mock.MagicMock()
            resp.status_code = 200
            resp.json.return_value = {
                "getLocalServers": [{"address": "127.0.0.1", "port": 8085, "proxy": True, "api": False, "enabled": True}]
            }
            return resp

        with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "tok"}), \
             mock.patch("requests.get", side_effect=fake_get_present), \
             mock.patch.object(Z, "is_proxy_reachable", side_effect=[False, True]) as mock_reach, \
             mock.patch("time.sleep"):
            self.assertTrue(Z.ensure_proxy_listener(cfg, verify_tcp=True))
            self.assertEqual(mock_reach.call_count, 2)

    def test_is_proxy_reachable_probes_tcp(self):
        import socket

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        bound_port = srv.getsockname()[1]
        try:
            self.assertTrue(Z.is_proxy_reachable("127.0.0.1", bound_port, timeout=1.0))
        finally:
            srv.close()
        self.assertFalse(Z.is_proxy_reachable("127.0.0.1", bound_port, timeout=0.5))


class TestZapScopeMethodology(unittest.TestCase):
    """The report declares the passive proxy's observed-host boundary."""

    def setUp(self):
        self.old_config = copy.deepcopy(dict(C.CONFIG))
        self.td = tempfile.TemporaryDirectory()
        self.p = Path(self.td.name)

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self.old_config)
        self.td.cleanup()

    def _render_markdown(self, zap_cfg=None):
        work = self.p / "work"
        reports = self.p / "reports"
        work.mkdir(exist_ok=True)
        reports.mkdir(exist_ok=True)
        app_dir = work / "com.example.scope"
        app_dir.mkdir(exist_ok=True)
        apk = self.p / "scope.apk"
        apk.write_bytes(b"PK")
        (app_dir / "apk.path").write_text(str(apk))
        C.write_json(app_dir / "inventory.json",
                     {"package": "com.example.scope", "sha256": "abc"})
        C.write_json(app_dir / "static.json",
                     {"package": "com.example.scope", "findings": []})
        cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)},
                        "zap": zap_cfg or {}})
        return R.render_app(apk, cfg=cfg, fmt="markdown").path.read_text(encoding="utf-8")

    def test_scope_defaults_to_observed(self):
        self.assertEqual(Z.configured_scope(cfg={}), "observed")
        self.assertEqual(Z.configured_scope(cfg={"zap": {}}), "observed")

    def test_scope_value_is_normalized(self):
        self.assertEqual(Z.configured_scope(cfg={"zap": {"scope": " Observed "}}),
                         "observed")
        self.assertEqual(Z.configured_scope(cfg={"zap": "not-a-section"}),
                         "observed")

    def test_methodology_renders_observed_host_scope(self):
        text = self._render_markdown({"scope": "observed"})
        self.assertIn("Observation scope: **observed hosts**", text)
        self.assertIn("not a pre-declared target list", text)

    def test_unsupported_scope_falls_back_to_observed(self):
        self.assertEqual(
            Z.configured_scope(cfg={"zap": {"scope": "target-list"}}),
            "observed",
        )


class TestRunShellGuard(unittest.TestCase):
    """common.run() must only ever receive an argv list."""

    def test_string_command_is_refused(self):
        with self.assertRaises(TypeError):
            C.run("echo hello")
        with self.assertRaises(TypeError):
            C.run("echo %s" % "sensitive")

    def test_list_command_still_executes(self):
        p = C.run(["echo", "hello"])
        self.assertEqual(p.returncode, 0)
        self.assertIn("hello", p.stdout)

    def test_explicit_shell_form_works(self):
        # A shell is genuinely needed only rarely; when it is, the argv form
        # is the opt-in ("sh -c"), never a bare string.
        p = C.run(["sh", "-c", "echo hello"])
        self.assertEqual(p.returncode, 0)
        self.assertIn("hello", p.stdout)

    def test_timeout_warning_renders_list_command(self):
        p = C.run(["sleep", "5"], timeout=1, check=False)
        self.assertEqual(p.returncode, 124)
        self.assertIn("timeout after 1s", p.stderr)


class TestDynamicRobustness(unittest.TestCase):
    """Failure-path behaviour of the dynamic stage with a mocked device/proxy.

    No device, tool or network is touched: every collaborator (frida, adb,
    frida-server, the ZAP proxy) is replaced.
    """

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()
        self.td = tempfile.TemporaryDirectory()
        self.p = Path(self.td.name)
        self.apk = self.p / "test.apk"
        self.apk.write_bytes(b"")
        (self.p / "work").mkdir()
        self.cfg = {
            "paths": {"work": str(self.p / "work")},
            "dynamic": {"uninstall_after": True},
            "device": {},
        }

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def _run_mocks(self, calls, crash=False, interrupt=False, crash_first_only=False):
        from types import SimpleNamespace

        def fake_adb(*args, **kwargs):
            if "pidof" in args:
                return CompletedProcess(list(args), 0, "4242\n", "")
            return CompletedProcess(list(args), 0, "", "")

        def fake_uninstall(serial, pkg):
            calls["uninstalled"].append(pkg)
            return True

        class FakeScript:
            def __init__(self):
                self.cb = None

            def on(self, event, cb):
                if event == "message":
                    self.cb = cb

            def load(self):
                calls["loads"] = calls.get("loads", 0) + 1
                if self.cb:
                    self.cb({"payload": {"hook": "storage", "ts": 1,
                                         "data": {"event": "put", "key_type": "token"}}}, None)
                if crash and (not crash_first_only or calls["loads"] == 1):
                    raise RuntimeError("frida agent crashed")
                if interrupt and (not crash_first_only or calls["loads"] == 1):
                    raise KeyboardInterrupt("operator interrupt")

            def detach(self):
                pass

        class FakeSession:
            def create_script(self, js):
                return FakeScript()

            def detach(self):
                pass

        class FakeDevice:
            def spawn(self, pkg):
                return 4242

            def attach(self, pid):
                return FakeSession()

            def resume(self, pid):
                pass

        fake_frida = SimpleNamespace(get_device=lambda serial, timeout=10: FakeDevice())
        return (
            mock.patch.object(DEV, "select_device", return_value="emulator-5554"),
            mock.patch.object(FS, "ensure_running", return_value=True),
            mock.patch.object(DEV, "pkg_installed", return_value=True),
            mock.patch.object(DEV, "install", return_value=True),
            mock.patch.object(DEV, "clear_data"),
            mock.patch.object(DEV, "adb", side_effect=fake_adb),
            mock.patch.object(DEV, "uninstall", side_effect=fake_uninstall),
            mock.patch.object(INV, "package_of", return_value="com.example.testapp"),
            mock.patch.object(Z, "start", return_value=0),
            mock.patch.object(Z, "config_passive"),
            mock.patch.object(Z, "is_proxy_reachable", return_value=True),
            mock.patch.object(Z, "set_proxy_on_device", return_value=True),
            mock.patch.object(Z, "export"),
            mock.patch.object(Z, "clear_proxy_on_device",
                              side_effect=lambda *a, **k: calls.__setitem__("cleared", calls["cleared"] + 1)),
            mock.patch("time.sleep"),
            mock.patch.dict(sys.modules, {"frida": fake_frida}),
        )

    def _enter(self, calls, **kwargs):
        """Enter the full mock set for dynamic.run and return the ExitStack.

        Extra patches applied afterwards (mock.patch.object(...) in the call
        site's with statement) override the base mocks, because the with
        statement applies its items left to right.
        """
        import contextlib
        stack = contextlib.ExitStack()
        try:
            for p_ in self._run_mocks(calls, **kwargs):
                stack.enter_context(p_)
        except BaseException:
            stack.close()
            raise
        return stack

    def test_crash_path_persists_events_and_cleans_up(self):
        # A per-target instrumentation failure keeps its evidence, its cleanup
        # and its log line, and reports the stage as failed (rc 1).
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls, crash=True):
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
        self.assertEqual(rc, 1)
        outdir = self.p / "work" / "test" / "dynamic"
        events = C.read_json(outdir / "events.json")
        self.assertEqual(len(events), 1)
        self.assertTrue((outdir / "findings.json").is_file())
        self.assertTrue((outdir / "observations.json").is_file())
        self.assertEqual(calls["cleared"], 1)
        self.assertEqual(calls["uninstalled"], ["com.example.testapp"])

    def test_failure_does_not_skip_remaining_targets(self):
        # One uncooperative APK must not discard the rest of the batch, and the
        # proxy is cleared exactly once for the whole run.
        second = self.p / "test2.apk"
        second.write_bytes(b"")
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls, crash=True, crash_first_only=True):
            rc = D.run([self.apk, second], duration=0, via_proxy=True, cfg=self.cfg)
        self.assertEqual(rc, 1)
        for stem in ("test", "test2"):
            outdir = self.p / "work" / stem / "dynamic"
            self.assertTrue((outdir / "events.json").is_file(),
                            f"{stem} did not persist its dynamic evidence")
        self.assertEqual(calls["uninstalled"],
                         ["com.example.testapp", "com.example.testapp"])
        self.assertEqual(calls["cleared"], 1)

    def test_interrupt_stops_the_stage_after_saving(self):
        # A Ctrl-C outside the guarded sections stops the whole stage, but never
        # without the evidence and the cleanup.
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls, interrupt=True):
            with self.assertRaises(KeyboardInterrupt):
                D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
        outdir = self.p / "work" / "test" / "dynamic"
        events = C.read_json(outdir / "events.json")
        self.assertEqual(len(events), 1)
        self.assertEqual(calls["cleared"], 1)
        self.assertEqual(calls["uninstalled"], ["com.example.testapp"])

    def test_happy_path_writes_artifacts_and_cleans_up(self):
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls):
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
        self.assertEqual(rc, 0)
        outdir = self.p / "work" / "test" / "dynamic"
        self.assertTrue((outdir / "events.json").is_file())
        self.assertEqual(calls["cleared"], 1)
        self.assertEqual(calls["uninstalled"], ["com.example.testapp"])

    def test_uninstall_after_can_be_disabled(self):
        cfg = dict(self.cfg, dynamic={"uninstall_after": False})
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls):
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=cfg)
        self.assertEqual(rc, 0)
        self.assertEqual(calls["uninstalled"], [])
        # the proxy is still cleared: that cleanup is not optional
        self.assertEqual(calls["cleared"], 1)

    def test_install_failure_still_clears_proxy(self):
        # A target skipped before instrumentation must not leave the emulator
        # pointing at the audit proxy.
        import contextlib
        calls = {"uninstalled": [], "cleared": 0}
        with contextlib.ExitStack() as stack:
            for p_ in self._run_mocks(calls):
                stack.enter_context(p_)
            # applied after the base patches so the install fails
            stack.enter_context(mock.patch.object(DEV, "pkg_installed", return_value=False))
            stack.enter_context(mock.patch.object(DEV, "install", return_value=False))
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
        self.assertEqual(rc, 1)
        self.assertEqual(calls["cleared"], 1)
        self.assertEqual(calls["uninstalled"], [])

    def test_install_failure_returns_nonzero_and_records_error_in_manifest(self):
        # Single-target install failure returns 1 and records error in run_manifest.json;
        # multi-target install failure still runs remaining targets and skips uninstall
        # for the target that never installed.
        import contextlib
        second = self.p / "test2.apk"
        second.write_bytes(b"")
        calls = {"uninstalled": [], "cleared": 0}
        with contextlib.ExitStack() as stack:
            for p_ in self._run_mocks(calls):
                stack.enter_context(p_)
            stack.enter_context(mock.patch.object(DEV, "pkg_installed", return_value=False))
            stack.enter_context(mock.patch.object(DEV, "install", side_effect=[False, True]))
            rc = D.run([self.apk, second], duration=0, via_proxy=False, cfg=self.cfg)
        self.assertEqual(rc, 1)
        self.assertFalse((self.p / "work" / "test" / "dynamic" / "findings.json").exists())
        self.assertTrue((self.p / "work" / "test2" / "dynamic" / "findings.json").is_file())
        self.assertEqual(calls["uninstalled"], ["com.example.testapp"])

        # Via CLI._run_dynamic_stage, install failure records status='error' in run_manifest.json.
        with contextlib.ExitStack() as stack:
            for p_ in self._run_mocks({"uninstalled": [], "cleared": 0}):
                stack.enter_context(p_)
            stack.enter_context(mock.patch.object(DEV, "pkg_installed", return_value=False))
            stack.enter_context(mock.patch.object(DEV, "install", return_value=False))
            rc_stage, _ = A._run_dynamic_stage(
                D,
                [self.apk],
                pkg=None,
                duration=0,
                opts=None,
                via_proxy=False,
                cfg=C.as_config(self.cfg),
                strict=False,
            )
        self.assertEqual(rc_stage, 1)
        manifest = C.load_run_manifest(self.p / "work" / "test")
        self.assertEqual(manifest["dynamic"]["status"], "error")

    def test_no_proxy_leaves_no_residue(self):
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls):
            rc = D.run([self.apk], duration=0, via_proxy=False, cfg=self.cfg)
        self.assertEqual(rc, 0)
        self.assertEqual(calls["cleared"], 0)
        self.assertEqual(calls["uninstalled"], ["com.example.testapp"])

    def test_proxy_defaults_to_unified_zap_port_8090(self):
        # Default config unifies ZAP API and passive proxy on port 8090.
        calls = {"uninstalled": [], "cleared": 0}
        for cfg in (self.cfg, C.load_config()):
            local_cfg = dict(cfg)
            local_cfg["paths"] = {"work": str(self.p / "work")}
            with self._enter(calls):
                rc = D.run([self.apk], duration=0, via_proxy=True, cfg=local_cfg)
                self.assertEqual(rc, 0)
                self.assertTrue(Z.set_proxy_on_device.called)
                args, kwargs = Z.set_proxy_on_device.call_args
                self.assertEqual(kwargs.get("port", args[-1] if len(args) > 1 else None), 8090)

    def test_proxy_uses_proxy_port_not_api_port(self):
        # When zap.proxy_port is explicitly overridden separately from zap.port,
        # dynamic --proxy must target zap.proxy_port, not the API port.
        calls = {"uninstalled": [], "cleared": 0}
        cfg = dict(self.cfg, zap={"port": 8090, "proxy_port": 8085})
        with self._enter(calls):
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=cfg)
            self.assertEqual(rc, 0)
            self.assertTrue(Z.set_proxy_on_device.called)
            args, kwargs = Z.set_proxy_on_device.call_args
            self.assertEqual(kwargs.get("port", args[-1] if len(args) > 1 else None), 8085)

    def test_zap_start_and_dynamic_proxy_target_same_port_across_configs(self):
        # Under default config, zap.port-only override, and explicit zap.proxy_port
        # override, zap.start() and dynamic --proxy must target the exact same proxy port.
        cases = [
            ("default", C.load_config(), 8090, 8090),
            ("port_only_override", {"paths": {"work": str(self.p / "work")}, "zap": {"port": 9090}}, 9090, 9090),
            ("split_proxy_override", {"paths": {"work": str(self.p / "work")}, "zap": {"port": 9090, "proxy_port": 9091}}, 9090, 9091),
        ]
        for name, base_cfg, expected_api, expected_proxy in cases:
            with self.subTest(case=name):
                cfg = dict(base_cfg)
                cfg["paths"] = {"work": str(self.p / "work")}
                cfg["tools"] = {"zap_sh": "/bin/zap.sh"}
                cmd_run = []
                props_written = {}

                class FakePath:
                    def exists(self):
                        return True

                    def __str__(self):
                        return "/bin/zap.sh"

                class FakeResp:
                    def __init__(self, status_code=200, text='{"version":"2.17.0"}', data=None):
                        self.status_code = status_code
                        self.text = text
                        self._data = data if data is not None else {}

                    def json(self):
                        return self._data

                get_calls = {"version": 0}

                def fake_get(url, params=None, timeout=None):
                    if url.endswith("/core/view/version/"):
                        get_calls["version"] += 1
                        if get_calls["version"] == 1:
                            raise ConnectionError("not yet running")
                        return FakeResp(200, '{"version":"2.17.0"}')
                    if url.endswith("/network/view/getLocalServers/"):
                        servers = (
                            [{"address": "127.0.0.1", "port": expected_proxy, "proxy": True, "api": False, "enabled": True}]
                            if expected_proxy != expected_api else []
                        )
                        return FakeResp(200, data={"getLocalServers": servers})
                    return FakeResp(200, data={})

                def fake_popen(cmd, **kwargs):
                    cmd_run.append(cmd)
                    props_written["text"] = Z.config_file().read_text()
                    return mock.MagicMock()

                reach_calls = {"n": 0}

                def fake_reach(host=None, port=None, **kwargs):
                    reach_calls["n"] += 1
                    # First probe happens before Popen when expected_proxy != expected_api.
                    if expected_proxy != expected_api and reach_calls["n"] == 1:
                        return False
                    return True

                calls = {"uninstalled": [], "cleared": 0}
                with tempfile.TemporaryDirectory() as ztd, \
                     mock.patch.object(C, "ROOT", Path(ztd)), \
                     mock.patch.object(Z, "Path", return_value=FakePath()), \
                     mock.patch("subprocess.Popen", side_effect=fake_popen), \
                     mock.patch("requests.get", side_effect=fake_get), \
                     mock.patch.object(Z, "is_proxy_reachable", side_effect=fake_reach), \
                     mock.patch("time.sleep", return_value=None):
                    rc_start = Z.start(cfg=cfg)
                    self.assertEqual(rc_start, 0)

                self.assertEqual(len(cmd_run), 1)
                port_idx = cmd_run[0].index("-port") + 1
                self.assertEqual(int(cmd_run[0][port_idx]), expected_api)
                if expected_proxy != expected_api:
                    self.assertIn(f"network.localServers.servers.server(0).port={expected_proxy}", props_written["text"])
                else:
                    self.assertNotIn("network.localServers.servers.server(0)", props_written["text"])

                with self._enter(calls):
                    rc_dyn = D.run([self.apk], duration=0, via_proxy=True, cfg=cfg)
                    self.assertEqual(rc_dyn, 0)
                    args, kwargs = Z.set_proxy_on_device.call_args
                    self.assertEqual(kwargs.get("port", args[-1] if len(args) > 1 else None), expected_proxy)

    def test_unreachable_proxy_warns_and_skips_device_proxy(self):
        calls = {"uninstalled": [], "cleared": 0}
        warnings = []
        with self._enter(calls), \
                mock.patch.object(Z, "is_proxy_reachable", return_value=False), \
                mock.patch.object(C, "warn", side_effect=warnings.append):
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
            self.assertEqual(rc, 0)
            self.assertFalse(Z.set_proxy_on_device.called)
            self.assertFalse(Z.export.called)
        self.assertEqual(calls["cleared"], 0)
        self.assertTrue(any("not reachable" in w for w in warnings), warnings)

    def test_frida_get_device_failure_still_restores_or_clears_proxy(self):
        # If frida.get_device fails after set_proxy_on_device, finally still restores/clears.
        calls = {"uninstalled": [], "cleared": 0}
        broken_frida = mock.MagicMock()
        broken_frida.get_device.side_effect = RuntimeError("frida device disappeared")

        with self._enter(calls), \
                mock.patch.dict(sys.modules, {"frida": broken_frida}):
            with self.assertRaises(RuntimeError):
                D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
            self.assertTrue(Z.set_proxy_on_device.called)
        self.assertEqual(calls["cleared"], 1)

        # When a prior device http_proxy existed, restore it instead of clearing.
        adb_puts = []

        def fake_adb_existing(*args, **kwargs):
            if "get" in args and "http_proxy" in args:
                return CompletedProcess(list(args), 0, "10.0.2.2:8888\n", "")
            if "put" in args and "http_proxy" in args:
                adb_puts.append(args)
            return CompletedProcess(list(args), 0, "", "")

        calls2 = {"uninstalled": [], "cleared": 0}
        with self._enter(calls2), \
                mock.patch.object(DEV, "adb", side_effect=fake_adb_existing), \
                mock.patch.dict(sys.modules, {"frida": broken_frida}):
            with self.assertRaises(RuntimeError):
                D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
            self.assertTrue(Z.set_proxy_on_device.called)
        self.assertEqual(calls2["cleared"], 0)
        self.assertTrue(any("10.0.2.2:8888" in a for a in adb_puts), adb_puts)

    def test_empty_apks_does_not_touch_device_proxy(self):
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls):
            rc = D.run([], duration=0, via_proxy=True, cfg=self.cfg)
            self.assertEqual(rc, 1)
            self.assertFalse(Z.set_proxy_on_device.called)
        self.assertEqual(calls["cleared"], 0)

    def test_unreadable_prior_proxy_skips_modifying_device_proxy(self):
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls), \
                mock.patch.object(Z, "get_proxy_on_device", return_value=None), \
                mock.patch.object(Z, "restore_proxy_on_device") as mock_restore, \
                mock.patch.object(C, "warn") as mock_warn:
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
            self.assertEqual(rc, 0)
            self.assertFalse(Z.set_proxy_on_device.called)
            mock_restore.assert_not_called()
            self.assertTrue(any("could not read existing device http_proxy" in str(a) for call in mock_warn.call_args_list for a in call[0]))
        self.assertEqual(calls["cleared"], 0)

    def test_failed_set_proxy_restores_prior_proxy_and_skips_proxy(self):
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls), \
                mock.patch.object(Z, "get_proxy_on_device", return_value="10.0.2.2:8888"), \
                mock.patch.object(Z, "set_proxy_on_device", return_value=False), \
                mock.patch.object(Z, "restore_proxy_on_device", return_value=True) as mock_restore:
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
            self.assertEqual(rc, 0)
            mock_restore.assert_called_once_with("emulator-5554", "10.0.2.2:8888")
        self.assertEqual(calls["cleared"], 0)

    def test_unpersistable_events_fail_the_stage(self):
        # If nothing can be persisted, the stage must report failure (rc != 0)
        # so the manifest records it as an error rather than a clean run.
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls), \
                mock.patch.object(D, "_persist", side_effect=OSError("disk full")):
            rc = D.run([self.apk], duration=0, via_proxy=False, cfg=self.cfg)
        self.assertEqual(rc, 1)

    def test_partially_persisted_results_fail_the_stage(self):
        # A summary marked partial (findings or observations could not be
        # written) must not be reported as a clean run either.
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls), \
                mock.patch.object(D, "_persist",
                                  return_value={"findings": [], "counts": {},
                                                "skipped_events": 0,
                                                "partial": True}):
            rc = D.run([self.apk], duration=0, via_proxy=False, cfg=self.cfg)
        self.assertEqual(rc, 1)

    def test_skipped_events_do_not_fail_the_stage(self):
        # Graceful skipping of malformed events is not a persistence failure:
        # the run completed, so the stage stays green.
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls), \
                mock.patch.object(D, "_persist",
                                  return_value={"findings": [], "counts": {},
                                                "skipped_events": 1}):
            rc = D.run([self.apk], duration=0, via_proxy=False, cfg=self.cfg)
        self.assertEqual(rc, 0)

    def test_observation_window_is_not_silently_capped(self):
        # A requested duration above the former cap is honoured in full and
        # announced, never truncated without a word.
        calls = {"uninstalled": [], "cleared": 0}
        slept = []
        warns = []
        with self._enter(calls), \
                mock.patch("time.sleep", side_effect=lambda s: slept.append(s)), \
                mock.patch.object(C, "warn", side_effect=lambda msg="": warns.append(msg)):
            D.run([self.apk], duration=2000, via_proxy=False, cfg=self.cfg)
        self.assertIn(2000, slept)
        self.assertNotIn(1800, slept)
        self.assertTrue(any("observation window is 2000s" in w for w in warns))

    def test_default_clears_data_and_no_clear_preserves_session_and_install(self):
        # Default behaviour still calls pm clear and uninstall_after=True;
        # --no-clear (no_clear=True) or dynamic.clear_data=False skips both
        # pm clear and uninstall so logged-in sessions survive across runs.
        calls_default = {"uninstalled": [], "cleared": 0}
        with self._enter(calls_default) as stack:
            m_clear = stack.enter_context(mock.patch.object(DEV, "clear_data"))
            rc = D.run([self.apk], duration=0, via_proxy=False, cfg=self.cfg)
        self.assertEqual(rc, 0)
        m_clear.assert_called_once_with("emulator-5554", "com.example.testapp")
        self.assertEqual(calls_default["uninstalled"], ["com.example.testapp"])

        calls_noclear = {"uninstalled": [], "cleared": 0}
        with self._enter(calls_noclear) as stack:
            m_clear = stack.enter_context(mock.patch.object(DEV, "clear_data"))
            rc = D.run([self.apk], duration=0, via_proxy=False, cfg=self.cfg, no_clear=True)
        self.assertEqual(rc, 0)
        m_clear.assert_not_called()
        self.assertEqual(calls_noclear["uninstalled"], [])
        fdoc = C.read_json(self.p / "work" / "test" / "dynamic" / "findings.json")
        self.assertFalse(fdoc["exercise_coverage"]["clear_data"])

        calls_cfg = {"uninstalled": [], "cleared": 0}
        cfg_keep = dict(self.cfg, dynamic={"uninstall_after": True, "clear_data": False})
        with self._enter(calls_cfg) as stack:
            m_clear = stack.enter_context(mock.patch.object(DEV, "clear_data"))
            rc = D.run([self.apk], duration=0, via_proxy=False, cfg=cfg_keep)
        self.assertEqual(rc, 0)
        m_clear.assert_not_called()
        self.assertEqual(calls_cfg["uninstalled"], [])

    def test_cli_dynamic_and_all_accept_no_clear_and_exercise_flags(self):
        parser = A.build_parser()
        for cmd_prefix in (["dynamic"], ["all", "--with-dynamic"]):
            args_bare = parser.parse_args([*cmd_prefix, "--no-clear", "--exercise"])
            self.assertTrue(args_bare.no_clear)
            self.assertEqual(args_bare.exercise, "full")

            for mode in ("none", "components", "ui", "full"):
                args_mode = parser.parse_args([*cmd_prefix, "--exercise", mode])
                self.assertEqual(args_mode.exercise, mode)

        cfg_file = self.p / "cli_cfg.json"
        C.write_json(cfg_file, {"paths": {"apks": str(self.p), "work": str(self.p / "work"), "reports": str(self.p / "reports")}})
        with mock.patch("lib.dynamic.run", return_value=0) as m_dyn:
            rc = A.main([
                "dynamic", "--config", str(cfg_file), "--apk", str(self.apk),
                "--duration", "5", "--no-clear", "--exercise", "components",
            ])
        self.assertEqual(rc, 0)
        m_dyn.assert_called_once()
        self.assertTrue(m_dyn.call_args.kwargs.get("no_clear"))
        self.assertEqual(m_dyn.call_args.kwargs.get("exercise"), "components")

    def test_dynamic_config_validation_for_clear_data_and_exercise(self):
        cfg = C.load_config()
        self.assertTrue(cfg["dynamic"]["enable_child_gating"])
        self.assertTrue(cfg["dynamic"]["clear_data"])
        self.assertEqual(cfg["dynamic"]["exercise"], "none")
        self.assertEqual(C.validate_config(cfg), [])

        for mode in ("none", "components", "ui", "full"):
            self.assertEqual(C.validate_config({"dynamic": {"exercise": mode, "clear_data": False}}), [])

        with mock.patch.object(C, "warn"):
            warns = C.validate_config({
                "dynamic": {
                    "exercise": "aggressive",
                    "exercise_max_components": 0,
                    "exercise_ui_steps": -1,
                    "exercise_monkey_events": -5,
                }
            })
            upper_warns = C.validate_config({
                "dynamic": {
                    "exercise_max_components": 999,
                    "exercise_ui_steps": 500,
                    "exercise_monkey_events": 1000000,
                }
            })
        self.assertTrue(any("invalid dynamic.exercise" in w for w in warns), warns)
        self.assertTrue(any("dynamic.exercise_max_components" in w for w in warns), warns)
        self.assertTrue(any("dynamic.exercise_ui_steps" in w for w in warns), warns)
        self.assertTrue(any("dynamic.exercise_monkey_events" in w for w in warns), warns)
        self.assertTrue(any("exercise_max_components must be at most 200" in w for w in upper_warns), upper_warns)
        self.assertTrue(any("exercise_ui_steps must be at most 100" in w for w in upper_warns), upper_warns)
        self.assertTrue(any("exercise_monkey_events must be at most 500" in w for w in upper_warns), upper_warns)
        self.assertEqual(
            D._positive_bound(999, D.DEFAULT_EXERCISE_MAX_COMPONENTS, minimum=1, maximum=D.MAX_EXERCISE_COMPONENTS),
            D.MAX_EXERCISE_COMPONENTS,
        )
        self.assertEqual(
            D._positive_bound(1000000, D.DEFAULT_EXERCISE_MONKEY_EVENTS, minimum=0, maximum=D.MAX_EXERCISE_MONKEY_EVENTS),
            D.MAX_EXERCISE_MONKEY_EVENTS,
        )

    def test_exerciser_components_launches_activities_deeplinks_and_broadcasts_safely(self):
        pkg = "com.example.testapp"
        wd = self.p / "work" / pkg
        wd.mkdir(parents=True)
        (wd / "apk.path").write_text(str(self.apk), encoding="utf-8")
        C.write_json(wd / "inventory.json", {
            "package": pkg,
            "badging": {"lines": {"launchable-activity": ["name='.MainActivity'"], "targetSdkVersion": ["33"]}},
        })
        C.write_json(wd / "static.json", {
            "package": pkg,
            "manifest": {
                "sdk": {"targetSdkVersion": "33"},
                "permissions_declared": [
                    {"name": f"{pkg}.SIG_PERM", "protectionLevel": "signature"},
                ],
                "components": [
                    {
                        "tag": "activity",
                        "name": ".MainActivity",
                        "exported": True,
                        "exported_attr": "true",
                        "has_filters": True,
                        "intent_filters": [{
                            "actions": ["android.intent.action.MAIN"],
                            "categories": ["android.intent.category.LAUNCHER"],
                            "data_entries": [],
                            "has_data": False,
                        }],
                    },
                    {
                        "tag": "activity",
                        "name": ".ProfileActivity",
                        "exported": True,
                        "exported_attr": "true",
                        "has_filters": False,
                        "intent_filters": [],
                    },
                    {
                        "tag": "activity",
                        "name": ".DisabledActivity",
                        "exported": True,
                        "exported_attr": "true",
                        "enabled": False,
                        "enabled_attr": "false",
                        "intent_filters": [],
                    },
                    {
                        "tag": "activity",
                        "name": ".InternalActivity",
                        "exported": False,
                        "exported_attr": "false",
                        "intent_filters": [],
                    },
                    {
                        "tag": "activity",
                        "name": ".ImplicitSdk33Activity",
                        "exported": True,
                        "exported_attr": None,
                        "has_filters": True,
                        "intent_filters": [{"actions": ["com.example.OPEN"], "categories": [], "data_entries": []}],
                    },
                    {
                        "tag": "activity",
                        "name": ".PermDeniedActivity",
                        "exported": True,
                        "exported_attr": "true",
                        "intent_filters": [],
                    },
                    {
                        "tag": "activity",
                        "name": ".Evil;rm -rf /",
                        "exported": True,
                        "exported_attr": "true",
                        "intent_filters": [],
                    },
                    {
                        "tag": "activity",
                        "name": ".DeepLinkActivity",
                        "exported": True,
                        "exported_attr": "true",
                        "has_filters": True,
                        "intent_filters": [
                            {
                                "actions": ["android.intent.action.VIEW"],
                                "categories": ["android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"],
                                "data_entries": [
                                    {"scheme": "myapp", "host": "open"},
                                    {"pathPrefix": "/item"},
                                    {"scheme": "javascript", "host": "bad"},
                                ],
                                "has_data": True,
                            },
                            {
                                "actions": ["android.intent.action.VIEW"],
                                "categories": ["android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"],
                                "data_entries": [
                                    {"scheme": "https", "host": "app.example.com", "pathPrefix": "/cb"},
                                ],
                                "has_data": True,
                            },
                        ],
                    },
                    {
                        "tag": "receiver",
                        "name": ".SyncReceiver",
                        "exported": True,
                        "exported_attr": "true",
                        "has_filters": True,
                        "intent_filters": [
                            {
                                "actions": [
                                    "com.example.ACTION_SYNC",
                                    "android.intent.action.BOOT_COMPLETED",
                                ],
                                "categories": [],
                                "data_entries": [],
                            }
                        ],
                    },
                    {
                        "tag": "receiver",
                        "name": ".SigProtectedReceiver",
                        "exported": True,
                        "exported_attr": "true",
                        "permission": f"{pkg}.SIG_PERM",
                        "intent_filters": [{"actions": ["com.example.SIG_ACT"], "data_entries": []}],
                    },
                ],
            },
        })

        adb_calls = []

        def fake_adb(*args, **kwargs):
            adb_calls.append(args)
            if "pidof" in args:
                return CompletedProcess(list(args), 0, "4242\n", "")
            if "dumpsys" in args:
                return CompletedProcess(list(args), 0, f"mResumedActivity: ActivityRecord{{1 u0 {pkg}/.MainActivity t1}}\n", "")
            if "am" in args and "start" in args and any("PermDeniedActivity" in str(a) for a in args):
                return CompletedProcess(list(args), 0, "", "java.lang.SecurityException: Permission Denial")
            return CompletedProcess(list(args), 0, "", "")

        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls) as stack:
            stack.enter_context(mock.patch.object(DEV, "adb", side_effect=fake_adb))
            rc = D.run([self.apk], pkg=pkg, duration=0, via_proxy=False, cfg=self.cfg, exercise="components")

        self.assertEqual(rc, 0)
        # Evil shell-injection component must never reach adb
        self.assertFalse(any("Evil" in " ".join(map(str, c)) for c in adb_calls))
        # Protected system broadcast must never be broadcast
        self.assertFalse(any("BOOT_COMPLETED" in " ".join(map(str, c)) for c in adb_calls))
        # Disallowed javascript scheme must never be launched
        self.assertFalse(any("javascript://" in " ".join(map(str, c)) for c in adb_calls))

        joined_cmds = [" ".join(map(str, c)) for c in adb_calls]
        self.assertTrue(any(f"am start -n {pkg}/{pkg}.ProfileActivity" in c for c in joined_cmds))
        self.assertTrue(any("am start -a android.intent.action.VIEW -d myapp://open/item" in c and f"-n {pkg}/{pkg}.DeepLinkActivity" in c for c in joined_cmds))
        self.assertTrue(any("am start -a android.intent.action.VIEW -d https://app.example.com/cb" in c and f"-n {pkg}/{pkg}.DeepLinkActivity" in c for c in joined_cmds))
        self.assertTrue(any(f"am broadcast -a com.example.ACTION_SYNC -n {pkg}/{pkg}.SyncReceiver" in c for c in joined_cmds))

        fdoc = C.read_json(wd / "dynamic" / "findings.json")
        ex_cov = fdoc["exercise_coverage"]
        self.assertEqual(ex_cov["mode"], "components")
        self.assertEqual(ex_cov["source"], "static.json")
        cnt = ex_cov["counts"]
        self.assertEqual(cnt["activities_exercised"], 2)  # ProfileActivity + DeepLinkActivity
        self.assertEqual(cnt["deeplinks_exercised"], 2)   # myapp://open/item + https://app.example.com/cb
        self.assertEqual(cnt["broadcasts_exercised"], 1)  # com.example.ACTION_SYNC
        skip_reasons = {(s["target"], s["reason"]) for s in ex_cov["skipped"]}
        self.assertIn((f"{pkg}.MainActivity", "main_launcher_already_running"), skip_reasons)
        self.assertIn((f"{pkg}.DisabledActivity", "disabled"), skip_reasons)
        self.assertIn((f"{pkg}.InternalActivity", "not_exported"), skip_reasons)
        self.assertIn((f"{pkg}.ImplicitSdk33Activity", "implicit_export_blocked_sdk31"), skip_reasons)
        self.assertIn((f"{pkg}.PermDeniedActivity", "permission_denied"), skip_reasons)
        self.assertIn((f"{pkg}.SigProtectedReceiver", "permission_signature_protected"), skip_reasons)
        self.assertIn((f"{pkg}.SyncReceiver:android.intent.action.BOOT_COMPLETED", "protected_system_action"), skip_reasons)

    def test_exerciser_ui_uiautomator_and_monkey_confined_to_package(self):
        pkg = "com.example.testapp"
        wd = self.p / "work" / pkg
        wd.mkdir(parents=True)
        (wd / "apk.path").write_text(str(self.apk), encoding="utf-8")
        C.write_json(wd / "inventory.json", {
            "package": pkg,
            "badging": {"lines": {"launchable-activity": ["name='.MainActivity'"]}},
        })
        secret_pw = "SuperSecretPassword123!"
        ui_xml = f"""<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node package="com.android.systemui" resource-id="com.android.systemui:id/clock" text="12:00" clickable="true" enabled="true" bounds="[0,0][150,60]" />
  <node package="com.android.settings" resource-id="com.android.settings:id/wifi" text="Wi-Fi" clickable="true" enabled="true" bounds="[10,100][200,180]" />
  <node package="{pkg}" resource-id="{pkg}:id/btn_logout" text="Log out" clickable="true" enabled="true" bounds="[10,200][300,260]" />
  <node package="{pkg}" resource-id="{pkg}:id/et_pass" class="android.widget.EditText" password="true" text="{secret_pw}" clickable="true" enabled="true" bounds="[10,300][300,360]" />
  <node package="{pkg}" resource-id="{pkg}:id/btn_profile" class="android.widget.Button" text="Profile" clickable="true" enabled="true" bounds="[100,400][300,500]" />
</hierarchy>"""

        adb_calls = []
        state = {"tapped_profile": False, "chrome_once": False}

        def fake_adb(*args, **kwargs):
            adb_calls.append(args)
            if "pidof" in args:
                return CompletedProcess(list(args), 0, "4242\n", "")
            if "dumpsys" in args:
                # Right after tapping Profile, simulate an external redirect to Chrome
                if state["tapped_profile"] and not state["chrome_once"]:
                    state["chrome_once"] = True
                    return CompletedProcess(list(args), 0, "topResumedActivity=ActivityRecord{1 u0 com.android.chrome/.Main t2}\n", "")
                return CompletedProcess(list(args), 0, f"topResumedActivity=ActivityRecord{{1 u0 {pkg}/.MainActivity t1}}\n", "")
            if "uiautomator" in args and "dump" in args:
                return CompletedProcess(list(args), 0, "UI hierchary dumped", "")
            if "cat" in args:
                return CompletedProcess(list(args), 0, ui_xml, "")
            if "input" in args and "tap" in args:
                if args[-2:] == ("200", "450"):
                    state["tapped_profile"] = True
                return CompletedProcess(list(args), 0, "", "")
            if "monkey" in args:
                return CompletedProcess(list(args), 0, "Events injected: 10", "")
            return CompletedProcess(list(args), 0, "", "")

        cfg = dict(self.cfg, dynamic={
            "uninstall_after": False,
            "exercise": "ui",
            "exercise_ui_steps": 4,
            "exercise_monkey_events": 10,
        })
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls) as stack:
            stack.enter_context(mock.patch.object(DEV, "adb", side_effect=fake_adb))
            rc = D.run([self.apk], pkg=pkg, duration=0, via_proxy=False, cfg=cfg)

        self.assertEqual(rc, 0)
        tap_cmds = [c for c in adb_calls if "input" in c and "tap" in c]
        # Only password field (masked label) and Profile button belong to pkg and are safe
        self.assertTrue(any(c[-2:] == ("200", "450") for c in tap_cmds))
        # SystemUI (75, 30), Settings (105, 140), and Logout (155, 230) must NEVER be tapped
        for forbidden_xy in (("75", "30"), ("105", "140"), ("155", "230")):
            self.assertFalse(any(c[-2:] == forbidden_xy for c in tap_cmds), f"tapped forbidden {forbidden_xy}")

        # Monkey must be strictly constrained to pkg with syskeys=0 and motion=0
        monkey_cmds = [c for c in adb_calls if "monkey" in c and "--pct-syskeys" in c]
        self.assertEqual(len(monkey_cmds), 1)
        m_str = " ".join(monkey_cmds[0])
        self.assertIn(f"-p {pkg}", m_str)
        self.assertIn("--pct-touch 100", m_str)
        self.assertIn("--pct-appswitch 0", m_str)
        self.assertIn("--pct-syskeys 0", m_str)
        self.assertIn("--pct-motion 0", m_str)
        self.assertIn("--pct-anyevent 0", m_str)
        self.assertIn("--pct-majornav 0", m_str)

        # Temp UI dump must be cleaned up on device
        self.assertTrue(any("rm" in c and D._UIDUMP_DEVICE_PATH in c for c in adb_calls))

        fdoc = C.read_json(wd / "dynamic" / "findings.json")
        self.assertNotIn(secret_pw, json.dumps(fdoc))
        ex_cov = fdoc["exercise_coverage"]
        self.assertEqual(ex_cov["mode"], "ui")
        self.assertGreaterEqual(ex_cov["counts"]["ui_taps"], 1)
        self.assertEqual(ex_cov["counts"]["monkey_events"], 10)
        self.assertGreaterEqual(ex_cov["counts"]["off_package_recoveries"], 1)

    def test_exerciser_respects_component_cap_and_duration_budget(self):
        pkg = "com.example.capped"
        wd = self.p / "work" / pkg
        wd.mkdir(parents=True)
        (wd / "apk.path").write_text(str(self.apk), encoding="utf-8")
        C.write_json(wd / "inventory.json", {"package": pkg})
        C.write_json(wd / "static.json", {
            "package": pkg,
            "manifest": {
                "components": [
                    {"tag": "activity", "name": f".Act{i}", "exported": True, "exported_attr": "true", "intent_filters": []}
                    for i in range(5)
                ],
            },
        })
        plan = D._build_exercise_plan(wd, {"package": pkg}, pkg, max_components=2)
        self.assertEqual(len(plan["activities"]), 2)
        self.assertEqual(sum(1 for s in plan["pre_skipped"] if s["reason"] == "cap_reached"), 3)

        # Also check wall-clock deadline stops execution cleanly
        with mock.patch.object(D.D, "adb") as m_adb, \
             mock.patch("time.monotonic", return_value=1000.0):
            cov = D._exercise_target(
                "emulator-5554", wd, {"package": pkg}, pkg, None,
                mode="components", clear_data=True, cfg=C.as_config(self.cfg),
                deadline=999.0, step_delay=0.0,
            )
        m_adb.assert_not_called()
        self.assertTrue(any(s["reason"] == "duration_budget_reached" for s in cov["skipped"]))

    def test_exerciser_round_robin_cap_deeplink_fallback_and_interactive_deadline(self):
        pkg = "com.example.rr"
        wd = self.p / "work" / pkg
        wd.mkdir(parents=True)
        (wd / "apk.path").write_text(str(self.apk), encoding="utf-8")
        C.write_json(wd / "inventory.json", {"package": pkg})
        # 5 exported activities, 2 deeplinks, 2 broadcasts -> cap=4 must allocate round-robin
        C.write_json(wd / "static.json", {
            "package": pkg,
            "manifest": {
                "components": [
                    {"tag": "activity", "name": f".Act{i}", "exported": True, "exported_attr": "true", "intent_filters": []}
                    for i in range(5)
                ] + [
                    {
                        "tag": "activity",
                        "name": ".DlAct",
                        "exported": True,
                        "exported_attr": "true",
                        "intent_filters": [
                            {"actions": ["android.intent.action.VIEW"], "data_entries": [{"scheme": "myapp", "host": "a", "pathPattern": "/v[0-9]+/item.*"}]},
                            {"actions": ["android.intent.action.VIEW"], "data_entries": [{"scheme": "myapp", "host": "b", "path": "/second"}]},
                        ],
                    },
                    {
                        "tag": "receiver",
                        "name": ".RcOne",
                        "exported": True,
                        "exported_attr": "true",
                        "intent_filters": [{"actions": ["com.example.ONE", "com.example.TWO"], "data_entries": []}],
                    },
                ],
            },
        })
        plan = D._build_exercise_plan(wd, {"package": pkg}, pkg, max_components=4)
        self.assertEqual(len(plan["activities"]), 2)
        self.assertEqual(len(plan["deeplinks"]), 1)
        self.assertEqual(len(plan["broadcasts"]), 1)
        self.assertEqual(plan["deeplinks"][0]["uri"], "myapp://a/v1/itemtest")

        # Fallback manifest["deeplinks"] must filter out non-exported / signature-protected entries
        wd_fb = self.p / "work" / "com.example.fb"
        wd_fb.mkdir(parents=True)
        C.write_json(wd_fb / "static.json", {
            "package": "com.example.fb",
            "manifest": {
                "sdk": {"targetSdkVersion": "33"},
                "permissions_declared": [{"name": "com.example.fb.SIG", "protectionLevel": "signature"}],
                "components": [
                    {"tag": "activity", "name": ".PrivAct", "exported": False, "exported_attr": "false", "intent_filters": []},
                    {"tag": "activity", "name": ".SigAct", "exported": True, "exported_attr": "true", "permission": "com.example.fb.SIG", "intent_filters": []},
                    {"tag": "activity", "name": ".OpenAct", "exported": True, "exported_attr": "true", "intent_filters": []},
                ],
                "deeplinks": [
                    {"component": ".PrivAct", "type": "activity", "scheme": "myapp", "host": "priv"},
                    {"component": ".SigAct", "type": "activity", "scheme": "myapp", "host": "sig"},
                    {"component": ".OpenAct", "type": "activity", "scheme": "myapp", "host": "open"},
                ],
            },
        })
        plan_fb = D._build_exercise_plan(wd_fb, {"package": "com.example.fb"}, "com.example.fb")
        self.assertEqual([d["uri"] for d in plan_fb["deeplinks"]], ["myapp://open"])

        # Interactive TTY mode (duration=None) must pass a bounded deadline to _exercise_target
        class FakeTty:
            def isatty(self):
                return True

        seen_deadlines = []

        def fake_ex(*args, **kwargs):
            seen_deadlines.append(kwargs.get("deadline"))
            return D._empty_exercise_coverage(wd_fb, {}, pkg, mode="components", clear_data=True)

        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls) as stack:
            stack.enter_context(mock.patch.object(sys, "__stdin__", FakeTty()))
            stack.enter_context(mock.patch("builtins.input", return_value=""))
            stack.enter_context(mock.patch.object(D, "_exercise_target", side_effect=fake_ex))
            rc = D.run([self.apk], pkg="com.example.fb", duration=None, via_proxy=False, cfg=self.cfg, exercise="components")
        self.assertEqual(rc, 0)
        self.assertEqual(len(seen_deadlines), 1)
        self.assertIsNotNone(seen_deadlines[0])


class TestInventoryCert(unittest.TestCase):
    """Signer-cert extraction; every tool invocation is mocked so the fast
    suite never shells out to apksigner/keytool."""

    def test_fixture_apk_is_tracked(self):
        # Cheap, tool-free guard: the fixture is tracked in git, so finding it
        # missing means a broken checkout, not a reason to pass vacuously.
        apk_path = ROOT / "apks" / "sec-fixture-vuln.apk"
        self.assertTrue(apk_path.is_file(), f"tracked fixture APK missing: {apk_path}")

    def test_cert_info_fallback_keytool_with_signing_block(self):
        """keytool fallback: DN parsing plus v2+ detection from the APK Sig
        Block magic bytes."""
        fake_keytool = CompletedProcess(
            args=["keytool", "-printcert", "-jarfile", "synthetic.apk"],
            returncode=0,
            stdout="Owner: CN=SecAudit Fixture, OU=SecAudit\nValid from: 2026\nSHA256: AB:CD\n",
            stderr="",
        )
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "synthetic.apk"
            apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 16 + b"APK Sig Block 42" + b"\x00" * 16)
            with mock.patch("lib.inventory.apksigner_bin", return_value=None), \
                 mock.patch("lib.inventory.keytool_bin", return_value="/bin/keytool"), \
                 mock.patch.object(C, "run", return_value=fake_keytool):
                info = INV._cert_info(apk_path)
        self.assertEqual(info.get("source"), "keytool")
        self.assertIn("CN=SecAudit Fixture", "".join(info.get("signer_dn", [])))
        self.assertIn("v2+ (APK Sig Block)", info.get("schemes", []))
        self.assertFalse(info.get("v1_only"))

    def test_cert_info_falls_back_to_keytool_when_apksigner_fails(self):
        """A non-zero apksigner run must fall through to keytool, not abort."""
        failed_apksigner = CompletedProcess(
            args=["apksigner"], returncode=1, stdout="", stderr="verify failed")
        fake_keytool = CompletedProcess(
            args=["keytool"], returncode=0, stdout="Owner: CN=Fallback\n", stderr="")
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "fallback.apk"
            apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
            with mock.patch("lib.inventory.apksigner_bin", return_value="/bin/apksigner"), \
                 mock.patch("lib.inventory.keytool_bin", return_value="/bin/keytool"), \
                 mock.patch.object(C, "run", side_effect=[failed_apksigner, fake_keytool]) as run_mock:
                info = INV._cert_info(apk_path)
        # Assert on what ran (apksigner first, keytool last) rather than an
        # exact call count, so an added no-op call cannot break the contract.
        commands = [call.args[0] for call in run_mock.call_args_list]
        self.assertGreaterEqual(len(commands), 2)
        self.assertIn("verify", commands[0])
        self.assertIn("-printcert", commands[-1])
        self.assertEqual(info.get("source"), "keytool")
        self.assertIn("CN=Fallback", "".join(info.get("signer_dn", [])))

    def test_cert_info_errors_when_no_signing_tools(self):
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "synthetic.apk"
            apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
            with mock.patch("lib.inventory.apksigner_bin", return_value=None), \
                 mock.patch("lib.inventory.keytool_bin", return_value=None):
                info = INV._cert_info(apk_path)
        self.assertEqual(info.get("error"), "neither apksigner nor keytool found")

    def test_cert_info_parses_apksigner_output(self):
        """apksigner output is parsed without an SDK: every signer, all
        schemes and exactly one 64-hex digest per signer."""
        digest1 = "ab" * 32
        digest2 = "cd" * 32
        fake_apksigner = CompletedProcess(
            args=["apksigner", "verify", "--verbose", "--print-certs", "synthetic.apk"],
            returncode=0,
            stdout=(
                "Signer #1 certificate DN: CN=First Signer, OU=SecAudit\n"
                "Signer #2 certificate DN: CN=Second Signer, OU=SecAudit\n"
                f"Signer #1 certificate SHA-256 digest: {digest1}\n"
                f"Signer #2 certificate SHA-256 digest: {digest2}\n"
                "Verified using v1: true\n"
                "Verified using v2: true\n"
                "Verified using v3: true\n"
            ),
            stderr="",
        )
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "synthetic.apk"
            apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
            with mock.patch("lib.inventory.apksigner_bin", return_value="/bin/apksigner"), \
                 mock.patch.object(C, "run", return_value=fake_apksigner):
                info = INV._cert_info(apk_path)
        self.assertEqual(info.get("source"), "apksigner")
        signers = info.get("signer_dn", [])
        self.assertEqual(signers, ["CN=First Signer, OU=SecAudit", "CN=Second Signer, OU=SecAudit"])
        schemes = " ".join(info.get("schemes", [])).lower()
        for scheme in ("v1", "v2", "v3"):
            self.assertIn(scheme, schemes)
        self.assertFalse(info.get("v1_only"))
        self.assertEqual(info.get("sha256_cert"), digest1)

    def test_cert_info_truncated_digest_is_not_recorded(self):
        """A digest that is not exactly 64 hex characters - shorter or longer -
        is malformed tool output and must not be recorded."""
        for bad_digest in ("0123456789abcdef", "ab" * 33):
            fake_apksigner = CompletedProcess(
                args=["apksigner"],
                returncode=0,
                stdout=(
                    "Signer #1 certificate DN: CN=Malformed\n"
                    f"Signer #1 certificate SHA-256 digest: {bad_digest}\n"
                    "Verified using v1: true\n"
                ),
                stderr="",
            )
            with tempfile.TemporaryDirectory() as td:
                apk_path = Path(td) / "malformed.apk"
                apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
                with mock.patch("lib.inventory.apksigner_bin", return_value="/bin/apksigner"), \
                     mock.patch.object(C, "run", return_value=fake_apksigner):
                    info = INV._cert_info(apk_path)
            self.assertEqual(info.get("source"), "apksigner")
            self.assertEqual(info.get("sha256_cert"), "", bad_digest)

    def test_cert_info_apksigner_digest_is_normalized_to_lowercase(self):
        """Both backends record the digest in the same canonical form, so an
        uppercase-emitting apksigner cannot diverge from the keytool path."""
        fake_apksigner = CompletedProcess(
            args=["apksigner"],
            returncode=0,
            stdout=(
                "Signer #1 certificate DN: CN=Upper\n"
                "Signer #1 certificate SHA-256 digest: " + "AB" * 32 + "\n"
                "Verified using v1: true\n"
            ),
            stderr="",
        )
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "upper.apk"
            apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
            with mock.patch("lib.inventory.apksigner_bin", return_value="/bin/apksigner"), \
                 mock.patch.object(C, "run", return_value=fake_apksigner):
                info = INV._cert_info(apk_path)
        self.assertEqual(info.get("source"), "apksigner")
        self.assertEqual(info.get("sha256_cert"), "ab" * 32)

    def test_cert_info_keytool_digest_is_normalized_and_validated(self):
        """keytool digests are colon-separated hex; the separators are
        stripped and the result must be exactly 64 hex characters."""
        groups = ":".join("AB" for _ in range(32))
        fake_keytool = CompletedProcess(
            args=["keytool"], returncode=0,
            stdout=f"Owner: CN=Keytool\nSHA256: {groups}\n", stderr="")
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "keytool.apk"
            apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
            with mock.patch("lib.inventory.apksigner_bin", return_value=None), \
                 mock.patch("lib.inventory.keytool_bin", return_value="/bin/keytool"), \
                 mock.patch.object(C, "run", return_value=fake_keytool):
                info = INV._cert_info(apk_path)
        self.assertEqual(info.get("source"), "keytool")
        self.assertEqual(info.get("sha256_cert"), "ab" * 32)

    def test_cert_info_keytool_short_digest_is_not_recorded(self):
        fake_keytool = CompletedProcess(
            args=["keytool"], returncode=0,
            stdout="Owner: CN=Keytool\nSHA256: AB:CD\n", stderr="")
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "keytool.apk"
            apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
            with mock.patch("lib.inventory.apksigner_bin", return_value=None), \
                 mock.patch("lib.inventory.keytool_bin", return_value="/bin/keytool"), \
                 mock.patch.object(C, "run", return_value=fake_keytool):
                info = INV._cert_info(apk_path)
        self.assertEqual(info.get("source"), "keytool")
        self.assertEqual(info.get("sha256_cert"), "")

    def test_cert_info_v1_only_when_no_signing_block(self):
        """keytool fallback without the APK Sig Block magic reports v1-only;
        the apksigner path never inspects the magic bytes, so this must go
        through keytool."""
        fake_keytool = CompletedProcess(
            args=["keytool"], returncode=0,
            stdout="Owner: CN=Legacy\nValid from: 2026\nSHA256: AB:CD\n", stderr="")
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "legacy.apk"
            apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
            with mock.patch("lib.inventory.apksigner_bin", return_value=None), \
                 mock.patch("lib.inventory.keytool_bin", return_value="/bin/keytool"), \
                 mock.patch.object(C, "run", return_value=fake_keytool):
                info = INV._cert_info(apk_path)
        self.assertEqual(info.get("source"), "keytool")
        self.assertTrue(info.get("v1_only"))
        self.assertEqual(info.get("schemes"), ["v1 (JAR)"])

    def test_keytool_fallback_chunk_straddle(self):
        magic = b"APK Sig Block 42"
        offset = 65536 - 8
        payload = b"X" * offset + magic + b"Y" * 1000

        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "straddle.apk"
            apk_path.write_bytes(payload)

            fake_keytool = CompletedProcess(
                args=["keytool"],
                returncode=0,
                stdout="Owner: CN=Test\nValid from: 2026\nSHA256: AA:BB:CC\n",
                stderr="",
            )

            with mock.patch("lib.inventory.apksigner_bin", return_value=None), \
                 mock.patch("lib.inventory.keytool_bin", return_value="/bin/keytool"), \
                 mock.patch.object(C, "run", return_value=fake_keytool):
                info = INV._cert_info(apk_path)
                self.assertFalse(info.get("v1_only"))
                self.assertIn("v2+ (APK Sig Block)", info.get("schemes", []))


class TestBadgingScalarParsing(unittest.TestCase):
    def test_sdk_version_scalars_are_unquoted(self):
        """aapt emits quoted scalals (targetSdkVersion:'34'); static.py int()s
        them, so the quotes must be stripped while name='...' lines stay
        verbatim for the regex consumers."""
        parsed = INV._parse_badging(
            "package: name='com.example' versionCode='7'\n"
            "targetSdkVersion:'34'\n"
            "sdkVersion:'21'\n"
            "uses-permission: name='android.permission.INTERNET'\n"
        )
        self.assertEqual(parsed["lines"]["targetSdkVersion"], ["34"])
        self.assertEqual(parsed["lines"]["sdkVersion"], ["21"])
        self.assertEqual(int(parsed["lines"]["targetSdkVersion"][0]), 34)
        self.assertIn("name='com.example'", parsed["lines"]["package"][0])
        self.assertEqual(parsed["lines"]["uses-permission"],
                         ["name='android.permission.INTERNET'"])


class TestManifestParsing(unittest.TestCase):
    def test_parse_manifest(self):
        manifest_path = ROOT / "audit" / "fixtures" / "AndroidManifest.xml"
        if manifest_path.exists():
            data = S.parse_manifest(manifest_path)
            self.assertFalse(data.get("unparsed"))
            self.assertEqual(data.get("flags", {}).get("debuggable"), "true")
            self.assertEqual(data.get("flags", {}).get("allowBackup"), "true")
            self.assertEqual(data.get("flags", {}).get("usesCleartextTraffic"), "true")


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


class TestZapCommandLine(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_parser_accepts_start_and_export(self):
        parser = A.build_parser()
        self.assertEqual(parser.parse_args(["zap", "start"]).zap_action, "start")
        args = parser.parse_args(["zap", "export", "--out", "/tmp/zap"])
        self.assertEqual(args.zap_action, "export")
        self.assertEqual(args.out, "/tmp/zap")

    def test_cli_ignores_the_zap_dispatch_token(self):
        with mock.patch.object(Z, "start", return_value=7) as start:
            self.assertEqual(A.main(["zap", "start"]), 7)
            start.assert_called_once()

    def test_cli_export_uses_optional_directory(self):
        with mock.patch.object(Z, "export", return_value=True) as export:
            self.assertEqual(A.main(["zap", "export", "--out", "/tmp/out"]), 0)
            export.assert_called_once_with(Path("/tmp/out"), cfg=mock.ANY)

    def test_passive_mode_is_not_sent_to_zap(self):
        C.CONFIG = {"zap": {"mode": "passive"}}
        self.assertEqual(Z._configured_mode(), "safe")
        C.CONFIG = {"zap": {"mode": "attack"}}
        self.assertEqual(Z._configured_mode(), "safe")
        C.CONFIG = {"zap": {"mode": "safe"}}
        self.assertEqual(Z._configured_mode(), "safe")

    def test_config_passive_sends_a_valid_zap_mode(self):
        calls = []

        class Response:
            status_code = 200

            def json(self):
                return {}

        def fake_get(url, params=None, timeout=None):
            calls.append((url, params or {}))
            return Response()

        C.CONFIG = {"zap": {"host": "127.0.0.1", "port": 8090,
                            "api_key": "x", "mode": "passive"}}
        with mock.patch("requests.get", fake_get):
            Z.config_passive()
        mode_calls = [p for url, p in calls if url.endswith("/core/action/setMode/")]
        self.assertEqual(mode_calls[0]["mode"], "safe")

    def test_config_passive_disables_scan_only_in_scope(self):
        calls = []

        class Response:
            status_code = 200

            def json(self):
                return {}

        def fake_get(url, params=None, timeout=None):
            calls.append((url, params or {}))
            return Response()

        C.CONFIG = {"zap": {"host": "127.0.0.1", "port": 8090,
                            "api_key": "x", "mode": "safe"}}
        with mock.patch("requests.get", fake_get):
            Z.config_passive()
        scope_calls = [p for url, p in calls
                       if url.endswith("/pscan/action/setScanOnlyInScope/")]
        self.assertEqual(len(scope_calls), 1)
        self.assertEqual(scope_calls[0]["enabled"], "false")

    def test_start_uses_env_api_key_when_configured(self):
        cmd_run = []

        def fake_popen(cmd, **kwargs):
            cmd_run.append(cmd)
            class P: pass
            return P()

        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        C.CONFIG = {"tools": {"zap_sh": "/bin/zap.sh"},
                    "zap": {"port": 8090, "api_key_env": "ZAP_TEST_KEY"}}
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(C, "ROOT", Path(td)), \
             mock.patch("subprocess.Popen", fake_popen), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=Exception("not running")), \
             mock.patch("time.sleep", return_value=None), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            Z.start()
            self.assertTrue(cmd_run)
            self.assertIn("-configfile", cmd_run[0])
            props = Z.config_file().read_text()
        self.assertIn("api.key=secret_zap_token", props)
        self.assertIn("api.disablekey=false", props)

    def test_start_without_key_generates_ephemeral_token_and_loopback_bind(self):
        cmd_run = []

        def fake_popen(cmd, **kwargs):
            cmd_run.append(cmd)
            class P: pass
            return P()

        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        C.CONFIG = {"tools": {"zap_sh": "/bin/zap.sh"},
                    "zap": {"port": 8090, "api_key_env": "ZAP_TEST_MISSING"}}
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(C, "ROOT", Path(td)), \
             mock.patch.object(Z, "_EPHEMERAL_KEY", ""), \
             mock.patch("subprocess.Popen", fake_popen), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=Exception("not running")), \
             mock.patch("time.sleep", return_value=None), \
             mock.patch.dict(os.environ, {}, clear=True):
            Z.start()
            self.assertTrue(cmd_run)
            cmd = cmd_run[0]
            self.assertIn("-configfile", cmd)
            props = Z.config_file().read_text()
        self.assertIn("127\\.0\\.0\\.1|::1|localhost", props)
        self.assertIn("api.addrs.addr.regex=true", props)
        self.assertIn("api.disablekey=false", props)
        key_lines = [l for l in props.splitlines() if l.startswith("api.key=")]
        self.assertEqual(len(key_lines), 1)
        self.assertEqual(len(key_lines[0].split("=", 1)[1]), 32)

    def test_start_with_invalid_key_containing_newline_aborts(self):
        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        C.CONFIG = {"tools": {"zap_sh": "/bin/zap.sh"},
                    "zap": {"port": 8090, "api_key_env": "ZAP_TEST_BAD_KEY"}}
        with mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=Exception("not running")), \
             mock.patch.dict(os.environ, {"ZAP_TEST_BAD_KEY": "injected\napi.addrs.addr.name=.*"}):
            with self.assertRaises((SystemExit, C.StageUnavailable)):
                Z.start()

    def test_start_with_custom_proxy_port_configures_secondary_listener(self):
        cmd_run = []
        props_seen = []

        def fake_popen(cmd, **kwargs):
            cmd_run.append(cmd)
            props_seen.append(Z.config_file().read_text())
            return mock.MagicMock()

        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        class FakeResp:
            def __init__(self, status_code=200, text='{"version":"2.17.0"}', data=None):
                self.status_code = status_code
                self.text = text
                self._data = data if data is not None else {}

            def json(self):
                return self._data

        calls = {"ver": 0}

        def fake_get(url, params=None, timeout=None):
            if url.endswith("/core/view/version/"):
                calls["ver"] += 1
                if calls["ver"] == 1:
                    raise ConnectionError("not running")
                return FakeResp(200, '{"version":"2.17.0"}')
            if url.endswith("/network/view/getLocalServers/"):
                return FakeResp(200, data={"getLocalServers": [
                    {"address": "127.0.0.1", "port": 8085, "proxy": True, "api": False, "enabled": True}
                ]})
            return FakeResp(200, data={})

        reach_seq = iter([False, True])
        C.CONFIG = {
            "tools": {"zap_sh": "/bin/zap.sh"},
            "zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8085, "api_key_env": "ZAP_TEST_KEY"},
        }
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(C, "ROOT", Path(td)), \
             mock.patch("subprocess.Popen", fake_popen), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=fake_get), \
             mock.patch.object(Z, "is_proxy_reachable", side_effect=lambda *a, **k: next(reach_seq)), \
             mock.patch("time.sleep", return_value=None), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            rc = Z.start()
        self.assertEqual(rc, 0)
        self.assertEqual(len(cmd_run), 1)
        self.assertIn("-host", cmd_run[0])
        self.assertEqual(cmd_run[0][cmd_run[0].index("-port") + 1], "8090")
        props = props_seen[0]
        self.assertIn("network.localServers.servers.server(0).address=127.0.0.1", props)
        self.assertIn("network.localServers.servers.server(0).port=8085", props)
        self.assertIn("network.localServers.servers.server(0).proxy=true", props)
        self.assertIn("network.localServers.servers.server(0).api=false", props)
        self.assertIn("network.localServers.servers.server(0).enabled=true", props)

    def test_start_reusing_running_zap_adds_missing_proxy_listener(self):
        api_calls = []

        class FakeResp:
            def __init__(self, status_code=200, text='{"version":"2.17.0"}', data=None):
                self.status_code = status_code
                self.text = text
                self._data = data if data is not None else {}

            def json(self):
                return self._data

        def fake_get(url, params=None, timeout=None):
            api_calls.append((url, params or {}))
            if url.endswith("/core/view/version/"):
                return FakeResp(200, '{"version":"2.17.0"}')
            if url.endswith("/network/view/getLocalServers/"):
                return FakeResp(200, data={"getLocalServers": []})
            if url.endswith("/network/action/addLocalServer/"):
                return FakeResp(200, data={"Result": "OK"})
            return FakeResp(200, data={})

        C.CONFIG = {
            "tools": {"zap_sh": "/bin/zap.sh"},
            "zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8085, "api_key_env": "ZAP_TEST_KEY"},
        }
        with mock.patch("subprocess.Popen") as mock_popen, \
             mock.patch("requests.get", side_effect=fake_get), \
             mock.patch.object(Z, "is_proxy_reachable", return_value=True), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            rc = Z.start()
        self.assertEqual(rc, 0)
        mock_popen.assert_not_called()
        add_calls = [p for u, p in api_calls if u.endswith("/network/action/addLocalServer/")]
        self.assertEqual(len(add_calls), 1)
        self.assertEqual(add_calls[0]["address"], "127.0.0.1")
        self.assertEqual(add_calls[0]["port"], "8085")
        self.assertEqual(add_calls[0]["proxy"], "true")
        self.assertEqual(add_calls[0]["api"], "false")

    def test_start_fails_when_proxy_port_already_occupied(self):
        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        warnings = []
        C.CONFIG = {
            "tools": {"zap_sh": "/bin/zap.sh"},
            "zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8085, "api_key_env": "ZAP_TEST_KEY"},
        }
        with mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("subprocess.Popen") as mock_popen, \
             mock.patch("requests.get", side_effect=ConnectionError("not running")), \
             mock.patch.object(Z, "is_proxy_reachable", return_value=True), \
             mock.patch.object(C, "warn", side_effect=warnings.append), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            rc = Z.start()
        self.assertEqual(rc, 1)
        mock_popen.assert_not_called()
        self.assertTrue(any("already in use" in w for w in warnings), warnings)

    def test_start_with_unified_port_does_not_add_secondary_listener(self):
        cmd_run = []
        props_seen = []

        def fake_popen(cmd, **kwargs):
            cmd_run.append(cmd)
            props_seen.append(Z.config_file().read_text())
            return mock.MagicMock()

        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        C.CONFIG = {"tools": {"zap_sh": "/bin/zap.sh"},
                    "zap": {"port": 9090, "api_key_env": "ZAP_TEST_KEY"}}
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(C, "ROOT", Path(td)), \
             mock.patch("subprocess.Popen", fake_popen), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=Exception("not running")), \
             mock.patch("time.sleep", return_value=None), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            Z.start()
        self.assertEqual(cmd_run[0][cmd_run[0].index("-port") + 1], "9090")
        self.assertNotIn("network.localServers.servers.server(0)", props_seen[0])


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


class TestManifestPermissionsAndNetcfg(unittest.TestCase):
    def test_custom_permission_is_extracted_and_flagged(self):
        manifest = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
          package="com.example.test">
  <permission android:name="com.example.NORMAL"
              android:protectionLevel="normal" />
  <permission android:name="com.example.SIGNATURE"
              android:protectionLevel="signature" />
  <uses-permission android:name="android.permission.INTERNET" />
  <uses-permission-sdk-23 android:name="android.permission.CAMERA" />
</manifest>"""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "AndroidManifest.xml"
            path.write_text(manifest)
            data = S.parse_manifest(path)
        self.assertEqual([p["name"] for p in data["permissions_declared"]],
                         ["com.example.NORMAL", "com.example.SIGNATURE"])
        self.assertEqual(data["uses_permissions"],
                         ["android.permission.INTERNET", "android.permission.CAMERA"])
        findings = S.manifest_findings(data, [], None)
        custom = [f for f in findings if f.rule_id == "MANIFEST-CUSTOM-PERM"]
        self.assertEqual(len(custom), 1)
        self.assertIn("com.example.NORMAL", custom[0].evidence)
        self.assertNotIn("com.example.SIGNATURE", custom[0].evidence)

    def test_nested_trust_anchors_are_detected(self):
        issues = S._netcfg_findings(ROOT / "audit" / "fixtures" / "res")
        self.assertTrue(any(i["issue"] == "trusts user-installed CAs" for i in issues))
        self.assertTrue(any("base-config cleartext" in i["issue"] for i in issues))

    def test_rule_metadata_reaches_finding_objects(self):
        finding = S._mk("MANIFEST-CLEARTEXT", "confirmed", "evidence")
        data = finding.as_dict()
        self.assertEqual(data["cwe"], "CWE-319")
        self.assertTrue(data["description"])
        self.assertTrue(data["impact"])
        self.assertTrue(data["remediation"])
        self.assertTrue(data["verify"])


class TestFalsePositiveRepairs(unittest.TestCase):
    """Precision tests for manifest and code rules prone to false positives.

    Each test pins the *silent* case and the *firing* case so a tightened
    pattern cannot silently become a false negative.
    """

    def test_net_trust_all_skips_throwing_trust_manager(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            # Secure: the body throws on validation failure.
            (src / "SecureTm.java").write_text(
                "package com.example;\n"
                "public class SecureTm implements javax.net.ssl.X509TrustManager {\n"
                "    public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) {\n"
                "        if (c == null || c.length == 0) throw new java.security.cert.CertificateException(\"empty\");\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            findings = S.scan_code(src)
            self.assertFalse(any(f.rule_id == "NET-TRUST-ALL" for f in findings),
                             "a throwing checkServerTrusted body is the secure pattern")

            # Vulnerable: the body performs no validation.
            (src / "SecureTm.java").write_text(
                "package com.example;\n"
                "public class SecureTm implements javax.net.ssl.X509TrustManager {\n"
                "    public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) {\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            findings = S.scan_code(src)
            self.assertTrue(any(f.rule_id == "NET-TRUST-ALL" for f in findings),
                            "an empty checkServerTrusted body must still be detected")

    def test_net_trust_all_detects_non_throwing_variants(self):
        # Variants that accept everything without an actual throw statement:
        # each must fire so no trust-all shape is silently skipped.
        vulnerable = {
            "override stub keeps the throws clause verbatim":
                "public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { }",
            "validation failure is swallowed":
                "public void checkServerTrusted(X509Certificate[] c, String a) {\n"
                "    try { validate(c); } catch (java.security.cert.CertificateException e) { log(e); }\n"
                "}",
            "comment mentions the exception but no code throws":
                "public void checkServerTrusted(X509Certificate[] c, String a) { /* TODO: handle CertificateException */ }",
            "return-only body":
                "public void checkServerTrusted(X509Certificate[] c, String a) { return; }",
        }
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            for name, body in vulnerable.items():
                (src / "Tm.java").write_text(body, encoding="utf-8")
                findings = S.scan_code(src)
                self.assertTrue(any(f.rule_id == "NET-TRUST-ALL" for f in findings),
                                f"non-throwing variant must be detected: {name}")

    def test_net_trust_all_neighbour_throw_does_not_mask(self):
        # A throw in the method *after* an empty trust-all body must not
        # suppress the match: the exclusion applies to the body itself.
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "Tm.java").write_text(
                "public void checkServerTrusted(X509Certificate[] c, String a) { }\n"
                "public void reload() { throw new IllegalStateException(\"reset\"); }")
            findings = S.scan_code(src)
            self.assertTrue(any(f.rule_id == "NET-TRUST-ALL" for f in findings),
                            "a neighbouring throw must not mask the empty body")

    def test_net_trust_all_body_window_is_bounded(self):
        # Documented limitation of the bounded body window, pinned so a future
        # change keeps it visible rather than silently altering behaviour.
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            long_vuln = ("public void checkServerTrusted(X509Certificate[] c, String a) { "
                         + "logChain(c); " * 40 + "}")
            (src / "LongTm.java").write_text(long_vuln, encoding="utf-8")
            findings = S.scan_code(src)
            self.assertFalse(any(f.rule_id == "NET-TRUST-ALL" for f in findings),
                             "a body longer than the bounded window is not matched")

    def test_netsec_debug_only_issues_are_gated_on_release(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            (xml_dir / "network_security_config.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<network-security-config>\n'
                '    <debug-overrides>\n'
                '        <trust-anchors>\n'
                '            <certificates src="user" />\n'
                '        </trust-anchors>\n'
                '    </debug-overrides>\n'
                '</network-security-config>\n',
                encoding="utf-8",
            )
            net_issues = S._netcfg_findings(root)
            self.assertTrue(any(n["issue"] == "debug-overrides present" for n in net_issues))
            self.assertTrue(any(n["issue"] == "trusts user-installed CAs" for n in net_issues))

            release_inv = {"cert": {"schemes": ["v2", "v3"], "v1_only": False}}
            self.assertTrue(S.is_release_build({"flags": {"debuggable": "false"}}, release_inv))
            self.assertFalse(S.is_release_build({"flags": {"debuggable": "true"}}, release_inv))
            self.assertFalse(S.is_release_build({"flags": {}}, {"cert": {"schemes": ["v1 (JAR)"], "v1_only": True}}))
            # No inventory available: stay conservative, never claim release.
            self.assertFalse(S.is_release_build({"flags": {"debuggable": "false"}}, None))

            data_release = {
                "flags": {"debuggable": "false"},
                "sdk": {"targetSdkVersion": "35"},
                "components": [],
                "custom_perms": [],
                "uses_permissions": [],
            }
            findings = S.manifest_findings(data_release, net_issues, None, inv=release_inv)
            netsec = [f for f in findings if f.rule_id == "MANIFEST-NETSEC-CFG"]
            self.assertEqual(len(netsec), 1)
            self.assertEqual(netsec[0].severity, "info",
                             "debug-only netsec issues are inert on a release build")

            data_debug = dict(data_release, flags={"debuggable": "true"})
            findings = S.manifest_findings(data_debug, net_issues, None)
            netsec = [f for f in findings if f.rule_id == "MANIFEST-NETSEC-CFG"]
            self.assertEqual(len(netsec), 1)
            self.assertEqual(netsec[0].severity, "high",
                             "debug-only netsec issues are active on a debuggable build")

    def test_netsec_base_config_user_anchor_not_downgraded_on_release(self):
        # A <certificates src="user"/> anchor outside <debug-overrides> is
        # honoured on release builds too, so it must never be downgraded.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            (xml_dir / "network_security_config.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<network-security-config>\n'
                '    <base-config>\n'
                '        <trust-anchors>\n'
                '            <certificates src="system" />\n'
                '            <certificates src="user" />\n'
                '        </trust-anchors>\n'
                '    </base-config>\n'
                '</network-security-config>\n',
                encoding="utf-8",
            )
            net_issues = S._netcfg_findings(root)
            self.assertTrue(any(n["issue"] == "trusts user-installed CAs" and
                                n.get("tag") == "user_trust_anchors" for n in net_issues),
                            "base-config user anchors are not debug-gated")

            data_release = {
                "flags": {"debuggable": "false"},
                "sdk": {"targetSdkVersion": "35"},
                "components": [],
                "custom_perms": [],
                "uses_permissions": [],
            }
            release_inv = {"cert": {"schemes": ["v2", "v3"], "v1_only": False}}
            findings = S.manifest_findings(data_release, net_issues, None, inv=release_inv)
            netsec = [f for f in findings if f.rule_id == "MANIFEST-NETSEC-CFG"]
            self.assertEqual(len(netsec), 1)
            self.assertEqual(netsec[0].severity, "high",
                             "user-added CA trust on a release build stays a high finding")

    def test_is_release_build_matches_whole_scheme_tokens(self):
        janus_inv = {"cert": {"schemes": ["v21-signature"], "v1_only": False}}
        self.assertFalse(S.is_release_build({"flags": {"debuggable": "false"}}, janus_inv),
                         "a scheme name merely containing v2 must not count as modern")
        odd_inv = {"cert": {"schemes": ["v2+ (APK Sig Block)"], "v1_only": False}}
        self.assertTrue(S.is_release_build({"flags": {"debuggable": "false"}}, odd_inv))
        # A scheme value that does not start with a word character must not
        # raise or count as a modern scheme.
        self.assertFalse(S.is_release_build({"flags": {"debuggable": "false"}},
                                            {"cert": {"schemes": ["+v2"], "v1_only": False}}))
        self.assertTrue(S.is_release_build({"flags": {"debuggable": "false"}},
                                           {"cert": {"schemes": [" v3"], "v1_only": False}}))

    def test_export_explicit_pair_emits_one_finding(self):
        data = {
            "flags": {},
            "sdk": {"targetSdkVersion": "31"},
            "components": [{
                "tag": "activity", "name": "com.example.ImplicitActivity",
                "exported": True, "exported_attr": None, "has_filters": True,
            }],
            "custom_perms": [], "uses_permissions": [],
        }
        findings = S.manifest_findings(data, [], None)
        pair = [f for f in findings if f.rule_id in ("MANIFEST-EXPORTED-COMPONENTS", "MANIFEST-EXPLICIT-EXPORT")]
        self.assertEqual(len(pair), 1,
                         "one exported component with an intent-filter and no explicit export yields exactly one finding")
        self.assertEqual(pair[0].rule_id, "MANIFEST-EXPLICIT-EXPORT")

        # An explicitly exported component still appears in the inventory, and
        # the implicit one is reported once by the explicit-export rule.
        data_mixed = {
            "flags": {},
            "sdk": {"targetSdkVersion": "31"},
            "components": [
                {"tag": "activity", "name": "com.example.ImplicitActivity",
                 "exported": True, "exported_attr": None, "has_filters": True},
                {"tag": "service", "name": "com.example.ExplicitService",
                 "exported": True, "exported_attr": "true", "has_filters": False},
            ],
            "custom_perms": [], "uses_permissions": [],
        }
        findings = S.manifest_findings(data_mixed, [], None)
        inv = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-COMPONENTS"]
        self.assertEqual(len(inv), 1)
        self.assertIn("ExplicitService", inv[0].evidence)
        self.assertNotIn("ImplicitActivity", inv[0].evidence)
        exp = [f for f in findings if f.rule_id == "MANIFEST-EXPLICIT-EXPORT"]
        self.assertEqual(len(exp), 1)
        self.assertIn("ImplicitActivity", exp[0].evidence)

    def test_taskaffinity_requires_correlation(self):
        base = {"flags": {}, "components": [], "custom_perms": [], "uses_permissions": []}
        # Correlated signals: custom taskAffinity + singleTask + reparenting.
        data_vuln = dict(base, components=[{
            "tag": "activity", "name": "com.example.Hijack",
            "taskAffinity": "com.example.hijack",
            "launchMode": "singleTask",
            "allowTaskReparenting": "true",
        }])
        findings = S.manifest_findings(data_vuln, [], None)
        taff = [f for f in findings if f.rule_id == "MANIFEST-TASKAFFINITY"]
        self.assertEqual(len(taff), 1)
        self.assertIn("Hijack", taff[0].evidence)

        # Explicit reparenting alone allows another app's task to adopt the
        # activity, so it fires even with the default affinity.
        data_reparent = dict(base, components=[{
            "tag": "activity", "name": "com.example.Reparent",
            "launchMode": "singleTask",
            "allowTaskReparenting": "true",
        }])
        taff = [f for f in S.manifest_findings(data_reparent, [], None)
                if f.rule_id == "MANIFEST-TASKAFFINITY"]
        self.assertEqual(len(taff), 1)
        self.assertIn("Reparent", taff[0].evidence)

        # Plain activities that merely omit the attributes stay silent: the
        # platform default alone is not a defect.
        data_plain = dict(base, components=[{
            "tag": "activity", "name": "com.example.Plain",
            "launchMode": "singleTask",
        }])
        self.assertFalse(any(f.rule_id == "MANIFEST-TASKAFFINITY" for f in S.manifest_findings(data_plain, [], None)))

        # Empty taskAffinity (isolation hardening) without reparenting stays silent.
        data_hardened = dict(base, components=[{
            "tag": "activity", "name": "com.example.Hardened",
            "taskAffinity": "",
            "launchMode": "singleInstance",
        }])
        self.assertFalse(any(f.rule_id == "MANIFEST-TASKAFFINITY" for f in S.manifest_findings(data_hardened, [], None)))


class TestReportScoringAndDeduplication(unittest.TestCase):
    def test_inventory_is_not_a_positive_control(self):
        self.assertNotIn("MANIFEST-EXPORTED-COMPONENTS", R.POSITIVE_IDS)
        self.assertNotIn("MOBSF-COMPONENTS", R.POSITIVE_IDS)

    def test_cross_engine_alias_merges_into_one_finding(self):
        findings = [
            {"rule_id": "CRYPTO-ECB", "severity": "high", "confidence": "likely",
             "evidence": "static evidence", "location": "A.java", "source": "static"},
            {"rule_id": "MOBSF-android_aes_ecb", "severity": "high",
             "confidence": "likely", "evidence": "mobsf evidence",
             "location": "B.java", "source": "mobsf"},
        ]
        merged = R._merge_duplicates(findings)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["rule_id"], "CRYPTO-ECB")
        self.assertEqual(set(merged[0]["sources"]), {"static", "mobsf"})

    def test_duplicate_alias_does_not_reduce_score_twice(self):
        one = [{"rule_id": "CRYPTO-ECB", "severity": "high",
                "confidence": "likely", "evidence": "a", "source": "static"}]
        dup = one + [{"rule_id": "MOBSF-android_aes_ecb", "severity": "high",
                      "confidence": "likely", "evidence": "b", "source": "mobsf"}]
        self.assertEqual(R._score(one)[0], R._score(dup)[0])

    def test_one_critical_finding_is_never_good_or_acceptable(self):
        findings = [{"rule_id": "CRIT-1", "severity": "critical",
                     "confidence": "confirmed", "evidence": "critical issue",
                     "location": "A.java"}]
        score, rating = R._score(findings)
        self.assertIn(rating, ("poor", "critical"))
        self.assertNotIn(rating, ("good", "acceptable"))
        self.assertLessEqual(score, 54)

    def test_two_critical_findings_are_critical(self):
        findings = [{"rule_id": f"CRIT-{i}", "severity": "critical",
                     "confidence": "confirmed", "evidence": f"critical {i}",
                     "location": f"file{i}.java"} for i in range(2)]
        score, rating = R._score(findings)
        self.assertEqual(rating, "critical")
        self.assertLessEqual(score, 29)

    def test_one_hundred_high_findings_are_at_most_poor(self):
        findings = [{"rule_id": f"HIGH-{i}", "severity": "high",
                     "confidence": "confirmed", "evidence": f"high {i}",
                     "location": f"file{i}.java"} for i in range(100)]
        score, rating = R._score(findings)
        self.assertIn(rating, ("poor", "critical"))
        self.assertLessEqual(score, 54)

    def test_zero_critical_low_score_uses_score_qualified_rating(self):
        # The high and medium caps (50 + 25) exhaust the penalty without any
        # critical finding, leaving the weighted score below 30.
        findings = (
            [{"rule_id": f"HIGH-{i}", "severity": "high",
              "confidence": "confirmed", "evidence": f"high {i}",
              "location": f"High{i}.java"} for i in range(100)]
            + [{"rule_id": f"MED-{i}", "severity": "medium",
                "confidence": "confirmed", "evidence": f"medium {i}",
                "location": f"Medium{i}.java"} for i in range(100)]
        )
        score, rating = R._score(findings)
        self.assertLess(score, 30)
        self.assertEqual(rating, "critical (score)")
        self.assertFalse(any(f["severity"] == "critical" for f in findings))

    def test_single_critical_low_score_keeps_plain_critical_rating(self):
        findings = (
            [{"rule_id": "CRIT-1", "severity": "critical",
              "confidence": "confirmed", "evidence": "critical issue",
              "location": "Critical.java"}]
            + [{"rule_id": f"HIGH-{i}", "severity": "high",
                "confidence": "confirmed", "evidence": f"high {i}",
                "location": f"High{i}.java"} for i in range(100)]
            + [{"rule_id": f"MED-{i}", "severity": "medium",
                "confidence": "confirmed", "evidence": f"medium {i}",
                "location": f"Medium{i}.java"} for i in range(100)]
        )
        score, rating = R._score(findings)
        self.assertLess(score, 30)
        self.assertEqual(rating, "critical")

    def test_static_and_dynamic_crypto_ecb_merge_into_one_finding(self):
        findings = [
            {"rule_id": "CRYPTO-ECB", "severity": "high",
             "confidence": "likely", "evidence": "static ECB evidence",
             "location": "Crypto.java:12", "source": "static",
             "locations": [{"file": "Crypto.java", "line": 12}]},
            {"rule_id": "DYN-CRYPTO-ECB", "severity": "high",
             "confidence": "confirmed", "evidence": "runtime ECB evidence",
             "location": "runtime", "source": "dynamic"},
        ]
        merged = R._merge_duplicates(findings)
        self.assertEqual(len(merged), 1)
        finding = merged[0]
        self.assertEqual(finding["rule_id"], "CRYPTO-ECB")
        self.assertEqual(set(finding["sources"]), {"static", "dynamic"})
        self.assertEqual(finding["confidence"], "confirmed")
        self.assertTrue(finding["evidence"])
        self.assertIn("DYN-CRYPTO-ECB", finding["also_reported_as"])
        locations = {l.get("file") for l in finding.get("locations", [])
                     if isinstance(l, dict)}
        self.assertIn("Crypto.java", locations)
        self.assertIn("runtime", locations)

    def test_report_block_renders_impact(self):
        block = R._block({
            "rule_id": "CRYPTO-ECB", "title": "Weak cipher mode",
            "severity": "high", "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely", "evidence": "AES/ECB",
            "impact": "ECB leaks plaintext structure.",
        }, 1)
        self.assertIn("**Impact:**", block)
        self.assertIn("ECB leaks plaintext structure.", block)

    def test_report_block_does_not_shadow_location_with_locations_list(self):
        block = R._block({
            "rule_id": "CRYPTO-ECB", "title": "Weak cipher mode",
            "severity": "high", "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely", "evidence": "AES/ECB",
            "location": "com/example/Crypto.java:42",
            "locations": [{"file": "com/example/Crypto.java", "line": 42, "snippet": "..."}],
        }, 1)
        self.assertIn("- **Location:** `com/example/Crypto.java:42`", block)
        self.assertNotIn("- **Location:** `{'file':", block)

    def test_score_does_not_saturate_on_many_findings(self):
        findings = [
            {"rule_id": f"RULE-{i}", "severity": "high", "confidence": "confirmed",
             "evidence": f"evidence {i}", "location": f"file{i}.java"}
            for i in range(100)
        ]
        score, _ = R._score(findings)
        self.assertGreaterEqual(score, R.SCORE_FLOOR)
        self.assertLessEqual(score, 100)

    def test_report_block_renders_remediation_and_cwe(self):
        block = R._block({
            "rule_id": "MANIFEST-DEBUGGABLE", "title": "Debuggable",
            "severity": "high", "masvs": "MASVS-RESILIENCE-1",
            "confidence": "confirmed", "evidence": "x", "cwe": "CWE-489",
            "remediation": "Build release variants with debuggable=false.",
        }, 1)
        self.assertIn("CWE-489", block)
        self.assertIn("Remediation", block)

    def test_confidence_weighted_scoring_monotonicity(self):
        """Higher confidence findings produce strictly greater risk penalty."""
        base_medium = {"rule_id": "TEST-MED", "severity": "medium",
                       "evidence": "ev", "location": "A.java"}
        score_pot, _ = R._score([{**base_medium, "confidence": "potential"}])
        score_lik, _ = R._score([{**base_medium, "confidence": "likely"}])
        score_conf, _ = R._score([{**base_medium, "confidence": "confirmed"}])

        self.assertGreater(score_pot, score_lik)
        self.assertGreater(score_lik, score_conf)

    def test_potential_critical_finding_does_not_clamp_score(self):
        """Potential findings are heuristic leads and do not trigger severity clamps."""
        findings = [{"rule_id": "CRIT-POTENTIAL", "severity": "critical",
                     "confidence": "potential", "evidence": "heuristic issue",
                     "location": "A.java"}]
        score, rating = R._score(findings)
        self.assertGreater(score, 54)
        self.assertNotIn(rating, ("poor", "critical"))

    def test_likely_or_confirmed_critical_finding_clamps_score(self):
        """Confirmed or likely critical findings trigger the poor severity clamp."""
        likely_findings = [{"rule_id": "CRIT-LIKELY", "severity": "critical",
                            "confidence": "likely", "evidence": "likely issue",
                            "location": "A.java"}]
        score_lik, rating_lik = R._score(likely_findings)
        self.assertLessEqual(score_lik, 54)
        self.assertEqual(rating_lik, "poor")

        conf_findings = [{"rule_id": "CRIT-CONF", "severity": "critical",
                          "confidence": "confirmed", "evidence": "confirmed issue",
                          "location": "A.java"}]
        score_conf, rating_conf = R._score(conf_findings)
        self.assertLessEqual(score_conf, 54)
        self.assertEqual(rating_conf, "poor")

    def test_two_confident_critical_findings_clamp_to_critical_rating(self):
        """Two critical findings with confirmed or likely confidence clamp to critical."""
        findings = [
            {"rule_id": "CRIT-1", "severity": "critical", "confidence": "confirmed",
             "evidence": "issue 1", "location": "A.java"},
            {"rule_id": "CRIT-2", "severity": "critical", "confidence": "likely",
             "evidence": "issue 2", "location": "B.java"},
        ]
        score, rating = R._score(findings)
        self.assertLessEqual(score, 29)
        self.assertEqual(rating, "critical")

    def test_include_potential_flag_reproduces_unweighted_score(self):
        """Passing include_potential weights all bands at 1.0 and includes potential in clamps."""
        findings = [{"rule_id": "CRIT-POTENTIAL", "severity": "critical",
                     "confidence": "potential", "evidence": "heuristic issue",
                     "location": "A.java"}]
        score, rating = R._score(findings, include_potential=True)
        self.assertLessEqual(score, 54)
        self.assertEqual(rating, "poor")

        # Numeric equality with pre-change legacy calculation
        legacy_penalty = 80.0 * (1.0 - math.exp(-(1.0 * 40.0) / 80.0))
        legacy_score = max(5, min(100, round(100 - legacy_penalty)))
        legacy_clamped = min(legacy_score, 54)
        self.assertEqual(score, legacy_clamped)

    def test_confidence_weights_config_override(self):
        """Custom confidence weights configured in report.confidence_weights are respected."""
        base_finding = [{"rule_id": "TEST-LIKELY", "severity": "medium",
                         "confidence": "likely", "evidence": "ev", "location": "A.java"}]
        score_default, _ = R._score(base_finding)

        custom_cfg = {"report": {"confidence_weights": {"confirmed": 1.0, "likely": 0.1, "potential": 0.05}}}
        with mock.patch.dict(C.CONFIG, custom_cfg):
            score_custom, _ = R._score(base_finding)
            # Lighter likely weight means less penalty, resulting in a higher health score
            self.assertGreater(score_custom, score_default)

    def test_active_weights_clamps_out_of_range(self):
        """Out-of-range weights are safely clamped to [0.0, 1.0]."""
        custom_cfg = {"report": {"confidence_weights": {"confirmed": 1.5, "likely": -0.2, "potential": 0.5}}}
        with mock.patch.dict(C.CONFIG, custom_cfg):
            weights = R._active_weights()
            self.assertEqual(weights["confirmed"], 1.0)
            self.assertEqual(weights["likely"], 0.0)
            self.assertEqual(weights["potential"], 0.5)

    def test_min_confidence_filters_lower_confidence_findings(self):
        """Passing min_confidence excludes findings below that confidence threshold from score."""
        findings = [
            {"rule_id": "F-LIKELY", "severity": "medium", "confidence": "likely", "evidence": "e"},
            {"rule_id": "F-POTENTIAL", "severity": "medium", "confidence": "potential", "evidence": "e"},
        ]
        score_all, _ = R._score(findings, min_confidence="potential")
        score_filtered, _ = R._score(findings, min_confidence="likely")
        # Excluding the potential finding produces a higher score (less penalty)
        self.assertGreater(score_filtered, score_all)

    def test_lead_predicate_segregates_potential_leads(self):
        """Positive controls and confirmed/likely findings stay in primary, while potential leads move to triage."""
        self.assertFalse(R._is_lead({"rule_id": "PLAT-ENCRYPTED-SP", "severity": "info", "confidence": "likely"}))
        self.assertFalse(R._is_lead({"rule_id": "PLAT-ENCRYPTED-SP", "severity": "info", "positive": True, "confidence": "confirmed"}))
        # A conditional WebView configuration observation is the weakest vocabulary
        # tier, so it is triaged for the analyst instead of gating as a defect.
        self.assertTrue(R._is_lead({"rule_id": "WEB-JS-ENABLED", "severity": "low", "confidence": "potential"}))
        self.assertFalse(R._is_lead({"rule_id": "MANIFEST-FRAMEWORK", "severity": "info", "confidence": "likely"}))
        # Potential leads (including informational confirmation leads) are segregated into Appendix B
        self.assertTrue(R._is_lead({"rule_id": "CRYPTO-NOIV", "severity": "info", "confidence": "potential"}))
        self.assertTrue(R._is_lead({"rule_id": "MANIFEST-NO-PINNING", "severity": "info", "confidence": "potential"}))
        self.assertTrue(R._is_lead({"rule_id": "MANIFEST-FLAG-SECURE", "severity": "info", "confidence": "potential"}))

    def test_appendix_b_lists_unverified_leads_and_excludes_them_from_primary(self):
        """Report separates confirmed/likely primary findings from unverified potential leads in Appendix B."""
        temp_dir = tempfile.TemporaryDirectory()
        try:
            root = Path(temp_dir.name)
            work = root / "work"
            reports = root / "reports"
            slug_dir = work / "com.example.app"
            slug_dir.mkdir(parents=True)
            reports.mkdir(parents=True)
            apk = root / "app.apk"
            (slug_dir / "apk.path").write_text(str(apk))
            (slug_dir / "inventory.json").write_text(json.dumps({"package": "com.example.app"}))
            static_findings = [
                {"rule_id": "CONF-1", "title": "Confirmed Vulnerability",
                 "severity": "high", "confidence": "confirmed",
                 "evidence": "proven issue", "location": "A.java", "source": "static"},
                {"rule_id": "INFO-1", "title": "Informational Component",
                 "severity": "info", "confidence": "likely",
                 "evidence": "component info", "location": "Manifest.xml", "source": "static"},
                {"rule_id": "LEAD-1", "title": "Potential Heuristic Lead 1",
                 "severity": "medium", "confidence": "potential",
                 "evidence": "heuristic 1", "location": "B.java", "source": "static"},
                {"rule_id": "LEAD-2", "title": "Potential Heuristic Lead 2",
                 "severity": "low", "confidence": "potential",
                 "evidence": "heuristic 2", "location": "C.java", "source": "static"},
            ]
            (slug_dir / "static.json").write_text(json.dumps({"findings": static_findings}))

            with mock.patch.dict(os.environ, {
                "SECAUDIT_WORK_DIR": str(work),
                "SECAUDIT_REPORTS_DIR": str(reports),
            }):
                out_path = R.render_app(apk).path
                self.assertTrue(out_path.exists())
                report_text = out_path.read_text(encoding="utf-8")

                # Header honesty note mentions count of potential leads (byte-faithful to plan)
                self.assertIn("Risk score weights evidence (confirmed 1.0 / likely 0.75 / potential 0.35); 2 potential lead(s) are itemised in Appendix B and cannot gate the build.", report_text)

                # Section 1 severity table contains confirmed defect and lead row
                self.assertIn("| High | 1 |", report_text)
                self.assertIn("| Heuristic leads (Appendix B) | 2 |", report_text)

                # Section 4 contains confirmed and info findings, and excludes potential leads
                findings_section = report_text.split("## 4. Findings")[1].split("## 5. Methodology")[0]
                self.assertIn("Confirmed Vulnerability", findings_section)
                self.assertIn("Informational Component", findings_section)
                self.assertNotIn("Potential Heuristic Lead 1", findings_section)
                self.assertNotIn("Potential Heuristic Lead 2", findings_section)

                # Appendix B section contains both potential leads and correct count
                self.assertIn("## Appendix B — Analyst triage (unverified leads)", report_text)
                appendix_section = report_text.split("## Appendix B — Analyst triage (unverified leads)")[1]
                self.assertIn("**Count:** 2", appendix_section)
                self.assertIn("Potential Heuristic Lead 1", appendix_section)
                self.assertIn("Potential Heuristic Lead 2", appendix_section)
                self.assertNotIn("Confirmed Vulnerability", appendix_section)
                self.assertNotIn("Informational Component", appendix_section)

                # Test rendering with include_potential=True
                out_unweighted = R.render_app(apk, include_potential=True).path
                unweighted_text = out_unweighted.read_text(encoding="utf-8")
                self.assertIn("Risk score unweighted (--include-potential active; potential leads weighted 1.0).", unweighted_text)
                findings_unweighted = unweighted_text.split("## 4. Findings")[1].split("## 5. Methodology")[0]
                self.assertIn("Confirmed Vulnerability", findings_unweighted)
                self.assertIn("Potential Heuristic Lead 1", findings_unweighted)
                self.assertIn("Potential Heuristic Lead 2", findings_unweighted)
                appendix_unweighted = unweighted_text.split("## Appendix B — Analyst triage (unverified leads)")[1]
                self.assertIn("**Count:** 0", appendix_unweighted)
        finally:
            temp_dir.cleanup()


class TestPrivacyHookCollection(unittest.TestCase):
    """The 10_privacy.js events must become honest, scored-worthy findings."""

    def _collect(self, *events):
        return D._collect_keys(list(events))

    def test_clipboard_read_is_medium(self):
        out = self._collect({"hook": "privacy",
                             "data": {"event": "clipboard_read", "items": 1}})
        self.assertEqual(len(out["findings"]), 1)
        finding = out["findings"][0]
        self.assertEqual(finding["rule_id"], "DYN-PRIV-CLIPBOARD")
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["masvs"], "MASVS-PRIVACY-1")
        self.assertEqual(finding["source"], "dynamic")

    def test_clipboard_read_evidence_reports_the_label_length(self):
        # The hook reports the label length, so the evidence must quote that
        # number instead of recomputing one from the (absent) label.
        out = self._collect({"hook": "privacy", "data": {
            "event": "clipboard_read", "items": 3, "label_len": 17,
            "sensitive": True}})
        evidence = out["findings"][0]["evidence"]
        self.assertIn("items=3", evidence)
        self.assertIn("label_len=17", evidence)
        self.assertIn("matched a sensitive keyword", evidence)

    def test_clipboard_read_evidence_reports_the_text_length(self):
        # The plain-text read has no label at all; the text length is the
        # number the hook observed and must not be replaced by a zero.
        out = self._collect({"hook": "privacy", "data": {
            "event": "clipboard_read", "items": 1, "len": 12, "sensitive": True}})
        evidence = out["findings"][0]["evidence"]
        self.assertIn("text_len=12", evidence)
        self.assertNotIn("label_len=0", evidence)
        self.assertIn("matched a sensitive keyword", evidence)

    def test_clipboard_read_evidence_derives_the_length_without_it(self):
        # an event that carries the label instead of the reported length
        # still yields the length rather than a constant zero
        out = self._collect({"hook": "privacy", "data": {
            "event": "clipboard_read", "items": 1, "label": "short"}})
        self.assertIn("label_len=5", out["findings"][0]["evidence"])

    def test_unbound_biometric_gate_is_medium_and_merges_with_static(self):
        out = self._collect({
            "hook": "privacy",
            "data": {"event": "biometric_authenticate", "crypto_object": False,
                     "cls": "android.hardware.biometrics.BiometricPrompt"}})
        finding = out["findings"][0]
        self.assertEqual(finding["rule_id"], "DYN-AUTH-BIOMETRIC")
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["masvs"], "MASVS-AUTH-2")
        self.assertIn("BiometricPrompt", finding["evidence"])
        merged = R._merge_duplicates([
            {"rule_id": "DYN-AUTH-BIOMETRIC", "severity": "medium",
             "confidence": "potential", "evidence": "e", "location": "runtime",
             "source": "dynamic"},
            {"rule_id": "AUTH-BIOMETRIC-NO-CRYPTO", "severity": "high",
             "confidence": "potential", "evidence": "e2", "location": "A.java:1",
             "source": "static"},
        ])
        self.assertEqual(len(merged), 1, "runtime + static observation merge")
        self.assertEqual(merged[0]["severity"], "high")
        self.assertEqual(merged[0]["source"], "dynamic+static")

    def test_crypto_bound_biometric_gate_is_informational(self):
        out = self._collect({
            "hook": "privacy",
            "data": {"event": "biometric_authenticate", "crypto_object": True,
                     "cls": "android.hardware.biometrics.BiometricPrompt"}})
        finding = out["findings"][0]
        self.assertEqual(finding["rule_id"], "DYN-AUTH-BIOMETRIC-BOUND")
        self.assertEqual(finding["severity"], "info")
        self.assertNotIn("DYN-AUTH-BIOMETRIC", R.DEDUPE_ALIASES)

    def test_account_token_is_reported_as_type_not_value(self):
        out = self._collect({
            "hook": "privacy",
            "data": {"event": "account_token", "operation": "blockingGetAuthToken",
                     "account_type": "com.google", "token_type": "oauth2:https://scope"}})
        finding = out["findings"][0]
        self.assertEqual(finding["rule_id"], "DYN-AUTH-TOKEN")
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["masvs"], "MASVS-AUTH-1")
        self.assertIn("com.google", finding["evidence"])
        self.assertIn("oauth2:https://scope", finding["evidence"])

    def test_installed_packages_query_is_info_and_merges_with_static(self):
        out = self._collect({
            "hook": "privacy",
            "data": {"event": "installed_packages_query",
                     "operation": "getInstalledPackages", "count": 218}})
        finding = out["findings"][0]
        self.assertEqual(finding["rule_id"], "DYN-PRIV-PACKAGE-QUERY")
        self.assertEqual(finding["severity"], "info")
        self.assertEqual(finding["masvs"], "MASVS-PRIVACY-2",
                         "the control the static permission rule maps to")
        merged = R._merge_duplicates([
            {"rule_id": "DYN-PRIV-PACKAGE-QUERY", "severity": "info",
             "confidence": "likely", "evidence": "e", "location": "runtime",
             "source": "dynamic"},
            {"rule_id": "PRIV-APP-VISIBILITY", "severity": "medium",
             "confidence": "potential", "evidence": "e2", "location": "A.java:1",
             "source": "static"},
        ])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["rule_id"], "PRIV-APP-VISIBILITY")
        self.assertEqual(merged[0]["severity"], "medium")
        # The manifest-level permission rule is a different control and must
        # not be folded in by this alias.
        self.assertNotIn("MANIFEST-APP-VISIBILITY", R.DEDUPE_ALIASES.values())

    def test_unknown_privacy_event_falls_back_to_informational(self):
        out = self._collect({"hook": "privacy", "data": {"event": "something_new"}})
        self.assertEqual(len(out["findings"]), 1)
        self.assertEqual(out["findings"][0]["severity"], "info")
        self.assertTrue(out["findings"][0]["title"].startswith("Privacy:"))


class TestPrivacyHookScript(unittest.TestCase):
    """The hook file itself must follow the _util.js contract."""

    def setUp(self):
        self.source = (ROOT / "audit" / "frida" / "10_privacy.js").read_text()

    def test_privacy_hook_is_registered_and_configures_both_biometric_overloads(self):
        self.assertIn("__register(function ()", self.source)
        self.assertIn("__send('privacy'", self.source)
        # Both authenticate overloads, so crypto_object is reported accurately.
        self.assertIn("BiometricPrompt$CryptoObject", self.source)
        self.assertIn("crypto_object: !!crypto", self.source)
        self.assertIn("crypto_object: false", self.source)
        # androidx apps use the Jetpack class, not the framework one.
        self.assertIn("androidx.biometric.BiometricPrompt", self.source)

    def test_privacy_hook_retries_until_the_class_is_loaded(self):
        # A bare Java.use() runs before the app has loaded these framework
        # classes and fails silently; the hook must retry and report failure.
        # NOTE: this file deliberately keeps its OWN copy of the retry loop.
        # Delegating it to _util.__install() was measured on a device to
        # silence every hook in the bundle (0 events instead of 51), so the
        # shared helper is used by 01-08 only.  Do not "unify" these.
        self.assertIn("function install(name, attempts, apply)", self.source)
        self.assertIn("hook_unavailable", self.source)
        self.assertIn("setTimeout(function () {", self.source)
        # every hooked call site goes through the retrying install()
        for cls in ("android.content.ClipboardManager",
                    "android.accounts.AccountManager",
                    "android.app.ApplicationPackageManager",
                    "android.hardware.biometrics.BiometricPrompt",
                    "androidx.biometric.BiometricPrompt",
                    "android.hardware.fingerprint.FingerprintManager"):
            self.assertIn(f"install('{cls}'", self.source, cls)

    def test_privacy_hook_preserves_this_inside_safe_callbacks(self):
        # _util.__safe calls fn() with no receiver, so a callback that reads
        # `this` (self.getPrimaryClip()) throws and silently yields null.
        # Every such callback must capture `self` first - this is what the
        # emulator run exposed as items=null / count=null.
        self.assertIn("var self = this", self.source)
        for forbidden in ("__safe(function () { return this.",
                          "__deft(function () { return this."):
            self.assertNotIn(forbidden, self.source, forbidden)
        self.assertIn("function __deft(fn, dflt)", self.source)
        # Java field reads return a Java.Field proxy, not a string.
        self.assertIn("function __val(v)", self.source)
        self.assertIn("__val(account.type)", self.source)

    def test_privacy_hook_never_emits_a_secret_value(self):
        # What a value-leak regression would look like in the hook source:
        # stringifying the account *name*, reading a clip item, reading the
        # clipboard through the wrong receiver, stringifying the token type
        # instead of unwrapping it, or sending the clipboard value verbatim.
        for forbidden in ("String(account.name)", "getPrimaryClip().getItemAt",
                          "String(this.getText())", "authTokenType.toString()",
                          "text: text", "value: text"):
            self.assertNotIn(forbidden, self.source, forbidden)
        self.assertIn("__clip(", self.source)

    def test_privacy_hook_is_listed_in_config_and_dynamic_fallback(self):
        cfg = json.loads((ROOT / "audit" / "config.json").read_text())
        self.assertIn("10_privacy", cfg["frida"]["hooks"])
        # config.json wins; the fallback list keeps behaving when it is absent
        with mock.patch.dict(os.environ, {}, clear=True):
            C.CONFIG = {"frida": {"hooks": ["01_crypto"]}}
            js, loaded = D.load_scripts(["01_crypto", "10_privacy"])
        self.assertIn("10_privacy", loaded)
        self.assertIn("__boot()", js)

    def test_clipboard_read_reports_only_the_label_length(self):
        # The clipboard label is app-chosen text: only its length and a
        # keyword flag may reach the report, never the label itself.
        self.assertIn("label_len: String(label).length", self.source)
        self.assertNotIn("label: __clip(", self.source)
        self.assertNotIn("label: label", self.source)


def _js_call_args(src: str, open_paren: int) -> list[str]:
    """Split a JavaScript call's arguments at bracket depth zero.

    String and template literals are honoured, so a function body containing
    commas or quotes cannot desynchronise the split.
    """
    args: list[str] = []
    cur: list[str] = []
    depth = 0
    quote = None
    i = open_paren
    while i < len(src):
        ch = src[i]
        if quote is not None:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(src):
                cur.append(src[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "'\"`":
            quote = ch
            cur.append(ch)
            i += 1
            continue
        if ch in "([{":
            depth += 1
            if depth > 1:
                cur.append(ch)
            i += 1
            continue
        if ch in ")]}":
            depth -= 1
            if depth == 0:
                args.append("".join(cur).strip())
                return args
            cur.append(ch)
            i += 1
            continue
        if ch == "," and depth == 1:
            args.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    return args


class TestHookSurfaceCoverage(unittest.TestCase):
    """Hook families must observe every overload an app can route through and
    keep the telemetry to lengths, flags and metadata."""

    def setUp(self):
        self.hook_dir = ROOT / "audit" / "frida"

    def test_cipher_init_covers_every_key_and_certificate_overload(self):
        # An app can reach Cipher.init through four key-bearing signatures;
        # hooking a subset leaves the unobserved ones silently unanalysed.
        src = (self.hook_dir / "01_crypto.js").read_text()
        flat = re.sub(r"\s+", " ", src)
        for sig in ("Cipher.init.overload('int', 'java.security.Key')",
                    "Cipher.init.overload('int', 'java.security.Key', 'java.security.SecureRandom')",
                    "Cipher.init.overload('int', 'java.security.Certificate')",
                    "Cipher.init.overload('int', 'java.security.Key', "
                    "'java.security.spec.AlgorithmParameterSpec')"):
            self.assertIn(sig, flat)
        # the SecureRandom is never reported: it changes nothing about the
        # material being protected
        self.assertNotIn("random:", flat)
        self.assertNotIn("secure_random:", flat)
        # UNWRAP_MODE (4) is reported as UNWRAP, not folded into WRAP/DECRYPT
        self.assertIn("function _modeName(m)", flat)
        self.assertIn("'UNWRAP'", flat)
        self.assertNotIn("'WRAP:' + m", flat)
        # the ciphertext itself is never reported: lengths only, and the
        # broken constructor expression that used to pretend otherwise is gone
        self.assertIn("in: 'len ' + input.length,", flat)
        self.assertNotIn("$new(", flat)
        self.assertNotIn(".valueOf ? '' : ''", flat)

    def test_auth_token_hook_covers_every_getauthtoken_overload(self):
        # getAuthToken ships three public overloads (Activity form, boolean
        # notifyAuthFailure form, and the deprecated 5-arg form); an app that
        # uses the background form must not request a token unobserved.
        flat = re.sub(r"\s+", " ", (self.hook_dir / "10_privacy.js").read_text())
        for sig in ("AM.getAuthToken.overload('android.accounts.Account', "
                    "'java.lang.String', 'android.os.Bundle', 'android.app.Activity', "
                    "'android.accounts.AccountManagerCallback', 'android.os.Handler')",
                    "AM.getAuthToken.overload('android.accounts.Account', "
                    "'java.lang.String', 'android.os.Bundle', 'boolean', "
                    "'android.accounts.AccountManagerCallback', 'android.os.Handler')",
                    "AM.getAuthToken.overload('android.accounts.Account', "
                    "'java.lang.String', 'boolean', "
                    "'android.accounts.AccountManagerCallback', 'android.os.Handler')",
                    "AM.blockingGetAuthToken.overload('android.accounts.Account', "
                    "'java.lang.String', 'boolean')"):
            self.assertIn(sig, flat)

    def test_package_enumeration_covers_the_typed_flag_overloads(self):
        # API 33 added the long-valued flag wrappers next to the int forms, so
        # a modern app reaches the typed overload of the very same call.
        flat = re.sub(r"\s+", " ", (self.hook_dir / "10_privacy.js").read_text())
        self.assertIn("PM.getInstalledPackages.overload('int')", flat)
        self.assertIn("PM.getInstalledPackages.overload("
                      "'android.content.pm.PackageManager$PackageInfoFlags')", flat)
        self.assertIn("PM.getInstalledApplications.overload('int')", flat)
        self.assertIn("PM.getInstalledApplications.overload("
                      "'android.content.pm.PackageManager$ApplicationInfoFlags')", flat)
        # the original is invoked once per hook and the count is taken from
        # that result: a second enumeration per observed call would double the
        # work and could report a count that no longer matches the result
        for method in ("getInstalledPackages", "getInstalledApplications"):
            self.assertEqual(
                flat.count(f"var self = this, rv = self.{method}(flags);"), 2, method)
            self.assertNotIn(f"self.{method}(flags).size();", flat)
        self.assertEqual(flat.count("return rv;"), 4)

    def test_component_enumeration_covers_any_app_package(self):
        # The enumeration must not be limited to a shortlist of package
        # first-segments: an app packaged under any other prefix would lose
        # every component hook.
        src = (self.hook_dir / "07_ipc.js").read_text()
        m = re.search(r"var COMPONENT_RE = (/.*/);", src)
        self.assertIsNotNone(m, "the component filter must be a named regex")
        rx = re.compile(m.group(1)[1:-1])
        for cls in ("com.example.app.MainActivity",
                    "de.blinkt.rootcheck.CheckerActivity",
                    "tv.twitch.mobile.StreamReceiver",
                    "uk.co.example.PaymentProvider",
                    "io.getstream.chat.ChannelProvider",
                    "org.apache.cordova.CordovaActivity"):
            self.assertTrue(rx.match(cls), cls)
        for cls in ("com.example.app.MainFragment",
                    "com.example.app.MainActivity$Inner",
                    "com.example.app.MainActivityKt"):
            self.assertFalse(rx.match(cls), cls)

    def test_component_enumeration_skips_platform_and_library_classes(self):
        src = (self.hook_dir / "07_ipc.js").read_text()
        flat = re.sub(r"\s+", " ", src)
        # the shared _util.js prefix list is the single source of framework and
        # library prefixes; a shorter local blocklist would re-admit them
        self.assertIn("_isFrameworkFrame(c)", flat)
        self.assertNotIn("PLATFORM_PREFIXES", src)
        self.assertNotIn("_isPlatformClass", src)
        self.assertNotIn("^(com|net|io|org|me)", src)
        # SDK roots their owners reserve are excluded as well
        self.assertIn("'com.google.'", src)
        self.assertIn("'com.facebook.'", src)
        util = re.sub(r"\s+", " ", (self.hook_dir / "_util.js").read_text())
        m = re.search(r"_FW_FRAME_PREFIXES = \[([^\]]*)\]", util)
        self.assertIsNotNone(m)
        framework = re.findall(r"'([^']+)'", m.group(1))
        for prefix in ("android.", "androidx.", "com.android.", "okhttp3.", "com.squareup.",
                       "retrofit2.", "com.google.gson.", "org.apache.", "org.json.",
                       "org.w3c.", "org.xml.", "junit."):
            self.assertIn(prefix, framework)
        # replay the hook's predicate: app components are kept, framework,
        # library and SDK components are not
        rx = re.compile(re.search(r"var COMPONENT_RE = (/.*/);", src).group(1)[1:-1])
        reserved = ["com.google.", "com.facebook."]

        def is_app_component(cls):
            if any(cls.startswith(p) for p in framework + reserved):
                return False
            return bool(rx.match(cls))

        for cls in ("com.example.app.MainActivity",
                    "de.blinkt.rootcheck.CheckerActivity",
                    "tv.twitch.mobile.StreamReceiver",
                    "uk.co.example.PaymentProvider",
                    "io.getstream.chat.ChannelProvider",
                    # a game engine's main activity ships inside a library-ish
                    # package but is the app's entry point
                    "com.unity3d.player.UnityPlayerActivity"):
            self.assertTrue(is_app_component(cls), cls)
        for cls in ("android.app.Activity",
                    "androidx.activity.ComponentActivity",
                    "com.android.internal.app.AlertActivity",
                    "com.google.android.gms.ads.AdActivity",
                    "com.facebook.FacebookActivity",
                    "okhttp3.internal.component.Service",
                    "org.apache.cordova.CordovaActivity"):
            self.assertFalse(is_app_component(cls), cls)

    def test_intent_data_uri_is_query_stripped(self):
        # The query string of an Intent data URI is where per-request
        # credentials ride; report the path only.
        flat = re.sub(r"\s+", " ", (self.hook_dir / "07_ipc.js").read_text())
        self.assertIn("__clip(__stripQuery(i.getDataString()), 120)", flat)
        self.assertNotIn("__clip(i.getDataString(), 120)", flat)

    def test_non_optional_installs_share_one_retry_budget(self):
        # A class the app loads after the installer ran needs the full retry
        # window; a shorter one drops the hook without a trace.  Optional
        # library probes keep their own small budget: an absent SDK is a clean
        # app, not a coverage gap.
        offenders = []
        for path in sorted(self.hook_dir.glob("*.js")):
            src = path.read_text(errors="replace")
            for m in re.finditer(r"(?:^|[^\w.])(?:__)?install\(", src):
                args = _js_call_args(src, m.end() - 1)
                if len(args) < 3 or not args[0].startswith(("'", '"')):
                    continue  # helper declaration or recursive re-entry
                attempts = args[1].strip()
                if not attempts.isdigit():
                    continue
                if any(a.strip() == "true" for a in args[3:]):
                    continue  # optional probe: absence is the expected answer
                if int(attempts) < 240:
                    offenders.append(f"{path.name}: {args[0]} attempts={attempts}")
        self.assertEqual(offenders, [], "one retry budget for required class hooks")


class TestDynamicPersist(unittest.TestCase):
    def test_persist_writes_every_result_file(self):
        """report.load_findings() reads all three files, so _persist must write
        them (and return the summary) even when there is nothing to report."""
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)
            summary = D._persist(outdir, [])
            for name in ("events.json", "findings.json", "observations.json"):
                self.assertTrue((outdir / name).exists(), name)
            self.assertIn("findings", summary)
            self.assertIn("counts", summary)

    def test_persist_keeps_writing_on_malformed_event(self):
        # A malformed event is skipped but findings.json is still written, and
        # the run is not marked partial: skipping a bad event is graceful, not
        # a persistence failure.
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)
            events = [{"hook": "crypto", "data": {"event": "Cipher.getInstance",
                                                  "transformation": None}}]
            summary = D._persist(outdir, events)
            self.assertTrue((outdir / "findings.json").is_file())
            self.assertTrue((outdir / "observations.json").is_file())
            self.assertEqual(summary.get("skipped_events"), 1)
            self.assertFalse(summary.get("partial"))
            persisted = C.read_json(outdir / "findings.json")
            self.assertNotIn("partial", persisted)
            self.assertEqual(persisted.get("skipped_events"), 1)

    def test_persist_writes_findings_when_persistence_fails(self):
        # Even when _collect_keys raises, findings.json is still written and
        # the summary is marked partial.
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)
            with mock.patch.object(D, "_collect_keys", side_effect=RuntimeError("boom")):
                summary = D._persist(outdir, [])
            self.assertTrue((outdir / "findings.json").is_file())
            self.assertTrue((outdir / "observations.json").is_file())
            self.assertTrue(summary.get("partial"))

    def test_findings_file_carries_partial_flag_when_observations_fail(self):
        # The on-disk findings.json must agree with the returned summary: an
        # observations write failure marks the run partial on disk too.
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)
            with mock.patch.object(D, "collect_observations",
                                   side_effect=RuntimeError("boom")):
                summary = D._persist(outdir, [{"hook": "storage", "data": {"event": "put"}}])
            self.assertTrue(summary.get("partial"))
            persisted = C.read_json(outdir / "findings.json")
            self.assertTrue(persisted.get("partial"))

    def test_findings_file_records_event_loss_when_derivation_fails(self):
        # If findings cannot be derived at all, the summary must not pretend
        # the events were represented: skipped_events accounts for every event.
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)
            events = [{"hook": "storage", "data": {"event": "put"}}]
            with mock.patch.object(D, "_collect_keys", side_effect=RuntimeError("boom")):
                summary = D._persist(outdir, events)
            self.assertEqual(summary.get("skipped_events"), 1)
            persisted = C.read_json(outdir / "findings.json")
            self.assertTrue(persisted.get("partial"))
            self.assertEqual(persisted.get("skipped_events"), 1)


class TestDynamicFindings(unittest.TestCase):
    def test_confidence_is_not_hardcoded_confirmed(self):
        events = [
            {"hook": "crypto", "data": {"event": "Cipher.init",
                                        "fromKeystore": False, "key": "AES"}},
            {"hook": "network", "data": {"event": "URL",
                                         "url": "http://example.test",
                                         "cleartext": True}},
        ]
        by_rule = {f["rule_id"]: f for f in D._collect_keys(events)["findings"]}
        self.assertEqual(by_rule["DYN-CRYPTO-KEYSTORE"]["confidence"], "potential")
        self.assertEqual(by_rule["DYN-NET-CLEARTEXT"]["confidence"], "confirmed")

    def test_rejected_baseline_trust_check_is_not_high(self):
        events = [{"hook": "ssl", "data": {
            "event": "checkServerTrusted", "outcome": "rejected",
            "trust_manager": "com.android.org.conscrypt.TrustManagerImpl",
            "chain_len": 1, "subject": "CN=test",
        }}]
        finding = D._collect_keys(events)["findings"][0]
        self.assertEqual(finding["severity"], "info")
        self.assertNotEqual(finding["title"], "Server certificate accepted")

    def test_webview_ssl_proceed_is_critical(self):
        events = [{"hook": "ssl", "data": {"event": "SslErrorHandler.proceed"}}]
        finding = D._collect_keys(events)["findings"][0]
        self.assertEqual(finding["severity"], "critical")
        self.assertEqual(finding["rule_id"], "DYN-WEB-SSL")

    def test_unpin_event_from_emulator_hook_is_high(self):
        events = [{"hook": "emulator", "data": {
            "event": "unpin_accept", "chain_len": 2, "auth": None,
        }}]
        findings = D._collect_keys(events)["findings"]
        unpin = [f for f in findings if f["rule_id"] == "DYN-SSL-UNPIN"]
        self.assertEqual(len(unpin), 1)
        self.assertEqual(unpin[0]["severity"], "high")
        self.assertEqual(unpin[0]["confidence"], "confirmed")

    def test_unpin_event_from_ssl_channel_is_high(self):
        # unpin_accept with no verdict is a permissive bypass: high.
        events = [{"hook": "ssl", "data": {"event": "unpin_accept"}}]
        finding = D._collect_keys(events)["findings"][0]
        self.assertEqual(finding["rule_id"], "DYN-SSL-UNPIN")
        self.assertEqual(finding["severity"], "high")

    def test_unpin_hostname_without_permissive_verdict_is_observation(self):
        # A hostname-verifier hook that is not demonstrably permissive is an
        # info observation, not a high severity bypass.
        events = [{"hook": "ssl", "data": {"event": "unpin_hostname"}}]
        finding = D._collect_keys(events)["findings"][0]
        self.assertEqual(finding["rule_id"], "DYN-SSL-OBS")
        self.assertEqual(finding["severity"], "info")

    def test_unpin_hostname_with_permissive_verdict_is_high(self):
        events = [{"hook": "ssl", "data": {"event": "unpin_hostname",
                                           "verdict": True, "outcome": "accepted"}}]
        finding = D._collect_keys(events)["findings"][0]
        self.assertEqual(finding["rule_id"], "DYN-SSL-UNPIN")
        self.assertEqual(finding["severity"], "high")

    def test_unpin_hostname_from_emulator_channel_is_observation(self):
        # The emulator channel's unpin_hostname carries no verdict, so it is
        # an info observation rather than a high bypass.
        events = [{"hook": "emulator", "data": {"event": "unpin_hostname"}}]
        finding = D._collect_keys(events)["findings"][0]
        self.assertEqual(finding["rule_id"], "DYN-SSL-OBS")
        self.assertEqual(finding["severity"], "info")

    def test_malformed_event_is_skipped_without_discarding_the_run(self):
        # transformation=None has no .find, so the crypto branch raises;
        # the event is skipped but the run still returns a summary.
        events = [{"hook": "crypto", "data": {"event": "Cipher.getInstance",
                                              "transformation": None}}]
        summary = D._collect_keys(events)
        self.assertIn("findings", summary)
        self.assertIn("counts", summary)
        self.assertEqual(summary["counts"].get("crypto"), 1)
        self.assertEqual(summary.get("skipped", {}).get("crypto"), 1)
        self.assertEqual(summary["skipped_events"], 1)

    def test_unknown_hook_events_are_counted_as_skipped(self):
        # An unrecognised hook name must not vanish without a trace: it is
        # recorded as a skipped event so the coverage note exposes the gap.
        events = [{"hook": "brand_new_hook", "data": {"event": "something"}}]
        summary = D._collect_keys(events)
        self.assertEqual(summary["findings"], [])
        self.assertEqual(summary["counts"].get("brand_new_hook"), 1)
        self.assertEqual(summary.get("skipped", {}).get("brand_new_hook"), 1)
        self.assertEqual(summary["skipped_events"], 1)

    def test_good_events_survive_alongside_a_malformed_one(self):
        # One malformed event must not take neighbouring good events with it.
        events = [
            {"hook": "crypto", "data": {"event": "Cipher.getInstance",
                                        "transformation": None}},
            {"hook": "crypto", "data": {"event": "Cipher.getInstance",
                                        "transformation": "AES/ECB/PKCS5Padding"}},
        ]
        summary = D._collect_keys(events)
        ecb = [f for f in summary["findings"] if f["rule_id"] == "DYN-CRYPTO-ECB"]
        self.assertEqual(len(ecb), 1)
        self.assertEqual(summary["counts"].get("crypto"), 2)
        self.assertEqual(summary["skipped_events"], 1)

    def test_options_are_injected_before_hook_scripts(self):
        script, _ = D.load_scripts(["09_emulator"], {"spoof": True})
        self.assertIn('globalThis.__SEC = {"spoof": true};', script)
        self.assertLess(script.index("globalThis.__SEC"), script.index("function __opts"))


class TestSslTrustManagerIdentity(unittest.TestCase):
    """A *missing* trust-manager identity is unknown, not custom.

    When a hook's `this` was lost, the class name came back as the string
    "undefined", which the classifier treated as a custom TrustManager and
    flagged on every accepted chain - a false positive opposite in direction
    to the `DYN-IPC-EXTRAS` false negative it shipped with.
    """

    def _rule_for(self, tm, outcome="accepted"):
        events = [{"hook": "ssl", "data": {
            "event": "checkServerTrusted", "outcome": outcome,
            "trust_manager": tm, "chain_len": 2, "subject": "CN=test",
        }}]
        return D._collect_keys(events)["findings"][0]["rule_id"]

    def test_platform_trust_manager_acceptance_is_only_observed(self):
        for tm in ("com.android.org.conscrypt.TrustManagerImpl",
                   "com.android.okhttp.internal.io.RealTrustManager",
                   "android.security.net.config.RootTrustManager"):
            self.assertEqual(self._rule_for(tm), "DYN-SSL-OBS", tm)
            self.assertTrue(D._platform_trust_manager(tm))

    def test_custom_trust_manager_acceptance_is_flagged(self):
        self.assertEqual(self._rule_for("com.example.MyTrustManager"),
                         "DYN-SSL-CUSTOM-TM")

    def test_unknown_trust_manager_is_not_a_custom_one(self):
        for tm in (None, "", "undefined", "null"):
            self.assertEqual(self._rule_for(tm), "DYN-SSL-OBS", f"tm={tm!r}")

    def test_rejected_chain_is_never_flagged_even_for_custom_manager(self):
        self.assertEqual(self._rule_for("com.example.MyTrustManager", "rejected"),
                         "DYN-SSL-OBS")

    def test_ssl_hooks_install_on_standard_interfaces(self):
        """Standard TLS interfaces must be hooked to observe custom implementations."""
        hook_path = Path(__file__).resolve().parents[1] / "audit" / "frida" / "04_ssl.js"
        content = hook_path.read_text(encoding="utf-8")
        self.assertIn("__install('javax.net.ssl.X509TrustManager'", content)
        self.assertIn("__install('javax.net.ssl.HostnameVerifier'", content)
        self.assertIn("hookTrustManager(TM, null)", content)

    def test_activity_consuming_extras_fires_dyn_ipc_extras(self):
        # With the receiver captured (07_ipc.js), `from_intent` carries the
        # extras; without it __safe() returned null and this rule was dead.
        events = [{"hook": "ipc", "data": {
            "event": "Activity.onCreate",
            "component": "com.example.MainActivity",
            "from_intent": {"action": "android.intent.action.VIEW",
                            "extras": [{"key": "callback", "sensitive": False}]},
        }}]
        findings = D._collect_keys(events)["findings"]
        self.assertEqual([f["rule_id"] for f in findings], ["DYN-IPC-EXTRAS"])
        self.assertEqual(findings[0]["severity"], "medium")

    def test_null_from_intent_neither_crashes_nor_fabricates(self):
        events = [{"hook": "ipc", "data": {
            "event": "Activity.onCreate",
            "component": "com.example.MainActivity",
            "from_intent": None,
        }}]
        findings = D._collect_keys(events)["findings"]
        self.assertNotIn("DYN-IPC-EXTRAS", {f["rule_id"] for f in findings})


class TestHookThisCaptureContract(unittest.TestCase):
    """`__safe()` calls its callback with no receiver, so any hook
    callback reading `this` must capture the instance first.  This test
    caught the five unhooked call sites (04/07 in the audit, plus 03/05/09
    found while fixing it).
    """

    def test_no_hook_reads_this_inside_a_safe_callback_without_self(self):
        offenders = []
        for path in sorted((ROOT / "audit" / "frida").glob("*.js")):
            src = path.read_text(errors="replace")
            for m in re.finditer(r"__safe\s*\(", src):
                start = m.end()
                depth = 1
                end = start
                while end < len(src) and depth > 0:
                    if src[end] == "(":
                        depth += 1
                    elif src[end] == ")":
                        depth -= 1
                    end += 1
                safe_body = src[start:end - 1]
                if "this." in safe_body:
                    offenders.append(f"{path.name}: {safe_body[:60].strip()}")
        self.assertEqual(offenders, [],
                         "capture `var self = this` before the callback: "
                         + "; ".join(offenders))

    def test_every_hook_script_parses_as_javascript(self):
        import shutil
        import subprocess

        node_bin = shutil.which("node")
        for path in sorted((ROOT / "audit" / "frida").glob("*.js")):
            src = path.read_text(errors="replace")
            self.assertIn("__send(", src, path.name)
            if node_bin:
                res = subprocess.run([node_bin, "--check", str(path)],
                                     capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f"syntax error in {path.name}: {res.stderr}")


class TestFridaScriptErrorsSurface(unittest.TestCase):
    """Frida `error` messages carry no payload, so a syntax error or
    an agent exception used to vanish instead of becoming a finding."""

    def test_error_message_becomes_a_hook_error_finding(self):
        findings: list[dict] = []
        on_message = D._events_to(findings)
        on_message({"type": "error",
                    "description": "SyntaxError: unexpected token at 04_ssl.js:22"}, None)
        collected = D._collect_keys(findings)["findings"]
        self.assertEqual(len(collected), 1)
        self.assertEqual(collected[0]["rule_id"], "DYN-HOOK-ERROR")
        self.assertEqual(collected[0]["severity"], "low")
        self.assertIn("SyntaxError", collected[0]["evidence"])

    def test_error_description_is_redacted_and_clipped(self):
        findings: list[dict] = []
        on_message = D._events_to(findings)
        on_message({"type": "error",
                    "description": "boom password=SuperSecret123 " + "x" * 500}, None)
        evidence = D._collect_keys(findings)["findings"][0]["evidence"]
        self.assertNotIn("SuperSecret123", evidence)
        self.assertLess(len(evidence), 400)

    def test_payload_messages_still_pass_through_unchanged(self):
        findings: list[dict] = []
        on_message = D._events_to(findings)
        on_message({"type": "send",
                    "payload": {"hook": "ssl", "data": {"event": "SslErrorHandler.proceed"}}}, None)
        self.assertEqual([f["hook"] for f in findings], ["ssl"])
        self.assertEqual(D._collect_keys(findings)["findings"][0]["rule_id"],
                         "DYN-WEB-SSL")

    def test_non_error_message_without_payload_is_ignored(self):
        findings: list[dict] = []
        on_message = D._events_to(findings)
        on_message({"type": "log", "level": "info", "text": "hello"}, None)
        self.assertEqual(findings, [])


class TestHookInstallContract(unittest.TestCase):
    """Every install-time `Java.use()` must retry via `__install()`.

    A bare `Java.use()` runs while the app has usually not loaded the class
    yet; the old `try { } catch {}` swallowed the failure and the hook never
    ran, which is indistinguishable from "the behaviour is absent".  Hooks
    01-08 now go through `__install(name, attempts, apply)` from _util.js.
    09_emulator and 10/11 are exempt: 09 hooks only process-loaded framework
    classes (plus a library whose absence must be silence, not a coverage
    gap), and 10/11 predate the helper.
    """

    # deliberately exempt, each documented in its own file:
    #  09_emulator: only process-loaded framework classes, plus one library
    #    whose absence must stay silent rather than become a coverage gap.
    #  10_privacy / 11_deviceprivacy: keep their own retry loop.  Routing
    #    them through the shared __install() was measured on a device to
    #    silence the whole bundle (0 hook events instead of 51), so the
    #    shared helper covers 01-08 only.
    EXEMPT = {"09_emulator.js", "10_privacy.js", "11_deviceprivacy.js"}

    def setUp(self):
        self.hook_dir = ROOT / "audit" / "frida"

    def test_hooks_01_to_08_install_every_class_through_install(self):
        for path in sorted(self.hook_dir.glob("*.js")):
            if path.name in self.EXEMPT:
                continue
            src = path.read_text(errors="replace")
            self.assertIn("__install(", src, path.name)
            offenders = [ln.strip() for ln in src.splitlines()
                         if "= Java.use(" in ln]
            # 05_root.js keeps exactly one: the documented detector presence
            # probe, whose absence is the answer (not a retryable hook).
            allowed = {"var cls = Java.use(detectors[name]);"}
            self.assertEqual([o for o in offenders if o not in allowed], [],
                             f"{path.name}: install-time Java.use bypasses the retry")

    def test_install_helper_reports_failure_instead_of_returning_silently(self):
        util = (self.hook_dir / "_util.js").read_text()
        self.assertIn("function __install(name, attempts, apply)", util)
        self.assertIn("hook_unavailable", util)
        self.assertIn("installer_error", util)
        # it must actually retry, not give up on the first failure
        self.assertIn("setTimeout", util)

    def test_hook_opts_are_copied_not_shared(self):
        # a multi-APK run reuses one opts dict per target; mutating it in one
        # iteration would silently change the flags for the next APK
        opts = {"spoof": True}
        self.assertEqual(D._hook_opts(opts), opts)
        D._hook_opts(opts)["spoof"] = False
        self.assertEqual(opts, {"spoof": True})
        self.assertEqual(D._hook_opts(None), {})

    def test_no_hook_tries_to_hook_an_app_class_before_the_app_has_loaded_it(self):
        """An app class must only be hooked once the app itself loaded it.

        Measured on a device (Android 15): issuing the hook while the process
        is still suspended makes the bridge force-load a duplicate Class
        object, so the replacement never runs and nothing reports the gap.
        07_ipc.js documents this next to the enumeration that avoids it.
        """
        src = (self.hook_dir / "07_ipc.js").read_text()
        self.assertIn("Known limitation", src)
        self.assertIn("hookActivity(", src)
        # the launch activity is not special-cased through the options
        self.assertNotIn("launchActivity", src)

    def test_launchable_activity_is_parsed_from_the_inventory_badging(self):
        inv = {"badging": {"lines": {
            "launchable-activity": ["name='com.example.MainActivity'  label=''"],
        }}}
        self.assertEqual(D._launchable_activity(inv), "com.example.MainActivity")

    def test_launchable_activity_absent_for_an_inventory_without_one(self):
        for inv in ({}, {"badging": {}}, {"badging": {"lines": {}}},
                    {"badging": {"lines": {"package": ["name='a'"]}}}):
            self.assertIsNone(D._launchable_activity(inv), inv)

    def test_spawned_process_is_told_to_launch(self):
        """Ensure the launch intent is delivered when resume does not start the activity,
        while checking resumed activity state to prevent duplicate launches.
        """
        src = (ROOT / "audit" / "lib" / "dynamic" / "session.py").read_text()
        run_src = (ROOT / "audit" / "lib" / "dynamic" / "run.py").read_text()
        self.assertIn("def _launch_app(", src)
        i = src.index("def _launch_app(")
        body = src[i:i + 1200]
        self.assertIn("dumpsys", body)
        self.assertIn("am", body)
        self.assertIn("start", body)
        self.assertIn("monkey", body)  # fallback when the inventory has none
        self.assertIn("DYN._launch_app(serial, package,", run_src)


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
             mock.patch("requests.get", side_effect=Exception("skip network")):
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


class TestConfigSchemaValidation(unittest.TestCase):
    """Warn-only schema validation on config loading."""

    def test_default_config_has_zero_warnings(self):
        cfg = C.load_config()
        warnings = C.validate_config(cfg)
        self.assertEqual(warnings, [])

    def test_unknown_top_level_section_warns(self):
        cfg = {"unknown_section": {"foo": "bar"}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("unknown top-level section: 'unknown_section'" in w for w in warnings))
            mock_warn.assert_called()

    def test_unknown_subkey_warns(self):
        cfg = {"mobsf": {"enabled": True, "api_key": "secret", "typo_key": 123}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("unknown key in 'mobsf': 'api_key'" in w for w in warnings))
            self.assertTrue(any("unknown key in 'mobsf': 'typo_key'" in w for w in warnings))
            mock_warn.assert_called()

    def test_invalid_type_warns(self):
        cfg = {"mobsf": {"enabled": "not_a_bool"}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("expected bool, got str" in w for w in warnings))
            mock_warn.assert_called()

    def test_bool_for_int_warns(self):
        cfg = {"device": {"boot_timeout_sec": True}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("expected int, got bool" in w for w in warnings))
            mock_warn.assert_called()

    def test_deep_merge_non_dict_override_handled_safely(self):
        base = {"paths": {"apks": "apks"}}
        merged = C._deep_merge(base, [1, 2, 3])
        self.assertEqual(merged, base)

    def test_secrets_schema_validation_warnings(self):
        cfg = {
            "scan": {
                "secrets": {
                    "min_entropy": -1.0,
                    "min_length": 0,
                    "resource_file_max_bytes": -5,
                    "resource_total_max_bytes": "huge",
                }
            }
        }
        with mock.patch.object(C, "warn"):
            warnings = C.validate_config(cfg)
            self.assertTrue(any("scan.secrets.min_entropy must be non-negative" in w for w in warnings))
            self.assertTrue(any("scan.secrets.min_length must be at least 1" in w for w in warnings))
            self.assertTrue(any("scan.secrets.resource_file_max_bytes must be at least 1" in w for w in warnings))
            self.assertTrue(any("scan.secrets.resource_total_max_bytes expected int" in w for w in warnings))

    def test_invalid_zap_mode_warns(self):
        cfg = {"zap": {"mode": "extreme_attack"}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("invalid zap.mode" in w for w in warnings))
            mock_warn.assert_called()

    def test_invalid_zap_scope_warns(self):
        cfg = {"zap": {"scope": "target-list"}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("invalid zap.scope 'target-list'" in w for w in warnings))
            mock_warn.assert_called()

    def test_zap_scope_value_is_normalized_before_validation(self):
        self.assertEqual(C.validate_config({"zap": {"scope": " Observed "}}), [])

    def test_invalid_zap_ports_warn(self):
        cfg = {"zap": {"port": 0, "proxy_port": 70000}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("zap.port must be between 1 and 65535" in w for w in warnings))
            self.assertTrue(any("zap.proxy_port must be between 1 and 65535" in w for w in warnings))
            mock_warn.assert_called()

    def test_invalid_zap_host_warns_and_bad_port_not_copied(self):
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config({"zap": {"host": "192.168.1.50"}})
            self.assertTrue(any("invalid zap.host" in w and "loopback-only" in w for w in warnings))
            mock_warn.assert_called()
        with mock.patch.object(C, "warn"):
            self.assertTrue(any("invalid zap.host" in w for w in C.validate_config({"zap": {"host": ""}})))
            self.assertTrue(any("'zap.host' expected str" in w for w in C.validate_config({"zap": {"host": 123}})))
            self.assertTrue(any("'zap.port' expected int, got bool" in w for w in C.validate_config({"zap": {"port": True}})))
            self.assertTrue(any("'zap.proxy_port' expected int, got bool" in w for w in C.validate_config({"zap": {"proxy_port": True}})))
            self.assertTrue(any("'zap.port' expected int, got float" in w for w in C.validate_config({"zap": {"port": 9090.5}})))
        for lb in ("::1", "[::1]", "localhost"):
            self.assertEqual(C.validate_config({"zap": {"host": lb}}), [], lb)

        old_cfg = C.CONFIG
        try:
            with tempfile.TemporaryDirectory() as td:
                for raw_port, substr in (
                    (0, "zap.port must be between 1 and 65535"),
                    ("bad", "'zap.port' expected int"),
                    (True, "'zap.port' expected int, got bool"),
                ):
                    cfg_path = Path(td) / "cfg.json"
                    cfg_path.write_text(json.dumps({"zap": {"port": raw_port}}), encoding="utf-8")
                    with mock.patch.object(C, "warn") as mock_warn:
                        loaded = C.load_config(cfg_path)
                    msgs = [str(a) for call in mock_warn.call_args_list for a in call[0]]
                    self.assertTrue(any(substr in m for m in msgs), msgs)
                    self.assertFalse(any("proxy_port" in m for m in msgs), msgs)
                    self.assertEqual(loaded.get("zap.proxy_port"), 8090)
        finally:
            C.CONFIG = old_cfg

    def test_invalid_confidence_weights_warn(self):
        cfg = {"report": {"confidence_weights": {"confirmed": 1.0, "likely": "not_a_num", "invalid_band": 0.5, "potential": -0.2}}}
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config(cfg)
            self.assertTrue(any("unknown confidence level 'invalid_band'" in w for w in warnings))
            self.assertTrue(any("expected float/int, got str" in w for w in warnings))
            self.assertTrue(any("must be between 0.0 and 1.0" in w for w in warnings))
            mock_warn.assert_called()

    def test_evidence_locations_schema_validation(self):
        cfg = {"report": {"evidence_locations": 20}}
        warnings = C.validate_config(cfg)
        self.assertEqual(warnings, [])

        for invalid_val in ("fifteen", True, False, 0, -5):
            cfg = {"report": {"evidence_locations": invalid_val}}
            with mock.patch.object(C, "warn") as mock_warn:
                warnings = C.validate_config(cfg)
                self.assertTrue(
                    any("report.evidence_locations expected positive integer" in w for w in warnings),
                    f"Expected warning for {invalid_val!r}",
                )
                mock_warn.assert_called()

    def test_inert_config_keys_warn(self):
        inert_samples = [
            ("device", "emulator_noroot", "Default"),
            ("device", "boot_timeout_sec", 180),
            ("frida", "spawn_timeout_sec", 60),
            ("tools", "jadx_gui", "tools/jadx/bin/jadx-gui"),
            ("tools", "sdkmanager", ""),
            ("zap", "use_system_ca", True),
        ]
        for sec, key, val in inert_samples:
            cfg = {sec: {key: val}}
            with mock.patch.object(C, "warn") as mock_warn:
                warnings = C.validate_config(cfg)
                expected_sub = f"'{sec}.{key}' is documented but inert"
                self.assertTrue(
                    any(expected_sub in w for w in warnings),
                    f"Expected inert warning for {sec}.{key}, got: {warnings}",
                )
                mock_warn.assert_called()

        # mobsf.container is an active config key and should not warn as inert
        with mock.patch.object(C, "warn") as mock_warn:
            warnings = C.validate_config({"mobsf": {"container": "custom-container"}})
            self.assertFalse(any("is documented but inert" in w for w in warnings))



class TestMobsfService(unittest.TestCase):
    """`mobsf start|stop|status` (a.k.a. `start mobsf|zap`)."""

    def setUp(self):
        self.old_config = C.CONFIG
        self.td = tempfile.TemporaryDirectory()
        self.data = Path(self.td.name) / ".mobsf"
        C.CONFIG = {"mobsf": {"container": "mobsf-audit",
                              "image": "opensecurity/mobile-security-framework-mobsf:latest",
                              "api_url": "http://127.0.0.1:8000",
                              "api_key_env": "TEST_MOBSF_KEY",
                              "data_dir": str(self.data),
                              "startup_timeout_sec": 4,
                              "enabled": True}}

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def _fake_docker(self, inspect="true"):
        """Record docker commands; `inspect` decides the container state."""
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[:2] == ["docker", "inspect"]:
                out = "" if inspect == "missing" else inspect
                return CompletedProcess(cmd, 0 if out else 1, out, "")
            if cmd[:2] == ["docker", "port"]:
                # a container created by the current code publishes the
                # api_url host port on the image's listen port (8000)
                return CompletedProcess(cmd, 0, "8000/tcp -> 127.0.0.1:8000\n", "")
            return CompletedProcess(cmd, 0, "", "")

        return calls, fake_run

    def test_parser_accepts_both_service_command_shapes(self):
        parser = A.build_parser()
        self.assertEqual(parser.parse_args(["start", "mobsf"]).service, "mobsf")
        self.assertEqual(parser.parse_args(["start", "zap"]).service, "zap")
        self.assertEqual(parser.parse_args(["mobsf", "start"]).mobsf_action, "start")
        self.assertEqual(parser.parse_args(["mobsf", "stop"]).mobsf_action, "stop")
        self.assertEqual(parser.parse_args(["mobsf", "status"]).mobsf_action, "status")

    def test_start_creates_container_from_the_predefined_image(self):
        from lib import mobsf as M

        calls, fake_run = self._fake_docker(inspect="missing")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=200), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "container_token"}):
            self.assertEqual(M.start(), 0)
        run = [c for c in calls if c[:2] == ["docker", "run"]]
        self.assertEqual(len(run), 1)
        cmd = run[0]
        self.assertIn("--name", cmd)
        self.assertEqual(cmd[cmd.index("--name") + 1], "mobsf-audit")
        self.assertIn("opensecurity/mobile-security-framework-mobsf:latest", cmd)
        # the key the container gets is the key our API calls use
        env = [a for a in cmd if a.startswith("MOBSF_API_KEY=")]
        self.assertEqual(len(env), 1)
        self.assertEqual(env[0].split("=", 1)[1], "container_token")
        self.assertIn("127.0.0.1:8000:8000", cmd)

    def test_generated_key_is_private_and_reused_by_a_later_run(self):
        from lib import mobsf as M

        with mock.patch.dict(os.environ, {}, clear=True):
            calls, fake_run = self._fake_docker(inspect="missing")
            with mock.patch.object(C, "run", fake_run), \
                 mock.patch.object(M, "_api_status", return_value=200):
                self.assertEqual(M.start(), 0)
            kf = M.key_file()
            self.assertTrue(kf.is_file())
            self.assertEqual(kf.stat().st_mode & 0o077, 0,
                             "generated MobSF key must be private")
            generated = kf.read_text().strip()
            self.assertEqual(len(generated), 32)
            url, headers = M._api()
            self.assertEqual(headers["Authorization"], generated)
        env = [c for c in calls if c[:2] == ["docker", "run"]][0]
        self.assertIn(f"MOBSF_API_KEY={generated}", env)

    def test_running_container_is_reused_not_recreated(self):
        from lib import mobsf as M

        calls, fake_run = self._fake_docker(inspect="true")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=200), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "container_token"}):
            self.assertEqual(M.start(), 0)
        self.assertEqual([c for c in calls if c[1] in ("run", "start")], [])

    def test_running_container_with_a_foreign_key_is_reported_not_overwritten(self):
        from lib import mobsf as M

        calls, fake_run = self._fake_docker(inspect="true")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=401), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "our_token"}):
            self.assertEqual(M.start(), 1)
        # nothing recreated: the operator must decide to drop the container
        self.assertEqual([c for c in calls if c[1] in ("run", "start")], [])

    def test_data_directory_mount_is_opt_in(self):
        from lib import mobsf as M

        for overwrite, expected in (("false", False), ("true", True)):
            C.CONFIG["mobsf"]["mount_data_dir"] = overwrite
            calls, fake_run = self._fake_docker(inspect="missing")
            with mock.patch.object(C, "run", fake_run), \
                 mock.patch.object(M, "_api_status", return_value=200), \
                 mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "t"}):
                M.start()
            cmd = [c for c in calls if c[:2] == ["docker", "run"]][0]
            self.assertEqual("-v" in cmd, expected)
            if expected:
                self.assertIn(f"{self.data}:/home/mobsf/.MobSF", cmd)

    def test_stop_and_status_work_without_creating_anything(self):
        from lib import mobsf as M

        calls, fake_run = self._fake_docker(inspect="true")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "t"}):
            self.assertEqual(M.stop(), 0)
            self.assertIn(["docker", "stop", "mobsf-audit"], calls)
        self.assertEqual([c for c in calls if c[1] == "run"], [])

        calls, fake_run = self._fake_docker(inspect="missing")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=0), \
             mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(M.stop(), 0)  # nothing to stop
            self.assertEqual(M.status(), 1)
        self.assertEqual([c for c in calls if c[1] == "run"], [])

    def test_stage_fails_loudly_when_the_api_is_down(self):
        from lib import mobsf as M

        with mock.patch.object(M, "_api_status", return_value=0), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "t"}):
            self.assertEqual(M.run([]), 1)

    def test_mobsf_run_returns_nonzero_on_upload_scan_report_failures(self):
        from lib import mobsf as M

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk1 = root / "app1.apk"
            apk2 = root / "app2.apk"
            apk1.write_bytes(b"PK\x03\x04one")
            apk2.write_bytes(b"PK\x03\x04two")
            cfg = C.Config({
                "paths": {"work": str(root / "work"), "reports": str(root / "reports")},
                "mobsf": {"enabled": True, "api_url": "http://127.0.0.1:8000"},
            })

            # Single-APK failure on each stage returns 1.
            for label, upload_ret, scan_ret, report_ret in (
                ("upload", None, True, {"code_analysis": {}}),
                ("scan", "a" * 32, False, {"code_analysis": {}}),
                ("report", "a" * 32, True, None),
            ):
                with mock.patch.object(M, "_api", return_value=("http://127.0.0.1:8000", {"Authorization": "k"})), \
                     mock.patch.object(M, "_api_status", return_value=200), \
                     mock.patch.object(M, "_upload", return_value=upload_ret), \
                     mock.patch.object(M, "_scan", return_value=scan_ret), \
                     mock.patch.object(M, "_report", return_value=report_ret):
                    self.assertEqual(M.run([apk1], cfg=cfg), 1, f"single-APK {label} failure should return 1")

            # Multi-APK: first fails each stage, second succeeds -> writes app2 artefact and returns 1.
            ok_rep = {"code_analysis": {"findings": {}}}
            for label, up_se, sc_se, rp_se in (
                ("upload", [None, "b" * 32], [True], [ok_rep]),
                ("scan", ["a" * 32, "b" * 32], [False, True], [ok_rep]),
                ("report", ["a" * 32, "b" * 32], [True, True], [None, ok_rep]),
            ):
                work_dir = root / f"work-{label}"
                m_cfg = C.Config({
                    "paths": {"work": str(work_dir), "reports": str(root / "reports")},
                    "mobsf": {"enabled": True, "api_url": "http://127.0.0.1:8000"},
                })
                with mock.patch.object(M, "_api", return_value=("http://127.0.0.1:8000", {"Authorization": "k"})), \
                     mock.patch.object(M, "_api_status", return_value=200), \
                     mock.patch.object(M, "_upload", side_effect=up_se), \
                     mock.patch.object(M, "_scan", side_effect=sc_se), \
                     mock.patch.object(M, "_report", side_effect=rp_se):
                    rc = M.run([apk1, apk2], cfg=m_cfg)
                self.assertEqual(rc, 1, f"multi-APK {label} failure should return 1")
                self.assertFalse((work_dir / "app1" / "mobsf.json").exists())
                self.assertTrue((work_dir / "app2" / "mobsf.json").is_file())

    def test_generated_key_directory_is_git_ignored(self):
        raw = (ROOT / ".gitignore").read_text()
        self.assertIn(".mobsf/", raw)

    def test_write_key_warns_when_data_dir_not_git_ignored(self):
        from lib import mobsf as M
        with tempfile.TemporaryDirectory() as td:
            kf = Path(td) / "unignored" / "api-key"
            with mock.patch.object(C, "ROOT", Path(td)), \
                 mock.patch.object(C, "warn") as mock_warn, \
                 mock.patch.object(M, "key_file", return_value=kf), \
                 mock.patch.object(
                     M.subprocess,
                     "run",
                     return_value=CompletedProcess(["git", "check-ignore", "-q", "unignored/api-key"], 1),
                 ) as mock_git:
                M._write_key("token123")
            mock_git.assert_called_once()
            self.assertEqual(kf.read_text(encoding="utf-8"), "token123\n")
            self.assertTrue(any("not git-ignored" in str(arg) for call in mock_warn.call_args_list for arg in call[0]))


class TestMobsfPortMapping(unittest.TestCase):
    def test_host_port_follows_api_url_container_port_is_fixed(self):
        with mock.patch.object(M, "_cfg", return_value={"api_url": "http://127.0.0.1:8080"}):
            self.assertEqual(M._port(), 8080)
        self.assertEqual(M.CONTAINER_LISTEN_PORT, 8000)

    def test_published_ok_matches_expected_mapping(self):
        good = CompletedProcess(["docker", "port"], 0,
                                stdout="8000/tcp -> 127.0.0.1:8080\n", stderr="")
        stale = CompletedProcess(["docker", "port"], 0,
                                 stdout="8080/tcp -> 127.0.0.1:8000\n", stderr="")
        with mock.patch.object(C, "run", return_value=good):
            self.assertTrue(M._published_ok("mobsf-audit", 8080))
            self.assertFalse(M._published_ok("mobsf-audit", 8000))
        with mock.patch.object(C, "run", return_value=stale):
            self.assertFalse(M._published_ok("mobsf-audit", 8080))

    def test_start_recreates_container_with_stale_mapping(self):
        calls: list = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[:2] == ["docker", "port"]:
                # pre-fix mapping: wrong container port, correct host port
                return CompletedProcess(cmd, 0, stdout="8080/tcp -> 127.0.0.1:8000\n",
                                        stderr="")
            return CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(M, "_cfg", return_value={
                    "enabled": True, "api_url": "http://127.0.0.1:8000",
                    "startup_timeout_sec": 4}), \
                mock.patch.object(M, "_container_state", return_value="running"), \
                mock.patch.object(M, "_api_key", return_value=("test-key", "test")), \
                mock.patch.object(M, "_api_status", return_value=200), \
                mock.patch.object(C, "which", return_value="/usr/bin/docker"), \
                mock.patch.object(C, "run", side_effect=fake_run):
            rc = M.start()
        self.assertEqual(rc, 0)
        self.assertIn("docker rm -f mobsf-audit", [" ".join(c) for c in calls])
        run_cmd = [c for c in calls if c[:2] == ["docker", "run"]]
        self.assertTrue(run_cmd, "expected a docker run with the corrected mapping")
        self.assertIn(f"127.0.0.1:8000:{M.CONTAINER_LISTEN_PORT}", run_cmd[0])


class TestCodeRuleMetadata(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG
        C.CONFIG = {"scan": {"skip_thirdparty_paths": []}}
        self.temp_dir = tempfile.TemporaryDirectory()
        self.src = Path(self.temp_dir.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.temp_dir.cleanup()

    def test_every_code_rule_has_remediation_guidance(self):
        for rule in RC.RULES:
            meta = RC.RULE_META.get(rule["id"], {})
            self.assertTrue(meta.get("remediation"), rule["id"])
            self.assertTrue(meta.get("verify"), rule["id"])

    def test_scan_code_finding_carries_remediation(self):
        (self.src / "Crypto.java").write_text(
            'class Crypto { void f() { Cipher.getInstance("AES/ECB/PKCS5Padding"); } }')
        findings = S.scan_code(self.src)
        ecb = [f for f in findings if f.rule_id == "CRYPTO-ECB"]
        self.assertEqual(len(ecb), 1)
        data = ecb[0].as_dict()
        self.assertEqual(data["cwe"], "CWE-327")
        self.assertTrue(data["impact"])
        self.assertTrue(data["remediation"])
        self.assertTrue(data["verify"])

    def test_every_code_finding_has_non_empty_impact(self):
        findings = S.scan_code(ROOT / "audit" / "fixtures")
        self.assertTrue(findings)
        for finding in findings:
            data = finding.as_dict()
            self.assertTrue(data["impact"].strip(), finding.rule_id)

    def test_every_code_rule_has_impact_or_note_fallback(self):
        for rule in RC.RULES:
            self.assertTrue(rule.get("impact") or rule.get("note"), rule["id"])

    def test_every_rule_declares_a_vocabulary_confidence_and_severity(self):
        """Rule tables must stay inside the canonical severity/confidence sets.

        The canonical finding schema admits exactly ``confirmed``, ``likely``
        and ``potential`` as confidence values (and a fixed severity set).  A
        rule that names anything else would be rendered verbatim into reports
        and written into ``findings.all.json``, where the schema validator
        rejects it, so the tables are held to the same contract here.
        """
        from lib import schema as _SC

        tables = {
            "RULES": RC.RULES,
            "NATIVE_RULES": RC.NATIVE_RULES,
            "SMALI_RULES": RC.SMALI_RULES,
        }
        for name, rules in tables.items():
            for rule in rules:
                self.assertIn(
                    str(rule.get("confidence") or "").lower(),
                    _SC.VALID_CONFIDENCES,
                    f"{name} rule {rule.get('id')} declares confidence "
                    f"{rule.get('confidence')!r} outside the fixed vocabulary",
                )
                self.assertIn(
                    str(rule.get("severity") or "").lower(),
                    _SC.VALID_SEVERITIES,
                    f"{name} rule {rule.get('id')} declares severity "
                    f"{rule.get('severity')!r} outside the fixed set",
                )
        for rule_id, entry in RM.MANIFEST_RULES.items():
            declared = entry.get("confidence")
            if declared is None:
                # manifest_findings() supplies a default at emission time.
                continue
            self.assertIn(
                str(declared).lower(), _SC.VALID_CONFIDENCES,
                f"MANIFEST_RULES rule {rule_id} declares confidence "
                f"{declared!r} outside the fixed vocabulary",
            )
            if entry.get("severity") is not None:
                self.assertIn(
                    str(entry["severity"]).lower(), _SC.VALID_SEVERITIES,
                    f"MANIFEST_RULES rule {rule_id} declares severity "
                    f"{entry['severity']!r} outside the fixed set",
                )

    def test_scan_code_emits_only_vocabulary_confidence_values(self):
        """Emitted findings inherit the rule table, so scanning is checked too.

        The WebView JavaScript rule is a conditional configuration observation,
        which must be carried as the weakest vocabulary tier and triaged as a
        lead rather than presented as a defect.
        """
        (self.src / "Web.java").write_text(
            'class Web { void f() { settings.setJavaScriptEnabled(true); } }')
        findings = S.scan_code(self.src)
        js = [f for f in findings if f.rule_id == "WEB-JS-ENABLED"]
        self.assertEqual(len(js), 1)
        data = js[0].as_dict()
        self.assertEqual(data["confidence"], "potential")
        self.assertTrue(R._is_lead(data))

    def test_scan_code_detects_in_kotlin_file(self):
        (self.src / "KotlinCrypto.kt").write_text(
            'class KotlinCrypto { fun f() { Cipher.getInstance("AES/ECB/PKCS5Padding") } }')
        findings = S.scan_code(self.src)
        ecb = [f for f in findings if f.rule_id == "CRYPTO-ECB"]
        self.assertEqual(len(ecb), 1)

    def test_is_thirdparty_unification(self):
        # SKIP_PACKAGES from rules_code
        self.assertTrue(RC.is_thirdparty("com/bumptech/glide/Glide.java"))
        # Extra configured paths
        self.assertTrue(RC.is_thirdparty("com/custom/sdk/Api.java", extra=["com/custom/sdk"]))
        # App package
        self.assertFalse(RC.is_thirdparty("com/myapp/MainActivity.java"))

    def test_scan_code_skips_thirdparty_files(self):
        glide_dir = self.src / "com" / "bumptech" / "glide"
        glide_dir.mkdir(parents=True)
        (glide_dir / "GlideCrypto.java").write_text(
            'class GlideCrypto { void f() { Cipher.getInstance("AES/ECB/PKCS5Padding"); } }')
        findings = S.scan_code(self.src)
        ecb = [f for f in findings if f.rule_id == "CRYPTO-ECB"]
        self.assertEqual(len(ecb), 0)


class TestFridaDownloadHygiene(unittest.TestCase):
    def test_release_url_is_https_only(self):
        self.assertTrue(FS.RELEASE.startswith("https://"))
        self.assertTrue(FS.RELEASE_API.startswith("https://"))

    def test_no_system_remount_in_frida_setup(self):
        source = Path(FS.__file__).read_text()
        self.assertNotIn("mount -o rw,remount", source)

    def test_frida_abi_normalisation(self):
        self.assertEqual(FS._normalise_abi("arm64-v8a"), "arm64")
        self.assertEqual(FS._normalise_abi("armeabi-v7a"), "arm")
        self.assertEqual(FS._normalise_abi("armeabi"), "arm")
        self.assertEqual(FS._normalise_abi("x86_64"), "x86_64")
        self.assertEqual(FS._normalise_abi("x86"), "x86")
        self.assertIn("android-arm64.xz",
                      FS._asset_name("17.26.2", "arm64-v8a"))
        self.assertIn("android-arm.xz",
                      FS._asset_name("17.26.2", "armeabi-v7a"))

    def test_frida_cache_verifies_sidecar_digest(self):
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            binary = cache / "frida-server-17.26.2-android-arm64"
            binary.write_bytes(b"verified frida-server")
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            Path(str(binary) + ".sha256").write_text(digest + "\n")

            abi = CompletedProcess(["adb"], 0, "arm64-v8a\n", "")
            with mock.patch.object(FS, "CACHE", cache), \
                 mock.patch.object(C, "run", return_value=abi):
                self.assertEqual(FS.server_path("emulator-5554", "17.26.2"),
                                 binary)

            # A tampered cache entry must not be trusted.
            binary.write_bytes(b"tampered frida-server")
            with mock.patch.object(FS, "CACHE", cache), \
                 mock.patch.object(C, "run", return_value=abi), \
                 mock.patch.object(FS, "_expected_sha256", return_value=None):
                self.assertIsNone(FS.server_path("emulator-5554", "17.26.2"))
            self.assertFalse(binary.exists())

    def test_frida_cache_accepts_legacy_sidecar_name(self):
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            binary = cache / "frida-server-1.2.3-android-x86_64"
            binary.write_bytes(b"cached frida-server")
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            # Documented spelling: Path.with_suffix(".sha256").
            binary.with_suffix(".sha256").write_text(digest + "\n")

            abi = CompletedProcess(["adb"], 0, "x86_64\n", "")
            with mock.patch.object(FS, "CACHE", cache), \
                 mock.patch.object(C, "run", return_value=abi):
                self.assertEqual(FS.server_path("emulator-5554", "1.2.3"),
                                 binary)

    def test_env_file_is_private(self):
        env = ROOT / ".env"
        if env.exists():
            self.assertEqual(env.stat().st_mode & 0o077, 0,
                             ".env must not be group/world readable")


class TestExpandedStaticRules(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.src = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_manifest_legacy_storage_sdk_gated(self):
        # targetSdk 29 -> medium
        data_29 = {
            "flags": {"requestLegacyExternalStorage": "true"},
            "sdk": {"targetSdkVersion": "29"},
            "components": [], "custom_perms": [], "uses_permissions": [],
        }
        findings_29 = S.manifest_findings(data_29, [], None)
        leg_29 = [f for f in findings_29 if f.rule_id == "MANIFEST-LEGACY-STORAGE"]
        self.assertEqual(len(leg_29), 1)
        self.assertEqual(leg_29[0].severity, "medium")

        # targetSdk 31 -> low (ignored on Android 11+)
        data_31 = {
            "flags": {"requestLegacyExternalStorage": "true"},
            "sdk": {"targetSdkVersion": "31"},
            "components": [], "custom_perms": [], "uses_permissions": [],
        }
        findings_31 = S.manifest_findings(data_31, [], None)
        leg_31 = [f for f in findings_31 if f.rule_id == "MANIFEST-LEGACY-STORAGE"]
        self.assertEqual(len(leg_31), 1)
        self.assertEqual(leg_31[0].severity, "low")

        # without flag -> no finding
        data_safe = {
            "flags": {},
            "sdk": {"targetSdkVersion": "31"},
            "components": [], "custom_perms": [], "uses_permissions": [],
        }
        self.assertFalse(any(f.rule_id == "MANIFEST-LEGACY-STORAGE" for f in S.manifest_findings(data_safe, [], None)))

    def test_manifest_exported_provider_path(self):
        # vulnerable: exported, grantUriPermissions=true, no permission
        data_vuln = {
            "flags": {},
            "components": [{
                "tag": "provider",
                "name": "com.example.LeakyProvider",
                "exported": True,
                "grantUriPermissions": "true",
            }],
            "custom_perms": [], "uses_permissions": [],
        }
        findings_vuln = S.manifest_findings(data_vuln, [], None)
        self.assertTrue(any(f.rule_id == "MANIFEST-EXPORTED-PROVIDER-PATH" for f in findings_vuln))

        # safe: permission guarded
        data_guarded = {
            "flags": {},
            "components": [{
                "tag": "provider",
                "name": "com.example.GuardedProvider",
                "exported": True,
                "permission": "com.example.SIGNATURE_PERM",
                "grantUriPermissions": "true",
            }],
            "custom_perms": [], "uses_permissions": [],
        }
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-PROVIDER-PATH" for f in S.manifest_findings(data_guarded, [], None)))

    def test_manifest_dangerous_perms_tiered(self):
        # high-risk SMS -> medium
        data_high = {
            "flags": {}, "components": [], "custom_perms": [],
            "uses_permissions": ["android.permission.SEND_SMS"],
        }
        f_high = [f for f in S.manifest_findings(data_high, [], None) if f.rule_id == "MANIFEST-DANGEROUS-PERMS"]
        self.assertEqual(len(f_high), 1)
        self.assertEqual(f_high[0].severity, "medium")

        # elevated audio / overlay -> low
        data_elevated = {
            "flags": {}, "components": [], "custom_perms": [],
            "uses_permissions": ["android.permission.RECORD_AUDIO", "android.permission.SYSTEM_ALERT_WINDOW"],
        }
        f_elev = [f for f in S.manifest_findings(data_elevated, [], None) if f.rule_id == "MANIFEST-DANGEROUS-PERMS"]
        self.assertEqual(len(f_elev), 1)
        self.assertEqual(f_elev[0].severity, "low")

        # standard permission -> no finding
        data_safe = {
            "flags": {}, "components": [], "custom_perms": [],
            "uses_permissions": ["android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE"],
        }
        self.assertFalse(any(f.rule_id == "MANIFEST-DANGEROUS-PERMS" for f in S.manifest_findings(data_safe, [], None)))

    def test_manifest_explicit_export_sdk_gated(self):
        # targetSdk 31+ without explicit android:exported -> fires with info severity
        data_31 = {
            "flags": {},
            "sdk": {"targetSdkVersion": "31"},
            "components": [{
                "tag": "activity", "name": "com.example.ImplicitActivity",
                "exported": True, "exported_attr": None, "has_filters": True,
            }],
            "custom_perms": [], "uses_permissions": [],
        }
        f_exp = [f for f in S.manifest_findings(data_31, [], None) if f.rule_id == "MANIFEST-EXPLICIT-EXPORT"]
        self.assertEqual(len(f_exp), 1)
        self.assertEqual(f_exp[0].severity, "info")

        # targetSdk 30 without explicit android:exported -> does NOT fire (valid legacy platform default)
        data_30 = {
            "flags": {},
            "sdk": {"targetSdkVersion": "30"},
            "components": [{
                "tag": "activity", "name": "com.example.ImplicitActivity",
                "exported": True, "exported_attr": None, "has_filters": True,
            }],
            "custom_perms": [], "uses_permissions": [],
        }
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPLICIT-EXPORT" for f in S.manifest_findings(data_30, [], None)))

        # targetSdk 31 with explicit exported_attr="true" -> safe
        data_explicit = {
            "flags": {},
            "sdk": {"targetSdkVersion": "31"},
            "components": [{
                "tag": "activity", "name": "com.example.ExplicitActivity",
                "exported": True, "exported_attr": "true", "has_filters": True,
            }],
            "custom_perms": [], "uses_permissions": [],
        }
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPLICIT-EXPORT" for f in S.manifest_findings(data_explicit, [], None)))

    def test_code_intent_redirect_positive_and_negative(self):
        (self.src / "Redirect.java").write_text(
            'class Redirect { void f(Intent intent) { startActivity((Intent) intent.getParcelableExtra("target")); } }'
        )
        findings = S.scan_code(self.src)
        self.assertTrue(any(f.rule_id == "IPC-INTENT-REDIRECT" for f in findings))

        (self.src / "Redirect.java").write_text(
            'class Redirect { void f() { startActivity(new Intent(this, MainActivity.class)); } }'
        )
        findings_safe = S.scan_code(self.src)
        self.assertFalse(any(f.rule_id == "IPC-INTENT-REDIRECT" for f in findings_safe))

    def test_code_clipboard_leak_positive_and_negative(self):
        (self.src / "Clip.java").write_text(
            'class Clip { void f(ClipboardManager cm, String userToken) { cm.setPrimaryClip(ClipData.newPlainText("token", userToken)); } }'
        )
        findings = S.scan_code(self.src)
        self.assertTrue(any(f.rule_id == "IPC-CLIPBOARD-LEAK" for f in findings))

        (self.src / "Clip.java").write_text(
            'class Clip { void f(ClipboardManager cm) { cm.setPrimaryClip(ClipData.newPlainText("label", "non-sensitive normal text")); } }'
        )
        findings_safe = S.scan_code(self.src)
        self.assertFalse(any(f.rule_id == "IPC-CLIPBOARD-LEAK" for f in findings_safe))

    def test_code_hardcoded_key_positive_and_negative(self):
        (self.src / "Key.java").write_text(
            'class Key { void f() { SecretKeySpec key = new SecretKeySpec("1234567890abcdef".getBytes(), "AES"); } }'
        )
        findings = S.scan_code(self.src)
        self.assertTrue(any(f.rule_id == "CRYPTO-HARDCODED-KEY" for f in findings))

        (self.src / "Key.java").write_text(
            'class Key { void f(KeyStore.SecretKeyEntry entry) { Key key = entry.getSecretKey(); } }'
        )
        findings_safe = S.scan_code(self.src)
        self.assertFalse(any(f.rule_id == "CRYPTO-HARDCODED-KEY" for f in findings_safe))

    def test_code_insecure_prng_with_comment_regression_and_seeded(self):
        # unseeded nextBytes
        (self.src / "Prng.java").write_text(
            'class Prng { void f(byte[] iv) { new java.util.Random().nextBytes(iv); } }'
        )
        self.assertTrue(any(f.rule_id == "CRYPTO-INSECURE-PRNG" for f in S.scan_code(self.src)))

        # seeded nextBytes
        (self.src / "Prng.java").write_text(
            'class Prng { void f(byte[] k) { new java.util.Random(42L).nextBytes(k); } }'
        )
        self.assertTrue(any(f.rule_id == "CRYPTO-INSECURE-PRNG" for f in S.scan_code(self.src)))

        # multi-line two-statement form
        (self.src / "Prng.java").write_text("""
        class Prng {
            void f() {
                Random r = new Random();
                byte[] b = new byte[16];
                r.nextBytes(b);
            }
        }
        """)
        self.assertTrue(any(f.rule_id == "CRYPTO-INSECURE-PRNG" for f in S.scan_code(self.src)))

        # Math.random for token
        (self.src / "Prng.java").write_text(
            'class Prng { void f() { String token = String.valueOf(Math.random()); } }'
        )
        self.assertTrue(any(f.rule_id == "CRYPTO-INSECURE-PRNG" for f in S.scan_code(self.src)))

        # Math.random with non-security variables (roll, key) must NOT fire
        (self.src / "Prng.java").write_text(
            'class Prng { void f() { int roll = (int)(Math.random()*10); int key = (int)(Math.random()*10); } }'
        )
        self.assertFalse(any(f.rule_id == "CRYPTO-INSECURE-PRNG" for f in S.scan_code(self.src)))

        # REGRESSION: comments like "active screen" must NOT trigger CRYPTO-INSECURE-PRNG
        (self.src / "Prng.java").write_text(
            'class Prng { void f() { Random r = new Random(); // active screen\n } }'
        )
        self.assertFalse(any(f.rule_id == "CRYPTO-INSECURE-PRNG" for f in S.scan_code(self.src)))

        # safe SecureRandom
        (self.src / "Prng.java").write_text(
            'class Prng { void f(byte[] iv) { new java.security.SecureRandom().nextBytes(iv); } }'
        )
        self.assertFalse(any(f.rule_id == "CRYPTO-INSECURE-PRNG" for f in S.scan_code(self.src)))

    def test_code_low_iterations_positive_and_negative(self):
        (self.src / "Pbkdf.java").write_text(
            'class Pbkdf { void f(char[] p, byte[] s) { new PBEKeySpec(p, s, 1000, 256); } }'
        )
        self.assertTrue(any(f.rule_id == "CRYPTO-LOW-ITERATIONS" for f in S.scan_code(self.src)))

        (self.src / "Pbkdf.java").write_text(
            'class Pbkdf { void f(char[] p, byte[] s) { new PBEKeySpec(p, s, 100000, 256); } }'
        )
        self.assertFalse(any(f.rule_id == "CRYPTO-LOW-ITERATIONS" for f in S.scan_code(self.src)))

    def test_code_sqli_direct_and_assignment(self):
        # direct in rawQuery call
        (self.src / "Sql.java").write_text(
            'class Sql { void f(SQLiteDatabase db, String user) { db.rawQuery("SELECT * FROM users WHERE name = " + user, null); } }'
        )
        self.assertTrue(any(f.rule_id == "STORE-SQLI" for f in S.scan_code(self.src)))

        # variable assignment concatenation
        (self.src / "Sql.java").write_text(
            'class Sql { void f(SQLiteDatabase db, String u) { String q = "SELECT * FROM users WHERE n=\'" + u + "\'"; db.rawQuery(q, null); } }'
        )
        self.assertTrue(any(f.rule_id == "STORE-SQLI" for f in S.scan_code(self.src)))

        # UI string concatenation (Update/Delete/Create text) must NOT trigger SQLi
        (self.src / "Sql.java").write_text(
            'class Sql { String f(int c) { String m = "Update " + c + " items"; String m2 = "Delete " + c + " items?"; return m; } }'
        )
        self.assertFalse(any(f.rule_id == "STORE-SQLI" for f in S.scan_code(self.src)))

        # safe parameterized query
        (self.src / "Sql.java").write_text(
            'class Sql { void f(SQLiteDatabase db, String u) { db.rawQuery("SELECT * FROM users WHERE name = ?", new String[]{u}); } }'
        )
        self.assertFalse(any(f.rule_id == "STORE-SQLI" for f in S.scan_code(self.src)))

    def test_code_temp_file_positive_and_negative(self):
        (self.src / "Temp.java").write_text(
            'class Temp { void f() throws Exception { File.createTempFile("cache", ".tmp"); } }'
        )
        self.assertTrue(any(f.rule_id == "STORE-TEMP-FILE" for f in S.scan_code(self.src)))

        (self.src / "Temp.java").write_text(
            'class Temp { void f(Context ctx) throws Exception { File.createTempFile("cache", ".tmp", ctx.getCacheDir()); } }'
        )
        self.assertFalse(any(f.rule_id == "STORE-TEMP-FILE" for f in S.scan_code(self.src)))

    def test_code_webview_checks_positive_and_negative(self):
        (self.src / "Web.java").write_text("""
        class Web {
            void f(WebView wv, WebSettings s, String url) {
                Intent i = Intent.parseUri(url, Intent.URI_INTENT_SCHEME);
                s.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
                s.setSafeBrowsingEnabled(false);
            }
        }
        """)
        findings = S.scan_code(self.src)
        rids = {f.rule_id for f in findings}
        self.assertIn("WEB-INTENT-SCHEME", rids)
        self.assertIn("WEB-MIXED-CONTENT", rids)
        self.assertIn("WEB-SAFEBROWSING-DISABLED", rids)

        (self.src / "Web.java").write_text("""
        class Web {
            void f(WebSettings s) {
                s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
                s.setSafeBrowsingEnabled(true);
            }
        }
        """)
        findings_safe = S.scan_code(self.src)
        rids_safe = {f.rule_id for f in findings_safe}
        self.assertNotIn("WEB-INTENT-SCHEME", rids_safe)
        self.assertNotIn("WEB-MIXED-CONTENT", rids_safe)
        self.assertNotIn("WEB-SAFEBROWSING-DISABLED", rids_safe)

    def test_code_targeted_secrets(self):
        (self.src / "Secrets.java").write_text("""
        class Secrets {
            String g = "AIzaSyD-1234567890abcdefghijklmnopqrstu";
            String a = "AKIAIOSFODNN7EXAMPLE";
            String fb = "https://example-project-default-rtdb.firebaseio.com";
            String sl = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX";
            String jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuvwxyz";
            String st = "sk_live_9f2a7c41b6e3d5801abf";
        }
        """)
        findings = S.scan_code(self.src)
        rids = {f.rule_id for f in findings}
        self.assertIn("SECRET-GOOGLE-API", rids)
        self.assertIn("SECRET-AWS-KEY", rids)
        self.assertIn("SECRET-FIREBASE-URL", rids)
        self.assertIn("SECRET-SLACK-WEBHOOK", rids)
        self.assertIn("SECRET-JWT-TOKEN", rids)
        self.assertIn("SECRET-STRIPE-KEY", rids)

    def test_scan_code_honors_caller_secrets_config(self):
        """scan_code forwards caller cfg.scan.secrets independently of global C.CONFIG."""
        # Low-entropy short candidate: rejected by default (min_entropy=3.5, min_length=16),
        # accepted when caller overrides min_entropy=1.0, min_length=8.
        (self.src / "ShortSecret.java").write_text(
            'package com.example;\n'
            'class ShortSecret {\n'
            '    String cfgJson = "\\"api_key\\": \\"aaaabbbb\\"";\n'
            '}\n',
            encoding="utf-8",
        )
        self.assertFalse(
            any(f.rule_id == "SECRET-ASSIGN" for f in S.scan_code(self.src, app_package="com.example"))
        )
        relaxed_cfg = {"scan": {"secrets": {"min_entropy": 1.0, "min_length": 8}}}
        relaxed_hits = S.scan_code(self.src, app_package="com.example", cfg=relaxed_cfg)
        self.assertTrue(any(f.rule_id == "SECRET-ASSIGN" for f in relaxed_hits))

        # 16-char high-entropy candidate: accepted by default, rejected when caller raises thresholds.
        (self.src / "ShortSecret.java").write_text(
            'package com.example;\n'
            'class ShortSecret {\n'
            '    String cfgJson = "\\"api_key\\": \\"xK9mP2qR7vL4nZ8w\\"";\n'
            '}\n',
            encoding="utf-8",
        )
        self.assertTrue(
            any(f.rule_id == "SECRET-ASSIGN" for f in S.scan_code(self.src, app_package="com.example"))
        )
        strict_cfg = {"scan": {"secrets": {"min_entropy": 4.5, "min_length": 32}}}
        strict_hits = S.scan_code(self.src, app_package="com.example", cfg=strict_cfg)
        self.assertFalse(any(f.rule_id == "SECRET-ASSIGN" for f in strict_hits))

    def test_code_tapjacking_positive_control_positive_and_negative(self):
        (self.src / "Tap.java").write_text(
            'class Tap { void f(View v) { v.setFilterTouchesWhenObscured(true); } }'
        )
        findings = S.scan_code(self.src)
        tap = [f for f in findings if f.rule_id == "PLAT-TAPJACKING-PROTECTED"]
        self.assertEqual(len(tap), 1)
        self.assertEqual(tap[0].severity, "info")

        (self.src / "Tap.java").write_text(
            'class Tap { void f(View v) { v.setFilterTouchesWhenObscured(false); } }'
        )
        self.assertFalse(any(f.rule_id == "PLAT-TAPJACKING-PROTECTED" for f in S.scan_code(self.src)))

    def test_sensitive_snippets_are_redacted(self):
        # CRYPTO-HARDCODED-KEY must redact the key literal
        (self.src / "SecretKey.java").write_text(
            'class SecretKey { void f() { new SecretKeySpec("SUPERSECRETKEY12345".getBytes(), "AES"); } }'
        )
        findings = S.scan_code(self.src)
        hardcoded = [f for f in findings if f.rule_id == "CRYPTO-HARDCODED-KEY"]
        self.assertEqual(len(hardcoded), 1)
        self.assertNotIn("SUPERSECRETKEY12345", hardcoded[0].snippet)
        self.assertIn("[REDACTED]", hardcoded[0].snippet)

        # STORE-PLAINTEXT must redact the password literal
        (self.src / "Store.java").write_text(
            'class Store { void f(SharedPreferences.Editor ed) { ed.putString("password", "MyTopSecretPassword123!"); } }'
        )
        findings_store = S.scan_code(self.src)
        store = [f for f in findings_store if f.rule_id == "STORE-PLAINTEXT"]
        self.assertEqual(len(store), 1)
        self.assertNotIn("MyTopSecretPassword123!", store[0].snippet)
        self.assertIn("[REDACTED]", store[0].snippet)

        # CRYPTO-KEYSTORE must redact the SecretKeySpec key literal
        (self.src / "Keystore.java").write_text(
            'class Keystore { void f() { SecretKeySpec k = new SecretKeySpec("REALSECRETKEY123456".getBytes(), "AES"); } }'
        )
        findings_ks = S.scan_code(self.src)
        ks = [f for f in findings_ks if f.rule_id == "CRYPTO-KEYSTORE"]
        self.assertEqual(len(ks), 1)
        self.assertNotIn("REALSECRETKEY123456", ks[0].snippet)
        self.assertIn("[REDACTED]", ks[0].snippet)

        # LOG-SENSITIVE must redact embedded sensitive tokens
        (self.src / "LogTest.java").write_text(
            'class LogTest { void f() { Log.d("T", "auth_token: " + "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcdefghijklmn"); } }'
        )
        findings_log = S.scan_code(self.src)
        log_f = [f for f in findings_log if f.rule_id == "LOG-SENSITIVE"]
        self.assertEqual(len(log_f), 1)
        self.assertNotIn("abcdefghijklmn", log_f[0].snippet)
        self.assertIn("[REDACTED", log_f[0].snippet)

        # NET-CLEARTEXT must redact embedded api_key
        (self.src / "NetTest.java").write_text(
            'class NetTest { String u = "http://api.example.com/v1?api_key=AIzaSyD-1234567890abcdefghijklmnopqrstu"; }'
        )
        findings_net = S.scan_code(self.src)
        net_f = [f for f in findings_net if f.rule_id == "NET-CLEARTEXT"]
        self.assertEqual(len(net_f), 1)
        self.assertNotIn("1234567890abcdefghijklmnopqrstu", net_f[0].snippet)
        self.assertIn("[REDACTED]", net_f[0].snippet)


class TestManifestExportedPartition(unittest.TestCase):
    """Verify component intent-filter partitioning and launcher activity exemptions."""

    def test_parse_manifest_captures_intent_filters(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "AndroidManifest.xml"
            path.write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">\n'
                '    <application>\n'
                '        <activity android:name=".MainActivity" android:exported="true">\n'
                '            <intent-filter>\n'
                '                <action android:name="android.intent.action.MAIN" />\n'
                '                <category android:name="android.intent.category.LAUNCHER" />\n'
                '            </intent-filter>\n'
                '            <intent-filter>\n'
                '                <action android:name="android.intent.action.VIEW" />\n'
                '                <category android:name="android.intent.category.DEFAULT" />\n'
                '                <category android:name="android.intent.category.BROWSABLE" />\n'
                '                <data android:scheme="secureaudit" android:host="login" />\n'
                '            </intent-filter>\n'
                '        </activity>\n'
                '    </application>\n'
                '</manifest>\n',
                encoding="utf-8",
            )
            data = S.parse_manifest(path)
        comp = data["components"][0]
        self.assertEqual(len(comp["intent_filters"]), 2)
        filter_launcher = comp["intent_filters"][0]
        self.assertEqual(filter_launcher["actions"], ["android.intent.action.MAIN"])
        self.assertEqual(filter_launcher["categories"], ["android.intent.category.LAUNCHER"])
        self.assertEqual(filter_launcher["schemes"], [])
        self.assertFalse(filter_launcher["has_data"])
        filter_deeplink = comp["intent_filters"][1]
        self.assertEqual(filter_deeplink["actions"], ["android.intent.action.VIEW"])
        self.assertIn("android.intent.category.BROWSABLE", filter_deeplink["categories"])
        self.assertEqual(filter_deeplink["schemes"], [("secureaudit", "login")])
        self.assertTrue(filter_deeplink["has_data"])

    def test_launcher_only_activity_is_exempt(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "activity",
                "name": "com.example.MainActivity",
                "exported": True,
                "intent_filters": [{
                    "actions": ["android.intent.action.MAIN"],
                    "categories": ["android.intent.category.LAUNCHER"],
                    "schemes": [],
                    "has_data": False,
                }],
            }],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))
        comp_findings = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-COMPONENTS"]
        self.assertEqual(len(comp_findings), 1)
        self.assertIn("launcher-exempt", comp_findings[0].evidence)
        self.assertIn("com.example.MainActivity", comp_findings[0].extra.get("launcher_exempt", []))

    def test_launcher_with_deeplink_exempts_launcher_registration_and_reports_deeplink(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "activity",
                "name": "com.example.MainActivity",
                "exported": True,
                "intent_filters": [
                    {
                        "actions": ["android.intent.action.MAIN"],
                        "categories": ["android.intent.category.LAUNCHER"],
                        "schemes": [],
                        "has_data": False,
                    },
                    {
                        "actions": ["android.intent.action.VIEW"],
                        "categories": ["android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"],
                        "schemes": [("secureaudit", "login")],
                        "has_data": True,
                    },
                ],
            }],
            "deeplinks": [{
                "component": "com.example.MainActivity",
                "type": "activity",
                "scheme": "secureaudit",
                "host": "login",
            }],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))
        deeplink_findings = [f for f in findings if f.rule_id == "MANIFEST-DEEPLINK"]
        self.assertEqual(len(deeplink_findings), 1)
        self.assertIn("secureaudit://login", deeplink_findings[0].evidence)
        comp_findings = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-COMPONENTS"]
        self.assertEqual(len(comp_findings), 1)
        self.assertIn("com.example.MainActivity", comp_findings[0].extra.get("launcher_exempt", []))

    def test_plain_exported_component_with_non_launcher_filter_fires_unguarded(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "receiver",
                "name": "com.example.BootReceiver",
                "exported": True,
                "intent_filters": [{
                    "actions": ["android.intent.action.BOOT_COMPLETED"],
                    "categories": [],
                    "schemes": [],
                    "has_data": False,
                }],
            }],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        no_perm = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-NO-PERM"]
        self.assertEqual(len(no_perm), 1)
        self.assertIn("com.example.BootReceiver", no_perm[0].evidence)

    def test_activity_alias_launcher_is_exempt(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "activity-alias",
                "name": "com.example.AliasMainActivity",
                "exported": True,
                "intent_filters": [{
                    "actions": ["android.intent.action.MAIN"],
                    "categories": ["android.intent.category.LAUNCHER"],
                    "schemes": [],
                    "has_data": False,
                }],
            }],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))
        comp_findings = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-COMPONENTS"]
        self.assertEqual(len(comp_findings), 1)
        self.assertIn("com.example.AliasMainActivity", comp_findings[0].extra.get("launcher_exempt", []))

    def test_main_action_without_launcher_category_is_not_exempt(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "activity",
                "name": "com.example.InternalActivity",
                "exported": True,
                "intent_filters": [{
                    "actions": ["android.intent.action.MAIN"],
                    "categories": ["android.intent.category.DEFAULT"],
                    "schemes": [],
                    "has_data": False,
                }],
            }],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        no_perm = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-NO-PERM"]
        self.assertEqual(len(no_perm), 1)
        self.assertIn("com.example.InternalActivity", no_perm[0].evidence)
        comp_findings = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-COMPONENTS"]
        self.assertEqual(len(comp_findings), 1)
        self.assertNotIn("com.example.InternalActivity", comp_findings[0].extra.get("launcher_exempt", []))

    def test_exported_component_without_intent_filters_is_not_exempt(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "activity",
                "name": "com.example.SecretActivity",
                "exported": True,
                "intent_filters": [],
            }],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        no_perm = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-NO-PERM"]
        self.assertEqual(len(no_perm), 1)
        self.assertIn("com.example.SecretActivity", no_perm[0].evidence)

    def test_launcher_with_permitted_companion_categories_is_exempt(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "activity",
                "name": "com.example.MainActivity",
                "exported": True,
                "intent_filters": [{
                    "actions": ["android.intent.action.MAIN"],
                    "categories": [
                        "android.intent.category.LAUNCHER",
                        "android.intent.category.DEFAULT",
                        "android.intent.category.LOCAL_INTERCEPTOR",
                        "android.intent.category.MULTIWINDOW_LAUNCHER",
                        "android.intent.category.MONKEY",
                        "android.intent.category.INFO",
                    ],
                    "schemes": [],
                    "has_data": False,
                }],
            }],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))
        comp_findings = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-COMPONENTS"]
        self.assertEqual(len(comp_findings), 1)
        self.assertIn("com.example.MainActivity", comp_findings[0].extra.get("launcher_exempt", []))

    def test_specialized_platform_launchers_are_exempt(self):
        for launcher_category in (
            "android.intent.category.LEANBACK_LAUNCHER",
            "android.intent.category.CAR_LAUNCHER",
        ):
            with self.subTest(category=launcher_category):
                data = {
                    "flags": {},
                    "components": [{
                        "tag": "activity",
                        "name": f"com.example.{launcher_category.split('.')[-1]}Activity",
                        "exported": True,
                        "intent_filters": [{
                            "actions": ["android.intent.action.MAIN"],
                            "categories": [launcher_category],
                            "schemes": [],
                            "has_data": False,
                        }],
                    }],
                    "deeplinks": [],
                    "custom_perms": [],
                }
                findings = S.manifest_findings(data, [], None)
                self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))

    def test_launcher_filter_with_data_is_not_exempt(self):
        # Intent filter declaring data specification or scheme cannot be a pure launcher filter
        data = {
            "flags": {},
            "components": [{
                "tag": "activity",
                "name": "com.example.DataMainActivity",
                "exported": True,
                "intent_filters": [{
                    "actions": ["android.intent.action.MAIN"],
                    "categories": ["android.intent.category.LAUNCHER"],
                    "schemes": [("custom", "host")],
                    "has_data": True,
                }],
            }],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        no_perm = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-NO-PERM"]
        self.assertEqual(len(no_perm), 1)
        self.assertIn("com.example.DataMainActivity", no_perm[0].evidence)

    def test_service_or_receiver_with_launcher_filter_is_not_exempt(self):
        # Only activities and activity-aliases can be legitimate application entry points
        data = {
            "flags": {},
            "components": [
                {
                    "tag": "service",
                    "name": "com.example.LauncherService",
                    "exported": True,
                    "intent_filters": [{
                        "actions": ["android.intent.action.MAIN"],
                        "categories": ["android.intent.category.LAUNCHER"],
                        "schemes": [],
                        "has_data": False,
                    }],
                },
                {
                    "tag": "receiver",
                    "name": "com.example.LauncherReceiver",
                    "exported": True,
                    "intent_filters": [{
                        "actions": ["android.intent.action.MAIN"],
                        "categories": ["android.intent.category.LAUNCHER"],
                        "schemes": [],
                        "has_data": False,
                    }],
                },
            ],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        no_perm_names = [f.evidence for f in findings if f.rule_id == "MANIFEST-EXPORTED-NO-PERM"]
        self.assertTrue(any("com.example.LauncherService" in ev for ev in no_perm_names))
        self.assertTrue(any("com.example.LauncherReceiver" in ev for ev in no_perm_names))


class TestNewRulesPackage3(unittest.TestCase):
    """Package 3 rules: native token shapes, TLS versions, FileProvider paths."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.src = self.root / "src"
        self.src.mkdir()
        self.old_config = C.CONFIG

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def _scan(self, text, target_sdk=None):
        (self.src / "T.java").write_text(text, encoding="utf-8")
        return S.scan_code(self.src, target_sdk=target_sdk)

    # ---------------- NET-TLS-VERSION ----------------

    def test_legacy_tls_versions_are_flagged(self):
        vuln = """
        class A {
            void a() throws Exception {
                SSLSocket s = (SSLSocket) SSLSocketFactory.getDefault().createSocket();
                s.setEnabledProtocols(new String[]{"TLSv1", "TLSv1.2"});
            }
            void b() throws Exception {
                SSLContext c = SSLContext.getInstance("SSLv3");
            }
            void c() throws Exception {
                SSLSocket t = (SSLSocket) SSLSocketFactory.getDefault().createSocket();
                t.setEnabledProtocols(new String[]{"SSL"});
            }
        }
        """
        findings = self._scan(vuln)
        tls = [f for f in findings if f.rule_id == "NET-TLS-VERSION"]
        self.assertEqual(len(tls), 1)
        self.assertEqual(tls[0].severity, "medium")
        self.assertEqual(tls[0].masvs, "MASVS-NETWORK-2")
        self.assertTrue(tls[0].remediation)
        self.assertTrue(tls[0].verify)

    def test_modern_protocols_are_not_flagged(self):
        safe = """
        class A {
            void a() throws Exception {
                SSLSocket s = (SSLSocket) SSLSocketFactory.getDefault().createSocket();
                s.setEnabledProtocols(new String[]{"TLSv1.2", "TLSv1.3"});
            }
            void b() throws Exception {
                SSLContext c = SSLContext.getInstance("TLS");
            }
            void c() throws Exception {
                SSLContext d = SSLContext.getInstance("TLSv1.3");
            }
        }
        """
        self.assertEqual([f for f in self._scan(safe) if f.rule_id == "NET-TLS-VERSION"], [])

    # ---------------- NATIVE-SECRET token shapes ----------------

    def _native(self, payload: bytes):
        lib = self.root / "lib" / "arm64-v8a" / "libnative.so"
        lib.parent.mkdir(parents=True)
        lib.write_bytes(b"\x7fELF" + payload)
        return S.scan_native(self.root / "lib")

    def test_native_token_shapes_are_detected(self):
        # \x00 separators keep each token in its own ASCII run, exactly as a
        # real ELF would; otherwise the header bytes fuse them into one string.
        findings = self._native(b"\x00ghp_" + b"A" * 36 + b"\x00"
                                + b"github_pat_" + b"B" * 22 + b"\x00"
                                + b"xoxb-1234567890abcdef\x00")
        secret = [f for f in findings if f.rule_id == "NATIVE-SECRET"]
        self.assertEqual(len(secret), 1, "one rule, one finding per library")
        self.assertEqual(secret[0].extra["occurrences"], 3)
        # Full shapes are redacted, so no raw token reaches the report.
        self.assertIn("[REDACTED]", secret[0].snippet)
        self.assertNotIn("AAAAAAAAAAAAAAAAAAAAAAAA", secret[0].snippet)

    def test_native_aiza_key_uses_short_threshold(self):
        # Widened from 35 to 30+ characters; still exact-cased so lowercase
        # blob text does not match.
        findings = self._native(b"\x00AIza" + b"C" * 30 + b"\x00aiza" + b"C" * 30 + b"\x00")
        secret = [f for f in findings if f.rule_id == "NATIVE-SECRET"]
        self.assertEqual(secret[0].extra["occurrences"], 1)

    def test_native_bare_prefix_does_not_match(self):
        findings = self._native(b"\x00ghp_ is the documented prefix for tokens\x00"
                                + b"see ghp_ tokens in the README\x00")
        self.assertEqual([f for f in findings if f.rule_id == "NATIVE-SECRET"], [])

    def test_native_secret_is_in_redact_rules(self):
        self.assertIn("NATIVE-SECRET", RC.REDACT_RULES)

    # ---------------- MANIFEST-FILEPROVIDER-PATHS ----------------

    def _tree(self, paths_xml, provider=None):
        """Build an apktool tree with res/xml + a manifest mentioning it."""
        res = self.root / "apktool" / "res" / "xml"
        res.mkdir(parents=True, exist_ok=True)
        (res / "file_paths.xml").write_text(paths_xml, encoding="utf-8")
        manifest = ('<?xml version="1.0" encoding="utf-8"?>'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                    'package="com.example"><application>'
                    + (provider or
                       '<provider android:name="androidx.core.content.FileProvider" '
                       'android:authorities="com.example.provider" android:exported="true">'
                       '<meta-data android:name="android.support.FILE_PROVIDER_PATHS" '
                       'android:value="@xml/file_paths"/></provider>')
                    + '</application></manifest>')
        (self.root / "apktool" / "AndroidManifest.xml").write_text(manifest, encoding="utf-8")
        return self.root / "apktool"

    def _paths(self, root):
        md = S.parse_manifest(root / "AndroidManifest.xml")
        return S._paths_finding(root, md)

    def test_root_path_is_high_and_cross_references_provider(self):
        root = self._tree(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<paths xmlns:android="http://schemas.android.com/apk/res/android">'
            '<root-path path="." /></paths>')
        finding = self._paths(root)
        self.assertEqual(finding.severity, "high")
        self.assertIn("root-path", finding.evidence)
        self.assertIn("FileProvider", finding.evidence)
        self.assertIn("fileprovider_paths", finding.as_dict()["extra"])
        self.assertEqual(finding.masvs, "MASVS-PLATFORM-1")

    def test_external_path_is_medium_and_scoped_is_not_flagged(self):
        root = self._tree(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<paths xmlns:android="http://schemas.android.com/apk/res/android">'
            '<external-path name="shared" path="Pictures/" /></paths>')
        finding = self._paths(root)
        self.assertEqual(finding.severity, "medium")
        scoped = self._tree(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<paths xmlns:android="http://schemas.android.com/apk/res/android">'
            '<files-path name="internal" path="images/" />'
            '<cache-path name="cache" path="http/" /></paths>')
        self.assertIsNone(self._paths(scoped))

    def test_traversal_path_escapes_its_directory(self):
        root = self._tree(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<paths xmlns:android="http://schemas.android.com/apk/res/android">'
            '<files-path name="images" path="../../databases/" /></paths>')
        finding = self._paths(root)
        self.assertEqual(finding.severity, "high")
        self.assertIn("escapes", finding.evidence)

    def test_paths_file_without_paths_root_is_ignored(self):
        # Matching is by root element, never by the *_paths.xml filename.
        root = self._tree(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<resources><string name="app_name">not paths</string></resources>')
        self.assertIsNone(self._paths(root))

    def test_manifest_without_meta_data_still_reports(self):
        root = self._tree(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<paths xmlns:android="http://schemas.android.com/apk/res/android">'
            '<root-path path="" /></paths>',
            provider='<provider android:name="com.example.MyProvider" '
                     'android:authorities="com.example.files" />')
        finding = self._paths(root)
        self.assertEqual(finding.severity, "high")
        self.assertNotIn("declared by", finding.evidence)

    def test_manifest_rules_entry_is_complete(self):
        rule = RM.MANIFEST_RULES["MANIFEST-FILEPROVIDER-PATHS"]
        for field in ("remediation", "verify", "impact", "description"):
            self.assertTrue(rule.get(field), field)
        self.assertIn("fileprovider_paths", RM.rule_slot_keys())
        # Distinct from the component-declaration rule, not a duplicate of it.
        exported = RM.MANIFEST_RULES["MANIFEST-EXPORTED-PROVIDER-PATH"]
        self.assertNotEqual(rule["id"], exported["id"])

    def test_pinning_config_no_longer_crashes_static(self):
        # A <pin-set> used to raise KeyError('MANIFEST-PINNING') because the id
        # was used by manifest_findings but missing from MANIFEST_RULES.
        root = self.root / "apktool"
        (root / "res" / "xml").mkdir(parents=True)
        (root / "AndroidManifest.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
            'package="com.example"><uses-sdk android:targetSdkVersion="34"/>'
            '<application/></manifest>', encoding="utf-8")
        (root / "res" / "xml" / "network_security_config.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<network-security-config><domain-config>'
            '<domain includeSubdomains="true">example.com</domain>'
            '<pin-set expiration="2027-01-01">'
            '<pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>'
            '</pin-set></domain-config></network-security-config>', encoding="utf-8")
        findings = S.manifest_findings(S.parse_manifest(root / "AndroidManifest.xml"),
                                       S._netcfg_findings(root / "res"), None)
        pinning = [f for f in findings if f.rule_id == "MANIFEST-PINNING"]
        self.assertEqual(len(pinning), 1)
        self.assertEqual(pinning[0].severity, "info")
        self.assertTrue(pinning[0].remediation)

    def test_every_mk_callsite_id_exists_in_manifest_rules(self):
        """`static._mk()` used to KeyError on an id missing from
        MANIFEST_RULES, aborting the static stage for every APK. Assert the
        two lists cannot drift again."""
        src = "\n".join(
            p.read_text(errors="replace")
            for p in sorted((ROOT / "audit" / "lib").glob("static*.py"))
        )
        used = set(re.findall(r'_mk\(\s*["\']([A-Z][A-Z0-9-]*)["\']', src))
        self.assertTrue(used, "no _mk() call sites found - did the signature change?")
        unknown = sorted(used - set(RM.MANIFEST_RULES))
        self.assertEqual(unknown, [],
                         f"_mk() ids missing from MANIFEST_RULES: {unknown}")
        # every used id resolves through the guarded lookup
        for rid in sorted(used):
            self.assertIsNotNone(RM.lookup(rid))

    def test_lookup_names_the_missing_id(self):
        # A missing id must fail loudly *and* name itself, not deep in a scan.
        with self.assertRaises(KeyError) as ctx:
            RM.lookup("MANIFEST-DOES-NOT-EXIST")
        self.assertIn("MANIFEST-DOES-NOT-EXIST", str(ctx.exception))


class TestNewRulesNativeAndFallback(unittest.TestCase):
    """Rules added for crypto padding, WebView hardening, auth, privacy,
    plus the native (.so) and smali fallback scanners."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.CONFIG = {"scan": {"skip_thirdparty_paths": []}}
        self.td = tempfile.TemporaryDirectory()
        self.src = Path(self.td.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def _scan(self, text):
        (self.src / "T.java").write_text(text)
        return S.scan_code(self.src)

    # ---------------- individual rules ----------------

    def test_rsa_pkcs1_padding_flagged(self):
        self.assertTrue(any(f.rule_id == "CRYPTO-RSA-PKCS1" for f in self._scan(
            'class A { void f() throws Exception { Cipher.getInstance("RSA/ECB/PKCS1Padding"); } }')))
        # OAEP is fine
        self.assertFalse(any(f.rule_id == "CRYPTO-RSA-PKCS1" for f in self._scan(
            'class A { void f() throws Exception { Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); } }')))

    def test_webview_http_auth_proceed_flagged(self):
        self.assertTrue(any(f.rule_id == "WEB-HTTPAUTH-PROCEED" for f in self._scan("""
        class A extends WebViewClient {
            public void onReceivedHttpAuthRequest(WebView view, HttpAuthHandler handler, String host, String realm) {
                handler.proceed("user", "pass");
            }
        }
        """)))
        self.assertFalse(any(f.rule_id == "WEB-HTTPAUTH-PROCEED" for f in self._scan("""
        class A extends WebViewClient {
            public void onReceivedHttpAuthRequest(WebView view, HttpAuthHandler handler, String host, String realm) {
                handler.cancel();
            }
        }
        """)))

    def test_webview_universal_file_access_flagged(self):
        self.assertTrue(any(f.rule_id == "WEB-UNIVERSAL-FILE-ACCESS" for f in self._scan(
            'class A { void f(WebSettings s) { s.setAllowUniversalAccessFromFileURLs(true); } }')))
        self.assertFalse(any(f.rule_id == "WEB-UNIVERSAL-FILE-ACCESS" for f in self._scan(
            'class A { void f(WebSettings s) { s.setAllowUniversalAccessFromFileURLs(false); } }')))

    def test_biometric_without_crypto_object_flagged(self):
        self.assertTrue(any(f.rule_id == "AUTH-BIOMETRIC-NO-CRYPTO" for f in self._scan("""
        class A {
            void f(BiometricPrompt p, BiometricPrompt.PromptInfo info) { p.authenticate(info); }
        }
        """)))
        self.assertFalse(any(f.rule_id == "AUTH-BIOMETRIC-NO-CRYPTO" for f in self._scan("""
        class A {
            void f(BiometricPrompt p, BiometricPrompt.PromptInfo info) {
                p.authenticate(new BiometricPrompt.CryptoObject(cipher), info);
            }
        }
        """)))

    def test_app_visibility_enumeration_flagged(self):
        self.assertTrue(any(f.rule_id == "PRIV-APP-VISIBILITY" for f in self._scan(
            'class A { void f(PackageManager pm) { pm.getInstalledPackages(0); } }')))
        self.assertFalse(any(f.rule_id == "PRIV-APP-VISIBILITY" for f in self._scan(
            'class A { void f(PackageManager pm) { pm.getPackageInfo("com.x", 0); } }')))

    def test_register_receiver_requires_sdk_gate(self):
        vulnerable = """
        class A {
            void f(Context c, BroadcastReceiver r, IntentFilter f) { c.registerReceiver(r, f); }
        }
        """
        (self.src / "T.java").write_text(vulnerable)
        self.assertTrue(any(f.rule_id == "IPC-RECEIVER-UNEXPORTED"
                            for f in S.scan_code(self.src, target_sdk=34)))
        # Explicit flag means the finding must not fire at any SDK level,
        # for either flag value (NOT_EXPORTED *and* the valid EXPORTED form).
        for flag in ("Context.RECEIVER_NOT_EXPORTED", "Context.RECEIVER_EXPORTED"):
            (self.src / "T.java").write_text(f"""
            class A {{
                void f(Context c, BroadcastReceiver r, IntentFilter f) {{
                    c.registerReceiver(r, f, {flag});
                }}
            }}
            """)
            self.assertFalse(any(f.rule_id == "IPC-RECEIVER-UNEXPORTED"
                                 for f in S.scan_code(self.src, target_sdk=34)), flag)
        (self.src / "T.java").write_text(vulnerable)
        self.assertTrue(any(f.rule_id == "IPC-RECEIVER-UNEXPORTED"
                            for f in S.scan_code(self.src, target_sdk=None)))

    def test_new_code_rules_have_remediation_metadata(self):
        ids = {"CRYPTO-RSA-PKCS1", "WEB-HTTPAUTH-PROCEED", "WEB-UNIVERSAL-FILE-ACCESS",
               "AUTH-BIOMETRIC-NO-CRYPTO", "PRIV-APP-VISIBILITY", "IPC-RECEIVER-UNEXPORTED"}
        for rid in ids:
            self.assertTrue(RC.RULE_META.get(rid, {}).get("remediation"), rid)
            self.assertTrue(RC.RULE_META.get(rid, {}).get("verify"), rid)

    # ---------------- native library scanner ----------------

    def test_native_scan_finds_endpoint_and_secret(self):
        lib = self.src / "apktool" / "lib" / "arm64-v8a" / "libnative.so"
        lib.parent.mkdir(parents=True)
        lib.write_bytes(
            b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
            + b"prefix http://api.example.test/v1/login suffix\x00"
            + b"AKIAIOSFODNN7EXAMPLE\x00"
            + b"libc.so\x00"
            + b"harmless local string without endpoints\x00"
        )
        findings = S.scan_native(self.src / "apktool" / "lib")
        rids = {f.rule_id for f in findings}
        self.assertIn("NATIVE-CLEARTEXT", rids)
        self.assertIn("NATIVE-SECRET", rids)
        secret = [f for f in findings if f.rule_id == "NATIVE-SECRET"][0]
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", secret.snippet)
        self.assertIn("[REDACTED]", secret.snippet)
        cleartext = [f for f in findings if f.rule_id == "NATIVE-CLEARTEXT"][0]
        self.assertIn("api.example.test", cleartext.evidence + cleartext.snippet)

    def test_native_scan_empty_directory(self):
        (self.src / "apktool" / "lib").mkdir(parents=True)
        self.assertEqual(S.scan_native(self.src / "apktool" / "lib"), [])

    def test_native_secret_matches_every_keyword_casing(self):
        lib = self.src / "apktool" / "lib" / "arm64-v8a" / "libnative.so"
        lib.parent.mkdir(parents=True)
        lib.write_bytes(
            b"\x7fELF" + b"API_KEY=ABCDEFGHIJKLMNOP1234\x00"
            + b"Token: abcdefghijklmnop1234\x00"
            + b"password=abcdefghijklmnop1234\x00"
            + b"akiaiosfodnn7example\x00"
        )
        findings = S.scan_native(self.src / "apktool" / "lib")
        secret = [f for f in findings if f.rule_id == "NATIVE-SECRET"]
        self.assertTrue(secret)
        # All three keyword casings are detected; lowercase "akia..." is not,
        # so blob text does not false-positive on the token shapes.
        self.assertEqual(secret[0].extra["occurrences"], 3)

    def test_native_cleartext_is_case_insensitive(self):
        lib = self.src / "apktool" / "lib" / "x86_64" / "libnative.so"
        lib.parent.mkdir(parents=True)
        lib.write_bytes(b"\x7fELF" + b"prefix HTTP://API.EXAMPLE.TEST/v1 suffix\x00")
        findings = S.scan_native(self.src / "apktool" / "lib")
        self.assertTrue(any(f.rule_id == "NATIVE-CLEARTEXT" for f in findings))

    def test_secret_shaped_rules_are_registered_for_redaction(self):
        # AGENTS.md convention: rules whose match can carry a live secret must
        # be listed in REDACT_RULES; the renderer honours that list.
        known = {r["id"] for r in RC.RULES} | {r["id"] for r in RC.NATIVE_RULES}
        for rid in sorted(known):
            if "SECRET" in rid or rid == "NATIVE-SECRET":
                self.assertIn(rid, RC.REDACT_RULES, rid)

    def test_report_redacts_snippets_of_secret_rules(self):
        block = R._block({
            "rule_id": "NATIVE-SECRET", "title": "Secret literal", "severity": "high",
            "masvs": "MASVS-STORAGE-2", "confidence": "potential",
            "evidence": "e", "location": "lib/libnative.so",
            "snippet": "api_key=SUPERSECRETVALUE1234567890",
        }, 1)
        self.assertNotIn("SUPERSECRETVALUE1234567890", block)
        self.assertIn("[REDACTED]", block)

    def test_every_redact_rule_masks_secret_values(self):
        samples = {
            "CRYPTO-HARDCODED-KEY": ('new SecretKeySpec(secret_key="hardcodedKeyVal99".getBytes(), "AES")', "hardcodedKeyVal99"),
            "IPC-CLIPBOARD-LEAK": ('ClipData.newPlainText("lbl", "clipSecretVal99")', "clipSecretVal99"),
            "PRIV-CLIPBOARD-SENSITIVE": ('ClipData.newPlainText("auth", "privClipSecret99")', "privClipSecret99"),
            "STORE-PLAINTEXT": ('ed.putString("token", "plainStoreVal99").apply()', "plainStoreVal99"),
            "NATIVE-SECRET": ("api_key=NATIVE_SECRET_VAL_99", "NATIVE_SECRET_VAL_99"),
            "SECRET-ASSIGN": ('secret="assignSecretVal99"', "assignSecretVal99"),
            "SECRET-PRIVATEKEY": ('private_key="MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBK"', "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBK"),
            "SECRET-GOOGLE-API": ("AIzaSyDummyKeyValue1234567890abcd", "DummyKeyValue1234567890abcd"),
            "SECRET-AWS-KEY": ("AKIAIOSFODNN7EXAMPL9", "IOSFODNN7EXAMPL9"),
            "SECRET-FIREBASE-URL": ("firebase_token=fbSecretToken9999", "fbSecretToken9999"),
            "SECRET-SLACK-WEBHOOK": ("https://hooks.slack.com/services/T12345/B67890/abcdefghij123456", "abcdefghij123456"),
            "SECRET-JWT-TOKEN": ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sigValueHere99", "sigValueHere99"),
            "SECRET-STRIPE-KEY": ("sk_live_51AbCdEfGhIjKlMnOpQr", "CdEfGhIjKlMnOpQr"),
            "KT-COMPANION-SECRET": ('const val API_KEY = "kotlinSecretVal99"', "kotlinSecretVal99"),
            "NATIVE-CRYPTO-STATIC-IV": ("encryption_key=STATIC_IV_VAL_99", "STATIC_IV_VAL_99"),
            "NATIVE-HARDENING-RPATH": ("secret=RPATH_SECRET_VAL_99", "RPATH_SECRET_VAL_99"),
            "CRYPTO-ATTESTATION-CHALLENGE": ('token="attestChallengeVal99"', "attestChallengeVal99"),
            "XPLAT-RN-SECRET": ('const api_token = "xplatRnSecretVal_99"', "xplatRnSecretVal_99"),
            "XPLAT-FLUTTER-SECRET": ('const client_secret = "xplatFlutterSecret_99"', "xplatFlutterSecret_99"),
            "XPLAT-UNITY-SECRET": ('const auth_secret = "xplatUnitySecret_99"', "xplatUnitySecret_99"),
            "XPLAT-XAMARIN-SECRET": ('const db_password = "xplatXamarinSecret_99"', "xplatXamarinSecret_99"),
            "XPLAT-CORDOVA-SECRET": ('const app_secret = "xplatCordovaSecret_99"', "xplatCordovaSecret_99"),
            "XPLAT-CAPACITOR-SECRET": ('const api_secret = "xplatCapacitorSecret_99"', "xplatCapacitorSecret_99"),
        }
        self.assertEqual(set(samples), RC.REDACT_RULES)
        for rid in sorted(RC.REDACT_RULES):
            snippet, secret_val = samples[rid]
            with self.subTest(rule_id=rid):
                block = R._block({
                    "rule_id": rid,
                    "title": "Secret material",
                    "severity": "high",
                    "masvs": "MASVS-STORAGE-2",
                    "confidence": "potential",
                    "evidence": "https://api.example.test/v1?token=abcdefghijklmnop1234",
                    "location": "src/Config.java",
                    "files": ["src/Config.java?api_key=FILESECRETVAL99"],
                    "locations": [{"file": "src/Other.java?secret=LOCSECRETVAL99", "line": 12}],
                    "extra": {"note": "token=EXTRASECRETVAL99"},
                    "description": "password=DESCSECRETVAL99",
                    "snippet": snippet,
                }, 1)
                for leaked in (
                    secret_val,
                    "abcdefghijklmnop1234",
                    "FILESECRETVAL99",
                    "LOCSECRETVAL99",
                    "DESCSECRETVAL99",
                ):
                    self.assertNotIn(leaked, block)
                self.assertIn("[REDACTED", block)

    def test_report_redacts_evidence_and_location(self):
        # Evidence is built by every engine, and ZAP's embeds the request URL -
        # whose query string can carry a live token - so the render boundary
        # redacts it too, for every rule, not just REDACT_RULES ones.
        block = R._block({
            "rule_id": "ZAP-X", "title": "Passive proxy alert", "severity": "medium",
            "masvs": "MASVS-NETWORK-1", "confidence": "likely",
            "evidence": "https://api.example.test/v1?token=abcdefghijklmnop1234 — header absent",
            "location": "https://api.example.test/v1?token=abcdefghijklmnop1234",
            "snippet": "",
        }, 1)
        self.assertNotIn("abcdefghijklmnop1234", block)
        self.assertIn("[REDACTED]", block)
        # Unmarked text must survive untouched.
        plain = R._block({
            "rule_id": "NET-CLEARTEXT", "title": "Cleartext", "severity": "medium",
            "masvs": "MASVS-NETWORK-1", "confidence": "confirmed",
            "evidence": "http://api.example.test/v1", "location": "A.java",
            "snippet": "",
        }, 1)
        self.assertIn("http://api.example.test/v1", plain)

    # ---------------- smali fallback ----------------

    def test_smali_fallback_scan_and_noise_control(self):
        app = self.src / "smali" / "com" / "app"
        app.mkdir(parents=True)
        (app / "MainActivity.smali").write_text("""
.class public Lcom/app/MainActivity;
.super Ljava/lang/Object;

.method public f()V
    const-string v0, "http://api.example.test/v1/login"
    const-string v1, "http://schemas.android.com/apk/res/android"
    const-string v2, "AES/ECB/PKCS5Padding"
    const-string v3, "MD5"
    invoke-static {v2}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    invoke-virtual {p0, v3}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
    invoke-virtual {v0}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;
    invoke-static {}, Landroid/os/Environment;->getExternalStorageDirectory()Ljava/io/File;
    const-string v4, "www.w3.org/2000/svg"
    return-void
.end method
""")
        findings = S.scan_smali(self.src / "smali")
        rids = {f.rule_id for f in findings}
        self.assertIn("NET-CLEARTEXT", rids)
        self.assertIn("CRYPTO-ECB", rids)
        self.assertIn("CRYPTO-LEGACY", rids)
        self.assertIn("IPC-EXEC", rids)
        self.assertIn("STORE-EXTERNAL", rids)
        # XML namespaces must not be reported as cleartext endpoints, and every
        # smali finding must carry remediation/verify like the Java findings.
        for f in findings:
            self.assertNotIn("schemas.android.com", f.snippet)
            self.assertNotIn("www.w3.org", f.snippet)
            self.assertTrue(f.remediation, f.rule_id)
            self.assertTrue(f.verify, f.rule_id)

    def test_smali_modern_hash_algorithm_is_not_legacy(self):
        # In smali the algorithm lives in a register, so MessageDigest must
        # not be flagged on its own: SHA-256 is the modern default.
        app = self.src / "smali" / "com" / "app"
        app.mkdir(parents=True)
        (app / "H.smali").write_text(
            'const-string v3, "SHA-256"\n'
            'invoke-virtual {v3}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;\n')
        self.assertFalse(any(f.rule_id == "CRYPTO-LEGACY" for f in S.scan_smali(self.src / "smali")))
        (app / "H.smali").write_text(
            'const-string v3, "MD5"\n'
            'invoke-virtual {v3}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;\n')
        legacy = [f for f in S.scan_smali(self.src / "smali") if f.rule_id == "CRYPTO-LEGACY"]
        self.assertEqual(len(legacy), 1)

    def test_smali_skips_thirdparty(self):
        glide = self.src / "smali" / "com" / "bumptech" / "glide"
        glide.mkdir(parents=True)
        (glide / "G.smali").write_text('const-string v0, "http://api.example.test/v1"')
        self.assertEqual(S.scan_smali(self.src / "smali"), [])

    # ---------------- manifest permission tier ----------------

    def test_manifest_query_all_packages_is_reported(self):
        data = {"flags": {}, "components": [], "custom_perms": [],
                "uses_permissions": ["android.permission.QUERY_ALL_PACKAGES",
                                     "android.permission.INTERNET"]}
        findings = S.manifest_findings(data, [], None)
        vis = [f for f in findings if f.rule_id == "MANIFEST-APP-VISIBILITY"]
        self.assertEqual(len(vis), 1)
        self.assertEqual(vis[0].severity, "low")
        self.assertIn("QUERY_ALL_PACKAGES", vis[0].evidence)
        # It must not be folded into the dangerous-permission rule, or a
        # baseline entry for that rule would also suppress this one.
        self.assertFalse(any(f.rule_id == "MANIFEST-DANGEROUS-PERMS" for f in findings))

    def test_min_target_sdk_gating_preserves_default(self):
        # Without a target SDK the rule still applies (defensive default).
        (self.src / "T.java").write_text(
            'class A { void f(Context c, BroadcastReceiver r, IntentFilter f) { c.registerReceiver(r, f); } }')
        self.assertTrue(any(f.rule_id == "IPC-RECEIVER-UNEXPORTED" for f in S.scan_code(self.src)))


class TestFrameworkDetection(unittest.TestCase):
    """Framework fingerprinting must be evidence-based and never scored."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.tree = self.root / "apktool"

    def tearDown(self):
        self.td.cleanup()

    def _marker(self, rel):
        path = self.tree / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")

    def test_flutter_is_detected_from_assets_and_library(self):
        self._marker("assets/flutter_assets")
        self._marker("lib/arm64-v8a/libflutter.so")
        self._marker("AndroidManifest.xml")
        fw = S.detect_framework(self.tree)
        self.assertEqual(fw["name"], "flutter")
        self.assertEqual(fw["language"], "Dart")
        self.assertTrue(fw["opaque"])
        self.assertIn("assets/flutter_assets", fw["evidence"])
        self.assertIn("lib/arm64-v8a/libflutter.so", fw["evidence"])
        finding = S._framework_finding(fw)
        self.assertEqual(finding.rule_id, "MANIFEST-FRAMEWORK")
        self.assertEqual(finding.severity, "info")
        self.assertEqual(finding.confidence, "confirmed")

    def test_react_native_bundle_is_detected(self):
        self._marker("assets/index.android.bundle")
        fw = S.detect_framework(self.tree)
        self.assertEqual(fw["name"], "react-native")
        self.assertEqual(fw["language"], "JavaScript")
        self.assertTrue(fw["opaque"])

    def test_capacitor_config_is_detected(self):
        self._marker("assets/capacitor.config.json")
        fw = S.detect_framework(self.tree)
        self.assertEqual(fw["name"], "capacitor")
        self.assertTrue(fw["opaque"])

    def test_native_library_alone_is_not_opaque(self):
        # A JNI library is covered by the native rule surface, so the app is
        # not reported as an opaque runtime.
        self._marker("lib/arm64-v8a/libfoo.so")
        fw = S.detect_framework(self.tree)
        self.assertEqual(fw["name"], "native")
        self.assertFalse(fw["opaque"])
        self.assertEqual(fw["native_libraries"], 1)
        self.assertIsNone(S._framework_finding(fw))

    def test_plain_java_app_has_no_framework(self):
        self._marker("AndroidManifest.xml")
        self._marker("smali/com/example/MainActivity.smali")
        fw = S.detect_framework(self.tree)
        self.assertEqual(fw["name"], "java")
        self.assertFalse(fw["opaque"])
        self.assertIsNone(S._framework_finding(fw))

    def test_missing_tree_is_unknown(self):
        fw = S.detect_framework(self.root / "nope")
        self.assertEqual(fw["name"], "unknown")
        self.assertFalse(fw["opaque"])
        self.assertIsNone(S._framework_finding(fw))

    def test_framework_is_recorded_in_manifest_rules(self):
        rule = RM.MANIFEST_RULES["MANIFEST-FRAMEWORK"]
        self.assertEqual(rule["severity"], "info")
        self.assertEqual(rule["masvs"], "MASVS-RESILIENCE-1")
        self.assertTrue(rule.get("remediation"))
        self.assertTrue(rule.get("verify"))
        self.assertIn("framework", RM.rule_slot_keys())

    def test_framework_block_and_limitation_track_opacity(self):
        flutter = {"name": "flutter", "language": "Dart", "opaque": True,
                   "evidence": ["assets/flutter_assets"]}
        self.assertIn("**Framework:** flutter", R._framework_block(flutter))
        self.assertIn("application logic in Dart", R._framework_block(flutter))
        self.assertIn("Dart bytecode", R._framework_limit(flutter))
        for plain in ({"name": "java", "opaque": False},
                      {"name": "native", "opaque": False},
                      {"name": "unknown"}, {}):
            self.assertEqual(R._framework_block(plain), "")
            self.assertEqual(R._framework_limit(plain), "")

    def test_report_reads_framework_from_static_json_fallback(self):
        # `clean` may remove static.json but keeps inventory.json; the report
        # must fall back to whichever survives instead of losing the note.
        work = self.root / "work"
        pkg_dir = work / "com.example"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": "com.example"}))
        (pkg_dir / "static.json").write_text(json.dumps({
            "framework": {"name": "flutter", "language": "Dart", "opaque": True,
                          "evidence": ["assets/flutter_assets"]}}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            self.assertEqual(R.run([apk]), 0)
        report = (self.root / "reports" / "com.example-report.md").read_text()
        self.assertIn("**Framework:** flutter", report)
        self.assertIn("Dart bytecode", report)


class TestCleanAndZapTargets(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def test_zap_export_target_precedence(self):
        args = A.build_parser().parse_args(["zap", "export", "--out", "/tmp/zed"])
        self.assertEqual(A.zap_export_target(args), Path("/tmp/zed"))

    def test_zap_export_target_out_wins_over_apk(self):
        apk = self.root / "app.apk"
        args = A.build_parser().parse_args(["zap", "export", "--out", "/tmp/zed", "--apk", str(apk)])
        self.assertEqual(A.zap_export_target(args), Path("/tmp/zed"))

    def test_zap_export_target_auto_attribution_single(self):
        work = self.root / "work"
        (work / "com.app.one" / "dynamic").mkdir(parents=True)
        (work / "com.app.two").mkdir(parents=True)
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}):
            args = A.build_parser().parse_args(["zap", "export"])
            self.assertEqual(A.zap_export_target(args), work / "com.app.one" / "dynamic" / "zap")

    def test_zap_export_target_auto_attribution_ambiguous(self):
        work = self.root / "work"
        (work / "com.app.one" / "dynamic").mkdir(parents=True)
        (work / "com.app.two" / "dynamic").mkdir(parents=True)
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}):
            args = A.build_parser().parse_args(["zap", "export"])
            with self.assertRaises(SystemExit) as cm:
                A.zap_export_target(args)
            self.assertEqual(cm.exception.code, 2)

    def test_zap_export_target_auto_attribution_none(self):
        work = self.root / "work"
        (work / "com.app.one").mkdir(parents=True)
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}):
            args = A.build_parser().parse_args(["zap", "export"])
            with self.assertRaises(SystemExit) as cm:
                A.zap_export_target(args)
            self.assertEqual(cm.exception.code, 2)

    def test_zap_export_apk_uses_package_workdir(self):
        work = self.root / "work"
        pkg_dir = work / "com.example.app"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}):
            args = A.build_parser().parse_args(["zap", "export", "--apk", str(apk)])
            self.assertEqual(A.zap_export_target(args), pkg_dir / "dynamic" / "zap")

    def test_all_with_dynamic_accepts_duration_and_opts(self):
        # The README documents `all --with-dynamic [--duration 30] [--proxy]`;
        # the parser must accept everything the handler reads.
        args = A.build_parser().parse_args(
            ["all", "--with-dynamic", "--duration", "45", "--proxy", "--spoof",
             "--hide-root", "--unpin"])
        self.assertEqual(args.duration, 45)
        self.assertTrue(args.with_dynamic and args.proxy)
        self.assertTrue(args.spoof and args.hide_root and args.unpin)
        args = A.build_parser().parse_args(["all", "--skip", "dynamic", "--with-dynamic"])
        self.assertIn("dynamic", args.skip)

    def test_report_and_all_parsers_accept_confidence_and_potential_flags(self):
        """CLI parsers for report and all commands accept confidence threshold and potential flags."""
        args_rep = A.build_parser().parse_args([
            "report", "--fail-on", "high", "--fail-on-confidence", "confirmed", "--include-potential"
        ])
        self.assertEqual(args_rep.fail_on, "high")
        self.assertEqual(args_rep.fail_on_confidence, "confirmed")
        self.assertTrue(args_rep.include_potential)

        args_all = A.build_parser().parse_args([
            "all", "--fail-on", "medium", "--fail-on-confidence", "potential", "--include-potential"
        ])
        self.assertEqual(args_all.fail_on, "medium")
        self.assertEqual(args_all.fail_on_confidence, "potential")
        self.assertTrue(args_all.include_potential)

    def test_clean_reclaims_only_intermediates(self):
        from lib import clean as CL

        pkg = self.root / "work" / "com.example"
        (pkg / "apktool").mkdir(parents=True)
        (pkg / "apktool" / "AndroidManifest.xml").write_text("x" * 1000)
        (pkg / "jadx" / "sources").mkdir(parents=True)
        (pkg / "jadx" / "sources" / "A.java").write_text("y" * 500)
        (pkg / "dynamic" / "zap").mkdir(parents=True)
        (pkg / "dynamic" / "events.json").write_text("z" * 1000)
        (pkg / "dynamic" / "findings.json").write_text('{"findings": []}')
        (pkg / "dynamic" / "zap" / "zap_passive.json").write_text("{}")
        for sca_dir in ("dc-apk", "jars", "dc-jars"):
            d = pkg / sca_dir
            d.mkdir(parents=True)
            (d / "scratch.bin").write_text("s" * 200)
        (pkg / "mobsf").mkdir(parents=True)
        (pkg / "mobsf" / "out").mkdir()
        (pkg / "mobsf" / "out" / "f.txt").write_text("m" * 100)
        (pkg / "static.json").write_text("{}")
        (pkg / "apk.path").write_text("/nowhere/app.apk")
        self.assertGreater(CL.size_of(pkg), 0)
        freed = CL.clean_dir(pkg)
        self.assertGreater(freed, 0)
        # Every intermediate the SCA stage creates is reclaimed - the three
        # scratch dirs are re-created by the next `sca` run.
        for gone in ("apktool", "jadx", "mobsf", "dc-apk", "jars", "dc-jars"):
            self.assertFalse((pkg / gone).exists(), gone)
        # Dynamic/ZAP results are findings, not intermediates: they survive
        self.assertTrue((pkg / "dynamic" / "findings.json").exists())
        self.assertTrue((pkg / "dynamic" / "zap" / "zap_passive.json").exists())
        # ...while the scratch the findings were derived from does not
        self.assertFalse((pkg / "dynamic" / "events.json").exists())
        # Results and the workdir marker survive so `report` still works
        self.assertTrue((pkg / "static.json").exists())
        self.assertTrue((pkg / "apk.path").exists())

    def test_clean_requires_yes_when_not_interactive(self):
        from lib import clean as CL

        pkg = self.root / "work" / "com.example"
        (pkg / "jadx").mkdir(parents=True)
        (pkg / "jadx" / "A.java").write_text("z" * 64)
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(self.root / "work")}), \
             mock.patch.object(sys.__stdin__, "isatty", return_value=False):
            self.assertEqual(CL.run([], yes=False), 1)
            self.assertTrue((pkg / "jadx").exists())
            self.assertEqual(CL.run([], yes=True), 0)
            self.assertFalse((pkg / "jadx").exists())

    def test_clean_all_targets_every_workdir(self):
        from lib import clean as CL

        for name in ("com.a", "com.b"):
            (self.root / "work" / name / "apktool").mkdir(parents=True)
            (self.root / "work" / name / "apktool" / "f").write_text("q" * 32)
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(self.root / "work")}):
            self.assertEqual(CL.run([], yes=True), 0)
            for name in ("com.a", "com.b"):
                self.assertFalse((self.root / "work" / name / "apktool").exists())


class TestReportBaselineAndCoverage(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.baseline_file = self.root / "baseline.json"

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def test_masvs_table_verdicts(self):
        findings = [
            {"rule_id": "NET-TRUST-ALL", "title": "TLS trust-all", "severity": "critical",
             "masvs": "MASVS-NETWORK-2", "evidence": "e"},
            {"rule_id": "STORE-ENCRYPTED-DATASTORE", "title": "Encrypted DataStore", "severity": "info",
             "masvs": "MASVS-STORAGE-1", "positive": True, "evidence": "e"},
            {"rule_id": "MANIFEST-SDK", "title": "old target sdk", "severity": "info",
             "masvs": "MASVS-RESILIENCE-2", "evidence": "e"},
        ]
        self.assertNotIn("PLAT-ENCRYPTED-SP", RC.POSITIVE)
        self.assertNotIn("PLAT-ENCRYPTED-SP", R.POSITIVE_IDS)
        self.assertIn("STORE-ENCRYPTED-DATASTORE", RC.POSITIVE)
        self.assertIn("STORE-ENCRYPTED-DATASTORE", R.POSITIVE_IDS)
        table = R._masvs_table(findings)
        self.assertIn("| MASVS-NETWORK-2 | 1 | Critical | fail |", table)
        self.assertIn("| MASVS-STORAGE-1 | 0 | Informational | positive |", table)
        self.assertIn("| MASVS-RESILIENCE-2 | 1 | Informational | info |", table)

    def test_masvs_table_ignores_suppressed(self):
        findings = [
            {"rule_id": "X", "title": "t", "severity": "critical",
             "masvs": "MASVS-NETWORK-2", "suppressed": True, "evidence": "e"},
        ]
        self.assertIn("| MASVS-NETWORK-2 | 0 | Critical | accepted risk |", R._masvs_table(findings))

    def test_baseline_suppresses_and_removes_from_score(self):
        self.baseline_file.write_text(json.dumps({"suppressions": [
            {"rule_id": "RULE-X", "reason": "accepted by CISO", "by": "ana", "date": "2026-01-10"},
        ]}))
        findings = [{"rule_id": "RULE-X", "severity": "critical", "confidence": "confirmed",
                     "evidence": "e", "location": "l"}]
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file):
            R.apply_baseline(findings)
            self.assertTrue(findings[0]["suppressed"])
            self.assertEqual(findings[0]["suppression"]["reason"], "accepted by CISO")
            self.assertEqual(findings[0]["suppression"]["by"], "ana")
            score, rating = R._score(findings)
            self.assertEqual(score, 100)
            self.assertEqual(rating, "no material findings")

    def test_baseline_package_scope_is_enforced(self):
        self.baseline_file.write_text(json.dumps({"suppressions": [
            {"rule_id": "RULE-X", "reason": "r", "package": "com.other"},
            {"rule_id": "RULE-Y", "reason": "r"},
        ]}))
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file):
            unmatch = [{"rule_id": "RULE-X", "severity": "high", "evidence": "e"}]
            R.apply_baseline(unmatch, package="com.example")
            self.assertFalse(unmatch[0].get("suppressed"))
            match = [{"rule_id": "RULE-X", "severity": "high", "evidence": "e"}]
            R.apply_baseline(match, package="com.other")
            self.assertTrue(match[0].get("suppressed"))
            unscoped = [{"rule_id": "RULE-Y", "severity": "high", "evidence": "e"}]
            R.apply_baseline(unscoped, package="com.example")
            self.assertTrue(unscoped[0].get("suppressed"))

    def test_baseline_garbage_is_ignored(self):
        self.baseline_file.write_text("{ not json")
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file):
            findings = [{"rule_id": "RULE-X", "severity": "high", "evidence": "e"}]
            R.apply_baseline(findings)
            self.assertEqual(R.load_baseline(), [])
            self.assertFalse(findings[0].get("suppressed"))

    def test_engagement_block_tracks_config(self):
        C.CONFIG = {"project": {"name": "Engagement Name", "engagement": "ref-1",
                                "authorization_ref": "auth-2"}}
        block = R._engagement_block()
        self.assertIn("Engagement Name", block)
        self.assertIn("ref-1", block)
        self.assertIn("auth-2", block)
        C.CONFIG = {"project": {}}
        self.assertEqual(R._engagement_block(), "")

    def test_report_run_fail_on_gate(self):
        work = self.root / "work"
        pkg_dir = work / "com.example"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": "com.example"}))
        (pkg_dir / "static.json").write_text(json.dumps({"findings": [
            {"rule_id": "HIGH-1", "title": "high issue", "severity": "high",
             "confidence": "confirmed", "evidence": "e", "location": "l"}]}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            self.assertEqual(R.run([apk], fail_on="high"), 3)
            self.assertEqual(R.run([apk], fail_on="critical"), 0)

    def test_report_run_fail_on_confidence_threshold(self):
        """Build gating only fails on findings meeting the minimum confidence threshold."""
        work = self.root / "work"
        pkg_dir = work / "com.example.potential"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "potential_app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": "com.example.potential"}))
        (pkg_dir / "static.json").write_text(json.dumps({"findings": [
            {"rule_id": "POT-HIGH", "title": "Potential High Finding", "severity": "high",
             "confidence": "potential", "evidence": "heuristic high", "location": "P.java"}]}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            # Default fail-on-confidence is "likely", so a potential high does NOT fail the build
            self.assertEqual(R.run([apk], fail_on="high"), 0)
            # Explicitly requiring potential confidence DOES fail the build
            self.assertEqual(R.run([apk], fail_on="high", fail_on_confidence="potential"), 3)
            # Confirmed requirement does NOT fail
            self.assertEqual(R.run([apk], fail_on="high", fail_on_confidence="confirmed"), 0)

    def test_fail_on_confidence_honored_when_include_potential_active(self):
        """Explicitly passed fail_on_confidence is honored even when include_potential is true."""
        work = self.root / "work"
        pkg_dir = work / "com.example.potential"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "potential_app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": "com.example.potential"}))
        (pkg_dir / "static.json").write_text(json.dumps({"findings": [
            {"rule_id": "POT-HIGH", "title": "Potential High Finding", "severity": "high",
             "confidence": "potential", "evidence": "heuristic high", "location": "P.java"}]}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            # include_potential alone enables potential findings to trigger the gate
            self.assertEqual(R.run([apk], fail_on="high", include_potential=True), 3)
            # explicit fail_on_confidence="confirmed" overrides include_potential for the gate
            self.assertEqual(R.run([apk], fail_on="high", fail_on_confidence="confirmed", include_potential=True), 0)

    def test_report_warns_about_unattributed_zap_export(self):
        work = self.root / "work"
        pkg_dir = work / "com.example"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": "com.example"}))
        (work / "zap").mkdir(parents=True)
        (work / "zap" / "zap_passive.json").write_text("{}")
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        captured: list[str] = []
        with mock.patch.dict(os.environ, env):
            with mock.patch.object(C, "warn", side_effect=captured.append):
                self.assertEqual(R.run([apk]), 0)
        self.assertTrue(any("zap export --apk" in m for m in captured))


    def test_zap_alerts_with_integer_cweid_are_ingested(self):
        # ZAP's API returns cweid as a list of ints; report.load_findings used
        # to crash on that with AttributeError, so no ZAP export could ever
        # be merged into a report.
        work = self.root / "work"
        pkg_dir = work / "com.example"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": "com.example"}))
        (pkg_dir / "dynamic" / "zap").mkdir(parents=True)
        (pkg_dir / "dynamic" / "zap" / "zap_passive.json").write_text(json.dumps(
            {"alerts": [{"alert": "X-Content-Type-Options Header Not Set", "risk": "medium",
                         "url": "https://api.example.test/a", "evidence": "header absent",
                         "cweid": [693]}]}))
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}):
            findings = R.load_findings("com.example")
        zap = [f for f in findings if f.get("source") == "zap"]
        self.assertEqual(len(zap), 1)
        self.assertEqual(zap[0]["severity"], "medium")
        self.assertEqual(zap[0].get("cwes"), [693])


class TestStageCoverage(unittest.TestCase):
    """Stage coverage must come from result files, not from assumptions."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.app = self.root / "com.example"

    def tearDown(self):
        self.td.cleanup()

    def _result(self, rel, payload):
        path = self.app / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_missing_stages_are_reported_as_not_run(self):
        status = COV.stage_status(self.app)
        self.assertEqual(COV.missing_stages(status), list(COV.STAGES))
        self.assertFalse(any(entry["ran"] for entry in status.values()))
        table = COV.coverage_table(status)
        self.assertIn("**not run**", table)
        self.assertIn("0/6", COV.inline_summary(status))

    def test_present_result_is_ran_with_its_findings_count(self):
        self._result("static.json", {"findings": [
            {"rule_id": "A", "severity": "high"}, {"rule_id": "B", "severity": "low"}]})
        self._result("inventory.json", {"package": "com.example"})
        status = COV.stage_status(self.app)
        self.assertTrue(status["static"]["ran"])
        self.assertEqual(status["static"]["findings"], 2)
        self.assertEqual(COV.ran_count(status), 2)
        summary = COV.inline_summary(status)
        self.assertTrue(summary.startswith("2/6"))
        self.assertIn("sca, mobsf, dynamic, zap not run", summary)
    def test_zap_stage_counts_alerts_not_findings(self):
        self._result("dynamic/zap/zap_passive.json",
                     {"alerts": [{"alert": "a"}, {"alert": "b"}, {"alert": "c"}]})
        status = COV.stage_status(self.app)
        self.assertTrue(status["zap"]["ran"])
        self.assertEqual(status["zap"]["findings"], 3)

    def test_inventory_result_has_no_findings_list(self):
        self._result("inventory.json", {"package": "com.example", "sha256": "abc"})
        status = COV.stage_status(self.app)
        self.assertTrue(status["inventory"]["ran"])
        self.assertEqual(status["inventory"]["findings"], 0)

    def test_old_result_is_marked_stale(self):
        path = self._result("static.json", {"findings": []})
        old = time.time() - 90 * 86400
        os.utime(path, (old, old))
        status = COV.stage_status(self.app, stale_after_days=30)
        self.assertTrue(status["static"]["stale"])
        self.assertEqual(COV.stale_stages(status), ["static"])
        self.assertIn("stale", COV.coverage_table(status))
        # A wider window accepts the same result as current.
        fresh = COV.stage_status(self.app, stale_after_days=365)
        self.assertFalse(fresh["static"]["stale"])
        self.assertEqual(COV.stale_stages(fresh), [])

    def test_todays_result_is_not_stale_and_reads_as_today(self):
        self._result("static.json", {"findings": []})
        status = COV.stage_status(self.app)
        self.assertEqual(status["static"]["age_days"], 0)
        self.assertFalse(status["static"]["stale"])
        self.assertIn("| today |", COV.coverage_table(status))

    def test_table_describes_what_each_stage_covers(self):
        self._result("static.json", {"findings": []})
        table = COV.coverage_table(COV.stage_status(self.app))
        self.assertIn("| Stage | Result | Age | Findings | Covers |", table)
        self.assertIn("native .so rules", table)

    def test_fail_on_gate_is_additive_over_incomplete_coverage(self):
        work = self.root / "work"
        pkg_dir = work / "com.example"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": "com.example"}))
        (pkg_dir / "static.json").write_text(json.dumps({"findings": [
            {"rule_id": "HIGH-1", "title": "high issue", "severity": "high",
             "confidence": "confirmed", "evidence": "e", "location": "l"}]}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        captured: list[str] = []
        with mock.patch.dict(os.environ, env):
            with mock.patch.object(C, "warn", side_effect=captured.append):
                self.assertEqual(R.run([apk], fail_on="high"), 3)
                self.assertEqual(R.run([apk], fail_on="critical"), 0)
        self.assertTrue(any("gating on partial data" in m for m in captured))

    def test_summary_lists_missing_stages(self):
        work = self.root / "work"
        pkg_dir = work / "com.example"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": "com.example"}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            self.assertEqual(R.run([apk]), 0)
        summary = (self.root / "reports" / "SUMMARY.md").read_text()
        self.assertIn("| Coverage |", summary)
        self.assertIn("`com.example`: not run: static, sca, mobsf, dynamic, zap", summary)
        report = (self.root / "reports" / "com.example-report.md").read_text()
        self.assertIn("### 1.1 Stage coverage", report)
        self.assertIn("**not run**", report)

    def test_dynamic_exercise_and_process_coverage_surface_in_coverage_and_reports(self):
        work = self.root / "work"
        reports = self.root / "reports"
        pkg = "com.example.dyncov"
        pkg_dir = work / pkg
        (pkg_dir / "dynamic").mkdir(parents=True)
        apk = self.root / "app.apk"
        apk.write_bytes(b"PK\x03\x04")
        (pkg_dir / "apk.path").write_text(str(apk), encoding="utf-8")
        C.write_json(pkg_dir / "inventory.json", {"package": pkg, "sha256": "deadbeef"})
        C.write_json(pkg_dir / "static.json", {"package": pkg, "findings": []})
        C.write_json(pkg_dir / "dynamic" / "findings.json", {
            "schema_version": "2.0",
            "findings": [],
            "counts": {},
            "skipped_events": 0,
            "process_coverage": {
                "spawned_pid": 1001,
                "child_gating_enabled": False,
                "child_gating_requested": True,
                "child_gating_fallback_reason": "unsupported on mock",
                "instrumented_pids": [1001],
                "observed_processes": [
                    {"pid": 1001, "name": pkg},
                    {"pid": 1002, "name": f"{pkg}:remote"},
                ],
                "uninstrumented_processes": [{"pid": 1002, "name": f"{pkg}:remote"}],
            },
            "exercise_coverage": {
                "mode": "full",
                "clear_data": False,
                "source": "static.json",
                "targets_discovered": {"activities": 2, "deeplinks": 1, "broadcasts": 1, "total": 4},
                "exercised": [
                    {"kind": "activity", "target": f"{pkg}.SubActivity"},
                    {"kind": "deeplink", "target": "myapp://open/home"},
                ],
                "skipped": [
                    {"kind": "broadcast", "target": f"{pkg}.BootReceiver:BOOT_COMPLETED", "reason": "protected_system_action"},
                ],
                "counts": {
                    "activities_exercised": 1,
                    "activities_skipped": 1,
                    "deeplinks_exercised": 1,
                    "deeplinks_skipped": 0,
                    "broadcasts_exercised": 0,
                    "broadcasts_skipped": 1,
                    "ui_steps": 3,
                    "ui_taps": 2,
                    "monkey_events": 25,
                    "off_package_recoveries": 0,
                    "exercised_total": 4,
                    "skipped_total": 2,
                },
            },
        })

        cfg = C.as_config({"paths": {"work": str(work), "reports": str(reports)}})
        status = COV.stage_status(pkg_dir)
        self.assertIn("dynamic_coverage", status["dynamic"])
        table = COV.coverage_table(status)
        self.assertIn("exercise=full", table)
        self.assertIn("clear_data=False", table)

        res_md = R.render_app(apk, cfg=cfg, fmt="markdown")
        md = res_md.path.read_text(encoding="utf-8")
        self.assertIn("_Coverage note (dynamic):", md)
        self.assertIn("#### Dynamic Runtime & Exercise Coverage", md)
        self.assertIn("`full`", md)
        self.assertIn("Exported activities exercised | 1/2", md)
        self.assertIn("Deep-link URIs exercised | 1/1", md)
        self.assertIn("protected_system_action", md)

        res_json = R.render_app(apk, cfg=cfg, fmt="json", compact_json=False)
        jdoc = json.loads(res_json.path.read_text(encoding="utf-8"))
        self.assertIn("dynamic_coverage", jdoc["metadata"])
        self.assertEqual(jdoc["metadata"]["dynamic_coverage"]["exercise"]["mode"], "full")

        res_compact = R.render_app(apk, cfg=cfg, fmt="json", compact_json=True)
        cdoc = json.loads(res_compact.path.read_text(encoding="utf-8"))
        self.assertIn("dynamic", cdoc["coverage"])
        self.assertEqual(cdoc["coverage"]["dynamic"]["process"]["uninstrumented_count"], 1)

        # Direct render_json(..., compact=True) caller passing dynamic_coverage_data must not drop it
        direct_compact = json.loads(R.render_json(
            [],
            context={"pkg": pkg, "dynamic_coverage_data": {"exercise": {"mode": "ui"}}},
            compact=True,
        ))
        self.assertEqual(direct_compact["coverage"]["dynamic"]["exercise"]["mode"], "ui")
        self.assertNotIn("dynamic_coverage", direct_compact["metadata"])

        # Malformed non-list / non-int untrusted values in dynamic/findings.json must not crash
        C.write_json(pkg_dir / "dynamic" / "findings.json", {
            "schema_version": "2.0",
            "findings": [],
            "process_coverage": {
                "child_gating_enabled": True,
                "instrumented_pids": {"bad": 1},
                "observed_processes": "bad",
                "uninstrumented_processes": 123,
            },
            "exercise_coverage": {
                "mode": "full",
                "clear_data": True,
                "targets_discovered": {"activities": "not-an-int", "deeplinks": True, "broadcasts": -4, "total": None},
                "exercised": {"not": "a list"},
                "skipped": "not-a-list",
                "counts": {"activities_exercised": "oops", "ui_taps": "NaN"},
            },
        })
        malformed_status = COV.stage_status(pkg_dir)
        dcov = malformed_status["dynamic"]["dynamic_coverage"]
        self.assertEqual(dcov["exercise"]["targets_discovered"]["activities"], 0)
        self.assertEqual(dcov["exercise"]["targets_discovered"]["deeplinks"], 0)
        self.assertEqual(dcov["exercise"]["targets_discovered"]["broadcasts"], 0)
        self.assertEqual(dcov["process"]["instrumented_count"], 0)
        self.assertIn("dynamic", COV.render_dynamic_coverage_section(dcov).lower())


class TestDevicePrivacySurfaceRules(unittest.TestCase):
    """New static/manifest/dynamic coverage: deserialization, device privacy,
    weak bare ciphers, keystore auth binding, overlays, accessibility service."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.src = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def _scan(self, text, name="T.java"):
        (self.src / name).write_text(text)
        return S.scan_code(self.src)

    def test_code_deserialize_positive_and_negative(self):
        vuln = ('class D { Object f(InputStream in) throws Exception {\n'
                '  ObjectInputStream ois = new ObjectInputStream(in);\n'
                '  return ois.readObject(); } }')
        self.assertTrue(any(f.rule_id == "CODE-DESERIALIZE" for f in self._scan(vuln)))
        # a bare mention (field type / comment) must not fire
        safe = 'class D { // uses ObjectInputStream internally\n Object f() { return null; } }'
        self.assertFalse(any(f.rule_id == "CODE-DESERIALIZE" for f in self._scan(safe)))
        # readObject() alone (variable already constructed) still fires
        self.assertTrue(any(f.rule_id == "CODE-DESERIALIZE"
                            for f in self._scan('class D { Object f(ObjectInputStream o) throws Exception { return o.readObject(); } }')))

    def test_priv_device_id_positive_and_negative(self):
        vuln = 'class T { String f(TelephonyManager tm) { return tm.getDeviceId(); } }'
        self.assertTrue(any(f.rule_id == "PRIV-DEVICE-ID" for f in self._scan(vuln)))
        vuln2 = 'class T { String f(TelephonyManager tm) { return tm.getLine1Number(); } }'
        self.assertTrue(any(f.rule_id == "PRIV-DEVICE-ID" for f in self._scan(vuln2)))
        safe = 'class T { String f(TelephonyManager tm) { return tm.getNetworkOperatorName(); } }'
        self.assertFalse(any(f.rule_id == "PRIV-DEVICE-ID" for f in self._scan(safe)))

    def test_priv_sms_positive_and_negative(self):
        vuln = 'class T { void f(SmsManager sm, String d, String t) { sm.sendTextMessage(d, null, t, null, null); } }'
        self.assertTrue(any(f.rule_id == "PRIV-SMS" for f in self._scan(vuln)))
        vuln2 = 'class T { Cursor f(ContentResolver cr) { return cr.query(Uri.parse("content://sms/inbox"), null, null, null, null); } }'
        self.assertTrue(any(f.rule_id == "PRIV-SMS" for f in self._scan(vuln2)))
        safe = 'class T { void f(SmsManager sm) { String s = sm.toString(); } }'
        self.assertFalse(any(f.rule_id == "PRIV-SMS" for f in self._scan(safe)))

    def test_priv_location_positive_and_negative(self):
        vuln = 'class T { void f(LocationManager lm) { lm.requestLocationUpdates(LocationManager.GPS_PROVIDER, 0, 0, listener); } }'
        self.assertTrue(any(f.rule_id == "PRIV-LOCATION" for f in self._scan(vuln)))
        safe = 'class T { void f(LocationManager lm) { boolean b = lm.isProviderEnabled(LocationManager.GPS_PROVIDER); } }'
        self.assertFalse(any(f.rule_id == "PRIV-LOCATION" for f in self._scan(safe)))

    def test_crypto_weak_cipher_bare_name_only(self):
        # bare algorithm name defaults to ECB+PKCS5 -> fires
        self.assertTrue(any(f.rule_id == "CRYPTO-WEAK-CIPHER"
                            for f in self._scan('class C { void f() { Cipher.getInstance("DES"); } }')))
        self.assertTrue(any(f.rule_id == "CRYPTO-WEAK-CIPHER"
                            for f in self._scan('class C { void f() { Cipher.getInstance("RC4"); } }')))
        # full transformation with mode/padding is CRYPTO-LEGACY territory, not this rule
        findings = self._scan('class C { void f() { Cipher.getInstance("DESede/CBC/PKCS5Padding"); } }')
        self.assertFalse(any(f.rule_id == "CRYPTO-WEAK-CIPHER" for f in findings))
        self.assertTrue(any(f.rule_id == "CRYPTO-LEGACY" for f in findings))
        # modern cipher must not fire
        self.assertFalse(any(f.rule_id == "CRYPTO-WEAK-CIPHER"
                             for f in self._scan('class C { void f() { Cipher.getInstance("AES/GCM/NoPadding"); } }')))
        # MessageDigest MD5 is CRYPTO-LEGACY, not the cipher rule
        findings = self._scan('class C { void f() { MessageDigest.getInstance("MD5"); } }')
        self.assertFalse(any(f.rule_id == "CRYPTO-WEAK-CIPHER" for f in findings))

    def test_keystore_no_auth_positive_and_negative(self):
        vuln = ('class K { KeyGenParameterSpec f() { return new KeyGenParameterSpec.Builder("k", 3)\n'
                '  .setKeySize(256).setBlockModes("GCM").build(); } }')
        self.assertTrue(any(f.rule_id == "CRYPTO-KEYSTORE-NO-AUTH" for f in self._scan(vuln)))
        safe = ('class K { KeyGenParameterSpec f() { return new KeyGenParameterSpec.Builder("k", 3)\n'
                '  .setKeySize(256).setUserAuthenticationRequired(true).setBlockModes("GCM").build(); } }')
        self.assertFalse(any(f.rule_id == "CRYPTO-KEYSTORE-NO-AUTH" for f in self._scan(safe)))

    def test_overlay_window_types_positive_and_negative(self):
        self.assertTrue(any(f.rule_id == "PLAT-OVERLAY-WINDOW"
                            for f in self._scan('class W { int f() { return WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY; } }')))
        self.assertTrue(any(f.rule_id == "PLAT-OVERLAY-WINDOW"
                            for f in self._scan('class W { int f() { return WindowManager.LayoutParams.TYPE_SYSTEM_ALERT; } }')))
        safe = 'class W { int f() { return WindowManager.LayoutParams.TYPE_APPLICATION; } }'
        self.assertFalse(any(f.rule_id == "PLAT-OVERLAY-WINDOW" for f in self._scan(safe)))

    def test_cert_pinning_is_a_positive_control(self):
        findings = self._scan('class P { void f(OkHttpClient c) { c.newBuilder().certificatePinner(new CertificatePinner.Builder().add("api.example.com", "sha256/AAAA").build()); } }')
        pin = [f for f in findings if f.rule_id == "NET-CERT-PINNING"]
        self.assertEqual(len(pin), 1)
        self.assertEqual(pin[0].severity, "info")
        self.assertTrue(pin[0].extra.get("positive"))
        self.assertIn("NET-CERT-PINNING", RC.POSITIVE)
        self.assertIn("NET-CERT-PINNING", R.POSITIVE_IDS)
        # a normal app without pinning produces no such finding
        self.assertFalse(any(f.rule_id == "NET-CERT-PINNING"
                             for f in self._scan('class P { void f() { new OkHttpClient(); } }')))

    def test_smali_fallback_covers_new_rules(self):
        app = self.src / "smali" / "com" / "app"
        app.mkdir(parents=True)
        (app / "A.smali").write_text(
            '.method public f()V\n'
            '    invoke-virtual {p0}, Ljava/io/ObjectInputStream;->readObject()Ljava/lang/Object;\n'
            '    invoke-virtual {p0}, Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;\n'
            '    invoke-virtual {p0}, Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V\n'
            '    invoke-virtual {p0}, Landroid/location/LocationManager;->requestLocationUpdates(Ljava/lang/String;JFLandroid/location/LocationListener;)V\n'
            '    const/4 v0, 0x7f0a0001  # TYPE_APPLICATION_OVERLAY\n'
            '    return-void\n'
            '.end method\n')
        findings = S.scan_smali(self.src / "smali")
        rids = {f.rule_id for f in findings}
        for rid in ("CODE-DESERIALIZE", "PRIV-DEVICE-ID", "PRIV-SMS",
                    "PRIV-LOCATION", "PLAT-OVERLAY-WINDOW"):
            self.assertIn(rid, rids, rid)
        # smali findings reuse canonical ids, so they carry remediation too
        for f in findings:
            self.assertTrue(f.remediation, f.rule_id)
            self.assertTrue(f.verify, f.rule_id)

    def test_manifest_accessibility_service_positive_and_negative(self):
        data_vuln = {
            "flags": {}, "custom_perms": [], "uses_permissions": [],
            "components": [{
                "tag": "service", "name": "com.example.MyA11yService",
                "permission": "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "exported": True,
            }],
        }
        findings = S.manifest_findings(data_vuln, [], None)
        a11y = [f for f in findings if f.rule_id == "MANIFEST-ACCESSIBILITY-SERVICE"]
        self.assertEqual(len(a11y), 1)
        self.assertEqual(a11y[0].severity, "high")
        self.assertIn("com.example.MyA11yService", a11y[0].evidence)

        data_safe = {
            "flags": {}, "custom_perms": [], "uses_permissions": [],
            "components": [{
                "tag": "service", "name": "com.example.SyncService",
                "permission": "com.example.SIGNATURE",
                "exported": False,
            }],
        }
        self.assertFalse(any(f.rule_id == "MANIFEST-ACCESSIBILITY-SERVICE"
                             for f in S.manifest_findings(data_safe, [], None)))
        self.assertIn("accessibility", RM.rule_slot_keys())

    def test_dynamic_deviceprivacy_collection(self):
        events = [
            {"hook": "deviceprivacy", "data": {"event": "device_id_read", "method": "getDeviceId"}},
            {"hook": "deviceprivacy", "data": {"event": "sms_send", "method": "sendTextMessage", "dest_len": 11}},
            {"hook": "deviceprivacy", "data": {"event": "location_request", "method": "requestLocationUpdates", "provider": "gps"}},
            {"hook": "deviceprivacy", "data": {"event": "something_else"}},
        ]
        by_rule = {f["rule_id"]: f for f in D._collect_keys(events)["findings"]}
        self.assertEqual(by_rule["DYN-PRIV-DEVICE-ID"]["severity"], "medium")
        self.assertEqual(by_rule["DYN-PRIV-DEVICE-ID"]["confidence"], "confirmed")
        self.assertIn("getDeviceId", by_rule["DYN-PRIV-DEVICE-ID"]["evidence"])
        self.assertEqual(by_rule["DYN-PRIV-SMS"]["severity"], "high")
        self.assertIn("dest_len=11", by_rule["DYN-PRIV-SMS"]["evidence"])
        self.assertEqual(by_rule["DYN-PRIV-LOCATION"]["severity"], "medium")
        self.assertIn("provider=gps", by_rule["DYN-PRIV-LOCATION"]["evidence"])
        unknown = [f for f in D._collect_keys(events)["findings"]
                   if f["rule_id"] == "DYN-deviceprivacy"]
        self.assertEqual(unknown[0]["severity"], "info")

    def test_dynamic_deviceprivacy_aliases_merge_with_static(self):
        self.assertEqual(R._canonical_rule_id("dyn-priv-device-id"), "PRIV-DEVICE-ID")
        self.assertEqual(R._canonical_rule_id("dyn-priv-sms"), "PRIV-SMS")
        self.assertEqual(R._canonical_rule_id("dyn-priv-location"), "PRIV-LOCATION")

    def test_hook_11_contract(self):
        src = (ROOT / "audit" / "frida" / "11_deviceprivacy.js").read_text()
        self.assertIn("__register(function ()", src)
        self.assertIn("__send('deviceprivacy'", src)
        self.assertIn("function install(name, attempts, apply)", src)
        self.assertIn("hook_unavailable", src)
        for cls in ("android.telephony.TelephonyManager",
                    "android.telephony.SmsManager",
                    "android.location.LocationManager"):
            self.assertIn(f"install('{cls}'", src, cls)
        # never reads message bodies or identifier values: only args[0] length
        self.assertIn("String(args[0]).length", src)
        self.assertNotIn("String(args[1])", src)
        self.assertNotIn("String(args[2])", src)
        # originals invoked via the captured overload, never this[m]()
        self.assertIn("ov.apply(this, arguments)", src)
        self.assertNotIn("return this.getDeviceId()", src)
        # listed in config and in the dynamic.run() fallback (one mirrored list)
        cfg = json.loads((ROOT / "audit" / "config.json").read_text())
        self.assertIn("11_deviceprivacy", cfg["frida"]["hooks"])
        dyn_src = (ROOT / "audit" / "lib" / "dynamic" / "hooks.py").read_text()
        self.assertIn('"11_deviceprivacy"', dyn_src)
        js, loaded = D.load_scripts(["11_deviceprivacy"])
        self.assertIn("11_deviceprivacy", loaded)
        self.assertIn("__boot()", js)

class TestAuditFixesRound2(unittest.TestCase):
    """Statement-bounded keystore rule, use-only pinning, _util coverage
    gaps, occurrence collapsing, smali parity, metadata backfill."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.src = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def _scan(self, text, name="T.java"):
        (self.src / name).write_text(text)
        return S.scan_code(self.src)

    def test_keystore_no_auth_is_statement_bounded(self):
        # An unrelated .build() in a LATER statement must not complete the
        # match: exactly one occurrence, from the keystore builder itself.
        vuln = ('class K { Object f() {\n'
                '  KeyGenParameterSpec k = new KeyGenParameterSpec.Builder("k", 3).setKeySize(256).build();\n'
                '  return new AlertDialog.Builder(this).setTitle("t").build();\n'
                '} }')
        hit = [f for f in self._scan(vuln) if f.rule_id == "CRYPTO-KEYSTORE-NO-AUTH"]
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].extra["occurrences"], 1)

        # A long chain (>1000 chars) that DOES set auth must not fire:
        # the 3000-char statement bound still sees setUserAuthenticationRequired.
        long_chain = ('class K { KeyGenParameterSpec f() { return new KeyGenParameterSpec.Builder("k", 3)'
                      + '.setKeySize(256).setBlockModes("GCM")' * 40
                      + '.setUserAuthenticationRequired(true).build(); } }')
        self.assertGreater(len(long_chain), 1000)
        self.assertFalse(any(f.rule_id == "CRYPTO-KEYSTORE-NO-AUTH" for f in self._scan(long_chain)))

        # A defective builder in statement 1 must not be masked by a second,
        # properly configured builder in statement 2 (no cross-statement bleed).
        two = ('class K { void f() {\n'
               '  KeyGenParameterSpec a = new KeyGenParameterSpec.Builder("a", 3).setKeySize(256).build();\n'
               '  KeyGenParameterSpec b = new KeyGenParameterSpec.Builder("b", 3).setUserAuthenticationRequired(true).build();\n'
               '} }')
        hit = [f for f in self._scan(two) if f.rule_id == "CRYPTO-KEYSTORE-NO-AUTH"]
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].extra["occurrences"], 1)

    def test_cert_pinning_requires_actual_use(self):
        # import-only / Javadoc mention is not a control
        self.assertFalse(any(f.rule_id == "NET-CERT-PINNING"
                             for f in self._scan('import okhttp3.CertificatePinner;\n'
                                                 'class P { /* TODO: add CertificatePinner */ void f() {} }')))
        # real construction still fires
        self.assertTrue(any(f.rule_id == "NET-CERT-PINNING"
                            for f in self._scan('class P { void f() { new CertificatePinner.Builder().add("h", "sha256/AA==").build(); } }')))
        # the OkHttp setter form fires too
        self.assertTrue(any(f.rule_id == "NET-CERT-PINNING"
                            for f in self._scan('class P { void f(OkHttpClient.Builder b, CertificatePinner p) { b.certificatePinner(p); } }')))

    def test_util_events_surface_as_coverage_findings(self):
        events = [
            {"hook": "_util", "data": {"event": "hook_unavailable", "cls": "android.location.LocationManager"}},
            {"hook": "_util", "data": {"event": "java_never_available"}},
            {"hook": "_util", "data": {"event": "installer_error", "cls": "x.Y", "msg": "boom"}},
            {"hook": "_util", "data": {"event": "bootstrap", "installers": 12}},
            {"hook": "_util", "data": {"event": "installed", "count": 12}},
        ]
        fs = D._collect_keys(events)["findings"]
        gaps = [f for f in fs if f["rule_id"] == "DYN-COVERAGE-GAP"]
        self.assertEqual(len(gaps), 2)
        self.assertTrue(all(f["severity"] == "info" for f in gaps))
        self.assertIn("LocationManager", gaps[0]["evidence"])
        errs = [f for f in fs if f["rule_id"] == "DYN-HOOK-ERROR"]
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0]["severity"], "low")
        # heartbeats are not findings
        self.assertEqual(len(fs), 3)

    def test_repeated_dynamic_events_collapse_to_one_finding(self):
        events = [{"hook": "deviceprivacy",
                   "data": {"event": "location_request", "method": "requestLocationUpdates",
                            "provider": p}}
                  for p in (["gps"] * 50)]
        fs = D._collect_keys(events)["findings"]
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["rule_id"], "DYN-PRIV-LOCATION")
        self.assertEqual(fs[0]["occurrences"], 50)
        self.assertIn("50 call(s) total", fs[0]["evidence"])
        # strongest severity/confidence win across collapsed events
        events = [
            {"hook": "deviceprivacy", "data": {"event": "device_id_read", "method": "getDeviceId"}},
            {"hook": "deviceprivacy", "data": {"event": "sms_send", "method": "sendTextMessage", "dest_len": 11}},
        ]
        by_rule = {f["rule_id"]: f for f in D._collect_keys(events)["findings"]}
        self.assertEqual(by_rule["DYN-PRIV-SMS"]["severity"], "high")
        self.assertEqual(by_rule["DYN-PRIV-DEVICE-ID"]["occurrences"], 1)

    def test_dynamic_only_finding_gets_rule_metadata_backfill(self):
        f = R._backfill_metadata({"rule_id": "DYN-PRIV-SMS", "title": "SMS sent at runtime",
                                  "severity": "high", "evidence": "dest_len=11", "source": "dynamic"})
        # the emitted id is untouched; metadata comes from canonical PRIV-SMS
        self.assertEqual(f["rule_id"], "DYN-PRIV-SMS")
        self.assertTrue(f["remediation"])
        self.assertTrue(f["verify"])
        self.assertTrue(f["impact"])
        self.assertEqual(f["cwe"], "CWE-200")
        block = R._block(f, 1)
        self.assertIn("Remediation", block)
        self.assertIn("Verification", block)
        # manifest rules backfill too (canonical id without DYN- prefix)
        g = R._backfill_metadata({"rule_id": "MANIFEST-DEBUGGABLE", "title": "t", "severity": "high",
                                  "evidence": "e", "source": "static"})
        self.assertTrue(g["remediation"])

    def test_priv_rules_heuristic_scope_is_pinned(self):
        # Regex-level heuristic, pinned explicitly: a commented-out call still
        # matches, but confidence stays "potential" so a human triages it.
        hit = [f for f in self._scan('class T { void f(TelephonyManager tm) { // tm.getDeviceId(); } }')
               if f.rule_id == "PRIV-DEVICE-ID"]
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].confidence, "potential")
        # a string constant for content://sms matches the same way
        self.assertTrue(any(f.rule_id == "PRIV-SMS" for f in self._scan(
            'class T { static final String SMS_URI = "content://sms/inbox"; }')))
        # unrelated methods must not fire
        self.assertFalse(any(f.rule_id == "PRIV-DEVICE-ID" for f in self._scan(
            'class T { String f(TelephonyManager tm) { return tm.getNetworkOperator(); } }')))
        self.assertFalse(any(f.rule_id == "PRIV-LOCATION" for f in self._scan(
            'class T { void f(LocationManager lm) { lm.removeUpdates(listener); } }')))

    def test_hook_11_null_destination_reports_minus_one(self):
        src = (ROOT / "audit" / "frida" / "11_deviceprivacy.js").read_text()
        self.assertIn("args[0] === null || args[0] === undefined", src)
        self.assertIn("? -1 : String(args[0]).length", src)

    def test_smali_parity_with_java_rules(self):
        # The smali fallback must report the same canonical ids at the same
        # severities as the jadx path, so a jadx failure cannot downgrade
        # or miss a rule.
        app = self.src / "smali" / "com" / "app"
        app.mkdir(parents=True)
        (app / "A.smali").write_text(
            '.method public f()V\n'
            '    const-string v0, "DES"\n'
            '    const-string v1, "MD5"\n'
            '    const-string v2, "SHA-256"\n'
            '    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;\n'
            '    new-instance v3, Lokhttp3/CertificatePinner$Builder;\n'
            '    const/4 v4, 0x7f0a0002  # TYPE_SYSTEM_ERROR\n'
            '    return-void\n'
            '.end method\n')
        findings = S.scan_smali(self.src / "smali")
        by_id = {f.rule_id: f for f in findings}
        # bare weak cipher literal -> the high-severity canonical rule, not LEGACY
        self.assertIn("CRYPTO-WEAK-CIPHER", by_id)
        self.assertEqual(by_id["CRYPTO-WEAK-CIPHER"].severity, "high")
        self.assertNotIn("DES", by_id.get("CRYPTO-LEGACY", type("x", (), {"snippet": ""})).snippet)
        # MD5 stays CRYPTO-LEGACY; SHA-256 stays silent
        self.assertIn("CRYPTO-LEGACY", by_id)
        self.assertEqual(by_id["CRYPTO-LEGACY"].severity, "medium")
        self.assertNotIn("SHA-256", by_id.get("CRYPTO-LEGACY").snippet)
        # pinning reference in app-owned smali -> positive canonical id
        self.assertIn("NET-CERT-PINNING", by_id)
        self.assertEqual(by_id["NET-CERT-PINNING"].severity, "info")
        self.assertIn("NET-CERT-PINNING", R.POSITIVE_IDS)
        # overlay smali twin covers TYPE_SYSTEM_ERROR like the Java rule
        self.assertIn("PLAT-OVERLAY-WINDOW", by_id)
        for f in findings:
            self.assertTrue(f.remediation, f.rule_id)
            self.assertTrue(f.verify, f.rule_id)
        # every smali rule id has a Java-twin with the same severity
        java_sev = {r["id"]: r["severity"] for r in RC.RULES}
        for r in RC.SMALI_RULES:
            self.assertIn(r["id"], java_sev, r["id"])
            self.assertEqual(r["severity"], java_sev[r["id"]], r["id"])

    def test_smali_weak_cipher_requires_cipher_context(self):
        # Parity with the jadx path: a bare "DES"/"RC4" string constant is
        # NOT a finding on either surface (jadx needs a real
        # Cipher.getInstance("DES") call); only a cipher-context literal is.
        app = self.src / "smali2" / "com" / "app"
        app.mkdir(parents=True)
        (app / "B.smali").write_text(
            '.method public f()V\n'
            '    const-string v0, "DES"\n'          # unrelated constant (config key)
            '    const-string v1, "protocol label RC4"\n'
            '    return-void\n'
            '.end method\n')
        self.assertEqual(S.scan_smali(self.src / "smali2"), [])
        # jadx side of the same input agrees: no finding at all
        java_findings = self._scan('class T { static final String MODE = "DES"; }')
        self.assertFalse(any(f.rule_id in ("CRYPTO-WEAK-CIPHER", "CRYPTO-LEGACY")
                             for f in java_findings))
        # but the same literal feeding Cipher.getInstance IS the high rule
        (app / "C.smali").write_text(
            '.method public f()V\n'
            '    const-string v0, "RC4"\n'
            '    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;\n'
            '    return-void\n'
            '.end method\n')
        findings = S.scan_smali(self.src / "smali2")
        weak = [f for f in findings if f.rule_id == "CRYPTO-WEAK-CIPHER"]
        self.assertEqual(len(weak), 1)
        self.assertEqual(weak[0].severity, "high")
        # cipher-context literals must not double-report as LEGACY
        self.assertFalse(any(f.rule_id == "CRYPTO-LEGACY" for f in findings))

    def test_collapse_preserves_distinct_evidence(self):
        # 3 distinct cleartext URLs collapse to one finding but keep the
        # other hosts in a capped roll-up
        events = [{"hook": "network", "data": {"event": "URL", "url": u, "cleartext": True}}
                  for u in ("http://api.example.com/a", "http://cdn.example.com/b",
                            "http://telemetry.example.net/c")]
        fs = D._collect_keys(events)["findings"]
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["occurrences"], 3)
        self.assertIn("api.example.com", fs[0]["evidence"])
        self.assertIn("also:", fs[0]["evidence"])
        self.assertIn("cdn.example.com", fs[0]["evidence"])
        self.assertIn("telemetry.example.net", fs[0]["evidence"])
        # a sensitive clipboard read is not hidden by a non-sensitive first one
        events = [
            {"hook": "privacy", "data": {"event": "clipboard_read", "items": 1, "label_len": 4}},
            {"hook": "privacy", "data": {"event": "clipboard_read", "items": 1, "label_len": 14, "sensitive": True}},
        ]
        fs = D._collect_keys(events)["findings"]
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["occurrences"], 2)
        self.assertIn("sensitive keyword", fs[0]["evidence"])
        # identical repeats collapse without an "also:" roll-up
        events = [{"hook": "deviceprivacy", "data": {"event": "location_request",
                   "method": "getLastKnownLocation", "provider": "gps"}}] * 5
        fs = D._collect_keys(events)["findings"]
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["occurrences"], 5)
        self.assertNotIn("also:", fs[0]["evidence"])
        # distinct providers under the same method are preserved
        events = [{"hook": "deviceprivacy", "data": {"event": "location_request",
                   "method": "requestLocationUpdates", "provider": p}}
                  for p in ("gps", "network")]
        fs = D._collect_keys(events)["findings"]
        self.assertEqual(len(fs), 1)
        self.assertIn("provider=network", fs[0]["evidence"])
        # the roll-up cap is pinned: base + 3 alts are listed, the 4th and 5th
        # distinct URLs are counted but marked as truncated ("+N more")
        events = [{"hook": "network", "data": {"event": "URL", "url": f"http://h{i}.example.com/", "cleartext": True}}
                  for i in range(5)]
        fs = D._collect_keys(events)["findings"]
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["occurrences"], 5)
        self.assertIn("h0.example.com", fs[0]["evidence"])
        for i in (1, 2, 3):
            self.assertIn(f"h{i}.example.com", fs[0]["evidence"])
        self.assertNotIn("h4.example.com", fs[0]["evidence"])
        self.assertIn("+1 more", fs[0]["evidence"])

    def test_block_renders_runtime_method(self):
        # a dynamic finding canonicalised onto a static rule id keeps the
        # hooked method visible in the rendered block
        f = {"rule_id": "PRIV-SMS", "title": "SMS sent at runtime via sendTextMessage",
             "severity": "high", "masvs": "MASVS-PRIVACY-2", "confidence": "confirmed",
             "evidence": "dest_len=11; 2 call(s) total", "location": "runtime",
             "source": "dynamic", "method": "sendTextMessage", "also_reported_as": ["DYN-PRIV-SMS"]}
        block = R._block(f, 1)
        self.assertIn("[runtime call: sendTextMessage]", block)

    def test_engine_local_ids_get_generic_remediation(self):
        for rid in ("DYN-COVERAGE-GAP", "DYN-HOOK-ERROR", "DYN-SSL-OBS"):
            f = R._backfill_metadata({"rule_id": rid, "title": "t", "severity": "info",
                                      "evidence": "e", "source": "dynamic"})
            self.assertTrue(f["remediation"], rid)
            self.assertTrue(f["verify"], rid)
            self.assertIn("Remediation", R._block(f, 1))

    def test_smali_positive_findings_carry_positive_flag(self):
        app = self.src / "smali3" / "com" / "app"
        app.mkdir(parents=True)
        (app / "P.smali").write_text(
            '.method public f()V\n'
            '    new-instance v0, Lokhttp3/CertificatePinner$Builder;\n'
            '    return-void\n'
            '.end method\n')
        findings = S.scan_smali(self.src / "smali3")
        pin = [f for f in findings if f.rule_id == "NET-CERT-PINNING"]
        self.assertEqual(len(pin), 1)
        self.assertEqual(pin[0].severity, "info")
        self.assertTrue(pin[0].extra.get("positive"))
        self.assertTrue(R._is_positive(pin[0].as_dict()))

    def test_readme_rule_counts_match_modules(self):
        readme = (ROOT / "audit" / "README.md").read_text()
        total = len(RC.RULES) + len(RC.NATIVE_RULES) + len(RC.SMALI_RULES)
        m = re.search(r"jadx \+ (\d+) MASVS rules", readme)
        self.assertIsNotNone(m)
        self.assertEqual(int(m.group(1)), total)
        m = re.search(r"the (\d+)-rule code\n?set", readme)
        self.assertIsNotNone(m)
        self.assertEqual(int(m.group(1)), len(RC.RULES))


class TestRuleCorpus(unittest.TestCase):
    """Per-rule positive/negative samples.

    The four defective rules shipped because nothing asserted what a rule
    must *not* match.  Every entry here is a sample the rule classified
    wrongly before it was repaired; a regression in either direction now fails
    the suite.
    """

    # rule_id -> (must match, must not match)
    CORPUS = {
        # Anchored on a declared class name, so the dominant
        # anonymous-inner-class idiom and every Kotlin client were missed.
        "WEB-SSL-ERROR": (
            [
                'class MyWebViewClient extends WebViewClient {'
                ' @Override public void onReceivedSslError(WebView v, SslErrorHandler h,'
                ' SslError e) { h.proceed(); } }',
                'wv.setWebViewClient(new WebViewClient() { @Override public void'
                ' onReceivedSslError(WebView v, SslErrorHandler h, SslError e)'
                ' { h.proceed(); } });',
                'webViewClient = object : WebViewClient() { override fun'
                ' onReceivedSslError(view: WebView?, handler: SslErrorHandler?,'
                ' error: SslError?) { handler?.proceed() } }',
                'public void onReceivedSslError(WebView view, SslErrorHandler handler,'
                ' SslError error) {\n    handler.proceed();\n}',
            ],
            [
                'public void onReceivedSslError(WebView v, SslErrorHandler h,'
                ' SslError e) { h.cancel(); }',
                'class MyClient extends WebViewClient { public void'
                ' onPageStarted(WebView v, String url, Bitmap fav) {} }',
                'handler.proceed("user", "pass"); // http auth, not an SSL error',
                'public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) { h.cancel(); }\n'
                'public void otherMethod(SomeHandler handler) { handler.proceed(); }',
            ],
        ),
        # Required `new byte[]` on one line and could not cross
        # the newline between the array and its use.
        "CRYPTO-STATICIV": (
            [
                'byte[] iv = new byte[]{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};'
                ' c.init(0, new IvParameterSpec(iv));',
                'byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n'
                '    c.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));',
                'iv = new byte[]{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};\n'
                'IvParameterSpec spec = new IvParameterSpec(iv);',
                # jadx inlines `new IvParameterSpec(iv)` into
                # `new IvParameterSpec(new byte[]{...})` (seen on the fixture)
                'cipher.init(1, new SecretKeySpec(k, "AES"),'
                ' new IvParameterSpec(new byte[]{1, 2, 3, 4, 5, 6, 7, 8,'
                ' 9, 10, 11, 12, 13, 14, 15, 16}));',
            ],
            [
                # not an IV: a key, or an array with no IvParameterSpec use
                'byte[] key = new byte[]{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};'
                ' SecretKeySpec k = new SecretKeySpec(key, "AES");',
                'byte[] nonce = new byte[]{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};'
                ' Cipher.getInstance("AES/GCM/NoPadding");',
                # random IV at the use site is not static
                'cipher.init(1, key, new IvParameterSpec(SecureRandom.nextBytes(new byte[16])));',
                'int[] table = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};\n'
                'int[] copy = Arrays.copyOf(table, table.length);',
                'byte[] hardcodedKey = new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n'
                'byte[] randomIv = new byte[16];\n'
                'new SecureRandom().nextBytes(randomIv);\n'
                'IvParameterSpec ivSpec = new IvParameterSpec(randomIv);',
            ],
        ),
        # The alternation prefixed `get` to alternatives that
        # already contained `get`, so no realistic code matched at all.
        "IPC-EXPLICIT-INTENT": (
            [
                'i.getStringExtra("callback")',
                'getIntent().getStringExtra("callback")',
                'i.getParcelableExtra("extra")',
                'i.getSerializableExtra("data")',
                'val cb = intent.getStringExtra("callback")',
                '((Intent) getIntent().getParcelableExtra("intent"))',
                'Bundle b = getIntent().getExtras();',
            ],
            [
                # bare getIntent() consumes nothing: no extra is read, so a
                # finding would be noise on every activity of every app
                'Intent i = getIntent();',
                'i.getAction()',
                'editor.putString("key", value)',
                'setResult(RESULT_OK, new Intent());',
            ],
        ),
        # `final`/annotated parameters, Kotlin `name: String` methods, Java lambdas,
        # and Kotlin SAM-lambda hostname verifiers.
        "NET-HOSTNAME": (
            [
                'public boolean verify(String hostname, SSLSession session)'
                ' { return true; }',
                'public boolean verify(final String hostname, SSLSession session)'
                ' { return true; }',
                'public boolean verify(@Nullable String hostname, SSLSession session)'
                ' { return true; }',
                'override fun verify(hostname: String, session: SSLSession): Boolean'
                ' { return true }',
                'HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);',
                'val hv = HostnameVerifier { _, _ -> true }',
                'builder.hostnameVerifier { _, _ -> true }',
            ],
            [
                'public boolean verify(String hostname, SSLSession session)'
                ' { return hostname.equals(expected); }',
                'override fun verify(hostname: String, session: SSLSession): Boolean'
                ' = hostname.equals("api.example.com")',
                'HostnameVerifier hv = HttpsURLConnection.getDefaultHostnameVerifier();',
                'fun verify(data: String, key: String): Boolean { return true }',
                'val hv = HostnameVerifier { h, _ -> h == "api.example.com" }',
                'HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> h.equals("api.example.com"));',
            ],
        ),
        # The second branch matches colon-separated map/JSON
        # literals.  Recorded as a known false positive pending precision
        # improvements - the rule stays `potential` and its benign forms
        # must keep staying silent.
        "SECRET-ASSIGN": (
            [
                # the rule matches credential-shaped keys in colon-form
                # (JSON / map / properties) literals
                '{"api_key": "abcdef1234567890"}',
                '{"client_secret": "abcdef1234567890"}',
                '{"password": "hunter2_secret_token_1234"}',
                '{"googleApiKey": "abcdef1234567890"}',
                '{"dbPassword": "hunter2_secret_token_1234"}',
            ],
            [
                # benign colon- and comma-separated literals that must not
                # become a credential allegation
                'headers.put("content_type", "application_octet_stream")',
                'String name = "My Cool Application Name Goes Here";',
                '{"app_name": "My Cool Application X"}',
                '{"secretary": "abcdef1234567890"}',
            ],
        ),
        # Cleartext HTTP/WS endpoints in code, excluding local loopback,
        # non-network XML/schema namespaces, and resource references.
        "NET-CLEARTEXT": (
            [
                'String url = "http://api.example.org/x";',
                'String url = "http://10.1.1.5:8080";',
                'String url = "ws://socket.host/x";',
                'val endpoint = "http://api.example.org/x"',
                'const-string v0, "http://api.example.org/x"',
            ],
            [
                'String ns = "http://schemas.android.com/apk/res/android";',
                'String svg = "http://www.w3.org/2000/svg";',
                'String feat = "http://xml.org/sax/features/x";',
                'String dc = "http://purl.org/dc/elements/1.1/";',
                'String schema = "http://example.com/schema";',
                'String res = "@string/base_url";',
                'String res = "http://@string/base_url";',
                'String attr = "http://?attr/base_url";',
                'String local = "http://localhost:8080/api";',
                'String loopback = "http://127.0.0.1:8080/api";',
                'String emu = "http://10.0.2.2:8080/api";',
            ],
        ),
        # Symmetric cipher mode requiring an initialization vector
        "CRYPTO-NOIV": (
            [
                'Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");',
                'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");',
                'Cipher c = Cipher.getInstance("AES/CTR/NoPadding");',
            ],
            [
                'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");',
                'Cipher c = Cipher.getInstance("AES");',
                'KeyGenerator kg = KeyGenerator.getInstance("AES");',
            ],
        ),
        # Deprecated hashing, weak MAC/signature algorithms, or legacy ciphers in security contexts
        "CRYPTO-LEGACY": (
            [
                'MessageDigest md = MessageDigest.getInstance("MD5");',
                'MessageDigest md = MessageDigest.getInstance("SHA-1");',
                'MessageDigest md = MessageDigest.getInstance("SHA1");',
                'Mac mac = Mac.getInstance("HmacMD5");',
                'Signature sig = Signature.getInstance("SHA1withRSA");',
                'Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");',
                'Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");',
            ],
            [
                'MessageDigest md = MessageDigest.getInstance("SHA-256");',
                'MessageDigest md = MessageDigest.getInstance("SHA-512");',
                'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");',
                'KeyGenerator kg = KeyGenerator.getInstance("HmacSHA256");',
                'Mac mac = Mac.getInstance("HmacSHA256");',
                'Signature sig = Signature.getInstance("SHA256withRSA");',
            ],
        ),
        # Sensitive values written to SharedPreferences, DataStore, or private files without encryption.
        "STORE-PLAINTEXT": (
            [
                'editor.putString("auth_token", token);',
                'prefs.edit().putString("password", pwd).apply();',
                'editor.putString("user_pin", pin);',
                'editor.putStringSet("auth_tokens", tokenSet);',
                'val k = stringPreferencesKey("refresh_token");',
                ("DsKt.kt", 'val p = intPreferencesKey("user_pin")\nval t = longPreferencesKey("session_token")'),
                ("DsKt.kt", 'val b = booleanPreferencesKey("biometric_token")\nval f = floatPreferencesKey("card_balance")\nval d = doublePreferencesKey("account_limit")'),
                ("ProtoDs.kt", 'val ds = DataStoreFactory.create(serializer = UserPrefsSerializer, produceFile = { filesDir })'),
                ("ProtoDelegate.kt", 'val Context.userPrefsStore by dataStore(fileName = "user_prefs.pb", serializer = UserPrefsSerializer)'),
                'FileOutputStream fos = openFileOutput("auth_token.json", Context.MODE_PRIVATE);',
            ],
            [
                'editor.putString("has_account_synced", "true");',
                'editor.putString("last_token_refresh_time", String.valueOf(now));',
                'editor.putString("user_last_token", val);',
                'editor.putString("is_token_valid", "true");',
                'editor.putString("count_tokens", "10");',
                'editor.putString("auth_token_metric", String.valueOf(now));',
                'editor.putString("last_token_refresh_time", date.getTime() + "");',
                'val k = stringPreferencesKey("ui_theme");',
                ("DsKt.kt", 'val retries = intPreferencesKey("pin_retry_count")\nval ts = longPreferencesKey("token_expires_ts")\nval idx = intPreferencesKey("spinner_index")'),
                ("EncProtoDs.kt", 'import com.google.crypto.tink.Aead\nval ds = DataStoreFactory.create(serializer = EncryptedUserSerializer(aead), produceFile = { filesDir })'),
                'FileOutputStream fos = openFileOutput("analytics_cache.json", Context.MODE_PRIVATE);',
            ],
        ),
        "IPC-PROVIDER-OPENFILE": (
            [
                'public ParcelFileDescriptor openFile(Uri uri, String mode) { File file = new File("/data/data/com.app/files", uri.getLastPathSegment()); return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY); }',
            ],
            [
                'public ParcelFileDescriptor openFile(Uri uri, String mode) { File file = new File(baseDir, uri.getLastPathSegment()); if (!file.getCanonicalPath().startsWith(baseDir.getCanonicalPath())) throw new SecurityException(); return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY); }',
            ],
        ),
        "CODE-ZIP-SLIP": (
            [
                'ZipEntry entry = zip.getNextEntry(); String name = entry.getName(); File dest = new File(outDir, name);',
            ],
            [
                'ZipEntry entry = zip.getNextEntry(); File dest = new File(outDir, entry.getName()); if (!dest.toPath().normalize().startsWith(outDir.toPath())) throw new IOException();',
            ],
        ),
        "CRYPTO-TIMING-COMPARE": (
            [
                'boolean valid = computedSignature.equals(providedSignature);',
                'boolean valid = java.util.Arrays.equals(computedSignature, providedSignature);',
            ],
            [
                'boolean valid = MessageDigest.isEqual(computedSignature.getBytes(), providedSignature.getBytes());',
                'if (signatures[0] == null) { return false; }',
            ],
        ),
        "WEB-INTENT-REDIRECT": (
            [
                'public boolean shouldOverrideUrlLoading(WebView view, String url) { Intent intent = Intent.parseUri(url, Intent.URI_INTENT_SCHEME); startActivity(intent); return true; }',
            ],
            [
                'public boolean shouldOverrideUrlLoading(WebView view, String url) { if (url.startsWith("https://trusted.com")) { return false; } return true; }',
            ],
        ),
        "IPC-PENDING-BUILDER": (
            [
                'int flags = PendingIntent.FLAG_UPDATE_CURRENT; PendingIntent pi = PendingIntent.getActivity(ctx, 0, intent, flags);',
            ],
            [
                'int flags = PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE; PendingIntent pi = PendingIntent.getActivity(ctx, 0, intent, flags);',
            ],
        ),
        "KT-STATIC-IV": (
            [
                'val iv = byteArrayOf(0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10)',
            ],
            [
                'val iv = ByteArray(16).apply { SecureRandom().nextBytes(this) }',
            ],
        ),
        "KT-WEBVIEW-CLIENT": (
            [
                'val client = object : WebViewClient() { override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) { handler?.proceed() } }',
            ],
            [
                'val client = object : WebViewClient() { override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) { handler?.cancel() } }',
            ],
        ),
        "KT-CLEARTEXT": (
            [
                'suspend fun fetchProfile(): String = withContext(Dispatchers.IO) { URL("http://api.internal.org/data").readText() }',
            ],
            [
                'suspend fun fetchProfile(): String = withContext(Dispatchers.IO) { URL("https://api.internal.org/data").readText() }',
            ],
        ),
        "KT-COMPANION-SECRET": (
            [
                'companion object { const val API_SECRET_TOKEN = "sk_live_998877665544332211" }',
            ],
            [
                'companion object { const val API_BASE_URL = "https://api.example.com/v1" }',
            ],
        ),
        "STORE-ENCRYPTED-DB": (
            [
                'import net.sqlcipher.database.SQLiteDatabase; public void init() { SQLiteDatabase.loadLibs(context); }',
            ],
            [
                'import android.database.sqlite.SQLiteDatabase; public void init() { SQLiteDatabase db = helper.getWritableDatabase(); }',
            ],
        ),
        "STORE-PLAINTEXT-DB": (
            [
                'SQLiteDatabase db = openOrCreateDatabase("user_credentials.db", MODE_PRIVATE, null);',
            ],
            [
                'SQLiteDatabase db = openOrCreateDatabase("app_cache.db", MODE_PRIVATE, null);',
                'import net.sqlcipher.database.SQLiteDatabase; public void test() { SQLiteDatabase db = openOrCreateDatabase("user_credentials.db", MODE_PRIVATE, null); }',
            ],
        ),
        "WEB-SAVE-PASSWORD": (
            [
                'webSettings.setSavePassword(true);',
            ],
            [
                'webSettings.setSavePassword(false);',
            ],
        ),
        "WEB-ASSET-LOADER": (
            [
                'WebViewAssetLoader assetLoader = new WebViewAssetLoader.Builder().addPathHandler("/assets/", new WebViewAssetLoader.AssetsPathHandler(this)).build();',
            ],
            [
                'webSettings.setAllowFileAccess(true);',
            ],
        ),
        "WEB-RENDER-CRASH": (
            [
                'public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) { return true; }',
            ],
            [
                'public boolean shouldOverrideUrlLoading(WebView view, String url) { return false; }',
            ],
        ),
        "CRYPTO-ATTESTATION-CHALLENGE": (
            [
                'builder.setAttestationChallenge("static_challenge".getBytes());',
                'builder.setAttestationChallenge("static_challenge".getBytes(java.nio.charset.StandardCharsets.UTF_8));',
                'builder.setAttestationChallenge(new byte[32]);',
            ],
            [
                'builder.setAttestationChallenge(serverChallengeNonce);',
            ],
        ),
        "CRYPTO-KEY-PROTECTION": (
            [
                'KeyProtection kp = new KeyProtection.Builder(KeyProperties.PURPOSE_DECRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).build();',
                'KeyProtection kp = new KeyProtection.Builder(KeyProperties.PURPOSE_DECRYPT).setUserAuthenticationRequired(false).build();',
            ],
            [
                'KeyProtection kp = new KeyProtection.Builder(KeyProperties.PURPOSE_DECRYPT).setUserAuthenticationRequired(true).build();',
            ],
        ),
        "CRYPTO-BIOMETRIC-INVALIDATION": (
            [
                'builder.setInvalidatedByBiometricEnrollment(false);',
            ],
            [
                'builder.setInvalidatedByBiometricEnrollment(true);',
            ],
        ),
        "PRIV-BROADCAST": (
            [
                'context.sendBroadcast(intent);',
                'context.sendOrderedBroadcast(intent, null);',
                'context.sendStickyBroadcast(intent);',
            ],
            [
                'LocalBroadcastManager.getInstance(context).sendBroadcast(intent);',
            ],
        ),
        # A checkServerTrusted body that throws (or references
        # CertificateException) validates the chain: that is the secure
        # pattern and must stay silent.  Only non-validating bodies match.
        "NET-TRUST-ALL": (
            [
                'public void checkServerTrusted(X509Certificate[] chain, String authType) {}',
                'public void checkServerTrusted(X509Certificate[] chain, String authType) { return; }',
                'public void checkServerTrusted(X509Certificate[] chain, String authType) { /* trust all */ }',
                'public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType)\n'
                '{\n    /* no validation at all */\n}',
                # the validation failure is caught and swallowed: the chain is
                # then accepted, which is trust-all in effect
                'public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) {\n'
                '    try { validate(c); } catch (java.security.cert.CertificateException e) { log(e.getMessage()); }\n'
                '}',
                # an override stub that keeps the interface throws clause
                'public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) throws CertificateException { }',
                'SSLContext ctx = SSLContext.getInstance("TLS"); ctx.init(null, trustAllCerts, new SecureRandom());',
            ],
            [
                # throws after validation: the canonical secure pattern
                'public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType) {\n'
                '    if (chain == null || chain.length == 0) {\n'
                '        throw new java.security.cert.CertificateException("empty chain");\n'
                '    }\n'
                '}',
                'SSLContext ctx = SSLContext.getInstance("TLS"); ctx.init(null, tmf.getTrustManagers(), null);',
                # an actual throw statement, with or without a throws clause
                'public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) throws CertificateException { throw e; }',
                # a late throw past a braced guard still marks the secure pattern
                'public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) {\n'
                '    if (c == null) { return; }\n'
                '    for (X509Certificate x : c) { checkValidity(x); verifyHost(x); logCheck(x); auditStep(x); }\n'
                '    throw new java.security.cert.CertificateException("untrusted");\n'
                '}',
                'override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {\n'
                '    if (chain.isEmpty()) throw CertificateException("empty")\n'
                '}',
                'public void checkServerTrusted(X509Certificate[] chain, String authType) {\n'
                '    for (X509Certificate c : chain) { c.checkValidity(); }\n'
                '    throw new java.security.cert.CertificateException("unreachable");\n'
                '}',
            ],
        ),
        "CRYPTO-ECB": (
            [
                'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");',
                'Cipher c = Cipher.getInstance("AES");',
                'Cipher c = Cipher.getInstance("AES", "BC");',
            ],
            [
                'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");',
                'Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");',
            ],
        ),
        "CRYPTO-KEYSTORE-NO-AUTH": (
            [
                'KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder("k", 3).setKeySize(256).build();',
                'KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder("k", 3); b.setKeySize(256); KeyGenParameterSpec s = b.build();',
                'KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder("k", 3).setUserAuthenticationRequired(false).build();',
            ],
            [
                'KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder("k", 3).setUserAuthenticationRequired(true).build();',
                'KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder("k", 3); b.setUserAuthenticationRequired(true); KeyGenParameterSpec s = b.build();',
            ],
        ),
        "CRYPTO-WEAK-RSA-KEY": (
            [
                'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); kpg.initialize(1024);',
                'RSAKeyGenParameterSpec spec = new RSAKeyGenParameterSpec(1024, RSAKeyGenParameterSpec.F4);',
                'new KeyGenParameterSpec.Builder("rsa", KeyProperties.PURPOSE_SIGN).setDigests(KeyProperties.DIGEST_SHA256); /* KEY_ALGORITHM_RSA */ KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA).setKeySize(1024);',
            ],
            [
                'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); kpg.initialize(2048);',
                'KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC"); kpg.initialize(256);',
                'RSAKeyGenParameterSpec spec = new RSAKeyGenParameterSpec(4096, RSAKeyGenParameterSpec.F4);',
            ],
        ),
        "CRYPTO-WEAK-EC-CURVE": (
            [
                'ECGenParameterSpec ecSpec = new ECGenParameterSpec("secp192r1");',
                'ECGenParameterSpec ecSpec = new ECGenParameterSpec("prime192v1");',
            ],
            [
                'ECGenParameterSpec ecSpec = new ECGenParameterSpec("secp256r1");',
                'ECGenParameterSpec ecSpec = new ECGenParameterSpec("secp384r1");',
            ],
        ),
        "CRYPTO-PRNG-STATIC-SEED": (
            [
                'SecureRandom rng = new SecureRandom(); rng.setSeed(12345L);',
                'SecureRandom rng = new SecureRandom("fixed".getBytes());',
            ],
            [
                'SecureRandom rng = new SecureRandom(); byte[] out = new byte[16]; rng.nextBytes(out);',
            ],
        ),
        "CRYPTO-GCM-IV-REUSE": (
            [
                'byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}; GCMParameterSpec spec = new GCMParameterSpec(128, iv);',
                'GCMParameterSpec spec = new GCMParameterSpec(128, new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12});',
                'private static final GCMParameterSpec FIXED_SPEC = new GCMParameterSpec(128, ivBytes);',
            ],
            [
                'byte[] iv = new byte[12]; new SecureRandom().nextBytes(iv); GCMParameterSpec spec = new GCMParameterSpec(128, iv);',
            ],
        ),
        "IPC-CLIPBOARD-LEAK": (
            [
                'clipboard.setPrimaryClip(ClipData.newPlainText("secret", userPassword));',
            ],
            [
                'clipboard.setPrimaryClip(ClipData.newPlainText("url", shareLink));',
            ],
        ),
        "PRIV-CLIPBOARD-SENSITIVE": (
            [
                'ClipData clip = ClipData.newPlainText("otp", otpCode); clipboard.setPrimaryClip(clip);',
            ],
            [
                'ClipData clip = ClipData.newPlainText("otp", otpCode); PersistableBundle b = new PersistableBundle(); b.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true); clip.getDescription().setExtras(b); clipboard.setPrimaryClip(clip);',
            ],
        ),
        "STORE-UNENCRYPTED-REALM": (
            [
                'RealmConfiguration config = new RealmConfiguration.Builder().name("app.realm").build();',
                'RealmConfiguration.Builder b = new RealmConfiguration.Builder(); b.name("app.realm"); RealmConfiguration c = b.build();',
            ],
            [
                'RealmConfiguration config = new RealmConfiguration.Builder().name("app.realm").encryptionKey(keyBytes).build();',
                'RealmConfiguration.Builder b = new RealmConfiguration.Builder(); b.encryptionKey(keyBytes); RealmConfiguration c = b.build();',
            ],
        ),
        "STORE-UNENCRYPTED-ROOM": (
            [
                'AppDatabase db = Room.databaseBuilder(ctx, AppDatabase.class, "users.db").build();',
                'RoomDatabase.Builder<AppDatabase> b = Room.databaseBuilder(ctx, AppDatabase.class, "users.db"); AppDatabase db = b.build();',
            ],
            [
                'AppDatabase db = Room.databaseBuilder(ctx, AppDatabase.class, "users.db").openHelperFactory(new SupportFactory(passphrase)).build();',
            ],
        ),
        "STORE-UNENCRYPTED-MMKV": (
            [
                'MMKV kv = MMKV.defaultMMKV();',
                'MMKV kv = MMKV.mmkvWithID("secrets", MMKV.SINGLE_PROCESS_MODE, null);',
            ],
            [
                'MMKV kv = MMKV.defaultMMKV(MMKV.SINGLE_PROCESS_MODE, cryptKey);',
                'MMKV kv = MMKV.mmkvWithID("secrets", MMKV.SINGLE_PROCESS_MODE, cryptKey);',
            ],
        ),
        "PLAT-NOTIFICATION-VISIBILITY": (
            [
                'NotificationCompat.Builder b = new NotificationCompat.Builder(ctx, "auth").setContentText("Your OTP is 1234").setVisibility(NotificationCompat.VISIBILITY_PUBLIC);',
                'Notification n = new NotificationCompat.Builder(ctx, "auth").setContentText("Verification code: " + otp).build();',
            ],
            [
                'Notification n = new NotificationCompat.Builder(ctx, "auth").setContentText("Your OTP is 1234").setVisibility(NotificationCompat.VISIBILITY_PRIVATE).build();',
                'Notification n = new NotificationCompat.Builder(ctx, "sync").setContentText("Sync completed").build();',
            ],
        ),
        "CRYPTO-WEAK-CIPHER": (
            [
                'Cipher c = Cipher.getInstance("DES");',
            ],
            [
                'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");',
            ],
        ),
        "CRYPTO-LOW-ITERATIONS": (
            [
                'PBEKeySpec spec = new PBEKeySpec(pwd, salt, 1000, 256);',
            ],
            [
                'PBEKeySpec spec = new PBEKeySpec(pwd, salt, 100000, 256);',
            ],
        ),
        "CRYPTO-RSA-PKCS1": (
            [
                'Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");',
            ],
            [
                'Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");',
            ],
        ),
        "CRYPTO-HARDCODED-KEY": (
            [
                'SecretKeySpec k = new SecretKeySpec("supersecretkey123".getBytes(), "AES");',
            ],
            [
                'SecretKeySpec k = new SecretKeySpec(derivedKeyBytes, "AES");',
            ],
        ),
        "NET-TLS-VERSION": (
            [
                'SSLContext ctx = SSLContext.getInstance("TLSv1");',
            ],
            [
                'SSLContext ctx = SSLContext.getInstance("TLSv1.3");',
            ],
        ),
        "NET-WEAK-CIPHER-SUITE": (
            [
                'socket.setEnabledCipherSuites(new String[]{"TLS_RSA_WITH_RC4_128_MD5"});',
                'params.setEnabledCipherSuites(new String[]{"TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"});',
                'socket.setEnabledCipherSuites(new String[]{"TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA"});',
                'socket.setEnabledCipherSuites(new String[]{"SSL_NULL_WITH_NULL_NULL"});',
            ],
            [
                'socket.setEnabledCipherSuites(new String[]{"TLS_AES_256_GCM_SHA384"});',
                'socket.setEnabledCipherSuites(new String[]{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"});',
                'String label = "RC4";',
            ],
        ),
        "NET-CERT-PINNING": (
            [
                'CertificatePinner pinner = new CertificatePinner.Builder().add("api.example.com", "sha256/AAAA").build();',
            ],
            [
                'OkHttpClient client = new OkHttpClient.Builder().build();',
            ],
        ),
        "STORE-EXTERNAL": (
            [
                'File dir = Environment.getExternalStorageDirectory();',
            ],
            [
                'File dir = context.getFilesDir();',
            ],
        ),
        "STORE-MODE": (
            [
                'SharedPreferences sp = getSharedPreferences("prefs", MODE_WORLD_READABLE);',
            ],
            [
                'SharedPreferences sp = getSharedPreferences("prefs", MODE_PRIVATE);',
            ],
        ),
        "STORE-TEMP-FILE": (
            [
                'File f = File.createTempFile("session", ".tmp");',
            ],
            [
                'File f = File.createTempFile("session", ".tmp", context.getCacheDir());',
            ],
        ),
        "WEB-JS-BRIDGE": (
            [
                'webView.addJavascriptInterface(new Bridge(), "NativeBridge");',
            ],
            [
                'webView.removeJavascriptInterface("searchBoxJavaBridge_");',
            ],
        ),
        "WEB-JS-ENABLED": (
            [
                'webView.getSettings().setJavaScriptEnabled(true);',
            ],
            [
                'webView.getSettings().setJavaScriptEnabled(false);',
            ],
        ),
        "WEB-FILE-ACCESS": (
            [
                'webView.getSettings().setAllowFileAccess(true);',
            ],
            [
                'webView.getSettings().setAllowFileAccess(false);',
            ],
        ),
        "WEB-UNIVERSAL-FILE-ACCESS": (
            [
                'webView.getSettings().setAllowUniversalAccessFromFileURLs(true);',
            ],
            [
                'webView.getSettings().setAllowUniversalAccessFromFileURLs(false);',
            ],
        ),
        "WEB-MIXED-CONTENT": (
            [
                'webView.getSettings().setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);',
            ],
            [
                'webView.getSettings().setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);',
            ],
        ),
        "WEB-SAFEBROWSING-DISABLED": (
            [
                'webView.getSettings().setSafeBrowsingEnabled(false);',
            ],
            [
                'webView.getSettings().setSafeBrowsingEnabled(true);',
            ],
        ),
        "PLAT-ENCRYPTED-SP": (
            [
                'MasterKey mk = new MasterKey.Builder(context).build();',
            ],
            [
                'SharedPreferences sp = context.getSharedPreferences("app", Context.MODE_PRIVATE);',
            ],
        ),
        "PLAT-TAPJACKING-PROTECTED": (
            [
                'view.setFilterTouchesWhenObscured(true);',
                'getWindow().setHideOverlayWindows(true);',
            ],
            [
                'view.setFilterTouchesWhenObscured(false);',
            ],
        ),
        "CODE-DESERIALIZE": (
            [
                'ObjectInputStream ois = new ObjectInputStream(inputStream);',
            ],
            [
                'JsonReader reader = new JsonReader(new InputStreamReader(inputStream));',
            ],
        ),
        "IPC-EXEC": (
            [
                'Runtime.getRuntime().exec("id");',
            ],
            [
                'Log.i("App", "starting worker");',
            ],
        ),
        "AUTH-BIOMETRIC-NO-CRYPTO": (
            [
                'BiometricPrompt prompt = new BiometricPrompt(this, executor, callback);\nprompt.authenticate(promptInfo);',
                'BiometricPrompt prompt = new BiometricPrompt(this, executor, callback);\nprompt.authenticate(noCryptoPromptInfo);',
                'BiometricPrompt prompt = new BiometricPrompt(this, executor, callback);\nprompt.authenticate(promptInfo, cryptoManager);',
                'new BiometricPrompt(activity, executor, callback).authenticate(promptInfo);',
                'BiometricPrompt prompt = new BiometricPrompt(this, executor, callback);\nprompt.authenticate(promptInfo, null);',
                ("AuthKt.kt", 'val prompt = BiometricPrompt(this, executor, callback)\nprompt.authenticate(promptInfo)\nval crypto = setupHelper()'),
            ],
            [
                'BiometricPrompt prompt = new BiometricPrompt(this, executor, callback);\nprompt.authenticate(promptInfo, new BiometricPrompt.CryptoObject(cipher));',
                'BiometricPrompt prompt = new BiometricPrompt(this, executor, callback);\nBiometricPrompt.CryptoObject keyObj = new BiometricPrompt.CryptoObject(cipher);\nprompt.authenticate(promptInfo, keyObj);',
                'void auth(BiometricPrompt prompt, PromptInfo info, BiometricPrompt.CryptoObject crypto) {\n    prompt.authenticate(info, crypto);\n}',
                'private BiometricPrompt.CryptoObject boundCrypto;\nvoid auth(BiometricPrompt prompt, PromptInfo info) {\n    prompt.authenticate(info, boundCrypto);\n}',
                ("AuthKt.kt", 'val prompt = BiometricPrompt(this, executor, callback)\nprompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))'),
                ("AuthKt.kt", 'fun auth(prompt: BiometricPrompt, info: PromptInfo, crypto: BiometricPrompt.CryptoObject) {\n    prompt.authenticate(info, crypto)\n}'),
            ],
        ),
        "CRYPTO-INSECURE-PRNG": (
            [
                'byte[] salt = new byte[16];\nnew Random().nextBytes(salt);',
                'Random rng = new java.util.Random();\nbyte[] keyBytes = new byte[16];\nrng.nextBytes(keyBytes);',
                'String sessionToken = "tok_" + Math.random();',
                ("PrngKt.kt", 'val salt = ByteArray(16)\njava.util.Random().nextBytes(salt)'),
                ("PrngKt.kt", 'val rng = java.util.Random()\nval buf = ByteArray(16)\nrng.nextBytes(buf)'),
            ],
            [
                'byte[] salt = new byte[16];\nnew SecureRandom().nextBytes(salt);',
                'SecureRandom rng = new SecureRandom();\nbyte[] keyBytes = new byte[16];\nrng.nextBytes(keyBytes);',
                'double jitterMs = Math.random() * 500.0;',
                'double delay = Math.random(); // token retry backoff comment',
                ("PrngKt.kt", 'val salt = ByteArray(16)\nSecureRandom().nextBytes(salt)'),
            ],
        ),
        "CRYPTO-KEYSTORE": (
            [
                'SecretKeySpec key = new SecretKeySpec("SyntheticKeyMaterial1".getBytes(), "AES");',
                'SecretKeySpec key = new SecretKeySpec(rawKeyBytes, "HmacSHA256");',
                ("KeyKt.kt", 'val spec = SecretKeySpec("SyntheticKeyMaterial1".toByteArray(), "AES")'),
            ],
            [
                'KeyStore ks = KeyStore.getInstance("AndroidKeyStore");\nks.load(null);\nSecretKey key = (SecretKey) ks.getKey("alias", null);',
                'byte[] encoded = Base64.encode(digest.digest("payload".getBytes()));',
                'out.write(wrap("harmless".getBytes()));',
                ("KeyKt.kt", 'val ks = KeyStore.getInstance("AndroidKeyStore")\nks.load(null)\nval key = ks.getKey("alias", null) as SecretKey'),
            ],
        ),
        "IPC-DYNAMIC-LOAD": (
            [
                'ClassLoader cl = new DexClassLoader(dexPath, optDir, null, getClassLoader());',
                'PathClassLoader loader = new PathClassLoader(pluginApk, parent);',
                ("DynKt.kt", 'val loader = InMemoryDexClassLoader(ByteBuffer.wrap(dexBytes), classLoader)'),
            ],
            [
                'Class<?> svc = Class.forName("com.example.app.SyncWorker");',
                'ClassLoader cl = getClass().getClassLoader();',
                ("DynKt.kt", 'val kClass = SyncWorker::class.java.classLoader'),
            ],
        ),
        "IPC-INTENT-REDIRECT": (
            [
                'startActivity((Intent) getIntent().getParcelableExtra("redirect_intent"));',
                'startActivityForResult(intent.getSerializableExtra("next"), 101);',
                ("RedirectKt.kt", 'startActivity(intent.getParcelableExtra<Intent>("redirect"))'),
            ],
            [
                'startActivity(new Intent(this, SettingsActivity.class));',
                'Intent next = getIntent().getParcelableExtra("redirect");\nif (next != null && getPackageName().equals(next.getPackage())) {\n    startActivity(next);\n}',
                ("RedirectKt.kt", 'startActivity(Intent(this, SettingsActivity::class.java))'),
            ],
        ),
        "IPC-PENDING-MUTABLE": (
            [
                'PendingIntent pi = PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_MUTABLE);',
                'PendingIntent pi = PendingIntent.getActivity(ctx, 42, new Intent(ctx, DetailActivity.class), PendingIntent.FLAG_MUTABLE);',
                'PendingIntent pi = PendingIntent.getService(ctx, 42, intent, 0);',
                ("PendingKt.kt", 'val pi = PendingIntent.getBroadcast(ctx, 7, Intent(ctx, AlarmReceiver::class.java), PendingIntent.FLAG_MUTABLE)'),
            ],
            [
                'PendingIntent pi = PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE);',
                'PendingIntent pi = PendingIntent.getActivity(ctx, 42, new Intent(ctx, DetailActivity.class), PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);',
                'int flags = PendingIntent.FLAG_UPDATE_CURRENT;\nflags |= PendingIntent.FLAG_IMMUTABLE;\nPendingIntent pi = PendingIntent.getBroadcast(ctx, 0, intent, flags);',
                ("PendingKt.kt", 'val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT\nval pi = PendingIntent.getActivity(ctx, 0, intent, flags)'),
            ],
        ),
        "IPC-RECEIVER-UNEXPORTED": (
            [
                'context.registerReceiver(myReceiver, new IntentFilter("com.example.ACTION"));',
                ("ReceiverKt.kt", 'registerReceiver(r1, filter1)\nregisterReceiver(r2, filter2, Context.RECEIVER_NOT_EXPORTED)'),
                ("ReceiverKt.kt", 'context.registerReceiver(myReceiver, filter) // RECEIVER_NOT_EXPORTED'),
            ],
            [
                'context.registerReceiver(myReceiver, filter, Context.RECEIVER_NOT_EXPORTED);',
                'context.registerReceiver(myReceiver, filter, Context.RECEIVER_EXPORTED);',
                'context.unregisterReceiver(myReceiver);',
                'LocalBroadcastManager.getInstance(context).registerReceiver(myReceiver, filter);',
                ("ReceiverKt.kt", 'ContextCompat.registerReceiver(ctx, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)'),
            ],
        ),
        "LOG-SENSITIVE": (
            [
                'Log.d("Auth", "token=" + authToken);',
                'Log.e("Login", "user_pin=" + pinCode);',
                ("LogKt.kt", 'Log.i("Session", "otp=$verificationCode")'),
            ],
            [
                'Log.d("UI", "Opening panel for user");',
                'Log.i("UI", "Loading spinner started");',
                'Log.w("Net", "ping timed out");',
                'Log.d("Profile", "Company settings saved");',
                ("LogKt.kt", 'Log.d("Auth", "Sign-in screen rendered")'),
            ],
        ),
        "LOG-TOKEN-DUMP": (
            [
                'Log.d("Http", responseBody);',
                'Log.i(TAG, token);',
                ("DumpKt.kt", 'Log.d("Api", response)'),
            ],
            [
                'Log.d("Http", "status=" + response.code());',
                'Log.i("Http", "request completed");',
                'Log.d(TAG, statusMessage);',
                ("DumpKt.kt", 'Log.d("Api", "ok")'),
            ],
        ),
        "PLAT-OVERLAY-WINDOW": (
            [
                'params.type = WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY;',
                'int t = WindowManager.LayoutParams.TYPE_SYSTEM_ALERT;',
                ("OverlayKt.kt", 'val type = WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY'),
            ],
            [
                'params.type = WindowManager.LayoutParams.TYPE_APPLICATION;',
                'params.type = WindowManager.LayoutParams.TYPE_APPLICATION_PANEL;',
                'String kind = "TYPE_PHONE_NUMBER";',
                ("OverlayKt.kt", 'val type = WindowManager.LayoutParams.TYPE_APPLICATION'),
            ],
        ),
        "PRIV-APP-VISIBILITY": (
            [
                'List<PackageInfo> pkgs = getPackageManager().getInstalledPackages(0);',
                ("VisKt.kt", 'val apps = context.packageManager.getInstalledApplications(PackageManager.GET_META_DATA)'),
            ],
            [
                'PackageInfo info = getPackageManager().getPackageInfo("com.example.partner", 0);',
                'ResolveInfo ri = pm.resolveActivity(intent, 0);',
                ("VisKt.kt", 'val launch = packageManager.getLaunchIntentForPackage(targetPkg)'),
            ],
        ),
        "PRIV-DEVICE-ID": (
            [
                'String imei = telephonyManager.getImei();',
                'String devId = tm.getDeviceId();',
                ("DevIdKt.kt", 'val subId = telephonyManager.getSubscriberId()'),
            ],
            [
                'String installId = UUID.randomUUID().toString();',
                'int phoneType = telephonyManager.getPhoneType();',
                ("DevIdKt.kt", 'val instanceId = AppSet.getClient(ctx).appSetIdInfo'),
            ],
        ),
        "PRIV-LOCATION": (
            [
                'locationManager.requestLocationUpdates(LocationManager.GPS_PROVIDER, 1000L, 10f, listener);',
                ("LocKt.kt", 'val last = locationManager.getLastKnownLocation(LocationManager.NETWORK_PROVIDER)'),
            ],
            [
                'boolean enabled = locationManager.isLocationEnabled();',
                'locationManager.removeUpdates(listener);',
                ("LocKt.kt", 'val gpsOn = locationManager.isProviderEnabled(LocationManager.GPS_PROVIDER)'),
            ],
        ),
        "PRIV-SMS": (
            [
                'SmsManager.getDefault().sendTextMessage(dest, null, body, null, null);',
                'Cursor c = getContentResolver().query(Uri.parse("content://sms/inbox"), null, null, null, null);',
                ("SmsKt.kt", 'smsManager.sendMultipartTextMessage(dest, null, parts, null, null)'),
            ],
            [
                'SmsRetriever.getClient(context).startSmsRetriever();',
                'Cursor c = getContentResolver().query(Uri.parse("content://com.example.app.provider/messages"), null, null, null, null);',
                'Uri u = Uri.parse("content://smsapp/help");',
                ("SmsKt.kt", 'SmsRetriever.getClient(this).startSmsUserConsent(null)'),
            ],
        ),
        "SECRET-AWS-KEY": (
            [
                'private static final String AWS_ID = "AKIA0000000000SYNTH9";',
                ("AwsKt.kt", 'const val AWS_ACCESS_ID = "AKIA0000000000SYNTH9"'),
            ],
            [
                'private static final String PREFIX = "AKIA";',
                'private static final String LOWER = "akia0000000000synth9";',
                'private static final String TOO_LONG = "AKIA0000000000SYNTH9EXTRA";',
                ("AwsKt.kt", 'val roleArn = BuildConfig.AWS_ROLE_ARN'),
            ],
        ),
        "SECRET-FIREBASE-URL": (
            [
                'String dbUrl = "https://synthetic-demo-rtdb.firebaseio.com/users.json";',
                ("FbKt.kt", 'val db = FirebaseDatabase.getInstance("https://synthetic-demo-rtdb.firebaseio.com")'),
            ],
            [
                'String docs = "https://firebase.google.com/docs/database";',
                'String spoof = "https://example.org/x.firebaseio.com";',
                ("FbKt.kt", 'val host = "https://firebaseio.com"'),
            ],
        ),
        "SECRET-GOOGLE-API": (
            [
                'String mapsKey = "AIza00000000000000000000000000000000001";',
                ("GapiKt.kt", 'const val MAPS_KEY = "AIza00000000000000000000000000000000001"'),
            ],
            [
                'String placeholder = "AIza_REPLACE_WITH_KEY";',
                'String mapsKey = getString(R.string.maps_api_key);',
                'String tooLong = "AIza00000000000000000000000000000000001_extra";',
                ("GapiKt.kt", 'val key = BuildConfig.MAPS_API_KEY'),
            ],
        ),
        "SECRET-JWT-TOKEN": (
            [
                'String jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.syntheticSigValue01";',
                ("JwtKt.kt", 'val auth = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.syntheticSigValue01"'),
            ],
            [
                'String headerOnly = "eyJhbGciOiJIUzI1NiJ9";',
                'String pkg = "com.example.app.v1";',
                'String auth = "Bearer " + sessionToken;',
                ("JwtKt.kt", 'val auth = "Bearer $sessionToken"'),
            ],
        ),
        "SECRET-PRIVATEKEY": (
            [
                'String pem = "-----BEGIN RSA PRIVATE KEY-----MIIBSYNTHETICKEYMATERIAL0001-----END RSA PRIVATE KEY-----";',
                'String pkcs8 = "-----BEGIN PRIVATE KEY-----\\nMIIBSYNTHETICKEYMATERIAL0001\\n-----END PRIVATE KEY-----";',
                ("PemKt.kt", 'const val EC_PEM = "-----BEGIN EC PRIVATE KEY-----MIIBSYNTHETICKEYMATERIAL0001-----END EC PRIVATE KEY-----"'),
            ],
            [
                'String pub = "-----BEGIN PUBLIC KEY-----\\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\\n-----END PUBLIC KEY-----";',
                'String cert = "-----BEGIN CERTIFICATE-----\\nMIIDSYNTHETICCERTDATA0001\\n-----END CERTIFICATE-----";',
                ("PemKt.kt", 'val pub = "-----BEGIN RSA PUBLIC KEY-----MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A-----END RSA PUBLIC KEY-----"'),
            ],
        ),
        "SECRET-SLACK-WEBHOOK": (
            [
                'String hook = "https://hooks.slack.com/services/T00000000/B00000000/SyntheticWebhookTok0001";',
                ("SlackKt.kt", 'const val WEBHOOK = "https://hooks.slack.com/services/T0000TEST/B0000TEST/SyntheticSlackTok0001"'),
            ],
            [
                'String docs = "https://api.slack.com/messaging/webhooks";',
                'String tpl = "https://hooks.slack.com/services/WORKSPACE/CHANNEL/TOKEN";',
                ("SlackKt.kt", 'val url = "https://hooks.slack.com/services/$workspacePath"'),
            ],
        ),
        "SECRET-STRIPE-KEY": (
            [
                'String stripeKey = "sk_live_0000SyntheticStripeKey0001";',
                ("StripeKt.kt", 'const val STRIPE_SECRET = "sk_live_0000SyntheticStripeKey0001"'),
            ],
            [
                'String pubKey = "pk_live_0000SyntheticStripePub0001";',
                'String testKey = "sk_test_0000SyntheticStripeTest001";',
                'String shortKey = "sk_live_short";',
                ("StripeKt.kt", 'const val STRIPE_PUB = "pk_live_0000SyntheticStripePub0001"'),
            ],
        ),
        "STORE-SQLI": (
            [
                'db.rawQuery("SELECT * FROM users WHERE name = \'" + userInput + "\'", null);',
                'db.execSQL("select id from orders where ref = " + orderRef);',
                'String q = "DELETE FROM sessions WHERE sid = \'" + sid + "\'";\ndb.execSQL(q);',
                'String q = "SELECT id, name FROM users "\n    + "WHERE name = \'" + userName + "\'";',
                ("SqlKt.kt", 'db.rawQuery("SELECT * FROM users WHERE name = \'$userInput\'", null)'),
            ],
            [
                'db.rawQuery("SELECT * FROM users WHERE name = ?", new String[]{userInput});',
                'db.execSQL("CREATE TABLE IF NOT EXISTS audit_logs (id INTEGER PRIMARY KEY, status TEXT)");',
                'db.rawQuery("SELECT id, name FROM users " + "WHERE status = ?", new String[]{status});',
                'String q = "SELECT id, name FROM users "\n    + "WHERE active = 1";',
                'db.rawQuery("SELECT price FROM items WHERE currency = \'$usd\'", null);',
                'String q = "SELECT price FROM items "\n    + "WHERE currency = \'$usd\'";',
                'String msg = "Update " + count + " records";',
                ("SqlKt.kt", 'db.rawQuery("SELECT * FROM users WHERE id = ?", arrayOf(userId))'),
            ],
        ),
        "WEB-HTTPAUTH-PROCEED": (
            [
                'public void onReceivedHttpAuthRequest(WebView view, HttpAuthHandler handler, String host, String realm) {\n    handler.proceed("user", "pass");\n}',
                ("HttpAuthKt.kt", 'override fun onReceivedHttpAuthRequest(view: WebView?, handler: HttpAuthHandler?, host: String?, realm: String?) {\n    handler?.proceed(user, pass)\n}'),
                ("HttpAuthKt.kt", 'override fun onReceivedHttpAuthRequest(view: WebView?, handler: HttpAuthHandler?, host: String?, realm: String?) =\n    handler?.proceed("", "")'),
            ],
            [
                'public void onReceivedHttpAuthRequest(WebView view, HttpAuthHandler handler, String host, String realm) {\n    handler.cancel();\n}',
                'public void onReceivedHttpAuthRequest(WebView view, HttpAuthHandler handler, String host, String realm) {\n    handler.cancel();\n}\npublic void nextStep(StepHandler wizard) {\n    wizard.proceed();\n}',
                'public void onReceivedHttpAuthRequest(WebView view, HttpAuthHandler handler, String host, String realm) {\n    handler.cancel();\n}\nvoid helper(HttpAuthHandler handler) {\n    handler.proceed("a", "b");\n}',
                ("HttpAuthKt.kt", 'override fun onReceivedHttpAuthRequest(view: WebView?, handler: HttpAuthHandler?, host: String?, realm: String?) {\n    handler?.cancel()\n}\nfun continueFlow(wizard: StepHandler) {\n    wizard.proceed()\n}'),
                ("HttpAuthKt.kt", 'override fun onReceivedHttpAuthRequest(view: WebView?, handler: HttpAuthHandler?, host: String?, realm: String?) =\n    handler?.cancel()\nfun nextHelper(handler: HttpAuthHandler) {\n    handler.proceed("", "")\n}'),
            ],
        ),
        "WEB-INTENT-SCHEME": (
            [
                'Intent intent = Intent.parseUri(url, Intent.URI_INTENT_SCHEME);\nstartActivity(intent);',
                'Intent intent = Intent.parseUri(url, Intent.URI_INTENT_SCHEME);\nintent.setComponent(null);\nstartActivity(intent);',
                'Intent intent = Intent.parseUri(url, Intent.URI_INTENT_SCHEME);\nintent.setComponent(null);\nintent.setSelector(null);\nstartActivity(intent);',
                'Intent intent = Intent.parseUri(url, Intent.URI_INTENT_SCHEME);\nother.addCategory(Intent.CATEGORY_BROWSABLE);\nother.setComponent(null);\nother.setSelector(null);\nstartActivity(intent);',
                ("SchemeKt.kt", 'val intent = Intent.parseUri(url, Intent.URI_INTENT_SCHEME)\nstartActivity(intent)'),
                ("SchemeKt.kt", 'val intent = Intent.parseUri(url, Intent.URI_INTENT_SCHEME).apply {\n    component = null\n    selector = null\n}'),
            ],
            [
                'Intent intent = Intent.parseUri(url, Intent.URI_INTENT_SCHEME);\nintent.addCategory(Intent.CATEGORY_BROWSABLE);\nintent.setComponent(null);\nintent.setSelector(null);\nstartActivity(intent);',
                'Uri parsed = Uri.parse(url);',
                'Intent intent = Intent.parseUri(url, 0);',
                ("SchemeKt.kt", 'val intent = Intent.parseUri(url, Intent.URI_INTENT_SCHEME)\nintent.addCategory(Intent.CATEGORY_BROWSABLE)\nintent.component = null\nintent.selector = null\nstartActivity(intent)'),
                ("SchemeKt.kt", 'val intent = Intent.parseUri(url, Intent.URI_INTENT_SCHEME).apply {\n    addCategory(Intent.CATEGORY_BROWSABLE)\n    component = null\n    selector = null\n}'),
            ],
        ),
        "STORE-ENCRYPTED-DATASTORE": (
            [
                ("TinkDs.kt", 'import com.google.crypto.tink.Aead\nobject EncSerializer : Serializer<Prefs> {}\nval ds = DataStoreFactory.create(serializer = EncSerializer, produceFile = { filesDir })'),
                'class KeystoreSerializer implements Serializer<byte[]> {\n  void init() throws Exception { KeyStore.getInstance("AndroidKeyStore"); Cipher.getInstance("AES/GCM/NoPadding"); }\n}',
            ],
            [
                ("PlainDs.kt", 'object PlainSerializer : Serializer<Prefs> {}\nval ds = DataStoreFactory.create(serializer = PlainSerializer, produceFile = { filesDir })'),
                'EncryptedSharedPreferences.create(ctx, "prefs", masterKey, keyScheme, valScheme);',
            ],
        ),
        "WEB-CONTENT-ACCESS": (
            [
                'webView.getSettings().setAllowContentAccess(true);\nwebView.loadUrl("https://untrusted.example/page");',
                'webView.getSettings().setJavaScriptEnabled(true);\nwebView.loadUrl("https://untrusted.example/app");',
            ],
            [
                'WebSettings s = webView.getSettings();\ns.setJavaScriptEnabled(false);\ns.setAllowFileAccess(false);\ns.setAllowContentAccess(false);\nwebView.loadUrl("https://trusted.example/app");',
                'WebSettings s = webView.getSettings();\ns.setJavaScriptEnabled(false);\ns.setAllowFileAccess(false);\nWebViewAssetLoader loader = new WebViewAssetLoader.Builder().build();',
                'webView.loadUrl("file:///android_asset/help.html");',
            ],
        ),
        "WEB-EVALUATE-JS": (
            [
                'webView.evaluateJavascript("window.onUser(\'" + userInput + "\')", null);',
                'webView.evaluateJavascript(jsPayload, null);',
                ("EvalKt.kt", 'webView.evaluateJavascript("window.setToken(\'$token\')", null)'),
            ],
            [
                'webView.evaluateJavascript("window.onReady()", null);',
                'webView.evaluateJavascript("window.render(" + JSONObject.quote(title) + ")", null);',
            ],
        ),
        "IPC-PENDING-UNSAFE-IMPLICIT": (
            [
                'PendingIntent.getBroadcast(ctx, 1, implicitIntent, PendingIntent.FLAG_MUTABLE | PendingIntent.FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT);',
                ("PiUnsafe.kt", 'val pi = PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT)'),
            ],
            [
                'PendingIntent.getBroadcast(ctx, 1, explicitIntent, PendingIntent.FLAG_IMMUTABLE);',
                'PendingIntent.getBroadcast(ctx, 1, explicitIntent, PendingIntent.FLAG_MUTABLE);',
            ],
        ),
        "IPC-UNTYPED-PARCELABLE": (
            [
                'Intent next = getIntent().getParcelableExtra("next_intent");',
                'MyData data = (MyData) intent.getSerializableExtra("payload");',
                ("ParcelKt.kt", 'val target = intent.getParcelableExtra<Intent>("target")'),
            ],
            [
                'MyData data = intent.getParcelableExtra("payload", MyData.class);',
                'MyData data = IntentCompat.getParcelableExtra(intent, "payload", MyData.class);',
                'if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {\n    data = intent.getParcelableExtra("payload", MyData.class);\n} else {\n    data = intent.getParcelableExtra("payload");\n}',
                ("ParcelKt.kt", 'val data = intent.getParcelableExtra("payload", MyData::class.java)'),
            ],
        ),
        "PLAT-SCREEN-PROTECTION": (
            [
                'getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);',
                'getWindow().setFlags(8192, 8192);',
                'setRecentsScreenshotEnabled(false);',
                'surfaceView.setSecure(true);',
                ("ScreenKt.kt", 'DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)'),
            ],
            [
                'getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);',
                'getWindow().clearFlags(8192);',
                'setRecentsScreenshotEnabled(true);',
                'HttpCookie cookie = new HttpCookie("sid", token);\ncookie.setSecure(true);',
                '// getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);',
            ],
        ),
        "PLAT-SCREEN-CAPTURE-DISABLED": (
            [
                'getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);',
                'getWindow().clearFlags(8192);',
                'setRecentsScreenshotEnabled(true);',
                'surfaceView.setSecure(false);',
                ("ScreenOffKt.kt", 'DialogProperties(securePolicy = SecureFlagPolicy.SecureOff)'),
            ],
            [
                'getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);',
                'getWindow().setFlags(8192, 8192);',
                'setRecentsScreenshotEnabled(false);',
                'cookie.setSecure(false);',
                '// getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);',
            ],
        ),
        "PLAT-TAPJACKING-DISABLED": (
            [
                'rootView.setFilterTouchesWhenObscured(false);',
                'getWindow().setHideOverlayWindows(false);',
                'public boolean onFilterTouchEventForSecurity(MotionEvent event) {\n    return true;\n}',
            ],
            [
                'rootView.setFilterTouchesWhenObscured(true);',
                'getWindow().setHideOverlayWindows(true);',
                'public boolean onFilterTouchEventForSecurity(MotionEvent event) {\n    if ((event.getFlags() & MotionEvent.FLAG_WINDOW_IS_OBSCURED) != 0) {\n        return false;\n    }\n    return super.onFilterTouchEventForSecurity(event);\n}',
            ],
        ),
        "PLAT-KEYBOARD-CACHE": (
            [
                'otpEditText.setInputType(InputType.TYPE_CLASS_NUMBER);',
                'cardNumberInput.setInputType(InputType.TYPE_CLASS_NUMBER);',
                'EditText pinInput = findViewById(R.id.pin);\npinInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_AUTO_COMPLETE);',
            ],
            [
                'passwordEditText.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);',
                'otpEditText.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);',
                'searchInput.setInputType(InputType.TYPE_CLASS_TEXT);',
            ],
        ),
        "PLAT-KEYBOARD-CACHE-DISABLED": (
            [
                'passwordField.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);',
                'otpField.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);',
                ("InputKt.kt", 'KeyboardOptions(keyboardType = KeyboardType.Password)'),
            ],
            [
                'searchField.setInputType(InputType.TYPE_CLASS_TEXT);',
            ],
        ),
        "AUTH-AUTOFILL-BLOCKED": (
            [
                'passwordEditText.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);',
                'loginUsernameInput.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);',
                'userNameField.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);',
            ],
            [
                'otpCodeInput.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);',
                'oneTimeCodeInput.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);',
                'verificationCodeInput.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);',
                'passwordEditText.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_YES);',
            ],
        ),
        "AUTH-CREDENTIAL-AUTOFILL": (
            [
                'passwordInput.setAutofillHints(View.AUTOFILL_HINT_PASSWORD);',
                'usernameInput.setAutofillHints("username");',
                ("CredKt.kt", 'val req = GetCredentialRequest(listOf(GetPasswordOption()))'),
            ],
            [
                'notesField.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_YES);',
            ],
        ),
        "AUTH-BIOMETRIC-CREDENTIAL-FALLBACK": (
            [
                'new BiometricPrompt.PromptInfo.Builder().setDeviceCredentialAllowed(true).build();',
                'new BiometricPrompt.PromptInfo.Builder().setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG | BiometricManager.Authenticators.DEVICE_CREDENTIAL).build();',
                'new KeyGenParameterSpec.Builder("k", KeyProperties.PURPOSE_ENCRYPT).setUserAuthenticationParameters(0, KeyProperties.AUTH_DEVICE_CREDENTIAL).build();',
            ],
            [
                'new BiometricPrompt.PromptInfo.Builder().setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG).build();',
                'new BiometricPrompt.PromptInfo.Builder().setDeviceCredentialAllowed(false).build();',
            ],
        ),
        "CRYPTO-DEVICE-LOCK-CHECK": (
            [
                'KeyguardManager km = (KeyguardManager) ctx.getSystemService(Context.KEYGUARD_SERVICE);\nboolean locked = km.isDeviceSecure();',
                'boolean secured = keyguardManager.isKeyguardSecure();',
            ],
            [
                'boolean ready = networkManager.isConnected();',
            ],
        ),
        "CRYPTO-SIGNATURE-WEAK": (
            [
                'Signature sig = Signature.getInstance("SHA1withRSA");',
                'Signature s = Signature.getInstance("NONEwithECDSA");',
                'Signature sig = Signature.getInstance("SHA256withRSA");\nsig.initVerify(pubKey);\nsig.update(payload);\nsig.verify(signatureBytes);',
                'private Signature mSignature;\nvoid check(byte[] payload) {\n    mSignature.verify(payload);\n}',
            ],
            [
                'Signature sig = Signature.getInstance("SHA256withECDSA");\nsig.initVerify(pubKey);\nsig.update(payload);\nif (!sig.verify(signatureBytes)) { throw new SecurityException("bad sig"); }',
                'Signature sig = Signature.getInstance("SHA256withRSA");\nboolean ok = hostnameVerifier.verify("example.com", session);',
                'Signature sig = Signature.getInstance("SHA256withRSA");\nsig.initVerify(pubKey);\nsomeHelper.verify(token);\nif (!sig.verify(signatureBytes)) { throw new SecurityException("bad sig"); }',
                'Signature sig = Signature.getInstance("SHA256withRSA");\nMockito.verify(sig);',
                'boolean ok = verifier.verify(hostname, session);',
            ],
        ),
        "NET-SSLSOCKET-NO-HOSTNAME": (
            [
                'SSLSocket sock = (SSLSocket) SSLSocketFactory.getDefault().createSocket("api.example.com", 443);\nsock.startHandshake();',
            ],
            [
                'SSLSocket sock = (SSLSocket) SSLSocketFactory.getDefault().createSocket("api.example.com", 443);\nSSLParameters params = sock.getSSLParameters();\nparams.setEndpointIdentificationAlgorithm("HTTPS");\nsock.setSSLParameters(params);\nsock.startHandshake();',
                'SSLSocket sock = (SSLSocket) SSLSocketFactory.getDefault().createSocket("api.example.com", 443);\nif (!HttpsURLConnection.getDefaultHostnameVerifier().verify("api.example.com", sock.getSession())) { throw new SSLPeerUnverifiedException("mismatch"); }',
            ],
        ),
        "NET-GMS-PROVIDER-UPDATED": (
            [
                'ProviderInstaller.installIfNeeded(context);',
                'ProviderInstaller.installIfNeededAsync(context, listener);',
            ],
            [
                'Security.getProviders();',
            ],
        ),
        "IPC-IMPLICIT-SERVICE-INTENT": (
            [
                'startService(new Intent("com.example.action.SYNC"));',
                'ctx.bindService(new Intent("com.example.action.AUTH"), conn, Context.BIND_AUTO_CREATE);',
            ],
            [
                'startService(new Intent(ctx, SyncService.class));',
                'startService(new Intent("com.example.action.SYNC").setPackage(ctx.getPackageName()));',
            ],
        ),
        "PLAT-DEEPLINK-UNVALIDATED": (
            [
                'Uri data = getIntent().getData();\nwebView.loadUrl(data.toString());',
                'String next = getIntent().getData().getQueryParameter("next");\nstartActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(next)));',
            ],
            [
                'Uri data = getIntent().getData();\nif (data != null && "https".equals(data.getScheme()) && "trusted.example.com".equals(data.getHost())) {\n    webView.loadUrl(data.toString());\n}',
                'Uri data = getIntent().getData();\nLog.d("DeepLink", String.valueOf(data));',
            ],
        ),
        "CODE-ENFORCED-UPDATE": (
            [
                'AppUpdateManager mgr = AppUpdateManagerFactory.create(context);\nmgr.startUpdateFlowForResult(info, AppUpdateType.IMMEDIATE, activity, 100);',
            ],
            [
                'BuildConfig.VERSION_NAME.trim();',
            ],
        ),
        "CODE-STRICTMODE-LEAK": (
            [
                'StrictMode.setThreadPolicy(new StrictMode.ThreadPolicy.Builder().detectAll().penaltyLog().build());',
                'StrictMode.enableDefaults();',
            ],
            [
                'if (BuildConfig.DEBUG) {\n    StrictMode.setThreadPolicy(new StrictMode.ThreadPolicy.Builder().detectAll().penaltyLog().build());\n}',
                'StrictMode.setThreadPolicy(new StrictMode.ThreadPolicy.Builder().detectNetwork().penaltyDeath().build());',
            ],
        ),
        "RES-APP-INTEGRITY-CHECK": (
            [
                'PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);\nSignature[] sigs = pi.signingInfo.getApkContentsSigners();',
                'FileIntegrityManager fim = ctx.getSystemService(FileIntegrityManager.class);',
            ],
            [
                'PackageInfo pi = pm.getPackageInfo(pkg, 0);',
            ],
        ),
        "RES-DEVICE-ATTESTATION": (
            [
                'StandardIntegrityManager mgr = IntegrityManagerFactory.createStandard(context);',
                'SafetyNet.getClient(this).attest(nonce, apiKey);',
            ],
            [
                'Build.VERSION.SDK_INT >= 30;',
            ],
        ),
        "RES-DEBUGGER-DETECTION": (
            [
                'if (Debug.isDebuggerConnected()) { finish(); }',
                'boolean dbg = (ctx.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;',
            ],
            [
                'Log.i("App", "normal startup");',
            ],
        ),
        "RES-EMULATOR-DETECTION": (
            [
                'boolean emu = Build.FINGERPRINT.contains("generic") || Build.HARDWARE.contains("goldfish") || Build.MODEL.contains("Emulator");',
                'boolean qemu = new File("/dev/qemu_pipe").exists();',
            ],
            [
                'String ua = Build.MODEL + " " + Build.MANUFACTURER;',
            ],
        ),
    }

    def setUp(self):
        self.old_config = C.CONFIG
        C.CONFIG = {"scan": {"skip_thirdparty_paths": []}}
        self.td = tempfile.TemporaryDirectory()
        self.src = Path(self.td.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def _ids(self, rule_id, sample):
        for f in self.src.glob("*"):
            f.unlink()
        if isinstance(sample, tuple):
            filename, text = sample
        else:
            ext = ".kt" if rule_id.startswith("KT-") else ".java"
            filename, text = f"C{ext}", sample
        (self.src / filename).write_text(text, encoding="utf-8")
        return {f.rule_id for f in S.scan_code(self.src) if f.rule_id == rule_id}

    def test_corpus_rule_ids_exist(self):
        for rule_id in self.CORPUS:
            self.assertIn(rule_id, {r["id"] for r in RC.RULES}, rule_id)

    def test_positive_samples_fire(self):
        for rule_id, (positives, _) in self.CORPUS.items():
            for sample in positives:
                self.assertIn(rule_id, self._ids(rule_id, sample),
                              f"{rule_id} did not fire on: {sample!r}")

    def test_negative_samples_stay_silent(self):
        for rule_id, (_, negatives) in self.CORPUS.items():
            for sample in negatives:
                self.assertNotIn(rule_id, self._ids(rule_id, sample),
                                 f"{rule_id} false positive on: {sample!r}")

    def test_secret_assign_map_literal_known_false_positive(self):
        """Map literal: `{"content_type": "application_octet_stream"}` does not trigger
        SECRET-ASSIGN when narrowed and classified by the secret engine."""
        self.assertNotIn(
            "SECRET-ASSIGN",
            self._ids("SECRET-ASSIGN",
                      'Map<String, String> c = {"content_type": "application_octet_stream"};'))

    def test_commented_calls_do_not_steal_subsequent_parens(self):
        (self.src / "CommentedCalls.java").write_text(
            "class A {\n"
            "    void f(PromptInfo info, Cipher cipher, Context ctx, BroadcastReceiver rx) {\n"
            "        // new BiometricPrompt(this, exec, cb).authenticate(info)\n"
            "        helper(new BiometricPrompt.CryptoObject(cipher));\n"
            "        // ctx.registerReceiver(rx, filter)\n"
            "        checkFlag(Context.RECEIVER_NOT_EXPORTED);\n"
            "        // PendingIntent.getActivity(ctx, 0, intent, 0)\n"
            "        other(PendingIntent.FLAG_IMMUTABLE);\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        findings = {f.rule_id: f for f in S.scan_code(self.src, target_sdk=34)}
        for rid in ("AUTH-BIOMETRIC-NO-CRYPTO", "IPC-RECEIVER-UNEXPORTED", "IPC-PENDING-MUTABLE"):
            self.assertIn(rid, findings, f"Commented {rid} must stay preserved rather than stealing later parens")
            self.assertEqual(findings[rid].severity, "info")
            self.assertTrue(findings[rid].extra.get("comment_only"))


class TestRuleParity(unittest.TestCase):
    """Parity tests between Java/Kotlin and smali fallback rule implementations."""

    def test_net_cleartext_denylists_are_byte_identical(self):
        java_rule = next(r for r in RC.RULES if r["id"] == "NET-CLEARTEXT")
        smali_rule = next(r for r in RC.SMALI_RULES if r["id"] == "NET-CLEARTEXT")
        m_java = re.search(r"\(\?!([^)]+)\)", java_rule["regex"])
        m_smali = re.search(r"\(\?!([^)]+)\)", smali_rule["regex"])
        self.assertIsNotNone(m_java, "Java NET-CLEARTEXT regex must include negative lookahead")
        self.assertIsNotNone(m_smali, "Smali NET-CLEARTEXT regex must include negative lookahead")
        self.assertEqual(
            m_java.group(1),
            m_smali.group(1),
            "Java and Smali NET-CLEARTEXT denylists must be byte-identical",
        )
        self.assertEqual(
            m_java.group(1),
            "|".join(RC.NET_CLEARTEXT_DENYLIST),
            "NET-CLEARTEXT denylist must match NET_CLEARTEXT_DENYLIST constant",
        )
        for host in RC.NON_NETWORK_HTTP_HOSTS:
            self.assertIn(
                host.replace(".", r"\."),
                m_java.group(1),
                f"host {host} must be excluded in NET-CLEARTEXT denylist",
            )
        for item in ("localhost", r"127\.0\.0\.1", r"10\.0\.2\.2", r"@string/", r"\?attr/"):
            self.assertIn(item, m_java.group(1), f"prefix {item} must be in NET-CLEARTEXT denylist")

    def test_smali_cleartext_positives_and_negatives(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            app = src / "smali" / "com" / "app"
            app.mkdir(parents=True)
            # Positive smali const-strings
            (app / "Vuln.smali").write_text(
                '.method public f()V\n'
                '    const-string v0, "http://api.example.org/x"\n'
                '    const-string v1, "http://10.1.1.5:8080"\n'
                '    const-string v2, "ws://socket.host/x"\n'
                '    return-void\n'
                '.end method\n'
            )
            findings = S.scan_smali(src / "smali")
            by_id = {f.rule_id: f for f in findings}
            self.assertIn("NET-CLEARTEXT", by_id)

            # Negative smali const-strings
            (app / "Clean.smali").write_text(
                '.method public f()V\n'
                '    const-string v0, "http://schemas.android.com/apk/res/android"\n'
                '    const-string v1, "http://www.w3.org/2000/svg"\n'
                '    const-string v2, "http://xml.org/sax/features/x"\n'
                '    const-string v3, "http://purl.org/dc/elements/1.1/"\n'
                '    const-string v4, "http://example.com/schema"\n'
                '    const-string v5, "http://@string/base_url"\n'
                '    const-string v6, "http://?attr/base_url"\n'
                '    const-string v7, "http://localhost:8080"\n'
                '    const-string v8, "http://127.0.0.1:8080"\n'
                '    const-string v9, "http://10.0.2.2:8080"\n'
                '    return-void\n'
                '.end method\n'
            )
            # Scan only Clean.smali
            (app / "Vuln.smali").unlink()
            clean_findings = S.scan_smali(src / "smali")
            self.assertNotIn("NET-CLEARTEXT", {f.rule_id for f in clean_findings})


class TestRuleRefinements(unittest.TestCase):
    """Verifies precision refinements for cryptographic and storage rules."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.CONFIG = {"scan": {"skip_thirdparty_paths": []}}
        self.td = tempfile.TemporaryDirectory()
        self.src = Path(self.td.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def test_crypto_noiv_demoted_to_info_lead(self):
        """Symmetric cipher transformation without IV check is reported as an informational lead."""
        code = (
            'class C {\n'
            '    void f(byte[] data, SecretKey key) throws Exception {\n'
            '        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");\n'
            '        c.init(Cipher.ENCRYPT_MODE, key);\n'
            '        c.doFinal(data);\n'
            '    }\n'
            '}\n'
        )
        (self.src / "C.java").write_text(code)
        findings = S.scan_code(self.src)
        noiv = [f for f in findings if f.rule_id == "CRYPTO-NOIV"]
        self.assertEqual(len(noiv), 1)
        self.assertEqual(noiv[0].severity, "info")
        self.assertEqual(noiv[0].confidence, "potential")
        self.assertTrue(R._is_lead({"rule_id": "CRYPTO-NOIV", "severity": "info", "confidence": "potential"}))

        # Explicit IvParameterSpec initialization does not produce low+ findings, but keeps the info lead
        code_iv = (
            'class C2 {\n'
            '    void f(byte[] data, SecretKey key, byte[] iv) throws Exception {\n'
            '        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");\n'
            '        c.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));\n'
            '        c.doFinal(data);\n'
            '    }\n'
            '}\n'
        )
        (self.src / "C2.java").write_text(code_iv)
        findings_iv = S.scan_code(self.src)
        non_info = [f for f in findings_iv if f.severity in ("low", "medium", "high", "critical")]
        self.assertEqual(len(non_info), 0)
        self.assertIn("CRYPTO-NOIV", {f.rule_id for f in findings_iv})

        # Informational potential leads carry zero weight in risk scoring
        score, rating = R._score([{"rule_id": "CRYPTO-NOIV", "severity": "info", "confidence": "potential"}])
        self.assertEqual(score, 100)
        self.assertEqual(rating, "no material findings")

    def test_crypto_legacy_context_downgrade_and_partitioning(self):
        """MD5/SHA-1 in non-security contexts downgrades to info while auth context remains medium."""
        # Non-security context: cache key or gravatar URL
        code_cache = (
            'class CacheUtil {\n'
            '    String getCacheKey(String url) throws Exception {\n'
            '        MessageDigest md = MessageDigest.getInstance("MD5");\n'
            '        return "cache_" + bytesToHex(md.digest(url.getBytes()));\n'
            '    }\n'
            '    String getGravatar(String email) throws Exception {\n'
            '        MessageDigest md = MessageDigest.getInstance("MD5");\n'
            '        return "https://gravatar.com/avatar/" + bytesToHex(md.digest(email.getBytes()));\n'
            '    }\n'
            '}\n'
        )
        (self.src / "CacheUtil.java").write_text(code_cache)
        findings = S.scan_code(self.src)
        legacy = [f for f in findings if f.rule_id == "CRYPTO-LEGACY"]
        self.assertEqual(len(legacy), 1)
        self.assertEqual(legacy[0].severity, "info")
        self.assertEqual(legacy[0].extra.get("context"), "non_security_likely")
        self.assertEqual(legacy[0].extra.get("occurrences"), 2)

        # Security/auth context: password hashing stays medium
        code_auth = (
            'class AuthUtil {\n'
            '    byte[] hashPassword(String password) throws Exception {\n'
            '        MessageDigest md = MessageDigest.getInstance("MD5");\n'
            '        return md.digest(password.getBytes());\n'
            '    }\n'
            '}\n'
        )
        (self.src / "AuthUtil.java").write_text(code_auth)
        findings = S.scan_code(self.src)
        legacy_auth = [f for f in findings if f.rule_id == "CRYPTO-LEGACY" and f.severity == "medium"]
        legacy_info = [f for f in findings if f.rule_id == "CRYPTO-LEGACY" and f.severity == "info"]
        self.assertEqual(len(legacy_auth), 1)
        self.assertEqual(legacy_auth[0].extra.get("context"), "unclassified")
        self.assertEqual(len(legacy_info), 1)
        self.assertEqual(legacy_info[0].extra.get("context"), "non_security_likely")

    def test_smali_crypto_legacy_context_downgrade(self):
        """Smali CRYPTO-LEGACY downgrades to info in non-security contexts."""
        smali_root = self.src / "smali"
        app = smali_root / "com" / "app"
        app.mkdir(parents=True)
        (app / "Cache.smali").write_text(
            '.class public Lcom/app/Cache;\n'
            '.super Ljava/lang/Object;\n'
            '.method public getCacheKey(Ljava/lang/String;)Ljava/lang/String;\n'
            '    .registers 2\n'
            '    const-string v0, "MD5"\n'
            '    return-object v0\n'
            '.end method\n'
        )
        (app / "Auth.smali").write_text(
            '.class public Lcom/app/Auth;\n'
            '.super Ljava/lang/Object;\n'
            '.method public hashPassword(Ljava/lang/String;)Ljava/lang/String;\n'
            '    .registers 2\n'
            '    const-string v0, "MD5"\n'
            '    return-object v0\n'
            '.end method\n'
        )
        findings = S.scan_smali(smali_root)
        legacy = [f for f in findings if f.rule_id == "CRYPTO-LEGACY"]
        self.assertEqual(len(legacy), 2)
        info_lead = next(f for f in legacy if f.severity == "info")
        med_finding = next(f for f in legacy if f.severity == "medium")
        self.assertEqual(info_lead.extra.get("context"), "non_security_likely")
        self.assertEqual(med_finding.extra.get("context"), "unclassified")

    def test_store_plaintext_key_and_metric_value_handling(self):
        """STORE-PLAINTEXT captures key argument, handles escaped quotes, and skips metric writes."""
        code = (
            'class Storage {\n'
            '    void save(SharedPreferences.Editor ed, String token, long now, String val) {\n'
            '        ed.putString("auth_token", token);\n'
            '        ed.putString("last_token_refresh_time", String.valueOf(now));\n'
            '        ed.putString("user_last_token", val);\n'
            '        ed.putString("token_metric_count", 10 + "");\n'
            '        ed.putString("has_account_synced", "true");\n'
            '        ed.putString("user_pin", "pin \\"1234\\"");\n'
            '    }\n'
            '}\n'
        )
        (self.src / "Storage.java").write_text(code)
        findings = S.scan_code(self.src)
        store = [f for f in findings if f.rule_id == "STORE-PLAINTEXT"]
        self.assertEqual(len(store), 1)
        self.assertEqual(store[0].severity, "medium")
        self.assertEqual(store[0].extra.get("key"), "auth_token")
        self.assertEqual(store[0].extra.get("occurrences"), 2)


class TestFixtureSmoke(unittest.TestCase):
    """End-to-end integration smoke test against apks/sec-fixture-vuln.apk.

    Asserts that the static analysis pipeline against the tracked fixture APK
    reproducibly detects the core vulnerability rule set, keeps negative controls
    silent, and computes a critical non-zero risk score.

    Opt-in via SECAUDIT_SMOKE=1 to keep the fast unit test suite under ~1 second.
    """

    FIXTURE_PATH = ROOT / "apks" / "sec-fixture-vuln.apk"

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    @unittest.skipUnless(
        os.environ.get("SECAUDIT_SMOKE") == "1",
        "opt-in integration smoke test; run with SECAUDIT_SMOKE=1",
    )
    def test_fixture_static_analysis_end_to_end(self):
        self.assertTrue(self.FIXTURE_PATH.is_file(), f"missing {self.FIXTURE_PATH}")
        res = S.analyse_apk(self.FIXTURE_PATH)
        self.assertIsInstance(res, dict)
        self.assertEqual(res.get("package"), "com.secaudit.fixture")

        findings = res.get("findings", [])
        self.assertTrue(len(findings) > 0, "expected non-empty findings")

        by_id = {f.get("rule_id"): f for f in findings if f.get("rule_id")}

        # Repaired critical & high rules must fire:
        self.assertIn("WEB-SSL-ERROR", by_id, "WEB-SSL-ERROR must fire on fixture")
        self.assertEqual(by_id["WEB-SSL-ERROR"].get("severity"), "critical")

        self.assertIn("CRYPTO-STATICIV", by_id, "CRYPTO-STATICIV must fire on fixture")
        self.assertEqual(by_id["CRYPTO-STATICIV"].get("severity"), "high")

        self.assertIn("IPC-EXPLICIT-INTENT", by_id, "IPC-EXPLICIT-INTENT must fire on fixture")
        self.assertEqual(by_id["IPC-EXPLICIT-INTENT"].get("severity"), "medium")

        # Negative assurance: NET-HOSTNAME has no HostnameVerifier in the fixture
        self.assertNotIn("NET-HOSTNAME", by_id, "NET-HOSTNAME must stay silent on fixture")

        # Core expected vulnerabilities
        expected_rules = {
            "CRYPTO-ECB",
            "CRYPTO-HARDCODED-KEY",
            "CRYPTO-KEYSTORE",
            "CRYPTO-LEGACY",
            "CRYPTO-NOIV",
            "IPC-DYNAMIC-LOAD",
            "IPC-EXEC",
            "LOG-SENSITIVE",
            "MANIFEST-ALLOWBACKUP",
            "MANIFEST-CLEARTEXT",
            "MANIFEST-DEBUGGABLE",
            "MANIFEST-SIGNING-MODERN",
            "NET-CLEARTEXT",
            "NET-TRUST-ALL",
            "PRIV-BROADCAST",
            "SECRET-ASSIGN",
            "SECRET-JWT-TOKEN",
            "SECRET-STRIPE-KEY",
            "STORE-EXTERNAL",
            "STORE-PLAINTEXT",
            "WEB-FILE-ACCESS",
            "WEB-JS-BRIDGE",
            "WEB-JS-ENABLED",
            "WEB-UNIVERSAL-FILE-ACCESS",
        }
        for exp in expected_rules:
            self.assertIn(exp, by_id, f"expected fixture rule {exp} not found")

        self.assertEqual(by_id["SECRET-ASSIGN"].get("surface"), "resource")
        self.assertIn("assets/config.json", by_id["SECRET-ASSIGN"].get("location", ""))

        # Launcher activity is exempt from unguarded export alerts, while non-launcher components are flagged
        no_perm_evidences = [
            f.get("evidence", "") for f in findings
            if f.get("rule_id") == "MANIFEST-EXPORTED-NO-PERM"
        ]
        self.assertFalse(
            any(".MainActivity" in ev for ev in no_perm_evidences),
            "launcher MainActivity must be exempt from MANIFEST-EXPORTED-NO-PERM",
        )
        self.assertTrue(
            any(".SecretActivity" in ev for ev in no_perm_evidences),
            "unguarded SecretActivity must trigger MANIFEST-EXPORTED-NO-PERM",
        )
        self.assertTrue(
            any(".SyncService" in ev for ev in no_perm_evidences),
            "unguarded SyncService must trigger MANIFEST-EXPORTED-NO-PERM",
        )
        self.assertTrue(
            any(".BootReceiver" in ev for ev in no_perm_evidences),
            "unguarded BootReceiver must trigger MANIFEST-EXPORTED-NO-PERM",
        )
        self.assertTrue(
            any(".LeakyProvider" in ev for ev in no_perm_evidences),
            "unguarded LeakyProvider must trigger MANIFEST-EXPORTED-NO-PERM",
        )
        # Deep link on MainActivity is still reported
        self.assertIn("MANIFEST-DEEPLINK", by_id, "MANIFEST-DEEPLINK must be reported for MainActivity")
        self.assertIn("secureaudit://login", by_id["MANIFEST-DEEPLINK"].get("evidence", ""))

        # Medium-severity count is pinned: launcher NO-PERM is exempt, while deep link remains
        medium_findings = [f for f in findings if f.get("severity") == "medium"]
        self.assertEqual(
            len(medium_findings),
            11,
            f"expected exactly 11 medium findings on fixture, got {len(medium_findings)}: {medium_findings}",
        )

        # Risk score calculation
        score, rating = R._score(findings)
        self.assertGreater(score, 0, "score must be non-zero")
        self.assertEqual(rating, "critical", f"fixture must rate critical, got {rating}")


class TestCleanFixtureSmoke(unittest.TestCase):
    """End-to-end integration smoke test against apks/sec-fixture-clean.apk.

    Asserts that the static analysis pipeline against a clean, properly-configured
    fixture APK produces minimal findings, zero high or critical severity alerts,
    and a healthy risk rating.

    Opt-in via SECAUDIT_SMOKE=1 to keep the fast unit test suite under ~1 second.
    """

    FIXTURE_PATH = ROOT / "apks" / "sec-fixture-clean.apk"

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    @unittest.skipUnless(
        os.environ.get("SECAUDIT_SMOKE") == "1",
        "opt-in integration smoke test; run with SECAUDIT_SMOKE=1",
    )
    def test_clean_fixture_static_analysis_end_to_end(self):
        self.assertTrue(self.FIXTURE_PATH.is_file(), f"missing {self.FIXTURE_PATH}")
        res = S.analyse_apk(self.FIXTURE_PATH)
        self.assertIsInstance(res, dict)
        self.assertEqual(res.get("package"), "com.secaudit.fixture.clean")

        findings = res.get("findings", [])

        # Zero high or critical severity findings
        high_or_critical = [
            f for f in findings
            if f.get("severity") in ("high", "critical")
        ]
        self.assertEqual(
            len(high_or_critical),
            0,
            f"clean fixture must produce 0 high+ findings, got: {high_or_critical}",
        )

        # Baseline defect findings must produce zero medium+ issues
        actionable_defects = [
            f for f in findings
            if not f.get("positive") and f.get("severity") in ("medium", "high", "critical")
        ]
        self.assertEqual(
            len(actionable_defects),
            0,
            f"expected 0 medium+ defect findings, got {len(actionable_defects)}: {actionable_defects}",
        )

        non_positive = [f for f in findings if not f.get("positive")]
        self.assertLessEqual(
            len(non_positive),
            2,
            f"clean fixture must produce at most 2 non-positive findings, got {len(non_positive)}: {non_positive}",
        )

        by_id = {f.get("rule_id"): f for f in findings if f.get("rule_id")}
        self.assertNotIn("NET-CLEARTEXT", by_id, "clean fixture must produce zero NET-CLEARTEXT findings")
        self.assertNotIn("STORE-PLAINTEXT", by_id, "clean fixture must produce zero STORE-PLAINTEXT findings")
        self.assertNotIn("MANIFEST-TASKAFFINITY", by_id, "clean fixture with explicit taskAffinity must not trip task affinity alert")
        self.assertNotIn("MANIFEST-EXPORTED-NO-PERM", by_id, "clean fixture launcher activity must be exempt from exported alert")
        comp_finding = by_id.get("MANIFEST-EXPORTED-COMPONENTS")
        self.assertIsNotNone(comp_finding, "clean fixture must include component inventory")
        self.assertIn(".MainActivity", comp_finding.get("launcher_exempt", []))
        self.assertIn("launcher-exempt", comp_finding.get("evidence", ""))
        self.assertIn("CRYPTO-NOIV", by_id, "clean fixture includes CRYPTO-NOIV as informational lead")
        self.assertEqual(by_id["CRYPTO-NOIV"].get("severity"), "info")
        self.assertEqual(by_id["CRYPTO-NOIV"].get("confidence"), "potential")

        # Non-failing score and rating
        score, rating = R._score(findings)
        self.assertEqual(score, 100, f"expected clean fixture score 100, got {score}")
        self.assertEqual(rating, "no material findings", f"expected clean fixture rating 'no material findings', got {rating}")


class TestPrecisionAnalysis(unittest.TestCase):
    """Unit tests for the precision and findings distribution reporting helper."""

    def test_summarise_synthetic_findings(self):
        findings_by_app = {
            "com.example.app_a": [
                {"rule_id": "NET-CLEARTEXT", "severity": "high"},
                {"rule_id": "CRYPTO-ECB", "severity": "high"},
                {"rule_id": "MANIFEST-EXPORTED-NO-PERM", "severity": "medium"},
            ],
            "com.example.app_b": [
                {"rule_id": "NET-CLEARTEXT", "severity": "high"},
                {"rule_id": "STORE-PLAINTEXT", "severity": "medium"},
            ],
            "com.example.app_c": [],
        }

        summary = P.summarise_findings(findings_by_app)
        self.assertEqual(summary["total_apps"], 3)
        self.assertEqual(summary["total_findings"], 5)
        self.assertAlmostEqual(summary["findings_per_app"]["mean"], 1.67, places=2)
        self.assertEqual(summary["by_severity"]["high"], 3)
        self.assertEqual(summary["by_severity"]["medium"], 2)
        self.assertEqual(summary["by_severity"]["low"], 0)
        self.assertEqual(summary["by_rule"]["NET-CLEARTEXT"], 2)
        self.assertEqual(summary["apps_per_rule"]["NET-CLEARTEXT"], 2)
        self.assertEqual(summary["top_rules"][0]["rule_id"], "NET-CLEARTEXT")
        self.assertEqual(summary["top_rules"][0]["count"], 2)

    def test_format_precision_table_output(self):
        findings_by_app = {
            "com.example.alpha": [
                {"rule_id": "CRYPTO-KEYSTORE", "severity": "high"},
                {"rule_id": "MANIFEST-DEBUGGABLE", "severity": "high"},
            ],
        }
        summary = P.summarise_findings(findings_by_app)
        table = P.format_precision_table(summary)
        self.assertIn("Static Analysis Precision & Distribution Summary", table)
        self.assertIn("**Applications Evaluated:** 1", table)
        self.assertIn("**Total Findings:** 2", table)
        self.assertIn("com.example.alpha", table)
        self.assertIn("CRYPTO-KEYSTORE", table)
        self.assertIn("### Findings by Rule", table)

    def test_empty_findings_distribution(self):
        summary = P.summarise_findings({})
        self.assertEqual(summary["total_apps"], 0)
        self.assertEqual(summary["total_findings"], 0)
        self.assertEqual(summary["findings_per_app"]["mean"], 0.0)
        table = P.format_precision_table(summary)
        self.assertIn("**Applications Evaluated:** 0", table)


class TestWorkdirResolution(unittest.TestCase):
    """Regression tests for canonical work directory resolution."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.wd = Path(self.td.name)
        self.old_work_dir = os.environ.get("SECAUDIT_WORK_DIR")
        os.environ["SECAUDIT_WORK_DIR"] = str(self.wd)

    def tearDown(self):
        if self.old_work_dir is not None:
            os.environ["SECAUDIT_WORK_DIR"] = self.old_work_dir
        else:
            os.environ.pop("SECAUDIT_WORK_DIR", None)
        self.td.cleanup()

    def test_apk_path_marker_precedence(self):
        apk_a = self.wd / "app_alpha.apk"
        apk_a.write_bytes(b"dummy_a")
        app_dir = self.wd / "com.example.alpha"
        app_dir.mkdir(parents=True)
        (app_dir / "apk.path").write_text(str(apk_a.resolve()), encoding="utf-8")

        resolved = C.workdir_for(apk_a)
        self.assertEqual(resolved, app_dir)

    def test_cross_fixture_workdir_isolation(self):
        app_a_dir = self.wd / "com.example.alpha"
        app_a_dir.mkdir(parents=True)
        C.write_json(app_a_dir / "inventory.json", {"package": "com.example.alpha"})

        apk_b = self.wd / "beta_app.apk"
        apk_b.write_bytes(b"dummy_b")

        resolved_b = C.workdir_for(apk_b)
        self.assertNotEqual(resolved_b, app_a_dir)
        self.assertEqual(resolved_b, self.wd / "beta_app")

    def test_stem_fallback(self):
        apk = self.wd / "custom_target.apk"
        apk.write_bytes(b"dummy")
        resolved = C.workdir_for(apk)
        self.assertEqual(resolved, self.wd / "custom_target")


class TestFindingIdentityStability(unittest.TestCase):
    """Finding identity must depend only on APK content, not on the work path.

    ``evidence_sha256`` feeds ``finding_id``, so any finding that embeds the
    absolute work-directory path in its evidence or location would change
    identity every time the pipeline runs from another directory.  That would
    silently invalidate accepted-risk suppressions keyed on a finding id and
    make every run-to-run diff report the finding as both new and fixed.
    """

    def _analyse(self, work_root: Path, apk: Path) -> dict[str, tuple[str, str]]:
        old_work = os.environ.get("SECAUDIT_WORK_DIR")
        old_rep = os.environ.get("SECAUDIT_REPORTS_DIR")
        reports = work_root / "reports"
        work_root.mkdir(parents=True, exist_ok=True)
        reports.mkdir(parents=True, exist_ok=True)
        try:
            os.environ["SECAUDIT_WORK_DIR"] = str(work_root)
            os.environ["SECAUDIT_REPORTS_DIR"] = str(reports)
            cfg = C.load_config()
            cfg["paths"] = {"apks": "apks", "work": str(work_root), "reports": str(reports)}
            res = S.analyse_apk(apk, cfg=cfg)
        finally:
            for key, old in (("SECAUDIT_WORK_DIR", old_work), ("SECAUDIT_REPORTS_DIR", old_rep)):
                if old is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = old
        return {
            str(f.get("rule_id")): (str(f.get("finding_id")), str(f.get("evidence_sha256")))
            for f in res.get("findings", [])
        }

    def test_netsec_finding_ids_are_identical_across_work_directories(self):
        fixture = ROOT / "apks" / "sec-fixture-vuln.apk"
        if not fixture.is_file():
            self.skipTest("fixture APK not available")
        with tempfile.TemporaryDirectory() as td_one, tempfile.TemporaryDirectory() as td_two:
            first = self._analyse(Path(td_one) / "work", fixture)
            second = self._analyse(Path(td_two) / "work", fixture)
        self.assertEqual(set(first), set(second))
        self.assertIn("MANIFEST-NETSEC-CFG", first)
        for rule_id, identity in first.items():
            self.assertEqual(identity, second[rule_id], f"{rule_id} identity moved with the work directory")

    def test_relocate_work_paths_strips_only_absolute_work_prefixes(self):
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            findings = [
                {"rule_id": "R1", "location": f"{base}/apktool/res/xml/cfg.xml",
                 "evidence": f"issue ({base}/apktool/res/xml/cfg.xml)",
                 "locations": [{"file": f"{base}/apktool/res/xml/cfg.xml", "line": 3}]},
                {"rule_id": "R2", "location": "com/example/A.java:12",
                 "evidence": "relative already", "locations": [{"file": "com/example/A.java"}]},
            ]
            out = relocate_work_paths(findings, base)
        self.assertEqual(out[0]["location"], "apktool/res/xml/cfg.xml")
        self.assertEqual(out[0]["evidence"], "issue (apktool/res/xml/cfg.xml)")
        self.assertEqual(out[0]["locations"][0]["file"], "apktool/res/xml/cfg.xml")
        self.assertEqual(out[1]["location"], "com/example/A.java:12")
        self.assertEqual(out[1]["evidence"], "relative already")
        self.assertEqual(out[1]["locations"][0]["file"], "com/example/A.java")

    def test_relocate_work_paths_never_matches_a_sibling_name_prefix(self):
        """A sibling whose name merely starts with the work-dir name is untouched.

        The work directory is named after the package, so a neighbouring app
        directory (``com.example.app.bak``) or any file whose name starts with
        the same characters (``com.example.app-notes.txt``) contains the prefix
        as a bare substring.  Stripping it would corrupt the path and change the
        evidence hash, which is the instability this helper exists to remove.
        """
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            siblings = [
                f"{base}.bak/res/xml/cfg.xml",
                f"{base}-notes.txt",
                f"{base}.factory/apktool/AndroidManifest.xml",
            ]
            findings = [
                {"rule_id": "R", "location": s, "evidence": f"ev ({s})",
                 "snippet": f"path={s}", "locations": [{"file": s}]}
                for s in siblings
            ]
            out = relocate_work_paths(findings, base)
        for original, finding in zip(siblings, out):
            self.assertEqual(finding["location"], original, original)
            self.assertEqual(finding["evidence"], f"ev ({original})", original)
            self.assertEqual(finding["snippet"], f"path={original}", original)
            self.assertEqual(finding["locations"][0]["file"], original, original)

    def test_relocate_work_paths_handles_a_relative_work_directory(self):
        """A relative work dir leaves decoded paths relative to the CWD.

        With ``--work-dir relwork`` the findings carry ``relwork/<slug>/...``
        while the resolved prefix is absolute, so matching only the absolute
        spelling would silently skip the rewrite and leave the identity
        dependent on the current working directory.
        """
        from lib.static_common import relocate_work_paths

        base = Path("relwork/com.example.app")
        findings = [
            {"rule_id": "R", "location": "relwork/com.example.app/apktool/res/xml/cfg.xml",
             "evidence": "ev (relwork/com.example.app/apktool/res/xml/cfg.xml)",
             "snippet": "p=relwork/com.example.app/x",
             "locations": [{"file": "relwork/com.example.app/apktool/res/xml/cfg.xml"}]},
        ]
        out = relocate_work_paths(findings, base)
        self.assertEqual(out[0]["location"], "apktool/res/xml/cfg.xml")
        self.assertEqual(out[0]["evidence"], "ev (apktool/res/xml/cfg.xml)")
        self.assertEqual(out[0]["snippet"], "p=x")
        self.assertEqual(out[0]["locations"][0]["file"], "apktool/res/xml/cfg.xml")

    def test_relocate_work_paths_relocates_snippet_and_leaves_other_keys(self):
        """Snippet, location, evidence and per-location file are all relocated."""
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            finding = {
                "rule_id": "R",
                "location": f"{base}/apktool/res/xml/cfg.xml",
                "evidence": f"ev ({base}/apktool/res/xml/cfg.xml)",
                "snippet": f"<pin-set>{base}/apktool/res/xml/cfg.xml</pin-set>",
                "locations": [{"file": f"{base}/apktool/res/xml/cfg.xml"}],
                "rule_id_untouched": f"{base}/other",
            }
            out = relocate_work_paths([finding], base)[0]
        self.assertEqual(out["location"], "apktool/res/xml/cfg.xml")
        self.assertEqual(out["evidence"], "ev (apktool/res/xml/cfg.xml)")
        self.assertEqual(out["snippet"], "<pin-set>apktool/res/xml/cfg.xml</pin-set>")
        self.assertEqual(out["locations"][0]["file"], "apktool/res/xml/cfg.xml")
        self.assertEqual(out["rule_id_untouched"], f"{base}/other")

    def test_relocate_work_paths_is_a_noop_without_a_base(self):
        """A degenerate base must not rewrite anything, not even identity-wise.

        ``Path("")`` folds to ``Path(".")`` and stays truthy, so an explicit
        empty base would otherwise compile the current working directory into a
        pattern and strip it out of real findings.  The helper returns the very
        list it was given, so a caller that passes a degenerate base is not even
        handed a copy.
        """
        from lib.static_common import relocate_work_paths

        findings = [{"rule_id": "R", "location": "a/b.xml", "evidence": "e",
                     "snippet": "s", "locations": [{"file": "a/b.xml", "snippet": "t"}]}]
        snapshot = copy.deepcopy(findings)
        empty: list = []
        for base in (None, Path(""), Path(".")):
            out = relocate_work_paths(findings, base)
            self.assertIs(out, findings)
            self.assertEqual(out, snapshot, f"base={base!r} mutated the findings")
        self.assertIs(relocate_work_paths(empty, Path("/tmp/x")), empty)

    def test_relocate_work_paths_does_not_strip_a_prefix_from_mid_string(self):
        """A work-dir name that only appears *inside* a longer path is left alone.

        ``location`` and per-location ``file`` are anchored to the start of the
        string because they *are* the path.  Evidence and snippet embed paths in
        prose, so they are matched anywhere - but only where the path actually
        begins, not after a separator that makes the match part of a longer path
        (``foo/<base>/bar.xml``).  Stripping that would rewrite an unrelated
        sibling path into something that was never there, which corrupts the
        evidence an analyst reads and moves the evidence hash for a reason that
        has nothing to do with the work directory.
        """
        from lib.static_common import relocate_work_paths

        base = Path("com.example.app")
        unrelated = "foo/com.example.app/bar.xml"
        located = relocate_work_paths(
            [{"rule_id": "R", "location": unrelated, "evidence": f"see ({unrelated})",
              "snippet": f"p={unrelated}", "locations": [{"file": unrelated}]}], base)[0]
        self.assertEqual(located["location"], unrelated)
        self.assertEqual(located["evidence"], f"see ({unrelated})")
        self.assertEqual(located["snippet"], f"p={unrelated}")
        self.assertEqual(located["locations"][0]["file"], unrelated)

        # The same string, but the reference really is the work dir: prose that
        # surrounds the path is kept and only the work-dir prefix goes.
        prose = f"issue ({unrelated}) under {base}/apktool/res/x.xml"
        ev = relocate_work_paths([{"rule_id": "R", "evidence": prose}], base)[0]["evidence"]
        self.assertEqual(ev, f"issue ({unrelated}) under apktool/res/x.xml")

        # An absolute base: the shorter spelling simply is not present, so
        # neither the location nor the evidence mentions it.
        abs_base = Path("/home/user/work/com.example.app")
        untouched = relocate_work_paths(
            [{"rule_id": "R", "location": unrelated, "evidence": prose}], abs_base)
        self.assertEqual(untouched[0]["location"], unrelated)
        self.assertEqual(untouched[0]["evidence"], prose)

        # With the absolute spelling, the location anchors and relocates.
        own = f"{abs_base}/apktool/res/xml/cfg.xml"
        relocated = relocate_work_paths([{"rule_id": "R", "location": own}], abs_base)
        self.assertEqual(relocated[0]["location"], "apktool/res/xml/cfg.xml")

    def test_relocate_work_paths_matches_prose_delimiters_not_just_separators(self):
        """A work-dir reference ends at any non-path character, not only at '/'.

        Evidence reads ``base-config cleartextTrafficPermitted=true (<path>)``,
        so the reference is followed by a closing parenthesis, a semicolon, a
        colon, a comma, a quote or the end of the string.  Requiring a trailing
        separator left every one of those un-relocated, which is exactly the
        instability the helper exists to remove.
        """
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            rel = f"{base}/apktool/res/xml/cfg.xml"
            cases = {
                f"see ({rel})": "see (apktool/res/xml/cfg.xml)",
                f"see {rel}; next": "see apktool/res/xml/cfg.xml; next",
                f"file={rel}: line 4": "file=apktool/res/xml/cfg.xml: line 4",
                f"a {rel}, b": "a apktool/res/xml/cfg.xml, b",
                f'"{rel}"': '"apktool/res/xml/cfg.xml"',
                f"in {rel} end": "in apktool/res/xml/cfg.xml end",
                f"tree={rel}": "tree=apktool/res/xml/cfg.xml",
                f"bare {base}": "bare ",
            }
            for text, want in cases.items():
                got = relocate_work_paths([{"evidence": text, "snippet": text}], base)[0]
                self.assertEqual(got["evidence"], want, text)
                self.assertEqual(got["snippet"], want, text)

    def test_relocate_work_paths_ignores_a_prefix_nested_in_a_longer_path(self):
        """Neither separator spelling may turn a nested path into a match.

        ``outer/<base>/x.xml`` contains the work dir as a bare substring, and
        both the POSIX and the backslash spelling of it do.  Without the leading
        delimiter guard the rewrite stripped it out of an unrelated path and the
        evidence then described a file that does not exist.
        """
        from lib.static_common import relocate_work_paths

        base = Path("work/com.example.app")
        nested = [
            "outer/work/com.example.app/other/file.xml",
            "outer\\work\\com.example.app\\other\\file.xml",
        ]
        for text in nested:
            out = relocate_work_paths(
                [{"rule_id": "R", "location": text, "evidence": f"ev ({text})",
                  "snippet": f"p={text}"}], base)[0]
            self.assertEqual(out["location"], text, text)
            self.assertEqual(out["evidence"], f"ev ({text})", text)
            self.assertEqual(out["snippet"], f"p={text}", text)

        # ... while the same spelling used as a real reference is relocated.
        self.assertEqual(
            relocate_work_paths([{"location": "work/com.example.app/other/file.xml"}], base)[0]["location"],
            "other/file.xml")

    def test_relocate_work_paths_normalises_both_separator_spellings(self):
        """One pattern must relocate either spelling of the same path.

        A POSIX ``base`` relocates a path a Windows-built tool reported with
        backslashes (and the reverse); matching only the literal spelling
        compiled into the prefix silently skipped the rewrite whenever the two
        disagreed, leaving the identity dependent on which tool wrote the line.
        """
        from lib.static_common import relocate_work_paths

        win_base = Path("C:\\work\\com.example.app")
        win_target = "C:\\work\\com.example.app\\apktool\\res\\x.xml"
        out = relocate_work_paths(
            [{"rule_id": "R", "location": win_target, "evidence": f"ev ({win_target})"}], win_base)[0]
        self.assertEqual(out["location"], "apktool\\res\\x.xml")
        self.assertEqual(out["evidence"], "ev (apktool\\res\\x.xml)")

        # The same work dir spelled with forward slashes is relocated too.
        mixed = "C:/work/com.example.app/apktool/res/x.xml"
        self.assertEqual(
            relocate_work_paths([{"location": mixed}], win_base)[0]["location"],
            "apktool/res/x.xml")

        # ... and a POSIX base relocates a backslash-spelled path.
        back = "work\\com.example.app\\apktool\\res\\x.xml"
        self.assertEqual(
            relocate_work_paths([{"location": back}], Path("work/com.example.app"))[0]["location"],
            "apktool\\res\\x.xml")

    def test_relocate_work_paths_does_not_mutate_its_input(self):
        """The rewrite is pure: a shared findings list must not change underneath a caller.

        The static stage hands over a freshly built list, but the report loader
        now runs the same helper over findings read back from JSON that other
        callers also hold, so in-place mutation there would be a silent
        side-effect.  Nested ``locations`` entries are copied too.
        """
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            inner = {"file": f"{base}/apktool/A.xml", "snippet": f"from {base}/apktool/A.xml"}
            findings = [{"rule_id": "R", "location": f"{base}/apktool/A.xml",
                         "evidence": f"e ({base}/apktool/A.xml)", "locations": [inner]}]
            snapshot = copy.deepcopy(findings)
            out = relocate_work_paths(findings, base)
            self.assertIsNot(out, findings)
            self.assertEqual(findings, snapshot, "input findings were mutated")
            self.assertIsNot(out[0]["locations"][0], inner)
            self.assertEqual(out[0]["locations"][0]["file"], "apktool/A.xml")

    def test_relocate_work_paths_leaves_a_root_level_work_dir_alone(self):
        """A base of ``/`` must never become a strip-anything substitution."""

        from lib.static_common import relocate_work_paths

        out = relocate_work_paths(
            [{"rule_id": "R", "location": "/etc/ssl/x.xml", "evidence": "see /etc/ssl/x.xml"}],
            Path("/"))
        self.assertEqual(out[0]["location"], "/etc/ssl/x.xml")
        self.assertEqual(out[0]["evidence"], "see /etc/ssl/x.xml")

    def test_relocate_work_paths_relocates_a_unc_work_directory(self):
        """A UNC base starts with *two* separators and must keep both.

        Dropping them left a pattern that demanded a single leading separator,
        so a network work dir never matched and its findings kept an absolute
        ``\\\\host\\share\\...`` path in the evidence hash.
        """

        from lib.static_common import relocate_work_paths

        base = Path("\\\\host\\share\\work\\com.example.app")
        target = "\\\\host\\share\\work\\com.example.app\\apktool\\res\\x.xml"
        out = relocate_work_paths(
            [{"rule_id": "R", "location": target, "evidence": f"ev ({target})"}], base)[0]
        self.assertEqual(out["location"], "apktool\\res\\x.xml")
        self.assertEqual(out["evidence"], "ev (apktool\\res\\x.xml)")

    def test_relocate_work_paths_accepts_a_base_written_with_parent_refs(self):
        """A normpath'd tool path must match a base written containing ``..``.

        ``str(Path("work/../work/<pkg>"))`` keeps the ``..``, so a tool that
        hands back ``work/<pkg>/...`` found no match and the identity stayed
        dependent on how the base happened to be spelled.
        """

        from lib.static_common import relocate_work_paths

        base = Path("work/../work/com.example.app")
        for text in (
            "work/../work/com.example.app/apktool/res/xml/cfg.xml",
            "work/com.example.app/apktool/res/xml/cfg.xml",
        ):
            out = relocate_work_paths([{"rule_id": "R", "location": text}], base)[0]
            self.assertEqual(out["location"], "apktool/res/xml/cfg.xml", text)

    def test_relocate_work_paths_relocates_a_path_with_punctuation_in_the_base(self):
        """A work dir may contain spaces, ``&`` and parentheses.

        Those characters are only *delimiters* when they sit at the edge of the
        reference; inside the prefix they are part of it, so they must not stop
        the rewrite.
        """

        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory(prefix="Work & Audit (CI) ") as td:
            base = Path(td) / "work" / "com.example.app"
            target = f"{base}/apktool/res/xml/cfg.xml"
            out = relocate_work_paths(
                [{"rule_id": "R", "location": target, "evidence": f"see ({target})"}], base)[0]
        self.assertEqual(out["location"], "apktool/res/xml/cfg.xml")
        self.assertEqual(out["evidence"], "see (apktool/res/xml/cfg.xml)")

    def test_relocate_work_paths_relocates_entity_id(self):
        """``schema._adapt_common`` *preserves* an incoming entity, not re-derives it.

        A canonical artefact (static.json, a plugin's findings.*.json) that
        carries an ``entity.id`` built from an absolute work path would otherwise
        keep that path in the report, in ``runtime_join_key.entity_id`` and in
        cross-engine correlation, even after its location was rewritten.
        """

        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            finding = {
                "rule_id": "R",
                "location": f"{base}/apktool/A.xml",
                "entity": {"type": "file", "id": f"{base}/apktool/A.xml", "package": ""},
            }
            out = relocate_work_paths([finding], base)[0]
        self.assertEqual(out["entity"]["id"], "apktool/A.xml")
        self.assertEqual(out["entity"]["type"], "file")
        # The caller's entity dict is a copy, not a rewrite in place.
        self.assertEqual(finding["entity"]["id"], f"{base}/apktool/A.xml")

    def test_compile_prefix_patterns_are_cached(self):
        """The loader compiles the same prefix for every engine artefact."""

        from lib import static_common as SCM

        first = SCM._compile_prefix("work/com.example.app", anchored=True)
        second = SCM._compile_prefix("work/com.example.app", anchored=True)
        self.assertIs(first, second)
        self.assertIsNot(first, SCM._compile_prefix("work/com.example.app", anchored=False))
        # A cache hit must not hand back a pattern for a different prefix.
        self.assertIsNot(first, SCM._compile_prefix("work/com.example.app.bak", anchored=True))

    def test_relocate_work_paths_relocates_through_a_symlinked_work_dir(self):
        """``resolve()`` returns the *physical* path; a tool reports the logical one.

        ``base.resolve()`` cannot match output written through a symlinked
        spelling, so the absolute-but-unresolved form is tried as well.
        """
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory(prefix="secaudit-sym-") as td:
            root = Path(td)
            real = root / "real"
            (real / "work" / "com.example.app" / "apktool").mkdir(parents=True)
            logical = root / "logical"
            logical.mkdir(parents=True)
            try:
                os.symlink(real / "work", logical / "work")
            except OSError:  # pragma: no cover - platform without symlinks
                self.skipTest("symlinks unavailable")
            old_cwd = Path.cwd()
            os.chdir(logical)
            try:
                base = Path("work/com.example.app")
                self.assertNotEqual(str(base.resolve()), os.path.abspath(str(base)))
                for text in (f"{os.path.abspath(str(base))}/apktool/x.xml",
                             "work/com.example.app/apktool/x.xml"):
                    out = relocate_work_paths([{"location": text}], base)[0]
                    self.assertEqual(out["location"], "apktool/x.xml", text)
            finally:
                os.chdir(old_cwd)

    def test_relocate_work_paths_recomputes_a_pre_stored_finding_id(self):
        """An engine that pre-stored its id must not keep a path-dependent one.

        sca/mobsf (and every plugin artefact) pass through
        ``schema.adapt_findings`` before they are written, so their findings
        already carry a ``finding_id``/``evidence_sha256``/``runtime_join_key``
        hashed over the *unrelocated* absolute work path.  The loader rewrites the
        strings, so reusing that id would leave identity - and the correlation join
        key - dependent on the work directory, which is the whole thing this
        helper exists to prevent.
        """
        from lib import schema as SC
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            raw = {
                "rule_id": "MOBSF-android_aes_ecb",
                "title": "AES with ECB",
                "severity": "high",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": f"ECB mode used in {base}/apktool/smali/A.smali",
                "location": f"{base}/apktool/smali/A.smali",
                "source": "mobsf",
            }
            stored = SC.adapt_findings([dict(raw)], engine="mobsf")[0]
            self.assertTrue(stored["finding_id"], "fixture should pre-store an id")

            out = relocate_work_paths([stored], base)[0]
        # The identity is dropped so the adapter re-derives it from the rewritten
        # text, which is exactly what a fresh run from another directory gives.
        self.assertNotIn("finding_id", out)
        self.assertNotIn("evidence_sha256", out)
        self.assertNotIn("runtime_join_key", out)
        expected = SC.from_mobsf({
            **raw,
            "evidence": "ECB mode used in apktool/smali/A.smali",
            "location": "apktool/smali/A.smali",
        }).finding_id
        self.assertEqual(
            SC.adapt_finding(out, engine="mobsf").finding_id,
            expected,
            "pre-stored id survived relocation",
        )
        # ... and an already-relocated finding keeps the id it was written with.
        again = relocate_work_paths([out], base)[0]
        self.assertEqual(again, out)

    def test_relocate_work_paths_ignores_a_prose_word_before_a_nested_path(self):
        """A location is anchored, so a sibling named after the work dir is safe.

        Evidence matching is deliberately *not* anchored - real evidence reads
        ``(<work path>)`` - so a token that merely ends with the work-dir name and
        is preceded by whitespace is also rewritten.  That is the price of
        relocating prose at all, and it cannot misfire on a ``location`` (the
        field identity is built from), which must start with the path.
        """
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            sibling = f"{base}.bak/apktool/res/xml/cfg.xml"
            out = relocate_work_paths(
                [{"rule_id": "R", "location": sibling, "evidence": f"ev ({sibling})"}], base)[0]
            self.assertEqual(out["location"], sibling)
            self.assertEqual(out["evidence"], f"ev ({sibling})")

    def test_relocate_work_paths_relocates_nested_location_snippets(self):
        """Each location carries its own snippet alongside the file path."""
        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "work" / "com.example.app"
            finding = {"rule_id": "R", "locations": [
                {"file": f"{base}/apktool/A.java", "snippet": f"from {base}/apktool/A.java"},
                {"file": "com/example/B.java", "snippet": "already relative"},
            ]}
            out = relocate_work_paths([finding], base)[0]
        self.assertEqual(out["locations"][0]["file"], "apktool/A.java")
        self.assertEqual(out["locations"][0]["snippet"], "from apktool/A.java")
        self.assertEqual(out["locations"][1]["file"], "com/example/B.java")
        self.assertEqual(out["locations"][1]["snippet"], "already relative")

    def test_relocate_work_paths_accepts_either_path_separator(self):
        """The boundary accepts both separator spellings, not just POSIX '/'.

        A path written with backslashes has to relocate as well as a POSIX one,
        otherwise identity would depend on which platform produced the artefact.
        """
        from lib.static_common import relocate_work_paths

        base = Path("C:\\work\\com.example.app")
        target = "C:\\work\\com.example.app\\apktool\\res\\x.xml"
        out = relocate_work_paths(
            [{"rule_id": "R", "location": target, "evidence": f"ev ({target})"}], base)
        self.assertEqual(out[0]["location"], "apktool\\res\\x.xml")
        self.assertEqual(out[0]["evidence"], "ev (apktool\\res\\x.xml)")

    def test_finding_ids_stable_for_a_relative_work_directory(self):
        """End-to-end: a relative --work-dir must not move finding identity."""
        fixture = ROOT / "apks" / "sec-fixture-vuln.apk"
        if not fixture.is_file():
            self.skipTest("fixture APK not available")
        old_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "apks").mkdir()
            shutil.copy(fixture, root / "apks" / fixture.name)
            old_work = os.environ.get("SECAUDIT_WORK_DIR")
            old_rep = os.environ.get("SECAUDIT_REPORTS_DIR")
            try:
                os.chdir(root)
                os.environ["SECAUDIT_WORK_DIR"] = "relwork"
                os.environ["SECAUDIT_REPORTS_DIR"] = "relreports"
                cfg = C.load_config()
                cfg["paths"] = {"apks": "apks", "work": "relwork", "reports": "relreports"}
                res = S.analyse_apk(Path("apks") / fixture.name, cfg=cfg)
            finally:
                os.chdir(old_cwd)
                for key, old in (("SECAUDIT_WORK_DIR", old_work), ("SECAUDIT_REPORTS_DIR", old_rep)):
                    if old is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = old
        ids = {f["rule_id"]: f.get("finding_id") for f in res.get("findings", [])}
        self.assertIn("MANIFEST-NETSEC-CFG", ids)
        # Same identity as the absolute-work-directory run.  The temp dir is a
        # context manager so a failed comparison cannot leak a decoded tree.
        with tempfile.TemporaryDirectory(prefix="secaudit-abs-wd-") as abs_td:
            abs_ids = {
                rule: fid
                for rule, (fid, _sha) in self._analyse(Path(abs_td) / "work", fixture).items()
            }
        self.assertEqual(ids, abs_ids)

    def test_load_findings_relocates_every_engine_not_just_static(self):
        """A MobSF/SCA-style finding must not keep an absolute work path either.

        Only the static stage relocated when it wrote its artifact, so a plugin
        or SCA finding whose ``location``/``evidence`` embed the work directory
        kept an absolute path, changed ``finding_id`` whenever the pipeline moved,
        and still broke baseline suppressions and run-to-run diffs.
        """
        fixture = ROOT / "apks" / "sec-fixture-vuln.apk"
        if not fixture.is_file():
            self.skipTest("fixture APK not available")
        with tempfile.TemporaryDirectory(prefix="secaudit-cross-engine-") as td:
            work = Path(td) / "work"
            slug = "com.secaudit.fixture"
            app_dir = work / slug
            app_dir.mkdir(parents=True)
            (app_dir / "inventory.json").write_text(
                json.dumps({"package": slug, "sha256": "0" * 64}), encoding="utf-8")
            # A non-static engine that reports an absolute work-dir path, exactly
            # like dependency-check's filePath or a plugin artifact path.  The
            # entity is included because schema._adapt_common preserves it rather
            # than re-deriving it from the location.
            (app_dir / "mobsf.json").write_text(json.dumps({"findings": [
                {
                    "rule_id": "MOBSF-android_aes_ecb",
                    "title": "AES with ECB",
                    "severity": "high",
                    "masvs": "MASVS-CRYPTO-1",
                    "confidence": "likely",
                    "evidence": f"ECB mode used in {app_dir}/apktool/smali/A.smali",
                    "location": f"{app_dir}/apktool/smali/A.smali",
                    "entity": {"type": "file", "id": f"{app_dir}/apktool/smali/A.smali",
                               "package": ""},
                    "source": "mobsf",
                },
            ]}), encoding="utf-8")

            old_work = os.environ.get("SECAUDIT_WORK_DIR")
            try:
                os.environ["SECAUDIT_WORK_DIR"] = str(work)
                loaded = R.load_findings(slug)
            finally:
                if old_work is None:
                    os.environ.pop("SECAUDIT_WORK_DIR", None)
                else:
                    os.environ["SECAUDIT_WORK_DIR"] = old_work

        from lib import schema as SC

        f = [x for x in loaded if x.get("canonical_rule_id") == "CRYPTO-ECB"][0]
        self.assertNotIn(str(work), json.dumps(f))
        self.assertEqual(f["location"], "apktool/smali/A.smali")
        self.assertEqual(f["evidence"], "ECB mode used in apktool/smali/A.smali")
        self.assertEqual(f["entity"]["id"], "apktool/smali/A.smali")
        self.assertEqual(f["runtime_join_key"]["entity_id"], "apktool/smali/A.smali")
        # Identity is derived from the rewritten text, so it is byte-for-byte the
        # id a run from any other work directory produces.  Left un-relocated the
        # same evidence hashes to a different id, which is the instability the
        # loader-level pass removes.
        self.assertEqual(
            f["finding_id"],
            SC.from_static({
                "rule_id": "MOBSF-android_aes_ecb",
                "title": "AES with ECB",
                "severity": "high",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": "ECB mode used in apktool/smali/A.smali",
                "location": "apktool/smali/A.smali",
            }).finding_id,
            "mobsf finding identity still depends on the work directory")

    def test_load_findings_leaves_an_absolute_path_outside_the_work_dir_alone(self):
        """Relocation must not rewrite paths that merely share a work-dir name."""

        from lib.static_common import relocate_work_paths

        with tempfile.TemporaryDirectory(prefix="secaudit-outside-") as td:
            base = Path(td) / "work" / "com.example.app"
            sibling = f"{base}.bak/apktool/res/xml/cfg.xml"
            out = relocate_work_paths(
                [{"rule_id": "R", "location": sibling, "evidence": f"ev ({sibling})"}], base)[0]
        self.assertEqual(out["location"], sibling)
        self.assertEqual(out["evidence"], f"ev ({sibling})")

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


class TestPermissionGating(unittest.TestCase):
    """Reachability annotation and severity demotion for permission-gated APIs."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.CONFIG = {"scan": {"skip_thirdparty_paths": []}}
        self.temp_dir = tempfile.TemporaryDirectory()
        self.src = Path(self.temp_dir.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.temp_dir.cleanup()

    def test_sms_call_without_permission_demoted_to_info(self):
        (self.src / "SMSActivity.java").write_text(
            'class SMSActivity { void send() { android.telephony.SmsManager.getDefault().sendTextMessage("5551234", null, "msg", null, null); } }'
        )
        findings = S.scan_code(self.src)
        self.assertTrue(any(f.rule_id == "PRIV-SMS" for f in findings))
        S.annotate_permission_reachability(findings, declared_permissions=["android.permission.INTERNET"])
        sms_finding = next(f for f in findings if f.rule_id == "PRIV-SMS")
        self.assertEqual(sms_finding.severity, "info")
        self.assertEqual(sms_finding.reachability, "permission_not_declared")
        self.assertEqual(sms_finding.reachability_annotation, "(unreachable at runtime — no SEND_SMS declared)")

    def test_sms_call_with_permission_declared_unchanged(self):
        (self.src / "SMSActivity.java").write_text(
            'class SMSActivity { void send() { android.telephony.SmsManager.getDefault().sendTextMessage("5551234", null, "msg", null, null); } }'
        )
        findings = S.scan_code(self.src)
        S.annotate_permission_reachability(findings, declared_permissions=["android.permission.SEND_SMS"])
        sms_finding = next(f for f in findings if f.rule_id == "PRIV-SMS")
        self.assertEqual(sms_finding.severity, "high")
        self.assertFalse(sms_finding.reachability)
        self.assertFalse(sms_finding.reachability_annotation)

    def test_location_call_with_only_coarse_permission_not_gated(self):
        (self.src / "LocationActivity.java").write_text(
            'class LocationActivity { void locate(android.location.LocationManager lm) { lm.getLastKnownLocation("network"); } }'
        )
        findings = S.scan_code(self.src)
        self.assertTrue(any(f.rule_id == "PRIV-LOCATION" for f in findings))
        S.annotate_permission_reachability(findings, declared_permissions=["android.permission.ACCESS_COARSE_LOCATION"])
        loc_finding = next(f for f in findings if f.rule_id == "PRIV-LOCATION")
        self.assertEqual(loc_finding.severity, "medium")
        self.assertFalse(loc_finding.reachability)
        self.assertFalse(loc_finding.reachability_annotation)

    def test_location_call_without_permission_demoted_to_info(self):
        (self.src / "LocationActivity.java").write_text(
            'class LocationActivity { void locate(android.location.LocationManager lm) { lm.getLastKnownLocation("gps"); } }'
        )
        findings = S.scan_code(self.src)
        S.annotate_permission_reachability(findings, declared_permissions=[])
        loc_finding = next(f for f in findings if f.rule_id == "PRIV-LOCATION")
        self.assertEqual(loc_finding.severity, "info")
        self.assertEqual(loc_finding.reachability, "permission_not_declared")
        self.assertEqual(
            loc_finding.reachability_annotation,
            "(unreachable at runtime — no ACCESS_FINE_LOCATION or ACCESS_COARSE_LOCATION declared)",
        )

    def test_device_id_call_without_permission_demoted_to_info(self):
        (self.src / "DeviceActivity.java").write_text(
            'class DeviceActivity { void read(android.telephony.TelephonyManager tm) { tm.getDeviceId(); } }'
        )
        findings = S.scan_code(self.src)
        self.assertTrue(any(f.rule_id == "PRIV-DEVICE-ID" for f in findings))
        S.annotate_permission_reachability(findings, declared_permissions=[])
        dev_finding = next(f for f in findings if f.rule_id == "PRIV-DEVICE-ID")
        self.assertEqual(dev_finding.severity, "info")
        self.assertEqual(dev_finding.reachability, "permission_not_declared")
        self.assertEqual(dev_finding.reachability_annotation, "(unreachable at runtime — no READ_PHONE_STATE declared)")

    def test_declared_permission_without_code_call_produces_no_finding(self):
        (self.src / "EmptyActivity.java").write_text(
            'class EmptyActivity { void run() { int x = 42; } }'
        )
        findings = S.scan_code(self.src)
        S.annotate_permission_reachability(
            findings,
            declared_permissions=[
                "android.permission.SEND_SMS",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.READ_PHONE_STATE",
                "android.permission.SYSTEM_ALERT_WINDOW",
            ],
        )
        self.assertEqual(len(findings), 0)

    def test_overlay_window_without_permission_demoted_to_info(self):
        (self.src / "OverlayActivity.java").write_text(
            'class OverlayActivity { int type = android.view.WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY; }'
        )
        findings = S.scan_code(self.src)
        self.assertTrue(any(f.rule_id == "PLAT-OVERLAY-WINDOW" for f in findings))
        S.annotate_permission_reachability(findings, declared_permissions=[])
        overlay_finding = next(f for f in findings if f.rule_id == "PLAT-OVERLAY-WINDOW")
        self.assertEqual(overlay_finding.severity, "info")
        self.assertEqual(overlay_finding.reachability, "permission_not_declared")
        self.assertEqual(overlay_finding.reachability_annotation, "(unreachable at runtime — no SYSTEM_ALERT_WINDOW declared)")

    def test_permission_gated_lead_segregated_to_triage_annex_with_inline_annotation(self):
        work = self.src / "work"
        reports = self.src / "reports"
        slug_dir = work / "com.example.unreachable"
        slug_dir.mkdir(parents=True)
        reports.mkdir(parents=True)
        apk = self.src / "app.apk"
        (slug_dir / "apk.path").write_text(str(apk))
        (slug_dir / "inventory.json").write_text(json.dumps({"package": "com.example.unreachable"}))

        static_findings = [
            {
                "rule_id": "PRIV-DEVICE-ID",
                "title": "Persistent device identifier read (IMEI / phone number / SIM)",
                "severity": "info",
                "confidence": "potential",
                "evidence": "tm.getDeviceId()",
                "location": "Device.java:10",
                "reachability": "permission_not_declared",
                "reachability_annotation": "(unreachable at runtime — no READ_PHONE_STATE declared)",
                "source": "static",
            },
            {
                "rule_id": "CONF-1",
                "title": "Active Critical Defect",
                "severity": "critical",
                "confidence": "confirmed",
                "evidence": "hardcoded key",
                "location": "Security.java:12",
                "source": "static",
            },
        ]
        (slug_dir / "static.json").write_text(json.dumps({"findings": static_findings}))

        with mock.patch.dict(os.environ, {
            "SECAUDIT_WORK_DIR": str(work),
            "SECAUDIT_REPORTS_DIR": str(reports),
        }):
            out_path = R.render_app(apk).path
            report_text = out_path.read_text(encoding="utf-8")

            findings_section = report_text.split("## 4. Findings")[1].split("## 5. Methodology")[0]
            self.assertIn("Active Critical Defect", findings_section)
            self.assertNotIn("Persistent device identifier read", findings_section)

            self.assertIn("## Appendix B — Analyst triage (unverified leads)", report_text)
            appendix_section = report_text.split("## Appendix B — Analyst triage (unverified leads)")[1]
            self.assertIn("Persistent device identifier read", appendix_section)
            self.assertIn("(unreachable at runtime — no READ_PHONE_STATE declared)", appendix_section)
            self.assertNotIn("Active Critical Defect", appendix_section)

    def test_permission_gated_lead_rendered_inline_in_primary_when_include_potential(self):
        work = self.src / "work"
        reports = self.src / "reports"
        slug_dir = work / "com.example.unreachable"
        slug_dir.mkdir(parents=True)
        reports.mkdir(parents=True)
        apk = self.src / "app.apk"
        (slug_dir / "apk.path").write_text(str(apk))
        (slug_dir / "inventory.json").write_text(json.dumps({"package": "com.example.unreachable"}))

        static_findings = [
            {
                "rule_id": "PRIV-SMS",
                "title": "SMS send or inbox access",
                "severity": "info",
                "confidence": "likely",
                "evidence": "sendTextMessage()",
                "location": "SMS.java:10",
                "reachability": "permission_not_declared",
                "reachability_annotation": "(unreachable at runtime — no SEND_SMS declared)",
                "source": "static",
            },
        ]
        (slug_dir / "static.json").write_text(json.dumps({"findings": static_findings}))

        with mock.patch.dict(os.environ, {
            "SECAUDIT_WORK_DIR": str(work),
            "SECAUDIT_REPORTS_DIR": str(reports),
        }):
            out_path = R.render_app(apk, include_potential=True).path
            report_text = out_path.read_text(encoding="utf-8")

            findings_section = report_text.split("## 4. Findings")[1].split("## 5. Methodology")[0]
            self.assertIn("SMS send or inbox access (unreachable at runtime — no SEND_SMS declared)", findings_section)

    def test_annotate_permission_reachability_on_findings_and_dicts(self):
        finding_obj = RM.Finding(
            rule_id="PRIV-SMS",
            title="SMS send",
            severity="high",
            masvs="MASVS-PRIVACY-2",
            confidence="likely",
            evidence="sendTextMessage()",
        )
        finding_dict = {
            "rule_id": "PRIV-DEVICE-ID",
            "title": "Device ID",
            "severity": "medium",
            "confidence": "potential",
            "evidence": "getDeviceId()",
        }
        items = [finding_obj, finding_dict]
        S.annotate_permission_reachability(items, declared_permissions=[])
        self.assertEqual(finding_obj.severity, "info")
        self.assertEqual(finding_obj.reachability, "permission_not_declared")
        self.assertEqual(finding_obj.reachability_annotation, "(unreachable at runtime — no SEND_SMS declared)")
        self.assertEqual(finding_dict["severity"], "info")
        self.assertEqual(finding_dict["reachability"], "permission_not_declared")
        self.assertEqual(finding_dict["reachability_annotation"], "(unreachable at runtime — no READ_PHONE_STATE declared)")

    def test_extract_declared_permissions_from_manifest_and_badging(self):
        manifest_data = {
            "uses_permissions": ["android.permission.INTERNET", "android.permission.CAMERA"]
        }
        badging_data = {
            "lines": {
                "uses-permission": [
                    "name='android.permission.SEND_SMS'",
                    "name='android.permission.ACCESS_FINE_LOCATION'",
                ],
                "uses-permission:": [
                    "name='android.permission.READ_PHONE_STATE'",
                ],
            }
        }
        perms = S.extract_declared_permissions(manifest_data, badging_data)
        self.assertIn("android.permission.INTERNET", perms)
        self.assertIn("android.permission.CAMERA", perms)
        self.assertIn("android.permission.SEND_SMS", perms)
        self.assertIn("android.permission.ACCESS_FINE_LOCATION", perms)
        self.assertIn("android.permission.READ_PHONE_STATE", perms)

    def test_soft_gate_branch_preserves_severity_and_annotates(self):
        mock_requirements = {
            "TEST-SOFT-RULE": (("android.permission.RECORD_AUDIO",), "soft")
        }
        finding = RM.Finding(
            rule_id="TEST-SOFT-RULE",
            title="Audio Recording",
            severity="medium",
            masvs="MASVS-PRIVACY-1",
            confidence="likely",
            evidence="recordAudio()",
        )
        with mock.patch.dict(RC.PERMISSION_REQUIREMENTS, mock_requirements):
            S.annotate_permission_reachability([finding], declared_permissions=[])
            self.assertEqual(finding.severity, "medium")
            self.assertEqual(finding.reachability, "permission_not_declared")
            self.assertEqual(
                finding.reachability_annotation,
                "(unreachable at runtime — no RECORD_AUDIO declared)",
            )

    def test_unparsed_manifest_without_badging_skips_reachability_gating(self):
        finding = RM.Finding(
            rule_id="PRIV-SMS",
            title="SMS send",
            severity="high",
            masvs="MASVS-PRIVACY-2",
            confidence="likely",
            evidence="sendTextMessage()",
        )
        manifest_data = {"unparsed": True, "uses_permissions": []}
        badging_data = None
        perms = S.extract_declared_permissions(manifest_data, badging_data)
        self.assertEqual(len(perms), 0)

        if manifest_data.get("unparsed") and not perms:
            pass
        else:
            S.annotate_permission_reachability([finding], perms)
        self.assertEqual(finding.severity, "high")
        self.assertFalse(finding.reachability)

    def test_analyse_apk_permission_gating_end_to_end(self):
        work = self.src / "work"
        slug_dir = work / "com.example.synthetic"
        slug_dir.mkdir(parents=True)
        apktool_dir = slug_dir / "apktool"
        apktool_dir.mkdir(parents=True)
        jadx_dir = slug_dir / "jadx" / "sources" / "com" / "example"
        jadx_dir.mkdir(parents=True)

        manifest_xml = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.synthetic">
    <application android:label="SyntheticApp" />
</manifest>"""
        (apktool_dir / "AndroidManifest.xml").write_text(manifest_xml, encoding="utf-8")

        source_code = """package com.example;
class GatingActivity {
    void doCalls(android.telephony.SmsManager sms, android.location.LocationManager loc) {
        sms.sendTextMessage("5551234", null, "test", null, null);
        loc.getLastKnownLocation("gps");
    }
}"""
        (jadx_dir / "GatingActivity.java").write_text(source_code, encoding="utf-8")

        apk = self.src / "synthetic.apk"
        apk.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
        (slug_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")

        inv_data = {
            "package": "com.example.synthetic",
            "cert": {"owner": "test"},
            "badging": {
                "lines": {
                    "uses-permission": [
                        "name='android.permission.ACCESS_COARSE_LOCATION'"
                    ]
                }
            },
        }
        (slug_dir / "inventory.json").write_text(json.dumps(inv_data), encoding="utf-8")

        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}), \
             mock.patch.object(S, "decode", return_value=apktool_dir):
            res = S.analyse_apk(apk, skip_decompile=True)
            findings = res.get("findings", [])
            by_id = {f["rule_id"]: f for f in findings if f.get("rule_id")}

            self.assertIn("PRIV-SMS", by_id)
            self.assertEqual(by_id["PRIV-SMS"].get("severity"), "info")
            self.assertEqual(by_id["PRIV-SMS"].get("reachability"), "permission_not_declared")
            self.assertIn("no SEND_SMS declared", by_id["PRIV-SMS"].get("reachability_annotation", ""))

            self.assertIn("PRIV-LOCATION", by_id)
            self.assertEqual(by_id["PRIV-LOCATION"].get("severity"), "medium")
            self.assertNotIn("reachability", by_id["PRIV-LOCATION"])


class TestThirdPartyPartitioning(unittest.TestCase):
    """First-party vs third-party source partitioning and segment boundary classification."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="test_thirdparty_"))
        self.src = self.tmp / "sources"
        self.src.mkdir(parents=True)
        self.old_config = C.CONFIG
        C.load_config()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
        shutil.rmtree(C.work_dir() / "test-tp-app", ignore_errors=True)
        (C.reports_dir() / "test-tp-app-report.md").unlink(missing_ok=True)
        (C.reports_dir() / "test-tp-app-findings.json").unlink(missing_ok=True)
        C.CONFIG = self.old_config

    def test_prefix_classification_app_vs_sdk_and_shadowing_regression(self):
        # Package prefix shadowing regression: com/googleplex must classify as app, not Google SDK
        self.assertEqual(RC.classify_path("com/googleplex/App.java"), ("app", ""))
        self.assertEqual(RC.classify_path("com/googleplex/ui/MainActivity.kt"), ("app", ""))

        # Well-known SDK prefixes
        self.assertEqual(RC.classify_path("com/google/firebase/Foo.java"), ("sdk", "com.google.firebase"))
        self.assertEqual(RC.classify_path("com/google/android/gms/common/GoogleApiAvailability.java"), ("sdk", "com.google.android.gms"))
        self.assertEqual(RC.classify_path("okhttp3/OkHttpClient.java"), ("sdk", "okhttp3"))
        self.assertEqual(RC.classify_path("com/squareup/okhttp/Request.java"), ("sdk", "com.squareup.okhttp"))
        self.assertEqual(RC.classify_path("com/bumptech/glide/Glide.java"), ("sdk", "com.bumptech.glide"))

        # Platform runtimes: only rooted platform package paths match
        self.assertEqual(RC.classify_path("androidx/appcompat/app/AppCompatActivity.java"), ("platform", "androidx"))
        self.assertEqual(RC.classify_path("kotlin/jvm/internal/Intrinsics.java"), ("platform", "kotlin"))
        self.assertEqual(RC.classify_path("android/os/Bundle.java"), ("platform", "android"))
        self.assertEqual(RC.classify_path("com/android/internal/util/FastXmlSerializer.java"), ("platform", "com.android"))

        # Paths containing platform names as sub-packages must not be misclassified as platform
        self.assertEqual(RC.classify_path("com/other/android/util/Foo.java"), ("app", ""))
        self.assertEqual(RC.classify_path("com/example/java/Foo.java"), ("app", ""))
        self.assertEqual(RC.classify_path("com/example/okhttp3/Foo.java"), ("app", ""))

        # App's own package matching
        self.assertEqual(
            RC.classify_path("com/mybank/wallet/ui/MainActivity.java", app_package="com.mybank.wallet"),
            ("app", ""),
        )
        # Even if app code has an inner segment resembling an SDK name
        self.assertEqual(
            RC.classify_path("com/mybank/wallet/google/Helper.java", app_package="com.mybank.wallet"),
            ("app", ""),
        )

    def test_shallow_package_naming_does_not_include_filename(self):
        # Shallow SDK classes must derive package from directory, not include the file name
        self.assertEqual(RC.classify_path("com/google/Foo.java"), ("sdk", "com.google"))
        self.assertEqual(RC.classify_path("com/facebook/Helper.kt"), ("sdk", "com.facebook"))
        self.assertEqual(RC.classify_path("okhttp3/OkHttpClient.java"), ("sdk", "okhttp3"))

    def test_is_thirdparty_segment_boundary_matching(self):
        # Prefix without trailing slash must not substring-match longer names
        self.assertFalse(RC.is_thirdparty("com/googleplex/App.java"))
        self.assertTrue(RC.is_thirdparty("com/google/firebase/Foo.java"))
        self.assertTrue(RC.is_thirdparty("com/google/android/gms/common/GoogleApiAvailability.java"))
        self.assertTrue(RC.is_thirdparty("okhttp3/OkHttpClient.java"))
        self.assertFalse(RC.is_thirdparty("com/androidmyapp/MainActivity.java"))

        # App package override
        self.assertFalse(
            RC.is_thirdparty("com/google/myapp/MainActivity.java", app_package="com.google.myapp")
        )

        # Extra configuration paths with segment boundary
        self.assertTrue(RC.is_thirdparty("com/custom/sdk/Api.java", extra=["com/custom/sdk/"]))
        self.assertFalse(RC.is_thirdparty("com/custom/sdkextra/Api.java", extra=["com/custom/sdk/"]))

        # Unification check: is_thirdparty agrees with classify_path
        corpus = [
            "com/googleplex/App.java",
            "com/google/firebase/Foo.java",
            "com/google/android/gms/common/GoogleApiAvailability.java",
            "androidx/appcompat/app/AppCompatActivity.java",
            "com/other/android/util/Foo.java",
            "okhttp3/OkHttpClient.java",
        ]
        for p in corpus:
            expected = RC.classify_path(p)[0] in ("sdk", "platform")
            self.assertEqual(RC.is_thirdparty(p), expected, f"divergence for {p}")

    def test_scan_code_default_skips_sdk_sources(self):
        # App file
        app_dir = self.src / "com" / "myapp"
        app_dir.mkdir(parents=True)
        (app_dir / "MainActivity.java").write_text(
            'class MainActivity { void run() { Runtime.getRuntime().exec("sh"); } }'
        )
        # SDK files
        fb_dir = self.src / "com" / "google" / "firebase"
        fb_dir.mkdir(parents=True)
        (fb_dir / "Foo.java").write_text(
            'class Foo { void run() { Runtime.getRuntime().exec("su"); } }'
        )
        ok_dir = self.src / "okhttp3"
        ok_dir.mkdir(parents=True)
        (ok_dir / "OkHttpClient.java").write_text(
            'class OkHttpClient { void init() { javax.crypto.Cipher.getInstance("AES/ECB/PKCS5Padding"); } }'
        )

        # Default scan: include_sdk_sources=False
        findings = S.scan_code(self.src, app_package="com.myapp", include_sdk_sources=False)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].origin, "app")
        self.assertIn("MainActivity.java", findings[0].location)

    def test_scan_code_opt_in_scans_sdk_sources_tagged(self):
        app_dir = self.src / "com" / "myapp"
        app_dir.mkdir(parents=True)
        (app_dir / "MainActivity.java").write_text(
            'class MainActivity { void run() { Runtime.getRuntime().exec("sh"); } }'
        )
        fb_dir = self.src / "com" / "google" / "firebase"
        fb_dir.mkdir(parents=True)
        (fb_dir / "Foo.java").write_text(
            'class Foo { void run() { Runtime.getRuntime().exec("su"); } }'
        )

        # Opt-in scan: include_sdk_sources=True
        findings = S.scan_code(self.src, app_package="com.myapp", include_sdk_sources=True)
        self.assertEqual(len(findings), 2)
        by_origin = {f.origin: f for f in findings}
        self.assertIn("app", by_origin)
        self.assertIn("sdk", by_origin)
        self.assertEqual(by_origin["sdk"].sdk_package, "com.google.firebase")
        self.assertIn("Foo.java", by_origin["sdk"].location)

    def test_config_opt_in_without_cli_flag(self):
        fb_dir = self.src / "com" / "google" / "firebase"
        fb_dir.mkdir(parents=True)
        (fb_dir / "Foo.java").write_text(
            'class Foo { void run() { Runtime.getRuntime().exec("su"); } }'
        )
        # Without include_sdk_sources passed (None), config drives the scan
        with mock.patch.dict(C.CONFIG["scan"], {"include_sdk_scan": True}):
            findings = S.scan_code(self.src, app_package="com.myapp", include_sdk_sources=None)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].origin, "sdk")

        with mock.patch.dict(C.CONFIG["scan"], {"include_sdk_scan": False}):
            findings_off = S.scan_code(self.src, app_package="com.myapp", include_sdk_sources=None)
            self.assertEqual(len(findings_off), 0)

    def test_score_weighting_for_sdk_findings(self):
        # A single high finding in app code
        app_finding = {
            "rule_id": "CODE-EXEC",
            "title": "Command execution via Runtime.exec",
            "severity": "high",
            "confidence": "likely",
            "origin": "app",
        }
        # A single high finding in SDK code
        sdk_finding = {
            "rule_id": "CODE-EXEC",
            "title": "Command execution via Runtime.exec",
            "severity": "high",
            "confidence": "likely",
            "origin": "sdk",
            "sdk_package": "com.google.firebase",
        }

        # Compare score with weight 1.0 vs 0.5
        with mock.patch.dict(C.CONFIG["scan"], {"thirdparty_weight": 1.0}):
            score_full, _ = R._score([sdk_finding])
        with mock.patch.dict(C.CONFIG["scan"], {"thirdparty_weight": 0.5}):
            score_half, _ = R._score([sdk_finding])
            score_app, _ = R._score([app_finding])
            self.assertGreater(score_half, score_full)
            self.assertGreater(score_half, score_app)

        # Platform code is completely excluded from the score
        platform_finding = {
            "rule_id": "CODE-EXEC",
            "title": "Command execution",
            "severity": "high",
            "confidence": "likely",
            "origin": "platform",
        }
        score_plat, _ = R._score([platform_finding])
        self.assertEqual(score_plat, 100)

    def test_sdk_critical_clamps_score(self):
        critical_sdk = {
            "rule_id": "CRYPTO-HARDCODED-KEY",
            "title": "Hardcoded encryption key",
            "severity": "critical",
            "confidence": "confirmed",
            "origin": "sdk",
            "sdk_package": "com.google.firebase",
        }
        score, rating = R._score([critical_sdk])
        # Confirmed critical in SDK must clamp the rating to poor or critical, never good
        self.assertLessEqual(score, 54)
        self.assertIn(rating, ("poor", "critical"))

    def test_report_thirdparty_dependencies_section_and_default_absence(self):
        findings_app_only = [
            {
                "rule_id": "CODE-EXEC",
                "title": "Command execution",
                "severity": "high",
                "confidence": "likely",
                "evidence": "Runtime.getRuntime().exec() call site",
                "location": "com/myapp/MainActivity.java:10",
                "origin": "app",
            }
        ]
        work_dir = C.work_dir() / "test-tp-app"
        work_dir.mkdir(parents=True, exist_ok=True)
        C.write_json(work_dir / "static.json", {"findings": findings_app_only})
        C.write_json(work_dir / "inventory.json", {"package": "com.myapp"})

        fake_apk = self.tmp / "test-tp-app.apk"
        fake_apk.touch()
        (work_dir / "apk.path").write_text(str(fake_apk))

        # Default report has zero SDK rows and no Third-Party Dependencies section
        rep_path = R.render_app(fake_apk).path
        rep_content = rep_path.read_text(encoding="utf-8")
        self.assertNotIn("## 4.1 Third-Party Dependencies", rep_content)
        self.assertNotIn("Third-party SDK findings", rep_content)

        # Now add an SDK finding
        findings_with_sdk = findings_app_only + [
            {
                "rule_id": "CODE-EXEC",
                "title": "Command execution in SDK",
                "severity": "high",
                "confidence": "likely",
                "evidence": "Runtime.getRuntime().exec() in SDK",
                "location": "com/google/firebase/Foo.java:25",
                "origin": "sdk",
                "sdk_package": "com.google.firebase",
            }
        ]
        C.write_json(work_dir / "static.json", {"findings": findings_with_sdk})
        rep_path2 = R.render_app(fake_apk).path
        rep_content2 = rep_path2.read_text(encoding="utf-8")

        self.assertIn("## 4.1 Third-Party Dependencies", rep_content2)
        self.assertIn("### com.google.firebase", rep_content2)
        self.assertIn("Command execution in SDK", rep_content2)
        self.assertIn("| Third-party SDK findings | 1 |", rep_content2)
        self.assertIn("Third-party SDK findings are weighted at", rep_content2)

    def test_sdk_finding_cap_and_suppression_note(self):
        # Generate 5 findings in an SDK and cap at 2
        sdk_findings = [
            {
                "rule_id": f"RULE-{i}",
                "title": f"SDK Issue {i}",
                "severity": "medium",
                "confidence": "likely",
                "evidence": f"evidence {i}",
                "location": f"com/example/sdk/Class{i}.java:1",
                "origin": "sdk",
                "sdk_package": "com.example.sdk",
            }
            for i in range(1, 6)
        ]
        section = R._thirdparty_section(sdk_findings, cap=2, weight=0.5)
        self.assertIn("### com.example.sdk (5 finding(s)", section)
        self.assertIn("SDK Issue 1", section)
        self.assertIn("SDK Issue 2", section)
        self.assertNotIn("SDK Issue 3", section)
        self.assertIn("3 findings in com.example.sdk not itemised (cap 2).", section)

    def test_config_validation_for_skip_thirdparty_paths(self):
        # Entry missing trailing slash
        cfg_invalid = {
            "scan": {
                "skip_thirdparty_paths": ["com/google", "okhttp3/"],
                "thirdparty_weight": 1.5,
                "sdk_findings_cap": 0,
            }
        }
        warnings = C.validate_config(cfg_invalid)
        self.assertTrue(any("must end in '/' (segment boundary)" in w for w in warnings))
        self.assertTrue(any("must be between 0.0 and 1.0" in w for w in warnings))
        self.assertTrue(any("must be at least 1" in w for w in warnings))

        # Valid config
        cfg_valid = {
            "scan": {
                "skip_thirdparty_paths": ["com/google/", "okhttp3/"],
                "thirdparty_weight": 0.5,
                "sdk_findings_cap": 20,
            }
        }
        warnings_valid = C.validate_config(cfg_valid)
        self.assertEqual(warnings_valid, [])

    def test_cli_parser_include_sdk_sources_flag(self):
        import audit as A

        p = A.build_parser()
        # When omitted, default is None (permitting config fallback)
        args_default = p.parse_args(["static"])
        self.assertIsNone(args_default.include_sdk_sources)

        args_stat = p.parse_args(["static", "--include-sdk-sources"])
        self.assertTrue(args_stat.include_sdk_sources)

        args_all = p.parse_args(["all", "--include-sdk-sources"])
        self.assertTrue(args_all.include_sdk_sources)

    def test_cross_engine_merge_origin_precedence(self):
        dst = {"rule_id": "DUMMY-RULE", "origin": "sdk", "sdk_package": "com.google.firebase"}
        src = {"rule_id": "DUMMY-RULE", "origin": "app"}
        R._merge_into(dst, src)
        self.assertEqual(dst["origin"], "app")
        self.assertEqual(dst["sdk_package"], "")

    def test_end_to_end_sdk_scanning_scoring_and_report_integration(self):
        app_dir = self.src / "com" / "myapp"
        app_dir.mkdir(parents=True)
        (app_dir / "MainActivity.java").write_text(
            'class MainActivity { void run() { Runtime.getRuntime().exec("sh"); } }'
        )
        fb_dir = self.src / "com" / "google" / "firebase"
        fb_dir.mkdir(parents=True)
        (fb_dir / "Foo.java").write_text(
            'class Foo { void run() { Runtime.getRuntime().exec("su"); } }'
        )

        findings = S.scan_code(self.src, app_package="com.myapp", include_sdk_sources=True)
        work_dir = C.work_dir() / "test-tp-app"
        work_dir.mkdir(parents=True, exist_ok=True)
        flat = [f.as_dict() for f in findings]
        for f in flat:
            f.update(f.pop("extra", {}) or {})
        C.write_json(work_dir / "static.json", {"findings": flat, "include_sdk_scan": True})
        C.write_json(work_dir / "inventory.json", {"package": "com.myapp"})

        fake_apk = self.tmp / "test-tp-app.apk"
        fake_apk.touch()
        (work_dir / "apk.path").write_text(str(fake_apk))

        rep_path = R.render_app(fake_apk).path
        rep_content = rep_path.read_text(encoding="utf-8")
        self.assertIn("## 4.1 Third-Party Dependencies", rep_content)
        self.assertIn("### com.google.firebase", rep_content)

        # Confirm score comparison
        sdk_only = [f for f in flat if f.get("origin") == "sdk"]
        with mock.patch.dict(C.CONFIG["scan"], {"thirdparty_weight": 0.5}):
            score_half, _ = R._score(sdk_only)
        with mock.patch.dict(C.CONFIG["scan"], {"thirdparty_weight": 1.0}):
            score_full, _ = R._score(sdk_only)
        self.assertGreater(score_half, score_full)


class TestSecretEngine(unittest.TestCase):
    """Unit tests for the Shannon entropy and secret classification engine."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_entropy_computation(self):
        # Empty string
        self.assertEqual(SEC.entropy(""), 0.0)
        # Uniform single character
        self.assertEqual(SEC.entropy("aaaaaa"), 0.0)
        # Two characters in equal frequency
        self.assertAlmostEqual(SEC.entropy("abababab"), 1.0, places=4)
        # 16 distinct characters: log2(16) == 4.0
        self.assertAlmostEqual(SEC.entropy("abcdef0123456789"), 4.0, places=4)
        # Low entropy repetition
        self.assertLess(SEC.entropy("1111222233334444"), 2.5)

    def test_allowlist_classification(self):
        # Google API key
        k, sev, conf, reason = SEC.classify("AIzaSyD-1234567890abcdefghijklmnopqrstu")
        self.assertEqual(k, "public_client_key")
        self.assertEqual(sev, "info")
        self.assertIn("Google API key", reason)

        # Firebase Mobile App ID
        k, sev, conf, reason = SEC.classify("1:1234567890:android:abcdef1234567890")
        self.assertEqual(k, "public_client_key")
        self.assertEqual(sev, "info")
        self.assertIn("Firebase", reason)

        # Sentry DSN
        k, sev, conf, reason = SEC.classify("https://abcdef1234567890@o1234.ingest.sentry.io/123456")
        self.assertEqual(k, "public_client_key")
        self.assertEqual(sev, "info")

        # Bugsnag / Mixpanel public token with key hint
        k, sev, conf, reason = SEC.classify("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", key_hint="bugsnag_api_key")
        self.assertEqual(k, "public_client_key")
        self.assertEqual(sev, "info")

        # Debug keystore fingerprint
        k, sev, conf, reason = SEC.classify("20:04:E2:0F:7B:3A:45:32:41:96:37:A6:49:EE:41:BD:39:1A:1F:B5")
        self.assertEqual(k, "public_client_key")
        self.assertEqual(sev, "info")

        # example.com reference
        k, sev, conf, reason = SEC.classify("https://api.example.com/v1/keys/1234567890abcdef")
        self.assertEqual(k, "non_secret")
        self.assertEqual(sev, "info")

    def test_structural_formats_validation(self):
        # Stripe live secret key
        k, sev, conf, _ = SEC.classify("sk_live_9f2a7c41b6e3d5801abf9a8b7c6d5e4f")
        self.assertEqual(k, "credential")
        self.assertEqual(sev, "critical")
        self.assertEqual(conf, "confirmed")

        # Stripe live publishable key
        k, sev, conf, _ = SEC.classify("pk_live_9f2a7c41b6e3d5801abf9a8b7c6d5e4f")
        self.assertEqual(k, "public_client_key")
        self.assertEqual(sev, "info")

        # AWS Access Key ID
        k, sev, conf, _ = SEC.classify("AKIAIOSFODNN7EXAMPLE")
        self.assertEqual(k, "credential")
        self.assertEqual(sev, "critical")
        self.assertEqual(conf, "confirmed")

        # GitHub personal access tokens
        k, sev, conf, _ = SEC.classify("ghp_123456789012345678901234567890123456")
        self.assertEqual(k, "credential")
        self.assertEqual(sev, "critical")
        self.assertEqual(conf, "confirmed")

        k, sev, conf, _ = SEC.classify("github_pat_11AABCDEF01234567890_abcdefghijklmnopqrstuvwxyz")
        self.assertEqual(k, "credential")
        self.assertEqual(sev, "critical")

        # Slack webhook and token
        k, sev, conf, _ = SEC.classify("https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX")
        self.assertEqual(k, "credential")
        self.assertEqual(sev, "high")

        k, sev, conf, _ = SEC.classify("xoxb-1234567890-123456789012-abcdefghijklmnopqrstuvwx")
        self.assertEqual(k, "credential")
        self.assertEqual(sev, "high")

        # Valid JWT triple segment
        jwt_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        k, sev, conf, _ = SEC.classify(jwt_token)
        self.assertEqual(k, "credential")
        self.assertEqual(sev, "high")
        self.assertEqual(conf, "likely")

        # PEM private key header
        k, sev, conf, _ = SEC.classify("-----BEGIN RSA PRIVATE KEY----- MIIEowIBAAKCAQEA...")
        self.assertEqual(k, "credential")
        self.assertEqual(sev, "critical")

    def test_benign_map_literals_classify_as_non_secret(self):
        # putString with content_type must be classified as non_secret
        k, sev, conf, _ = SEC.classify("application_octet_stream", key_hint="content_type")
        self.assertEqual(k, "non_secret")

        k, sev, conf, _ = SEC.classify("My Cool Application Name", key_hint="app_name")
        self.assertEqual(k, "non_secret")

    def test_putstring_content_type_in_code_stays_silent(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "AppConfig.java").write_text("""
            class AppConfig {
                void setup(android.content.SharedPreferences.Editor editor) {
                    editor.putString("content_type", "application_octet_stream");
                }
            }
            """)
            findings = S.scan_code(src)
            secret_findings = [f for f in findings if f.rule_id == "SECRET-ASSIGN"]
            self.assertEqual(len(secret_findings), 0)

    def test_unclassified_entropy_and_length_boundaries(self):
        # Keyword present with high entropy and sufficient length -> credential
        k, sev, conf, _ = SEC.classify("abcdef1234567890", key_hint="client_secret")
        self.assertEqual(k, "credential")
        self.assertEqual(sev, "high")

        # Keyword present with low entropy -> non_secret
        k, sev, conf, _ = SEC.classify("1111111122222222", key_hint="client_secret")
        self.assertEqual(k, "non_secret")

        # Keyword present with length < 16 -> non_secret
        k, sev, conf, _ = SEC.classify("short_secret", key_hint="client_secret")
        self.assertEqual(k, "non_secret")

        # No keyword and no validated format -> non_secret
        k, sev, conf, _ = SEC.classify("abcdef1234567890", key_hint="normal_field")
        self.assertEqual(k, "non_secret")

        # Value contains whitespace -> non_secret
        k, sev, conf, _ = SEC.classify("token value with spaces", key_hint="access_token")
        self.assertEqual(k, "non_secret")

        # Key contains keyword as substring without boundary -> non_secret
        k, sev, conf, _ = SEC.classify("abcdef1234567890", key_hint="secretary")
        self.assertEqual(k, "non_secret")

    def test_compound_camelcase_key_names_detected(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "CompoundKeys.java").write_text("""
            class CompoundKeys {
                String k1 = "{\\"googleApiKey\\": \\"abcdef1234567890\\"}";
                String k2 = "{\\"myApiKey\\": \\"abcdef1234567890\\"}";
                String k3 = "{\\"dbPassword\\": \\"hunter2_secret_token_1234\\"}";
                String k4 = "{\\"awsSecretKey\\": \\"abcdef1234567890\\"}";
            }
            """)
            findings = S.scan_code(src)
            secret_findings = [f for f in findings if f.rule_id == "SECRET-ASSIGN"]
            self.assertEqual(len(secret_findings), 1)
            self.assertEqual(secret_findings[0].extra.get("occurrences"), 4)

    def test_confidence_propagation_in_code_findings(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "LiveKey.java").write_text("""
            class LiveKey {
                String k = "{\\"api_key\\": \\"sk_live_9f2a7c41b6e3d5801abf9a8b7c6d5e4f\\"}";
            }
            """)
            findings = S.scan_code(src)
            assign_f = next(f for f in findings if f.rule_id == "SECRET-ASSIGN")
            self.assertEqual(assign_f.confidence, "confirmed")

    def test_defensive_config_reading(self):
        with mock.patch.dict(C.CONFIG["scan"], {"secrets": {"min_entropy": "invalid", "min_length": "invalid"}}):
            ent, length, f_max, t_max = S._get_secrets_config()
            self.assertEqual(ent, 3.5)
            self.assertEqual(length, 16)
            self.assertEqual(f_max, 2 * 1024 * 1024)
            self.assertEqual(t_max, 20 * 1024 * 1024)


class TestResourceSecretScan(unittest.TestCase):
    """Integration tests for non-Java resource and asset secret scanning."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def test_secret_in_strings_xml_and_assets_config(self):
        # 1. Populate strings.xml
        res_values = self.root / "res" / "values"
        res_values.mkdir(parents=True)
        strings_xml = res_values / "strings.xml"
        strings_xml.write_text("""<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">TestApp</string>
    <string name="stripe_live_key">sk_live_9f2a7c41b6e3d5801abf9a8b7c6d5e4f</string>
    <string name="google_api_key">AIzaSyD-1234567890abcdefghijklmnopqrstu</string>
</resources>
""")

        # 2. Populate assets/config.json
        assets_dir = self.root / "assets"
        assets_dir.mkdir(parents=True)
        config_json = assets_dir / "config.json"
        config_json.write_text(json.dumps({
            "env": "production",
            "client_secret": "abcdef1234567890abcdef",
            "database_url": "https://api.example.com/db"
        }))

        # 3. Populate binary asset that should be skipped
        binary_file = assets_dir / "data.jar"
        binary_file.write_bytes(b"PK\x03\x04" + b"\x00" * 100)

        findings = S.scan_resources(self.root)
        self.assertGreaterEqual(len(findings), 3)

        by_rule = {f.rule_id: f for f in findings}
        self.assertIn("SECRET-STRIPE-KEY", by_rule)
        self.assertIn("SECRET-GOOGLE-API", by_rule)
        self.assertIn("SECRET-ASSIGN", by_rule)

        # Check surface attribute and source
        stripe_f = by_rule["SECRET-STRIPE-KEY"]
        self.assertEqual(stripe_f.source, "static")
        self.assertEqual(stripe_f.extra.get("surface"), "resource")
        self.assertIn("res/values/strings.xml", stripe_f.location)

        # Check Google API key is treated as public client key (info, positive)
        g_f = by_rule["SECRET-GOOGLE-API"]
        self.assertEqual(g_f.severity, "info")
        self.assertTrue(g_f.extra.get("positive"))

        # Check asset config finding
        assign_f = by_rule["SECRET-ASSIGN"]
        self.assertEqual(assign_f.source, "static")
        self.assertEqual(assign_f.extra.get("surface"), "resource")
        self.assertIn("assets/config.json", assign_f.location)

        # Redaction verification: neither raw secret should appear in snippets
        self.assertNotIn("sk_live_9f2a7c41b6e3d5801abf9a8b7c6d5e4f", stripe_f.snippet)
        self.assertNotIn("abcdef1234567890abcdef", assign_f.snippet)

    def test_binary_asset_skipped_without_error(self):
        assets_dir = self.root / "assets"
        assets_dir.mkdir(parents=True)
        (assets_dir / "native.so").write_bytes(b"\x7fELF" + b"\x00" * 50)
        (assets_dir / "image.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 50)
        (assets_dir / "corrupt.bin").write_bytes(b"\x00\x01\x02\x03\xff")

        findings = S.scan_resources(self.root)
        self.assertEqual(findings, [])

    def test_xml_entropy_secret_redaction(self):
        res_values = self.root / "res" / "values"
        res_values.mkdir(parents=True)
        strings_xml = res_values / "strings.xml"
        raw_secret = "Zx9Qk2Lm8Vb3Nc7Yt5Wq1"
        strings_xml.write_text(f"""<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="client_secret">{raw_secret}</string>
</resources>
""")
        findings = S.scan_resources(self.root)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.rule_id, "SECRET-ASSIGN")
        self.assertNotIn(raw_secret, f.snippet)
        self.assertIn("[REDACTED]", f.snippet)
        # Direct pattern redaction check
        redacted = C.redact(f'<string name="client_secret">{raw_secret}</string>')
        self.assertNotIn(raw_secret, redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_total_resource_scan_cap_stops_across_all_directories(self):
        assets_dir = self.root / "assets"
        assets_dir.mkdir(parents=True)
        (assets_dir / "config.json").write_text('{"api_key": "' + 'a' * 200 + '"}')

        raw_dir = self.root / "res" / "raw"
        raw_dir.mkdir(parents=True)
        (raw_dir / "secrets.txt").write_text('api_key=abcdef1234567890')

        with mock.patch.dict(C.CONFIG["scan"], {"secrets": {"resource_total_max_bytes": 150}}):
            findings = S.scan_resources(self.root)
            raw_locations = [f.location for f in findings if "res/raw" in f.location]
            self.assertEqual(raw_locations, [])

    def test_locale_deduplication(self):
        res_values = self.root / "res" / "values"
        res_values.mkdir(parents=True)
        (res_values / "strings.xml").write_text("""<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="api_secret">abcdef1234567890abcdef</string>
</resources>
""")
        res_fr = self.root / "res" / "values-fr"
        res_fr.mkdir(parents=True)
        (res_fr / "strings.xml").write_text("""<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="api_secret">abcdef1234567890abcdef</string>
</resources>
""")
        findings = S.scan_resources(self.root)
        self.assertEqual(len(findings), 1)

    def test_resource_scan_file_size_cap_respected(self):
        assets_dir = self.root / "assets"
        assets_dir.mkdir(parents=True)
        large_json = assets_dir / "large.json"
        # Write 3 MB file exceeding default 2 MB per-file cap
        large_json.write_text('{"api_key": "' + 'x' * (3 * 1024 * 1024) + '"}')

        findings = S.scan_resources(self.root)
        self.assertEqual(findings, [])

    def test_comment_continuation_lines_in_assets_skipped(self):
        assets_dir = self.root / "assets"
        assets_dir.mkdir(parents=True)
        (assets_dir / "sample.properties").write_text("""/*
 * api_key=abcdef1234567890abcdef
 * secret_token=abcdef1234567890abcdef
 */
""")
        findings = S.scan_resources(self.root)
        self.assertEqual(findings, [])

    def test_resource_variant_scanned_when_absent_in_base(self):
        res_v21 = self.root / "res" / "values-v21"
        res_v21.mkdir(parents=True)
        (res_v21 / "strings.xml").write_text("""<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="v21_secret">abcdef1234567890abcdef</string>
</resources>
""")
        findings = S.scan_resources(self.root)
        self.assertEqual(len(findings), 1)
        self.assertIn("values-v21", findings[0].location)

    def test_publishable_stripe_key_title_and_positive(self):
        res_values = self.root / "res" / "values"
        res_values.mkdir(parents=True)
        (res_values / "strings.xml").write_text("""<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="stripe_publishable">pk_live_9f2a7c41b6e3d5801abf9a8b7c6d5e4f</string>
</resources>
""")
        findings = S.scan_resources(self.root)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.rule_id, "SECRET-STRIPE-KEY")
        self.assertEqual(f.title, "Stripe publishable client key")
        self.assertEqual(f.severity, "info")
        self.assertTrue(f.extra.get("positive"))


class TestEvidenceArbitration(unittest.TestCase):
    """Dynamic evidence arbitration verification.

    Three-state evidence arbitration model:
    - corroborated: dynamic observation observed the defect directly
    - refuted_by_observation: dynamic observation observed the defensive control
    - unverified: no dynamic observation recorded for the canonical rule
    """

    def setUp(self):
        self.old_config = json.loads(json.dumps(C.CONFIG))
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_corroborated_elevates_confidence_and_preserves_score_role(self):
        findings = [
            {
                "rule_id": "WEB-SSL-ERROR",
                "title": "WebView proceeds through TLS errors",
                "severity": "critical",
                "confidence": "likely",
                "source": "static",
                "location": "com/example/App.java:42",
            }
        ]
        observations = [
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "corroborated",
                "evidence": "SslErrorHandler.proceed() invoked",
                "first_seen": 1000,
                "count": 2,
            }
        ]
        res = R.apply_arbitration(findings, observations)
        self.assertEqual(len(res), 1)
        f = res[0]
        self.assertEqual(f["severity"], "critical")
        self.assertEqual(f["confidence"], "confirmed")
        self.assertIn("arbitration", f)
        self.assertEqual(f["arbitration"]["state"], "corroborated")
        self.assertEqual(f["arbitration"]["count"], 2)

        score, rating = R._score(res)
        self.assertLessEqual(score, 54)
        self.assertEqual(rating, "poor")

    def test_refuted_downgrades_one_severity_band(self):
        bands = [
            ("critical", "high"),
            ("high", "medium"),
            ("medium", "low"),
            ("low", "info"),
            ("info", "info"),
        ]
        for initial_sev, expected_sev in bands:
            findings = [
                {
                    "rule_id": f"TEST-RULE-{initial_sev.upper()}",
                    "title": f"Test finding {initial_sev}",
                    "severity": initial_sev,
                    "confidence": "likely",
                    "source": "static",
                    "location": "Test.java:10",
                }
            ]
            observations = [
                {
                    "rule_id": f"TEST-RULE-{initial_sev.upper()}",
                    "observation": "refuted_by_observation",
                    "evidence": "defensive control observed",
                    "first_seen": 1000,
                    "count": 1,
                }
            ]
            res = R.apply_arbitration(findings, observations)
            self.assertEqual(
                res[0]["severity"],
                expected_sev,
                f"expected {initial_sev} to downgrade to {expected_sev}",
            )
            self.assertEqual(res[0]["arbitration"]["state"], "refuted_by_observation")
            self.assertEqual(res[0]["arbitration"]["original_severity"], initial_sev)
            self.assertEqual(res[0]["arbitration"]["downgraded_severity"], expected_sev)

    def test_refuted_finding_improves_risk_score(self):
        finding_baseline = [
            {
                "rule_id": "STORE-EXTERNAL",
                "title": "Data written to external storage",
                "severity": "high",
                "confidence": "likely",
                "source": "static",
                "location": "Storage.java:20",
            }
        ]
        score_before, _ = R._score(finding_baseline)

        observations = [
            {
                "rule_id": "STORE-EXTERNAL",
                "observation": "refuted_by_observation",
                "evidence": "app-private internal storage path observed",
                "first_seen": 1000,
                "count": 3,
            }
        ]
        findings_arbitrated = R.apply_arbitration(finding_baseline, observations)
        score_after, _ = R._score(findings_arbitrated)
        self.assertGreater(score_after, score_before)

    def test_refuted_appears_in_arbitration_section(self):
        refuted_finding = {
            "rule_id": "CRYPTO-NOIV",
            "title": "Symmetric cipher used without an IV",
            "severity": "info",
            "confidence": "potential",
            "source": "static",
            "location": "CipherHelper.java:42",
            "snippet": 'Cipher.getInstance("AES/CBC/PKCS5Padding");',
            "arbitration": {
                "state": "refuted_by_observation",
                "original_severity": "low",
                "downgraded_severity": "info",
                "evidence": "Cipher.init+params with IvParameterSpec(16)",
                "count": 3,
            },
        }
        rendered = R._arbitration_section([refuted_finding])
        self.assertIn("## Evidence arbitration", rendered)
        self.assertIn("One execution path cannot clear another path", rendered)
        self.assertIn("Symmetric cipher used without an IV", rendered)
        self.assertIn("CRYPTO-NOIV", rendered)
        self.assertIn("downgraded low → info", rendered)
        self.assertIn("CipherHelper.java:42", rendered)
        self.assertIn("Cipher.init+params with IvParameterSpec(16) observed 3×", rendered)

    def test_refuted_finding_excluded_from_potential_leads(self):
        refuted_lead = {
            "rule_id": "CRYPTO-NOIV",
            "title": "Symmetric cipher used without an IV",
            "severity": "info",
            "confidence": "potential",
            "source": "static",
            "arbitration": {
                "state": "refuted_by_observation",
                "original_severity": "info",
                "downgraded_severity": "info",
                "evidence": "Cipher.init+params with IvParameterSpec(16)",
                "count": 1,
            },
        }
        self.assertFalse(R._is_lead(refuted_lead))

    def test_unverified_finding_untouched(self):
        finding = {
            "rule_id": "NET-CLEARTEXT",
            "title": "Cleartext HTTP endpoint in code",
            "severity": "high",
            "confidence": "likely",
            "source": "static",
            "location": "Network.java:15",
        }
        observations = [
            {
                "rule_id": "OTHER-RULE",
                "observation": "corroborated",
                "evidence": "unrelated",
                "first_seen": 1000,
                "count": 1,
            }
        ]
        res = R.apply_arbitration([finding], observations)
        self.assertEqual(res[0]["severity"], "high")
        self.assertEqual(res[0]["confidence"], "likely")
        self.assertNotIn("arbitration", res[0])

    def test_arbitration_disabled_by_config(self):
        C.CONFIG["report"]["dynamic_arbitration"] = False
        finding = {
            "rule_id": "STORE-EXTERNAL",
            "title": "Data written to external storage",
            "severity": "high",
            "confidence": "likely",
            "source": "static",
        }
        observations = [
            {
                "rule_id": "STORE-EXTERNAL",
                "observation": "refuted_by_observation",
                "evidence": "internal storage used",
                "first_seen": 1000,
                "count": 1,
            }
        ]
        res = R.apply_arbitration([finding], observations)
        self.assertEqual(res[0]["severity"], "high")
        self.assertNotIn("arbitration", res[0])
        section = R._arbitration_section([])
        self.assertEqual(section, "")

    def test_no_secret_bytes_in_observations_json_leak_test(self):
        events = [
            {
                "hook": "crypto",
                "ts": 1700000000,
                "data": {
                    "event": "Cipher.init+params",
                    "param_class": "javax.crypto.spec.IvParameterSpec",
                    "iv_len": 16,
                    "iv_all_zero": False,
                    "raw_secret_key_bytes": "super_secret_master_key_value_12345678",
                },
            },
            {
                "hook": "network",
                "ts": 1700000001,
                "data": {
                    "cleartext": True,
                    "url": "http://api.internal.com/v1/auth?token=ghp_secret_token_1234567890abcdef",
                    "host": "api.internal.com",
                    "host_class": "standard",
                },
            },
        ]
        obs = D.collect_observations(events)
        serialized = json.dumps(obs)
        self.assertNotIn("super_secret_master_key_value", serialized)
        self.assertNotIn("ghp_secret_token_1234567890abcdef", serialized)
        self.assertIn("Cipher.init+params with IvParameterSpec(16)", serialized)
        self.assertIn("Cleartext HTTP request to api.internal.com", serialized)

    def test_collect_observations_crypto_iv_and_ssl_proceed(self):
        events = [
            {
                "hook": "crypto",
                "ts": 100,
                "data": {
                    "event": "Cipher.init+params",
                    "param_class": "javax.crypto.spec.IvParameterSpec",
                    "iv_len": 16,
                    "iv_all_zero": False,
                },
            },
            {
                "hook": "crypto",
                "ts": 110,
                "data": {
                    "event": "Cipher.init+params",
                    "param_class": "javax.crypto.spec.IvParameterSpec",
                    "iv_len": 16,
                    "iv_all_zero": False,
                },
            },
            {
                "hook": "ssl",
                "ts": 120,
                "data": {
                    "event": "SslErrorHandler.proceed",
                    "action": "proceed",
                },
            },
            {
                "hook": "ssl",
                "ts": 130,
                "data": {
                    "event": "SslErrorHandler.cancel",
                    "action": "cancel",
                },
            },
        ]
        obs = D.collect_observations(events)
        by_key = {(o["rule_id"], o["observation"]): o for o in obs}

        self.assertIn(("CRYPTO-NOIV", "refuted_by_observation"), by_key)
        self.assertEqual(by_key[("CRYPTO-NOIV", "refuted_by_observation")]["count"], 2)

        self.assertIn(("WEB-SSL-ERROR", "corroborated"), by_key)
        self.assertEqual(by_key[("WEB-SSL-ERROR", "corroborated")]["count"], 1)

        self.assertIn(("WEB-SSL-ERROR", "refuted_by_observation"), by_key)
        self.assertEqual(by_key[("WEB-SSL-ERROR", "refuted_by_observation")]["count"], 1)

    def test_corroborated_precedence_over_refuted(self):
        findings = [
            {
                "rule_id": "WEB-SSL-ERROR",
                "title": "WebView proceeds through TLS errors",
                "severity": "critical",
                "confidence": "likely",
                "source": "static",
            }
        ]
        observations = [
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "refuted_by_observation",
                "evidence": "SslErrorHandler.cancel() invoked on SSL error",
                "count": 1,
            },
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "corroborated",
                "evidence": "SslErrorHandler.proceed() invoked",
                "count": 1,
            },
        ]
        res = R.apply_arbitration(findings, observations)
        self.assertEqual(res[0]["severity"], "critical")
        # Dual corroborated + refuted observations preserve original confidence and flag review.
        self.assertEqual(res[0]["confidence"], "likely")
        self.assertTrue(res[0].get("needs_review"))
        self.assertEqual(res[0]["correlation"]["state"], "conflicting")
        self.assertEqual(res[0]["arbitration"]["state"], "corroborated")

    def test_acceptance_fixture_rules_arbitration(self):
        findings = [
            {
                "rule_id": "CRYPTO-NOIV",
                "title": "Symmetric cipher used without an IV",
                "severity": "info",
                "confidence": "potential",
                "source": "static",
                "location": "com/secaudit/fixture/VulnApp.java:42",
            },
            {
                "rule_id": "WEB-SSL-ERROR",
                "title": "WebView proceeds through TLS errors",
                "severity": "critical",
                "confidence": "likely",
                "source": "static",
                "location": "com/secaudit/fixture/VulnApp.java:99",
            },
        ]
        observations = [
            {
                "rule_id": "CRYPTO-NOIV",
                "observation": "refuted_by_observation",
                "evidence": "Cipher.init+params with IvParameterSpec(16)",
                "first_seen": 1000,
                "count": 1,
            },
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "corroborated",
                "evidence": "SslErrorHandler.proceed() invoked",
                "first_seen": 1001,
                "count": 1,
            },
        ]
        arbitrated = R.apply_arbitration(findings, observations)
        by_id = {f["rule_id"]: f for f in arbitrated}

        self.assertEqual(by_id["CRYPTO-NOIV"]["arbitration"]["state"], "refuted_by_observation")
        self.assertEqual(by_id["CRYPTO-NOIV"]["arbitration"]["evidence"], "Cipher.init+params with IvParameterSpec(16)")

        self.assertEqual(by_id["WEB-SSL-ERROR"]["arbitration"]["state"], "corroborated")
        self.assertEqual(by_id["WEB-SSL-ERROR"]["confidence"], "confirmed")

    def test_apply_arbitration_is_idempotent(self):
        findings = [
            {
                "rule_id": "STORE-EXTERNAL",
                "title": "Data written to external storage",
                "severity": "high",
                "confidence": "likely",
                "source": "static",
            }
        ]
        observations = [
            {
                "rule_id": "STORE-EXTERNAL",
                "observation": "refuted_by_observation",
                "evidence": "internal app storage",
                "first_seen": 1000,
                "count": 1,
            }
        ]
        first_pass = R.apply_arbitration(findings, observations)
        self.assertEqual(first_pass[0]["severity"], "medium")
        second_pass = R.apply_arbitration(first_pass, observations)
        self.assertEqual(second_pass[0]["severity"], "medium")

    def test_load_findings_merges_observations_from_disk(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            old_work = C.CONFIG["paths"]["work"]
            C.CONFIG["paths"]["work"] = str(tmp_path)
            try:
                pkg_dir = tmp_path / "com.example.testapp"
                pkg_dir.mkdir(parents=True)
                (pkg_dir / "static.json").write_text(json.dumps({
                    "findings": [
                        {
                            "rule_id": "CRYPTO-NOIV",
                            "title": "Symmetric cipher used without an IV",
                            "severity": "info",
                            "confidence": "potential",
                            "source": "static",
                        }
                    ]
                }))
                dyn_dir = pkg_dir / "dynamic"
                dyn_dir.mkdir(parents=True)
                (dyn_dir / "observations.json").write_text(json.dumps([
                    {
                        "rule_id": "CRYPTO-NOIV",
                        "observation": "refuted_by_observation",
                        "evidence": "Cipher.init+params with IvParameterSpec(16)",
                        "first_seen": 1000,
                        "count": 1,
                    }
                ]))
                loaded = R.load_findings("com.example.testapp")
                self.assertEqual(len(loaded), 1)
                self.assertIn("arbitration", loaded[0])
                self.assertEqual(loaded[0]["arbitration"]["state"], "refuted_by_observation")
            finally:
                C.CONFIG["paths"]["work"] = old_work

    def test_collect_observations_network_and_webview_branches(self):
        events = [
            {
                "hook": "network",
                "ts": 100,
                "data": {
                    "cleartext": True,
                    "host": "untrusted.example.com",
                    "host_class": "standard",
                },
            },
            {
                "hook": "network",
                "ts": 101,
                "data": {
                    "cleartext": True,
                    "host": "localhost",
                    "host_class": "allowlisted",
                },
            },
            {
                "hook": "webview",
                "ts": 102,
                "data": {
                    "event": "WebView.loadUrl",
                    "cleartext": True,
                    "host": "webview-untrusted.example.com",
                    "host_class": "standard",
                },
            },
            {
                "hook": "webview",
                "ts": 103,
                "data": {
                    "event": "WebView.loadUrl",
                    "cleartext": True,
                    "host": "schemas.android.com",
                    "host_class": "allowlisted",
                },
            },
        ]
        obs = D.collect_observations(events)
        ev_list = [o["evidence"] for o in obs if o["rule_id"] == "NET-CLEARTEXT"]
        self.assertEqual(len(ev_list), 2)
        self.assertTrue(any("untrusted.example.com" in e for e in ev_list))
        self.assertTrue(any("webview-untrusted.example.com" in e for e in ev_list))
        self.assertFalse(any("localhost" in e for e in ev_list))
        self.assertFalse(any("schemas.android.com" in e for e in ev_list))

    def test_collect_observations_trust_and_hostname_branches(self):
        events = [
            {
                "hook": "ssl",
                "ts": 200,
                "data": {
                    "event": "checkServerTrusted",
                    "outcome": "accepted",
                    "trust_manager": "com.custom.InsecureTrustManager",
                },
            },
            {
                "hook": "ssl",
                "ts": 201,
                "data": {
                    "event": "checkServerTrusted",
                    "outcome": "rejected",
                    "trust_manager": "com.custom.StrictTrustManager",
                    "verified": False,
                },
            },
            {
                "hook": "ssl",
                "ts": 202,
                "data": {
                    "event": "HostnameVerifier.verify",
                    "verdict": True,
                    "host": "mismatch.com",
                    "peer_host": "expected.com",
                },
            },
        ]
        obs = D.collect_observations(events)
        by_obs = {(o["rule_id"], o["observation"]): o for o in obs}
        self.assertIn(("NET-TRUST-ALL", "corroborated"), by_obs)
        self.assertIn(("NET-TRUST-ALL", "refuted_by_observation"), by_obs)

    def test_crypto_legacy_non_security_context_preserves_info_severity(self):
        finding = {
            "rule_id": "CRYPTO-LEGACY",
            "title": "Legacy/deprecated cipher or hash",
            "severity": "info",
            "confidence": "likely",
            "source": "static",
        }
        observations = [
            {
                "rule_id": "CRYPTO-LEGACY",
                "observation": "corroborated",
                "evidence": 'MessageDigest.getInstance("MD5")',
                "first_seen": 1000,
                "count": 5,
            }
        ]
        res = R.apply_arbitration([finding], observations)
        self.assertEqual(res[0]["severity"], "info")
        self.assertEqual(res[0]["confidence"], "likely")
        self.assertIn("arbitration", res[0])

    def test_refuted_finding_excluded_from_primary_body_and_annex(self):
        findings = [
            {
                "rule_id": "CRYPTO-NOIV",
                "title": "Symmetric cipher used without an IV",
                "severity": "info",
                "confidence": "potential",
                "source": "static",
                "origin": "app",
                "location": "Test.java:10",
                "arbitration": {
                    "state": "refuted_by_observation",
                    "original_severity": "info",
                    "downgraded_severity": "info",
                    "evidence": "Cipher.init+params with IvParameterSpec(16)",
                    "count": 1,
                },
            },
            {
                "rule_id": "NET-CLEARTEXT",
                "title": "Cleartext HTTP endpoint in code",
                "severity": "high",
                "confidence": "likely",
                "source": "static",
                "origin": "app",
                "location": "Test.java:20",
            },
        ]
        app_findings = [f for f in findings if f.get("origin") != "sdk"]
        primary, potential_leads, refuted = R.partition_app_findings(app_findings)

        self.assertEqual(len(primary), 1)
        self.assertEqual(primary[0]["rule_id"], "NET-CLEARTEXT")
        self.assertEqual(len(potential_leads), 0)
        self.assertEqual(len(refuted), 1)
        self.assertEqual(refuted[0]["rule_id"], "CRYPTO-NOIV")

    def test_collect_observations_ssl_cancel_not_double_counted(self):
        events = [
            {
                "hook": "ssl",
                "ts": 100,
                "data": {
                    "event": "SslErrorHandler.cancel",
                    "action": "cancel",
                },
            },
            {
                "hook": "ssl",
                "ts": 101,
                "data": {
                    "event": "WebViewClient.onReceivedSslError",
                    "action": "cancel",
                },
            },
        ]
        obs = D.collect_observations(events)
        cancel_obs = [o for o in obs if o["rule_id"] == "WEB-SSL-ERROR" and o["observation"] == "refuted_by_observation"]
        self.assertEqual(len(cancel_obs), 1)
        self.assertEqual(cancel_obs[0]["count"], 1)

    def test_engagement_summary_and_report_exclude_refuted_consistently(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            old_work = C.CONFIG.get("paths", {}).get("work")
            old_reports = C.CONFIG.get("paths", {}).get("reports")
            C.CONFIG.setdefault("paths", {})["work"] = str(td_path)
            C.CONFIG.setdefault("paths", {})["reports"] = str(td_path / "reports")
            try:
                slug = "com.example.testapp"
                app_dir = td_path / slug
                app_dir.mkdir(parents=True)
                (app_dir / "inventory.json").write_text(json.dumps({"package": "com.example.testapp"}))
                (app_dir / "static.json").write_text(json.dumps({
                    "findings": [
                        {
                            "rule_id": "CRYPTO-NOIV",
                            "title": "Symmetric cipher used without an IV",
                            "severity": "info",
                            "confidence": "potential",
                            "source": "static",
                            "location": "Test.java:10",
                            "origin": "app",
                        },
                        {
                            "rule_id": "NET-CLEARTEXT",
                            "title": "Cleartext HTTP endpoint in code",
                            "severity": "high",
                            "confidence": "likely",
                            "source": "static",
                            "location": "Test.java:20",
                            "origin": "app",
                        },
                    ]
                }))
                dyn_dir = app_dir / "dynamic"
                dyn_dir.mkdir(parents=True)
                (dyn_dir / "observations.json").write_text(json.dumps({
                    "observations": [
                        {
                            "rule_id": "CRYPTO-NOIV",
                            "observation": "refuted_by_observation",
                            "evidence": "Cipher.init+params with IvParameterSpec(16)",
                            "first_seen": 100,
                            "count": 1,
                        }
                    ]
                }))
                dummy_apk = td_path / "testapp.apk"
                dummy_apk.write_text("fake")
                (app_dir / "apk.path").write_text(str(dummy_apk))

                findings = R.load_findings(slug)
                active = R._active(findings)
                app_fs = [f for f in active if f.get("origin") != "sdk"]
                primary, leads, refuted = R.partition_app_findings(app_fs)
                self.assertEqual(len(primary), 1)
                self.assertEqual(len(refuted), 1)

                rep_path = R.render_app(dummy_apk).path
                content = rep_path.read_text(encoding="utf-8")
                self.assertIn("## Evidence arbitration", content)
                self.assertIn("Symmetric cipher used without an IV", content)
                findings_sec = content[content.find("## 4. Findings"):content.find("## Evidence arbitration")]
                self.assertNotIn("Symmetric cipher used without an IV", findings_sec)
                self.assertIn("Cleartext HTTP endpoint in code", findings_sec)

                ret = R.run([dummy_apk])
                self.assertEqual(ret, 0)
                summary_file = td_path / "reports" / "SUMMARY.md"
                self.assertTrue(summary_file.is_file())
                summary_text = summary_file.read_text(encoding="utf-8")
                self.assertIn("1 (+1 arbitrated)", summary_text)
            finally:
                if old_work:
                    C.CONFIG["paths"]["work"] = old_work
                if old_reports:
                    C.CONFIG["paths"]["reports"] = old_reports

    def test_dedupe_aliases_folds_dyn_web_ssl_into_web_ssl_error(self):
        findings = [
            {
                "rule_id": "WEB-SSL-ERROR",
                "title": "WebView proceeds through TLS errors",
                "severity": "critical",
                "confidence": "likely",
                "source": "static",
                "location": "WebView.java:42",
            },
            {
                "rule_id": "DYN-WEB-SSL",
                "title": "WebView proceeds through SSL error",
                "severity": "critical",
                "confidence": "confirmed",
                "source": "dynamic",
                "location": "runtime",
            },
        ]
        merged = R._merge_duplicates(findings)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["rule_id"], "WEB-SSL-ERROR")
        self.assertEqual(R._sources(merged[0]), {"static", "dynamic"})


class TestDeviceSmoke(unittest.TestCase):
    """Device-backed dynamic analysis smoke test.

    Verifies runtime instrumentation with Frida on a live Android emulator or device.
    Skipped without --requires-device (or SECAUDIT_DEVICE=1).
    """

    FIXTURE_PATH = ROOT / "apks" / "sec-fixture-vuln.apk"

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    @unittest.skipUnless(
        os.environ.get("SECAUDIT_DEVICE") == "1" or "--requires-device" in sys.argv,
        "requires live Android device or emulator; run with --requires-device or SECAUDIT_DEVICE=1",
    )
    def test_fixture_dynamic_analysis_on_device(self):
        self.assertTrue(self.FIXTURE_PATH.is_file(), f"missing {self.FIXTURE_PATH}")
        ret = D.run([self.FIXTURE_PATH], duration=12)
        self.assertEqual(ret, 0, "dynamic stage failed")

        base = C.workdir_for(self.FIXTURE_PATH)
        findings_file = base / "dynamic" / "findings.json"
        events_file = base / "dynamic" / "events.json"
        obs_file = base / "dynamic" / "observations.json"

        self.assertTrue(findings_file.is_file(), f"missing {findings_file}")
        self.assertTrue(events_file.is_file(), f"missing {events_file}")
        self.assertTrue(obs_file.is_file(), f"missing {obs_file}")

        findings_data = C.read_json(findings_file) or {}
        events_data = C.read_json(events_file) or []
        obs_data = C.read_json(obs_file) or []

        findings = findings_data.get("findings", [])
        self.assertGreaterEqual(len(findings), 7, f"expected >= 7 dynamic findings, got {len(findings)}")
        self.assertGreaterEqual(len(events_data), 15, f"expected >= 15 events, got {len(events_data)}")

        obs_by_rule = {o.get("rule_id"): o.get("observation") for o in obs_data}
        self.assertIn("CRYPTO-NOIV", obs_by_rule)
        self.assertEqual(obs_by_rule["CRYPTO-NOIV"], "refuted_by_observation")
        self.assertIn("WEB-SSL-ERROR", obs_by_rule)
        self.assertEqual(obs_by_rule["WEB-SSL-ERROR"], "corroborated")

        titles = [f.get("title", "") for f in findings]
        self.assertTrue(any("Sensitive data in DEBUG log" in t for t in titles), "debug log sensitive data finding missing")
        self.assertTrue(any("Sensitive value stored" in t for t in titles), "sensitive value storage finding missing")
        self.assertTrue(any("external storage" in t for t in titles), "external storage finding missing")


class TestOsvClient(unittest.TestCase):
    """OSV batch API client, identity extraction, and duplicate merging."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_identity_extraction_jar_and_aar_and_so(self):
        import io
        import zipfile
        from lib import osv

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            jar_path = td_path / "test-lib.jar"
            with zipfile.ZipFile(jar_path, "w") as z:
                z.writestr(
                    "META-INF/maven/com.example/test-lib/pom.properties",
                    "# Maven properties\ngroupId=com.example\nartifactId=test-lib\nversion=1.2.3\n",
                )
                z.writestr("com/example/Test.class", b"bytecode")

            ident = osv.extract_identity(jar_path)
            self.assertEqual(ident["fileName"], "test-lib.jar")
            self.assertEqual(ident["group"], "com.example")
            self.assertEqual(ident["artifact"], "test-lib")
            self.assertEqual(ident["version"], "1.2.3")
            self.assertEqual(ident["identifiers"], ["pkg:maven/com.example/test-lib@1.2.3"])
            self.assertEqual(len(ident["sha1"]), 40)

            # Test AAR with nested classes.jar
            inner_buf = io.BytesIO()
            with zipfile.ZipFile(inner_buf, "w") as cz:
                cz.writestr(
                    "META-INF/maven/com.nested/nested-aar/pom.properties",
                    "groupId=com.nested\nartifactId=nested-aar\nversion=2.0.0\n",
                )
            aar_path = td_path / "nested.aar"
            with zipfile.ZipFile(aar_path, "w") as z:
                z.writestr("classes.jar", inner_buf.getvalue())

            aar_ident = osv.extract_identity(aar_path)
            self.assertEqual(aar_ident["fileName"], "nested.aar")
            self.assertEqual(aar_ident["group"], "com.nested")
            self.assertEqual(aar_ident["artifact"], "nested-aar")
            self.assertEqual(aar_ident["version"], "2.0.0")
            self.assertEqual(aar_ident["identifiers"], ["pkg:maven/com.nested/nested-aar@2.0.0"])

            # Test native .so file
            so_path = td_path / "libnative.so"
            so_path.write_bytes(b"\x7fELFfake")
            so_ident = osv.extract_identity(so_path)
            self.assertEqual(so_ident["fileName"], "libnative.so")
            self.assertIsNone(so_ident["group"])
            self.assertIsNone(so_ident["artifact"])
            self.assertIsNone(so_ident["version"])
            self.assertEqual(so_ident["identifiers"], [])
            self.assertEqual(len(so_ident["sha1"]), 40)

    def test_osv_exact_match_confirmed_finding(self):
        from lib import osv

        cfg = {
            "enabled": True,
            "url": "https://api.osv.dev/v1/querybatch",
            "timeout_sec": 5,
            "max_response_bytes": 1048576,
        }
        dep = {
            "fileName": "guava-28.0-android.jar",
            "group": "com.google.guava",
            "artifact": "guava",
            "version": "28.0-android",
            "sha1": "0123456789abcdef0123456789abcdef01234567",
            "identifiers": ["pkg:maven/com.google.guava/guava@28.0-android"],
        }
        mock_resp_data = {
            "results": [
                {
                    "vulns": [
                        {
                            "id": "GHSA-5mg8-w6cv-5jm7",
                            "summary": "Insecure temporary directory use in Guava",
                            "aliases": ["CVE-2020-8908"],
                            "database_specific": {
                                "severity": "MODERATE",
                                "cwes": ["CWE-379"],
                            },
                            "references": [
                                {"type": "WEB", "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-8908"}
                            ],
                        }
                    ]
                }
            ]
        }

        mock_resp = mock.MagicMock()
        mock_resp.status_code = 200
        mock_resp.content = json.dumps(mock_resp_data).encode("utf-8")
        mock_resp.headers = {"Content-Length": str(len(mock_resp.content))}

        with mock.patch("requests.post", return_value=mock_resp) as mock_post:
            findings = osv.query_batch([dep], cfg=cfg)
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f["rule_id"], "SCA-OSV")
            self.assertEqual(f["confidence"], "confirmed")
            self.assertEqual(f["severity"], "medium")
            self.assertEqual(f["cve"], "CVE-2020-8908")
            self.assertIn("CVE-2020-8908", f["aliases"])
            self.assertEqual(f["dependency"], "guava-28.0-android.jar")
            self.assertEqual(f["version"], "28.0-android")
            self.assertEqual(f["source"], "osv")

            # Check request query payload
            mock_post.assert_called_once()
            called_kwargs = mock_post.call_args[1]
            self.assertEqual(called_kwargs["json"], {
                "queries": [
                    {
                        "package": {"ecosystem": "Maven", "name": "com.google.guava:guava"},
                        "version": "28.0-android",
                    }
                ]
            })

    def test_osv_non_package_artifacts_skipped_from_batch_query(self):
        from lib import osv

        cfg = {
            "enabled": True,
            "url": "https://api.osv.dev/v1/querybatch",
            "timeout_sec": 5,
            "max_response_bytes": 1048576,
        }
        dep = {
            "fileName": "libcrypto.so",
            "group": None,
            "artifact": None,
            "version": None,
            "sha1": "abcdef0123456789abcdef0123456789abcdef01",
            "identifiers": [],
        }
        queries, query_deps = osv.build_queries([dep])
        self.assertEqual(queries, [])
        self.assertEqual(query_deps, [])
        with mock.patch("requests.post") as mock_post:
            findings = osv.query_batch([dep], cfg=cfg)
            self.assertEqual(findings, [])
            mock_post.assert_not_called()

    def test_osv_querybatch_id_only_shape_enriches_via_vuln_detail(self):
        from lib import osv

        cfg = {
            "enabled": True,
            "url": "https://api.osv.dev/v1/querybatch",
            "timeout_sec": 5,
            "max_response_bytes": 1048576,
        }
        dep = {
            "fileName": "guava-28.0-android.jar",
            "group": "com.google.guava",
            "artifact": "guava",
            "version": "28.0-android",
            "sha1": "0123456789abcdef0123456789abcdef01234567",
            "identifiers": ["pkg:maven/com.google.guava/guava@28.0-android"],
        }
        # Real OSV querybatch response shape: ID and modified timestamp only
        batch_resp_data = {
            "results": [
                {
                    "vulns": [
                        {
                            "id": "GHSA-5mg8-w23w-74h3",
                            "modified": "2023-01-01T00:00:00Z",
                        }
                    ]
                }
            ]
        }
        # Detail response from /v1/vulns/GHSA-5mg8-w23w-74h3
        detail_resp_data = {
            "id": "GHSA-5mg8-w23w-74h3",
            "summary": "Insecure temporary directory use in Guava",
            "aliases": ["CVE-2020-8908"],
            "database_specific": {
                "severity": "MODERATE",
                "cwes": ["CWE-379"],
            },
            "references": [
                {"type": "WEB", "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-8908"}
            ],
        }

        mock_batch_resp = mock.MagicMock()
        mock_batch_resp.status_code = 200
        mock_batch_resp.content = json.dumps(batch_resp_data).encode("utf-8")
        mock_batch_resp.headers = {"Content-Length": str(len(mock_batch_resp.content))}

        mock_detail_resp = mock.MagicMock()
        mock_detail_resp.status_code = 200
        mock_detail_resp.content = json.dumps(detail_resp_data).encode("utf-8")
        mock_detail_resp.headers = {"Content-Length": str(len(mock_detail_resp.content))}

        with mock.patch("requests.post", return_value=mock_batch_resp) as mock_post:
            with mock.patch("requests.get", return_value=mock_detail_resp) as mock_get:
                findings = osv.query_batch([dep], cfg=cfg)
                self.assertEqual(len(findings), 1)
                f = findings[0]
                self.assertEqual(f["rule_id"], "SCA-OSV")
                self.assertEqual(f["confidence"], "confirmed")
                self.assertEqual(f["severity"], "medium")
                self.assertEqual(f["cve"], "CVE-2020-8908")
                self.assertIn("CVE-2020-8908", f["aliases"])
                self.assertIn("GHSA-5mg8-w23w-74h3", f["aliases"])
                self.assertEqual(f["dependency"], "guava-28.0-android.jar")
                self.assertEqual(f["source"], "osv")

                mock_post.assert_called_once()
                mock_get.assert_called_once_with(
                    "https://api.osv.dev/v1/vulns/GHSA-5mg8-w23w-74h3",
                    headers={"User-Agent": "sec-audit/1.0"},
                    timeout=5,
                    stream=True,
                    allow_redirects=False,
                )

                # Now test deduplication against dependency-check finding
                dc_finding = {
                    "rule_id": "SCA-CVE",
                    "title": "CVE-2020-8908 in guava-28.0-android.jar",
                    "severity": "low",
                    "masvs": "MASVS-CODE-3",
                    "confidence": "potential",
                    "evidence": "CVE-2020-8908: temp directory creation",
                    "location": "guava-28.0-android.jar",
                    "dependency": "guava-28.0-android.jar",
                    "version": "28.0-android",
                    "cve": "CVE-2020-8908",
                    "aliases": ["CVE-2020-8908"],
                    "source": "sca",
                }
                merged = R._merge_duplicates([dc_finding, f])
                self.assertEqual(len(merged), 1, "real-shape enriched OSV finding must deduplicate with SCA-CVE")
                self.assertEqual(merged[0]["rule_id"], "SCA-CVE")
                self.assertEqual(merged[0]["confidence"], "confirmed")
                self.assertEqual(merged[0]["severity"], "medium")
                self.assertEqual(merged[0]["source"], "osv+sca")
                self.assertIn("SCA-OSV", merged[0]["also_reported_as"])

    def test_osv_alias_dedupe_with_dependency_check(self):
        dc_finding = {
            "rule_id": "SCA-CVE",
            "title": "CVE-2020-8908 in guava-28.0-android.jar",
            "severity": "low",
            "masvs": "MASVS-CODE-3",
            "confidence": "potential",
            "evidence": "CVE-2020-8908: temp directory creation vulnerability",
            "location": "guava-28.0-android.jar",
            "dependency": "guava-28.0-android.jar",
            "version": "28.0-android",
            "cve": "CVE-2020-8908",
            "aliases": ["CVE-2020-8908"],
            "source": "sca",
        }
        osv_finding = {
            "rule_id": "SCA-OSV",
            "title": "CVE-2020-8908 in guava-28.0-android.jar",
            "severity": "medium",
            "masvs": "MASVS-CODE-3",
            "confidence": "confirmed",
            "evidence": "GHSA-5mg8-w6cv-5jm7: Insecure temporary directory use in Guava",
            "location": "guava-28.0-android.jar",
            "dependency": "guava-28.0-android.jar",
            "version": "28.0-android",
            "cve": "CVE-2020-8908",
            "aliases": ["CVE-2020-8908", "GHSA-5mg8-w6cv-5jm7"],
            "osv_id": "GHSA-5mg8-w6cv-5jm7",
            "source": "osv",
        }

        merged = R._merge_duplicates([dc_finding, osv_finding])
        self.assertEqual(len(merged), 1, "expected duplicate CVE to fold into exactly one finding")
        f = merged[0]
        self.assertEqual(f["rule_id"], "SCA-CVE")
        self.assertEqual(f["confidence"], "confirmed", "confirmed OSV confidence must elevate potential DC finding")
        self.assertEqual(f["severity"], "medium", "stronger severity must be retained")
        self.assertIn("SCA-OSV", f.get("also_reported_as", []))
        self.assertEqual(f["source"], "osv+sca")
        self.assertIn("GHSA-5mg8-w6cv-5jm7", f.get("aliases", []))

    def test_osv_disabled_and_offline_degradation(self):
        from lib import osv, sca

        dep = {"fileName": "foo.jar", "group": "com.foo", "artifact": "foo", "version": "1.0", "sha1": "1122334455"}
        with mock.patch("requests.post") as mock_post:
            findings = osv.query_batch([dep], cfg={"enabled": False})
            self.assertEqual(findings, [])
            mock_post.assert_not_called()

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dummy_apk = td_path / "test.apk"
            jar_buf = io.BytesIO()
            with zipfile.ZipFile(jar_buf, "w") as jz:
                jz.writestr("META-INF/maven/com.foo/bar/pom.properties", "groupId=com.foo\nartifactId=bar\nversion=1.0\n")
            with zipfile.ZipFile(dummy_apk, "w") as z:
                z.writestr("AndroidManifest.xml", b"fake manifest")
                z.writestr("assets/bundled.jar", jar_buf.getvalue())

            old_work = C.CONFIG["paths"]["work"]
            C.CONFIG["paths"]["work"] = str(td_path / "work")
            C.CONFIG["sca"] = {"osv": {"enabled": True, "url": "https://api.osv.dev/v1/querybatch"}}
            try:
                import requests

                with mock.patch("requests.post", side_effect=requests.ConnectionError("Network unreachable")):
                    with mock.patch("lib.sca._run_dc", return_value=None):
                        sca.run([dummy_apk])
                        sca_json_path = td_path / "work" / dummy_apk.stem / "sca.json"
                        self.assertTrue(sca_json_path.is_file())
                        data = C.read_json(sca_json_path)
                        self.assertIn("osv: failed", data["db_state"])
            finally:
                C.CONFIG["paths"]["work"] = old_work

    def test_osv_response_size_cap_and_https_enforcement(self):
        from lib import osv

        cfg = {
            "enabled": True,
            "url": "http://insecure.api.osv.dev/v1/querybatch",
            "timeout_sec": 5,
            "max_response_bytes": 100,
        }
        dep = {"fileName": "foo.jar", "group": "g", "artifact": "a", "version": "1.0", "sha1": "1234"}

        with self.assertRaises(ValueError) as ctx:
            osv.query_batch([dep], cfg=cfg)
        self.assertIn("refusing non-HTTPS", str(ctx.exception))

        cfg["url"] = "https://api.osv.dev/v1/querybatch"
        mock_resp = mock.MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {"Content-Length": "200"}
        mock_resp.content = b"x" * 200
        with mock.patch("requests.post", return_value=mock_resp):
            with self.assertRaises(ValueError) as ctx:
                osv.query_batch([dep], cfg=cfg)
            self.assertIn("exceeded max size", str(ctx.exception))

    def test_cvss_vector_score_calculation(self):
        from lib import osv

        # High/critical network vector
        v_crit = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        score_crit = osv.parse_cvss_vector(v_crit)
        self.assertEqual(score_crit, 9.8)

        # Low local vector
        v_low = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
        score_low = osv.parse_cvss_vector(v_low)
        self.assertEqual(score_low, 3.3)

        # Test parsing in osv finding result
        raw_vuln = {
            "id": "GHSA-test-cvss",
            "summary": "CVSS vector test vulnerability",
            "severity": [{"type": "CVSS_V3", "score": v_crit}],
        }
        dep = {"fileName": "foo.jar", "version": "1.0"}
        findings = osv.parse_osv_results({"results": [{"vulns": [raw_vuln]}]}, [dep])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["cvss"], 9.8)
        self.assertEqual(findings[0]["severity"], "critical")

    def test_osv_http_error_handling_fails_honestly(self):
        from lib import osv

        cfg = {
            "enabled": True,
            "url": "https://api.osv.dev/v1/querybatch",
            "timeout_sec": 5,
            "max_response_bytes": 1000,
        }
        dep = {"fileName": "foo.jar", "group": "g", "artifact": "a", "version": "1.0", "sha1": "1234"}

        mock_err_resp = mock.MagicMock()
        mock_err_resp.status_code = 500
        mock_err_resp.text = '{"code": 13, "message": "internal server error"}'
        mock_err_resp.headers = {"Content-Length": str(len(mock_err_resp.text))}

        with mock.patch("requests.post", return_value=mock_err_resp):
            with self.assertRaises(RuntimeError) as ctx:
                osv.query_batch([dep], cfg=cfg)
            self.assertIn("OSV request failed", str(ctx.exception))
            self.assertIn("500", str(ctx.exception))

    def test_osv_detail_fetch_failure_logs_warning_and_records_stats(self):
        from lib import osv

        cfg = {
            "enabled": True,
            "url": "https://api.osv.dev/v1/querybatch",
            "timeout_sec": 5,
            "max_response_bytes": 10000,
            "max_details": 10,
        }
        dep = {"fileName": "bar.jar", "group": "org.example", "artifact": "bar", "version": "1.0.0"}

        batch_resp = mock.MagicMock()
        batch_resp.status_code = 200
        batch_resp.text = json.dumps({
            "results": [{"vulns": [{"id": "GHSA-stub-fail", "modified": "2026-01-01T00:00:00Z"}]}]
        })
        batch_resp.headers = {"Content-Length": str(len(batch_resp.text))}

        stats = {}
        with mock.patch("requests.post", return_value=batch_resp):
            with mock.patch("lib.osv._fetch_vuln_detail", return_value=None):
                with mock.patch("lib.common.warn") as mock_warn:
                    findings = osv.query_batch([dep], cfg=cfg, stats=stats)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["cve"], "GHSA-stub-fail")
        self.assertEqual(findings[0]["severity"], "medium")
        self.assertIn("defaulted to medium", findings[0].get("note", ""))
        self.assertEqual(stats["details_failed"], 1)
        self.assertEqual(stats["details_fetched"], 0)
        self.assertEqual(stats["vuln_ids_count"], 1)
        mock_warn.assert_any_call("OSV detail fetch failed for advisory 'GHSA-stub-fail'")


class TestSbomEmission(unittest.TestCase):
    """Unconditional SBOM emission in sca.json and report rendering."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_clean_scan_emits_dependencies_unconditionally(self):
        from lib import sca

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dummy_apk = td_path / "dexonly.apk"
            with zipfile.ZipFile(dummy_apk, "w") as z:
                z.writestr("classes.dex", b"dexcode")
                z.writestr("AndroidManifest.xml", b"manifest")

            old_work = C.CONFIG["paths"]["work"]
            old_reports = C.CONFIG["paths"]["reports"]
            C.CONFIG["paths"]["work"] = str(td_path / "work")
            C.CONFIG["paths"]["reports"] = str(td_path / "reports")
            try:
                with mock.patch("lib.sca._run_dc", return_value=None):
                    sca.run([dummy_apk])

                sca_json_path = td_path / "work" / dummy_apk.stem / "sca.json"
                self.assertTrue(sca_json_path.is_file())
                sca_data = C.read_json(sca_json_path)
                self.assertIn("dependencies", sca_data)
                self.assertEqual(sca_data["dependencies"], [])
                self.assertIn("osv: not run (offline/disabled)", sca_data["db_state"])

                # Render app report and verify SBOM section
                (td_path / "work" / dummy_apk.stem / "apk.path").write_text(str(dummy_apk))
                rep_path = R.render_app(dummy_apk).path
                rep_content = rep_path.read_text(encoding="utf-8")
                self.assertIn("## Software Bill of Materials (SBOM)", rep_content)
                self.assertIn("No bundled libraries identified (DEX-only application).", rep_content)
                self.assertIn("Coverage note (SCA): osv: not run (offline/disabled).", rep_content)

                # Summary report test
                R.run([dummy_apk])
                summary_text = (td_path / "reports" / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("osv: not run (offline/disabled)", summary_text)
            finally:
                C.CONFIG["paths"]["work"] = old_work
                C.CONFIG["paths"]["reports"] = old_reports

    def test_sbom_renders_library_table_when_dependencies_present(self):
        dependencies = [
            {
                "fileName": "okhttp-3.12.0.jar",
                "group": "com.squareup.okhttp3",
                "artifact": "okhttp",
                "version": "3.12.0",
                "sha1": "0123456789abcdef0123456789abcdef01234567",
                "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp@3.12.0"],
            }
        ]
        rendered = R._sbom_section(dependencies)
        self.assertIn("## Software Bill of Materials (SBOM)", rendered)
        self.assertIn("| Library | Version | Coordinates | SHA-1 | Identifiers |", rendered)
        self.assertIn("`okhttp-3.12.0.jar`", rendered)
        self.assertIn("com.squareup.okhttp3:okhttp", rendered)
        self.assertIn("3.12.0", rendered)
        self.assertIn("`0123456789abcdef0123456789abcdef01234567`", rendered)
        self.assertIn("pkg:maven/com.squareup.okhttp3/okhttp@3.12.0", rendered)

    def test_multi_abi_artifact_extraction(self):
        from lib import sca

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            apk_path = td_path / "multiabi.apk"
            with zipfile.ZipFile(apk_path, "w") as z:
                z.writestr("lib/arm64-v8a/libfoo.so", b"arm64 bytes")
                z.writestr("lib/armeabi-v7a/libfoo.so", b"armv7 bytes")

            dest = td_path / "extracted"
            jars = sca._extract_jars(apk_path, dest)
            self.assertEqual(len(jars), 2)
            names = {p.name for p in jars}
            self.assertIn("arm64-v8a_libfoo.so", names)
            self.assertIn("armeabi-v7a_libfoo.so", names)

            deps = sca.collect_dependencies(jars)
            self.assertEqual(len(deps), 2)
            sha1s = {d["sha1"] for d in deps}
            self.assertEqual(len(sha1s), 2, "distinct ABIs must produce distinct SHA-1 checksums")

    def test_sbom_unscanned_app_honest_message(self):
        # When SCA did not run, must not claim DEX-only
        unscanned_text = R._sbom_section([], sca_ran=False)
        self.assertIn("## Software Bill of Materials (SBOM)", unscanned_text)
        self.assertIn("SCA stage was not run; bundled library inventory not assessed.", unscanned_text)
        self.assertNotIn("DEX-only", unscanned_text)

        # When SCA did run and found no libraries, DEX-only statement is honest
        scanned_empty_text = R._sbom_section([], sca_ran=True)
        self.assertIn("No bundled libraries identified (DEX-only application).", scanned_empty_text)

    def test_sbom_sanitization_and_redaction(self):
        hostile_dep = {
            "fileName": "malicious|name.jar",
            "group": "com.evil\nbreak",
            "artifact": "inject|column",
            "version": "1.0",
            "sha1": "abcdef0123456789abcdef0123456789abcdef01",
            "identifiers": ["pkg:maven/secret|id"],
        }
        rendered = R._sbom_section([hostile_dep], sca_ran=True)
        # Pipes inside cells must be escaped so table structure is not disrupted
        self.assertIn(r"`malicious\|name.jar`", rendered)
        self.assertIn(r"com.evil break:inject\|column", rendered)
        self.assertNotIn("\nbreak", rendered)

    def test_osv_failed_renders_in_report_and_summary_coverage_notes(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dummy_apk = td_path / "failed_osv.apk"
            with zipfile.ZipFile(dummy_apk, "w") as z:
                z.writestr("classes.dex", b"dexcode")

            old_work = C.CONFIG["paths"]["work"]
            old_reports = C.CONFIG["paths"]["reports"]
            C.CONFIG["paths"]["work"] = str(td_path / "work")
            C.CONFIG["paths"]["reports"] = str(td_path / "reports")
            try:
                app_work = td_path / "work" / dummy_apk.stem
                app_work.mkdir(parents=True, exist_ok=True)
                (app_work / "apk.path").write_text(str(dummy_apk))
                C.write_json(app_work / "sca.json", {
                    "findings": [],
                    "dependencies": [],
                    "db_state": "nvd db missing; osv: failed (HTTP 500: internal error)",
                })

                rep_path = R.render_app(dummy_apk).path
                rep_content = rep_path.read_text(encoding="utf-8")
                self.assertIn("Coverage note (SCA): osv: failed (HTTP 500: internal error).", rep_content)

                R.run([dummy_apk])
                summary_text = (td_path / "reports" / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("osv: failed (HTTP 500: internal error)", summary_text)
            finally:
                C.CONFIG["paths"]["work"] = old_work
                C.CONFIG["paths"]["reports"] = old_reports

    def test_sbom_legacy_sca_json_without_dependencies_renders_honest_message(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dummy_apk = td_path / "legacy.apk"
            with zipfile.ZipFile(dummy_apk, "w") as z:
                z.writestr("classes.dex", b"dexcode")

            old_work = C.CONFIG["paths"]["work"]
            old_reports = C.CONFIG["paths"]["reports"]
            C.CONFIG["paths"]["work"] = str(td_path / "work")
            C.CONFIG["paths"]["reports"] = str(td_path / "reports")
            try:
                app_work = td_path / "work" / dummy_apk.stem
                app_work.mkdir(parents=True, exist_ok=True)
                (app_work / "apk.path").write_text(str(dummy_apk))
                # Legacy sca.json predating dependencies key
                C.write_json(app_work / "sca.json", {
                    "findings": [],
                    "db_state": "nvd db ok",
                })

                rep_path = R.render_app(dummy_apk).path
                rep_content = rep_path.read_text(encoding="utf-8")
                self.assertIn("SCA stage was not run; bundled library inventory not assessed.", rep_content)
                self.assertNotIn("DEX-only application", rep_content)
            finally:
                C.CONFIG["paths"]["work"] = old_work
                C.CONFIG["paths"]["reports"] = old_reports


class TestStageNotRun(unittest.TestCase):
    """Tests for stage-level not_run results when prerequisites are missing."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="secaudit-test-notrun-"))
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

    def test_static_decode_unavailable_records_not_run_and_continues(self):
        from lib import static as S

        apk = self.root / "sample.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", b"dummy")

        def fake_decode(*args, **kwargs):
            raise C.StageUnavailable("apktool missing")

        with mock.patch.object(S, "decode", side_effect=fake_decode):
            ret = A.main(["all", "--apk", str(apk), "--skip", "dynamic", "--skip", "mobsf", "--skip", "sca"])
            self.assertEqual(ret, 0)

            base = C.workdir_for(apk)
            status_file = base / "static.status.json"
            self.assertTrue(status_file.is_file())
            status_data = C.read_json(status_file)
            self.assertEqual(status_data.get("status"), "not_run")
            self.assertEqual(status_data.get("reason"), "apktool missing")

            summary_file = self.root / "reports" / "SUMMARY.md"
            self.assertTrue(summary_file.is_file())
            summary_content = summary_file.read_text(encoding="utf-8")
            self.assertIn("not run: static (apktool missing)", summary_content)

            ret_strict = A.main(["static", "--apk", str(apk), "--strict"])
            self.assertEqual(ret_strict, 2)

    def test_all_flow_records_marker_in_resolved_package_dir_when_stem_differs(self):
        from lib import inventory as INV, static as S

        apk = self.root / "my-custom-stem.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", b"dummy")

        def fake_inventory(target_apk, **kwargs):
            pkg = "com.mycompany.discoveredpkg"
            outdir = C.work_dir() / C.slugify(pkg)
            outdir.mkdir(parents=True, exist_ok=True)
            data = {"package": pkg, "sha256": "abcdef123456"}
            C.write_json(outdir / "inventory.json", data)
            (outdir / "apk.path").write_text(str(Path(target_apk).resolve()), encoding="utf-8")
            return data

        def fake_decode(*args, **kwargs):
            raise C.StageUnavailable("apktool missing")

        with mock.patch.object(INV, "inventory", side_effect=fake_inventory), \
             mock.patch.object(S, "decode", side_effect=fake_decode):
            ret = A.main(["all", "--apk", str(apk), "--skip", "dynamic", "--skip", "mobsf", "--skip", "sca"])
            self.assertEqual(ret, 0)

            resolved_dir = C.workdir_for(apk)
            self.assertEqual(resolved_dir.name, "com.mycompany.discoveredpkg")

            package_marker = resolved_dir / "static.status.json"
            self.assertTrue(package_marker.is_file())
            status_data = C.read_json(package_marker)
            self.assertEqual(status_data.get("status"), "not_run")
            self.assertEqual(status_data.get("reason"), "apktool missing")

            stem_dir = C.work_dir() / C.slugify(apk.stem)
            self.assertFalse((stem_dir / "static.status.json").exists())

            summary_file = self.root / "reports" / "SUMMARY.md"
            self.assertTrue(summary_file.is_file())
            summary_content = summary_file.read_text(encoding="utf-8")
            self.assertIn("not run: static (apktool missing)", summary_content)

    def test_stage_unavailable_is_runtime_error_and_does_not_inherit_system_exit(self):
        self.assertTrue(issubclass(C.StageUnavailable, RuntimeError))
        self.assertFalse(issubclass(C.StageUnavailable, SystemExit))
        exc = C.StageUnavailable("tool missing")
        self.assertIsInstance(exc, Exception)
        self.assertNotIsInstance(exc, SystemExit)


class TestWorkdirResolverSingle(unittest.TestCase):
    """Tests verifying single workdir resolution across path variants."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="secaudit-test-resolver-"))
        self.old_config = dict(C.CONFIG)
        C.CONFIG["paths"] = {
            "work": str(self.root / "work"),
            "reports": str(self.root / "reports"),
        }
        self.apk = self.root / "test-app.apk"
        with zipfile.ZipFile(self.apk, "w") as z:
            z.writestr("classes.dex", b"dummy")

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self.old_config)
        shutil.rmtree(self.root, ignore_errors=True)

    def test_relative_symlink_absolute_resolve_to_same_workdir(self):
        from lib import inventory

        symlink_apk = self.root / "symlink-app.apk"
        symlink_apk.symlink_to(self.apk)

        cwd = Path.cwd()
        rel_apk = self.apk.relative_to(cwd) if self.apk.is_relative_to(cwd) else Path(os.path.relpath(self.apk, cwd))
        inventory.inventory(rel_apk)

        resolved_workdir = C.workdir_for(self.apk)
        marker = resolved_workdir / "apk.path"
        self.assertTrue(marker.exists())
        self.assertEqual(marker.read_text(encoding="utf-8").strip(), str(self.apk.resolve()))

        dir_rel = C.workdir_for(rel_apk)
        dir_sym = C.workdir_for(symlink_apk)
        dir_abs = C.workdir_for(self.apk.resolve())
        self.assertEqual(dir_rel, resolved_workdir)
        self.assertEqual(dir_sym, resolved_workdir)
        self.assertEqual(dir_abs, resolved_workdir)


class TestDeviceLayer(unittest.TestCase):
    """Tests for device management layer correctness."""

    def test_run_root_returns_completed_process(self):
        from lib import device as D

        fake_res = subprocess.CompletedProcess(args=["adb"], returncode=0, stdout="uid=0(root)", stderr="")
        with mock.patch.object(D, "adb", return_value=fake_res), \
             mock.patch.object(D, "root_state", return_value="root"):
            p = D.run_root("emulator-5554", "id")
            self.assertIsInstance(p, subprocess.CompletedProcess)
            self.assertEqual(p.returncode, 0)
            self.assertEqual(p.stdout, "uid=0(root)")

    def test_push_ca_chmod_failure_returns_false_and_warns(self):
        from lib import device as D

        captured_warnings = []
        with tempfile.NamedTemporaryFile() as tf:
            pem_path = Path(tf.name)

            def fake_run_root(serial, cmd, timeout=120):
                if "chmod" in cmd:
                    return subprocess.CompletedProcess(args=[cmd], returncode=1, stdout="", stderr="Permission denied")
                return subprocess.CompletedProcess(args=[cmd], returncode=0, stdout="", stderr="")

            fake_adb = subprocess.CompletedProcess(args=["adb"], returncode=0, stdout="", stderr="")

            with mock.patch.object(D, "root_state", return_value="root"), \
                 mock.patch.object(D, "run_root", side_effect=fake_run_root), \
                 mock.patch.object(D, "adb", return_value=fake_adb), \
                 mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                success = D.push_ca("emulator-5554", pem_path)
                self.assertFalse(success)
                self.assertTrue(any("CA install step failed" in w and "chmod" in w for w in captured_warnings))

    def test_screen_runs_screencap_once_and_handles_failure(self):
        from lib import device as D

        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "screenshot.png"
            screencap_calls = []

            def fake_subprocess_run(cmd, *args, **kwargs):
                screencap_calls.append(cmd)
                return subprocess.CompletedProcess(args=cmd, returncode=1)

            with mock.patch("lib.device.subprocess.run", side_effect=fake_subprocess_run):
                ok = D.screen("emulator-5554", out_file)
                self.assertFalse(ok)
                self.assertEqual(len(screencap_calls), 1)

            screencap_calls.clear()

            def fake_subprocess_run_ok(cmd, *args, **kwargs):
                screencap_calls.append(cmd)
                stdout = kwargs.get("stdout")
                if stdout:
                    stdout.write(b"PNG-DATA")
                return subprocess.CompletedProcess(args=cmd, returncode=0)

            with mock.patch("lib.device.subprocess.run", side_effect=fake_subprocess_run_ok):
                ok = D.screen("emulator-5554", out_file)
                self.assertTrue(ok)
                self.assertEqual(len(screencap_calls), 1)


class TestWorkDirFallback(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG
        self.old_work = os.environ.get("SECAUDIT_WORK_DIR")
        self.old_reports = os.environ.get("SECAUDIT_REPORTS_DIR")
        self.old_fallback = dict(C._FALLBACK_DIRS)
        C._FALLBACK_DIRS.clear()

    def tearDown(self):
        C.CONFIG = self.old_config
        if self.old_work is not None:
            os.environ["SECAUDIT_WORK_DIR"] = self.old_work
        else:
            os.environ.pop("SECAUDIT_WORK_DIR", None)
        if self.old_reports is not None:
            os.environ["SECAUDIT_REPORTS_DIR"] = self.old_reports
        else:
            os.environ.pop("SECAUDIT_REPORTS_DIR", None)
        C._FALLBACK_DIRS.clear()
        C._FALLBACK_DIRS.update(self.old_fallback)

    def test_fallback_mode_0700_and_logging(self):
        with tempfile.TemporaryDirectory() as td:
            unwritable = Path(td) / "unwritable_work"
            os.environ["SECAUDIT_WORK_DIR"] = str(unwritable)
            captured_warnings = []
            with mock.patch.object(C, "_is_writable", return_value=False), \
                 mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                fb = C.work_dir()
                self.assertTrue(fb.exists())
                mode = fb.stat().st_mode & 0o777
                self.assertEqual(mode, 0o700)
                self.assertTrue(any("unwritable work directory" in w and "mode 0700" in w for w in captured_warnings))

    def test_foreign_owned_preexisting_dir_refused(self):
        with tempfile.TemporaryDirectory() as td:
            foreign_dir = Path(td) / "foreign_work"
            foreign_dir.mkdir()
            os.environ["SECAUDIT_WORK_DIR"] = str(foreign_dir)

            class FakeStat:
                st_uid = (os.getuid() + 1000) if hasattr(os, "getuid") else 9999
                st_mode = 0o755

            with mock.patch("pathlib.Path.stat", return_value=FakeStat()):
                with self.assertRaises(SystemExit) as cm:
                    C.work_dir()
                self.assertEqual(cm.exception.code, 2)

    def test_root_permitted_on_foreign_dir(self):
        with tempfile.TemporaryDirectory() as td:
            foreign_dir = Path(td) / "foreign_work"
            foreign_dir.mkdir()
            os.environ["SECAUDIT_WORK_DIR"] = str(foreign_dir)

            class FakeStat:
                st_uid = 1000
                st_mode = 0o755

            with mock.patch("pathlib.Path.stat", return_value=FakeStat()), \
                 mock.patch("os.getuid", return_value=0), \
                 mock.patch.object(C, "_is_writable", return_value=True):
                wd = C.work_dir()
                self.assertEqual(wd, foreign_dir)


class TestZapPagination(unittest.TestCase):
    def test_paginated_export(self):
        from lib import zap as Z

        pages_requested = []

        class FakeResponse:
            def __init__(self, alerts, status_code=200):
                self._alerts = alerts
                self.status_code = status_code

            def json(self):
                return {"alerts": self._alerts, "sites": ["https://example.com"], "scanners": []}

        def fake_get(url, params=None, timeout=None):
            if "/core/view/sites/" in url:
                return FakeResponse([])
            if "/pscan/view/recordsToScan/" in url:
                return FakeResponse([])
            if "/core/view/alerts/" in url:
                start = int(params.get("start", 0))
                pages_requested.append(start)
                if start == 0:
                    return FakeResponse([{"alert": f"Alert-{i}"} for i in range(500)])
                elif start == 500:
                    return FakeResponse([{"alert": f"Alert-{i}"} for i in range(500, 1000)])
                elif start == 1000:
                    return FakeResponse([{"alert": f"Alert-{i}"} for i in range(1000, 1500)])
                elif start == 1500:
                    return FakeResponse([{"alert": f"Alert-{i}"} for i in range(1500, 1620)])
            return FakeResponse([])

        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td) / "zap_out"
            with mock.patch("requests.get", side_effect=fake_get):
                ok = Z.export(outdir)
                self.assertTrue(ok)
                self.assertEqual(pages_requested, [0, 500, 1000, 1500])
                data = C.read_json(outdir / "zap_passive.json")
                self.assertEqual(len(data.get("alerts", [])), 1620)


class TestScaExtractionCaps(unittest.TestCase):
    def test_entry_count_cap(self):
        from lib import sca as SCA

        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "many_entries.apk"
            with zipfile.ZipFile(apk_path, "w") as z:
                for i in range(520):
                    z.writestr(f"assets/lib_{i}.jar", b"PK\x05\x06" + b"\x00" * 18)

            dest = Path(td) / "extracted"
            captured_warnings = []
            with mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                extracted = SCA._extract_jars(apk_path, dest)
                self.assertEqual(len(extracted), SCA.MAX_ENTRY_COUNT)
                self.assertTrue(any("maximum 500 entries" in w for w in captured_warnings))

    def test_per_entry_size_cap(self):
        from lib import sca as SCA

        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "oversized_entry.apk"
            with zipfile.ZipFile(apk_path, "w") as z:
                z.writestr("assets/big.jar", b"X" * 60)
                z.writestr("assets/small.jar", b"Y" * 20)

            dest = Path(td) / "extracted"
            captured_warnings = []
            with mock.patch.object(SCA, "MAX_ENTRY_BYTES", 50), \
                 mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                extracted = SCA._extract_jars(apk_path, dest)
                self.assertEqual([p.name for p in extracted], ["small.jar"])
                self.assertTrue(any("exceeds" in w and "cap" in w for w in captured_warnings))

    def test_total_size_cap(self):
        from lib import sca as SCA

        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "oversized_total.apk"
            with zipfile.ZipFile(apk_path, "w") as z:
                z.writestr("assets/lib1.jar", b"A" * 25)
                z.writestr("assets/lib2.jar", b"B" * 25)

            dest = Path(td) / "extracted"
            captured_warnings = []
            with mock.patch.object(SCA, "MAX_ENTRY_BYTES", 50), \
                 mock.patch.object(SCA, "MAX_TOTAL_BYTES", 40), \
                 mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                extracted = SCA._extract_jars(apk_path, dest)
                self.assertEqual([p.name for p in extracted], ["lib1.jar"])
                self.assertTrue(any("total size" in w for w in captured_warnings))


class TestFridaDigestProvenance(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG
        self.old_env = os.environ.get("SECAUDIT_FRIDA_SHA256")

    def tearDown(self):
        C.CONFIG = self.old_config
        if self.old_env is not None:
            os.environ["SECAUDIT_FRIDA_SHA256"] = self.old_env
        else:
            os.environ.pop("SECAUDIT_FRIDA_SHA256", None)

    def test_configured_digest_bypasses_network(self):
        from lib import frida_setup as FS

        pinned_digest = "a" * 64
        C.CONFIG = {"frida": {"checksums": {"frida-server-17.0.0-android-x86_64.xz": pinned_digest}}}

        with mock.patch.object(FS, "_published_sha256") as mock_pub:
            digest = FS._expected_sha256("frida-server-17.0.0-android-x86_64.xz", "17.0.0")
            self.assertEqual(digest, pinned_digest)
            mock_pub.assert_not_called()

    def test_network_sourced_digest_emits_warning(self):
        from lib import frida_setup as FS

        C.CONFIG = {"frida": {"checksums": {}}}
        os.environ.pop("SECAUDIT_FRIDA_SHA256", None)
        published_digest = "b" * 64

        captured_warnings = []
        with mock.patch.object(FS, "_published_sha256", return_value=published_digest), \
             mock.patch.object(C, "warn", side_effect=captured_warnings.append):
            digest = FS._expected_sha256("frida-server-17.0.0-android-x86_64.xz", "17.0.0")
            self.assertEqual(digest, published_digest)
            self.assertTrue(any("fetched over the network" in w for w in captured_warnings))

    def test_download_text_bounds_response_size(self):
        from lib import frida_setup as FS

        large_payload = b"X" * 100000

        class FakeResponse:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
            def read(self, max_bytes=None):
                if max_bytes is not None:
                    return large_payload[:max_bytes]
                return large_payload

        with mock.patch.object(FS, "_https_open", return_value=FakeResponse()):
            res = FS._download_text("https://api.github.com/test", max_bytes=65536)
            self.assertEqual(len(res), 65536)


class TestSlugify(unittest.TestCase):
    def test_special_and_edge_cases(self):
        self.assertEqual(C.slugify(""), "_")
        self.assertEqual(C.slugify("."), "_")
        self.assertEqual(C.slugify(".."), "_")
        self.assertEqual(C.slugify("..."), "_")
        self.assertEqual(C.slugify(".hidden"), "hidden")
        self.assertEqual(C.slugify("./x"), "x")
        self.assertEqual(C.slugify("../../x"), "x")
        self.assertEqual(C.slugify("com.example.app"), "com.example.app")
        self.assertEqual(C.slugify("My Test App"), "My_Test_App")
        self.assertEqual(C.slugify("foo/bar/baz"), "foo_bar_baz")
        self.assertEqual(C.slugify("___"), "_")


class TestMirrorLists(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_hook_list_identity(self):
        from lib import dynamic as D

        cfg = C.load_config()
        config_hooks = cfg.get("frida", {}).get("hooks", [])
        self.assertEqual(config_hooks, C.DEFAULT_FRIDA_HOOKS)
        self.assertEqual(D.DEFAULT_HOOKS, C.DEFAULT_FRIDA_HOOKS)
        self.assertEqual(D.DEFAULT_HOOKS, config_hooks)

        frida_dir = C.AUDIT / "frida"
        on_disk = sorted(p.stem for p in frida_dir.glob("*.js") if p.name != "_util.js")
        self.assertEqual(sorted(C.DEFAULT_FRIDA_HOOKS), on_disk)
        self.assertEqual(sorted(D.DEFAULT_HOOKS), on_disk)

    def test_stage_artefacts_read_by_report(self):
        from lib import coverage as COV
        from lib import report as R
        import inspect

        source = inspect.getsource(R.load_findings)
        for stage, rel_path in COV.STAGE_ARTEFACTS.items():
            if stage == "inventory":
                continue
            fname = Path(rel_path).name
            self.assertIn(fname, source, f"{fname} should be referenced in load_findings")

        render_source = inspect.getsource(R.render_app)
        self.assertIn("inventory.json", render_source)

    def test_clean_preserves_all_report_artefacts(self):
        from lib import clean as CL
        from lib import coverage as COV

        preserved = set(COV.STAGE_ARTEFACTS.values()) | {"apk.path", "findings.all.json"}
        for art in preserved:
            parts = Path(art).parts
            top_dir = parts[0] if len(parts) > 1 else None
            fname = parts[-1]
            if top_dir:
                self.assertNotIn(top_dir, CL.RECLAIMABLE, f"{top_dir} should not be reclaimable")
            self.assertNotIn(fname, CL.DYNAMIC_SCRATCH, f"{fname} should not be dynamic scratch")

        with tempfile.TemporaryDirectory() as td:
            pkg_dir = Path(td) / "com.example.test"
            pkg_dir.mkdir(parents=True)
            for art in preserved:
                fpath = pkg_dir / art
                fpath.parent.mkdir(parents=True, exist_ok=True)
                fpath.write_text("{}", encoding="utf-8")

            (pkg_dir / "apktool").mkdir()
            (pkg_dir / "apktool" / "temp.txt").write_text("reclaim me")
            (pkg_dir / "dynamic" / "events.json").write_text("scratch")

            CL.clean_dir(pkg_dir)

            for art in preserved:
                self.assertTrue((pkg_dir / art).exists(), f"clean deleted {art}")
            self.assertFalse((pkg_dir / "apktool").exists())
            self.assertFalse((pkg_dir / "dynamic" / "events.json").exists())

    def test_redact_rules_and_positive_exist_in_catalogue(self):
        from lib import rules_code as RC
        from lib import rules_manifest as RM
        from lib import report as R

        catalogue = (
            {r["id"] for r in RC.RULES}
            | {r["id"] for r in RC.NATIVE_RULES}
            | {r["id"] for r in RC.SMALI_RULES}
            | set(RM.MANIFEST_RULES.keys())
            | set(RC.RULE_META.keys())
        )
        for rid in RC.REDACT_RULES:
            self.assertIn(rid, catalogue, f"REDACT_RULES entry {rid} not in catalogue")
        for rid in RC.POSITIVE:
            self.assertIn(rid, catalogue, f"POSITIVE entry {rid} not in catalogue")
        for rid in R.POSITIVE_IDS:
            if not rid.startswith("DYN-"):
                self.assertIn(rid, catalogue, f"POSITIVE_IDS entry {rid} not in catalogue")

    def test_java_and_smali_cleartext_denylists_identical(self):
        from lib import rules_code as RC

        java_rule = next(r for r in RC.RULES if r["id"] == "NET-CLEARTEXT")
        smali_rule = next(r for r in RC.SMALI_RULES if r["id"] == "NET-CLEARTEXT")

        self.assertIn(RC._NET_CLEARTEXT_LOOKAHEAD, java_rule["regex"])
        self.assertIn(RC._NET_CLEARTEXT_LOOKAHEAD, smali_rule["regex"])

    def test_baseline_edge_cases(self):
        from lib import report as R

        with tempfile.TemporaryDirectory() as td:
            bpath = Path(td) / "baseline.json"
            with mock.patch.object(C, "baseline_path", return_value=bpath):
                self.assertEqual(R.load_baseline(), [])

            bpath.write_text('["not a dict"]', encoding="utf-8")
            with mock.patch.object(C, "baseline_path", return_value=bpath):
                self.assertEqual(R.load_baseline(), [])

            bpath.write_text('{"suppressions": "invalid"}', encoding="utf-8")
            with mock.patch.object(C, "baseline_path", return_value=bpath):
                self.assertEqual(R.load_baseline(), [])

            data = {
                "version": 1,
                "suppressions": [
                    {"rule_id": "CRYPTO-ECB", "package": "com.scoped.app", "reason": "legacy testing"},
                    {"rule_id": "NET-CLEARTEXT", "reason": "internal network only"},
                    "invalid-entry",
                    {"missing_rule_id": True},
                ]
            }
            C.write_json(bpath, data)
            with mock.patch.object(C, "baseline_path", return_value=bpath):
                entries = R.load_baseline()
                self.assertEqual(len(entries), 2)

                findings = [
                    {"rule_id": "CRYPTO-ECB", "title": "ECB Mode"},
                    {"rule_id": "NET-CLEARTEXT", "title": "Cleartext"},
                    {"rule_id": "UNKNOWN-RULE", "title": "Unknown"},
                ]

                R.apply_baseline(findings, package="com.other.app")
                self.assertFalse(findings[0].get("suppressed", False))
                self.assertTrue(findings[1].get("suppressed", False))
                self.assertFalse(findings[2].get("suppressed", False))

                findings[0].pop("suppressed", None)
                findings[0].pop("suppression", None)
                R.apply_baseline(findings, package="com.scoped.app")
                self.assertTrue(findings[0].get("suppressed", False))


class TestAllPipelineOrchestration(unittest.TestCase):
    def setUp(self):
        C.load_config()
        self.fixture_apk = ROOT / "apks" / "sec-fixture-vuln.apk"
        self._orig_config = copy.deepcopy(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.work_dir = Path(self.td.name) / "work"
        self.reports_dir = Path(self.td.name) / "reports"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        C.CONFIG.setdefault("paths", {})["work"] = str(self.work_dir)
        C.CONFIG.setdefault("paths", {})["reports"] = str(self.reports_dir)
        self._env_patch = mock.patch.dict("os.environ", {
            "SECAUDIT_WORK_DIR": str(self.work_dir),
            "SECAUDIT_REPORTS_DIR": str(self.reports_dir),
        })
        self._env_patch.start()

    def tearDown(self):
        self._env_patch.stop()
        self.td.cleanup()
        C.CONFIG.clear()
        C.CONFIG.update(self._orig_config)

    def test_all_pipeline_stage_order_and_propagation(self):
        call_log = []

        def fake_inv(apk, **kwargs):
            call_log.append(("inventory", apk, kwargs))
            return {"package": "com.example.fixture", "sha256": "abcdef123456"}

        def fake_static(apk, **kwargs):
            call_log.append(("static", apk, kwargs))
            return {"package": "com.example.fixture", "counts": {"high": 1}}

        def fake_dyn(apks, **kwargs):
            call_log.append(("dynamic", apks, kwargs))

        def fake_rep(apks, **kwargs):
            call_log.append(("report", apks, kwargs))
            return 0

        with mock.patch("lib.inventory.inventory", side_effect=fake_inv), \
             mock.patch("lib.static.analyse_apk", side_effect=fake_static), \
             mock.patch("lib.sca.run") as m_sca, \
             mock.patch("lib.mobsf.run") as m_mob, \
             mock.patch("lib.dynamic.run", side_effect=fake_dyn), \
             mock.patch("lib.report.run", side_effect=fake_rep):

            rc = A.main([
                "all",
                "--apk", str(self.fixture_apk),
                "--skip", "sca",
                "--skip", "mobsf",
                "--with-dynamic",
                "--duration", "42",
                "--spoof",
                "--hide-root",
                "--unpin",
                "--proxy",
            ])

            self.assertEqual(rc, 0)
            stages = [c[0] for c in call_log]
            self.assertEqual(stages, ["inventory", "static", "dynamic", "report"])
            self.assertFalse(m_sca.called)
            self.assertFalse(m_mob.called)

            # Assert cfg was propagated to every stage
            self.assertIsNotNone(call_log[0][2].get("cfg"))
            self.assertIsNotNone(call_log[1][2].get("cfg"))
            self.assertIsNotNone(call_log[3][2].get("cfg"))

            dyn_call = call_log[2]
            self.assertEqual(dyn_call[0], "dynamic")
            dyn_kwargs = dyn_call[2]
            self.assertIsNotNone(dyn_kwargs.get("cfg"))
            self.assertEqual(dyn_kwargs.get("duration"), 42)
            self.assertTrue(dyn_kwargs.get("via_proxy"))
            opts = dyn_kwargs.get("opts") or {}
            self.assertTrue(opts.get("spoof"))
            self.assertTrue(opts.get("hideRoot"))
            self.assertTrue(opts.get("unpin"))

            self.assertEqual(call_log[-1][0], "report")

    def test_report_fail_on_exit_code_propagation(self):
        with mock.patch("lib.inventory.inventory", return_value={"package": "com.test", "sha256": "123"}), \
             mock.patch("lib.static.analyse_apk", return_value={"package": "com.test", "counts": {}}), \
             mock.patch("lib.report.run", return_value=3) as m_rep:

            rc = A.main([
                "all",
                "--apk", str(self.fixture_apk),
                "--skip", "sca",
                "--skip", "mobsf",
                "--fail-on", "high",
            ])

            self.assertEqual(rc, 3)
            self.assertEqual(m_rep.call_args[1].get("fail_on"), "high")

    def test_skip_report(self):
        with mock.patch("lib.inventory.inventory", return_value={"package": "com.test", "sha256": "123"}), \
             mock.patch("lib.static.analyse_apk", return_value={"package": "com.test", "counts": {}}), \
             mock.patch("lib.report.run") as m_rep:

            rc = A.main([
                "all",
                "--apk", str(self.fixture_apk),
                "--skip", "sca",
                "--skip", "mobsf",
                "--skip", "report",
            ])

            self.assertEqual(rc, 0)
            self.assertFalse(m_rep.called)

    def test_strict_exit_code_on_stage_failure(self):
        with mock.patch("lib.inventory.inventory", return_value={"package": "com.test", "sha256": "123"}), \
             mock.patch("lib.static.analyse_apk", side_effect=C.StageUnavailable("static stage failure")), \
             mock.patch("lib.report.run") as m_rep:

            rc = A.main([
                "all",
                "--apk", str(self.fixture_apk),
                "--strict",
                "--skip", "sca",
                "--skip", "mobsf",
            ])

            self.assertEqual(rc, 2)
            self.assertFalse(m_rep.called)


class TestReportSummaryScope(unittest.TestCase):
    def setUp(self):
        C.load_config()
        self._orig_config = copy.deepcopy(C.CONFIG)

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._orig_config)

    def test_sequential_single_app_runs_merge_summary_rows(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()

            app1_work = work / "com.app1"
            app1_work.mkdir()
            apk1 = p / "app1.apk"
            apk1.write_bytes(b"PK...")
            (app1_work / "apk.path").write_text(str(apk1))
            C.write_json(app1_work / "inventory.json", {"package": "com.app1", "sha256": "111"})
            C.write_json(app1_work / "static.json", {"package": "com.app1", "findings": []})

            app2_work = work / "com.app2"
            app2_work.mkdir()
            apk2 = p / "app2.apk"
            apk2.write_bytes(b"PK...")
            (app2_work / "apk.path").write_text(str(apk2))
            C.write_json(app2_work / "inventory.json", {"package": "com.app2", "sha256": "222"})
            C.write_json(app2_work / "static.json", {"package": "com.app2", "findings": []})

            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)

                R.run([apk1])
                s1 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("com.app1", s1)
                self.assertNotIn("com.app2", s1)

                R.run([apk2])
                s2 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("com.app1", s2)
                self.assertIn("com.app2", s2)

    def test_re_running_app_updates_row_in_place(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()

            app1_work = work / "com.app1"
            app1_work.mkdir()
            apk1 = p / "app1.apk"
            apk1.write_bytes(b"PK...")
            (app1_work / "apk.path").write_text(str(apk1))
            C.write_json(app1_work / "inventory.json", {"package": "com.app1", "sha256": "111"})
            C.write_json(app1_work / "static.json", {"package": "com.app1", "findings": []})

            app2_work = work / "com.app2"
            app2_work.mkdir()
            apk2 = p / "app2.apk"
            apk2.write_bytes(b"PK...")
            (app2_work / "apk.path").write_text(str(apk2))
            C.write_json(app2_work / "inventory.json", {"package": "com.app2", "sha256": "222"})
            C.write_json(app2_work / "static.json", {"package": "com.app2", "findings": []})

            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)

                R.run([apk1])
                R.run([apk2])

                updated_findings = [{
                    "rule_id": "TEST-CRIT",
                    "title": "Critical Defect",
                    "severity": "critical",
                    "confidence": "confirmed",
                    "source": "static",
                    "origin": "app",
                }]
                C.write_json(app1_work / "static.json", {"package": "com.app1", "findings": updated_findings})

                R.run([apk1])
                s3 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("com.app1", s3)
                self.assertIn("com.app2", s3)
                self.assertIn("critical", s3.lower())

    def test_coverage_notes_merge_and_stale_removal(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()

            app1_work = work / "com.app1"
            app1_work.mkdir()
            apk1 = p / "app1.apk"
            apk1.write_bytes(b"PK...")
            (app1_work / "apk.path").write_text(str(apk1))
            C.write_json(app1_work / "inventory.json", {"package": "com.app1", "sha256": "111"})
            C.write_json(app1_work / "static.json", {"package": "com.app1", "findings": []})
            C.record_stage_status(app1_work, "dynamic", "not_run", "no device")

            app2_work = work / "com.app2"
            app2_work.mkdir()
            apk2 = p / "app2.apk"
            apk2.write_bytes(b"PK...")
            (app2_work / "apk.path").write_text(str(apk2))
            C.write_json(app2_work / "inventory.json", {"package": "com.app2", "sha256": "222"})
            C.write_json(app2_work / "static.json", {"package": "com.app2", "findings": []})

            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)

                # 1. Run app1: coverage note for app1 should be present
                R.run([apk1])
                s1 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("### Stage coverage notes", s1)
                self.assertIn("`com.app1`: not run: ", s1)
                self.assertIn("dynamic (no device)", s1)

                # 2. Run app2: app1 note should still be preserved
                R.run([apk2])
                s2 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("com.app1", s2)
                self.assertIn("com.app2", s2)
                self.assertIn("`com.app1`: not run: ", s2)

                # 3. Simulate all stages ran for app1
                for st in ("inventory", "static", "sca", "mobsf", "dynamic"):
                    C.record_stage_status(app1_work, st, "ok")
                clean_status = {st: {"stage": st, "ran": True} for st in COV.STAGES}
                with mock.patch("lib.coverage.stage_status", return_value=clean_status):
                    R.run([apk1])
                s3 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("com.app1", s3)
                notes_part = s3.split("### Stage coverage notes")[-1] if "### Stage coverage notes" in s3 else ""
                self.assertNotIn("`com.app1`", notes_part)

    def test_unreadable_existing_summary_handled_gracefully(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()

            app1_work = work / "com.app1"
            app1_work.mkdir()
            apk1 = p / "app1.apk"
            apk1.write_bytes(b"PK...")
            (app1_work / "apk.path").write_text(str(apk1))
            C.write_json(app1_work / "inventory.json", {"package": "com.app1", "sha256": "111"})
            C.write_json(app1_work / "static.json", {"package": "com.app1", "findings": []})

            summary = reports / "SUMMARY.md"
            summary.write_text("Malformed content without table\n### Stage coverage notes\nmalformed note line\n", encoding="utf-8")

            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)

                rc = R.run([apk1])
                self.assertEqual(rc, 0)
                content = summary.read_text(encoding="utf-8")
                self.assertIn("| Application |", content)
                self.assertIn("com.app1", content)


class TestEvidenceSampling(unittest.TestCase):
    def setUp(self):
        C.load_config()
        self._orig_config = copy.deepcopy(C.CONFIG)

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._orig_config)

    def test_scan_code_sampling_default_cap(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            src.mkdir()
            lines = ["public class TestLog { public void logAll() {"]
            for i in range(20):
                lines.append(f'    Log.d("TAG", "secret token value {i}");')
            lines.append("}}")
            (src / "TestLog.java").write_text("\n".join(lines), encoding="utf-8")

            findings = S.scan_code(src, app_package="com.example")
            matched = [f for f in findings if f.rule_id == "LOG-SENSITIVE"]
            self.assertEqual(len(matched), 1)
            f = matched[0]
            self.assertEqual(f.extra["occurrences"], 20)
            self.assertEqual(len(f.extra["locations"]), 15)
            self.assertTrue(f.extra["locations_truncated"])
            self.assertTrue(f.as_dict()["locations_truncated"])

    def test_scan_code_sampling_configured_cap(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            src.mkdir()
            lines = ["public class TestLog { public void logAll() {"]
            for i in range(20):
                lines.append(f'    Log.d("TAG", "secret token value {i}");')
            lines.append("}}")
            (src / "TestLog.java").write_text("\n".join(lines), encoding="utf-8")

            C.CONFIG.setdefault("report", {})["evidence_locations"] = 5
            findings = S.scan_code(src, app_package="com.example")
            matched = [f for f in findings if f.rule_id == "LOG-SENSITIVE"]
            self.assertEqual(len(matched), 1)
            f = matched[0]
            self.assertEqual(len(f.extra["locations"]), 5)
            self.assertTrue(f.extra["locations_truncated"])
            self.assertTrue(f.as_dict()["locations_truncated"])

    def test_scan_code_sampling_below_cap(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            src.mkdir()
            lines = [
                'public class TestLog { public void logFew() {',
                '    Log.d("TAG", "secret token 1");',
                '    Log.d("TAG", "secret token 2");',
                '    Log.d("TAG", "secret token 3");',
                '}}',
            ]
            (src / "TestLog.java").write_text("\n".join(lines), encoding="utf-8")

            C.CONFIG.setdefault("report", {})["evidence_locations"] = 15
            findings = S.scan_code(src, app_package="com.example")
            matched = [f for f in findings if f.rule_id == "LOG-SENSITIVE"]
            self.assertEqual(len(matched), 1)
            f = matched[0]
            self.assertEqual(f.extra["occurrences"], 3)
            self.assertEqual(len(f.extra["locations"]), 3)
            self.assertFalse(f.extra["locations_truncated"])
            self.assertFalse(f.as_dict().get("locations_truncated", False))

    def test_scan_smali_sampling_cap(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "smali"
            root.mkdir()
            lines = [".class public Lcom/example/TestSmali;", ".super Ljava/lang/Object;"]
            for i in range(20):
                lines.append(f'    const-string v0, "http://api{i}.example.org/v1"')
            (root / "Test.smali").write_text("\n".join(lines), encoding="utf-8")

            findings = S.scan_smali(root, app_package="com.example")
            matched = [f for f in findings if f.rule_id == "NET-CLEARTEXT"]
            self.assertEqual(len(matched), 1)
            f = matched[0]
            self.assertEqual(f.extra["occurrences"], 20)
            self.assertEqual(len(f.extra["locations"]), 15)
            self.assertTrue(f.extra["locations_truncated"])
            self.assertTrue(f.as_dict()["locations_truncated"])

    def test_scan_native_sampling_cap(self):
        with tempfile.TemporaryDirectory() as td:
            lib_dir = Path(td) / "lib" / "arm64-v8a"
            lib_dir.mkdir(parents=True)
            so_bytes = bytearray(b"\x7fELF")
            for i in range(20):
                so_bytes.extend(f"http://native{i}.example.org/test\x00".encode("ascii"))
            (lib_dir / "libtest.so").write_bytes(bytes(so_bytes))

            findings = S.scan_native(lib_dir)
            matched = [f for f in findings if f.rule_id == "NATIVE-CLEARTEXT"]
            self.assertEqual(len(matched), 1)
            f = matched[0]
            self.assertEqual(f.extra["occurrences"], 20)
            self.assertEqual(len(f.extra["locations"]), 15)
            self.assertTrue(f.extra["locations_truncated"])
            self.assertTrue(f.as_dict()["locations_truncated"])

    def test_merge_duplicates_evidence_re_capping(self):
        dst = {
            "rule_id": "DUMMY-RULE-1",
            "title": "Test Finding",
            "severity": "medium",
            "confidence": "likely",
            "locations": [{"file": f"File{i}.java", "line": i} for i in range(10)],
            "locations_truncated": False,
        }
        src = {
            "rule_id": "DUMMY-RULE-1",
            "title": "Test Finding",
            "severity": "medium",
            "confidence": "likely",
            "locations": [{"file": f"Other{i}.java", "line": i} for i in range(10)],
            "locations_truncated": False,
        }
        R._merge_into(dst, src)
        self.assertEqual(len(dst["locations"]), 15)
        self.assertTrue(dst["locations_truncated"])
        self.assertTrue(dst.get("extra", {}).get("locations_truncated"))

    def test_mobsf_note_survives_merge_into_static(self):
        dst = {
            "rule_id": "MOBSF-custom_check",
            "title": "Custom Check",
            "severity": "medium",
            "confidence": "likely",
            "source": "static",
            "note": "existing static note",
        }
        src = {
            "rule_id": "MOBSF-custom_check",
            "title": "Custom Check",
            "severity": "medium",
            "confidence": "likely",
            "source": "mobsf",
            "note": "unrecognised MobSF severity 'extreme_hazard' mapped to medium",
        }
        R._merge_into(dst, src)
        self.assertIn("existing static note", dst["note"])
        self.assertIn("unrecognised MobSF severity 'extreme_hazard' mapped to medium", dst["note"])


class TestMobsfSeverityMapping(unittest.TestCase):
    def test_unknown_severity_mapped_to_medium_with_note(self):
        rep = {
            "code_analysis": {
                "findings": {
                    "unrecognised_rule": {
                        "metadata": {
                            "severity": "extreme_hazard",
                            "description": "Unusual severity description",
                        },
                        "files": {"File.java": "1,2"},
                    }
                }
            }
        }
        findings = M._normalise(rep)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "medium")
        self.assertIn("note", findings[0])
        self.assertIn("mapped to medium", findings[0]["note"])
        self.assertIn("extreme_hazard", findings[0]["note"])

    def test_known_severities_preserved_without_unmapped_note(self):
        cases = [
            ("critical", "critical"),
            ("high", "high"),
            ("warning", "medium"),
            ("medium", "medium"),
            ("low", "low"),
            ("info", "info"),
            ("good", "info"),
            ("secure", "info"),
        ]
        for raw_sev, expected in cases:
            rep = {
                "code_analysis": {
                    "findings": {
                        f"rule_{raw_sev}": {
                            "metadata": {
                                "severity": raw_sev,
                                "description": f"Finding for {raw_sev}",
                            },
                            "files": {"File.java": "10"},
                        }
                    }
                }
            }
            findings = M._normalise(rep)
            self.assertEqual(findings[0]["severity"], expected, f"Failed for raw severity {raw_sev}")
            self.assertNotIn("mapped to medium", findings[0].get("note", ""))


class TestRenderAppResult(unittest.TestCase):
    def setUp(self):
        C.load_config()
        self._orig_config = copy.deepcopy(C.CONFIG)

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._orig_config)

    def test_render_app_returns_render_result_and_properties(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()

            app_work = work / "com.test"
            app_work.mkdir()
            apk = p / "test.apk"
            apk.write_bytes(b"PK...")
            (app_work / "apk.path").write_text(str(apk))
            C.write_json(app_work / "inventory.json", {"package": "com.test", "sha256": "abc"})
            C.write_json(app_work / "static.json", {"package": "com.test", "findings": []})

            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)

                res = R.render_app(apk)
                self.assertIsInstance(res, tuple)
                self.assertEqual(res.path, res[0])
                self.assertEqual(res.findings, res[1])
                self.assertTrue(res.path.exists())
                self.assertTrue(len(res.path.read_text(encoding="utf-8")) > 0)

                rep_path, findings = R.render_app(apk)
                self.assertEqual(rep_path, res.path)
                self.assertEqual(findings, res.findings)

    def test_run_reuses_findings_without_second_load(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()

            app_work = work / "com.test"
            app_work.mkdir()
            apk = p / "test.apk"
            apk.write_bytes(b"PK...")
            (app_work / "apk.path").write_text(str(apk))
            C.write_json(app_work / "inventory.json", {"package": "com.test", "sha256": "abc"})
            C.write_json(app_work / "static.json", {"package": "com.test", "findings": []})

            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)

                with mock.patch.object(R, "load_findings", wraps=R.load_findings) as spy_lf:
                    rc = R.run([apk])
                    self.assertEqual(rc, 0)
                    self.assertEqual(spy_lf.call_count, 1)


_OPT_IN_SKIP_MARKERS = ("SECAUDIT_SMOKE", "SECAUDIT_DEVICE", "--requires-device")


def _is_test_class(node) -> bool:
    """True for a class the test runners collect: ``Test*``-named classes and
    anything deriving (directly or through a custom base) from TestCase."""
    return node.name.startswith("Test") or any(
        "TestCase" in ast.dump(base) for base in node.bases)


def _decorator_name(dec: ast.AST) -> str | None:
    """The called decorator's function name, whether it was imported directly
    (``@skip``, an ``ast.Name``) or reached through a module attribute
    (``@unittest.skip``, an ``ast.Attribute``)."""
    func = getattr(dec, "func", dec)
    return getattr(func, "attr", getattr(func, "id", None))


def _is_baseline_skip_decorator(dec: ast.AST) -> bool:
    """True for a decorator that skips a test in the baseline fast suite: an
    unconditional ``skip``, or a ``skipUnless`` gated on the smoke/device
    opt-ins.  ``skipIf`` is deliberately not treated as a baseline skip: its
    condition skips the test when it is *true*, so an opt-in marker there
    means "skip during the opt-in run", not in the baseline.  The count is
    derived statically from these decorators, so it does not depend on the
    ambient environment; runtime skip markers cannot be used instead, because
    unittest evaluates them once at module import and an outer opt-in run has
    already fixed them by the time any test executes.
    """
    name = _decorator_name(dec)
    if name == "skipUnless":
        return any(m in ast.dump(dec) for m in _OPT_IN_SKIP_MARKERS)
    return name == "skip"


def _baseline_skip_count(tests_dir: Path | None = None) -> int:
    """Count tests that skip in the baseline fast suite."""
    base_dir = Path(tests_dir) if tests_dir else (ROOT / "tests")
    count = 0
    for mod_path in sorted(base_dir.rglob("test_*.py")):
        tree = ast.parse(mod_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef) or not _is_test_class(node):
                continue
            class_skipped = any(_is_baseline_skip_decorator(dec)
                                for dec in node.decorator_list)
            for item in node.body:
                if not (isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                        and item.name.startswith("test")):
                    continue
                if class_skipped:
                    count += 1
                    continue
                for dec in item.decorator_list:
                    if _is_baseline_skip_decorator(dec):
                        count += 1
                        break
    return count


def _suite_test_counts() -> tuple[int, int, int]:
    """Return (passed, skipped, collected) for the tests/ suite.

    ``collected`` comes from the unittest loader (what actually runs);
    ``skipped`` is the baseline fast-suite skip count - opt-in smokes, the
    device test and any unconditional skip - derived from the source-level
    decorators rather than runtime markers, so an ambient ``SECAUDIT_SMOKE=1``
    run reports the same numbers.  ``passed`` is ``collected - skipped``,
    which equals the true passed count exactly when nothing fails or errors.
    """
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(ROOT / "tests"), top_level_dir=str(ROOT))

    def _flat(s):
        for t in s:
            if isinstance(t, unittest.TestSuite):
                yield from _flat(t)
            else:
                yield t

    collected = sum(1 for _ in _flat(suite))
    skipped = _baseline_skip_count()
    return collected - skipped, skipped, collected


def _shadowed_test_methods(tests_dir: Path | None = None) -> list[str]:
    """Report test methods whose definition is silently overridden.

    Two cases are reported: a name defined twice in the same class, and a
    subclass redefining a ``test*`` method that one of its (transitively
    named) bases already defines.  In both cases the loader runs only the last
    definition, leaving the earlier payload dead.  The check is per class over
    directly named bases, so helper classes, module-level functions, nested
    test files and unrelated same-named classes cannot produce false
    positives, and one shadowed method cannot cancel another out.
    """
    base_dir = Path(tests_dir) if tests_dir else (ROOT / "tests")
    classes: list[tuple[Path, ast.ClassDef]] = []
    all_classes: list[ast.ClassDef] = []
    test_names: dict[str, set[str]] = {}
    for mod_path in sorted(base_dir.rglob("test_*.py")):
        tree = ast.parse(mod_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            # Every class is registered as a potential base; only classes the
            # runners collect are checked for shadowed definitions.
            names = {item.name for item in node.body
                     if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                     and item.name.startswith("test")}
            if names:
                test_names.setdefault(node.name, set()).update(names)
            all_classes.append(node)
            if _is_test_class(node):
                classes.append((mod_path, node))

    def _defined(node: ast.ClassDef) -> list[str]:
        return [item.name for item in node.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                and item.name.startswith("test")]

    def _base_names(node: ast.ClassDef) -> set[str]:
        names = set()
        for base in node.bases:
            name = base.attr if isinstance(base, ast.Attribute) else getattr(base, "id", None)
            if name:
                names.add(name)
        return names

    # Propagate inherited names across directly named bases until a fixed
    # point, so a chain that adds no methods of its own (Grandparent ->
    # Parent -> Child) still exposes Grandparent's names to Child.  Every
    # class propagates, not only collected test classes, because the
    # intermediate link may itself be a plain fixture base.
    changed = True
    while changed:
        changed = False
        for node in all_classes:
            for base in _base_names(node):
                inherited = test_names.get(base)
                if not inherited:
                    continue
                merged = test_names.setdefault(node.name, set())
                before = len(merged)
                merged.update(inherited)
                if len(merged) > before:
                    changed = True

    duplicates: list[str] = []
    for mod_path, node in classes:
        defined = _defined(node)
        for name in sorted({n for n in defined if defined.count(n) > 1}):
            duplicates.append(f"{mod_path.relative_to(base_dir)}:{node.name}:{name}")
        inherited: set[str] = set()
        for base in _base_names(node):
            inherited |= test_names.get(base, set())
        for name in sorted(inherited.intersection(defined)):
            duplicates.append(
                f"{mod_path.relative_to(base_dir)}:{node.name}:{name} (overrides base)")
    return duplicates


class TestConfigObject(unittest.TestCase):
    """Configuration container tests for dot-path access, dict compatibility, and isolation."""

    def test_config_is_dict_subclass(self):
        cfg = C.Config({"key": "val"})
        self.assertIsInstance(cfg, dict)
        self.assertEqual(cfg["key"], "val")
        self.assertEqual(cfg.get("key"), "val")

    def test_config_get_dotted_path(self):
        cfg = C.Config({
            "report": {
                "evidence_locations": 15,
                "confidence_weights": {"confirmed": 1.0, "likely": 0.75},
            },
            "paths": {"work": "/custom/work"},
        })
        self.assertEqual(cfg.get("report.evidence_locations"), 15)
        self.assertEqual(cfg.get("report.confidence_weights.confirmed"), 1.0)
        self.assertEqual(cfg.get("paths.work"), "/custom/work")

    def test_config_get_dotted_path_default(self):
        cfg = C.Config({"report": {"evidence_locations": 15}})
        self.assertEqual(cfg.get("report.missing_key", "default_val"), "default_val")
        self.assertEqual(cfg.get("missing_section.missing_key", 42), 42)
        self.assertIsNone(cfg.get("missing_section.missing_key"))

    def test_config_get_iterable_path(self):
        cfg = C.Config({"report": {"evidence_locations": 15}})
        self.assertEqual(cfg.get(["report", "evidence_locations"]), 15)
        self.assertEqual(cfg.get(("report", "evidence_locations")), 15)
        self.assertEqual(cfg.get(["missing", "key"], "fallback"), "fallback")

    def test_config_get_none_value_returns_default(self):
        cfg = C.Config({"report": {"evidence_locations": None}})
        self.assertEqual(cfg.get("report.evidence_locations", 15), 15)

    def test_config_copy_is_independent(self):
        cfg = C.Config({"paths": {"work": "work1"}})
        copy_cfg = cfg.copy()
        copy_cfg["paths"]["work"] = "work2"
        self.assertEqual(cfg.get("paths.work"), "work1")
        self.assertEqual(copy_cfg.get("paths.work"), "work2")

    def test_as_config_utility(self):
        cfg = C.Config({"a": 1})
        self.assertIs(C.as_config(cfg), cfg)
        plain = {"b": 2}
        converted = C.as_config(plain)
        self.assertIsInstance(converted, C.Config)
        self.assertEqual(converted.get("b"), 2)
        from_none = C.as_config(None)
        self.assertIsInstance(from_none, C.Config)
        self.assertIs(from_none, C.CONFIG)

    def test_stage_run_accepts_explicit_config_instance(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "custom_work"
            reports = p / "custom_reports"
            work.mkdir()
            reports.mkdir()
            apk = p / "sample.apk"
            apk.write_bytes(b"PK...")
            app_work = work / "com.example.sample"
            app_work.mkdir()
            (app_work / "apk.path").write_text(str(apk))
            C.write_json(app_work / "inventory.json", {"package": "com.example.sample", "sha256": "123"})
            C.write_json(app_work / "static.json", {
                "package": "com.example.sample",
                "findings": [
                    {
                        "rule_id": "RULE-TEST",
                        "title": "Test Finding",
                        "severity": "high",
                        "confidence": "confirmed",
                        "locations": [{"file": f"com/example/Foo.java:{i}"} for i in range(1, 8)],
                    },
                    {
                        "rule_id": "RULE-TEST",
                        "title": "Test Finding",
                        "severity": "high",
                        "confidence": "confirmed",
                        "locations": [{"file": f"com/example/Bar.java:{i}"} for i in range(1, 8)],
                    },
                ],
            })

            explicit_cfg = C.Config({
                "paths": {"work": str(work), "reports": str(reports)},
                "report": {"evidence_locations": 7},
            })

            env_clean = {k: v for k, v in os.environ.items() if k not in ("SECAUDIT_WORK_DIR", "SECAUDIT_REPORTS_DIR")}
            with mock.patch.dict("os.environ", env_clean, clear=True):
                self.assertEqual(C.work_dir(cfg=explicit_cfg), work)
                self.assertEqual(C.reports_dir(cfg=explicit_cfg), reports)

                rc = R.run([apk], cfg=explicit_cfg)
                self.assertEqual(rc, 0)
                report_file = reports / "com.example.sample-report.md"
                self.assertTrue(report_file.exists())
                findings = R.load_findings(app_work.name, cfg=explicit_cfg)
                self.assertEqual(len(findings[0]["locations"]), 7)
                self.assertTrue(findings[0].get("locations_truncated"))

    def test_load_config_preserves_caller_mutations_and_returns_config(self):
        orig_config = copy.deepcopy(dict(C.CONFIG))
        try:
            C.CONFIG["caller_custom_key"] = "caller_custom_val"
            with mock.patch("lib.preflight.run", return_value=0):
                A.main(["preflight"])
            self.assertEqual(C.CONFIG.get("caller_custom_key"), "caller_custom_val")
        finally:
            C.CONFIG.clear()
            C.CONFIG.update(orig_config)

    def test_module_helpers_honor_explicit_config(self):
        from lib import device as D, frida_setup as FS, osv, zap as Z

        custom_cfg = C.Config({
            "device": {"install_flags": "-g -r -d"},
            "frida": {"checksums": {"custom-asset.xz": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}},
            "zap": {"mode": "protect", "port": 9999, "host": "192.168.1.100", "api_key_env": "CUSTOM_ZAP_KEY_ENV"},
            "sca": {"osv": {"enabled": False}},
        })

        # device install flags
        self.assertEqual(D.install_flags(cfg=custom_cfg), ["-g", "-r", "-d"])

        # frida setup checksums
        self.assertEqual(
            FS._configured_sha256("custom-asset.xz", cfg=custom_cfg),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )

        # zap url and mode
        self.assertEqual(Z._configured_mode(cfg=custom_cfg), "protect")
        self.assertEqual(Z._url("/version", cfg=custom_cfg), "http://192.168.1.100:9999/JSON/version")

        # osv query batch accepts custom config
        self.assertEqual(osv.query_batch([], cfg=custom_cfg), [])

    def test_doc_test_counts_match_suite(self):
        readme = (ROOT / "audit" / "README.md").read_text(encoding="utf-8")
        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")

        # The documented counts are measured from the real suite at test time
        # (never hand-maintained); the baseline skip count is derived from
        # source, so the numbers stay stable under any pytest invocation.
        passed, skipped, _collected = _suite_test_counts()
        self.assertIn(f"{passed} passed, {skipped} skipped", readme)
        self.assertTrue(re.search(rf"{passed} passed,\s+{skipped} skipped", agents))
        self.assertIn("rule corpus verification", agents)
        self.assertIn("suite test coverage", agents)

    def test_no_test_method_is_shadowed(self):
        # A duplicate method name in one class silently overrides the other;
        # this runs outside the doc test so the failure names the culprit.
        self.assertEqual(_shadowed_test_methods(), [])


class TestSuiteMetadataHelpers(unittest.TestCase):
    """Unit tests for the count/shadow helpers behind the doc-count test."""

    def _write(self, root: Path, name: str, src: str) -> None:
        (root / name).write_text(src, encoding="utf-8")

    def test_baseline_skip_count_counts_opt_in_and_unconditional(self):
        import textwrap

        src = textwrap.dedent('''
            import unittest


            class TestPlain(unittest.TestCase):
                def test_runs(self):
                    pass

                @unittest.skip("not ready")
                def test_unconditional(self):
                    pass

                @unittest.skipUnless(os.environ.get("SECAUDIT_SMOKE") == "1", "smoke only")
                def test_smoke(self):
                    pass


            @unittest.skipUnless(os.environ.get("SECAUDIT_DEVICE") == "1", "device only")
            class TestDeviceClass(unittest.TestCase):
                def test_a(self):
                    pass

                def test_b(self):
                    pass
            ''')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, "test_synth.py", src)
            # unconditional: 1, smoke method: 1, device-gated class: 2
            self.assertEqual(_baseline_skip_count(root), 4)

    def test_baseline_skip_count_inspects_test_named_classes_without_testcase_base(self):
        import textwrap

        src = textwrap.dedent('''
            class TestCustomBase(object):
                def test_one(self):
                    pass
            ''')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, "test_synth.py", src)
            self.assertEqual(_baseline_skip_count(root), 0)

    def test_shadowed_test_methods_detects_duplicates_and_overrides(self):
        import textwrap

        base_src = textwrap.dedent('''
            import unittest


            class BaseFixture(unittest.TestCase):
                def test_one(self):
                    pass
            ''')
        child_src = textwrap.dedent('''
            import unittest


            class TestChild(BaseFixture):
                def test_two(self):
                    pass

                def test_two(self):
                    pass

                def test_one(self):
                    pass


            class TestClean(unittest.TestCase):
                def test_ok(self):
                    pass
            ''')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, "test_base.py", base_src)
            self._write(root, "test_child.py", child_src)
            found = _shadowed_test_methods(root)
        self.assertIn("test_child.py:TestChild:test_two", found)
        self.assertIn("test_child.py:TestChild:test_one (overrides base)", found)
        self.assertNotIn("test_base.py:BaseFixture:test_one", found)

    def test_baseline_skip_count_counts_directly_imported_decorators(self):
        import textwrap

        src = textwrap.dedent('''
            from unittest import skip, skipUnless


            class TestDirectImports(unittest.TestCase):
                @skipUnless(os.environ.get("SECAUDIT_SMOKE") == "1", "smoke only")
                def test_smoke(self):
                    pass

                @skip("not ready")
                def test_unconditional(self):
                    pass
            ''')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, "test_synth.py", src)
            self.assertEqual(_baseline_skip_count(root), 2)

    def test_baseline_skip_count_ignores_skip_if_opt_in_markers(self):
        # skipIf(condition) skips when the condition is TRUE: an opt-in marker
        # there means "skip during the opt-in run", so it is not a baseline
        # skip and must not be counted.
        import textwrap

        src = textwrap.dedent('''
            import unittest


            class TestSmokeExcluded(unittest.TestCase):
                @unittest.skipIf(os.environ.get("SECAUDIT_SMOKE") == "1", "fast suite only")
                def test_fast_only(self):
                    pass
            ''')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, "test_synth.py", src)
            self.assertEqual(_baseline_skip_count(root), 0)

    def test_shadowed_test_methods_resolves_transitive_bases(self):
        import textwrap

        grandparent = textwrap.dedent('''
            import unittest


            class Grandparent(unittest.TestCase):
                def test_shared(self):
                    pass
            ''')
        middle = textwrap.dedent('''
            import unittest


            class Parent(Grandparent):
                def test_own(self):
                    pass
            ''')
        child = textwrap.dedent('''
            import unittest


            class TestChild(Parent):
                def test_own(self):
                    pass

                def test_shared(self):
                    pass
            ''')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, "test_grandparent.py", grandparent)
            self._write(root, "test_middle.py", middle)
            self._write(root, "test_child.py", child)
            found = _shadowed_test_methods(root)
        self.assertIn("test_child.py:TestChild:test_shared (overrides base)", found)

    def test_shadowed_test_methods_ignores_helper_and_mock_classes(self):
        import textwrap

        src = textwrap.dedent('''
            import unittest


            class TestReal(unittest.TestCase):
                def test_ok(self):
                    pass


            class FakeBackend:
                def test_one(self):
                    pass

                def test_one(self):
                    pass
            ''')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, "test_synth.py", src)
            self.assertEqual(_shadowed_test_methods(root), [])


class TestRuleCorpusEnforcement(unittest.TestCase):
    """Enforcement of positive and negative corpus samples for detection rules."""

    def _load_corpus_checker(self):
        import importlib.util
        script_path = ROOT / "scripts" / "check_rule_corpus.py"
        spec = importlib.util.spec_from_file_location("check_rule_corpus", script_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_check_corpus_passes_on_current_rules(self):
        mod = self._load_corpus_checker()
        code, errors = mod.check_corpus(strict=False)
        self.assertEqual(code, 0, f"check_corpus failed: {errors}")
        self.assertEqual(errors, [])

    def test_check_corpus_strict_passes_with_burndown_and_prints_list(self):
        mod = self._load_corpus_checker()
        code, errors = mod.check_corpus(strict=True)
        self.assertEqual(code, 0, f"strict check_corpus failed: {errors}")
        self.assertEqual(errors, [])
        self.assertEqual(len(mod.LEGACY_UNSAMPLED_RULES), 0)
        self.assertTrue(mod.LEGACY_UNSAMPLED_RULES.isdisjoint(TestRuleCorpus.CORPUS.keys()))
        code_nb, errors_nb = mod.check_corpus(strict=True, no_burndown=True)
        self.assertEqual(code_nb, 0, f"no-burndown check_corpus failed: {errors_nb}")
        self.assertEqual(errors_nb, [])

        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = mod.main(["--strict"])
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn(f"code {len(RC.RULES)}/{len(RC.RULES)} = 100.0%", text)
        self.assertIn(f"native {len(RC.NATIVE_RULES)}/{len(RC.NATIVE_RULES)} = 100.0%", text)
        self.assertIn(f"smali {len(RC.SMALI_RULES)}/{len(RC.SMALI_RULES)} = 100.0%", text)
        self.assertIn(f"manifest {len(RM.MANIFEST_RULES)}/{len(RM.MANIFEST_RULES)} = 100.0%", text)
        self.assertIn("Burn-down list", text)
        self.assertIn("grandfathered max", text)
        for rid in mod.LEGACY_UNSAMPLED_RULES:
            self.assertIn(rid, text)

    def test_check_corpus_strict_fails_when_burndown_exceeds_ceiling_or_floor(self):
        mod = self._load_corpus_checker()
        patched = dict(TestRuleCorpus.CORPUS)
        patched.pop("WEB-SSL-ERROR")
        with mock.patch.object(TestRuleCorpus, "CORPUS", patched):
            code_ceil, err_ceil = mod.check_corpus(
                strict=True, burndown=(0, 60.0, {"WEB-SSL-ERROR": "pending"})
            )
            self.assertEqual(code_ceil, 1)
            self.assertTrue(any("exceeding ratchet ceiling" in e for e in err_ceil))

            code_floor, err_floor = mod.check_corpus(
                strict=True, burndown=(1, 100.0, {"WEB-SSL-ERROR": "pending"})
            )
            self.assertEqual(code_floor, 1)
            self.assertTrue(any("below required floor" in e for e in err_floor))

    def test_check_corpus_rejects_stale_or_unknown_burndown_entries(self):
        mod = self._load_corpus_checker()
        max_gf, min_pct, gf = mod.load_burndown()
        stale = dict(gf)
        stale["WEB-SSL-ERROR"] = "already sampled"
        code_stale, err_stale = mod.check_corpus(
            strict=False, burndown=(max_gf + 1, min_pct, stale)
        )
        self.assertEqual(code_stale, 1)
        self.assertTrue(any("Stale burn-down" in e and "WEB-SSL-ERROR" in e for e in err_stale))

        unknown = dict(gf)
        unknown["NONEXISTENT-RULE-999"] = "typo"
        code_unk, err_unk = mod.check_corpus(
            strict=False, burndown=(max_gf + 1, min_pct, unknown)
        )
        self.assertEqual(code_unk, 1)
        self.assertTrue(any("unknown rule" in e and "NONEXISTENT-RULE-999" in e for e in err_unk))

    def test_check_corpus_no_burndown_requires_full_coverage(self):
        mod = self._load_corpus_checker()
        dummy_rule = {
            "id": "DUMMY-NO-BURNDOWN-RULE",
            "title": "Dummy rule",
            "severity": "medium",
            "masvs": "MASVS-STORAGE-1",
            "confidence": "likely",
            "regex": r"dummy_no_burndown",
            "note": "A note",
        }
        orig_rules = list(RC.RULES)
        try:
            RC.RULES.append(dummy_rule)
            with mock.patch.object(mod, "load_burndown", side_effect=AssertionError("must not read burndown")):
                code, errors = mod.check_corpus(strict=True, no_burndown=True)
                self.assertEqual(code, 1)
                self.assertTrue(any("No-burndown mode" in e and "DUMMY-NO-BURNDOWN-RULE" in e for e in errors))

                err = io.StringIO()
                with mock.patch("sys.stderr", err):
                    rc = mod.main(["--no-burndown"])
                self.assertEqual(rc, 1)
                self.assertIn("DUMMY-NO-BURNDOWN-RULE", err.getvalue())
        finally:
            RC.RULES = orig_rules

    def test_load_burndown_rejects_invalid_or_missing_configs(self):
        mod = self._load_corpus_checker()
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            missing = td_path / "missing.json"
            with self.assertRaisesRegex(ValueError, "unreadable burn-down config"):
                mod.load_burndown(missing)

            bad_json = td_path / "bad.json"
            bad_json.write_text("{not json", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid JSON"):
                mod.load_burndown(bad_json)

            missing_key = td_path / "missing_key.json"
            missing_key.write_text('{"max_grandfathered": 10}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "missing required key"):
                mod.load_burndown(missing_key)

            bad_type = td_path / "bad_type.json"
            bad_type.write_text(
                '{"max_grandfathered": 10, "min_coverage_pct": 60.0, "grandfathered": {"R1": 123}}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "must be a string, got int"):
                mod.load_burndown(bad_type)

            bad_reason = td_path / "bad_reason.json"
            bad_reason.write_text(
                '{"max_grandfathered": 10, "min_coverage_pct": 60.0, "grandfathered": {"R1": ""}}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "non-empty reason"):
                mod.load_burndown(bad_reason)

    def test_check_corpus_fails_on_new_unsampled_rule(self):
        mod = self._load_corpus_checker()

        dummy_rule = {
            "id": "DUMMY-NEW-UNSAMPLED-RULE",
            "title": "Dummy rule without sample",
            "severity": "medium",
            "masvs": "MASVS-STORAGE-1",
            "confidence": "likely",
            "regex": r"dummy_test_pattern",
            "note": "A note",
        }
        orig_rules = list(RC.RULES)
        try:
            RC.RULES.append(dummy_rule)
            code, errors = mod.check_corpus(strict=False)
            self.assertEqual(code, 1)
            self.assertTrue(any("DUMMY-NEW-UNSAMPLED-RULE" in err for err in errors))
        finally:
            RC.RULES = orig_rules

    def test_check_corpus_detects_empty_positives_or_negatives(self):
        mod = self._load_corpus_checker()

        orig_corpus = dict(TestRuleCorpus.CORPUS)
        try:
            TestRuleCorpus.CORPUS["WEB-SSL-ERROR"] = ([], ["negative sample"])
            code, errors = mod.check_corpus(strict=False)
            self.assertEqual(code, 1)
            self.assertTrue(any("0 positive samples" in err for err in errors))
        finally:
            TestRuleCorpus.CORPUS.clear()
            TestRuleCorpus.CORPUS.update(orig_corpus)

    def test_check_corpus_fails_on_missing_native_smali_or_manifest_rule(self):
        mod = self._load_corpus_checker()

        with mock.patch.object(
            RC,
            "NATIVE_RULES",
            list(RC.NATIVE_RULES) + [{"id": "DUMMY-NATIVE-RULE", "title": "Dummy"}],
        ):
            for strict, no_bd in ((False, False), (True, False), (True, True)):
                code, errors = mod.check_corpus(strict=strict, no_burndown=no_bd)
                self.assertEqual(code, 1)
                self.assertTrue(
                    any("New native rule(s)" in err and "DUMMY-NATIVE-RULE" in err for err in errors),
                    errors,
                )

        with mock.patch.object(
            RC,
            "SMALI_RULES",
            list(RC.SMALI_RULES) + [{"id": "DUMMY-SMALI-RULE", "title": "Dummy"}],
        ):
            code, errors = mod.check_corpus(strict=True)
            self.assertEqual(code, 1)
            self.assertTrue(
                any("New smali rule(s)" in err and "DUMMY-SMALI-RULE" in err for err in errors),
                errors,
            )

        with mock.patch.dict(
            RM.MANIFEST_RULES,
            {"DUMMY-MANIFEST-RULE": {"id": "DUMMY-MANIFEST-RULE", "title": "Dummy"}},
        ):
            code, errors = mod.check_corpus(strict=True)
            self.assertEqual(code, 1)
            self.assertTrue(
                any("New manifest rule(s)" in err and "DUMMY-MANIFEST-RULE" in err for err in errors),
                errors,
            )

    def test_check_corpus_detects_unknown_or_malformed_extended_corpus_entries(self):
        mod = self._load_corpus_checker()
        from tests.test_rule_corpus import (
            TestManifestRuleCorpus,
            TestNativeRuleCorpus,
            TestSmaliRuleCorpus,
        )

        surfaces = (
            ("code", "rules_code.RULES", TestRuleCorpus.CORPUS),
            ("native", "rules_code.NATIVE_RULES", TestNativeRuleCorpus.CORPUS),
            ("smali", "rules_code.SMALI_RULES", TestSmaliRuleCorpus.CORPUS),
            ("manifest", "rules_manifest.MANIFEST_RULES", TestManifestRuleCorpus.CORPUS),
        )
        for surface, source_label, corpus in surfaces:
            sample_key = next(iter(corpus))
            with mock.patch.dict(
                corpus,
                {
                    sample_key: (corpus[sample_key][0], []),
                    "NONEXISTENT-EXTENDED-999": (["pos"], ["neg"]),
                },
            ):
                code, errors = mod.check_corpus(strict=False)
                self.assertEqual(code, 1, surface)
                self.assertTrue(
                    any("0 negative samples" in err and f"({surface})" in err for err in errors),
                    errors,
                )
                self.assertTrue(
                    any(
                        "NONEXISTENT-EXTENDED-999" in err and source_label in err
                        for err in errors
                    ),
                    errors,
                )

    def test_surface_stats_computes_counts_and_zero_rule_edge_case(self):
        mod = self._load_corpus_checker()
        stats = mod._surface_stats([
            ("code", "SRC", {"A", "B", "C"}, {"A": (["p"], ["n"]), "Z": (["p"], ["n"])}),
            ("empty", "SRC", set(), {}),
        ])
        self.assertEqual(stats[0][0], "code")
        self.assertEqual(stats[0][1], 1)
        self.assertEqual(stats[0][2], 3)
        self.assertAlmostEqual(stats[0][3], 100.0 / 3.0)
        self.assertEqual(stats[1], ("empty", 0, 0, 0.0))

    def test_check_corpus_cli_strict_exits_zero_and_reports_all_surfaces(self):
        from tests.test_rule_corpus import (
            TestManifestRuleCorpus,
            TestNativeRuleCorpus,
            TestSmaliRuleCorpus,
        )

        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "check_rule_corpus.py"), "--strict"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        expected_surfaces = (
            ("code", {r["id"] for r in RC.RULES}, TestRuleCorpus.CORPUS),
            ("native", {r["id"] for r in RC.NATIVE_RULES}, TestNativeRuleCorpus.CORPUS),
            ("smali", {r["id"] for r in RC.SMALI_RULES}, TestSmaliRuleCorpus.CORPUS),
            ("manifest", set(RM.MANIFEST_RULES.keys()), TestManifestRuleCorpus.CORPUS),
        )
        for name, rule_ids, corpus in expected_surfaces:
            total = len(rule_ids)
            sampled = len(rule_ids & corpus.keys())
            pct = (sampled / total * 100.0) if total else 0.0
            self.assertIn(f"{name} {sampled}/{total} = {pct:.1f}%", result.stdout)
        self.assertIn("Burn-down list", result.stdout)


class TestDetectionBreadthPhase4(unittest.TestCase):
    """Detection breadth regression suite."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_native_library_scans(self):
        """Verify native binary scanning detects cryptographic primitives and controls."""
        findings = S.scan_native(ROOT / "audit" / "fixtures" / "jni")
        by_id = {f.rule_id: f for f in findings}
        self.assertIn("NATIVE-CRYPTO-ECB", by_id)
        self.assertIn("NATIVE-CRYPTO-WEAK", by_id)
        self.assertIn("NATIVE-CRYPTO-STATIC-IV", by_id)
        self.assertIn("NATIVE-CLEARTEXT-IP", by_id)
        self.assertIn("NATIVE-CERT-PINNING", by_id)
        self.assertIn("NATIVE-KEYSTORE", by_id)
        self.assertEqual(by_id["NATIVE-CERT-PINNING"].severity, "info")
        self.assertTrue(by_id["NATIVE-CERT-PINNING"].positive)
        self.assertEqual(by_id["NATIVE-KEYSTORE"].severity, "info")
        self.assertFalse(by_id["NATIVE-KEYSTORE"].positive)

    def test_signing_scheme_detection(self):
        """Verify signature scheme detection on v1 only versus modern schemes."""
        f_v1 = S._signing_scheme_finding({"cert": {"v1_only": True, "schemes": ["v1"]}})
        self.assertIsNotNone(f_v1)
        self.assertEqual(f_v1.rule_id, "MANIFEST-V1-ONLY-SIGNING")
        self.assertEqual(f_v1.severity, "medium")
        self.assertFalse(f_v1.positive)

        f_v2 = S._signing_scheme_finding({"cert": {"v1_only": False, "schemes": ["v1", "v2", "v3"]}})
        self.assertIsNotNone(f_v2)
        self.assertEqual(f_v2.rule_id, "MANIFEST-SIGNING-MODERN")
        self.assertEqual(f_v2.severity, "info")
        self.assertTrue(f_v2.positive)
        self.assertIn("modern signature schemes", f_v2.evidence)

    def test_app_link_autoverify_detection(self):
        """Verify app link auto-verify detection on unverified web intent filters."""
        manifest_info = {
            "package": "com.example.test",
            "custom_perms": [],
            "components": [
                {
                    "name": "com.example.test.MainActivity",
                    "tag": "activity",
                    "intent_filters": [
                        {
                            "auto_verify": False,
                            "schemes": [("https", "example.com")],
                        }
                    ],
                }
            ],
            "application_tags": {},
            "network_security_config": None,
        }
        findings = S.manifest_findings(manifest_info, [], None)
        by_id = {f.rule_id: f for f in findings}
        self.assertIn("MANIFEST-AUTOVERIFY", by_id)
        self.assertEqual(by_id["MANIFEST-AUTOVERIFY"].severity, "info")
        self.assertEqual(by_id["MANIFEST-AUTOVERIFY"].confidence, "likely")

    def test_backup_rules_parsing(self):
        """Verify backup extraction rules XML parsing and annotation."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            (xml_dir / "backup_rules.xml").write_text(
                '<full-backup-content><include domain="file" path="."/>'
                '<exclude domain="sharedpref" path="secret.xml"/></full-backup-content>'
            )
            finding = S._backup_rules_finding(root, {"flags": {"fullBackupContent": "@xml/backup_rules"}})
            self.assertIsNotNone(finding)
            self.assertEqual(finding.rule_id, "MANIFEST-BACKUP-RULES")
            self.assertIn("file:.", finding.evidence)
            self.assertIn("sharedpref:secret.xml", finding.evidence)

    def test_shared_user_id_and_install_packages(self):
        """Verify shared user identifier and package install permission detections."""
        manifest_info = {
            "package": "com.example.test",
            "shared_user_id": "android.uid.shared",
            "uses_permissions": ["android.permission.REQUEST_INSTALL_PACKAGES"],
            "custom_perms": [],
            "components": [],
            "application_tags": {},
            "network_security_config": None,
        }
        findings = S.manifest_findings(manifest_info, [], None)
        by_id = {f.rule_id: f for f in findings}
        self.assertIn("MANIFEST-SHARED-USER-ID", by_id)
        self.assertEqual(by_id["MANIFEST-SHARED-USER-ID"].severity, "medium")
        self.assertIn("MANIFEST-INSTALL-PACKAGES", by_id)
        self.assertEqual(by_id["MANIFEST-INSTALL-PACKAGES"].severity, "medium")

    def test_pin_strength_evaluation(self):
        """Verify pinning strength rules for weak digest and missing expiration."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            (xml_dir / "network_security_config.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<network-security-config>\n'
                '    <domain-config>\n'
                '        <domain includeSubdomains="true">api.example.com</domain>\n'
                '        <pin-set>\n'
                '            <pin digest="SHA-1">47DEQpj8HBSa+/TImW+5JCeuQeR=</pin>\n'
                '        </pin-set>\n'
                '    </domain-config>\n'
                '</network-security-config>'
            )
            net_issues = S._netcfg_findings(root)
            manifest_info = {
                "package": "com.example.test",
                "custom_perms": [],
                "components": [],
                "application_tags": {},
                "network_security_config": "@xml/network_security_config",
            }
            findings = S.manifest_findings(manifest_info, net_issues, None)
            by_id = {f.rule_id: f for f in findings}
            self.assertIn("NET-PIN-STRENGTH", by_id)
            self.assertIn("uses weak SHA-1 digest", by_id["NET-PIN-STRENGTH"].evidence)
            self.assertIn("missing backup pin", by_id["NET-PIN-STRENGTH"].evidence)
            self.assertIn("lacks expiration date", by_id["NET-PIN-STRENGTH"].evidence)

    def test_dynamic_breadth_and_unpin_okhttp(self):
        """Verify dynamic event mappings and okhttp unpinning events."""
        events = [
            {"hook": "ssl", "data": {"event": "unpin_okhttp", "host": "example.com"}},
            {"hook": "ssl", "data": {"event": "pinning_active", "host": "example.com"}},
            {"hook": "webview", "data": {"event": "shouldOverrideUrlLoading", "action": "intent_redirect", "url": "intent://test"}},
            {"hook": "webview", "data": {"event": "WebSettings.setJavaScriptEnabled", "value": True}},
            {"hook": "webview", "data": {"event": "WebView.loadUrl", "url": "https://example.com"}},
            {"hook": "ipc", "data": {"event": "PendingIntent.getActivity", "flags": 0, "mutable": True}},
            {"hook": "ipc", "data": {"event": "ContentResolver.query", "uri": "content://test"}},
            {"hook": "root", "data": {"event": "RootBeer.isRooted", "result": True}},
        ]
        cfg_unmatched = {"dynamic": {"surface_unmatched_events": True}}
        dyn_findings = {f["rule_id"]: f for f in D._collect_keys(events, cfg=cfg_unmatched)["findings"]}
        self.assertIn("DYN-SSL-UNPIN", dyn_findings)
        self.assertEqual(dyn_findings["DYN-SSL-UNPIN"]["severity"], "high")
        self.assertIn("DYN-SSL-PINNING-ACTIVE", dyn_findings)
        self.assertEqual(dyn_findings["DYN-SSL-PINNING-ACTIVE"]["severity"], "info")
        self.assertIn("DYN-WEB-INTENT-REDIRECT", dyn_findings)
        self.assertIn("DYN-WEBVIEW-SETTINGS", dyn_findings)
        self.assertIn("DYN-WEBVIEW-LOAD", dyn_findings)
        self.assertIn("DYN-IPC-PENDING", dyn_findings)
        self.assertIn("DYN-CONTENT-RESOLVER", dyn_findings)
        self.assertIn("DYN-DETECTOR-VERDICT", dyn_findings)

        # Verify extended MASTG runtime collectors and backfill guidance
        ext_events = [
            {"hook": "privacy", "data": {"event": "device_lock_check", "method": "isDeviceSecure", "secure": True}},
            {"hook": "root", "data": {"event": "debugger_check", "method": "isDebuggerConnected", "detected": True}},
            {"hook": "root", "data": {"event": "emulator_probe", "method": "fopen", "symbol": "fopen", "path": "/dev/qemu_pipe"}},
            {"hook": "root", "data": {"event": "enforced_update_api", "cls": "com.google.android.play.core.appupdate.AppUpdateManagerFactory", "method": "create"}},
            {"hook": "logs", "data": {"event": "strictmode_policy", "method": "setThreadPolicy"}},
        ]
        ext_dyn = {f["rule_id"]: f for f in D._collect_keys(ext_events)["findings"]}
        for rid in (
            "DYN-CRYPTO-DEVICE-LOCK",
            "DYN-RES-DEBUGGER-DETECT",
            "DYN-RES-EMULATOR-DETECT",
            "DYN-CODE-ENFORCED-UPDATE",
            "DYN-RES-STRICTMODE",
        ):
            self.assertIn(rid, ext_dyn)
            backfilled = R._backfill_metadata(dict(ext_dyn[rid]))
            self.assertTrue(backfilled.get("remediation"), rid)
            self.assertTrue(backfilled.get("verify"), rid)

    def test_granular_backup_layout_xml_sensitive_flag_secure_and_applink_mismatch(self):
        """Verify granular allowBackup exclusions, layout XML hygiene, sensitive FLAG_SECURE, and App Link mismatches."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xml_dir = root / "res" / "xml"
            layout_dir = root / "res" / "layout"
            src_dir = root / "jadx" / "sources" / "com" / "example"
            xml_dir.mkdir(parents=True)
            layout_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)

            # 1. Unrestricted backup XML (0 excludes, targetSdk=34 without dataExtractionRules)
            (xml_dir / "empty_backup.xml").write_text('<full-backup-content><include domain="file" path="."/></full-backup-content>')
            unhardened_mf = {"flags": {"allowBackup": "true", "fullBackupContent": "@xml/empty_backup"}, "sdk": {"targetSdkVersion": "34"}}
            unhardened = S._backup_rules_finding(root, unhardened_mf)
            self.assertIsNotNone(unhardened)
            self.assertEqual(unhardened.severity, "medium")
            self.assertFalse(unhardened.positive)
            self.assertEqual(unhardened.extra["backup_hardening"], "unrestricted")

            # Hardened backup XML with dataExtractionRules & exclude rules
            (xml_dir / "hard_backup.xml").write_text('<full-backup-content><exclude domain="sharedpref" path="tokens.xml"/></full-backup-content>')
            (xml_dir / "hard_extract.xml").write_text('<data-extraction-rules><cloud-backup><exclude domain="database" path="app.db"/></cloud-backup></data-extraction-rules>')
            hardened_mf = {
                "flags": {"allowBackup": "true", "fullBackupContent": "@xml/hard_backup", "dataExtractionRules": "@xml/hard_extract"},
                "sdk": {"targetSdkVersion": "34"},
            }
            hardened = S._backup_rules_finding(root, hardened_mf)
            self.assertIsNotNone(hardened)
            self.assertEqual(hardened.severity, "info")
            self.assertTrue(hardened.positive)
            self.assertEqual(hardened.extra["backup_hardening"], "hardened")

            # 2. Layout XML scan (tapjacking, keyboard cache, autofill)
            (layout_dir / "activity_login.xml").write_text(
                '<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android" android:filterTouchesWhenObscured="false">\n'
                '  <EditText android:id="@+id/et_otp" android:inputType="number"/>\n'
                '  <EditText android:id="@+id/etPassword" android:inputType="textPassword" android:autofillHints="password" android:importantForAutofill="no"/>\n'
                '  <EditText android:id="@+id/et_pin" android:inputType="textNoSuggestions" android:importantForAutofill="no"/>\n'
                '</LinearLayout>\n'
            )
            res_findings = {f.rule_id: f for f in S.scan_resources(root)}
            self.assertIn("PLAT-TAPJACKING-DISABLED", res_findings)
            self.assertIn("PLAT-KEYBOARD-CACHE", res_findings)
            self.assertIn("PLAT-KEYBOARD-CACHE-DISABLED", res_findings)
            self.assertIn("AUTH-CREDENTIAL-AUTOFILL", res_findings)
            self.assertIn("AUTH-AUTOFILL-BLOCKED", res_findings)

            # 3. ClearFlags does not satisfy _has_flag_secure, and unprotected sensitive activity is still reported
            (src_dir / "MainActivity.java").write_text("package com.example;\nclass MainActivity { void onCreate() { getWindow().setFlags(8192, 8192); } }\n")
            (src_dir / "LoginActivity.java").write_text("package com.example;\nclass LoginActivity { void onCreate() { getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE); } }\n")
            self.assertFalse(S._has_flag_secure(src_dir / "LoginActivity.java"))
            mf_sens = {
                "package_attr": "com.example",
                "custom_perms": [],
                "flags": {},
                "sdk": {"targetSdkVersion": "34"},
                "components": [
                    {"tag": "activity", "name": ".MainActivity", "intent_filters": []},
                    {"tag": "activity", "name": ".LoginActivity", "intent_filters": []},
                    {
                        "tag": "activity",
                        "name": ".DeepActivity",
                        "intent_filters": [
                            {"auto_verify": True, "schemes": [("http", "app.example.com")]},
                            {"auto_verify": True, "schemes": [("https", "*")]},
                        ],
                    },
                ],
            }
            mf_out = {f.rule_id: f for f in S.manifest_findings(mf_sens, [], root / "jadx" / "sources")}
            self.assertIn("MANIFEST-FLAG-SECURE", mf_out)
            self.assertEqual(mf_out["MANIFEST-FLAG-SECURE"].extra["sensitive_activities"], [".LoginActivity"])
            self.assertIn("MANIFEST-APPLINK-MISMATCH", mf_out)
            self.assertIn("cleartext http://", mf_out["MANIFEST-APPLINK-MISMATCH"].evidence)
            self.assertIn("wildcard host", mf_out["MANIFEST-APPLINK-MISMATCH"].evidence)

    def test_dynamic_surface_unmatched_events_disabled_by_default(self):
        """Verify unmatched dynamic events remain unmapped when feature flag is disabled."""
        events = [
            {"hook": "webview", "data": {"event": "WebSettings.setJavaScriptEnabled", "value": True}},
            {"hook": "webview", "data": {"event": "WebView.loadUrl", "url": "https://example.com"}},
            {"hook": "ipc", "data": {"event": "PendingIntent.getActivity", "flags": 0, "mutable": True}},
            {"hook": "ipc", "data": {"event": "ContentResolver.query", "uri": "content://test"}},
            {"hook": "root", "data": {"event": "RootBeer.isRooted", "result": True}},
        ]
        dyn_findings = {f["rule_id"]: f for f in D._collect_keys(events)["findings"]}
        self.assertNotIn("DYN-WEBVIEW-SETTINGS", dyn_findings)
        self.assertNotIn("DYN-WEBVIEW-LOAD", dyn_findings)
        self.assertNotIn("DYN-IPC-PENDING", dyn_findings)
        self.assertNotIn("DYN-CONTENT-RESOLVER", dyn_findings)
        self.assertNotIn("DYN-DETECTOR-VERDICT", dyn_findings)

    def test_native_regex_fixes(self):
        """Verify native cipher and cleartext regex detection patterns."""
        rule_map = {r["id"]: r for r in RC.NATIVE_RULES}
        ip_rule = rule_map["NATIVE-CLEARTEXT-IP"]
        self.assertEqual(ip_rule.get("confidence"), "potential")
        self.assertRegex("http://10.0.0.5/api", ip_rule["regex"])
        self.assertRegex("http://192.168.0.1/status", ip_rule["regex"])
        self.assertNotRegex("http://127.0.0.1/local", ip_rule["regex"])
        self.assertNotRegex("http://10.0.2.2/emu", ip_rule["regex"])

        weak_rule = rule_map["NATIVE-CRYPTO-WEAK"]
        self.assertRegex("EVP_des_cbc", weak_rule["regex"])
        self.assertRegex("EVP_des_ede3_cbc", weak_rule["regex"])

    def test_timing_compare_cwe(self):
        """Verify constant-time digest comparison assigns correct CWE."""
        rule_map = {r["id"]: r for r in RC.RULES}
        self.assertEqual(rule_map["CRYPTO-TIMING-COMPARE"].get("cwe"), "CWE-208")

    def test_pending_intent_builder_and_immutable(self):
        """Verify pending intent builder does not merge into mutable alias."""
        self.assertNotIn("ipc-pending-builder", R.DEDUPE_ALIASES)
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "Safe.java").write_text(
                'public void test() {\n'
                '    PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE | flags);\n'
                '}'
            )
            findings = [f.rule_id for f in S.scan_code(src)]
            self.assertNotIn("IPC-PENDING-BUILDER", findings)
            self.assertNotIn("IPC-PENDING-MUTABLE", findings)

    def test_sqlcipher_suppression(self):
        """Verify plaintext database alert stays silent when SQLCipher is imported."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "Encrypted.java").write_text(
                'import net.sqlcipher.database.SQLiteDatabase;\n'
                'public class Encrypted {\n'
                '    public void run() {\n'
                '        SQLiteDatabase.loadLibs(context);\n'
                '        SQLiteDatabase db = openOrCreateDatabase("user_credentials.db", MODE_PRIVATE, null);\n'
                '    }\n'
                '}'
            )
            findings = [f.rule_id for f in S.scan_code(src)]
            self.assertNotIn("STORE-PLAINTEXT-DB", findings)
            self.assertIn("STORE-ENCRYPTED-DB", findings)

    def test_dynamic_ssl_pinning_active_empty_pinner_suppressed(self):
        """Verify empty certificate pinner does not emit active pinning."""
        events_empty = [
            {"hook": "ssl", "data": {"event": "pinning_active", "host": "example.com", "pins_count": 0}}
        ]
        res_empty = D._collect_keys(events_empty)["findings"]
        self.assertNotIn("DYN-SSL-PINNING-ACTIVE", [f["rule_id"] for f in res_empty])

        events_active = [
            {"hook": "ssl", "data": {"event": "pinning_active", "host": "example.com", "pins_count": 2}}
        ]
        res_active = D._collect_keys(events_active)["findings"]
        self.assertIn("DYN-SSL-PINNING-ACTIVE", [f["rule_id"] for f in res_active])

    def test_dynamic_js_bridge_methods(self):
        """Verify JavaScript interface method names are exposed in dynamic finding."""
        events = [
            {
                "hook": "webview",
                "data": {
                    "event": "addJavascriptInterface",
                    "bridge": "NativeHost",
                    "class": "com.example.Host",
                    "methods": ["login", "getToken"]
                }
            }
        ]
        findings = D._collect_keys(events)["findings"]
        by_id = {f["rule_id"]: f for f in findings}
        self.assertIn("DYN-WEBVIEW-BRIDGE", by_id)
        self.assertIn("methods=login,getToken", by_id["DYN-WEBVIEW-BRIDGE"]["evidence"])
        self.assertEqual(by_id["DYN-WEBVIEW-BRIDGE"].get("extra", {}).get("methods"), ["login", "getToken"])

    def test_dynamic_keygen_crypto_binding(self):
        """Verify dynamic keygen specification emits cryptographic binding."""
        events = [
            {
                "hook": "crypto",
                "data": {
                    "event": "KeyGenParameterSpec.Builder",
                    "alias": "MasterKey",
                    "purposes": 3,
                    "auth_required": True,
                    "user_presence": True
                }
            }
        ]
        findings = D._collect_keys(events)["findings"]
        by_id = {f["rule_id"]: f for f in findings}
        self.assertIn("DYN-CRYPTO-KEY-BINDING", by_id)
        self.assertEqual(by_id["DYN-CRYPTO-KEY-BINDING"]["severity"], "info")

    def test_dynamic_run_threads_cfg(self):
        """Verify dynamic run passes custom config to collection routine."""
        events = [
            {"hook": "webview", "data": {"event": "WebSettings.setJavaScriptEnabled", "value": True}},
        ]
        custom_cfg = {"dynamic": {"surface_unmatched_events": True}}
        summary = D._collect_keys(events, cfg=custom_cfg)
        self.assertIn("DYN-WEBVIEW-SETTINGS", [f["rule_id"] for f in summary["findings"]])

    def test_redact_rules_includes_attestation(self):
        """Verify attestation challenge is included in redaction set."""
        self.assertIn("CRYPTO-ATTESTATION-CHALLENGE", RC.REDACT_RULES)

    def test_layout_xml_line_cursor_and_normalized_multiword_identifiers(self):
        """Verify layout XML reports exact per-element line numbers and handles space-normalized identifiers."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            layout_dir = root / "res" / "layout"
            layout_dir.mkdir(parents=True)
            (layout_dir / "activity_payment.xml").write_text(
                '<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android">\n'
                '  <!-- <EditText android:id="@+id/commented_pin" android:inputType="number"/> -->\n'
                '  <EditText android:id="@+id/anchor"/>\n'
                '  <EditText android:layout_below="@id/anchor" android:hint="pin" android:inputType="number"/>\n'
                '  <EditText android:layout_below="@id/anchor" android:hint="cardNumber" android:inputType="number"/>\n'
                '  <EditText android:id="@+id/one_time_code" android:inputType="textNoSuggestions" android:importantForAutofill="no"/>\n'
                '  <EditText android:id="@+id/verificationCode" android:inputType="textNoSuggestions" android:importantForAutofill="no"/>\n'
                '  <EditText android:id="@+id/userName" android:inputType="textPassword" android:importantForAutofill="no"/>\n'
                '  <EditText android:layout_below="@id/anchor" android:autofillHints="password" android:inputType="textPassword" android:importantForAutofill="no"/>\n'
                '</LinearLayout>\n',
                encoding="utf-8",
            )
            res_findings = S.scan_resources(root)
            kbd_lines = sorted(int(f.location.split(":")[-1]) for f in res_findings if f.rule_id == "PLAT-KEYBOARD-CACHE")
            self.assertEqual(kbd_lines, [4, 5])
            blocked = sorted(f.location for f in res_findings if f.rule_id == "AUTH-AUTOFILL-BLOCKED")
            self.assertEqual(
                blocked,
                ["res/layout/activity_payment.xml:8", "res/layout/activity_payment.xml:9"],
            )

    def test_runtime_positive_controls_in_positive_ids_and_report(self):
        """Verify new DYN-* runtime positive-control rules are in POSITIVE_IDS and scored as strengths."""
        expected_ids = (
            "DYN-CRYPTO-DEVICE-LOCK",
            "DYN-CODE-ENFORCED-UPDATE",
            "DYN-RES-DEBUGGER-DETECT",
            "DYN-RES-EMULATOR-DETECT",
        )
        for rid in expected_ids:
            self.assertIn(rid, R.POSITIVE_IDS)
        events = [
            {"hook": "privacy", "data": {"event": "device_lock_check", "method": "isDeviceSecure", "secure": True}},
            {"hook": "root", "data": {"event": "enforced_update_api", "cls": "AppUpdateManagerFactory", "method": "create"}},
            {"hook": "root", "data": {"event": "debugger_check", "cls": "android.os.Debug", "method": "isDebuggerConnected", "detected": False}},
            {"hook": "root", "data": {"event": "emulator_probe", "cls": "libc.so", "method": "__system_property_get", "prop": "ro.kernel.qemu"}},
        ]
        dyn_findings = D._collect_keys(events)["findings"]
        by_id = {f["rule_id"]: f for f in dyn_findings}
        for rid in expected_ids:
            self.assertIn(rid, by_id)
            self.assertTrue(R._is_positive(by_id[rid]))
        score_info = R.explain_score(dyn_findings)
        self.assertEqual(score_info["score"], 100)
        self.assertEqual(score_info["rating"], "no material findings")
        self.assertEqual(score_info["severities"], {})
        primary, leads, _ = R.partition_app_findings(dyn_findings)
        self.assertEqual(leads, [])
        self.assertEqual({f["rule_id"] for f in primary}, set(expected_ids))

    def test_kotlin_only_jadx_sources_use_code_engine_not_smali(self):
        """Verify Kotlin-only decompiled trees run scan_code rather than falling back to smali."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            slug_dir = work / "com.example.ktapp"
            ap_dir = slug_dir / "apktool"
            src_dir = slug_dir / "jadx" / "sources" / "com" / "example" / "ktapp"
            ap_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            apk = root / "ktapp.apk"
            apk.write_bytes(b"PK\x03\x04")
            (slug_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            inv_doc = {"package": "com.example.ktapp", "cert": {"v2": True}, "badging": {}}
            (slug_dir / "inventory.json").write_text(json.dumps(inv_doc), encoding="utf-8")
            (ap_dir / "AndroidManifest.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.ktapp">\n'
                '  <application android:label="KtApp" />\n'
                '</manifest>\n',
                encoding="utf-8",
            )
            (src_dir / "MainActivity.kt").write_text(
                'package com.example.ktapp\n'
                'class MainActivity {\n'
                '  fun check(surfaceView: SurfaceView) {\n'
                '    surfaceView.setSecure(false)\n'
                '  }\n'
                '}\n',
                encoding="utf-8",
            )
            with mock.patch.object(S, "decode", return_value=ap_dir), \
                 mock.patch.object(INV, "inventory", return_value=inv_doc):
                res = S.analyse_apk(
                    apk,
                    cfg={"paths": {"work": str(work)}},
                    skip_decompile=True,
                )
            cov = res["coverage"]
            self.assertEqual(cov["code_engine"], "jadx")
            self.assertIsNone(cov.get("fallback"))
            self.assertIn("PLAT-SCREEN-CAPTURE-DISABLED", [f["rule_id"] for f in res["findings"]])

    def test_stale_apk_path_invalidates_inventory(self):
        """Verify differing APK path invalidates cached artifacts and refreshes inventory."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            slug_dir = work / "com.example.test"
            slug_dir.mkdir(parents=True)

            old_apk = root / "old.apk"
            old_apk.write_bytes(b"old")
            (slug_dir / "apk.path").write_text(str(old_apk.resolve()), encoding="utf-8")
            (slug_dir / "inventory.json").write_text(
                json.dumps({"package": "com.example.test", "cert": {"v1_only": True}}),
                encoding="utf-8",
            )
            (slug_dir / "apktool").mkdir()
            (slug_dir / "apktool" / "stale.txt").write_text("old", encoding="utf-8")

            new_apk = root / "new.apk"
            new_apk.write_bytes(b"new")

            manifest_xml = (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.test">\n'
                '    <application android:label="TestApp" />\n'
                '</manifest>'
            )
            apktool_fresh = root / "fresh_apktool"
            apktool_fresh.mkdir()
            (apktool_fresh / "AndroidManifest.xml").write_text(manifest_xml, encoding="utf-8")

            new_inv = {"package": "com.example.test", "cert": {"v1_only": False, "v2": True}, "badging": {}}

            with mock.patch.object(S, "decode", return_value=apktool_fresh), \
                 mock.patch.object(INV, "inventory", return_value=new_inv):
                res = S.analyse_apk(new_apk, cfg={"paths": {"work": str(work)}}, skip_decompile=True)

            self.assertFalse((slug_dir / "apktool" / "stale.txt").exists())
            self.assertEqual((slug_dir / "apk.path").read_text(encoding="utf-8").strip(), str(new_apk.resolve()))
            inv_on_disk = json.loads((slug_dir / "inventory.json").read_text(encoding="utf-8"))
            self.assertFalse(inv_on_disk["cert"]["v1_only"])
            self.assertTrue(inv_on_disk["cert"]["v2"])

    def test_apk_path_mismatch_with_changed_package_uses_new_package_dir(self):
        """A stale directory belongs to the *previous* APK: after the mismatch
        wipe, results must land under the new package's own slug directory,
        not under the old one."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            stale_dir = work / "com.old"
            stale_dir.mkdir(parents=True)

            old_apk = root / "old.apk"
            old_apk.write_bytes(b"old")
            (stale_dir / "apk.path").write_text(str(old_apk.resolve()), encoding="utf-8")
            (stale_dir / "inventory.json").write_text(
                json.dumps({"package": "com.old", "cert": {"v1_only": True}}),
                encoding="utf-8",
            )

            # same stem as the stale slug directory
            new_apk = root / "com.old.apk"
            new_apk.write_bytes(b"new")

            manifest_xml = (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.new">\n'
                '    <application android:label="TestApp" />\n'
                '</manifest>'
            )
            apktool_fresh = root / "fresh_apktool"
            apktool_fresh.mkdir()
            (apktool_fresh / "AndroidManifest.xml").write_text(manifest_xml, encoding="utf-8")

            new_inv = {"package": "com.new", "cert": {"v1_only": False}, "badging": {}}

            with mock.patch.object(S, "decode", return_value=apktool_fresh), \
                 mock.patch.object(INV, "inventory", return_value=new_inv):
                res = S.analyse_apk(new_apk, cfg={"paths": {"work": str(work)}},
                                    skip_decompile=True)

            self.assertEqual(res["package"], "com.new")
            self.assertTrue((work / "com.new" / "static.json").exists())
            self.assertFalse((work / "com.old" / "static.json").exists())
            self.assertEqual(
                C.workdir_for(new_apk, cfg={"paths": {"work": str(work)}}),
                work / "com.new",
            )

    def test_custom_named_network_security_config(self):
        """Verify custom-named network security config resource evaluates pin strength."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            (xml_dir / "security.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<network-security-config>\n'
                '    <domain-config>\n'
                '        <domain includeSubdomains="true">api.example.com</domain>\n'
                '        <pin-set>\n'
                '            <pin digest="SHA-1">47DEQpj8HBSa+/TImW+5JCeuQeR=</pin>\n'
                '        </pin-set>\n'
                '    </domain-config>\n'
                '</network-security-config>'
            )
            net_issues = S._netcfg_findings(root)
            self.assertTrue(any(iss.get("tag") == "pin_strength" for iss in net_issues))
            manifest_info = {
                "package": "com.example.test",
                "custom_perms": [],
                "components": [],
                "application_tags": {},
                "network_security_config": "@xml/security",
            }
            findings = S.manifest_findings(manifest_info, net_issues, None)
            by_id = {f.rule_id: f for f in findings}
            self.assertIn("NET-PIN-STRENGTH", by_id)

    def test_kotlin_source_heuristic(self):
        """Verify Kotlin decompiled sources trigger language rules while plain sources do not."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "KotlinDecompiled.java").write_text(
                '/* JADX INFO: compiled from: KotlinSample.kt */\n'
                '@kotlin.Metadata(d1 = {"Companion"})\n'
                'public final class KotlinDecompiled {\n'
                '    private final byte[] insecureIv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n'
                '}\n'
            )
            (src / "PlainJava.java").write_text(
                'public class PlainJava {\n'
                '    private final byte[] insecureIv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n'
                '}\n'
            )
            findings_kt = [f.rule_id for f in S.scan_code(src) if "KotlinDecompiled" in f.location]
            findings_java = [f.rule_id for f in S.scan_code(src) if "PlainJava" in f.location]
            self.assertIn("KT-STATIC-IV", findings_kt)
            self.assertNotIn("KT-STATIC-IV", findings_java)

    def test_conscrypt_hooked_event_skipped_in_dynamic_findings(self):
        """Verify attachment logging event is omitted from runtime findings."""
        events = [
            {"hook": "ssl", "data": {"event": "conscrypt_hooked", "signature": "testSig"}}
        ]
        res = D._collect_keys(events)["findings"]
        self.assertEqual(len(res), 0)

    def test_netsec_cfg_pin_strength_does_not_duplicate_medium(self):
        """Verify pin maintenance gap raises pin strength rule without duplicating network config alert."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            (xml_dir / "network_security_config.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<network-security-config>\n'
                '    <domain-config>\n'
                '        <domain includeSubdomains="true">api.example.com</domain>\n'
                '        <pin-set>\n'
                '            <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>\n'
                '            <pin digest="SHA-256">BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=</pin>\n'
                '        </pin-set>\n'
                '    </domain-config>\n'
                '</network-security-config>',
                encoding="utf-8",
            )
            net_issues = S._netcfg_findings(root)
            manifest_info = {
                "package": "com.example.test",
                "custom_perms": [],
                "components": [],
                "application_tags": {},
                "network_security_config": "@xml/network_security_config",
            }
            findings = S.manifest_findings(manifest_info, net_issues, None)
            by_id = {f.rule_id: f for f in findings}
            self.assertIn("NET-PIN-STRENGTH", by_id)
            self.assertEqual(by_id["NET-PIN-STRENGTH"].severity, "low")
            self.assertNotIn("MANIFEST-NETSEC-CFG", by_id)

    def test_timing_compare_mixed_safe_and_unsafe_calls(self):
        """Verify unsafe signature comparison is detected even when safe comparison exists in same source."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "MixedTiming.java").write_text(
                'package com.example;\n'
                'public class MixedTiming {\n'
                '    public boolean verify(byte[] computedSignature, byte[] providedSignature) {\n'
                '        boolean safe = java.security.MessageDigest.isEqual(computedSignature, providedSignature);\n'
                '        boolean unsafe = computedSignature.equals(providedSignature);\n'
                '        return safe && unsafe;\n'
                '    }\n'
                '}\n',
                encoding="utf-8",
            )
            findings = [f for f in S.scan_code(src) if f.rule_id == "CRYPTO-TIMING-COMPARE"]
            self.assertEqual(len(findings), 1)

    def test_pending_intent_mixed_safe_and_unsafe_calls(self):
        """Verify mutable PendingIntent is flagged even when immutable PendingIntent is in same method."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "MixedPending.java").write_text(
                'package com.example;\n'
                'public class MixedPending {\n'
                '    public void setup(android.content.Context ctx, android.content.Intent i1, android.content.Intent i2, int flags) {\n'
                '        android.app.PendingIntent pi1 = android.app.PendingIntent.getActivity(ctx, 0, i1, flags);\n'
                '        android.app.PendingIntent pi2 = android.app.PendingIntent.getActivity(ctx, 1, i2, android.app.PendingIntent.FLAG_IMMUTABLE);\n'
                '    }\n'
                '}\n',
                encoding="utf-8",
            )
            findings = [f for f in S.scan_code(src) if f.rule_id in ("IPC-PENDING-BUILDER", "IPC-PENDING-MUTABLE")]
            self.assertGreaterEqual(len(findings), 1)

    def test_pending_intent_inline_intent_suppression(self):
        """Verify inline Intent construction with immutable flag is not falsely flagged while unsafe call is detected."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "InlinePendingSafe.java").write_text(
                'package com.example;\n'
                'public class InlinePendingSafe {\n'
                '    public void setup(android.content.Context ctx, int flags) {\n'
                '        android.app.PendingIntent pi1 = android.app.PendingIntent.getActivity(ctx, 0, new android.content.Intent(ctx, Object.class), android.app.PendingIntent.FLAG_IMMUTABLE);\n'
                '        android.app.PendingIntent pi2 = android.app.PendingIntent.getActivity(ctx, 0, new android.content.Intent(ctx, Object.class), android.app.PendingIntent.FLAG_IMMUTABLE | flags);\n'
                '    }\n'
                '}\n',
                encoding="utf-8",
            )
            safe_findings = [f for f in S.scan_code(src) if f.rule_id in ("IPC-PENDING-BUILDER", "IPC-PENDING-MUTABLE") and "InlinePendingSafe" in f.location]
            self.assertEqual(len(safe_findings), 0)

            (src / "EscapedIntentSafe.java").write_text(
                'package com.example;\n'
                'public class EscapedIntentSafe {\n'
                '    public void setup(android.content.Context ctx, int flags) {\n'
                '        android.app.PendingIntent pi = android.app.PendingIntent.getActivity(ctx, 0, new android.content.Intent(ctx, Object.class).putExtra("k", "a\\"b"), android.app.PendingIntent.FLAG_IMMUTABLE);\n'
                '    }\n'
                '}\n',
                encoding="utf-8",
            )
            escaped_findings = [f for f in S.scan_code(src) if f.rule_id in ("IPC-PENDING-BUILDER", "IPC-PENDING-MUTABLE") and "EscapedIntentSafe" in f.location]
            self.assertEqual(len(escaped_findings), 0)

            (src / "InlinePendingUnsafe.java").write_text(
                'package com.example;\n'
                'public class InlinePendingUnsafe {\n'
                '    public void setup(android.content.Context ctx, int flags) {\n'
                '        android.app.PendingIntent pi = android.app.PendingIntent.getActivity(ctx, 0, new android.content.Intent(ctx, Object.class), flags);\n'
                '    }\n'
                '}\n',
                encoding="utf-8",
            )
            unsafe_findings = [f for f in S.scan_code(src) if f.rule_id in ("IPC-PENDING-BUILDER", "IPC-PENDING-MUTABLE") and "InlinePendingUnsafe" in f.location]
            self.assertGreaterEqual(len(unsafe_findings), 1)

    def test_key_protection_requires_true(self):
        """Verify KeyProtection explicitly setting user authentication to false is flagged."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "KeyAuth.java").write_text(
                'package com.example;\n'
                'import android.security.keystore.KeyProtection;\n'
                'public class KeyAuth {\n'
                '    public void init() {\n'
                '        KeyProtection kp = new KeyProtection.Builder(1)\n'
                '            .setUserAuthenticationRequired(false)\n'
                '            .build();\n'
                '    }\n'
                '}\n',
                encoding="utf-8",
            )
            findings = [f for f in S.scan_code(src) if f.rule_id == "CRYPTO-KEY-PROTECTION"]
            self.assertEqual(len(findings), 1)

    def test_also_reported_as_rendered_in_markdown(self):
        """Verify alias tracking survives merging and renders in finding presentation block."""
        finding = {
            "rule_id": "CRYPTO-STATICIV",
            "title": "Static IV",
            "severity": "medium",
            "masvs": "MASVS-CRYPTO-2",
            "confidence": "potential",
            "source": "static",
            "location": "Test.kt:1",
            "evidence": "byte[] iv = {1, 2, 3}",
            "also_reported_as": ["KT-STATIC-IV"],
        }
        md = R._block(finding, 1)
        self.assertIn("- **ID:** CRYPTO-STATICIV", md)
        self.assertIn("- **Also Reported As:** KT-STATIC-IV", md)


class TestRuleRepairs(unittest.TestCase):
    """Regression tests for comment stripping, code-pinning checks, expiration checks,
    split-statement builders, and partial decompilation smali fallback."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.CONFIG = {"scan": {"skip_thirdparty_paths": []}}
        self.td = tempfile.TemporaryDirectory()
        self.src = Path(self.td.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def test_commented_out_code_is_marked_comment_only_and_never_suppresses_safeguard(self):
        """Comment-only hits drop to info/potential, positive controls in comments are skipped,
        and commented safeguards cannot hide live defects."""
        (self.src / "Commented.java").write_text(
            'package com.example;\n'
            'public class Commented {\n'
            '    // Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
            '    // CertificatePinner p = new CertificatePinner.Builder().build();\n'
            '    KeyGenParameterSpec ks = new KeyGenParameterSpec.Builder("k", 3)\n'
            '        // .setUserAuthenticationRequired(true)\n'
            '        .build();\n'
            '    String liveUrl = "http://live.example.org/api";\n'
            '}\n',
            encoding="utf-8",
        )
        findings = S.scan_code(self.src)
        by_id = {f.rule_id: f for f in findings}
        self.assertIn("CRYPTO-ECB", by_id)
        self.assertTrue(by_id["CRYPTO-ECB"].extra.get("comment_only"))
        self.assertEqual(by_id["CRYPTO-ECB"].severity, "info")
        self.assertEqual(by_id["CRYPTO-ECB"].confidence, "potential")
        self.assertNotIn("NET-CERT-PINNING", by_id)
        self.assertIn("CRYPTO-KEYSTORE-NO-AUTH", by_id)
        self.assertIn("NET-CLEARTEXT", by_id)
        self.assertEqual(by_id["NET-CLEARTEXT"].location, "Commented.java:8")

    def test_has_code_pinning_ignores_bare_words_comments_and_sdk_classes(self):
        """Bare words, comments, and bundled library classes must not satisfy code pinning."""
        app_dir = self.src / "com" / "example"
        app_dir.mkdir(parents=True)
        sdk_dir = self.src / "okhttp3"
        sdk_dir.mkdir(parents=True)
        (sdk_dir / "CertificatePinner.java").write_text("package okhttp3; public class CertificatePinner {}", encoding="utf-8")
        (app_dir / "AppNet.java").write_text(
            'package com.example;\n'
            '// CertificatePinner pinning is planned for later\n'
            '/* pin-set sha256/AAAA */\n'
            'public class AppNet {\n'
            '    boolean pinningEnabled = false;\n'
            '    String hashPrefix = "sha256/digest";\n'
            '}\n',
            encoding="utf-8",
        )
        self.assertFalse(S._has_code_pinning(self.src, app_package="com.example"))

        (app_dir / "AppNet.java").write_text(
            'package com.example;\n'
            'public class AppNet {\n'
            '    CertificatePinner p = new CertificatePinner.Builder().build();\n'
            '}\n',
            encoding="utf-8",
        )
        self.assertTrue(S._has_code_pinning(self.src, app_package="com.example"))

    def test_manifest_findings_honors_caller_skip_thirdparty_paths(self):
        """Custom scan.skip_thirdparty_paths excludes SDK CertificatePinner in manifest_findings and analyse_apk."""
        sdk_pin_dir = self.src / "com" / "customsdk"
        sdk_pin_dir.mkdir(parents=True)
        (sdk_pin_dir / "SdkNet.java").write_text(
            'package com.customsdk;\n'
            'public class SdkNet {\n'
            '    CertificatePinner p = new CertificatePinner.Builder().build();\n'
            '}\n',
            encoding="utf-8",
        )
        app_dir = self.src / "com" / "example"
        app_dir.mkdir(parents=True)
        (app_dir / "Main.java").write_text(
            'package com.example;\npublic class Main {}\n',
            encoding="utf-8",
        )
        mf = {
            "package_attr": "com.example",
            "flags": {},
            "sdk": {"targetSdkVersion": "34"},
            "components": [],
            "deeplinks": [],
            "custom_perms": [],
            "uses_permissions": [],
        }
        custom_cfg = {"scan": {"skip_thirdparty_paths": ["com/customsdk/"]}}

        # Without the custom skip prefix, CertificatePinner suppresses MANIFEST-NO-PINNING.
        base_rids = {f.rule_id for f in S.manifest_findings(mf, [], self.src)}
        self.assertNotIn("MANIFEST-NO-PINNING", base_rids)

        # With caller cfg excluding com/customsdk/, MANIFEST-NO-PINNING must still be emitted.
        cfg_rids = {f.rule_id for f in S.manifest_findings(mf, [], self.src, cfg=custom_cfg)}
        self.assertIn("MANIFEST-NO-PINNING", cfg_rids)

        # Also verify analyse_apk forwards caller cfg through _ACTIVE_CFG / manifest_findings.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            slug_dir = work / "com.example"
            ap_dir = slug_dir / "apktool"
            jd_src = slug_dir / "jadx" / "sources"
            (ap_dir).mkdir(parents=True)
            (jd_src / "com" / "customsdk").mkdir(parents=True)
            (jd_src / "com" / "example").mkdir(parents=True)
            (jd_src / "com" / "customsdk" / "SdkNet.java").write_text(
                'package com.customsdk;\n'
                'public class SdkNet {\n'
                '    CertificatePinner p = new CertificatePinner.Builder().build();\n'
                '}\n',
                encoding="utf-8",
            )
            (jd_src / "com" / "example" / "Main.java").write_text(
                'package com.example;\npublic class Main {}\n',
                encoding="utf-8",
            )
            (ap_dir / "AndroidManifest.xml").write_text(
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">'
                '<uses-sdk android:targetSdkVersion="34"/><application/></manifest>',
                encoding="utf-8",
            )
            apk = root / "app.apk"
            apk.write_bytes(b"PK\x03\x04dummy")
            (slug_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            C.write_json(slug_dir / "inventory.json", {"package": "com.example", "sha256": "abc", "cert": {"schemes": ["v2"]}, "badging": {}})
            run_cfg = {
                "paths": {"work": str(work), "reports": str(root / "reports")},
                "scan": {"skip_thirdparty_paths": ["com/customsdk/"]},
                "cache": {"enabled": False},
            }
            out = S.analyse_apk(apk, skip_decompile=True, cfg=run_cfg)
            self.assertIn("MANIFEST-NO-PINNING", {f["rule_id"] for f in out["findings"]})

    def test_pin_set_expiration_date_comparison(self):
        """Expired or malformed pin-set expiration dates emit medium NET-PIN-STRENGTH."""
        xml_dir = self.src / "res" / "xml"
        xml_dir.mkdir(parents=True)
        (xml_dir / "network_security_config.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<network-security-config>\n'
            '  <domain-config>\n'
            '    <domain>api.example.com</domain>\n'
            '    <pin-set expiration="2020-01-01">\n'
            '      <pin digest="SHA-256">47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=</pin>\n'
            '      <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>\n'
            '    </pin-set>\n'
            '  </domain-config>\n'
            '</network-security-config>\n',
            encoding="utf-8",
        )
        netcfg = S._netcfg_findings(self.src)
        pin_strengths = [n for n in netcfg if n.get("tag") == "pin_strength"]
        self.assertEqual(len(pin_strengths), 1)
        self.assertEqual(pin_strengths[0]["severity"], "medium")
        self.assertIn("pin-set expired (2020-01-01)", pin_strengths[0]["issue"])

        (xml_dir / "network_security_config.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<network-security-config>\n'
            '  <domain-config>\n'
            '    <domain>api.example.com</domain>\n'
            '    <pin-set expiration="2099-01-01">\n'
            '      <pin digest="SHA-256">47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=</pin>\n'
            '      <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>\n'
            '    </pin-set>\n'
            '  </domain-config>\n'
            '</network-security-config>\n',
            encoding="utf-8",
        )
        future_netcfg = S._netcfg_findings(self.src)
        self.assertFalse([n for n in future_netcfg if n.get("tag") == "pin_strength"])

    def test_split_statement_keystore_and_key_protection_builders(self):
        """Cross-statement KeyGenParameterSpec.Builder / KeyProtection.Builder chains are evaluated."""
        (self.src / "SplitKeystore.java").write_text(
            'package com.example;\n'
            'public class SplitKeystore {\n'
            '    public void badOne() {\n'
            '        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder("k1", 3);\n'
            '        b.setBlockModes("GCM");\n'
            '        KeyGenParameterSpec s = b.build();\n'
            '    }\n'
            '    public void goodOne() {\n'
            '        KeyGenParameterSpec.Builder b2 = new KeyGenParameterSpec.Builder("k2", 3);\n'
            '        b2.setUserAuthenticationRequired(true);\n'
            '        KeyGenParameterSpec s2 = b2.build();\n'
            '    }\n'
            '    public void badProtection() {\n'
            '        KeyProtection.Builder kp = new KeyProtection.Builder(1);\n'
            '        kp.setBlockModes("GCM");\n'
            '        KeyProtection p = kp.build();\n'
            '    }\n'
            '}\n',
            encoding="utf-8",
        )
        findings = S.scan_code(self.src)
        ks = [f for f in findings if f.rule_id == "CRYPTO-KEYSTORE-NO-AUTH"]
        kp = [f for f in findings if f.rule_id == "CRYPTO-KEY-PROTECTION"]
        self.assertEqual(len(ks), 1)
        self.assertEqual(ks[0].extra["occurrences"], 1)
        self.assertEqual(len(kp), 1)
        self.assertEqual(kp[0].extra["occurrences"], 1)

    def test_partial_decompilation_scans_missing_smali_without_double_counting(self):
        """Partial jadx output triggers smali scan only on missing/failed classes."""
        work = self.src / "work"
        apk = self.src / "partial.apk"
        apk.write_bytes(b"apk")

        apktool_out = self.src / "apktool_raw"
        smali_pkg = apktool_out / "smali" / "com" / "example" / "app"
        smali_pkg.mkdir(parents=True)
        (apktool_out / "AndroidManifest.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">\n'
            '  <application android:label="PartialApp" />\n'
            '</manifest>\n',
            encoding="utf-8",
        )
        (smali_pkg / "Clean.smali").write_text(
            '.class public Lcom/example/app/Clean;\n.method public f()V\n'
            '    const-string v0, "AES/ECB/PKCS5Padding"\n    return-void\n.end method\n',
            encoding="utf-8",
        )
        (smali_pkg / "Obfuscated.smali").write_text(
            '.class public Lcom/example/app/Obfuscated;\n.method public f()V\n'
            '    const-string v0, "HmacMD5"\n    return-void\n.end method\n',
            encoding="utf-8",
        )

        def fake_decode(_apk, outdir):
            shutil.copytree(apktool_out, outdir, dirs_exist_ok=True)
            return outdir

        def fake_decompile(_apk, outdir):
            j_pkg = outdir / "sources" / "com" / "example" / "app"
            j_pkg.mkdir(parents=True, exist_ok=True)
            (j_pkg / "Clean.java").write_text(
                'package com.example.app;\nclass Clean { void f() throws Exception { Cipher.getInstance("AES/ECB/PKCS5Padding"); } }\n',
                encoding="utf-8",
            )
            return outdir

        inv_stub = {"package": "com.example.app", "cert": {"v1_only": False, "schemes": ["v2"]}, "badging": {}, "sha256": "0" * 64}
        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile), \
             mock.patch.object(INV, "inventory", return_value=inv_stub):
            res = S.analyse_apk(apk, cfg={"paths": {"work": str(work)}})

        self.assertEqual(res["coverage"]["code_engine"], "jadx+smali")
        self.assertEqual(res["coverage"]["fallback"], "partial_smali")
        by_id = {f["rule_id"]: f for f in res["findings"]}
        # Clean.smali was skipped because Clean.java compiled cleanly (still 1 occurrence).
        self.assertEqual(by_id["CRYPTO-ECB"]["occurrences"], 1)
        # Obfuscated.smali (missing from jadx) surfaced CRYPTO-LEGACY via partial smali fallback.
        self.assertIn("CRYPTO-LEGACY", by_id)

    def test_partial_decompilation_merges_duplicate_rule_occurrences(self):
        """Partial smali fallback merges occurrences/locations when matching a jadx rule key."""
        work = self.src / "work_merge"
        apk = self.src / "partial_merge.apk"
        apk.write_bytes(b"apk")

        apktool_out = self.src / "apktool_merge"
        smali_pkg = apktool_out / "smali" / "com" / "example" / "app"
        smali_pkg.mkdir(parents=True)
        (apktool_out / "AndroidManifest.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">\n'
            '  <application android:label="MergeApp" />\n'
            '</manifest>\n',
            encoding="utf-8",
        )
        (smali_pkg / "Clean.smali").write_text(
            '.class public Lcom/example/app/Clean;\n.method public f()V\n'
            '    const-string v0, "AES/ECB/PKCS5Padding"\n    return-void\n.end method\n',
            encoding="utf-8",
        )
        (smali_pkg / "Missing.smali").write_text(
            '.class public Lcom/example/app/Missing;\n.method public g()V\n'
            '    const-string v0, "AES/ECB/PKCS5Padding"\n    return-void\n.end method\n',
            encoding="utf-8",
        )

        def fake_decode(_apk, outdir):
            shutil.copytree(apktool_out, outdir, dirs_exist_ok=True)
            return outdir

        def fake_decompile(_apk, outdir):
            j_pkg = outdir / "sources" / "com" / "example" / "app"
            j_pkg.mkdir(parents=True, exist_ok=True)
            (j_pkg / "Clean.java").write_text(
                'package com.example.app;\nclass Clean { void f() throws Exception { Cipher.getInstance("AES/ECB/PKCS5Padding"); } }\n',
                encoding="utf-8",
            )
            return outdir

        inv_stub = {"package": "com.example.app", "cert": {"v1_only": False, "schemes": ["v2"]}, "badging": {}, "sha256": "0" * 64}
        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile), \
             mock.patch.object(INV, "inventory", return_value=inv_stub):
            res = S.analyse_apk(apk, cfg={"paths": {"work": str(work)}})

        ecb_findings = [f for f in res["findings"] if f["rule_id"] == "CRYPTO-ECB"]
        self.assertEqual(len(ecb_findings), 1)
        self.assertEqual(ecb_findings[0]["occurrences"], 2)
        self.assertEqual(len(ecb_findings[0]["locations"]), 2)

    def test_smali_comment_only_downgraded_and_positive_skipped(self):
        """Commented smali directives downgrade to info/potential and skip positive controls."""
        smali_pkg = self.src / "smali" / "com" / "example" / "app"
        smali_pkg.mkdir(parents=True)
        (smali_pkg / "Commented.smali").write_text(
            '.class public Lcom/example/app/Commented;\n'
            '.method public f()V\n'
            '    # const-string v0, "MD5"\n'
            '    # new-instance v1, Lokhttp3/CertificatePinner$Builder;\n'
            '    return-void\n'
            '.end method\n',
            encoding="utf-8",
        )
        findings = S.scan_smali(self.src / "smali", app_package="com.example.app")
        by_id = {f.rule_id: f for f in findings}
        self.assertNotIn("NET-CERT-PINNING", by_id)
        self.assertIn("CRYPTO-LEGACY", by_id)
        self.assertEqual(by_id["CRYPTO-LEGACY"].severity, "info")
        self.assertEqual(by_id["CRYPTO-LEGACY"].confidence, "potential")
        self.assertTrue(by_id["CRYPTO-LEGACY"].extra.get("comment_only"))

    def test_clipboard_sensitive_gated_by_target_sdk_33(self):
        """PRIV-CLIPBOARD-SENSITIVE applies on targetSdk 33+ or unknown, and skips <33."""
        (self.src / "Clip.java").write_text(
            'package com.example;\n'
            'class Clip {\n'
            '    void copy(ClipboardManager cm, String otp) {\n'
            '        cm.setPrimaryClip(ClipData.newPlainText("otp", otp));\n'
            '    }\n'
            '}\n',
            encoding="utf-8",
        )
        self.assertNotIn("PRIV-CLIPBOARD-SENSITIVE", {f.rule_id for f in S.scan_code(self.src, target_sdk=32)})
        self.assertIn("PRIV-CLIPBOARD-SENSITIVE", {f.rule_id for f in S.scan_code(self.src, target_sdk=33)})

    def test_notification_visibility_public_requires_sensitive_content(self):
        """Benign VISIBILITY_PUBLIC stays silent; sensitive VISIBILITY_PUBLIC fires."""
        (self.src / "Notif.java").write_text(
            'package com.example;\n'
            'class Notif {\n'
            '    void showSync(Context ctx) {\n'
            '        new NotificationCompat.Builder(ctx, "sync")\n'
            '            .setContentText("Sync completed")\n'
            '            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)\n'
            '            .build();\n'
            '    }\n'
            '}\n',
            encoding="utf-8",
        )
        self.assertNotIn("PLAT-NOTIFICATION-VISIBILITY", {f.rule_id for f in S.scan_code(self.src)})

    def test_multiline_split_statement_builder(self):
        """Multi-line variable assignment before Builder( still detects missing auth."""
        (self.src / "MultiBuilder.java").write_text(
            'package com.example;\n'
            'class MultiBuilder {\n'
            '    void makeKey() {\n'
            '        final android.security.keystore.KeyGenParameterSpec.Builder b =\n'
            '            new android.security.keystore.KeyGenParameterSpec.Builder("k", 3);\n'
            '        b.setBlockModes("GCM");\n'
            '        b.build();\n'
            '    }\n'
            '}\n',
            encoding="utf-8",
        )
        self.assertIn("CRYPTO-KEYSTORE-NO-AUTH", {f.rule_id for f in S.scan_code(self.src)})


class TestV1OnlyFixtureSmoke(unittest.TestCase):
    """Integration smoke test against apks/sec-fixture-v1only.apk.

    Opt-in via SECAUDIT_SMOKE=1 to keep the fast unit test suite under ~2.2 seconds.
    """

    FIXTURE_PATH = ROOT / "apks" / "sec-fixture-v1only.apk"

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    @unittest.skipUnless(
        os.environ.get("SECAUDIT_SMOKE") == "1",
        "opt-in integration smoke test; run with SECAUDIT_SMOKE=1",
    )
    def test_v1only_fixture_static_analysis_end_to_end(self):
        self.assertTrue(self.FIXTURE_PATH.is_file(), f"missing {self.FIXTURE_PATH}")
        res = S.analyse_apk(self.FIXTURE_PATH)
        findings = res.get("findings", [])
        by_id = {f.get("rule_id"): f for f in findings if f.get("rule_id")}

        self.assertIn("MANIFEST-V1-ONLY-SIGNING", by_id)
        self.assertEqual(by_id["MANIFEST-V1-ONLY-SIGNING"].get("severity"), "medium")
        self.assertFalse(by_id["MANIFEST-V1-ONLY-SIGNING"].get("positive"))

        for native_rule in (
            "NATIVE-CRYPTO-ECB",
            "NATIVE-CRYPTO-WEAK",
            "NATIVE-CRYPTO-STATIC-IV",
            "NATIVE-CLEARTEXT-IP",
            "NATIVE-CERT-PINNING",
            "NATIVE-KEYSTORE",
        ):
            self.assertIn(native_rule, by_id)

        for kt_rule in (
            "KT-STATIC-IV",
            "KT-WEBVIEW-CLIENT",
            "KT-CLEARTEXT",
            "KT-COMPANION-SECRET",
        ):
            self.assertIn(kt_rule, by_id)


class TestReportRenderers(unittest.TestCase):
    """Report renderer interface and multi-format output tests."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()
        self.td = tempfile.TemporaryDirectory()
        self.p = Path(self.td.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def test_render_dispatch_and_formats(self):
        findings = [
            {
                "rule_id": "TEST-RULE-1",
                "title": "Sample Finding",
                "severity": "high",
                "confidence": "likely",
                "evidence": "http://example.com/api",
                "location": "com/example/Foo.java:42",
                "description": "Sample description",
                "remediation": "Sample remediation",
            }
        ]
        context = {"pkg": "com.example.app", "sev_table": "| High | 1 |"}

        # Markdown
        md = R.render(findings, fmt="markdown", context=context)
        self.assertIn("com.example.app", md)

        # JSON
        json_str = R.render(findings, fmt="json", context=context)
        parsed = json.loads(json_str)
        self.assertEqual(parsed["metadata"]["pkg"], "com.example.app")
        self.assertEqual(len(parsed["findings"]), 1)

        # HTML
        html_str = R.render(findings, fmt="html", context=context)
        self.assertIn("<!DOCTYPE html>", html_str)
        self.assertIn("com.example.app", html_str)

        # SARIF
        sarif_str = R.render(findings, fmt="sarif", context=context)
        sarif_doc = json.loads(sarif_str)
        self.assertEqual(sarif_doc["version"], "2.1.0")
        self.assertEqual(sarif_doc["runs"][0]["tool"]["driver"]["name"], "SecAudit")
        self.assertEqual(len(sarif_doc["runs"][0]["results"]), 1)
        res0 = sarif_doc["runs"][0]["results"][0]
        self.assertEqual(res0["ruleId"], "TEST-RULE-1")
        self.assertEqual(res0["level"], "error")
        self.assertEqual(res0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "com/example/Foo.java")
        self.assertEqual(res0["locations"][0]["physicalLocation"]["region"]["startLine"], 42)
        self.assertIn("primaryLocationHash", res0["partialFingerprints"])

        # Unknown format raises ValueError
        with self.assertRaises(ValueError):
            R.render(findings, fmt="unsupported_format")

    def test_report_labels_low_score_without_critical_findings(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_dir = work / "com.example.scored"
            app_dir.mkdir()
            apk = p / "scored.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json",
                         {"package": "com.example.scored", "sha256": "abc"})
            # The high and medium caps (50 + 25) drive the weighted score
            # below 30 while the report contains no critical finding.
            findings = (
                [{"rule_id": f"HIGH-{i}", "title": f"High {i}",
                  "severity": "high", "confidence": "confirmed",
                  "evidence": f"high {i}", "location": f"H{i}.java"}
                 for i in range(100)]
                + [{"rule_id": f"MED-{i}", "title": f"Medium {i}",
                    "severity": "medium", "confidence": "confirmed",
                    "evidence": f"medium {i}", "location": f"M{i}.java"}
                   for i in range(100)]
            )
            C.write_json(app_dir / "static.json",
                         {"package": "com.example.scored", "findings": findings})
            score, rating = R._score(findings)
            self.assertLess(score, 30)
            self.assertEqual(rating, "critical (score)")
            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            res = R.render_app(apk, cfg=cfg, fmt="markdown")
            text = res.path.read_text(encoding="utf-8")
            self.assertIn(f"**Risk score: {score}/100** — {rating}", text)
            self.assertNotIn(f"**Risk score: {score}/100** — critical\n", text)

    def test_sarif_schema_validation(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")

        schema_path = ROOT / "audit" / "schemas" / "sarif-schema-2.1.0.json"
        self.assertTrue(schema_path.exists(), f"Vendored official SARIF 2.1.0 schema missing at {schema_path}")
        sarif_schema = C.read_json(schema_path)

        findings = [
            {"rule_id": "RULE-A", "title": "Critical A", "severity": "critical", "location": "A.java:10"},
            {"rule_id": "RULE-B", "title": "High B", "severity": "high", "location": "B.java:20"},
            {"rule_id": "RULE-C", "title": "Medium C", "severity": "medium", "location": "C.java:30"},
            {"rule_id": "RULE-D", "title": "Low D", "severity": "low", "location": "D.java:40"},
            {"rule_id": "RULE-E", "title": "Info E", "severity": "info", "location": "E.java:50"},
        ]
        sarif_str = R.render_sarif(findings)
        doc = json.loads(sarif_str)
        jsonschema.validate(instance=doc, schema=sarif_schema)

    def test_sarif_preserves_uri_with_port_and_validates_schema(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")

        schema_path = ROOT / "audit" / "schemas" / "sarif-schema-2.1.0.json"
        sarif_schema = C.read_json(schema_path)
        findings = [
            {
                "rule_id": "DYN-NET-CLEARTEXT",
                "title": "Cleartext HTTP",
                "severity": "high",
                "location": "http://10.0.2.2:8080",
            },
            {
                "rule_id": "NET-TLS",
                "title": "HTTPS endpoint",
                "severity": "info",
                "locations": [
                    {"file": "https://api.example.com:8443"},
                    {"file": "ws://localhost:9000"},
                    {"file": "content://com.example.provider/items:123"},
                    {"file": "  src/App.java:42  "},
                ],
            },
        ]
        doc = json.loads(R.render_sarif(findings))
        jsonschema.validate(instance=doc, schema=sarif_schema)

        results = doc["runs"][0]["results"]
        loc0 = results[0]["locations"][0]["physicalLocation"]
        self.assertEqual(loc0["artifactLocation"]["uri"], "http://10.0.2.2:8080")
        self.assertNotIn("region", loc0)

        locs1 = [l["physicalLocation"] for l in results[1]["locations"]]
        self.assertEqual(locs1[0]["artifactLocation"]["uri"], "https://api.example.com:8443")
        self.assertNotIn("region", locs1[0])
        self.assertEqual(locs1[1]["artifactLocation"]["uri"], "ws://localhost:9000")
        self.assertNotIn("region", locs1[1])
        self.assertEqual(locs1[2]["artifactLocation"]["uri"], "content://com.example.provider/items:123")
        self.assertNotIn("region", locs1[2])
        self.assertEqual(locs1[3]["artifactLocation"]["uri"], "src/App.java")
        self.assertEqual(locs1[3]["region"]["startLine"], 42)

    def test_report_formats_redact_secrets(self):
        token = "ghp_123456789012345678901234567890123456"
        zap_url = f"https://example.com/callback?token={token}"
        findings = [{
            "rule_id": "TEST-REDACT",
            "title": f"Proxy Alert with secret {token}",
            "severity": "high",
            "confidence": "likely",
            "evidence": f"Request URL: {zap_url}",
            "location": zap_url,
            "snippet": f"token = '{token}'",
        }]
        for fmt in ("markdown", "html", "json", "sarif"):
            rendered = R.render(findings, fmt=fmt)
            self.assertNotIn(token, rendered, f"Secret token leaked in {fmt} format")
            self.assertIn("[REDACTED]", rendered, f"Redaction marker missing in {fmt} format")

        # End-to-end render_app test with suppressed finding, lead, and ZAP alert containing secret
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_dir = work / "com.example.app"
            app_dir.mkdir()
            apk = p / "app.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json", {"package": "com.example.app", "sha256": "abc"})

            active_findings = [
                {"rule_id": "ACTIVE-FINDING", "title": f"Active {token}", "severity": "high", "confidence": "confirmed",
                 "evidence": f"URL {zap_url}", "location": zap_url, "snippet": f"sec={token}"},
                {"rule_id": "SUPPRESSED-FINDING", "title": f"Suppressed {token}", "severity": "critical", "confidence": "confirmed",
                 "suppressed": True, "suppression": {"reason": f"accepted {token}", "by": "owner", "date": "2026-01-01"},
                 "evidence": f"secret {token}", "location": zap_url},
                {"rule_id": "LEAD-FINDING", "title": f"Lead {token}", "severity": "low", "confidence": "potential",
                 "evidence": f"lead {token}", "location": zap_url, "note": f"check {token}"},
            ]
            C.write_json(app_dir / "static.json", {"package": "com.example.app", "findings": active_findings})

            zap_dir = app_dir / "dynamic" / "zap"
            zap_dir.mkdir(parents=True)
            C.write_json(zap_dir / "zap_passive.json", {"alerts": [
                {"alert": f"Alert {token}", "risk": "Medium", "url": zap_url, "evidence": f"param {token}"}
            ]})

            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            for fmt, ext in (("markdown", "md"), ("html", "html"), ("json", "json"), ("sarif", "sarif")):
                res = R.render_app(apk, cfg=cfg, fmt=fmt)
                content = res.path.read_text(encoding="utf-8")
                self.assertNotIn(token, content, f"Secret token leaked in render_app output for {fmt}")

            # Inspect JSON report structure specifically
            json_report = json.loads((reports / "com.example.app-report.json").read_text(encoding="utf-8"))
            self.assertNotIn("suppressed_findings", json_report.get("metadata", {}))
            self.assertNotIn("potential_leads", json_report.get("metadata", {}))
            meta_str = json.dumps(json_report.get("metadata", {}))
            self.assertNotIn(token, meta_str)
            suppressed_str = json.dumps(json_report.get("suppressed", []))
            self.assertNotIn(token, suppressed_str)
            leads_str = json.dumps(json_report.get("leads", []))
            self.assertNotIn(token, leads_str)
            findings_str = json.dumps(json_report.get("findings", []))
            self.assertNotIn(token, findings_str)

            # Also check exported reports/<slug>-findings.json
            exp_findings = (reports / "com.example.app-findings.json").read_text(encoding="utf-8")
            self.assertNotIn(token, exp_findings)

    def test_json_and_sarif_curated_findings_and_include_potential(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_dir = work / "com.example.app"
            app_dir.mkdir()
            apk = p / "app.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json", {"package": "com.example.app", "sha256": "abc"})
            findings = [
                {"rule_id": "ACTIVE-HIGH", "title": "Active High", "severity": "high", "confidence": "confirmed", "location": "A.java:1"},
                {"rule_id": "SUPPRESSED-CRIT", "title": "Suppressed Crit", "severity": "critical", "confidence": "confirmed", "suppressed": True, "location": "B.java:2"},
                {"rule_id": "LEAD-LOW", "title": "Lead Low", "severity": "low", "confidence": "potential", "location": "C.java:3"},
            ]
            C.write_json(app_dir / "static.json", {"package": "com.example.app", "findings": findings})

            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            # Default (include_potential=False): suppressed and lead excluded from primary findings
            res_json = R.render_app(apk, cfg=cfg, fmt="json", include_potential=False)
            json_doc = json.loads(res_json.path.read_text())
            primary_ids = [f["rule_id"] for f in json_doc["findings"]]
            self.assertIn("ACTIVE-HIGH", primary_ids)
            self.assertNotIn("SUPPRESSED-CRIT", primary_ids)
            self.assertNotIn("LEAD-LOW", primary_ids)

            res_sarif = R.render_app(apk, cfg=cfg, fmt="sarif", include_potential=False)
            sarif_doc = json.loads(res_sarif.path.read_text())
            sarif_ids = [r["ruleId"] for r in sarif_doc["runs"][0]["results"]]
            self.assertIn("ACTIVE-HIGH", sarif_ids)
            self.assertNotIn("SUPPRESSED-CRIT", sarif_ids)
            self.assertNotIn("LEAD-LOW", sarif_ids)

            # With include_potential=True: lead is included in primary findings, suppressed remains excluded
            res_json_pot = R.render_app(apk, cfg=cfg, fmt="json", include_potential=True)
            json_pot_doc = json.loads(res_json_pot.path.read_text())
            primary_pot_ids = [f["rule_id"] for f in json_pot_doc["findings"]]
            self.assertIn("ACTIVE-HIGH", primary_pot_ids)
            self.assertIn("LEAD-LOW", primary_pot_ids)
            self.assertNotIn("SUPPRESSED-CRIT", primary_pot_ids)

            res_sarif_pot = R.render_app(apk, cfg=cfg, fmt="sarif", include_potential=True)
            sarif_pot_doc = json.loads(res_sarif_pot.path.read_text())
            sarif_pot_ids = [r["ruleId"] for r in sarif_pot_doc["runs"][0]["results"]]
            self.assertIn("ACTIVE-HIGH", sarif_pot_ids)
            self.assertIn("LEAD-LOW", sarif_pot_ids)
            self.assertNotIn("SUPPRESSED-CRIT", sarif_pot_ids)

    def test_render_app_supports_format_extensions(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_dir = work / "com.example.app"
            app_dir.mkdir()
            apk = p / "app.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json", {"package": "com.example.app", "sha256": "abc"})
            C.write_json(app_dir / "static.json", {"package": "com.example.app", "findings": []})

            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            for fmt, ext in (("markdown", "md"), ("json", "json"), ("sarif", "sarif"), ("html", "html")):
                res = R.render_app(apk, cfg=cfg, fmt=fmt)
                self.assertTrue(res.path.name.endswith(f".{ext}"))
                self.assertTrue(res.path.exists())


class TestCoverageGating(unittest.TestCase):
    """--fail-on-coverage and exit code 4 tests."""

    def test_fail_on_coverage_triggers_exit_4(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_dir = work / "com.example.app"
            app_dir.mkdir()
            apk = p / "app.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json", {"package": "com.example.app", "sha256": "abc"})
            C.record_stage_status(app_dir, "inventory", "not_run", "tool missing")
            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})

            with mock.patch("lib.report.render_app") as mock_render:
                mock_render.return_value = R.RenderResult(reports / "com.example.app-report.md", [])
                code = R.run([apk], fail_on_coverage=True, cfg=cfg)
                self.assertEqual(code, 4)

    def test_fail_on_coverage_passes_when_all_stages_complete(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_dir = work / "com.example.app"
            app_dir.mkdir()
            apk = p / "app.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json", {"package": "com.example.app", "sha256": "abc"})
            C.write_json(app_dir / "static.json", {"package": "com.example.app", "findings": []})
            C.write_json(app_dir / "sca.json", {"package": "com.example.app", "findings": []})
            C.write_json(app_dir / "mobsf.json", {"package": "com.example.app", "findings": []})
            (app_dir / "dynamic" / "zap").mkdir(parents=True)
            C.write_json(app_dir / "dynamic" / "findings.json", {"package": "com.example.app", "findings": []})
            C.write_json(app_dir / "dynamic" / "zap" / "zap_passive.json", {"alerts": []})

            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            with mock.patch("lib.report.render_app") as mock_render:
                mock_render.return_value = R.RenderResult(reports / "com.example.app-report.md", [])
                code = R.run([apk], fail_on_coverage=True, cfg=cfg)
                self.assertEqual(code, 0)

    def test_fail_on_coverage_with_fail_on_precedence(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_dir = work / "com.example.app"
            app_dir.mkdir()
            apk = p / "app.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json", {"package": "com.example.app", "sha256": "abc"})
            # Static stage not run -> coverage incomplete
            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            code = R.run([apk], fail_on="critical", fail_on_coverage=True, cfg=cfg)
            # Coverage gate returns exit 4 before fail_on evaluation
            self.assertEqual(code, 4)


class TestParallelJobs(unittest.TestCase):
    """Parallel APK execution via --jobs flag."""

    def test_all_pipeline_parallel_jobs_dispatches_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk_dir = p / "apks"
            apk_dir.mkdir()
            apk1 = apk_dir / "app1.apk"
            apk2 = apk_dir / "app2.apk"
            apk1.write_bytes(b"PK")
            apk2.write_bytes(b"PK")

            cfg_file = p / "config.json"
            cfg_file.write_text(json.dumps({"paths": {"apks": str(apk_dir), "work": str(p / "work"), "reports": str(p / "reports")}}))

            with mock.patch("lib.inventory.inventory") as mock_inv, \
                 mock.patch("lib.static.analyse_apk", return_value={"package": "pkg", "counts": {}}) as mock_static, \
                 mock.patch("lib.sca.run") as mock_sca, \
                 mock.patch("lib.mobsf.run") as mock_mobsf, \
                 mock.patch("lib.report.run", return_value=0) as mock_report:
                rc = A.main(["all", "--config", str(cfg_file), "--jobs", "2", "--skip", "dynamic"])
                self.assertEqual(rc, 0)
                self.assertEqual(mock_inv.call_count, 2)
                self.assertEqual(mock_static.call_count, 2)
                self.assertEqual(mock_sca.call_count, 2)
                self.assertEqual(mock_mobsf.call_count, 2)
                mock_report.assert_called_once()

    def test_parallel_jobs_serialises_shared_services(self):
        import threading
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk_dir = p / "apks"
            apk_dir.mkdir()
            apk1 = apk_dir / "app1.apk"
            apk2 = apk_dir / "app2.apk"
            apk1.write_bytes(b"PK")
            apk2.write_bytes(b"PK")

            cfg_file = p / "config.json"
            cfg_file.write_text(json.dumps({"paths": {"apks": str(apk_dir), "work": str(p / "work"), "reports": str(p / "reports")}}))

            active_services = 0
            max_active = 0
            lock = threading.Lock()

            def _mobsf_action(*args, **kwargs):
                nonlocal active_services, max_active
                with lock:
                    active_services += 1
                    if active_services > max_active:
                        max_active = active_services
                time.sleep(0.02)
                with lock:
                    active_services -= 1

            def _dynamic_action(*args, **kwargs):
                nonlocal active_services, max_active
                with lock:
                    active_services += 1
                    if active_services > max_active:
                        max_active = active_services
                time.sleep(0.02)
                with lock:
                    active_services -= 1

            with mock.patch("lib.inventory.inventory"), \
                 mock.patch("lib.static.analyse_apk", return_value={"package": "pkg", "counts": {}}), \
                 mock.patch("lib.sca.run"), \
                 mock.patch("lib.mobsf.run", side_effect=_mobsf_action), \
                 mock.patch("lib.dynamic.run", side_effect=_dynamic_action), \
                 mock.patch("lib.report.run", return_value=0):
                rc = A.main(["all", "--config", str(cfg_file), "--jobs", "2", "--with-dynamic"])
                self.assertEqual(rc, 0)
                self.assertEqual(max_active, 1, "MobSF and dynamic must be mutually serialised")

    def test_parallel_jobs_strict_error_propagation(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk_dir = p / "apks"
            apk_dir.mkdir()
            apk1 = apk_dir / "app1.apk"
            apk2 = apk_dir / "app2.apk"
            apk1.write_bytes(b"PK")
            apk2.write_bytes(b"PK")

            cfg_file = p / "config.json"
            cfg_file.write_text(json.dumps({"paths": {"apks": str(apk_dir), "work": str(p / "work"), "reports": str(p / "reports")}}))

            with mock.patch("lib.inventory.inventory", side_effect=C.StageUnavailable("tool missing")):
                rc = A.main(["all", "--config", str(cfg_file), "--jobs", "2", "--strict"])
                self.assertEqual(rc, 2)

    def test_parallel_jobs_runs_stages_concurrently(self):
        import threading
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk_dir = p / "apks"
            apk_dir.mkdir()
            apk1 = apk_dir / "app1.apk"
            apk2 = apk_dir / "app2.apk"
            apk1.write_bytes(b"PK")
            apk2.write_bytes(b"PK")

            cfg_file = p / "config.json"
            cfg_file.write_text(json.dumps({"paths": {"apks": str(apk_dir), "work": str(p / "work"), "reports": str(p / "reports")}}))

            concurrent_workers = 0
            max_concurrent = 0
            lock = threading.Lock()
            barrier = threading.Barrier(2)

            def _static_action(*args, **kwargs):
                nonlocal concurrent_workers, max_concurrent
                with lock:
                    concurrent_workers += 1
                    if concurrent_workers > max_concurrent:
                        max_concurrent = concurrent_workers
                try:
                    barrier.wait(timeout=2.0)
                except threading.BrokenBarrierError:
                    pass
                with lock:
                    concurrent_workers -= 1
                return {"package": "pkg", "counts": {}}

            with mock.patch("lib.inventory.inventory"), \
                 mock.patch("lib.static.analyse_apk", side_effect=_static_action), \
                 mock.patch("lib.sca.run"), \
                 mock.patch("lib.mobsf.run"), \
                 mock.patch("lib.report.run", return_value=0):
                rc = A.main(["all", "--config", str(cfg_file), "--jobs", "2", "--skip", "dynamic"])
                self.assertEqual(rc, 0)
                self.assertEqual(max_concurrent, 2, "Unsynchronized stages must run in parallel")


class TestObfuscatedFixtureSmoke(unittest.TestCase):
    """Integration smoke test against apks/sec-fixture-obfuscated.apk.

    Opt-in via SECAUDIT_SMOKE=1 to keep the fast unit test suite under ~2.2 seconds.
    """

    FIXTURE_PATH = ROOT / "apks" / "sec-fixture-obfuscated.apk"

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    @unittest.skipUnless(
        os.environ.get("SECAUDIT_SMOKE") == "1",
        "opt-in integration smoke test; run with SECAUDIT_SMOKE=1",
    )
    def test_obfuscated_fixture_smali_fallback_end_to_end(self):
        self.assertTrue(self.FIXTURE_PATH.is_file(), f"missing {self.FIXTURE_PATH}")
        res = S.analyse_apk(self.FIXTURE_PATH)
        findings = res.get("findings", [])
        smali_findings = [f for f in findings if f.get("extra", {}).get("engine") == "smali" or f.get("engine") == "smali"]
        self.assertTrue(len(smali_findings) > 0, "Smali fallback must produce findings for obfuscated fixture")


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
        A._validate_cli_args(argparse.Namespace(apk=None, duration=None, jobs=None, config=None))


class TestConsistentLogging(unittest.TestCase):
    """Consistent structured logging format across levels and modules."""

    def test_all_levels_emit_expected_tags_and_streams(self):
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": ""}), \
             mock.patch("sys.stdout", out), \
             mock.patch("sys.stderr", err):
            C.log("starting")
            C.ok("done")
            C.warn("careful")
            C.info("note")
            C.err("boom")
        self.assertEqual(
            out.getvalue().splitlines(),
            ["[+] starting", "[ok] done", "[!] careful", "[i] note"],
        )
        self.assertEqual(err.getvalue().splitlines(), ["[x] boom"])

    def test_module_prefix_formatting(self):
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": ""}), \
             mock.patch("sys.stdout", out), \
             mock.patch("sys.stderr", err):
            C.log("running", module="static")
            C.err("failed", module="mobsf")
        self.assertEqual(out.getvalue().strip(), "[+] static: running")
        self.assertEqual(err.getvalue().strip(), "[x] mobsf: failed")

    def test_optional_timestamp_prefix(self):
        for truthy in ("1", "true", "yes", "on", "TRUE", "Yes"):
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": truthy}), \
                 mock.patch("sys.stdout", out):
                C.info("timed", module="static")
            self.assertRegex(out.getvalue().strip(), r"^\d{2}:\d{2}:\d{2} \[i\] static: timed$")

        for falsy in ("", "0", "false", "no", "off"):
            out_off = io.StringIO()
            with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": falsy}), \
                 mock.patch("sys.stdout", out_off):
                C.info("untimed")
            self.assertEqual(out_off.getvalue().strip(), "[i] untimed")

    def test_empty_message_and_module_sanitization(self):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": ""}), \
             mock.patch("sys.stdout", out):
            C.log("")
            C.warn("ok", module="stat\r\nic\n")
        lines = out.getvalue().splitlines()
        self.assertEqual(lines, ["[+] ", "[!] static: ok"])

    def test_die_routes_through_err_format(self):
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"SECAUDIT_LOG_TS": ""}), \
             mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                C.die("bad input", code=3)
        self.assertEqual(cm.exception.code, 3)
        self.assertEqual(err.getvalue().strip(), "[x] FATAL: bad input")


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
        apk = str(self.root / "nested.apk")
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
        for tokens, service, action, expected in cases:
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
                with mock.patch.object(Z, "export", return_value=True) as export:
                    self.assertEqual(A.main(tokens), 0)
                    export.assert_called_once_with(out_dir, cfg=mock.ANY)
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


class TestTempDirCleanup(unittest.TestCase):
    """Temporary scratch and fallback directories are cleaned reliably."""

    def setUp(self):
        self.old_fallback = dict(C._FALLBACK_DIRS)
        self.old_temps = set(C._TEMP_DIRS)
        C._FALLBACK_DIRS.clear()
        C._TEMP_DIRS.clear()

    def tearDown(self):
        C.cleanup_temp_dirs(include_empty_fallbacks=True)
        C._FALLBACK_DIRS.clear()
        C._FALLBACK_DIRS.update(self.old_fallback)
        C._TEMP_DIRS.clear()
        C._TEMP_DIRS.update(self.old_temps)

    def test_temp_dir_context_cleans_on_success_and_exception(self):
        with C.temp_dir() as td:
            self.assertTrue(td.is_dir())
            self.assertEqual(td.stat().st_mode & 0o777, 0o700)
            (td / "scratch.txt").write_text("x", encoding="utf-8")
            self.assertIn(td, C._TEMP_DIRS)
        self.assertFalse(td.exists())
        self.assertNotIn(td, C._TEMP_DIRS)

        captured_path = None
        with self.assertRaises(RuntimeError):
            with C.temp_dir() as td2:
                captured_path = td2
                (td2 / "scratch.txt").write_text("y", encoding="utf-8")
                raise RuntimeError("boom")
        self.assertIsNotNone(captured_path)
        self.assertFalse(captured_path.exists())

    def test_cleanup_removes_empty_fallback_but_preserves_populated_fallback(self):
        with tempfile.TemporaryDirectory() as root:
            empty_fb = Path(root) / "secaudit-work-empty"
            empty_fb.mkdir()
            populated_fb = Path(root) / "secaudit-reports-full"
            populated_fb.mkdir()
            report_file = populated_fb / "app-report.md"
            report_file.write_text("# Report", encoding="utf-8")

            C._FALLBACK_DIRS["work"] = empty_fb
            C._FALLBACK_DIRS["reports"] = populated_fb

            removed = C.cleanup_temp_dirs(include_empty_fallbacks=True)
            self.assertEqual(removed, 1)
            self.assertFalse(empty_fb.exists())
            self.assertTrue(report_file.exists())

    def test_cleanup_skips_symlinks_and_respects_empty_flag(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / "external"
            target.mkdir()
            (target / "keep.txt").write_text("keep", encoding="utf-8")
            link = Path(root) / "secaudit-tmp-link"
            link.symlink_to(target)
            C._TEMP_DIRS.add(link)

            empty_fb = Path(root) / "secaudit-work-empty"
            empty_fb.mkdir()
            C._FALLBACK_DIRS["work"] = empty_fb

            removed = C.cleanup_temp_dirs(include_empty_fallbacks=False)
            self.assertEqual(removed, 0)
            self.assertTrue(target.exists() and (target / "keep.txt").exists())
            self.assertTrue(empty_fb.exists())

            removed2 = C.cleanup_temp_dirs(include_empty_fallbacks=True)
            self.assertEqual(removed2, 1)
            self.assertFalse(empty_fb.exists())

    def test_is_writable_leaves_no_probe_files(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / "work"
            self.assertTrue(C._is_writable(target))
            self.assertEqual(list(target.iterdir()), [])

    def test_static_move_failure_cleans_old_apktool_only_on_decode_success(self):
        manifest_xml = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.pkg.moved">\n'
            '    <application android:label="MovedApp" />\n'
            '</manifest>'
        )
        for decode_succeeds in (True, False):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                work = root / "work"
                apk = root / "app_stem.apk"
                apk.write_bytes(b"PK")
                stem_apktool = work / "app_stem" / "apktool"
                pkg_apktool = work / "com.pkg.moved" / "apktool"

                def fake_decode(_apk, outdir):
                    outdir.mkdir(parents=True, exist_ok=True)
                    (outdir / "AndroidManifest.xml").write_text(manifest_xml, encoding="utf-8")
                    if outdir == stem_apktool:
                        return outdir
                    return outdir if decode_succeeds else None

                with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(root / "reports")}), \
                     mock.patch.object(S, "decode", side_effect=fake_decode), \
                     mock.patch.object(S, "decompile", return_value=None), \
                     mock.patch.object(INV, "inventory", return_value={"package": "com.pkg.moved", "cert": {"v2": True}, "badging": {}}), \
                     mock.patch.object(S.shutil, "move", side_effect=OSError("EXDEV")):
                    S.analyse_apk(apk, skip_decompile=True, cfg={"paths": {"work": str(work)}})

                if decode_succeeds:
                    self.assertFalse(stem_apktool.exists())
                else:
                    self.assertTrue(stem_apktool.exists())

    def test_atexit_cleanup_is_registered(self):
        src = (Path(C.__file__).parent / "paths.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        registered = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "atexit"
            and node.func.attr == "register"
            and node.args
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id == "cleanup_temp_dirs"
        ]
        self.assertEqual(len(registered), 1)


class TestTimeoutProgressHandling(unittest.TestCase):
    """Long-running subprocess calls report periodic progress and retain timeout output."""

    def test_progress_heartbeats_emitted_during_slow_command(self):
        import threading as real_threading

        two_ticks = real_threading.Event()
        msgs: list[str] = []

        def fake_info(msg="", **kwargs):
            msgs.append(msg)
            if len(msgs) >= 2:
                two_ticks.set()

        def slow_run(cmd, **kwargs):
            two_ticks.wait(timeout=2.0)
            return CompletedProcess(cmd, 0, "ok", "")

        with mock.patch("lib.common.subprocess.run", side_effect=slow_run), \
             mock.patch.object(C, "info", side_effect=fake_info):
            res = C.run(["jadx", "app.apk"], timeout=120, progress_interval=0.01, progress_label="jadx decompile")

        self.assertEqual(res.returncode, 0)
        self.assertGreaterEqual(len(msgs), 2)
        self.assertTrue(all("still running: jadx decompile" in m and "/120s elapsed" in m for m in msgs))

    def test_default_heartbeat_activated_for_long_timeout(self):
        waits: list[float] = []

        class FakeEvent:
            def wait(self, interval):
                waits.append(interval)
                return True

            def set(self):
                pass

        class FakeThread:
            def __init__(self, target=None, daemon=False):
                self._target = target

            def start(self):
                if self._target:
                    self._target()

            def join(self, timeout=None):
                pass

        fake_threading = type("FakeThreading", (), {"Event": FakeEvent, "Thread": FakeThread})()
        with mock.patch("lib.common.subprocess.run", return_value=CompletedProcess(["jadx"], 0, "", "")), \
             mock.patch.object(C, "threading", fake_threading):
            C.run(["jadx", "app.apk"], timeout=600)

        self.assertEqual(waits, [30.0])

    def test_progress_disabled_when_interval_zero_or_short_timeout(self):
        msgs: list[str] = []
        created: list = []

        class SpyThreading:
            Event = staticmethod(lambda: None)

            @staticmethod
            def Thread(*args, **kwargs):
                created.append((args, kwargs))
                raise AssertionError("Thread should not be created")

        with mock.patch("lib.common.subprocess.run", return_value=CompletedProcess(["echo"], 0, "", "")), \
             mock.patch.object(C, "info", side_effect=msgs.append), \
             mock.patch.object(C, "threading", SpyThreading()):
            C.run(["echo", "a"], timeout=10)
            C.run(["echo", "b"], timeout=120, progress_interval=0)
        self.assertEqual(created, [])
        self.assertEqual(msgs, [])

    def test_timeout_preserves_partial_stdout_and_stderr(self):
        exc = subprocess.TimeoutExpired(
            ["apktool", "d"],
            timeout=10,
            output=b"decoded 12 classes\n",
            stderr=b"WARN: slow smali\n",
        )
        warns: list[str] = []
        with mock.patch("lib.common.subprocess.run", side_effect=exc), \
             mock.patch.object(C, "warn", side_effect=warns.append):
            res = C.run(["apktool", "d"], timeout=10, check=False)

        self.assertEqual(res.returncode, 124)
        self.assertEqual(res.stdout, "decoded 12 classes\n")
        self.assertIn("WARN: slow smali", res.stderr)
        self.assertIn("timeout after 10s", res.stderr)
        self.assertEqual(len(warns), 1)
        self.assertIn("timeout (10s)", warns[0])

    def test_timeout_with_check_true_reraises_and_stops_heartbeat(self):
        exc = subprocess.TimeoutExpired(["jadx"], timeout=120)
        with mock.patch("lib.common.subprocess.run", side_effect=exc):
            with self.assertRaises(subprocess.TimeoutExpired):
                C.run(["jadx"], timeout=120, check=True, progress_interval=0.05)

    def test_capture_false_nonzero_and_heartbeat_do_not_crash(self):
        with mock.patch("lib.common.subprocess.run", return_value=CompletedProcess(["tool"], 1, None, None)), \
             mock.patch.object(C, "err") as m_err:
            with self.assertRaises(SystemExit) as cm:
                C.run(["tool", "--nvdApiKey", "super-secret-nvd-key"], capture=False, check=True, progress_interval=0.05)
        self.assertEqual(cm.exception.code, 2)
        err_msg = m_err.call_args[0][0]
        self.assertNotIn("super-secret-nvd-key", err_msg)
        self.assertIn("--nvdApiKey [REDACTED]", err_msg)

    def test_cli_flag_and_stderr_secrets_redacted_on_failure_and_timeout(self):
        exc = subprocess.TimeoutExpired(
            ["dc", "--nvdApiKey", "nvd-secret-1234"],
            timeout=5,
            output=b"api_key=leaky_stdout_secret",
            stderr=b"token=leaky_stderr_secret",
        )
        warns: list[str] = []
        with mock.patch("lib.common.subprocess.run", side_effect=exc), \
             mock.patch.object(C, "warn", side_effect=warns.append):
            res = C.run(["dc", "--nvdApiKey", "nvd-secret-1234"], timeout=5, check=False)
        self.assertNotIn("nvd-secret-1234", warns[0])
        self.assertIn("--nvdApiKey [REDACTED]", warns[0])
        self.assertNotIn("leaky_stdout_secret", res.stdout)
        self.assertNotIn("leaky_stderr_secret", res.stderr)

        with mock.patch("lib.common.subprocess.run", return_value=CompletedProcess(["dc"], 1, "", "password=stderr_pw")), \
             mock.patch.object(C, "err") as m_err:
            with self.assertRaises(SystemExit):
                C.run(["dc", "--nvdApiKey=inline-secret"], check=True)
        err_msg = m_err.call_args[0][0]
        self.assertNotIn("inline-secret", err_msg)
        self.assertNotIn("stderr_pw", err_msg)

    def test_static_and_sca_pass_progress_labels(self):
        from lib import sca as SCA

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk = root / "app.apk"
            apk.write_bytes(b"PK")
            tool_bin = root / "tool"
            tool_bin.write_text("#!/bin/sh\n", encoding="utf-8")

            seen_labels: list[str | None] = []

            def fake_run(cmd, **kwargs):
                seen_labels.append(kwargs.get("progress_label"))
                return CompletedProcess(cmd, 0, "", "")

            with mock.patch.object(C, "tool", return_value=str(tool_bin)), \
                 mock.patch.object(C, "java_bin", return_value="java"), \
                 mock.patch.object(C, "run", side_effect=fake_run):
                S.decode(apk, root / "ap")
                S.decompile(apk, root / "jd")
                SCA._run_dc([apk], root / "dc", "proj")

        self.assertEqual(seen_labels, ["apktool decode", "jadx decompile", "dependency-check"])


class TestDeduplicationLogging(unittest.TestCase):
    """Finding deduplication logs auditable merge summaries without leaking noise."""

    def test_cross_engine_and_exact_merges_log_summary(self):
        findings = [
            {"rule_id": "CRYPTO-ECB", "severity": "high", "confidence": "likely",
             "evidence": "static ECB", "location": "A.java", "source": "static"},
            {"rule_id": "MOBSF-android_aes_ecb", "severity": "high", "confidence": "likely",
             "evidence": "mobsf ECB", "location": "B.java", "source": "mobsf"},
            {"rule_id": "DYN-CRYPTO-ECB", "severity": "high", "confidence": "confirmed",
             "evidence": "dyn ECB", "location": "runtime", "source": "dynamic"},
            {"rule_id": "WEB-JS-ENABLED", "severity": "medium", "confidence": "confirmed",
             "evidence": "setJavaScriptEnabled(true)", "location": "W.java:10", "source": "static"},
            {"rule_id": "WEB-JS-ENABLED", "severity": "medium", "confidence": "confirmed",
             "evidence": "setJavaScriptEnabled(true)", "location": "W.java:10", "source": "static"},
        ]
        infos: list[tuple[str, str]] = []
        with mock.patch.object(C, "info", side_effect=lambda msg="", **kw: infos.append((msg, kw.get("module", "")))):
            merged = R._merge_duplicates(findings)

        self.assertEqual(len(merged), 2)
        self.assertEqual(len(infos), 1)
        msg, mod = infos[0]
        self.assertEqual(mod, "report")
        self.assertIn("deduplicated 3 finding(s) (5 -> 2)", msg)
        self.assertIn("CRYPTO-ECB x2 (cross-engine+mobsf)", msg)
        self.assertIn("WEB-JS-ENABLED x1 (exact)", msg)

    def test_cve_merge_logged_with_cve_reason(self):
        findings = [
            {"rule_id": "SCA-CVE", "cve": "CVE-2023-0001", "dependency": "foo-1.0.jar",
             "version": "1.0", "evidence": "e1", "location": "foo-1.0.jar", "source": "sca"},
            {"rule_id": "SCA-OSV", "osv_id": "GHSA-xxxx", "aliases": ["CVE-2023-0001"],
             "dependency": "foo-1.0.jar", "version": "1.0", "evidence": "e2", "location": "foo-1.0.jar", "source": "sca-osv"},
        ]
        infos: list[str] = []
        with mock.patch.object(C, "info", side_effect=lambda msg="", **kw: infos.append(msg)):
            merged = R._merge_duplicates(findings)

        self.assertEqual(len(merged), 1)
        self.assertEqual(len(infos), 1)
        self.assertIn("SCA-CVE x1 (cve)", infos[0])

    def test_no_duplicates_emits_no_log_and_score_suppresses_log(self):
        unique = [
            {"rule_id": "CRYPTO-ECB", "severity": "high", "confidence": "likely", "evidence": "a", "source": "static"},
            {"rule_id": "WEB-JS-ENABLED", "severity": "medium", "confidence": "likely", "evidence": "b", "source": "static"},
        ]
        dup = unique + [
            {"rule_id": "MOBSF-android_aes_ecb", "severity": "high", "confidence": "likely", "evidence": "c", "source": "mobsf"},
        ]
        with mock.patch.object(C, "info") as m_info:
            R._merge_duplicates(unique)
            R._merge_duplicates(dup, log_summary=False)
            R._score(dup)
        m_info.assert_not_called()

    def test_truncates_long_rule_list_in_summary_log(self):
        findings = []
        for i in range(10):
            f = {"rule_id": f"RULE-{i:02d}", "severity": "low", "confidence": "likely",
                 "evidence": f"ev-{i}", "location": f"F{i}.java", "source": "static"}
            findings.extend([f, dict(f)])
        infos: list[str] = []
        with mock.patch.object(C, "info", side_effect=lambda msg="", **kw: infos.append(msg)):
            merged = R._merge_duplicates(findings)

        self.assertEqual(len(merged), 10)
        self.assertEqual(len(infos), 1)
        self.assertIn("deduplicated 10 finding(s) (20 -> 10)", infos[0])
        self.assertIn("+2 more rule(s)", infos[0])

    def test_summary_log_ordering_unknown_bucket_and_secret_safety(self):
        findings = [
            {"rule_id": "RULE-B", "severity": "low", "confidence": "likely",
             "evidence": 'ed.putString("token", "multi word secret")',
             "snippet": 'password="top-secret-snippet"',
             "location": "https://host/cb?api_key=leak_url_key", "source": "static"},
            {"rule_id": "RULE-B", "severity": "low", "confidence": "likely",
             "evidence": 'ed.putString("token", "multi word secret")',
             "snippet": 'password="top-secret-snippet"',
             "location": "https://host/cb?api_key=leak_url_key", "source": "static"},
            {"rule_id": "RULE-A", "severity": "low", "confidence": "likely",
             "evidence": "a", "location": "A.java", "source": "static"},
            {"rule_id": "RULE-A", "severity": "low", "confidence": "likely",
             "evidence": "a", "location": "A.java", "source": "static"},
            {"rule_id": "RULE-A", "severity": "low", "confidence": "likely",
             "evidence": "a", "location": "A.java", "source": "static"},
            {"rule_id": "", "severity": "low", "confidence": "likely",
             "evidence": "u", "location": "U.java", "source": "static"},
            {"rule_id": "", "severity": "low", "confidence": "likely",
             "evidence": "u", "location": "U.java", "source": "static"},
        ]
        infos: list[str] = []
        with mock.patch.object(C, "info", side_effect=lambda msg="", **kw: infos.append(msg)):
            merged = R._merge_duplicates(findings)

        self.assertEqual(len(merged), 3)
        self.assertEqual(len(infos), 1)
        msg = infos[0]
        # Highest fold count first (RULE-A x2), then RULE-B x1 and UNKNOWN x1 alphabetically.
        self.assertIn("RULE-A x2 (exact), RULE-B x1 (exact), UNKNOWN x1 (exact)", msg)
        for secret in ("multi word secret", "top-secret-snippet", "leak_url_key"):
            self.assertNotIn(secret, msg)


class TestRuleOccurrenceCounts(unittest.TestCase):
    """Per-rule occurrence counts aggregate cleanly and render in reports."""

    def test_occurrence_count_lookup_and_fallbacks(self):
        self.assertEqual(R._occurrence_count({"occurrences": 7}), 7)
        self.assertEqual(R._occurrence_count({"extra": {"occurrences": 4}}), 4)
        self.assertEqual(R._occurrence_count({"occurrences": True, "locations": [{"file": "A.java"}, {"file": "B.java"}]}), 2)
        self.assertEqual(R._occurrence_count({"extra": "unexpected-non-dict"}), 1)
        self.assertEqual(R._occurrence_count({"rule_id": "X"}), 1)

    def test_merge_into_reconciles_occurrences_without_double_counting(self):
        dst = {"rule_id": "CRYPTO-ECB", "occurrences": 12, "locations": [{"file": "A.java"}], "source": "static"}
        src = {"rule_id": "MOBSF-android_aes_ecb", "occurrences": 4, "locations": [{"file": "B.java"}], "source": "mobsf"}
        R._merge_into(dst, src)
        self.assertEqual(dst["occurrences"], 12)

        dst2 = {"rule_id": "LOG-SENSITIVE", "locations": [{"file": f"F{i}.java"} for i in range(3)], "source": "static"}
        src2 = {"rule_id": "DYN-LOG-SENSITIVE", "occurrences": 9, "locations": [{"file": "runtime"}], "source": "dynamic"}
        R._merge_into(dst2, src2)
        self.assertEqual(dst2["occurrences"], 9)

        dst3 = {"rule_id": "LOG-SENSITIVE", "extra": {"occurrences": 2}, "source": "static"}
        src3 = {"rule_id": "DYN-LOG-SENSITIVE", "occurrences": 6, "source": "dynamic"}
        R._merge_into(dst3, src3)
        self.assertEqual(dst3["occurrences"], 6)
        self.assertEqual(dst3["extra"]["occurrences"], 6)

        # Explicit counts win over differing path spellings across merged locations.
        dst4 = {"rule_id": "NET-CLEARTEXT", "occurrences": 2, "locations": [{"file": "src/A.java"}], "source": "static"}
        src4 = {"rule_id": "MOBSF-android_cleartext", "occurrences": 2, "locations": [{"file": "A.java"}, {"file": "B.java"}], "source": "mobsf"}
        R._merge_into(dst4, src4)
        self.assertEqual(dst4["occurrences"], 2)

    def test_rule_occurrences_aggregation_and_sorting(self):
        findings = [
            {"rule_id": "LOW-MANY", "severity": "low", "occurrences": 2},
            {"rule_id": "LOW-MANY", "severity": "low", "occurrences": 3},
            {"rule_id": "HIGH-FEW", "severity": "high", "occurrences": 4},
            {"rule_id": "CRIT-ONE", "severity": "critical"},
        ]
        rows = R._rule_occurrences(findings)
        self.assertEqual([(r["rule_id"], r["findings"], r["occurrences"]) for r in rows], [
            ("LOW-MANY", 2, 5),
            ("HIGH-FEW", 1, 4),
            ("CRIT-ONE", 1, 1),
        ])
        self.assertEqual(R._rule_occurrences_section([]), "")

    def test_block_renders_occurrences_when_tracked_or_multiple(self):
        b_multi = R._block({
            "rule_id": "LOG-SENSITIVE", "title": "Log secret", "severity": "medium",
            "masvs": "MASVS-STORAGE-2", "confidence": "confirmed", "location": "A.java:10",
            "evidence": "20 occurrence(s)", "occurrences": 20,
        }, 1)
        self.assertIn("- **Occurrences:** 20", b_multi)

        b_single = R._block({
            "rule_id": "MANIFEST-DEBUGGABLE", "title": "Debuggable", "severity": "high",
            "masvs": "MASVS-RESILIENCE-1", "confidence": "confirmed", "location": "AndroidManifest.xml",
            "evidence": "debuggable=true", "occurrences": 1,
        }, 2)
        self.assertNotIn("- **Occurrences:**", b_single)

    def test_render_app_includes_rule_occurrences_in_markdown_and_json(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            reports = root / "reports"
            app_dir = work / "com.example.occ"
            app_dir.mkdir(parents=True)
            reports.mkdir()
            apk = root / "occ.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json", {"package": "com.example.occ", "sha256": "abc"})
            C.write_json(app_dir / "static.json", {
                "package": "com.example.occ",
                "findings": [
                    {"rule_id": "LOG-SENSITIVE", "title": "Sensitive log", "severity": "high",
                     "confidence": "confirmed", "location": "A.java:1", "evidence": "ev1", "occurrences": 7},
                    {"rule_id": "NET-CLEARTEXT", "title": "Cleartext", "severity": "medium",
                     "confidence": "likely", "location": "B.java:2", "evidence": "ev2", "occurrences": 3},
                ],
            })

            with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                res_md = R.render_app(apk, fmt="markdown")
                md_text = res_md.path.read_text(encoding="utf-8")
                res_json = R.render_app(apk, fmt="json")
                json_doc = json.loads(res_json.path.read_text(encoding="utf-8"))

            self.assertIn("### 1.3 Occurrences by rule", md_text)
            self.assertIn("| `LOG-SENSITIVE` | High | 1 | 7 |", md_text)
            self.assertIn("| `NET-CLEARTEXT` | Medium | 1 | 3 |", md_text)
            self.assertIn("- **Occurrences:** 7", md_text)
            self.assertNotIn("rule_summary", json_doc["metadata"])
            self.assertEqual(
                [(r["rule_id"], r["occurrences"]) for r in json_doc["metadata"]["rule_occurrences"]],
                [("LOG-SENSITIVE", 7), ("NET-CLEARTEXT", 3)],
            )

        # MobSF normaliser preserves pre-cap occurrence count.
        rep = {
            "code_analysis": {
                "findings": {
                    "many_hits": {
                        "metadata": {"severity": "medium", "description": "desc"},
                        "files": {f"F{i}.java": str(i) for i in range(20)},
                    }
                }
            }
        }
        mobsf_findings = M._normalise(rep, cfg={"report": {"evidence_locations": 5}})
        self.assertEqual(len(mobsf_findings[0]["locations"]), 5)
        self.assertEqual(mobsf_findings[0]["occurrences"], 20)


class TestConfigurableEvidenceLocationCap(unittest.TestCase):
    """report.evidence_locations cap applies uniformly across scanners and report renderers."""

    def test_shared_helper_validates_and_defaults(self):
        self.assertEqual(C.evidence_locations_cap({}), 15)
        self.assertEqual(C.evidence_locations_cap({"report": {"evidence_locations": 25}}), 25)
        for invalid in (True, False, 0, -4, "abc"):
            self.assertEqual(C.evidence_locations_cap({"report": {"evidence_locations": invalid}}), 15)
        self.assertIs(S._evidence_locations_cap, C.evidence_locations_cap)
        self.assertIs(M._evidence_locations_cap, C.evidence_locations_cap)
        self.assertIs(R._evidence_locations_cap, C.evidence_locations_cap)

    def test_block_respects_configured_cap_above_and_below_legacy_eight(self):
        finding = {
            "rule_id": "LOG-SENSITIVE",
            "title": "Sensitive logging",
            "severity": "medium",
            "masvs": "MASVS-STORAGE-2",
            "confidence": "confirmed",
            "location": "File0.java:1",
            "evidence": "12 hits",
            "locations": [{"file": f"File{i}.java", "line": i + 1} for i in range(12)],
            "files": [f"Raw{i}.java" for i in range(12)],
        }
        high_cap_block = R._block(finding, 1, cfg={"report": {"evidence_locations": 12}})
        self.assertIn("`File11.java:12`", high_cap_block)
        self.assertIn("`Raw11.java`", high_cap_block)
        self.assertNotIn("_(truncated; cap", high_cap_block)

        low_cap_block = R._block(finding, 1, cfg={"report": {"evidence_locations": 3}})
        self.assertIn("`File2.java:3`", low_cap_block)
        self.assertNotIn("`File3.java:4`", low_cap_block)
        self.assertNotIn("`Raw3.java`", low_cap_block)
        self.assertIn("**Files:** `Raw0.java`, `Raw1.java`, `Raw2.java` _(truncated; cap 3)_", low_cap_block)
        self.assertIn("**More:** `File0.java:1`, `File1.java:2`, `File2.java:3` _(truncated; cap 3)_", low_cap_block)

    def test_scan_code_to_render_app_honors_configured_cap(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "src"
            src.mkdir()
            lines = ["public class LogMany { public void f() {"]
            for i in range(10):
                lines.append(f'    Log.d("TAG", "secret token value {i}");')
            lines.append("}}")
            (src / "LogMany.java").write_text("\n".join(lines), encoding="utf-8")

            work = root / "work"
            reports = root / "reports"
            app_dir = work / "com.example.cap"
            app_dir.mkdir(parents=True)
            reports.mkdir()
            apk = root / "cap.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json", {"package": "com.example.cap", "sha256": "abc"})

            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}, "report": {"evidence_locations": 4}})
            scanned = S.scan_code(src, app_package="com.example.cap", cfg=cfg)
            # Verify unflattened extra.locations renders cleanly in _block too.
            matched_obj = next(f for f in scanned if f.rule_id == "LOG-SENSITIVE")
            unflattened_block = R._block(matched_obj.as_dict(), 1, cfg=cfg)
            self.assertIn("_(truncated; cap 4)_", unflattened_block)

            flat = []
            for f in scanned:
                d = f.as_dict()
                d.update(d.pop("extra", {}) or {})
                flat.append(d)
            C.write_json(app_dir / "static.json", {"package": "com.example.cap", "findings": flat})

            with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                res_md = R.render_app(apk, cfg=cfg, fmt="markdown", include_potential=True)
                md_text = res_md.path.read_text(encoding="utf-8")
                res_json = R.render_app(apk, cfg=cfg, fmt="json", include_potential=True)
                json_doc = json.loads(res_json.path.read_text(encoding="utf-8"))

            self.assertEqual(len(json_doc["findings"][0]["locations"]), 4)
            self.assertTrue(json_doc["findings"][0]["locations_truncated"])
            self.assertEqual(json_doc["findings"][0]["occurrences"], 10)
            self.assertIn("_(truncated; cap 4)_", md_text)

    def test_render_dispatch_passes_cfg_to_markdown_and_html(self):
        finding = {
            "rule_id": "NET-CLEARTEXT",
            "title": "Cleartext",
            "severity": "medium",
            "confidence": "likely",
            "location": "A0.java:1",
            "evidence": "10 hits",
            "locations": [{"file": f"A{i}.java", "line": i + 1} for i in range(10)],
        }
        cfg = {"report": {"evidence_locations": 10}}
        md = R.render([finding], fmt="markdown", cfg=cfg)
        html_out = R.render([finding], fmt="html", cfg=cfg)
        self.assertIn("A9.java:10", md)
        self.assertIn("A9.java:10", html_out)


class TestOfflineOsvAndDiscovery(unittest.TestCase):
    """Offline OSV DB queries, META-INF/*.version R8 discovery, and cross-engine SCA dedupe."""

    @staticmethod
    def _sample_advisories() -> list[dict]:
        return [
            {
                "id": "GHSA-w33c-445m-f8w7",
                "aliases": ["CVE-2023-3635"],
                "summary": "OkHttp GzipSource integer overflow",
                "database_specific": {"severity": "HIGH"},
                "affected": [
                    {
                        "package": {"ecosystem": "Maven", "name": "com.squareup.okhttp3:okhttp"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "4.0.0"},
                                    {"fixed": "4.10.0"},
                                ],
                            }
                        ],
                    }
                ],
            },
            {
                "id": "OSV-OPENSSL-111",
                "aliases": ["CVE-2023-0286"],
                "summary": "OpenSSL X.400 type confusion",
                "database_specific": {"severity": "HIGH"},
                "affected": [
                    {
                        "package": {"ecosystem": "Generic", "name": "openssl", "purl": "pkg:generic/openssl"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "1.1.1"},
                                    {"fixed": "1.1.1t"},
                                ],
                            }
                        ],
                    }
                ],
            },
            {
                "id": "GHSA-withdrawn-0001",
                "aliases": ["CVE-2099-0001"],
                "withdrawn": "2024-01-01T00:00:00Z",
                "affected": [
                    {
                        "package": {"ecosystem": "Maven", "name": "androidx.core:core"},
                        "versions": ["1.12.0"],
                    }
                ],
            },
        ]

    def test_offline_osv_db_directory_zip_and_json_no_network(self):
        from lib import osv

        advisories = self._sample_advisories()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            zip_db = root / "osv-maven.zip"
            with zipfile.ZipFile(zip_db, "w") as z:
                for adv in advisories:
                    z.writestr(f"Maven/{adv['id']}.json", json.dumps(adv))

            dir_db = root / "osv-dir"
            (dir_db / "Maven").mkdir(parents=True)
            for adv in advisories:
                (dir_db / "Maven" / f"{adv['id']}.json").write_text(json.dumps(adv), encoding="utf-8")

            json_db = root / "osv-index.json"
            json_db.write_text(json.dumps({"vulns": advisories}), encoding="utf-8")

            deps = [
                {
                    "fileName": "META-INF/com.squareup.okhttp3_okhttp.version",
                    "group": "com.squareup.okhttp3",
                    "artifact": "okhttp",
                    "version": "4.9.0",
                    "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp@4.9.0"],
                },
                {
                    "fileName": "META-INF/androidx.core_core.version",
                    "group": "androidx.core",
                    "artifact": "core",
                    "version": "1.12.0",
                    "identifiers": ["pkg:maven/androidx.core/core@1.12.0"],
                },
                {
                    "fileName": "okhttp3-4.12.0.dex",
                    "group": "com.squareup.okhttp3",
                    "artifact": "okhttp3",
                    "version": "4.12.0",
                    "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp3@4.12.0"],
                },
                {
                    "fileName": "lib/arm64-v8a/libcrypto.so",
                    "group": None,
                    "artifact": "openssl",
                    "version": "1.1.1q",
                    "identifiers": ["pkg:generic/openssl@1.1.1q"],
                },
                {
                    "fileName": "lib/arm64-v8a/libcrypto-patched.so",
                    "group": None,
                    "artifact": "openssl",
                    "version": "1.1.1w",
                    "identifiers": ["pkg:generic/openssl@1.1.1w"],
                },
            ]

            with mock.patch("requests.post", side_effect=AssertionError("offline OSV DB must not call network")):
                for db_target in (zip_db, dir_db, json_db):
                    stats: dict = {}
                    hits = osv.query_batch(
                        deps,
                        cfg={"enabled": False, "offline_db_path": str(db_target)},
                        stats=stats,
                    )
                    self.assertEqual(stats["mode"], "offline_db")
                    cves = {h["cve"] for h in hits}
                    self.assertEqual(cves, {"CVE-2023-3635", "CVE-2023-0286"}, f"mismatch on {db_target}")
                    # Patched okhttp@4.12.0, patched openssl@1.1.1w, and withdrawn advisory must not match.
                    self.assertEqual(len(hits), 2)

                # DEX okhttp3@4.9.0 without META-INF also matches upstream Maven com.squareup.okhttp3:okhttp advisories.
                dex_only_hits = osv.query_batch(
                    [{
                        "fileName": "okhttp3-4.9.0.dex",
                        "group": "com.squareup.okhttp3",
                        "artifact": "okhttp3",
                        "version": "4.9.0",
                        "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp3@4.9.0"],
                    }],
                    cfg={"enabled": False, "offline_db_path": str(zip_db)},
                )
                self.assertEqual([h["cve"] for h in dex_only_hits], ["CVE-2023-3635"])

    def test_sca_run_offline_db_on_r8_apk_with_meta_inf_and_native_banners(self):
        from lib import sbom as SB
        from lib import sca

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            db_zip = root / "offline_osv.zip"
            with zipfile.ZipFile(db_zip, "w") as dz:
                for adv in self._sample_advisories():
                    dz.writestr(f"vulns/{adv['id']}.json", json.dumps(adv))

            apk = root / "r8_modern.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("AndroidManifest.xml", b"manifest")
                z.writestr("META-INF/com.squareup.okhttp3_okhttp.version", "4.9.0\n")
                z.writestr("META-INF/androidx.core_core.version", "1.12.0\n")
                z.writestr("classes.dex", b"Lokhttp3/OkHttpClient; okhttp/4.9.0 Lkotlin/jvm/internal/Intrinsics;")
                z.writestr("lib/arm64-v8a/libcrypto.so", b"\x00OpenSSL 1.1.1q  5 Jul 2022\x00")

            cfg = C.Config({
                "paths": {"work": str(work), "reports": str(root / "reports")},
                "sca": {
                    "include_dex_fingerprints": True,
                    "osv": {
                        "enabled": False,
                        "offline_db_path": str(db_zip),
                    },
                },
                "sbom": {"enabled": True, "spdx": True, "include_dex_fingerprints": True},
            })

            with mock.patch("requests.post", side_effect=AssertionError("no network in offline mode")), \
                 mock.patch("lib.sca._run_dc", return_value=None):
                rc = sca.run([apk], cfg=cfg)
                self.assertEqual(rc, 0)

            app_work = C.workdir_for(apk, cfg=cfg)
            sca_doc = C.read_json(app_work / "sca.json")
            self.assertIn("osv: queried (offline db; 2 finding(s))", sca_doc["db_state"])
            finding_cves = {f["cve"] for f in sca_doc["findings"]}
            self.assertEqual(finding_cves, {"CVE-2023-3635", "CVE-2023-0286"})

            dep_purls = {p for d in sca_doc["dependencies"] for p in d.get("identifiers", [])}
            self.assertIn("pkg:maven/com.squareup.okhttp3/okhttp@4.9.0", dep_purls)
            self.assertIn("pkg:maven/androidx.core/core@1.12.0", dep_purls)
            self.assertIn("pkg:generic/openssl@1.1.1q", dep_purls)
            self.assertIn("pkg:maven/org.jetbrains.kotlin/kotlin-stdlib", dep_purls)

            info = SB.export_sbom(apk, cfg=cfg, workdir=app_work)
            self.assertEqual(info["components"], 4)
            cdx = C.read_json(app_work / SB.CDX_FILENAME)
            spdx = C.read_json(app_work / SB.SPDX_FILENAME)
            self.assertEqual(SB.validate_cyclonedx(cdx), [])
            self.assertEqual(SB.validate_spdx(spdx), [])

    def test_osv_scanner_inherits_sca_offline_db_dir_when_empty(self):
        from lib import osv_scanner as OS

        with tempfile.TemporaryDirectory() as td:
            db_dir = Path(td) / "osv_db"
            db_dir.mkdir()
            (db_dir / "adv.json").write_text("{}", encoding="utf-8")
            resolved, _, _ = OS._offline_db_limits({
                "analyzers": {"osv_scanner": {"enabled": True, "offline_db_dir": ""}},
                "sca": {"osv": {"offline_db_path": str(db_dir)}},
            })
            self.assertEqual(resolved, str(db_dir))

    def test_correlate_deduplicates_sca_cve_across_meta_inf_and_osv_scanner(self):
        from lib import correlate

        f_osv = {
            "rule_id": "SCA-OSV",
            "title": "CVE-2023-3635 in META-INF/com.squareup.okhttp3_okhttp.version",
            "severity": "high",
            "confidence": "confirmed",
            "dependency": "META-INF/com.squareup.okhttp3_okhttp.version",
            "location": "META-INF/com.squareup.okhttp3_okhttp.version",
            "cve": "CVE-2023-3635",
            "aliases": ["CVE-2023-3635", "GHSA-w33c-445m-f8w7"],
            "version": "4.9.0",
            "source": "osv",
        }
        f_scanner = {
            "rule_id": "SCA-OSV",
            "title": "GHSA-w33c-445m-f8w7 in com.squareup.okhttp3:okhttp",
            "severity": "medium",
            "confidence": "confirmed",
            "dependency": "com.squareup.okhttp3:okhttp",
            "location": "com.squareup.okhttp3:okhttp",
            "cve": "CVE-2023-3635",
            "aliases": ["GHSA-w33c-445m-f8w7", "CVE-2023-3635"],
            "version": "4.9.0",
            "source": "osv_scanner",
        }
        # Distinct Maven groups both named "core" must not merge onto one finding.
        f_core_a = {
            "rule_id": "SCA-OSV",
            "title": "CVE-2024-1111 in META-INF/androidx.core_core.version",
            "severity": "medium",
            "confidence": "confirmed",
            "dependency": "META-INF/androidx.core_core.version",
            "location": "META-INF/androidx.core_core.version",
            "cve": "CVE-2024-1111",
            "version": "1.12.0",
            "source": "osv",
        }
        f_core_b = {
            "rule_id": "SCA-OSV",
            "title": "CVE-2024-1111 in com.other:core",
            "severity": "medium",
            "confidence": "confirmed",
            "dependency": "com.other:core",
            "location": "com.other:core",
            "cve": "CVE-2024-1111",
            "version": "1.12.0",
            "source": "osv_scanner",
        }
        res = correlate.correlate_findings([f_osv, f_scanner, f_core_a, f_core_b])
        self.assertEqual(len(res), 3)
        merged_ok = next(r for r in res if r.get("cve") == "CVE-2023-3635")
        self.assertIn("osv", merged_ok.get("sources", []))
        self.assertIn("osv_scanner", merged_ok.get("sources", []))

    def test_offline_osv_edge_cases_version_empty_corrupt_zip_symlinks_and_null_cap(self):
        from lib import osv

        # Empty version strings and empty OSV range events must not raise ValueError.
        self.assertIsInstance(osv._compare_versions("1.0.0", ""), int)
        self.assertIsInstance(osv._compare_versions("", "+build1"), int)
        self.assertFalse(osv._version_in_range("1.0.0", {"type": "ECOSYSTEM", "events": [{"introduced": ""}]}))

        adv = self._sample_advisories()[0]
        dep = {
            "fileName": "META-INF/com.squareup.okhttp3_okhttp.version",
            "group": "com.squareup.okhttp3",
            "artifact": "okhttp",
            "version": "4.9.0",
            "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp@4.9.0"],
        }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_dir = root / "db_dir"
            db_dir.mkdir()
            (db_dir / "corrupt.zip").write_bytes(b"not a zip archive")

            # Zip containing symlink entries + valid advisory; symlinks must not exhaust entry cap.
            good_zip = db_dir / "valid.zip"
            with zipfile.ZipFile(good_zip, "w") as z:
                for i in range(10):
                    zi = zipfile.ZipInfo(f"Maven/sym_{i}.json")
                    zi.create_system = 3
                    zi.external_attr = (stat.S_IFLNK | 0o777) << 16
                    z.writestr(zi, "/etc/passwd")
                z.writestr("Maven/good.json", json.dumps(adv))

            stats: dict = {}
            hits = osv.query_batch(
                [dep],
                cfg={
                    "enabled": False,
                    "offline_db_path": str(db_dir),
                    "max_offline_db_bytes": None,
                },
                stats=stats,
            )
            self.assertEqual([h["cve"] for h in hits], ["CVE-2023-3635"])
            self.assertEqual(stats["db_entries_scanned"], 1)

            # Tilde expansion must occur cleanly in query_offline_db.
            with self.assertRaises(FileNotFoundError) as ctx:
                osv.query_offline_db([dep], "~/nonexistent_secaudit_osv_db")
            self.assertNotIn("~", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
