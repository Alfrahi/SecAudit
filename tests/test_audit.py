"""Unit tests for SecAudit core library modules."""
import hashlib
import json
import os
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
from lib import dynamic as D
from lib import frida_setup as FS
from lib import inventory as INV
from lib import report as R
from lib import rules_code as RC
from lib import rules_manifest as RM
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

    def test_max_sev(self):
        self.assertEqual(C.max_sev(["info", "medium", "low"]), "medium")
        self.assertEqual(C.max_sev(["high", "critical", "medium"]), "critical")

    def test_sdk_tool_resolution(self):
        # Even if Android SDK is absent, find_sdk_tool should return None or string, not crash
        tool = C.find_sdk_tool("nonexistent_binary_xyz")
        self.assertIsNone(tool)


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


class TestInventoryCert(unittest.TestCase):
    def test_cert_info_fallback(self):
        apk_path = ROOT / "apks" / "sec-fixture-vuln.apk"
        if apk_path.exists():
            info = INV._cert_info(apk_path)
            self.assertNotIn("error", info)
            self.assertIn("SecAudit Fixture", "".join(info.get("signer_dn", [])))
            self.assertFalse(info.get("v1_only"))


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
            self.assertEqual(Z.cli(["zap", "start"]), 7)
            start.assert_called_once_with()

    def test_cli_export_uses_optional_directory(self):
        with mock.patch.object(Z, "export", return_value=True) as export:
            self.assertEqual(Z.cli(["export", "/tmp/out"]), 0)
            export.assert_called_once_with(Path("/tmp/out"))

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
        with mock.patch("subprocess.Popen", fake_popen), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=Exception("not running")), \
             mock.patch("time.sleep", return_value=None), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            Z.start()
        self.assertTrue(cmd_run)
        self.assertIn("api.key=secret_zap_token", cmd_run[0])
        self.assertIn("api.disablekey=false", cmd_run[0])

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
        with mock.patch.object(Z, "_EPHEMERAL_KEY", ""), \
             mock.patch("subprocess.Popen", fake_popen), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=Exception("not running")), \
             mock.patch("time.sleep", return_value=None), \
             mock.patch.dict(os.environ, {}, clear=True):
            Z.start()
        self.assertTrue(cmd_run)
        cmd = cmd_run[0]
        self.assertNotIn("api.addrs.addr.name=.*", cmd)
        addr = [arg for arg in cmd if arg.startswith("api.addrs.addr.name=")]
        self.assertEqual(len(addr), 1)
        self.assertIn("127\\.0\\.0\\.1|::1|localhost", addr[0])
        self.assertIn("api.addrs.addr.regex=true", cmd)
        self.assertIn("api.disablekey=false", cmd)
        key = [arg for arg in cmd if arg.startswith("api.key=")]
        self.assertEqual(len(key), 1)
        self.assertEqual(len(key[0].split("=", 1)[1]), 32)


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
        for event in ("unpin_accept", "unpin_hostname"):
            events = [{"hook": "ssl", "data": {"event": event}}]
            finding = D._collect_keys(events)["findings"][0]
            self.assertEqual(finding["rule_id"], "DYN-SSL-UNPIN", event)
            self.assertEqual(finding["severity"], "high", event)

    def test_unpin_hostname_from_emulator_channel_is_high(self):
        events = [{"hook": "emulator", "data": {"event": "unpin_hostname"}}]
        finding = D._collect_keys(events)["findings"][0]
        self.assertEqual(finding["rule_id"], "DYN-SSL-UNPIN")
        self.assertEqual(finding["severity"], "high")

    def test_options_are_injected_before_hook_scripts(self):
        script, _ = D.load_scripts(["09_emulator"], {"spoof": True})
        self.assertIn('globalThis.__SEC = {"spoof": true};', script)
        self.assertLess(script.index("globalThis.__SEC"), script.index("function __opts"))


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
        from lib import mobsf as M

        C.CONFIG = {"mobsf": {"api_url": "http://127.0.0.1:8000",
                              "api_key_env": "TEST_MOBSF_KEY",
                              "api_key": "fallback_token"}}
        with mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "env_token"}):
            url, headers = M._api()
            self.assertEqual(headers["Authorization"], "env_token")

        with mock.patch.dict(os.environ, {}, clear=True):
            os.environ.pop("TEST_MOBSF_KEY", None)
            url, headers = M._api()
            self.assertEqual(headers["Authorization"], "fallback_token")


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


if __name__ == "__main__":
    unittest.main()
