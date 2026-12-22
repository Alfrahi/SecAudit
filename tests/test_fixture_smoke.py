"""End-to-end fixture smoke tests (opt-in with SECAUDIT_SMOKE=1) over the vulnerable, clean, v1-only and obfuscated fixture APKs, plus the live-device smoke test."""

import os
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
from lib import common as C
from lib import dynamic as D
from lib import report as R
from lib import static as S


class TestFixtureSmoke(unittest.TestCase):
    """End-to-end integration smoke test against apks/sec-fixture-vuln.apk.

    Asserts that the static analysis pipeline against the tracked fixture APK
    reproducibly detects the core vulnerability rule set, keeps negative controls
    silent, and computes a critical non-zero risk score.

    Opt-in via SECAUDIT_SMOKE=1: the run drives the full static pipeline
    (apktool and jadx), so it is excluded from the fast unit suite by default.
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

    Opt-in via SECAUDIT_SMOKE=1: the run drives the full static pipeline
    (apktool and jadx), so it is excluded from the fast unit suite by default.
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


class TestDeviceSmoke(unittest.TestCase):
    """Device-backed dynamic analysis smoke test.

    Verifies runtime instrumentation with Frida on a live Android emulator or
    device: real hook firings and arbitration observations, plus the
    instrumentation-state record (attached / agent loaded / hooks installed
    and fired) so a run that measured nothing cannot pass.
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

        # Behavioral oracle, not an artefact-only pass: the instrumentation
        # must actually have attached, loaded the agent, installed hooks, and
        # observed them fire on the live fixture.
        runtime = findings_data.get("runtime") or {}
        self.assertIs(runtime.get("attached"), True, "session did not attach")
        self.assertIs(runtime.get("agent_loaded"), True, "agent did not load")
        self.assertIs(runtime.get("hooks_installed"), True,
                      f"hooks did not install: {runtime.get('hooks_installed')}")
        self.assertIs(runtime.get("hooks_fired"), True, "no hook event fired")
        proc_cov = findings_data.get("process_coverage") or {}
        self.assertTrue(proc_cov.get("instrumented_pids"),
                        "no process was recorded as instrumented")

        obs_by_rule = {o.get("rule_id"): o.get("observation") for o in obs_data}
        self.assertIn("CRYPTO-NOIV", obs_by_rule)
        self.assertEqual(obs_by_rule["CRYPTO-NOIV"], "refuted_by_observation")
        self.assertIn("WEB-SSL-ERROR", obs_by_rule)
        self.assertEqual(obs_by_rule["WEB-SSL-ERROR"], "corroborated")

        titles = [f.get("title", "") for f in findings]
        self.assertTrue(any("Sensitive data in DEBUG log" in t for t in titles), "debug log sensitive data finding missing")
        self.assertTrue(any("Sensitive value stored" in t for t in titles), "sensitive value storage finding missing")
        self.assertTrue(any("external storage" in t for t in titles), "external storage finding missing")


class TestCleanDeviceSmoke(unittest.TestCase):
    """Clean-control device smoke: the well-written fixture must instrument
    cleanly and produce no high/critical runtime finding.

    Opt-in like the vulnerable fixture's device smoke; the positive events
    assertion guards against a vacuous run where nothing was measured at all.
    """

    FIXTURE_PATH = ROOT / "apks" / "sec-fixture-clean.apk"

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    @unittest.skipUnless(
        os.environ.get("SECAUDIT_DEVICE") == "1" or "--requires-device" in sys.argv,
        "requires live Android device or emulator; run with --requires-device or SECAUDIT_DEVICE=1",
    )
    def test_clean_fixture_dynamic_run_is_measured_and_quiet(self):
        self.assertTrue(self.FIXTURE_PATH.is_file(), f"missing {self.FIXTURE_PATH}")
        ret = D.run([self.FIXTURE_PATH], duration=12)
        self.assertEqual(ret, 0, "dynamic stage failed")

        base = C.workdir_for(self.FIXTURE_PATH)
        findings_data = C.read_json(base / "dynamic" / "findings.json") or {}
        events_data = C.read_json(base / "dynamic" / "events.json") or []

        runtime = findings_data.get("runtime") or {}
        self.assertIs(runtime.get("attached"), True, "session did not attach")
        self.assertIs(runtime.get("agent_loaded"), True, "agent did not load")
        self.assertIs(runtime.get("hooks_fired"), True,
                      "no hook fired: the run measured nothing and must not read as clean")
        self.assertTrue(events_data, "no events captured at all")
        high_or_worse = [f for f in findings_data.get("findings", [])
                         if f.get("severity") in ("high", "critical")]
        self.assertEqual(high_or_worse, [],
                         f"clean fixture must not raise high/critical runtime findings: "
                         f"{[f.get('title') for f in high_or_worse]}")


class TestV1OnlyFixtureSmoke(unittest.TestCase):
    """Integration smoke test against apks/sec-fixture-v1only.apk.

    Opt-in via SECAUDIT_SMOKE=1: the run drives the full static pipeline
    (apktool and jadx), so it is excluded from the fast unit suite by default.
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


class TestObfuscatedFixtureSmoke(unittest.TestCase):
    """Integration smoke test against apks/sec-fixture-obfuscated.apk.

    Opt-in via SECAUDIT_SMOKE=1: the run drives the full static pipeline
    (apktool and jadx), so it is excluded from the fast unit suite by default.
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


if __name__ == "__main__":
    unittest.main()
