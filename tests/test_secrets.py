"""Secret detection: the entropy/format classification engine, resource scans, and third-party code partitioning."""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
from lib import common as C
from lib import report as R
from lib import rules_code as RC
from lib import secrets as SEC
from lib import static as S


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
        self.assertNotIn("### 4.1 Third-Party Dependencies", rep_content)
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

        # Heading levels are pinned as exact lines so a drift to a deeper or
        # shallower level cannot pass as a substring.
        rep_lines2 = rep_content2.splitlines()
        findings_part = rep_content2.split("## 4. Findings", 1)[1].split("## 5. Methodology", 1)[0]
        self.assertIn("### 4.1 Third-Party Dependencies", rep_lines2)
        # An h3 subsection of §4: it renders inside the Findings section (an
        # "##"-level heading numbered 4.1 would read as a top-level section).
        self.assertIn("### 4.1 Third-Party Dependencies", findings_part.splitlines())
        # Packages nest under the section (h4) and their finding blocks under
        # the package (h5) — not as siblings of the section heading.
        self.assertIn("#### com.google.firebase (1 finding(s) — 1 high)", rep_lines2)
        self.assertLess(
            findings_part.index("### 4.1 Third-Party Dependencies"),
            findings_part.index("#### com.google.firebase"),
        )
        self.assertIn("##### 1. Command execution in SDK", findings_part.splitlines())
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
        self.assertIn("#### com.example.sdk (5 finding(s)", section)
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
        self.assertIn("### 4.1 Third-Party Dependencies", rep_content.splitlines())
        self.assertIn("#### com.google.firebase", rep_content)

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


class TestFormatAwareThresholds(unittest.TestCase):
    """Context-sensitive floors: strongly sensitive key names relax the
    toolkit default length/entropy thresholds; placeholder fillers and very
    short values stay dismissed; explicit operator floors always govern."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_strong_key_short_credential_classifies(self):
        # The motivating shape: a real password length assigned to a
        # password-bearing key name, below the generic 16-char floor.
        k, sev, conf, _ = SEC.classify("Sup3rS3cret!", key_hint="db_password")
        self.assertEqual(k, "credential")
        self.assertEqual(sev, "high")
        self.assertEqual(conf, "potential")

        # Bare/plural token and credential key forms reach the same path.
        for key in ("db_token", "credentials", "user_auth", "auth_key"):
            k, _, _, _ = SEC.classify("Sup3rS3cret!", key_hint=key)
            self.assertEqual(k, "credential", key)

        # An 8-char moderate-entropy password is caught; a 7-char one is not.
        k, _, _, _ = SEC.classify("Xk3$mQ9z", key_hint="password")
        self.assertEqual(k, "credential")
        k, _, _, reason = SEC.classify("hunter2", key_hint="db_password")
        self.assertEqual(k, "non_secret")
        self.assertIn("below threshold", reason)

    def test_generic_key_short_value_stays_dismissed(self):
        # Credential-adjacent nouns that pass the keyword gate but do not name
        # the credential keep the configured floors.
        k, _, _, reason = SEC.classify("Sup3rS3cret!", key_hint="encryption_key")
        self.assertEqual(k, "non_secret")
        self.assertIn("below threshold 16", reason)

        k, _, _, _ = SEC.classify("Sup3rS3cret!", key_hint="bearer")
        self.assertEqual(k, "non_secret")

        # Keys without any sensitive keyword never classify.
        k, _, _, _ = SEC.classify("Sup3rS3cret!", key_hint="app_name")
        self.assertEqual(k, "non_secret")

    def test_generic_key_long_random_value_still_classifies(self):
        # The generic keyword path is unchanged: long high-entropy values on
        # generic key names remain findings.
        k, sev, conf, _ = SEC.classify("xK9mQ2vNp7wR4tZ9qLb", key_hint="encryption_key")
        self.assertEqual(k, "credential")
        self.assertEqual(sev, "high")
        self.assertEqual(conf, "potential")

        k, _, _, _ = SEC.classify("xK9mQ2vNp7wR4tZ9qLbA", key_hint="bearer")
        self.assertEqual(k, "credential")

        # The classic generic finding is unchanged too.
        k, _, _, _ = SEC.classify("abcdef1234567890", key_hint="client_secret")
        self.assertEqual(k, "credential")

    def test_auth_keyword_bounds(self):
        # The bounded auth forms match credential material only: a bare
        # ``auth`` or qualified auth compound classifies, lookalike words
        # never reach the sensitive-key path.
        k, _, _, _ = SEC.classify("Sup3rS3cret!", key_hint="auth_token_value")
        self.assertEqual(k, "credential")  # qualified auth compound, like password_hash
        k, _, _, _ = SEC.classify("Sup3rS3cret!", key_hint="author_id")
        self.assertEqual(k, "non_secret")
        k, _, _, _ = SEC.classify("Sup3rS3cret!", key_hint="authorization_header")
        self.assertEqual(k, "non_secret")

    def test_placeholder_values_never_classify(self):
        for val in ("changeme", "change_me", "change-me", "CHANGE_ME1", "changeit",
                    "dummy", "DUMMY1234", "sample", "test", "TEST1234",
                    "xxxx", "XXXXXXXX", "****", "....", "____", "####"):
            k, sev, _, reason = SEC.classify(val, key_hint="password")
            self.assertEqual(k, "non_secret", val)
            self.assertEqual(sev, "info", val)
            self.assertIn("Placeholder", reason, val)

        # Real-looking values on the same keys still classify.
        k, _, _, _ = SEC.classify("Sup3rS3cret!", key_hint="password")
        self.assertEqual(k, "credential")

    def test_placeholder_guard_matches_exact_fillers_only(self):
        # The guard matches whole filler literals, not values that merely
        # contain or extend a filler word; those are judged by the floors.
        k, _, _, reason = SEC.classify("dummy", key_hint="client_secret")
        self.assertEqual(k, "non_secret")
        self.assertIn("Placeholder", reason)

        k, _, _, _ = SEC.classify("testkey123456", key_hint="client_secret")
        self.assertEqual(k, "credential")

        k, _, _, _ = SEC.classify("testing", key_hint="client_secret")
        self.assertEqual(k, "non_secret")  # 7 chars, below the relaxed length floor

    def test_absolute_minimum_length(self):
        # Values shorter than the absolute minimum are dismissed regardless of
        # how sensitive the key name is.
        k, _, _, reason = SEC.classify("abc12", key_hint="password")
        self.assertEqual(k, "non_secret")
        self.assertIn("absolute minimum", reason)

        # The absolute minimum holds even when the caller lowers the floors.
        k, _, _, reason = SEC.classify("abc12", key_hint="password", min_length=1, min_entropy=0.0)
        self.assertEqual(k, "non_secret")
        self.assertIn("absolute minimum", reason)

    def test_strong_relaxation_applies_only_at_default_floors(self):
        # An explicitly raised floor is honored verbatim on a strong key.
        k, _, _, _ = SEC.classify("Sup3rS3cret!", key_hint="db_password", min_entropy=4.5)
        self.assertEqual(k, "non_secret")
        k, _, _, _ = SEC.classify("Sup3rS3cret!", key_hint="db_password", min_length=32)
        self.assertEqual(k, "non_secret")

        # An explicitly lowered floor is honored verbatim (never re-relaxed
        # downward and never raised): a 9-char value passes the relaxed
        # default length floor of 8 but not the caller's explicit 10.
        k, _, _, reason = SEC.classify("Xk3$mQ9zP", key_hint="password", min_length=10)
        self.assertEqual(k, "non_secret")
        self.assertIn("below threshold 10", reason)

        k, _, _, _ = SEC.classify("aaaabbbb", key_hint="api_key", min_entropy=1.0, min_length=8)
        self.assertEqual(k, "credential")
        k, _, _, _ = SEC.classify("aaaabbbb", key_hint="password", min_entropy=1.0, min_length=8)
        self.assertEqual(k, "credential")

    def test_keyword_gate_extension_bounded(self):
        # The gate extension admits bare token/credential keys without
        # admitting lookalike words.
        k, _, _, _ = SEC.classify("xK9mQ2vNp7wR4tZ", key_hint="tokenize")
        self.assertEqual(k, "non_secret")
        k, _, _, _ = SEC.classify("xK9mQ2vNp7wR4tZ", key_hint="credentialize")
        self.assertEqual(k, "non_secret")
        k, _, _, _ = SEC.classify("xK9mQ2vNp7wR4tZ", key_hint="db_token")
        self.assertEqual(k, "credential")

    def test_structural_formats_precede_thresholds(self):
        # Structural token formats classify exactly as before, regardless of
        # key name or the relaxed floors.
        for val, kind, sev in (
            ("sk_live_9f2a7c41b6e3d5801abf9a8b7c6d5e4f", "credential", "critical"),
            ("AKIAIOSFODNN7EXAMPLE", "credential", "critical"),
            ("ghp_123456789012345678901234567890123456", "credential", "critical"),
            ("xoxb-1234567890-123456789012-abcdefghijklmnopqrstuvwx", "credential", "high"),
        ):
            k, s, conf, _ = SEC.classify(val)
            self.assertEqual(k, kind, val)
            self.assertEqual(s, sev, val)

        jwt_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        k, sev, conf, _ = SEC.classify(jwt_token, key_hint="auth")
        self.assertEqual(k, "credential")
        self.assertEqual(sev, "high")
        self.assertEqual(conf, "likely")

    def test_short_credential_in_code_scan(self):
        # End to end through the code rule path: a 12-char DB password on a
        # strongly sensitive key name becomes a SECRET-ASSIGN finding, while
        # the placeholder and generic-key equivalents stay silent.
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "Creds.java").write_text(
                'class Creds {\n'
                '    private static final String DB_PASSWORD = "Sup3rS3cret!";\n'
                '    private static final String TEST_PASSWORD = "changeme123";\n'
                '}\n'
            )
            findings = S.scan_code(src)
            assign = [f for f in findings if f.rule_id == "SECRET-ASSIGN"]
            self.assertEqual(len(assign), 1)
            self.assertEqual(assign[0].confidence, "potential")

    def test_short_credential_in_resource_scan(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            values = root / "res" / "values"
            values.mkdir(parents=True)
            (values / "strings.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<resources>\n'
                '    <string name="db_password">Sup3rS3cret!</string>\n'
                '    <string name="api_key_hint">changeme</string>\n'
                '</resources>\n'
            )
            findings = S.scan_resources(root)
            assign = [f for f in findings if f.rule_id == "SECRET-ASSIGN"]
            self.assertEqual(len(assign), 1)
            self.assertIn("res/values/strings.xml", assign[0].location)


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

    def test_distinct_secrets_on_one_line_survive_dedupe(self):
        """Two different secrets sharing one line are both reported; an
        overlapping pattern emitting the same value still deduplicates."""
        raw_dir = self.root / "res" / "raw"
        raw_dir.mkdir(parents=True)
        (raw_dir / "bundle.properties").write_text(
            'api_key=abcdef1234567890 client_secret=uvwxyz9876543210qrstuv\n'
        )
        findings = S.scan_resources(self.root)
        assign = [f for f in findings if f.rule_id == "SECRET-ASSIGN"]
        self.assertEqual(len(assign), 2)
        self.assertEqual(len({f.location for f in assign}), 1)
        # Each finding carries its own (redacted) value evidence.
        self.assertNotIn("abcdef1234567890", assign[0].snippet)
        self.assertNotIn("uvwxyz9876543210qrstuv", assign[1].snippet)

        # Minified JSON: both credentials live on the single content line.
        assets = self.root / "assets"
        assets.mkdir(exist_ok=True)
        (assets / "config.min.json").write_text(
            json.dumps({"api_key": "a7c41b6e3d5801abf9a8", "secret_key": "e5f29d8c7014bb36cd90"})
        )
        findings = S.scan_resources(self.root)
        json_assigns = [f for f in findings
                        if f.rule_id == "SECRET-ASSIGN" and "config.min.json" in f.location]
        self.assertEqual(len(json_assigns), 2)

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

    def test_is_jwt_valid_and_malformed_base64(self):
        import base64

        def _b64(raw: bytes) -> str:
            return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

        hdr = _b64(b'{"alg":"HS256","typ":"JWT"}')
        pay = _b64(b'{"sub":"1"}')
        valid = f"{hdr}.{pay}.sig"
        self.assertTrue(SEC.is_jwt(valid))
        # Header length 13 (13 % 4 == 1) raises binascii.Error on base64 decode.
        self.assertFalse(SEC.is_jwt("A" * 13 + ".eyJhIjoxfQ.sig"))
        # Valid base64 header without alg/typ claims.
        plain_hdr = _b64(b'{"foo":"bar"}')
        no_claims = f"{plain_hdr}.{pay}.sig"
        self.assertFalse(SEC.is_jwt(no_claims))
        self.assertFalse(SEC.is_jwt("not.a.valid.jwt"))


class TestRedactionGrammarParity(unittest.TestCase):
    """Ensure redaction covers suffixed/uppercase/digit keys, smali fields, and static IVs."""

    def test_suffixed_uppercase_and_digit_keys_masked_standalone_and_in_schema(self):
        from lib import schema as SC

        cases = [
            ('api_key_v2 = "sk1234567890abcdef";', "sk1234567890abcdef"),
            ('API_KEY_PROD = "sk9876543210fedcba";', "sk9876543210fedcba"),
            ('db_password_2 = "supersecretvalue";', "supersecretvalue"),
            ('client_secret_dev = "secretvalue12345";', "secretvalue12345"),
            ('auth-token-canary = "canarytoken12345";', "canarytoken12345"),
            ('api_key2 = "digitonlykey12345";', "digitonlykey12345"),
            ('api_key2_prod = "digitsuffixprod99";', "digitsuffixprod99"),
            ('api_key__v2 = "doublesepkey12345";', "doublesepkey12345"),
            ('{"API_KEY_STAGING": "jsonsecretvalue99"}', "jsonsecretvalue99"),
        ]
        for raw, canary in cases:
            with self.subTest(raw=raw):
                out = C.redact(raw)
                self.assertIn("[REDACTED]", out)
                self.assertNotIn(canary, out)
                self.assertEqual(out, C.redact(out))

                finding = SC.from_static({
                    "rule_id": "SECRET-ASSIGN",
                    "title": "Hardcoded credential-shaped literal",
                    "severity": "high",
                    "masvs": "MASVS-STORAGE-2",
                    "confidence": "potential",
                    "evidence": raw,
                    "snippet": raw,
                    "location": "sources/com/example/Cfg.java:10",
                    "locations": [{"file": "sources/com/example/Cfg.java", "line": 10, "snippet": raw}],
                })
                import json as _json
                d = finding.to_dict()
                serialized = _json.dumps(d)
                self.assertNotIn(canary, serialized)
                self.assertIn("[REDACTED]", serialized)
                self.assertNotIn(canary, finding.evidence.text)
                self.assertNotIn(canary, finding.evidence.snippet)
                for loc in d.get("locations") or ():
                    self.assertNotIn(canary, _json.dumps(loc))

    def test_smali_field_constant_masks_literal_and_preserves_descriptor(self):
        cases = [
            (
                '.field public static final API_KEY:Ljava/lang/String; = "sk1234567890abcdef"',
                "sk1234567890abcdef",
            ),
            (
                '.field private static final API_KEY_V2:Ljava/lang/String; = "smalisecretv299"',
                "smalisecretv299",
            ),
            (
                r'.field public static final CLIENT_SECRET:Ljava/lang/String; = \"escsmali99999\"',
                "escsmali99999",
            ),
        ]
        for raw, canary in cases:
            with self.subTest(raw=raw):
                out = C.redact(raw)
                self.assertIn(":Ljava/lang/String;", out)
                self.assertIn("[REDACTED]", out)
                self.assertNotIn(canary, out)
                self.assertEqual(out, C.redact(out))

        uninit = ".field public static final API_KEY:Ljava/lang/String;"
        self.assertEqual(C.redact(uninit), uninit)

        benign = '.field public static final APP_NAME:Ljava/lang/String; = "MySampleApp"'
        self.assertEqual(C.redact(benign), benign)

        # Embedded escaped quotes, non-String descriptors, long modifiers, and
        # truncated declarations must still mask the entire value without
        # corrupting the descriptor.
        embedded = r'.field public static final API_KEY:Ljava/lang/String; = \"foo\\\"barTail\"'
        out_emb = C.redact(embedded)
        self.assertIn(":Ljava/lang/String;", out_emb)
        self.assertNotIn("foo", out_emb)
        self.assertNotIn("barTail", out_emb)
        self.assertIn("[REDACTED]", out_emb)
        self.assertEqual(out_emb, C.redact(out_emb))

        embedded_slash = r'.field public static final API_KEY:Ljava/lang/String; = \"foo\\\"/barTail\"'
        out_slash = C.redact(embedded_slash)
        self.assertNotIn("barTail", out_slash)
        self.assertIn('"[REDACTED]', out_slash.replace(r'\"', '"'))

        esc_comment = r'.field public static final API_KEY:Ljava/lang/String; = \"only_secret\" // note \"x\"'
        out_comment = C.redact(esc_comment)
        self.assertNotIn("only_secret", out_comment)
        self.assertIn(r'// note \"x\"', out_comment)

        prim = ".field public static final API_KEY:I = 0x1234"
        out_prim = C.redact(prim)
        self.assertIn(":I = [REDACTED]", out_prim)
        self.assertNotIn("0x1234", out_prim)
        self.assertEqual(out_prim, C.redact(out_prim))

        unpackaged = '.field public static final API_KEY:LString; = "secret123"'
        out_unp = C.redact(unpackaged)
        self.assertIn(':LString; = "[REDACTED]"', out_unp)
        self.assertNotIn("secret123", out_unp)
        self.assertEqual(out_unp, C.redact(out_unp))

        long_mod = '.field public static final synthetic ' + ("a" * 190) + ' API_KEY:Ljava/lang/String; = "secret123"'
        out_long = C.redact(long_mod)
        self.assertIn(':Ljava/lang/String; = "[REDACTED]"', out_long)
        self.assertNotIn("secret123", out_long)
        self.assertEqual(out_long, C.redact(out_long))

        truncated = 'api_key: Lfoo/bar; = "real_secret"'
        out_trunc = C.redact(truncated)
        self.assertIn(': Lfoo/bar; = "[REDACTED]"', out_trunc)
        self.assertNotIn("real_secret", out_trunc)
        self.assertEqual(out_trunc, C.redact(out_trunc))

        # Descriptor skipping must never fire after `=` or on lowercase `l.../`.
        for raw, canary in (
            ("api_key = Lfoo/bar;", "Lfoo/bar;"),
            ("api_key = live/prod;", "live/prod;"),
            ("password = local/dev; # comment", "local/dev;"),
            ("password = Lorg/secret;=x", "Lorg/secret;=x"),
            ("static_iv = live/secret12345;", "live/secret12345;"),
            ("STATIC_IV = Lfoo/bar/baz/qux;", "Lfoo/bar/baz/qux;"),
            ("api_key: live/prod;", "live/prod;"),
            ("password: Z", "Z"),
        ):
            with self.subTest(raw=raw):
                out = C.redact(raw)
                self.assertIn("[REDACTED]", out)
                self.assertNotIn(canary, out)
                self.assertEqual(out, C.redact(out))

    def test_native_static_iv_keys_masked_without_redacting_prose(self):
        for key in ("static_iv", "default_iv", "fixed_iv", "hardcoded_iv", "static-iv", "STATIC_IV"):
            for sep in (" = ", "=", ": "):
                raw = f"{key}{sep}ABCDEFGHIJKLMNOPQR"
                with self.subTest(raw=raw):
                    out = C.redact(raw)
                    self.assertIn("[REDACTED]", out)
                    self.assertNotIn("ABCDEFGHIJKLMNOPQR", out)
                    self.assertEqual(out, C.redact(out))

        prose = "// Fixed IV: identical records encrypt to identical ciphertext prefixes."
        self.assertEqual(C.redact(prose), prose)

    def test_secret_assign_suffix_variants_parity_and_idempotency(self):
        import re
        from lib.rules.secrets_rules import SECRETS_RULES

        rule = next(r for r in SECRETS_RULES if r["id"] == "SECRET-ASSIGN")
        pat = re.compile(rule["regex"])
        bases = ("api_key", "API_KEY", "password", "DB_PASSWORD", "client_secret", "auth-token", "access_token")
        suffixes = ("", "_v2", "_PROD", "_2", "-dev", "-canary", "__old")
        digit_suffixes = ("2", "2_staging")
        canary = "paritySecretVal9876"
        for base in bases:
            for suffix in suffixes:
                sample = f'{base}{suffix} = "{canary}"'
                with self.subTest(sample=sample):
                    self.assertIsNotNone(pat.search(sample), f"SECRET-ASSIGN missed {sample!r}")
                    out = C.redact(sample)
                    self.assertIn("[REDACTED]", out)
                    self.assertNotIn(canary, out)
                    self.assertEqual(out, C.redact(out))
            for suffix in digit_suffixes:
                sample = f'{base}{suffix} = "{canary}"'
                with self.subTest(sample=sample):
                    out = C.redact(sample)
                    self.assertIn("[REDACTED]", out)
                    self.assertNotIn(canary, out)
                    self.assertEqual(out, C.redact(out))

    def test_secret_assign_linear_time_and_matches_valid_assignments(self):
        import re
        import time
        from lib.rules.secrets_rules import SECRETS_RULES

        rule = next(r for r in SECRETS_RULES if r["id"] == "SECRET-ASSIGN")
        pat = re.compile(rule["regex"])

        adversarial = 'String blob = "' + ("password_" * 11000) + '";'
        t0 = time.monotonic()
        self.assertIsNone(pat.search(adversarial))
        self.assertLess(time.monotonic() - t0, 0.2)

        for ws_adv in (
            "password" + (" " * 5000) + "x",
            "password: " + (" " * 5000) + "x",
            "password" + ("\t" * 5000) + "x",
        ):
            t0 = time.monotonic()
            self.assertIsNone(pat.search(ws_adv))
            self.assertLess(time.monotonic() - t0, 0.2)

        for valid in (
            'String apiKey = "abcd1234efgh5678";',
            'api_key_v2 = "sk1234567890abcdef";',
            'API_KEY_PROD = "sk9876543210fedcba";',
            '{"client_secret": "mysecretvalue123"}',
            r'String json = "{\"auth_token\": \"tokensecret12345\"}";',
            '"password"\n= "abcd12345678"',
            '"password"\r\n: "abcd12345678"',
            'com.example.android.internal.security.oauth2.configuration.module.client_secret = "abcd12345678"',
        ):
            with self.subTest(valid=valid):
                self.assertIsNotNone(pat.search(valid), f"SECRET-ASSIGN missed {valid!r}")


if __name__ == "__main__":
    unittest.main()
