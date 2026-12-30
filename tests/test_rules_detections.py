"""Detection breadth: expanded static rules, the package-3 rule set, native and smali fallback rules, and the phase-4 breadth sweep."""

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
from lib import common as C
from lib import dynamic as D
from lib import inventory as INV
from lib import report as R
from lib import rules_code as RC
from lib import rules_manifest as RM
from lib import static as S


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

    def test_weak_cipher_suite_denylist_context_stays_uncertain(self):
        """A weak suite named in an exclusion/removal context is heuristic
        context (info/potential), not a high-certainty defect; the same
        literal in an enabled-suites allowlist stays high/likely."""
        deny = (
            'class Tls {\n'
            '    private static final Set<String> EXCLUDED_SUITES = Set.of("TLS_RSA_WITH_RC4_128_MD5");\n'
            '    void filter(String[] supported, SSLSocket s) {\n'
            '        List<String> enabled = new ArrayList<>();\n'
            '        for (String suite : supported) { if (!EXCLUDED_SUITES.contains(suite)) enabled.add(suite); }\n'
            '        s.setEnabledCipherSuites(enabled.toArray(new String[0]));\n'
            '    }\n'
            '}'
        )
        (self.src / "TlsDeny.java").write_text(deny)
        findings = [f for f in S.scan_code(self.src) if f.rule_id == "NET-WEAK-CIPHER-SUITE"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "info")
        self.assertEqual(findings[0].confidence, "potential")
        self.assertIn("not proven", findings[0].evidence)
        self.assertEqual(findings[0].extra.get("context"), "weak_cipher_denylist")

        allow = (
            'class Tls2 {\n'
            '    void enable(SSLSocket s) {\n'
            '        s.setEnabledCipherSuites(new String[]{"TLS_RSA_WITH_RC4_128_MD5"});\n'
            '    }\n'
            '}'
        )
        (self.src / "TlsDeny.java").unlink()
        (self.src / "TlsAllow.java").write_text(allow)
        findings = [f for f in S.scan_code(self.src) if f.rule_id == "NET-WEAK-CIPHER-SUITE"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].confidence, "likely")

    def test_manifest_allow_backup_omitted_is_context_not_defect(self):
        """Omitted android:allowBackup records the platform default as
        informational/potential context - device transport, OEM policy and
        user settings decide actual extraction, so it is never a medium
        defect - while an explicit true stays the confirmed finding."""
        # Explicit true -> confirmed medium (unchanged).
        data_true = {
            "flags": {"allowBackup": "true"},
            "sdk": {"targetSdkVersion": "34"},
            "components": [], "custom_perms": [], "uses_permissions": [],
        }
        f_true = [f for f in S.manifest_findings(data_true, [], None)
                  if f.rule_id == "MANIFEST-ALLOWBACKUP"]
        self.assertEqual(len(f_true), 1)
        self.assertEqual(f_true[0].severity, "medium")
        self.assertEqual(f_true[0].confidence, "confirmed")

        # Attribute omitted -> contextual informational evidence only.
        data_omitted = {
            "flags": {},
            "sdk": {"targetSdkVersion": "34"},
            "components": [], "custom_perms": [], "uses_permissions": [],
        }
        f_omitted = [f for f in S.manifest_findings(data_omitted, [], None)
                     if f.rule_id == "MANIFEST-ALLOWBACKUP"]
        self.assertEqual(len(f_omitted), 1)
        self.assertEqual(f_omitted[0].severity, "info")
        self.assertEqual(f_omitted[0].confidence, "potential")
        self.assertIn("not declared", f_omitted[0].evidence)
        self.assertIn("not proven", f_omitted[0].evidence)

        # An explicit false stays silent.
        data_false = {
            "flags": {"allowBackup": "false"},
            "sdk": {"targetSdkVersion": "34"},
            "components": [], "custom_perms": [], "uses_permissions": [],
        }
        self.assertFalse(any(f.rule_id == "MANIFEST-ALLOWBACKUP"
                             for f in S.manifest_findings(data_false, [], None)))

        # An unparsed manifest cannot prove the attribute is absent, so it
        # never claims the default either.
        unparsed = {
            "unparsed": True, "flags": {}, "sdk": {"targetSdkVersion": "34"},
            "components": [], "custom_perms": [], "uses_permissions": [],
        }
        self.assertFalse(any(f.rule_id == "MANIFEST-ALLOWBACKUP"
                             for f in S.manifest_findings(unparsed, [], None)))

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

        # The 3-arg form names an explicit (app-private) directory — the
        # recommended usage the rule's note documents as safe; only the
        # no-directory form lands in the default shared temp location.
        (self.src / "Temp.java").write_text(
            'class Temp { void f(Context ctx) throws Exception { File.createTempFile("cache", ".tmp", ctx.getCacheDir()); } }'
        )
        self.assertFalse(any(f.rule_id == "STORE-TEMP-FILE" for f in S.scan_code(self.src)))

        (self.src / "Temp.java").write_text(
            'class Temp { void f(Context ctx) { File f = new File(ctx.getCacheDir(), "cache.tmp"); } }'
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
            'class NetTest { String u = "http://api.backend.test/v1?api_key=AIzaSyD-1234567890abcdefghijklmnopqrstu"; }'
        )
        findings_net = S.scan_code(self.src)
        net_f = [f for f in findings_net if f.rule_id == "NET-CLEARTEXT"]
        self.assertEqual(len(net_f), 1)
        self.assertNotIn("1234567890abcdefghijklmnopqrstu", net_f[0].snippet)
        self.assertIn("[REDACTED]", net_f[0].snippet)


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
        # A provider that declares no FILE_PROVIDER_PATHS meta-data leaves the
        # broad <paths> resource unreachable through any FileProvider: it is
        # still reported, but as an informational lead rather than confirmed
        # exposure.
        root = self._tree(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<paths xmlns:android="http://schemas.android.com/apk/res/android">'
            '<root-path path="" /></paths>',
            provider='<provider android:name="com.example.MyProvider" '
                     'android:authorities="com.example.files" />')
        finding = self._paths(root)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.confidence, "potential")
        self.assertEqual(finding.severity, "info")
        self.assertNotIn("declared by", finding.evidence)
        self.assertIn("no provider references", finding.evidence)
        self.assertFalse(finding.extra.get("provider_referenced"))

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
            "LOG-SENSITIVE": ('Log.d("TAG", "password=logSecretVal99");', "logSecretVal99"),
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

    def test_smali_pending_intent_creation_flagged_and_anchored_first(self):
        # The smali twin of the Java IPC-PENDING-MUTABLE rule: a class jadx
        # could not decompile that creates a mutable PendingIntent must not
        # lose the base detection.  The finding anchors to the FIRST live
        # occurrence (scan order), never to an arbitrary last-per-file hit.
        app = self.src / "smali" / "com" / "app"
        app.mkdir(parents=True)
        (app / "Multi.smali").write_text(
            ".class public Lcom/app/Multi;\n"
            ".super Ljava/lang/Object;\n"
            ".method public first()V\n"
            "    .locals 1\n"
            "    invoke-static {}, Landroid/app/PendingIntent;->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;\n"
            "    move-result-object v0\n"
            "    return-void\n"
            ".end method\n"
            ".method public second()V\n"
            "    .locals 1\n"
            "    invoke-static {}, Landroid/app/PendingIntent;->getActivity(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;\n"
            "    move-result-object v0\n"
            "    return-void\n"
            ".end method\n")
        findings = S.scan_smali(self.src)
        mutable = [f for f in findings if f.rule_id == "IPC-PENDING-MUTABLE"]
        self.assertEqual(len(mutable), 1)
        f = mutable[0]
        self.assertEqual(f.extra["occurrences"], 2)
        self.assertEqual(f.location, "smali/com/app/Multi.smali:5")
        self.assertIn("getBroadcast", f.snippet)
        self.assertNotIn("getActivity", f.snippet)
        self.assertEqual(f.extra["locations"][0]["line"], 5)

    def test_smali_pending_intent_mutable_parity_with_java_rule(self):
        # Canonical-id parity: the smali twin must agree with the Java rule,
        # which never flags an explicitly immutable PendingIntent (inline
        # FLAG_IMMUTABLE, an sget of the constant, or the flags register
        # holding the immutable bit — last assignment before the call wins).
        def smali(setup: str, call: str) -> str:
            return (
                ".class public Lcom/app/Imm;\n"
                ".super Ljava/lang/Object;\n"
                ".method public send(Landroid/content/Context;)V\n"
                "    .locals 4\n"
                "    new-instance v0, Landroid/content/Intent;\n"
                "    invoke-direct {v0}, Landroid/content/Intent;-><init>()V\n"
                f"    {setup}\n"
                f"    {call}\n"
                "    return-void\n"
                ".end method\n"
            )

        def fires(setup: str, call: str) -> bool:
            app = self.src / "smali" / "com" / "app"
            app.mkdir(parents=True, exist_ok=True)
            (app / "Imm.smali").write_text(smali(setup, call))
            return any(
                f.rule_id == "IPC-PENDING-MUTABLE"
                for f in S.scan_smali(self.src)
            )

        get_bc = ("invoke-static {p0, v2, v0, v3}, Landroid/app/PendingIntent;->"
                  "getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)"
                  "Landroid/app/PendingIntent;")
        # Recommended practice (explicitly immutable) stays silent on smali,
        # exactly as it does on the jadx path.
        self.assertFalse(fires("const/high16 v3, 0x4000000", get_bc))
        self.assertFalse(fires("sget v3, Landroid/app/PendingIntent;->FLAG_IMMUTABLE:I", get_bc))
        # ... including flags flowing through move or or-int assembly (the
        # same instruction semantics the graph handler-fact scan models).
        self.assertFalse(fires("const/high16 v0, 0x4000000\n    move v3, v0", get_bc))
        self.assertFalse(fires(
            "const/high16 v3, 0x4000000\n    const/high16 v4, 0x8000000\n    or-int/2addr v3, v4", get_bc))
        self.assertFalse(fires(
            "const/4 v3, 0x0\n    const/high16 v4, 0x4000000\n    or-int v3, v3, v4", get_bc))
        # Last assignment before the call decides — a later reassignment
        # (const or an sget of a different flag) invalidates an earlier
        # immutable constant.
        self.assertFalse(fires(
            "const/high16 v3, 0x2000000\n    const/high16 v3, 0x4000000", get_bc))
        self.assertTrue(fires(
            "sget v3, Landroid/app/PendingIntent;->FLAG_IMMUTABLE:I\n    const/high16 v3, 0x2000000", get_bc))
        self.assertTrue(fires(
            "const/high16 v3, 0x4000000\n    sget v3, Landroid/app/PendingIntent;->FLAG_MUTABLE:I", get_bc))
        # Mutable, unspecified (0), and non-immutable flag combinations fire.
        self.assertTrue(fires("const/high16 v3, 0x2000000", get_bc))
        self.assertTrue(fires("const/4 v3, 0x0", get_bc))
        self.assertTrue(fires("const/high16 v3, 0x8000000", get_bc))
        self.assertTrue(fires("sget v3, Landroid/app/PendingIntent;->FLAG_MUTABLE:I", get_bc))
        # invoke-static/range: the flags register is the range upper bound.
        self.assertFalse(fires(
            "const/high16 v3, 0x4000000",
            "invoke-static/range {v0 .. v3}, Landroid/app/PendingIntent;->"
            "getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)"
            "Landroid/app/PendingIntent;"))
        # A ".method" occurrence inside a comment between the flag load and
        # the call must not truncate the simulation window.
        self.assertFalse(fires(
            "const/high16 v3, 0x4000000\n    # note: the old .method signature differed", get_bc))
        # A commented-out call is recorded as a comment-only info finding
        # (like every other rule), not swallowed by the immutable skip.
        app = self.src / "smali" / "com" / "app"
        app.mkdir(parents=True, exist_ok=True)
        (app / "Imm.smali").write_text(
            ".class public Lcom/app/Imm;\n"
            ".super Ljava/lang/Object;\n"
            ".method public send(Landroid/content/Context;)V\n"
            "    .locals 1\n"
            "#    invoke-static {}, Landroid/app/PendingIntent;->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;\n"
            "    return-void\n"
            ".end method\n")
        commented = [f for f in S.scan_smali(self.src) if f.rule_id == "IPC-PENDING-MUTABLE"]
        self.assertEqual(len(commented), 1)
        self.assertTrue(commented[0].extra.get("comment_only"))
        self.assertEqual(commented[0].severity, "info")
        # And the Java engine agrees on the equivalent source.
        java = (
            "class Imm { void send(Context c) {\n"
            "    PendingIntent.getBroadcast(c, 0, new Intent(), PendingIntent.FLAG_IMMUTABLE);\n"
            "} }\n")
        (self.src / "Imm.java").write_text(java)
        self.assertFalse(any(
            f.rule_id == "IPC-PENDING-MUTABLE" for f in S.scan_code(self.src)))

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


class TestDetectionRuleWidenings(unittest.TestCase):
    """Rule batch: ECB/RSA exclusion, Kotlin expression-body HostnameVerifier,
    receiver-typed PRNG seeding, FQ ctors, case-insensitive emulator literals,
    and typed-factory SSLSocket creation."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.CONFIG = {"scan": {"skip_thirdparty_paths": []}}
        self.td = tempfile.TemporaryDirectory()
        self.src = Path(self.td.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def _fires(self, src: str, rule_id: str) -> bool:
        (self.src / "T.java").write_text(src)
        return rule_id in {f.rule_id for f in S.scan_code(self.src)}

    def test_ecb_rule_excludes_rsa_transformations(self):
        # RSA/ECB/PKCS1 is the standard JCE RSA request and CRYPTO-RSA-PKCS1
        # owns it; AES/DES ECB modes stay flagged.
        self.assertFalse(self._fires(
            'class A { void f() throws Exception { Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding"); } }',
            "CRYPTO-ECB"))
        self.assertTrue(self._fires(
            'class A { void f() throws Exception { Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding"); } }',
            "CRYPTO-ECB"))
        self.assertTrue(self._fires(
            'class A { void f() throws Exception { Cipher c = Cipher.getInstance("DES/ECB"); } }',
            "CRYPTO-ECB"))

    def test_hostname_verifier_kotlin_expression_body(self):
        self.assertTrue(self._fires(
            'val v = object : HostnameVerifier { override fun verify(hostname: String, '
            'session: SSLSession): Boolean = true }', "NET-HOSTNAME"))
        # An expression body with a real check stays silent.
        self.assertFalse(self._fires(
            'val v = object : HostnameVerifier { override fun verify(hostname: String, '
            'session: SSLSession): Boolean = hostname.equals("api.example.com") }',
            "NET-HOSTNAME"))

    def test_prng_set_seed_requires_secure_random_receiver(self):
        # The pinned distinction: seeding a DISTINCT java.util.Random instance
        # after an unrelated SecureRandom declaration must not fire, while
        # seeding the SecureRandom-typed receiver does.  (An FQ
        # `java.util.Random.setSeed(...)` call is not valid Java — setSeed is
        # an instance method — so receiver typing is the precise contract.)
        self.assertFalse(self._fires(
            'class A { void f() { SecureRandom sr = new SecureRandom(); '
            'java.util.Random rnd = new java.util.Random(); rnd.setSeed(42L); } }',
            "CRYPTO-PRNG-STATIC-SEED"))
        self.assertTrue(self._fires(
            'class A { void f() { SecureRandom sr = new SecureRandom(); sr.setSeed(42L); } }',
            "CRYPTO-PRNG-STATIC-SEED"))
        self.assertTrue(self._fires(
            'class A { private SecureRandom sr; void f() { sr.setSeed(42L); } }',
            "CRYPTO-PRNG-STATIC-SEED"))
        self.assertTrue(self._fires(
            'class A { fun f() { val sr = SecureRandom(); sr.setSeed(42L) } }',
            "CRYPTO-PRNG-STATIC-SEED"))

    def test_deserialize_and_service_intent_fully_qualified_ctors(self):
        self.assertTrue(self._fires(
            'class A { void f() throws Exception { ObjectInputStream o = new java.io.ObjectInputStream(in); } }',
            "CODE-DESERIALIZE"))
        self.assertTrue(self._fires(
            'class A { void f() { startService(new android.content.Intent("com.example.ACTION")); } }',
            "IPC-IMPLICIT-SERVICE-INTENT"))
        self.assertFalse(self._fires(
            'class A { void f() { startService(new Intent("com.example.ACTION", '
            'null, this, MainActivity.class)); } }', "IPC-IMPLICIT-SERVICE-INTENT"))

    def test_emulator_detection_literals_case_insensitive(self):
        for literal in ("Goldfish", "Genymotion", "Ranchu"):
            with self.subTest(literal=literal):
                self.assertTrue(self._fires(
                    f'class A {{ boolean f() {{ return Build.FINGERPRINT.contains("{literal}"); }} }}',
                    "RES-EMULATOR-DETECTION"))
        # The QEMU device paths stay case-sensitive matches (lowercase on device).
        self.assertTrue(self._fires(
            'class A { boolean f() { return new File("/dev/qemu_pipe").exists(); } }',
            "RES-EMULATOR-DETECTION"))

    def test_sslsocket_typed_factory_variable(self):
        self.assertTrue(self._fires(
            'class A { void f() throws Exception { javax.net.ssl.SSLSocketFactory factory = '
            'javax.net.ssl.SSLSocketFactory.getDefault(); Socket s = factory.createSocket(host, 443); } }',
            "NET-SSLSOCKET-NO-HOSTNAME"))
        self.assertTrue(self._fires(
            'class A { void f() throws Exception { Socket s = sslSocketFactory.createSocket(host, 443); } }',
            "NET-SSLSOCKET-NO-HOSTNAME"))


class TestSecretRuleWidening(unittest.TestCase):
    """Unquoted-key secret assignment, case/camel log keywords, java/smali
    STORE-PLAINTEXT parity, and the resource scanner's mixed key=value forms."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.CONFIG = {"scan": {"skip_thirdparty_paths": []}}
        self.td = tempfile.TemporaryDirectory()
        self.src = Path(self.td.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def _code_fires(self, src: str, rule_id: str) -> bool:
        (self.src / "T.java").write_text(src)
        return rule_id in {f.rule_id for f in S.scan_code(self.src)}

    def test_secret_assign_matches_unquoted_java_kotlin_keys(self):
        # The quoted-JSON form keeps firing…
        self.assertTrue(self._code_fires(
            'class A { void f() { String s = "{\\"api_key\\": \\"a1b2c3d4e5f6g7h8\\"}"; } }',
            "SECRET-ASSIGN"))
        # …and the unquoted Java/Kotlin field & local assignments do now too.
        self.assertTrue(self._code_fires(
            'class A { static final String API_KEY = "a1b2c3d4e5f6g7h8"; }', "SECRET-ASSIGN"))
        self.assertTrue(self._code_fires(
            'class A { private String password = "hunter2secret12345x"; }', "SECRET-ASSIGN"))
        self.assertTrue(self._code_fires(
            'class A { val apiKey = "abcdef0123456789"; }', "SECRET-ASSIGN"))
        # Real passwords contain parentheses and other punctuation — only a
        # value that is a concatenation middle fragment (both ends at a `+`
        # seam inside one string literal) is rejected.
        self.assertTrue(self._code_fires(
            'class A { private String password = "P@ssw0rd(2024)xyzZ"; }', "SECRET-ASSIGN"))
        self.assertFalse(self._code_fires(
            'class A { void f() { String s = "password=\\"+getUserInput()+\\""; } }',
            "SECRET-ASSIGN"))
        self.assertFalse(self._code_fires(
            'class A { void f() { String s = "token=\\"+buildToken()+\\""; } }',
            "SECRET-ASSIGN"))
        # Controls: keyword-shaped names without a literal value, and boundary
        # blocking (keyword only as a suffix of an unrelated word) stay silent.
        self.assertFalse(self._code_fires(
            'class A { int passwordLength = 12; }', "SECRET-ASSIGN"))
        self.assertFalse(self._code_fires(
            'class A { void f() { Log.d("T", "passwordStrength ok"); } }', "SECRET-ASSIGN"))
        self.assertFalse(self._code_fires(
            'class A { String password = readConfig("password"); }', "SECRET-ASSIGN"))

    def test_log_sensitive_matches_case_and_camel_keyword_forms(self):
        for line in ('Log.d("TAG", "Password: hunter2");',
                     'Log.i("TAG", "Token=abc123def456");',
                     'Log.w("TAG", "Authorization: Bearer eyJa");',
                     'Log.e("TAG", "apiToken=zzz123456789");',
                     'Log.v("TAG", "api_key = a1b2c3d4e5f6");',
                     # pre-existing behavior: lowercase keyword with camel suffix
                     'Log.d("TAG", "secretKeyVal logged");'):
            with self.subTest(line=line):
                self.assertTrue(self._code_fires(f'class B {{ void f() {{ {line} }} }}', "LOG-SENSITIVE"))
        for line in ('Log.d("TAG", "user logged in fine");',
                     'Log.d("TAG", "tokens remaining: 5");',
                     'Log.d("TAG", "TOKENS remaining: 5");',
                     'Log.d("TAG", "PASSWORDS rotated");',
                     'Log.d("TAG", "japan trip 2024");',
                     'Log.i("TAG", "keyboard attached");'):
            with self.subTest(line=line):
                self.assertFalse(self._code_fires(f'class B {{ void f() {{ {line} }} }}', "LOG-SENSITIVE"))

    def _smali_fires(self, key: str) -> bool:
        smali = (
            ".class public Lcom/app/P;\n"
            ".super Ljava/lang/Object;\n"
            ".method public w(Landroid/content/SharedPreferences$Editor;Ljava/lang/String;)V\n"
            f"    const-string v0, \"{key}\"\n"
            "    invoke-interface {p1, v0, p2}, Landroid/content/SharedPreferences$Editor;->putString(Ljava/lang/String;Ljava/lang/String;)V\n"
            "    return-void\n"
            ".end method\n"
        )
        (self.src / "apktool" / "smali" / "com" / "app").mkdir(parents=True, exist_ok=True)
        (self.src / "apktool" / "smali" / "com" / "app" / "P.smali").write_text(smali)
        return "STORE-PLAINTEXT" in {
            f.rule_id for f in S.scan_smali(self.src / "apktool", app_package="com.app")
        }

    def test_store_plaintext_new_terms_on_both_engines(self):
        # The four terms this change set adds exist on BOTH engines now (they
        # were already on the smali twin; the Java engine catches up).
        # Bare "key" stays excluded on BOTH sides to avoid keyboard/monkey
        # noise.  Pre-existing term drift beyond this set (java-only:
        # otp/cvv/card/account; smali-only: user_pin/session_token/
        # auth_token) is documented here, not silently claimed as parity.
        for key in ("ssn", "credential", "passphrase", "api_key", "password"):
            with self.subTest(engine="java", key=key):
                self.assertTrue(self._code_fires(
                    'class C { void f(android.content.SharedPreferences.Editor e, String v) '
                    f'{{ e.putString("{key}", v); }} }}', "STORE-PLAINTEXT"))
            with self.subTest(engine="smali", key=key):
                self.assertTrue(self._smali_fires(key))
        for key in ("keyboard_layout", "display_name"):
            with self.subTest(engine="java", key=key):
                self.assertFalse(self._code_fires(
                    'class C { void f(android.content.SharedPreferences.Editor e, String v) '
                    f'{{ e.putString("{key}", v); }} }}', "STORE-PLAINTEXT"))
        # Count/total/num and boolean/flag/last4-style suffixes are metadata,
        # not stored secrets — the trailing exemption mirrors the
        # pre-existing count_/total_/num_ prefix exemptions (and also
        # silences the pre-existing token_count form) on BOTH engines.
        for key in ("ssn_count", "credential_count", "passphrase_count",
                    "api_key_count", "token_count", "api_key_enabled",
                    "ssn_last4", "credential_flag"):
            with self.subTest(engine="java", key=key):
                self.assertFalse(self._code_fires(
                    'class C { void f(android.content.SharedPreferences.Editor e, String v) '
                    f'{{ e.putString("{key}", v); }} }}', "STORE-PLAINTEXT"))
        for key in ("credential_count", "api_key_enabled", "ssn_last4"):
            with self.subTest(engine="smali", key=key):
                self.assertFalse(self._smali_fires(key))

    def test_resource_kv_matches_all_key_value_forms(self):
        props = (
            'api_key = "a1b2c3d4e5f6g7h8"\n'          # unquoted key + quoted value
            'secret_key=a1b2c3d4e5f6g7h8\n'           # unquoted key + bare value
            '"api_key": "a1b2c3d4e5f6g7h8"\n'         # quoted key + quoted value
            '# api_key = "commented-out-key"\n'
        )
        (self.src / "assets").mkdir(parents=True)
        (self.src / "assets" / "config.properties").write_text(props)
        findings = [f for f in S.scan_resources(self.src) if f.rule_id == "SECRET-ASSIGN"]
        lines = sorted(int(f.location.rsplit(":", 1)[1]) for f in findings)
        # Lines 1-3 each yield the SECRET-ASSIGN resource finding once; the
        # commented line stays silent.
        self.assertEqual(lines, [1, 2, 3])
        self.assertTrue(all(f.extra.get("key") for f in findings))
        # An escaped quote inside the value does not end it early (the same
        # escape-aware value class the URL redaction half of this change set
        # uses); the unescaped value is what entropy classifies.
        (self.src / "assets" / "config.properties").write_text(
            'api_key = "ab\\"cd1234567890123456"\n')
        findings2 = [f for f in S.scan_resources(self.src) if f.rule_id == "SECRET-ASSIGN"]
        self.assertEqual([int(f.location.rsplit(":", 1)[1]) for f in findings2], [1])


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
            # include + exclude: the include set is the base, excludes subtract.
            self.assertEqual(finding.extra["backup_hardening"], "hardened")
            self.assertTrue(finding.extra["backup_rules"][0]["governing"])

    def test_backup_rules_allowlist_per_section_and_across_files(self):
        """dataExtractionRules is evaluated per transport section and governs
        fullBackupContent on API 31+; include-only allowlists harden."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            # cloud-backup allowlisted, device-transfer allowlisted -> hardened.
            (xml_dir / "extract_rules.xml").write_text(
                '<data-extraction-rules>'
                '<cloud-backup><include domain="database" path="app.db"/></cloud-backup>'
                '<device-transfer><include domain="sharedpref" path="."/></device-transfer>'
                '</data-extraction-rules>'
            )
            # A separate exclude-only fullBackupContent file must not soften the
            # verdict: on API 31+ the platform ignores it entirely.
            (xml_dir / "legacy_backup.xml").write_text(
                '<full-backup-content><exclude domain="sharedpref" path="tokens.xml"/></full-backup-content>'
            )
            mf = {
                "flags": {
                    "allowBackup": "true",
                    "dataExtractionRules": "@xml/extract_rules",
                    "fullBackupContent": "@xml/legacy_backup",
                },
                "sdk": {"targetSdkVersion": "34"},
            }
            finding = S._backup_rules_finding(root, mf)
            self.assertIsNotNone(finding)
            self.assertEqual(finding.extra["governing_attribute"], "dataExtractionRules")
            self.assertEqual(finding.extra["backup_hardening"], "hardened")
            self.assertTrue(finding.positive)
            self.assertEqual(finding.severity, "info")

    def test_backup_rules_missing_device_transfer_section_stays_unhardened(self):
        """A dataExtractionRules file that allowlists only cloud-backup leaves
        device-to-device transfer at its back up everything default."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            (xml_dir / "extract_rules.xml").write_text(
                '<data-extraction-rules>'
                '<cloud-backup><include domain="database" path="app.db"/></cloud-backup>'
                '</data-extraction-rules>'
            )
            mf = {
                "flags": {"allowBackup": "true", "dataExtractionRules": "@xml/extract_rules"},
                "sdk": {"targetSdkVersion": "34"},
            }
            finding = S._backup_rules_finding(root, mf)
            self.assertIsNotNone(finding)
            self.assertEqual(finding.extra["backup_hardening"], "unrestricted")
            self.assertFalse(finding.positive)
            self.assertEqual(finding.severity, "medium")
            self.assertIn("no <device-transfer> section declared", finding.evidence)

    def test_backup_rules_data_extraction_only_below_api31_is_ignored(self):
        """On targets below 31 the platform ignores dataExtractionRules; with
        no fullBackupContent allowlist the backup stays at the default."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            (xml_dir / "extract_rules.xml").write_text(
                '<data-extraction-rules>'
                '<cloud-backup><include domain="database" path="app.db"/></cloud-backup>'
                '<device-transfer><include domain="sharedpref" path="."/></device-transfer>'
                '</data-extraction-rules>'
            )
            mf = {
                "flags": {"allowBackup": "true", "dataExtractionRules": "@xml/extract_rules"},
                "sdk": {"targetSdkVersion": "30"},
            }
            finding = S._backup_rules_finding(root, mf)
            self.assertIsNotNone(finding)
            self.assertEqual(finding.extra["backup_hardening"], "unrestricted")
            self.assertEqual(finding.extra["governing_attribute"], "dataExtractionRules")
            self.assertIn("requires targetSdk>=31", finding.evidence)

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

            # 1. Include-only fullBackupContent is an <include> allowlist: the
            # backup is limited to the listed data, so it is hardening (on a
            # target that still honours the attribute).
            (xml_dir / "empty_backup.xml").write_text('<full-backup-content><include domain="file" path="."/></full-backup-content>')
            hardened_mf = {"flags": {"allowBackup": "true", "fullBackupContent": "@xml/empty_backup"}, "sdk": {"targetSdkVersion": "30"}}
            hardened = S._backup_rules_finding(root, hardened_mf)
            self.assertIsNotNone(hardened)
            self.assertEqual(hardened.severity, "info")
            self.assertTrue(hardened.positive)
            self.assertEqual(hardened.extra["backup_hardening"], "hardened")

            # Exclude-only rules do not restrict the backup of unlisted data:
            # one <exclude> must not harden everything, on either attribute.
            (xml_dir / "hard_backup.xml").write_text('<full-backup-content><exclude domain="sharedpref" path="tokens.xml"/></full-backup-content>')
            (xml_dir / "hard_extract.xml").write_text('<data-extraction-rules><cloud-backup><exclude domain="database" path="app.db"/></cloud-backup></data-extraction-rules>')
            unhardened_mf = {
                "flags": {"allowBackup": "true", "fullBackupContent": "@xml/hard_backup", "dataExtractionRules": "@xml/hard_extract"},
                "sdk": {"targetSdkVersion": "34"},
            }
            unhardened = S._backup_rules_finding(root, unhardened_mf)
            self.assertIsNotNone(unhardened)
            self.assertEqual(unhardened.severity, "medium")
            self.assertFalse(unhardened.positive)
            self.assertEqual(unhardened.extra["backup_hardening"], "unrestricted")
            self.assertIn("data outside the rules remains extractable", unhardened.evidence)
            self.assertEqual(unhardened.extra["governing_attribute"], "dataExtractionRules")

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

    def test_distant_sqlcipher_reference_does_not_suppress_plaintext_db(self):
        """A SQLCipher reference in one class must not encrypt a plaintext
        database opened by an unrelated class in the same file."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            filler = '    public void unrelated(int n) { log.debug("filler"); }\n' * 8
            (src / "Mixed.java").write_text(
                'import net.sqlcipher.database.SQLiteDatabase;\n'
                'public class Mixed {\n'
                '    public void init(Context c) { SQLiteDatabase.loadLibs(c); }\n'
                + filler +
                '    public void plain() {\n'
                '        SQLiteDatabase db = openOrCreateDatabase("user_credentials.db", MODE_PRIVATE, null);\n'
                '    }\n'
                '}'
            )
            findings = [f.rule_id for f in S.scan_code(src)]
            self.assertIn("STORE-PLAINTEXT-DB", findings)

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
        # Positive controls are defects nowhere: the partition itself excludes
        # them from every bucket, so only a caller that renders §3 / the JSON
        # positives bucket sees them.  Their "scored as strengths" role is
        # pinned by the score assertions above.
        primary, leads, refuted = R.partition_app_findings(dyn_findings)
        self.assertEqual(primary, [])
        self.assertEqual(leads, [])
        self.assertEqual(refuted, [])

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
                S.analyse_apk(new_apk, cfg={"paths": {"work": str(work)}}, skip_decompile=True)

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

    def test_is_binary_resource_handles_utf8_boundary_split(self):
        from lib import static_scan_resources as SSR

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "arabic.json"
            # Place a 2-byte UTF-8 character across the 512-byte read boundary (bytes 511..512)
            payload = (b'{"k":"' + b"a" * 505 + "م".encode("utf-8") + b'"}')
            self.assertEqual(len(b'{"k":"' + b"a" * 505), 511)
            p.write_bytes(payload)
            self.assertFalse(SSR._is_binary_resource(p))


class TestStructuralStaticRules(unittest.TestCase):
    """Structural checks for NET-TRUST-ALL, NET-HOSTNAME, and CRYPTO-STATICIV."""

    def setUp(self):
        self.old_cfg = C.CONFIG
        C.CONFIG = {"scan": {"skip_thirdparty_paths": []}}

    def tearDown(self):
        C.CONFIG = self.old_cfg

    def _scan(self, filename: str, code: str) -> list:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / filename).write_text(code, encoding="utf-8")
            return S.scan_code(src)

    def _has_rule(self, filename: str, code: str, rule_id: str) -> bool:
        return any(f.rule_id == rule_id for f in self._scan(filename, code))

    def test_net_trust_all_deep_nested_and_long_bodies(self):
        pad = "logStep(c);\n" * 30
        nested_vuln = (
            "package com.example;\n"
            "class DeepVulnTm {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        if (c != null) {\n"
            "            if (a != null) {\n"
            "                if (c.length > 0) {\n"
            f"                    {pad}"
            "                }\n"
            "            }\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("DeepVulnTm.java", nested_vuln, "NET-TRUST-ALL"))

        nested_safe = (
            "package com.example;\n"
            "class DeepSafeTm {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {\n"
            "        if (c != null) {\n"
            "            if (a != null) {\n"
            "                if (c.length == 0) {\n"
            f"                    {pad}"
            '                    throw new CertificateException("empty chain");\n'
            "                }\n"
            "            }\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("DeepSafeTm.java", nested_safe, "NET-TRUST-ALL"))

    def test_net_trust_all_swallowed_try_catch_and_rethrow_semantics(self):
        swallowed_throw = (
            "class T {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        try {\n"
            '            throw new CertificateException("bad");\n'
            "        } catch (CertificateException e) {\n"
            "            log(e);\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("T.java", swallowed_throw, "NET-TRUST-ALL"))

        multi_catch_swallow = (
            "class T {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {\n"
            "        try {\n"
            "            delegate.checkServerTrusted(c, a);\n"
            "        } catch (SecurityException e) {\n"
            "            throw new CertificateException(e);\n"
            "        } catch (CertificateException e) {\n"
            "            log(e);\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("T.java", multi_catch_swallow, "NET-TRUST-ALL"))

        rethrow_delegate = (
            "class T {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {\n"
            "        try {\n"
            "            delegate.checkServerTrusted(c, a);\n"
            "        } catch (CertificateException e) {\n"
            "            log(e);\n"
            "            throw e;\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("T.java", rethrow_delegate, "NET-TRUST-ALL"))

        try_finally_delegate = (
            "class T {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {\n"
            "        try {\n"
            "            delegate.checkServerTrusted(c, a);\n"
            "        } finally {\n"
            "            recordAudit();\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("T.java", try_finally_delegate, "NET-TRUST-ALL"))

        empty_try_throwing_catch = (
            "class T {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {\n"
            "        try {\n"
            "        } catch (Exception e) {\n"
            "            throw new CertificateException(e);\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("T.java", empty_try_throwing_catch, "NET-TRUST-ALL"))

        noop_try_throwing_catch = (
            "class T {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {\n"
            "        try {\n"
            '            Log.d("SSL", "bypass");\n'
            "        } catch (Exception e) {\n"
            "            throw new CertificateException(e);\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("T.java", noop_try_throwing_catch, "NET-TRUST-ALL"))

    def test_net_trust_all_ignores_comment_string_inner_throw_and_self_recursion(self):
        fake_mentions = (
            "class T {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            '        Log.d("tm", "throw new CertificateException(); delegate.checkServerTrusted(c, a);");\n'
            "        // throw new CertificateException();\n"
            "        new Runnable() { public void run() { throw new RuntimeException(); } };\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("T.java", fake_mentions, "NET-TRUST-ALL"))

        self_recursive = (
            "class T {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        this.checkServerTrusted(c, a);\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("T.java", self_recursive, "NET-TRUST-ALL"))

    def test_net_hostname_long_nested_lambda_and_conditionals(self):
        pad = "logHost(hostname);\n" * 35
        long_true = (
            "class H {\n"
            "    public boolean verify(String hostname, SSLSession session) {\n"
            "        if (hostname != null) {\n"
            f"            {pad}"
            "        }\n"
            "        return true;\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("H.java", long_true, "NET-HOSTNAME"))

        lambda_true = (
            "class H {\n"
            "    void cfg(HttpsURLConnection conn) {\n"
            "        conn.setHostnameVerifier((h, s) -> {\n"
            f"            {pad}"
            "            return true;\n"
            "        });\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("H.java", lambda_true, "NET-HOSTNAME"))

        catch_fail_open = (
            "class H {\n"
            "    public boolean verify(String hostname, SSLSession session) {\n"
            "        try { return delegate.verify(hostname, session); }\n"
            "        catch (Exception e) { return true; }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("H.java", catch_fail_open, "NET-HOSTNAME"))

        braceless_same_line = (
            "class H {\n"
            "    public boolean verify(String hostname, SSLSession session) {\n"
            '        if ("api.example.com".equals(hostname)) return true;\n'
            "        return false;\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("H.java", braceless_same_line, "NET-HOSTNAME"))

        braceless_newline = (
            "class H {\n"
            "    public boolean verify(String hostname, SSLSession session) {\n"
            '        if ("api.example.com".equals(hostname))\n'
            "            return true;\n"
            "        return false;\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("H.java", braceless_newline, "NET-HOSTNAME"))

        bool_expr = (
            "class H {\n"
            "    public boolean verify(String hostname, SSLSession session) {\n"
            "        return true == checkHost(hostname);\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("H.java", bool_expr, "NET-HOSTNAME"))

    def test_crypto_static_iv_distant_declaration_and_scoping(self):
        filler = "doWorkStep(cipher);\n" * 40  # > 750 chars between decl and use
        distant_local = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class DistantIv {\n"
            "    void enc(Object cipher) {\n"
            "        byte[] staticIv = {\n"
            "            1, 2, 3, 4, 5, 6, 7, 8,\n"
            "            9, 10, 11, 12, 13, 14, 15, 16\n"
            "        };\n"
            f"        {filler}"
            "        IvParameterSpec spec = new IvParameterSpec(staticIv);\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("DistantIv.java", distant_local, "CRYPTO-STATICIV"))

        distant_copy_of = (
            "package com.example;\n"
            "import java.util.Arrays;\n"
            "class DistantCopy {\n"
            "    void enc(Object cipher) {\n"
            "        byte[] ivBytes = new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            f"        {filler}"
            "        byte[] copy = Arrays.copyOf(ivBytes, 16);\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("DistantCopy.java", distant_copy_of, "CRYPTO-STATICIV"))

        class_field = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class FieldIv {\n"
            "    private static final byte[] FIXED_IV = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            f"    void padMethod() {{ {filler} }}\n"
            "    void enc() {\n"
            "        new IvParameterSpec(FIXED_IV);\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("FieldIv.java", class_field, "CRYPTO-STATICIV"))

        shadowed_param = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class ParamShadow {\n"
            "    private static final byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "    void enc(byte[] iv) {\n"
            "        new IvParameterSpec(iv);\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("ParamShadow.java", shadowed_param, "CRYPTO-STATICIV"))

        reassigned_random = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class Reassigned {\n"
            "    void enc(byte[] randomIv) {\n"
            "        byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            f"        {filler}"
            "        iv = randomIv;\n"
            "        new IvParameterSpec(iv);\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("Reassigned.java", reassigned_random, "CRYPTO-STATICIV"))

        different_method_scope = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class OtherMethod {\n"
            "    void one() {\n"
            "        byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "    }\n"
            "    void two(byte[] iv) {\n"
            "        new IvParameterSpec(iv);\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("OtherMethod.java", different_method_scope, "CRYPTO-STATICIV"))

    def test_net_hostname_early_return_guards_multiline_and_qualified_annotations(self):
        guarded_return_false = (
            "class GuardedHv implements HostnameVerifier {\n"
            "    public boolean verify(String hostname, SSLSession session) {\n"
            '        if (hostname == null || !"api.example.com".equals(hostname)) {\n'
            "            return false;\n"
            "        }\n"
            "        return true;\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("GuardedHv.java", guarded_return_false, "NET-HOSTNAME"))

        guarded_throw = (
            "class GuardedThrowHv implements HostnameVerifier {\n"
            "    public boolean verify(String hostname, SSLSession session) {\n"
            '        if (!"api.example.com".equals(hostname)) {\n'
            '            throw new SecurityException("bad host");\n'
            "        }\n"
            "        return true;\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("GuardedThrowHv.java", guarded_throw, "NET-HOSTNAME"))

        guarded_catch = (
            "class GuardedCatchHv implements HostnameVerifier {\n"
            "    public boolean verify(String hostname, SSLSession session) {\n"
            "        try { return delegate.verify(hostname, session); }\n"
            "        catch (Exception e) {\n"
            "            if (!isAllowed(hostname)) { return false; }\n"
            "            return true;\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("GuardedCatchHv.java", guarded_catch, "NET-HOSTNAME"))

        multiline_return = (
            "class MultiReturnHv {\n"
            "    public boolean verify(@androidx.annotation.Nullable String hostname, SSLSession session) {\n"
            "        return\n"
            "            true;\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("MultiReturnHv.java", multiline_return, "NET-HOSTNAME"))

        kt_multiline_eq = (
            "object SafeHv : HostnameVerifier {\n"
            "    override fun verify(hostname: String, session: SSLSession): Boolean = true\n"
            "        == checkHost(hostname)\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("SafeHv.kt", kt_multiline_eq, "NET-HOSTNAME"))

    def test_net_trust_all_call_sites_kotlin_try_lambdas_and_chained_delegate(self):
        kt_call = (
            "class SafeTm : X509TrustManager {\n"
            "    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {\n"
            "        delegate.checkServerTrusted(chain, authType)\n"
            "    }\n"
            "    fun caller(chain: Array<X509Certificate>, authType: String, verbose: Boolean) {\n"
            "        checkServerTrusted(chain, authType)\n"
            '        if (verbose) { log("done") }\n'
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("SafeTm.kt", kt_call, "NET-TRUST-ALL"))

        java_cond_call = (
            "class Wrapper {\n"
            "    void run(X509Certificate[] c, String a, boolean shouldCheck) {\n"
            "        if (shouldCheck && checkServerTrusted(c, a)) { proceed(); }\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("Wrapper.java", java_cond_call, "NET-TRUST-ALL"))

        kt_stmt_before_try = (
            "class KtSwallow : X509TrustManager {\n"
            "    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {\n"
            '        log("checking")\n'
            "        try { delegate.checkServerTrusted(chain, authType) }\n"
            "        catch (e: CertificateException) { log(e) }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("KtSwallow.kt", kt_stmt_before_try, "NET-TRUST-ALL"))

        kt_val_try = (
            "class KtValTry : X509TrustManager {\n"
            "    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {\n"
            "        val ok = try { delegate.checkServerTrusted(chain, authType); true }\n"
            "        catch (e: CertificateException) { log(e); false }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("KtValTry.kt", kt_val_try, "NET-TRUST-ALL"))

        java_else_try = (
            "class ElseTry {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            '        if (skip) { log("skip"); }\n'
            "        else try { delegate.checkServerTrusted(c, a); }\n"
            "        catch (CertificateException e) { log(e); }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("ElseTry.java", java_else_try, "NET-TRUST-ALL"))

        kt_unused_lambda = (
            "class KtLambda : X509TrustManager {\n"
            "    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {\n"
            '        val unused = { throw CertificateException("never thrown") }\n'
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("KtLambda.kt", kt_unused_lambda, "NET-TRUST-ALL"))

        chained_delegate = (
            "class ChainedTm {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {\n"
            "        getDelegate().checkServerTrusted(c, a);\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("ChainedTm.java", chained_delegate, "NET-TRUST-ALL"))

    def test_crypto_static_iv_anon_conditional_large_file_and_deep_sibling(self):
        anon_field = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class AnonField {\n"
            "    private static final byte[] FIXED_IV = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "    void enc() {\n"
            "        new Runnable() {\n"
            "            public void run() {\n"
            "                new IvParameterSpec(FIXED_IV);\n"
            "            }\n"
            "        };\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("AnonField.java", anon_field, "CRYPTO-STATICIV"))

        anon_outer_local = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class AnonLocal {\n"
            "    void enc() {\n"
            "        final byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "        new Runnable() {\n"
            "            public void run() {\n"
            "                new IvParameterSpec(iv);\n"
            "            }\n"
            "        };\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("AnonLocal.java", anon_outer_local, "CRYPTO-STATICIV"))

        conditional_overwrite = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class CondIv {\n"
            "    void enc(boolean useRandom, byte[] randomIv) {\n"
            "        byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "        if (useRandom) { iv = randomIv; }\n"
            "        new IvParameterSpec(iv);\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("CondIv.java", conditional_overwrite, "CRYPTO-STATICIV"))

        deep_sibling = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class DeepSibling {\n"
            "    void deep() {\n"
            + "if (true) { " * 70 + "int x = 1;" + " }" * 70 + "\n"
            "    }\n"
            "    void enc() {\n"
            "        byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "        new IvParameterSpec(iv);\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("DeepSibling.java", deep_sibling, "CRYPTO-STATICIV"))

        large_file = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class LargeFile {\n"
            "    void pad() {\n"
            + "        // " + ("x" * 100) + "\n" * 1
            + ("        int a = 1; // " + "y" * 90 + "\n") * 4800
            + "    }\n"
            "    void enc() {\n"
            "        byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "        new IvParameterSpec(iv);\n"
            "    }\n"
            "}\n"
        )
        self.assertGreater(len(large_file), 500_000)
        self.assertTrue(self._has_rule("LargeFile.java", large_file, "CRYPTO-STATICIV"))

    def test_switch_when_arrows_arg_lambdas_string_literals_and_scope_edges(self):
        # NET-TRUST-ALL: Kotlin `when` and Java `switch` arrow branches execute.
        kt_when_safe = (
            "class WhenTm : X509TrustManager {\n"
            "    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {\n"
            "        when (authType) {\n"
            '            "RSA" -> { delegate.checkServerTrusted(chain, authType) }\n'
            '            else -> { throw CertificateException("unsupported") }\n'
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("WhenTm.kt", kt_when_safe, "NET-TRUST-ALL"))

        java_switch_safe = (
            "class SwitchTm {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {\n"
            "        switch (a) {\n"
            '            case "RSA" -> { delegate.checkServerTrusted(c, a); }\n'
            '            default -> { throw new CertificateException("unsupported"); }\n'
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("SwitchTm.java", java_switch_safe, "NET-TRUST-ALL"))

        # Async/argument lambdas and anonymous classes do not count as direct throw/delegation.
        async_tm = (
            "class AsyncTm {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            '        executor.execute(new Runnable() { public void run() { throw new RuntimeException(); } });\n'
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("AsyncTm.java", async_tm, "NET-TRUST-ALL"))

        async_lambda_tm = (
            "class AsyncLambdaTm {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            '        executor.execute(() -> { throw new RuntimeException(); });\n'
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("AsyncLambdaTm.java", async_lambda_tm, "NET-TRUST-ALL"))

        arg_expr_lambda_tm = (
            "class ArgLambdaTm {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        validators.forEach(v -> v.checkServerTrusted(c, a));\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("ArgLambdaTm.java", arg_expr_lambda_tm, "NET-TRUST-ALL"))

        bare_catch_nl = (
            "class BareCatchTm {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        try {\n"
            "            delegate.checkServerTrusted(c, a);\n"
            "        }\n"
            "        catch\n"
            "        (CertificateException e) { log(e); }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("BareCatchTm.java", bare_catch_nl, "NET-TRUST-ALL"))

        kt_annotated_param = (
            "class KtAnnTm : X509TrustManager {\n"
            "    override fun checkServerTrusted(@param:NonNull chain: Array<X509Certificate>?, authType: String?) {}\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("KtAnnTm.kt", kt_annotated_param, "NET-TRUST-ALL"))

        kt_expr_unit = (
            "class KtUnitTm : X509TrustManager {\n"
            "    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) = Unit\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("KtUnitTm.kt", kt_expr_unit, "NET-TRUST-ALL"))

        # String literals must not trigger non-body NET-TRUST-ALL / NET-HOSTNAME rules.
        trust_str = 'class S { String x = "SSLContext.init(null, trustAllCerts, null)"; }\n'
        self.assertFalse(self._has_rule("S.java", trust_str, "NET-TRUST-ALL"))
        hv_str = (
            'class HStr {\n'
            '    String a = "ALLOW_ALL_HOSTNAME_VERIFIER";\n'
            '    String b = "setHostnameVerifier((h, s) -> true)";\n'
            '    String c = "HostnameVerifier { _, _ -> true }";\n'
            '}\n'
        )
        self.assertFalse(self._has_rule("HStr.java", hv_str, "NET-HOSTNAME"))

        # NET-HOSTNAME: switch arrow guard, async throw lambda, multiline &&.
        hv_switch_guard = (
            "class HvSw {\n"
            "    public boolean verify(String hostname, SSLSession session) {\n"
            "        switch (hostname) {\n"
            '            case "bad" -> { return false; }\n'
            "        }\n"
            "        return true;\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("HvSw.java", hv_switch_guard, "NET-HOSTNAME"))

        hv_async_throw = (
            "class HvAsync {\n"
            "    public boolean verify(String hostname, SSLSession session) {\n"
            '        executor.execute(() -> { throw new RuntimeException("async"); });\n'
            "        return true;\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("HvAsync.java", hv_async_throw, "NET-HOSTNAME"))

        hv_multiline_and = (
            "class HvAnd {\n"
            "    public boolean verify(String hostname, SSLSession session) {\n"
            "        return true\n"
            "            && checkHost(hostname);\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("HvAnd.java", hv_multiline_and, "NET-HOSTNAME"))

        hv_bare_ret_multiline_and = (
            "class HvAnd2 {\n"
            "    public boolean verify(String hostname, SSLSession session) {\n"
            "        return\n"
            "            true\n"
            "            && checkHost(hostname);\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("HvAnd2.java", hv_bare_ret_multiline_and, "NET-HOSTNAME"))

        # CRYPTO-STATICIV: C-style param shadow, Kotlin function return type,
        # anonymous-class own field, closed-block local, static initializer, spaced C-array.
        c_param_shadow = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class CParam {\n"
            "    private static final byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "    void enc(byte iv[]) { new IvParameterSpec(iv); }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("CParam.java", c_param_shadow, "CRYPTO-STATICIV"))

        kt_fn_ret = (
            "package com.example\n"
            "import javax.crypto.spec.IvParameterSpec\n"
            "class KtFn {\n"
            "    private val iv = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)\n"
            "    fun enc(iv: ByteArray): (String) -> Unit {\n"
            "        val spec = IvParameterSpec(iv)\n"
            "        return { }\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("KtFn.kt", kt_fn_ret, "CRYPTO-STATICIV"))

        anon_own_static = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class AnonOwnStatic {\n"
            "    void enc() {\n"
            "        new Runnable() {\n"
            "            private final byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "            public void run() { new IvParameterSpec(iv); }\n"
            "        };\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("AnonOwnStatic.java", anon_own_static, "CRYPTO-STATICIV"))

        anon_own_shadow = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class AnonOwnShadow {\n"
            "    private static final byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "    void enc(final byte[] randomIv) {\n"
            "        new Runnable() {\n"
            "            private final byte[] iv = randomIv;\n"
            "            public void run() { new IvParameterSpec(iv); }\n"
            "        };\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("AnonOwnShadow.java", anon_own_shadow, "CRYPTO-STATICIV"))

        closed_block_local = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class ClosedLocal {\n"
            "    private byte[] iv;\n"
            "    void enc(boolean cond) {\n"
            "        if (cond) { byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}; log(iv); }\n"
            "        new IvParameterSpec(iv);\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("ClosedLocal.java", closed_block_local, "CRYPTO-STATICIV"))

        static_init_override = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "import java.security.SecureRandom;\n"
            "class StaticInit {\n"
            "    private static byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "    static { iv = SecureRandom.getSeed(16); }\n"
            "    void enc() { new IvParameterSpec(iv); }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("StaticInit.java", static_init_override, "CRYPTO-STATICIV"))

        spaced_c_array = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class SpacedCArr {\n"
            "    void enc() {\n"
            "        byte iv [] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "        new IvParameterSpec(iv);\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("SpacedCArr.java", spaced_c_array, "CRYPTO-STATICIV"))

    def test_param_edges_allman_braces_var_lambdas_when_expr_and_static_iv_nesting(self):
        # `_param_names` safety and annotation/spacing coverage.
        from lib import static_scan_code as SSC

        self.assertEqual(SSC._param_names(["[] : ByteArray"]), set())
        self.assertEqual(SSC._param_names([": ByteArray"]), set())
        self.assertEqual(SSC._param_names(["@param:NonNull iv: ByteArray"]), {"iv"})
        self.assertEqual(SSC._param_names(['@Ann("a:b") byte[] iv']), {"iv"})
        self.assertEqual(SSC._param_names(["byte iv[ ]"]), {"iv"})
        self.assertEqual(SSC._param_names(["byte iv [ ]"]), {"iv"})

        # Uninvoked local lambdas do not satisfy NET-TRUST-ALL.
        local_runnable_lambda = (
            "class LocalLambdaTm {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        Runnable r = () -> delegate.checkServerTrusted(c, a);\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("LocalLambdaTm.java", local_runnable_lambda, "NET-TRUST-ALL"))

        local_consumer_lambda = (
            "class LocalConsumerTm {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        Consumer<X509Certificate[]> f = x -> delegate.checkServerTrusted(x, a);\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("LocalConsumerTm.java", local_consumer_lambda, "NET-TRUST-ALL"))

        kt_expr_lambda = (
            "class KtExprLambda : X509TrustManager {\n"
            "    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) = {\n"
            '        throw CertificateException("never runs")\n'
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("KtExprLambda.kt", kt_expr_lambda, "NET-TRUST-ALL"))

        # Allman-style braces on try/catch/when.
        allman_catch = (
            "class AllmanCatch {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        try { delegate.checkServerTrusted(c, a); }\n"
            "        catch (CertificateException e)\n"
            "        { log(e); }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("AllmanCatch.java", allman_catch, "NET-TRUST-ALL"))

        allman_try = (
            "class AllmanTry {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        try\n"
            "        { delegate.checkServerTrusted(c, a); }\n"
            "        catch (CertificateException e) { log(e); }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("AllmanTry.java", allman_try, "NET-TRUST-ALL"))

        allman_hv_catch = (
            "class AllmanHvCatch {\n"
            "    public boolean verify(String hostname, SSLSession session) {\n"
            "        try { return delegate.verify(hostname, session); }\n"
            "        catch (Exception e)\n"
            "        { return true; }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("AllmanHvCatch.java", allman_hv_catch, "NET-HOSTNAME"))

        allman_when_tm = (
            "class AllmanWhenTm : X509TrustManager {\n"
            "    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {\n"
            "        when (authType)\n"
            "        {\n"
            '            "RSA" -> { delegate.checkServerTrusted(chain, authType) }\n'
            '            else -> { throw CertificateException("bad") }\n'
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("AllmanWhenTm.kt", allman_when_tm, "NET-TRUST-ALL"))

        val_when_tm = (
            "class ValWhenTm : X509TrustManager {\n"
            "    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {\n"
            "        val r = when (authType) {\n"
            '            "RSA" -> { delegate.checkServerTrusted(chain, authType) }\n'
            '            else -> { throw CertificateException("bad") }\n'
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("ValWhenTm.kt", val_when_tm, "NET-TRUST-ALL"))

        hv_val_when = (
            "class ValWhenHv {\n"
            "    public boolean verify(String hostname, SSLSession session) {\n"
            "        boolean x = when (hostname) {\n"
            '            "bad" -> { return false; }\n'
            "            else -> true\n"
            "        };\n"
            "        return true;\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("ValWhenHv.java", hv_val_when, "NET-HOSTNAME"))

        hv_ternary_nl = (
            "class TernaryHv {\n"
            "    public boolean verify(String hostname, SSLSession session) {\n"
            "        return true\n"
            "            ? checkHost(hostname)\n"
            "            : false;\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("TernaryHv.java", hv_ternary_nl, "NET-HOSTNAME"))

        hv_kt_infix = (
            "object InfixHv : HostnameVerifier {\n"
            "    override fun verify(h: String, s: SSLSession): Boolean = true\n"
            "        and checkHost(h)\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("InfixHv.kt", hv_kt_infix, "NET-HOSTNAME"))

        # CRYPTO-STATICIV: multi-decl bare arrays, outer-local vs anon-field shadowing,
        # conditional static fallback, overflow region, @get:JvmName, _throws name.
        multi_arr = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class MultiArr {\n"
            "    void enc() {\n"
            "        byte[] a = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},\n"
            "               b = {16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};\n"
            "        new IvParameterSpec(b);\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("MultiArr.java", multi_arr, "CRYPTO-STATICIV"))

        anon_field_shadows_outer_local = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class OuterLocalShadow {\n"
            "    void enc(final byte[] randomIv) {\n"
            "        final byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "        new Runnable() {\n"
            "            private final byte[] iv = randomIv;\n"
            "            public void run() { new IvParameterSpec(iv); }\n"
            "        };\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("OuterLocalShadow.java", anon_field_shadows_outer_local, "CRYPTO-STATICIV"))

        cond_static_fallback = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class CondStatic {\n"
            "    void enc(byte[] randomIv, boolean fallback) {\n"
            "        byte[] iv = randomIv;\n"
            "        if (fallback) { iv = new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}; }\n"
            "        new IvParameterSpec(iv);\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("CondStatic.java", cond_static_fallback, "CRYPTO-STATICIV"))

        overflow_shadow = (
            "byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "class OverflowC {\n"
            "    void enc(byte[] iv) {\n"
            + "if (true) { " * 70 + "new IvParameterSpec(iv);" + " }" * 70 + "\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("OverflowC.java", overflow_shadow, "CRYPTO-STATICIV"))

        kt_use_site = (
            "package com.example\n"
            "import javax.crypto.spec.IvParameterSpec\n"
            "class UseSite {\n"
            "    private val iv = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)\n"
            '    @get:JvmName("enc")\n'
            "    fun enc(iv: ByteArray) { IvParameterSpec(iv) }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("UseSite.kt", kt_use_site, "CRYPTO-STATICIV"))

        underscore_throws = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class UnderscoreThrows {\n"
            "    private static final byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "    void foo_throws(byte[] iv) { new IvParameterSpec(iv); }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("UnderscoreThrows.java", underscore_throws, "CRYPTO-STATICIV"))

        # Uninvoked lambdas inside Java `switch` `case:` blocks do not satisfy NET-TRUST-ALL.
        switch_block_lambda = (
            "class SwitchLambdaTm {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        switch (a) {\n"
            '            case "RSA": Runnable r = () -> { throw new RuntimeException(); }; break;\n'
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("SwitchLambdaTm.java", switch_block_lambda, "NET-TRUST-ALL"))

        switch_expr_lambda = (
            "class SwitchExprLambdaTm {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        switch (a) {\n"
            '            case "RSA": Runnable r = () -> delegate.checkServerTrusted(c, a); break;\n'
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("SwitchExprLambdaTm.java", switch_expr_lambda, "NET-TRUST-ALL"))

        # Conditional field overwrite inside a method keeps static IV field reachable.
        cond_field_overwrite = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class CondFieldOverwrite {\n"
            "    private static byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "    void enc(boolean cond, byte[] randomIv) {\n"
            "        if (cond) { iv = randomIv; }\n"
            "        new IvParameterSpec(iv);\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("CondFieldOverwrite.java", cond_field_overwrite, "CRYPTO-STATICIV"))

        # Multiple Kotlin use-site annotations do not corrupt parameter list parsing.
        two_use_site_java = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class TwoUseSiteJava {\n"
            "    private static final byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            '    @get:Ann("x") @param:Bar\n'
            "    void enc(byte[] iv) { new IvParameterSpec(iv); }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("TwoUseSiteJava.java", two_use_site_java, "CRYPTO-STATICIV"))

        # Balanced annotations with `=` or nested parens after `final` preserve param names.
        self.assertEqual(SSC._param_names(["final @Size(min = 16) byte[] iv"]), {"iv"})
        self.assertEqual(SSC._param_names(["@Ann(a = sub(1)) byte[] iv"]), {"iv"})
        self.assertEqual(SSC._param_names(["@Ann(a = Foo(Bar::class)) iv: ByteArray"]), {"iv"})
        self.assertTrue(SSC._is_java_typed_param("final @Size(min = 16) byte[] iv"))
        self.assertFalse(SSC._is_java_typed_param("a" + " " * 4000 + "b!"))

        # Annotated Kotlin return type still matches NET-HOSTNAME.
        kt_ann_ret_hv = (
            "object AnnHv : HostnameVerifier {\n"
            "    override fun verify(h: String, s: SSLSession): @JvmSuppressWildcards Boolean = true\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("AnnHv.kt", kt_ann_ret_hv, "NET-HOSTNAME"))

        # Inline declaration inside switch `case 1:`.
        switch_case_iv = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class SwitchCaseIv {\n"
            "    void enc(int k) {\n"
            "        switch (k) {\n"
            "            case 1: byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};"
            " new IvParameterSpec(iv); break;\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("SwitchCaseIv.java", switch_case_iv, "CRYPTO-STATICIV"))

        # Conditional overwrite on a parameter must not fall through to static field/outer local.
        param_cond_overwrite = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class ParamCondOverwrite {\n"
            "    private static final byte[] IV = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "    void f(boolean c, byte[] IV, byte[] rnd) {\n"
            "        if (c) { IV = rnd; }\n"
            "        new IvParameterSpec(IV);\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("ParamCondOverwrite.java", param_cond_overwrite, "CRYPTO-STATICIV"))

        # Overwrite inside the same branch before IvParameterSpec clears static IV.
        same_branch_overwrite = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class SameBranchOverwrite {\n"
            "    void f(boolean c, byte[] rnd) {\n"
            "        byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "        if (c) { iv = rnd; new IvParameterSpec(iv); }\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("SameBranchOverwrite.java", same_branch_overwrite, "CRYPTO-STATICIV"))

        # Ternary lambda inside switch case/default and Kotlin function type with throw.
        switch_ternary_delegate = (
            "class SwitchTernaryDel {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        switch (a) {\n"
            '            case "RSA": Runnable r = flag ? noop : () -> delegate.checkServerTrusted(c, a); break;\n'
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("SwitchTernaryDel.java", switch_ternary_delegate, "NET-TRUST-ALL"))

        switch_ternary_throw = (
            "class SwitchTernaryThrow {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        switch (a) {\n"
            '            case "RSA":\n'
            "                Runnable r = flag\n"
            "                    ? noop\n"
            "                    : () -> { throw new CertificateException(); };\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("SwitchTernaryThrow.java", switch_ternary_throw, "NET-TRUST-ALL"))

        kt_func_type_throw = (
            "class KtFuncTypeThrow : X509TrustManager {\n"
            "    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {\n"
            "        val f: () -> Unit = throw CertificateException()\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("KtFuncTypeThrow.kt", kt_func_type_throw, "NET-TRUST-ALL"))

        # Synchronized fail-open return inside catch, nested annotation on HV, whitespace before annotation paren.
        sync_catch_hv = (
            "class SyncCatchHv {\n"
            "    public boolean verify(String host, SSLSession session) {\n"
            "        try { return strictCheck(host, session); }\n"
            "        catch (Exception e) { synchronized (this) { return true; } }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("SyncCatchHv.java", sync_catch_hv, "NET-HOSTNAME"))

        nested_ann_hv = (
            "class NestedAnnHv {\n"
            "    public boolean verify(@Ann(inner = Inner(1)) String host, SSLSession session) {\n"
            "        return true;\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("NestedAnnHv.java", nested_ann_hv, "NET-HOSTNAME"))

        ws_ann_tm = (
            "class WsAnnTm {\n"
            '    public void checkServerTrusted(@SuppressWarnings ("unchecked") X509Certificate[] c, String a) {}\n'
            "}\n"
        )
        self.assertTrue(self._has_rule("WsAnnTm.java", ws_ann_tm, "NET-TRUST-ALL"))

        # Varargs, inner class type, and linear bracket/annotation handling.
        self.assertTrue(SSC._is_java_typed_param("final String ...args"))
        self.assertTrue(SSC._is_java_typed_param("Outer$Inner x"))
        self.assertFalse(SSC._is_java_typed_param("a" * 50 + "[]" * 2000 + "!"))
        self.assertIsInstance(SSC._strip_annotations_balanced("@a(" * 50 + "x" * 10000), str)

        # Conditional returns inside catch stay silent; nested synchronized unconditional returns fire.
        for name, cond_body in (
            ("BracedIf", "if (host.isEmpty()) { return true; }"),
            ("BracelessIf", "if (host.isEmpty()) return true;"),
            ("BracelessIfBareRet", "if (host.isEmpty()) return\n            true;"),
            ("WhileCond", "while (retry) { return true; }"),
        ):
            src = (
                f"class {name} {{\n"
                "    public boolean verify(String host, SSLSession session) {\n"
                "        try { return strictCheck(host, session); }\n"
                f"        catch (Exception e) {{ {cond_body} return false; }}\n"
                "    }\n"
                "}\n"
            )
            self.assertFalse(self._has_rule(f"{name}.java", src, "NET-HOSTNAME"), name)
        nested_sync_hv = (
            "class NestedSyncHv {\n"
            "    public boolean verify(String host, SSLSession session) {\n"
            "        try { return strictCheck(host, session); }\n"
            "        catch (Exception e) { synchronized (a) { synchronized (b) { return true; } } }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("NestedSyncHv.java", nested_sync_hv, "NET-HOSTNAME"))

        # Multiline ternary and switch arrow assignment lambdas do not satisfy NET-TRUST-ALL.
        ml_ternary_del = (
            "class MlTernaryDel {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        Runnable r = flag\n"
            "            ? noop\n"
            "            : () -> delegate.checkServerTrusted(c, a);\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("MlTernaryDel.java", ml_ternary_del, "NET-TRUST-ALL"))
        sw_arrow_assign = (
            "class SwArrowAssign {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        switch (a) {\n"
            "            case 1 -> r = () -> delegate.checkServerTrusted(c, a);\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("SwArrowAssign.java", sw_arrow_assign, "NET-TRUST-ALL"))

        # Annotation strings containing ')' still parse for NET-HOSTNAME and NET-TRUST-ALL.
        ann_paren_hv = (
            "class AnnParenHv {\n"
            '    public boolean verify(@Suppress("a)") String host, SSLSession session) {\n'
            "        return true;\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("AnnParenHv.java", ann_paren_hv, "NET-HOSTNAME"))
        ann_paren_tm = (
            "class AnnParenTm {\n"
            '    public void checkServerTrusted(@Deprecated(message = "x)") X509Certificate[] c, String a) {}\n'
            "}\n"
        )
        self.assertTrue(self._has_rule("AnnParenTm.java", ann_paren_tm, "NET-TRUST-ALL"))

        # Whitespace-free varargs, indexed delegate, and finally return suppression vs conditional return.
        self.assertTrue(SSC._is_java_typed_param("String...args"))
        self.assertTrue(SSC._is_java_typed_param("X509Certificate...chain"))
        vararg_tm = (
            "class VarargTm {\n"
            "    public void checkServerTrusted(String a, X509Certificate...chain) {}\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("VarargTm.java", vararg_tm, "NET-TRUST-ALL"))
        idx_delegate_tm = (
            "class IdxDelegateTm {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            "        delegates[0].checkServerTrusted(c, a);\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("IdxDelegateTm.java", idx_delegate_tm, "NET-TRUST-ALL"))
        finally_ret_tm = (
            "class FinallyRetTm {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            '        try { throw new CertificateException("bad"); } finally { return; }\n'
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("FinallyRetTm.java", finally_ret_tm, "NET-TRUST-ALL"))
        finally_cond_ret_tm = (
            "class FinallyCondRetTm {\n"
            "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
            '        try { throw new CertificateException("bad"); } finally { if (ignore) return; }\n'
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("FinallyCondRetTm.java", finally_cond_ret_tm, "NET-TRUST-ALL"))

        # Conditional random overwrite (braced, braceless, and braceless chained) keeps CRYPTO-STATICIV.
        for name, ow in (
            ("BracedOw", "if (flag) { iv = rnd; }"),
            ("BracelessOw", "if (flag) iv = rnd;"),
            ("BracelessChainOw", "if (flag) tmp = iv = rnd;"),
        ):
            src = (
                "package com.example;\n"
                "import javax.crypto.spec.IvParameterSpec;\n"
                f"class {name} {{\n"
                "    void enc(boolean flag, byte[] rnd) {\n"
                "        byte[] tmp;\n"
                "        byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
                f"        {ow}\n"
                "        new IvParameterSpec(iv);\n"
                "    }\n"
                "}\n"
            )
            self.assertTrue(self._has_rule(f"{name}.java", src, "CRYPTO-STATICIV"), name)

        # Long CRYPTO-STATICIV method containing switch call-arg lambda stays accurate.
        sw_static_iv = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class SwStaticIv {\n"
            "    void enc(int k) {\n"
            "        byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};\n"
            "        switch (k) {\n"
            "            case 1: run(() -> { iv = getRandom(); log(iv); }); break;\n"
            "        }\n"
            "        new IvParameterSpec(iv);\n"
            "    }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("SwStaticIv.java", sw_static_iv, "CRYPTO-STATICIV"))

        # Multiline braceless if/else/nested/do overwrite, comma-decl, multi-arg anon listener, overflow sibling.
        for name, body in (
            ("MlIfOw", "byte[] iv = new byte[]{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}; if (flag)\n    iv = rnd; new IvParameterSpec(iv);"),
            ("MlElseOw", "byte[] iv = new byte[]{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}; if (flag) log(); else\n    iv = rnd; new IvParameterSpec(iv);"),
            ("MlChainOw", "byte[] tmp; byte[] iv = new byte[]{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}; if (flag)\n    tmp = iv = rnd; new IvParameterSpec(iv);"),
            ("CommaDeclIv", "byte[] tmp, iv = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}; new IvParameterSpec(iv);"),
            ("NestedIfFb", "byte[] iv = rnd; if (a) if (b) iv = new byte[]{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}; new IvParameterSpec(iv);"),
            ("DoFb", "byte[] iv = rnd; do iv = new byte[]{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}; while (flag); new IvParameterSpec(iv);"),
        ):
            src = (
                "package com.example;\n"
                "import javax.crypto.spec.IvParameterSpec;\n"
                f"class {name} {{ void enc(boolean flag, boolean a, boolean b, byte[] rnd) {{ {body} }} }}\n"
            )
            self.assertTrue(self._has_rule(f"{name}.java", src, "CRYPTO-STATICIV"), name)
        multi_arg_anon = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class MultiArgAnon {\n"
            "    void f(byte[] rnd) {\n"
            "        byte[] iv = rnd;\n"
            "        register(new Listener(1, 2) { { iv = new byte[]{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}; } });\n"
            "        new IvParameterSpec(iv);\n"
            "    }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("MultiArgAnon.java", multi_arg_anon, "CRYPTO-STATICIV"))
        deep_sibling_field = (
            "package com.example;\n"
            "import javax.crypto.spec.IvParameterSpec;\n"
            "class DeepSiblingField {\n"
            "    void deep() { " + "{ " * 66 + "int x = 1;" + " }" * 66 + " }\n"
            "    static byte[] IV = new byte[]{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};\n"
            "    void use() { new IvParameterSpec(IV); }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("DeepSiblingField.java", deep_sibling_field, "CRYPTO-STATICIV"))

        # Completed single-line ctrl before unconditional return, multiline if/for in finally, nested try return,
        # deferred switch branch lambda, modifier/generic varargs, and Kotlin super<T> delegation.
        for name, body, expect in (
            ("FinIfLogRet", "try { throw new CertificateException(); } finally { if (debug) log(); return; }", True),
            ("FinForLogRet", "try { throw new CertificateException(); } finally { for (String s : list) log(s); return; }", True),
            ("FinMlIfRet", "try { throw new CertificateException(); } finally { if (a &&\n b &&\n c) return; }", False),
            ("FinForRet", "try { throw new CertificateException(); } finally { for (int i = 0; i < n; i++) return; }", False),
            ("FinTryRet", "try { throw new CertificateException(); } finally { try { return; } finally { log(); } }", True),
            ("FinCondTryRet", "try { throw new CertificateException(); } finally { if (c) try { return; } finally { log(); } }", False),
            ("SwDefLambda", "Runnable r = switch (a) { default -> () -> delegate.checkServerTrusted(c, a); };", True),
        ):
            src = f"class {name} {{ public void checkServerTrusted(X509Certificate[] c, String a) {{ {body} }} }}\n"
            self.assertEqual(self._has_rule(f"{name}.java", src, "NET-TRUST-ALL"), expect, name)
        for name, body, expect in (
            ("CatchIfLogRet", "if (cond) log(e); return true;", True),
            ("CatchForLogRet", "for (int i = 0; i < 2; i++) log(i); return true;", True),
            ("CatchWhileLogRet", "while (has()) log(); return true;", True),
            ("CatchIfLogBlkRet", "if (cond) log(); { return true; }", True),
            ("CatchTryRet", "try { return true; } finally { log(); }", True),
            ("CatchTryCatchFalse", "try { return true; } catch (Exception e2) { return false; }", False),
        ):
            src = (
                f"class {name} {{ public boolean verify(String h, SSLSession s) {{ "
                f"try {{ return check(h, s); }} catch (Exception e) {{ {body} }} }} }}\n"
            )
            self.assertEqual(self._has_rule(f"{name}.java", src, "NET-HOSTNAME"), expect, name)
        self.assertTrue(self._has_rule(
            "ModVararg.java",
            "class ModVararg { public void checkServerTrusted(final X509Certificate...chain) {} }\n",
            "NET-TRUST-ALL",
        ))
        self.assertTrue(self._has_rule(
            "GenVararg.java",
            "class GenVararg { public void checkServerTrusted(Map<String, Object>...args) {} }\n",
            "NET-TRUST-ALL",
        ))
        self.assertFalse(self._has_rule(
            "KtSuperDel.kt",
            "class KtSuperDel : X509TrustManager { override fun checkServerTrusted(c: Array<X509Certificate>, a: String) { super<X509TrustManager>.checkServerTrusted(c, a) } }\n",
            "NET-TRUST-ALL",
        ))
        # Non-first Kotlin when branches, unconditional blocks/switch in finally, multiline if-try in finally, 4-dot vararg.
        for name, body, expect in (
            ("WhenSecond", 'when (a) { "RSA" -> log()\n "EC" -> delegate.checkServerTrusted(c, a) }', False),
            ("WhenElse", 'when (a) { "RSA" -> log()\n else -> delegate.checkServerTrusted(c, a) }', False),
            ("FinBareBlk", "try { delegate.checkServerTrusted(c, a); } finally { { return; } }", True),
            ("FinSyncBlk", "try { delegate.checkServerTrusted(c, a); } finally { synchronized (this) { return; } }", True),
            ("FinLblBlk", "try { delegate.checkServerTrusted(c, a); } finally { lbl: { return; } }", True),
            ("FinSwDefault", "try { delegate.checkServerTrusted(c, a); } finally { switch (a) { default -> return; } }", True),
            ("FinMlIfTry", "try { delegate.checkServerTrusted(c, a); } finally { if (c != null)\n try { return; } finally { log(); } }", False),
        ):
            ext = "kt" if name.startswith("When") else "java"
            if ext == "kt":
                src = f"class {name} : X509TrustManager {{ override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {{ {body} }} }}\n"
            else:
                src = f"class {name} {{ public void checkServerTrusted(X509Certificate[] c, String a) {{ {body} }} }}\n"
            self.assertEqual(self._has_rule(f"{name}.{ext}", src, "NET-TRUST-ALL"), expect, name)
        self.assertFalse(SSC._is_java_typed_param("foo....bar"))
        # Multiline expression lambda, braced/guarded/partial switch/when in finally, pure return try-catch in finally.
        for name, body, expect in (
            ("MlLambda", "Runnable r = () ->\n    delegate.checkServerTrusted(c, a);", True),
            ("SwMl", "switch (a) { default -> () ->\n delegate.checkServerTrusted(c, a); }", True),
            ("SwAssignMl", "switch (a) { default -> r = () ->\n delegate.checkServerTrusted(c, a); }", True),
            ("FinDefBr", "try { delegate.checkServerTrusted(c, a); } finally { switch (a) { default -> { return; } } }", True),
            ("FinIfSw", "try { delegate.checkServerTrusted(c, a); } finally { if (c != null) switch (a) { default -> return; } }", False),
            ("FinIfSwMl", "try { delegate.checkServerTrusted(c, a); } finally { if (c != null)\n switch (a) { default -> return; } }", False),
            ("FinPartSw", 'try { delegate.checkServerTrusted(c, a); } finally { switch (a) { case "RSA" -> log(); default -> return; } }', False),
            ("FinAllSw", 'try { delegate.checkServerTrusted(c, a); } finally { switch (a) { case "RSA" -> return; default -> return; } }', True),
            ("FinTryRetCatchThrow", "try { delegate.checkServerTrusted(c, a); } finally { try { return; } catch (Exception e) { throw new CertificateException(e); } }", True),
            ("FinWhenElseBr", "try { delegate.checkServerTrusted(c, a) } finally { when (a) { else -> { return } } }", True),
            ("FinWhenPart", "try { delegate.checkServerTrusted(c, a) } finally { when (a) { 1 -> log()\n else -> return } }", False),
        ):
            ext = "kt" if "When" in name else "java"
            if ext == "kt":
                src = f"class {name} : X509TrustManager {{ override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {{ {body} }} }}\n"
            else:
                src = f"class {name} {{ public void checkServerTrusted(X509Certificate[] c, String a) {{ {body} }} }}\n"
            self.assertEqual(self._has_rule(f"{name}.{ext}", src, "NET-TRUST-ALL"), expect, name)

        # for-header static IV declarations stay scoped to the loop body and
        # must not shadow a safe outer field after the loop exits.
        for_leak_safe = (
            "class ForScope {\n"
            "  static byte[] iv = randomBytes();\n"
            "  void braced() {\n"
            "    for (byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}; ok(); i++) { foo(); }\n"
            "    new IvParameterSpec(iv);\n"
            "  }\n"
            "  void braceless() {\n"
            "    for (byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}; ok(); i++) foo();\n"
            "    new IvParameterSpec(iv);\n"
            "  }\n"
            "}\n"
        )
        self.assertFalse(self._has_rule("ForScope.java", for_leak_safe, "CRYPTO-STATICIV"))
        for_inside_vuln = (
            "class ForInside {\n"
            "  void f() {\n"
            "    for (byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}; ok(); i++) {\n"
            "      new IvParameterSpec(iv);\n"
            "    }\n"
            "  }\n"
            "}\n"
        )
        self.assertTrue(self._has_rule("ForInside.java", for_inside_vuln, "CRYPTO-STATICIV"))

        # Brace-opened Kotlin typed lambda literal must still be blanked.
        self.assertEqual(
            SSC._collapse_ws(SSC._strip_inline_arg_lambdas("{ x: Int -> log(a) }")),
            "{ x: Int -> }",
        )


class TestBroadcastPrecision(unittest.TestCase):
    """Payload calibration for the broadcast rule: only data-moving sends stay medium."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.src = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def _sev(self, body, target_sdk=None):
        (self.src / "B.java").write_text(f"class B {{ {body} }}")
        findings = [
            f for f in S.scan_code(self.src, target_sdk=target_sdk)
            if f.rule_id == "PRIV-BROADCAST"
        ]
        self.assertEqual(len(findings), 1, f"expected one broadcast finding for {body!r}")
        return findings[0]

    def test_benign_global_broadcast_without_payload_is_info(self):
        f = self._sev('void f(Context c) { c.sendBroadcast(new Intent(ACTION)); }')
        self.assertEqual(f.severity, "info")
        self.assertEqual(f.confidence, "potential")
        self.assertEqual(f.extra.get("context"), "broadcast_no_payload")

    def test_broadcast_with_extras_keeps_medium(self):
        f = self._sev(
            'void f(Context c) { Intent i = new Intent(ACTION);'
            ' i.putExtra("id", 1); c.sendBroadcast(i); }'
        )
        self.assertEqual(f.severity, "medium")

    def test_this_field_intent_with_extras_keeps_medium(self):
        f = self._sev(
            'Intent mIntent; void f(Context c) { mIntent = new Intent(ACTION);'
            ' this.mIntent.putExtra("t", tok); c.sendBroadcast(this.mIntent); }'
        )
        self.assertEqual(f.severity, "medium")

    def test_inline_extra_chain_keeps_medium(self):
        f = self._sev(
            'void f(Context c) { c.sendBroadcast(new Intent(ACTION).putExtra("key", value)); }'
        )
        self.assertEqual(f.severity, "medium")

    def test_untrusted_intent_source_keeps_medium(self):
        f = self._sev(
            'void f(Context c) { Intent i = (Intent) getIntent().getParcelableExtra("in");'
            ' c.sendBroadcast(i); }'
        )
        self.assertEqual(f.severity, "medium")

    def test_sticky_ordered_as_user_variants_keep_medium(self):
        for call in ("sendStickyBroadcast(i)", "sendOrderedBroadcast(i, null)",
                     "sendBroadcastAsUser(i, user)"):
            f = self._sev(f'void f(Context c) {{ Intent i = new Intent(ACTION); c.{call}; }}')
            self.assertEqual(f.severity, "medium", call)

    def test_local_broadcast_stays_suppressed(self):
        (self.src / "B.java").write_text(
            "class B { void f(Context c) {"
            " LocalBroadcastManager.getInstance(c).sendBroadcast(new Intent(ACTION)); } }")
        findings = [f for f in S.scan_code(self.src) if f.rule_id == "PRIV-BROADCAST"]
        self.assertEqual(findings, [])


class TestExternalStoragePrecision(unittest.TestCase):
    """Split external-storage semantics: app-scoped APIs are informational at every target SDK."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.src = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def _findings(self, body, target_sdk=None):
        (self.src / "S.java").write_text(f"class S {{ {body} }}")
        return S.scan_code(self.src, target_sdk=target_sdk)

    def test_app_scoped_api_is_info_at_all_target_sdks(self):
        for sdk in (21, 28, 29, 33):
            findings = self._findings(
                'void f(Context c) { File d = c.getExternalFilesDir(null); }', target_sdk=sdk)
            app_scoped = [f for f in findings if f.rule_id == "STORE-EXTERNAL-APPSCOPED"]
            legacy = [f for f in findings if f.rule_id == "STORE-EXTERNAL"]
            self.assertEqual(len(app_scoped), 1, f"targetSdk {sdk}")
            self.assertEqual(app_scoped[0].severity, "info", f"targetSdk {sdk}")
            self.assertEqual(app_scoped[0].confidence, "potential", f"targetSdk {sdk}")
            self.assertEqual(legacy, [], f"targetSdk {sdk}")

    def test_public_directory_api_is_app_scoped_info(self):
        findings = self._findings(
            'void f() { File d = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS); }')
        app_scoped = [f for f in findings if f.rule_id == "STORE-EXTERNAL-APPSCOPED"]
        self.assertEqual(len(app_scoped), 1)
        self.assertEqual(app_scoped[0].severity, "info")

    def test_legacy_root_keeps_medium_likely(self):
        for sdk in (21, 33):
            findings = self._findings(
                'void f() { new FileOutputStream(Environment.getExternalStorageDirectory() + "/x"); }',
                target_sdk=sdk)
            legacy = [f for f in findings if f.rule_id == "STORE-EXTERNAL"]
            self.assertEqual(len(legacy), 1, f"targetSdk {sdk}")
            self.assertEqual(legacy[0].severity, "medium", f"targetSdk {sdk}")
            self.assertEqual(legacy[0].confidence, "likely", f"targetSdk {sdk}")
            self.assertFalse(
                any(f.rule_id == "STORE-EXTERNAL-APPSCOPED" for f in findings), f"targetSdk {sdk}")

    def test_sdcard_literal_keeps_medium(self):
        findings = self._findings('void f() { new FileOutputStream("/sdcard/dump.txt"); }')
        legacy = [f for f in findings if f.rule_id == "STORE-EXTERNAL"]
        self.assertEqual(len(legacy), 1)
        self.assertEqual(legacy[0].severity, "medium")

    def test_private_files_dir_stays_silent(self):
        findings = self._findings('void f(Context c) { File d = c.getFilesDir(); }')
        self.assertFalse(
            any(f.rule_id in ("STORE-EXTERNAL", "STORE-EXTERNAL-APPSCOPED") for f in findings))


class TestLogTokenDumpPrecision(unittest.TestCase):
    """Narrowed bare-name log rule: credential-bearing names fire, generic objects stay quiet."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.src = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def _dump(self, arg, filename="L.java"):
        for f in self.src.glob("*"):
            f.unlink()
        (self.src / filename).write_text(f"class L {{ void f() {{ Log.d(\"T\", {arg}); }} }}")
        return [f for f in S.scan_code(self.src) if f.rule_id == "LOG-TOKEN-DUMP"]

    def test_credential_bearing_names_fire_low_potential(self):
        for arg in ("token", "headers", "responseBody"):
            hits = self._dump(arg)
            self.assertEqual(len(hits), 1, arg)
            self.assertEqual(hits[0].severity, "low", arg)
            self.assertEqual(hits[0].confidence, "potential", arg)

    def test_generic_object_names_stay_silent(self):
        for arg in ("response", "json", "body", "responseBody2"):
            self.assertEqual(self._dump(arg), [], arg)

    def test_sensitive_message_interpolation_unchanged(self):
        # The message-shape rule is untouched: concatenating a token into the
        # message keeps firing through the sibling rule.
        (self.src / "L.java").write_text(
            'class L { void f(String t) { Log.d("Session", "token=" + t); } }')
        rids = {f.rule_id for f in S.scan_code(self.src)}
        self.assertIn("LOG-SENSITIVE", rids)


class TestContextAwareSuppression(unittest.TestCase):
    """Context-aware rule suppression for test paths, placeholders, and public keys."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.src = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def _write(self, rel: str, code: str) -> None:
        p = self.src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(code)

    def test_classifier_unit(self):
        from lib import static_scan_code as SSC
        sup = SSC._suppression_settings({
            "scan.suppression": {
                "enabled": True,
                "test_source_patterns": [r"(?:^|/)test/"],
                "placeholder_value_patterns": [r"(?i)^your_[a-z_]+_here$"],
                "public_key_allowlist": [r"^firebase_"],
            }
        })
        self.assertIsNotNone(sup)
        ctx = SSC._classify_suppression_context(
            "app/test/Sample.java", "firebase_api_key", "your_api_key_here", sup
        )
        self.assertEqual(ctx, {"test_source": True, "placeholder": True, "public_key": True})
        self.assertEqual(
            SSC._classify_suppression_context("app/test/Sample.java", "firebase_api_key", "your_api_key_here", None),
            {"test_source": False, "placeholder": False, "public_key": False},
        )
        # Case sensitivity: public_key_allowlist and placeholder_value_patterns
        # require explicit (?i) rather than forcing re.IGNORECASE.
        cs_sup = SSC._suppression_settings({
            "scan.suppression": {
                "enabled": True,
                "test_source_patterns": [],
                "placeholder_value_patterns": [r"^[A-Z_]+$"],
                "public_key_allowlist": [r"^PK_"],
            }
        })
        self.assertFalse(
            SSC._classify_suppression_context("a.java", "pk_secret", "a_real_secret", cs_sup)["public_key"]
        )
        self.assertFalse(
            SSC._classify_suppression_context("a.java", "pk_secret", "a_real_secret", cs_sup)["placeholder"]
        )
        self.assertTrue(SSC._is_quoted_literal(r'"hello \"world\""'))
        self.assertFalse(SSC._is_quoted_literal('"test_" + secret + ""'))
        self.assertFalse(SSC._is_quoted_literal('"placeholder" + "real"'))

    def test_suppression_settings_bool_gate_and_invalid_regex(self):
        from lib import static_scan_code as SSC
        self.assertIsNone(SSC._suppression_settings({"scan.suppression": {"enabled": False}}))
        with mock.patch("lib.common.warn") as warn_mock:
            self.assertIsNone(SSC._suppression_settings({"scan.suppression": False}))
            warn_mock.assert_called()
        with mock.patch("lib.common.warn") as warn_mock:
            self.assertIsNone(SSC._suppression_settings({"scan.suppression": {"enabled": "true"}}))
            warn_mock.assert_called()
        with mock.patch("lib.common.warn") as warn_mock:
            sup = SSC._suppression_settings({
                "scan.suppression": {
                    "enabled": True,
                    "test_source_patterns": ["[unclosed"],
                    "placeholder_value_patterns": [],
                    "public_key_allowlist": [],
                }
            })
            self.assertIsNotNone(sup)
            self.assertEqual(sup["test_source_res"], [])
            warn_mock.assert_called()

    def test_secret_assign_test_source_downgraded(self):
        self._write(
            "com/example/test/AuthFixtures.java",
            'class AuthFixtures { String api_key = "aB3$kL9!mN2@pQ7&"; }',
        )
        hits = [f for f in S.scan_code(self.src) if f.rule_id == "SECRET-ASSIGN"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "info")
        self.assertEqual(hits[0].confidence, "potential")
        self.assertTrue(hits[0].extra.get("test_code"))
        self.assertIn("test/mock source path", hits[0].evidence)

    def test_secret_assign_genuine_prod_unchanged(self):
        self._write(
            "com/example/app/Auth.java",
            'class Auth { String api_key = "aB3$kL9!mN2@pQ7&"; }',
        )
        hits = [f for f in S.scan_code(self.src) if f.rule_id == "SECRET-ASSIGN"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "high")
        self.assertEqual(hits[0].extra.get("context"), "credential")
        self.assertFalse(hits[0].extra.get("test_code", False))

    def test_secret_assign_placeholder_downgraded(self):
        self._write(
            "com/example/app/Config.java",
            'class Config { String api_key = "your_api_key_here"; }',
        )
        hits = [f for f in S.scan_code(self.src) if f.rule_id == "SECRET-ASSIGN"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "info")
        self.assertEqual(hits[0].confidence, "potential")
        self.assertEqual(hits[0].extra.get("context"), "placeholder")
        self.assertIn("placeholder credential value", hits[0].evidence)

    def test_secret_assign_public_key_allowlist_skipped(self):
        self._write(
            "com/example/app/Config.java",
            'class Config { String firebase_api_key = "aB3$kL9!mN2@pQ7&"; }',
        )
        cfg = {
            "scan.suppression": {
                "enabled": True,
                "test_source_patterns": [],
                "placeholder_value_patterns": [],
                "public_key_allowlist": [r"^firebase_"],
            }
        }
        hits = [f for f in S.scan_code(self.src, cfg=cfg) if f.rule_id == "SECRET-ASSIGN"]
        self.assertEqual(hits, [])

    def test_store_plaintext_placeholder_literal_downgraded(self):
        self._write(
            "com/example/app/Prefs.java",
            'class Prefs { void s(SharedPreferences.Editor e) { e.putString("api_key", "your_api_key_here"); } }',
        )
        hits = [f for f in S.scan_code(self.src) if f.rule_id == "STORE-PLAINTEXT"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "info")
        self.assertEqual(hits[0].confidence, "potential")
        self.assertEqual(hits[0].extra.get("context"), "placeholder")
        self.assertIn("placeholder credential value", hits[0].evidence)

    def test_store_plaintext_variable_value_unchanged(self):
        self._write(
            "com/example/app/Prefs.java",
            'class Prefs { void s(SharedPreferences.Editor e, String placeholder) { e.putString("api_key", placeholder); } }',
        )
        hits = [f for f in S.scan_code(self.src) if f.rule_id == "STORE-PLAINTEXT"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "medium")
        self.assertEqual(hits[0].confidence, "likely")

    def test_store_plaintext_public_key_allowlist_skipped(self):
        self._write(
            "com/example/app/Prefs.java",
            'class Prefs { void s(SharedPreferences.Editor e, String v) { e.putString("firebase_api_key", v); } }',
        )
        cfg = {
            "scan.suppression": {
                "enabled": True,
                "test_source_patterns": [],
                "placeholder_value_patterns": [],
                "public_key_allowlist": [r"^firebase_"],
            }
        }
        hits = [f for f in S.scan_code(self.src, cfg=cfg) if f.rule_id == "STORE-PLAINTEXT"]
        self.assertEqual(hits, [])

    def test_keyboard_cache_only_flags_sensitive_inputs(self):
        self._write(
            "com/example/app/Login.java",
            'class Login { void f(EditText passwordInput, EditText notesInput) {'
            ' passwordInput.setInputType(InputType.TYPE_CLASS_TEXT);'
            ' notesInput.setInputType(InputType.TYPE_CLASS_TEXT);'
            ' } }',
        )
        self._write(
            "com/example/app/Safe.java",
            'class Safe { void f(EditText passwordInput) {'
            ' passwordInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);'
            ' } }',
        )
        hits = [f for f in S.scan_code(self.src) if f.rule_id == "PLAT-KEYBOARD-CACHE"]
        self.assertEqual(len(hits), 1)
        self.assertIn("Login.java", hits[0].location)


if __name__ == "__main__":
    unittest.main()
