"""Precision repair history: false-positive repairs, round-2 fixes, rule refinements, occurrence counting, and the device/privacy surface rules."""

import json
import os
import re
import shutil
import sys
import tempfile
import time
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
from lib import mobsf as M
from lib import static as S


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

    def test_net_trust_all_long_body_is_analyzed_and_depth_guarded(self):
        # Structural body analysis inspects checkServerTrusted past the old
        # 120-char regex window while remaining safely bounded on pathological
        # nesting depth.
        from lib import static_ast as SAST

        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            long_vuln = ("public void checkServerTrusted(X509Certificate[] c, String a) { "
                         + "logChain(c); " * 40 + "}")
            (src / "LongTm.java").write_text(long_vuln, encoding="utf-8")
            findings = S.scan_code(src)
            self.assertTrue(any(f.rule_id == "NET-TRUST-ALL" for f in findings),
                            "a long non-throwing checkServerTrusted body must be detected")

            long_safe = ("public void checkServerTrusted(X509Certificate[] c, String a) { "
                         + "logChain(c); " * 40
                         + "throw new CertificateException(\"untrusted\"); }")
            (src / "LongTm.java").write_text(long_safe, encoding="utf-8")
            findings_safe = S.scan_code(src)
            self.assertFalse(any(f.rule_id == "NET-TRUST-ALL" for f in findings_safe),
                             "a long throwing checkServerTrusted body must stay silent")

            deep = ("public void checkServerTrusted(X509Certificate[] c, String a) "
                    + "{ " * (SAST.DEFAULT_MAX_DEPTH + 10)
                    + "logChain(c);"
                    + " }" * (SAST.DEFAULT_MAX_DEPTH + 10))
            (src / "LongTm.java").write_text(deep, encoding="utf-8")
            findings_deep = S.scan_code(src)
            self.assertFalse(any(f.rule_id == "NET-TRUST-ALL" for f in findings_deep),
                             "bodies exceeding max nesting depth terminate safely without matching")


class TestWebSslErrorRegexBounds(unittest.TestCase):
    """WEB-SSL-ERROR must not be a ReDoS, and must still fire on real code.

    The pre-bound pattern used ``[^)]*`` in front of a repeated group, so a
    source file with many unclosed ``onReceivedSslError(`` fragments made the
    stage quadratic (an 800k-char file hung the scanner for minutes).  The
    parameter windows are now bounded; real signatures are far shorter.

    **Known false-negative boundary (documented, like NET-TRUST-ALL's body
    window):** a parameter list longer than 200 characters between ``(`` and
    ``SslErrorHandler`` cannot match.  The longest real annotated/qualified
    signature measured here needs 114 characters, so 200 keeps ~75% headroom;
    anything beyond that is generated or hand-expanded code, and the linear
    scan is the deliberate trade against a stage-killing quadratic one.  These
    tests pin *both* halves: the scan stays fast on the adversarial shape and
    every real idiom — including maximally verbose ones — still fires.
    """

    # (must fire, must stay silent)
    SAMPLES = (
        # Java anonymous-client idiom (the dominant one)
        (
            'public void onReceivedSslError(WebView view, SslErrorHandler handler, '
            'SslError error) { handler.proceed(); }',
            'public void onReceivedSslError(WebView view, SslErrorHandler handler, '
            'SslError error) { handler.cancel(); }',
        ),
        # redecompiled-style long parameter names
        (
            'public void onReceivedSslError(WebView webView2, SslErrorHandler '
            'sslErrorHandler, SslError sslError) { sslErrorHandler.proceed(); }',
            'public void onReceivedSslError(WebView webView2, SslErrorHandler '
            'sslErrorHandler, SslError sslError) { other.proceed(); }',
        ),
        # Kotlin object-expression idiom (named-argument syntax)
        (
            'override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, '
            'error: SslError) { handler.proceed() }',
            'override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, '
            'error: SslError) { handler?.cancel() }',
        ),
        # signature prefixes: final / annotations / qualified type
        (
            'public void onReceivedSslError(final SslErrorHandler handler, SslError error) '
            '{ handler.proceed(); }',
            'public void onReceivedSslError(final SslErrorHandler handler, SslError error) '
            '{ handler.cancel(); }',
        ),
        (
            'public void onReceivedSslError(@NonNull SslErrorHandler handler, SslError error) '
            '{ handler.proceed(); }',
            'public void onReceivedSslError(@NonNull SslErrorHandler handler, SslError error) '
            '{ handler.cancel(); }',
        ),
        (
            'public void onReceivedSslError(final @Nullable SslErrorHandler handler, '
            'SslError error) { handler.proceed(); }',
            'public void onReceivedSslError(final @Nullable SslErrorHandler handler, '
            'SslError error) { handler.cancel(); }',
        ),
        (
            'public void onReceivedSslError(WebViewClient.SslErrorHandler handler, '
            'SslError error) { handler.proceed(); }',
            'public void onReceivedSslError(WebViewClient.SslErrorHandler handler, '
            'SslError error) { handler.cancel(); }',
        ),
        # the bound parameter identifier must be the one that calls proceed()
        (
            'public void onReceivedSslError(WebView view, SslErrorHandler h, '
            'SslError error) { h.proceed(); }',
            'public void onReceivedSslError(WebView view, SslErrorHandler h, '
            'SslError error) { k.proceed(); }',
        ),
        # maximally verbose but realistic: long parameter names plus stacked
        # annotations - the worst case for the bounded window (114 chars).
        (
            'public void onReceivedSslError(@NonNull @Nullable final WebView '
            'theWebViewWithAVeryLongParameterName, final @Keep SslErrorHandler '
            'theSslErrorHandlerInstance, SslError error) '
            '{ theSslErrorHandlerInstance.proceed(); }',
            'public void onReceivedSslError(@NonNull @Nullable final WebView '
            'theWebViewWithAVeryLongParameterName, final @Keep SslErrorHandler '
            'theSslErrorHandlerInstance, SslError error) '
            '{ theSslErrorHandlerInstance.cancel(); }',
        ),
        # fully qualified types on every parameter
        (
            'public void onReceivedSslError(final android.webkit.WebView webViewInstance, '
            'final android.webkit.SslErrorHandler sslErrorHandlerCallback, '
            'final android.net.http.SslError sslErrorObject) '
            '{ sslErrorHandlerCallback.proceed(); }',
            'public void onReceivedSslError(final android.webkit.WebView webViewInstance, '
            'final android.webkit.SslErrorHandler sslErrorHandlerCallback, '
            'final android.net.http.SslError sslErrorObject) '
            '{ sslErrorHandlerCallback.cancel(); }',
        ),
    )

    def _ids(self, src: Path) -> set[str]:
        old_config = C.CONFIG
        C.CONFIG = {"scan": {"skip_thirdparty_paths": []}}
        try:
            return {f.rule_id for f in S.scan_code(src)}
        finally:
            C.CONFIG = old_config

    def test_real_idioms_fire_and_secure_forms_stay_silent(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            for idx, (vuln, safe) in enumerate(self.SAMPLES):
                d = src / f"case{idx}"
                d.mkdir()
                (d / "W.java").write_text(
                    "import android.webkit.WebView;\n"
                    "import android.webkit.WebViewClient;\n"
                    "import android.webkit.SslErrorHandler;\n"
                    "class W {\n" + vuln + "\n}\n", encoding="utf-8")
                self.assertIn("WEB-SSL-ERROR", self._ids(d), vuln)
                (d / "W.java").write_text(
                    "import android.webkit.WebView;\n"
                    "import android.webkit.WebViewClient;\n"
                    "import android.webkit.SslErrorHandler;\n"
                    "class W {\n" + safe + "\n}\n", encoding="utf-8")
                self.assertNotIn("WEB-SSL-ERROR", self._ids(d), safe)

    def test_unclosed_signature_fragments_are_scanned_in_bounded_time(self):
        # The adversarial shape that used to hang the stage: many callback
        # openings that never close, inside a single 200k-char source file.
        # The pre-bound regex needed minutes here; a bounded window keeps the
        # scan fast, so the whole stage cannot be stalled by one file.
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            body = ("class B { void f() { onReceivedSslError(" + "a" * 300 + "\n") * 250
            (src / "B.java").write_text(body, encoding="utf-8")
            t0 = time.monotonic()
            findings = self._ids(src)
            elapsed = time.monotonic() - t0
        self.assertNotIn("WEB-SSL-ERROR", findings,
                         "no closed signature means no finding, at any size")
        self.assertLess(elapsed, 20.0,
                        f"adversarial source scan took {elapsed:.1f}s; the parameter "
                        "windows must stay bounded")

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
        # The pin literal is a real base64-encoded digest, as OkHttp requires.
        findings = self._scan('class P { void f(OkHttpClient c) { c.newBuilder().certificatePinner(new CertificatePinner.Builder().add("api.example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").build()); } }')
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
        # real construction with an actual pin still fires
        self.assertTrue(any(f.rule_id == "NET-CERT-PINNING"
                            for f in self._scan('class P { void f() { new CertificatePinner.Builder().add("h", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").build(); } }')))
        # an empty builder pins nothing and is not a pinning control
        self.assertFalse(any(f.rule_id == "NET-CERT-PINNING"
                             for f in self._scan('class P { void f() { new CertificatePinner.Builder().build(); } }')))
        # a direct no-pin construction is not pinning either
        self.assertFalse(any(f.rule_id == "NET-CERT-PINNING"
                             for f in self._scan('class P { void f() { new CertificatePinner(); } }')))
        # the OkHttp setter form fires too (a pinner variable configured elsewhere)
        self.assertTrue(any(f.rule_id == "NET-CERT-PINNING"
                            for f in self._scan('class P { void f(OkHttpClient.Builder b, CertificatePinner p) { b.certificatePinner(p); } }')))
        # an empty pinner built inline in the setter is not a pinning control
        self.assertFalse(any(f.rule_id == "NET-CERT-PINNING"
                             for f in self._scan('class P { void f(OkHttpClient.Builder b) { b.certificatePinner(new CertificatePinner.Builder().build()); } }')))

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
            '    const-string v5, "api.example.com"\n'
            '    const-string v6, "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="\n'
            '    invoke-virtual {v3, v5, v6}, Lokhttp3/CertificatePinner$Builder;->add(Ljava/lang/String;Ljava/lang/String;)Lokhttp3/CertificatePinner$Builder;\n'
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
            '    const-string v1, "api.example.com"\n'
            '    const-string v2, "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="\n'
            '    invoke-virtual {v0, v1, v2}, Lokhttp3/CertificatePinner$Builder;->add(Ljava/lang/String;Ljava/lang/String;)Lokhttp3/CertificatePinner$Builder;\n'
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
        # The per-surface catalogue headings drift the same way the overview
        # counts once did: pin each heading against its module.
        m = re.search(r"### Native `\.so` rules \((\d+)\)", readme)
        self.assertIsNotNone(m)
        self.assertEqual(int(m.group(1)),
                         len([r for r in RC.NATIVE_RULES if isinstance(r, dict)]))
        m = re.search(r"### Smali fallback rules \((\d+)\)", readme)
        self.assertIsNotNone(m)
        self.assertEqual(int(m.group(1)), len(RC.SMALI_RULES))
        m = re.search(r"### Manifest / resource / graph rules \((\d+)\)", readme)
        self.assertIsNotNone(m)
        self.assertEqual(int(m.group(1)), len(RM.MANIFEST_RULES))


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

        # An empty builder configures no pins: it is not pinning evidence and
        # must not silence the missing-pinning lead.
        (app_dir / "AppNet.java").write_text(
            'package com.example;\n'
            'public class AppNet {\n'
            '    CertificatePinner p = new CertificatePinner.Builder().build();\n'
            '}\n',
            encoding="utf-8",
        )
        self.assertFalse(S._has_code_pinning(self.src, app_package="com.example"))

        # An installed pin pair is.
        (app_dir / "AppNet.java").write_text(
            'package com.example;\n'
            'public class AppNet {\n'
            '    CertificatePinner p = new CertificatePinner.Builder()\n'
            '        .add("api.example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")\n'
            '        .build();\n'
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
            '    CertificatePinner p = new CertificatePinner.Builder()\n'
            '        .add("sdk.example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")\n'
            '        .build();\n'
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

    def test_empty_pinner_builder_neither_proves_nor_suppresses_pinning(self):
        """An empty CertificatePinner.Builder() pins nothing: MANIFEST-NO-PINNING
        stays visible and NET-CERT-PINNING stays silent; a builder that installs
        an actual pin pair suppresses the lead and earns the positive control."""
        app_dir = self.src / "com" / "example"
        app_dir.mkdir(parents=True)
        (app_dir / "Net.java").write_text(
            'package com.example;\n'
            'public class Net {\n'
            '    CertificatePinner p = new CertificatePinner.Builder().build();\n'
            '}\n',
            encoding="utf-8",
        )
        mf = {
            "package_attr": "com.example",
            "flags": {},
            "sdk": {"targetSdkVersion": "34"},
            "components": [], "deeplinks": [], "custom_perms": [], "uses_permissions": [],
        }
        empty_rids = {f.rule_id for f in S.manifest_findings(mf, [], self.src)}
        self.assertIn("MANIFEST-NO-PINNING", empty_rids)

        code_findings = S.scan_code(self.src)
        self.assertNotIn("NET-CERT-PINNING", {f.rule_id for f in code_findings})

        (app_dir / "Net.java").write_text(
            'package com.example;\n'
            'public class Net {\n'
            '    CertificatePinner p = new CertificatePinner.Builder()\n'
            '        .add("api.example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")\n'
            '        .build();\n'
            '}\n',
            encoding="utf-8",
        )
        pinned_rids = {f.rule_id for f in S.manifest_findings(mf, [], self.src)}
        self.assertNotIn("MANIFEST-NO-PINNING", pinned_rids)
        self.assertIn("NET-CERT-PINNING", {f.rule_id for f in S.scan_code(self.src)})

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

        def fake_decode(_apk, outdir, **_kw):
            shutil.copytree(apktool_out, outdir, dirs_exist_ok=True)
            return outdir

        def fake_decompile(_apk, outdir, **_kw):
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

        def fake_decode(_apk, outdir, **_kw):
            shutil.copytree(apktool_out, outdir, dirs_exist_ok=True)
            return outdir

        def fake_decompile(_apk, outdir, **_kw):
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

    def test_net_trust_all_skips_clean_delegation_and_classifies_conscrypt(self):
        from lib import rules_code as RC

        self.assertEqual(
            RC.classify_path("org/conscrypt/ConscryptEngineSocket.java"),
            ("sdk", "org.conscrypt"),
        )
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "DelegateTm.java").write_text(
                "package com.example;\n"
                "public class DelegateTm implements javax.net.ssl.X509TrustManager {\n"
                "    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {\n"
                "        delegate.checkServerTrusted(c, a);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            findings = S.scan_code(src)
            self.assertFalse(
                any(f.rule_id == "NET-TRUST-ALL" for f in findings),
                "clean TrustManager delegation must not trigger NET-TRUST-ALL",
            )

            (src / "SwallowedDelegateTm.java").write_text(
                "package com.example;\n"
                "public class SwallowedDelegateTm implements javax.net.ssl.X509TrustManager {\n"
                "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
                "        try { delegate.checkServerTrusted(c, a); } catch (Exception ignored) {}\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            findings2 = S.scan_code(src)
            self.assertTrue(
                any(f.rule_id == "NET-TRUST-ALL" for f in findings2),
                "delegation inside a swallowing try/catch must still trigger NET-TRUST-ALL",
            )


class TestSprint3RuleRefinementsAndPrecision(unittest.TestCase):
    """P0-1, P0-6, P1-6, P2-3, and P2-6 code/smali scanning checks."""

    def setUp(self):
        self.old_cfg = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_cfg

    def test_undecompiled_named_inner_class_and_inlined_inner_class(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            java = root / "jadx" / "sources"
            (ap / "smali" / "com" / "example").mkdir(parents=True)
            (java / "com" / "example").mkdir(parents=True)

            (java / "com" / "example" / "Outer.java").write_text(
                "package com.example;\n"
                "public class Outer {\n"
                "  public static class InlinedBridge { }\n"
                "}\n",
                encoding="utf-8",
            )
            (ap / "smali" / "com" / "example" / "Outer.smali").write_text(".class Lcom/example/Outer;\n", encoding="utf-8")
            (ap / "smali" / "com" / "example" / "Outer$1.smali").write_text(".class Lcom/example/Outer$1;\n", encoding="utf-8")
            (ap / "smali" / "com" / "example" / "Outer$InlinedBridge.smali").write_text(".class Lcom/example/Outer$InlinedBridge;\n", encoding="utf-8")
            omitted = ap / "smali" / "com" / "example" / "Outer$OmittedInner.smali"
            omitted.write_text(".class Lcom/example/Outer$OmittedInner;\n", encoding="utf-8")

            missing = S._find_undecompiled_smali(ap, java)
            self.assertEqual([p.name for p in missing], ["Outer$OmittedInner.smali"])

    def test_p0_6_false_positive_refinements(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "Benign.kt").write_text(
                "package com.example\n"
                "val pngHeader = byteArrayOf(0x89, 0x50, 0x4E, 0x47)\n",
                encoding="utf-8",
            )
            (src / "EcdhKey.java").write_text(
                "package com.example;\n"
                "import javax.crypto.KeyAgreement;\n"
                "import javax.crypto.spec.SecretKeySpec;\n"
                "class EcdhKey {\n"
                "  SecretKeySpec derive(byte[] peerPub) throws Exception {\n"
                "    KeyAgreement ka = KeyAgreement.getInstance(\"ECDH\");\n"
                "    byte[] secret = ka.generateSecret();\n"
                "    return new SecretKeySpec(derivedKeyBytes(secret), \"AES\");\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            (src / "ScopedStorage.java").write_text(
                "package com.example;\n"
                "import android.content.Context;\n"
                "class ScopedStorage {\n"
                "  void save(Context ctx) { ctx.getExternalFilesDir(null); }\n"
                "}\n",
                encoding="utf-8",
            )
            findings = S.scan_code(src, target_sdk=34, app_package="com.example")
            rids = {f.rule_id for f in findings}
            self.assertNotIn("KT-STATIC-IV", rids)
            self.assertNotIn("CRYPTO-KEYSTORE", rids)
            # App-scoped external APIs are the recommended pattern: they are
            # covered by the informational sibling rule at every target SDK
            # and never read as a storage defect.
            self.assertNotIn("STORE-EXTERNAL", rids)
            ext = next(f for f in findings if f.rule_id == "STORE-EXTERNAL-APPSCOPED")
            self.assertEqual(ext.severity, "info")
            self.assertEqual(ext.confidence, "potential")

    def test_mixed_comments_metadata_snippets_and_test_path_gating(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            (src / "com" / "example").mkdir(parents=True)
            (src / "com" / "example" / "Mixed.java").write_text(
                "package com.example;\n"
                "class Mixed {\n"
                "  // String a = \"http://commented.invalid/1\";\n"
                "  String b = \"http://live.example.org/2\";\n"
                "}\n",
                encoding="utf-8",
            )
            (src / "com" / "example" / "MetaClass.java").write_text(
                "package com.example;\n"
                "@kotlin.Metadata(d1 = {\"\\u0000\\u0001\\u0002\\u0003\\u0004\\u0005\"})\n"
                "class MetaClass { String u = \"http://meta.example.org\"; }\n",
                encoding="utf-8",
            )
            (src / "com" / "example" / "AuthTest.java").write_text(
                "package com.example;\n"
                "class AuthTest {\n"
                "  String devUrl = \"http://staging.example.org\";\n"
                "  String stripe = \"sk_live_000011112222333344445555\";\n"
                "}\n",
                encoding="utf-8",
            )
            cov: dict = {}
            findings = S.scan_code(src, app_package="com.example", coverage=cov)
            self.assertGreaterEqual(cov.get("comment_only_occurrences", 0), 1)
            live_net = [f for f in findings if f.rule_id == "NET-CLEARTEXT" and not f.extra.get("test_code")]
            self.assertEqual(len(live_net), 1)
            self.assertEqual(live_net[0].extra["occurrences"], 2)  # commented line dropped cleanly
            test_net = [f for f in findings if f.rule_id == "NET-CLEARTEXT" and f.extra.get("test_code")]
            self.assertEqual(len(test_net), 1)
            self.assertEqual(test_net[0].severity, "info")
            self.assertEqual(test_net[0].confidence, "potential")
            stripe = next(f for f in findings if f.rule_id == "SECRET-STRIPE-KEY")
            self.assertEqual(stripe.severity, "critical")

            meta_only = Path(td) / "meta_only"
            meta_only.mkdir()
            (meta_only / "OnlyMeta.java").write_text(
                "@kotlin.Metadata(d1 = {\"http://escaped.example.org\\u0000\\u0001\\u0002\\u0003\\u0004\"})\n"
                "class OnlyMeta {\n"
                "  void call() {}\n"
                "}\n",
                encoding="utf-8",
            )
            mf = S.scan_code(meta_only)
            self.assertEqual(len(mf), 1)
            self.assertNotIn("@kotlin.Metadata", mf[0].snippet)

    def test_smali_method_boundaries_keystore_scope_and_no_fixture_exemption(self):
        from lib import static_scan_code as SSC, static_scan_smali as SSM

        self.assertTrue(SSC._is_test_or_debug_path("com/secaudit/fixture/FooMock.java"))
        self.assertTrue(SSC._is_test_or_debug_path("com/secaudit/fixture/test/Helper.java"))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            smali = root / "smali" / "com" / "example"
            smali.mkdir(parents=True)
            (smali / "Separate.smali").write_text(
                ".class Lcom/example/Separate;\n"
                ".super Ljava/lang/Object;\n"
                ".method m1(Ljava/util/zip/ZipEntry;)V\n"
                "    invoke-virtual {p1}, Ljava/util/zip/ZipEntry;->getName()Ljava/lang/String;\n"
                "    move-result-object v0\n"
                "    return-void\n"
                ".end method\n"
                ".method m2([B)Ljavax/crypto/spec/SecretKeySpec;\n"
                "    new-instance v0, Ljava/io/File;\n"
                "    const-string v1, \"unrelatedLit\"\n"
                "    invoke-virtual {v1}, Ljava/lang/String;->getBytes()[B\n"
                "    move-result-object v1\n"
                "    const-string v2, \"AES\"\n"
                "    invoke-direct {v0, p1, v2}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V\n"
                "    return-object v0\n"
                ".end method\n",
                encoding="utf-8",
            )
            sm_findings = SSM.scan_smali(root / "smali")
            sm_ids = {f.rule_id for f in sm_findings}
            self.assertNotIn("CODE-ZIP-SLIP", sm_ids)
            self.assertNotIn("CRYPTO-HARDCODED-KEY", sm_ids)

            src = root / "src"
            src.mkdir()
            (src / "SplitMethods.java").write_text(
                "import javax.crypto.KeyGenerator;\n"
                "import javax.crypto.spec.SecretKeySpec;\n"
                "class SplitMethods {\n"
                "  public void gen() throws Exception { KeyGenerator.getInstance(\"AES\"); }\n"
                + ("  // filler comment padding method distance cleanly\n" * 5)
                + "  public SecretKeySpec bad(byte[] rawKey) { return new SecretKeySpec(rawKey, \"AES\"); }\n"
                "}\n",
                encoding="utf-8",
            )
            java_findings = SSC.scan_code(src)
            self.assertIn("CRYPTO-KEYSTORE", {f.rule_id for f in java_findings})

    def test_smali_gcm_iv_reuse_requires_static_bytes_within_method(self):
        from lib import static_scan_smali as SSM

        with tempfile.TemporaryDirectory() as td:
            sm = Path(td) / "smali" / "com" / "example"
            sm.mkdir(parents=True)
            # Benign const-string ("AndroidKeyStore") + SecureRandom.nextBytes must NOT trigger,
            # nor should AES/GCM in m1 spanning across .end method into m2.
            (sm / "GcmSafe.smali").write_text(
                ".class Lcom/example/GcmSafe;\n"
                ".super Ljava/lang/Object;\n"
                ".method m1([B)Ljavax/crypto/spec/GCMParameterSpec;\n"
                "    const-string v0, \"AES/GCM/NoPadding\"\n"
                "    invoke-virtual {v1, p1}, Ljava/security/SecureRandom;->nextBytes([B)V\n"
                "    const-string v2, \"AndroidKeyStore\"\n"
                "    new-instance v3, Ljavax/crypto/spec/GCMParameterSpec;\n"
                "    invoke-direct {v3, v4, p1}, Ljavax/crypto/spec/GCMParameterSpec;-><init>(I[B)V\n"
                "    return-object v3\n"
                ".end method\n"
                ".method m2()Ljavax/crypto/spec/GCMParameterSpec;\n"
                "    fill-array-data v1, :array_0\n"
                "    invoke-direct {v3, v4, v1}, Ljavax/crypto/spec/GCMParameterSpec;-><init>(I[B)V\n"
                "    return-object v3\n"
                ".end method\n",
                encoding="utf-8",
            )
            self.assertNotIn("CRYPTO-GCM-IV-REUSE", {f.rule_id for f in SSM.scan_smali(Path(td) / "smali")})

            (sm / "GcmBad.smali").write_text(
                ".class Lcom/example/GcmBad;\n"
                ".super Ljava/lang/Object;\n"
                ".method bad()Ljavax/crypto/spec/GCMParameterSpec;\n"
                "    const-string v0, \"AES/GCM/NoPadding\"\n"
                "    const-string v1, \"static-nonce-123\"\n"
                "    invoke-virtual {v1}, Ljava/lang/String;->getBytes()[B\n"
                "    move-result-object v1\n"
                "    invoke-direct {v2, v3, v1}, Ljavax/crypto/spec/GCMParameterSpec;-><init>(I[B)V\n"
                "    return-object v2\n"
                ".end method\n",
                encoding="utf-8",
            )
            self.assertIn("CRYPTO-GCM-IV-REUSE", {f.rule_id for f in SSM.scan_smali(Path(td) / "smali")})

    def test_net_cleartext_denylist_case_subdomain_and_linear_time(self):
        import time

        nc = next(r["regex_c"] for r in RC.COMPILED if r["id"] == "NET-CLEARTEXT")
        kt = next(r["regex_c"] for r in RC.COMPILED if r["id"] == "KT-CLEARTEXT")

        suppressed = (
            '"http://localhost/a"',
            '"http://Localhost/a"',
            '"http://EXAMPLE.com/a"',
            '"http://WWW.W3.org/ns"',
            '"http://api.example.com/a"',
            '"http://a.b.example.com/a"',
        )
        for sample in suppressed:
            with self.subTest(suppressed=sample):
                self.assertIsNone(nc.search(sample))
                self.assertIsNone(kt.search(f"suspend fun f() {{ val u = {sample} }}"))

        flagged = (
            '"http://localhost.attacker.test"',
            '"http://example.com.evil.test"',
            '"http://localhost-example.com"',
            '"http://api.evil-example.com"',
            '"http://api.real-backend.test"',
            '"http://sub.localhost/a"',
        )
        for sample in flagged:
            with self.subTest(flagged=sample):
                self.assertIsNotNone(nc.search(sample))
                self.assertIsNotNone(kt.search(f"suspend fun f() {{ val u = {sample} }}"))

        unclosed = '"http://foo.example' + ("a" * 200000)
        t0 = time.monotonic()
        self.assertIsNone(nc.search(unclosed))
        self.assertLess(time.monotonic() - t0, 0.2)

    def test_crypto_weak_rsa_key_binds_initialize_to_generator(self):
        rsa = next(r["regex_c"] for r in RC.COMPILED if r["id"] == "CRYPTO-WEAK-RSA-KEY")
        self.assertIsNone(rsa.search(
            'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\n'
            'SomeConfig config = new SomeConfig();\n'
            'config.initialize(480);'
        ))
        self.assertIsNone(rsa.search(
            'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\n'
            'kpg.initialize(2048);'
        ))
        self.assertIsNotNone(rsa.search(
            'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\n'
            'kpg.initialize(1024);'
        ))
        self.assertIsNotNone(rsa.search(
            'val kpg: KeyPairGenerator = KeyPairGenerator.getInstance("RSA")\n'
            'kpg.initialize(1024)'
        ))
        self.assertIsNotNone(rsa.search(
            'this.kpg = KeyPairGenerator.getInstance("RSA");\n'
            'this.kpg.initialize(1024);'
        ))
        self.assertIsNotNone(rsa.search(
            'val kpg: KeyPairGenerator? = KeyPairGenerator.getInstance("RSA")\n'
            'kpg?.initialize(1024)'
        ))
        self.assertIsNone(rsa.search(
            'other.kpg = KeyPairGenerator.getInstance("RSA");\n'
            'this.kpg.initialize(1024);'
        ))
        self.assertIsNone(rsa.search(
            'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\n'
            'other.kpg.initialize(480);'
        ))
        self.assertIsNotNone(rsa.search('KeyPairGenerator.getInstance("RSA").initialize(512);'))
        self.assertIsNotNone(rsa.search('new RSAKeyGenParameterSpec(512, RSAKeyGenParameterSpec.F4);'))

    def test_crypto_low_iterations_handles_inline_salt_zero_and_underscores(self):
        low_it = next(r["regex_c"] for r in RC.COMPILED if r["id"] == "CRYPTO-LOW-ITERATIONS")
        self.assertIsNone(low_it.search('new PBEKeySpec(password, new byte[]{1,2,3,4,5,6,7,8}, 100000, 256)'))
        self.assertIsNone(low_it.search('new PBEKeySpec(password, byteArrayOf(1,2,3,4), 10_000, 256)'))
        self.assertIsNone(low_it.search('new PBEKeySpec(pw, Arrays.copyOfRange(src, 0, 16), 100000, 256)'))
        self.assertIsNotNone(low_it.search('new PBEKeySpec(pw, byteArrayOf(foo(1, 2), 3), 500, 256)'))
        self.assertIsNotNone(low_it.search('new PBEKeySpec(pw, a.b(c(1), d(2), e(3), f(4), g(5)), 500, 256)'))
        self.assertIsNotNone(low_it.search('new PBEKeySpec(password, salt, 0, 256)'))
        self.assertIsNotNone(low_it.search('new PBEKeySpec(password, salt, 1_000, 256)'))
        self.assertIsNotNone(low_it.search('new PBEKeySpec(password, new byte[]{1,2,3,4}, 500, 256)'))
        self.assertIsNotNone(low_it.search('new PBEKeySpec(password, salt, 9_999, 256)'))

    def test_crypto_insecure_prng_variable_covers_next_int_long_double(self):
        prng = next(r["regex_c"] for r in RC.COMPILED if r["id"] == "CRYPTO-INSECURE-PRNG")
        for call in ("nextBytes(buf)", "nextInt(999999)", "nextLong()", "nextDouble()"):
            with self.subTest(call=call):
                self.assertIsNotNone(prng.search(f"Random r = new Random(); r.{call};"))
        self.assertIsNone(prng.search("SecureRandom r = new SecureRandom(); r.nextInt(999999);"))

    def test_kotlin_random_constructor_spellings_detected_and_secure_variants_silent(self):
        prng = next(r["regex_c"] for r in RC.COMPILED if r["id"] == "CRYPTO-INSECURE-PRNG")
        for bad in (
            "val r = Random()\nr.nextInt(10)",
            "var r = Random()\nr.nextBytes(buf)",
            "Random().nextBytes(buf)",
            "val r = kotlin.random.Random()\nr.nextLong()",
            "val r: Random = Random()\nr.nextDouble()",
            "private val r = Random()\nr.nextInt()",
        ):
            with self.subTest(bad=bad):
                self.assertIsNotNone(prng.search(bad))
        for benign in (
            "val r = SecureRandom()\nr.nextBytes(buf)",
            "val r: SecureRandom = SecureRandom()\nr.nextBytes(buf)",
            "val r = kotlin.random.Random.Default\nr.nextInt()",
            "Random.Default.nextInt()",
            # The declarator type must be a standalone Random token: the
            # Random substring inside SecureRandom must not bind the name.
            "SecureRandom sr = java.util.Random(); sr.nextInt();",
            "SecureRandom sr = new Random(); sr.nextInt();",
        ):
            with self.subTest(benign=benign):
                self.assertIsNone(prng.search(benign))

    def test_gcm_iv_reuse_and_trust_all_stay_linear_on_adversarial_runs(self):
        import time

        gcm = next(r["regex_c"] for r in RC.COMPILED if r["id"] == "CRYPTO-GCM-IV-REUSE")
        trust = next(r["regex_c"] for r in RC.COMPILED if r["id"] == "NET-TRUST-ALL")
        probes = (
            (gcm, "a" * 50000,
             "iv = new byte[]{1,2,3,4,5,6,7,8,9}; new GCMParameterSpec(128, iv);"),
            (trust, "a." * 25000 + "init(",
             "ctx.init(null, trustAllCerts, new SecureRandom());"),
        )
        for pat, adversarial, real in probes:
            with self.subTest(pattern=pat.pattern[:30]):
                t0 = time.monotonic()
                self.assertIsNone(pat.search(adversarial))
                self.assertLess(time.monotonic() - t0, 1.0)
                self.assertIsNotNone(pat.search(real))

    def test_cleartext_uppercase_schemes_match_kt_and_smali(self):
        kt = next(r["regex_c"] for r in RC.COMPILED if r["id"] == "KT-CLEARTEXT")
        smali = next(r["regex_c"] for r in RC.SMALI_COMPILED if r["id"] == "NET-CLEARTEXT")
        for scheme in ("HTTP", "Http", "WS", "Ws"):
            lit = f'"{scheme}://api.internal.org/x"'
            with self.subTest(scheme=scheme):
                self.assertIsNotNone(
                    kt.search(f"suspend fun f() = withContext(IO) {{ URL({lit}) }}"))
                self.assertIsNotNone(smali.search(f"const-string v0, {lit}"))
        self.assertIsNone(
            kt.search('suspend fun f() = withContext(IO) { URL("HTTPS://api.internal.org/x") }'))

    def test_datastore_import_line_alone_does_not_encrypt_short_file(self):
        from lib import static_scan_code as SSC

        cases = (
            # Import-only evidence in a two-line file: plaintext must fire.
            ("import com.google.crypto.tink.Aead\n"
             'val Context.dataStore by preferencesDataStore(name = "settings")\n',
             "STORE-PLAINTEXT", "STORE-ENCRYPTED-DATASTORE"),
            # Crypto referenced inside the call itself still encrypts.
            ('val Context.dataStore by preferencesDataStore(name = "settings", '
             "serializer = tinkSerializer(Aead))\n",
             "STORE-ENCRYPTED-DATASTORE", "STORE-PLAINTEXT"),
        )
        for content, present, absent in cases:
            with self.subTest(present=present), tempfile.TemporaryDirectory() as td:
                src = Path(td)
                (src / "Prefs.kt").write_text(content, encoding="utf-8")
                ids = {f.rule_id for f in SSC.scan_code(src)}
                self.assertIn(present, ids)
                self.assertNotIn(absent, ids)

    def test_crypto_keystore_does_not_suppress_literal_initialized_ephemeral_name(self):
        from lib import static_scan_code as SSC

        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            src.mkdir()
            (src / "LitKey.java").write_text(
                "import javax.crypto.spec.SecretKeySpec;\n"
                "class LitKey {\n"
                '  private static final byte[] sessionKeyField = "0123456789abcdef".getBytes();\n'
                "  SecretKeySpec bad() {\n"
                '    byte[] sessionKey = "0123456789abcdef".getBytes();\n'
                '    return new SecretKeySpec(sessionKey, "AES");\n'
                "  }\n"
                "  SecretKeySpec badEscaped() {\n"
                '    byte[] sessionKey = "012345\\"6789abcdef".getBytes();\n'
                '    return new SecretKeySpec(sessionKey, "AES");\n'
                "  }\n"
                "  SecretKeySpec badTry() {\n"
                '    byte[] sessionKey = "0123456789abcdef".getBytes();\n'
                "    try {\n"
                '      return new SecretKeySpec(sessionKey, "AES");\n'
                "    } catch (Exception e) {\n"
                "      return null;\n"
                "    }\n"
                "  }\n"
                "  SecretKeySpec badField() {\n"
                '    return new SecretKeySpec(sessionKeyField, "AES");\n'
                "  }\n"
                "  SecretKeySpec ok(byte[] secret) {\n"
                '    other.sessionKey = "0123456789abcdef".getBytes();\n'
                "    byte[] sessionKey = secret;\n"
                '    return new SecretKeySpec(sessionKey, "AES");\n'
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            (src / "LitKey.kt").write_text(
                "import javax.crypto.spec.SecretKeySpec\n"
                "fun badKt(): SecretKeySpec {\n"
                '  val sessionKey = "0123456789abcdef".toByteArray()\n'
                "  return run {\n"
                '    SecretKeySpec(sessionKey, "AES")\n'
                "  }\n"
                "}\n"
                "fun badKtTyped(): SecretKeySpec {\n"
                '  val sessionKey: ByteArray = "0123456789abcdef".toByteArray()\n'
                '  return SecretKeySpec(sessionKey, "AES")\n'
                "}\n",
                encoding="utf-8",
            )
            (src / "Nested.java").write_text(
                "import javax.crypto.spec.SecretKeySpec;\n"
                "class Outer {\n"
                "  static class A {\n"
                '    private static final byte[] sessionKey = "0123456789abcdef".getBytes();\n'
                "  }\n"
                "  static class B {\n"
                "    SecretKeySpec ok(byte[] secret) {\n"
                "      byte[] sessionKey = secret;\n"
                '      return new SecretKeySpec(sessionKey, "AES");\n'
                "    }\n"
                "  }\n"
                "  SecretKeySpec outerOk(byte[] secret) {\n"
                "    byte[] sessionKey = secret;\n"
                '    return new SecretKeySpec(sessionKey, "AES");\n'
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            findings = [f for f in SSC.scan_code(src) if f.rule_id == "CRYPTO-KEYSTORE"]
            locs = sorted(
                f"{occ['file']}:{occ['line']}"
                for f in findings
                for occ in f.extra["locations"]
            )
            self.assertEqual(
                locs,
                [
                    "LitKey.java:10",
                    "LitKey.java:15",
                    "LitKey.java:21",
                    "LitKey.java:6",
                    "LitKey.kt:10",
                    "LitKey.kt:5",
                ],
            )

    def test_store_plaintext_excludes_url_metadata_suffixes_and_catches_prefs_datastore(self):
        from lib import static_scan_code as SSC

        sp = next(r["regex_c"] for r in RC.COMPILED if r["id"] == "STORE-PLAINTEXT")
        for benign in (
            'ed.putString("password_reset_url", u)',
            'ed.putString("token_image_url", u)',
            'ed.putString("secret_policy", p)',
            'stringPreferencesKey("api_key_label")',
        ):
            with self.subTest(benign=benign):
                self.assertIsNone(sp.search(benign))
        for bad in (
            'ed.putString("user_token", t)',
            'ed.putString("secret_message", s)',
            'ed.putString("password_error", e)',
            'ed.putString("token_min", t)',
            'ed.putString("token_url_v2", u)',
            'new FileOutputStream(new File(dir, "password_url/actual_data"))',
            'new FileOutputStream(new File(password_url, "actual_data"))',
            'new FileOutputStream(new File(dir, "password.txt"), has_url)',
            'new FileOutputStream(new File(dir, "password_url" + "/actual_data"))',
            'val Context.dataStore by preferencesDataStore(name = "settings")',
        ):
            with self.subTest(bad=bad):
                self.assertIsNotNone(sp.search(bad))

        # An import line alone never encrypts a preferencesDataStore
        # declaration: the DataStore guard in static_scan_code
        # (_STORE_DATASTORE_MATCH_RE) masks import lines in its lookback, so
        # a short file whose only crypto reference is the import still
        # reports plaintext; a commented declaration reports neither.
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            src.mkdir()
            (src / "Prefs.kt").write_text(
                "import com.google.crypto.tink.Aead\n"
                'val Context.dataStore by preferencesDataStore(name = "settings")\n',
                encoding="utf-8",
            )
            (src / "Commented.kt").write_text(
                '// val Context.dataStore by preferencesDataStore(name = "settings")\n',
                encoding="utf-8",
            )
            findings = SSC.scan_code(src)
            ids = [f.rule_id for f in findings]
            self.assertIn("STORE-PLAINTEXT", ids)
            self.assertNotIn("STORE-ENCRYPTED-DATASTORE", ids)
            plaintext_files = {
                loc["file"]
                for f in findings if f.rule_id == "STORE-PLAINTEXT"
                for loc in f.extra["locations"]
            }
            self.assertEqual(plaintext_files, {"Prefs.kt"})

        # SharedPreferences keys containing "datastore" must still go through
        # the SharedPreferences guards, not the DataStore branch.
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            src.mkdir()
            (src / "PrefsSP.kt").write_text(
                "import com.google.crypto.tink.Aead\n"
                'ed.putString("datastore_token", tok)\n',
                encoding="utf-8",
            )
            (src / "PrefsMetric.java").write_text(
                "class PrefsMetric {\n"
                "  void save(SharedPreferences.Editor ed) {\n"
                '    ed.putString("datastore_token", "true");\n'
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            sp_locs = sorted(
                f"{occ['file']}:{occ['line']}"
                for f in SSC.scan_code(src)
                if f.rule_id == "STORE-PLAINTEXT"
                for occ in f.extra["locations"]
            )
            self.assertEqual(sp_locs, ["PrefsSP.kt:2"])

    def test_web_intent_redirect_respects_method_boundaries_and_skips_plain_loadurl(self):
        wir = next(r["regex_c"] for r in RC.COMPILED if r["id"] == "WEB-INTENT-REDIRECT")
        self.assertIsNone(wir.search(
            "public boolean shouldOverrideUrlLoading(WebView v, String u) { return false; }\n"
            "public void openOther() { startActivity(new Intent(this, Other.class)); }"
        ))
        self.assertIsNone(wir.search(
            "public boolean shouldOverrideUrlLoading(WebView v, String u) { v.loadUrl(u); return true; }"
        ))
        self.assertIsNotNone(wir.search(
            "public boolean shouldOverrideUrlLoading(WebView v, String u) {\n"
            "  startActivity(Intent.parseUri(u, Intent.URI_INTENT_SCHEME));\n"
            "  return true;\n"
            "}"
        ))
        self.assertIsNotNone(wir.search(
            "public boolean shouldOverrideUrlLoading(WebView v, String u) {\n"
            '  v.loadUrl(getIntent().getStringExtra("next"));\n'
            "  return true;\n"
            "}"
        ))
        self.assertIsNotNone(wir.search(
            "public boolean shouldOverrideUrlLoading(WebView v, String u) {\n"
            "  String publicKey = check(u);\n"
            '  v.loadUrl(Uri.parse(u).getQueryParameter("next"));\n'
            "  return true;\n"
            "}"
        ))
        self.assertIsNotNone(wir.search(
            "public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {\n"
            "  v.loadUrl(String.valueOf(r.getUrl()));\n"
            "  return true;\n"
            "}"
        ))
        self.assertIsNone(wir.search(
            "public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {\n"
            "  v.loadUrl(u); foo(r.getUrl());\n"
            "  return true;\n"
            "}"
        ))

    def test_ipc_dynamic_load_and_exec_ignore_bare_imports(self):
        dyn = next(r["regex_c"] for r in RC.COMPILED if r["id"] == "IPC-DYNAMIC-LOAD")
        exe = next(r["regex_c"] for r in RC.COMPILED if r["id"] == "IPC-EXEC")
        self.assertIsNone(dyn.search("import dalvik.system.DexClassLoader;"))
        self.assertIsNone(dyn.search("private PathClassLoader loader;"))
        self.assertIsNotNone(dyn.search("new DexClassLoader(dexPath, optDir, null, parent)"))
        self.assertIsNotNone(dyn.search("InMemoryDexClassLoader(buf, parent)"))
        self.assertIsNone(exe.search("import java.lang.ProcessBuilder;"))
        self.assertIsNone(exe.search("private ProcessBuilder pb;"))
        self.assertIsNotNone(exe.search('new ProcessBuilder("sh", "-c", cmd).start()'))
        self.assertIsNotNone(exe.search('Runtime.getRuntime().exec("id")'))

    def test_log_sensitive_skips_uppercase_english_prose_acronyms(self):
        log_r = next(r["regex_c"] for r in RC.COMPILED if r["id"] == "LOG-SENSITIVE")
        for benign in (
            'Log.d(TAG, "PAN mode enabled");',
            'Log.i(TAG, "PIN screen shown");',
            'Log.w(TAG, "OTP sent successfully");',
            'Log.d(TAG, "CVV hint displayed");',
            'Log.d(TAG, "Invalid PIN");',
            'Log.d(TAG, "Enter your OTP");',
        ):
            with self.subTest(benign=benign):
                self.assertIsNone(log_r.search(benign))
        for bad in (
            'Log.d(TAG, "pan=" + pan);',
            'Log.d(TAG, "PAN=" + pan);',
            'Log.d(TAG, "PAN: " + pan);',
            'Log.d(TAG, "PAN " + pan);',
            'Log.d(TAG, "auth_token: " + tok);',
            'Log.d(TAG, "user_pin=" + pin);',
            'Log.d(TAG, "PAN_CODE=" + code);',
            'Log.d(TAG, "Pin=" + pin);',
        ):
            with self.subTest(bad=bad):
                self.assertIsNotNone(log_r.search(bad))

    def test_pending_intent_variable_flags_emits_single_canonical_finding(self):
        from lib import static_scan_code as SSC

        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            src.mkdir()
            (src / "PendingVar.java").write_text(
                "import android.app.PendingIntent;\n"
                "import android.content.Context;\n"
                "import android.content.Intent;\n"
                "class PendingVar {\n"
                "  void mk(Context ctx, Intent i, int flags) {\n"
                "    PendingIntent.getActivity(ctx, 0, i, flags);\n"
                "  }\n"
                "  void mkConst(Context ctx, Intent i) {\n"
                "    PendingIntent.getActivity(ctx, 0, i, PendingIntent.FLAG_MUTABLE);\n"
                "  }\n"
                "  void mkSpaced(Context ctx, Intent i, int flags) {\n"
                "    PendingIntent . getActivity(ctx, 0, i, flags);\n"
                "  }\n"
                "  void mkSemi(Context ctx, int flags) {\n"
                '    PendingIntent.getActivity(ctx, 0, new Intent("text/plain; charset=utf-8"), flags);\n'
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            hits = [
                (f.rule_id, occ["line"])
                for f in SSC.scan_code(src)
                if f.rule_id in ("IPC-PENDING-BUILDER", "IPC-PENDING-MUTABLE")
                for occ in f.extra["locations"]
            ]
            self.assertEqual(
                sorted(hits),
                [
                    ("IPC-PENDING-BUILDER", 6),
                    ("IPC-PENDING-MUTABLE", 9),
                    ("IPC-PENDING-MUTABLE", 12),
                    ("IPC-PENDING-MUTABLE", 15),
                ],
            )

    def test_smali_min_target_sdk_enforced_for_unsafe_implicit_pending_intent(self):
        from lib import static_scan_smali as SSM

        with tempfile.TemporaryDirectory() as td:
            sm_dir = Path(td) / "smali"
            sm_dir.mkdir()
            (sm_dir / "Pi.smali").write_text(
                ".class public Lcom/example/Pi;\n"
                ".super Ljava/lang/Object;\n"
                ".method public mk(Landroid/content/Context;Landroid/content/Intent;)V\n"
                "    const/high16 v0, 0x1000000\n"
                "    invoke-static {p1, v0, p2, v0}, Landroid/app/PendingIntent;->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;\n"
                "    return-void\n"
                ".end method\n",
                encoding="utf-8",
            )
            ids_33 = {f.rule_id for f in SSM.scan_smali(sm_dir, target_sdk=33)}
            ids_34 = {f.rule_id for f in SSM.scan_smali(sm_dir, target_sdk=34)}
            ids_none = {f.rule_id for f in SSM.scan_smali(sm_dir, target_sdk=None)}
            self.assertNotIn("IPC-PENDING-UNSAFE-IMPLICIT", ids_33)
            self.assertIn("IPC-PENDING-UNSAFE-IMPLICIT", ids_34)
            self.assertIn("IPC-PENDING-UNSAFE-IMPLICIT", ids_none)

    def test_smali_confidence_never_exceeds_java_twin(self):
        rank = {"potential": 1, "likely": 2, "confirmed": 3}
        allowed_downgrades = {
            "NET-SSLSOCKET-NO-HOSTNAME",
            "WEB-HTTPAUTH-PROCEED",
            "WEB-INTENT-SCHEME",
            "CRYPTO-INSECURE-PRNG",
            "CRYPTO-SIGNATURE-WEAK",
            "IPC-INTENT-REDIRECT",
            "IPC-IMPLICIT-SERVICE-INTENT",
        }
        java_by_id = {r["id"]: r for r in RC.RULES}
        actual_downgrades: set[str] = set()
        for sm in RC.SMALI_RULES:
            j = java_by_id.get(sm["id"])
            if j is None:
                continue
            sm_r = rank[sm["confidence"]]
            j_r = rank[j["confidence"]]
            self.assertLessEqual(
                sm_r,
                j_r,
                f"Smali rule {sm['id']} ({sm['confidence']}) exceeds Java twin ({j['confidence']})",
            )
            if sm_r < j_r:
                actual_downgrades.add(sm["id"])
        self.assertEqual(actual_downgrades, allowed_downgrades)

    def test_smali_code_zip_slip_requires_file_construction(self):
        zs = next(r["regex_c"] for r in RC.SMALI_COMPILED if r["id"] == "CODE-ZIP-SLIP")
        self.assertIsNone(zs.search(
            "invoke-virtual {p1}, Ljava/util/zip/ZipEntry;->getName()Ljava/lang/String;\n"
            "check-cast v1, Ljava/io/File;\n"
        ))
        self.assertIsNotNone(zs.search(
            "invoke-virtual {p1}, Ljava/util/zip/ZipEntry;->getName()Ljava/lang/String;\n"
            "new-instance v1, Ljava/io/File;\n"
            "invoke-direct {v1, p2, v0}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V\n"
        ))

    def test_smali_store_plaintext_matches_java_key_class_and_exclusions(self):
        sp = next(r["regex_c"] for r in RC.SMALI_COMPILED if r["id"] == "STORE-PLAINTEXT")
        for key in ("user_token", "user_pin", "session_token", "otp", "cvv", "credit_card", "account_id", "secret"):
            with self.subTest(bad=key):
                smali = (
                    f'    const-string v0, "{key}"\n'
                    "    invoke-interface {p1, v0, p2}, Landroid/content/SharedPreferences$Editor;->putString(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;"
                )
                self.assertIsNotNone(sp.search(smali))
        for key in ("token_count", "is_token", "password_reset_url", "api_key_enabled", "ssn_last4"):
            with self.subTest(benign=key):
                smali = (
                    f'    const-string v0, "{key}"\n'
                    "    invoke-interface {p1, v0, p2}, Landroid/content/SharedPreferences$Editor;->putString(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;"
                )
                self.assertIsNone(sp.search(smali))


if __name__ == "__main__":
    unittest.main()
