"""Tests for cross-engine static/dynamic finding correlation and join metadata."""
from __future__ import annotations

import copy
import itertools
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import jsonschema

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_DIR = ROOT / "audit"
for p in (str(ROOT), str(AUDIT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from lib import common as C
from lib import correlate as CORR
from lib import dynamic as D
from lib import report as R
from lib import schema as SC
from lib import static as S


class TestAmbiguityScanProvenanceScope(unittest.TestCase):
    """The ambiguity scan's MobSF copy scope is one named, tested predicate."""

    def test_mobsf_provenance_without_static_is_copy_scope(self):
        from lib.correlate import _mobsf_sourced_without_static as scope

        # MobSF-only and auxiliary-combined MobSF provenance is the judged
        # copy population; a local that absorbed an anchored MobSF copy
        # carries {"static","mobsf"} and stays a candidate local site.
        for srcs, expected in (
            ({"mobsf"}, True),
            ({"mobsf", "semgrep"}, True),
            ({"mobsf", "sca"}, True),
            ({"static", "mobsf"}, False),
            ({"static"}, False),
            ({"flowdroid"}, False),
            (set(), False),
        ):
            with self.subTest(srcs=sorted(srcs)):
                self.assertEqual(scope({"sources": list(srcs)}), expected)


class TestSchemaJoinKeysAndStates(unittest.TestCase):
    """Verify runtime join keys, correlation fields, and schema validation."""

    def test_valid_verification_states_include_needs_review(self):
        self.assertIn("needs_review", SC.VALID_VERIFICATION_STATES)

    def test_class_normalization_helpers(self):
        self.assertEqual(
            SC.normalize_class_name("sources/com/example/app/Vault$Inner.java"),
            "com.example.app.Vault$Inner",
        )
        self.assertEqual(
            SC.normalize_class_name("Lcom/example/app/Vault$Inner;"),
            "com.example.app.Vault$Inner",
        )
        self.assertEqual(
            SC.normalize_class_name("smali_classes2/a/b/c.smali"),
            "a.b.c",
        )
        self.assertEqual(SC.to_smali_class("a.b.c"), "La/b/c;")
        self.assertEqual(SC.outer_class_name("com.example.Vault$1$2"), "com.example.Vault")
        self.assertTrue(SC.is_framework_class("android.webkit.WebView"))
        self.assertFalse(SC.is_framework_class("com.example.PortalClient"))

    def test_derive_runtime_join_key_excludes_http_verbs(self):
        net_dyn = {
            "rule": "DYN-NET-CLEARTEXT",
            "method": "GET",
            "cls": "com.example.ApiClient",
            "caller_cls": "com.example.ApiClient",
            "caller_method": "fetchProfile",
            "hook": "network",
        }
        rjk = SC.derive_runtime_join_key(
            net_dyn,
            canonical_rule="NET-CLEARTEXT",
            entity=SC.Entity(type="class", id="com.example.ApiClient"),
            loc=SC.Location(file="runtime"),
            engine="dynamic",
        )
        self.assertEqual(rjk["class_name"], "com.example.ApiClient")
        self.assertEqual(rjk["method"], "fetchProfile")
        self.assertEqual(rjk["smali_class"], "Lcom/example/ApiClient;")
        self.assertIn("com.example.ApiClient#fetchProfile", rjk["join_id"])

        # Bare HTTP verb with no caller method must not become the Java method key.
        net_no_caller = {
            "rule": "DYN-NET-CLEARTEXT",
            "method": "POST",
            "url": "http://example.com/api",
        }
        rjk_bare = SC.derive_runtime_join_key(
            net_no_caller,
            canonical_rule="NET-CLEARTEXT",
            entity=SC.Entity(type="network_endpoint", id="http://example.com/api"),
            loc=SC.Location(file="runtime"),
            engine="dynamic",
        )
        self.assertEqual(rjk_bare.get("method", ""), "")
        self.assertEqual(rjk_bare["hook_method"], "")

    def test_finding_roundtrip_and_v1_schema_with_correlation_fields(self):
        schema = json.loads((AUDIT_DIR / "schemas" / "finding-v1.schema.json").read_text(encoding="utf-8"))
        raw = {
            "rule_id": "WEB-SSL-ERROR",
            "title": "WebView proceeds through TLS errors",
            "severity": "critical",
            "masvs": "MASVS-NETWORK-2",
            "confidence": "likely",
            "evidence": "handler.proceed() called",
            "location": "sources/com/example/PortalActivity.java:44",
            "source": "static",
            "sources": ["static", "dynamic"],
            "locations": [
                {
                    "file": "sources/com/example/PortalActivity.java",
                    "line": 44,
                    "cls": "com.example.PortalActivity$1",
                    "smali_class": "Lcom/example/PortalActivity$1;",
                    "method": "onReceivedSslError",
                }
            ],
            "needs_review": True,
            "correlation": {
                "state": "conflicting",
                "needs_review": True,
                "match_tier": "exact_method",
                "rule_family": "pinning",
                "join_key": "com.example.PortalActivity$1#onReceivedSslError",
                "reason": "Cross-engine control claims disagree",
                "conflicting_with": ["abcdef0123456789"],
            },
            "verification": {
                "state": "needs_review",
                "arbitration": {
                    "state": "corroborated",
                    "evidence": "SslErrorHandler.proceed()",
                    "count": 1,
                    "observation": None,
                },
            },
        }
        f_obj = SC.from_static(raw)
        v1 = f_obj.to_v1()
        v2 = f_obj.to_v2()
        jsonschema.validate(v2, schema)
        self.assertEqual(SC.validate_finding(v2), [])
        self.assertEqual(v2["verification"]["state"], "needs_review")
        self.assertEqual(v2["verification"]["arbitration"]["state"], "corroborated")
        self.assertTrue(v1["needs_review"])
        self.assertEqual(v1["runtime_join_key"]["class_name"], "com.example.PortalActivity$1")
        self.assertEqual(v1["runtime_join_key"]["method"], "onReceivedSslError")
        self.assertEqual(v1["correlation"]["state"], "conflicting")

        reloaded_obj = SC.Finding.from_v2(v2)
        reloaded = reloaded_obj.to_v1()
        jsonschema.validate(reloaded_obj.to_v2(), schema)
        self.assertEqual(reloaded["runtime_join_key"], v1["runtime_join_key"])
        self.assertEqual(reloaded["correlation"], v1["correlation"])

        bad_corr = copy.deepcopy(v2)
        bad_corr["correlation"]["state"] = "unknown_state"
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(bad_corr, schema)

    def test_redacts_secrets_in_location_context(self):
        tok = "sk_live_" + "abcdefghijklmnopqrstuvwx"
        f_obj = SC.from_static({
            "rule_id": "CRYPTO-KEY",
            "title": "Hardcoded key",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "potential",
            "evidence": f"Key literal token={tok}",
            "location": "sources/com/example/SecretHolder.java:10",
            "locations": [{
                "file": "sources/com/example/SecretHolder.java",
                "line": 10,
                "cls": "com.example.SecretHolder",
                "method": f"token={tok}",
                "facts": {"raw_token": tok},
            }],
        })
        v1 = f_obj.to_v1()
        serialized = json.dumps(v1)
        self.assertNotIn(tok, serialized)
        self.assertIn("sk_live_abcd[REDACTED]", serialized)


class TestStaticAndSmaliContextExtraction(unittest.TestCase):
    """Verify Java, Kotlin, and Smali enclosing class/method extraction."""

    def test_extract_java_nested_and_anonymous_method_ignores_strings_and_comments(self):
        src = (
            "package com.example.auth;\n"
            "public class LoginScreen {\n"
            "    // class FakeCommentClass { void fakeMethod() {} }\n"
            '    private static final String NOISE = "class FakeString { void decoy() {} }";\n'
            "    public static class Helper {\n"
            "        public void setupWebView(WebView w) {\n"
            "            w.setWebViewClient(new WebViewClient() {\n"
            "                @Override\n"
            "                public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {\n"
            "                    handler.proceed();\n"
            "                }\n"
            "            });\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        pos = src.index("handler.proceed()")
        cls, method, smali = S._extract_java_kotlin_context(src, pos, "com/example/auth/LoginScreen.java")
        self.assertEqual(method, "onReceivedSslError")
        self.assertTrue(cls.startswith("com.example.auth.LoginScreen"))
        self.assertTrue(smali.startswith("Lcom/example/auth/LoginScreen"))

    def test_extract_kotlin_class_and_methods(self):
        src = (
            "package com.example.kt\n"
            "class CryptoBox {\n"
            "    fun encryptToken(raw: ByteArray): Cipher {\n"
            '        return Cipher.getInstance("AES/ECB/PKCS5Padding")\n'
            "    }\n"
            '    fun digestOneLine(x: String) = MessageDigest.getInstance("MD5")\n'
            "}\n"
        )
        pos_block = src.index("Cipher.getInstance")
        cls1, m1, _ = S._extract_java_kotlin_context(src, pos_block, "com/example/kt/CryptoBox.kt")
        self.assertEqual(cls1, "com.example.kt.CryptoBox")
        self.assertEqual(m1, "encryptToken")

        pos_expr = src.index("MessageDigest.getInstance")
        cls2, m2, _ = S._extract_java_kotlin_context(src, pos_expr, "com/example/kt/CryptoBox.kt")
        self.assertEqual(cls2, "com.example.kt.CryptoBox")
        self.assertEqual(m2, "digestOneLine")

    def test_scan_code_populates_location_class_method_and_smali(self):
        with tempfile.TemporaryDirectory() as td:
            src_dir = Path(td)
            java_file = src_dir / "com" / "example" / "Wallet.java"
            java_file.parent.mkdir(parents=True)
            java_file.write_text(
                "package com.example;\n"
                "import javax.crypto.Cipher;\n"
                "public class Wallet {\n"
                "    public void sealCard() throws Exception {\n"
                '        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            findings = S.scan_code(src_dir)
            ecb = [f for f in findings if f.rule_id == "CRYPTO-ECB"]
            self.assertEqual(len(ecb), 1)
            loc = ecb[0].extra["locations"][0]
            self.assertEqual(loc["cls"], "com.example.Wallet")
            self.assertEqual(loc["smali_class"], "Lcom/example/Wallet;")
            self.assertEqual(loc["method"], "sealCard")

            v1 = SC.from_static(ecb[0].as_dict()).to_v1()
            self.assertEqual(v1["runtime_join_key"]["class_name"], "com.example.Wallet")
            self.assertEqual(v1["runtime_join_key"]["method"], "sealCard")
            self.assertEqual(v1["runtime_join_key"]["smali_class"], "Lcom/example/Wallet;")

    def test_scan_smali_populates_obfuscated_class_and_method(self):
        with tempfile.TemporaryDirectory() as td:
            smali_root = Path(td) / "apktool" / "smali" / "a" / "b"
            smali_root.mkdir(parents=True)
            smali_file = smali_root / "c.smali"
            smali_file.write_text(
                ".class public La/b/c;\n"
                ".super Ljava/lang/Object;\n\n"
                ".method public b()V\n"
                "    .locals 1\n"
                '    const-string v0, "AES/ECB/PKCS5Padding"\n'
                "    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;\n"
                "    return-void\n"
                ".end method\n",
                encoding="utf-8",
            )
            findings = S.scan_smali(Path(td) / "apktool")
            ecb = [f for f in findings if f.rule_id == "CRYPTO-ECB"]
            self.assertEqual(len(ecb), 1)
            loc = ecb[0].extra["locations"][0]
            self.assertEqual(loc["cls"], "a.b.c")
            self.assertEqual(loc["smali_class"], "La/b/c;")
            self.assertEqual(loc["method"], "b")


class TestFridaCallerAndDynamicContext(unittest.TestCase):
    """Verify Frida stack caller enrichment and dynamic context collection."""

    @unittest.skipUnless(shutil.which("node"), "node runtime required for _util.js harness")
    def test_frida_util_caller_enrichment_in_node_harness(self):
        util_path = AUDIT_DIR / "frida" / "_util.js"
        script = f"""
const fs = require('fs');
const vm = require('vm');
const sent = [];
const fakeFrames = [
  {{ getClassName: () => 'dalvik.system.VMStack', getMethodName: () => 'getThreadStackTrace' }},
  {{ getClassName: () => 'java.lang.Thread', getMethodName: () => 'getStackTrace' }},
  {{ getClassName: () => 'android.webkit.WebView', getMethodName: () => 'loadUrl' }},
  {{ getClassName: () => 'com.example.PortalActivity$1', getMethodName: () => 'onReceivedSslError' }},
];
let activeFrames = fakeFrames;
const ctx = vm.createContext({{
  Java: {{
    available: true,
    perform: (fn) => fn(),
    use: (name) => ({{
      currentThread: () => ({{ getStackTrace: () => activeFrames }}),
    }}),
  }},
  send: (msg) => sent.push(msg),
  setTimeout: (fn) => fn(),
  console: console,
  __SEC: {{}},
}});
vm.runInContext(fs.readFileSync({json.dumps(str(util_path))}, 'utf8'), ctx);
ctx.__boot();
const c = ctx.__caller('android.webkit.WebView');
activeFrames = [
  {{ getClassName: () => 'com.example.Foo', getMethodName: () => 'bridgeCall' }},
  {{ getClassName: () => 'com.example.FooActivity', getMethodName: () => 'onCreate' }},
];
const boundaryCaller = ctx.__caller('com.example.Foo');
activeFrames = fakeFrames;
ctx.__send('ssl', {{ event: 'SslErrorHandler.proceed', cls: 'android.webkit.WebViewClient', method: 'onReceivedSslError' }});
ctx.__send('logs', {{ tag: 'AppTag', msg_len: 12 }});
process.stdout.write(JSON.stringify({{ caller: c, boundaryCaller, sent }}));
"""
        proc = subprocess.run(
            ["node", "-e", script],
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        self.assertEqual(out["caller"]["caller_cls"], "com.example.PortalActivity$1")
        self.assertEqual(out["caller"]["caller_method"], "onReceivedSslError")
        self.assertEqual(out["boundaryCaller"]["caller_cls"], "com.example.FooActivity")
        self.assertEqual(out["boundaryCaller"]["caller_method"], "onCreate")

        ssl_evt = next(m for m in out["sent"] if m.get("hook") == "ssl")
        self.assertEqual(ssl_evt["data"]["caller_cls"], "com.example.PortalActivity$1")
        self.assertEqual(ssl_evt["data"]["caller_method"], "onReceivedSslError")

        log_evt = next(m for m in out["sent"] if m.get("hook") == "logs")
        self.assertNotIn("caller_cls", log_evt["data"])

    def test_frida_util_caller_boundary_contract(self):
        util_js = (AUDIT_DIR / "frida" / "_util.js").read_text(encoding="utf-8")
        wv_js = (AUDIT_DIR / "frida" / "06_webview.js").read_text(encoding="utf-8")
        self.assertIn("clsName === targetCls || clsName.indexOf(targetCls + '$') === 0", util_js)
        self.assertIn("cls: 'android.webkit.WebView'", wv_js)

    def test_dynamic_collector_preserves_distinct_callers_and_observations_never_leak(self):
        secret = "sk_live_" + "zyxwvutsrqponmlkjihgfedc"
        events = [
            {
                "hook": "crypto",
                "ts": 100,
                "data": {
                    "event": "Cipher.getInstance",
                    "transformation": "AES/ECB/PKCS5Padding",
                    "cls": "javax.crypto.Cipher",
                    "method": "getInstance",
                    "caller_cls": "com.example.AlphaCrypto",
                    "caller_method": "encryptCard",
                },
            },
            {
                "hook": "crypto",
                "ts": 101,
                "data": {
                    "event": "Cipher.getInstance",
                    "transformation": "AES/ECB/PKCS5Padding",
                    "cls": "javax.crypto.Cipher",
                    "method": "getInstance",
                    "caller_cls": "com.example.BetaCrypto",
                    "caller_method": "wrapToken",
                },
            },
            {
                "hook": "network",
                "ts": 102,
                "data": {
                    "event": "HTTP.request",
                    "method": "GET",
                    "cleartext": True,
                    "host": "api.example.com",
                    "url": f"http://api.example.com/v1?secret={secret}",
                    "caller_cls": "com.example.ApiClient",
                    "caller_method": "syncFeed",
                },
            },
        ]
        summary = D._collect_keys(events)
        findings = summary["findings"]
        ecb = [f for f in findings if f["rule_id"] == "DYN-CRYPTO-ECB"]
        self.assertEqual(len(ecb), 2)
        self.assertEqual(
            {(f["caller_cls"], f["caller_method"]) for f in ecb},
            {("com.example.AlphaCrypto", "encryptCard"), ("com.example.BetaCrypto", "wrapToken")},
        )

        net = next(f for f in findings if f["rule_id"] == "DYN-NET-CLEARTEXT")
        self.assertEqual(net["caller_cls"], "com.example.ApiClient")
        self.assertEqual(net["caller_method"], "syncFeed")
        self.assertNotIn(secret, json.dumps(summary))

        obs = D.collect_observations(events)
        ecb_obs = [o for o in obs if o["rule_id"] == "CRYPTO-ECB"]
        self.assertEqual(len(ecb_obs), 2)
        self.assertTrue(all(o["observation"] == "corroborated" for o in ecb_obs))
        self.assertEqual(
            {(o["cls"], o["method"]) for o in ecb_obs},
            {("com.example.AlphaCrypto", "encryptCard"), ("com.example.BetaCrypto", "wrapToken")},
        )
        self.assertNotIn(secret, json.dumps(obs))

    def test_add_javascript_interface_without_caller_does_not_misattribute_bridge_class(self):
        raw_evt = {
            "event": "addJavascriptInterface",
            "cls": "android.webkit.WebView",
            "class": "com.example.BridgeObj",
            "method": "addJavascriptInterface",
            "methods": ["leakToken", "getDeviceId"],
        }
        ctx = D._infer_dynamic_context("webview", raw_evt, "DYN-WEB-JS-BRIDGE")
        self.assertNotIn("caller_cls", ctx)
        self.assertNotIn("caller_method", ctx)
        self.assertEqual(ctx.get("hook_class"), "android.webkit.WebView")
        self.assertEqual(ctx.get("hook_method"), "addJavascriptInterface")
        self.assertEqual(ctx.get("discriminator"), "com.example.BridgeObj")

        rjk = SC.derive_runtime_join_key(
            {**raw_evt, **ctx},
            canonical_rule="WEB-JS-BRIDGE",
            entity=SC.Entity(type="runtime", id="WEB-JS-BRIDGE@runtime"),
            loc=SC.Location(file="runtime"),
            engine="dynamic",
        )
        self.assertEqual(rjk["class_name"], "")

    def test_collect_observations_does_not_copy_framework_hook_method_without_caller_method(self):
        obs = D.collect_observations([{
            "hook": "crypto",
            "ts": 10,
            "data": {
                "event": "Cipher.getInstance",
                "transformation": "AES/ECB/PKCS5Padding",
                "cls": "javax.crypto.Cipher",
                "method": "getInstance",
                "caller_cls": "com.example.Wallet",
            },
        }])
        self.assertEqual(len(obs), 1)
        self.assertEqual(obs[0]["cls"], "com.example.Wallet")
        self.assertNotIn("method", obs[0])

    def test_smali_class_past_2000_chars_extracts_context(self):
        header_pad = "# " + ("long comment line\n" * 130)
        self.assertGreater(len(header_pad), 2200)
        smali_text = (
            f"{header_pad}"
            ".class public La/b/LateClass;\n"
            ".super Ljava/lang/Object;\n\n"
            ".method public encrypt()V\n"
            '    const-string v0, "AES/ECB/PKCS5Padding"\n'
            "    return-void\n"
            ".end method\n"
        )
        pos = smali_text.index("AES/ECB/PKCS5Padding")
        cls_name, method_name, smali_cls = S._extract_smali_context(smali_text, pos, "a/b/LateClass.smali")
        self.assertEqual(cls_name, "a.b.LateClass")
        self.assertEqual(smali_cls, "La/b/LateClass;")
        self.assertEqual(method_name, "encrypt")


    def test_extract_kotlin_variants_and_java_annotation(self):
        kt_src = (
            "package com.example.kt\n"
            "sealed class AuthState {\n"
            "    data class Loaded(val token: String) : AuthState()\n"
            "    companion object Factory {\n"
            "        fun build(): String {\n"
            '            return "http://insecure.example"\n'
            "        }\n"
            "    }\n"
            "}\n"
            "value class Wrapper(val raw: String) {\n"
            "    fun leak() = raw\n"
            "}\n"
        )
        c1, m1, _ = S._extract_java_kotlin_context(kt_src, kt_src.index("insecure.example"), "com/example/kt/AuthState.kt")
        self.assertEqual(c1, "com.example.kt.AuthState$Factory")
        self.assertEqual(m1, "build")
        c2, m2, _ = S._extract_java_kotlin_context(
            kt_src, kt_src.index("raw", kt_src.index("fun leak() = ")), "com/example/kt/AuthState.kt"
        )
        self.assertEqual(c2, "com.example.kt.Wrapper")
        self.assertEqual(m2, "leak")

        anno_src = "package com.example;\npublic @interface Marker {\n    String url() default \"http://x\";\n}\n"
        ca, _, _ = S._extract_java_kotlin_context(anno_src, anno_src.index("http://x"), "com/example/Marker.java")
        self.assertEqual(ca, "com.example.Marker")


class TestCorrelationEngineAndFixtureFlows(unittest.TestCase):
    """Test join matching tiers, conflict detection, ambiguity, and confidence policy."""

    def setUp(self):
        self.old_config = copy.deepcopy(dict(C.CONFIG))
        C.CONFIG = C.Config({**self.old_config, "report": {**self.old_config.get("report", {}), "correlation": True}})

    def tearDown(self):
        C.CONFIG = C.Config(self.old_config)

    def _static_finding(
        self,
        rule_id: str,
        file_path: str,
        cls: str,
        method: str,
        *,
        confidence: str = "likely",
        severity: str = "high",
        line: int = 25,
    ) -> dict:
        return SC.from_static({
            "rule_id": rule_id,
            "title": f"{rule_id} issue",
            "severity": severity,
            "masvs": "MASVS-CRYPTO-1",
            "confidence": confidence,
            "evidence": f"1 occurrence in {file_path}",
            "location": f"{file_path}:{line}",
            "snippet": f"call in {method}()",
            "locations": [{
                "file": file_path,
                "line": line,
                "cls": cls,
                "smali_class": SC.to_smali_class(cls) if cls else "",
                "method": method,
            }],
        }).to_v1()

    def _dynamic_finding(
        self,
        rule_id: str,
        caller_cls: str = "",
        caller_method: str = "",
        *,
        hook_class: str = "",
        hook_method: str = "",
        confidence: str = "confirmed",
        severity: str = "high",
        evidence: str = "runtime event",
    ) -> dict:
        raw = {
            "rule": rule_id,
            "rule_id": rule_id,
            "title": f"{rule_id} runtime",
            "severity": severity,
            "masvs": "MASVS-CRYPTO-1",
            "confidence": confidence,
            "evidence": evidence,
            "location": "runtime",
        }
        if caller_cls:
            raw["caller_cls"] = caller_cls
        if caller_method:
            raw["caller_method"] = caller_method
        if hook_class:
            raw["hook_class"] = hook_class
        if hook_method:
            raw["hook_method"] = hook_method
        return SC.from_dynamic(raw).to_v1()

    def test_exact_method_links_static_and_dynamic_without_promoting_confidence(self):
        st = self._static_finding(
            "WEB-SSL-ERROR",
            "sources/com/example/PortalClient.java",
            "com.example.PortalClient",
            "onReceivedSslError",
            confidence="likely",
            severity="critical",
        )
        dyn = self._dynamic_finding(
            "DYN-WEB-SSL",
            caller_cls="com.example.PortalClient",
            caller_method="onReceivedSslError",
            hook_class="android.webkit.WebViewClient",
            hook_method="onReceivedSslError",
            confidence="confirmed",
            severity="critical",
        )
        # Positive control: merging/linking alone must NEVER promote static confidence.
        out = CORR.correlate_findings([st, dyn], promote_confidence=False, log_summary=False)
        self.assertEqual(len(out), 1)
        linked = out[0]
        self.assertEqual(linked["rule_id"], "WEB-SSL-ERROR")
        self.assertEqual(linked["confidence"], "likely")
        self.assertEqual(set(linked["sources"]), {"static", "dynamic"})
        self.assertEqual(linked["correlation"]["state"], "linked")
        self.assertEqual(linked["correlation"]["match_tier"], "exact_method")
        self.assertFalse(linked["correlation"]["needs_review"])
        self.assertIn("PortalClient#onReceivedSslError", linked["correlation"]["join_key"])

    def test_arbitration_only_elevates_on_matching_entity_observation(self):
        vuln = self._static_finding(
            "WEB-SSL-ERROR",
            "sources/com/example/VulnClient.java",
            "com.example.VulnClient",
            "onReceivedSslError",
            confidence="likely",
            severity="critical",
        )
        safe = self._static_finding(
            "WEB-SSL-ERROR",
            "sources/com/example/SafeClient.java",
            "com.example.SafeClient",
            "onReceivedSslError",
            confidence="likely",
            severity="critical",
        )
        observations = [
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "corroborated",
                "evidence": "SslErrorHandler.proceed() invoked",
                "count": 1,
                "cls": "com.example.VulnClient",
                "smali_class": "Lcom/example/VulnClient;",
                "method": "onReceivedSslError",
                "entities": [{"cls": "com.example.VulnClient", "method": "onReceivedSslError"}],
            },
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "refuted_by_observation",
                "evidence": "SslErrorHandler.cancel() invoked",
                "count": 1,
                "cls": "com.example.SafeClient",
                "smali_class": "Lcom/example/SafeClient;",
                "method": "onReceivedSslError",
                "entities": [{"cls": "com.example.SafeClient", "method": "onReceivedSslError"}],
            },
        ]
        R.apply_arbitration([vuln, safe], observations)
        self.assertEqual(vuln["confidence"], "confirmed")
        self.assertEqual(vuln["arbitration"]["state"], "corroborated")
        self.assertEqual(safe["severity"], "high")
        self.assertEqual(safe["arbitration"]["state"], "refuted_by_observation")

    def test_entityless_refutation_flags_review_instead_of_refuting(self):
        # An observation without entity anchors cannot be attributed to any
        # one site: it must not silently refute every entity-scoped finding
        # of the rule.  The findings stay unchanged and are flagged for
        # manual review instead.
        a = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/A.java", "com.example.A",
            "onReceivedSslError",
        )
        b = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/B.java", "com.example.B",
            "onReceivedSslError",
        )
        observations = [{
            "rule_id": "WEB-SSL-ERROR",
            "observation": "refuted_by_observation",
            "evidence": "SslErrorHandler.cancel() invoked",
            "count": 1,
        }]
        R.apply_arbitration([a, b], observations)
        for f in (a, b):
            self.assertEqual(f["severity"], "high")
            self.assertNotIn("arbitration", f)
            self.assertTrue(f.get("needs_review"))
            corr = f.get("correlation") or {}
            self.assertTrue(corr.get("needs_review"))
            self.assertIn("carry no entity anchors", corr.get("reason", ""))
        # Re-running the arbitration must not duplicate the note (the
        # flagged-only path has no arbitration state to skip it).
        R.apply_arbitration([a], observations)
        self.assertEqual(a["correlation"]["reason"].count("carry no entity anchors"), 1)

    def test_entityless_corroboration_does_not_promote_entity_scoped_finding(self):
        # Rule-wide corroboration is reserved for findings that lack entity
        # context too: an unattributable observation must not promote an
        # unrelated potential finding with entity context to confirmed.
        f = self._static_finding(
            "STORE-PLAINTEXT", "sources/com/example/Repo.java", "com.example.Repo",
            "save", confidence="potential",
        )
        observations = [{
            "rule_id": "STORE-PLAINTEXT",
            "observation": "corroborated",
            "evidence": "plaintext write observed at runtime",
            "count": 1,
        }]
        R.apply_arbitration([f], observations)
        self.assertEqual(f["confidence"], "potential")
        self.assertNotIn("arbitration", f)
        self.assertTrue(f.get("needs_review"))

    def test_method_only_observation_counts_as_unattributable(self):
        # An observation carrying only a method name has anchors but no
        # class/file context, so it can never be attributed to an
        # entity-scoped finding: flagged for review, never applied.
        f = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/A.java", "com.example.A",
            "onReceivedSslError",
        )
        observations = [{
            "rule_id": "WEB-SSL-ERROR",
            "observation": "refuted_by_observation",
            "evidence": "cancel() invoked",
            "count": 1,
            "method": "onReceivedSslError",
        }]
        R.apply_arbitration([f], observations)
        self.assertEqual(f["severity"], "high")
        self.assertNotIn("arbitration", f)
        self.assertTrue(f.get("needs_review"))
        self.assertIn("carry no entity anchors", f["correlation"]["reason"])

    def test_framework_class_observation_counts_as_unattributable(self):
        # The join contract filters framework classes out of anchors (only
        # application classes attribute): an observation anchored to a
        # framework class alone cannot be attributed to an entity-scoped
        # finding — flagged for review, never applied.
        f = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/A.java", "com.example.A",
            "onReceivedSslError",
        )
        observations = [{
            "rule_id": "WEB-SSL-ERROR",
            "observation": "corroborated",
            "evidence": "proceed() invoked from the WebViewClient hook",
            "count": 1,
            "cls": "android.webkit.WebViewClient",
            "method": "onReceivedSslError",
        }]
        R.apply_arbitration([f], observations)
        self.assertEqual(f["confidence"], "likely")
        self.assertNotIn("arbitration", f)
        self.assertTrue(f.get("needs_review"))

    def test_malformed_observation_count_does_not_abort_arbitration(self):
        # observations.json is read back without validation: a malformed
        # count must degrade to one hit instead of aborting the report
        # stage, both on the flag path and on the attributed-arbitration
        # sums.
        f = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/A.java", "com.example.A",
            "onReceivedSslError",
        )
        observations = [{
            "rule_id": "WEB-SSL-ERROR",
            "observation": "refuted_by_observation",
            "evidence": "cancel() invoked",
            "count": None,
        }]
        R.apply_arbitration([f], observations)
        self.assertTrue(f.get("needs_review"))
        self.assertIn("1 runtime occurrence(s)", f["correlation"]["reason"])

        f2 = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/B.java", "com.example.B",
            "onReceivedSslError",
        )
        anchored = dict(observations[0])
        anchored.update({
            "cls": "com.example.B",
            "smali_class": "Lcom/example/B;",
            "method": "onReceivedSslError",
        })
        R.apply_arbitration([f2], [anchored])
        self.assertEqual(f2["severity"], "medium")
        self.assertEqual(f2["arbitration"]["count"], 1)

    def test_entityless_observation_still_applies_to_entityless_finding(self):
        # A finding without entity context has no site an entityless
        # observation could disagree with: rule-wide arbitration stays.
        f = {
            "rule_id": "WEB-SSL-ERROR",
            "title": "WebView proceeds through TLS errors",
            "severity": "critical",
            "confidence": "likely",
            "source": "static",
            "location": "runtime",
        }
        observations = [{
            "rule_id": "WEB-SSL-ERROR",
            "observation": "corroborated",
            "evidence": "SslErrorHandler.proceed() invoked",
            "count": 1,
        }]
        R.apply_arbitration([f], observations)
        self.assertEqual(f["confidence"], "confirmed")
        self.assertEqual(f["arbitration"]["state"], "corroborated")
        self.assertNotIn("needs_review", f)

    def test_attributed_refutation_and_unattributed_observations_coexist(self):
        # Attributed evidence decides the arbitration state; entityless
        # observations on the same rule are recorded alongside it — with
        # their occurrence volume — instead of silently disappearing.
        f = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/A.java", "com.example.A",
            "onReceivedSslError",
        )
        observations = [
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "refuted_by_observation",
                "evidence": "SslErrorHandler.cancel() invoked",
                "count": 1,
                "cls": "com.example.A",
                "smali_class": "Lcom/example/A;",
                "method": "onReceivedSslError",
            },
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "corroborated",
                "evidence": "proceed() invoked on another path",
                "count": 3,
            },
        ]
        R.apply_arbitration([f], observations)
        self.assertEqual(f["severity"], "medium")
        self.assertEqual(f["arbitration"]["state"], "refuted_by_observation")
        self.assertTrue(f.get("needs_review"))
        reason = f["correlation"]["reason"]
        self.assertIn("3 runtime occurrence(s)", reason)
        self.assertIn("carry no entity anchors", reason)
        self.assertIn("attributed evidence only", reason)

    def test_unattributed_note_merges_into_an_existing_conflict_reason(self):
        # A finding already flagged by the conflicting-observations branch
        # keeps its conflict reason AND gains the unattributed-observation
        # note; neither annotation replaces the other.
        f = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/A.java", "com.example.A",
            "onReceivedSslError",
        )
        observations = [
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "corroborated",
                "evidence": "SslErrorHandler.proceed() invoked",
                "count": 1,
                "cls": "com.example.A",
                "smali_class": "Lcom/example/A;",
                "method": "onReceivedSslError",
            },
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "refuted_by_observation",
                "evidence": "SslErrorHandler.cancel() invoked",
                "count": 1,
                "cls": "com.example.A",
                "smali_class": "Lcom/example/A;",
                "method": "onReceivedSslError",
            },
            {
                "rule_id": "WEB-SSL-ERROR",
                "observation": "corroborated",
                "evidence": "proceed() invoked on another path",
                "count": 2,
            },
        ]
        R.apply_arbitration([f], observations)
        corr = f["correlation"]
        self.assertEqual(corr["state"], "conflicting")
        self.assertIn("both corroborated and refuted", corr["reason"])
        self.assertIn("carry no entity anchors", corr["reason"])
        self.assertTrue(f.get("needs_review"))
        # Re-running the arbitration must not duplicate the note.
        R.apply_arbitration([f], observations)
        self.assertEqual(f["correlation"]["reason"].count("carry no entity anchors"), 1)

    def test_unattributed_flag_survives_correlation_disabled(self):
        # The unattributed-observation flag is a visibility act governed by
        # report.dynamic_arbitration alone: with report.correlation off the
        # finding is still flagged, never silently dropped.
        C.CONFIG = C.Config({
            **self.old_config,
            "report": {**self.old_config.get("report", {}), "correlation": False},
        })
        f = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/A.java", "com.example.A",
            "onReceivedSslError",
        )
        observations = [{
            "rule_id": "WEB-SSL-ERROR",
            "observation": "refuted_by_observation",
            "evidence": "SslErrorHandler.cancel() invoked",
            "count": 1,
        }]
        R.apply_arbitration([f], observations)
        self.assertEqual(f["severity"], "high")
        self.assertNotIn("arbitration", f)
        self.assertTrue(f.get("needs_review"))
        self.assertIn("carry no entity anchors", f["correlation"]["reason"])

    def test_curated_semantic_callsite_still_arbitrates(self):
        # A WebView SSL finding anchors the onReceivedSslError override while
        # the runtime observation records the SslErrorHandler action taken
        # inside it (proceed/cancel).  That reviewed equivalence arbitrates
        # within one class — and the recorded match tier says why.
        for obs_method in ("proceed", "cancel", "SslErrorHandler.proceed"):
            f = self._static_finding(
                "WEB-SSL-ERROR", "sources/com/example/A.java", "com.example.A",
                "onReceivedSslError",
            )
            observations = [{
                "rule_id": "WEB-SSL-ERROR",
                "observation": "refuted_by_observation",
                "evidence": f"{obs_method} invoked on SSL error",
                "count": 1,
                "cls": "com.example.A",
                "smali_class": "Lcom/example/A;",
                "method": obs_method,
            }]
            R.apply_arbitration([f], observations)
            self.assertEqual(f["severity"], "medium", obs_method)
            self.assertEqual(f["arbitration"]["state"], "refuted_by_observation")
            self.assertEqual(f["arbitration"]["match_tier"], "semantic_callsite", obs_method)
            self.assertIn("onReceivedSslError", f["arbitration"]["match_reason"])
            self.assertNotIn("needs_review", f)

    def test_semantic_callsite_normalizes_overload_and_event_spellings(self):
        # Method tokens normalize before the curated lookup: a parenthesized
        # overload spelling of a reviewed observation-side method still hits
        # the mapping, while an unmapped method never does.
        f = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/A.java", "com.example.A",
            "onReceivedSslError",
        )
        observations = [{
            "rule_id": "WEB-SSL-ERROR",
            "observation": "refuted_by_observation",
            "evidence": "cancel() invoked on SSL error",
            "count": 1,
            "cls": "com.example.A",
            "smali_class": "Lcom/example/A;",
            "method": "SslErrorHandler.cancel(SslError)",
        }]
        R.apply_arbitration([f], observations)
        self.assertEqual(f["severity"], "medium")
        self.assertEqual(f["arbitration"]["match_tier"], "semantic_callsite")

    def test_uncurated_same_class_method_cannot_refute_or_promote(self):
        # An observation anchored to the same class but a different, unmapped
        # method describes another call site: it must neither refute nor
        # promote the finding.  (Class-level agreement used to arbitrate
        # here, letting one method's defensive action clear another
        # method's defect out of score and gate.)
        f = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/A.java", "com.example.A",
            "onReceivedSslError",
        )
        observations = [{
            "rule_id": "WEB-SSL-ERROR",
            "observation": "refuted_by_observation",
            "evidence": "cancel() invoked in the same class",
            "count": 1,
            "cls": "com.example.A",
            "smali_class": "Lcom/example/A;",
            "method": "logResult",
        }]
        R.apply_arbitration([f], observations)
        self.assertEqual(f["severity"], "high")
        self.assertNotIn("arbitration", f)

        # The same holds for promotion: an unmapped corroboration in the
        # same class must not elevate confidence to confirmed.
        g = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/B.java", "com.example.B",
            "onReceivedSslError", confidence="likely",
        )
        R.apply_arbitration([g], [{
            "rule_id": "WEB-SSL-ERROR",
            "observation": "corroborated",
            "evidence": "proceed() invoked in the same class",
            "count": 1,
            "cls": "com.example.B",
            "smali_class": "Lcom/example/B;",
            "method": "logResult",
        }])
        self.assertEqual(g["confidence"], "likely")
        self.assertNotIn("arbitration", g)

    def test_class_only_agreement_flags_review_instead_of_arbitrating(self):
        # Same class, no comparable method on the observation: the evidence
        # is ambiguous, so it is needs_review — never a silent clearance.
        f = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/A.java", "com.example.A",
            "onReceivedSslError",
        )
        observations = [{
            "rule_id": "WEB-SSL-ERROR",
            "observation": "refuted_by_observation",
            "evidence": "cancel() invoked in the same class",
            "count": 1,
            "cls": "com.example.A",
            "smali_class": "Lcom/example/A;",
        }]
        R.apply_arbitration([f], observations)
        self.assertEqual(f["severity"], "high")
        self.assertNotIn("arbitration", f)
        self.assertTrue(f.get("needs_review"))
        self.assertIn("cannot clear or confirm this finding", f["correlation"]["reason"])
        # Re-running the arbitration must not duplicate the note.
        R.apply_arbitration([f], observations)
        self.assertEqual(f["correlation"]["reason"].count("cannot clear or confirm this finding"), 1)

    def test_cross_class_observation_never_arbitrates_or_flags(self):
        # An entity-scoped observation anchored to a different class is
        # evidence about that other site: without explicit identity it can
        # neither arbitrate this finding nor flag it for review.
        f = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/A.java", "com.example.A",
            "onReceivedSslError",
        )
        observations = [{
            "rule_id": "WEB-SSL-ERROR",
            "observation": "refuted_by_observation",
            "evidence": "cancel() invoked elsewhere",
            "count": 1,
            "cls": "com.example.Other",
            "smali_class": "Lcom/example/Other;",
            "method": "onReceivedSslError",
        }]
        R.apply_arbitration([f], observations)
        self.assertEqual(f["severity"], "high")
        self.assertNotIn("arbitration", f)
        self.assertNotIn("needs_review", f)
        self.assertNotIn("correlation", f)

    def test_cls_and_smali_representations_match_for_arbitration(self):
        # The same entity written cls-only on the finding and smali-only on
        # the observation resolves to the same class anchor: with the method
        # agreeing, attributed evidence arbitrates across representations,
        # like correlation does.
        f = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/A.java", "com.example.A",
            "onReceivedSslError",
        )
        observations = [{
            "rule_id": "WEB-SSL-ERROR",
            "observation": "corroborated",
            "evidence": "SslErrorHandler.proceed() invoked",
            "count": 1,
            "smali_class": "Lcom/example/A;",
            "method": "onReceivedSslError",
        }]
        R.apply_arbitration([f], observations)
        self.assertEqual(f["confidence"], "confirmed")
        self.assertEqual(f["arbitration"]["state"], "corroborated")
        self.assertEqual(f["arbitration"]["match_tier"], "exact_method")
        self.assertNotIn("needs_review", f)

        # Without the method the observation is class-only evidence: it
        # cannot promote, and the finding is flagged for review instead.
        g = self._static_finding(
            "WEB-SSL-ERROR", "sources/com/example/B.java", "com.example.B",
            "onReceivedSslError",
        )
        R.apply_arbitration([g], [{
            "rule_id": "WEB-SSL-ERROR",
            "observation": "corroborated",
            "evidence": "SslErrorHandler.proceed() invoked",
            "count": 1,
            "smali_class": "Lcom/example/B;",
        }])
        self.assertEqual(g["confidence"], "likely")
        self.assertNotIn("arbitration", g)
        self.assertTrue(g.get("needs_review"))

    def test_obfuscated_smali_fallback_links_across_representations(self):
        st = self._static_finding(
            "CRYPTO-ECB",
            "smali/a/b/c.smali",
            "a.b.c",
            "b",
            confidence="potential",
        )
        # Simulate runtime caller without method name or outer class match.
        dyn = self._dynamic_finding(
            "DYN-CRYPTO-ECB",
            caller_cls="a.b.c",
            caller_method="",
            hook_class="javax.crypto.Cipher",
            hook_method="getInstance",
        )
        out = CORR.correlate_findings([st, dyn], promote_confidence=False, log_summary=False)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["correlation"]["state"], "linked")
        self.assertEqual(out[0]["correlation"]["match_tier"], "smali_fallback")
        self.assertEqual(out[0]["confidence"], "potential")

    def test_disjoint_classes_remain_separate(self):
        st = self._static_finding(
            "CRYPTO-ECB",
            "sources/com/example/ClassA.java",
            "com.example.ClassA",
            "encrypt",
            confidence="likely",
        )
        dyn = self._dynamic_finding(
            "DYN-CRYPTO-ECB",
            caller_cls="com.example.ClassB",
            caller_method="decrypt",
        )
        out = CORR.correlate_findings([st, dyn], promote_confidence=False, log_summary=False)
        self.assertEqual(len(out), 2)

    def test_ambiguous_join_and_mobsf_location_scoping(self):
        st_a = self._static_finding(
            "WEB-SSL-ERROR",
            "sources/com/example/ScreenA.java",
            "com.example.ScreenA",
            "onReceivedSslError",
            confidence="likely",
            severity="critical",
        )
        st_b = self._static_finding(
            "WEB-SSL-ERROR",
            "sources/com/example/ScreenB.java",
            "com.example.ScreenB",
            "onReceivedSslError",
            confidence="likely",
            severity="critical",
        )
        dyn_no_ctx = self._dynamic_finding("DYN-WEB-SSL", evidence="SslErrorHandler.proceed()")
        out = CORR.correlate_findings([st_a, st_b, dyn_no_ctx], promote_confidence=False, log_summary=False)
        self.assertEqual(len(out), 3)
        for item in out:
            self.assertTrue(item.get("needs_review"))
            self.assertEqual(item["correlation"]["state"], "ambiguous")
            self.assertTrue(item["correlation"]["needs_review"])

        # MobSF finding pointing at ScreenB folds onto ScreenB rather than ScreenA.
        mobsf_b = SC.from_mobsf({
            "rule_id": "MOBSF-webview_ssl",
            "title": "WebView SSL error",
            "severity": "medium",
            "masvs": "MASVS-NETWORK-2",
            "confidence": "likely",
            "evidence": "WebView SSL bypass in ScreenB",
            "location": "com/example/ScreenB.java:25",
        }).to_v1()
        st_ecb_a = self._static_finding(
            "CRYPTO-ECB",
            "sources/com/example/Alpha.java",
            "com.example.Alpha",
            "run",
        )
        st_ecb_b = self._static_finding(
            "CRYPTO-ECB",
            "sources/com/example/Beta.java",
            "com.example.Beta",
            "run",
        )
        mobsf_ecb_b = SC.from_mobsf({
            "rule_id": "MOBSF-android_aes_ecb",
            "title": "AES ECB",
            "severity": "medium",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "AES ECB in Beta",
            "location": "com/example/Beta.java:25",
        }).to_v1()
        merged_mobsf = CORR.correlate_findings([st_ecb_a, st_ecb_b, mobsf_ecb_b], log_summary=False)
        self.assertEqual(len(merged_mobsf), 2)
        beta = next(f for f in merged_mobsf if "Beta" in str(f.get("location")))
        self.assertEqual(set(beta["sources"]), {"static", "mobsf"})
        alpha = next(f for f in merged_mobsf if "Alpha" in str(f.get("location")))
        self.assertEqual(CORR.sources_of(alpha), {"static"})
        _ = mobsf_b

    def test_unattributable_cross_engine_duplicate_is_kept_flagged_and_unscored(self):
        st_alpha = self._static_finding(
            "CRYPTO-ECB",
            "sources/com/example/Alpha.java",
            "com.example.Alpha",
            "run",
            confidence="likely",
            severity="medium",
        )
        st_beta = self._static_finding(
            "CRYPTO-ECB",
            "sources/com/example/Beta.java",
            "com.example.Beta",
            "run",
            confidence="likely",
            severity="medium",
        )
        mobsf_no_loc = SC.from_mobsf({
            "rule_id": "MOBSF-android_aes_ecb",
            "title": "AES ECB",
            "severity": "medium",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "AES ECB usage",
            "location": "",
        }).to_v1()

        out = CORR.correlate_findings([st_alpha, st_beta, mobsf_no_loc], log_summary=False)
        # The locationless cross-engine copy is neither dropped nor folded into
        # an arbitrary site: it stays, flagged with the candidates it may duplicate.
        self.assertEqual(len(out), 3)
        dup = next(f for f in out if CORR.sources_of(f) == {"mobsf"})
        self.assertTrue(dup.get("needs_review"))
        self.assertEqual(dup["correlation"]["state"], "ambiguous")
        self.assertEqual(dup["correlation"]["match_tier"], "rule_fallback")
        self.assertIn("2 local findings", dup["correlation"]["reason"])
        self.assertEqual(
            set(dup["correlation"]["candidate_ids"]),
            {st_alpha["finding_id"], st_beta["finding_id"]},
        )
        for local in out:
            if CORR.sources_of(local) != {"mobsf"}:
                self.assertTrue(local.get("needs_review"))
                self.assertIn(dup["finding_id"], local["correlation"]["candidate_ids"])

        # Resolving it must not add a third score contributor: the score equals
        # the one from the two local findings alone, and no duplicate band is counted.
        score_with, rating_with = R._score([st_alpha, st_beta, mobsf_no_loc])
        score_wo, rating_wo = R._score([st_alpha, st_beta])
        self.assertEqual((score_with, rating_with), (score_wo, rating_wo))
        self.assertNotEqual(score_wo, 100)
        exp = R.explain_score([st_alpha, st_beta, mobsf_no_loc])
        self.assertEqual(exp["severities"].get("medium", {}).get("count"), 2)

        # Contrast: with a single local site the copy folds even without a location.
        folded = CORR.correlate_findings([st_alpha, mobsf_no_loc], log_summary=False)
        self.assertEqual(len(folded), 1)
        self.assertFalse(folded[0].get("needs_review"))
        self.assertEqual(CORR.sources_of(folded[0]), {"static", "mobsf"})

    def test_cross_engine_attribution_does_not_depend_on_processing_order(self):
        def build():
            parts = [
                self._static_finding(
                    "CRYPTO-ECB",
                    f"sources/com/example/{name}.java",
                    f"com.example.{name}",
                    "run",
                    confidence="likely",
                    severity="medium",
                )
                for name in ("Alpha", "Beta", "Gamma")
            ]
            parts.append(SC.from_mobsf({
                "rule_id": "MOBSF-android_aes_ecb",
                "title": "AES ECB",
                "severity": "high",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": "AES ECB usage",
                "location": "",
            }).to_v1())
            return parts

        baseline_score, baseline_rating = R._score(build()[:3])
        for perm in itertools.permutations(range(4)):
            parts = build()
            items = [parts[perm[i]] for i in range(4)]
            with self.subTest(order=perm):
                out = CORR.correlate_findings(list(items), log_summary=False)
                # Every order keeps all four findings and flags the same join.
                self.assertEqual(len(out), 4)
                for f in out:
                    self.assertTrue(f.get("needs_review"))
                    self.assertEqual(f["correlation"]["state"], "ambiguous")
                copy = next(f for f in out if CORR.sources_of(f) == {"mobsf"})
                self.assertEqual(len(copy["correlation"]["candidate_ids"]), 3)
                # The copy never launders severity into a local finding, and
                # never counts toward the score.
                for f in out:
                    if CORR.sources_of(f) != {"mobsf"}:
                        self.assertEqual(f["severity"], "medium")
                self.assertEqual(R._score(list(items)), (baseline_score, baseline_rating))
                exp = R.explain_score(list(items))
                self.assertEqual(exp["severities"].get("medium", {}).get("count"), 3)

    def test_recorrelating_an_already_correlated_list_is_idempotent(self):
        alpha = self._static_finding(
            "CRYPTO-ECB", "sources/com/example/Alpha.java", "com.example.Alpha", "run",
            confidence="potential", severity="low",
        )
        beta = self._static_finding(
            "CRYPTO-ECB", "sources/com/example/Beta.java", "com.example.Beta", "run",
            confidence="likely", severity="critical",
        )
        mobsf_copies = [
            SC.from_mobsf({
                "rule_id": "MOBSF-android_aes_ecb",
                "title": "AES ECB",
                "severity": "medium",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": "AES ECB usage",
                "location": f"sources/com/example/{name}.java:25",
            }).to_v1()
            for name in ("Alpha", "Beta")
        ]

        once = CORR.correlate_findings([alpha, mobsf_copies[0], beta, mobsf_copies[1]], log_summary=False)
        self.assertEqual(len(once), 2)
        by_location = {str(f.get("location")): f for f in once}
        self.assertEqual(
            sorted(by_location),
            ["sources/com/example/Alpha.java:25", "sources/com/example/Beta.java:25"],
        )
        # Each site keeps its own location and severity: the same-location copy
        # corroborates Alpha, and Beta's critical rating is not laundered onto
        # the surviving Alpha site.
        self.assertEqual(by_location["sources/com/example/Alpha.java:25"]["severity"], "medium")
        self.assertEqual(by_location["sources/com/example/Beta.java:25"]["severity"], "critical")

        # Re-correlating the correlated list (what the risk score does) must be
        # a no-op, however many times it runs.
        expected = [(f["rule_id"], f["location"], f["severity"]) for f in once]
        current = copy.deepcopy(once)
        for _ in range(3):
            current = CORR.correlate_findings(current, log_summary=False)
            self.assertEqual(
                [(f["rule_id"], f["location"], f["severity"]) for f in current],
                expected,
            )

        # The score breakdown counts the same population the report renders.
        exp = R.explain_score(once)
        self.assertEqual(
            sum(v["count"] for v in (exp["severities"] or {}).values()),
            len(once),
        )
        self.assertEqual(exp["severities"]["critical"]["count"], 1)
        self.assertEqual(exp["severities"]["medium"]["count"], 1)

    def test_cross_engine_copy_attribution_is_order_invariant(self):
        def build():
            return [
                self._static_finding(
                    "CRYPTO-ECB", "sources/com/example/Alpha.java", "com.example.Alpha", "run",
                    confidence="likely", severity="medium",
                ),
                self._static_finding(
                    "CRYPTO-ECB", "sources/com/example/Beta.java", "com.example.Beta", "run",
                    confidence="likely", severity="medium",
                ),
                SC.from_mobsf({
                    "rule_id": "MOBSF-android_aes_ecb",
                    "title": "AES ECB",
                    "severity": "high",
                    "masvs": "MASVS-CRYPTO-1",
                    "confidence": "likely",
                    "evidence": "AES ECB usage",
                    "location": "com/example/Elsewhere.java:77",
                }).to_v1(),
            ]

        def signature(findings):
            return sorted(
                (f["rule_id"], str(f.get("location")), f["severity"])
                for f in findings
            )

        baseline = signature(CORR.correlate_findings(build(), log_summary=False))
        self.assertEqual(len(baseline), 3)
        for perm in itertools.permutations(range(3)):
            items = build()
            ordered = [items[i] for i in perm]
            out = CORR.correlate_findings(ordered, log_summary=False)
            self.assertEqual(
                signature(out),
                baseline,
                f"input order {perm} changed the correlation outcome",
            )

    def test_score_breakdown_counts_match_the_primary_population(self):
        st = self._static_finding(
            "CRYPTO-ECB", "sources/com/example/Alpha.java", "com.example.Alpha", "run",
            confidence="likely", severity="high",
        )
        mobsf_copy = SC.from_mobsf({
            "rule_id": "MOBSF-android_aes_ecb",
            "title": "AES ECB",
            "severity": "medium",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "AES ECB usage",
            "location": "sources/com/example/Alpha.java:25",
        }).to_v1()

        correlated = CORR.correlate_findings([st, mobsf_copy], log_summary=False)
        primary, leads, refuted = R.partition_app_findings(correlated)
        self.assertEqual(len(correlated), 1)
        self.assertEqual(len(primary), 1)
        self.assertEqual(leads, [])
        self.assertEqual(refuted, [])
        exp = R.explain_score(correlated)
        counted = sum(v["count"] for v in (exp["severities"] or {}).values())
        self.assertEqual(counted, len(primary))
        self.assertEqual(exp["severities"].get("high", {}).get("count"), 1)

    def test_anchor_tie_break_is_deterministic(self):
        def build():
            locals_ = [
                self._static_finding(
                    "CRYPTO-ECB", "sources/com/example/HashHelper.java", "com.example.HashHelper",
                    "digest", confidence="likely", severity="high", line=line,
                )
                for line in (10, 30)
            ]
            copy = SC.from_mobsf({
                "rule_id": "MOBSF-android_aes_ecb",
                "title": "AES ECB",
                "severity": "medium",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": "AES ECB usage",
                "location": "com/example/HashHelper.java",
            }).to_v1()
            return locals_[0], locals_[1], copy

        # Both local sites anchor-match the copy at the same tier; the
        # content-derived tiebreak must attribute it to the lowest location
        # no matter which order the findings arrive in.
        for order in ((0, 1, 2), (1, 0, 2), (2, 0, 1), (2, 1, 0)):
            with self.subTest(order=order):
                items = build()
                ordered = [items[i] for i in order]
                out = CORR.correlate_findings(ordered, log_summary=False)
                self.assertEqual(len(out), 2)
                absorbed = [f for f in out if "mobsf" in CORR.sources_of(f)]
                untouched = [f for f in out if "mobsf" not in CORR.sources_of(f)]
                self.assertEqual(len(absorbed), 1)
                self.assertTrue(str(absorbed[0]["location"]).endswith(":10"))
                self.assertEqual(len(untouched), 1)
                self.assertTrue(str(untouched[0]["location"]).endswith(":30"))

    def test_combined_aux_provenance_copy_folds_into_a_lone_local(self):
        local = self._static_finding(
            "CRYPTO-ECB", "sources/com/example/Alpha.java", "com.example.Alpha", "run",
            confidence="likely", severity="medium",
        )

        def build_copy():
            combined = SC.from_mobsf({
                "rule_id": "MOBSF-android_aes_ecb",
                "title": "AES ECB",
                "severity": "medium",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": "AES ECB usage",
                "location": "",
            }).to_v1()
            combined["sources"] = ["mobsf", "semgrep"]
            combined["source"] = "mobsf+semgrep"
            return combined

        # A copy carrying combined auxiliary provenance folds into the rule's
        # only local site, exactly like a single-engine MobSF report would.
        for order in ((0, 1), (1, 0)):
            with self.subTest(order=order):
                items = [dict(local), build_copy()]
                ordered = [items[i] for i in order]
                out = CORR.correlate_findings(ordered, log_summary=False)
                self.assertEqual(len(out), 1)
                self.assertEqual(
                    sorted(CORR.sources_of(out[0])),
                    ["mobsf", "semgrep", "static"],
                )

    def test_combined_aux_provenance_copy_is_flagged_and_unscored_among_several_locals(self):
        def build():
            locals_ = [
                self._static_finding(
                    "CRYPTO-ECB", f"sources/com/example/{name}.java", f"com.example.{name}", "run",
                    confidence="likely", severity="medium",
                )
                for name in ("Alpha", "Beta")
            ]
            combined = SC.from_mobsf({
                "rule_id": "MOBSF-android_aes_ecb",
                "title": "AES ECB",
                "severity": "medium",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": "AES ECB usage",
                "location": "",
            }).to_v1()
            combined["sources"] = ["mobsf", "semgrep"]
            combined["source"] = "mobsf+semgrep"
            return locals_, combined

        locals_, combined = build()
        out = CORR.correlate_findings([*locals_, combined], log_summary=False)
        self.assertEqual(len(out), 3)
        dup = next(f for f in out if CORR.sources_of(f) == {"mobsf", "semgrep"})
        self.assertTrue(dup.get("needs_review"))
        self.assertEqual(dup["correlation"]["state"], "ambiguous")
        self.assertEqual(
            set(dup["correlation"]["candidate_ids"]),
            {f["finding_id"] for f in locals_},
        )
        # Flagged but unscored: the defect class is counted through the local
        # findings, so the unresolved copy cannot inflate the score.
        exp = R.explain_score(locals_ + [combined])
        self.assertEqual(exp["severities"].get("medium", {}).get("count"), 2)

    def test_stored_canonical_override_resolves_to_its_own_rule_bucket(self):
        local = self._static_finding(
            "CRYPTO-ECB", "sources/com/example/Alpha.java", "com.example.Alpha", "run",
            confidence="likely", severity="medium",
        )
        # Both findings carry an explicit canonical override that is itself an
        # alias key; the copy must be attributed within the bucket that key
        # defines, not re-resolved through the alias table.
        local["rule_id"] = "custom-ecb"
        local["canonical_rule_id"] = "mobsf-android_aes_ecb"
        copy = SC.from_mobsf({
            "rule_id": "MOBSF-android_aes_ecb",
            "title": "AES ECB",
            "severity": "medium",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "ECB report from the other engine",
            "location": "com/example/Alpha.java:25",
        }).to_v1()
        copy["rule_id"] = "custom-ecb"
        copy["canonical_rule_id"] = "mobsf-android_aes_ecb"

        out = CORR.correlate_findings([local, copy], log_summary=False)
        self.assertEqual(len(out), 1)
        self.assertEqual(sorted(CORR.sources_of(out[0])), ["mobsf", "static"])
        self.assertEqual(out[0]["location"], "sources/com/example/Alpha.java:25")

    def test_ambiguous_dynamic_join_keeps_its_score_contribution(self):
        """A runtime observation flagged for ambiguous attribution stays
        independent evidence: unlike an unattributed cross-engine report, it
        keeps its score contribution because no local re-scan can produce it."""
        st_a = self._static_finding(
            "CRYPTO-ECB", "sources/com/example/Alpha.java", "com.example.Alpha", "run",
            confidence="likely", severity="critical",
        )
        st_b = self._static_finding(
            "CRYPTO-ECB", "sources/com/example/Beta.java", "com.example.Beta", "run",
            confidence="likely", severity="critical",
        )
        dyn = self._dynamic_finding(
            "DYN-CRYPTO-ECB", severity="critical", evidence="Cipher ECB at runtime",
        )
        out = CORR.correlate_findings([st_a, st_b, dyn], log_summary=False)
        self.assertEqual(len(out), 3)
        for f in out:
            self.assertTrue(f.get("needs_review"))
            self.assertEqual(f["correlation"]["state"], "ambiguous")
        exp = R.explain_score([st_a, st_b, dyn])
        self.assertEqual(exp["severities"].get("critical", {}).get("count"), 3)

    def test_locationless_copy_without_correlation_stays_unflagged_and_scored(self):
        cfg = C.Config({"report": {"correlation": False}})
        st_a = self._static_finding(
            "CRYPTO-ECB", "sources/com/example/Alpha.java", "com.example.Alpha", "run",
            confidence="likely", severity="medium",
        )
        st_b = self._static_finding(
            "CRYPTO-ECB", "sources/com/example/Beta.java", "com.example.Beta", "run",
            confidence="likely", severity="medium",
        )
        copy = SC.from_mobsf({
            "rule_id": "MOBSF-android_aes_ecb",
            "title": "AES ECB",
            "severity": "medium",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "AES ECB usage",
            "location": "",
        }).to_v1()
        out = CORR.correlate_findings([st_a, st_b, copy], cfg=cfg, log_summary=False)
        # Without correlation, the non-correlation fallback folds the copy into
        # the first local finding: no ambiguity flag and both findings score.
        self.assertEqual(len(out), 2)
        self.assertFalse(any(f.get("needs_review") for f in out))
        exp = R.explain_score([st_a, st_b, copy], cfg=cfg)
        self.assertEqual(exp["severities"].get("medium", {}).get("count"), 2)

    def test_multiple_exact_method_static_candidates_marked_ambiguous(self):
        st_first = self._static_finding(
            "CRYPTO-LEGACY",
            "sources/com/example/HashHelper.java",
            "com.example.HashHelper",
            "digest",
            confidence="likely",
            severity="medium",
            line=10,
        )
        st_second = self._static_finding(
            "CRYPTO-LEGACY",
            "sources/com/example/HashHelper.java",
            "com.example.HashHelper",
            "digest",
            confidence="potential",
            severity="info",
            line=30,
        )
        st_second["evidence"] = "Distinct second MD5 digest usage"
        dyn = self._dynamic_finding(
            "DYN-CRYPTO-LEGACY",
            caller_cls="com.example.HashHelper",
            caller_method="digest",
            severity="medium",
            evidence="MessageDigest.getInstance(\"MD5\")",
        )
        out_fwd = CORR.correlate_findings([st_first, st_second, dyn], promote_confidence=False, log_summary=False)
        out_rev = CORR.correlate_findings([st_second, st_first, dyn], promote_confidence=False, log_summary=False)
        self.assertEqual(len(out_fwd), 3)
        self.assertEqual(len(out_rev), 3)
        for item in out_fwd + out_rev:
            self.assertTrue(item.get("needs_review"))
            self.assertEqual(item["correlation"]["state"], "ambiguous")
            self.assertEqual(item["correlation"]["match_tier"], "exact_method")

    def test_mobsf_cross_file_does_not_launder_location_or_severity(self):
        local = self._static_finding(
            "CRYPTO-ECB",
            "sources/com/example/Right.java",
            "com.example.Right",
            "seal",
            confidence="potential",
            severity="low",
        )
        mobsf_other = SC.from_mobsf({
            "rule_id": "MOBSF-android_aes_ecb",
            "title": "AES ECB",
            "severity": "critical",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "confirmed",
            "evidence": "AES ECB elsewhere",
            "location": "com/example/Wrong.java:99",
            "locations": [{"file": "com/example/Wrong.java", "line": 99}],
        }).to_v1()
        merged = CORR.correlate_findings([local, mobsf_other], promote_confidence=False, log_summary=False)
        self.assertEqual(len(merged), 1)
        surviving = merged[0]
        self.assertEqual(surviving["severity"], "low")
        self.assertEqual(surviving["confidence"], "potential")
        self.assertEqual(surviving["location"], "sources/com/example/Right.java:25")
        loc_files = {loc.get("file") for loc in surviving.get("locations", [])}
        self.assertNotIn("com/example/Wrong.java", loc_files)

    def test_score_matches_unpromoted_correlation_confidence_policy(self):
        st_potential = self._static_finding(
            "WEB-SSL-ERROR",
            "sources/com/example/Portal.java",
            "com.example.Portal",
            "onReceivedSslError",
            confidence="potential",
            severity="critical",
        )
        dyn_confirmed = self._dynamic_finding(
            "DYN-WEB-SSL",
            caller_cls="com.example.Portal",
            caller_method="onReceivedSslError",
            confidence="confirmed",
            severity="critical",
        )
        # Linking static+dynamic without arbitration must not elevate static potential
        # into the confident bucket for scoring or clamps.
        correlated = CORR.correlate_findings([st_potential, dyn_confirmed], promote_confidence=False, log_summary=False)
        self.assertEqual(correlated[0]["confidence"], "potential")
        score_raw, rating_raw = R._score([st_potential, dyn_confirmed])
        score_corr, rating_corr = R._score(correlated)
        self.assertEqual((score_raw, rating_raw), (score_corr, rating_corr))
        self.assertNotEqual(rating_raw, "poor")

    def test_conflicting_control_claims_flagged_needs_review(self):
        no_pin = SC.from_static({
            "rule_id": "MANIFEST-NO-PINNING",
            "title": "No TLS certificate pinning configured",
            "severity": "medium",
            "masvs": "MASVS-NETWORK-2",
            "confidence": "potential",
            "evidence": "no pin-set in network_security_config",
            "location": "AndroidManifest.xml",
        }).to_v1()
        pin_dyn = self._dynamic_finding(
            "DYN-SSL-PINNING-ACTIVE",
            caller_cls="com.example.ApiClient",
            caller_method="connect",
            severity="info",
            evidence="OkHttp CertificatePinner active",
        )
        no_flag_sec = SC.from_static({
            "rule_id": "MANIFEST-FLAG-SECURE",
            "title": "FLAG_SECURE not set",
            "severity": "medium",
            "masvs": "MASVS-PLATFORM-3",
            "confidence": "potential",
            "evidence": "no FLAG_SECURE in decompiled sources",
            "location": "AndroidManifest.xml",
        }).to_v1()
        flag_sec_dyn = self._dynamic_finding(
            "DYN-PLAT-SCREEN-CAPTURE",
            caller_cls="com.example.MainActivity",
            caller_method="onCreate",
            severity="info",
            evidence="Window.setFlags(FLAG_SECURE=True)",
        )
        out = CORR.correlate_findings(
            [no_pin, pin_dyn, no_flag_sec, flag_sec_dyn],
            promote_confidence=False,
            log_summary=False,
        )
        self.assertEqual(len(out), 4)
        for f in out:
            self.assertTrue(f.get("needs_review"))
            self.assertEqual(f["correlation"]["state"], "conflicting")
            self.assertTrue(f["correlation"]["needs_review"])

        # Contradictory observations on the same canonical rule also trigger needs_review.
        st_crypto = self._static_finding(
            "CRYPTO-NOIV",
            "sources/com/example/CryptoMgr.java",
            "com.example.CryptoMgr",
            "initCipher",
            confidence="likely",
        )
        obs = [
            {"rule_id": "CRYPTO-NOIV", "observation": "corroborated", "evidence": "no IV"},
            {"rule_id": "CRYPTO-NOIV", "observation": "refuted_by_observation", "evidence": "random IV"},
        ]
        out_obs = CORR.correlate_findings([st_crypto], observations=obs, log_summary=False)
        self.assertTrue(out_obs[0].get("needs_review"))
        self.assertEqual(out_obs[0]["correlation"]["state"], "conflicting")

    def test_correlation_disabled_via_config_skips_joining_and_conflict_flags(self):
        cfg = C.Config({"report": {"correlation": False}})
        no_pin = SC.from_static({
            "rule_id": "MANIFEST-NO-PINNING",
            "title": "No TLS pinning",
            "severity": "medium",
            "masvs": "MASVS-NETWORK-2",
            "confidence": "potential",
            "evidence": "none",
            "location": "AndroidManifest.xml",
        }).to_v1()
        pin_dyn = self._dynamic_finding("DYN-SSL-PINNING-ACTIVE", severity="info")
        out = CORR.correlate_findings([no_pin, pin_dyn], cfg=cfg, log_summary=False)
        self.assertEqual(len(out), 2)
        self.assertFalse(any(f.get("needs_review") for f in out))


class TestCorrelationReportRendering(unittest.TestCase):
    """End-to-end load_findings + render_app checks across all output formats."""

    def setUp(self):
        self.old_config = copy.deepcopy(dict(C.CONFIG))
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work_dir = self.root / "work"
        self.reports_dir = self.root / "reports"
        self.work_dir.mkdir(parents=True)
        self.reports_dir.mkdir(parents=True)
        self._env_patch = mock.patch.dict(os.environ, {
            "SECAUDIT_WORK_DIR": str(self.work_dir),
            "SECAUDIT_REPORTS_DIR": str(self.reports_dir),
        })
        self._env_patch.start()
        C.CONFIG = C.Config({**self.old_config, "report": {**self.old_config.get("report", {}), "correlation": True}})

    def tearDown(self):
        self._env_patch.stop()
        C.CONFIG = C.Config(self.old_config)
        self.td.cleanup()

    def _build_fixture_workdir(self, token_secret: str) -> tuple[Path, str]:
        slug = "com.example.correlator"
        apk = self.root / "app.apk"
        apk.write_bytes(b"PK\x03\x04fakeapk")
        wdir = self.work_dir / slug
        (wdir / "dynamic").mkdir(parents=True)
        (wdir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
        C.write_json(wdir / "inventory.json", {
            "package": slug,
            "schema_version": SC.SCHEMA_VERSION,
            "badging": {"lines": {"package": [f"name='{slug}' versionName='1.0'"]}},
        })
        C.write_json(wdir / "static.json", {
            "schema_version": SC.SCHEMA_VERSION,
            "findings": [
                {
                    "rule_id": "WEB-SSL-ERROR",
                    "title": "WebView proceeds through TLS errors",
                    "severity": "critical",
                    "masvs": "MASVS-NETWORK-2",
                    "confidence": "likely",
                    "evidence": "1 occurrence",
                    "location": "com/example/PortalClient.java:82",
                    "snippet": f'String k = "{token_secret}"; handler.proceed();',
                    "locations": [{
                        "file": "com/example/PortalClient.java",
                        "line": 82,
                        "cls": "com.example.PortalClient",
                        "smali_class": "Lcom/example/PortalClient;",
                        "method": "onReceivedSslError",
                    }],
                },
                {
                    "rule_id": "MANIFEST-FLAG-SECURE",
                    "title": "FLAG_SECURE not set",
                    "severity": "medium",
                    "masvs": "MASVS-PLATFORM-3",
                    "confidence": "likely",
                    "evidence": "no FLAG_SECURE in decompiled sources",
                    "location": "AndroidManifest.xml",
                },
            ],
        })
        C.write_json(wdir / "dynamic" / "findings.json", {
            "schema_version": SC.SCHEMA_VERSION,
            "findings": [
                {
                    "rule_id": "DYN-WEB-SSL",
                    "title": "WebView SslErrorHandler.proceed() called at runtime",
                    "severity": "critical",
                    "masvs": "MASVS-NETWORK-2",
                    "confidence": "confirmed",
                    "evidence": "SslErrorHandler.proceed() invoked",
                    "location": "runtime",
                    "caller_cls": "com.example.PortalClient",
                    "caller_method": "onReceivedSslError",
                },
                {
                    "rule_id": "DYN-PLAT-SCREEN-CAPTURE",
                    "title": "Window FLAG_SECURE enabled at runtime",
                    "severity": "info",
                    "masvs": "MASVS-PLATFORM-3",
                    "confidence": "confirmed",
                    "evidence": "Window.setFlags(FLAG_SECURE=True)",
                    "location": "runtime",
                    "caller_cls": "com.example.MainActivity",
                    "caller_method": "onCreate",
                },
            ],
        })
        # Deliberately omit observations.json here so we verify linking without
        # arbitration leaves confidence unpromoted ("likely"), while still rendering provenance.
        return apk, slug

    def test_provenance_badges_needs_review_redaction_and_all_formats(self):
        secret = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
        apk, slug = self._build_fixture_workdir(secret)

        loaded = R.load_findings(slug)
        ssl_f = next(f for f in loaded if f["rule_id"] == "WEB-SSL-ERROR")
        self.assertEqual(set(ssl_f["sources"]), {"static", "dynamic"})
        # Confidence must NOT be promoted by merging alone without arbitration observation.
        self.assertEqual(ssl_f["confidence"], "likely")
        self.assertEqual(ssl_f["correlation"]["state"], "linked")

        flag_f = next(f for f in loaded if f["rule_id"] == "MANIFEST-FLAG-SECURE")
        self.assertTrue(flag_f.get("needs_review"))
        self.assertEqual(flag_f["correlation"]["state"], "conflicting")

        md_text = R.render_app(apk, fmt="markdown").path.read_text(encoding="utf-8")
        self.assertIn("📄 static + ⚡ dynamic (source: static+dynamic)", md_text)
        self.assertIn("**Correlation:** Linked static+dynamic evidence via exact_method", md_text)
        self.assertIn("Needs review (correlation conflict/ambiguous/unattributed evidence)", md_text)
        self.assertIn("**Review Status:** `needs_review`", md_text)
        self.assertNotIn(secret, md_text)
        self.assertIn("ghp_[REDACTED]", md_text)

        html_text = R.render_app(apk, fmt="html").path.read_text(encoding="utf-8")
        self.assertIn("📄 static + ⚡ dynamic (source: static+dynamic)", html_text)
        self.assertIn("needs_review", html_text)
        self.assertNotIn(secret, html_text)

        json_doc = json.loads(R.render_app(apk, fmt="json").path.read_text(encoding="utf-8"))
        ssl_json = next(f for f in json_doc["findings"] if f["rule_id"] == "WEB-SSL-ERROR")
        self.assertEqual(set(ssl_json["sources"]), {"static", "dynamic"})
        self.assertEqual(ssl_json["correlation"]["state"], "linked")
        self.assertIn("runtime_join_key", ssl_json)
        self.assertNotIn(secret, json.dumps(json_doc))

        sarif_doc = json.loads(R.render_app(apk, fmt="sarif").path.read_text(encoding="utf-8"))
        sarif_schema = json.loads((AUDIT_DIR / "schemas" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
        jsonschema.validate(sarif_doc, sarif_schema)
        results = sarif_doc["runs"][0]["results"]
        ssl_res = next(r for r in results if r["ruleId"] == "WEB-SSL-ERROR")
        self.assertEqual(set(ssl_res["properties"]["sources"]), {"static", "dynamic"})
        self.assertEqual(ssl_res["properties"]["correlation"]["state"], "linked")
        self.assertIn("runtimeJoinKey", ssl_res["properties"])
        flag_res = next(r for r in results if r["ruleId"] == "MANIFEST-FLAG-SECURE")
        self.assertTrue(flag_res["properties"]["needsReview"])
        self.assertNotIn(secret, json.dumps(sarif_doc))

    def _build_unattributed_duplicate_workdir(self, slug: str) -> tuple[Path, str]:
        apk = self.root / f"{slug}.apk"
        apk.write_bytes(b"PK\x03\x04fakeapk")
        wdir = self.work_dir / slug
        (wdir / "dynamic").mkdir(parents=True)
        (wdir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
        C.write_json(wdir / "inventory.json", {
            "package": slug,
            "schema_version": SC.SCHEMA_VERSION,
            "badging": {"lines": {"package": [f"name='{slug}' versionName='1.0'"]}},
        })
        findings = [
            {
                "rule_id": "CRYPTO-ECB",
                "title": "Cipher operates in ECB mode",
                "severity": "medium",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": "1 occurrence",
                "location": f"sources/com/example/{name}.java:25",
                "snippet": 'Cipher.getInstance("AES/ECB/PKCS5Padding")',
                "locations": [{
                    "file": f"sources/com/example/{name}.java",
                    "line": 25,
                    "cls": f"com.example.{name}",
                    "smali_class": f"Lcom/example/{name};",
                    "method": "run",
                }],
            }
            for name in ("Alpha", "Beta")
        ]
        C.write_json(wdir / "static.json", {"schema_version": SC.SCHEMA_VERSION, "findings": findings})
        C.write_json(wdir / "mobsf.json", {
            "schema_version": SC.SCHEMA_VERSION,
            "findings": [{
                "rule_id": "MOBSF-android_aes_ecb",
                "title": "AES ECB",
                "severity": "medium",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "likely",
                "evidence": "AES ECB usage reported with no file attribution",
                "location": "",
                "source": "mobsf",
            }],
        })
        return apk, slug

    def test_unattributed_duplicate_review_state_survives_into_the_report(self):
        slug = "com.example.correlator.unattributed"
        apk, wslug = self._build_unattributed_duplicate_workdir(slug)

        loaded = R.load_findings(wslug)
        self.assertEqual(len(loaded), 3)
        dup = next(f for f in loaded if CORR.sources_of(f) == {"mobsf"})
        self.assertTrue(dup.get("needs_review"))
        self.assertEqual(dup["correlation"]["state"], "ambiguous")
        self.assertEqual(len(dup["correlation"]["candidate_ids"]), 2)

        md_text = R.render_app(apk, fmt="markdown").path.read_text(encoding="utf-8")
        # The summary row reflects the ambiguity across all parties of the join.
        self.assertIn("| Needs review (correlation conflict/ambiguous/unattributed evidence) | 3 |", md_text)
        self.assertIn("**Review Status:** `needs_review`", md_text)

        json_doc = json.loads(R.render_app(apk, fmt="json").path.read_text(encoding="utf-8"))
        self.assertEqual(len(json_doc["findings"]), 3)
        dup_json = next(f for f in json_doc["findings"] if f.get("source") == "mobsf")
        self.assertTrue(dup_json["needs_review"])
        self.assertEqual(dup_json["correlation"]["state"], "ambiguous")
        self.assertEqual(len(dup_json["correlation"]["candidate_ids"]), 2)

    def test_finding_id_scoped_suppression_does_not_leak_across_engine_merge(self):
        """A v2 finding_id-scoped baseline suppression stays isolated to that engine instance."""
        slug = "com.example.correlator.fidiso"
        apk = self.root / f"{slug}.apk"
        apk.write_bytes(b"PK\x03\x04fakeapk")
        wdir = self.work_dir / slug
        (wdir / "dynamic").mkdir(parents=True)
        (wdir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
        C.write_json(wdir / "inventory.json", {
            "package": slug,
            "schema_version": SC.SCHEMA_VERSION,
            "badging": {"lines": {"package": [f"name='{slug}' versionName='1.0'"]}},
        })
        static_raw = {
            "rule_id": "CRYPTO-ECB",
            "title": "Cipher operates in ECB mode",
            "severity": "medium",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "AES/ECB",
            "location": "sources/com/example/Crypto.java:10",
            "snippet": 'Cipher.getInstance("AES/ECB/PKCS5Padding")',
        }
        mobsf_raw = {
            "rule_id": "MOBSF-android_aes_ecb",
            "title": "AES ECB",
            "severity": "medium",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "AES/ECB",
            "location": "sources/com/example/Crypto.java:10",
            "source": "mobsf",
        }
        C.write_json(wdir / "static.json", {"schema_version": SC.SCHEMA_VERSION, "findings": [static_raw]})
        C.write_json(wdir / "mobsf.json", {"schema_version": SC.SCHEMA_VERSION, "findings": [mobsf_raw]})

        mobsf_adapted = SC.from_mobsf(mobsf_raw).to_v1()
        static_adapted = SC.from_static(static_raw).to_v1()
        self.assertNotEqual(mobsf_adapted["finding_id"], static_adapted["finding_id"])

        baseline_path = self.root / "baseline.fid.json"
        baseline_path.write_text(json.dumps({
            "version": 2,
            "suppressions": [{
                "rule_id": "MOBSF-android_aes_ecb",
                "finding_id": mobsf_adapted["finding_id"],
                "scope_type": "finding_id",
                "package": slug,
                "reason": "mobsf instance accepted only",
            }],
        }), encoding="utf-8")

        cfg = C.Config({
            "paths": {"work": str(self.work_dir), "reports": str(self.reports_dir)},
        })
        with mock.patch.object(C, "baseline_path", return_value=baseline_path):
            loaded = R.load_findings(slug, cfg=cfg)
            self.assertEqual(len(loaded), 2)
            sup_items = [f for f in loaded if f.get("suppressed")]
            act_items = [f for f in loaded if not f.get("suppressed")]
            self.assertEqual(len(sup_items), 1)
            self.assertEqual(len(act_items), 1)
            self.assertEqual(sup_items[0]["finding_id"], mobsf_adapted["finding_id"])
            self.assertEqual(act_items[0]["finding_id"], static_adapted["finding_id"])

            # Direct correlate_findings in both engine orders keeps the static instance active.
            for order in ([dict(mobsf_adapted), dict(static_adapted)], [dict(static_adapted), dict(mobsf_adapted)]):
                R.apply_baseline(order, package=slug, cfg=cfg)
                corr_out = CORR.correlate_findings(order, cfg=cfg, log_summary=False)
                self.assertEqual(len(corr_out), 2)
                self.assertEqual(sum(1 for x in corr_out if x.get("suppressed")), 1)
                self.assertEqual(
                    next(x for x in corr_out if not x.get("suppressed"))["finding_id"],
                    static_adapted["finding_id"],
                )

            # Direct merge_into(dst, src) defense-in-depth must not leak finding_id suppression onto distinct peer.
            dst = dict(static_adapted)
            src = dict(mobsf_adapted)
            R.apply_baseline([src], package=slug, cfg=cfg)
            CORR.merge_into(dst, src, cfg=cfg)
            self.assertFalse(dst.get("suppressed", False))

            # Report renders active static finding in section 4 / score and MobSF instance in section 6.
            md_text = R.render_app(apk, cfg=cfg, fmt="markdown").path.read_text(encoding="utf-8")
            self.assertIn("mobsf instance accepted only", md_text)
            json_doc = json.loads(R.render_app(apk, cfg=cfg, fmt="json").path.read_text(encoding="utf-8"))
            json_findings = json_doc.get("findings") or []
            json_suppressed = json_doc.get("suppressed") or []
            self.assertEqual(len(json_findings), 1)
            self.assertEqual(len(json_suppressed), 1)
            self.assertEqual(json_findings[0]["finding_id"], static_adapted["finding_id"])
            self.assertEqual(json_suppressed[0]["finding_id"], mobsf_adapted["finding_id"])
            self.assertLess(json_doc["metadata"]["score"], 100)

    def test_mitm_endpoint_host_corroboration_and_pinning_conflict(self):
        mitm_clear = {
            "rule_id": "MITM-CLEARTEXT-TRAFFIC",
            "title": "Cleartext HTTP traffic observed",
            "engine": "mitmproxy",
            "confidence": "confirmed",
            "severity": "medium",
            "masvs": "MASVS-NETWORK-1",
            "location": "http://api.demo.invalid/v1/login",
            "evidence": "http://api.demo.invalid/v1/login",
            "extra": {"host": "api.demo.invalid"},
        }
        static_clear = {
            "rule_id": "NET-CLEARTEXT",
            "title": "Cleartext HTTP endpoint in code",
            "engine": "static",
            "confidence": "likely",
            "severity": "medium",
            "masvs": "MASVS-NETWORK-1",
            "location": "Net.java:18",
            "evidence": "Seen at (https://other.invalid) and http://api.demo.invalid/v1/login",
        }
        mitm_tls = {
            "rule_id": "MITM-DEPRECATED-TLS",
            "title": "Deprecated TLS protocol observed",
            "engine": "mitmproxy",
            "confidence": "likely",
            "severity": "high",
            "masvs": "MASVS-NETWORK-1",
            "location": "tls://legacy.demo.invalid:443",
            "evidence": "TLSv1.1 negotiated with legacy.demo.invalid",
            "extra": {"host": "legacy.demo.invalid"},
        }
        static_tls = {
            "rule_id": "NET-TLS-VERSION",
            "title": "Deprecated TLS version configured",
            "engine": "static",
            "confidence": "potential",
            "severity": "high",
            "masvs": "MASVS-NETWORK-1",
            "location": "TlsSocket.java:42",
            "evidence": "Deprecated TLS",
            "locations": [{"file": "TlsSocket.java:42", "snippet": "endpoint=(https://legacy.demo.invalid/api),"}],
        }
        mitm_handshake = {
            "rule_id": "MITM-TLS-HANDSHAKE-ERROR",
            "title": "TLS proxy handshake rejected",
            "engine": "mitmproxy",
            "confidence": "likely",
            "severity": "info",
            "masvs": "MASVS-NETWORK-2",
            "location": "https://pinned.demo.invalid",
            "evidence": "Client rejected proxy certificate (pinning suspected)",
        }
        static_weak_trust = {
            "rule_id": "NET-TRUST-ALL",
            "title": "Permissive X509TrustManager",
            "engine": "static",
            "confidence": "likely",
            "severity": "high",
            "masvs": "MASVS-NETWORK-2",
            "location": "TrustAll.java:12",
            "evidence": "X509TrustManager checkServerTrusted empty",
        }

        out = CORR.correlate_findings(
            [mitm_clear, static_clear, mitm_tls, static_tls, mitm_handshake, static_weak_trust],
            log_summary=False,
        )
        by_rule = {f["rule_id"]: f for f in out}

        self.assertIn("MITM-CLEARTEXT-TRAFFIC", by_rule)
        self.assertIn("NET-CLEARTEXT", by_rule)
        self.assertEqual(by_rule["MITM-CLEARTEXT-TRAFFIC"]["correlation"]["match_tier"], "endpoint_host")
        self.assertEqual(by_rule["MITM-CLEARTEXT-TRAFFIC"]["correlation"]["join_key"], "api.demo.invalid")
        self.assertIn("NET-CLEARTEXT", by_rule["MITM-CLEARTEXT-TRAFFIC"]["correlation"]["linked_findings"])

        self.assertEqual(by_rule["MITM-DEPRECATED-TLS"]["correlation"]["match_tier"], "endpoint_host")
        self.assertEqual(by_rule["MITM-DEPRECATED-TLS"]["correlation"]["join_key"], "legacy.demo.invalid")
        self.assertEqual(by_rule["MITM-DEPRECATED-TLS"]["confidence"], "likely")

        self.assertTrue(by_rule["MITM-TLS-HANDSHAKE-ERROR"]["correlation"]["needs_review"])
        self.assertTrue(by_rule["NET-TRUST-ALL"]["correlation"]["needs_review"])

        # All correlated items including match_tier="endpoint_host" must validate against finding-v1.schema.json.
        for item in out:
            self.assertEqual(SC.validate_finding(SC.Finding.from_v1(item)), [])

        # Scalar string extra["urls"] and trailing punctuation stripping in _extract_endpoint_hosts().
        scalar_hosts = CORR._extract_endpoint_hosts({
            "location": "Foo.java:1",
            "evidence": "(https://paren.demo.invalid/v1),",
            "extra": {"urls": "http://scalar.demo.invalid/check"},
        })
        self.assertEqual(scalar_hosts, {"paren.demo.invalid", "scalar.demo.invalid"})

    def test_merge_into_preserves_code_flows_evidence_and_extra(self):
        secret_dyn = "sk_live_" + "99887766554433221100aabb"
        dst = {
            "rule_id": "PRIV-DEVICE-ID",
            "title": "Device ID accessed",
            "severity": "high",
            "confidence": "likely",
            "evidence": "TelephonyManager.getDeviceId() in Ids.java",
            "snippet": "tm.getDeviceId()",
            "location": "sources/com/example/collect/Ids.java:12",
            "source": "static",
            "sources": ["static"],
            "code_flows": [{"file": "sources/com/example/collect/Ids.java", "line": 12}],
            "extra": {"origin": "app", "shared_detail": "static-view"},
        }
        src = {
            "rule_id": "DYN-PRIV-DEVICE-ID",
            "title": "Device ID read at runtime",
            "severity": "high",
            "confidence": "likely",
            "evidence": f"Runtime hook captured token {secret_dyn}",
            "snippet": "hook.getDeviceId() -> net",
            "location": "runtime",
            "source": "dynamic",
            "sources": ["dynamic"],
            "code_flows": [
                {"file": "sources/com/example/collect/Ids.java", "line": 12},
                {"file": "sources/com/example/net/Upload.java", "line": 48},
            ],
            "runtime_join_key": {"class_name": "com.example.collect.Ids", "method": "readId"},
            "extra": {"shared_detail": "runtime-view", "hook_name": "privacy_hooks"},
        }
        CORR.merge_into(dst, src, promote_confidence=False)
        self.assertEqual(dst["confidence"], "likely")
        self.assertEqual(len(dst["code_flows"]), 2)
        self.assertEqual(dst["code_flows"][1]["file"], "sources/com/example/net/Upload.java")
        self.assertIn("merged_evidence", dst)
        self.assertEqual(dst["merged_evidence"][0]["engine"], "dynamic")
        self.assertNotIn(secret_dyn, json.dumps(dst))
        self.assertEqual(dst["extra"]["shared_detail"], "static-view")
        self.assertEqual(dst["extra"]["shared_detail__dynamic"], "runtime-view")
        self.assertEqual(dst["extra"]["hook_name"], "privacy_hooks")
        self.assertEqual(dst["runtime_join_key"]["class_name"], "com.example.collect.Ids")

    def test_flowdroid_corroborates_static_without_confidence_promotion(self):
        from lib import flowdroid_plugin as FP

        flowspec = C.read_json(AUDIT_DIR / "data" / "flowspec.json")
        payload = {
            "results": [
                {
                    "source": {"definition": "android.telephony.TelephonyManager: java.lang.String getDeviceId()"},
                    "sink": {"definition": "java.net.URL: java.net.URLConnection openConnection()"},
                    "path": [
                        {
                            "file": "sources/com/example/collect/Ids.java",
                            "class": "com.example.collect.Ids",
                            "method": "fetchDeviceId",
                            "line": 12,
                        },
                        {
                            "file": "sources/com/example/net/Upload.java",
                            "class": "com.example.net.Upload",
                            "method": "send",
                            "line": 44,
                        },
                    ],
                }
            ]
        }
        fd_findings, _ = FP.parse_flowdroid_output(payload, flowspec)
        self.assertEqual(len(fd_findings), 1)
        flow_raw = fd_findings[0]
        static_raw = {
            "rule_id": "PRIV-DEVICE-ID",
            "title": "Permanent device identifier accessed",
            "severity": "high",
            "masvs": "MASVS-PRIVACY-1",
            "confidence": "likely",
            "evidence": "getDeviceId called",
            "location": "sources/com/example/collect/Ids.java:12",
            "cls": "com.example.collect.Ids",
            "method": "fetchDeviceId",
            "source": "static",
            "sources": ["static"],
        }

        schema = json.loads((AUDIT_DIR / "schemas" / "finding-v1.schema.json").read_text(encoding="utf-8"))
        for ordered in ([static_raw, flow_raw], [flow_raw, static_raw]):
            merged = CORR.correlate_findings(ordered, promote_confidence=False, log_summary=False)
            self.assertEqual(len(merged), 1)
            merged_f = merged[0]
            self.assertEqual(merged_f["rule_id"], "PRIV-DEVICE-ID")
            self.assertEqual(merged_f["confidence"], "likely")
            self.assertEqual(sorted(merged_f["sources"]), ["flowdroid", "static"])
            self.assertIn("FLOW-DEVICE-ID-NETWORK", merged_f.get("also_reported_as") or [])
            self.assertEqual(len(merged_f.get("code_flows") or []), 2)

            R.apply_taint_corroboration(merged)
            self.assertEqual(merged_f["confidence"], "likely")
            self.assertEqual(merged_f["corroboration"]["state"], "taint_corroborated")
            self.assertEqual(merged_f["corroboration"]["rule_id"], "FLOW-DEVICE-ID-NETWORK")

            f_obj = SC.Finding.from_v1(merged_f)
            v2 = f_obj.to_v2()
            jsonschema.validate(v2, schema)
            rt_v1 = SC.Finding.from_v2(v2).to_v1()
            self.assertEqual(rt_v1["corroboration"]["state"], "taint_corroborated")
            self.assertEqual(len(rt_v1["code_flows"]), 2)

            md = R.render_markdown(merged)
            self.assertIn("**Corroboration:** Taint flow corroborated via flowdroid", md)
            sarif = json.loads(R.render_sarif(merged, context={"pkg": "com.example"}))
            res0 = sarif["runs"][0]["results"][0]
            self.assertEqual(len(res0["codeFlows"][0]["threadFlows"][0]["locations"]), 2)
            self.assertEqual(res0["properties"]["corroboration"]["state"], "taint_corroborated")

    def test_apply_taint_corroboration_fallback_skips_already_folded_findings(self):
        folded_primary = {
            "rule_id": "PRIV-DEVICE-ID",
            "canonical_rule_id": "PRIV-DEVICE-ID",
            "title": "Device ID",
            "severity": "high",
            "confidence": "likely",
            "evidence": "static regex evidence on MethodA",
            "location": "sources/com/example/App.java:10",
            "cls": "com.example.App",
            "method": "methodA",
            "source": "static+flowdroid",
            "sources": ["static", "flowdroid"],
            "source_records": [{"engine": "flowdroid", "rule_id": "FLOW-DEVICE-ID-NETWORK"}],
            "merged_evidence": [{"engine": "flowdroid", "rule_id": "FLOW-DEVICE-ID-NETWORK", "evidence": "FlowDroid path A", "location": "SinkA.java:20"}],
            "code_flows": [{"file": "SinkA.java", "line": 20}],
        }
        other_static = {
            "rule_id": "PRIV-DEVICE-ID",
            "canonical_rule_id": "PRIV-DEVICE-ID",
            "title": "Device ID",
            "severity": "high",
            "confidence": "likely",
            "evidence": "static regex evidence on MethodB",
            "location": "sources/com/example/App.java:50",
            "cls": "com.example.App",
            "method": "methodB",
            "source": "static",
            "sources": ["static"],
        }
        R.apply_taint_corroboration([folded_primary, other_static])
        self.assertIn("corroboration", folded_primary)
        self.assertNotIn("corroboration", other_static)

    def test_contextless_flowdroid_folding_is_order_independent(self):
        def _mk_pair():
            local_1 = {
                "rule_id": "PRIV-DEVICE-ID",
                "title": "Device ID",
                "severity": "high",
                "confidence": "likely",
                "evidence": "getDeviceId in A",
                "location": "sources/com/example/A.java:10",
                "cls": "com.example.A",
                "method": "m1",
                "source": "static",
                "sources": ["static"],
            }
            local_2 = {
                "rule_id": "PRIV-DEVICE-ID",
                "title": "Device ID",
                "severity": "high",
                "confidence": "likely",
                "evidence": "getDeviceId in B",
                "location": "sources/com/example/B.java:20",
                "cls": "com.example.B",
                "method": "m2",
                "source": "static",
                "sources": ["static"],
            }
            fd = {
                "rule_id": "FLOW-DEVICE-ID-NETWORK",
                "canonical_rule_id": "PRIV-DEVICE-ID",
                "title": "FlowDroid device ID leak",
                "severity": "high",
                "confidence": "potential",
                "evidence": "FlowDroid path",
                "location": "",
                "source": "flowdroid",
                "sources": ["flowdroid"],
                "code_flows": [{"statement": "taint"}],
            }
            return local_1, local_2, fd

        # Two local findings + one contextless FlowDroid finding: stay unmerged regardless of order
        for order_idx in ((0, 1, 2), (0, 2, 1), (2, 0, 1)):
            items = _mk_pair()
            ordered = [dict(items[i]) for i in order_idx]
            res = CORR.correlate_findings(ordered, promote_confidence=False, log_summary=False)
            self.assertEqual(len(res), 3, f"order {order_idx} unexpectedly folded ambiguous flowdroid")
            self.assertEqual(sum(1 for f in res if f.get("source") == "flowdroid"), 1)

        # Single local finding + one contextless FlowDroid finding: fold in either order
        for single_order in ((0, 2), (2, 0)):
            items = _mk_pair()
            ordered = [dict(items[i]) for i in single_order]
            res = CORR.correlate_findings(ordered, promote_confidence=False, log_summary=False)
            self.assertEqual(len(res), 1)
            self.assertEqual(sorted(res[0]["sources"]), ["flowdroid", "static"])

    def test_merge_into_handles_malformed_cvss_safely(self):
        def _base(cvss_val):
            return {
                "rule_id": "SCA-CVE",
                "title": "Dependency vulnerability",
                "severity": "high",
                "confidence": "likely",
                "source": "sca",
                "sources": ["sca"],
                "location": "build.gradle",
                "cvss": cvss_val,
            }

        for bad in ("N/A", "", True, float("nan"), float("inf"), -1.0, 11.5, {}):
            with self.subTest(direction="dst_valid_src_invalid", bad=bad):
                dst = _base(7.5)
                CORR.merge_into(dst, _base(bad))
                self.assertEqual(dst["cvss"], 7.5)

            with self.subTest(direction="dst_zero_src_invalid", bad=bad):
                dst = _base(0.0)
                CORR.merge_into(dst, _base(bad))
                self.assertEqual(dst["cvss"], 0.0)

            with self.subTest(direction="dst_invalid_src_valid", bad=bad):
                dst = _base(bad)
                CORR.merge_into(dst, _base("9.8"))
                self.assertEqual(dst["cvss"], 9.8)

        dst_num = _base(5.0)
        CORR.merge_into(dst_num, _base("9.8"))
        self.assertEqual(dst_num["cvss"], 9.8)

        dst_keep = _base(7.5)
        CORR.merge_into(dst_keep, _base(3.0))
        self.assertEqual(dst_keep["cvss"], 7.5)


if __name__ == "__main__":
    unittest.main()
