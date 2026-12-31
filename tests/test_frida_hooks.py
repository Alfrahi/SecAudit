"""Frida hook scripts: privacy/storage/ssl surfaces, install and `this`-capture contracts, script error surfacing, and the JS call-argument parser shared by the surface-coverage test."""

import json
import os
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
from lib import common as C
from lib import dynamic as D
from lib import report as R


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
        saved_cfg = C.CONFIG
        try:
            with mock.patch.dict(os.environ, {}, clear=True):
                C.CONFIG = {"frida": {"hooks": ["01_crypto"]}}
                js, loaded = D.load_scripts(["01_crypto", "10_privacy"])
        finally:
            # Restore the process-global config: this test used to leak the
            # stripped dict into every module loaded after this one.
            C.CONFIG = saved_cfg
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
                    "Cipher.init.overload('int', 'java.security.cert.Certificate')",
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
        self.assertIn(
            "in: 'len ' + (input && input.length !== undefined ? input.length : -1),",
            flat,
        )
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


class TestBoundedEventCollection(unittest.TestCase):
    """A session's raw event list is capped, and a capped session says so.

    The collector is appended from Frida's message callback, so a chatty app
    (busy logging / polling hooks) could otherwise grow it without bound and
    serialise the whole thing into events.json.  The cap is per hook family as
    well as total, and every drop is counted so the report can state that the
    retained sample was truncated instead of reading as a clean session.
    """

    def test_total_cap_stops_unbounded_growth(self):
        events: list[dict] = []
        counters: dict = {}
        for i in range(50):
            D.append_event(events, {"hook": "logs", "ts": i, "data": {}},
                           counters=counters, caps=(20, 100))
        self.assertEqual(len(events), 20)
        self.assertEqual(counters["dropped"], 30)
        self.assertEqual(counters["by_hook"], {"logs": 30})

    def test_one_noisy_hook_cannot_starve_the_others(self):
        events: list[dict] = []
        counters: dict = {}
        for i in range(40):
            D.append_event(events, {"hook": "logs", "ts": i}, counters=counters, caps=(100, 10))
        for i in range(5):
            D.append_event(events, {"hook": "crypto", "ts": i}, counters=counters, caps=(100, 10))
        self.assertEqual(sum(1 for e in events if e["hook"] == "logs"), 10)
        self.assertEqual(sum(1 for e in events if e["hook"] == "crypto"), 5)
        self.assertEqual(counters["dropped"], 30)
        self.assertEqual(counters["by_hook"], {"logs": 30})

    def test_events_are_dropped_in_callback_order_not_randomly(self):
        # Retention is "first N per family": the earliest events (the launch
        # window, where the interesting crypto/storage calls happen) survive.
        events: list[dict] = []
        for i in range(10):
            D.append_event(events, {"hook": "ssl", "ts": i}, caps=(5, 5))
        self.assertEqual([e["ts"] for e in events], [0, 1, 2, 3, 4])

    def test_caps_are_opt_in_and_uncapped_appends_are_unchanged(self):
        events: list[dict] = []
        for i in range(2000):
            self.assertTrue(D.append_event(events, {"hook": "logs", "ts": i}))
        self.assertEqual(len(events), 2000)

    def test_defaults_cover_a_real_session(self):
        total, per_hook = D.event_caps({"dynamic": {}})
        self.assertEqual((total, per_hook), (D.DEFAULT_MAX_EVENTS, D.DEFAULT_MAX_EVENTS_PER_HOOK))
        self.assertLessEqual(per_hook, total)

    def test_config_values_are_validated_and_bounded(self):
        self.assertEqual(D.event_caps({"dynamic": {"max_events": 7, "max_events_per_hook": 3}}),
                         (7, 3))
        # A per-hook cap above the total cap can never be reached; it is
        # clamped so the total cap remains the binding bound.
        self.assertEqual(D.event_caps({"dynamic": {"max_events": 5, "max_events_per_hook": 500}}),
                         (5, 5))
        # Garbage / non-positive values fall back to the defaults.
        self.assertEqual(D.event_caps({"dynamic": {"max_events": 0, "max_events_per_hook": -2}}),
                         (D.DEFAULT_MAX_EVENTS, D.DEFAULT_MAX_EVENTS_PER_HOOK))

    def test_caps_are_clamped_to_the_documented_ceiling(self):
        # validate_config's over-max warning says "will be capped at 1000000";
        # the runtime has to keep that promise.
        self.assertEqual(
            D.event_caps({"dynamic": {"max_events": 5_000_000}}),
            (D.EVENT_CAP_LIMIT, D.DEFAULT_MAX_EVENTS_PER_HOOK),
        )
        self.assertEqual(
            D.event_caps({"dynamic": {"max_events": 5_000_000,
                                      "max_events_per_hook": 2_000_000}}),
            (D.EVENT_CAP_LIMIT, D.EVENT_CAP_LIMIT),
        )
        self.assertEqual(D.EVENT_CAP_LIMIT, 1_000_000)

    def test_boolean_config_values_are_rejected_not_coerced(self):
        # ``"max_events": true`` must not become a cap of 1 event (int(True));
        # it is a type error in the config, so the default applies.
        self.assertEqual(D.event_caps({"dynamic": {"max_events": True,
                                                   "max_events_per_hook": True}}),
                         (D.DEFAULT_MAX_EVENTS, D.DEFAULT_MAX_EVENTS_PER_HOOK))

    def test_every_agent_script_in_the_android_driver_is_capped(self):
        """The main agent script is the noisiest channel - it must be bound.

        This is a structural pin over ``dynamic/run.py``: every ``_events_to``
        registration in the driver must pass the session's caps and counters.
        A new script registration that forgets them fails here instead of
        leaving one unbounded channel.
        """
        source = (ROOT / "audit" / "lib" / "dynamic" / "run.py").read_text(encoding="utf-8")
        call_sites = [m.start() for m in re.finditer(r"_events_to\(", source)]
        self.assertGreaterEqual(len(call_sites), 2, call_sites)
        for start in call_sites:
            depth = 0
            for idx in range(start, len(source)):
                if source[idx] == "(":
                    depth += 1
                elif source[idx] == ")":
                    depth -= 1
                    if depth == 0:
                        break
            call_text = source[start:idx]
            self.assertIn("caps=event_caps", call_text,
                          f"_events_to registration without caps: …{call_text}…")
            self.assertIn("counters=event_counters", call_text,
                          f"_events_to registration without counters: …{call_text}…")

    def test_events_to_applies_the_bounds_from_the_message_callback(self):
        events: list[dict] = []
        counters: dict = {}
        on_message = D._events_to(events, counters=counters, caps=(3, 3))
        for i in range(10):
            on_message({"type": "send", "payload": {"hook": "ssl", "ts": i}}, None)
        self.assertEqual(len(events), 3)
        self.assertEqual(counters["dropped"], 7)

    def test_lock_is_taken_for_append_and_bookkeeping(self):
        # Two writer threads must not lose a count or duplicate an entry.
        import threading

        events: list[dict] = []
        counters: dict = {}
        caps = (5000, 2500)

        def writer(base: int):
            for i in range(500):
                D.append_event(events, {"hook": "logs", "ts": base + i},
                               lock=threading.Lock(), counters=counters, caps=caps)

        threads = [threading.Thread(target=writer, args=(n * 1000,)) for n in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(len(events), 2000)
        self.assertEqual(counters["_kept"], 2000)
        self.assertEqual(counters["_kept_by_hook"]["logs"], 2000)
        # Nothing was dropped, so no per-hook drop accounting was created.
        self.assertEqual(counters.get("dropped", 0), 0)
        self.assertNotIn("by_hook", counters)

    def test_drop_summary_is_public_and_persistable(self):
        self.assertEqual(D.drop_summary({}), {})
        self.assertEqual(D.drop_summary({"dropped": 0, "by_hook": {"logs": 0}}), {})
        counters = {"dropped": 12, "_kept": 88, "by_hook": {"logs": 12}}
        summary = D.drop_summary(counters)
        self.assertEqual(summary, {"dropped_events": 12, "retained_events": 88,
                                   "dropped_by_hook": {"logs": 12}})
        # The internal bookkeeping keys never reach the report artefact.
        self.assertNotIn("_kept", summary)

    def test_drop_summary_tolerates_drops_without_a_family_breakdown(self):
        # Total-cap drops are attributed to whatever hook they came from, but a
        # caller may report a count with no per-hook detail: the summary must
        # still state the truncation rather than lose it.
        summary = D.drop_summary({"dropped": 3, "_kept": 7})
        self.assertEqual(summary, {"dropped_events": 3, "retained_events": 7})
        self.assertNotIn("dropped_by_hook", summary)

    def test_per_hook_cap_binds_without_counters(self):
        # A caller supplying caps but no counters must not silently skip the
        # per-hook bound: only the total cap works without bookkeeping unless
        # the family is counted from the list itself.
        events: list[dict] = []
        for i in range(10):
            D.append_event(events, {"hook": "logs", "ts": i}, caps=(100, 3))
        self.assertEqual(len(events), 3)
        for i in range(5):
            D.append_event(events, {"hook": "crypto", "ts": i}, caps=(100, 3))
        self.assertEqual([e["hook"] for e in events].count("crypto"), 3)

    def test_concurrent_writers_cannot_exceed_the_per_hook_cap(self):
        # The check and the append must be one step: interleaved deliveries of
        # the same hook family must not both pass the bound.
        import threading

        events: list[dict] = []
        counters: dict = {}
        barrier = threading.Barrier(8)
        caps = (10_000, 40)

        def writer(n: int):
            barrier.wait()
            for i in range(40):
                D.append_event(events, {"hook": "logs", "ts": n * 1000 + i},
                               counters=counters, caps=caps)

        threads = [threading.Thread(target=writer, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20)
        self.assertEqual(sum(1 for e in events if e["hook"] == "logs"), 40,
                         "a concurrent writer must not slip past the per-hook cap")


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

    def test_sqlite_shape_handles_if_not_exists_and_internal_tables(self):
        src = (ROOT / "audit" / "frida" / "12_sqlite.js").read_text(encoding="utf-8")
        self.assertIn("IF\\s+(?:NOT\\s+)?EXISTS", src)
        for tbl in ("room_master_table", "sqlite_master", "workspec"):
            self.assertIn(tbl, src)
        self.assertIn("isDdlOrMeta", src)


class TestFridaHookHardening(unittest.TestCase):
    """Node-harness regression tests for URL safety, __safe fallback, and Android hooks."""

    def _run_node(self, script: str, *args: str) -> dict:
        import shutil
        import subprocess

        node = shutil.which("node")
        if not node:
            self.skipTest("node runtime required for Frida JS harness")
        res = subprocess.run([node, "-e", script, *args], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"node failed:\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}")
        return json.loads(res.stdout)

    def test_util_url_safety_and_safe_fallback_parity(self):
        android_util = (ROOT / "audit" / "frida" / "_util.js").read_text(encoding="utf-8")
        ios_util = (ROOT / "audit" / "frida" / "ios" / "_util_ios.js").read_text(encoding="utf-8")
        runner = r"""
const vm = require('vm');
function loadUtil(src) {
  const ctx = {
    console, setTimeout, clearTimeout, send: () => {},
    Java: undefined, ObjC: undefined, Process: undefined,
    Interceptor: undefined, Module: undefined, Memory: undefined,
  };
  vm.createContext(ctx);
  vm.runInContext(src, ctx);
  return {
    strip: (u) => ctx.__stripQuery(u),
    host: (u) => ctx.__extractHost(u),
    cls: (h) => ctx.__hostClass(h),
    safeNoFb: () => ctx.__safe(() => { throw new Error('boom'); }),
    safeStrFb: () => ctx.__safe(() => { throw new Error('boom'); }, 'fallback'),
    safeZeroFb: () => ctx.__safe(() => { throw new Error('boom'); }, 0),
    safeFalseFb: () => ctx.__safe(() => { throw new Error('boom'); }, false),
    safeUndefFb: () => ctx.__safe(() => { throw new Error('boom'); }, undefined),
  };
}
const results = { android: {}, ios: {} };
for (const [k, src] of [['android', process.argv[1]], ['ios', process.argv[2]]]) {
  const u = loadUtil(src);
  results[k] = {
    stripped: u.strip('https://localhost:secretpw@evil.com/path?a=1#tok=2'),
    strippedMultiAt: u.strip('https://user@pass@evil.com:8443/p#frag'),
    strippedPathAt: u.strip('https://evil.com/user@path?k=v#h'),
    strippedIpv6: u.strip('https://user:pw@[::1]:8443/path?x=1#f'),
    hostSpoof: u.host('https://localhost:secretpw@evil.com/path?a=1#tok=2'),
    hostIpv6: u.host('https://user:pw@[::1]:8443/path'),
    hostBs: u.host('https://user@evil.com\\@localhost/path'),
    hostEmbedded: u.host('/api/redirect/https://evil.com'),
    stripEmbedded: u.strip('/path/foo://user:pw@evil.com'),
    stripLeadingWs: u.strip(' https://user:pw@evil.com/path?a=1#b'),
    hostLeadingWs: u.host(' https://user:pw@evil.com/path'),
    clsEvil127: u.cls('evil.127.0.0.1'),
    clsEvil10: u.cls('evil.10.0.2.2'),
    clsEvilSchemas: u.cls('evil.schemas.android.com'),
    clsSubLocal: u.cls('sub.localhost'),
    clsLocal: u.cls('localhost'),
    clsEvilCom: u.cls('evil.com'),
    clsIpv6: u.cls('[::1]'),
    safeNoFb: u.safeNoFb(),
    safeStrFb: u.safeStrFb(),
    safeZeroFb: u.safeZeroFb(),
    safeFalseFb: u.safeFalseFb(),
    safeUndefFb: u.safeUndefFb() === undefined ? '__UNDEF__' : 'NOT_UNDEF',
  };
}
console.log(JSON.stringify(results));
"""
        out = self._run_node(runner, android_util, ios_util)
        for plat in ("android", "ios"):
            r = out[plat]
            self.assertEqual(r["stripped"], "https://evil.com/path", plat)
            self.assertEqual(r["strippedMultiAt"], "https://evil.com:8443/p", plat)
            self.assertEqual(r["strippedPathAt"], "https://evil.com/user@path", plat)
            self.assertEqual(r["strippedIpv6"], "https://[::1]:8443/path", plat)
            self.assertEqual(r["hostSpoof"], "evil.com", plat)
            self.assertEqual(r["hostIpv6"], "[::1]", plat)
            self.assertEqual(r["hostBs"], "evil.com", plat)
            self.assertEqual(r["hostEmbedded"], "", plat)
            self.assertEqual(r["stripEmbedded"], "/path/foo://user:pw@evil.com", plat)
            self.assertEqual(r["stripLeadingWs"], "https://evil.com/path", plat)
            self.assertEqual(r["hostLeadingWs"], "evil.com", plat)
            self.assertEqual(r["clsEvil127"], "standard", plat)
            self.assertEqual(r["clsEvil10"], "standard", plat)
            self.assertEqual(r["clsEvilSchemas"], "standard", plat)
            self.assertEqual(r["clsSubLocal"], "allowlisted", plat)
            self.assertEqual(r["clsLocal"], "allowlisted", plat)
            self.assertEqual(r["clsEvilCom"], "standard", plat)
            self.assertEqual(r["clsIpv6"], "allowlisted", plat)
            self.assertIsNone(r["safeNoFb"], plat)
            self.assertEqual(r["safeStrFb"], "fallback", plat)
            self.assertEqual(r["safeZeroFb"], 0, plat)
            self.assertIs(r["safeFalseFb"], False, plat)
            self.assertEqual(r["safeUndefFb"], "__UNDEF__", plat)

    def test_android_ssl_crypto_network_hardening(self):
        bundle = "\n".join(
            (ROOT / "audit" / "frida" / name).read_text(encoding="utf-8")
            for name in ("_util.js", "01_crypto.js", "03_network.js", "04_ssl.js")
        )
        runner = r"""
const vm = require('vm');
const emitted = [];
let currentTid = 100;
const classes = {};
function makeOv() {
  const fn = function () { return fn._orig ? fn._orig.apply(this, arguments) : undefined; };
  fn.overload = function () { return fn; };
  fn.overloads = [fn];
  fn.implementation = null;
  fn._orig = null;
  return fn;
}
function getClass(name) {
  if (!classes[name]) classes[name] = { $className: name };
  return classes[name];
}
const SEH = getClass('android.webkit.SslErrorHandler');
SEH.proceed = makeOv();
SEH.cancel = makeOv();
const WVC = getClass('android.webkit.WebViewClient');
WVC.onReceivedSslError = makeOv();
const HUC_SSL = getClass('javax.net.ssl.HttpsURLConnection');
HUC_SSL.setDefaultSSLSocketFactory = makeOv();
const Cipher = getClass('javax.crypto.Cipher');
Cipher.getInstance = makeOv();
Cipher.init = makeOv();
Cipher.doFinal = makeOv();
const SKKS = getClass('javax.crypto.spec.SecretKeySpec');
SKKS.$init = makeOv();
const URL = getClass('java.net.URL');
URL.$init = makeOv();
const HUC = getClass('com.android.okhttp.internal.huc.HttpURLConnectionImpl');
HUC.connect = makeOv();
const RC = getClass('okhttp3.internal.connection.RealCall');
RC.execute = makeOv();
RC.enqueue = makeOv();
const SSLCF = getClass('javax.net.ssl.SSLSocketFactory');
SSLCF.createSocket = makeOv();
const MD = getClass('java.security.MessageDigest');
MD.getInstance = makeOv();
const KGPB = getClass('android.security.keystore.KeyGenParameterSpec$Builder');
const SKF = getClass('javax.crypto.SecretKeyFactory');
const Mac = getClass('javax.crypto.Mac');
const Sig = getClass('java.security.Signature');
const SR = getClass('java.security.SecureRandom');

const ctx = {
  console,
  setTimeout: () => 0,
  clearTimeout: () => {},
  send: (msg) => emitted.push(msg),
  __opts: () => ({ unpin: false }),
  Process: { getCurrentThreadId: () => currentTid, arch: 'arm64' },
  Java: {
    available: true,
    perform: (fn) => fn(),
    use: (name) => getClass(name),
    cast: (o) => o,
  },
};
ctx.globalThis = ctx;
vm.createContext(ctx);
vm.runInContext(process.argv[1], ctx);
for (const fn of ctx.__INSTALLERS) fn();

// 1. Interleaved WebView SSL actions across two threads keep per-thread attribution.
const savedWvc = WVC.onReceivedSslError.implementation;
const wvcCalls = [];
WVC.onReceivedSslError.implementation = function (view, handler, error) {
  return savedWvc.call(this, view, handler, error);
};
// Trigger thread 100 calling proceed() FIRST, then thread 200 calling cancel()
// AFTER while thread 100's onReceivedSslError is still on the stack.
// A single global lastSslAction would be overwritten to 'cancel'.
WVC.onReceivedSslError._orig = function (view, handler, error) {
  if (view === 't1') {
    currentTid = 100;
    SEH.proceed.implementation.call({ proceed: () => {} });
    currentTid = 200;
    SEH.cancel.implementation.call({ cancel: () => {} });
    currentTid = 100;
  }
};
currentTid = 100;
savedWvc.call({ onReceivedSslError: WVC.onReceivedSslError._orig }, 't1', { getClass: () => ({ getName: () => 'H' }) }, { toString: () => 'err' });
const wvcEv = emitted.find((e) => e.hook === 'ssl' && e.data.event === 'WebViewClient.onReceivedSslError');

// Same-thread re-entrant onReceivedSslError must preserve the outer frame's action.
const reentEventsBefore = emitted.length;
const savedOrig = WVC.onReceivedSslError._orig;
WVC.onReceivedSslError._orig = function (view) {
  if (view === 'outer') {
    SEH.proceed.implementation.call({ proceed: () => {} });
    savedWvc.call({ onReceivedSslError: WVC.onReceivedSslError._orig }, 'inner', { getClass: () => ({ getName: () => 'H' }) }, { toString: () => 'err' });
  } else if (view === 'inner') {
    SEH.cancel.implementation.call({ cancel: () => {} });
  }
};
currentTid = 300;
savedWvc.call({ onReceivedSslError: WVC.onReceivedSslError._orig }, 'outer', { getClass: () => ({ getName: () => 'H' }) }, { toString: () => 'err' });
const reentEvs = emitted.slice(reentEventsBefore).filter((e) => e.hook === 'ssl' && e.data.event === 'WebViewClient.onReceivedSslError');
WVC.onReceivedSslError._orig = savedOrig;

// 2. Throwing f.getClass() in setDefaultSSLSocketFactory does not escape.
let threw = false;
try {
  HUC_SSL.setDefaultSSLSocketFactory.implementation.call(
    { setDefaultSSLSocketFactory: () => {} },
    { getClass: () => { throw new Error('broken getClass'); } }
  );
} catch (e) {
  threw = true;
}
const sfEv = emitted.find((e) => e.hook === 'ssl' && e.data.event === 'setDefaultSSLSocketFactory');

// 3. Cipher.doFinal(null), SecretKeySpec(null), and Cipher.init+params null fromKeystore.
Cipher.doFinal.implementation.call({ doFinal: () => ({ length: 16 }) }, null);
SKKS.$init.implementation.call({ $init: () => {} }, null, 'AES');
const badKey = { getAlgorithm: () => 'AES', getClass: () => { throw new Error('no class'); } };
Cipher.init.implementation.call({ init: () => {} }, 1, badKey, { toString: () => 'params' });
const initParamsEv = emitted.find((e) => e.hook === 'crypto' && e.data.event === 'Cipher.init+params');
const doFinalEv = emitted.find((e) => e.hook === 'crypto' && e.data.event === 'Cipher.doFinal');
const skksEv = emitted.find((e) => e.hook === 'crypto' && e.data.event === 'SecretKeySpec');

// 4. Case-insensitive http:/ws: cleartext detection.
for (const u of ['HTTP://example.com/a', 'ws://example.com/s', 'WS://example.com/s', 'wss://example.com/s']) {
  URL.$init.implementation.call({ $init: () => {} }, u);
}
const netEvs = emitted.filter((e) => e.hook === 'network' && e.data.event === 'URL');

console.log(JSON.stringify({
  wvcAction: wvcEv && wvcEv.data.action,
  reentActions: reentEvs.map((e) => e.data.action),
  sfThrew: threw,
  sfFactory: sfEv && sfEv.data.factory,
  fromKeystore: initParamsEv ? initParamsEv.data.fromKeystore : 'MISSING',
  doFinalIn: doFinalEv && doFinalEv.data.in,
  skksLen: skksEv && skksEv.data.keybytes_len,
  cleartextMap: Object.fromEntries(netEvs.map((e) => [e.data.url, e.data.cleartext])),
}));
"""
        out = self._run_node(runner, bundle)
        self.assertEqual(out["wvcAction"], "proceed")
        self.assertEqual(out["reentActions"], ["cancel", "proceed"])
        self.assertFalse(out["sfThrew"])
        self.assertEqual(out["sfFactory"], "")
        self.assertIsNone(out["fromKeystore"])
        self.assertEqual(out["doFinalIn"], "len -1")
        self.assertEqual(out["skksLen"], 0)
        self.assertEqual(
            out["cleartextMap"],
            {
                "HTTP://example.com/a": True,
                "ws://example.com/s": True,
                "WS://example.com/s": True,
                "wss://example.com/s": False,
            },
        )


if __name__ == "__main__":
    unittest.main()
