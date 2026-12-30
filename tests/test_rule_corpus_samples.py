"""Rule corpus and metadata: positive/negative samples, parity, remediation-guidance metadata, precision analysis, and the scripts/check_rule_corpus.py enforcement tests."""

import io
import subprocess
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
from lib import rules_manifest as RM
from lib import precision as P
from lib import static as S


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
                'override fun verify(hostname: String, session: SSLSession): Boolean = true',
                'override fun verify(hostname: String, session: SSLSession) = true',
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
                ("EncProtoDs.kt", 'import com.google.crypto.tink.Aead\nclass EncryptedUserSerializer(private val aead: Aead) : Serializer<Prefs> {}\nval ds = DataStoreFactory.create(serializer = EncryptedUserSerializer(aead), produceFile = { filesDir })'),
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
                'suspend fun fetchProfile(): String = withContext(Dispatchers.IO) { URL("HTTP://api.internal.org/data").readText() }',
                ("WsKt.kt", 'suspend fun connect() = withContext(Dispatchers.IO) { URL("WS://api.internal.org/socket") }'),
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
                # Plain sends keep firing: the payload validator demotes the
                # no-payload notification to info rather than deleting it.
                'context.sendBroadcast(intent);',
                # Risk-elevating shapes keep the baseline severity.
                'context.sendOrderedBroadcast(intent, null);',
                'context.sendStickyBroadcast(intent);',
                'context.sendBroadcastAsUser(intent, user);',
                'Intent i = new Intent(ACTION); i.putExtra("id", 1); context.sendBroadcast(i);',
                'context.sendBroadcast(new Intent(ACTION).putExtra("key", value));',
                'Intent u = (Intent) getIntent().getParcelableExtra("in"); context.sendBroadcast(u);',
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
                # RSA/ECB/PKCS1 is the standard JCE RSA request; the dedicated
                # CRYPTO-RSA-PKCS1 rule owns it.
                'Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");',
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
                'class A { fun f() { val sr = SecureRandom(); sr.setSeed(42L) } }',
                'class A { void f() { new SecureRandom().setSeed(42L); } }',
                'class A { void f() { var sr = new SecureRandom(); sr.setSeed(42L); } }',
                'class A { fun f() { val sr: SecureRandom = SecureRandom(); sr.setSeed(42L) } }',
                'class A { fun f() { val sr = SecureRandom.getInstanceStrong(); sr.setSeed(42L) } }',
            ],
            [
                'SecureRandom rng = new SecureRandom(); byte[] out = new byte[16]; rng.nextBytes(out);',
                # The setSeed receiver is a distinct java.util.Random instance;
                # the unrelated SecureRandom declaration must not bind it.
                'SecureRandom sr = new SecureRandom(); java.util.Random rnd = new java.util.Random(); rnd.setSeed(42L);',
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
                # Bare RSA/ECB defaults to PKCS1 padding in JCE; the ECB rule's
                # RSA exclusion hands it to this dedicated rule.
                'Cipher c = Cipher.getInstance("RSA/ECB");',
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
                'CertificatePinner pinner = new CertificatePinner.Builder().add("api.example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").build();',
            ],
            [
                'OkHttpClient client = new OkHttpClient.Builder().build();',
            ],
        ),
        "STORE-EXTERNAL": (
            [
                'File dir = Environment.getExternalStorageDirectory();',
                'new FileOutputStream("/sdcard/audit_dump.txt");',
            ],
            [
                'File dir = context.getFilesDir();',
                # App-scoped APIs are the recommended pattern: they are
                # covered by the informational sibling rule, not a defect.
                'File dir = context.getExternalFilesDir(null);',
                'File dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);',
            ],
        ),
        "STORE-EXTERNAL-APPSCOPED": (
            [
                'File dir = context.getExternalFilesDir(null);',
                'File[] dirs = context.getExternalFilesDirs("docs");',
                'File dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);',
            ],
            [
                'File dir = Environment.getExternalStorageDirectory();',
                'new FileOutputStream("/sdcard/audit_dump.txt");',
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
                'File f = new File(context.getCacheDir(), "session.tmp");',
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
                ("PrngKt.kt", 'val rng = Random()\nval buf = ByteArray(16)\nrng.nextBytes(buf)'),
                ("PrngKt.kt", 'val rng = kotlin.random.Random()\nrng.nextInt(100)'),
            ],
            [
                'byte[] salt = new byte[16];\nnew SecureRandom().nextBytes(salt);',
                'SecureRandom rng = new SecureRandom();\nbyte[] keyBytes = new byte[16];\nrng.nextBytes(keyBytes);',
                'double jitterMs = Math.random() * 500.0;',
                'double delay = Math.random(); // token retry backoff comment',
                ("PrngKt.kt", 'val salt = ByteArray(16)\nSecureRandom().nextBytes(salt)'),
                ("PrngKt.kt", 'val rng = SecureRandom()\nrng.nextBytes(ByteArray(16))'),
                ("PrngKt.kt", 'val rng = kotlin.random.Random.Default\nrng.nextInt(100)'),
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
                'Log.w("Http", "Authorization: Bearer " + sessionToken);',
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
                'Log.v(TAG, headers);',
                ("DumpKt.kt", 'Log.d("Api", responseBody)'),
            ],
            [
                # Whole response/json/body object dumps are debugging idioms
                # without credential evidence: the bare-name rule stays quiet.
                'Log.d("Http", response);',
                'Log.i(TAG, json);',
                'Log.d(TAG, body);',
                ("DumpKt.kt", 'Log.d("Api", response)'),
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
                'SSLSocketFactory factory = SSLSocketFactory.getDefault();\nSocket sock = factory.createSocket("api.example.com", 443);\nsock.startHandshake();',
                'val factory = javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory\nfun f() { val sock = factory.createSocket("api.example.com", 443); sock.startHandshake() }',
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

    @staticmethod
    def _is_escaped(pattern: str, idx: int) -> bool:
        """Return True when ``pattern[idx]`` is preceded by an odd number of backslashes."""
        slashes = 0
        pos = idx - 1
        while pos >= 0 and pattern[pos] == "\\":
            slashes += 1
            pos -= 1
        return (slashes % 2) == 1

    @classmethod
    def _lookahead(cls, pattern: str) -> str | None:
        # Extract the balanced body of the first negative lookahead; if the
        # entire body is one ``(?i:...)`` group (closing only at the final
        # char), unwrap it so the assertion compares against NET_CLEARTEXT_DENYLIST.
        start = pattern.find("(?!")
        if start == -1:
            return None
        depth = 0
        for idx in range(start, len(pattern)):
            ch = pattern[idx]
            if ch == "(" and not cls._is_escaped(pattern, idx):
                depth += 1
            elif ch == ")" and not cls._is_escaped(pattern, idx):
                depth -= 1
                if depth == 0:
                    body = pattern[start + 3:idx]
                    if body.startswith("(?i:") and body.endswith(")"):
                        inner_depth = 0
                        closes_at_end = True
                        for j in range(len(body)):
                            bch = body[j]
                            if bch == "(" and not cls._is_escaped(body, j):
                                inner_depth += 1
                            elif bch == ")" and not cls._is_escaped(body, j):
                                inner_depth -= 1
                                if inner_depth == 0 and j != len(body) - 1:
                                    closes_at_end = False
                                    break
                        if closes_at_end:
                            return body[4:-1]
                    return body
        return None

    def test_net_cleartext_denylists_are_byte_identical(self):
        java_rule = next(r for r in RC.RULES if r["id"] == "NET-CLEARTEXT")
        smali_rule = next(r for r in RC.SMALI_RULES if r["id"] == "NET-CLEARTEXT")
        m_java = self._lookahead(java_rule["regex"])
        m_smali = self._lookahead(smali_rule["regex"])
        self.assertIsNotNone(m_java, "Java NET-CLEARTEXT regex must include negative lookahead")
        self.assertIsNotNone(m_smali, "Smali NET-CLEARTEXT regex must include negative lookahead")
        self.assertEqual(
            m_java,
            m_smali,
            "Java and Smali NET-CLEARTEXT denylists must be byte-identical",
        )
        self.assertEqual(
            m_java,
            "|".join(RC.NET_CLEARTEXT_DENYLIST),
            "NET-CLEARTEXT denylist must match NET_CLEARTEXT_DENYLIST constant",
        )
        for host in RC.NON_NETWORK_HTTP_HOSTS:
            self.assertIn(
                host.replace(".", r"\.") + RC._HOST_BOUNDARY,
                m_java,
                f"host {host} must be excluded at a host boundary in NET-CLEARTEXT denylist",
            )
        for item in ("localhost", r"127\.0\.0\.1", r"10\.0\.2\.2", r"@string/", r"\?attr/"):
            self.assertIn(item, m_java, f"prefix {item} must be in NET-CLEARTEXT denylist")
        # Resource references keep prefix semantics; every textual host ends at
        # a host boundary so a lookalike host cannot borrow the exclusion.
        for entry in RC.NET_CLEARTEXT_DENYLIST:
            if entry.startswith(("@string", r"\?attr")):
                continue
            self.assertTrue(
                entry.endswith(RC._HOST_BOUNDARY),
                f"denied host {entry!r} must end with the host-boundary lookahead",
            )

    def test_net_cleartext_denylist_is_bounded_by_host_characters(self):
        rx = next(r for r in RC.RULES if r["id"] == "NET-CLEARTEXT")["regex"]
        # A lookalike host over a denied name is a real remote endpoint.
        denied_prefixes = ("localhost", "example.com")
        for host in denied_prefixes:
            self.assertRegex(
                f'String u = "http://{host}.attacker.test/x";', rx,
                f"http://{host}.attacker.test must still be flagged as cleartext",
            )
            # A hyphen continues the same label (RFC 3986), so
            # `localhost-example.com` is a distinct remote host, not a
            # `localhost` reference: it must be flagged, not denied.
            self.assertRegex(
                f'String u = "http://{host}-example.test/x";', rx,
                f"http://{host}-example.test is a distinct host and must be flagged",
            )
        # Authority userinfo (`@`, `:...@`) and backslash confusion (`\`) must
        # never let an attacker host hide behind a denied prefix.
        for sneaky in (
            'String u = "http://example.com@attacker.test/api";',
            'String u = "http://localhost@attacker.test/api";',
            'String u = "http://example.com:pass@attacker.test/api";',
            'String u = "http://example.com:8080@attacker.test/api";',
            r'String u = "http://example.com\@attacker.test/api";',
            r'String u = "http://example.com\attacker.test/api";',
            r'String u = "http://example.com:8080\attacker.test/api";',
        ):
            self.assertRegex(sneaky, rx, f"authority-confusion URL must be flagged: {sneaky}")
        # Legitimate ports and query strings containing `@` stay suppressed.
        for benign in (
            'String u = "http://example.com:8080/api";',
            'String u = "http://localhost:8080/api";',
            'String u = "http://example.com:8080/path?email=user@test.com";',
            'String u = "http://example.com/path?a=b@c";',
        ):
            self.assertNotRegex(benign, rx, f"benign denied host must stay suppressed: {benign}")
            self.assertNotRegex(
                f'String u = "http://{host}/v1";', rx,
                f"http://{host}/v1 must stay denied",
            )
            self.assertNotRegex(
                f'String u = "http://{host}:8080/v1";', rx,
                f"http://{host}:8080/v1 (a port, not a label) must stay denied",
            )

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


if __name__ == "__main__":
    unittest.main()
