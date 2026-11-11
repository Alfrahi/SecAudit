"""Code-pattern rules applied to jadx-decompiled Java sources."""
from __future__ import annotations

import re

# Each rule: id, title, severity, masvs, cwe, regex, glob, confidence, notes
RULES = [
    # ---------------- Cryptography ----------------
    dict(
        id="CRYPTO-ECB",
        title="Weak cipher mode (ECB / no IV)",
        severity="high",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-327",
        glob="*.java",
        confidence="likely",
        regex=r'Cipher\.getInstance\(\s*"(?:[A-Za-z0-9]+/ECB/[A-Za-z0-9]+|[A-Za-z0-9]+/ECB)"',
        note="ECB leaks plaintext structure; identical blocks map to identical ciphertext.",
    ),
    dict(
        id="CRYPTO-NOIV",
        title="Symmetric cipher used without an IV",
        severity="low",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-329",
        glob="*.java",
        confidence="potential",
        regex=r'Cipher\s*\.\s*getInstance\s*\(\s*"[A-Z]+/(?:CBC|CTR|GCM|CFB|OFB)',
        note="Verify IvParameterSpec is supplied for every encryption call.",
    ),
    dict(
        id="CRYPTO-LEGACY",
        title="Legacy/deprecated cipher or hash",
        severity="medium",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-327",
        glob="*.java",
        confidence="likely",
        regex=r'MessageDigest\s*\.\s*getInstance\s*\(\s*"(?:MD5|SHA-?1)"\s*\)|getInstance\s*\(\s*"(?:DES|DESede|RC2|RC4|Blowfish)/',
        note="MD5/SHA-1 and DES-family are unsuitable for passwords or integrity.",
    ),
    dict(
        id="CRYPTO-STATICIV",
        title="Hardcoded IV / salt in crypto setup",
        severity="high",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-1204",
        glob="*.java",
        confidence="potential",
        regex=r'new\s+byte\s*\[\s*\]\s*\{[^}]{16,}\s*\}\s*;.*?(?:IvParameterSpec|Arrays\.copyOf)',
        note="Static IV/salt defeats semantic security; must be random per record.",
    ),
    dict(
        id="CRYPTO-KEYSTORE",
        title="Key material stored outside Android Keystore",
        severity="high",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-922",
        glob="*.java",
        confidence="potential",
        regex=r'SecretKeySpec\s*\(\s*(?!new byte\[\])|\.getBytes\(\s*\)\s*\)\s*\)',
        note="Keys derived from string literals live in the APK and are extractable.",
    ),

    # ---------------- Network ----------------
    dict(
        id="NET-CLEARTEXT",
        title="Cleartext HTTP endpoint in code",
        severity="high",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-319",
        glob="*.java",
        confidence="likely",
        regex=r'"(?:http|ws)://(?!localhost|127\.0\.0\.1|10\.0\.2\.2)[A-Za-z0-9._-]{3,}[^"]*"',
        note="Plain HTTP exposes traffic to interception on hostile networks.",
    ),
    dict(
        id="NET-TRUST-ALL",
        title="TLS trust manager accepts any certificate",
        severity="critical",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-295",
        glob="*.java",
        confidence="likely",
        regex=r'checkServerTrusted\s*\([^)]*\)\s*\{[\s\S]{0,120}?\}',
        note="Empty checkServerTrusted body disables PKI validation entirely.",
    ),
    dict(
        id="NET-HOSTNAME",
        title="Hostname verifier unconditionally returns true",
        severity="critical",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-297",
        glob="*.java",
        confidence="likely",
        regex=r'verify\s*\(\s*String[^)]*\)\s*\{\s*return\s+true\s*;',
        note="Hostname is not validated; any valid cert for any host is accepted.",
    ),


    # ---------------- Storage ----------------
    dict(
        id="STORE-PLAINTEXT",
        title="Sensitive value written to SharedPreferences without encryption",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="likely",
        regex=r'\.putString\(\s*"(?:[^"]*(?:token|password|pwd|secret|pin|otp|cvv|card|account)[^"]*)"',
        note="Plaintext credentials/PII in app-private storage; readable when backup or root is available.",
    ),
    dict(
        id="STORE-EXTERNAL",
        title="Data written to external storage",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="likely",
        regex=r'getExternalStorageDirectory|getExternalFilesDir|EXTERNAL_STORAGE',
        note="External storage is globally readable by peer apps on most devices.",
    ),
    dict(
        id="STORE-MODE",
        title="World-readable/writable SharedPreferences mode",
        severity="high",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-732",
        glob="*.java",
        confidence="likely",
        regex=r'MODE_WORLD_(READABLE|WRITEABLE)',
        note="Deprecated world-accessible storage mode.",
    ),

    # ---------------- Logging / privacy ----------------
    dict(
        id="LOG-SENSITIVE",
        title="Possibly sensitive data written to logcat",
        severity="medium",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-532",
        glob="*.java",
        confidence="potential",
        regex=r'Log\s*\.\s*[vdiwe]\s*\([^)]*"(?:[^"]*(?:token|password|pwd|secret|pin|otp|cvv|pan|authorization|bearer)[^"]*)"',
        note="Logcat is readable by any app with READ_LOGS on older platforms.",
    ),
    dict(
        id="LOG-TOKEN-DUMP",
        title="Entire object/token dumped to log",
        severity="low",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-532",
        glob="*.java",
        confidence="potential",
        regex=r'Log\s*\.\s*[vdiwe]\s*\([^)]*,\s*(?:response|responseBody|json|body|token|headers)\s*\)',
        note="Dumping whole objects frequently leaks auth headers and PII.",
    ),

    # ---------------- WebView ----------------
    dict(
        id="WEB-JS-BRIDGE",
        title="JavaScript bridge exposed to WebView",
        severity="high",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-749",
        glob="*.java",
        confidence="likely",
        regex=r'addJavascriptInterface\s*\(',
        note="Injected objects are reachable by any page the WebView loads.",
    ),
    dict(
        id="WEB-JS-ENABLED",
        title="JavaScript enabled in WebView",
        severity="low",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-749",
        glob="*.java",
        confidence="info",
        regex=r'setJavaScriptEnabled\s*\(\s*true\s*\)',
        note="Only an issue when combined with remote content or bridges.",
    ),
    dict(
        id="WEB-FILE-ACCESS",
        title="WebView file/universal access from file URLs enabled",
        severity="high",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-79",
        glob="*.java",
        confidence="likely",
        regex=r'setAllow(?:FileAccessFromFileURLs|UniversalAccessFromFileURLs|FileAccess)\s*\(\s*true\s*\)',
        note="Allows file:// pages to reach local data and other origins.",
    ),
    dict(
        id="WEB-SSL-ERROR",
        title="WebView proceeds through TLS errors",
        severity="critical",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-295",
        glob="*.java",
        confidence="likely",
        regex=r'class\s+\w*WebViewClient[\s\S]{0,2000}?onReceivedSslError[\s\S]{0,200}?\.proceed\s*\(\s*\)',
        note="Ignoring certificate errors permits silent MITM.",
    ),

    # ---------------- IPC / components ----------------
    dict(
        id="IPC-EXEC",
        title="Runtime command execution",
        severity="high",
        masvs="MASVS-PLATFORM-5",
        cwe="CWE-78",
        glob="*.java",
        confidence="potential",
        regex=r'Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec|ProcessBuilder',
        note="Native execution widens impact of any code-exec flaw.",
    ),
    dict(
        id="IPC-EXPLICIT-INTENT",
        title="Untrusted Intent extra consumed without validation",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-20",
        glob="*.java",
        confidence="potential",
        regex=r'get(?:Intent\(\)|StringExtra\(\s*"|getParcelableExtra|getSerializableExtra)\s*\(\s*"?[A-Za-z_]*"?',
        note="Intent extras from exported components are attacker-controlled.",
    ),
    dict(
        id="IPC-DYNAMIC-LOAD",
        title="Dynamic code loading (DexClassLoader)",
        severity="high",
        masvs="MASVS-RESILIENCE-2",
        cwe="CWE-470",
        glob="*.java",
        confidence="likely",
        regex=r'(?:DexClassLoader|PathClassLoader|InMemoryDexClassLoader)',
        note="Runtime-loaded code cannot be statically audited and is a common hiding place.",
    ),
    dict(
        id="IPC-PENDING-MUTABLE",
        title="Mutable PendingIntent created",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1022",
        glob="*.java",
        confidence="potential",
        regex=r'PendingIntent\.get(?:Activity|Service|Broadcast)\s*\([^)]*FLAG_MUTABLE|PendingIntent\.get\w+\(\s*[^;]{0,300}?,\s*0\s*,',
        note="Mutable PendingIntents let third parties fill in their own target Intent.",
    ),

    # ---------------- Secrets ----------------
    dict(
        id="SECRET-ASSIGN",
        title="Hardcoded credential-shaped literal",
        severity="high",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        glob="*.java",
        confidence="potential",
        regex=r'(?i)"\s*(?:[A-Za-z0-9_.-]*\s*)?(?:api[_-]?key|apikey|secret|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|password|passwd|pwd|bearer|private[_-]?key|encryption[_-]?key)\s*"\s*[,:]?\s*"?\s*[:=]\s*"([^"]{8,})"|"[^"]{12,}"\s*[,:]?\s*[:=]\s*"(?:[A-Za-z0-9_\-]{16,})"',
        note="High false-positive rate: requires manual triage to separate public config from real secrets.",
    ),
    dict(
        id="SECRET-PRIVATEKEY",
        title="PEM private key literal",
        severity="critical",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        glob="*.java",
        confidence="confirmed",
        regex=r'BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY',
        note="A private key shipped in the APK is fully compromised.",
    ),

    # ---------------- Logging of sensitive data ----------------
    dict(
        id="PRIV-BROADCAST",
        title="Sensitive data broadcast without permission",
        severity="medium",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-927",
        glob="*.java",
        confidence="potential",
        regex=r'sendBroadcast\s*\(|sendBroadcastAsUser\s*\(',
        note="Unprotected broadcasts are visible to any receiver-declaring app.",
    ),

    # ---------------- Platform hygiene & positive controls ----------------
    dict(
        id="PLAT-ENCRYPTED-SP",
        title="EncryptedSharedPreferences used",
        severity="info",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="confirmed",
        regex=r'EncryptedSharedPreferences|MasterKey',
        note="Positive control: Jetpack Security crypto is present.",
    ),
]

COMPILED = [
    dict(rule, regex_c=re.compile(rule["regex"], re.MULTILINE)) for rule in RULES
]

# "Good" rules are informational controls; they are reported as strengths, not defects.
POSITIVE = {"PLAT-ENCRYPTED-SP"}

# Remediation/verification guidance for report rendering.  `note` already
# carries a short technical description; these fields give the reader an action
# and a way to confirm the fix.  Keep them short and implementation-oriented.
RULE_META = {
    "CRYPTO-ECB": {
        "remediation": "Use an authenticated cipher mode such as AES/GCM/NoPadding with a fresh random IV/nonce per message.",
        "verify": "Confirm Cipher.getInstance no longer requests */ECB/* and that each encryption call passes a fresh IvParameterSpec/GCMParameterSpec.",
    },
    "CRYPTO-NOIV": {
        "remediation": "Generate a cryptographically random IV for every encryption operation and prepend/store it with the ciphertext.",
        "verify": "Check that CBC/CTR/GCM/CFB/OFB encryption calls initialize with a new IvParameterSpec or GCMParameterSpec.",
    },
    "CRYPTO-LEGACY": {
        "remediation": "Replace MD5/SHA-1 and DES/RC4-family primitives with SHA-256+ or AES/GCM as appropriate for the use case.",
        "verify": "Search decompiled sources for MessageDigest.getInstance(\"MD5\"/\"SHA-1\") and DES-family Cipher instances.",
    },
    "CRYPTO-STATICIV": {
        "remediation": "Never hardcode IVs or salts; generate them with SecureRandom and store only the per-record IV with the ciphertext.",
        "verify": "Inspect crypto setup for byte[] constants passed to IvParameterSpec/Arrays.copyOf.",
    },
    "CRYPTO-KEYSTORE": {
        "remediation": "Create keys inside AndroidKeyStore (KeyGenParameterSpec) or derive them from a keystore-held master key; never build SecretKeySpec from a literal.",
        "verify": "Confirm SecretKeySpec is not constructed from hardcoded bytes and Cipher.init uses a KeyStore key.",
    },
    "NET-CLEARTEXT": {
        "remediation": "Replace http:// endpoints with https:// and remove cleartext exceptions from network_security_config.",
        "verify": "Search sources for http:// literals and confirm network_security_config permits cleartext only where unavoidable.",
    },
    "NET-TRUST-ALL": {
        "remediation": "Delete empty/custom trust managers that return from checkServerTrusted; rely on the platform PKIX validation.",
        "verify": "Inspect every X509TrustManager implementation: checkServerTrusted must validate the chain and throw on failure.",
    },
    "NET-HOSTNAME": {
        "remediation": "Remove HostnameVerifier implementations that return true; use the default OkHttp/HttpURLConnection hostname verification.",
        "verify": "Confirm no verify(String, SSLSession) implementation unconditionally returns true.",
    },
    "STORE-PLAINTEXT": {
        "remediation": "Encrypt sensitive values with EncryptedSharedPreferences or AndroidKeyStore-backed encryption before putString/putInt.",
        "verify": "Confirm token/password/secret keys are written only through EncryptedSharedPreferences or equivalent.",
    },
    "STORE-EXTERNAL": {
        "remediation": "Keep app data in app-private storage or getExternalFilesDir with scoped storage; never write sensitive data to world-readable external storage.",
        "verify": "Check FileOutputStream/getExternalStorageDirectory usage for sensitive paths and permissions.",
    },
    "STORE-MODE": {
        "remediation": "Remove MODE_WORLD_READABLE/MODE_WORLD_WRITEABLE; use MODE_PRIVATE (default).",
        "verify": "Search sources for MODE_WORLD_* constants.",
    },
    "LOG-SENSITIVE": {
        "remediation": "Remove sensitive values from Log.* calls or gate them behind a debug-only, redacted logger.",
        "verify": "Search Log.* calls for tokens/passwords/PII and confirm release builds disable verbose logging.",
    },
    "LOG-TOKEN-DUMP": {
        "remediation": "Log only non-sensitive status/IDs, never whole response bodies, headers, tokens, or JSON objects.",
        "verify": "Inspect Log.* calls that pass response/responseBody/headers/token objects.",
    },
    "WEB-JS-BRIDGE": {
        "remediation": "Remove addJavascriptInterface or expose only a minimal, validated @JavascriptInterface API to trusted origins.",
        "verify": "Enumerate addJavascriptInterface targets and confirm each exposed method validates input and is not reachable from arbitrary remote content.",
    },
    "WEB-JS-ENABLED": {
        "remediation": "Disable JavaScript unless required; when enabled, restrict file access, avoid bridges, and validate all navigations.",
        "verify": "Confirm setJavaScriptEnabled(true) is paired with safe file/URL access settings and no JS bridge.",
    },
    "WEB-FILE-ACCESS": {
        "remediation": "Set setAllowFileAccess(false), setAllowFileAccessFromFileURLs(false), and setAllowUniversalAccessFromFileURLs(false).",
        "verify": "Confirm all three WebView file-access settings are false in every WebView configuration path.",
    },
    "WEB-SSL-ERROR": {
        "remediation": "Never call SslErrorHandler.proceed(); cancel the load and surface an error to the user.",
        "verify": "Inspect onReceivedSslError overrides for handler.proceed() calls.",
    },
    "IPC-EXEC": {
        "remediation": "Avoid Runtime.exec/ProcessBuilder where possible; if required, use fixed commands with allowlisted arguments and no user input.",
        "verify": "Review every Runtime/ProcessBuilder call for attacker-controlled command or argument construction.",
    },
    "IPC-EXPLICIT-INTENT": {
        "remediation": "Validate type, action, package, and every extra of incoming Intents; reject unexpected extras and verify caller permissions on exported components.",
        "verify": "Trace getStringExtra/getParcelableExtra/getSerializableExtra values to their use; confirm exported components check permissions and input.",
    },
    "IPC-DYNAMIC-LOAD": {
        "remediation": "Remove DexClassLoader/PathClassLoader/InMemoryDexClassLoader usage unless there is a reviewed reason; ship code in the APK.",
        "verify": "List all dynamic class loading call sites and confirm the source path/class bytes are trusted and integrity-checked.",
    },
    "IPC-PENDING-MUTABLE": {
        "remediation": "Use FLAG_IMMUTABLE for PendingIntents unless mutation is explicitly required, and never fill in attacker-controlled extras.",
        "verify": "Search PendingIntent.get* calls for FLAG_MUTABLE or requestCode/flags 0.",
    },
    "SECRET-ASSIGN": {
        "remediation": "Move credentials out of source/APK into server-issued tokens, Android Keystore, or build-time injection excluded from artifacts; rotate any exposed value.",
        "verify": "Manually triage each match to confirm whether it is a real secret; rotate confirmed secrets.",
    },
    "SECRET-PRIVATEKEY": {
        "remediation": "Remove the private key from the app immediately; the key is compromised. Reissue credentials and ship only public certificates.",
        "verify": "Search the APK/decompiled sources for BEGIN ... PRIVATE KEY blocks.",
    },
    "PRIV-BROADCAST": {
        "remediation": "Use LocalBroadcastManager or protect sendBroadcast with a signature permission and validate extras; avoid broadcasting sensitive data.",
        "verify": "List sendBroadcast* call sites and confirm receiver permissions/scope.",
    },
    "PLAT-ENCRYPTED-SP": {
        "remediation": "Positive control: keep using EncryptedSharedPreferences/MasterKey for sensitive preferences.",
        "verify": "Confirm sensitive keys are read/written through EncryptedSharedPreferences.",
    },
}

# Hard skip list for third-party packages found in app code.
SKIP_PACKAGES = (
    "com/google", "com/android", "androidx/", "kotlin/", "okhttp3/",
    "com/squareup/okhttp/", "retrofit2/", "com/google/gson/", "io/realm/",
    "com/facebook/react/", "com/airbnb/", "dagger/", "butterknife/",
    "com/bumptech/glide/", "org/greenrobot/", "com/crashlytics/",
    "com/google/firebase/crashlytics/", "rx/", "io/reactivex/",
    "com/yahoo/", "org/apache/", "com/squareup/picasso/",
)


def is_thirdparty(path: str, extra: list[str] | tuple[str, ...] | None = None) -> bool:
    if any(pkg in path for pkg in SKIP_PACKAGES):
        return True
    if extra and any(pkg in path for pkg in extra):
        return True
    return False
