"""Code-pattern rules applied to jadx-decompiled Java sources."""
from __future__ import annotations

import re

# Shared denylist of non-network hosts, schema namespaces, and local addresses
# for cleartext HTTP endpoint detection in Java/Kotlin sources and smali fallback.
NON_NETWORK_HTTP_HOSTS: tuple[str, ...] = (
    "schemas.android.com",
    "www.w3.org",
    "xml.org",
    "ns.adobe.com",
    "java.sun.com",
    "apache.org",
    "xmlpull.org",
    "www.oauth.net",
    "purl.org",
    "json-schema.org",
    "example.com",
    "schemas.xmlsoap.org",
    "www.springframework.org",
)

# A denied host only matches at a real host boundary.  Without the trailing
# lookahead, `http://localhost.attacker.test` and `http://example.com.evil.test`
# were suppressed as if they were the local/schema host - a false negative for
# exactly the remote cleartext endpoints the rule exists to catch.  The boundary
# must treat a *label* as continuing (RFC 3986 lets `-` inside a label, so
# `localhost-example.com` is a distinct remote host), while a separator-
# followed-by-label means the host continues to a new label.  So: not followed
# by a label char, and not by a `.` that introduces a new label.
# Resource references (`@string/`, `?attr/`) intentionally keep prefix semantics.
_HOST_BOUNDARY = r"(?!\.?[A-Za-z0-9-])"

NET_CLEARTEXT_DENYLIST: tuple[str, ...] = (
    r"localhost" + _HOST_BOUNDARY,
    r"127\.0\.0\.1" + _HOST_BOUNDARY,
    r"10\.0\.2\.2" + _HOST_BOUNDARY,
    r"@string/",
    r"\?attr/",
) + tuple(h.replace(".", r"\.") + _HOST_BOUNDARY for h in NON_NETWORK_HTTP_HOSTS)

_NET_CLEARTEXT_LOOKAHEAD = f"(?!{'|'.join(NET_CLEARTEXT_DENYLIST)})"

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
        regex=(
            r'Cipher\s*\.\s*getInstance\s*\(\s*"(?![Rr][Ss][Aa]/)(?:[A-Za-z0-9_]+/ECB/[A-Za-z0-9_]+|[A-Za-z0-9_]+/ECB)"'
            r'|Cipher\s*\.\s*getInstance\s*\(\s*"AES(?:_(?:128|192|256))?"\s*[,)]'
        ),
        note="ECB mode (and bare Cipher.getInstance(\"AES\"), which defaults to ECB/PKCS5 on Android) leaks plaintext structure; identical blocks map to identical ciphertext.",
    ),
    dict(
        id="CRYPTO-NOIV",
        title="Symmetric cipher used without an IV",
        severity="info",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-329",
        glob="*.java",
        confidence="potential",
        regex=r'Cipher\s*\.\s*getInstance\s*\(\s*"[A-Z]+/(?:CBC|CTR|GCM|CFB|OFB)',
        note="CBC/CTR/GCM/CFB/OFB transformation in use; confirm every Cipher.init supplies an IvParameterSpec/GCMParameterSpec.",
    ),
    dict(
        id="CRYPTO-LEGACY",
        title="Legacy/deprecated cipher or hash",
        severity="medium",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-327",
        glob="*.java",
        confidence="likely",
        regex=(
            r'MessageDigest\s*\.\s*getInstance\s*\(\s*"(?:MD5|SHA-?1)"\s*[,)]'
            r'|Mac\s*\.\s*getInstance\s*\(\s*"HmacMD5"\s*[,)]'
            r'|Signature\s*\.\s*getInstance\s*\(\s*"(?:MD[245]|SHA-?1)with(?:RSA|DSA|ECDSA)"\s*[,)]'
            r'|getInstance\s*\(\s*"(?:DES|DESede|RC2|RC4|Blowfish)/'
        ),
        note="MD5/SHA-1, HmacMD5, SHA1withRSA, and DES-family primitives are unsuitable for cryptographic security; non-security contexts (cache keys, filenames, download hashes) are downgraded to info.",
    ),
    dict(
        id="CRYPTO-STATICIV",
        title="Hardcoded IV / salt in crypto setup",
        severity="high",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-1204",
        glob="*.java",
        confidence="potential",
        # Bare array initialisers (`byte[] iv = {1, 2, ...}`) are as dangerous
        # as `new byte[]{...}`, so the `new byte[]` prefix is optional; the
        # use site (IvParameterSpec/Arrays.copyOf) is bound to the declared byte array variable.
        regex=(
            r'byte\s*\[\s*\]\s+(\w+)\s*=\s*(?:new\s+byte\s*\[\s*\]\s*)?\{[^}]{16,}\}'
            r'[\s\S]{0,400}?(?:IvParameterSpec\s*\(\s*\1\b|Arrays\.copyOf\s*\(\s*\1\b)'
            r'|(\w+)\s*=\s*new\s+byte\s*\[\s*\]\s*\{[^}]{16,}\}'
            r'[\s\S]{0,400}?(?:IvParameterSpec\s*\(\s*\2\b|Arrays\.copyOf\s*\(\s*\2\b)'
            # jadx inlines `new IvParameterSpec(iv)` into
            # `new IvParameterSpec(new byte[]{...})`, so the literal ends
            # up *inside* the call; a literal IV there is always hardcoded.
            r'|IvParameterSpec\s*\(\s*(?:new\s+byte\s*\[\s*\]\s*)?\{[^}]{16,}\}'
        ),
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
        regex=r'SecretKeySpec\s*\(\s*(?!new byte\[\])',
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
        regex=rf'"(?:http|ws)://{_NET_CLEARTEXT_LOOKAHEAD}[A-Za-z0-9._-]{{3,}}[^"]*"',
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
        # A trust manager that throws on validation failure is the secure pattern,
        # so the body - up to and including one level of nested braces - must
        # not contain an actual throw statement.  Tempering the throw check
        # into the consumed body text (instead of a separate lookahead window)
        # keeps a throw in neighbouring code from masking an empty body, and
        # keeps a late throw inside a braced body from being missed.  A mere
        # mention of the exception type (a comment, a swallowed catch clause)
        # does not exclude the match.  An optional `throws` clause is accepted
        # because override stubs commonly keep the interface signature
        # verbatim.  Bodies deeper than one brace level, or longer than the
        # bounded window, remain unexamined.
        regex=(r'checkServerTrusted\s*\([^)]*\)\s*'
               r'(?:throws\s+[\w$.]+(?:\s*,\s*[\w$.]+)*)?\s*\{'
               r'(?:(?!throw\s+)[^{}]){0,120}?'
               r'(?:\{(?:(?!throw\s+)[^{}]){0,120}?\}'
               r'(?:(?!throw\s+)[^{}]){0,120}?)*\}'
               r'|\b[\w.]+\.init\s*\(\s*null\s*,\s*[^,;]{0,80}\b(?i:trust_?all\w*|accept_?all\w*|all_?trust\w*|dummy_?trust\w*|insecure_?trust\w*|no_?check_?trust\w*|unsafe_?trust\w*)\b'
               r'|SSLContext\s*\.\s*init\s*\([^;]{0,150}?\b(?i:trust_?all\w*|accept_?all\w*|all_?trust\w*|dummy_?trust\w*|insecure_?trust\w*|no_?check_?trust\w*|unsafe_?trust\w*)\b'),
        note="Non-throwing checkServerTrusted body or SSLContext.init with a trust-all manager disables PKI validation entirely; bodies that throw on failure are the secure pattern and are excluded.",
    ),
    dict(
        id="NET-HOSTNAME",
        title="Hostname verifier unconditionally returns true",
        severity="critical",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-297",
        glob="*.java",
        confidence="likely",
        # Covers standard Java overrides (`final`/annotated params), Kotlin
        # method syntax (`verify(hostname: String, ...)`), Java lambdas passed
        # to setDefaultHostnameVerifier/setHostnameVerifier, Kotlin SAM-lambdas
        # (`HostnameVerifier { _, _ -> true }`), and legacy ALLOW_ALL constants.
        regex=(r'verify\s*\(\s*(?:(?:final|@\w+)\s+)*(?:java\.lang\.)?String[^)]*SSLSession[^)]*\)'
               r'[^{}]{0,80}\{[^{}]{0,300}?return\s+true\b'
               r'|verify\s*\(\s*\w+\s*:\s*(?:java\.lang\.)?String[^)]*SSLSession[^)]*\)'
               r'[^{}]{0,80}\{[^{}]{0,300}?return\s+true\b'
               r'|verify\s*\(\s*\w+\s*:\s*(?:java\.lang\.)?String[^)]*SSLSession[^)]*\)\s*(?:\s*:\s*[\w?.<>\[\]]+)?\s*=\s*true\b'
               r'|(?:set(?:Default)?HostnameVerifier|hostnameVerifier|HostnameVerifier\s+\w+\s*=)\s*\(?\s*\([^)]*\)\s*->\s*(?:\{\s*return\s+true\s*;?\s*\}|true\b)'
               r'|HostnameVerifier\s*\{\s*(?:[^}{\n]{0,80}->\s*)?(?:return(?:@\w+)?\s+)?true\s*;?\s*\}'
               r'|\.?(?:set(?:Default)?HostnameVerifier|hostnameVerifier)\s*(?:\(\s*|\s*)\{\s*(?:[^}{\n]{0,80}->\s*)?(?:return(?:@\w+)?\s+)?true\s*;?\s*\}\s*\)?'
               r'|(?:SSLSocketFactory\s*\.\s*)?ALLOW_ALL_HOSTNAME_VERIFIER\b'
               r'|new\s+AllowAllHostnameVerifier\s*\('),
        note="Hostname is not validated; any valid cert for any host is accepted.",
    ),
    dict(
        id="NET-WEAK-CIPHER-SUITE",
        title="Weak TLS cipher suite selected",
        severity="high",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-327",
        glob="*.java",
        confidence="likely",
        # Cipher-suite names encode their own weakness: NULL (no encryption),
        # EXPORT (40/56-bit), RC4, single-DES/3DES, and anonymous key exchange.
        # Matching the literal is intentional: an app only names these suites
        # in an allow/deny list, and either use is worth review.
        # Suites are runtime code configuration only - neither the manifest nor
        # the network security config can declare them - so this rule scans the
        # Java/Kotlin, native and smali surfaces and has no manifest entry.
        regex=(r'["\'](?:SSL|TLS)_[A-Za-z0-9_]*?_?(?:NULL|EXPORT|RC4|3DES|DES|anon)_[A-Za-z0-9_]*["\']'),
        note="NULL/EXPORT/RC4/DES and anonymous cipher suites provide no or broken confidentiality and must not be enabled.",
    ),
    dict(
        id="NET-TLS-VERSION",
        title="Legacy TLS/SSL protocol version enabled",
        severity="medium",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-327",
        glob="*.java",
        confidence="potential",
        regex=r'setEnabledProtocols\s*\([^;]{0,200}?["\'](?:SSL|SSLv2|SSLv3|TLSv1(?![0-9.])|TLSv1\.1)["\']'
                r'|SSLContext\s*\.\s*getInstance\s*\(\s*["\'](?:SSL|SSLv2|SSLv3|TLSv1(?![0-9.])|TLSv1\.1)["\']',
        note="SSLv2/v3 and TLS 1.0/1.1 are deprecated (RFC 8996); leaving them negotiable exposes the connection to downgrade and known-cipher attacks. Review whether they are kept only for a legacy endpoint.",
    ),


    # ---------------- Storage ----------------
    dict(
        id="STORE-PLAINTEXT",
        title="Sensitive value written to SharedPreferences, DataStore, or private file without encryption",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="likely",
        regex=(
            r'\.putString(?:Set)?\(\s*"((?!(?:[^"]*[._])?(?:is_|has_|last_|next_|ts_|timestamp_|count_|total_|num_|first_|prev_)[^"]*?(?:token|password|passwd|pwd|secret|pin|otp|cvv|card|account|ssn|credential|passphrase|api_?key))[^"]*(?:token|password|passwd|pwd|secret|pin|otp|cvv|card|account|ssn|credential|passphrase|api_?key)(?![^"]*_(?:count|total|num|enabled|flag|present|set|verified|saved|last4))[^"]*)"'
            r'|(?:string|stringSet|int|long|boolean|float|double)PreferencesKey\s*\(\s*"((?!(?:[^"]*[._])?(?:is_|has_|last_|next_|ts_|timestamp_|count_|total_|num_|first_|prev_)[^"]*?(?:token|password|passwd|pwd|secret|pin|otp|cvv|card|account|ssn|credential|passphrase|api_?key))[^"]*(?:token|password|passwd|pwd|secret|pin|otp|cvv|card|account|ssn|credential|passphrase|api_?key)(?![^"]*_(?:count|total|num|enabled|flag|present|set|verified|saved|last4))[^"]*)"\s*\)'
            r'|DataStoreFactory(?:\s*\.\s*INSTANCE)?\s*\.\s*create\s*\('
            r'|\bby\s+dataStore\s*\('
            r'|\bdataStore\s*\([^;\n]{0,200}(?:serializer|fileName)'
            r'|openFileOutput\s*\(\s*"([^"]*(?:token|password|passwd|pwd|secret|pin|otp|cvv|cred|ssn|passphrase|api_?key)(?![^"]*_(?:count|total|num|enabled|flag|present|set|verified|saved|last4))[^"]*)"'
            r'|new\s+FileOutputStream\s*\([^;\n]*(?:token|password|passwd|pwd|secret|pin|otp|cvv|cred|ssn|passphrase|api_?key)(?![^;]*_(?:count|total|num|enabled|flag|present|set|verified|saved|last4))[^;\n]*\)'
        ),
        note="Plaintext credentials/PII in app-private SharedPreferences, unencrypted Jetpack DataStore, or files; readable when backup or root is available.",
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
        regex=r'(?i)Log\s*\.\s*[vdiwe]\s*\([^)]*"(?:[^"]*(?:(?<![a-zA-Z])|(?<=[a-z])(?=(?-i:[A-Z])))(?:api[_-]?key|apikey|secret[_-]?key|token|password|passwd|pwd|secret|pin|otp|cvv|pan|authorization|bearer)(?!(?-i:[a-z]))(?!(?-i:[A-Z]+(?:[^A-Za-z]|$)))[^"]*)"',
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
        masvs="MASVS-PLATFORM-2",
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
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-749",
        glob="*.java",
        # JavaScript is a configuration observation, not a defect on its own, so
        # it carries the weakest tier of the fixed confidence vocabulary and is
        # triaged as a lead rather than gated as a finding.
        confidence="potential",
        regex=r'setJavaScriptEnabled\s*\(\s*true\s*\)',
        note="Only an issue when combined with remote content or bridges.",
    ),
    dict(
        id="WEB-FILE-ACCESS",
        title="WebView file/universal access from file URLs enabled",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-79",
        glob="*.java",
        confidence="likely",
        regex=r'setAllow(?:FileAccessFromFileURLs|UniversalAccessFromFileURLs|FileAccess)\s*\(\s*true\s*\)',
        note="Allows file:// pages to reach local data and other origins.",
    ),
    dict(
        id="WEB-CONTENT-ACCESS",
        title="WebView content:// provider access enabled with untrusted content",
        severity="medium",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-200",
        glob="*.java",
        confidence="potential",
        # Anchors on explicit setAllowContentAccess(true) or WebView load sites;
        # static_scan_code.py suppresses unless setAllowContentAccess(true) or
        # untrusted content loads with Android's default contentAccess=true.
        regex=r'\bsetAllowContentAccess\s*\(\s*true\s*\)|(?:loadUrl|postUrl|loadData(?:WithBaseURL)?)\s*\(',
        note="WebSettings.allowContentAccess defaults to true on Android, letting untrusted pages fetch content:// URIs unless setAllowContentAccess(false) is set.",
    ),
    dict(
        id="WEB-EVALUATE-JS",
        title="WebView evaluateJavascript with dynamic script expression",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-79",
        glob="*.java",
        confidence="potential",
        # static_scan_code.py skips static script literals and JSONObject.quote wrappers.
        regex=r'\bevaluateJavascript\s*\(',
        note="Dynamic or intent-influenced strings passed into WebView.evaluateJavascript() create a DOM/JavaScript injection (XSS) sink.",
    ),
    dict(
        id="WEB-SSL-ERROR",
        title="WebView proceeds through TLS errors",
        severity="critical",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-295",
        glob="*.java",
        confidence="likely",
        # Anchor on the callback itself, not on a declared class name: the
        # dominant idiom is the anonymous `new WebViewClient() {...}` client
        # (and every Kotlin `object : WebViewClient()`), which has no class
        # declaration to match.  The window bounds the match to the callback
        # body and binds the SslErrorHandler parameter identifier so an unrelated `.proceed()` elsewhere cannot trigger it.
        # The parameter-list windows are bounded, not `[^)]*`: an unbound
        # character class in front of a repeated group made the scan quadratic
        # on a source file with many unclosed/`onReceivedSslError(`-like
        # fragments (a ReDoS: 800k chars hung the scanner for minutes), and a
        # real signature (WebView, SslErrorHandler, SslError + a couple of
        # annotations) fits comfortably in 200 chars.
        regex=(r'onReceivedSslError\s*\([^)]{0,200}(?:(?:final|@\w{0,40})\s+){0,4}'
               r'(?:[A-Za-z0-9_.]+\.)?SslErrorHandler\s+(\w+)[^)]{0,200}\)'
               r'(?:(?!@Override|public|private|protected|fun|\bclass\b)[\s\S]){0,400}?\b\1\s*\.\s*proceed\s*\('
               r'|onReceivedSslError\s*\([^)]{0,200}(\w+)\s*:\s*(?:[A-Za-z0-9_.]+\.)?SslErrorHandler\??[^)]{0,200}\)'
               r'(?:(?!@Override|public|private|protected|fun|\bclass\b)[\s\S]){0,400}?\b\2\s*\??\.\s*proceed\s*\('),
        note="Ignoring certificate errors permits silent MITM.",
    ),

    # ---------------- IPC / components ----------------
    dict(
        id="IPC-EXEC",
        title="Runtime command execution",
        severity="high",
        masvs="MASVS-PLATFORM-1",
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
        # The old alternation prefixed `get` to alternatives that already
        # contain `get` and then required another `(` immediately after, so
        # no realistic code matched at all.  Match the consumption call
        # itself: `.get<Type>Extra(`, or `getIntent()` chained into one.
        regex=(r'\.get(?:String|CharSequence|Int|Long|Boolean|Float|Double|Parcelable'
               r'|Serializable|Bundle)Extra\s*\('
               r'|getIntent\s*\(\s*\)\s*\.\s*get(?:Extras|\w*Extra)\s*\('),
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
        regex=r'PendingIntent\s*\.\s*get(?:Activity|Activities|Service|Broadcast|ForegroundService)\s*\(',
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
        regex=r'(?i)\\?"?\s*([A-Za-z0-9_.-]*?(?:api[_-]?key|apikey|secret|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|password|passwd|pwd|bearer|private[_-]?key|encryption[_-]?key)(?:[_-][A-Za-z0-9_.-]*|(?![A-Za-z])))\s*\\?"?\s*[,:]?\s*\\?"?\s*[:=]\s*\\?"([^"\\\\]{8,})\\?"',
        note="Credential-shaped literal assigned to a sensitive key name; verify whether key is restricted or public configuration.",
    ),
    dict(
        id="SECRET-PRIVATEKEY",
        title="PEM private key literal",
        severity="critical",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        glob="*.java",
        confidence="confirmed",
        regex=r'BEGIN\s+(?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED)\s+)?PRIVATE\s+KEY',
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
        regex=r'send(?:Sticky)?(?:Ordered)?Broadcast(?:AsUser)?\s*\(',
        note="Unprotected broadcasts are visible to any receiver-declaring app.",
    ),

    # ---------------- Additional IPC & Intent Security ----------------
    dict(
        id="IPC-INTENT-REDIRECT",
        title="Intent redirection / reflection vulnerability",
        severity="high",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-926",
        glob="*.java",
        confidence="likely",
        regex=r'startActivity(?:ForResult)?\s*\(\s*(?:\([A-Za-z0-9_.]*Intent\)\s*)?(?:[A-Za-z0-9_.]+(?:\(\))?\s*\.\s*)?get(?:Parcelable|Serializable)Extra(?:\s*<[^>]+>)?\s*\(',
        note="Passing unvalidated Intent extras directly to startActivity allows caller apps to launch internal, unexported activities with the app's permissions.",
    ),
    dict(
        id="IPC-CLIPBOARD-LEAK",
        title="Sensitive data copied to system clipboard",
        severity="medium",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-200",
        glob="*.java",
        confidence="likely",
        regex=r'(?i)setPrimaryClip\s*\(\s*ClipData\s*\.\s*newPlainText\s*\(\s*[^,]+,\s*(?:[A-Za-z0-9_.]*(?:password|token|secret|pin|otp|cvv|key|auth)[A-Za-z0-9_.]*|"[^"]*(?:password|token|secret|pin|otp|cvv)[^"]*")',
        note="Data copied to ClipboardManager is accessible to all foreground applications.",
    ),

    # ---------------- Additional Cryptography ----------------
    dict(
        id="CRYPTO-HARDCODED-KEY",
        title="Hardcoded symmetric key in code",
        severity="critical",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-321",
        glob="*.java",
        confidence="confirmed",
        regex=r'new\s+SecretKeySpec\s*\(\s*(?:new\s+byte\s*\[\s*\]\s*\{[^}]{8,}\}|"[^"]{8,}"\s*\.\s*getBytes\s*\()',
        note="Symmetric cryptographic keys hardcoded as byte arrays or string literals can be extracted by decompilation.",
    ),
    dict(
        id="CRYPTO-INSECURE-PRNG",
        title="Insecure PRNG used for security-sensitive operation",
        severity="high",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-338",
        glob="*.java",
        confidence="likely",
        regex=(
            r'(?i)(?:new\s+(?:java\.util\.)?Random|java\.util\.Random)\s*\([^)]*\)\s*\.\s*next(?:Bytes|Int|Long)\s*\('
            r'|(?:Random|val|var)\s+([A-Za-z0-9_]+)\s*=\s*(?:new\s+(?:java\.util\.)?Random|java\.util\.Random)\s*\([^)]*\)[\s\S]{0,1000}?\b\1\s*\.\s*nextBytes\s*\('
            r'|\b[A-Za-z0-9_]*(?:token|secret|session|nonce)[A-Za-z0-9_]*\b[^\n;/]*?Math\s*\.\s*random\s*\(\s*\)'
            r'|Math\s*\.\s*random\s*\(\s*\)[^\n;/]*?\b[A-Za-z0-9_]*(?:token|secret|session|nonce)[A-Za-z0-9_]*\b'
        ),
        note="java.util.Random and unseeded/seeded PRNGs are predictable and must not be used for cryptographic keys, salts, IVs, or tokens.",
    ),
    dict(
        id="CRYPTO-LOW-ITERATIONS",
        title="Low PBKDF2 iteration count or weak key derivation",
        severity="medium",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-916",
        glob="*.java",
        confidence="likely",
        regex=r'new\s+PBEKeySpec\s*\(\s*[^,]+,\s*[^,]+,\s*(?:[1-9][0-9]{0,3})\s*,',
        note="PBKDF2 iteration count below 10,000 is vulnerable to GPU-accelerated brute-force attacks.",
    ),

    # ---------------- Additional Storage & Database ----------------
    dict(
        id="STORE-SQLI",
        title="SQL query constructed via string concatenation (SQLi risk)",
        severity="high",
        masvs="MASVS-CODE-4",
        cwe="CWE-89",
        glob="*.java",
        confidence="likely",
        regex=(
            r'(?:rawQuery|execSQL)\s*\(\s*"(?i:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\s+[^"\n]*"\s*\+'
            r'|=\s*"\s*(?i:SELECT\b[^"\n]*\bFROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM|CREATE\s+TABLE|DROP\s+TABLE|ALTER\s+TABLE)\b[^"\n]*"\s*\+'
            r'|(?:rawQuery|execSQL)\s*\(\s*"(?i:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\s+[^"\n]*(?<!\\)\$\{?[A-Za-z_][^"\n]*"'
            r'|=\s*"\s*(?i:SELECT\b[^"\n]*\bFROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM|CREATE\s+TABLE|DROP\s+TABLE|ALTER\s+TABLE)\b[^"\n]*(?<!\\)\$\{?[A-Za-z_][^"\n]*"'
        ),
        note="Dynamic SQL queries built with string concatenation are susceptible to SQL injection.",
    ),
    dict(
        id="STORE-TEMP-FILE",
        title="Insecure temporary file creation in shared directory",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-377",
        glob="*.java",
        confidence="potential",
        regex=r'File\s*\.\s*createTempFile\s*\(\s*"[^"]*",\s*"[^"]*"\s*\)',
        note="createTempFile without a directory argument places files in the default shared temp directory.",
    ),

    # ---------------- Additional WebView ----------------
    dict(
        id="WEB-INTENT-SCHEME",
        title="Unsanitized intent:// scheme handling in WebView",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-926",
        glob="*.java",
        confidence="likely",
        # static_scan_code suppresses only when the parsed Intent enforces
        # CATEGORY_BROWSABLE, setComponent(null), and setSelector(null).
        regex=r'Intent\s*\.\s*parseUri\s*\(\s*[^,]+\s*,\s*(?:Intent\s*\.\s*)?URI_INTENT_SCHEME\s*\)',
        note="Parsing URLs with URI_INTENT_SCHEME allows web content to launch arbitrary internal components unless sanitized.",
    ),
    dict(
        id="WEB-MIXED-CONTENT",
        title="WebView permits mixed HTTP/HTTPS content",
        severity="high",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-319",
        glob="*.java",
        confidence="likely",
        regex=r'setMixedContentMode\s*\(\s*(?:WebSettings\s*\.\s*)?MIXED_CONTENT_ALWAYS_ALLOW\s*\)|setMixedContentMode\s*\(\s*0\s*\)',
        note="Allowing mixed content permits active network attackers to inject malicious scripts into HTTPS pages.",
    ),
    dict(
        id="WEB-SAFEBROWSING-DISABLED",
        title="WebView Safe Browsing explicitly disabled",
        severity="low",
        masvs="MASVS-RESILIENCE-2",
        cwe="CWE-16",
        glob="*.java",
        confidence="confirmed",
        regex=r'setSafeBrowsingEnabled\s*\(\s*false\s*\)',
        note="Disabling Safe Browsing removes built-in platform protection against known phishing and malware URLs.",
    ),

    # ---------------- Additional Targeted Secrets ----------------
    dict(
        id="SECRET-GOOGLE-API",
        title="Hardcoded Google API key",
        severity="info",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        glob="*.java",
        confidence="likely",
        regex=r'\bAIza[0-9A-Za-z\-_]{35}\b',
        note="Hardcoded Google API key found in source code; public client key, verify restrictions in Google Cloud Console.",
    ),
    dict(
        id="SECRET-AWS-KEY",
        title="Hardcoded AWS Access Key ID",
        severity="critical",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        glob="*.java",
        confidence="confirmed",
        regex=r'\bAKIA[0-9A-Z]{16}\b',
        note="Hardcoded AWS Access Key ID found; permits unauthorized AWS API access.",
    ),
    dict(
        id="SECRET-FIREBASE-URL",
        title="Hardcoded Firebase Realtime Database URL",
        severity="medium",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        glob="*.java",
        confidence="likely",
        regex=r'https://[a-zA-Z0-9-]+\.firebaseio\.com',
        note="Firebase Database URL exposed; verify database rules enforce authentication and authorization.",
    ),
    dict(
        id="SECRET-SLACK-WEBHOOK",
        title="Hardcoded Slack Incoming Webhook URL",
        severity="high",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        glob="*.java",
        confidence="confirmed",
        regex=r'https://hooks\.slack\.com/services/T[0-9A-Z_]+/B[0-9A-Z_]+/[0-9A-Za-z]+',
        note="Slack webhook URL in code permits arbitrary message posting to internal communication channels.",
    ),
    dict(
        id="SECRET-JWT-TOKEN",
        title="Hardcoded JSON Web Token (JWT)",
        severity="high",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        glob="*.java",
        confidence="likely",
        regex=r'\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+\b',
        note="Hardcoded JWT found in APK; may grant persistent session privileges or bypass authentication.",
    ),
    dict(
        id="SECRET-STRIPE-KEY",
        title="Hardcoded Stripe live secret key",
        severity="critical",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        glob="*.java",
        confidence="confirmed",
        regex=r'\bsk_live_[0-9a-zA-Z]{16,}\b',
        note="Stripe live secret key grants full access to merchant payment processing and customer records.",
    ),

    # ---------------- Platform hygiene & positive controls ----------------
    dict(
        id="PLAT-TAPJACKING-PROTECTED",
        title="Touch filtering enabled (tapjacking protection)",
        severity="info",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1021",
        glob="*.java",
        confidence="confirmed",
        regex=r'\bsetFilterTouchesWhenObscured\s*\(\s*true\s*\)|\bsetHideOverlayWindows\s*\(\s*true\s*\)',
        note="Positive control: view filters obscured touches or hides non-system overlay windows.",
    ),
    dict(
        id="PLAT-ENCRYPTED-SP",
        title="Deprecated EncryptedSharedPreferences / MasterKey used",
        severity="info",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="confirmed",
        regex=r'EncryptedSharedPreferences|MasterKey',
        note="Deprecated API: androidx.security:security-crypto (EncryptedSharedPreferences/MasterKey) is deprecated by Google; migrate to Jetpack DataStore encrypted with Tink AEAD backed by AndroidKeyStore.",
    ),
    dict(
        id="STORE-ENCRYPTED-DATASTORE",
        title="Encrypted Jetpack DataStore (Tink AEAD / Keystore-backed)",
        severity="info",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="confirmed",
        # Anchors on Jetpack DataStore creation/delegate/Serializer; static.scan_code()
        # requires Tink (Aead/StreamingAead/AndroidKeysetManager) or AndroidKeyStore+Cipher.
        regex=(
            r'DataStoreFactory(?:\s*\.\s*INSTANCE)?\s*\.\s*create\s*\('
            r'|\bby\s+(?:preferencesDataStore|dataStore)\s*\('
            r'|\bdataStore\s*\([^;\n]{0,200}(?:serializer|fileName)'
            r'|(?:class|object)\s+[A-Za-z_][A-Za-z0-9_]*[^{;\n]{0,120}\bSerializer\s*<'
        ),
        note="Positive control: Jetpack DataStore paired with Tink AEAD or AndroidKeyStore encryption.",
    ),

    # ---------------- Authentication & privacy ----------------
    dict(
        id="AUTH-BIOMETRIC-NO-CRYPTO",
        title="BiometricPrompt used without a CryptoObject",
        severity="medium",
        masvs="MASVS-AUTH-2",
        cwe="CWE-307",
        glob="*.java",
        confidence="potential",
        # authenticate() that is not crypto-bound gates on biometric presence
        # only; a succeeding authentication does not release a key.
        # static_scan_code verifies the balanced call arguments for CryptoObject.
        regex=r'BiometricPrompt[\s\S]{0,800}?\.authenticate\s*\(',
        note="BiometricPrompt.authenticate without a CryptoObject only checks presence, not identity-bound key release.",
    ),
    dict(
        id="PRIV-APP-VISIBILITY",
        title="Installed-application enumeration",
        severity="medium",
        masvs="MASVS-PRIVACY-2",
        cwe="CWE-200",
        glob="*.java",
        confidence="potential",
        regex=r'\.(?:getInstalledPackages|getInstalledApplications)\s*\(',
        note="Enumerating installed apps fingerprints the device and other vendors' software; avoid unless required.",
    ),

    # ---------------- Crypto padding & TLS authentication ----------------
    dict(
        id="CRYPTO-RSA-PKCS1",
        title="RSA used with PKCS#1 v1.5 padding",
        severity="high",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-327",
        glob="*.java",
        confidence="likely",
        regex=r'Cipher\s*\.\s*getInstance\s*\(\s*"RSA/ECB(?:/(?:PKCS1Padding|NoPadding))?"',
        note="PKCS#1 v1.5 padding is exposed to Bleichenbacher/padding-oracle attacks; use OAEPWithSHA-256AndMGF1Padding.",
    ),
    dict(
        id="WEB-HTTPAUTH-PROCEED",
        title="WebView HTTP authentication credentials supplied",
        severity="high",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-287",
        glob="*.java",
        confidence="likely",
        regex=(
            r'onReceivedHttpAuthRequest\s*\([^)]*(?:(?:final|@\w+)\s+)*(?:[A-Za-z0-9_.]+\.)?HttpAuthHandler\s+(\w+)[^)]*\)'
            r'(?:(?!@Override|public|private|protected|fun|\bclass\b)[\s\S]){0,400}?\b\1\s*\.\s*proceed\s*\('
            r'|onReceivedHttpAuthRequest\s*\([^)]*(\w+)\s*:\s*(?:[A-Za-z0-9_.]+\.)?HttpAuthHandler\??[^)]*\)'
            r'(?:(?!@Override|public|private|protected|fun|\bclass\b)[\s\S]){0,400}?\b\2\s*\??\.\s*proceed\s*\('
        ),
        note="Proceeding with HTTP auth credentials in a WebView sends them to any realm the page claims.",
    ),
    dict(
        id="WEB-UNIVERSAL-FILE-ACCESS",
        title="WebView universal file access enabled",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-79",
        glob="*.java",
        confidence="likely",
        regex=r'setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)',
        note="file:// content may then request any origin, letting local files be read by injected script.",
    ),

    # ---------------- Broadcast registration (targetSdk-gated) ----------------
    dict(
        id="IPC-RECEIVER-UNEXPORTED",
        title="registerReceiver without RECEIVER_NOT_EXPORTED",
        severity="medium",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-925",
        glob="*.java",
        confidence="potential",
        # Only required on targetSdk 34+, so the rule is skipped when the
        # manifest declares a lower targetSdkVersion (see static.scan_code).
        min_target_sdk=34,
        # RECEIVER_EXPORTED is also an explicit (valid) answer on 34+; only a
        # missing flags argument is a defect (verified in static_scan_code).
        regex=r'\bregisterReceiver\s*\(',
        note="On Android 14+ context-registered receivers must pass RECEIVER_NOT_EXPORTED or the app crashes; without it the receiver is also open to other apps.",
    ),
    dict(
        id="IPC-PENDING-UNSAFE-IMPLICIT",
        title="PendingIntent opts into FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT (Android 14+)",
        severity="high",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1022",
        glob="*.java",
        confidence="likely",
        min_target_sdk=34,
        regex=r'\bFLAG_ALLOW_UNSAFE_IMPLICIT_INTENT\b',
        note="Android 14+ blocks mutable implicit PendingIntents by default; setting FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT re-exposes the PendingIntent to hijacking.",
    ),
    dict(
        id="IPC-UNTYPED-PARCELABLE",
        title="Legacy untyped getParcelableExtra/getSerializableExtra used on Android 13+",
        severity="medium",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-502",
        glob="*.java",
        confidence="potential",
        min_target_sdk=33,
        # Android 13 (API 33) introduced type-safe (String, Class<T>) overloads;
        # static_scan_code.py skips 2-arg type-safe calls and SDK_INT>=33 branches.
        regex=r'\.(?:getParcelable(?:Array(?:List)?)?Extra|getSerializableExtra)\s*(?:<[^>]+>\s*)?\(',
        note="Android 13+ deprecates untyped getParcelableExtra(String)/getSerializableExtra(String); pass the expected Class<T> via getParcelableExtra(name, Clazz.class) or IntentCompat.",
    ),

    # ---------------- Deserialization ----------------
    dict(
        id="CODE-DESERIALIZE",
        title="Java native deserialization (ObjectInputStream.readObject)",
        severity="high",
        masvs="MASVS-CODE-4",
        cwe="CWE-502",
        glob="*.java",
        confidence="potential",
        # Construction or an actual readObject() call - a bare class-name
        # mention (import, comment, field type) must not fire.
        regex=r'new\s+(?:java\.io\.)?ObjectInputStream\s*\(|\.readObject\s*\(\s*\)',
        note="Deserializing attacker-influenced bytes enables gadget-chain RCE; use an allow-listing ObjectInputStream or avoid Java serialization entirely.",
    ),

    # ---------------- Privacy: device identifiers, SMS, location ----------------
    dict(
        id="PRIV-DEVICE-ID",
        title="Persistent device identifier read (IMEI / phone number / SIM)",
        severity="medium",
        masvs="MASVS-PRIVACY-2",
        cwe="CWE-200",
        glob="*.java",
        confidence="potential",
        regex=r'\.(?:getDeviceId|getImei|getMeid|getLine1Number|getSubscriberId|getSimSerialNumber)\s*\(',
        note="IMEI and phone number are persistent, non-resettable identifiers; Android 10+ restricts them and Play policy requires a declared justification.",
    ),
    dict(
        id="PRIV-SMS",
        title="SMS send or inbox access",
        severity="high",
        masvs="MASVS-PRIVACY-2",
        cwe="CWE-200",
        glob="*.java",
        confidence="likely",
        # send*Message exist only on SmsManager, so a bare call matches
        # whether the instance came from getDefault() or a field/parameter.
        regex=r'\.send(?:Text|MultipartText|Data)Message\s*\(|content://sms\b',
        note="Sending SMS can exfiltrate OTPs or trigger premium-rate charges; querying content://sms exposes the user's message history to the app.",
    ),
    dict(
        id="PRIV-LOCATION",
        title="Location tracking requested",
        severity="medium",
        masvs="MASVS-PRIVACY-2",
        cwe="CWE-200",
        glob="*.java",
        confidence="likely",
        regex=r'\.(?:requestLocationUpdates|requestSingleUpdate|getLastKnownLocation)\s*\(',
        note="Location collection must be consented, minimised and justified; background location needs a separate runtime permission on Android 10+.",
    ),

    # ---------------- Crypto hardening gaps ----------------
    dict(
        id="CRYPTO-WEAK-CIPHER",
        title='Broken cipher requested by bare name ("DES"/"RC4"/...)',
        severity="high",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-327",
        glob="*.java",
        confidence="likely",
        # CRYPTO-LEGACY only catches the "ALG/mode/padding" form; a bare
        # algorithm name silently defaults to ECB + PKCS5 padding.
        regex=r'Cipher\s*\.\s*getInstance\s*\(\s*"(?:DES|DESede|RC2|RC4|ARCFOUR|Blowfish)"\s*[,)]',
        note='A bare "DES" or "RC4" request defaults to ECB mode with PKCS5 padding; these ciphers are broken and must not protect data.',
    ),
    dict(
        id="CRYPTO-KEYSTORE-NO-AUTH",
        title="Keystore key created without user-authentication binding",
        severity="medium",
        masvs="MASVS-AUTH-2",
        cwe="CWE-326",
        glob="*.java",
        confidence="potential",
        # Anchors on KeyGenParameterSpec.Builder(; static.scan_code() inspects
        # both fluent single-statement chains and split-statement variable
        # builders to confirm whether setUserAuthenticationRequired(true) precedes .build().
        regex=r'KeyGenParameterSpec\s*\.\s*Builder\s*\(',
        note="A key without setUserAuthenticationRequired(true) is usable by any code running as the app after a single device unlock; keys meant to be biometric-bound must set it.",
    ),

    # ---------------- Overlay / social-engineering surface ----------------
    dict(
        id="PLAT-OVERLAY-WINDOW",
        title="System overlay window type used",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1021",
        glob="*.java",
        confidence="likely",
        regex=r'\bTYPE_(?:APPLICATION_OVERLAY|SYSTEM_ALERT|SYSTEM_OVERLAY|PHONE|SYSTEM_ERROR)\b',
        note="Overlay windows can cover the app's own UI to phish credentials (tapjacking); they need SYSTEM_ALERT_WINDOW and are restricted for normal apps on Android 10+.",
    ),

    # ---------------- Positive control: code-level pinning ----------------
    dict(
        id="NET-CERT-PINNING",
        title="Certificate pinning in code (CertificatePinner)",
        severity="info",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-295",
        glob="*.java",
        confidence="confirmed",
        # Actual use only: construction, the OkHttp setter, or a Builder
        # chain - a bare import or Javadoc mention is not a control.
        regex=r'new\s+CertificatePinner\b|\.certificatePinner\s*\(|CertificatePinner\s*\.\s*Builder\s*\(',
        note="Positive control: an OkHttp CertificatePinner binds connections to expected public keys.",
    ),
    dict(
        id="IPC-PROVIDER-OPENFILE",
        title="ContentProvider openFile path traversal exposure",
        severity="medium",
        masvs="MASVS-CODE-4",
        cwe="CWE-22",
        glob="*.java",
        confidence="potential",
        regex=r'(?:ParcelFileDescriptor\s+openFile|public\s+ParcelFileDescriptor\s+openFile)\s*\([^\)]*\)[\s\S]{0,350}?new\s+File\s*\(',
        note="ContentProvider.openFile implementations must canonicalize paths to prevent directory traversal via crafted URIs.",
    ),
    dict(
        id="CODE-ZIP-SLIP",
        title="Arbitrary file overwrite via Zip Slip traversal",
        severity="high",
        masvs="MASVS-CODE-4",
        cwe="CWE-22",
        glob="*.java",
        confidence="potential",
        regex=r'(?:ZipEntry|ArchiveEntry)[\s\S]{0,300}?getName\s*\(\)[\s\S]{0,350}?new\s+File\s*\(|(?:ZipEntry|ArchiveEntry)[\s\S]{0,300}?new\s+File\s*\([^\n;]{0,200}?getName\s*\(\s*\)',
        note="Extracting archive entries using getName() without canonicalization allows malicious archives to overwrite arbitrary files (Zip Slip).",
    ),
    dict(
        id="CRYPTO-TIMING-COMPARE",
        title="Timing attack vulnerability in signature or digest comparison",
        severity="medium",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-208",
        glob="*.java",
        confidence="potential",
        regex=r'(?:(?:GET_SIGNATURES|GET_SIGNING_CERTIFICATES|signatures\[\d+\]|signatures\[0\]|expectedSignature|computedSignature|signatureHash)[^;]{0,100}?(?:\.equals\s*\(|==\s*(?!null\b|true\b|false\b)[a-zA-Z_])|Arrays\.equals\s*\([^;]{0,200}?(?:computedSignature|expectedSignature|signatureHash|signatures))',
        note="Cryptographic signature and digest comparisons must use constant-time comparison (MessageDigest.isEqual) to prevent timing side-channel attacks.",
    ),
    dict(
        id="WEB-INTENT-REDIRECT",
        title="Arbitrary intent redirection or URL load in shouldOverrideUrlLoading",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-926",
        glob="*.java",
        confidence="potential",
        regex=r'shouldOverrideUrlLoading\s*\([^)]*\)[\s\S]{0,400}?(?:startActivity|parseUri|loadUrl)\s*\(',
        note="shouldOverrideUrlLoading implementations launching external intents or loading unvalidated URLs allow attackers to trigger arbitrary activities or bypass origin restrictions.",
    ),
    dict(
        id="IPC-PENDING-BUILDER",
        title="PendingIntent created with variable flags (potential mutability)",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1022",
        glob="*.java",
        confidence="potential",
        regex=r'PendingIntent\.get(?:Activity|Service|Broadcast|ForegroundService)\s*\([^;]{0,300}?(?:flags|flag|flg|pendingFlags|intFlags)',
        note="PendingIntent creation using variable flag expressions may omit FLAG_IMMUTABLE, leaving the intent vulnerable to modification by unauthorized apps.",
    ),
    dict(
        id="KT-STATIC-IV",
        title="Hardcoded initialization vector in Kotlin (byteArrayOf)",
        severity="medium",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-1204",
        glob="*.kt",
        confidence="potential",
        regex=(
            r'(?:'
            r'(?:val|var|const\s+val)\s+[A-Za-z0-9_]*(?:[iI][vV]|[nN]once|[sS]alt|[vV]ector)[A-Za-z0-9_]*'
            r'(?:\s*:\s*ByteArray)?\s*=\s*byteArrayOf\s*\(\s*(?:(?:0x[0-9a-fA-F]+|-?\d+)\s*,\s*){3,}(?:0x[0-9a-fA-F]+|-?\d+)'
            r'|(?:IvParameterSpec|GCMParameterSpec)\s*\([^()\n]{0,80}?byteArrayOf\s*\(\s*(?:0x[0-9a-fA-F]+|-?\d+)\s*,\s*(?:0x[0-9a-fA-F]+|-?\d+)'
            r'|(?:byte\s*\[\s*\]|ByteArray)\s+[a-zA-Z0-9_]*(?:[iI][vV]|[nN]once|[sS]alt)[a-zA-Z0-9_]*\s*=\s*(?:new\s+byte\s*\[\s*\]\s*)?\{'
            r'|IvParameterSpec\s*\(\s*new\s+byte\s*\[\s*\]\s*\{\s*(?:0x[0-9a-fA-F]+|-?\d+)\s*,'
            r')'
        ),
        note="Hardcoded byte array used as initialization vector or cryptographic parameter in Kotlin.",
    ),
    dict(
        id="KT-WEBVIEW-CLIENT",
        title="Insecure WebViewClient object expression in Kotlin",
        severity="high",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-295",
        glob="*.kt",
        confidence="likely",
        regex=r'(?:object\s*:\s*WebViewClient|new\s+WebViewClient)\s*\(\s*\)[\s\S]{0,350}?onReceivedSslError[\s\S]{0,200}?proceed\s*\(',
        note="Kotlin WebViewClient object expression proceeds through SSL errors unconditionally.",
    ),
    dict(
        id="KT-CLEARTEXT",
        title="Cleartext HTTP endpoint in Kotlin coroutine / suspending call",
        severity="high",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-319",
        glob="*.kt",
        confidence="likely",
        regex=rf'(?:suspend\s+fun|withContext|launch|async|Continuation<|BuildersKt\.(?:launch|withContext))[\s\S]{{0,250}}?"(?:http|ws)://{_NET_CLEARTEXT_LOOKAHEAD}',
        note="Cleartext HTTP or WebSocket endpoint used within Kotlin coroutine or suspending function.",
    ),
    dict(
        id="KT-COMPANION-SECRET",
        title="Hardcoded credential in Kotlin companion object",
        severity="high",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        glob="*.kt",
        confidence="potential",
        regex=r'(?:companion\s+object|class\s+Companion|"Companion")[\s\S]{0,400}?(?:const\s+val|val|(?:public\s+)?static\s+final\s+String)\s+[a-zA-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|API_KEY)[a-zA-Z0-9_]*\s*=\s*"[^"]{8,}"',
        note="Hardcoded credential constant defined in Kotlin companion object.",
    ),
    dict(
        id="STORE-ENCRYPTED-DB",
        title="Encrypted database in use (SQLCipher)",
        severity="info",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="confirmed",
        regex=r'net\.sqlcipher\b|SQLiteDatabase\.openOrCreateDatabase\s*\([^,]+,[^,]+,[^)]*cipher|SQLiteDatabase\.loadLibs\s*\(',
        note="Positive control: SQLCipher encrypted database engine in use.",
    ),
    dict(
        id="STORE-PLAINTEXT-DB",
        title="Plaintext SQLite database used for credential or sensitive storage",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="potential",
        regex=r'openOrCreateDatabase\s*\(\s*"[^"]*(?:user|cred|account|token|secret|auth|login|pass)[^"]*"\s*,|(?:SQLiteOpenHelper|SQLiteDatabase)[\s\S]{0,250}?(?:user|cred|account|token|secret|auth|login|pass)[\s\S]{0,100}?(?:getWritableDatabase|getReadableDatabase)\s*\(',
        note="Plaintext SQLite database creation or access for credentials/tokens without database-level encryption.",
    ),
    dict(
        id="WEB-SAVE-PASSWORD",
        title="WebView password saving enabled (setSavePassword)",
        severity="low",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="potential",
        regex=r'setSavePassword\s*\(\s*true\s*\)',
        note="WebView password saving is enabled; stored credentials may be accessible in plaintext.",
    ),
    dict(
        id="WEB-ASSET-LOADER",
        title="Secure local asset loading via WebViewAssetLoader",
        severity="info",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-926",
        glob="*.java",
        confidence="confirmed",
        regex=r'WebViewAssetLoader(?:\.Builder)?',
        note="Positive control: WebViewAssetLoader used for secure domain-intercepted local asset loading.",
    ),
    dict(
        id="WEB-RENDER-CRASH",
        title="WebView renderer process termination handler (onRenderProcessGone)",
        severity="info",
        masvs="MASVS-RESILIENCE-1",
        cwe="CWE-755",
        glob="*.java",
        confidence="confirmed",
        regex=r'onRenderProcessGone\s*\(',
        note="WebView renderer process termination handler implemented to prevent application crashes.",
    ),
    dict(
        id="CRYPTO-ATTESTATION-CHALLENGE",
        title="Keystore key attestation with static or missing challenge",
        severity="medium",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-326",
        glob="*.java",
        confidence="potential",
        regex=r'setAttestationChallenge\s*\(\s*(?:null|"[^"]*"\.getBytes\s*\([^)]*\)|new\s+byte\s*\[[^\]]*\](?:\s*\{)?)',
        note="Keystore key attestation configured with a static, hardcoded, or null challenge string instead of a fresh server-provided nonce.",
    ),
    dict(
        id="CRYPTO-KEY-PROTECTION",
        title="KeyProtection imported key without user-authentication binding",
        severity="medium",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-326",
        glob="*.java",
        confidence="potential",
        # Anchors on KeyProtection.Builder(; static.scan_code() validates both
        # fluent and cross-statement builder chains for setUserAuthenticationRequired(true).
        regex=r'KeyProtection\s*\.\s*Builder\s*\(',
        note="Imported KeyProtection key lacks setUserAuthenticationRequired(true), allowing key access without user authentication.",
    ),
    dict(
        id="CRYPTO-BIOMETRIC-INVALIDATION",
        title="Biometric enrollment invalidation disabled on Keystore key",
        severity="medium",
        masvs="MASVS-AUTH-2",
        cwe="CWE-287",
        glob="*.java",
        confidence="potential",
        regex=r'setInvalidatedByBiometricEnrollment\s*\(\s*false\s*\)',
        note="Keystore key explicitly disables biometric enrollment invalidation; newly enrolled fingerprints will still be able to use the key.",
    ),
    dict(
        id="CRYPTO-WEAK-RSA-KEY",
        title="RSA key size below 2048 bits",
        severity="high",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-326",
        glob="*.java",
        confidence="likely",
        regex=(
            r'KeyPairGenerator\s*\.\s*getInstance\s*\(\s*"RSA"[^)]*\)[\s\S]{0,400}?\.initialize\s*\(\s*(?:512|768|1024|1536|[1-9]\d{2})\b'
            r'|RSAKeyGenParameterSpec\s*\(\s*(?:512|768|1024|1536|[1-9]\d{2})\b'
            r'|KEY_ALGORITHM_RSA[\s\S]{0,500}?\.setKeySize\s*\(\s*(?:512|768|1024|1536|[1-9]\d{2})\b'
        ),
        note="RSA keys shorter than 2048 bits are weak against factoring attacks; generate >= 2048-bit RSA keys or use EC P-256.",
    ),
    dict(
        id="CRYPTO-WEAK-EC-CURVE",
        title="Weak or deprecated elliptic curve parameter",
        severity="medium",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-326",
        glob="*.java",
        confidence="likely",
        regex=r'ECGenParameterSpec\s*\(\s*"(?:secp112r[12]|secp128r[12]|secp160[rk][12]|secp192[rk]1|prime192v[123]|sect113r[12]|sect131r[12]|sect163[rk][12]|sect193r[12]|c2pnb\d+|c2tnb191v\d+|P-192|B-163|K-163)"\s*\)',
        note="Elliptic curves under 224 bits provide less than 112-bit security; use secp256r1 (P-256) or stronger.",
    ),
    dict(
        id="CRYPTO-PRNG-STATIC-SEED",
        title="SecureRandom seeded with static or caller-supplied seed",
        severity="high",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-337",
        glob="*.java",
        confidence="likely",
        regex=(
            # The .setSeed receiver must be the variable declared as
            # SecureRandom: a loose proximity bind flagged
            # `SecureRandom sr = …; rnd.setSeed(…)` on an unrelated
            # java.util.Random instance.  Capture groups are per-branch
            # (branch 1 owns group 1, the Kotlin-inferred branch group 2, the
            # typed-Kotlin branch group 3) — the backreferences match.
            r'\b(?:java\.security\.)?SecureRandom\s+(\w+)\s*(?:=|;)[\s\S]{0,400}?\b\1\s*\.\s*setSeed\s*\('
            r'|(?:val|var)\s+(\w+)\s*=\s*(?:new\s+)?(?:java\.security\.)?SecureRandom\s*(?:\(|\.\s*getInstanceStrong\s*\()[\s\S]{0,400}?\b\2\s*\.\s*setSeed\s*\('
            r'|(?:val|var)\s+(\w+)\s*:\s*(?:java\.security\.)?SecureRandom\s*=[\s\S]{0,400}?\b\3\s*\.\s*setSeed\s*\('
            r'|(?:new\s+)?(?:java\.security\.)?SecureRandom\s*(?:\(\s*\)|\.\s*getInstanceStrong\s*\(\s*\))\s*\.\s*setSeed\s*\('
            r'|\bsecureRandom\w*\s*\.\s*setSeed\s*\('
            r'|new\s+(?:java\.security\.)?SecureRandom\s*\(\s*[^)\s][^)]*\)'
        ),
        note="Seeding SecureRandom explicitly makes PRNG state predictable on Android; rely on the default no-argument SecureRandom() constructor.",
    ),
    dict(
        id="CRYPTO-GCM-IV-REUSE",
        title="Static or reused GCM nonce / initialization vector",
        severity="high",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-323",
        glob="*.java",
        confidence="potential",
        regex=(
            r'byte\s*\[\s*\]\s+(\w+)\s*=\s*(?:new\s+byte\s*\[\s*\]\s*)?\{[^}]{8,}\}[\s\S]{0,500}?GCMParameterSpec\s*\([^,]+,\s*\1\b'
            r'|(\w+)\s*=\s*new\s+byte\s*\[\s*\]\s*\{[^}]{8,}\}[\s\S]{0,500}?GCMParameterSpec\s*\([^,]+,\s*\2\b'
            r'|GCMParameterSpec\s*\([^,]+,\s*(?:new\s+byte\s*\[\s*\]\s*)?\{[^}]{8,}\}'
            r'|(?:val|var)\s+(\w+)\s*=\s*byteArrayOf\s*\([^)]{8,}\)[\s\S]{0,500}?GCMParameterSpec\s*\([^,]+,\s*\3\b'
            r'|GCMParameterSpec\s*\([^,]+,\s*byteArrayOf\s*\([^)]{8,}\)'
            r'|private\s+(?:static\s+)?(?:final\s+)?GCMParameterSpec\b'
        ),
        note="Reusing an IV/nonce with the same AES-GCM key compromises confidentiality and allows GHASH authentication key recovery; generate a fresh random nonce per message.",
    ),
    dict(
        id="PRIV-CLIPBOARD-SENSITIVE",
        title="Clipboard write without Android 13+ EXTRA_IS_SENSITIVE flag",
        severity="medium",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-200",
        glob="*.java",
        confidence="potential",
        min_target_sdk=33,
        # Anchors on ClipData.newPlainText / setPrimaryClip; static.scan_code()
        # skips calls paired with EXTRA_IS_SENSITIVE set to true.
        regex=r'ClipData\s*\.\s*newPlainText\s*\(|setPrimaryClip\s*\(',
        note="Clipboard contents are previewed in the OS clipboard editor and readable by foreground apps unless ClipDescription.EXTRA_IS_SENSITIVE is set to true.",
    ),
    dict(
        id="STORE-UNENCRYPTED-REALM",
        title="Realm database configured without encryptionKey",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="potential",
        # static.scan_code() checks the builder chain for .encryptionKey(.
        regex=r'RealmConfiguration\s*\.\s*Builder\s*\(',
        note="Realm databases are stored unencrypted on disk unless .encryptionKey(...) is configured on RealmConfiguration.Builder.",
    ),
    dict(
        id="STORE-UNENCRYPTED-ROOM",
        title="Room database created without SQLCipher openHelperFactory",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="potential",
        # static.scan_code() checks the builder chain for .openHelperFactory(.
        regex=r'Room\s*\.\s*databaseBuilder\s*\(',
        note="Room persists SQLite tables in plaintext unless configured with an encrypted SupportSQLiteOpenHelper.Factory via .openHelperFactory(...).",
    ),
    dict(
        id="STORE-UNENCRYPTED-MMKV",
        title="MMKV store initialized without encryption cryptKey",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="potential",
        # static.scan_code() inspects arguments to verify whether a non-null cryptKey is supplied.
        regex=r'MMKV\s*\.\s*(?:defaultMMKV|mmkvWithID)\s*\(',
        note="MMKV stores key-value pairs in plaintext mmap files unless initialized with a non-null cryptKey parameter.",
    ),
    dict(
        id="PLAT-NOTIFICATION-VISIBILITY",
        title="Notification exposes sensitive or lock-screen-visible content",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-200",
        glob="*.java",
        confidence="potential",
        # Matches explicit VISIBILITY_PUBLIC or Notification*.Builder chains whose
        # context contains sensitive terms without VISIBILITY_PRIVATE/VISIBILITY_SECRET.
        regex=(
            r'\.set(?:Lockscreen)?Visibility\s*\(\s*(?:Notification(?:Compat)?\s*\.\s*)?VISIBILITY_PUBLIC\s*\)'
            r'|Notification(?:Compat)?\s*\.\s*Builder\s*\('
        ),
        note="Setting VISIBILITY_PUBLIC or building sensitive notifications without VISIBILITY_PRIVATE/VISIBILITY_SECRET exposes OTPs, balances, or tokens on the lock screen.",
    ),

    # ---------------- UI / Tapjacking / Keyboard Hygiene ----------------
    dict(
        id="PLAT-SCREEN-PROTECTION",
        title="Screen capture and recents snapshot protection enabled",
        severity="info",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-200",
        glob="*.java",
        confidence="confirmed",
        regex=(
            r'(?:setFlags|addFlags)\s*\([^)]*(?:\bFLAG_SECURE\b|\b(?:8192|0x2000)\s*,\s*(?:8192|0x2000)\b)'
            r'|getWindow\s*\(\s*\)\s*(?:\.|->)?\s*(?:setFlags|addFlags)\s*\([^)]*\b(?:8192|0x2000)\b'
            r'|\.flags\b[^;\n]{0,40}\bFLAG_SECURE\b'
            r'|\bsetRecentsScreenshotEnabled\s*\(\s*false\s*\)'
            r'|\b(?:GL)?SurfaceView\b[^;\n]{0,60}\.setSecure\s*\(\s*true\s*\)'
            r'|\b(?:[A-Za-z_]*[Ss]urface\w*|[A-Za-z_]*[Gg]l(?:[Ss]urface)?[Vv]iew)\s*\.\s*setSecure\s*\(\s*true\s*\)'
            r'|SecureFlagPolicy\s*\.\s*SecureOn\b'
        ),
        note="Positive control: screen capture or recent-apps task snapshot capture is restricted on the UI surface.",
    ),
    dict(
        id="PLAT-SCREEN-CAPTURE-DISABLED",
        title="Screen capture or recents snapshot protection explicitly disabled",
        severity="low",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-200",
        glob="*.java",
        confidence="likely",
        regex=(
            r'\.clearFlags\s*\([^)]*(?:\bFLAG_SECURE\b|\b(?:8192|0x2000)\b)'
            r'|\bsetRecentsScreenshotEnabled\s*\(\s*true\s*\)'
            r'|\b(?:GL)?SurfaceView\b[^;\n]{0,60}\.setSecure\s*\(\s*false\s*\)'
            r'|\b(?:[A-Za-z_]*[Ss]urface\w*|[A-Za-z_]*[Gg]l(?:[Ss]urface)?[Vv]iew)\s*\.\s*setSecure\s*\(\s*false\s*\)'
            r'|SecureFlagPolicy\s*\.\s*SecureOff\b'
        ),
        note="Explicitly clearing FLAG_SECURE, enabling recents screenshots, or disabling SurfaceView secure mode allows UI frames to be captured; intentionally rated low/likely because legitimate callers may toggle capture protection on non-sensitive screens.",
    ),
    dict(
        id="PLAT-TAPJACKING-DISABLED",
        title="Tapjacking / obscured-touch filtering explicitly disabled or bypassed",
        severity="low",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1021",
        glob="*.java",
        confidence="likely",
        regex=(
            r'\bsetFilterTouchesWhenObscured\s*\(\s*false\s*\)'
            r'|\bsetHideOverlayWindows\s*\(\s*false\s*\)'
            r'|\bonFilterTouchEventForSecurity\s*\([^)]*\)'
        ),
        note="Disabling filterTouchesWhenObscured/setHideOverlayWindows or returning true in onFilterTouchEventForSecurity allows overlay tapjacking.",
    ),
    dict(
        id="PLAT-KEYBOARD-CACHE",
        title="Sensitive UI input lacks keyboard cache suppression",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-200",
        glob="*.java",
        confidence="likely",
        regex=r'\.setInputType\s*\([^)]+\)',
        note="Sensitive inputs (password, PIN, OTP, CVV, passphrase) without password variation or TYPE_TEXT_FLAG_NO_SUGGESTIONS risk IME dictionary caching and autocomplete leakage.",
    ),
    dict(
        id="PLAT-KEYBOARD-CACHE-DISABLED",
        title="Keyboard dictionary caching suppressed on sensitive input",
        severity="info",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-200",
        glob="*.java",
        confidence="confirmed",
        regex=(
            r'\bTYPE_(?:TEXT|NUMBER)_VARIATION_(?:PASSWORD|VISIBLE_PASSWORD|WEB_PASSWORD)\b'
            r'|\bTYPE_TEXT_FLAG_NO_SUGGESTIONS\b'
            r'|KeyboardType\s*\.\s*Password\b'
        ),
        note="Positive control: password inputType variations or TYPE_TEXT_FLAG_NO_SUGGESTIONS suppress IME dictionary learning.",
    ),
    dict(
        id="AUTH-AUTOFILL-BLOCKED",
        title="Autofill explicitly disabled on credential input field",
        severity="low",
        masvs="MASVS-AUTH-1",
        cwe="CWE-287",
        glob="*.java",
        confidence="likely",
        regex=r'\.setImportantForAutofill\s*\([^)]*\bIMPORTANT_FOR_AUTOFILL_NO(?:_EXCLUDE_DESCENDANTS)?\b',
        note="Disabling autofill on persistent credential fields (username, email, password, passphrase) hinders credential-manager integration and encourages weak password reuse; transient OTP/PIN/CVV/CAPTCHA fields are excluded.",
    ),
    dict(
        id="AUTH-CREDENTIAL-AUTOFILL",
        title="Credential-provider autofill hints configured",
        severity="info",
        masvs="MASVS-AUTH-1",
        cwe="CWE-287",
        glob="*.java",
        confidence="confirmed",
        regex=(
            r'\bAUTOFILL_HINT_(?:PASSWORD|NEW_PASSWORD|USERNAME|EMAIL_ADDRESS|CREDIT_CARD_NUMBER|CREDIT_CARD_SECURITY_CODE)\b'
            r'|\.setAutofillHints\s*\([^)]*(?:AUTOFILL_HINT_|"(?:password|newPassword|username|emailAddress)")'
            r'|\b(?:GetCredentialRequest|CreatePasswordRequest)\b'
        ),
        note="Positive control: credential autofill hints or CredentialManager APIs enable secure password manager integration.",
    ),
    dict(
        id="AUTH-BIOMETRIC-CREDENTIAL-FALLBACK",
        title="Biometric authentication allows non-biometric device credential fallback",
        severity="medium",
        masvs="MASVS-AUTH-2",
        cwe="CWE-287",
        glob="*.java",
        confidence="confirmed",
        regex=(
            r'\.setDeviceCredentialAllowed\s*\(\s*true\s*\)'
            r'|\.setAllowedAuthenticators\s*\([^)]*\bDEVICE_CREDENTIAL\b'
            r'|\.canAuthenticate\s*\([^)]*\bDEVICE_CREDENTIAL\b'
            r'|\bAUTH_DEVICE_CREDENTIAL\b'
        ),
        note="Allowing DEVICE_CREDENTIAL fallback permits PIN, pattern, or password bypass of biometric-only requirements.",
    ),
    dict(
        id="CRYPTO-DEVICE-LOCK-CHECK",
        title="Device secure lock-screen verification performed",
        severity="info",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-287",
        glob="*.java",
        confidence="confirmed",
        regex=r'\.(?:isDeviceSecure|isKeyguardSecure)\s*\(',
        note="Positive control: verifies that the device enforces a secure PIN/pattern/password lock screen before handling sensitive operations.",
    ),
    dict(
        id="CRYPTO-SIGNATURE-WEAK",
        title="Weak signature algorithm or unchecked cryptographic verification",
        severity="high",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-347",
        glob="*.java",
        confidence="likely",
        regex=(
            r'Signature\s*\.\s*getInstance\s*\(\s*"(?:NONE|MD[245]|SHA1)with(?:RSA|ECDSA|DSA)"'
            r'|^[ \t]*(?:this\s*\.\s*)?(?!Mockito\b|[A-Za-z_]*[Hh]ostname[Vv]erifier\b)[A-Za-z_]\w*\s*\.\s*verify\s*\([^;\n]+\)\s*;'
        ),
        note="Deprecated hash/NONE signature algorithms or ignoring Signature.verify() return status allows forged signatures to pass.",
    ),
    dict(
        id="NET-SSLSOCKET-NO-HOSTNAME",
        title="SSLSocket connection without explicit hostname verification",
        severity="high",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-297",
        glob="*.java",
        confidence="likely",
        regex=(
            r'(?:SSLSocketFactory\s*\.\s*getDefault\s*\(\s*\)|(?:SSLSocketFactory|sslSocketFactory|\(\s*SSLSocket\s*\))[^;\n]{0,120})\.createSocket\s*\('
            # A variable declared with the SSLSocketFactory type and used as
            # the createSocket receiver later in the method: the literal-name
            # forms above miss `SSLSocketFactory factory = …; factory.createSocket(…)`.
            r'|\bSSLSocketFactory\s+(\w+)\s*=[\s\S]{0,200}?\b\1\s*\.\s*createSocket\s*\('
            # Kotlin: the factory arrives via an `as SSLSocketFactory` cast on
            # the initializer, so the type never precedes the `=`
            # (`val factory = SSLSocketFactory.getDefault() as SSLSocketFactory`).
            r'|\b(?:val|var)\s+(\w+)\s*=[^;\n]{0,120}\bas\s+(?:[\w.]+\.)?SSLSocketFactory\b[\s\S]{0,200}?\b\2\s*\.\s*createSocket\s*\('
        ),
        note="Raw SSLSocketFactory.createSocket() does not verify server hostnames unless HostnameVerifier.verify() or HTTPS endpoint identification is explicitly enforced.",
    ),
    dict(
        id="NET-GMS-PROVIDER-UPDATED",
        title="GMS dynamic security provider updater invoked",
        severity="info",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-327",
        glob="*.java",
        confidence="confirmed",
        regex=r'ProviderInstaller\s*\.\s*installIfNeeded(?:Async)?\s*\(',
        note="Positive control: invokes Google Play Services ProviderInstaller to patch legacy TLS and OpenSSL security providers.",
    ),
    dict(
        id="IPC-IMPLICIT-SERVICE-INTENT",
        title="Implicit Intent used to start or bind a Service",
        severity="high",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-927",
        glob="*.java",
        confidence="likely",
        regex=r'\b(?:startService|startForegroundService|bindService)\s*\(\s*new\s+(?:android\.content\.)?Intent\s*\(\s*"[^"]+"\s*\)',
        note="Starting or binding a Service with an implicit action Intent allows malicious apps with matching intent-filters to intercept it.",
    ),
    dict(
        id="PLAT-DEEPLINK-UNVALIDATED",
        title="Deep-link URI routed to dangerous sink without scheme or host validation",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-939",
        glob="*.java",
        confidence="likely",
        regex=r'getIntent\s*\(\s*\)\s*\.\s*getData(?:String)?\s*\(|\.\s*getData\s*\(\s*\)\s*\.\s*getQueryParameter\s*\(',
        note="Passing unvalidated deep-link URI data to WebViews, Intents, SQL, or file APIs lets external links inject untrusted targets.",
    ),
    dict(
        id="CODE-ENFORCED-UPDATE",
        title="Play In-App Update enforcement configured",
        severity="info",
        masvs="MASVS-CODE-2",
        cwe="CWE-1104",
        glob="*.java",
        confidence="confirmed",
        regex=r'AppUpdateManagerFactory\s*\.\s*create\s*\(|\bAppUpdateType\s*\.\s*IMMEDIATE\b|startUpdateFlow(?:ForResult)?\s*\(',
        note="Positive control: integrates Google Play In-App Updates API to enforce mandatory security updates.",
    ),
    dict(
        id="CODE-STRICTMODE-LEAK",
        title="StrictMode policy left active in non-debug build",
        severity="low",
        masvs="MASVS-RESILIENCE-3",
        cwe="CWE-215",
        glob="*.java",
        confidence="likely",
        regex=r'StrictMode\s*\.\s*(?:setThreadPolicy|setVmPolicy|enableDefaults)\s*\(',
        note="StrictMode policies using penaltyLog() or enableDefaults() outside BuildConfig.DEBUG guards log internal paths, cursors, and stack traces.",
    ),
    dict(
        id="RES-APP-INTEGRITY-CHECK",
        title="APK signature or storage integrity check implemented",
        severity="info",
        masvs="MASVS-RESILIENCE-2",
        cwe="CWE-353",
        glob="*.java",
        confidence="confirmed",
        regex=r'\b(?:GET_SIGNING_CERTIFICATES|getApkContentsSigners|getSigningCertificateHistory|FileIntegrityManager)\b',
        note="Positive control: performs runtime APK signing certificate or file-system integrity verification.",
    ),
    dict(
        id="RES-DEVICE-ATTESTATION",
        title="Device hardware or Play Integrity attestation invoked",
        severity="info",
        masvs="MASVS-RESILIENCE-1",
        cwe="CWE-345",
        glob="*.java",
        confidence="confirmed",
        regex=r'\b(?:StandardIntegrityManager|IntegrityManagerFactory|IntegrityTokenRequest)\b|SafetyNet\s*\.\s*getClient\s*\(',
        note="Positive control: verifies device and app integrity with Google Play Integrity or SafetyNet attestation APIs.",
    ),
    dict(
        id="RES-DEBUGGER-DETECTION",
        title="Runtime debugger detection implemented",
        severity="info",
        masvs="MASVS-RESILIENCE-4",
        cwe="CWE-489",
        glob="*.java",
        confidence="confirmed",
        regex=r'Debug\s*\.\s*(?:isDebuggerConnected|waitingForDebugger)\s*\(|ApplicationInfo\s*\.\s*FLAG_DEBUGGABLE|["\']TracerPid["\']',
        note="Positive control: inspects runtime debugger attachment state or TracerPid to resist interactive debugging.",
    ),
    dict(
        id="RES-EMULATOR-DETECTION",
        title="Runtime emulator / virtual-device detection implemented",
        severity="info",
        masvs="MASVS-RESILIENCE-1",
        cwe="CWE-693",
        glob="*.java",
        confidence="likely",
        regex=r'(?:Build\s*\.\s*(?:FINGERPRINT|MODEL|MANUFACTURER|HARDWARE|PRODUCT|BRAND|DEVICE)[^;\n]{0,80}(?i:goldfish|ranchu|generic|sdk_gphone|vbox|genymotion|emulator|qemu)|/dev/(?:qemu_pipe|socket/qemud)|init\.svc\.qemud|ro\.kernel\.qemu)',
        note="Positive control: inspects device build properties or QEMU artifacts to detect emulated execution environments.",
    ),
]

COMPILED = [
    dict(rule, regex_c=re.compile(rule["regex"], re.MULTILINE)) for rule in RULES
]

# Rules applied to ASCII strings extracted from bundled native libraries.
# .so files are not decompiled by jadx, so this is the only code-level
# coverage native code receives.
NATIVE_RULES = [
    dict(
        id="NATIVE-CLEARTEXT",
        title="Cleartext HTTP endpoint in native code",
        severity="medium",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-319",
        confidence="likely",
        # Schemes and hosts are case-insensitive, so HTTP:// counts too.
        flags=re.IGNORECASE | re.MULTILINE,
        regex=rf'(?:http|ws)://{_NET_CLEARTEXT_LOOKAHEAD}[A-Za-z0-9._-]{{4,}}',
        note="Plain HTTP inside a native library exposes traffic to interception on hostile networks.",
    ),
    dict(
        id="NATIVE-SECRET",
        title="Secret-shaped literal in native code",
        severity="high",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        confidence="potential",
        # Keyword forms (API_KEY=..., Token: ...) are matched case-insensitively
        # because native strings use every casing; the known token shapes keep
        # their exact casing via (?-i:...) so blob text does not false-positive.
        # The shapes cover GitHub (classic + fine-grained PATs), Slack, Stripe
        # and Google AIza keys, each with its full suffix length so a bare
        # prefix in documentation text cannot match.
        flags=re.IGNORECASE | re.MULTILINE,
        regex=r'\b(?-i:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{30,}|sk_live_[0-9a-zA-Z]{16,}'
                r'|gh[posur]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,}'
                r'|xox[baprs]-[0-9A-Za-z\-]{10,})\b'
                r'|(?:api[_-]?key|secret|token|password|passwd)\s*[:=]\s*[A-Za-z0-9._\-]{16,}',
        note="Secrets compiled into a shared object survive obfuscation and are trivially extracted with `strings`.",
    ),
    dict(
        id="NATIVE-CRYPTO-ECB",
        title="ECB cipher mode pattern in native library",
        severity="medium",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-327",
        confidence="potential",
        flags=re.IGNORECASE | re.MULTILINE,
        regex=r'\b(?:AES|DES|DESede|Blowfish)/(?:ECB|None)\b|\bEVP_aes_\d+_ecb\b',
        note="ECB mode pattern identified in native library strings; ECB mode lacks semantic security.",
    ),
    dict(
        id="NATIVE-CRYPTO-WEAK",
        title="Weak or legacy cryptographic primitive in native library",
        severity="medium",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-327",
        confidence="potential",
        flags=re.IGNORECASE | re.MULTILINE,
        regex=r'\b(?:RC4|ARCFOUR|Blowfish|DES_ecb_encrypt|EVP_des_[a-zA-Z0-9_]+)\b',
        note="Deprecated or weak cryptographic primitive identified in native library strings.",
    ),
    dict(
        id="NATIVE-CRYPTO-STATIC-IV",
        title="Hardcoded initialization vector pattern in native library",
        severity="medium",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-1204",
        confidence="potential",
        flags=re.IGNORECASE | re.MULTILINE,
        regex=r'(?:static_iv|default_iv|fixed_iv|hardcoded_iv)\s*[:=]\s*[A-Za-z0-9+/=]{16,}',
        note="Hardcoded initialization vector pattern identified in native library strings.",
    ),
    dict(
        id="NATIVE-CLEARTEXT-IP",
        title="Cleartext IP address endpoint in native library",
        severity="medium",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-319",
        confidence="potential",
        flags=re.IGNORECASE | re.MULTILINE,
        regex=r'\b(?:http|ws)://(?!127\.0\.0\.1|10\.0\.2\.2|0\.0\.0\.0)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?::\d+)?(?:\b|/)',
        note="Hardcoded cleartext IP endpoint identified in native library strings.",
    ),
    dict(
        id="NATIVE-CERT-PINNING",
        title="Certificate pinning indicator in native library",
        severity="info",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-295",
        confidence="confirmed",
        flags=re.IGNORECASE | re.MULTILINE,
        regex=r'\b(?:ssl_pinning|cert_pinner|pin_set|pinning_hash|public_key_pin)\b',
        note="Positive control: certificate or public key pinning indicator detected in native code.",
    ),
    dict(
        id="NATIVE-KEYSTORE",
        title="Hardware keystore integration indicator in native library",
        severity="info",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-922",
        confidence="confirmed",
        flags=re.IGNORECASE | re.MULTILINE,
        regex=r'\b(?:android/security/keystore|libkeystore-engine|AndroidKeyStore|KeyStoreService)\b',
        note="Informational: Android KeyStore or hardware-backed keystore integration referenced in native library.",
    ),
    dict(
        id="NATIVE-HARDENING-NO-PIE",
        title="Native binary lacks position-independent execution (PIE/PIC)",
        severity="medium",
        masvs="MASVS-CODE-4",
        cwe="CWE-119",
        confidence="likely",
        kind="elf",
        note="Non-PIE executables or shared objects with text relocations weaken ASLR and make memory-corruption exploitation easier.",
    ),
    dict(
        id="NATIVE-HARDENING-EXEC-STACK",
        title="Native binary marks the stack executable (NX disabled)",
        severity="high",
        masvs="MASVS-CODE-4",
        cwe="CWE-119",
        confidence="confirmed",
        kind="elf",
        note="PT_GNU_STACK with PF_X allows stack-injected shellcode execution on memory corruption bugs.",
    ),
    dict(
        id="NATIVE-HARDENING-NO-RELRO",
        title="Native binary lacks RELRO (RELocation Read-Only)",
        severity="medium",
        masvs="MASVS-CODE-4",
        cwe="CWE-119",
        confidence="confirmed",
        kind="elf",
        note="Without PT_GNU_RELRO, internal ELF metadata segments such as .got and .dtors remain writable at runtime.",
    ),
    dict(
        id="NATIVE-HARDENING-NO-BIND-NOW",
        title="Native binary uses lazy binding (Full RELRO / BIND_NOW absent)",
        severity="low",
        masvs="MASVS-CODE-4",
        cwe="CWE-119",
        confidence="likely",
        kind="elf",
        note="Missing DT_BIND_NOW/DF_BIND_NOW/DF_1_NOW leaves .got.plt writable for GOT overwrite attacks after startup; lazy binding is a hardening increment and binaries using -fno-plt may omit BIND_NOW flags.",
    ),
    dict(
        id="NATIVE-HARDENING-NO-CANARY",
        title="Native binary references no stack smash canary symbol",
        severity="medium",
        masvs="MASVS-CODE-4",
        cwe="CWE-120",
        confidence="potential",
        kind="elf",
        note="Absence of __stack_chk_fail suggests native code was compiled without -fstack-protector-strong (though functions without stack buffers may also omit it).",
    ),
    dict(
        id="NATIVE-HARDENING-NO-FORTIFY",
        title="Native binary imports unfortified libc functions without _FORTIFY_SOURCE checks",
        severity="low",
        masvs="MASVS-CODE-4",
        cwe="CWE-120",
        confidence="potential",
        kind="elf",
        note="Best-effort import-table heuristic: each unfortified memory/string/stdio import (e.g. memcpy/strcpy/sprintf) is reported unless its own __<func>_chk fortified counterpart is also imported; call sites are not inspected and compile-time known buffer bounds or optimization choices affect *_chk emission.",
    ),
    dict(
        id="NATIVE-HARDENING-RPATH",
        title="Native binary embeds DT_RPATH or DT_RUNPATH search paths",
        severity="medium",
        masvs="MASVS-CODE-4",
        cwe="CWE-426",
        confidence="confirmed",
        kind="elf",
        note="Embedded DT_RPATH/DT_RUNPATH entries can redirect library resolution or leak build-environment filesystem paths.",
    ),
    dict(
        id="NATIVE-HARDENING-NOT-STRIPPED",
        title="Native binary ships unstripped debug or static symbol tables",
        severity="low",
        masvs="MASVS-RESILIENCE-3",
        cwe="CWE-693",
        confidence="confirmed",
        kind="elf",
        note="Preserved .symtab or .debug_* sections expose internal function names, structure, and reverse-engineering symbols.",
    ),
    dict(
        id="NATIVE-JNI-EXPORT",
        title="Exported JNI native entry points detected",
        severity="info",
        masvs="MASVS-RESILIENCE-2",
        cwe="CWE-749",
        confidence="confirmed",
        kind="elf",
        note="Inventory of Java_* and JNI_OnLoad exports crossing the managed-to-native trust boundary; review untrusted input validation and integrity checks.",
    ),
    dict(
        id="NET-WEAK-CIPHER-SUITE",
        title="Weak TLS cipher suite named in native library",
        severity="high",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-327",
        confidence="likely",
        flags=re.IGNORECASE | re.MULTILINE,
        regex=(
            r'\b(?:SSL|TLS)_[A-Za-z0-9_]*_?(?:NULL|EXPORT|RC4|3DES|DES|anon)_[A-Za-z0-9_]*\b'
            r'|\b(?:EXP(?:1024)?-(?:RC4|DES|RC2|EDH|ADH)[A-Za-z0-9-]*'
            r'|RC4-(?:MD5|SHA)'
            r'|(?:EDH|DHE|ECDHE|AECDH|ADH)-(?:RSA|DSS|ECDSA)?-?(?:DES|RC4|NULL)[A-Za-z0-9-]*'
            r'|DES-(?:CBC3?|EDE3?)-(?:MD5|SHA\d*)'
            r'|NULL-(?:MD5|SHA\d*))\b'
        ),
        note="Native TLS stacks (e.g. OpenSSL cipher-name strings) can name NULL/EXPORT/RC4/DES/anonymous suites that must not be enabled.",
    ),
]
NATIVE_COMPILED = [
    dict(r, regex_c=re.compile(r["regex"], r.get("flags", re.MULTILINE)))
    for r in NATIVE_RULES
    if r.get("regex")
]

# Smali register-list forms: the plain comma list ``{v0, v1}`` and the
# ``/range`` form ``{v0 .. v1}``.  The register a rule tracks is the list's
# *last* member in both forms, so a pattern anchored on the comma form alone
# silently missed every ``/range`` invocation - exactly the fallback path used
# when jadx yields no sources.
_SMALI_LAST_MEMBER = r'(?:,\s*\1\}|\.\.\s*\1\})'

# Fallback rules for apktool smali, used only when jadx produced no Java
# sources.  They deliberately reuse the canonical rule ids so native and
# smali observations dedupe with the jadx findings in report.py.  Smali
# namespaces (schemas.android.com, w3.org, ...) are excluded explicitly.
SMALI_RULES = [
    dict(
        id="NET-CLEARTEXT",
        title="Cleartext HTTP endpoint in code",
        severity="high",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-319",
        confidence="likely",
        regex=rf'const-string[^"]*"(?:http|ws)://{_NET_CLEARTEXT_LOOKAHEAD}',
        note="Plain HTTP exposes traffic to interception on hostile networks.",
    ),
    dict(
        id="CRYPTO-ECB",
        title="Weak cipher mode (ECB / no IV)",
        severity="high",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-327",
        confidence="likely",
        regex=r'const-string[^"]*"(?![Rr][Ss][Aa]/)(?:[A-Za-z0-9_]+/ECB/[A-Za-z0-9_]+|[A-Za-z0-9_]+/ECB)"|const-string[^"]*"AES"(?=[\s\S]{0,200}?Ljavax/crypto/Cipher;->getInstance)',
        note="ECB leaks plaintext structure; identical blocks map to identical ciphertext.",
    ),
    dict(
        id="CRYPTO-LEGACY",
        title="Legacy/deprecated cipher or hash",
        severity="medium",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-327",
        confidence="likely",
        # Smali keeps the algorithm in a register, so a bare
        # MessageDigest;->getInstance alternative would flag SHA-256 too;
        # only literal weak hash, MAC, and signature algorithms are reported.
        # Cipher-context weak-cipher literals are CRYPTO-WEAK-CIPHER's job (below).
        regex=r'const-string[^"]*"(?:MD5|SHA-?1|HmacMD5|(?:MD[245]|SHA-?1)with(?:RSA|DSA|ECDSA))"',
        note="MD5/SHA-1, HmacMD5, SHA1withRSA, and DES-family primitives are unsuitable for cryptographic security; non-security contexts (cache keys, filenames, download hashes) are downgraded to info.",
    ),
    dict(
        id="CRYPTO-WEAK-CIPHER",
        title='Broken cipher requested by bare name ("DES"/"RC4"/...)',
        severity="high",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-327",
        confidence="likely",
        # Only in cipher context: the literal must be followed shortly by a
        # Cipher;->getInstance call, otherwise an unrelated string constant
        # named "DES"/"RC4" (config key, protocol label) would be a HIGH.
        regex=(r'const-string[^"]*"(?:DES|DESede|RC2|RC4|ARCFOUR|Blowfish)"'
               r'(?=[\s\S]{0,200}?Ljavax/crypto/Cipher;->getInstance)'),
        note='A bare "DES" or "RC4" request defaults to ECB mode with PKCS5 padding.',
    ),
    dict(
        id="IPC-EXEC",
        title="Shell command execution from app code",
        severity="high",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-78",
        confidence="potential",
        regex=r'Ljava/lang/Runtime;->exec|Ljava/lang/ProcessBuilder;->start',
        note="Runtime.exec / ProcessBuilder shells out from the app; review arguments for attacker-controlled input.",
    ),
    dict(
        id="STORE-EXTERNAL",
        title="External storage used for app data",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        confidence="likely",
        regex=r'getExternalStorageDirectory|getExternalStoragePublicDirectory|getExternalFilesDir',
        note="Files on shared external storage are readable by other apps with storage permissions.",
    ),
    dict(
        id="CODE-DESERIALIZE",
        title="Java native deserialization (ObjectInputStream.readObject)",
        severity="high",
        masvs="MASVS-CODE-4",
        cwe="CWE-502",
        confidence="potential",
        regex=r'Ljava/io/ObjectInputStream;->readObject',
        note="Deserializing attacker-influenced bytes enables gadget-chain RCE.",
    ),
    dict(
        id="PRIV-DEVICE-ID",
        title="Persistent device identifier read (IMEI / phone number / SIM)",
        severity="medium",
        masvs="MASVS-PRIVACY-2",
        cwe="CWE-200",
        confidence="potential",
        regex=r'->(?:getDeviceId|getImei|getMeid|getLine1Number|getSubscriberId|getSimSerialNumber)\s*\(',
        note="IMEI/phone-number reads are persistent identifiers restricted on Android 10+.",
    ),
    dict(
        id="PRIV-SMS",
        title="SMS send or inbox access",
        severity="high",
        masvs="MASVS-PRIVACY-2",
        cwe="CWE-200",
        confidence="likely",
        regex=r'content://sms|->send(?:Text|MultipartText|Data)Message\s*\(',
        note="SMS sending can exfiltrate OTPs; content://sms exposes the message history.",
    ),
    dict(
        id="PRIV-LOCATION",
        title="Location tracking requested",
        severity="medium",
        masvs="MASVS-PRIVACY-2",
        cwe="CWE-200",
        confidence="likely",
        regex=r'->(?:requestLocationUpdates|requestSingleUpdate|getLastKnownLocation)\s*\(',
        note="Location collection must be consented, minimised and justified.",
    ),
    dict(
        id="PLAT-OVERLAY-WINDOW",
        title="System overlay window type used",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1021",
        confidence="likely",
        # Same type list as the Java rule (incl. TYPE_SYSTEM_ERROR).
        regex=r'\bTYPE_(?:APPLICATION_OVERLAY|SYSTEM_ALERT|SYSTEM_OVERLAY|PHONE|SYSTEM_ERROR)\b',
        note="Overlay windows can phish credentials over the app's own UI (tapjacking).",
    ),
    dict(
        id="NET-CERT-PINNING",
        title="Certificate pinning in code (CertificatePinner)",
        severity="info",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-295",
        confidence="confirmed",
        # Only the call that installs a pin (Builder.add, or a Pin instance
        # being constructed) proves pinning; a bare CertificatePinner or
        # Builder type reference - including an empty builder - pins nothing
        # (smali has no imports, so okhttp3's own files are skipped as
        # third-party instead).
        regex=(r'Lokhttp3/CertificatePinner\$Builder;->add\('
               r'|Lokhttp3/CertificatePinner\$Pin;-><init>'),
        note="Positive control: an OkHttp CertificatePinner binds connections to expected public keys.",
    ),
    dict(
        id="PRIV-BROADCAST",
        title="Sensitive data broadcast without permission",
        severity="medium",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-927",
        confidence="potential",
        regex=r'invoke-[^;]*;->send(?:Sticky)?(?:Ordered)?Broadcast(?:AsUser)?\(',
        note="Unprotected broadcasts are visible to any receiver-declaring app.",
    ),
    dict(
        id="NET-WEAK-CIPHER-SUITE",
        title="Weak TLS cipher suite named in code",
        severity="high",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-327",
        confidence="likely",
        regex=r'const-string[^"]*["\'](?:SSL|TLS)_[A-Za-z0-9_]*_?(?:NULL|EXPORT|RC4|3DES|DES|anon)_[A-Za-z0-9_]*["\']',
        note="Smali fallback: a cipher-suite literal naming a NULL/EXPORT/RC4/DES/anonymous suite.",
    ),
    dict(
        id="WEB-SSL-ERROR",
        title="WebView proceeds through TLS errors",
        severity="critical",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-295",
        confidence="likely",
        regex=r'Landroid/webkit/SslErrorHandler;->proceed\(',
        note="Ignoring certificate errors permits silent MITM.",
    ),
    dict(
        id="NET-TRUST-ALL",
        title="TLS trust manager accepts any certificate",
        severity="critical",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-295",
        confidence="likely",
        regex=r'\.implements Ljavax/net/ssl/X509(?:Extended)?TrustManager;[\s\S]{0,1800}?\.method[^\n]*checkServerTrusted\([^)]*\)V(?:(?!\.end method|\bthrow\b)[\s\S]){0,450}?\.end method',
        note="TrustManager.checkServerTrusted returns without throwing CertificateException.",
    ),
    dict(
        id="NET-HOSTNAME",
        title="Hostname verifier unconditionally returns true",
        severity="critical",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-297",
        confidence="likely",
        regex=(
            r'\.implements Ljavax/net/ssl/HostnameVerifier;[\s\S]{0,1200}?'
            r'\.method[^\n]*verify\(Ljava/lang/String;Ljavax/net/ssl/SSLSession;\)Z'
            r'(?:(?!\.end method)[\s\S]){0,250}?const/4\s+([vp]\d+),\s*0x1\s*\n\s*return\s+\1\b'
            r'|Lorg/apache/http/conn/ssl/SSLSocketFactory;->ALLOW_ALL_HOSTNAME_VERIFIER'
        ),
        note="HostnameVerifier unconditionally accepts any TLS peer hostname.",
    ),
    dict(
        id="NET-SSLSOCKET-NO-HOSTNAME",
        title="SSLSocket connection without explicit hostname verification",
        severity="high",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-297",
        confidence="potential",
        regex=r'Ljavax/net/ssl/SSLSocketFactory;->createSocket\((?:(?!\.end method|getDefaultHostnameVerifier|->verify\()[\s\S]){0,350}?\.end method',
        note="Direct SSLSocket creation does not invoke HostnameVerifier.verify().",
    ),
    dict(
        id="WEB-JS-BRIDGE",
        title="JavaScript bridge exposed to WebView",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-749",
        confidence="likely",
        regex=r'Landroid/webkit/WebView;->addJavascriptInterface\(',
        note="Injected objects are reachable by any page the WebView loads.",
    ),
    dict(
        id="WEB-JS-ENABLED",
        title="WebView JavaScript execution enabled",
        severity="low",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-749",
        confidence="likely",
        regex=(r'const/4\s+([vp]\d+),\s*0x1\b(?:(?!\.end method|const/4\s+\1,\s*0x0)[\s\S]){0,250}?'
               r'invoke-[^}]*' + _SMALI_LAST_MEMBER +
               r',\s*Landroid/webkit/WebSettings;->setJavaScriptEnabled\(Z\)'),
        note="Only an issue when combined with remote content or bridges.",
    ),
    dict(
        id="WEB-FILE-ACCESS",
        title="WebView file/universal access from file URLs enabled",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-79",
        confidence="likely",
        regex=(r'const/4\s+([vp]\d+),\s*0x1\b(?:(?!\.end method|const/4\s+\1,\s*0x0)[\s\S]){0,300}?'
               r'invoke-[^}]*' + _SMALI_LAST_MEMBER +
               r',\s*Landroid/webkit/WebSettings;->setAllowFileAccess(?:FromFileURLs)?\(Z\)'),
        note="Allows file:// pages to reach local data and other origins.",
    ),
    dict(
        id="WEB-UNIVERSAL-FILE-ACCESS",
        title="WebView universal file access enabled",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-79",
        confidence="likely",
        regex=(r'const/4\s+([vp]\d+),\s*0x1\b(?:(?!\.end method|const/4\s+\1,\s*0x0)[\s\S]){0,380}?'
               r'invoke-[^}]*' + _SMALI_LAST_MEMBER +
               r',\s*Landroid/webkit/WebSettings;->setAllowUniversalAccessFromFileURLs\(Z\)'),
        note="file:// content may request any origin, letting local files be read by injected script.",
    ),
    dict(
        id="WEB-MIXED-CONTENT",
        title="WebView permits mixed HTTP/HTTPS content",
        severity="high",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-319",
        confidence="likely",
        regex=(r'const/4\s+([vp]\d+),\s*0x0\b(?:(?!\.end method|const/4\s+\1,)[\s\S]){0,150}?'
               r'invoke-[^}]*' + _SMALI_LAST_MEMBER +
               r',\s*Landroid/webkit/WebSettings;->setMixedContentMode\(I\)'),
        note="MIXED_CONTENT_ALWAYS_ALLOW permits insecure HTTP subresources inside HTTPS pages.",
    ),
    dict(
        id="WEB-HTTPAUTH-PROCEED",
        title="WebView HTTP authentication credentials supplied",
        severity="high",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-287",
        confidence="potential",
        regex=r'Landroid/webkit/HttpAuthHandler;->proceed\(',
        note="Review onReceivedHttpAuthRequest for hardcoded credentials.",
    ),
    dict(
        id="WEB-INTENT-SCHEME",
        title="Unsanitized intent:// scheme handling in WebView",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-926",
        confidence="potential",
        regex=r'Landroid/content/Intent;->parseUri\([^)]*\)(?:(?!\.end method|setComponent\(null\)|setSelector\(null\)|CATEGORY_BROWSABLE)[\s\S]){0,500}?\.end method',
        note="Intent.parseUri without selector/component stripping allows arbitrary activity launches.",
    ),
    dict(
        id="WEB-INTENT-REDIRECT",
        title="Arbitrary intent redirection or URL load in shouldOverrideUrlLoading",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-926",
        confidence="potential",
        regex=r'\.method[^\n]*shouldOverrideUrlLoading\((?:(?!\.end method)[\s\S]){0,500}?->startActivity(?:ForResult)?\(',
        note="shouldOverrideUrlLoading starts activities directly from loaded URLs without allowlist validation.",
    ),
    dict(
        id="WEB-EVALUATE-JS",
        title="WebView evaluateJavascript with dynamic script expression",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-79",
        confidence="potential",
        regex=r'Ljava/lang/StringBuilder;->toString\(\)Ljava/lang/String;(?:(?!\.end method)[\s\S]){0,200}?Landroid/webkit/WebView;->evaluateJavascript\(',
        note="Dynamically constructed script strings passed to evaluateJavascript risk DOM XSS.",
    ),
    dict(
        id="CRYPTO-HARDCODED-KEY",
        title="Hardcoded symmetric key in code",
        severity="critical",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-321",
        confidence="confirmed",
        regex=(
            r'(?:const-string\s+[vp]\d+,\s*"[^"\n]{4,}"(?:(?!\.end method)[\s\S]){0,160}?->getBytes\([^)]*\)\[B\s*\n\s*move-result-object\s+([vp]\d+)'
            r'|fill-array-data\s+([vp]\d+),\s*:array_\w+)'
            r'(?:(?!\.end method)[\s\S]){0,200}?invoke-direct(?:/range)?\s+\{[^\n}]*?(?:\{|,\s*)(?:\1|\2)(?:,|\s*\.\.|\})[^\n}]*\},\s*Ljavax/crypto/spec/SecretKeySpec;-><init>'
        ),
        note="Symmetric cryptographic keys hardcoded as byte arrays or string literals can be extracted by decompilation.",
    ),
    dict(
        id="CRYPTO-KEYSTORE",
        title="Key material stored outside Android Keystore",
        severity="high",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-922",
        confidence="potential",
        regex=r'Ljavax/crypto/spec/SecretKeySpec;-><init>\(',
        note="Keys derived from app bytes live in memory outside hardware-backed AndroidKeyStore.",
    ),
    dict(
        id="CRYPTO-STATICIV",
        title="Hardcoded IV / salt in crypto setup",
        severity="high",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-1204",
        confidence="potential",
        regex=r'(?:fill-array-data\s+[vp]\d+,\s*:array_\w+|const-string\s+[vp]\d+,\s*"[^"\n]{4,}"(?:(?!\.end method)[\s\S]){0,140}?->getBytes\([^)]*\)\[B)(?:(?!\.end method)[\s\S]){0,280}?Ljavax/crypto/spec/(?:IvParameterSpec|GCMParameterSpec);-><init>',
        note="Static IV/salt defeats semantic security; must be random per record.",
    ),
    dict(
        id="CRYPTO-RSA-PKCS1",
        title="RSA used with PKCS#1 v1.5 padding",
        severity="high",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-327",
        confidence="likely",
        regex=r'const-string[^"]*"RSA/(?:ECB|NONE)(?:/PKCS1Padding)?"',
        note="RSA PKCS#1 v1.5 padding is vulnerable to padding-oracle attacks; prefer OAEP.",
    ),
    dict(
        id="CRYPTO-WEAK-RSA-KEY",
        title="RSA key size below 2048 bits",
        severity="high",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-326",
        confidence="likely",
        regex=(r'(?:const/16|const)\s+([vp]\d+),\s*(?:0x(?:100|200|400)|256|512|1024)\b'
               r'(?:(?!\.end method)[\s\S]){0,180}?invoke-[^}]*' + _SMALI_LAST_MEMBER +
               r',\s*Ljava/security/KeyPairGenerator(?:Spi)?;->initialize\(I\)'),
        note="RSA keys shorter than 2048 bits provide inadequate security margin.",
    ),
    dict(
        id="CRYPTO-INSECURE-PRNG",
        title="Insecure PRNG used for security-sensitive operation",
        severity="high",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-338",
        confidence="potential",
        regex=r'Ljava/lang/Math;->random\(\)D|Ljava/util/Random;-><init>\(',
        note="java.util.Random and Math.random() are predictable LCGs; use SecureRandom.",
    ),
    dict(
        id="CRYPTO-PRNG-STATIC-SEED",
        title="SecureRandom seeded with static or caller-supplied seed",
        severity="high",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-337",
        confidence="likely",
        regex=r'(?:fill-array-data|const-string|const/16|const)\s+[vp]\d+,(?:(?!\.end method)[\s\S]){0,180}?Ljava/security/SecureRandom;->setSeed\(',
        note="Explicitly seeding SecureRandom undermines OS entropy pooling and makes output repeatable.",
    ),
    dict(
        id="CRYPTO-SIGNATURE-WEAK",
        title="Weak signature algorithm or unchecked cryptographic verification",
        severity="high",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-347",
        confidence="potential",
        regex=r'Ljava/security/Signature;->verify\(\[B\)Z\s*\n\s*move-result\s+([vp]\d+)(?:(?!\.end method|if-[eqnz]+\s+\1\b)[\s\S]){0,120}?\.end method',
        note="Signature.verify() return value must be checked before trusting signed data.",
    ),
    dict(
        id="CRYPTO-GCM-IV-REUSE",
        title="Static or reused GCM nonce / initialization vector",
        severity="high",
        masvs="MASVS-CRYPTO-2",
        cwe="CWE-323",
        confidence="potential",
        regex=(
            r'const-string[^"]*"AES/GCM/[^"]+"'
            r'(?:(?!\.end method)[\s\S]){0,350}?'
            r'(?:fill-array-data\s+[vp]\d+,\s*:array_\w+|const-string\s+[vp]\d+,\s*"[^"\n]{4,}"(?:(?!\.end method)[\s\S]){0,140}?->getBytes\([^)]*\)\[B)'
            r'(?:(?!\.end method)[\s\S]){0,200}?Ljavax/crypto/spec/GCMParameterSpec;-><init>'
        ),
        note="Reusing a key/nonce pair in AES-GCM breaks both confidentiality and authentication.",
    ),
    dict(
        id="IPC-DYNAMIC-LOAD",
        title="Dynamic code loading (DexClassLoader)",
        severity="high",
        masvs="MASVS-RESILIENCE-2",
        cwe="CWE-470",
        confidence="likely",
        regex=r'Ldalvik/system/(?:DexClassLoader|PathClassLoader|DelegateLastClassLoader|InMemoryDexClassLoader)[;->]',
        note="Runtime-loaded code cannot be statically audited and is a common hiding place.",
    ),
    dict(
        id="IPC-EXPLICIT-INTENT",
        title="Untrusted Intent extra consumed without validation",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-20",
        confidence="potential",
        regex=r'Landroid/content/Intent;->get(?:String|CharSequence|Int|Long|Boolean|Float|Double|Parcelable|Serializable|Bundle)Extra\(',
        note="Intent extras from exported components are attacker-controlled.",
    ),
    dict(
        id="IPC-INTENT-REDIRECT",
        title="Intent redirection / reflection vulnerability",
        severity="high",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-926",
        confidence="potential",
        regex=r'Landroid/content/Intent;->get(?:Parcelable|Serializable)Extra\([^)]*\)(?:(?!\.end method)[\s\S]){0,400}?->startActivity(?:ForResult)?\(',
        note="Forwarding an attacker-supplied Parcelable/Serializable Intent to startActivity enables private component access.",
    ),
    dict(
        id="IPC-IMPLICIT-SERVICE-INTENT",
        title="Implicit Intent used to start or bind a Service",
        severity="high",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-927",
        confidence="potential",
        regex=r'Landroid/content/Intent;-><init>\(Ljava/lang/String;\)V(?:(?!\.end method|setPackage|setComponent|setClass)[\s\S]){0,220}?->(?:startService|bindService)\(',
        note="Starting/binding a Service with an implicit Intent risks intent hijacking by another installed app.",
    ),
    dict(
        id="IPC-PENDING-UNSAFE-IMPLICIT",
        title="PendingIntent opts into FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT (Android 14+)",
        severity="high",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1022",
        confidence="likely",
        regex=r'const/high16\s+([vp]\d+),\s*0x1000000\b(?:(?!\.end method)[\s\S]){0,180}?Landroid/app/PendingIntent;->get(?:Activity|Service|Broadcast|ForegroundService)\(',
        note="FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT overrides Android 14+ protections on mutable implicit PendingIntents.",
    ),
    dict(
        id="IPC-PENDING-MUTABLE",
        title="Mutable PendingIntent created",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1022",
        confidence="potential",
        regex=r'Landroid/app/PendingIntent;->get(?:Activity|Activities|Service|Broadcast|ForegroundService)\(',
        note="Mutable PendingIntents let third parties fill in their own target Intent.",
    ),
    dict(
        id="STORE-MODE",
        title="World-readable/writable SharedPreferences mode",
        severity="high",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-732",
        confidence="likely",
        regex=r'const/4\s+([vp]\d+),\s*0x[12]\b(?:(?!\.end method|const/4\s+\1,)[\s\S]){0,150}?,\s*\1\},\s*Landroid/content/Context;->getSharedPreferences\(',
        note="Deprecated world-accessible storage mode.",
    ),
    dict(
        id="STORE-SQLI",
        title="SQL query constructed via string concatenation (SQLi risk)",
        severity="high",
        masvs="MASVS-CODE-4",
        cwe="CWE-89",
        confidence="likely",
        regex=r'const-string[^"]*"(?i:(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\b[^"]*)"(?:(?!\.end method)[\s\S]){0,200}?Ljava/lang/StringBuilder;->append\([^)]*\)(?:(?!\.end method)[\s\S]){0,200}?->(?:rawQuery|execSQL)\(',
        note="Use parameterized selectionArgs instead of concatenating variables into raw SQL queries.",
    ),
    dict(
        id="STORE-PLAINTEXT",
        title="Sensitive value written to SharedPreferences, DataStore, or private file without encryption",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        confidence="likely",
        regex=r'const-string\s+[vp]\d+,\s*"[^"\n]*(?:auth_token|password|passwd|user_pin|secret_?key|api_?key|session_?token|credential|passphrase|ssn)(?![^"\n]*_(?:count|total|num|enabled|flag|present|set|verified|saved|last4))[^"\n]*"(?:(?!\.end method)[\s\S]){0,180}?Landroid/content/SharedPreferences\$Editor;->putString\(',
        note="Plaintext credentials/PII in app-private SharedPreferences are readable when backup or root is available.",
    ),
    dict(
        id="CODE-ZIP-SLIP",
        title="Arbitrary file overwrite via Zip Slip traversal",
        severity="high",
        masvs="MASVS-CODE-4",
        cwe="CWE-22",
        confidence="likely",
        regex=r'Ljava/util/zip/ZipEntry;->getName\(\)Ljava/lang/String;(?:(?!\.end method)[\s\S]){0,300}?Ljava/io/File[;->]',
        note="Extracting ZipEntry names without validating getCanonicalPath() allows path traversal file overwrites.",
    ),
    dict(
        id="LOG-SENSITIVE",
        title="Possibly sensitive data written to logcat",
        severity="medium",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-532",
        confidence="potential",
        regex=r'const-string\s+[vp]\d+,\s*"[^"\n]*(?:password|passwd|token|secret|api_?key|authorization|bearer|session|otp|pin)[^"\n]*"(?:(?!\.end method)[\s\S]){0,380}?Landroid/util/Log;->(?:d|v|i|w|e|wtf)\(',
        note="Logcat is readable by privileged debugging tools or bugreport captures.",
    ),
    dict(
        id="SECRET-STRIPE-KEY",
        title="Hardcoded Stripe live secret key",
        severity="critical",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        confidence="confirmed",
        regex=r'(?:const-string[^"]*"|\.field[^\n]*=\s*")sk_live_[0-9a-zA-Z]{16,}"',
        note="Stripe live secret key grants full access to merchant payment processing and customer records.",
    ),
    dict(
        id="SECRET-AWS-KEY",
        title="Hardcoded AWS Access Key ID",
        severity="critical",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        confidence="confirmed",
        regex=r'(?:const-string[^"]*"|\.field[^\n]*=\s*")AKIA[0-9A-Z]{16}"',
        note="Hardcoded AWS IAM Access Key ID exposed in bytecode.",
    ),
    dict(
        id="SECRET-PRIVATEKEY",
        title="PEM private key literal",
        severity="critical",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        confidence="confirmed",
        regex=r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
        note="Private key embedded directly in client bytecode.",
    ),
    dict(
        id="SECRET-JWT-TOKEN",
        title="Hardcoded JSON Web Token (JWT)",
        severity="high",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        confidence="likely",
        regex=r'(?:const-string[^"]*"|\.field[^\n]*=\s*")eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}"',
        note="Hardcoded JWT found in bytecode; may grant persistent session privileges.",
    ),
    dict(
        id="SECRET-SLACK-WEBHOOK",
        title="Hardcoded Slack Incoming Webhook URL",
        severity="high",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        confidence="confirmed",
        regex=r'https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+',
        note="Exposed Slack Incoming Webhook URL allows arbitrary channel posting.",
    ),
    dict(
        id="SECRET-ASSIGN",
        title="Hardcoded credential-shaped literal",
        severity="high",
        masvs="MASVS-STORAGE-2",
        cwe="CWE-798",
        confidence="potential",
        regex=r'(?:const-string\s+[vp]\d+,\s*"[A-Za-z0-9_]*(?:password|passwd|secret|api_?key|auth_?token|client_secret)[A-Za-z0-9_]*"\s*\n\s*const-string\s+[vp]\d+,\s*"[^"\n]{6,}"|\.field\s+[^\n]*\b[A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|AUTH_TOKEN)\s*:\s*Ljava/lang/String;\s*=\s*"[^"\n]{6,}")',
        note="Hardcoded credential-shaped constant or literal found in bytecode.",
    ),
]
SMALI_COMPILED = [dict(r, regex_c=re.compile(r["regex"], re.MULTILINE)) for r in SMALI_RULES]

# "Good" rules are informational controls; they are reported as strengths, not defects.
POSITIVE = {
    "STORE-ENCRYPTED-DATASTORE", "PLAT-TAPJACKING-PROTECTED", "NET-CERT-PINNING", "SECRET-GOOGLE-API",
    "NATIVE-CERT-PINNING", "STORE-ENCRYPTED-DB", "WEB-ASSET-LOADER", "WEB-RENDER-CRASH",
    "PLAT-SCREEN-PROTECTION", "PLAT-KEYBOARD-CACHE-DISABLED", "AUTH-CREDENTIAL-AUTOFILL",
    "CRYPTO-DEVICE-LOCK-CHECK", "NET-GMS-PROVIDER-UPDATED", "CODE-ENFORCED-UPDATE",
    "RES-APP-INTEGRITY-CHECK", "RES-DEVICE-ATTESTATION", "RES-DEBUGGER-DETECTION",
    "RES-EMULATOR-DETECTION",
}

# Public client identifiers and configuration patterns for classification
SECRET_PUBLIC_PATTERNS = {
    "google_api_key": r'\bAIza[0-9A-Za-z\-_]{35}\b',
    "stripe_publishable": r'\bpk_live_[0-9a-zA-Z]{16,}\b',
    "firebase_app_id": r'\b1:[0-9]+:android:[0-9a-f]+\b',
    "sentry_dsn": r'\bhttps://[a-f0-9]+@(?:o[0-9]+\.)?ingest\.sentry\.io/[0-9]+\b|\bhttps://[a-f0-9]{20,32}@(?:[^/]+\.)?sentry\.io/[0-9]+\b',
    "debug_keystore": r'\b([0-9A-Fa-f]{2}:){19,31}[0-9A-Fa-f]{2}\b',
}

# Rules whose snippets/matches may expose raw sensitive keys/tokens and must be redacted.
# NB: redaction itself is universal in static.py; this set is the documented
# convention for which rules *need* it and is enforced by a unit test.
REDACT_RULES = {
    "CRYPTO-HARDCODED-KEY",
    "IPC-CLIPBOARD-LEAK",
    "PRIV-CLIPBOARD-SENSITIVE",
    "STORE-PLAINTEXT",
    "NATIVE-SECRET",
    "LOG-SENSITIVE",
    "SECRET-ASSIGN",
    "SECRET-PRIVATEKEY",
    "SECRET-GOOGLE-API",
    "SECRET-AWS-KEY",
    "SECRET-FIREBASE-URL",
    "SECRET-SLACK-WEBHOOK",
    "SECRET-JWT-TOKEN",
    "SECRET-STRIPE-KEY",
    "KT-COMPANION-SECRET",
    "NATIVE-CRYPTO-STATIC-IV",
    "NATIVE-HARDENING-RPATH",
    "CRYPTO-ATTESTATION-CHALLENGE",
    "XPLAT-RN-SECRET",
    "XPLAT-FLUTTER-SECRET",
    "XPLAT-UNITY-SECRET",
    "XPLAT-XAMARIN-SECRET",
    "XPLAT-CORDOVA-SECRET",
    "XPLAT-CAPACITOR-SECRET",
}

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
    "NET-TLS-VERSION": {
        "remediation": "Restrict sockets to TLS 1.2+ (SSLSocket.setEnabledProtocols / ConnectionSpec) and drop setEnabledProtocols/SSLContext entries naming SSL, SSLv3, TLSv1 or TLSv1.1.",
        "verify": "Search sources for setEnabledProtocols and SSLContext.getInstance and list every protocol string they enable; confirm SSL/SSLv3/TLSv1/TLSv1.1 are gone.",
    },
    "NET-WEAK-CIPHER-SUITE": {
        "remediation": "Restrict enabled suites to modern AEAD suites (TLS 1.2+ ECDHE with AES-GCM/ChaCha20-Poly1305); remove NULL, EXPORT, RC4, DES/3DES and anonymous suites from every allowlist.",
        "verify": "List every setEnabledCipherSuites/ConnectionSpec cipher-suite literal and confirm no suite name contains NULL, EXPORT, RC4, DES/3DES, or anon.",
    },
    "STORE-PLAINTEXT": {
        "remediation": "Encrypt sensitive values using Jetpack DataStore with Google Tink AEAD backed by AndroidKeyStore before persisting keys or files.",
        "verify": "Confirm token/password/secret keys are written only through Tink/AndroidKeyStore-encrypted DataStore or equivalent.",
    },
    "DYN-STORE-READBACK": {
        "remediation": "Encrypt sensitive SQLite/Room tables with SQLCipher or avoid storing unencrypted tokens and PII locally.",
        "verify": "Inspect observed query call sites and confirm database columns or values do not expose sensitive secrets at rest.",
    },
    "DYN-STORE-SQLI": {
        "remediation": "Use parameterised SQL queries with '?' placeholders and selectionArgs or typed Room DAOs.",
        "verify": "Re-run rawQuery/execSQL execution paths and verify all user-influenced parameters use bind arguments.",
    },
    "DYN-IPC-PROVIDER-WRITE": {
        "remediation": "Validate target ContentProvider authorities and ContentValues keys, enforcing signature/permission checks on exported providers.",
        "verify": "Inspect ContentResolver mutation call sites and confirm no untrusted URIs or unencrypted secrets are written.",
    },
    "DYN-STORE-FILE-MODE": {
        "remediation": "Open internal application files strictly with Context.MODE_PRIVATE and never pass MODE_WORLD_READABLE/MODE_WORLD_WRITEABLE.",
        "verify": "Verify openFileOutput flags use MODE_PRIVATE (0) and inspect sensitive file storage encryption.",
    },
    "DYN-PLAT-NOTIFICATION": {
        "remediation": "Use Notification.VISIBILITY_PRIVATE or VISIBILITY_SECRET for sensitive notifications and exclude tokens or PII from notification extras.",
        "verify": "Confirm NotificationManager.notify() calls redact lock-screen previews and omit sensitive extras keys.",
    },
    "DYN-PRIV-CLIPBOARD-WRITE": {
        "remediation": "Avoid writing credentials, tokens, or PII to ClipboardManager; when user copy is intentional, set ClipDescription.EXTRA_IS_SENSITIVE.",
        "verify": "Inspect setPrimaryClip() callers and confirm sensitive clips set EXTRA_IS_SENSITIVE or are eliminated.",
    },
    "DYN-PLAT-SCREEN-CAPTURE": {
        "remediation": "Apply WindowManager.LayoutParams.FLAG_SECURE on sensitive activities and guard MediaProjection/VirtualDisplay creation cleanly.",
        "verify": "Confirm sensitive screens retain FLAG_SECURE and audit screen-capture prompts during runtime testing.",
    },
    "DYN-NATIVE-LOAD": {
        "remediation": "Load native shared libraries only via System.loadLibrary from APK-packaged native dirs, never System.load from writable storage.",
        "verify": "Audit System.load/loadLibrary arguments at runtime to ensure only bundled read-only libraries load.",
    },
    "DYN-PRIV-ANALYTICS": {
        "remediation": "Document active analytics/ad SDKs in privacy disclosures, gate initialisation on user consent, and limit identifier collection.",
        "verify": "Verify detected SDK initialisers run only after consent and emit no sensitive identifiers.",
    },
    "DYN-CRYPTO-DEVICE-LOCK": {
        "remediation": "Pair KeyguardManager device-lock checks with hardware-backed Keystore keys requiring user authentication.",
        "verify": "Exercise sensitive flows with and without a device PIN/pattern/password configured and confirm fail-closed gating.",
    },
    "DYN-RES-DEBUGGER-DETECT": {
        "remediation": "Pair runtime debugger detection with server-side integrity verification for tamper-sensitive operations.",
        "verify": "Attach a debugger and observe the anti-debugging response path at runtime.",
    },
    "DYN-RES-EMULATOR-DETECT": {
        "remediation": "Complement runtime emulator property/artifact checks with Play Integrity verdicts when anti-automation is required.",
        "verify": "Exercise the flow on an emulated device and confirm tamper telemetry or fail-closed policy.",
    },
    "DYN-RES-STRICTMODE": {
        "remediation": "Disable StrictMode policies and penaltyLog() in release builds via BuildConfig.DEBUG gating.",
        "verify": "Launch release builds and confirm StrictMode runtime hooks record no policy activation.",
    },
    "DYN-CODE-ENFORCED-UPDATE": {
        "remediation": "Ensure immediate In-App Update flows verify update completion before continuing critical sessions.",
        "verify": "Simulate an available mandatory update and verify immediate prompt/blocking enforcement.",
    },
    "DYN-CRYPTO-LOW-ITERATIONS": {
        "remediation": "Increase PBKDF2 iteration count in PBEKeySpec to at least 100,000 iterations with a random per-credential salt.",
        "verify": "Observe SecretKeyFactory.generateSecret(PBEKeySpec) at runtime and confirm getIterationCount() >= 100000.",
    },
    "DYN-CRYPTO-PRNG-STATIC-SEED": {
        "remediation": "Instantiate SecureRandom with the default no-argument constructor new SecureRandom() and remove SecureRandom.setSeed calls.",
        "verify": "Confirm runtime SecureRandom hooks observe no setSeed or explicit seed-constructor invocations.",
    },
    "PACKER-PROTECTED": {
        "remediation": "Assess commercial packer/protector usage, retain un-packed CI symbols for security verification, and confirm controls hold at runtime.",
        "verify": "Run dynamic instrumentation on unpacked runtime paths and confirm APKiD triage matches expected release protection.",
    },
    "PACKER-OBFUSCATOR": {
        "remediation": "Archive ProGuard/R8 mapping files securely internally and confirm obfuscation does not drop security checks.",
        "verify": "Verify decompiled output reflects intended identifier minification and preserves functional protections.",
    },
    "PACKER-ANTI-ANALYSIS": {
        "remediation": "Ensure client-side anti-debug/anti-VM checks are paired with server-side integrity attestation rather than relied upon alone.",
        "verify": "Exercise debugger and emulator detection runtime hooks and verify security-critical actions fail closed.",
    },
    "TRACKER-SDK": {
        "remediation": "Maintain a third-party SDK inventory matching app privacy declarations and gate tracking SDK activation on consent.",
        "verify": "Cross-check APKiD tracker signatures against approved dependencies and verify telemetry gating before consent.",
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
        "remediation": "Migrate away from deprecated androidx.security:security-crypto; encrypt Jetpack DataStore with Google Tink (Aead/StreamingAead via AndroidKeysetManager) backed by AndroidKeyStore.",
        "verify": "Confirm MasterKey/EncryptedSharedPreferences usage is inventoried for migration to Tink/Keystore-backed DataStore and that no unencrypted keys remain.",
    },
    "STORE-ENCRYPTED-DATASTORE": {
        "remediation": "Positive control: keep protecting Jetpack DataStore payloads with Tink AEAD / StreamingAead keys managed via AndroidKeyStore.",
        "verify": "Confirm sensitive preferences and Proto DataStore serializers continue to delegate encryption to Tink AEAD or AndroidKeyStore.",
    },
    "IPC-INTENT-REDIRECT": {
        "remediation": "Validate the target component of incoming Intent extras against an allowlist before passing to startActivity/startService, or use explicit Intents.",
        "verify": "Search for startActivity/startService calls that consume Intent extras without component sanitization.",
    },
    "IPC-CLIPBOARD-LEAK": {
        "remediation": "Do not copy sensitive credentials or tokens to the clipboard; if necessary, set ClipDescription.EXTRA_IS_SENSITIVE on Android 13+.",
        "verify": "Check setPrimaryClip invocations and confirm no sensitive data is passed.",
    },
    "CRYPTO-HARDCODED-KEY": {
        "remediation": "Generate and store symmetric keys inside AndroidKeyStore with KeyGenParameterSpec; never embed key bytes in code.",
        "verify": "Confirm SecretKeySpec is not initialized from byte arrays or string literals.",
    },
    "CRYPTO-INSECURE-PRNG": {
        "remediation": "Use java.security.SecureRandom instead of java.util.Random for all security-sensitive random values.",
        "verify": "Verify no java.util.Random instances generate keys, salts, IVs, or tokens.",
    },
    "CRYPTO-LOW-ITERATIONS": {
        "remediation": "Increase PBKDF2 iteration count to at least 100,000 iterations to withstand offline brute-force attacks.",
        "verify": "Check iteration parameter in PBEKeySpec constructors.",
    },
    "STORE-SQLI": {
        "remediation": "Use parameterized queries with '?' placeholders and selectionArgs, or adopt Room persistence library.",
        "verify": "Inspect rawQuery and execSQL calls to ensure no dynamic string concatenation.",
    },
    "STORE-TEMP-FILE": {
        "remediation": "Pass context.getCacheDir() as the third argument to File.createTempFile to store temp files in app-private storage.",
        "verify": "Confirm all createTempFile calls pass a private cache directory argument.",
    },
    "WEB-INTENT-SCHEME": {
        "remediation": "Sanitize parsed Intents: add CATEGORY_BROWSABLE, setComponent(null), and setSelector(null) before launching.",
        "verify": "Verify parseUri handlers in WebViewClient.shouldOverrideUrlLoading sanitize the resulting Intent.",
    },
    "WEB-MIXED-CONTENT": {
        "remediation": "Configure WebSettings.setMixedContentMode(MIXED_CONTENT_NEVER_ALLOW) to block HTTP resources on HTTPS pages.",
        "verify": "Search sources for setMixedContentMode calls and confirm value is MIXED_CONTENT_NEVER_ALLOW.",
    },
    "WEB-SAFEBROWSING-DISABLED": {
        "remediation": "Enable Safe Browsing via WebSettings.setSafeBrowsingEnabled(true) or omit the call to keep the platform default.",
        "verify": "Search sources for setSafeBrowsingEnabled(false).",
    },
    "SECRET-GOOGLE-API": {
        "remediation": "Restrict the Google API key in Google Cloud Console by Android package name and SHA-1 signing certificate fingerprint.",
        "verify": "Check Google Cloud Console credentials page to ensure application and API restrictions are active.",
    },
    "SECRET-AWS-KEY": {
        "remediation": "Revoke the hardcoded AWS key in AWS IAM console immediately; use AWS Cognito Identity Pools for mobile clients.",
        "verify": "Search sources to confirm no AKIA* strings exist and verify key revocation in AWS IAM.",
    },
    "SECRET-FIREBASE-URL": {
        "remediation": "Review Firebase Realtime Database security rules to ensure they require authentication and proper authorization.",
        "verify": "Confirm Firebase rules enforce .read and .write access checks.",
    },
    "SECRET-SLACK-WEBHOOK": {
        "remediation": "Revoke the Slack webhook URL in Slack App management and relay messages through an authenticated app server.",
        "verify": "Confirm the webhook URL has been revoked and replaced with a server-side proxy.",
    },
    "SECRET-JWT-TOKEN": {
        "remediation": "Remove hardcoded JWT tokens from code; request dynamic tokens from your OAuth/OIDC authorization server.",
        "verify": "Search sources for eyJ* tokens and verify tokens are obtained via runtime network authentication.",
    },
    "SECRET-STRIPE-KEY": {
        "remediation": "Revoke the live secret key immediately in Stripe Dashboard; use only publishable keys (pk_live_...) in mobile apps.",
        "verify": "Confirm no sk_live_* tokens exist in decompiled code.",
    },
    "PLAT-TAPJACKING-PROTECTED": {
        "remediation": "Positive control: maintain touch filtering with setFilterTouchesWhenObscured(true) on sensitive views.",
        "verify": "Confirm setFilterTouchesWhenObscured(true) is called on security-critical views.",
    },
    "AUTH-BIOMETRIC-NO-CRYPTO": {
        "remediation": "Pass a BiometricPrompt.CryptoObject to authenticate() so a successful prompt unlocks a Keystore key, and treat presence-only prompts as UI gates, not authentication.",
        "verify": "Check each BiometricPrompt.authenticate call site for a CryptoObject bound to an AndroidKeyStore key.",
    },
    "PRIV-APP-VISIBILITY": {
        "remediation": "Remove installed-app enumeration; if a feature needs it, declare a scoped <queries> element instead of QUERY_ALL_PACKAGES.",
        "verify": "List getInstalledPackages/getInstalledApplications call sites and confirm the data is not used for fingerprinting.",
    },
    "CRYPTO-RSA-PKCS1": {
        "remediation": "Switch the Cipher transformation to RSA/ECB/OAEPWithSHA-256AndMGF1Padding and rotate keys that were used with PKCS#1 v1.5.",
        "verify": "Search Cipher.getInstance calls for RSA transformations using PKCS1Padding or NoPadding.",
    },
    "WEB-HTTPAUTH-PROCEED": {
        "remediation": "Do not answer onReceivedHttpAuthRequest with proceed(); cancel the handler and complete authentication outside the WebView.",
        "verify": "Inspect every onReceivedHttpAuthRequest implementation for handler.proceed() calls.",
    },
    "WEB-UNIVERSAL-FILE-ACCESS": {
        "remediation": "Keep setAllowUniversalAccessFromFileURLs(false) (the default) and serve page assets over https.",
        "verify": "Search WebSettings setup code for setAllowUniversalAccessFromFileURLs(true).",
    },
    "IPC-RECEIVER-UNEXPORTED": {
        "remediation": "Pass Context.RECEIVER_NOT_EXPORTED (or RECEIVER_EXPORTED only when the receiver must receive external broadcasts) to every registerReceiver call.",
        "verify": "List registerReceiver call sites and confirm the flags argument is explicit on targetSdk 34+.",
    },
    "IPC-PENDING-UNSAFE-IMPLICIT": {
        "remediation": "Remove FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT and use PendingIntent.FLAG_IMMUTABLE or assign an explicit target component/package on the base Intent.",
        "verify": "Search for FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT and confirm every mutable PendingIntent uses an explicit target Intent.",
    },
    "IPC-UNTYPED-PARCELABLE": {
        "remediation": "Use type-safe Android 13+ overloads (intent.getParcelableExtra(key, MyParcelable.class) or IntentCompat.getParcelableExtra) guarded by Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU for older SDKs.",
        "verify": "Search getParcelableExtra/getSerializableExtra calls on targetSdk 33+ and confirm Class<T> arguments or SDK_INT compatibility branches are used.",
    },
    "NATIVE-CLEARTEXT": {
        "remediation": "Move the endpoint to https:// and rebuild the native library; enforce TLS at the platform network stack.",
        "verify": "Run `strings` on lib/<abi>/*.so and confirm no http:// endpoints remain.",
    },
    "NATIVE-SECRET": {
        "remediation": "Remove the secret from native code, rotate the leaked value, and obtain credentials at runtime from your backend.",
        "verify": "Run `strings` on lib/<abi>/*.so and triage each secret-shaped literal.",
    },
    "CODE-DESERIALIZE": {
        "remediation": "Do not deserialize untrusted bytes; if serialization is unavoidable, use an ObjectInputStream subclass with an allow-listed resolveClass, or switch to a data format like JSON with schema validation.",
        "verify": "Trace every ObjectInputStream source (Intent extras, files, network) and confirm the bytes are authenticated/trusted before readObject().",
    },
    "PRIV-DEVICE-ID": {
        "remediation": "Use resettable identifiers (Advertising ID with user consent, or server-issued app-scoped IDs) instead of IMEI/phone number; on Android 10+ the platform already restricts these getters.",
        "verify": "List every TelephonyManager identifier getter call site and confirm a Play-policy justification exists for each.",
    },
    "PRIV-SMS": {
        "remediation": "Use the SMS Retriever API for OTP autofill and never read or send SMS for app flows; if SMS is genuinely required, scope content://sms queries to the app's own messages and declare the permission's purpose.",
        "verify": "Search sources for SmsManager send calls and content://sms queries and confirm each has a documented, user-visible purpose.",
    },
    "PRIV-LOCATION": {
        "remediation": "Request the coarsest location needed, only while the feature is in use, and never collect background location without a separate ACCESS_BACKGROUND_LOCATION grant and user consent.",
        "verify": "Review every requestLocationUpdates/requestSingleUpdate call site for provider, accuracy and duration justification.",
    },
    "CRYPTO-WEAK-CIPHER": {
        "remediation": "Replace DES/RC4/RC2/Blowfish with AES/GCM/NoPadding (or ChaCha20-Poly1305); a bare algorithm string defaults to ECB + PKCS5, so always pass the full transformation.",
        "verify": "Search Cipher.getInstance calls for bare weak algorithm names and confirm only AES/GCM (or equivalent) transformations remain.",
    },
    "CRYPTO-KEYSTORE-NO-AUTH": {
        "remediation": "Call setUserAuthenticationRequired(true) (and setInvalidatedByBiometricEnrollment where appropriate) on KeyGenParameterSpec.Builder for keys that must be unlocked by the user, and setUserAuthenticationParameters with a biometric-bound timeout on Android 11+.",
        "verify": "Inspect every KeyGenParameterSpec.Builder chain and confirm keys guarding sensitive operations bind to user authentication.",
    },
    "PLAT-OVERLAY-WINDOW": {
        "remediation": "Do not draw overlays over your own UI; if an overlay feature is required, request SYSTEM_ALERT_WINDOW explicitly, keep it non-interactive where possible, and detect obscured touches with setFilterTouchesWhenObscured(true).",
        "verify": "Search sources for TYPE_APPLICATION_OVERLAY/TYPE_SYSTEM_ALERT usage and confirm the manifest permission and user consent flow.",
    },
    "NET-CERT-PINNING": {
        "remediation": "Positive control: keep CertificatePinner configured for high-value hosts and maintain a backup pin.",
        "verify": "Confirm CertificatePinner pins exist for production hosts and include a backup key.",
    },
    "IPC-PROVIDER-OPENFILE": {
        "remediation": "Validate and canonicalize all URIs and file paths in openFile(); ensure the canonical path starts with the intended base directory.",
        "verify": "Inspect openFile implementations to confirm getCanonicalPath().startsWith(...) path traversal guards are in place.",
    },
    "CODE-ZIP-SLIP": {
        "remediation": "Validate destination file paths before extraction; verify file.getCanonicalPath().startsWith(destinationDir.getCanonicalPath()).",
        "verify": "Search archive extraction logic for ZipEntry.getName() and confirm canonical path boundary checks are enforced.",
    },
    "CRYPTO-TIMING-COMPARE": {
        "remediation": "Use MessageDigest.isEqual() for comparing cryptographic signatures, hashes, and tokens in constant time.",
        "verify": "Confirm signature and digest comparisons use MessageDigest.isEqual() instead of == or .equals().",
    },
    "WEB-INTENT-REDIRECT": {
        "remediation": "Validate destination URLs and Intent targets against an allowlist before launching from shouldOverrideUrlLoading.",
        "verify": "Inspect shouldOverrideUrlLoading overrides and ensure external Intents and URL loads are strictly validated.",
    },
    "IPC-PENDING-BUILDER": {
        "remediation": "Always include FLAG_IMMUTABLE in PendingIntent creation flags unless explicit mutability is required.",
        "verify": "Confirm PendingIntent creation includes PendingIntent.FLAG_IMMUTABLE.",
    },
    "KT-STATIC-IV": {
        "remediation": "Generate random IVs for encryption with SecureRandom; do not use hardcoded byteArrayOf.",
        "verify": "Confirm IvParameterSpec is initialized with dynamically generated random bytes.",
    },
    "KT-WEBVIEW-CLIENT": {
        "remediation": "Reject invalid SSL certificates in onReceivedSslError by calling handler.cancel().",
        "verify": "Inspect Kotlin WebViewClient implementations to ensure handler.proceed() is not called on SSL errors.",
    },
    "KT-CLEARTEXT": {
        "remediation": "Use HTTPS for all network endpoints invoked within Kotlin coroutines and suspending functions.",
        "verify": "Search Kotlin coroutine and network call sites for cleartext http:// or ws:// URLs.",
    },
    "KT-COMPANION-SECRET": {
        "remediation": "Move sensitive credentials out of Kotlin companion objects into secure backend services or Android KeyStore.",
        "verify": "Inspect companion objects in Kotlin source files to ensure no API keys or secrets are embedded.",
    },
    "STORE-ENCRYPTED-DB": {
        "remediation": "Positive control: keep database encryption active and protect encryption keys in Android KeyStore.",
        "verify": "Confirm database tables remain encrypted with SQLCipher.",
    },
    "STORE-PLAINTEXT-DB": {
        "remediation": "Use SQLCipher or encrypt sensitive column data before writing to SQLite databases.",
        "verify": "Confirm sensitive credentials and tokens are stored in encrypted databases.",
    },
    "WEB-SAVE-PASSWORD": {
        "remediation": "Call WebSettings.setSavePassword(false) to prevent WebView from caching passwords.",
        "verify": "Confirm setSavePassword(false) is set on all WebSettings instances.",
    },
    "WEB-ASSET-LOADER": {
        "remediation": "Positive control: use WebViewAssetLoader for local asset access without granting broad file permissions.",
        "verify": "Confirm WebViewAssetLoader is configured for local asset loading.",
    },
    "WEB-RENDER-CRASH": {
        "remediation": "Implement onRenderProcessGone to gracefully handle WebView renderer termination.",
        "verify": "Confirm onRenderProcessGone returns true and handles renderer recovery.",
    },
    "WEB-CONTENT-ACCESS": {
        "remediation": "Call webSettings.setAllowContentAccess(false) on WebViews that load remote or dynamic content unless content:// URI fetching is strictly required.",
        "verify": "Inspect WebSettings initialization in classes loading untrusted URLs/HTML to confirm setAllowContentAccess(false) is enforced.",
    },
    "WEB-EVALUATE-JS": {
        "remediation": "Never concatenate untrusted input into WebView.evaluateJavascript(); pass fixed function calls with arguments escaped via JSONObject.quote() or WebViewCompat.postWebMessage.",
        "verify": "Review evaluateJavascript call sites and verify dynamic inputs are JSON-encoded/allowlisted rather than interpolated directly.",
    },
    "CRYPTO-ATTESTATION-CHALLENGE": {
        "remediation": "Generate unique, cryptographically random attestation challenges on a secure server for key attestation.",
        "verify": "Confirm setAttestationChallenge receives a server-generated random nonce.",
    },
    "CRYPTO-KEY-PROTECTION": {
        "remediation": "Call setUserAuthenticationRequired(true) on KeyProtection.Builder for imported keys protecting sensitive assets.",
        "verify": "Confirm KeyProtection.Builder chains configure user authentication requirements.",
    },
    "CRYPTO-BIOMETRIC-INVALIDATION": {
        "remediation": "Do not disable biometric enrollment invalidation; allow new biometric enrollments to invalidate existing keys.",
        "verify": "Ensure setInvalidatedByBiometricEnrollment(true) is used or left at default.",
    },
    "CRYPTO-WEAK-RSA-KEY": {
        "remediation": "Generate RSA keys of at least 2048 bits (or 3072+ bits) via KeyPairGenerator.initialize(2048) or KeyGenParameterSpec.Builder.setKeySize(2048).",
        "verify": "Search KeyPairGenerator.initialize, RSAKeyGenParameterSpec, and KEY_ALGORITHM_RSA setKeySize calls and confirm sizes are >= 2048.",
    },
    "CRYPTO-WEAK-EC-CURVE": {
        "remediation": "Use NIST P-256 (secp256r1) or stronger elliptic curves in ECGenParameterSpec instead of sub-224-bit curves.",
        "verify": "Inspect every ECGenParameterSpec curve name and confirm none specify secp192r1, prime192v1, or weaker curves.",
    },
    "CRYPTO-PRNG-STATIC-SEED": {
        "remediation": "Instantiate SecureRandom with the default no-argument constructor new SecureRandom() and do not call setSeed with fixed or predictable values.",
        "verify": "Search for SecureRandom.setSeed and new SecureRandom(...) calls with arguments and remove explicit seeding.",
    },
    "CRYPTO-GCM-IV-REUSE": {
        "remediation": "Generate a fresh 12-byte random nonce with SecureRandom().nextBytes(iv) for every AES-GCM encryption and never store GCMParameterSpec as a static/reused field.",
        "verify": "Confirm every GCMParameterSpec receives a newly generated per-message IV byte array.",
    },
    "PRIV-CLIPBOARD-SENSITIVE": {
        "remediation": "Set ClipDescription.EXTRA_IS_SENSITIVE to true via PersistableBundle on the ClipData description before calling setPrimaryClip, or avoid copying sensitive values to clipboard.",
        "verify": "Inspect every ClipData.newPlainText / setPrimaryClip call site for PersistableBundle.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true).",
    },
    "STORE-UNENCRYPTED-REALM": {
        "remediation": "Configure RealmConfiguration.Builder with .encryptionKey(key) backed by an AndroidKeyStore-protected 64-byte key.",
        "verify": "Confirm every RealmConfiguration.Builder chain invokes .encryptionKey(...) before .build().",
    },
    "STORE-UNENCRYPTED-ROOM": {
        "remediation": "Supply a SQLCipher SupportFactory via Room.databaseBuilder(...).openHelperFactory(factory) before calling .build().",
        "verify": "Inspect every Room.databaseBuilder chain to confirm .openHelperFactory(...) configures database encryption.",
    },
    "STORE-UNENCRYPTED-MMKV": {
        "remediation": "Pass a non-null runtime encryption cryptKey (protected via AndroidKeyStore) to MMKV.defaultMMKV(mode, cryptKey) or MMKV.mmkvWithID(id, mode, cryptKey).",
        "verify": "Check every MMKV.defaultMMKV/mmkvWithID call site to verify a non-null cryptKey is passed.",
    },
    "PLAT-NOTIFICATION-VISIBILITY": {
        "remediation": "Set NotificationCompat.VISIBILITY_PRIVATE or VISIBILITY_SECRET via setVisibility(...) on notifications containing OTPs, balances, or auth prompts, and avoid VISIBILITY_PUBLIC.",
        "verify": "Search NotificationCompat.Builder and Notification.Builder call sites and confirm sensitive notifications restrict lock-screen visibility.",
    },
    "NATIVE-CRYPTO-ECB": {
        "remediation": "Use authenticated ciphers like AES-GCM; avoid ECB mode in native code.",
        "verify": "Verify native cipher configurations do not specify ECB mode.",
    },
    "NATIVE-CRYPTO-WEAK": {
        "remediation": "Replace legacy ciphers with AES-256 or ChaCha20 in native code.",
        "verify": "Confirm weak cipher primitives are removed from native source and binaries.",
    },
    "NATIVE-CRYPTO-STATIC-IV": {
        "remediation": "Generate random IVs using a cryptographically secure random generator in native code.",
        "verify": "Inspect native crypto initialization to ensure static IVs are replaced with fresh random bytes.",
    },
    "NATIVE-CLEARTEXT-IP": {
        "remediation": "Use HTTPS endpoints with valid domain names instead of cleartext IP addresses.",
        "verify": "Search native strings for http:// and ws:// IP addresses and replace with HTTPS domains.",
    },
    "NATIVE-CERT-PINNING": {
        "remediation": "Positive control: maintain public key pins and ensure backup keys are configured.",
        "verify": "Confirm native certificate pinning remains valid and pins are rotated appropriately.",
    },
    "NATIVE-KEYSTORE": {
        "remediation": "Informational: use Android KeyStore or Keymaster/Keymint TEE for cryptographic key protection.",
        "verify": "Confirm cryptographic operations delegate to hardware-backed keystore implementations.",
    },
    "NATIVE-HARDENING-NO-PIE": {
        "remediation": "Compile native executables with -fPIE -pie and shared libraries with -fPIC without text relocations.",
        "verify": "Inspect ELF headers and dynamic tags to confirm ET_DYN, DF_1_PIE on executables, and no DT_TEXTREL.",
    },
    "NATIVE-HARDENING-EXEC-STACK": {
        "remediation": "Link native binaries with -Wl,-z,noexecstack and avoid executable stack annotations in assembly sources.",
        "verify": "Inspect PT_GNU_STACK program headers and confirm the PF_X executable flag is absent.",
    },
    "NATIVE-HARDENING-NO-RELRO": {
        "remediation": "Enable read-only relocations at link time using -Wl,-z,relro.",
        "verify": "Inspect ELF program headers to confirm PT_GNU_RELRO is present.",
    },
    "NATIVE-HARDENING-NO-BIND-NOW": {
        "remediation": "Enable immediate symbol binding for Full RELRO using -Wl,-z,relro,-z,now.",
        "verify": "Check ELF dynamic tags for DT_BIND_NOW, DF_BIND_NOW, or DF_1_NOW alongside PT_GNU_RELRO.",
    },
    "NATIVE-HARDENING-NO-CANARY": {
        "remediation": "Compile C/C++ sources with -fstack-protector-strong (the modern Android NDK default) so stack buffers are guarded.",
        "verify": "Check imported dynamic symbols for __stack_chk_fail (or __stack_chk_fail_local) on functions with stack buffers.",
    },
    "NATIVE-HARDENING-NO-FORTIFY": {
        "remediation": "Build with optimization (-O2) and -D_FORTIFY_SOURCE=2 (or NDK fortify defaults) so bounds-checked *_chk wrappers are emitted.",
        "verify": "Inspect native symbol imports to verify fortified *_chk variants are used where buffer bounds are known (best-effort check: functions whose destination size is unknown at compile time keep unfortified calls).",
    },
    "NATIVE-HARDENING-RPATH": {
        "remediation": "Remove linker -rpath / -Wl,-rpath options so native libraries rely on Android linker namespaces rather than embedded paths.",
        "verify": "Confirm neither DT_RPATH nor DT_RUNPATH appears in the ELF dynamic section.",
    },
    "NATIVE-HARDENING-NOT-STRIPPED": {
        "remediation": "Strip debugging and static symbol tables from release native libraries (llvm-strip / strip --strip-all).",
        "verify": "Inspect ELF sections to confirm .symtab and .debug_* sections are absent while retaining only .dynsym.",
    },
    "NATIVE-JNI-EXPORT": {
        "remediation": "Audit each exported Java_* and JNI_OnLoad entrypoint for input bounds checks, integer overflows, and anti-tampering assumptions.",
        "verify": "Review exported .dynsym Java_* functions against documented JNI interfaces and ensure unneeded internal symbols use hidden visibility.",
    },
    "XPLAT-RN-HERMES": {
        "remediation": "Verify sensitive secrets are never embedded in JS/Hermes bundles and pair static string scanning with runtime dynamic instrumentation.",
        "verify": "Confirm no hardcoded secrets or insecure cleartext API URLs appear in the Hermes string table or dynamic network captures.",
        "impact": "Java/Kotlin AST rules cannot inspect Hermes bytecode logic; embedded constants may still expose endpoints, feature flags, or tokens.",
        "note": "React Native Hermes bytecode bundle inspection coverage marker (bounded header and string table scan).",
    },
    "XPLAT-RN-CLEARTEXT": {
        "remediation": "Migrate API and asset endpoints to HTTPS with valid TLS validation.",
        "verify": "Inspect the React Native bundle network configuration and capture traffic during dynamic execution to verify HTTPS enforcement.",
        "impact": "Network traffic over cleartext HTTP can be intercepted or tampered with by an on-path attacker.",
        "note": "Extracted from bundled React Native JavaScript source or Hermes bytecode string table.",
    },
    "XPLAT-RN-SECRET": {
        "remediation": "Remove private credentials from client bundles, issue short-lived user-scoped tokens from a backend, and revoke exposed secrets.",
        "verify": "Search the rebuilt React Native bundle to confirm the secret literal has been removed.",
        "impact": "Secrets embedded in client JS bundles or Hermes string tables are accessible to anyone inspecting the APK.",
        "note": "Credential-shaped literal or secret token format extracted from a React Native bundle.",
    },
    "XPLAT-RN-ASYNCSTORAGE": {
        "remediation": "Store sensitive tokens in Android Keystore-backed encrypted storage (such as react-native-keychain) rather than plain AsyncStorage.",
        "verify": "Inspect on-device RKStorage SQLite/SharedPreferences after sign-in to confirm sensitive values are absent or encrypted.",
        "impact": "Sensitive session tokens, credentials, or PII stored in plain AsyncStorage can be extracted from device backups or rooted devices.",
        "note": "Triggered on AsyncStorage key usage matching sensitive credential/token names.",
    },
    "XPLAT-FLUTTER-METADATA": {
        "remediation": "Treat Dart snapshot string constants as public to attackers and verify dynamic TLS behavior with BoringSSL-aware instrumentation during authorised testing.",
        "verify": "Check libapp.so/flutter_assets extracted literals and verify API transport security under dynamic traffic observation.",
        "impact": "Dart application logic compiled into libapp.so is opaque to Java AST rules, and dynamic HTTPS interception requires Flutter BoringSSL hooks.",
        "note": "Flutter AOT Dart snapshot and BoringSSL runtime metadata coverage marker.",
    },
    "XPLAT-FLUTTER-CLEARTEXT": {
        "remediation": "Upgrade all production Flutter endpoints to HTTPS.",
        "verify": "Confirm live Flutter network connections use TLS and reject cleartext fallback.",
        "impact": "Traffic sent over plain HTTP exposes requests and responses to interception and tampering.",
        "note": "Extracted from Flutter Dart snapshot (libapp.so), kernel blob, or flutter_assets bundle.",
    },
    "XPLAT-FLUTTER-SECRET": {
        "remediation": "Move private credentials server-side, rotate any exposed token, and use ephemeral per-session credentials on the client.",
        "verify": "Verify the token string is no longer present in libapp.so or assets.",
        "impact": "Keys embedded in libapp.so or bundled Flutter assets can be recovered with simple string extraction.",
        "note": "Credential-shaped token format matched inside extracted strings from Flutter snapshot or flutter_assets.",
    },
    "XPLAT-UNITY-IL2CPP": {
        "remediation": "Avoid embedding secrets in C# string literals stored in global-metadata.dat and enforce transport security at runtime.",
        "verify": "Review extracted metadata strings for exposed endpoints or credentials and test network traffic dynamically.",
        "impact": "C# game/application logic is compiled to native IL2CPP code and is not covered by Java/Kotlin AST checks.",
        "note": "Unity IL2CPP global-metadata.dat header and bounded string scan coverage marker.",
    },
    "XPLAT-UNITY-CLEARTEXT": {
        "remediation": "Switch UnityWebRequest/network calls to HTTPS endpoints.",
        "verify": "Capture live Unity runtime traffic and confirm HTTPS usage.",
        "impact": "Cleartext Unity HTTP requests are vulnerable to passive observation and active manipulation.",
        "note": "Extracted from Unity IL2CPP global-metadata.dat or libil2cpp.so printable strings.",
    },
    "XPLAT-UNITY-SECRET": {
        "remediation": "Remove embedded secrets from client builds and rotate exposed keys.",
        "verify": "Re-scan built global-metadata.dat and libil2cpp.so after remediation.",
        "impact": "Secrets embedded in global-metadata.dat or libil2cpp.so are trivial to dump statically from the APK.",
        "note": "Credential-shaped token format matched in Unity IL2CPP metadata or native strings.",
    },
    "XPLAT-XAMARIN-ASSEMBLIES": {
        "remediation": "Protect sensitive server communication with TLS, avoid client secrets in managed assemblies, and pair static scans with dynamic runtime checks.",
        "verify": "Inspect decompiled user assemblies and verify dynamic API traffic.",
        "impact": "C#/.NET IL assemblies contain application logic outside Java/Kotlin rules and may embed endpoints or credentials in ASCII or UTF-16LE #US heaps.",
        "note": "Xamarin/.NET MAUI assemblies.blob (XABA/XALZ) or assemblies/*.dll bounded inspection marker.",
    },
    "XPLAT-XAMARIN-CLEARTEXT": {
        "remediation": "Use HTTPS endpoints in HttpClient/WebClient calls.",
        "verify": "Inspect managed assembly HTTP configuration and live traffic.",
        "impact": "Cleartext HTTP communication exposes data in transit.",
        "note": "Extracted from Xamarin/.NET user assembly ASCII or UTF-16LE (#US) strings.",
    },
    "XPLAT-XAMARIN-SECRET": {
        "remediation": "Remove client-side secrets from managed assemblies and rotate exposed tokens.",
        "verify": "Confirm the credential literal is removed from packaged assemblies.",
        "impact": "Managed .NET assemblies can be decompiled directly to C# source.",
        "note": "Credential-shaped token format detected in Xamarin/.NET user assembly ASCII or UTF-16LE (#US) strings.",
    },
    "XPLAT-XAMARIN-TLS-BYPASS": {
        "remediation": "Remove the trust-all callback and validate certificates with the platform defaults (chain and hostname validation); investigate any conditional bypass left in release builds.",
        "verify": "Confirm the callback delegate no longer returns a constant value and dynamic traffic capture shows invalid certificates being rejected.",
        "impact": "TLS server certificates are accepted without validation, so machine-in-the-middle attackers can intercept or tamper with traffic the app believes is secured.",
        "note": "Managed IL recovery: certificate-validation callback installed with a provably constant-true delegate body (instruction-level provenance).",
    },
    "XPLAT-XAMARIN-CLEARTEXT-CALL": {
        "remediation": "Migrate the endpoint to HTTPS and enforce TLS in the managed network layer.",
        "verify": "Capture the app's managed network traffic and confirm the previously-cleartext endpoint is contacted over TLS.",
        "impact": "Managed code demonstrably transmits to a cleartext endpoint, exposing the request and its payload to interception and tampering.",
        "note": "Managed IL recovery: cleartext http/ws string literal paired with a known network-send call in one method body (instruction-level provenance).",
    },
    "XPLAT-CORDOVA-CONFIG": {
        "remediation": "Restrict <access origin> and <allow-navigation> to explicit https:// origins, scope <allow-intent> tightly, disable AndroidInsecureFileModeEnabled and AllowUntrustedCerts, and remove cleartext plugins/preferences.",
        "verify": "Inspect res/xml/config.xml for <access>, <allow-navigation>, <allow-intent>, <content>, and security <preference> directives.",
        "impact": "Overly permissive origins or navigations let untrusted or MITM-tampered pages execute inside the Cordova WebView with access to native plugins.",
        "note": "Cordova res/xml/config.xml widget security directive audit.",
    },
    "XPLAT-CORDOVA-CLEARTEXT": {
        "remediation": "Migrate all remote API and resource URLs in assets/www/ to HTTPS.",
        "verify": "Search assets/www/ for http:// URLs and confirm dynamic traffic uses TLS.",
        "impact": "Cleartext HTTP requests from the Cordova WebView can be intercepted or modified on untrusted networks.",
        "note": "Extracted from Cordova web assets under assets/www/.",
    },
    "XPLAT-CORDOVA-SECRET": {
        "remediation": "Remove private credentials from Cordova assets, issue short-lived server-backed tokens, and rotate any exposed values.",
        "verify": "Search assets/www/ and res/xml/config.xml to confirm the secret literal is removed.",
        "impact": "Secrets embedded in Cordova web assets or config.xml are directly readable after unpacking the APK.",
        "note": "Credential-shaped literal or secret token format extracted from Cordova assets or config.xml.",
    },
    "XPLAT-CORDOVA-STORAGE": {
        "remediation": "Store sensitive tokens in Android Keystore-backed encrypted storage plugins rather than localStorage or sessionStorage.",
        "verify": "Inspect WebView Local Storage and app storage directories on-device after sign-in to confirm sensitive values are absent or encrypted.",
        "impact": "Tokens, credentials, or session state written to plain WebView storage are persisted unencrypted on disk.",
        "note": "Triggered when Cordova JS assets access sensitive keys via localStorage, sessionStorage, or NativeStorage.",
    },
    "XPLAT-CAPACITOR-CONFIG": {
        "remediation": "Set server.androidScheme to 'https', remove dev server.url and server.cleartext=true, restrict server.allowNavigation to trusted HTTPS hosts, and disable allowMixedContent and webContentsDebuggingEnabled.",
        "verify": "Inspect assets/capacitor.config.json server and android sections before release.",
        "impact": "Cleartext schemes, remote server.url overrides, or wildcard allowNavigation expose the Capacitor WebView and its native plugin bridge to untrusted origins.",
        "note": "Capacitor assets/capacitor.config.json configuration audit.",
    },
    "XPLAT-CAPACITOR-CLEARTEXT": {
        "remediation": "Upgrade all remote API and asset endpoints in assets/public/ to HTTPS.",
        "verify": "Search assets/public/ for http:// URLs and capture dynamic traffic to confirm TLS.",
        "impact": "Cleartext HTTP requests issued from the Capacitor WebView or native HTTP layer are vulnerable to interception and tampering.",
        "note": "Extracted from Capacitor web assets under assets/public/.",
    },
    "XPLAT-CAPACITOR-SECRET": {
        "remediation": "Remove embedded credentials from Capacitor assets, fetch ephemeral tokens from an authenticated backend, and revoke exposed secrets.",
        "verify": "Search assets/public/ and assets/capacitor.config.json to confirm the secret is gone.",
        "impact": "Secrets embedded in Capacitor web bundles or configuration files can be recovered by anyone inspecting the APK.",
        "note": "Credential-shaped literal or secret token format extracted from Capacitor web assets or config JSON.",
    },
    "XPLAT-CAPACITOR-STORAGE": {
        "remediation": "Encrypt sensitive credentials and tokens with Android Keystore-backed secure storage instead of plain Preferences or localStorage.",
        "verify": "Inspect CapacitorStorage SharedPreferences XML and WebView Local Storage after authentication to confirm sensitive values are encrypted or absent.",
        "impact": "Capacitor Preferences (SharedPreferences) and WebView localStorage store items unencrypted and extractable via backups or rooted devices.",
        "note": "Triggered when Capacitor JS assets access sensitive keys via Preferences/Storage or Web Storage.",
    },
    "PLAT-SCREEN-PROTECTION": {
        "remediation": "Maintain FLAG_SECURE, setRecentsScreenshotEnabled(false), and SecureFlagPolicy.SecureOn across all authentication, payment, and secret screens.",
        "verify": "Confirm sensitive activities and dialogs retain FLAG_SECURE / setRecentsScreenshotEnabled(false) and test task switcher thumbnails.",
    },
    "PLAT-SCREEN-CAPTURE-DISABLED": {
        "remediation": "Remove clearFlags(FLAG_SECURE), setRecentsScreenshotEnabled(true), and setSecure(false) from views or activities displaying sensitive data.",
        "verify": "Search sources for clearFlags(FLAG_SECURE) and setRecentsScreenshotEnabled(true) and confirm screens fail closed against capture.",
    },
    "PLAT-TAPJACKING-DISABLED": {
        "remediation": "Remove setFilterTouchesWhenObscured(false) / android:filterTouchesWhenObscured=\"false\", enable obscured-touch filtering, and avoid returning true unconditionally in onFilterTouchEventForSecurity().",
        "verify": "Inspect sensitive views/layouts and confirm filterTouchesWhenObscured=\"true\" or FLAG_WINDOW_IS_OBSCURED rejection.",
    },
    "PLAT-KEYBOARD-CACHE": {
        "remediation": "Configure password inputType variations (TYPE_TEXT_VARIATION_PASSWORD / numberPassword) or TYPE_TEXT_FLAG_NO_SUGGESTIONS (android:inputType=\"textNoSuggestions\") on sensitive inputs.",
        "verify": "Inspect layout XML and EditText.setInputType() calls for OTP, PIN, password, CVV, and secret fields to confirm dictionary caching is suppressed.",
    },
    "PLAT-KEYBOARD-CACHE-DISABLED": {
        "remediation": "Maintain password inputType variations or TYPE_TEXT_FLAG_NO_SUGGESTIONS across all credential and transient-secret fields.",
        "verify": "Confirm sensitive input elements carry Password or textNoSuggestions attributes.",
    },
    "AUTH-AUTOFILL-BLOCKED": {
        "remediation": "Remove IMPORTANT_FOR_AUTOFILL_NO from reusable username/password fields and declare android:autofillHints=\"username\" / \"password\" for credential managers.",
        "verify": "Inspect login EditText views and verify password managers can autofill username and password fields.",
    },
    "AUTH-CREDENTIAL-AUTOFILL": {
        "remediation": "Maintain explicit autofillHints (username/password) or CredentialManager integration on authentication forms while keeping transient OTP/CVV fields excluded.",
        "verify": "Test authentication forms with an Android AutofillService / CredentialManager provider.",
    },
    "AUTH-BIOMETRIC-CREDENTIAL-FALLBACK": {
        "remediation": "Remove setDeviceCredentialAllowed(true) and DEVICE_CREDENTIAL from setAllowedAuthenticators() on sensitive operations requiring BIOMETRIC_STRONG with a CryptoObject.",
        "verify": "Inspect BiometricPrompt.PromptInfo and KeyGenParameterSpec configuration to ensure only BIOMETRIC_STRONG is permitted for critical flows.",
    },
    "CRYPTO-DEVICE-LOCK-CHECK": {
        "remediation": "Pair KeyguardManager.isDeviceSecure() checks with AndroidKeyStore keys configured via setUserAuthenticationRequired(true).",
        "verify": "Confirm lock-screen checks enforce fail-closed behavior and bind sensitive cryptographic keys to authentication.",
    },
    "CRYPTO-SIGNATURE-WEAK": {
        "remediation": "Use SHA256withECDSA or SHA256withRSA/PSS and enforce fail-closed checks on the boolean return value of Signature.verify().",
        "verify": "Search sources for Signature.getInstance and .verify() calls and verify strong algorithms and conditional enforcement.",
    },
    "NET-SSLSOCKET-NO-HOSTNAME": {
        "remediation": "Invoke SSLParameters.setEndpointIdentificationAlgorithm(\"HTTPS\") on connected SSLSockets or validate peer hostnames via HttpsURLConnection.getDefaultHostnameVerifier().verify(host, session).",
        "verify": "Connect to a certificate with an unmatched CN/SAN and verify the SSLSocket handshake fails.",
    },
    "NET-GMS-PROVIDER-UPDATED": {
        "remediation": "Handle ProviderInstaller failures cleanly (fail closed on unrecoverable errors) and maintain minimum TLS requirements in Network Security Config.",
        "verify": "Confirm ProviderInstaller.installIfNeeded/installIfNeededAsync is invoked during early app initialization or before network calls.",
    },
    "IPC-IMPLICIT-SERVICE-INTENT": {
        "remediation": "Construct explicit Service Intents naming the target component class or call .setPackage(getPackageName()) before startService()/bindService().",
        "verify": "Inspect every startService/bindService call site to confirm an explicit component or package restriction is bound.",
    },
    "PLAT-DEEPLINK-UNVALIDATED": {
        "remediation": "Validate deep-link URI scheme, host, and path against an explicit allowlist before routing to WebView.loadUrl(), startActivity(), file, or database APIs.",
        "verify": "Pass crafted scheme/host/query payloads to the deep-link handler and confirm untrusted inputs are rejected.",
    },
    "CODE-ENFORCED-UPDATE": {
        "remediation": "Maintain AppUpdateType.IMMEDIATE flows alongside server-side minimum-version enforcement so critical security patches cannot be bypassed.",
        "verify": "Test Play In-App Update handling when a critical/immediate update is flagged.",
    },
    "CODE-STRICTMODE-LEAK": {
        "remediation": "Wrap StrictMode policy setup and penaltyLog() inside if (BuildConfig.DEBUG) guards so release APKs never log diagnostics or crash paths.",
        "verify": "Confirm StrictMode setup does not run in release builds.",
    },
    "RES-APP-INTEGRITY-CHECK": {
        "remediation": "Cross-check verified signing certificate digests and enforce fail-closed server attestation where tampering creates fraud risk.",
        "verify": "Re-sign the APK with a test key and verify the integrity check detects the mismatch.",
    },
    "RES-DEVICE-ATTESTATION": {
        "remediation": "Verify Play Integrity API verdicts server-side with single-use nonces before granting high-value operations.",
        "verify": "Inspect server-side token verification and nonce binding for Play Integrity requests.",
    },
    "RES-DEBUGGER-DETECTION": {
        "remediation": "Combine Java/native debugger checks with server-side integrity controls if the threat model requires anti-tampering.",
        "verify": "Attach a Java/native debugger (JDWP/ptrace) in test builds and verify expected response.",
    },
    "RES-EMULATOR-DETECTION": {
        "remediation": "Supplement static property/file emulator checks with Play Integrity device verdict validation when anti-automation matters.",
        "verify": "Launch on an emulator vs physical device and observe tamper-detection telemetry.",
    },
}

# Permission requirements for sensitive API calls.
# Format: rule_id -> (tuple_of_required_permissions, gate_type)
# gate_type "hard": platform throws SecurityException if no required permission is declared.
# gate_type "soft": permission improves access or capability but does not gate execution.
PERMISSION_REQUIREMENTS: dict[str, tuple[tuple[str, ...], str]] = {
    "PRIV-SMS": (
        ("android.permission.SEND_SMS",),
        "hard",
    ),
    "PRIV-LOCATION": (
        ("android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION"),
        "hard",
    ),
    "PRIV-DEVICE-ID": (
        ("android.permission.READ_PHONE_STATE",),
        "hard",
    ),
    "PLAT-OVERLAY-WINDOW": (
        ("android.permission.SYSTEM_ALERT_WINDOW",),
        "hard",
    ),
}

# Hard skip list for third-party packages found in app code.
# All entries end with '/' to enforce segment-boundary matching.
SKIP_PACKAGES = (
    "com/google/", "com/android/", "androidx/", "kotlin/", "okhttp3/",
    "com/squareup/okhttp/", "retrofit2/", "com/google/gson/", "io/realm/",
    "com/facebook/react/", "com/airbnb/", "dagger/", "butterknife/",
    "com/bumptech/glide/", "org/greenrobot/", "com/crashlytics/",
    "com/google/firebase/crashlytics/", "rx/", "io/reactivex/",
    "com/yahoo/", "org/apache/", "com/squareup/picasso/",
)

# Android platform and language runtime package path prefixes.
# These represent underlying framework code excluded from app analysis.
PLATFORM_PREFIXES: tuple[str, ...] = (
    "androidx/",
    "kotlin/",
    "kotlinx/",
    "com/android/",
    "android/",
    "java/",
    "javax/",
)

# Ordered, documented well-known third-party library package path prefixes.
# All entries end with '/' to enforce segment-boundary matching.
THIRDPARTY_PREFIXES: tuple[str, ...] = (
    # Networking & HTTP clients
    "okhttp3/",
    "com/squareup/okhttp/",
    "retrofit2/",
    "com/squareup/picasso/",
    "org/conscrypt/",
    # Google & Firebase SDKs
    "com/google/firebase/crashlytics/",
    "com/google/firebase/",
    "com/google/android/gms/",
    "com/google/gson/",
    "com/google/",
    # Analytics, Diagnostics & Tracking
    "com/crashlytics/",
    "com/flurry/",
    "com/mixpanel/",
    "com/adjust/sdk/",
    "com/appsflyer/",
    "io/sentry/",
    # Frameworks, UI & Utilities
    "com/bumptech/glide/",
    "com/airbnb/",
    "com/facebook/react/",
    "com/facebook/",
    "dagger/",
    "butterknife/",
    "io/realm/",
    "org/greenrobot/",
    "rx/",
    "io/reactivex/",
    "com/yahoo/",
    "org/apache/",
)


def _matches_prefix_boundary(path: str, prefixes: tuple[str, ...] | list[str]) -> str | None:
    """Check if package path starts with any prefix at segment boundary."""
    norm_path = path.lstrip("/")
    for prefix in prefixes:
        p = prefix.lstrip("/")
        if not p.endswith("/"):
            p = f"{p}/"
        if norm_path.startswith(p):
            return p
    return None


def is_thirdparty(path: str, extra: list[str] | tuple[str, ...] | None = None,
                   app_package: str | None = None) -> bool:
    """Return True if path classifies as third-party SDK or platform code."""
    origin, _ = classify_path(path, app_package=app_package or "", extra=extra)
    return origin in ("sdk", "platform")


def classify_path(path: str, app_package: str = "",
                  extra: list[str] | tuple[str, ...] | None = None) -> tuple[str, str]:
    """Classify a source path into ('app' | 'sdk' | 'platform', package_identifier).

    1. Checks if path starts with the app's own package prefix -> ('app', '')
    2. Checks if path matches platform runtime prefixes -> ('platform', platform_name)
    3. Checks if path matches third-party / SDK prefixes -> ('sdk', sdk_package)
    4. Fallback -> ('app', '')
    """
    norm_path = path.lstrip("/")
    norm_path = re.sub(r"^(?:(?:jadx/)?sources/|smali(?:_classes\d+)?/)", "", norm_path)

    if app_package:
        app_prefix = app_package.replace(".", "/").strip("/") + "/"
        if norm_path.startswith(app_prefix):
            return "app", ""

    plat_match = _matches_prefix_boundary(norm_path, PLATFORM_PREFIXES)
    if plat_match:
        return "platform", plat_match.strip("/").replace("/", ".")

    all_tp: list[str] = list(THIRDPARTY_PREFIXES)
    for p in SKIP_PACKAGES:
        if p not in all_tp:
            all_tp.append(p)
    if extra:
        for p in extra:
            if p not in all_tp:
                all_tp.append(p)

    tp_match = _matches_prefix_boundary(norm_path, all_tp)
    if tp_match:
        dir_path = norm_path.rsplit("/", 1)[0] if "/" in norm_path else ""
        dir_parts = dir_path.split("/") if dir_path else []
        tp_parts = tp_match.strip("/").split("/")
        if len(tp_parts) >= 3:
            sdk_pkg = ".".join(tp_parts)
        elif len(dir_parts) >= 3 and dir_parts[0] in ("com", "org", "io", "net"):
            sdk_pkg = ".".join(dir_parts[:3])
        elif len(dir_parts) >= 2 and dir_parts[0] in ("com", "org", "io", "net"):
            sdk_pkg = ".".join(dir_parts[:2])
        elif dir_parts:
            sdk_pkg = dir_parts[0]
        else:
            sdk_pkg = tp_match.strip("/").replace("/", ".")
        return "sdk", sdk_pkg

    return "app", ""


# Code rules with no smali implementation.  On a pure smali fallback run
# (``coverage.code_engine == "smali"``, i.e. jadx produced no sources) only
# ``SMALI_RULES`` execute, so these rules never run and must not read as
# "tested, nothing found" in the coverage engine.  ``static_scan_smali``
# persists the same cardinality as ``coverage.code_rules_skipped_fallback``;
# deriving the set next to the two lists keeps that counter and the coverage
# engine in step with a single source of truth.
SMALI_UNCOVERED_CODE_RULES = frozenset(
    r["id"] for r in RULES
) - frozenset(r["id"] for r in SMALI_RULES)
