"""Network and TLS security code rules and cleartext HTTP host denylist."""
from __future__ import annotations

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
    "www.openssl.org",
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
# Reject authority userinfo (`@`, `:...`@ bounded to the authority segment) and
# backslashes (`\`) so `http://example.com@attacker.test`,
# `http://example.com:pass@attacker.test`, and `http://example.com\@attacker.test`
# are never suppressed as non-network hosts, while query-string emails like
# `http://example.com:8080/path?email=user@test.com` stay ignored.
_HOST_BOUNDARY = r"(?!\.?[A-Za-z0-9-]|[@\\]|:[^/\s?#\"'\\]{0,256}[@\\])"

# Subdomains of trusted non-network documentation/schema hosts are accepted
# only as dot-separated hostname labels ending at _HOST_BOUNDARY, bounded to
# 8 labels (within DNS name limits) to avoid nested-loop backtracking.
# Local addresses (`localhost`, `127.0.0.1`, `10.0.2.2`) intentionally omit
# this prefix, and lookalikes like `example.com.evil.test` or
# `api.evil-example.com` continue to fire.
_SUBDOMAIN_PREFIX = r"(?:[A-Za-z0-9-]{1,63}\.){0,8}"

NET_CLEARTEXT_DENYLIST: tuple[str, ...] = (
    r"localhost" + _HOST_BOUNDARY,
    r"127\.0\.0\.1" + _HOST_BOUNDARY,
    r"10\.0\.2\.2" + _HOST_BOUNDARY,
    r"@string/",
    r"\?attr/",
) + tuple(_SUBDOMAIN_PREFIX + h.replace(".", r"\.") + _HOST_BOUNDARY for h in NON_NETWORK_HTTP_HOSTS)

_NET_CLEARTEXT_LOOKAHEAD = f"(?!(?i:{'|'.join(NET_CLEARTEXT_DENYLIST)}))"

# Each rule: id, title, severity, masvs, cwe, regex, glob, confidence, notes
NETWORK_RULES = [
    # ---------------- Network ----------------
    dict(
        id="NET-CLEARTEXT",
        title="Cleartext HTTP endpoint in code",
        severity="high",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-319",
        glob="*.java",
        confidence="likely",
        regex=rf'"(?i:http|ws)://{_NET_CLEARTEXT_LOOKAHEAD}(?>[A-Za-z0-9._-]{{3,}})[^"\r\n]*"',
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
        # checkServerTrusted bodies are parsed structurally via static_ast in
        # scan_code so arbitrary body lengths and nesting depths (within the
        # iterative parser's safety bounds) are analyzed accurately: real
        # throw statements and unswallowed validator delegation stay silent,
        # while empty stubs, commented/string exception mentions, and swallowed
        # try/catch blocks are detected.
        regex=(r'(?<![.\w$])checkServerTrusted\s*\('
               r'|\b[\w.]{1,128}\.init\s*\(\s*null\s*,\s*[^,;]{0,80}\b(?i:trust_?all\w*|accept_?all\w*|all_?trust\w*|dummy_?trust\w*|insecure_?trust\w*|no_?check_?trust\w*|unsafe_?trust\w*)\b'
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
        # verify(...) methods and multi-statement Java lambdas are parsed
        # structurally via static_ast in scan_code without fixed 300-char body
        # windows, covering Java/Kotlin overrides, expression bodies, Java
        # lambdas, Kotlin SAM-lambdas, and legacy ALLOW_ALL constants.
        regex=(r'(?<![.\w$])verify\s*\('
               r'|(?:set(?:Default)?HostnameVerifier|hostnameVerifier|HostnameVerifier\s+\w+\s*=)\s*\(?\s*\([^)]*\)\s*->\s*(?:\{|true\b)'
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
        regex=rf'(?:suspend\s+fun|withContext|launch|async|Continuation<|BuildersKt\.(?:launch|withContext))[\s\S]{{0,250}}?"(?i:http|ws)://{_NET_CLEARTEXT_LOOKAHEAD}',
        note="Cleartext HTTP or WebSocket endpoint used within Kotlin coroutine or suspending function.",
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
]
