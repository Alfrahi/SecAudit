"""Smali fallback rules applied when jadx produces no Java/Kotlin sources."""
from __future__ import annotations

from typing import Any

from .network import _NET_CLEARTEXT_LOOKAHEAD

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
SMALI_RULES: list[dict[str, Any]] = [
    dict(
        id="NET-CLEARTEXT",
        title="Cleartext HTTP endpoint in code",
        severity="high",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-319",
        confidence="likely",
        regex=rf'const-string[^"]*"(?i:http|ws)://{_NET_CLEARTEXT_LOOKAHEAD}',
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
        title="Data written to world-readable external storage",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        confidence="likely",
        # Same calibration as the Java rule: only the world-readable legacy
        # paths stay a defect; app-scoped APIs are the recommended pattern.
        regex=r'getExternalStorageDirectory|/sdcard/|/storage/emulated/',
        note="Legacy shared-storage paths are readable by other apps with storage permissions.",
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
        # Deliberately coarse: the jadx-path payload validator has no smali
        # counterpart (register-level intent tracking), so every send in the
        # fallback keeps the baseline severity.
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
        confidence="potential",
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
        min_target_sdk=34,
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
        regex=(
            r'const-string\s+[vp]\d+,\s*"'
            r'(?!(?:[^"\n]{0,120}[._])?(?:is_|has_|last_|next_|ts_|timestamp_|count_|total_|num_|first_|prev_)'
            r'[^"\n]{0,120}?(?:token|password|passwd|pwd|secret|pin|otp|cvv|card|account|ssn|credential|passphrase|api_?key))'
            r'[^"\n]{0,120}(?:token|password|passwd|pwd|secret|pin|otp|cvv|card|account|ssn|credential|passphrase|api_?key)'
            r'(?![^"\n]{0,120}_(?:count|total|num|enabled|flag|present|set|verified|saved|last4))'
            r'(?![^"\n]{0,120}_(?:url|uri|link|label|title|hint|placeholder|icon|image|policy|regex|length)")'
            r'[^"\n]{0,120}"'
            r'(?:(?!\.end method)[\s\S]){0,180}?Landroid/content/SharedPreferences\$Editor;->putString\('
        ),
        note="Plaintext credentials/PII in app-private SharedPreferences are readable when backup or root is available.",
    ),
    dict(
        id="CODE-ZIP-SLIP",
        title="Arbitrary file overwrite via Zip Slip traversal",
        severity="high",
        masvs="MASVS-CODE-4",
        cwe="CWE-22",
        confidence="potential",
        regex=r'Ljava/util/zip/ZipEntry;->getName\(\)Ljava/lang/String;(?:(?!\.end method)[\s\S]){0,300}?(?:Ljava/io/File;-><init>\(|new-instance\s+[vp]\d+,\s*Ljava/io/File;)',
        note="Extracting ZipEntry names without validating getCanonicalPath() allows path traversal file overwrites.",
    ),
    dict(
        id="LOG-SENSITIVE",
        title="Possibly sensitive data written to logcat",
        severity="medium",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-532",
        confidence="potential",
        regex=r'const-string\s+[vp]\d+,\s*"[^"\n]{0,512}(?:password|passwd|token|secret|api_?key|authorization|bearer|session|otp|pin)[^"\n]{0,512}"(?:(?!\.end method)[\s\S]){0,380}?Landroid/util/Log;->(?:d|v|i|w|e|wtf)\(',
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
        regex=r'(?:const-string\s+[vp]\d+,\s*"[A-Za-z0-9_]{0,128}(?:password|passwd|secret|api_?key|auth_?token|client_secret)[A-Za-z0-9_]{0,128}"\s*\n\s*const-string\s+[vp]\d+,\s*"[^"\n]{6,}"|\.field\s+[^\n]*\b[A-Za-z0-9_]{0,128}(?:PASSWORD|PASSWD|SECRET|API_KEY|AUTH_TOKEN)\s*:\s*Ljava/lang/String;\s*=\s*"[^"\n]{6,}")',
        note="Hardcoded credential-shaped constant or literal found in bytecode.",
    ),
]
