"""Cryptography and key-management code rules."""
from __future__ import annotations

# Each rule: id, title, severity, masvs, cwe, regex, glob, confidence, notes
CRYPTO_RULES = [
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
        # Matched structurally via static_ast in scan_code: both inline
        # literals (`new IvParameterSpec(new byte[]{...})`) and static byte[]
        # variables resolved across the full enclosing method (or class field)
        # scope without a fixed character-window cutoff.
        regex=r'\b(?:IvParameterSpec|Arrays\.copyOf)\s*\(',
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
            r'(?i)(?:new\s+(?:java\.util\.)?Random|java\.util\.Random|\bRandom)\s*\([^)]*\)\s*\.\s*next(?:Bytes|Int|Long|Double)\s*\('
            r'|(?<!\w)(?:Random|val|var)\s+([A-Za-z0-9_]+)\s*(?::\s*[A-Za-z_][\w.]*)?\s*=\s*(?:new\s+(?:java\.util\.)?Random|(?:java\.util\.|kotlin\.random\.)?Random)\s*\([^)]*\)[\s\S]{0,1000}?\b\1\s*\.\s*next(?:Bytes|Int|Long|Double)\s*\('
            r'|\b[A-Za-z0-9_]{0,128}(?:token|secret|session|nonce)[A-Za-z0-9_]{0,128}\b[^\n;/]*?Math\s*\.\s*random\s*\(\s*\)'
            r'|Math\s*\.\s*random\s*\(\s*\)[^\n;/]*?\b[A-Za-z0-9_]{0,128}(?:token|secret|session|nonce)[A-Za-z0-9_]{0,128}\b'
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
        regex=r'new\s+PBEKeySpec\s*\(\s*[^,]+,(?>\s*)(?>new\s+byte\s*\[\s*\]\s*\{[^}]*\}|[A-Za-z_][A-Za-z0-9_.]*\s*\([^()]{0,120}(?:\([^()]{0,120}\)[^()]{0,120}){0,8}\)|[^,]+)\s*,\s*(?:0+|[1-9](?:_?[0-9]){0,3})\s*,',
        note="PBKDF2 iteration count below 10,000 is vulnerable to GPU-accelerated brute-force attacks.",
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
            r'KeyPairGenerator\s*\.\s*getInstance\s*\(\s*"RSA"[^)]*\)\s*\.\s*initialize\s*\(\s*(?:512|768|1024|1536|[1-9]\d{2})\b'
            r'|(?:(?<!\.)|(?<=\bthis\.))\b([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*[A-Za-z0-9_.<>?]+)?\s*=\s*KeyPairGenerator\s*\.\s*getInstance\s*\(\s*"RSA"[^)]*\)[\s\S]{0,400}?(?:(?<!\.)|(?<=\bthis\.))\b\1\s*\??\.\s*initialize\s*\(\s*(?:512|768|1024|1536|[1-9]\d{2})\b'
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
            r'|(?<![\w$])(\w{1,128})\s*=\s*new\s+byte\s*\[\s*\]\s*\{[^}]{8,}\}[\s\S]{0,500}?GCMParameterSpec\s*\([^,]+,\s*\2\b'
            r'|GCMParameterSpec\s*\([^,]+,\s*(?:new\s+byte\s*\[\s*\]\s*)?\{[^}]{8,}\}'
            r'|(?:val|var)\s+(\w+)\s*=\s*byteArrayOf\s*\([^)]{8,}\)[\s\S]{0,500}?GCMParameterSpec\s*\([^,]+,\s*\3\b'
            r'|GCMParameterSpec\s*\([^,]+,\s*byteArrayOf\s*\([^)]{8,}\)'
            r'|private\s+(?:static\s+)?(?:final\s+)?GCMParameterSpec\b'
        ),
        note="Reusing an IV/nonce with the same AES-GCM key compromises confidentiality and allows GHASH authentication key recovery; generate a fresh random nonce per message.",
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
]
