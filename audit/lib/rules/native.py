"""Native shared-library (.so) string and hardening rules."""
from __future__ import annotations

import re
from typing import Any

from .network import _NET_CLEARTEXT_LOOKAHEAD

# Rules applied to ASCII strings extracted from bundled native libraries.
# .so files are not decompiled by jadx, so this is the only code-level
# coverage native code receives.  The explicit annotation pins the element
# shape: the entries mix string and flag values, and without it the list's
# inferred element type would collapse for type checkers consuming this table.
NATIVE_RULES: list[dict[str, Any]] = [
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
