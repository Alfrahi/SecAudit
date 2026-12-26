"""Domain-modularized code-pattern rules assembled in canonical order."""
from __future__ import annotations

import re

from .crypto import CRYPTO_RULES
from .metadata import (
    PERMISSION_REQUIREMENTS,
    PLATFORM_PREFIXES,
    POSITIVE,
    RULE_META,
    SKIP_PACKAGES,
    THIRDPARTY_PREFIXES,
    _matches_prefix_boundary,
    classify_path,
    is_thirdparty,
)
from .native import NATIVE_RULES
from .network import (
    NET_CLEARTEXT_DENYLIST,
    NETWORK_RULES,
    NON_NETWORK_HTTP_HOSTS,
    _HOST_BOUNDARY,
    _NET_CLEARTEXT_LOOKAHEAD,
)
from .privacy_platform import PRIVACY_PLATFORM_RULES
from .secrets_rules import REDACT_RULES, SECRET_PUBLIC_PATTERNS, SECRETS_RULES
from .smali import SMALI_RULES
from .storage import STORAGE_RULES
from .webview_ipc import WEBVIEW_IPC_RULES

_RULE_ORDER: tuple[str, ...] = (
    "CRYPTO-ECB",
    "CRYPTO-NOIV",
    "CRYPTO-LEGACY",
    "CRYPTO-STATICIV",
    "CRYPTO-KEYSTORE",
    "NET-CLEARTEXT",
    "NET-TRUST-ALL",
    "NET-HOSTNAME",
    "NET-WEAK-CIPHER-SUITE",
    "NET-TLS-VERSION",
    "STORE-PLAINTEXT",
    "STORE-EXTERNAL",
    "STORE-EXTERNAL-APPSCOPED",
    "STORE-MODE",
    "LOG-SENSITIVE",
    "LOG-TOKEN-DUMP",
    "WEB-JS-BRIDGE",
    "WEB-JS-ENABLED",
    "WEB-FILE-ACCESS",
    "WEB-CONTENT-ACCESS",
    "WEB-EVALUATE-JS",
    "WEB-SSL-ERROR",
    "IPC-EXEC",
    "IPC-EXPLICIT-INTENT",
    "IPC-DYNAMIC-LOAD",
    "IPC-PENDING-MUTABLE",
    "SECRET-ASSIGN",
    "SECRET-PRIVATEKEY",
    "PRIV-BROADCAST",
    "IPC-INTENT-REDIRECT",
    "IPC-CLIPBOARD-LEAK",
    "CRYPTO-HARDCODED-KEY",
    "CRYPTO-INSECURE-PRNG",
    "CRYPTO-LOW-ITERATIONS",
    "STORE-SQLI",
    "STORE-TEMP-FILE",
    "WEB-INTENT-SCHEME",
    "WEB-MIXED-CONTENT",
    "WEB-SAFEBROWSING-DISABLED",
    "SECRET-GOOGLE-API",
    "SECRET-AWS-KEY",
    "SECRET-FIREBASE-URL",
    "SECRET-SLACK-WEBHOOK",
    "SECRET-JWT-TOKEN",
    "SECRET-STRIPE-KEY",
    "PLAT-TAPJACKING-PROTECTED",
    "PLAT-ENCRYPTED-SP",
    "STORE-ENCRYPTED-DATASTORE",
    "AUTH-BIOMETRIC-NO-CRYPTO",
    "PRIV-APP-VISIBILITY",
    "CRYPTO-RSA-PKCS1",
    "WEB-HTTPAUTH-PROCEED",
    "WEB-UNIVERSAL-FILE-ACCESS",
    "IPC-RECEIVER-UNEXPORTED",
    "IPC-PENDING-UNSAFE-IMPLICIT",
    "IPC-UNTYPED-PARCELABLE",
    "CODE-DESERIALIZE",
    "PRIV-DEVICE-ID",
    "PRIV-SMS",
    "PRIV-LOCATION",
    "CRYPTO-WEAK-CIPHER",
    "CRYPTO-KEYSTORE-NO-AUTH",
    "PLAT-OVERLAY-WINDOW",
    "NET-CERT-PINNING",
    "IPC-PROVIDER-OPENFILE",
    "CODE-ZIP-SLIP",
    "CRYPTO-TIMING-COMPARE",
    "WEB-INTENT-REDIRECT",
    "IPC-PENDING-BUILDER",
    "KT-STATIC-IV",
    "KT-WEBVIEW-CLIENT",
    "KT-CLEARTEXT",
    "KT-COMPANION-SECRET",
    "STORE-ENCRYPTED-DB",
    "STORE-PLAINTEXT-DB",
    "WEB-SAVE-PASSWORD",
    "WEB-ASSET-LOADER",
    "WEB-RENDER-CRASH",
    "CRYPTO-ATTESTATION-CHALLENGE",
    "CRYPTO-KEY-PROTECTION",
    "CRYPTO-BIOMETRIC-INVALIDATION",
    "CRYPTO-WEAK-RSA-KEY",
    "CRYPTO-WEAK-EC-CURVE",
    "CRYPTO-PRNG-STATIC-SEED",
    "CRYPTO-GCM-IV-REUSE",
    "PRIV-CLIPBOARD-SENSITIVE",
    "STORE-UNENCRYPTED-REALM",
    "STORE-UNENCRYPTED-ROOM",
    "STORE-UNENCRYPTED-MMKV",
    "PLAT-NOTIFICATION-VISIBILITY",
    "PLAT-SCREEN-PROTECTION",
    "PLAT-SCREEN-CAPTURE-DISABLED",
    "PLAT-TAPJACKING-DISABLED",
    "PLAT-KEYBOARD-CACHE",
    "PLAT-KEYBOARD-CACHE-DISABLED",
    "AUTH-AUTOFILL-BLOCKED",
    "AUTH-CREDENTIAL-AUTOFILL",
    "AUTH-BIOMETRIC-CREDENTIAL-FALLBACK",
    "CRYPTO-DEVICE-LOCK-CHECK",
    "CRYPTO-SIGNATURE-WEAK",
    "NET-SSLSOCKET-NO-HOSTNAME",
    "NET-GMS-PROVIDER-UPDATED",
    "IPC-IMPLICIT-SERVICE-INTENT",
    "PLAT-DEEPLINK-UNVALIDATED",
    "CODE-ENFORCED-UPDATE",
    "CODE-STRICTMODE-LEAK",
    "RES-APP-INTEGRITY-CHECK",
    "RES-DEVICE-ATTESTATION",
    "RES-DEBUGGER-DETECTION",
    "RES-EMULATOR-DETECTION",
)

_ALL_RULES = (
    *CRYPTO_RULES,
    *NETWORK_RULES,
    *STORAGE_RULES,
    *WEBVIEW_IPC_RULES,
    *PRIVACY_PLATFORM_RULES,
    *SECRETS_RULES,
)
_RULES_BY_ID = {r["id"]: r for r in _ALL_RULES}
if len(_RULES_BY_ID) != len(_ALL_RULES):
    raise ValueError("Duplicate rule id detected across audit.lib.rules domain modules")
if set(_RULES_BY_ID) != set(_RULE_ORDER):
    raise ValueError("Rule order tuple does not match the rules defined in audit.lib.rules")

RULES = [_RULES_BY_ID[rid] for rid in _RULE_ORDER]

COMPILED = [
    dict(r, regex_c=re.compile(r["regex"], re.MULTILINE))
    for r in RULES
]

NATIVE_COMPILED = [
    dict(r, regex_c=re.compile(r["regex"], r.get("flags", re.MULTILINE)))
    for r in NATIVE_RULES
    if r.get("regex")
]

SMALI_COMPILED = [
    dict(r, regex_c=re.compile(r["regex"], re.MULTILINE))
    for r in SMALI_RULES
]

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

__all__ = [
    "COMPILED",
    "NATIVE_COMPILED",
    "NATIVE_RULES",
    "NET_CLEARTEXT_DENYLIST",
    "NON_NETWORK_HTTP_HOSTS",
    "PERMISSION_REQUIREMENTS",
    "PLATFORM_PREFIXES",
    "POSITIVE",
    "REDACT_RULES",
    "RULES",
    "RULE_META",
    "SECRET_PUBLIC_PATTERNS",
    "SECRETS_RULES",
    "SKIP_PACKAGES",
    "SMALI_COMPILED",
    "SMALI_RULES",
    "SMALI_UNCOVERED_CODE_RULES",
    "THIRDPARTY_PREFIXES",
    "_HOST_BOUNDARY",
    "_NET_CLEARTEXT_LOOKAHEAD",
    "_matches_prefix_boundary",
    "classify_path",
    "is_thirdparty",
]
