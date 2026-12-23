"""Bounded offline cross-platform asset & binary visibility extractors.

Complements ``static_manifest.detect_framework()`` (``MANIFEST-FRAMEWORK``) by
extracting concrete security signals and honest byte-level coverage accounting
from bundled React Native, Flutter, Unity IL2CPP, Xamarin/.NET MAUI (including
``XABA`` assembly stores, ``XALZ`` LZ4-compressed blocks, and UTF-16LE ``#US``
user strings), Cordova (``res/xml/config.xml`` + ``assets/www/**``), and
Capacitor (``assets/capacitor.config.json`` + ``assets/public/**``) artifacts
without executing any APK-derived binaries or claiming full bytecode
decompilation.
"""
from __future__ import annotations

import codecs
import ipaddress
import json
import os
import re
import struct
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

from . import common as C
from . import rules_manifest as RM
from . import secrets
from . import xplat_dotnet_il as XDI

from .static_common import _cov_sink, _effective_cfg, _evidence_locations_cap, _get_secrets_config
# ECMA-335 metadata primitives live in the standalone semantic-extractor leaf
# so the bounded BSJB/table readers have a single owner.
from .xplat_dotnet_il import _parse_dotnet_bsjb_streams, _read_compressed_uint

XPLAT_MAX_FILE_BYTES = 64 * 1024 * 1024
XPLAT_MAX_TOTAL_BYTES = 128 * 1024 * 1024
XPLAT_CHUNK_BYTES = 1024 * 1024
XPLAT_MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024
# Aggregate ceiling on expanded XALZ output across a whole scan. Per-entry
# decompression stays capped by ``XPLAT_MAX_DECOMPRESSED_BYTES``; this bounds
# the total work so thousands of compressed entries cannot multiply the
# intended resource profile.
XPLAT_MAX_TOTAL_DECOMPRESSED_BYTES = 2 * XPLAT_MAX_TOTAL_BYTES
XPLAT_MAX_XABA_ENTRIES = 4096
XPLAT_CONFIG_MAX_BYTES = 4 * 1024 * 1024
XPLAT_MAX_WEB_FILES = 256

_HERMES_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"
_IL2CPP_METADATA_MAGIC = b"\xaf\x1b\xb1\xfa"
_XAMARIN_BLOB_MAGICS = (b"XABA", b"XALZ")
_DOTNET_BSJB_MAGIC = b"BSJB"

_PRINTABLE_ASCII_RE = re.compile(rb"[\x20-\x7e]{6,512}")
_PRINTABLE_UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,512}")
# Scheme is matched case-insensitively (minified/obfuscated bundles and
# hand-written code both uppercase it) and the charset deliberately excludes
# whitespace so a match always ends at a token boundary. ``wss://`` never
# matches the ws pattern (the next char after ``ws`` is ``s``, not ``:``).
_HTTP_URL_RE = re.compile(r"(?i)http://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,220}")
_WS_URL_RE = re.compile(r"(?i)ws://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,220}")
# Sensitive key-name suffixes. ``auth`` is bounded: bare ``auth`` is accepted
# only at the end of the key (``userAuth``), otherwise it must be followed by a
# credential noun (``authToken``, ``auth_key``), so ``author_id`` never matches.
_CRED_KEY_SUFFIX = (
    r"(?:key|secret|token|password|passwd|credential|api_?key|access_?key"
    r"|auth[_-]?(?:token|key|creds?|code|header|credential|secret|data)"
    r"|auth(?![A-Za-z0-9_]))"
)
_JS_KV_SECRET_RE = re.compile(
    r"""(?i)(?:^|(?<=[^A-Za-z0-9_]))['"]?([A-Za-z_][A-Za-z0-9_]{1,48}"""
    + _CRED_KEY_SUFFIX
    + r"""[A-Za-z0-9_]{0,24})['"]?\s*[:=]\s*['"]([^'"\n\\]{8,180})['"]"""
)
_BINARY_KV_SECRET_RE = re.compile(
    r"""(?i)\b([A-Za-z_][A-Za-z0-9_]{1,48}"""
    + _CRED_KEY_SUFFIX
    + r"""[A-Za-z0-9_]{0,24})\b\s*[:=]\s*['"]?([^\s'"\\]{8,180})['"]?"""
)
# AsyncStorage persistence is split by operation: writes persist a value into
# unencrypted storage, reads only reference it.
_JS_ASYNC_STORAGE_WRITE_RE = re.compile(
    r"""AsyncStorage\.(?:setItem|multiSet|mergeItem)\s*\(\s*(?:\[\s*\[\s*)?['"]([^'"\n\\]{2,120})['"]"""
)
_JS_ASYNC_STORAGE_READ_RE = re.compile(
    r"""AsyncStorage\.(?:getItem|multiGet)\s*\(\s*(?:\[\s*\[\s*)?['"]([^'"\n\\]{2,120})['"]"""
)
_WEB_STORAGE_WRITE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""(?:window\.)?(?:localStorage|sessionStorage)\.setItem\s*\(\s*['"]([^'"\n\\]{2,120})['"]"""),
    re.compile(r"""(?:window\.)?(?:localStorage|sessionStorage)\s*\[\s*['"]([^'"\n\\]{2,120})['"]\s*\]\s*="""),
    re.compile(r"""(?:window\.)?(?:localStorage|sessionStorage)\.([A-Za-z_][A-Za-z0-9_]{2,80})\s*="""),
    re.compile(r"""(?:Preferences|Storage|CapacitorStorage)\.set\s*\(\s*\{\s*key\s*:\s*['"]([^'"\n\\]{2,120})['"]"""),
    re.compile(r"""NativeStorage\.setItem\s*\(\s*['"]([^'"\n\\]{2,120})['"]"""),
    _JS_ASYNC_STORAGE_WRITE_RE,
)
_WEB_STORAGE_READ_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""(?:window\.)?(?:localStorage|sessionStorage)\.getItem\s*\(\s*['"]([^'"\n\\]{2,120})['"]"""),
    re.compile(r"""(?:Preferences|Storage|CapacitorStorage)\.get\s*\(\s*\{\s*key\s*:\s*['"]([^'"\n\\]{2,120})['"]"""),
    re.compile(r"""NativeStorage\.getItem\s*\(\s*['"]([^'"\n\\]{2,120})['"]"""),
    _JS_ASYNC_STORAGE_READ_RE,
)
_KNOWN_TOKEN_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("stripe", re.compile(r"\b(?:sk|pk)_live_[0-9A-Za-z]{16,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,})\b")),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{12,}")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("google_api", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
)

_SENSITIVE_STORAGE_KEY_RE = re.compile(
    r"(?i)(?:token|jwt|session|secret|password|passwd|credential|api[_-]?key|refresh|private"
    # Short ambiguous words only count as a whole key segment, so "pin_code"
    # and "auth_token" stay sensitive while "pinch_zoom" and "author" do not.
    r"|(?:^|[_-])(?:auth|pin)(?:$|[_0-9-]))"
)

_BENIGN_HTTP_HOSTS = frozenset({
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "10.0.2.2",
    "10.0.3.2",
    "schemas.android.com",
    "www.w3.org",
    "w3.org",
    "ns.adobe.com",
    "purl.org",
    "xml.org",
    "apache.org",
    "www.apache.org",
    "reactjs.org",
    "reactnative.dev",
    "flutter.dev",
    "dart.dev",
    "api.flutter.dev",
    "unity3d.com",
    "unity.com",
    "schemas.microsoft.com",
    "microsoft.com",
    "www.microsoft.com",
    "github.com",
    "opensource.org",
    "creativecommons.org",
    "example.com",
    "www.example.com",
    "example.org",
    "example.net",
    "schema.org",
    "ogp.me",
    "xmlns.com",
    "cordova.io",
    "ionicframework.com",
    "capacitorjs.com",
    "mozilla.org",
    "developer.mozilla.org",
    "jquery.com",
    "jquery.org",
    "angularjs.org",
    "getbootstrap.com",
})

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

_BORINGSSL_MARKERS = (b"BoringSSL", b"boringssl", b"dart:io", b"Dart VM", b"flutter/")

_SKIP_WEB_DIRS = frozenset({
    "node_modules",
    "bower_components",
    ".git",
    "cordova-js-src",
})

_VENDOR_MINIFIED_NAME_RE = re.compile(
    r"^(?:"
    r"(?:cordova|cordova_plugins)(?:\.min)?|"
    r"(?:jquery|bootstrap|angular|react|react-dom|vue|lodash|moment|ionic\.bundle)"
    r"(?:[.-]\d[\w.-]*)?(?:\.production)?(?:\.min)?|"
    r"(?:polyfills?|zone|vendor)(?:[.-](?:\d[\w.-]*|[0-9a-f]{6,}))?(?:\.min)?"
    r")\.(?:m|c)?js$",
    re.IGNORECASE,
)

_WEB_ASSET_EXTS = (".js", ".mjs", ".cjs", ".html", ".htm", ".json")

# Published extraction-depth vocabulary, ordered weakest to strongest. The
# extractors stop at ``il-methods``: string/config recovery, known-API call
# arguments (e.g. storage keys), and — only for managed .NET assemblies whose
# ECMA-335 metadata parses cleanly — evidence-backed method/call recovery with
# instruction-level provenance. ``control/data-flow`` is listed so the ceiling
# is visible; it is never claimed and full decompilation is out of scope.
_XPLAT_DEPTH_ORDER = ("fingerprint", "strings/config", "api-usage", "il-methods", "control/data-flow")
_XPLAT_DEPTH_BY_KIND: dict[str, str] = {
    "rn_bundle": "api-usage",
    "flutter_so": "strings/config",
    "flutter_blob": "strings/config",
    "unity_meta": "strings/config",
    "unity_so": "strings/config",
    "xamarin_blob": "strings/config",
    "xamarin_dll": "strings/config",
    "cordova_config": "strings/config",
    "cordova_web": "api-usage",
    "capacitor_config": "strings/config",
    "capacitor_web": "api-usage",
}
# Kind depth is upgraded to ``il-methods`` for a scan only when managed IL
# recovery actually succeeded on at least one assembly of that kind (loose
# DLLs and assemblies unpacked from XABA stores both count).
_XPLAT_SEMANTIC_DEPTH_KINDS = frozenset({"xamarin_dll", "xamarin_blob"})

CROSSPLATFORM_RULE_META: dict[str, dict[str, str]] = {
    "XPLAT-RN-HERMES": {
        "title": "React Native Hermes bytecode bundle",
        "severity": "info",
        "masvs": "MASVS-RESILIENCE-1",
        "cwe": "",
        "description": (
            "React Native application code is compiled to Hermes bytecode (.hbc). "
            "SecAudit inspected the bytecode header and printable string table under "
            "a bounded size budget, while instruction opcodes remain un-decompiled."
        ),
        "impact": (
            "Java/Kotlin AST rules cannot inspect Hermes bytecode logic; embedded "
            "constants may still expose endpoints, feature flags, or tokens."
        ),
        "remediation": (
            "Verify sensitive secrets are never embedded in JS/Hermes bundles and "
            "pair static string scanning with runtime dynamic instrumentation."
        ),
        "verify": (
            "Confirm no hardcoded secrets or insecure cleartext API URLs appear "
            "in the Hermes string table or dynamic network captures."
        ),
    },
    "XPLAT-RN-CLEARTEXT": {
        "title": "Cleartext HTTP endpoint in React Native bundle",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "A cleartext http:// URL was extracted from the bundled React Native "
            "JavaScript source or Hermes string table."
        ),
        "impact": (
            "Network traffic over cleartext HTTP can be intercepted or tampered with "
            "by an on-path attacker."
        ),
        "remediation": "Migrate API and asset endpoints to HTTPS with valid TLS validation.",
        "verify": (
            "Inspect the React Native bundle network configuration and capture "
            "traffic during dynamic execution to verify HTTPS enforcement."
        ),
    },
    "XPLAT-RN-SECRET": {
        "title": "Credential or API token in React Native bundle",
        "severity": "high",
        "masvs": "MASVS-STORAGE-2",
        "cwe": "CWE-798",
        "description": (
            "A credential-shaped literal or secret token format was extracted from "
            "the React Native bundle."
        ),
        "impact": (
            "Secrets embedded in client JS bundles or Hermes string tables are "
            "accessible to anyone inspecting the APK."
        ),
        "remediation": (
            "Remove private credentials from client bundles, issue short-lived "
            "user-scoped tokens from a backend, and revoke exposed secrets."
        ),
        "verify": (
            "Search the rebuilt React Native bundle to confirm the secret literal "
            "has been removed."
        ),
    },
    "XPLAT-RN-ASYNCSTORAGE": {
        "title": "React Native AsyncStorage key usage",
        "severity": "medium",
        "masvs": "MASVS-STORAGE-1",
        "cwe": "CWE-922",
        "description": (
            "React Native AsyncStorage read/write calls were found in the JS "
            "bundle. Standard AsyncStorage persists unencrypted SQLite/RocksDB rows."
        ),
        "impact": (
            "Sensitive session tokens, credentials, or PII stored in plain "
            "AsyncStorage can be extracted from device backups or rooted devices."
        ),
        "remediation": (
            "Store sensitive tokens in Android Keystore-backed encrypted storage "
            "(such as react-native-keychain) rather than plain AsyncStorage."
        ),
        "verify": (
            "Inspect on-device RKStorage SQLite/SharedPreferences after sign-in "
            "to confirm sensitive values are absent or encrypted."
        ),
    },
    "XPLAT-FLUTTER-METADATA": {
        "title": "Flutter Dart snapshot & BoringSSL engine metadata",
        "severity": "info",
        "masvs": "MASVS-RESILIENCE-1",
        "cwe": "",
        "description": (
            "Flutter AOT Dart snapshot (libapp.so) and/or engine runtime "
            "(libflutter.so) strings were inspected under a bounded size budget. "
            "BoringSSL ships statically inside libflutter.so and ignores Android "
            "user-installed CA certificates by default."
        ),
        "impact": (
            "Dart application logic compiled into libapp.so is opaque to Java AST "
            "rules, and dynamic HTTPS interception requires Flutter BoringSSL hooks."
        ),
        "remediation": (
            "Treat Dart snapshot string constants as public to attackers and verify "
            "dynamic TLS behavior with BoringSSL-aware instrumentation during authorised testing."
        ),
        "verify": (
            "Check libapp.so/flutter_assets extracted literals and verify API "
            "transport security under dynamic traffic observation."
        ),
    },
    "XPLAT-FLUTTER-CLEARTEXT": {
        "title": "Cleartext HTTP endpoint in Flutter snapshot or assets",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "A cleartext http:// URL string was found inside the Flutter Dart "
            "snapshot (libapp.so), kernel blob, or flutter_assets bundle."
        ),
        "impact": (
            "Traffic sent over plain HTTP exposes requests and responses to "
            "interception and tampering."
        ),
        "remediation": "Upgrade all production Flutter endpoints to HTTPS.",
        "verify": (
            "Confirm live Flutter network connections use TLS and reject cleartext "
            "fallback."
        ),
    },
    "XPLAT-FLUTTER-SECRET": {
        "title": "Credential or API token in Flutter snapshot or assets",
        "severity": "high",
        "masvs": "MASVS-STORAGE-2",
        "cwe": "CWE-798",
        "description": (
            "A credential-shaped token format was matched inside extracted strings "
            "from the Flutter snapshot or flutter_assets."
        ),
        "impact": (
            "Keys embedded in libapp.so or bundled Flutter assets can be recovered "
            "with simple string extraction."
        ),
        "remediation": (
            "Move private credentials server-side, rotate any exposed token, and "
            "use ephemeral per-session credentials on the client."
        ),
        "verify": "Verify the token string is no longer present in libapp.so or assets.",
    },
    "XPLAT-UNITY-IL2CPP": {
        "title": "Unity IL2CPP compiled metadata detected",
        "severity": "info",
        "masvs": "MASVS-RESILIENCE-1",
        "cwe": "",
        "description": (
            "Unity IL2CPP metadata (global-metadata.dat) and/or native engine code "
            "(libil2cpp.so) was parsed for header version and bounded printable strings."
        ),
        "impact": (
            "C# game/application logic is compiled to native IL2CPP code and is "
            "not covered by Java/Kotlin AST checks."
        ),
        "remediation": (
            "Avoid embedding secrets in C# string literals stored in "
            "global-metadata.dat and enforce transport security at runtime."
        ),
        "verify": (
            "Review extracted metadata strings for exposed endpoints or credentials "
            "and test network traffic dynamically."
        ),
    },
    "XPLAT-UNITY-CLEARTEXT": {
        "title": "Cleartext HTTP endpoint in Unity IL2CPP metadata",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "A cleartext http:// URL was extracted from Unity IL2CPP metadata "
            "or native library strings."
        ),
        "impact": (
            "Cleartext Unity HTTP requests are vulnerable to passive observation "
            "and active manipulation."
        ),
        "remediation": "Switch UnityWebRequest/network calls to HTTPS endpoints.",
        "verify": "Capture live Unity runtime traffic and confirm HTTPS usage.",
    },
    "XPLAT-UNITY-SECRET": {
        "title": "Credential or API token in Unity IL2CPP assets",
        "severity": "high",
        "masvs": "MASVS-STORAGE-2",
        "cwe": "CWE-798",
        "description": (
            "A credential-shaped token format was identified inside Unity "
            "IL2CPP metadata or native strings."
        ),
        "impact": (
            "Secrets embedded in global-metadata.dat or libil2cpp.so are trivial "
            "to dump statically from the APK."
        ),
        "remediation": "Remove embedded secrets from client builds and rotate exposed keys.",
        "verify": "Re-scan built global-metadata.dat and libil2cpp.so after remediation.",
    },
    "XPLAT-XAMARIN-ASSEMBLIES": {
        "title": "Xamarin / .NET assembly bundle detected",
        "severity": "info",
        "masvs": "MASVS-RESILIENCE-1",
        "cwe": "",
        "description": (
            "Xamarin/.NET MAUI assembly files (assemblies/*.dll or "
            "assemblies.blob XABA/XALZ stores) were unpacked and inspected under "
            "a bounded size budget."
        ),
        "impact": (
            "C#/.NET IL assemblies contain application logic outside Java/Kotlin "
            "rules and may embed endpoints or credentials in ASCII or UTF-16LE #US heaps."
        ),
        "remediation": (
            "Protect sensitive server communication with TLS, avoid client secrets "
            "in managed assemblies, and pair static scans with dynamic runtime checks."
        ),
        "verify": "Inspect decompiled user assemblies and verify dynamic API traffic.",
    },
    "XPLAT-XAMARIN-CLEARTEXT": {
        "title": "Cleartext HTTP endpoint in Xamarin/.NET assemblies",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "A cleartext http:// URL was extracted from Xamarin/.NET user "
            "assembly ASCII or UTF-16LE (#US) strings."
        ),
        "impact": "Cleartext HTTP communication exposes data in transit.",
        "remediation": "Use HTTPS endpoints in HttpClient/WebClient calls.",
        "verify": "Inspect managed assembly HTTP configuration and live traffic.",
    },
    "XPLAT-XAMARIN-SECRET": {
        "title": "Credential or API token in Xamarin/.NET assemblies",
        "severity": "high",
        "masvs": "MASVS-STORAGE-2",
        "cwe": "CWE-798",
        "description": (
            "A credential-shaped token format was detected inside Xamarin/.NET "
            "user assembly ASCII or UTF-16LE (#US) strings."
        ),
        "impact": "Managed .NET assemblies can be decompiled directly to C# source.",
        "remediation": "Remove client-side secrets from managed assemblies and rotate exposed tokens.",
        "verify": "Confirm the credential literal is removed from packaged assemblies.",
    },
    "XPLAT-XAMARIN-TLS-BYPASS": {
        "title": "Managed TLS certificate validation override in .NET assembly",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-2",
        "cwe": "CWE-295",
        "description": (
            "IL method recovery found a managed method installing a certificate "
            "validation callback (ServicePointManager.ServerCertificateValidationCallback "
            "or HttpClientHandler.ServerCertificateCustomValidationCallback) whose "
            "delegate body is provably constant-true (ldc.i4.1; ret) — the IL shape "
            "of a trust-all certificate validator."
        ),
        "impact": (
            "TLS server certificates are accepted without validation, so "
            "machine-in-the-middle attackers can intercept or tamper with "
            "traffic the app believes is secured."
        ),
        "remediation": (
            "Remove the trust-all callback and validate certificates with the "
            "platform defaults (chain and hostname validation); investigate any "
            "conditional bypass left in release builds."
        ),
        "verify": (
            "Confirm the callback delegate no longer returns a constant value "
            "and dynamic traffic capture shows invalid certificates being rejected."
        ),
    },
    "XPLAT-XAMARIN-CLEARTEXT-CALL": {
        "title": "Cleartext URL used in managed network call",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "IL method recovery paired a cleartext http:// or ws:// string "
            "literal with a call to a known network-send member (HttpClient, "
            "HttpWebRequest, WebClient, FtpWebRequest) inside one managed "
            "method body."
        ),
        "impact": (
            "Managed code demonstrably transmits to a cleartext endpoint, "
            "exposing the request and its payload to interception and tampering."
        ),
        "remediation": "Migrate the endpoint to HTTPS and enforce TLS in the managed network layer.",
        "verify": (
            "Capture the app's managed network traffic and confirm the "
            "previously-cleartext endpoint is contacted over TLS."
        ),
    },
    "XPLAT-CORDOVA-CONFIG": {
        "title": "Insecure Cordova WebView or origin configuration",
        "severity": "medium",
        "masvs": "MASVS-PLATFORM-2",
        "cwe": "CWE-749",
        "description": (
            "Cordova res/xml/config.xml permits wildcard origins or navigations, "
            "cleartext remote origins, permissive allow-intent rules, or insecure "
            "WebView/cleartext preferences."
        ),
        "impact": (
            "Overly permissive origins or navigations let untrusted or MITM-tampered "
            "pages execute inside the Cordova WebView with access to native plugins."
        ),
        "remediation": (
            "Restrict <access origin> and <allow-navigation> to explicit https:// origins, "
            "scope <allow-intent> tightly, disable AndroidInsecureFileModeEnabled and "
            "AllowUntrustedCerts, and remove cleartext plugins/preferences."
        ),
        "verify": (
            "Inspect res/xml/config.xml for <access>, <allow-navigation>, "
            "<allow-intent>, <content>, and security <preference> directives."
        ),
    },
    "XPLAT-CORDOVA-CLEARTEXT": {
        "title": "Cleartext HTTP endpoint in Cordova web assets",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "A cleartext http:// URL was extracted from bundled Cordova HTML or "
            "JavaScript assets under assets/www/."
        ),
        "impact": (
            "Cleartext HTTP requests from the Cordova WebView can be intercepted "
            "or modified on untrusted networks."
        ),
        "remediation": "Migrate all remote API and resource URLs in assets/www/ to HTTPS.",
        "verify": "Search assets/www/ for http:// URLs and confirm dynamic traffic uses TLS.",
    },
    "XPLAT-CORDOVA-SECRET": {
        "title": "Credential or API token in Cordova web assets",
        "severity": "high",
        "masvs": "MASVS-STORAGE-2",
        "cwe": "CWE-798",
        "description": (
            "A credential-shaped literal or secret token format was extracted from "
            "Cordova assets under assets/www/ or res/xml/config.xml."
        ),
        "impact": (
            "Secrets embedded in Cordova web assets or config.xml are directly "
            "readable after unpacking the APK."
        ),
        "remediation": (
            "Remove private credentials from Cordova assets, issue short-lived "
            "server-backed tokens, and rotate any exposed values."
        ),
        "verify": "Search assets/www/ and res/xml/config.xml to confirm the secret literal is removed.",
    },
    "XPLAT-CORDOVA-STORAGE": {
        "title": "Sensitive key stored in unencrypted Cordova WebView storage",
        "severity": "medium",
        "masvs": "MASVS-STORAGE-1",
        "cwe": "CWE-922",
        "description": (
            "Cordova web assets reference a sensitive key in unencrypted Web Storage "
            "(localStorage/sessionStorage) or plain NativeStorage/AsyncStorage."
        ),
        "impact": (
            "Tokens, credentials, or session state written to plain WebView storage "
            "are persisted unencrypted on disk."
        ),
        "remediation": (
            "Store sensitive tokens in Android Keystore-backed encrypted storage "
            "plugins rather than localStorage or sessionStorage."
        ),
        "verify": (
            "Inspect WebView Local Storage and app storage directories on-device "
            "after sign-in to confirm sensitive values are absent or encrypted."
        ),
    },
    "XPLAT-CAPACITOR-CONFIG": {
        "title": "Insecure Capacitor server or WebView configuration",
        "severity": "medium",
        "masvs": "MASVS-PLATFORM-2",
        "cwe": "CWE-749",
        "description": (
            "Capacitor assets/capacitor.config.json enables cleartext traffic, "
            "androidScheme='http', remote server.url loading, permissive allowNavigation, "
            "mixed content, or WebView debugging."
        ),
        "impact": (
            "Cleartext schemes, remote server.url overrides, or wildcard allowNavigation "
            "expose the Capacitor WebView and its native plugin bridge to untrusted origins."
        ),
        "remediation": (
            "Set server.androidScheme to 'https', remove dev server.url and "
            "server.cleartext=true, restrict server.allowNavigation to trusted HTTPS hosts, "
            "and disable allowMixedContent and webContentsDebuggingEnabled."
        ),
        "verify": "Inspect assets/capacitor.config.json server and android sections before release.",
    },
    "XPLAT-CAPACITOR-CLEARTEXT": {
        "title": "Cleartext HTTP endpoint in Capacitor web assets",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "A cleartext http:// URL was extracted from bundled Capacitor HTML or "
            "JavaScript assets under assets/public/."
        ),
        "impact": (
            "Cleartext HTTP requests issued from the Capacitor WebView or native HTTP "
            "layer are vulnerable to interception and tampering."
        ),
        "remediation": "Upgrade all remote API and asset endpoints in assets/public/ to HTTPS.",
        "verify": "Search assets/public/ for http:// URLs and capture dynamic traffic to confirm TLS.",
    },
    "XPLAT-CAPACITOR-SECRET": {
        "title": "Credential or API token in Capacitor web assets",
        "severity": "high",
        "masvs": "MASVS-STORAGE-2",
        "cwe": "CWE-798",
        "description": (
            "A credential-shaped literal or secret token format was extracted from "
            "Capacitor assets under assets/public/ or assets/capacitor.config.json."
        ),
        "impact": (
            "Secrets embedded in Capacitor web bundles or configuration files can "
            "be recovered by anyone inspecting the APK."
        ),
        "remediation": (
            "Remove embedded credentials from Capacitor assets, fetch ephemeral tokens "
            "from an authenticated backend, and revoke exposed secrets."
        ),
        "verify": "Search assets/public/ and assets/capacitor.config.json to confirm the secret is gone.",
    },
    "XPLAT-CAPACITOR-STORAGE": {
        "title": "Sensitive key stored in unencrypted Capacitor storage",
        "severity": "medium",
        "masvs": "MASVS-STORAGE-1",
        "cwe": "CWE-922",
        "description": (
            "Capacitor web assets reference a sensitive key in unencrypted Web Storage "
            "(localStorage/sessionStorage) or Capacitor Preferences/Storage."
        ),
        "impact": (
            "Capacitor Preferences (SharedPreferences) and WebView localStorage store "
            "items unencrypted and extractable via backups or rooted devices."
        ),
        "remediation": (
            "Encrypt sensitive credentials and tokens with Android Keystore-backed "
            "secure storage instead of plain Preferences or localStorage."
        ),
        "verify": (
            "Inspect CapacitorStorage SharedPreferences XML and WebView Local Storage "
            "after authentication to confirm sensitive values are encrypted or absent."
        ),
    },
}


def inspect_hermes_header(blob: bytes) -> dict[str, Any] | None:
    """Return parsed Hermes bytecode header metadata or ``None`` if absent."""
    if not blob or not blob.startswith(_HERMES_MAGIC) or len(blob) < 12:
        return None
    version = struct.unpack_from("<I", blob, 8)[0]
    file_length = struct.unpack_from("<I", blob, 32)[0] if len(blob) >= 36 else None
    out: dict[str, Any] = {
        "magic": _HERMES_MAGIC.hex(),
        "version": version,
    }
    if file_length:
        out["declared_file_length"] = file_length
    if len(blob) >= 64:
        fn_cnt, _sk_cnt, _id_cnt, str_cnt, _ov_cnt, str_storage_sz = struct.unpack_from("<6I", blob, 40)
        if fn_cnt <= 2_000_000 and str_cnt <= 2_000_000 and str_storage_sz <= 256 * 1024 * 1024:
            out["function_count"] = fn_cnt
            out["string_count"] = str_cnt
            out["string_storage_size"] = str_storage_sz
    return out


def inspect_il2cpp_metadata(blob: bytes) -> dict[str, Any] | None:
    """Return Unity IL2CPP ``global-metadata.dat`` header metadata or ``None``."""
    if not blob or not blob.startswith(_IL2CPP_METADATA_MAGIC) or len(blob) < 8:
        return None
    version = struct.unpack_from("<i", blob, 4)[0]
    out: dict[str, Any] = {
        "magic": _IL2CPP_METADATA_MAGIC.hex(),
        "version": version,
    }
    if len(blob) >= 32:
        _lit_off, _lit_sz, lit_data_off, lit_data_sz, str_off, str_sz = struct.unpack_from("<6I", blob, 8)
        out["string_literal_data_offset"] = lit_data_off
        out["string_literal_data_size"] = lit_data_sz
        out["string_table_offset"] = str_off
        out["string_table_size"] = str_sz
    return out


def _scan_il2cpp_string_tables(
    path: Path,
    *,
    rel_path: str,
    il_meta: dict[str, Any],
    file_size: int,
    max_bytes: int,
    already_scanned_end: int = 0,
    min_ent: float,
    min_len: int,
    cap_locs: int,
) -> tuple[list[RM.Finding], int, int]:
    """Scan bounded Unity IL2CPP ``stringLiteralData`` / ``stringOffset`` slices past ``already_scanned_end``."""
    if max_bytes <= 0:
        return [], 0, 0
    ranges: list[tuple[int, int]] = []
    remaining_tbl_cap = max_bytes
    for off_key, sz_key in (
        ("string_literal_data_offset", "string_literal_data_size"),
        ("string_table_offset", "string_table_size"),
    ):
        if remaining_tbl_cap <= 0:
            break
        off = int(il_meta.get(off_key) or 0)
        sz = int(il_meta.get(sz_key) or 0)
        if off >= 32 and sz > 0 and off < file_size:
            eff_off = max(off, already_scanned_end)
            end = min(off + sz, file_size)
            if eff_off < end:
                bounded_sz = min(end - eff_off, remaining_tbl_cap)
                if bounded_sz > 0:
                    ranges.append((eff_off, bounded_sz))
                    remaining_tbl_cap -= bounded_sz
    if not ranges:
        return [], 0, 0
    strings: list[str] = []
    bytes_read = 0
    extracted_bytes = 0
    try:
        with open(path, "rb") as fh:
            for off, sz in ranges:
                fh.seek(off)
                blob = fh.read(sz)
                bytes_read += len(blob)
                for m in _PRINTABLE_ASCII_RE.finditer(blob):
                    extracted_bytes += len(m.group())
                    strings.append(m.group().decode("utf-8", "replace"))
    except OSError:
        return [], 0, 0
    if not strings:
        return [], bytes_read, 0
    tbl_findings = _scan_binary_strings(
        strings,
        rel_path=rel_path,
        cleartext_rule="XPLAT-UNITY-CLEARTEXT",
        secret_rule="XPLAT-UNITY-SECRET",
        url_conf="potential",
        min_ent=min_ent,
        min_len=min_len,
        cap_locs=cap_locs,
    )
    return tbl_findings, bytes_read, extracted_bytes


def _merge_unity_table_findings(
    bin_findings: list[RM.Finding],
    tbl_findings: list[RM.Finding],
    *,
    rel_path: str,
    cap_locs: int,
) -> None:
    """Merge Unity IL2CPP table findings into ``bin_findings`` without dropping URLs/secrets."""
    existing_cleartext = next((bf for bf in bin_findings if bf.rule_id == "XPLAT-UNITY-CLEARTEXT"), None)
    seen_secrets = {(bf.rule_id, str(bf.snippet or "")) for bf in bin_findings if bf.rule_id != "XPLAT-UNITY-CLEARTEXT"}
    for tf in tbl_findings:
        if tf.rule_id == "XPLAT-UNITY-CLEARTEXT":
            if existing_cleartext is None:
                bin_findings.append(tf)
                existing_cleartext = tf
            else:
                old_urls = list(existing_cleartext.extra.get("urls") or [])
                new_urls = [u for u in (tf.extra.get("urls") or []) if u not in old_urls]
                if new_urls:
                    merged_urls = old_urls + new_urls
                    existing_cleartext.extra["urls"] = merged_urls[:cap_locs]
                    existing_cleartext.extra["locations"] = [f"{rel_path} ({u})" for u in merged_urls[:cap_locs]]
                    existing_cleartext.extra["occurrences"] = (
                        int(existing_cleartext.extra.get("occurrences") or len(old_urls))
                        + int(tf.extra.get("occurrences") or len(new_urls))
                    )
                    existing_cleartext.extra["locations_truncated"] = (
                        bool(existing_cleartext.extra.get("locations_truncated"))
                        or bool(tf.extra.get("locations_truncated"))
                        or len(merged_urls) > cap_locs
                    )
                    existing_cleartext.locations_truncated = existing_cleartext.extra["locations_truncated"]
                    existing_cleartext.evidence = C.redact(
                        f"{existing_cleartext.extra['occurrences']} cleartext HTTP URL(s) in binary strings: "
                        f"{', '.join(merged_urls[:4])}"
                    )
        else:
            key = (tf.rule_id, str(tf.snippet or ""))
            if key not in seen_secrets:
                seen_secrets.add(key)
                bin_findings.append(tf)


def inspect_xamarin_blob(blob: bytes) -> dict[str, Any] | None:
    """Return Xamarin ``assemblies.blob`` header info if a known magic matches."""
    if not blob or len(blob) < 8:
        return None
    for magic in _XAMARIN_BLOB_MAGICS:
        if blob.startswith(magic):
            entry_count = struct.unpack_from("<I", blob, 4)[0]
            return {"magic": magic.decode("ascii"), "header_word": entry_count}
    return None


def lz4_decompress_block(src: bytes, *, max_out: int = XPLAT_MAX_DECOMPRESSED_BYTES, expected_size: int | None = None) -> bytes:
    """Pure-Python bounded LZ4 raw block decoder with decompression-bomb guards.

    Implements the standard LZ4 block format used by Xamarin/MAUI ``XALZ``
    assembly payloads. Enforces strict bounds against truncated inputs, invalid
    back-reference offsets, and outputs exceeding ``max_out``.
    """
    if max_out <= 0:
        raise ValueError("max_out must be positive")
    cap = min(max_out, expected_size) if (expected_size is not None and expected_size > 0) else max_out
    if expected_size is not None and expected_size > max_out:
        raise ValueError(f"XALZ declared uncompressed size {expected_size} exceeds cap {max_out}")

    n = len(src)
    pos = 0
    out = bytearray()

    while pos < n:
        token = src[pos]
        pos += 1
        lit_len = (token >> 4) & 0x0F
        match_base = token & 0x0F

        if lit_len == 15:
            while True:
                if pos >= n:
                    raise ValueError("truncated LZ4 literal length")
                extra = src[pos]
                pos += 1
                lit_len += extra
                if lit_len > cap:
                    raise ValueError("LZ4 literal length exceeds output cap")
                if extra != 255:
                    break

        if pos + lit_len > n:
            raise ValueError("truncated LZ4 literal payload")
        if len(out) + lit_len > cap:
            raise ValueError("LZ4 decompressed output exceeds cap")
        if lit_len:
            out.extend(src[pos : pos + lit_len])
            pos += lit_len

        if pos == n:
            break
        if pos + 2 > n:
            raise ValueError("truncated LZ4 match offset")

        offset = src[pos] | (src[pos + 1] << 8)
        pos += 2
        if offset == 0 or offset > len(out):
            raise ValueError(f"invalid LZ4 match offset {offset}")

        match_len = match_base + 4
        if match_base == 15:
            while True:
                if pos >= n:
                    raise ValueError("truncated LZ4 match length")
                extra = src[pos]
                pos += 1
                match_len += extra
                if len(out) + match_len > cap:
                    raise ValueError("LZ4 match length exceeds output cap")
                if extra != 255:
                    break

        if len(out) + match_len > cap:
            raise ValueError("LZ4 decompressed output exceeds cap")

        if offset >= match_len:
            start = len(out) - offset
            out.extend(out[start : start + match_len])
        else:
            unit = bytes(out[-offset:])
            q, r = divmod(match_len, offset)
            out.extend(unit * q + unit[:r])

    return bytes(out)


def decompress_xalz(blob: bytes, *, max_out: int = XPLAT_MAX_DECOMPRESSED_BYTES) -> bytes:
    """Decompress a Xamarin/MAUI ``XALZ`` assembly payload safely."""
    if not blob or len(blob) < 12 or not blob.startswith(b"XALZ"):
        raise ValueError("not an XALZ payload")
    _desc_idx, uncomp_len = struct.unpack_from("<II", blob, 4)
    if uncomp_len == 0:
        raise ValueError("XALZ header declares zero uncompressed length")
    if uncomp_len > max_out:
        raise ValueError(f"XALZ uncompressed length {uncomp_len} exceeds cap {max_out}")
    out = lz4_decompress_block(blob[12:], max_out=max_out, expected_size=uncomp_len)
    if len(out) != uncomp_len:
        raise ValueError(f"XALZ decompressed length mismatch ({len(out)} != {uncomp_len})")
    return out


def _xplat_caps(cfg: C.Config | dict | None) -> tuple[int, int, int, int, int]:
    c = _effective_cfg(cfg)
    raw = c.get("scan.crossplatform", {}) or {}
    if not isinstance(raw, dict):
        raw = {}
    max_file = max(4096, int(raw.get("max_file_bytes", XPLAT_MAX_FILE_BYTES) or XPLAT_MAX_FILE_BYTES))
    max_total = max(max_file, int(raw.get("max_total_bytes", XPLAT_MAX_TOTAL_BYTES) or XPLAT_MAX_TOTAL_BYTES))
    chunk_bytes = max(512, min(max_file, int(raw.get("chunk_bytes", XPLAT_CHUNK_BYTES) or XPLAT_CHUNK_BYTES)))
    raw_decomp = raw.get("max_decompressed_bytes")
    if raw_decomp is not None:
        max_decomp = min(XPLAT_MAX_DECOMPRESSED_BYTES, max(1024, int(raw_decomp)))
    else:
        max_decomp = min(XPLAT_MAX_DECOMPRESSED_BYTES, max(max_file * 4, 65536))
    raw_total_decomp = raw.get("max_total_decompressed_bytes")
    if raw_total_decomp is not None:
        # A tighter aggregate than the per-entry cap is honoured: the aggregate
        # budget is what bounds total expanded output, so it must not be
        # silently raised back to the per-entry cap.
        max_total_decomp = min(XPLAT_MAX_TOTAL_DECOMPRESSED_BYTES, max(1, int(raw_total_decomp)))
    else:
        max_total_decomp = XPLAT_MAX_TOTAL_DECOMPRESSED_BYTES
    return max_file, max_total, chunk_bytes, max_decomp, max_total_decomp


def _mk_xplat(
    rule_id: str,
    confidence: str,
    evidence: str,
    *,
    location: str,
    severity: str | None = None,
    snippet: str | None = None,
    extra: dict[str, Any] | None = None,
) -> RM.Finding:
    meta = CROSSPLATFORM_RULE_META[rule_id]
    sev = severity or meta["severity"]
    return RM.Finding(
        rule_id=rule_id,
        title=meta["title"],
        severity=sev,
        confidence=confidence,
        masvs=meta["masvs"],
        cwe=meta["cwe"],
        evidence=C.redact(str(evidence or "")),
        location=location,
        description=meta["description"],
        impact=meta["impact"],
        remediation=meta["remediation"],
        verify=meta["verify"],
        snippet=C.redact(snippet) if snippet else None,
        extra=dict(extra or {}),
    )


def _valid_cleartext_url(url: str) -> bool:
    u = url.strip().rstrip(".,;:'\")]}<>")
    try:
        parsed = urlparse(u)
    except Exception:
        return False
    # urlparse normalises the scheme to lowercase, so uppercase literals
    # written into a bundle still validate here.
    if parsed.scheme not in ("http", "ws"):
        return False
    if _is_loopback_origin(u):
        return False
    host = (parsed.hostname or "").lower().strip(".")
    if not host or len(host) < 3:
        return False
    if host in _BENIGN_HTTP_HOSTS or any(host.endswith("." + b) for b in _BENIGN_HTTP_HOSTS):
        return False
    if "." not in host:
        return _valid_single_label_host(parsed)
    labels = host.split(".")
    if any(not lbl or not re.match(r"^[a-z0-9-]+$", lbl) for lbl in labels):
        return False
    if (len(labels[-1]) < 2 or labels[-1].isdigit()) and len(labels) != 4:
        return False
    if len(labels) == 4 and labels[-1].isdigit():
        if not all(lbl.isdigit() and 0 <= int(lbl) <= 255 for lbl in labels):
            return False
    return True


# Placeholder words that template and example code use as bare single-label
# hosts. Accepting them unconditionally would flood reports without pointing
# at a real intranet endpoint.
_PLACEHOLDER_HOSTS = frozenset({
    "host",
    "hostname",
    "domain",
    "server",
    "example",
    "sample",
    "test",
    "foo",
    "bar",
    "baz",
    "qux",
    "value",
    "path",
    "base",
    "endpoint",
    "url",
    "uri",
    "placeholder",
    "invalid",
})


def _valid_single_label_host(parsed: Any) -> bool:
    """Guardrails for intranet single-label hosts (``http://intranet/api``).

    A bare single-label URL with no port, path, or query is treated as a
    placeholder and dropped; real intranet endpoints almost always carry one
    of those. The host itself must look like a name, not a number.
    """
    host = parsed.hostname or ""
    if not re.match(r"^[a-z0-9][a-z0-9-]*$", host) or host.isdigit():
        return False
    if host in _PLACEHOLDER_HOSTS:
        return False
    try:
        if parsed.port:
            return True
    except ValueError:
        return False
    path = (parsed.path or "").rstrip("/")
    return bool(path) or bool(parsed.query)


def _collect_cleartext_urls(text: str, seen_urls: list[str]) -> None:
    """Append unique, valid cleartext ``http``/``ws`` URLs, preserving first-seen case."""
    seen_lower = {u.lower() for u in seen_urls}
    for url_re in (_HTTP_URL_RE, _WS_URL_RE):
        for m_url in url_re.finditer(text):
            raw_url = m_url.group(0).rstrip(".,;:'\")]}<>")
            if not _valid_cleartext_url(raw_url):
                continue
            if raw_url.lower() in seen_lower:
                continue
            seen_lower.add(raw_url.lower())
            seen_urls.append(raw_url)


def _is_loopback_origin(url_or_origin: str) -> bool:
    s = str(url_or_origin or "").strip()
    if not s:
        return False
    try:
        parsed = urlparse(s)
        host = (parsed.hostname or "").lower().strip(".")
    except Exception:
        host = ""
    if host in _LOOPBACK_HOSTS:
        return True
    try:
        return bool(host and ipaddress.ip_address(host).is_loopback)
    except ValueError:
        return False


def _extract_ascii_strings(blob: bytes) -> list[str]:
    return [m.group(0).decode("ascii", errors="replace") for m in _PRINTABLE_ASCII_RE.finditer(blob)]


def _extract_utf16le_strings(blob: bytes) -> list[str]:
    return [m.group(0).decode("utf-16-le", errors="replace") for m in _PRINTABLE_UTF16LE_RE.finditer(blob)]


def _parse_us_heap_bytes(us_blob: bytes) -> list[str]:
    """Extract printable string literals from a .NET ``#US`` metadata heap."""
    if not us_blob or len(us_blob) < 4:
        return []
    out: list[str] = []
    pos = 1 if us_blob[0] == 0 else 0
    n = len(us_blob)
    while pos < n:
        res = _read_compressed_uint(us_blob, pos)
        if res is None:
            break
        length, pos = res
        if length == 0:
            continue
        if pos + length > n:
            break
        entry = us_blob[pos : pos + length]
        pos += length
        if len(entry) < 3:
            continue
        # Last byte in each #US entry is a terminal byte; preceding bytes are UTF-16LE.
        raw_utf16 = entry[:-1]
        if len(raw_utf16) % 2 != 0:
            raw_utf16 = raw_utf16[:-1]
        if len(raw_utf16) < 12:
            continue
        decoded = raw_utf16.decode("utf-16-le", errors="replace").strip("\x00")
        if len(decoded) >= 6 and any(ch.isprintable() and not ch.isspace() for ch in decoded):
            out.append(decoded[:512])
    return out


def _extract_dotnet_user_strings(blob: bytes) -> list[str]:
    """Extract .NET ``#US`` heap literals from a PE assembly blob."""
    pos = blob.find(_DOTNET_BSJB_MAGIC)
    if pos < 0:
        return []
    streams = _parse_dotnet_bsjb_streams(blob, pos)
    us_loc = streams.get("#US")
    if not us_loc:
        return []
    off, sz = us_loc
    return _parse_us_heap_bytes(blob[off : off + sz])


def _extract_dotnet_module_name(blob: bytes) -> str:
    """Return the ECMA-335 ``Module`` table name if ``blob`` contains valid CLI metadata."""
    pos = blob.find(_DOTNET_BSJB_MAGIC)
    if pos < 0:
        return ""
    streams = _parse_dotnet_bsjb_streams(blob, pos)
    tbl_loc = streams.get("#~") or streams.get("#-")
    str_loc = streams.get("#Strings")
    if not tbl_loc or not str_loc:
        return ""
    t_off, t_sz = tbl_loc
    s_off, s_sz = str_loc
    if t_sz < 24:
        return ""
    heap_sizes = blob[t_off + 6]
    str_idx_4 = bool(heap_sizes & 0x01)
    valid_mask = struct.unpack_from("<Q", blob, t_off + 8)[0]
    if (valid_mask & 1) == 0:
        return ""
    row_counts_n = valid_mask.bit_count()
    mod_row_off = t_off + 24 + row_counts_n * 4
    idx_sz = 4 if str_idx_4 else 2
    if mod_row_off + 2 + idx_sz > t_off + t_sz:
        return ""
    name_idx = struct.unpack_from("<I" if str_idx_4 else "<H", blob, mod_row_off + 2)[0]
    if name_idx >= s_sz:
        return ""
    abs_str = s_off + name_idx
    nul = blob.find(b"\x00", abs_str, min(s_off + s_sz, abs_str + 260))
    if nul <= abs_str:
        return ""
    return blob[abs_str:nul].decode("utf-8", errors="replace").strip()


def _extract_pe_dotnet_strings(blob: bytes) -> list[str]:
    """Extract ASCII, UTF-16LE, and .NET ``#US`` strings while preserving order without bloat."""
    seen: set[str] = set()
    out: list[str] = []
    for item in _extract_dotnet_user_strings(blob) + _extract_ascii_strings(blob) + _extract_utf16le_strings(blob):
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _is_safe_regular_file(path: Path, root: Path) -> bool:
    """True when ``path`` is a regular non-symlink file inside ``root``."""
    try:
        if path.is_symlink() or not path.is_file():
            return False
        cur = path
        while cur != root and cur != cur.parent:
            if cur.is_symlink():
                return False
            cur = cur.parent
        return path.resolve().is_relative_to(root.resolve())
    except OSError:
        return False


def _read_bounded(path: Path, cap: int) -> tuple[bytes, int, bool]:
    """Read up to ``cap`` bytes safely without following symlinks."""
    if path.is_symlink():
        return b"", 0, False
    try:
        total = path.stat().st_size
    except OSError:
        return b"", 0, False
    read_len = min(total, cap)
    try:
        with open(path, "rb") as fh:
            data = fh.read(read_len)
    except OSError:
        return b"", total, False
    return data, total, total > cap


def _iter_binary_chunks(
    path: Path,
    *,
    max_bytes: int,
    chunk_bytes: int,
    overlap: int = 1024,
) -> Iterator[tuple[bytes, int, int]]:
    """Yield ``(window_bytes, unique_bytes_read, file_offset)`` up to ``max_bytes``."""
    if path.is_symlink() or max_bytes <= 0:
        return
    try:
        f_size = path.stat().st_size
    except OSError:
        return
    remaining = min(f_size, max_bytes)
    tail = b""
    offset = 0
    try:
        with open(path, "rb") as fh:
            while remaining > 0:
                to_read = min(chunk_bytes, remaining)
                raw = fh.read(to_read)
                if not raw:
                    break
                win_off = max(0, offset - len(tail))
                window = tail + raw
                yield window, len(raw), win_off
                offset += len(raw)
                remaining -= len(raw)
                if remaining > 0 and overlap > 0:
                    tail = window[-overlap:]
                else:
                    tail = b""
    except OSError:
        return


def _redact_secret_literal(cand: str, kind: str) -> str:
    """Redact credential literals, falling back to ``[REDACTED]`` if unpatterned."""
    red = C.redact(cand)
    if kind == "credential" and red == cand:
        return "[REDACTED]"
    return red


def _snippet_around(
    line: str,
    start: int,
    end: int,
    *,
    secret_val: str = "",
    redacted_val: str = "",
) -> str:
    """Return a bounded, redacted snippet window centered on a match."""
    stripped = line.strip()
    if len(stripped) <= 160:
        win = stripped
    else:
        win = line[max(0, start - 40) : min(len(line), end + 40)].strip()[:160]
    if secret_val and secret_val in win:
        win = win.replace(secret_val, redacted_val or "[REDACTED]")
    return C.redact(win)[:160]


class _JsCommentStripper:
    """Stateful, conservative remover of JS comments from streamed text.

    Blanks ``//`` line comments and ``/* */`` block comments only outside
    string literals, tracking quote state (including escapes and template
    literals, treated opaquely) across chunk boundaries so a comment split
    over a streaming boundary is still removed. Newlines inside comments are
    preserved, keeping line numbering of surviving evidence stable.

    A ``://`` sequence is never treated as a comment opener, so ``http://``
    inside code survives even where the string tracker cannot help. A
    trailing code-context ``/`` is deferred to the next feed so an opener
    split across a chunk boundary (``…/`` | ``/ …`` or ``…/`` | ``* …``) is
    still recognised; ``flush()`` releases it at end of input.

    The stripper prefers under-stripping: ambiguous sequences pass through
    unchanged, so a false negative here is a retained comment, never lost
    string content.
    """

    __slots__ = ("_in_line", "_in_block", "_quote", "_escape", "_prev", "_pending", "_slash_prev")

    def __init__(self) -> None:
        self._in_line = False
        self._in_block = False
        self._quote = ""
        self._escape = False
        self._prev = ""
        self._pending = ""
        self._slash_prev = ""

    def feed(self, text: str) -> str:
        if not text:
            return ""
        text = self._pending + text
        self._pending = ""
        out: list[str] = []
        i = 0
        n = len(text)
        while i < n:
            ch = text[i]
            nxt = text[i + 1] if i + 1 < n else ""
            if self._in_line:
                if ch == "\n":
                    self._in_line = False
                    out.append(ch)
                else:
                    out.append(" ")
            elif self._in_block:
                if ch == "*" and nxt == "/":
                    self._in_block = False
                    out.append("  ")
                    i += 2
                    self._prev = "/"
                    continue
                out.append("\n" if ch == "\n" else " ")
            elif self._quote:
                out.append(ch)
                if self._escape:
                    self._escape = False
                elif ch == "\\":
                    self._escape = True
                elif ch == self._quote:
                    self._quote = ""
            else:
                if ch in ("'", '"', "`"):
                    self._quote = ch
                    out.append(ch)
                elif ch == "/" and nxt == "/" and self._prev != ":":
                    self._in_line = True
                    out.append("  ")
                    i += 2
                    self._prev = "/"
                    continue
                elif ch == "/" and nxt == "*":
                    self._in_block = True
                    out.append("  ")
                    i += 2
                    self._prev = "/"
                    continue
                else:
                    if ch == "/":
                        # Remember the context so a deferred trailing slash
                        # restores it for the "://" check at the next feed.
                        self._slash_prev = self._prev
                    out.append(ch)
            self._prev = ch
            i += 1
        if out and out[-1] == "/" and not (self._in_line or self._in_block or self._quote):
            # Defer a trailing bare code-context "/" so "//" or "/*" split
            # across feeds is recognised at the next feed's start.
            self._pending = "/"
            self._prev = self._slash_prev
            out.pop()
        return "".join(out)

    def flush(self) -> str:
        """Release a deferred trailing slash at end of input."""
        pending, self._pending = self._pending, ""
        return pending


def _scan_text_line(
    line: str,
    line_no: int,
    *,
    rel_path: str,
    secret_rule: str,
    min_ent: float,
    min_len: int,
    seen_urls: list[str],
    seen_secrets: set[tuple[str, str]],
    secret_findings: list[RM.Finding],
    scan_urls: bool = True,
) -> None:
    if scan_urls:
        _collect_cleartext_urls(line, seen_urls)

    for tok_kind, tok_re in _KNOWN_TOKEN_RES:
        for m_tok in tok_re.finditer(line):
            cand = m_tok.group(0)
            kind, sev, conf, reason = secrets.classify(
                cand, key_hint=tok_kind, min_entropy=min_ent, min_length=min_len
            )
            if kind == "non_secret":
                continue
            dedupe = (tok_kind, cand)
            if dedupe in seen_secrets:
                continue
            seen_secrets.add(dedupe)
            final_sev = "info" if kind == "public_client_key" else sev
            red_cand = _redact_secret_literal(cand, kind)
            snip = _snippet_around(
                line,
                m_tok.start(),
                m_tok.end(),
                secret_val=cand if kind == "credential" else "",
                redacted_val=red_cand,
            )
            secret_findings.append(
                _mk_xplat(
                    secret_rule,
                    conf,
                    f"{reason} in {rel_path}:{line_no} ({red_cand})",
                    location=f"{rel_path}:{line_no}",
                    severity=final_sev,
                    snippet=snip,
                    extra={"secret_kind": kind, "token_type": tok_kind},
                )
            )

    for m_kv in _JS_KV_SECRET_RE.finditer(line):
        key, val = m_kv.group(1), m_kv.group(2)
        kind, sev, conf, reason = secrets.classify(
            val, key_hint=key, min_entropy=min_ent, min_length=min_len
        )
        if kind == "non_secret":
            continue
        dedupe = (key.lower(), val)
        if dedupe in seen_secrets:
            continue
        seen_secrets.add(dedupe)
        final_sev = "info" if kind == "public_client_key" else sev
        secret_findings.append(
            _mk_xplat(
                secret_rule,
                conf,
                f"{reason} at {rel_path}:{line_no}",
                location=f"{rel_path}:{line_no}",
                severity=final_sev,
                snippet=C.redact(f"{key} = [value redacted]"),
                extra={"secret_kind": kind, "key_name": key},
            )
        )


def _finalize_cleartext_finding(
    seen_urls: list[str],
    *,
    rel_path: str,
    cleartext_rule: str,
    url_conf: str,
    cap_locs: int,
    from_binary: bool = False,
) -> list[RM.Finding]:
    if not seen_urls:
        return []
    locs = [f"{rel_path} ({u})" for u in seen_urls[:cap_locs]]
    noun = "in binary strings: " if from_binary else ""
    return [
        _mk_xplat(
            cleartext_rule,
            url_conf,
            f"{len(seen_urls)} cleartext HTTP URL(s) {noun}{', '.join(seen_urls[:4])}",
            location=rel_path,
            snippet=seen_urls[0],
            extra={
                "occurrences": len(seen_urls),
                "locations": locs,
                "locations_truncated": len(seen_urls) > cap_locs,
                "urls": seen_urls[:cap_locs],
            },
        )
    ]


def _scan_text_secrets_and_urls(
    text: str,
    *,
    rel_path: str,
    cleartext_rule: str,
    secret_rule: str,
    min_ent: float,
    min_len: int,
    cap_locs: int,
    url_conf: str = "likely",
    scan_urls: bool = True,
) -> list[RM.Finding]:
    """Extract redacted secret matches and unique cleartext HTTP URLs from JS/asset text."""
    seen_urls: list[str] = []
    seen_secrets: set[tuple[str, str]] = set()
    secret_findings: list[RM.Finding] = []
    for idx, line in enumerate(text.splitlines(), 1):
        _scan_text_line(
            line,
            idx,
            rel_path=rel_path,
            secret_rule=secret_rule,
            min_ent=min_ent,
            min_len=min_len,
            seen_urls=seen_urls,
            seen_secrets=seen_secrets,
            secret_findings=secret_findings,
            scan_urls=scan_urls,
        )
    return secret_findings + _finalize_cleartext_finding(
        seen_urls,
        rel_path=rel_path,
        cleartext_rule=cleartext_rule,
        url_conf=url_conf,
        cap_locs=cap_locs,
    )


def _scan_binary_strings_into(
    strings: list[str],
    *,
    rel_path: str,
    secret_rule: str,
    min_ent: float,
    min_len: int,
    seen_urls: list[str],
    seen_tokens: set[str],
    secret_findings: list[RM.Finding],
) -> None:
    for s in strings:
        _collect_cleartext_urls(s, seen_urls)
        for tok_kind, tok_re in _KNOWN_TOKEN_RES:
            for m_tok in tok_re.finditer(s):
                cand = m_tok.group(0)
                if cand in seen_tokens:
                    continue
                seen_tokens.add(cand)
                kind, sev, conf, reason = secrets.classify(
                    cand, key_hint=tok_kind, min_entropy=min_ent, min_length=min_len
                )
                if kind == "non_secret":
                    continue
                final_sev = "info" if kind == "public_client_key" else sev
                red_cand = _redact_secret_literal(cand, kind)
                secret_findings.append(
                    _mk_xplat(
                        secret_rule,
                        conf,
                        f"{reason} in {rel_path} ({red_cand})",
                        location=rel_path,
                        severity=final_sev,
                        snippet=red_cand,
                        extra={"secret_kind": kind, "token_type": tok_kind},
                    )
                )
        for m_kv in _BINARY_KV_SECRET_RE.finditer(s):
            key, val = m_kv.group(1), m_kv.group(2)
            dedupe_k = f"{key.lower()}={val}"
            if val in seen_tokens or dedupe_k in seen_tokens:
                continue
            kind, sev, conf, reason = secrets.classify(
                val, key_hint=key, min_entropy=min_ent, min_length=min_len
            )
            if kind == "non_secret":
                continue
            seen_tokens.add(dedupe_k)
            seen_tokens.add(val)
            final_sev = "info" if kind == "public_client_key" else sev
            secret_findings.append(
                _mk_xplat(
                    secret_rule,
                    conf,
                    f"{reason} in {rel_path}",
                    location=rel_path,
                    severity=final_sev,
                    snippet=C.redact(f"{key} = [value redacted]"),
                    extra={"secret_kind": kind, "key_name": key},
                )
            )


def _scan_binary_strings(
    strings: list[str],
    *,
    rel_path: str,
    cleartext_rule: str,
    secret_rule: str,
    url_conf: str,
    min_ent: float,
    min_len: int,
    cap_locs: int,
) -> list[RM.Finding]:
    """Scan printable strings extracted from binary/bytecode blobs."""
    seen_urls: list[str] = []
    seen_tokens: set[str] = set()
    secret_findings: list[RM.Finding] = []
    _scan_binary_strings_into(
        strings,
        rel_path=rel_path,
        secret_rule=secret_rule,
        min_ent=min_ent,
        min_len=min_len,
        seen_urls=seen_urls,
        seen_tokens=seen_tokens,
        secret_findings=secret_findings,
    )
    return secret_findings + _finalize_cleartext_finding(
        seen_urls,
        rel_path=rel_path,
        cleartext_rule=cleartext_rule,
        url_conf=url_conf,
        cap_locs=cap_locs,
        from_binary=True,
    )


def _collect_asyncstorage_keys(text: str, write_keys: list[str], read_keys: list[str]) -> None:
    """Collect AsyncStorage keys split by operation; written keys win over read-only."""
    for m in _JS_ASYNC_STORAGE_WRITE_RE.finditer(text):
        key_name = m.group(1).strip()
        if key_name and key_name not in write_keys:
            write_keys.append(key_name)
    for m in _JS_ASYNC_STORAGE_READ_RE.finditer(text):
        key_name = m.group(1).strip()
        if key_name and key_name not in write_keys and key_name not in read_keys:
            read_keys.append(key_name)


def _finalize_asyncstorage_findings(
    write_keys: list[str],
    read_keys: list[str],
    *,
    rel_path: str,
    cap_locs: int,
) -> list[RM.Finding]:
    read_only = [k for k in read_keys if k not in write_keys]
    if not write_keys and not read_only:
        return []
    if write_keys:
        # A write persists the value into unencrypted on-device storage; that
        # is the claim MASVS-STORAGE-1 covers. Reads alone never persist.
        primary = write_keys
        sensitive = [k for k in write_keys if _SENSITIVE_STORAGE_KEY_RE.search(k)]
        sev = "medium" if sensitive else "info"
        op = "written"
    else:
        primary = read_only
        sensitive = [k for k in read_only if _SENSITIVE_STORAGE_KEY_RE.search(k)]
        sev = "info"
        op = "read (no write observed)"
    summary_keys = ", ".join(sensitive[:5] if sensitive else primary[:5])
    return [
        _mk_xplat(
            "XPLAT-RN-ASYNCSTORAGE",
            "likely",
            (
                f"{len(primary)} AsyncStorage key(s) {op} in {rel_path}"
                f"{f' (sensitive: {summary_keys})' if sensitive else f' ({summary_keys})'}"
            ),
            location=rel_path,
            severity=sev,
            extra={
                "keys": primary[:cap_locs],
                "write_keys": write_keys[:cap_locs],
                "read_keys": read_only[:cap_locs],
                "sensitive_keys": sensitive[:cap_locs],
                "storage_operation": op,
                "occurrences": len(write_keys) + len(read_only),
            },
        )
    ]


def _asyncstorage_findings(text: str, *, rel_path: str, cap_locs: int) -> list[RM.Finding]:
    write_keys: list[str] = []
    read_keys: list[str] = []
    _collect_asyncstorage_keys(text, write_keys, read_keys)
    return _finalize_asyncstorage_findings(write_keys, read_keys, rel_path=rel_path, cap_locs=cap_locs)


def _collect_web_storage_keys(text: str, write_keys: list[str], read_keys: list[str]) -> None:
    """Collect sensitive WebView/plugin storage keys split by write vs read."""
    for pat in _WEB_STORAGE_WRITE_PATTERNS:
        for m in pat.finditer(text):
            key_name = m.group(1).strip()
            if key_name and _SENSITIVE_STORAGE_KEY_RE.search(key_name) and key_name not in write_keys:
                write_keys.append(key_name)
    for pat in _WEB_STORAGE_READ_PATTERNS:
        for m in pat.finditer(text):
            key_name = m.group(1).strip()
            if (
                key_name
                and _SENSITIVE_STORAGE_KEY_RE.search(key_name)
                and key_name not in write_keys
                and key_name not in read_keys
            ):
                read_keys.append(key_name)


def _finalize_web_storage_findings(
    write_keys: list[str],
    read_keys: list[str],
    *,
    rel_path: str,
    rule_id: str,
    cap_locs: int,
) -> list[RM.Finding]:
    read_only = [k for k in read_keys if k not in write_keys]
    out: list[RM.Finding] = []
    if write_keys:
        summary = ", ".join(write_keys[:5])
        out.append(
            _mk_xplat(
                rule_id,
                "likely",
                f"{len(write_keys)} sensitive unencrypted storage key(s) written in {rel_path}: {summary}",
                location=rel_path,
                severity="medium",
                extra={
                    "sensitive_keys": write_keys[:cap_locs],
                    "storage_operation": "write",
                    "occurrences": len(write_keys),
                },
            )
        )
    if read_only:
        # Reads do not persist anything by themselves, so this stays an
        # informational pointer rather than an unencrypted-storage claim.
        summary = ", ".join(read_only[:5])
        out.append(
            _mk_xplat(
                rule_id,
                "likely",
                (
                    f"{len(read_only)} sensitive storage key(s) read but never written in {rel_path}: "
                    f"{summary} (read-only; no unencrypted write observed)"
                ),
                location=rel_path,
                severity="info",
                extra={
                    "read_keys": read_only[:cap_locs],
                    "storage_operation": "read",
                    "occurrences": len(read_only),
                },
            )
        )
    return out


def _stream_text_scan(
    path: Path,
    *,
    rel_path: str,
    max_bytes: int,
    chunk_bytes: int,
    cleartext_rule: str,
    secret_rule: str,
    storage_rule: str | None,
    rn_asyncstorage: bool,
    min_ent: float,
    min_len: int,
    cap_locs: int,
) -> tuple[list[RM.Finding], int]:
    """Stream plaintext JS/HTML files in bounded chunks with line tracking and overlap."""
    if path.is_symlink() or max_bytes <= 0:
        return [], 0
    try:
        f_size = path.stat().st_size
    except OSError:
        return [], 0
    remaining = min(f_size, max_bytes)
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    seen_urls: list[str] = []
    seen_secrets: set[tuple[str, str]] = set()
    secret_findings: list[RM.Finding] = []
    storage_write_keys: list[str] = []
    storage_read_keys: list[str] = []
    bytes_read = 0
    line_no = 1
    carry = ""
    single_line_limit = max(chunk_bytes, 65536)
    js_strip = _JsCommentStripper()

    def _process_segment(seg: str, *, advance_lines: bool) -> None:
        nonlocal line_no
        if rn_asyncstorage:
            _collect_asyncstorage_keys(seg, storage_write_keys, storage_read_keys)
        elif storage_rule:
            _collect_web_storage_keys(seg, storage_write_keys, storage_read_keys)
        lines = seg.splitlines()
        if advance_lines:
            for line in lines:
                _scan_text_line(
                    line,
                    line_no,
                    rel_path=rel_path,
                    secret_rule=secret_rule,
                    min_ent=min_ent,
                    min_len=min_len,
                    seen_urls=seen_urls,
                    seen_secrets=seen_secrets,
                    secret_findings=secret_findings,
                )
                line_no += 1
        else:
            _scan_text_line(
                seg,
                line_no,
                rel_path=rel_path,
                secret_rule=secret_rule,
                min_ent=min_ent,
                min_len=min_len,
                seen_urls=seen_urls,
                seen_secrets=seen_secrets,
                secret_findings=secret_findings,
            )

    try:
        with open(path, "rb") as fh:
            while remaining > 0:
                raw = fh.read(min(chunk_bytes, remaining))
                if not raw:
                    break
                bytes_read += len(raw)
                remaining -= len(raw)
                text_chunk = js_strip.feed(decoder.decode(raw, final=(remaining == 0)))
                buf = carry + text_chunk
                if remaining > 0:
                    last_nl = buf.rfind("\n")
                    if last_nl >= 0:
                        _process_segment(buf[: last_nl + 1], advance_lines=True)
                        carry = buf[last_nl + 1 :]
                    elif len(buf) > single_line_limit:
                        _process_segment(buf, advance_lines=False)
                        carry = buf[-512:]
                    else:
                        carry = buf
                else:
                    if buf:
                        _process_segment(buf, advance_lines=True)
                    carry = ""
    except OSError:
        return [], bytes_read

    # Release a deferred trailing slash; it can never complete a match on
    # its own but keeps the stripped stream complete for the final segment.
    tail_extra = js_strip.flush()
    if carry:
        _process_segment(carry + tail_extra, advance_lines=True)
    elif tail_extra:
        _process_segment(tail_extra, advance_lines=True)

    out = secret_findings + _finalize_cleartext_finding(
        seen_urls,
        rel_path=rel_path,
        cleartext_rule=cleartext_rule,
        url_conf="likely",
        cap_locs=cap_locs,
    )
    if rn_asyncstorage:
        out += _finalize_asyncstorage_findings(
            storage_write_keys, storage_read_keys, rel_path=rel_path, cap_locs=cap_locs
        )
    elif storage_rule:
        out += _finalize_web_storage_findings(
            storage_write_keys,
            storage_read_keys,
            rel_path=rel_path,
            rule_id=storage_rule,
            cap_locs=cap_locs,
        )
    return out, bytes_read


def _extract_us_from_file_at_bsjb(
    path: Path,
    bsjb_file_offset: int,
    *,
    max_decompressed_bytes: int,
) -> list[str]:
    """Seek-read a .NET ``BSJB`` header and ``#US`` stream directly from ``path``."""
    try:
        with open(path, "rb") as fh:
            fh.seek(bsjb_file_offset)
            hdr = fh.read(1024)
            streams = _parse_dotnet_bsjb_streams(hdr, 0, clamp_to_blob=False)
            us_loc = streams.get("#US")
            if not us_loc:
                return []
            us_off, us_size = us_loc
            fh.seek(bsjb_file_offset + us_off)
            us_blob = fh.read(min(us_size, max_decompressed_bytes))
            return _parse_us_heap_bytes(us_blob)
    except OSError:
        return []


def _stream_binary_scan(
    path: Path,
    *,
    rel_path: str,
    max_bytes: int,
    chunk_bytes: int,
    cleartext_rule: str,
    secret_rule: str,
    url_conf: str,
    min_ent: float,
    min_len: int,
    cap_locs: int,
    extract_utf16: bool = False,
    parse_dotnet_us: bool = False,
    max_decompressed_bytes: int = XPLAT_MAX_DECOMPRESSED_BYTES,
    collect_markers: tuple[bytes, ...] = (),
    collect_asyncstorage: bool = False,
    stats_out: dict[str, int] | None = None,
) -> tuple[list[RM.Finding], int, list[str]]:
    """Stream binary/bytecode files in bounded chunks with overlap."""
    seen_urls: list[str] = []
    seen_tokens: set[str] = set()
    secret_findings: list[RM.Finding] = []
    async_write_keys: list[str] = []
    async_read_keys: list[str] = []
    found_markers: list[str] = []
    bytes_read = 0
    extracted_bytes = 0
    seen_bsjb_offsets: set[int] = set()

    for window, chunk_read, win_off in _iter_binary_chunks(
        path, max_bytes=max_bytes, chunk_bytes=chunk_bytes, overlap=1024
    ):
        bytes_read += chunk_read
        new_slice = window[len(window) - chunk_read :]
        chunk_ext = sum(len(m.group(0)) for m in _PRINTABLE_ASCII_RE.finditer(new_slice))
        if extract_utf16:
            chunk_ext += sum(len(m.group(0)) for m in _PRINTABLE_UTF16LE_RE.finditer(new_slice))
        extracted_bytes += min(chunk_read, chunk_ext)
        for marker in collect_markers:
            if marker in window:
                m_s = marker.decode("ascii", errors="replace")
                if m_s not in found_markers:
                    found_markers.append(m_s)

        strs = _extract_ascii_strings(window)
        if extract_utf16:
            strs = strs + _extract_utf16le_strings(window)
        if parse_dotnet_us and len(seen_bsjb_offsets) < 512:
            search_from = 0
            extra_us: list[str] = []
            while len(seen_bsjb_offsets) < 512:
                bsjb_idx = window.find(_DOTNET_BSJB_MAGIC, search_from)
                if bsjb_idx < 0:
                    break
                search_from = bsjb_idx + 4
                abs_bsjb_off = win_off + bsjb_idx
                if abs_bsjb_off in seen_bsjb_offsets:
                    continue
                seen_bsjb_offsets.add(abs_bsjb_off)
                extra_us.extend(
                    _extract_us_from_file_at_bsjb(
                        path,
                        abs_bsjb_off,
                        max_decompressed_bytes=max_decompressed_bytes,
                    )
                )
            if extra_us:
                strs = extra_us + strs

        if collect_asyncstorage and strs:
            _collect_asyncstorage_keys("\n".join(strs), async_write_keys, async_read_keys)

        _scan_binary_strings_into(
            strs,
            rel_path=rel_path,
            secret_rule=secret_rule,
            min_ent=min_ent,
            min_len=min_len,
            seen_urls=seen_urls,
            seen_tokens=seen_tokens,
            secret_findings=secret_findings,
        )

    out = secret_findings + _finalize_cleartext_finding(
        seen_urls,
        rel_path=rel_path,
        cleartext_rule=cleartext_rule,
        url_conf=url_conf,
        cap_locs=cap_locs,
        from_binary=True,
    )
    if collect_asyncstorage:
        out += _finalize_asyncstorage_findings(
            async_write_keys, async_read_keys, rel_path=rel_path, cap_locs=cap_locs
        )
    if stats_out is not None:
        stats_out["extracted_bytes"] = extracted_bytes
    return out, bytes_read, found_markers


def _safe_assembly_label(raw_name: str) -> str:
    """Sanitize untrusted assembly labels from ``assemblies.manifest`` or metadata."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", str(raw_name or "").strip())
    cleaned = cleaned.replace("\\", "/").split("/")[-1]
    cleaned = cleaned.lstrip(".")
    if not cleaned or cleaned in (".", ".."):
        return "unknown.dll"
    return cleaned if cleaned.lower().endswith(".dll") else f"{cleaned}.dll"


def _is_xamarin_bcl_name(name: str) -> bool:
    return Path(name).name.lower().startswith(("system.", "microsoft.", "mono.", "mscorlib.", "netstandard."))


def _is_xamarin_bcl(path: Path) -> bool:
    return _is_xamarin_bcl_name(path.name)


def parse_assemblies_manifest(manifest_path: Path) -> dict[tuple[int, int], str]:
    """Parse Xamarin/MAUI ``assemblies.manifest`` mapping ``(blob_id, blob_idx) -> name``."""
    out: dict[tuple[int, int], str] = {}
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return out
    blob, _, _ = _read_bounded(manifest_path, 2 * 1024 * 1024)
    if not blob:
        return out
    for line in blob.decode("utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "Hash")):
            continue
        parts = s.split()
        if len(parts) < 5:
            continue
        try:
            blob_id = int(parts[2], 0)
            blob_idx = int(parts[3], 0)
        except ValueError:
            continue
        label = _safe_assembly_label(" ".join(parts[4:]))
        out[(blob_id, blob_idx)] = label
        out.setdefault((-1, blob_idx), label)
    return out


def _scan_xaba_blob(
    path: Path,
    *,
    rel_path: str,
    f_size: int,
    max_file_bytes: int,
    remaining_budget: int,
    max_decomp: int,
    chunk_bytes: int,
    min_ent: float,
    min_len: int,
    cap_locs: int,
    stats_out: dict[str, int] | None = None,
    decomp_budget: dict[str, int] | None = None,
    semantic_runner: Any = None,
    deadline: C.StageDeadline | None = None,
) -> tuple[list[RM.Finding], int, int]:
    """Unpack a Xamarin/MAUI ``XABA`` assembly store safely under bounded caps.

    ``decomp_budget`` is a scan-wide mutable accumulator with the keys
    ``remaining`` (aggregate expanded-output budget), ``total`` (bytes
    decompressed so far) and ``truncated`` (entries skipped because the
    aggregate budget ran out). Per-entry caps still apply on top of it.
    ``semantic_runner`` (when provided) receives each decompressed user
    assembly blob for optional managed-IL recovery.

    Returns ``(findings, raw_bytes_scanned, skipped_cap_bytes)``.
    """
    try:
        with open(path, "rb") as fh:
            hdr = fh.read(20)
    except OSError:
        return [], 0, f_size

    if len(hdr) < 20 or not hdr.startswith(b"XABA"):
        cap_for_file = min(max_file_bytes, remaining_budget)
        findings, scanned, _ = _stream_binary_scan(
            path,
            rel_path=rel_path,
            max_bytes=cap_for_file,
            chunk_bytes=chunk_bytes,
            cleartext_rule="XPLAT-XAMARIN-CLEARTEXT",
            secret_rule="XPLAT-XAMARIN-SECRET",
            url_conf="potential",
            min_ent=min_ent,
            min_len=min_len,
            cap_locs=cap_locs,
            extract_utf16=True,
            parse_dotnet_us=True,
            max_decompressed_bytes=max_decomp,
            stats_out=stats_out,
        )
        return findings, scanned, max(0, f_size - scanned)

    version, local_count, global_count, store_id = struct.unpack_from("<4I", hdr, 4)
    if version != 1 or local_count == 0 or local_count > XPLAT_MAX_XABA_ENTRIES or (20 + local_count * 24) > f_size:
        cap_for_file = min(max_file_bytes, remaining_budget)
        findings, scanned, _ = _stream_binary_scan(
            path,
            rel_path=rel_path,
            max_bytes=cap_for_file,
            chunk_bytes=chunk_bytes,
            cleartext_rule="XPLAT-XAMARIN-CLEARTEXT",
            secret_rule="XPLAT-XAMARIN-SECRET",
            url_conf="potential",
            min_ent=min_ent,
            min_len=min_len,
            cap_locs=cap_locs,
            extract_utf16=True,
            parse_dotnet_us=True,
            max_decompressed_bytes=max_decomp,
            stats_out=stats_out,
        )
        x_meta = inspect_xamarin_blob(hdr) or {"magic": "XABA", "header_word": version}
        info_finding = _mk_xplat(
            "XPLAT-XAMARIN-ASSEMBLIES",
            "confirmed",
            f"Xamarin blob ({x_meta['magic']}) at {rel_path} inspected under bounded cap ({f_size} bytes)",
            location=rel_path,
            extra={"bytes": f_size, "blob": {**x_meta, "local_entries": local_count, "global_entries": global_count}},
        )
        return [info_finding] + findings, scanned, max(0, f_size - scanned)

    manifest_map = parse_assemblies_manifest(path.parent / "assemblies.manifest")
    table_bytes_len = local_count * 24
    try:
        with open(path, "rb") as fh:
            fh.seek(20)
            table_raw = fh.read(table_bytes_len)
    except OSError:
        return [], 0, f_size

    if len(table_raw) < table_bytes_len:
        return [], 0, f_size

    entries: list[tuple[int, int]] = []
    for idx in range(local_count):
        data_off, data_sz, _dbg_off, _dbg_sz, _cfg_off, _cfg_sz = struct.unpack_from("<6I", table_raw, idx * 24)
        entries.append((data_off, data_sz))

    budget = remaining_budget
    raw_scanned = min(budget, 20 + table_bytes_len)
    budget = max(0, budget - raw_scanned)
    skipped_cap = 0

    bcl_skipped = 0
    user_scanned = 0
    xalz_decompressed = 0
    xalz_errors = 0
    xalz_truncated = 0
    xalz_decompressed_bytes = 0
    user_names: list[str] = []
    entry_findings: list[RM.Finding] = []
    extracted_bytes = 0

    try:
        with open(path, "rb") as fh:
            for idx, (data_off, data_sz) in enumerate(entries):
                if data_off < 20 or data_sz == 0 or data_off + data_sz > f_size:
                    continue
                entry_name = manifest_map.get((store_id, idx)) or manifest_map.get((-1, idx)) or f"entry_{idx:04d}.dll"
                if (store_id, idx) in manifest_map or (-1, idx) in manifest_map:
                    if _is_xamarin_bcl_name(entry_name):
                        bcl_skipped += 1
                        continue
                if budget <= 0:
                    skipped_cap += data_sz
                    continue
                read_cap = min(data_sz, max_file_bytes, budget)
                fh.seek(data_off)
                entry_raw = fh.read(read_cap)
                budget -= len(entry_raw)
                raw_scanned += len(entry_raw)
                if data_sz > len(entry_raw):
                    skipped_cap += data_sz - len(entry_raw)
                if not entry_raw:
                    continue

                pe_blob = entry_raw
                if entry_raw.startswith(b"XALZ") and len(entry_raw) >= 12:
                    if len(entry_raw) < data_sz:
                        xalz_errors += 1
                        continue
                    declared_len = struct.unpack_from("<I", entry_raw, 8)[0]
                    if decomp_budget is not None and declared_len > decomp_budget["remaining"]:
                        # Aggregate expanded-output budget spent: skip rather
                        # than decompress past the intended resource profile.
                        decomp_budget["truncated"] += 1
                        xalz_truncated += 1
                        skipped_cap += data_sz
                        continue
                    try:
                        pe_blob = decompress_xalz(entry_raw, max_out=max_decomp)
                        xalz_decompressed += 1
                        xalz_decompressed_bytes += len(pe_blob)
                        if decomp_budget is not None:
                            decomp_budget["total"] += len(pe_blob)
                            decomp_budget["remaining"] = max(0, decomp_budget["remaining"] - len(pe_blob))
                    except ValueError as exc:
                        C.warn(f"xamarin XALZ decompression skipped for {rel_path}:{entry_name}: {exc}")
                        xalz_errors += 1
                        continue

                if entry_name.startswith("entry_"):
                    mod_name = _extract_dotnet_module_name(pe_blob)
                    if mod_name:
                        entry_name = _safe_assembly_label(mod_name)
                        if _is_xamarin_bcl_name(entry_name):
                            bcl_skipped += 1
                            continue

                user_scanned += 1
                user_names.append(entry_name)
                strs = _extract_pe_dotnet_strings(pe_blob)
                entry_ext = sum(len(s.encode("utf-8", errors="replace")) for s in strs)
                extracted_bytes += min(len(entry_raw), entry_ext)
                entry_findings += _scan_binary_strings(
                    strs,
                    rel_path=f"{rel_path}:{entry_name}",
                    cleartext_rule="XPLAT-XAMARIN-CLEARTEXT",
                    secret_rule="XPLAT-XAMARIN-SECRET",
                    url_conf="potential",
                    min_ent=min_ent,
                    min_len=min_len,
                    cap_locs=cap_locs,
                )
                if semantic_runner is not None:
                    entry_findings += semantic_runner(
                        pe_blob, f"{rel_path}:{entry_name}", deadline
                    )
    except OSError:
        return [], raw_scanned, max(0, f_size - raw_scanned)

    info_finding = _mk_xplat(
        "XPLAT-XAMARIN-ASSEMBLIES",
        "confirmed",
        (
            f"Xamarin/.NET XABA store at {rel_path} unpacked: {local_count} entries "
            f"({user_scanned} user scanned, {xalz_decompressed} XALZ decompressed, "
            f"{bcl_skipped} BCL skipped, {f_size} bytes)"
            + (
                f"; {xalz_truncated} XALZ entr(y/ies) skipped at the aggregate "
                f"decompressed-output cap"
                if xalz_truncated
                else ""
            )
        ),
        location=rel_path,
        extra={
            "bytes": f_size,
            "blob": {
                "magic": "XABA",
                "version": version,
                "local_entries": local_count,
                "global_entries": global_count,
                "store_id": store_id,
                "user_scanned": user_scanned,
                "xalz_decompressed": xalz_decompressed,
                "xalz_errors": xalz_errors,
                "xalz_truncated": xalz_truncated,
                "xalz_decompressed_bytes": xalz_decompressed_bytes,
                "bcl_skipped": bcl_skipped,
                "user_assemblies": user_names[:cap_locs],
            },
        },
    )
    if xalz_truncated:
        info_finding.extra["decompression_truncated"] = True
    if stats_out is not None:
        stats_out["extracted_bytes"] = min(min(f_size, raw_scanned), extracted_bytes)
        stats_out["decompressed_bytes"] = xalz_decompressed_bytes
    return [info_finding] + entry_findings, min(f_size, raw_scanned), skipped_cap


def _parse_xml_safely(text: str) -> ET.Element | None:
    """Parse XML while refusing DTD/entity declarations (billion-laughs guard)."""
    lowered = text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        C.warn("xplat XML parser skipped payload containing DTD/entity declaration")
        return None
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        return None


def _is_cordova_config_xml(path: Path, root: Path) -> bool:
    """True when ``path`` is a regular XML file with a ``<widget>`` root element."""
    if not _is_safe_regular_file(path, root):
        return False
    blob, _, _ = _read_bounded(path, XPLAT_CONFIG_MAX_BYTES)
    if not blob:
        return False
    elem = _parse_xml_safely(blob.decode("utf-8", errors="replace"))
    if elem is None:
        return False
    return elem.tag.split("}")[-1].lower() == "widget"


def _analyze_cordova_config(
    path: Path,
    *,
    rel_path: str,
    max_bytes: int,
    min_ent: float,
    min_len: int,
    cap_locs: int,
) -> tuple[list[RM.Finding], int]:
    """Parse Cordova ``res/xml/config.xml`` for origin, navigation, intent, and cleartext risks."""
    blob, _, _ = _read_bounded(path, min(max_bytes, XPLAT_CONFIG_MAX_BYTES))
    if not blob:
        return [], 0
    text = blob.decode("utf-8", errors="replace")
    findings: list[RM.Finding] = []
    # Scan embedded preferences/values for hardcoded secret shapes without duplicating URL checks.
    findings += _scan_text_secrets_and_urls(
        text,
        rel_path=rel_path,
        cleartext_rule="XPLAT-CORDOVA-CLEARTEXT",
        secret_rule="XPLAT-CORDOVA-SECRET",
        min_ent=min_ent,
        min_len=min_len,
        cap_locs=cap_locs,
        scan_urls=False,
    )

    root_el = _parse_xml_safely(text)
    if root_el is None or root_el.tag.split("}")[-1].lower() != "widget":
        return findings, len(blob)

    issues: list[str] = []
    severities: list[str] = []

    def _add_issue(desc: str, sev: str) -> None:
        if desc not in issues:
            issues.append(desc)
            severities.append(sev)

    for el in root_el.iter():
        tag = el.tag.split("}")[-1].lower()
        if tag == "access":
            origin = (el.get("origin") or "").strip()
            o_low = origin.lower()
            if origin in ("*", "*://*", "*://*/*"):
                _add_issue(f"<access origin='{origin}'>", "medium")
            elif o_low in ("http://*", "http://*/*") or o_low.startswith("*://"):
                _add_issue(f"<access origin='{origin}'>", "high")
            elif o_low in ("https://*", "https://*/*"):
                _add_issue(f"<access origin='{origin}'>", "medium")
            elif o_low.startswith("http://") and not _is_loopback_origin(origin):
                _add_issue(f"<access origin='{origin}'>", "medium")

        elif tag == "allow-navigation":
            href = (el.get("href") or "").strip()
            h_low = href.lower()
            if href in ("*", "*://*", "*://*/*", "http://*", "http://*/*", "https://*", "https://*/*"):
                _add_issue(f"<allow-navigation href='{href}'>", "high")
            elif h_low.startswith("*://"):
                _add_issue(f"<allow-navigation href='{href}'>", "high")
            elif h_low.startswith("http://") and not _is_loopback_origin(href):
                _add_issue(f"<allow-navigation href='{href}'>", "high")

        elif tag == "allow-intent":
            href = (el.get("href") or "").strip()
            h_low = href.lower()
            if href in ("*", "*://*", "*://*/*") or h_low.startswith("*://"):
                _add_issue(f"<allow-intent href='{href}'>", "high")
            elif h_low.startswith(("intent:", "file:", "content:")):
                _add_issue(f"<allow-intent href='{href}'>", "medium")
            elif h_low.startswith("http://") and not _is_loopback_origin(href):
                _add_issue(f"<allow-intent href='{href}'>", "medium")
            elif h_low in ("https://*", "https://*/*") or h_low.startswith(("tel:", "sms:")):
                _add_issue(f"<allow-intent href='{href}'>", "low")

        elif tag == "content":
            src = (el.get("src") or "").strip()
            s_low = src.lower()
            if s_low.startswith("http://"):
                _add_issue(f"<content src='{src}'>", "high")
            elif s_low.startswith("https://"):
                _add_issue(f"<content src='{src}'>", "medium")

        elif tag == "preference":
            pname = (el.get("name") or "").strip()
            pval = (el.get("value") or "").strip()
            plow = pname.lower()
            vlow = pval.lower()
            if plow == "androidinsecurefilemodeenabled" and vlow == "true":
                _add_issue("preference AndroidInsecureFileModeEnabled=true", "high")
            elif plow == "allowuntrustedcerts" and vlow == "true":
                _add_issue("preference AllowUntrustedCerts=true", "high")
            elif plow in ("cleartexttrafficpermitted", "androidcleartexttrafficpermitted") and vlow == "true":
                _add_issue(f"preference {pname}=true", "high")
            elif plow == "scheme" and vlow == "http":
                _add_issue("preference Scheme=http", "medium")
            elif plow == "mixedcontentmode" and vlow in ("0", "always", "mixed_content_always_allow"):
                _add_issue(f"preference MixedContentMode={pval}", "high")

        elif tag in ("feature", "plugin"):
            fname = (el.get("name") or "").strip()
            fspec = (el.get("spec") or "").strip()
            param_vals = [
                (p.get("value") or "").strip()
                for p in el.findall("*")
                if p.tag.split("}")[-1].lower() == "param"
            ]
            if any("cleartext" in v.lower() for v in (fname, fspec, *param_vals) if v):
                _add_issue(f"cleartext plugin declared ({fname or fspec})", "high")

    if issues:
        worst_sev = C.max_sev(severities)
        findings.append(
            _mk_xplat(
                "XPLAT-CORDOVA-CONFIG",
                "confirmed",
                f"{len(issues)} insecure Cordova directive(s) in {rel_path}: {'; '.join(issues[:6])}",
                location=rel_path,
                severity=worst_sev,
                snippet="; ".join(issues[:3]),
                extra={"issues": issues[:cap_locs], "occurrences": len(issues)},
            )
        )
    return findings, len(blob)


def _analyze_capacitor_config(
    path: Path,
    *,
    rel_path: str,
    max_bytes: int,
    min_ent: float,
    min_len: int,
    cap_locs: int,
) -> tuple[list[RM.Finding], int]:
    """Parse Capacitor ``assets/capacitor.config.json`` for insecure server/WebView settings."""
    blob, _, _ = _read_bounded(path, min(max_bytes, XPLAT_CONFIG_MAX_BYTES))
    if not blob:
        return [], 0
    text = blob.decode("utf-8", errors="replace")
    findings: list[RM.Finding] = []
    findings += _scan_text_secrets_and_urls(
        text,
        rel_path=rel_path,
        cleartext_rule="XPLAT-CAPACITOR-CLEARTEXT",
        secret_rule="XPLAT-CAPACITOR-SECRET",
        min_ent=min_ent,
        min_len=min_len,
        cap_locs=cap_locs,
        scan_urls=False,
    )

    try:
        doc = json.loads(text)
    except ValueError:
        return findings, len(blob)
    if not isinstance(doc, dict):
        return findings, len(blob)

    issues: list[str] = []
    severities: list[str] = []

    def _add_issue(desc: str, sev: str) -> None:
        if desc not in issues:
            issues.append(desc)
            severities.append(sev)

    server = doc.get("server")
    if isinstance(server, dict):
        cleartext = server.get("cleartext")
        if cleartext is True or str(cleartext).strip().lower() == "true":
            _add_issue("server.cleartext=true", "high")

        android_scheme = str(server.get("androidScheme") or "").strip().lower()
        if android_scheme == "http":
            _add_issue('server.androidScheme="http"', "medium")

        ios_scheme = str(server.get("iosScheme") or "").strip().lower()
        if ios_scheme == "http":
            _add_issue('server.iosScheme="http"', "medium")

        srv_url = str(server.get("url") or "").strip()
        if srv_url:
            if srv_url.lower().startswith("http://"):
                _add_issue(f'server.url="{srv_url}"', "high")
            elif srv_url.lower().startswith("https://"):
                _add_issue(f'server.url="{srv_url}"', "medium")
            else:
                _add_issue(f'server.url="{srv_url}"', "medium")

        allow_nav = server.get("allowNavigation")
        if isinstance(allow_nav, list):
            for pat in allow_nav:
                s = str(pat or "").strip()
                if not s:
                    continue
                s_low = s.lower()
                if s in ("*", "*://*", "*://*/*", "http://*", "http://*/*", "https://*", "https://*/*") or s_low.startswith(("http://", "*://")):
                    _add_issue(f'server.allowNavigation contains "{s}"', "high")
                elif "*" in s:
                    _add_issue(f'server.allowNavigation wildcard "{s}"', "medium")

    android = doc.get("android")
    if isinstance(android, dict):
        allow_mixed = android.get("allowMixedContent")
        if allow_mixed is True or str(allow_mixed).strip().lower() == "true":
            _add_issue("android.allowMixedContent=true", "high")
        web_debug = android.get("webContentsDebuggingEnabled")
        if web_debug is True or str(web_debug).strip().lower() == "true":
            _add_issue("android.webContentsDebuggingEnabled=true", "medium")

    if issues:
        worst_sev = C.max_sev(severities)
        findings.append(
            _mk_xplat(
                "XPLAT-CAPACITOR-CONFIG",
                "confirmed",
                f"{len(issues)} insecure Capacitor setting(s) in {rel_path}: {'; '.join(issues[:6])}",
                location=rel_path,
                severity=worst_sev,
                snippet="; ".join(issues[:3]),
                extra={"issues": issues[:cap_locs], "occurrences": len(issues)},
            )
        )
    return findings, len(blob)


def _iter_bounded_files(base: Path, *, exts: tuple[str, ...], max_depth: int = 4, max_entries: int = 2000) -> list[Path]:
    """Walk ``base`` up to ``max_depth`` and ``max_entries`` without following symlinks."""
    if not base.is_dir() or base.is_symlink():
        return []
    hits: list[Path] = []
    seen = 0
    base_parts = len(base.parts)
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        cur = Path(dirpath)
        depth = len(cur.parts) - base_parts
        dirnames[:] = sorted(d for d in dirnames if not (cur / d).is_symlink())
        if depth >= max_depth:
            dirnames[:] = []
        for fn in sorted(filenames):
            seen += 1
            if seen > max_entries:
                return sorted(hits)
            if fn.lower().endswith(exts):
                hits.append(cur / fn)
    return sorted(hits)


def _iter_bounded_web_assets(
    base: Path,
    *,
    root: Path,
    max_depth: int = 6,
    max_entries: int = 2000,
    max_files: int = XPLAT_MAX_WEB_FILES,
) -> list[Path]:
    """Walk Cordova/Capacitor web directories while skipping ``node_modules`` and sourcemaps."""
    if not base.is_dir() or base.is_symlink():
        return []
    hits: list[Path] = []
    seen = 0
    base_parts = len(base.parts)
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        cur = Path(dirpath)
        depth = len(cur.parts) - base_parts
        dirnames[:] = sorted(
            d for d in dirnames
            if d.lower() not in _SKIP_WEB_DIRS and not (cur / d).is_symlink()
        )
        if depth >= max_depth:
            dirnames[:] = []
        for fn in sorted(filenames):
            seen += 1
            if seen > max_entries:
                break
            low = fn.lower()
            if low.endswith(".map") or _VENDOR_MINIFIED_NAME_RE.match(low):
                continue
            if not low.endswith(_WEB_ASSET_EXTS):
                continue
            fp = cur / fn
            if _is_safe_regular_file(fp, root):
                hits.append(fp)
        if seen > max_entries:
            break
    # Prioritize shallow app entrypoints (index.html, app.js, main.js) before deep chunks.
    hits.sort(key=lambda p: (len(p.relative_to(base).parts), p.as_posix()))
    return hits[:max_files]


def _collect_xplat_artifacts(root: Path, framework: dict | None = None) -> list[tuple[str, str, Path]]:
    """Return deterministic ``(kind, rel_path, Path)`` entries for cross-platform assets.

    Collection is gated on per-framework corroboration so a generic artifact
    (a ``.bundle`` data file, an unrelated ``assets/www`` directory, a loose
    ``*.dll``) is never scanned under framework-specific rules: an artifact is
    collected when a framework-specific marker names it (well-known path or
    file name, format magic, sibling manifest/config) or when the manifest
    fingerprint already identified that runtime.
    """
    out: list[tuple[str, str, Path]] = []
    seen_paths: set[Path] = set()
    fw_name = str((framework or {}).get("name") or "")

    def _add(kind: str, p: Path) -> None:
        if p in seen_paths or not _is_safe_regular_file(p, root):
            return
        seen_paths.add(p)
        try:
            rel = str(p.relative_to(root))
        except ValueError:
            rel = p.name
        out.append((kind, rel, p))

    # React Native JS / Hermes bundles (bounded depth walk avoids adversarial dir bombs)
    for rel in ("assets/index.android.bundle", "assets/main.jsbundle", "main.jsbundle"):
        _add("rn_bundle", root / rel)
    assets_dir = root / "assets"
    if assets_dir.is_dir() and not assets_dir.is_symlink():
        for p in _iter_bounded_files(assets_dir, exts=(".bundle", ".jsbundle", ".hbc")):
            head, _, _ = _read_bounded(p, 512)
            # Generic bundle-named files need format or fingerprint corroboration;
            # the well-known names above are themselves the RN marker.
            if fw_name == "react-native" or inspect_hermes_header(head) is not None:
                _add("rn_bundle", p)
    for p in _iter_bounded_files(root, exts=(".jsbundle",), max_depth=3, max_entries=500):
        head, _, _ = _read_bounded(p, 512)
        if fw_name == "react-native" or inspect_hermes_header(head) is not None:
            _add("rn_bundle", p)

    # Flutter snapshots & assets: application-owned artifacts (AOT snapshot,
    # iOS App framework, kernel blob) are queued before the engine library so
    # engine bytes can never consume the shared scan budget before app logic.
    lib_dir = root / "lib"
    if lib_dir.is_dir() and not lib_dir.is_symlink():
        for so in sorted(lib_dir.glob("*/libapp.so")):
            _add("flutter_so", so)
    _add("flutter_so", root / "Frameworks" / "App.framework" / "App")
    for kblob in (
        root / "assets" / "flutter_assets" / "kernel_blob.bin",
        root / "Frameworks" / "App.framework" / "flutter_assets" / "kernel_blob.bin",
        root / "flutter_assets" / "kernel_blob.bin",
    ):
        _add("flutter_blob", kblob)
    if lib_dir.is_dir() and not lib_dir.is_symlink():
        for so in sorted(lib_dir.glob("*/libflutter.so")):
            _add("flutter_so", so)
    _add("flutter_so", root / "Frameworks" / "Flutter.framework" / "Flutter")

    # Unity IL2CPP metadata & engine libs
    for um in (
        root / "assets" / "bin" / "Data" / "Managed" / "Metadata" / "global-metadata.dat",
        root / "Data" / "Managed" / "Metadata" / "global-metadata.dat",
        root / "Assets" / "bin" / "Data" / "Managed" / "Metadata" / "global-metadata.dat",
    ):
        _add("unity_meta", um)
    for so in sorted(lib_dir.glob("*/libil2cpp.so")) if lib_dir.is_dir() and not lib_dir.is_symlink() else []:
        _add("unity_so", so)
    _add("unity_so", root / "Frameworks" / "UnityFramework.framework" / "UnityFramework")

    # Xamarin/.NET MAUI assemblies & XABA blobs: prioritize XABA blobs and non-BCL app assemblies
    # before framework BCL DLLs so BCL libraries cannot starve user assemblies.
    # Blob-named files need format corroboration (XABA/XALZ magic, a sibling
    # assemblies.manifest) or the manifest fingerprint; an "assemblies/"
    # directory is itself the MAUI layout marker for the DLLs it contains.
    for blob_dir in (root, root / "assemblies", root / "Assemblies", root / "assets", root / "assets" / "assemblies"):
        if blob_dir.is_dir() and not blob_dir.is_symlink():
            for blob_cand in sorted(blob_dir.glob("assemblies*.blob")):
                head, _, _ = _read_bounded(blob_cand, 512)
                if (
                    fw_name == "xamarin"
                    or inspect_xamarin_blob(head) is not None
                    or (blob_dir / "assemblies.manifest").is_file()
                ):
                    _add("xamarin_blob", blob_cand)

    dlls: list[Path] = []
    for dll_base in (root / "assemblies", root / "Assemblies", root / "assets" / "assemblies"):
        if dll_base.is_dir() and not dll_base.is_symlink():
            dlls.extend(_iter_bounded_files(dll_base, exts=(".dll",), max_depth=3, max_entries=2000))
    for root_dll in sorted(root.glob("*.dll"))[:512]:
        if not _is_safe_regular_file(root_dll, root):
            continue
        head, _, _ = _read_bounded(root_dll, 512)
        # A loose root-level DLL is only attributed to Xamarin when it carries
        # CLI metadata (PE header plus BSJB) or XALZ compression, or when the
        # manifest fingerprint already identified the runtime.
        if fw_name == "xamarin" or (
            (head[:2] == b"MZ" and b"BSJB" in head) or head.startswith(b"XALZ")
        ):
            dlls.append(root_dll)
    dlls = sorted(set(dlls))
    user_dlls = [d for d in dlls if not _is_xamarin_bcl(d)]
    bcl_dlls = [d for d in dlls if _is_xamarin_bcl(d)]
    for dll in user_dlls + bcl_dlls:
        _add("xamarin_dll", dll)
        if len(out) > 256:
            break

    # Cordova configuration & web assets (Android + iOS layouts; config.xml prioritized before web files)
    # A widget-rooted config.xml, a bundled cordova.js/cordova_plugins.js, or
    # the manifest fingerprint corroborates the www/ tree; an unrelated
    # assets/www directory is not scanned under Cordova rules.
    cordova_cfg_found = False
    for cordova_cfg in (root / "res" / "xml" / "config.xml", root / "config.xml"):
        if _is_cordova_config_xml(cordova_cfg, root):
            cordova_cfg_found = True
            _add("cordova_config", cordova_cfg)
    for www_dir in (root / "assets" / "www", root / "www"):
        if www_dir.is_dir() and not www_dir.is_symlink():
            if not (
                cordova_cfg_found
                or fw_name == "cordova"
                or any((www_dir / shim).is_file() for shim in ("cordova.js", "cordova_plugins.js"))
            ):
                continue
            for p in _iter_bounded_web_assets(www_dir, root=root):
                _add("cordova_web", p)

    # Capacitor configuration & web assets (Android + iOS layouts; capacitor.config.json before web files)
    # The config file name is itself the Capacitor marker; the web tree needs
    # the config to parse as a JSON object (or the fingerprint) so an
    # unrelated assets/public directory is not scanned under Capacitor rules.
    capacitor_cfg_ok = False
    for cap_cfg in (root / "assets" / "capacitor.config.json", root / "capacitor.config.json"):
        if not _is_safe_regular_file(cap_cfg, root):
            continue
        _add("capacitor_config", cap_cfg)
        if not capacitor_cfg_ok:
            blob, _, _ = _read_bounded(cap_cfg, XPLAT_CONFIG_MAX_BYTES)
            try:
                capacitor_cfg_ok = isinstance(json.loads(blob.decode("utf-8", errors="replace")), dict)
            except ValueError:
                capacitor_cfg_ok = False
    for public_dir in (root / "assets" / "public", root / "public"):
        if public_dir.is_dir() and not public_dir.is_symlink():
            if not (capacitor_cfg_ok or fw_name == "capacitor"):
                continue
            for p in _iter_bounded_web_assets(public_dir, root=root):
                _add("capacitor_web", p)

    return out


def _dotnet_semantic_findings(
    result: Any,
    *,
    rel_path: str,
    cap_locs: int,
) -> list[RM.Finding]:
    """Convert evidence-backed IL signals into ``potential`` XPLAT findings.

    Every finding carries an ``il_provenance`` block (extractor, assembly,
    declaring type, method, IL offset, metadata token) so the claim is tied to
    recovered instructions, and stays at ``potential`` confidence: managed IL
    recovery is a static heuristic, never a confirmed exploit proof.
    """
    out: list[RM.Finding] = []
    for sig in result.signals or []:
        kind = str(sig.get("kind") or "")
        type_name = str(sig.get("type") or "")
        method_name = str(sig.get("method") or "")
        member = str(sig.get("member") or "")
        il_off = int(sig.get("il_offset") or 0)
        provenance: dict[str, Any] = {
            "extractor": "dotnet-il",
            "assembly": rel_path,
            "module": result.module_name,
            "metadata_version": result.metadata_version,
            "type": type_name,
            "method": method_name,
            "il_offset": il_off,
            "method_rva": int(sig.get("method_rva") or 0),
            "member": member,
            "token": f"0x{int(sig.get('token') or 0):08x}",
        }
        if kind == "tls_validation_bypass":
            cb_name = str(sig.get("callback_method_name") or "")
            cb_type = str(sig.get("callback_type") or "")
            provenance.update({
                "always_accepts": True,
                "callback_method": f"{cb_type}.{cb_name}" if cb_type else cb_name,
                "callback_method_rva": int(sig.get("callback_rva") or 0),
                "callback_il_offset": int(sig.get("callback_il_offset") or 0),
            })
            out.append(_mk_xplat(
                "XPLAT-XAMARIN-TLS-BYPASS",
                "potential",
                (
                    f"trust-all certificate validation callback in {type_name}::{method_name} "
                    f"at IL_0x{il_off:04x}: installs {member}; delegate body "
                    f"{cb_type}::{cb_name} is constant-true (ldc.i4.1; ret)"
                ),
                location=rel_path,
                extra={"il_provenance": provenance, "occurrences": 1},
            ))
        elif kind == "cleartext_network_call":
            url = str(sig.get("url") or "")
            url_off = int(sig.get("url_il_offset") or 0)
            provenance.update({
                "url": url,
                "url_il_offset": url_off,
                "is_constructor": bool(sig.get("is_constructor")),
            })
            out.append(_mk_xplat(
                "XPLAT-XAMARIN-CLEARTEXT-CALL",
                "potential",
                (
                    f"cleartext endpoint {url} loaded at IL_0x{url_off:04x} and used by "
                    f"{member} in {type_name}::{method_name} at IL_0x{il_off:04x}"
                ),
                location=rel_path,
                extra={
                    "il_provenance": provenance,
                    "occurrences": 1,
                    "urls": [url][:cap_locs],
                },
            ))
    return out


def scan_crossplatform(
    ap: Path | None,
    framework: dict | None = None,
    cfg: C.Config | dict | None = None,
    *,
    coverage: dict | None = None,
    deadline: C.StageDeadline | None = None,
) -> list[RM.Finding]:
    """Bounded offline extractor for React Native, Flutter, Unity, Xamarin/MAUI, Cordova, and Capacitor."""
    if not ap or not Path(ap).exists():
        return []
    root = Path(ap)
    artifacts = _collect_xplat_artifacts(root, framework)
    is_opaque_fw = bool(framework and framework.get("opaque"))
    if not artifacts and not is_opaque_fw:
        return []

    c = _effective_cfg(cfg)
    max_file_bytes, max_total_bytes, chunk_bytes, max_decomp, max_total_decomp = _xplat_caps(c)
    min_ent, min_len, _, _ = _get_secrets_config(c)
    cap_locs = _evidence_locations_cap(c)
    xplat_cfg = c.get("scan.crossplatform", {}) or {}
    dotnet_semantic_enabled = bool(xplat_cfg.get("dotnet_semantic", True)) if isinstance(xplat_cfg, dict) else True
    # Scan-wide aggregate budget for expanded XALZ output; shared by the XABA
    # store unpacker and every standalone XALZ assembly so thousands of
    # compressed entries cannot multiply the intended resource profile.
    decomp_budget = {"remaining": max_total_decomp, "total": 0, "truncated": 0}

    findings: list[RM.Finding] = []
    remaining_budget = max_total_bytes
    total_bytes = 0
    text_scanned_bytes = 0
    binary_strings_scanned_bytes = 0
    binary_string_bytes_extracted = 0
    opaque_bytes = 0
    skipped_cap_bytes = 0
    artifacts_scanned = 0
    flutter_meta_pos: int | None = None
    flutter_meta_location = ""
    flutter_total_bytes = 0
    flutter_markers: list[str] = []
    flutter_files: list[str] = []
    unity_meta_reported = False
    xamarin_reported = False
    xamarin_names: list[str] = []

    _web_cfg_kinds = frozenset({"cordova_config", "capacitor_config", "cordova_web", "capacitor_web"})
    sized_artifacts: list[tuple[str, str, Path, int]] = []
    web_cfg_total_bytes = 0
    for kind, rel, path in artifacts:
        try:
            f_size = path.stat().st_size
        except OSError:
            continue
        sized_artifacts.append((kind, rel, path, f_size))
        if kind in _web_cfg_kinds:
            web_cfg_total_bytes += f_size
    web_bytes_pending = web_cfg_total_bytes
    web_reserve_cap = max_total_bytes // 4 if web_cfg_total_bytes else 0
    reserved_web_budget = min(web_bytes_pending, web_reserve_cap) if web_bytes_pending else 0

    def _release_web_budget(k: str, f_sz: int, scanned_b: int) -> None:
        nonlocal web_bytes_pending, web_reserve_cap, reserved_web_budget
        if k not in _web_cfg_kinds:
            return
        web_bytes_pending = max(0, web_bytes_pending - f_sz)
        web_reserve_cap = max(0, web_reserve_cap - max(0, scanned_b))
        reserved_web_budget = min(web_bytes_pending, web_reserve_cap)

    # Obtained early so the artifact loop can record a deadline interruption
    # into the same coverage sink the summary block below finalizes.
    cov_sink = _cov_sink(coverage)

    by_kind: dict[str, dict[str, int]] = {}

    def _kind_bucket(k: str) -> dict[str, int]:
        return by_kind.setdefault(
            k,
            {
                "artifacts_found": 0,
                "artifacts_scanned": 0,
                "total_bytes": 0,
                "text_scanned_bytes": 0,
                "binary_strings_scanned_bytes": 0,
                "binary_string_bytes_extracted": 0,
                "opaque_bytes": 0,
                "skipped_cap_bytes": 0,
            },
        )

    def _record_text(k: str, f_sz: int, scanned_b: int) -> None:
        nonlocal remaining_budget, text_scanned_bytes, skipped_cap_bytes
        remaining_budget -= scanned_b
        text_scanned_bytes += scanned_b
        skip = max(0, f_sz - scanned_b)
        skipped_cap_bytes += skip
        kb = _kind_bucket(k)
        kb["text_scanned_bytes"] += scanned_b
        kb["skipped_cap_bytes"] += skip
        _release_web_budget(k, f_sz, scanned_b)

    def _record_binary(k: str, f_sz: int, scanned_b: int, extracted_b: int, skip_b: int | None = None) -> None:
        nonlocal remaining_budget, binary_strings_scanned_bytes, binary_string_bytes_extracted, opaque_bytes, skipped_cap_bytes
        remaining_budget = max(0, remaining_budget - scanned_b)
        binary_strings_scanned_bytes += scanned_b
        ext = min(scanned_b, max(0, extracted_b))
        skip = max(0, f_sz - scanned_b) if skip_b is None else max(0, skip_b)
        opq = max(0, f_sz - skip - ext)
        binary_string_bytes_extracted += ext
        opaque_bytes += opq
        skipped_cap_bytes += skip
        kb = _kind_bucket(k)
        kb["binary_strings_scanned_bytes"] += scanned_b
        kb["binary_string_bytes_extracted"] += ext
        kb["opaque_bytes"] += opq
        kb["skipped_cap_bytes"] += skip
        _release_web_budget(k, f_sz, scanned_b)

    deadline_interrupted = False
    # Managed IL semantic recovery (optional, bounded): per-assembly coverage
    # records stay capped so a store with thousands of assemblies cannot bloat
    # the coverage document; aggregates always count every considered assembly.
    semantic_records: list[dict[str, Any]] = []
    semantic_records_truncated = 0
    semantic_states: dict[str, int] = {}
    semantic_totals = {
        "methods_recovered": 0,
        "calls_recovered": 0,
        "strings_recovered": 0,
        "signals": 0,
        "signals_truncated": 0,
        "tls_callbacks_unproven": 0,
    }
    semantic_truncated = False
    semantic_ok_kinds: set[str] = set()

    def _record_semantic(
        rel_path: str,
        cov_entry: dict[str, Any],
        *,
        kind: str = "",
    ) -> None:
        nonlocal semantic_records_truncated, semantic_truncated
        state = str(cov_entry.get("state") or "unknown")
        semantic_states[state] = semantic_states.get(state, 0) + 1
        if cov_entry.get("truncated"):
            semantic_truncated = True
        if state == "ok" and kind:
            semantic_ok_kinds.add(kind)
        for key in semantic_totals:
            semantic_totals[key] += int(cov_entry.get(key) or 0)
        if len(semantic_records) < 8:
            semantic_records.append({"artifact": rel_path, **cov_entry})
        else:
            semantic_records_truncated += 1

    def _run_dotnet_semantic(
        pe_blob: bytes,
        rel_path: str,
        dl: C.StageDeadline | None,
        *,
        kind: str = "xamarin_dll",
    ) -> list[RM.Finding]:
        """Optional bounded managed-IL recovery for one user assembly blob."""
        if not dotnet_semantic_enabled:
            return []
        result = XDI.extract_dotnet_semantics(pe_blob, url_validator=_valid_cleartext_url, deadline=dl)
        cov_entry = result.to_coverage()
        _record_semantic(rel_path, cov_entry, kind=kind)
        if result.state == "unsupported":
            C.warn(f"managed IL recovery unavailable for {rel_path}: {result.reason}")
        if result.state == "interrupted" and cov_sink is not None:
            # Mid-assembly deadline expiry must reach the stage-level
            # interruption contract even when this was the last artifact.
            cov_sink.setdefault("interrupted", (
                "stage deadline exceeded while scanning cross-platform artifacts "
                f"({artifacts_scanned}/{len(sized_artifacts)} scanned)"))
        return _dotnet_semantic_findings(result, rel_path=rel_path, cap_locs=cap_locs)

    for kind, rel, path, f_size in sized_artifacts:
        # Between-units cancellation: a spent stage deadline leaves the
        # remaining cross-platform artifacts unscanned and recorded as such.
        if deadline is not None and deadline.expired():
            deadline_interrupted = True
            if cov_sink is not None:
                cov_sink.setdefault("interrupted", (
                    "stage deadline exceeded while scanning cross-platform artifacts "
                    f"({artifacts_scanned}/{len(sized_artifacts)} scanned)"))
            break
        total_bytes += f_size
        kb = _kind_bucket(kind)
        kb["artifacts_found"] += 1
        kb["total_bytes"] += f_size

        if kind == "xamarin_dll" and _is_xamarin_bcl(path):
            # System/BCL assemblies stay un-read so they never consume the scan byte budget,
            # while their sizes remain accounted for in total_bytes and opaque_bytes.
            opaque_bytes += f_size
            kb["opaque_bytes"] += f_size
            xamarin_names.append(Path(rel).name)
            if not xamarin_reported:
                xamarin_reported = True
                findings.append(
                    _mk_xplat(
                        "XPLAT-XAMARIN-ASSEMBLIES",
                        "confirmed",
                        f"Xamarin/.NET assembly {rel} detected ({f_size} bytes; BCL strings skipped)",
                        location=rel,
                        extra={"bytes": f_size, "bcl_skipped": True},
                    )
                )
            continue

        avail_budget = remaining_budget if kind in _web_cfg_kinds else max(0, remaining_budget - reserved_web_budget)
        if avail_budget <= 0:
            skipped_cap_bytes += f_size
            kb["skipped_cap_bytes"] += f_size
            _release_web_budget(kind, f_size, 0)
            continue

        cap_for_file = min(max_file_bytes, avail_budget)
        head, _, _ = _read_bounded(path, 512)
        if not head and f_size > 0:
            opaque_bytes += f_size
            kb["opaque_bytes"] += f_size
            _release_web_budget(kind, f_size, 0)
            continue

        artifacts_scanned += 1
        kb["artifacts_scanned"] += 1

        if kind == "rn_bundle":
            hermes = inspect_hermes_header(head)
            if hermes is not None:
                bstats: dict[str, int] = {}
                bin_findings, scanned, _ = _stream_binary_scan(
                    path,
                    rel_path=rel,
                    max_bytes=cap_for_file,
                    chunk_bytes=chunk_bytes,
                    cleartext_rule="XPLAT-RN-CLEARTEXT",
                    secret_rule="XPLAT-RN-SECRET",
                    url_conf="potential",
                    min_ent=min_ent,
                    min_len=min_len,
                    cap_locs=cap_locs,
                    collect_asyncstorage=True,
                    stats_out=bstats,
                )
                _record_binary(kind, f_size, scanned, bstats.get("extracted_bytes", 0))
                extra_hermes = {"hermes_version": hermes["version"], "bytes": f_size}
                if "string_count" in hermes:
                    extra_hermes["string_count"] = hermes["string_count"]
                if "string_storage_size" in hermes:
                    extra_hermes["string_storage_size"] = hermes["string_storage_size"]
                findings.append(
                    _mk_xplat(
                        "XPLAT-RN-HERMES",
                        "confirmed",
                        (
                            f"Hermes bytecode v{hermes['version']} detected in {rel} "
                            f"({f_size} bytes; {scanned} bytes string-scanned)"
                        ),
                        location=rel,
                        extra=extra_hermes,
                    )
                )
                findings += bin_findings
            elif b"\x00" not in head:
                txt_findings, scanned = _stream_text_scan(
                    path,
                    rel_path=rel,
                    max_bytes=cap_for_file,
                    chunk_bytes=chunk_bytes,
                    cleartext_rule="XPLAT-RN-CLEARTEXT",
                    secret_rule="XPLAT-RN-SECRET",
                    storage_rule=None,
                    rn_asyncstorage=True,
                    min_ent=min_ent,
                    min_len=min_len,
                    cap_locs=cap_locs,
                )
                _record_text(kind, f_size, scanned)
                findings += txt_findings
            else:
                bstats = {}
                bin_findings, scanned, _ = _stream_binary_scan(
                    path,
                    rel_path=rel,
                    max_bytes=cap_for_file,
                    chunk_bytes=chunk_bytes,
                    cleartext_rule="XPLAT-RN-CLEARTEXT",
                    secret_rule="XPLAT-RN-SECRET",
                    url_conf="potential",
                    min_ent=min_ent,
                    min_len=min_len,
                    cap_locs=cap_locs,
                    stats_out=bstats,
                )
                _record_binary(kind, f_size, scanned, bstats.get("extracted_bytes", 0))
                findings += bin_findings

        elif kind in ("flutter_so", "flutter_blob"):
            bstats = {}
            bin_findings, scanned, boring_markers = _stream_binary_scan(
                path,
                rel_path=rel,
                max_bytes=cap_for_file,
                chunk_bytes=chunk_bytes,
                cleartext_rule="XPLAT-FLUTTER-CLEARTEXT",
                secret_rule="XPLAT-FLUTTER-SECRET",
                url_conf="likely" if kind == "flutter_blob" else "potential",
                min_ent=min_ent,
                min_len=min_len,
                cap_locs=cap_locs,
                collect_markers=_BORINGSSL_MARKERS,
                stats_out=bstats,
            )
            _record_binary(kind, f_size, scanned, bstats.get("extracted_bytes", 0))
            if rel not in flutter_files:
                flutter_files.append(rel)
            for bm in boring_markers:
                if bm not in flutter_markers:
                    flutter_markers.append(bm)
            flutter_total_bytes += f_size
            if flutter_meta_pos is None and (kind == "flutter_so" or boring_markers):
                flutter_meta_pos = len(findings)
                flutter_meta_location = rel
            findings += bin_findings

        elif kind in ("unity_meta", "unity_so"):
            il_meta = inspect_il2cpp_metadata(head) if kind == "unity_meta" else None
            bstats = {}
            bin_findings, scanned, _ = _stream_binary_scan(
                path,
                rel_path=rel,
                max_bytes=cap_for_file,
                chunk_bytes=chunk_bytes,
                cleartext_rule="XPLAT-UNITY-CLEARTEXT",
                secret_rule="XPLAT-UNITY-SECRET",
                url_conf="potential",
                min_ent=min_ent,
                min_len=min_len,
                cap_locs=cap_locs,
                stats_out=bstats,
            )
            tbl_bytes_read = 0
            tbl_ext_bytes = 0
            if il_meta is not None:
                tbl_budget = max(0, min(max_file_bytes, avail_budget - scanned))
                tbl_findings, tbl_bytes_read, tbl_ext_bytes = _scan_il2cpp_string_tables(
                    path,
                    rel_path=rel,
                    il_meta=il_meta,
                    file_size=f_size,
                    max_bytes=tbl_budget,
                    already_scanned_end=scanned,
                    min_ent=min_ent,
                    min_len=min_len,
                    cap_locs=cap_locs,
                )
                _merge_unity_table_findings(
                    bin_findings,
                    tbl_findings,
                    rel_path=rel,
                    cap_locs=cap_locs,
                )
            _record_binary(
                kind,
                f_size,
                min(f_size, scanned + tbl_bytes_read),
                bstats.get("extracted_bytes", 0) + tbl_ext_bytes,
            )
            if il_meta is not None and not unity_meta_reported:
                unity_meta_reported = True
                extra_unity = {"metadata_version": il_meta["version"], "bytes": f_size}
                if il_meta.get("string_table_size"):
                    extra_unity["string_table_size"] = il_meta["string_table_size"]
                findings.append(
                    _mk_xplat(
                        "XPLAT-UNITY-IL2CPP",
                        "confirmed",
                        (
                            f"Unity IL2CPP global-metadata.dat v{il_meta['version']} parsed at {rel} "
                            f"({f_size} bytes; IL2CPP native code remains opaque)"
                        ),
                        location=rel,
                        extra=extra_unity,
                    )
                )
            elif kind == "unity_so" and not unity_meta_reported:
                unity_meta_reported = True
                findings.append(
                    _mk_xplat(
                        "XPLAT-UNITY-IL2CPP",
                        "confirmed",
                        f"Unity IL2CPP native binary {rel} string-scanned ({f_size} bytes; binary logic opaque)",
                        location=rel,
                        extra={"bytes": f_size},
                    )
                )
            findings += bin_findings

        elif kind == "xamarin_blob":
            x_meta = inspect_xamarin_blob(head)
            xamarin_names.append(Path(rel).name)
            bstats = {}
            if x_meta and x_meta["magic"] == "XABA":
                blob_findings, scanned, blob_skipped = _scan_xaba_blob(
                    path,
                    rel_path=rel,
                    f_size=f_size,
                    max_file_bytes=max_file_bytes,
                    remaining_budget=avail_budget,
                    max_decomp=max_decomp,
                    chunk_bytes=chunk_bytes,
                    min_ent=min_ent,
                    min_len=min_len,
                    cap_locs=cap_locs,
                    stats_out=bstats,
                    decomp_budget=decomp_budget,
                    semantic_runner=(
                        (lambda blob, r, dl: _run_dotnet_semantic(blob, r, dl, kind="xamarin_blob"))
                        if dotnet_semantic_enabled else None
                    ),
                    deadline=deadline,
                )
                _record_binary(kind, f_size, scanned, bstats.get("extracted_bytes", 0), skip_b=blob_skipped)
                if any(f.rule_id == "XPLAT-XAMARIN-ASSEMBLIES" for f in blob_findings):
                    xamarin_reported = True
                findings += blob_findings
            else:
                bin_findings, scanned, _ = _stream_binary_scan(
                    path,
                    rel_path=rel,
                    max_bytes=cap_for_file,
                    chunk_bytes=chunk_bytes,
                    cleartext_rule="XPLAT-XAMARIN-CLEARTEXT",
                    secret_rule="XPLAT-XAMARIN-SECRET",
                    url_conf="potential",
                    min_ent=min_ent,
                    min_len=min_len,
                    cap_locs=cap_locs,
                    extract_utf16=True,
                    parse_dotnet_us=True,
                    max_decompressed_bytes=max_decomp,
                    stats_out=bstats,
                )
                _record_binary(kind, f_size, scanned, bstats.get("extracted_bytes", 0))
                if not xamarin_reported:
                    xamarin_reported = True
                    desc = f"Xamarin blob ({x_meta['magic']}) at {rel}" if x_meta else f"Xamarin blob at {rel}"
                    findings.append(
                        _mk_xplat(
                            "XPLAT-XAMARIN-ASSEMBLIES",
                            "confirmed",
                            f"{desc} inspected under bounded cap ({f_size} bytes)",
                            location=rel,
                            extra={"bytes": f_size, **({"blob": x_meta} if x_meta else {})},
                        )
                    )
                findings += bin_findings

        elif kind == "xamarin_dll":
            xamarin_names.append(Path(rel).name)
            if head.startswith(b"XALZ") and len(head) >= 12:
                raw_dll, _, truncated = _read_bounded(path, cap_for_file)
                scanned = len(raw_dll)
                xalz_err = False
                pe_blob = b""
                extracted_xalz = 0
                declared_len = struct.unpack_from("<II", head, 4)[1]
                if decomp_budget is not None and declared_len > decomp_budget["remaining"]:
                    # Aggregate expanded-output budget spent: record truncation
                    # instead of decompressing past the resource profile.
                    decomp_budget["truncated"] += 1
                    xamarin_reported = True
                    findings.append(
                        _mk_xplat(
                            "XPLAT-XAMARIN-ASSEMBLIES",
                            "confirmed",
                            f"Xamarin/.NET XALZ assembly {rel} detected but not decompressed: "
                            f"aggregate decompressed-output budget spent",
                            location=rel,
                            extra={"bytes": f_size, "xalz": True, "xalz_truncated_by_budget": True},
                        )
                    )
                else:
                    if not xamarin_reported:
                        xamarin_reported = True
                        findings.append(
                            _mk_xplat(
                                "XPLAT-XAMARIN-ASSEMBLIES",
                                "confirmed",
                                f"Xamarin/.NET XALZ assembly {rel} inspected under bounded cap ({f_size} bytes)",
                                location=rel,
                                extra={"bytes": f_size, "xalz": True},
                            )
                        )
                    if not truncated:
                        try:
                            pe_blob = decompress_xalz(raw_dll, max_out=max_decomp)
                            if decomp_budget is not None:
                                decomp_budget["total"] += len(pe_blob)
                                decomp_budget["remaining"] = max(0, decomp_budget["remaining"] - len(pe_blob))
                        except ValueError as exc:
                            C.warn(f"xamarin XALZ decompression skipped for {rel}: {exc}")
                            xalz_err = True
                    else:
                        xalz_err = True
                if pe_blob:
                    strs = _extract_pe_dotnet_strings(pe_blob)
                    extracted_xalz = sum(len(s.encode("utf-8", errors="replace")) for s in strs)
                    findings += _scan_binary_strings(
                        strs,
                        rel_path=rel,
                        cleartext_rule="XPLAT-XAMARIN-CLEARTEXT",
                        secret_rule="XPLAT-XAMARIN-SECRET",
                        url_conf="potential",
                        min_ent=min_ent,
                        min_len=min_len,
                        cap_locs=cap_locs,
                    )
                    findings += _run_dotnet_semantic(pe_blob, rel, deadline, kind=kind)
                _record_binary(kind, f_size, scanned, extracted_xalz)
                if xalz_err:
                    for f in findings:
                        if f.rule_id == "XPLAT-XAMARIN-ASSEMBLIES" and f.location == rel:
                            f.extra["xalz_decompression_error"] = True
            else:
                bstats = {}
                bin_findings, scanned, _ = _stream_binary_scan(
                    path,
                    rel_path=rel,
                    max_bytes=cap_for_file,
                    chunk_bytes=chunk_bytes,
                    cleartext_rule="XPLAT-XAMARIN-CLEARTEXT",
                    secret_rule="XPLAT-XAMARIN-SECRET",
                    url_conf="potential",
                    min_ent=min_ent,
                    min_len=min_len,
                    cap_locs=cap_locs,
                    extract_utf16=True,
                    parse_dotnet_us=True,
                    max_decompressed_bytes=max_decomp,
                    stats_out=bstats,
                )
                if dotnet_semantic_enabled:
                    asm_blob, _, asm_truncated = _read_bounded(path, cap_for_file)
                    if asm_truncated:
                        C.warn(
                            f"managed IL recovery skipped for {rel}: assembly "
                            f"exceeded the {cap_for_file}-byte cap"
                        )
                        _record_semantic(
                            rel,
                            {
                                "state": "truncated",
                                "reason": (
                                    f"assembly exceeded the {cap_for_file}-byte scan cap; "
                                    "managed IL recovery skipped"
                                ),
                                "truncated": True,
                            },
                            kind=kind,
                        )
                    elif asm_blob:
                        bin_findings += _run_dotnet_semantic(asm_blob, rel, deadline, kind=kind)
                _record_binary(kind, f_size, scanned, bstats.get("extracted_bytes", 0))
                if not xamarin_reported:
                    xamarin_reported = True
                    findings.append(
                        _mk_xplat(
                            "XPLAT-XAMARIN-ASSEMBLIES",
                            "confirmed",
                            f"Xamarin/.NET assembly {rel} inspected under bounded cap ({f_size} bytes)",
                            location=rel,
                            extra={"bytes": f_size},
                        )
                    )
                findings += bin_findings

        elif kind == "cordova_config":
            cfg_findings, scanned = _analyze_cordova_config(
                path,
                rel_path=rel,
                max_bytes=cap_for_file,
                min_ent=min_ent,
                min_len=min_len,
                cap_locs=cap_locs,
            )
            _record_text(kind, f_size, scanned)
            findings += cfg_findings

        elif kind == "capacitor_config":
            cfg_findings, scanned = _analyze_capacitor_config(
                path,
                rel_path=rel,
                max_bytes=cap_for_file,
                min_ent=min_ent,
                min_len=min_len,
                cap_locs=cap_locs,
            )
            _record_text(kind, f_size, scanned)
            findings += cfg_findings

        elif kind in ("cordova_web", "capacitor_web"):
            is_cap = kind == "capacitor_web"
            c_rule = "XPLAT-CAPACITOR-CLEARTEXT" if is_cap else "XPLAT-CORDOVA-CLEARTEXT"
            s_rule = "XPLAT-CAPACITOR-SECRET" if is_cap else "XPLAT-CORDOVA-SECRET"
            st_rule = "XPLAT-CAPACITOR-STORAGE" if is_cap else "XPLAT-CORDOVA-STORAGE"
            if b"\x00" not in head:
                web_findings, scanned = _stream_text_scan(
                    path,
                    rel_path=rel,
                    max_bytes=cap_for_file,
                    chunk_bytes=chunk_bytes,
                    cleartext_rule=c_rule,
                    secret_rule=s_rule,
                    storage_rule=st_rule,
                    rn_asyncstorage=False,
                    min_ent=min_ent,
                    min_len=min_len,
                    cap_locs=cap_locs,
                )
                _record_text(kind, f_size, scanned)
                findings += web_findings
            else:
                bstats = {}
                bin_findings, scanned, _ = _stream_binary_scan(
                    path,
                    rel_path=rel,
                    max_bytes=cap_for_file,
                    chunk_bytes=chunk_bytes,
                    cleartext_rule=c_rule,
                    secret_rule=s_rule,
                    url_conf="potential",
                    min_ent=min_ent,
                    min_len=min_len,
                    cap_locs=cap_locs,
                    stats_out=bstats,
                )
                _record_binary(kind, f_size, scanned, bstats.get("extracted_bytes", 0))
                findings += bin_findings

    if flutter_meta_pos is not None:
        note_markers = ", ".join(flutter_markers) if flutter_markers else "Dart/Flutter binary"
        art_word = "artifact" if len(flutter_files) == 1 else "artifacts"
        flutter_meta = _mk_xplat(
            "XPLAT-FLUTTER-METADATA",
            "confirmed",
            (
                f"Flutter {art_word} {', '.join(flutter_files)} inspected ({flutter_total_bytes} bytes; "
                f"markers: {note_markers}; Dart snapshot logic remains opaque to Java AST rules)"
            ),
            location=flutter_meta_location,
            extra={
                "markers": list(flutter_markers),
                "artifacts": list(flutter_files),
                "bytes": flutter_total_bytes,
            },
        )
        findings.insert(flutter_meta_pos, flutter_meta)

    scanned_total = text_scanned_bytes + binary_strings_scanned_bytes
    extracted_total = text_scanned_bytes + binary_string_bytes_extracted
    cov = _cov_sink(coverage)
    if cov is not None and (artifacts or is_opaque_fw):
        fw_name = str((framework or {}).get("name") or "cross-platform")
        cov["crossplatform_scan"] = {
            "framework": fw_name,
            "artifacts_found": len(artifacts),
            "artifacts_scanned": artifacts_scanned,
            "total_bytes": total_bytes,
            "scanned_bytes": scanned_total,
            "extracted_bytes": extracted_total,
            "text_scanned_bytes": text_scanned_bytes,
            "binary_strings_scanned_bytes": binary_strings_scanned_bytes,
            "binary_string_bytes_extracted": binary_string_bytes_extracted,
            "opaque_bytes": opaque_bytes,
            "skipped_cap_bytes": skipped_cap_bytes,
            "max_file_bytes": max_file_bytes,
            "max_total_bytes": max_total_bytes,
            "chunk_bytes": chunk_bytes,
            "by_kind": by_kind,
            "interrupted_deadline": deadline_interrupted,
        }
        # Depth is published for artifact kinds that were actually scanned;
        # found-but-unscanned kinds (budget/deadline skips) claim nothing.
        # ``il-methods`` is claimed for a kind only when managed IL recovery
        # actually succeeded there; otherwise the kind stays at its string-level.
        scanned_kinds = sorted(k for k, bucket in by_kind.items() if bucket.get("artifacts_scanned"))
        kind_depths = {
            k: ("il-methods" if k in semantic_ok_kinds else _XPLAT_DEPTH_BY_KIND[k])
            for k in scanned_kinds
        }
        depths_scanned = sorted(
            set(kind_depths.values()),
            key=_XPLAT_DEPTH_ORDER.index,
        )
        cov["crossplatform_scan"]["decompressed_bytes"] = decomp_budget["total"]
        cov["crossplatform_scan"]["decompression_truncated"] = bool(decomp_budget["truncated"])
        cov["crossplatform_scan"]["extraction_depth"] = {
            "max": depths_scanned[-1] if depths_scanned else "fingerprint",
            "by_kind": kind_depths,
            "control_data_flow": "not_performed",
            "vocabulary": list(_XPLAT_DEPTH_ORDER),
        }
        if dotnet_semantic_enabled and (semantic_states or semantic_ok_kinds):
            cov["crossplatform_scan"]["semantic_recovery"] = {
                "enabled": True,
                "extractors": ["dotnet-il"],
                "assemblies_considered": sum(semantic_states.values()),
                "states": dict(sorted(semantic_states.items())),
                "records_truncated": semantic_records_truncated,
                "assemblies": semantic_records,
                "truncated": semantic_truncated,
                **semantic_totals,
            }
        elif not dotnet_semantic_enabled and any(k in by_kind for k in _XPLAT_SEMANTIC_DEPTH_KINDS):
            cov["crossplatform_scan"]["semantic_recovery"] = {
                "enabled": False,
                "extractors": [],
                "assemblies_considered": 0,
                "states": {},
                "records_truncated": 0,
                "assemblies": [],
                "truncated": False,
                **{k: 0 for k in semantic_totals},
            }
        if decomp_budget["truncated"]:
            cov.setdefault("notes", []).append(
                f"cross-platform XALZ aggregate decompression truncated: "
                f"{decomp_budget['truncated']} entr(y/ies) skipped at the "
                f"{max_total_decomp}-byte expanded-output cap"
            )
        if semantic_states:
            state_summary = ", ".join(f"{k}={v}" for k, v in sorted(semantic_states.items()))
            cov.setdefault("notes", []).append(
                f"managed IL recovery ({fw_name}): {sum(semantic_states.values())} assembly(a/s) "
                f"[{state_summary}], methods={semantic_totals['methods_recovered']}, "
                f"calls={semantic_totals['calls_recovered']}, signals={semantic_totals['signals']}"
                + (", truncated" if semantic_truncated else "")
            )
        unsupported_records = [r for r in semantic_records if r.get("state") == "unsupported"]
        for rec in unsupported_records[:3]:
            cov.setdefault("notes", []).append(
                f"managed IL recovery unavailable for {rec.get('artifact')}: {rec.get('reason')}"
            )
        if semantic_records_truncated:
            cov.setdefault("notes", []).append(
                f"managed IL recovery coverage records truncated: "
                f"{semantic_records_truncated} more assembly(a/s) not listed"
            )
        if not dotnet_semantic_enabled and any(k in by_kind for k in _XPLAT_SEMANTIC_DEPTH_KINDS):
            cov.setdefault("notes", []).append(
                "managed IL recovery disabled by scan.crossplatform.dotnet_semantic=false; "
                "managed assemblies stay at string-level extraction depth"
            )
        if deadline_interrupted:
            cov.setdefault("notes", []).append(
                f"cross-platform scan stopped early: {cov.get('interrupted')}"
            )
        cov.setdefault("notes", []).append(
            f"cross-platform assets ({fw_name}): {artifacts_scanned}/{len(artifacts)} artifact(s), "
            f"text={text_scanned_bytes}B, binary_strings={binary_strings_scanned_bytes}B "
            f"(extracted={binary_string_bytes_extracted}B), opaque={opaque_bytes}B, "
            f"cap_skipped={skipped_cap_bytes}B"
        )
    return findings
