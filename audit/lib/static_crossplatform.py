"""Bounded offline cross-platform asset & binary visibility extractors.

Complements ``static_manifest.detect_framework()`` (``MANIFEST-FRAMEWORK``) by
extracting concrete security signals and honest byte-level coverage accounting
from bundled React Native, Flutter, Unity IL2CPP, and Xamarin/.NET artifacts
without executing any APK-derived binaries or claiming full bytecode
decompilation.
"""
from __future__ import annotations

import os
import re
import struct
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import common as C
from . import rules_manifest as RM
from . import secrets

from .static_common import _cov_sink, _effective_cfg, _evidence_locations_cap, _get_secrets_config

XPLAT_MAX_FILE_BYTES = 16 * 1024 * 1024
XPLAT_MAX_TOTAL_BYTES = 32 * 1024 * 1024

_HERMES_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"
_IL2CPP_METADATA_MAGIC = b"\xaf\x1b\xb1\xfa"
_XAMARIN_BLOB_MAGICS = (b"XABA", b"XALZ")

_PRINTABLE_ASCII_RE = re.compile(rb"[\x20-\x7e]{6,512}")
_HTTP_URL_RE = re.compile(r"http://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,220}")
_JS_KV_SECRET_RE = re.compile(
    r"""(?i)\b([A-Za-z_][A-Za-z0-9_]{1,48}(?:key|secret|token|password|passwd|auth|credential|api_?key|access_?key)[A-Za-z0-9_]{0,24})\b\s*[:=]\s*['"]([^'"\n\\]{8,180})['"]"""
)
_JS_ASYNC_STORAGE_RE = re.compile(
    r"""AsyncStorage\.(?:setItem|multiSet|getItem)\s*\(\s*(?:\[\s*\[\s*)?['"]([^'"\n\\]{2,120})['"]"""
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
    r"(?i)(?:token|jwt|auth|session|secret|password|passwd|pin|credential|api[_-]?key|refresh|private)"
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
})

_BORINGSSL_MARKERS = (b"BoringSSL", b"boringssl", b"dart:io", b"Dart VM", b"flutter/")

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
            "assemblies.blob) were detected and inspected under a bounded size cap."
        ),
        "impact": (
            "C#/.NET IL assemblies contain application logic outside Java/Kotlin "
            "rules and may embed endpoints or credentials."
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
            "assembly strings."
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
            "user assembly strings."
        ),
        "impact": "Managed .NET assemblies can be decompiled directly to C# source.",
        "remediation": "Remove client-side secrets from managed assemblies and rotate exposed tokens.",
        "verify": "Confirm the credential literal is removed from packaged assemblies.",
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
    return out


def inspect_il2cpp_metadata(blob: bytes) -> dict[str, Any] | None:
    """Return Unity IL2CPP ``global-metadata.dat`` header metadata or ``None``."""
    if not blob or not blob.startswith(_IL2CPP_METADATA_MAGIC) or len(blob) < 8:
        return None
    version = struct.unpack_from("<i", blob, 4)[0]
    return {
        "magic": _IL2CPP_METADATA_MAGIC.hex(),
        "version": version,
    }


def inspect_xamarin_blob(blob: bytes) -> dict[str, Any] | None:
    """Return Xamarin ``assemblies.blob`` header info if a known magic matches."""
    if not blob or len(blob) < 8:
        return None
    for magic in _XAMARIN_BLOB_MAGICS:
        if blob.startswith(magic):
            entry_count = struct.unpack_from("<I", blob, 4)[0]
            return {"magic": magic.decode("ascii"), "header_word": entry_count}
    return None


def _xplat_caps(cfg: C.Config | dict | None) -> tuple[int, int]:
    c = _effective_cfg(cfg)
    raw = c.get("scan.crossplatform", {}) or {}
    if not isinstance(raw, dict):
        raw = {}
    max_file = max(4096, int(raw.get("max_file_bytes", XPLAT_MAX_FILE_BYTES) or XPLAT_MAX_FILE_BYTES))
    max_total = max(max_file, int(raw.get("max_total_bytes", XPLAT_MAX_TOTAL_BYTES) or XPLAT_MAX_TOTAL_BYTES))
    return max_file, max_total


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
    if parsed.scheme != "http":
        return False
    host = (parsed.hostname or "").lower().strip(".")
    if not host or len(host) < 3:
        return False
    if host in _BENIGN_HTTP_HOSTS or any(host.endswith("." + b) for b in _BENIGN_HTTP_HOSTS):
        return False
    if "." not in host:
        return False
    # Filter obvious placeholder/binary garbage strings like http://a.b or http://---
    labels = host.split(".")
    if any(not lbl or not re.match(r"^[a-z0-9-]+$", lbl) for lbl in labels):
        return False
    if (len(labels[-1]) < 2 or labels[-1].isdigit()) and len(labels) != 4:
        return False
    if len(labels) == 4 and labels[-1].isdigit():
        if not all(lbl.isdigit() and 0 <= int(lbl) <= 255 for lbl in labels):
            return False
    return True


def _extract_ascii_strings(blob: bytes) -> list[str]:
    return [m.group(0).decode("ascii", errors="replace") for m in _PRINTABLE_ASCII_RE.finditer(blob)]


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
) -> list[RM.Finding]:
    """Extract redacted secret matches and unique cleartext HTTP URLs from JS/asset text."""
    findings: list[RM.Finding] = []
    seen_urls: list[str] = []
    seen_secrets: set[tuple[str, str]] = set()
    lines = text.splitlines()

    for idx, line in enumerate(lines, 1):
        for m_url in _HTTP_URL_RE.finditer(line):
            raw_url = m_url.group(0).rstrip(".,;:'\")]}<>")
            if _valid_cleartext_url(raw_url) and raw_url not in seen_urls:
                seen_urls.append(raw_url)

        # Known token formats first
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
                findings.append(
                    _mk_xplat(
                        secret_rule,
                        conf,
                        f"{reason} in {rel_path}:{idx} ({C.redact(cand)})",
                        location=f"{rel_path}:{idx}",
                        severity=final_sev,
                        snippet=C.redact(line.strip()[:160]),
                        extra={"secret_kind": kind, "token_type": tok_kind},
                    )
                )

        # JS/config assignment secret heuristics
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
            findings.append(
                _mk_xplat(
                    secret_rule,
                    conf,
                    f"{reason} at {rel_path}:{idx}",
                    location=f"{rel_path}:{idx}",
                    severity=final_sev,
                    snippet=C.redact(f"{key} = [value redacted]"),
                    extra={"secret_kind": kind, "key_name": key},
                )
            )

    if seen_urls:
        locs = [f"{rel_path} ({u})" for u in seen_urls[:cap_locs]]
        findings.append(
            _mk_xplat(
                cleartext_rule,
                url_conf,
                f"{len(seen_urls)} cleartext HTTP URL(s): {', '.join(seen_urls[:4])}",
                location=rel_path,
                snippet=seen_urls[0],
                extra={
                    "occurrences": len(seen_urls),
                    "locations": locs,
                    "locations_truncated": len(seen_urls) > cap_locs,
                    "urls": seen_urls[:cap_locs],
                },
            )
        )
    return findings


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
    findings: list[RM.Finding] = []
    seen_urls: list[str] = []
    seen_tokens: set[str] = set()

    for s in strings:
        for m_url in _HTTP_URL_RE.finditer(s):
            raw_url = m_url.group(0).rstrip(".,;:'\")]}<>")
            if _valid_cleartext_url(raw_url) and raw_url not in seen_urls:
                seen_urls.append(raw_url)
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
                findings.append(
                    _mk_xplat(
                        secret_rule,
                        conf,
                        f"{reason} in {rel_path} ({C.redact(cand)})",
                        location=rel_path,
                        severity=final_sev,
                        snippet=C.redact(cand),
                        extra={"secret_kind": kind, "token_type": tok_kind},
                    )
                )

    if seen_urls:
        locs = [f"{rel_path} ({u})" for u in seen_urls[:cap_locs]]
        findings.append(
            _mk_xplat(
                cleartext_rule,
                url_conf,
                f"{len(seen_urls)} cleartext HTTP URL(s) in binary strings: {', '.join(seen_urls[:4])}",
                location=rel_path,
                snippet=seen_urls[0],
                extra={
                    "occurrences": len(seen_urls),
                    "locations": locs,
                    "locations_truncated": len(seen_urls) > cap_locs,
                    "urls": seen_urls[:cap_locs],
                },
            )
        )
    return findings


def _asyncstorage_findings(text: str, *, rel_path: str, cap_locs: int) -> list[RM.Finding]:
    keys: list[str] = []
    for m in _JS_ASYNC_STORAGE_RE.finditer(text):
        key_name = m.group(1).strip()
        if key_name and key_name not in keys:
            keys.append(key_name)
    if not keys:
        return []
    sensitive = [k for k in keys if _SENSITIVE_STORAGE_KEY_RE.search(k)]
    sev = "medium" if sensitive else "info"
    summary_keys = ", ".join(sensitive[:5] if sensitive else keys[:5])
    return [
        _mk_xplat(
            "XPLAT-RN-ASYNCSTORAGE",
            "likely",
            (
                f"{len(keys)} AsyncStorage key(s) referenced in {rel_path}"
                f"{f' (sensitive: {summary_keys})' if sensitive else f' ({summary_keys})'}"
            ),
            location=rel_path,
            severity=sev,
            extra={
                "keys": keys[:cap_locs],
                "sensitive_keys": sensitive[:cap_locs],
                "occurrences": len(keys),
            },
        )
    ]


def _is_xamarin_bcl(path: Path) -> bool:
    return path.name.lower().startswith(("system.", "microsoft.", "mono.", "mscorlib.", "netstandard."))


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


def _collect_xplat_artifacts(root: Path) -> list[tuple[str, str, Path]]:
    """Return deterministic ``(kind, rel_path, Path)`` entries for cross-platform assets."""
    out: list[tuple[str, str, Path]] = []
    seen_paths: set[Path] = set()

    def _add(kind: str, p: Path) -> None:
        if not p.is_file() or p.is_symlink() or p in seen_paths:
            return
        seen_paths.add(p)
        try:
            rel = str(p.relative_to(root))
        except ValueError:
            rel = p.name
        out.append((kind, rel, p))

    # React Native JS / Hermes bundles (bounded depth walk avoids adversarial dir bombs)
    for rel in ("assets/index.android.bundle", "assets/main.jsbundle"):
        _add("rn_bundle", root / rel)
    assets_dir = root / "assets"
    if assets_dir.is_dir():
        for p in _iter_bounded_files(assets_dir, exts=(".bundle", ".hbc")):
            _add("rn_bundle", p)

    # Flutter snapshots & assets (scan libflutter.so first so BoringSSL/engine metadata merges cleanly)
    lib_dir = root / "lib"
    for so in sorted(lib_dir.glob("*/libflutter.so")) + sorted(lib_dir.glob("*/libapp.so")) if lib_dir.is_dir() else []:
        _add("flutter_so", so)
    for kblob in (root / "assets" / "flutter_assets" / "kernel_blob.bin",):
        _add("flutter_blob", kblob)

    # Unity IL2CPP metadata & engine libs
    _add("unity_meta", root / "assets" / "bin" / "Data" / "Managed" / "Metadata" / "global-metadata.dat")
    for so in sorted(lib_dir.glob("*/libil2cpp.so")) if lib_dir.is_dir() else []:
        _add("unity_so", so)

    # Xamarin assemblies & blobs: prioritize non-BCL app assemblies before framework BCL DLLs
    # so BCL libraries cannot exhaust the 256-entry cap before user assemblies are added.
    _add("xamarin_blob", root / "assemblies" / "assemblies.blob")
    _add("xamarin_blob", root / "assets" / "assemblies.blob")
    dlls = sorted(root.glob("assemblies/*.dll")) + sorted(root.glob("assets/assemblies/*.dll"))
    user_dlls = [d for d in dlls if not _is_xamarin_bcl(d)]
    bcl_dlls = [d for d in dlls if _is_xamarin_bcl(d)]
    for dll in user_dlls + bcl_dlls:
        _add("xamarin_dll", dll)
        if len(out) > 256:
            break
    return out


def scan_crossplatform(
    ap: Path | None,
    framework: dict | None = None,
    cfg: C.Config | dict | None = None,
    *,
    coverage: dict | None = None,
) -> list[RM.Finding]:
    """Bounded offline extractor for React Native, Flutter, Unity IL2CPP, and Xamarin."""
    if not ap or not Path(ap).exists():
        return []
    root = Path(ap)
    artifacts = _collect_xplat_artifacts(root)
    is_opaque_fw = bool(framework and framework.get("opaque"))
    if not artifacts and not is_opaque_fw:
        return []

    c = _effective_cfg(cfg)
    max_file_bytes, max_total_bytes = _xplat_caps(c)
    min_ent, min_len, _, _ = _get_secrets_config(c)
    cap_locs = _evidence_locations_cap(c)

    findings: list[RM.Finding] = []
    remaining_budget = max_total_bytes
    total_bytes = 0
    text_scanned_bytes = 0
    binary_strings_scanned_bytes = 0
    opaque_bytes = 0
    skipped_cap_bytes = 0
    artifacts_scanned = 0
    flutter_meta_finding: RM.Finding | None = None
    flutter_markers: list[str] = []
    flutter_files: list[str] = []
    unity_meta_reported = False
    xamarin_reported = False
    xamarin_names: list[str] = []

    for kind, rel, path in artifacts:
        try:
            f_size = path.stat().st_size
        except OSError:
            continue
        total_bytes += f_size
        if kind == "xamarin_dll" and _is_xamarin_bcl(path):
            # System/BCL assemblies stay un-read so they never consume the scan byte budget,
            # while their sizes remain accounted for in total_bytes and opaque_bytes.
            opaque_bytes += f_size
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

        if remaining_budget <= 0:
            opaque_bytes += f_size
            skipped_cap_bytes += f_size
            continue

        cap_for_file = min(max_file_bytes, remaining_budget)
        blob, _, truncated = _read_bounded(path, cap_for_file)
        if not blob and f_size > 0:
            opaque_bytes += f_size
            continue

        artifacts_scanned += 1
        remaining_budget -= len(blob)
        if truncated or f_size > len(blob):
            skipped_cap_bytes += max(0, f_size - len(blob))

        if kind == "rn_bundle":
            hermes = inspect_hermes_header(blob)
            if hermes is not None:
                binary_strings_scanned_bytes += len(blob)
                opaque_bytes += f_size
                findings.append(
                    _mk_xplat(
                        "XPLAT-RN-HERMES",
                        "confirmed",
                        (
                            f"Hermes bytecode v{hermes['version']} detected in {rel} "
                            f"({f_size} bytes; {len(blob)} bytes string-scanned)"
                        ),
                        location=rel,
                        extra={"hermes_version": hermes["version"], "bytes": f_size},
                    )
                )
                strs = _extract_ascii_strings(blob)
                joined = "\n".join(strs)
                findings += _scan_binary_strings(
                    strs,
                    rel_path=rel,
                    cleartext_rule="XPLAT-RN-CLEARTEXT",
                    secret_rule="XPLAT-RN-SECRET",
                    url_conf="potential",
                    min_ent=min_ent,
                    min_len=min_len,
                    cap_locs=cap_locs,
                )
                findings += _asyncstorage_findings(joined, rel_path=rel, cap_locs=cap_locs)
            elif b"\x00" not in blob[:512]:
                text_scanned_bytes += len(blob)
                if f_size > len(blob):
                    opaque_bytes += f_size - len(blob)
                text = blob.decode("utf-8", errors="replace")
                findings += _scan_text_secrets_and_urls(
                    text,
                    rel_path=rel,
                    cleartext_rule="XPLAT-RN-CLEARTEXT",
                    secret_rule="XPLAT-RN-SECRET",
                    min_ent=min_ent,
                    min_len=min_len,
                    cap_locs=cap_locs,
                    url_conf="likely",
                )
                findings += _asyncstorage_findings(text, rel_path=rel, cap_locs=cap_locs)
            else:
                binary_strings_scanned_bytes += len(blob)
                opaque_bytes += f_size
                strs = _extract_ascii_strings(blob)
                findings += _scan_binary_strings(
                    strs,
                    rel_path=rel,
                    cleartext_rule="XPLAT-RN-CLEARTEXT",
                    secret_rule="XPLAT-RN-SECRET",
                    url_conf="potential",
                    min_ent=min_ent,
                    min_len=min_len,
                    cap_locs=cap_locs,
                )

        elif kind in ("flutter_so", "flutter_blob"):
            binary_strings_scanned_bytes += len(blob)
            opaque_bytes += f_size
            boring_markers = [
                m.decode("ascii", errors="replace")
                for m in _BORINGSSL_MARKERS
                if m in blob
            ]
            if rel not in flutter_files:
                flutter_files.append(rel)
            for bm in boring_markers:
                if bm not in flutter_markers:
                    flutter_markers.append(bm)
            if flutter_meta_finding is None and (kind == "flutter_so" or boring_markers):
                note_markers = ", ".join(flutter_markers) if flutter_markers else "Dart/Flutter binary"
                flutter_meta_finding = _mk_xplat(
                    "XPLAT-FLUTTER-METADATA",
                    "confirmed",
                    (
                        f"Flutter artifact {', '.join(flutter_files)} inspected ({f_size} bytes; markers: {note_markers}; "
                        f"Dart snapshot logic remains opaque to Java AST rules)"
                    ),
                    location=rel,
                    extra={"markers": list(flutter_markers), "artifacts": list(flutter_files), "bytes": f_size},
                )
                findings.append(flutter_meta_finding)
            elif flutter_meta_finding is not None:
                note_markers = ", ".join(flutter_markers) if flutter_markers else "Dart/Flutter binary"
                flutter_meta_finding.evidence = C.redact(
                    f"Flutter artifacts {', '.join(flutter_files)} inspected (markers: {note_markers}; "
                    f"Dart snapshot logic remains opaque to Java AST rules)"
                )
                flutter_meta_finding.extra["markers"] = list(flutter_markers)
                flutter_meta_finding.extra["artifacts"] = list(flutter_files)
                flutter_meta_finding.extra["bytes"] = int(flutter_meta_finding.extra.get("bytes", 0)) + f_size
            strs = _extract_ascii_strings(blob)
            findings += _scan_binary_strings(
                strs,
                rel_path=rel,
                cleartext_rule="XPLAT-FLUTTER-CLEARTEXT",
                secret_rule="XPLAT-FLUTTER-SECRET",
                url_conf="likely" if kind == "flutter_blob" else "potential",
                min_ent=min_ent,
                min_len=min_len,
                cap_locs=cap_locs,
            )

        elif kind in ("unity_meta", "unity_so"):
            binary_strings_scanned_bytes += len(blob)
            opaque_bytes += f_size
            il_meta = inspect_il2cpp_metadata(blob) if kind == "unity_meta" else None
            if il_meta is not None and not unity_meta_reported:
                unity_meta_reported = True
                findings.append(
                    _mk_xplat(
                        "XPLAT-UNITY-IL2CPP",
                        "confirmed",
                        (
                            f"Unity IL2CPP global-metadata.dat v{il_meta['version']} parsed at {rel} "
                            f"({f_size} bytes; IL2CPP native code remains opaque)"
                        ),
                        location=rel,
                        extra={"metadata_version": il_meta["version"], "bytes": f_size},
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
            strs = _extract_ascii_strings(blob)
            findings += _scan_binary_strings(
                strs,
                rel_path=rel,
                cleartext_rule="XPLAT-UNITY-CLEARTEXT",
                secret_rule="XPLAT-UNITY-SECRET",
                url_conf="potential",
                min_ent=min_ent,
                min_len=min_len,
                cap_locs=cap_locs,
            )

        elif kind in ("xamarin_blob", "xamarin_dll"):
            binary_strings_scanned_bytes += len(blob)
            opaque_bytes += f_size
            x_meta = inspect_xamarin_blob(blob) if kind == "xamarin_blob" else None
            xamarin_names.append(Path(rel).name)
            if not xamarin_reported and (x_meta or kind == "xamarin_dll"):
                xamarin_reported = True
                desc = (
                    f"Xamarin blob ({x_meta['magic']}) at {rel}"
                    if x_meta
                    else f"Xamarin/.NET assembly {rel}"
                )
                findings.append(
                    _mk_xplat(
                        "XPLAT-XAMARIN-ASSEMBLIES",
                        "confirmed",
                        f"{desc} inspected under bounded cap ({f_size} bytes)",
                        location=rel,
                        extra={"bytes": f_size, **({"blob": x_meta} if x_meta else {})},
                    )
                )
            base_low = Path(rel).name.lower()
            is_system_bcl = base_low.startswith(("system.", "microsoft.", "mono.", "mscorlib.", "netstandard."))
            if not is_system_bcl:
                strs = _extract_ascii_strings(blob)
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

    cov = _cov_sink(coverage)
    if cov is not None and (artifacts or is_opaque_fw):
        fw_name = str((framework or {}).get("name") or "cross-platform")
        cov["crossplatform_scan"] = {
            "framework": fw_name,
            "artifacts_found": len(artifacts),
            "artifacts_scanned": artifacts_scanned,
            "total_bytes": total_bytes,
            "text_scanned_bytes": text_scanned_bytes,
            "binary_strings_scanned_bytes": binary_strings_scanned_bytes,
            "opaque_bytes": opaque_bytes,
            "skipped_cap_bytes": skipped_cap_bytes,
            "max_file_bytes": max_file_bytes,
            "max_total_bytes": max_total_bytes,
        }
        cov.setdefault("notes", []).append(
            f"cross-platform assets ({fw_name}): {artifacts_scanned}/{len(artifacts)} artifact(s), "
            f"text={text_scanned_bytes}B, binary_strings={binary_strings_scanned_bytes}B, "
            f"opaque={opaque_bytes}B, cap_skipped={skipped_cap_bytes}B"
        )
    return findings
