"""Shared bounded readers, byte-budget helpers, and scanners for xplat extractors."""
from __future__ import annotations

import codecs
import ipaddress
import os
import re
from pathlib import Path
from typing import Any, Iterator, Protocol
from urllib.parse import urlparse

from .. import common as C
from .. import rules_manifest as RM
from .. import secrets
from ..static_common import _effective_cfg
from .rule_meta import CROSSPLATFORM_RULE_META


class _BsjbUsExtractor(Protocol):
    def __call__(
        self,
        path: Path,
        bsjb_file_offset: int,
        *,
        max_decompressed_bytes: int,
    ) -> list[str]: ...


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
    bsjb_us_extractor: _BsjbUsExtractor | None = None,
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
        if parse_dotnet_us and bsjb_us_extractor is not None and len(seen_bsjb_offsets) < 512:
            search_from = 0
            extra_us: list[str] = []
            while len(seen_bsjb_offsets) < 512:
                bsjb_idx = window.find(b"BSJB", search_from)
                if bsjb_idx < 0:
                    break
                search_from = bsjb_idx + 4
                abs_bsjb_off = win_off + bsjb_idx
                if abs_bsjb_off in seen_bsjb_offsets:
                    continue
                seen_bsjb_offsets.add(abs_bsjb_off)
                extra_us.extend(
                    bsjb_us_extractor(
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
