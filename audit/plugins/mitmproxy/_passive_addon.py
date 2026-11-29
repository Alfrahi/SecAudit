"""Standalone read-only passive observer addon for external ``mitmdump``.

Executed exclusively inside an isolated ``mitmdump -s _passive_addon.py``
subprocess; never imported into the SecAudit host or plugin Python process.

HARD POLICY: passive observation only. This addon never mutates requests,
responses, headers, bodies, or destinations, never replays flows, and never
writes raw cookie values, authorization headers, query values, or request body
credentials to disk.
"""
from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

_OUT_ENV = "SECAUDIT_MITMPROXY_OUT"
_MAX_PATH_LEN = 300
_MAX_ERR_LEN = 300
_MAX_BODY_INSPECT_BYTES = 65536
# Mirrored intentionally with audit/lib/mitmproxy_plugin.py (verified by tests)
# because this addon runs standalone inside external mitmdump without SecAudit imports.
_MAX_JSON_DEPTH = 3
_MAX_KEYS_PER_FLOW = 50

_SENSITIVE_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-session-token",
    "api-key",
    "x-csrf-token",
    "x-xsrf-token",
})

_SAFE_SECURITY_HEADERS = frozenset({
    "strict-transport-security",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
})

_SENSITIVE_KEY_RE = re.compile(
    r"^(?:(?:auth|access|id|refresh|session|oauth|bearer|api|client|private)[_-]?)?"
    r"(?:token|secret|password|passwd|pwd|apikey|api[_-]?key|jwt|session[_-]?id|"
    r"sid|credential|credentials|private[_-]?key)$",
    re.IGNORECASE,
)

_TOKEN_SCRUB_PATTERNS = (
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-+/=]{6,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(basic\s+)[A-Za-z0-9+/=]{6,}"), r"\1[REDACTED]"),
    (re.compile(r"([?&][^=&#\s]{1,64}=)[^&#\s]*"), r"\1[REDACTED]"),
    (re.compile(r"(gh[pousr]_|github_pat_|AKIA|ASIA|xox[baprs]-|AIza|sk-[A-Za-z0-9])[A-Za-z0-9_\-]{6,}"), "[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "[REDACTED]"),
)

_TLS_ERR_HINT_RE = re.compile(
    r"tls|ssl|cert|certificate|handshake|pinning|verify|alert|alpn|x509",
    re.IGNORECASE,
)


def _scrub(text: str, limit: int = _MAX_ERR_LEN) -> str:
    cleaned = str(text or "").replace("\r", " ").replace("\n", " ").strip()
    for pat, repl in _TOKEN_SCRUB_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    return cleaned[:limit]


def _parse_set_cookie(raw_header: str) -> dict[str, Any] | None:
    """Parse cookie name and security flags from Set-Cookie without keeping its value."""
    text = str(raw_header or "").strip()
    if not text:
        return None
    parts = [p.strip() for p in text.split(";") if p.strip()]
    if not parts or "=" not in parts[0]:
        return None
    name = parts[0].split("=", 1)[0].strip()
    if not name:
        return None
    secure = False
    httponly = False
    samesite = ""
    for attr in parts[1:]:
        low = attr.lower()
        if low == "secure":
            secure = True
        elif low == "httponly":
            httponly = True
        elif low.startswith("samesite="):
            samesite = low.split("=", 1)[1].strip()
    return {
        "name": _scrub(name, 128),
        "secure": secure,
        "httponly": httponly,
        "samesite": _scrub(samesite, 32),
    }


def _collect_sensitive_json_keys(obj: Any, out: list[str], depth: int = 0) -> None:
    if depth > _MAX_JSON_DEPTH or len(out) >= _MAX_KEYS_PER_FLOW:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k or "").strip()
            if ks and _SENSITIVE_KEY_RE.match(ks) and ks not in out:
                out.append(ks)
                if len(out) >= _MAX_KEYS_PER_FLOW:
                    return
            if isinstance(v, (dict, list)):
                _collect_sensitive_json_keys(v, out, depth + 1)
    elif isinstance(obj, list):
        for item in obj[:20]:
            if isinstance(item, (dict, list)):
                _collect_sensitive_json_keys(item, out, depth + 1)


def _extract_sensitive_body_keys(req: Any) -> list[str]:
    """Return sensitive field names (never values) from JSON/form request bodies."""
    headers = getattr(req, "headers", None)
    ctype = ""
    if headers is not None:
        try:
            ctype = str(headers.get("content-type", "") or "").lower()
        except Exception:
            ctype = ""
    raw_content = getattr(req, "raw_content", None)
    if raw_content is None:
        raw_content = getattr(req, "content", None)
    if not raw_content or not isinstance(raw_content, (bytes, bytearray)):
        return []
    if len(raw_content) > _MAX_BODY_INSPECT_BYTES:
        return []
    out: list[str] = []
    if "json" in ctype:
        try:
            parsed = json.loads(raw_content.decode("utf-8", errors="replace"))
            _collect_sensitive_json_keys(parsed, out)
        except Exception:
            return []
    elif "x-www-form-urlencoded" in ctype:
        try:
            qs = parse_qs(
                raw_content.decode("utf-8", errors="replace"),
                keep_blank_values=True,
                max_num_fields=100,
            )
            for k in qs:
                ks = str(k or "").strip()
                if ks and _SENSITIVE_KEY_RE.match(ks) and ks not in out:
                    out.append(ks)
                    if len(out) >= _MAX_KEYS_PER_FLOW:
                        break
        except Exception:
            return []
    return out


def _header_items(headers: Any) -> list[tuple[str, str]]:
    if headers is None:
        return []
    fields = getattr(headers, "fields", None)
    if fields is not None:
        items: list[tuple[str, str]] = []
        for k, v in fields:
            ks = k.decode("latin-1", errors="replace") if isinstance(k, (bytes, bytearray)) else str(k)
            vs = v.decode("latin-1", errors="replace") if isinstance(v, (bytes, bytearray)) else str(v)
            items.append((ks, vs))
        return items
    if hasattr(headers, "items"):
        try:
            return [(str(k), str(v)) for k, v in headers.items(multi=True)]
        except TypeError:
            return [(str(k), str(v)) for k, v in headers.items()]
    return []


def _extract_target_from_conn(flow: Any) -> tuple[str, str, int]:
    req = getattr(flow, "request", None)
    if req is not None:
        scheme = str(getattr(req, "scheme", "") or "").lower()
        host = str(getattr(req, "pretty_host", None) or getattr(req, "host", "") or "").strip()
        try:
            port = int(getattr(req, "port", 0) or (443 if scheme == "https" else 80))
        except (TypeError, ValueError):
            port = 443 if scheme == "https" else 80
        return scheme, host, port

    server_conn = getattr(flow, "server_conn", None)
    client_conn = getattr(flow, "client_conn", None)
    sni = str(getattr(server_conn, "sni", "") or "").strip() if server_conn else ""
    tls_ver = str(
        (getattr(server_conn, "tls_version", "") if server_conn else "")
        or (getattr(client_conn, "tls_version", "") if client_conn else "")
        or ""
    ).strip()
    addr = getattr(server_conn, "address", None) if server_conn else None
    host = sni or (str(addr[0]).strip() if isinstance(addr, (tuple, list)) and addr else "")
    port = 443
    if isinstance(addr, (tuple, list)) and len(addr) >= 2:
        try:
            port = int(addr[1])
        except (TypeError, ValueError):
            port = 443
    # When no HTTP request object exists (e.g. failed CONNECT / TLS handshake / reset),
    # infer TLS intent from SNI, negotiated TLS version, or default HTTPS port 443.
    inferred_scheme = "https" if (sni or tls_ver or port == 443) else ""
    return inferred_scheme, host, port


def extract_flow_record(flow: Any) -> dict[str, Any]:
    """Build a sanitized passive-observation summary dict from a mitmproxy flow."""
    req = getattr(flow, "request", None)
    resp = getattr(flow, "response", None)
    err = getattr(flow, "error", None)
    server_conn = getattr(flow, "server_conn", None)
    client_conn = getattr(flow, "client_conn", None)

    scheme, host, port = _extract_target_from_conn(flow)
    method = str(getattr(req, "method", "") or "").upper() if req else ""

    raw_path = str(getattr(req, "path", "/") or "/") if req else "/"
    # HTTP/2 or proxy-form requests may place an absolute-form URI in req.path.
    if "://" in raw_path:
        split = urlsplit(raw_path)
    else:
        split = urlsplit("http://local/" + raw_path.lstrip("/"))
    clean_path = _scrub(split.path or "/", _MAX_PATH_LEN)

    query_keys: list[str] = []
    if req is not None:
        # Prefer mitmproxy's parsed MultiDictView query when present; fall back to URI query.
        qobj = getattr(req, "query", None)
        if qobj is not None and hasattr(qobj, "keys"):
            for k in qobj.keys():
                ks = str(k or "").strip()
                if ks and ks not in query_keys:
                    query_keys.append(ks)
                    if len(query_keys) >= _MAX_KEYS_PER_FLOW:
                        break
        elif split.query:
            for k in parse_qs(split.query, keep_blank_values=True, max_num_fields=100):
                ks = str(k or "").strip()
                if ks and ks not in query_keys:
                    query_keys.append(ks)
                    if len(query_keys) >= _MAX_KEYS_PER_FLOW:
                        break

    req_sensitive_headers: list[str] = []
    if req is not None:
        for hk, _ in _header_items(getattr(req, "headers", None)):
            low = hk.strip().lower()
            if low in _SENSITIVE_HEADERS and low not in req_sensitive_headers:
                req_sensitive_headers.append(low)

    req_sensitive_body_keys = _extract_sensitive_body_keys(req) if req is not None else []

    tls_version = str(
        (getattr(server_conn, "tls_version", "") if server_conn else "")
        or (getattr(client_conn, "tls_version", "") if client_conn else "")
        or ""
    ).strip()

    status_code = None
    security_headers: dict[str, str] = {}
    cookies: list[dict[str, Any]] = []
    if resp is not None:
        try:
            raw_sc = getattr(resp, "status_code", None)
            if raw_sc is not None:
                status_code = int(raw_sc)
        except (TypeError, ValueError):
            status_code = None
        for hk, hv in _header_items(getattr(resp, "headers", None)):
            low = hk.strip().lower()
            if low in _SAFE_SECURITY_HEADERS and low not in security_headers:
                security_headers[low] = _scrub(hv, 256)
            elif low == "set-cookie":
                parsed_cookie = _parse_set_cookie(hv)
                if parsed_cookie is not None:
                    cookies.append(parsed_cookie)

    error_msg = ""
    if err is not None:
        raw_err = str(getattr(err, "msg", "") or err or "")
        error_msg = _scrub(raw_err, _MAX_ERR_LEN)
        if not scheme and _TLS_ERR_HINT_RE.search(error_msg):
            scheme = "https"

    return {
        "scheme": scheme or "http",
        "host": _scrub(host, 255).lower(),
        "port": port,
        "method": method,
        "path": clean_path or "/",
        "query_keys": query_keys,
        "status_code": status_code,
        "http_version": _scrub(str(getattr(req, "http_version", "") or ""), 32) if req else "",
        "tls_version": _scrub(tls_version, 32),
        "request_sensitive_headers": req_sensitive_headers,
        "request_sensitive_body_keys": req_sensitive_body_keys,
        "security_headers": security_headers,
        "cookies": cookies,
        "error": error_msg,
    }


class PassiveAuditAddon:
    """Strict passive observer that writes redacted JSONL flow summaries."""

    def __init__(self, out_path: str | Path | None = None) -> None:
        raw = str(out_path if out_path is not None else os.environ.get(_OUT_ENV, "")).strip()
        self.out_path = Path(raw) if raw else None
        self._lock = threading.Lock()
        self._fh = None
        if self.out_path is not None:
            self.out_path.parent.mkdir(parents=True, exist_ok=True)

    def _emit(self, flow: Any) -> None:
        if self.out_path is None:
            return
        record = extract_flow_record(flow)
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._lock:
            if self._fh is None or self._fh.closed:
                flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(self.out_path, flags, 0o600)
                self._fh = os.fdopen(fd, "a", encoding="utf-8")
            self._fh.write(line)
            self._fh.flush()

    def response(self, flow: Any) -> None:
        """Observe completed HTTP(S) exchanges without modification."""
        self._emit(flow)

    def error(self, flow: Any) -> None:
        """Observe TLS handshake or connection errors passively."""
        self._emit(flow)

    def done(self) -> None:
        """Close the JSONL output stream on shutdown."""
        with self._lock:
            if self._fh is not None and not self._fh.closed:
                try:
                    self._fh.flush()
                finally:
                    self._fh.close()


addons = [PassiveAuditAddon()]
