"""Optional passive mitmproxy HTTP(S) traffic analyzer plugin.

Supports two passive analysis paths without ever replacing OWASP ZAP
(``audit/lib/zap.py`` remains the pipeline's default passive proxy):

1. **Strictly offline capture inspection:** Parses existing ``.har`` or
   sanitized ``.jsonl``/``.json`` archives directly, or replays binary ``.mitm``
   capture files strictly offline via external subprocess
   ``mitmdump -q -n -r <capture> -s _passive_addon.py``.
2. **Analyst-mode live loopback observation:** When enabled and no offline
   capture file is present, binds ``mitmdump`` strictly to loopback
   (``127.0.0.1`` / ``::1``) in ``--mode regular`` using our bundled read-only
   observer addon (``_passive_addon.py``) and an isolated empty
   ``HOME``/``XDG_CONFIG_HOME`` (preventing user ``~/.mitmproxy/config.yaml``
   script/modifier injection), paired with an authorized local emulator or USB
   ADB device (serialized lock, restoring any prior device proxy in
   ``finally``).

HARD POLICY: request/response modification, active scanning, fuzzing, replay,
arbitrary user scripts, remote ADB hosts, non-loopback listeners, and
``--ssl-insecure`` are prohibited. Neither SecAudit nor the plugin runner ever
imports ``mitmproxy``; all ``mitmdump`` execution runs inside isolated child
processes and all observed metadata passes through ``common.redact()``.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import weakref
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from . import assessment_context as AC
from . import common as C
from . import device as D
from . import inventory as INV
from . import schema as SC
from . import zap as Z

PLUGIN_NAME = "mitmproxy"
ARTEFACT_NAME = "findings.mitmproxy.json"
PASSIVE_RECORD_REL = "dynamic/mitmproxy/mitmproxy_passive.json"
CONFIG_KEY = "analyzers.mitmproxy.enabled"

VALID_MODES = ("passive",)
DEFAULT_MODE = "passive"
DEFAULT_BINARY = "mitmdump"
DEFAULT_LISTEN_HOST = "127.0.0.1"
DEFAULT_LISTEN_PORT = 8081
DEFAULT_DURATION_SEC = 30
DEFAULT_TIMEOUT_SEC = 180
DEFAULT_MAX_FILE_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_FINDINGS = 500
DEFAULT_MAX_RECORDED_FLOWS = 1000
_KILL_WAIT_TIMEOUT = 5.0
_STARTUP_WAIT_MAX = 15.0
# Mirrored intentionally with audit/plugins/mitmproxy/_passive_addon.py
# (verified by tests) because the addon runs standalone under external mitmdump.
_MAX_JSON_DEPTH = 3
_MAX_KEYS_PER_FLOW = 50
_LIVE_CAPTURE_LOCK = threading.Lock()

_ALLOWLISTED_EXACT = frozenset({
    "localhost",
    "127.0.0.1",
    "::1",
    "10.0.2.2",
    "schemas.android.com",
    "www.w3.org",
    "schemas.xmlsoap.org",
})
_ALLOWLISTED_SUFFIXES = frozenset({".localhost"})

_CAPTURE_CANDIDATES = (
    "flows.mitm",
    "capture.mitm",
    "mitmproxy.mitm",
    "flows.har",
    "capture.har",
    "flows.jsonl",
    "mitmproxy_flows.jsonl",
    "flows.json",
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_URL_SCHEME_RE = re.compile(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*://|//)")
_LOCAL_SERIAL_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_VERSION_RE = re.compile(r"mitm(?:proxy|dump)?\s*[:/]?\s*v?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
_HSTS_MAX_AGE_RE = re.compile(r"\bmax-age\s*=\s*(-?\d+)\b", re.IGNORECASE)
_HEADER_SCRUB_PATTERNS = (
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-+/=]{6,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(basic\s+)[A-Za-z0-9+/=]{6,}"), r"\1[REDACTED]"),
    (re.compile(r"([?&][^=&#\s]{1,64}=)[^&#\s]*"), r"\1[REDACTED]"),
)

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

_SESSION_COOKIE_RE = re.compile(
    r"(?:sess|session|sid|jsessionid|phpsessid|auth|token|jwt|csrf|xsrf|"
    r"login|account|refresh|bearer)",
    re.IGNORECASE,
)

_DEPRECATED_TLS_TOKENS = frozenset({
    "sslv2",
    "sslv3",
    "ssl2",
    "ssl3",
    "tlsv1",
    "tlsv1.0",
    "tls1",
    "tls1.0",
    "tlsv1.1",
    "tls1.1",
})

_TLS_ERROR_HINT_RE = re.compile(
    r"tls|ssl|cert|certificate|handshake|pinning|verify|alert|alpn|x509",
    re.IGNORECASE,
)

_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "SystemRoot",
    "SystemDrive",
    "windir",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
)

_SENSITIVE_ENV_EXACT = frozenset({
    "MOBSF_API_KEY",
    "ZAP_API_KEY",
    "NVD_API_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
    "PYPI_TOKEN",
    "DOCKER_PASSWORD",
    "GOOGLE_API_KEY",
})

_SENSITIVE_ENV_SUBSTRINGS = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
)

_MITM_UNAVAILABLE_TOKENS = (
    "no such file or directory",
    "not found",
    "address already in use",
    "cannot assign requested address",
    "permission denied",
)


class MitmproxyStageError(C.StageUnavailable):
    """Structured error carrying the plugin contract outcome for mitmproxy."""

    def __init__(self, msg: str, *, outcome: str = "unavailable") -> None:
        super().__init__(msg)
        self.outcome = outcome


def _mitmproxy_cfg(cfg: C.Config | dict | None = None) -> dict[str, Any]:
    raw = C.as_config(cfg).get("analyzers", {}).get("mitmproxy", {})
    return raw if isinstance(raw, dict) else {}


def _positive_int(
    value: Any,
    default: int,
    *,
    minimum: int = 1,
    allow_zero: bool = False,
) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    if allow_zero and parsed == 0:
        return 0
    return parsed if parsed >= minimum else default


def is_enabled(cfg: C.Config | dict | None = None) -> bool:
    """Return True only when ``analyzers.mitmproxy.enabled`` is explicitly truthy."""
    val = _mitmproxy_cfg(cfg).get("enabled", False)
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


def configured_mode(cfg: C.Config | dict | None = None) -> str:
    """Normalize ``analyzers.mitmproxy.mode`` strictly onto ``passive``."""
    raw = str(_mitmproxy_cfg(cfg).get("mode", DEFAULT_MODE) or DEFAULT_MODE).strip().lower()
    if raw in ("", "passive", "observe", "read-only"):
        return DEFAULT_MODE
    C.warn(
        f"analyzers.mitmproxy.mode={raw!r} permits active actions; clamping to "
        f"'{DEFAULT_MODE}' because mitmproxy runs strictly passive-only"
    )
    return DEFAULT_MODE


def timeout_sec(cfg: C.Config | dict | None = None) -> int:
    """Resolve effective subprocess timeout budget for mitmproxy."""
    c = C.as_config(cfg)
    sec = _mitmproxy_cfg(c)
    raw = sec.get("timeout_sec")
    if raw is None or isinstance(raw, bool):
        raw = c.get("budgets", {}).get("mitmproxy", DEFAULT_TIMEOUT_SEC)
    return _positive_int(raw, DEFAULT_TIMEOUT_SEC, minimum=5)


def _is_sensitive_env_key(key: str) -> bool:
    up = key.strip().upper()
    if up in _SENSITIVE_ENV_EXACT:
        return True
    return any(tok in up for tok in _SENSITIVE_ENV_SUBSTRINGS)


def _subprocess_env(
    cfg: C.Config | dict | None = None,
    *,
    extra_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build an isolated child environment with host credentials removed."""
    c = C.as_config(cfg)
    inherit = C.config_bool(c, "plugins.inherit_env", False)
    if inherit:
        env = {k: v for k, v in os.environ.items() if not _is_sensitive_env_key(k)}
    else:
        env = {k: os.environ[k] for k in _ENV_ALLOWLIST if k in os.environ}
        env.setdefault("PATH", os.environ.get("PATH", ""))
    env["SECAUDIT_PLUGIN_ISOLATED"] = "1"
    if extra_env:
        env.update(extra_env)
    return env


def _passive_addon_path() -> Path:
    """Resolve and verify the repository's bundled read-only passive addon."""
    plugin_dir = (C.AUDIT / "plugins" / "mitmproxy").resolve()
    addon = plugin_dir / "_passive_addon.py"
    if not addon.exists():
        raise MitmproxyStageError(
            f"bundled mitmproxy passive addon missing: {addon}",
            outcome="unavailable",
        )
    if addon.is_symlink():
        raise MitmproxyStageError(
            f"bundled mitmproxy passive addon must not be a symlink: {addon}",
            outcome="error",
        )
    resolved = addon.resolve()
    try:
        resolved.relative_to(plugin_dir)
    except ValueError as exc:
        raise MitmproxyStageError(
            f"bundled mitmproxy passive addon escapes plugin dir: {addon}",
            outcome="error",
        ) from exc
    if not resolved.is_file():
        raise MitmproxyStageError(
            f"bundled mitmproxy passive addon is not a regular file: {addon}",
            outcome="unavailable",
        )
    return resolved


def mitmdump_bin(cfg: C.Config | dict | None = None) -> str:
    """Resolve and validate the external ``mitmdump`` binary path."""
    sec = _mitmproxy_cfg(cfg)
    raw = str(sec.get("binary") or sec.get("bin") or DEFAULT_BINARY).strip()
    if not raw:
        raw = DEFAULT_BINARY
    if _CONTROL_CHAR_RE.search(raw):
        raise MitmproxyStageError(
            f"invalid analyzers.mitmproxy.binary value: {raw!r}",
            outcome="error",
        )
    has_sep = (os.sep in raw) or (bool(os.altsep) and os.altsep in raw)
    if os.path.isabs(raw) or has_sep:
        raw_path = Path(raw)
        if not os.path.isabs(raw):
            if ".." in raw_path.parts:
                raise MitmproxyStageError(
                    f"invalid analyzers.mitmproxy.binary path traversal: {raw!r}",
                    outcome="error",
                )
            p = (C.ROOT / raw_path).resolve()
        else:
            p = raw_path
        if p.is_dir():
            raise MitmproxyStageError(
                f"analyzers.mitmproxy.binary points to a directory: {raw}",
                outcome="error",
            )
        if not p.is_file() or not os.access(p, os.X_OK):
            raise MitmproxyStageError(
                f"mitmdump binary not found or not executable: {raw}",
                outcome="unavailable",
            )
        return str(p)

    found = (
        C.which(raw)
        or C.analyzers_venv_bin(raw)
        or (
            str(Path(sys.executable).resolve().parent / raw)
            if (Path(sys.executable).resolve().parent / raw).is_file()
            else None
        )
    )
    if not found or not os.access(found, os.X_OK):
        raise MitmproxyStageError(
            f"mitmdump binary not found on PATH: {raw}",
            outcome="unavailable",
        )
    return found


def mitmdump_version(
    binary: str,
    cfg: C.Config | dict | None = None,
    *,
    timeout: float = 10.0,
) -> str:
    """Return external ``mitmdump --version`` string cleanly, or empty on failure."""
    try:
        # The banner is regex-parsed below (and masked there before use), so
        # the capture must stay byte-exact (masking opt-out).
        res = C.run_bounded(
            [binary, "--version"],
            timeout=timeout,
            env=_subprocess_env(cfg),
            max_output_bytes=64 * 1024,
            redact_output=False,
        )
    except Exception:
        return ""
    if res.timed_out or res.returncode != 0:
        return ""
    text = C.redact((res.stdout or "") + "\n" + (res.stderr or ""))
    m = _VERSION_RE.search(text)
    if m:
        return m.group(1)
    for line in text.splitlines():
        s = line.strip()
        if s:
            return s[:40]
    return ""


def _stream_reader(stream: Any, chunks: list[str], total_cap: int, truncated_flag: list[bool]) -> None:
    if stream is None:
        return
    collected = 0
    try:
        while True:
            piece = stream.read(8192)
            if not piece:
                break
            if isinstance(piece, (bytes, bytearray)):
                piece_str = piece.decode("utf-8", errors="replace")
            else:
                piece_str = str(piece)
            if collected >= total_cap:
                truncated_flag[0] = True
                continue
            remaining = total_cap - collected
            if len(piece_str) > remaining:
                chunks.append(piece_str[:remaining])
                collected += remaining
                truncated_flag[0] = True
            else:
                chunks.append(piece_str)
                collected += len(piece_str)
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


def _is_remote_url(raw: str) -> bool:
    return bool(_URL_SCHEME_RE.match(raw.strip()))


def _read_bounded_bytes(path: Path, max_bytes: int) -> bytes:
    """Safely read a regular non-symlink file up to ``max_bytes`` using O_NOFOLLOW."""
    if path.is_symlink():
        raise MitmproxyStageError(
            f"mitmproxy capture file must not be a symlink: {path.name}",
            outcome="error",
        )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise MitmproxyStageError(
            f"cannot open mitmproxy capture file {path.name}: {C.redact(str(exc))}",
            outcome="error",
        ) from exc
    try:
        st = os.fstat(fd)
        if st.st_size > max_bytes:
            raise MitmproxyStageError(
                f"mitmproxy capture file exceeds max_file_bytes ({st.st_size} > {max_bytes})",
                outcome="error",
            )
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except MitmproxyStageError:
        raise
    except OSError as exc:
        raise MitmproxyStageError(
            f"failed reading mitmproxy capture file {path.name}: {C.redact(str(exc))}",
            outcome="error",
        ) from exc
    if len(data) > max_bytes:
        raise MitmproxyStageError(
            f"mitmproxy capture file exceeds max_file_bytes ({max_bytes})",
            outcome="error",
        )
    return data


def _has_symlink_ancestor(path: Path, stop_at: Path | None = None) -> bool:
    cur = path
    while True:
        if cur.is_symlink():
            return True
        if stop_at is not None and cur == stop_at:
            return False
        parent = cur.parent
        if parent == cur:
            return False
        cur = parent


def resolve_capture_file(
    workdir: Path,
    cfg: C.Config | dict | None = None,
) -> Path | None:
    """Resolve an explicitly configured or workdir-resident offline capture file."""
    sec = _mitmproxy_cfg(cfg)
    max_file_bytes = _positive_int(sec.get("max_file_bytes"), DEFAULT_MAX_FILE_BYTES, minimum=1024)
    raw = str(sec.get("capture_file") or "").strip()
    if raw:
        if _CONTROL_CHAR_RE.search(raw):
            raise MitmproxyStageError(
                "invalid analyzers.mitmproxy.capture_file value",
                outcome="error",
            )
        if _is_remote_url(raw):
            raise MitmproxyStageError(
                f"remote URLs are disallowed for analyzers.mitmproxy.capture_file: {C.redact(raw)}",
                outcome="error",
            )
        cand = Path(raw)
        if not cand.is_absolute():
            if ".." in cand.parts:
                raise MitmproxyStageError(
                    f"invalid path traversal in analyzers.mitmproxy.capture_file: {raw}",
                    outcome="error",
                )
            wd_cand = workdir / cand
            cand = wd_cand if wd_cand.exists() or wd_cand.is_symlink() else (C.ROOT / cand)
        if cand.is_symlink() or _has_symlink_ancestor(cand):
            raise MitmproxyStageError(
                f"mitmproxy capture_file must not traverse or point to a symlink: {cand}",
                outcome="error",
            )
        if not cand.exists():
            raise MitmproxyStageError(
                f"mitmproxy capture_file not found: {cand}",
                outcome="unavailable",
            )
        if not cand.is_file():
            raise MitmproxyStageError(
                f"mitmproxy capture_file is not a regular file: {cand}",
                outcome="error",
            )
        if cand.stat().st_size > max_file_bytes:
            raise MitmproxyStageError(
                f"mitmproxy capture_file exceeds max_file_bytes ({max_file_bytes})",
                outcome="error",
            )
        return cand

    mitm_dir = workdir / "dynamic" / "mitmproxy"
    if not mitm_dir.is_dir() or mitm_dir.is_symlink():
        return None
    mitm_root = mitm_dir.resolve()
    for name in _CAPTURE_CANDIDATES:
        cand = mitm_dir / name
        if not cand.exists() or cand.is_symlink() or not cand.is_file():
            continue
        try:
            cand.resolve().relative_to(mitm_root)
        except ValueError:
            continue
        if cand.stat().st_size > max_file_bytes:
            raise MitmproxyStageError(
                f"mitmproxy capture file {name} exceeds max_file_bytes ({max_file_bytes})",
                outcome="error",
            )
        return cand
    return None


def _safe_url_port(sp: Any) -> int | None:
    try:
        return sp.port
    except ValueError:
        return None


def _scrub_header_value(value: Any, limit: int = 256) -> str:
    cleaned = str(value or "").replace("\r", " ").replace("\n", " ").strip()
    for pat, repl in _HEADER_SCRUB_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    return C.redact(cleaned)[:limit]


def _seq_or_empty(value: Any) -> list[Any] | tuple[Any, ...]:
    return value if isinstance(value, (list, tuple)) else ()


def sanitize_url(raw_url: str) -> str:
    """Return a scrubbed URL/path with userinfo, query values, fragments, and secrets removed."""
    raw = str(raw_url or "").strip()
    if not raw:
        return ""
    try:
        sp = urlsplit(raw)
    except ValueError:
        return C.redact(raw.split("?", 1)[0])
    scheme = (sp.scheme or "").lower()
    host = sp.hostname or ""
    netloc = ""
    if host:
        port_val = _safe_url_port(sp)
        port_part = f":{port_val}" if port_val else ""
        netloc = f"[{host}]{port_part}" if ":" in host else f"{host}{port_part}"
    path = sp.path or "/"
    qkeys: list[str] = []
    if sp.query:
        for k in parse_qs(sp.query, keep_blank_values=True, max_num_fields=100):
            ks = str(k or "").strip()
            if ks and ks not in qkeys:
                qkeys.append(ks)
    query_str = "&".join(f"{k}=[REDACTED]" for k in qkeys[:30])
    rebuilt = f"{scheme}://{netloc}{path}" if scheme and netloc else path
    if query_str:
        rebuilt += f"?{query_str}"
    return C.redact(rebuilt)


def parse_set_cookie_header(raw_header: str) -> dict[str, Any] | None:
    """Extract cookie name and attribute flags from Set-Cookie without retaining its value."""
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
        "name": C.redact(name)[:128],
        "secure": secure,
        "httponly": httponly,
        "samesite": C.redact(samesite)[:32],
    }


def _collect_sensitive_keys(obj: Any, out: list[str], depth: int = 0) -> None:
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
                _collect_sensitive_keys(v, out, depth + 1)
    elif isinstance(obj, list):
        for item in obj[:20]:
            if isinstance(item, (dict, list)):
                _collect_sensitive_keys(item, out, depth + 1)


def _extract_har_sensitive_body_keys(post_data: Any) -> list[str]:
    if not isinstance(post_data, dict):
        return []
    out: list[str] = []
    params = post_data.get("params")
    if isinstance(params, list):
        for p in params[:100]:
            if isinstance(p, dict):
                name = str(p.get("name") or "").strip()
                if name and _SENSITIVE_KEY_RE.match(name) and name not in out:
                    out.append(name)
    text = str(post_data.get("text") or "")
    mime = str(post_data.get("mimeType") or "").lower()
    if text and len(text) <= 65536:
        if "json" in mime or text.lstrip().startswith(("{", "[")):
            try:
                _collect_sensitive_keys(json.loads(text), out)
            except ValueError:
                pass
        elif "x-www-form-urlencoded" in mime:
            for k in parse_qs(text, keep_blank_values=True, max_num_fields=100):
                ks = str(k or "").strip()
                if ks and _SENSITIVE_KEY_RE.match(ks) and ks not in out:
                    out.append(ks)
    return out


def _normalize_flow_record(raw: dict[str, Any]) -> dict[str, Any]:
    """Sanitize and normalize one flow dict from JSONL/JSON."""
    scheme = str(raw.get("scheme") or "http").strip().lower()
    if scheme not in ("http", "https"):
        scheme = "https" if scheme.endswith("s") else "http"
    host = C.redact(str(raw.get("host") or "").strip().lower())[:255]
    default_port = 443 if scheme == "https" else 80
    port = _positive_int(raw.get("port"), default_port, minimum=1)
    if port > 65535:
        port = default_port
    method = str(raw.get("method") or "").strip().upper()[:16]

    raw_path = str(raw.get("path") or "/")
    raw_query_part = raw_path.split("?", 1)[1].split("#", 1)[0] if "?" in raw_path else ""
    clean_path = sanitize_url(
        urlsplit(raw_path).path if "://" in raw_path else ("/" + raw_path.lstrip("/"))
    )
    if "?" in clean_path:
        clean_path = clean_path.split("?", 1)[0]

    qkeys: list[str] = []
    for k in _seq_or_empty(raw.get("query_keys")):
        ks = C.redact(str(k or "").strip())[:128]
        if ks and ks not in qkeys:
            qkeys.append(ks)
        if len(qkeys) >= _MAX_KEYS_PER_FLOW:
            break
    if not qkeys and raw_query_part:
        for k in parse_qs(raw_query_part, keep_blank_values=True, max_num_fields=100):
            ks = C.redact(str(k or "").strip())[:128]
            if ks and ks not in qkeys:
                qkeys.append(ks)
            if len(qkeys) >= _MAX_KEYS_PER_FLOW:
                break

    req_sens_hdrs: list[str] = []
    for h in _seq_or_empty(raw.get("request_sensitive_headers")):
        hl = C.redact(str(h or "").strip().lower())[:64]
        if hl in _SENSITIVE_HEADERS and hl not in req_sens_hdrs:
            req_sens_hdrs.append(hl)

    req_sens_body: list[str] = []
    for bk in _seq_or_empty(raw.get("request_sensitive_body_keys")):
        bs = C.redact(str(bk or "").strip())[:128]
        if bs and bs not in req_sens_body:
            req_sens_body.append(bs)
        if len(req_sens_body) >= _MAX_KEYS_PER_FLOW:
            break

    sec_hdrs: dict[str, str] = {}
    raw_sh = raw.get("security_headers")
    if isinstance(raw_sh, dict):
        for k, v in raw_sh.items():
            kl = str(k or "").strip().lower()
            if kl in _SAFE_SECURITY_HEADERS:
                sec_hdrs[kl] = _scrub_header_value(v)

    cookies: list[dict[str, Any]] = []
    for c in _seq_or_empty(raw.get("cookies")):
        if not isinstance(c, dict):
            continue
        cname = C.redact(str(c.get("name") or "").strip())[:128]
        if not cname:
            continue
        cookies.append({
            "name": cname,
            "secure": bool(c.get("secure", False)),
            "httponly": bool(c.get("httponly", False)),
            "samesite": C.redact(str(c.get("samesite") or "").strip().lower())[:32],
        })

    status_raw = raw.get("status_code")
    status_code = None if status_raw is None or isinstance(status_raw, bool) else _positive_int(status_raw, 0, minimum=100, allow_zero=True)
    if status_code == 0:
        status_code = None

    return {
        "scheme": scheme,
        "host": host,
        "port": port,
        "method": method,
        "path": clean_path or "/",
        "query_keys": qkeys,
        "status_code": status_code,
        "http_version": C.redact(str(raw.get("http_version") or ""))[:32],
        "tls_version": C.redact(str(raw.get("tls_version") or ""))[:32],
        "request_sensitive_headers": req_sens_hdrs,
        "request_sensitive_body_keys": req_sens_body,
        "security_headers": sec_hdrs,
        "cookies": cookies,
        "error": C.redact(str(raw.get("error") or ""))[:300],
    }


def parse_har_data(doc: Any, *, max_flows: int = 5000) -> list[dict[str, Any]]:
    """Parse HTTP Archive 1.2 JSON cleanly into sanitized normalized passive flows."""
    if not isinstance(doc, dict) or not isinstance(doc.get("log"), dict):
        raise MitmproxyStageError("HAR capture missing top-level 'log' object", outcome="error")
    entries = doc["log"].get("entries")
    if not isinstance(entries, list):
        raise MitmproxyStageError("HAR capture 'log.entries' must be a list", outcome="error")

    if len(entries) > max_flows:
        C.warn(f"mitmproxy: HAR entries truncated from {len(entries)} to {max_flows}")
    flows: list[dict[str, Any]] = []
    for entry in entries[:max_flows]:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") if isinstance(entry.get("request"), dict) else {}
        resp = entry.get("response") if isinstance(entry.get("response"), dict) else {}
        raw_url = str(req.get("url") or "").strip()
        try:
            sp = urlsplit(raw_url)
            sp_port = sp.port
        except ValueError:
            continue
        scheme = (sp.scheme or "http").lower()
        host = (sp.hostname or "").lower()
        if not host:
            continue
        port = sp_port or (443 if scheme == "https" else 80)

        qkeys: list[str] = []
        if isinstance(req.get("queryString"), list):
            for qp in req["queryString"]:
                if isinstance(qp, dict):
                    qn = C.redact(str(qp.get("name") or "").strip())[:128]
                    if qn and qn not in qkeys:
                        qkeys.append(qn)
        if not qkeys and sp.query:
            for qn in parse_qs(sp.query, keep_blank_values=True, max_num_fields=100):
                qns = C.redact(str(qn or "").strip())[:128]
                if qns and qns not in qkeys:
                    qkeys.append(qns)

        req_sens_hdrs: list[str] = []
        for hdr in req.get("headers") or []:
            if isinstance(hdr, dict):
                hl = str(hdr.get("name") or "").strip().lower()
                if hl in _SENSITIVE_HEADERS and hl not in req_sens_hdrs:
                    req_sens_hdrs.append(hl)

        sec_hdrs: dict[str, str] = {}
        cookies_by_name: dict[str, dict[str, Any]] = {}
        for hdr in resp.get("headers") or []:
            if not isinstance(hdr, dict):
                continue
            hl = str(hdr.get("name") or "").strip().lower()
            hv = str(hdr.get("value") or "")
            if hl in _SAFE_SECURITY_HEADERS and hl not in sec_hdrs:
                sec_hdrs[hl] = _scrub_header_value(hv)
            elif hl == "set-cookie":
                pc = parse_set_cookie_header(hv)
                if pc is not None:
                    cookies_by_name[pc["name"]] = pc
        for rc in resp.get("cookies") or []:
            if not isinstance(rc, dict):
                continue
            cname = str(rc.get("name") or "").strip()
            if not cname:
                continue
            existing = cookies_by_name.get(cname, {"name": cname, "secure": False, "httponly": False, "samesite": ""})
            if "secure" in rc:
                existing["secure"] = existing["secure"] or bool(rc.get("secure"))
            if "httpOnly" in rc:
                existing["httponly"] = existing["httponly"] or bool(rc.get("httpOnly"))
            if not existing["samesite"] and rc.get("sameSite"):
                existing["samesite"] = str(rc.get("sameSite") or "").strip().lower()
            cookies_by_name[cname] = existing

        sec_details = entry.get("_securityDetails") if isinstance(entry.get("_securityDetails"), dict) else {}
        tls_ver = str(entry.get("_tlsVersion") or sec_details.get("protocol") or "").strip()
        err_msg = str(resp.get("_error") or entry.get("_error") or "").strip()

        flows.append(_normalize_flow_record({
            "scheme": scheme,
            "host": host,
            "port": port,
            "method": str(req.get("method") or "GET"),
            "path": sp.path or "/",
            "query_keys": qkeys,
            "status_code": resp.get("status"),
            "http_version": str(req.get("httpVersion") or ""),
            "tls_version": tls_ver,
            "request_sensitive_headers": req_sens_hdrs,
            "request_sensitive_body_keys": _extract_har_sensitive_body_keys(req.get("postData")),
            "security_headers": sec_hdrs,
            "cookies": list(cookies_by_name.values()),
            "error": err_msg,
        }))
    return flows


def parse_jsonl_flows(
    raw_text: str,
    *,
    tolerant_tail: bool = False,
) -> list[dict[str, Any]]:
    """Decode newline-delimited or JSON-array flow captures into normalized dicts."""
    cleaned = _ANSI_ESCAPE_RE.sub("", str(raw_text or ""))
    stripped = cleaned.strip()
    if not stripped:
        return []
    if stripped.startswith("["):
        arr = json.loads(stripped)
        if not isinstance(arr, list):
            raise json.JSONDecodeError("expected JSON list of flows", stripped, 0)
        return [_normalize_flow_record(x) for x in arr if isinstance(x, dict)]
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict) and isinstance(obj.get("flows"), list):
                return [_normalize_flow_record(x) for x in obj["flows"] if isinstance(x, dict)]
            if isinstance(obj, dict):
                if any(k in obj for k in ("host", "url", "request")):
                    return [_normalize_flow_record(obj)]
                C.warn("mitmproxy: ignoring JSON object with no 'flows' or endpoint fields")
                return []
        except json.JSONDecodeError:
            # Multi-line JSONL falls through to line-by-line decoding below.
            pass

    lines = [ln for ln in cleaned.splitlines() if ln.strip()]
    flows: list[dict[str, Any]] = []
    malformed = 0
    for idx, line in enumerate(lines):
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            if tolerant_tail and idx == len(lines) - 1:
                C.warn("mitmproxy: ignored incomplete trailing flow line after shutdown")
                continue
            malformed += 1
            if malformed > 3:
                raise MitmproxyStageError(
                    f"mitmproxy flow stream contains malformed JSON lines ({exc})",
                    outcome="error",
                ) from exc
            continue
        if isinstance(item, dict):
            flows.append(_normalize_flow_record(item))
    return flows


def _mitm_isolated_env(
    cfg: C.Config | dict | None,
    tmpdir: Path,
    out_path: Path,
) -> dict[str, str]:
    """Build mitmdump child env with throwaway HOME/XDG dirs so user config.yaml cannot load."""
    mitm_home = tmpdir / "mitmhome"
    mitm_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    return _subprocess_env(
        cfg,
        extra_env={
            "HOME": str(mitm_home),
            "XDG_CONFIG_HOME": str(mitm_home),
            "XDG_DATA_HOME": str(mitm_home),
            "XDG_CACHE_HOME": str(mitm_home),
            "SECAUDIT_MITMPROXY_OUT": str(out_path),
        },
    )


def _concise_error_tail(raw: Any, limit: int = 300) -> str:
    """Return a coherent one-line diagnostic from (already-redacted) stderr.

    A raw character ``raw[-300:]`` tail lands mid-traceback: a truncated frame
    line carrying an internal venv file path, then the real exception line cut
    in half - an incoherent fragment that also leaks internal paths into the
    recorded reason (which persists into work/ artefacts and report metadata).

    Only traceback *plumbing* is skipped - the ``Traceback (most recent call
    last):`` header and ``File "..."`` frame lines - because a genuine
    exception line may itself mention a ``.py`` path (``SyntaxError: ...
    (addon.py, line 12)``) and must not be discarded for it.  The header is
    excluded explicitly rather than by keyword so a traceback whose terminal
    line carries no "error"/"exception" token (``SystemExit: port already in
    use``) falls through to that real last line instead of the header.
    """
    lines = [ln.strip() for ln in str(raw or "").splitlines() if ln.strip()]
    if not lines:
        return str(raw or "").strip()[:limit]
    for ln in reversed(lines):
        low = ln.lower()
        if ln.startswith('File "') or low.startswith("traceback (most recent call last):"):
            continue
        if (
            "error" in low or "exception" in low
            or low.startswith(("fatal", "cannot", "unable"))
        ):
            return ln[:limit]
    return lines[-1][:limit]


def _classify_run_error(stderr_redacted: Any, fallback_msg: str) -> MitmproxyStageError:
    if isinstance(stderr_redacted, (bytes, bytearray)):
        low = bytes(stderr_redacted).decode("utf-8", errors="replace").lower()
    else:
        low = str(stderr_redacted or "").lower()
    if any(tok in low for tok in _MITM_UNAVAILABLE_TOKENS):
        return MitmproxyStageError(fallback_msg, outcome="unavailable")
    return MitmproxyStageError(fallback_msg, outcome="error")


def decode_mitm_capture(
    capture_path: Path,
    cfg: C.Config | dict | None = None,
    *,
    timeout: float | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Decode a binary ``.mitm`` flow file offline using ``mitmdump -q -n -r``."""
    binary = mitmdump_bin(cfg)
    addon = _passive_addon_path()
    eff_timeout = float(timeout if timeout is not None else timeout_sec(cfg))
    sec = _mitmproxy_cfg(cfg)
    max_output = _positive_int(sec.get("max_output_bytes"), DEFAULT_MAX_OUTPUT_BYTES, minimum=1024)
    ver = mitmdump_version(binary, cfg=cfg)

    with tempfile.TemporaryDirectory(prefix="secaudit-mitm-decode-") as td:
        out_path = Path(td) / "decoded.jsonl"
        env = _mitm_isolated_env(cfg, Path(td), out_path)
        cmd = [
            binary,
            "-q",
            "-n",
            "-r",
            str(capture_path),
            "-s",
            str(addon),
        ]
        try:
            res = C.run_bounded(
                cmd,
                timeout=max(1.0, eff_timeout),
                env=env,
                max_output_bytes=max_output,
                annotate_truncation=False,
            )
        except FileNotFoundError as exc:
            raise MitmproxyStageError(
                f"mitmdump binary not found: {binary}",
                outcome="unavailable",
            ) from exc
        except OSError as exc:
            raise MitmproxyStageError(
                f"failed to start mitmdump: {C.redact(str(exc))}",
                outcome="error",
            ) from exc

        if res.timed_out:
            raise MitmproxyStageError(
                f"mitmdump timed out decoding {capture_path.name} after {eff_timeout:.0f}s",
                outcome="timeout",
            )

        raw_err = C.redact(res.stderr.strip())
        short_err = _concise_error_tail(raw_err)
        rc = res.returncode

        if rc != 0:
            msg = f"mitmdump failed reading {capture_path.name} (exit {rc})"
            if short_err:
                msg += f": {short_err}"
            raise _classify_run_error(raw_err, msg)

        if not out_path.exists():
            return [], ver
        raw_bytes = _read_bounded_bytes(out_path, max_output)
        try:
            flows = parse_jsonl_flows(raw_bytes.decode("utf-8", errors="replace"))
        except ValueError as exc:
            raise MitmproxyStageError(
                f"invalid decoded flows in {capture_path.name}: {exc}",
                outcome="error",
            ) from exc
        return flows, ver


def _target_is_ios(apk_path: Path | None, workdir: Path) -> bool:
    """True when the scan target is an iOS bundle rather than an Android APK.

    The live capture path is ADB/Monkey-based and Android-only; iOS targets
    may still be analysed from an offline capture file.  Detection uses the
    target file's extension and the work directory's inventory record (the
    iOS inventory stage stamps ``platform: "ios"``), never a guess.
    """
    if apk_path is not None and Path(apk_path).suffix.lower() == ".ipa":
        return True
    inv = C.read_json(Path(workdir) / "inventory.json")
    if isinstance(inv, dict):
        if str(inv.get("platform") or "").strip().lower() == "ios":
            return True
        scan_type = str(inv.get("scan_type") or "").strip().lower()
        if scan_type in ("ipa", "ios"):
            return True
    return False


def _reject_live_capture_for_ios(apk_path: Path | None, workdir: Path) -> None:
    """Refuse the Android-only live capture path for an iOS target."""
    if _target_is_ios(apk_path, workdir):
        raise MitmproxyStageError(
            "live mitmproxy capture requires an Android device/emulator; this "
            "target is an iOS bundle. Provide an offline capture file "
            "(.har/.jsonl/.json/.mitm) via analyzers.mitmproxy.capture_file "
            "for iOS traffic analysis",
            outcome="unavailable",
        )


def _validate_loopback_host(raw: Any, *, ipv4_only: bool = False) -> str:
    host = str(raw or DEFAULT_LISTEN_HOST).strip() or DEFAULT_LISTEN_HOST
    if host.lower() == "localhost":
        return "127.0.0.1"
    try:
        addr = ipaddress.ip_address(host)
    except ValueError as exc:
        raise MitmproxyStageError(
            f"analyzers.mitmproxy.listen_host must be loopback-only, got {host!r}",
            outcome="error",
        ) from exc
    if not addr.is_loopback:
        raise MitmproxyStageError(
            f"analyzers.mitmproxy.listen_host must be loopback-only (127.0.0.1 / ::1), got {host!r}",
            outcome="error",
        )
    if ipv4_only and addr.version != 4:
        raise MitmproxyStageError(
            f"live mitmproxy capture requires an IPv4 loopback listen_host (got {host!r}; "
            "emulator 10.0.2.2 and adb reverse target IPv4 loopback)",
            outcome="error",
        )
    return host


def _validate_serial(serial: str) -> str:
    s = str(serial or "").strip()
    if not s or _CONTROL_CHAR_RE.search(s):
        raise MitmproxyStageError("invalid ADB device serial", outcome="error")
    if ":" in s or not _LOCAL_SERIAL_RE.fullmatch(s):
        raise MitmproxyStageError(
            f"remote ADB targets are disallowed by mitmproxy plugin ({s!r})",
            outcome="error",
        )
    return s


def _select_device(cfg: C.Config | dict | None = None) -> str:
    sec = _mitmproxy_cfg(cfg)
    explicit = str(sec.get("serial") or "").strip()
    if explicit:
        return _validate_serial(explicit)
    try:
        devices = D.list_devices()
    except OSError as exc:
        raise MitmproxyStageError(
            f"adb unavailable while probing local devices: {C.redact(str(exc))}",
            outcome="unavailable",
        ) from exc
    local_serials: list[str] = []
    for d in devices:
        if not isinstance(d, dict):
            continue
        ser = str(d.get("serial") or "").strip()
        if not ser:
            continue
        try:
            local_serials.append(_validate_serial(ser))
        except MitmproxyStageError:
            continue
    if not local_serials:
        raise MitmproxyStageError(
            "no authorized local emulator/USB device connected for live mitmproxy capture",
            outcome="unavailable",
        )
    for ser in local_serials:
        if D.is_emulator(ser):
            return ser
    return local_serials[0]


def _resolve_package(
    apk_path: Path,
    workdir: Path,
    cfg: C.Config | dict | None = None,
) -> str:
    sec = _mitmproxy_cfg(cfg)
    raw = str(sec.get("package") or "").strip()
    if raw:
        if not _PKG_RE.fullmatch(raw):
            raise MitmproxyStageError(
                f"invalid analyzers.mitmproxy.package name: {raw!r}",
                outcome="error",
            )
        return raw
    inv = C.read_json(workdir / "inventory.json")
    if isinstance(inv, dict):
        pkg = str(inv.get("package") or "").strip()
        if pkg and _PKG_RE.fullmatch(pkg):
            return pkg
    pkg = str(INV.package_of(apk_path, cfg=cfg) or "").strip()
    if pkg and _PKG_RE.fullmatch(pkg):
        return pkg
    return ""


def _wait_for_listener(
    proc: subprocess.Popen[Any],
    host: str,
    port: int,
    wait_budget: float,
    err_chunks: list[str],
) -> None:
    deadline = time.monotonic() + min(_STARTUP_WAIT_MAX, max(1.0, wait_budget))
    connect_host = "127.0.0.1" if host == "localhost" else host
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            raw_err = C.redact("".join(err_chunks).strip())
            short_err = _concise_error_tail(raw_err)
            msg = f"mitmdump exited during startup (exit {rc})"
            if short_err:
                msg += f": {short_err}"
            raise _classify_run_error(raw_err, msg)
        try:
            with socket.create_connection((connect_host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.25)
    raise MitmproxyStageError(
        f"mitmdump did not bind {host}:{port} within startup window",
        outcome="timeout",
    )


def _best_effort_launch(serial: str, package: str) -> None:
    # Unlike the dynamic driver's launch paths — which quote and pass, letting
    # the on-device command simply fail — an invalid package name is rejected
    # here so it never reaches a shell at all; the quote below keeps the valid
    # path safe by construction.
    if not package or not _PKG_RE.fullmatch(package):
        return
    try:
        if not D.pkg_installed(serial, package):
            return
        D.adb(
            "-s", serial, "shell", "monkey",
            "-p", shlex.quote(package),
            "-c", "android.intent.category.LAUNCHER",
            "1",
            timeout=20,
        )
    except Exception:
        pass


def _pick_free_port(host: str) -> int:
    bind_host = "127.0.0.1" if host == "localhost" else host
    family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.bind((bind_host, 0))
        return int(s.getsockname()[1])


def _get_device_http_proxy(serial: str) -> str | None:
    """Return prior device global ``http_proxy`` setting.

    Returns ``""`` when genuinely unset (empty, ``null``, or ``:0``), a
    validated ``host:port`` string when set, or ``None`` when the read failed
    or returned an unparseable value (so callers refuse to clear an operator's
    existing proxy setting).
    """
    try:
        res = D.adb("-s", serial, "shell", "settings", "get", "global", "http_proxy", timeout=20)
    except Exception:
        return None
    if getattr(res, "returncode", 1) != 0:
        return None
    val = str(getattr(res, "stdout", "") or "").strip()
    if not val or val.lower() == "null" or val == ":0":
        return ""
    return val if Z._is_valid_proxy_val(val) else None


def _restore_device_http_proxy(serial: str, prev_proxy: str | None) -> None:
    if prev_proxy is None:
        C.warn(
            f"skipping device http_proxy clear on {serial}: prior proxy setting "
            "could not be read reliably"
        )
        return
    if prev_proxy:
        res = D.adb("-s", serial, "shell", "settings", "put", "global", "http_proxy", prev_proxy, timeout=30)
        if getattr(res, "returncode", 1) == 0:
            C.ok(f"restored device http_proxy to {prev_proxy}")
            return
        C.warn(f"failed restoring device http_proxy on {serial}: {C.redact(str(getattr(res, 'stderr', '') or ''))}")
        return
    Z.clear_proxy_on_device(serial)


@contextmanager
def _live_capture_guard(workdir: Path, wait_budget: float):
    """Serialize live device proxy captures across threads and OS processes."""
    try:
        import fcntl
    except ImportError:
        fcntl = None  # type: ignore[assignment]

    deadline = time.monotonic() + max(1.0, float(wait_budget))
    if not _LIVE_CAPTURE_LOCK.acquire(timeout=max(0.1, deadline - time.monotonic())):
        raise MitmproxyStageError(
            "mitmproxy timed out waiting for active in-process live capture",
            outcome="timeout",
        )
    lock_fd: int | None = None
    try:
        if fcntl is not None:
            import errno as _errno

            lock_dir: Path | None = workdir.parent if workdir.parent.is_dir() else C.configure_tmp_dir()
            if lock_dir is None:
                raise MitmproxyStageError(
                    "no private temporary directory available for mitmproxy live capture lock",
                    outcome="error",
                )
            lock_path = lock_dir / ".mitmproxy-live.lock"
            try:
                lock_fd = C.open_nofollow_regular(
                    lock_path,
                    os.O_CREAT | os.O_RDWR,
                    0o600,
                    verify_owner=True,
                )
            except OSError as exc:
                unsafe_errnos = (
                    _errno.ELOOP,
                    _errno.EINVAL,
                    _errno.EPERM,
                    _errno.EISDIR,
                    _errno.ENXIO,
                )
                is_unsafe = exc.errno in unsafe_errnos
                if not is_unsafe and exc.errno == _errno.EACCES:
                    import stat as _stat
                    try:
                        lst = lock_path.lstat()
                        uid = os.getuid() if hasattr(os, "getuid") else -1
                        if not _stat.S_ISREG(lst.st_mode) or (uid != -1 and lst.st_uid != uid):
                            is_unsafe = True
                    except OSError:
                        pass
                if is_unsafe:
                    raise MitmproxyStageError(
                        f"unsafe mitmproxy live capture lockfile {C.redact(str(lock_path))}: "
                        f"{C.redact(str(exc))}",
                        outcome="error",
                    ) from exc
                fallback_dir = C.configure_tmp_dir()
                if fallback_dir is None or fallback_dir == lock_dir:
                    raise MitmproxyStageError(
                        f"could not open mitmproxy live capture lockfile {C.redact(str(lock_path))}: "
                        f"{C.redact(str(exc))}",
                        outcome="error",
                    ) from exc
                lock_path = fallback_dir / ".mitmproxy-live.lock"
                try:
                    lock_fd = C.open_nofollow_regular(
                        lock_path,
                        os.O_CREAT | os.O_RDWR,
                        0o600,
                        verify_owner=True,
                    )
                except OSError as exc2:
                    raise MitmproxyStageError(
                        f"unsafe mitmproxy live capture lockfile {C.redact(str(lock_path))}: "
                        f"{C.redact(str(exc2))}",
                        outcome="error",
                    ) from exc2
            while True:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError as exc:
                    if time.monotonic() >= deadline:
                        raise MitmproxyStageError(
                            "mitmproxy timed out waiting for another live device capture",
                            outcome="timeout",
                        ) from exc
                    time.sleep(min(0.1, max(0.01, deadline - time.monotonic())))
        yield
    finally:
        if lock_fd is not None:
            if fcntl is not None:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(lock_fd)
            except OSError:
                pass
        _LIVE_CAPTURE_LOCK.release()


class _LiveProxyHandle(dict):
    """Dict handle for a running live ``mitmdump`` session with context-manager support."""

    def __enter__(self) -> "_LiveProxyHandle":
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        abort_live_proxy(self)


def _finalize_orphan_live_handle(state: dict[str, Any]) -> None:
    """Best-effort orphan cleanup when a caller drops a handle without finish/abort."""
    if state.get("_stopped"):
        return
    try:
        _stop_live_session(state, read_flows=False)
    except Exception:
        pass
    stack = state.get("stack")
    if stack is not None:
        try:
            stack.close()
        except Exception:
            pass


def _start_live_session(
    *,
    binary: str,
    addon: Path,
    serial: str,
    is_emu: bool,
    package: str,
    host: str,
    eff_port: int,
    prev_proxy: str | None,
    startup_budget: float,
    max_output: int,
    cfg: C.Config | dict | None,
) -> dict[str, Any]:
    """Start loopback ``mitmdump --mode regular`` and bind the device proxy."""
    td_obj = tempfile.TemporaryDirectory(prefix="secaudit-mitm-live-")
    td = Path(td_obj.name)
    out_path = td / "live_flows.jsonl"
    env = _mitm_isolated_env(cfg, td, out_path)
    cmd = [
        binary,
        "-q",
        "--listen-host", host,
        "--listen-port", str(eff_port),
        "--mode", "regular",
        "-s", str(addon),
    ]
    try:
        proc = C.spawn_detached(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        td_obj.cleanup()
        raise MitmproxyStageError(f"mitmdump binary not found: {binary}", outcome="unavailable") from exc
    except OSError as exc:
        td_obj.cleanup()
        raise MitmproxyStageError(
            f"failed starting mitmdump listener: {C.redact(str(exc))}",
            outcome="error",
        ) from exc

    out_chunks: list[str] = []
    err_chunks: list[str] = []
    out_trunc = [False]
    err_trunc = [False]
    t_out = threading.Thread(
        target=_stream_reader, args=(proc.stdout, out_chunks, max_output, out_trunc), daemon=True
    )
    t_err = threading.Thread(
        target=_stream_reader, args=(proc.stderr, err_chunks, max_output, err_trunc), daemon=True
    )
    t_out.start()
    t_err.start()

    state: dict[str, Any] = {
        "td_obj": td_obj,
        "out_path": out_path,
        "proc": proc,
        "t_out": t_out,
        "t_err": t_err,
        "err_chunks": err_chunks,
        "serial": serial,
        "is_emu": is_emu,
        "package": package,
        "host": host,
        "eff_port": eff_port,
        "prev_proxy": prev_proxy,
        "max_output": max_output,
        "proxy_set": False,
        "reverse_set": False,
        "_stopped": False,
    }
    handle = _LiveProxyHandle(state)
    handle["_state"] = state
    try:
        _wait_for_listener(proc, host, eff_port, max(1.0, startup_budget), err_chunks)
        if is_emu:
            dev_host = "10.0.2.2"
        else:
            rev = D.adb("-s", serial, "reverse", f"tcp:{eff_port}", f"tcp:{eff_port}", timeout=30)
            if rev.returncode != 0:
                raise MitmproxyStageError(
                    f"adb reverse failed for USB device {serial}: {C.redact((rev.stderr or rev.stdout or '').strip()[:200])}",
                    outcome="unavailable",
                )
            handle["reverse_set"] = state["reverse_set"] = True
            dev_host = "127.0.0.1"

        if not Z.set_proxy_on_device(serial, host=dev_host, port=eff_port):
            raise MitmproxyStageError(
                f"failed setting passive device http_proxy on {serial}",
                outcome="unavailable",
            )
        handle["proxy_set"] = state["proxy_set"] = True
    except BaseException:
        _stop_live_session(handle, read_flows=False)
        raise
    return handle


def _stop_live_session(
    handle: dict[str, Any],
    *,
    read_flows: bool = True,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Restore device proxy, stop ``mitmdump``, and optionally parse captured flows."""
    state = handle.get("_state") if isinstance(handle.get("_state"), dict) else handle
    if handle.get("_stopped") or state.get("_stopped"):
        return [], {
            "serial": str(handle.get("serial") or ""),
            "package": str(handle.get("package") or ""),
            "listen": f"{handle.get('host') or DEFAULT_LISTEN_HOST}:{handle.get('eff_port') or 0}",
        }
    handle["_stopped"] = state["_stopped"] = True
    serial = str(handle.get("serial") or "")
    raw_prev_proxy = handle.get("prev_proxy")
    prev_proxy: str | None = None if raw_prev_proxy is None else str(raw_prev_proxy)
    eff_port = int(handle.get("eff_port") or 0)
    host = str(handle.get("host") or DEFAULT_LISTEN_HOST)
    package = str(handle.get("package") or "")
    max_output = int(handle.get("max_output") or DEFAULT_MAX_OUTPUT_BYTES)
    proc = handle["proc"]
    t_out = handle["t_out"]
    t_err = handle["t_err"]
    out_path = Path(handle["out_path"])
    td_obj = handle.get("td_obj")

    try:
        if handle.get("proxy_set"):
            handle["proxy_set"] = False
            try:
                _restore_device_http_proxy(serial, prev_proxy)
            except Exception:
                pass
        if handle.get("reverse_set"):
            handle["reverse_set"] = False
            try:
                D.adb("-s", serial, "reverse", "--remove", f"tcp:{eff_port}", timeout=20)
            except Exception:
                pass
        if proc.poll() is None:
            if os.name == "posix":
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                except OSError:
                    pass
            try:
                proc.terminate()
            except OSError:
                pass
            try:
                proc.wait(timeout=4.0)
            except subprocess.TimeoutExpired:
                C.kill_process_tree(proc)
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except Exception:
                    pass

        live_meta = {"serial": serial, "package": package, "listen": f"{host}:{eff_port}"}
        if not read_flows:
            return [], live_meta
        if not out_path.exists():
            return [], live_meta
        raw_bytes = _read_bounded_bytes(out_path, max_output)
        try:
            flows = parse_jsonl_flows(raw_bytes.decode("utf-8", errors="replace"), tolerant_tail=True)
        except ValueError as exc:
            raise MitmproxyStageError(
                f"invalid decoded flows from live mitmproxy capture: {exc}",
                outcome="error",
            ) from exc
        return flows, live_meta
    finally:
        if td_obj is not None:
            try:
                td_obj.cleanup()
            except Exception:
                pass


def _run_live_proxy_session(
    *,
    binary: str,
    addon: Path,
    serial: str,
    is_emu: bool,
    package: str,
    host: str,
    eff_port: int,
    prev_proxy: str | None,
    budget: float,
    obs_duration: float,
    max_output: int,
    cfg: C.Config | dict | None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run one loopback ``mitmdump --mode regular`` observer session on a locked device."""
    handle = _start_live_session(
        binary=binary,
        addon=addon,
        serial=serial,
        is_emu=is_emu,
        package=package,
        host=host,
        eff_port=eff_port,
        prev_proxy=prev_proxy,
        startup_budget=max(1.0, budget - obs_duration),
        max_output=max_output,
        cfg=cfg,
    )
    proc = handle["proc"]
    err_chunks = handle["err_chunks"]
    failed_exc: Exception | None = None
    try:
        if package:
            _best_effort_launch(serial, package)

        C.log(f"mitmproxy: passive observation on {serial} via {host}:{eff_port} for {obs_duration:.0f}s")
        end_at = time.monotonic() + obs_duration
        while time.monotonic() < end_at:
            rc = proc.poll()
            if rc is not None:
                raw_err = C.redact("".join(err_chunks).strip())
                short_err = _concise_error_tail(raw_err)
                msg = f"mitmdump exited unexpectedly during capture (exit {rc})"
                if short_err:
                    msg += f": {short_err}"
                raise _classify_run_error(raw_err, msg)
            time.sleep(min(0.5, max(0.05, end_at - time.monotonic())))
    except Exception as exc:
        failed_exc = exc
        raise
    finally:
        flows, live_meta = _stop_live_session(handle, read_flows=failed_exc is None)
    return flows, live_meta


def start_live_proxy(
    workdir: Path,
    *,
    serial: str,
    package: str = "",
    cfg: C.Config | dict | None = None,
    max_timeout: float | None = None,
) -> dict[str, Any]:
    """Start an isolated loopback ``mitmdump`` listener for an external Frida session."""
    from contextlib import ExitStack

    _reject_live_capture_for_ios(None, workdir)
    configured_mode(cfg)
    sec = _mitmproxy_cfg(cfg)
    host = _validate_loopback_host(sec.get("listen_host", DEFAULT_LISTEN_HOST), ipv4_only=True)
    port = _positive_int(sec.get("listen_port"), DEFAULT_LISTEN_PORT, minimum=0, allow_zero=True)
    if port > 65535:
        raise MitmproxyStageError(
            f"analyzers.mitmproxy.listen_port out of range: {port}",
            outcome="error",
        )
    max_output = _positive_int(sec.get("max_output_bytes"), DEFAULT_MAX_OUTPUT_BYTES, minimum=1024)
    budget = float(timeout_sec(cfg))
    if max_timeout is not None and max_timeout > 0:
        budget = min(budget, float(max_timeout))

    binary = mitmdump_bin(cfg)
    addon = _passive_addon_path()
    ver = mitmdump_version(binary, cfg=cfg)
    serial_ok = _validate_serial(serial)
    is_emu = D.is_emulator(serial_ok)
    prev_proxy = _get_device_http_proxy(serial_ok)

    stack = ExitStack()
    try:
        stack.enter_context(_live_capture_guard(Path(workdir), min(10.0, max(1.0, budget))))
        attempts = 2 if port == 0 else 1
        handle: dict[str, Any] | None = None
        for attempt in range(attempts):
            eff_port = _pick_free_port(host) if port == 0 else port
            try:
                handle = _start_live_session(
                    binary=binary,
                    addon=addon,
                    serial=serial_ok,
                    is_emu=is_emu,
                    package=package,
                    host=host,
                    eff_port=eff_port,
                    prev_proxy=prev_proxy,
                    startup_budget=min(_STARTUP_WAIT_MAX, max(2.0, budget)),
                    max_output=max_output,
                    cfg=cfg,
                )
                break
            except MitmproxyStageError as exc:
                if port == 0 and attempt == 0 and "address already in use" in str(exc).lower():
                    continue
                raise
        if handle is None:
            raise MitmproxyStageError(
                "failed to start mitmdump passive proxy listener",
                outcome="error",
            )
        state = handle.get("_state") if isinstance(handle.get("_state"), dict) else handle
        state["stack"] = stack
        handle["stack"] = stack
        handle["mitmproxy_version"] = ver
        handle["cfg"] = cfg
        weakref.finalize(handle, _finalize_orphan_live_handle, state)
        C.log(f"mitmproxy passive proxy listening on {host}:{handle['eff_port']} for {serial_ok}")
        return handle
    except BaseException:
        stack.close()
        raise


def finish_live_proxy(
    handle: dict[str, Any],
    *,
    apk_path: Path,
    workdir: Path,
    package: str = "",
    cfg: C.Config | dict | None = None,
    persist: bool = True,
) -> dict[str, Any] | None:
    """Stop a live ``mitmdump`` session, restore device proxy, and persist artefacts."""
    stack = handle.get("stack")
    try:
        flows, live_meta = _stop_live_session(handle, read_flows=persist)
        if not persist:
            return None
        eff_cfg = cfg if cfg is not None else handle.get("cfg")
        eff_pkg = package or str(handle.get("package") or "")
        ver = str(handle.get("mitmproxy_version") or "")
        return _write_passive_artefacts(
            apk_path=Path(apk_path),
            workdir=Path(workdir),
            package=eff_pkg,
            flows=flows,
            mitm_version=ver,
            is_offline=False,
            capture_source="live_loopback_passive",
            live_meta=live_meta,
            cfg=eff_cfg,
        )
    finally:
        if stack is not None:
            try:
                stack.close()
            except Exception:
                pass


def abort_live_proxy(handle: dict[str, Any] | None) -> None:
    """Safely terminate a live proxy handle and restore device state without persisting."""
    if not handle:
        return
    stack = handle.get("stack")
    try:
        _stop_live_session(handle, read_flows=False)
    except Exception:
        pass
    finally:
        if stack is not None:
            try:
                stack.close()
            except Exception:
                pass


def capture_live_passive(
    apk_path: Path,
    workdir: Path,
    cfg: C.Config | dict | None = None,
    *,
    max_timeout: float | None = None,
) -> tuple[list[dict[str, Any]], str, dict[str, Any]]:
    """Run bounded loopback ``mitmdump --mode regular`` observer capture on device."""
    _reject_live_capture_for_ios(apk_path, workdir)
    configured_mode(cfg)
    sec = _mitmproxy_cfg(cfg)
    host = _validate_loopback_host(sec.get("listen_host", DEFAULT_LISTEN_HOST), ipv4_only=True)
    port = _positive_int(sec.get("listen_port"), DEFAULT_LISTEN_PORT, minimum=0, allow_zero=True)
    if port > 65535:
        raise MitmproxyStageError(
            f"analyzers.mitmproxy.listen_port out of range: {port}",
            outcome="error",
        )
    max_output = _positive_int(sec.get("max_output_bytes"), DEFAULT_MAX_OUTPUT_BYTES, minimum=1024)
    budget = float(timeout_sec(cfg))
    if max_timeout is not None and max_timeout > 0:
        budget = min(budget, float(max_timeout))
    req_duration = _positive_int(sec.get("duration_sec"), DEFAULT_DURATION_SEC, minimum=1)
    obs_duration = min(float(req_duration), max(1.0, budget - 10.0))

    binary = mitmdump_bin(cfg)
    addon = _passive_addon_path()
    package = _resolve_package(apk_path, workdir, cfg=cfg)
    ver = mitmdump_version(binary, cfg=cfg)

    lock_wait = max(1.0, budget - obs_duration - 2.0)
    with _live_capture_guard(workdir, lock_wait):
        serial = _select_device(cfg)
        is_emu = D.is_emulator(serial)
        prev_proxy = _get_device_http_proxy(serial)
        attempts = 2 if port == 0 else 1
        for attempt in range(attempts):
            eff_port = _pick_free_port(host) if port == 0 else port
            try:
                flows, live_meta = _run_live_proxy_session(
                    binary=binary,
                    addon=addon,
                    serial=serial,
                    is_emu=is_emu,
                    package=package,
                    host=host,
                    eff_port=eff_port,
                    prev_proxy=prev_proxy,
                    budget=budget,
                    obs_duration=obs_duration,
                    max_output=max_output,
                    cfg=cfg,
                )
                return flows, ver, live_meta
            except MitmproxyStageError as exc:
                if port == 0 and attempt == 0 and "address already in use" in str(exc).lower():
                    continue
                raise
    return [], ver, {}


def _host_is_allowlisted(host: str) -> bool:
    lh = str(host or "").strip().lower().strip("[]")
    if not lh:
        return True
    if lh in _ALLOWLISTED_EXACT:
        return True
    return any(lh.endswith(sfx) and len(lh) > len(sfx) for sfx in _ALLOWLISTED_SUFFIXES)


def _endpoint_base(scheme: str, host: str, port: int) -> str:
    h = f"[{host}]" if ":" in host and not host.startswith("[") else host
    default_port = 443 if scheme == "https" else 80
    return f"{scheme}://{h}" if port == default_port else f"{scheme}://{h}:{port}"


def _deprecated_tls_match(tls_version: str) -> str:
    raw = str(tls_version or "").strip()
    if not raw:
        return ""
    norm = re.sub(r"[\s_\-]+", "", raw.lower())
    if norm in _DEPRECATED_TLS_TOKENS:
        return raw
    return ""


def _hsts_missing_or_weak(headers: dict[str, str]) -> str | None:
    if "strict-transport-security" not in headers:
        return "missing Strict-Transport-Security header"
    val = str(headers.get("strict-transport-security") or "").strip()
    if not val:
        return "empty Strict-Transport-Security header"
    m = _HSTS_MAX_AGE_RE.search(val)
    if not m:
        return "Strict-Transport-Security header lacks max-age directive"
    try:
        if int(m.group(1)) <= 0:
            return f"Strict-Transport-Security sets max-age={m.group(1)}"
    except ValueError:
        return "Strict-Transport-Security has invalid max-age directive"
    return None


def _rule_templates() -> dict[str, dict[str, Any]]:
    return {
        "MITM-CLEARTEXT-CREDENTIALS": {
            "title": "Cleartext HTTP request carried sensitive credentials or tokens",
            "severity": "high",
            "confidence": "likely",
            "masvs": "MASVS-NETWORK-1",
            "cwe": "CWE-319",
            "description": "Passive HTTP capture observed authentication headers, cookies, or credential parameters transmitted over unencrypted HTTP.",
            "impact": "On-path attackers on local or upstream networks can passively intercept active session credentials, tokens, or passwords.",
            "remediation": "Migrate the endpoint strictly to HTTPS (TLS 1.2+), disable cleartext traffic in networkSecurityConfig, and invalidate any exposed tokens.",
            "verify": "Re-run dynamic passive capture and verify no requests to this host use http:// or carry credentials without TLS.",
        },
        "MITM-CLEARTEXT-TRAFFIC": {
            "title": "Cleartext HTTP traffic observed in passive proxy capture",
            "severity": "high",
            "confidence": "likely",
            "masvs": "MASVS-NETWORK-1",
            "cwe": "CWE-319",
            "description": "The application transmitted unencrypted HTTP traffic to a remote endpoint during passive observation.",
            "impact": "Network observers can read and tamper with application traffic, exposing user data and integrity to MITM attacks.",
            "remediation": "Serve all remote API and asset endpoints over HTTPS and set cleartextTrafficPermitted='false' in Android networkSecurityConfig.",
            "verify": "Inspect passive network captures and confirm zero cleartext HTTP requests target external hosts.",
        },
        "MITM-SENSITIVE-URL-QUERY": {
            "title": "Sensitive token or credential parameter passed in URL query string",
            "severity": "medium",
            "confidence": "likely",
            "masvs": "MASVS-NETWORK-1",
            "cwe": "CWE-598",
            "description": "A passive flow contained sensitive credential or token parameter names in the URL query string.",
            "impact": "URL query parameters leak into proxy logs, server access logs, browser/WebView history, and Referer headers.",
            "remediation": "Move authentication tokens and secrets out of URL query strings and pass them in Authorization headers or encrypted POST bodies.",
            "verify": "Inspect observed URLs and confirm tokens, API keys, and passwords appear only in headers/request bodies over HTTPS.",
        },
        "MITM-DEPRECATED-TLS": {
            "title": "Deprecated SSL/TLS protocol version negotiated on observed connection",
            "severity": "high",
            "confidence": "likely",
            "masvs": "MASVS-NETWORK-2",
            "cwe": "CWE-326",
            "description": "Passive proxy observation recorded an SSLv3, TLSv1.0, or TLSv1.1 handshake.",
            "impact": "Deprecated TLS protocols suffer from known cryptographic weaknesses and downgrade vulnerabilities.",
            "remediation": "Disable SSLv3, TLS 1.0, and TLS 1.1 on both the Android client (ConnectionSpec / SSLSocket) and backend servers; require TLS 1.2+.",
            "verify": "Observe fresh TLS handshakes via passive proxy and confirm only TLSv1.2 or TLSv1.3 is negotiated.",
        },
        "MITM-INSECURE-COOKIE": {
            "title": "Response Set-Cookie missing Secure or HttpOnly attribute",
            "severity": "medium",
            "confidence": "likely",
            "masvs": "MASVS-AUTH-1",
            "cwe": "CWE-614",
            "description": "An HTTP response set a cookie lacking the Secure attribute (or a session/auth cookie lacking HttpOnly).",
            "impact": "Cookies missing Secure can be sent over accidental HTTP requests; session cookies missing HttpOnly are readable by WebView JavaScript.",
            "remediation": "Set Secure, HttpOnly, and an appropriate SameSite attribute on all session and sensitive cookies returned by the backend.",
            "verify": "Inspect Set-Cookie headers in passive proxy capture to confirm Secure and HttpOnly flags are present.",
        },
        "MITM-MISSING-HSTS": {
            "title": "HTTPS endpoint omitted Strict-Transport-Security (HSTS) header",
            "severity": "low",
            "confidence": "likely",
            "masvs": "MASVS-NETWORK-2",
            "cwe": "CWE-523",
            "description": "An HTTPS endpoint returned responses without a valid Strict-Transport-Security policy header.",
            "impact": "Embedded WebViews or browser components remain susceptible to SSL-stripping on initial HTTP navigations.",
            "remediation": "Configure backend HTTPS responses to send Strict-Transport-Security with an appropriate max-age (e.g. 31536000).",
            "verify": "Confirm HTTPS responses include a Strict-Transport-Security header with positive max-age.",
        },
        "MITM-PERMISSIVE-CORS": {
            "title": "Overly permissive CORS header returned on authenticated or null-origin response",
            "severity": "medium",
            "confidence": "likely",
            "masvs": "MASVS-NETWORK-1",
            "cwe": "CWE-942",
            "description": "Observed response combined wildcard Access-Control-Allow-Origin with credentials/authentication or trusted the 'null' origin.",
            "impact": "Malicious WebView pages or external web origins may read sensitive API responses across origins.",
            "remediation": "Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted HTTPS origins and never allow 'null' origins or wildcard CORS on credentialed endpoints.",
            "verify": "Review CORS response headers in passive capture to confirm explicit origin allowlisting.",
        },
        "MITM-TLS-HANDSHAKE-ERROR": {
            "title": "TLS handshake or certificate validation error observed at passive proxy",
            "severity": "info",
            "confidence": "potential",
            "masvs": "MASVS-NETWORK-2",
            "cwe": "CWE-295",
            "description": "Passive proxy observation recorded a TLS handshake or certificate error (for example client pinning rejecting the proxy CA or an untrusted upstream certificate).",
            "impact": "Informational telemetry: this can indicate active client-side certificate pinning (positive defense) or an upstream TLS misconfiguration requiring review.",
            "remediation": "Verify whether the TLS failure reflects intentional certificate pinning or an untrusted/misconfigured server certificate.",
            "verify": "Correlate with static/dynamic pinning checks to confirm expected TLS validation behavior.",
        },
    }


def _endpoint_observations(
    flows: list[dict[str, Any]],
    *,
    assessment: dict[str, Any],
    capture_id: str,
) -> list[dict[str, Any]]:
    """Sanitized shared-model endpoint records over the normalized flows.

    Attribution stays at capture level: a live capture observes everything
    the device proxy carried, so each record names the capture window and the
    target identity block the artefact was produced under — never an
    invented per-flow app attribution.  Failures degrade to fewer records;
    they never fail the scan.
    """
    from . import network_evidence as NE

    target = assessment.get("target") if isinstance(assessment.get("target"), dict) else {}
    run_block = assessment.get("run") if isinstance(assessment.get("run"), dict) else {}
    run_id = str(run_block.get("run_id") or "")
    out: list[dict[str, Any]] = []
    for flow in flows:
        try:
            rec = NE.from_mitmproxy_flow(
                flow, target=target, run_id=run_id, capture_id=capture_id,
            )
        except Exception as exc:
            C.warn(f"mitmproxy: endpoint observation skipped: {C.redact(str(exc))[:120]}")
            continue
        if rec is not None:
            out.append(rec)
    merged, _truncated = NE.merge_observations(out)
    return merged


def findings_from_flows(
    flows: list[dict[str, Any]],
    *,
    package: str = "",
    cfg: C.Config | dict | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Evaluate strictly passive rules over normalized HTTP(S) flows."""
    templates = _rule_templates()
    sec = _mitmproxy_cfg(cfg)
    limit = _positive_int(sec.get("max_findings"), DEFAULT_MAX_FINDINGS, allow_zero=True)
    loc_cap = C.evidence_locations_cap(cfg)

    grouped: dict[tuple[str, str], dict[str, Any]] = {}

    def _record(
        rule_id: str,
        endpoint_base: str,
        method: str,
        path: str,
        evidence_detail: str,
        *,
        severity_override: str | None = None,
    ) -> None:
        key = (rule_id, endpoint_base)
        entry = grouped.get(key)
        loc_entry = {
            "file": C.redact(f"{endpoint_base}{path or '/'}"),
            "method": method or "",
            "snippet": C.redact(evidence_detail)[:200],
            "facts": {
                "endpoint": endpoint_base,
                "path": path or "/",
            },
        }
        if entry is None:
            tpl = templates[rule_id]
            grouped[key] = {
                "rule_id": rule_id,
                "title": tpl["title"],
                "severity": severity_override or tpl["severity"],
                "confidence": tpl["confidence"],
                "masvs": tpl["masvs"],
                "cwe": tpl["cwe"],
                "cwes": [tpl["cwe"]],
                "description": tpl["description"],
                "impact": tpl["impact"],
                "remediation": tpl["remediation"],
                "verify": tpl["verify"],
                "endpoint": endpoint_base,
                "first_path": path or "/",
                "first_detail": C.redact(evidence_detail),
                "occurrences": 1,
                "locations": [loc_entry],
                "locations_truncated": False,
            }
        else:
            entry["occurrences"] += 1
            if severity_override == "medium" and entry["severity"] == "low":
                entry["severity"] = "medium"
            seen_loc = any(
                x.get("file") == loc_entry["file"]
                and x.get("method") == loc_entry["method"]
                and x.get("snippet") == loc_entry["snippet"]
                for x in entry["locations"]
            )
            if not seen_loc:
                if len(entry["locations"]) < loc_cap:
                    entry["locations"].append(loc_entry)
                else:
                    entry["locations_truncated"] = True

    hosts_seen: set[str] = set()
    for flow in flows:
        scheme = str(flow.get("scheme") or "http").lower()
        host = str(flow.get("host") or "").strip().lower()
        port = int(flow.get("port") or (443 if scheme == "https" else 80))
        if not host:
            continue
        hosts_seen.add(host)
        allowlisted = _host_is_allowlisted(host)
        base_url = _endpoint_base(scheme, host, port)
        method = str(flow.get("method") or "")
        path = str(flow.get("path") or "/")
        qkeys = [str(k) for k in (flow.get("query_keys") or []) if k]
        sens_qkeys = [k for k in qkeys if _SENSITIVE_KEY_RE.match(k)]
        sens_hdrs = [str(h) for h in (flow.get("request_sensitive_headers") or []) if h]
        sens_body = [str(b) for b in (flow.get("request_sensitive_body_keys") or []) if b]
        sec_hdrs = flow.get("security_headers") if isinstance(flow.get("security_headers"), dict) else {}
        cookies = flow.get("cookies") if isinstance(flow.get("cookies"), list) else []
        status = flow.get("status_code")
        tls_ver = str(flow.get("tls_version") or "").strip()
        err = str(flow.get("error") or "").strip()

        if err and _TLS_ERROR_HINT_RE.search(err) and not allowlisted:
            _record(
                "MITM-TLS-HANDSHAKE-ERROR",
                base_url,
                method,
                path,
                f"TLS handshake/certificate error on {host}:{port}: {err}",
            )

        # Failed transport-level connections lacking any HTTP request/response must not
        # trigger false cleartext HTTP defects.
        has_http_exchange = bool(method) or (status is not None) or not err
        if scheme == "http" and not allowlisted and has_http_exchange:
            if sens_hdrs or sens_body or sens_qkeys:
                parts: list[str] = []
                if sens_hdrs:
                    parts.append("headers=" + ",".join(sens_hdrs))
                if sens_qkeys:
                    parts.append("query_keys=" + ",".join(sens_qkeys))
                if sens_body:
                    parts.append("body_keys=" + ",".join(sens_body))
                _record(
                    "MITM-CLEARTEXT-CREDENTIALS",
                    base_url,
                    method or "HTTP",
                    path,
                    f"Cleartext {method or 'HTTP'} to {base_url}{path} ({'; '.join(parts)})",
                )
            else:
                _record(
                    "MITM-CLEARTEXT-TRAFFIC",
                    base_url,
                    method or "HTTP",
                    path,
                    f"Cleartext {method or 'HTTP'} request to {base_url}{path}",
                )

        if sens_qkeys and not allowlisted:
            _record(
                "MITM-SENSITIVE-URL-QUERY",
                base_url,
                method,
                path,
                f"Sensitive query parameter key(s) on {base_url}{path}: {', '.join(sens_qkeys)}",
            )

        dep_tls = _deprecated_tls_match(tls_ver)
        if dep_tls and not allowlisted:
            _record(
                "MITM-DEPRECATED-TLS",
                base_url,
                method,
                path,
                f"Negotiated deprecated TLS protocol {dep_tls} with {base_url}",
            )

        if not allowlisted:
            for c in cookies:
                if not isinstance(c, dict):
                    continue
                cname = str(c.get("name") or "").strip()
                if not cname:
                    continue
                missing: list[str] = []
                if not c.get("secure"):
                    missing.append(
                        "Secure (required for SameSite=None)"
                        if c.get("samesite") == "none"
                        else "Secure"
                    )
                if _SESSION_COOKIE_RE.search(cname) and not c.get("httponly"):
                    missing.append("HttpOnly")
                if missing:
                    _record(
                        "MITM-INSECURE-COOKIE",
                        base_url,
                        method,
                        path,
                        f"Set-Cookie '{cname}' missing {', '.join(missing)} on {base_url}{path}",
                    )

        if scheme == "https" and not allowlisted and isinstance(status, int) and 200 <= status < 500:
            hsts_issue = _hsts_missing_or_weak(sec_hdrs)
            if hsts_issue:
                _record(
                    "MITM-MISSING-HSTS",
                    base_url,
                    method,
                    path,
                    f"{hsts_issue} on {base_url}{path} (HTTP {status})",
                )

        acao = str(sec_hdrs.get("access-control-allow-origin") or "").strip().lower()
        acac = str(sec_hdrs.get("access-control-allow-credentials") or "").strip().lower()
        has_resp_session_cookie = any(
            isinstance(c, dict) and _SESSION_COOKIE_RE.search(str(c.get("name") or ""))
            for c in cookies
        )
        if acao and not allowlisted:
            if acao == "*" and acac == "true":
                _record(
                    "MITM-PERMISSIVE-CORS",
                    base_url,
                    method,
                    path,
                    f"Access-Control-Allow-Origin: * paired with Allow-Credentials: true on {base_url}{path}",
                    severity_override="medium",
                )
            elif acao == "null":
                _record(
                    "MITM-PERMISSIVE-CORS",
                    base_url,
                    method,
                    path,
                    f"Access-Control-Allow-Origin: null on {base_url}{path}",
                    severity_override="medium",
                )
            elif acao == "*" and (sens_hdrs or has_resp_session_cookie):
                auth_src = ", ".join(sens_hdrs) if sens_hdrs else "Set-Cookie session"
                _record(
                    "MITM-PERMISSIVE-CORS",
                    base_url,
                    method,
                    path,
                    f"Wildcard CORS on authenticated exchange ({auth_src}) to {base_url}{path}",
                    severity_override="low",
                )

    raw_items = sorted(
        grouped.values(),
        key=lambda item: (
            -C.SEV_ORDER.get(str(item["severity"]), 0),
            str(item["rule_id"]),
            str(item["endpoint"]),
        ),
    )

    total_before_cap = len(raw_items)
    truncated = limit > 0 and total_before_cap > limit
    if truncated:
        C.warn(f"mitmproxy: findings truncated from {total_before_cap} to {limit}")
        raw_items = raw_items[:limit]

    validated: list[dict[str, Any]] = []
    for item in raw_items:
        ep = str(item["endpoint"])
        loc_display = C.redact(f"{ep}{item['first_path']}")
        finding: dict[str, Any] = {
            "rule_id": item["rule_id"],
            "title": item["title"],
            "severity": item["severity"],
            "confidence": item["confidence"],
            "masvs": item["masvs"],
            "cwe": item["cwe"],
            "cwes": item["cwes"],
            "description": item["description"],
            "impact": item["impact"],
            "remediation": item["remediation"],
            "verify": item["verify"],
            "source": PLUGIN_NAME,
            "location": loc_display,
            "evidence": C.redact(item["first_detail"]),
            "snippet": "",
            "entity": {
                "type": "endpoint",
                "id": C.redact(ep),
                "package": C.redact(package),
            },
            "occurrences": int(item["occurrences"]),
            "locations": C.redact_data(item["locations"]),
            "locations_truncated": bool(item["locations_truncated"]),
        }
        try:
            canon = SC.from_plugin(finding, engine=PLUGIN_NAME, artefact=ARTEFACT_NAME)
            validated.append(canon.to_v1())
        except SC.SchemaValidationError as exc:
            C.warn(f"mitmproxy: skipped invalid finding {item['rule_id']}: {exc}")

    counts: dict[str, int] = {}
    for f in validated:
        sev = str(f.get("severity") or "info")
        counts[sev] = counts.get(sev, 0) + 1

    return validated, {
        "counts": counts,
        "hosts_observed": sorted(hosts_seen),
        "total_before_cap": total_before_cap,
        "truncated": truncated,
    }


def _write_passive_artefacts(
    *,
    apk_path: Path,
    workdir: Path,
    package: str,
    flows: list[dict[str, Any]],
    mitm_version: str,
    is_offline: bool,
    capture_source: str,
    live_meta: dict[str, Any],
    cfg: C.Config | dict | None,
) -> dict[str, Any]:
    findings, meta = findings_from_flows(flows, package=package, cfg=cfg)

    # One opaque window id per persisted analysis pass: endpoint records carry
    # it (with the target identity block) so a join never merges two
    # observations whose provenance cannot be told apart.  The flows
    # themselves are already sanitized (query/header/body values withheld at
    # capture time); the shared model keeps that guarantee for the endpoint
    # view.
    capture_id = uuid.uuid4().hex
    assessment = AC.assessment_block(workdir, apk=apk_path, cfg=cfg)
    endpoints = _endpoint_observations(
        flows, assessment=assessment, capture_id=capture_id,
    )

    passive_rel = Path(PASSIVE_RECORD_REL)
    passive_path = workdir / passive_rel
    passive_path.parent.mkdir(parents=True, exist_ok=True)
    passive_doc = C.redact_data({
        "schema_version": SC.SCHEMA_VERSION,
        "engine": PLUGIN_NAME,
        "mode": DEFAULT_MODE,
        "offline": is_offline,
        "capture_source": capture_source,
        "capture_id": capture_id,
        "mitmproxy_version": mitm_version,
        "package": package,
        "flows_analyzed": len(flows),
        "flows_recorded": min(len(flows), DEFAULT_MAX_RECORDED_FLOWS),
        "flows_truncated": len(flows) > DEFAULT_MAX_RECORDED_FLOWS,
        "hosts": meta["hosts_observed"],
        "flows": flows[:DEFAULT_MAX_RECORDED_FLOWS],
        "endpoints": endpoints,
        "live": live_meta,
        "assessment": assessment,
        "generated_at": C.now_iso(),
    })
    C.write_json(passive_path, passive_doc)

    out_doc = C.redact_data({
        "schema_version": SC.SCHEMA_VERSION,
        "engine": PLUGIN_NAME,
        "mode": DEFAULT_MODE,
        "offline": is_offline,
        "capture_source": capture_source,
        "capture_id": capture_id,
        "mitmproxy_version": mitm_version,
        # Engine provenance in the shape the plugin host forwards into the
        # run manifest (shallow str->str; empty versions are omitted).
        "tool_versions": C.provenance_tool_versions(
            (("mitmproxy", mitm_version),),
        ),
        "apk": apk_path.name,
        "package": package,
        "passive_artefact": PASSIVE_RECORD_REL,
        "flows_analyzed": len(flows),
        "hosts_observed": meta["hosts_observed"],
        "endpoints": endpoints,
        "findings": findings,
        "counts": meta["counts"],
        "total_before_cap": meta["total_before_cap"],
        "truncated": meta["truncated"],
        "assessment": assessment,
        "generated_at": C.now_iso(),
    })
    C.write_json(workdir / ARTEFACT_NAME, out_doc)
    C.ok(
        f"{apk_path.name}: mitmproxy passive analyzed {len(flows)} flow(s), "
        f"{len(findings)} finding(s)"
        + (f", {len(endpoints)} endpoint(s)" if endpoints else "")
    )
    return out_doc


def scan_apk(
    apk_path: Path,
    workdir: Path,
    *,
    cfg: C.Config | dict | None = None,
    max_timeout: float | None = None,
) -> dict[str, Any]:
    """Run strictly passive mitmproxy capture or offline flow analysis and persist results."""
    c = C.as_config(cfg)
    if not is_enabled(c):
        raise MitmproxyStageError(
            "disabled by config (analyzers.mitmproxy.enabled=false)",
            outcome="not_run",
        )

    configured_mode(c)
    apk_path = Path(apk_path)
    workdir = Path(workdir)
    if not apk_path.is_file():
        raise MitmproxyStageError(f"APK not found: {apk_path}", outcome="error")
    workdir.mkdir(parents=True, exist_ok=True)

    # Clear stale canonical artefact before starting, never letting unlink failure block a scan.
    stale_art = workdir / ARTEFACT_NAME
    try:
        stale_art.unlink(missing_ok=True)
    except OSError as exc:
        C.warn(f"mitmproxy: could not remove stale {ARTEFACT_NAME}: {exc}")

    package = _resolve_package(apk_path, workdir, cfg=c)
    sec = _mitmproxy_cfg(c)
    max_file_bytes = _positive_int(sec.get("max_file_bytes"), DEFAULT_MAX_FILE_BYTES, minimum=1024)
    timeout_limit = float(timeout_sec(c))
    if max_timeout is not None and max_timeout > 0:
        timeout_limit = min(timeout_limit, float(max_timeout))

    capture = resolve_capture_file(workdir, cfg=c)
    mitm_version = ""
    capture_source = ""
    live_meta: dict[str, Any] = {}
    is_offline = capture is not None

    if capture is not None:
        ext = capture.suffix.lower()
        capture_source = f"file:{capture.name}"
        if ext == ".har":
            raw_bytes = _read_bounded_bytes(capture, max_file_bytes)
            try:
                har_doc = json.loads(raw_bytes.decode("utf-8", errors="replace"))
            except ValueError as exc:
                raise MitmproxyStageError(
                    f"invalid HAR JSON in {capture.name}: {exc}",
                    outcome="error",
                ) from exc
            flows = parse_har_data(har_doc)
        elif ext in (".jsonl", ".ndjson", ".json"):
            raw_bytes = _read_bounded_bytes(capture, max_file_bytes)
            try:
                flows = parse_jsonl_flows(raw_bytes.decode("utf-8", errors="replace"))
            except ValueError as exc:
                raise MitmproxyStageError(
                    f"invalid JSON/JSONL flows in {capture.name}: {exc}",
                    outcome="error",
                ) from exc
        else:
            flows, mitm_version = decode_mitm_capture(capture, cfg=c, timeout=timeout_limit)
    else:
        capture_source = "live_loopback_passive"
        flows, mitm_version, live_meta = capture_live_passive(
            apk_path,
            workdir,
            cfg=c,
            max_timeout=timeout_limit,
        )

    return _write_passive_artefacts(
        apk_path=apk_path,
        workdir=workdir,
        package=package,
        flows=flows,
        mitm_version=mitm_version,
        is_offline=is_offline,
        capture_source=capture_source,
        live_meta=live_meta,
        cfg=c,
    )
