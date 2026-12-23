"""Structured logging primitives shared by every stage and plugin module."""
from __future__ import annotations

import json
import os
import re
import sys
import time


LOG_QUIET = -1
LOG_NORMAL = 0
LOG_VERBOSE = 1

_LOG_FORMAT: str | None = None
_VERBOSITY: int = LOG_NORMAL

_VALID_LOG_FORMATS = ("text", "json")

# Maps internal tag -> (JSON level name, minimum verbosity required to emit).
_LOG_LEVEL_MAP: dict[str, tuple[str, int]] = {
    "d": ("debug", LOG_VERBOSE),
    "i": ("info", LOG_NORMAL),
    "+": ("log", LOG_NORMAL),
    "ok": ("ok", LOG_NORMAL),
    "!": ("warn", LOG_QUIET),
    "x": ("error", LOG_QUIET),
}


def set_log_format(fmt: str | None) -> str | None:
    """Override the output format (``'text'``, ``'json'``, or ``None`` for env fallback).

    Returns the previous override value so callers can restore it.
    """
    global _LOG_FORMAT
    prev = _LOG_FORMAT
    if fmt is None:
        _LOG_FORMAT = None
    else:
        norm = str(fmt).strip().lower()
        if norm not in _VALID_LOG_FORMATS:
            raise ValueError(f"unsupported log format: {fmt!r} (expected one of {_VALID_LOG_FORMATS})")
        _LOG_FORMAT = norm
    return prev


def get_log_format() -> str:
    """Return the active log format (``'text'`` or ``'json'``)."""
    if _LOG_FORMAT is not None:
        return _LOG_FORMAT
    val = os.environ.get("SECAUDIT_LOG_FORMAT", "").strip().lower()
    if val == "json":
        return "json"
    return "text"


def set_verbosity(level: int) -> int:
    """Set the active verbosity level (``LOG_QUIET``, ``LOG_NORMAL``, or ``LOG_VERBOSE``).

    Returns the previous verbosity level so callers can restore it.
    """
    global _VERBOSITY
    prev = _VERBOSITY
    _VERBOSITY = int(level)
    return prev


def get_verbosity() -> int:
    """Return the active verbosity level."""
    return _VERBOSITY


def _log_ts() -> str:
    """Return an ``HH:MM:SS `` prefix when ``SECAUDIT_LOG_TS`` is truthy."""
    val = os.environ.get("SECAUDIT_LOG_TS", "").strip().lower()
    if val in ("1", "true", "yes", "on"):
        return time.strftime("%H:%M:%S ")
    return ""


# Control characters are neutralised in log messages so APK/tool-derived text
# can neither inject terminal escapes nor forge structured "[tag]" lines.  CR
# and LF are rendered as visible escapes so every structured record stays on
# one line; a literal tab is harmless and kept as-is.
_LOG_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\r\n]")
# Stripped whole, not byte-by-byte: an ANSI CSI sequence would otherwise leave
# its printable argument debris ("[31m") behind in the prefix.
_LOG_MODULE_CTRL_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b|[\x00-\x08\x0b-\x1f\x7f]")
_LOG_CTRL_ESCAPES = {"\r": "\\r", "\n": "\\n"}


def _sanitize_msg(msg: str) -> str:
    """Render control characters (incl. CR/LF) as visible escapes."""
    return _LOG_CTRL_RE.sub(
        lambda m: _LOG_CTRL_ESCAPES.get(m.group(0), "\\x%02x" % ord(m.group(0))),
        str(msg),
    )


def _emit_log(tag: str, msg: str = "", *, module: str = "", stream=None) -> None:
    """Format and flush a structured log line."""
    level, min_verb = _LOG_LEVEL_MAP.get(tag, (tag, LOG_NORMAL))
    if _VERBOSITY < min_verb:
        return
    # CR/LF are removed outright; every other C0 control (incl. ANSI escapes)
    # is dropped from the module prefix, so neither field can inject escapes.
    clean_mod = _LOG_MODULE_CTRL_RE.sub("",
                       str(module).replace("\r", "").replace("\n", "")).strip() if module else ""
    clean_msg = _sanitize_msg(msg)
    out_stream = stream or sys.stdout
    if get_log_format() == "json":
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "level": level,
            "module": clean_mod,
            "msg": clean_msg,
        }
        print(json.dumps(record, ensure_ascii=True), file=out_stream, flush=True)
        return
    pfx = f"{clean_mod}: " if clean_mod else ""
    print(f"{_log_ts()}[{tag}] {pfx}{clean_msg}", file=out_stream, flush=True)


def debug(msg: str = "", *, module: str = "") -> None:
    _emit_log("d", msg, module=module)


def log(msg: str = "", *, module: str = "") -> None:
    _emit_log("+", msg, module=module)


def ok(msg: str = "", *, module: str = "") -> None:
    _emit_log("ok", msg, module=module)


def warn(msg: str = "", *, module: str = "") -> None:
    _emit_log("!", msg, module=module)


def err(msg: str = "", *, module: str = "") -> None:
    _emit_log("x", msg, module=module, stream=sys.stderr)


def info(msg: str = "", *, module: str = "") -> None:
    _emit_log("i", msg, module=module)


def die(msg: str, code: int = 2):
    from .. import common as C
    C.err(f"FATAL: {msg}")
    sys.exit(code)
