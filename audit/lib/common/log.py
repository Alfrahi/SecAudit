"""Structured logging primitives shared by every stage and plugin module."""
from __future__ import annotations

import os
import re
import sys
import time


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
    # CR/LF are removed outright; every other C0 control (incl. ANSI escapes)
    # is dropped from the module prefix, so neither field can inject escapes.
    clean_mod = _LOG_MODULE_CTRL_RE.sub("",
                       str(module).replace("\r", "").replace("\n", "")).strip() if module else ""
    pfx = f"{clean_mod}: " if clean_mod else ""
    print(f"{_log_ts()}[{tag}] {pfx}{_sanitize_msg(msg)}", file=stream or sys.stdout, flush=True)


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
