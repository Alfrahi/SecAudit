"""Structured logging primitives shared by every stage and plugin module."""
from __future__ import annotations

import os
import sys
import time


def _log_ts() -> str:
    """Return an ``HH:MM:SS `` prefix when ``SECAUDIT_LOG_TS`` is truthy."""
    val = os.environ.get("SECAUDIT_LOG_TS", "").strip().lower()
    if val in ("1", "true", "yes", "on"):
        return time.strftime("%H:%M:%S ")
    return ""


def _emit_log(tag: str, msg: str = "", *, module: str = "", stream=None) -> None:
    """Format and flush a structured log line."""
    clean_mod = str(module).replace("\r", "").replace("\n", "").strip() if module else ""
    pfx = f"{clean_mod}: " if clean_mod else ""
    print(f"{_log_ts()}[{tag}] {pfx}{msg}", file=stream or sys.stdout, flush=True)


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
