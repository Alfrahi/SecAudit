"""Subprocess execution and minimal child environments.

Every external tool call goes through ``run()`` here so the project-wide rule
("argv lists only, never a shell string") is enforced in one place.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

from .config import Config


# Minimal child environment for external-tool subprocesses: enough to locate
# tools and run Python, but never host credentials (MOBSF_API_KEY, NVD_API_KEY,
# .env secrets, ...).  Opt back in to the full environment via config.
_TOOL_ENV_ALLOWLIST = (
    "PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR",
    "SystemRoot", "SystemDrive", "windir",
    "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR",
    "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
)


def child_env(cfg: Config | dict | None = None) -> dict[str, str]:
    """Minimal environment for an external-tool child process.

    Plugins and analyzer lib modules use this so every out-of-process tool
    inherits the same posture: only the allowlisted variables plus a marker
    isolating the child from ``.env`` reloading, unless
    ``plugins.inherit_env`` explicitly opts into the full environment.
    """
    from .. import common as C
    if bool(C.as_config(cfg).get("plugins", {}).get("inherit_env", False)):
        return dict(os.environ)
    env = {k: os.environ[k] for k in _TOOL_ENV_ALLOWLIST if k in os.environ}
    env["SECAUDIT_PLUGIN_ISOLATED"] = "1"
    return env


def _coerce_output(val) -> str:
    """Normalise CapturedProcess/TimeoutExpired stdout or stderr to text."""
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def run(
    cmd,
    cwd=None,
    timeout=None,
    check=False,
    env=None,
    capture=True,
    progress_interval: float | None = None,
    progress_label: str | None = None,
) -> subprocess.CompletedProcess:
    """Run a command. Returns CompletedProcess; raises on timeout when check=True.

    Only the argv-list form is accepted.  A command string would be handed to
    a shell, so any untrusted value that reaches it (APK names, package ids,
    hosts from the app under test) could be interpreted as shell syntax.  A
    shell is genuinely needed only rarely; pass ["sh", "-c", ...] explicitly.

    When ``progress_interval`` is positive (or omitted on commands with
    ``timeout >= 60`` where it defaults to 30s), emits periodic ``info()``
    progress heartbeats while waiting.

    If ``env`` is a complete minimal child environment produced by
    :func:`child_env` under the isolated posture, it is used verbatim; a partial
    ``env`` overlay is still merged over the process environment for
    backward compatibility with callers that only need to add ``JAVA_HOME``.
    """
    from .. import common as C
    if isinstance(cmd, str):
        raise TypeError("run() requires a list of argv entries, not a string; "
                        "pass ['sh', '-c', ...] when a shell is genuinely required")
    shown = " ".join(map(str, cmd))
    e = dict(os.environ)
    if env:
        if env.get("SECAUDIT_PLUGIN_ISOLATED") == "1":
            e = dict(env)
        else:
            e.update(env)

    if progress_interval is None:
        interval = 30.0 if (timeout is not None and timeout >= 60) else None
    elif progress_interval > 0:
        interval = float(progress_interval)
    else:
        interval = None

    stop_event: "C.threading.Event | None" = None  # type: ignore[attr-defined]
    hb_thread = None
    if interval is not None:
        label = progress_label or (Path(str(cmd[0])).name if cmd else "command")
        import time
        started = time.monotonic()
        stop_event = C.threading.Event()

        def _heartbeat() -> None:
            while not stop_event.wait(interval):
                elapsed = max(1, int(round(time.monotonic() - started)))
                budget = f"/{int(timeout)}s" if timeout else ""
                C.info(f"still running: {label} ({elapsed}s{budget} elapsed)")

        hb_thread = C.threading.Thread(target=_heartbeat, daemon=True)
        hb_thread.start()

    try:
        p = C.subprocess.run(
            cmd,
            shell=False,
            cwd=cwd,
            timeout=timeout,
            env=e,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            text=True,
            errors="replace",
        )
    except subprocess.TimeoutExpired as exc:
        if check:
            raise
        C.warn(f"timeout ({timeout}s): {C.redact(shown)}")
        raw_out = getattr(exc, "output", None)
        if raw_out is None:
            raw_out = getattr(exc, "stdout", None)
        out_str = C.redact(_coerce_output(raw_out))
        err_tail = C.redact(_coerce_output(getattr(exc, "stderr", None)).strip())
        timeout_msg = f"timeout after {timeout}s"
        err_str = f"{err_tail}\n{timeout_msg}" if err_tail else timeout_msg
        return subprocess.CompletedProcess(cmd, 124, out_str, err_str)
    finally:
        if stop_event is not None:
            stop_event.set()
        if hb_thread is not None:
            hb_thread.join(timeout=1.0)

    if check and p.returncode != 0:
        C.die(f"command failed ({p.returncode}): {C.redact(shown)}\n{C.redact((p.stderr or '')[-2000:])}")
    return p
