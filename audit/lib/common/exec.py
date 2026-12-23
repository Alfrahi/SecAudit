"""Subprocess execution and minimal child environments.

Every external tool call goes through ``run()`` here so the project-wide rules
are enforced in one place: argv lists only (never a shell string), a minimal
child environment, stdin detached, and — on timeout or Ctrl-C — the *whole*
process group is reaped so a tool cannot orphan workers.  Captured output is
bounded per stream, so a runaway analyzer cannot exhaust host memory.

``run_bounded()`` is the one-shot profile of the same rules for callers that
need the result as data (the plugin host, the AI local provider, the direct
analyzer launchers): bounded head/tail captures with truncation flags, an
optional stdin payload, and the process-group/timeout/environment contract
shared with ``run()``.

``spawn_detached()`` starts a long-running background child (such as the local
ZAP daemon or Android emulator) under the same argv-list, credential-free
environment, session/process-group isolation, and explicit stdio contract.

The environment contract: a :func:`child_env` environment (carrying the
``SECAUDIT_PLUGIN_ISOLATED`` marker) is passed to the child verbatim; any
other ``env=`` overlay is merged over the process environment with
credential-shaped variables stripped from both sides (``is_credential_env_key``),
so non-plugin children — the JVM analyzers, adb, docker — never inherit host
or ``.env`` credentials even though the base environment is otherwise
inherited.  A secret a tool genuinely needs travels through an argv-free
0600 file channel instead (see ``lib/sca.py`` for the NVD key and
``lib/mobsf.py`` for the MobSF container key).
"""
from __future__ import annotations

import os
import re
import signal
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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

# Upper bound on bytes retained per captured stream.  Tools normally emit far
# less; the cap only bites on runaway/hostile output, where holding everything
# in memory would be a denial-of-service against the host.
_MAX_CAPTURE_BYTES = 8 * 1024 * 1024
_READ_CHUNK = 64 * 1024
# How long to wait for reader threads after the child exits before giving the
# caller whatever was captured (a leaked grandchild can hold the pipe open).
_READER_JOIN_TIMEOUT = 5.0
# Finest heartbeat cadence: a smaller value logs thousands of lines a second.
_MIN_PROGRESS_INTERVAL = 0.05
# Wait granted to a child launched after its stage deadline has already passed.
# A positive floor keeps the ordinary timeout path (kill the group, report 124)
# instead of introducing a second failure mode for an exhausted budget.
_DEADLINE_FLOOR = 1.0


def child_env(cfg: Config | dict | None = None) -> dict[str, str]:
    """Minimal environment for an external-tool child process.

    Plugins and analyzer lib modules use this so every out-of-process tool
    inherits the same posture: only the allowlisted variables plus a marker
    isolating the child from ``.env`` reloading, unless
    ``plugins.inherit_env`` explicitly opts into the (credential-stripped)
    process environment — ``run()`` applies the same
    ``is_credential_env_key`` filter to that merge path, so even the opt-in
    never hands an API key or cloud credential to a child.
    """
    from .. import common as C
    if bool(C.as_config(cfg).get("plugins", {}).get("inherit_env", False)):
        return dict(os.environ)
    env = {k: os.environ[k] for k in _TOOL_ENV_ALLOWLIST if k in os.environ}
    env["SECAUDIT_PLUGIN_ISOLATED"] = "1"
    return env


# Credential-shaped variable names that must never reach a child through the
# default (non-isolated) environment path.  The suffix rule mirrors the
# emulator boot-environment stripping in ``lib/device.py``; the exact names
# and the prefix family catch the well-known CI/cloud credential variables
# whose names carry no credential suffix.  This is a *best-effort* denylist:
# it keys on variable names only, so value-embedded credentials (a URL with
# userinfo, for instance) are out of its scope by design, and a name that
# carries none of these suffixes is not stripped even when its value is a
# secret.  A tool that genuinely needs a secret must use an argv-free 0600
# file channel, never the environment.
_CREDENTIAL_ENV_EXACT = frozenset({
    "MOBSF_API_KEY", "ZAP_API_KEY", "NVD_API_KEY",
    "SECAUDIT_TOOLCHAIN_TOKEN", "GH_TOKEN", "GITHUB_TOKEN", "GITLAB_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS", "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
})
_CREDENTIAL_ENV_SUFFIX_RE = re.compile(
    r"(?:API_KEY|APIKEY|TOKENS?|SECRETS?|PASSWORDS?|PASS(?:WD)?|_KEYS?|CREDENTIALS?)$",
    re.IGNORECASE,
)
_CREDENTIAL_ENV_PREFIXES = ("AZURE_",)


def is_credential_env_key(key: str) -> bool:
    """True when a variable name marks a credential rather than tool config.

    Best-effort by name shape (see the denylist comment above): singular and
    plural credential suffixes, the explicit CI/cloud names, and the AZURE_
    prefix family.
    """
    up = key.strip().upper()
    if up in _CREDENTIAL_ENV_EXACT:
        return True
    if up.startswith(_CREDENTIAL_ENV_PREFIXES):
        return True
    return bool(_CREDENTIAL_ENV_SUFFIX_RE.search(up))


def _credential_free_env(env: dict[str, str]) -> dict[str, str]:
    """Drop credential-shaped variables from ``env``, preserving order."""
    return {k: v for k, v in env.items() if not is_credential_env_key(k)}


def _prepare_env(
    env: dict[str, str] | None,
    *,
    inherit_env: bool = True,
) -> dict[str, str]:
    """Build a credential-free child environment for subprocess execution.

    An environment produced by :func:`child_env` under the isolated posture
    (carrying ``SECAUDIT_PLUGIN_ISOLATED=1``) is returned verbatim.  When
    ``inherit_env`` is False, only ``env`` is used (never ``os.environ``),
    still stripped of credential-shaped keys.  Otherwise, ``env`` is merged
    over the process environment after credential-shaped keys are stripped
    from both sides.
    """
    from .. import common as C
    if env and env.get("SECAUDIT_PLUGIN_ISOLATED") == "1":
        return dict(env)
    if not inherit_env:
        base = dict(env or {})
        dropped = sorted(k for k in base if is_credential_env_key(k))
        if dropped:
            C.warn(f"credential-shaped environment variable(s) "
                   f"{', '.join(dropped)} stripped from the child "
                   f"environment; pass secrets via an argv-free 0600 "
                   f"file channel (see lib/sca.py / lib/mobsf.py)")
        return _credential_free_env(base)
    e = _credential_free_env(dict(os.environ))
    if env:
        dropped = sorted(k for k in env if is_credential_env_key(k))
        if dropped:
            C.warn(f"credential-shaped overlay variable(s) "
                   f"{', '.join(dropped)} stripped from the child "
                   f"environment; pass secrets via an argv-free 0600 "
                   f"file channel (see lib/sca.py / lib/mobsf.py)")
        e.update(_credential_free_env(env))
    return e


def _coerce_output(val) -> str:
    """Normalise CapturedProcess/TimeoutExpired stdout or stderr to text."""
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def _kill_tree(proc: subprocess.Popen) -> None:
    """Kill the child and every process in its group (best-effort).

    POSIX: the child is its own session leader (``start_new_session``), so the
    whole group is signalled and grandchildren die with it.  Windows has no
    equivalent ``killpg``: ``CREATE_NEW_PROCESS_GROUP`` only affects console
    Ctrl-C delivery, so ``proc.kill()`` reaches the direct child alone and a
    grandchild it spawned (a JVM launcher, for instance) can outlive the
    timeout.  Killing a Windows tree correctly needs a Job Object; until one is
    wired in this is a documented limitation on non-POSIX hosts.
    """
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:  # pragma: no cover - non-POSIX
            proc.kill()
    except (ProcessLookupError, OSError):
        try:
            proc.kill()
        except Exception:
            pass


def kill_process_tree(proc: subprocess.Popen[Any], *, wait_timeout: float = 5.0) -> None:
    """Terminate ``proc`` and its process group, then reap it up to ``wait_timeout``s."""
    _kill_tree(proc)
    if wait_timeout > 0:
        try:
            proc.wait(timeout=wait_timeout)
        except (subprocess.TimeoutExpired, OSError):
            pass


def _pump(
    stream,
    limit: int,
    *,
    tail: bool,
    annotate_truncation: bool = True,
    on_overflow: Callable[[], None] | None = None,
) -> tuple[str, bool]:
    """Read ``stream`` to EOF, retaining at most ``limit`` bytes.

    ``tail=False`` keeps the head (stdout: deterministic prefix for parsers);
    ``tail=True`` keeps the last bytes (stderr: the diagnostic is at the end).
    Reading continues past the cap so the child never blocks on a full pipe,
    unless ``on_overflow`` is supplied on a head-capped stream to terminate
    and stop draining a runaway child immediately.
    """
    chunks: deque[bytes] = deque()
    kept = 0
    truncated = False
    while True:
        read = getattr(stream, "read1", None) or stream.read
        chunk = read(_READ_CHUNK)
        if not chunk:
            break
        if not isinstance(chunk, bytes):
            chunk = str(chunk).encode("utf-8", errors="replace")
        if kept + len(chunk) <= limit:
            chunks.append(chunk)
            kept += len(chunk)
            continue
        truncated = True
        if not tail:
            room = limit - kept
            if room > 0:
                chunks.append(chunk[:room])
                kept += room
            if on_overflow is not None:
                on_overflow()
                break
            continue
        chunks.append(chunk)
        kept += len(chunk)
        while chunks and kept - len(chunks[0]) >= limit:
            kept -= len(chunks.popleft())
        if kept > limit and chunks:
            excess = kept - limit
            chunks[0] = chunks[0][excess:]
            kept -= excess
    text = b"".join(chunks).decode("utf-8", errors="replace")
    if not truncated or not annotate_truncation:
        return text, truncated
    note = f"output truncated at {limit} bytes"
    return (f"... ({note}; showing tail)\n{text}" if tail else f"{text}\n... ({note})"), True


def _capture(
    stream,
    results: dict[str, tuple[str, bool]],
    name: str,
    limit: int,
    *,
    tail: bool,
    label: str = "command",
    annotate_truncation: bool = True,
    on_overflow: Callable[[], None] | None = None,
    errors: dict[str, str] | None = None,
) -> None:
    """Read one stream to EOF into ``results[name]``.

    A failed read must not silently erase the stream: the caller is warned and
    the retained text says the output was LOST, so a genuinely empty result is
    never confused with one that could not be captured.
    """
    from .. import common as C
    try:
        results[name] = _pump(
            stream,
            limit,
            tail=tail,
            annotate_truncation=annotate_truncation,
            on_overflow=on_overflow,
        )
    except Exception as exc:
        # label and the exception text are app/tool-sourced; a command line can
        # carry a `--nvdApiKey <key>` or URL credentials, so both are masked.
        err_msg = f"{type(exc).__name__}: {C.redact(str(exc))}"
        C.warn(f"failed to capture {name} of {C.redact(label)}: {err_msg}")
        if errors is not None:
            errors[name] = err_msg
        results[name] = (f"... (capture of {name} failed: {type(exc).__name__})", False)


def _round_timeout(value: float) -> float | int:
    """Normalise a wait for readable log lines.

    A deadline-derived budget is a fractional monotonic delta; passing it
    through untouched makes the timeout message read "timeout after
    0.2998291s".  Whole seconds keep the integer form the rest of the module
    already logs ("timeout after 1s" - so a float ``timeout=30.0`` and an
    integer ``timeout=30`` render identically) and a fractional remainder
    keeps two decimals: enough precision for a stage budget, not enough to be
    noise.  The wait itself is unaffected - 30 and 30.0 are the same duration.
    """
    val = float(value)
    return int(val) if val.is_integer() else round(val, 2)


def run(
    cmd,
    cwd=None,
    timeout=None,
    check=False,
    env=None,
    capture=True,
    progress_interval: float | None = None,
    progress_label: str | None = None,
    deadline: float | None = None,
    stdout_file: Any = None,
) -> subprocess.CompletedProcess:
    """Run a command. Returns CompletedProcess; raises on timeout when check=True.

    Only the argv-list form is accepted.  A command string would be handed to
    a shell, so any untrusted value that reaches it (APK names, package ids,
    hosts from the app under test) could be interpreted as shell syntax.  A
    shell is genuinely needed only rarely; pass ["sh", "-c", ...] explicitly.

    The child runs in its own session/process group with stdin detached.  On
    timeout (or Ctrl-C) the whole group is killed, so helpers that leave a JVM
    or worker behind cannot outlive the stage.  Captured output is bounded to
    ``_MAX_CAPTURE_BYTES`` per stream.

    ``stdin`` is detached (``DEVNULL``) deliberately: every tool this pipeline
    drives takes its input from argv, and inheriting the operator's terminal
    would let a tool's interactive prompt consume the ``dynamic`` stage's own
    duration prompt or hang a stage forever.  A tool that genuinely needs a
    stdin payload is launched by its own module via ``subprocess.run(input=…)``
    (see ``lib/ai.py``), never through here.

    When ``progress_interval`` is positive (or omitted on commands with
    ``timeout >= 60`` where it defaults to 30s), emits periodic ``info()``
    progress heartbeats while waiting.

    If ``env`` is a complete minimal child environment produced by
    :func:`child_env` under the isolated posture, it is used verbatim; a partial
    ``env`` overlay is merged over the process environment after credential-
    shaped variables are stripped from both sides (``is_credential_env_key``),
    so the backward-compatible merge that only needs to add ``JAVA_HOME``
    cannot also hand the host's or ``.env``'s credentials to the child.  A
    tool that genuinely needs a secret receives it through an argv-free 0600
    file channel (``lib/sca.py``, ``lib/mobsf.py``), never the environment.

    ``deadline`` is an absolute ``time.monotonic()`` stamp for the whole stage:
    the child is waited on for at most ``min(timeout, deadline - now)``.  It is
    the shared contract for stage budgets (``config.json: budgets``), so a
    stage hands the same stamp to every child it launches instead of
    re-deriving a per-child timeout by hand.  An already-expired deadline
    degrades to ``_DEADLINE_FLOOR`` seconds rather than refusing to launch: the
    child still starts, is reaped under the ordinary timeout path, and the
    caller gets the same ``124``/``TimeoutExpired`` contract it always got.

    When ``stdout_file`` is supplied (an open writable binary file object or
    file descriptor), stdout streams directly to it without buffering or UTF-8
    decoding — suitable for binary payloads such as ``adb exec-out screencap``.
    When combined with ``capture=False``, stderr is sent to ``DEVNULL``.
    """
    from .. import common as C
    if isinstance(cmd, str):
        raise TypeError("run() requires a list of argv entries, not a string; "
                        "pass ['sh', '-c', ...] when a shell is genuinely required")
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            remaining = _DEADLINE_FLOOR
        budget = float(timeout) if timeout is not None else None
        timeout = remaining if budget is None else min(budget, remaining)
    if timeout is not None:
        # Normalised on *both* paths, so a deadline-derived budget and a plain
        # ``timeout=`` render identically (30 and 30.0 both log "30s", 0.3
        # keeps one meaningful decimal) and no caller sees the message format
        # change depending on which argument bound the wait.
        timeout = _round_timeout(timeout)
    # Display-only rendering of the command line.  It is redacted once here and
    # reused by every log path (capture failure, reader-thread warning, timeout,
    # failure) so no new call site can forget to mask a `--nvdApiKey <key>` or a
    # URL credential that a caller placed in argv.
    shown = " ".join(map(str, cmd))
    shown_log = C.redact(shown)
    # Default path: the child inherits the process environment minus
    # credential-shaped variables, and the caller's overlay is filtered by the
    # same rule before merging.  The isolated path (child_env()) is used
    # verbatim — its allowlist already excludes host credentials.
    e = _prepare_env(env)

    if progress_interval is None:
        interval = 30.0 if (timeout is not None and timeout >= 60) else None
    elif progress_interval > 0:
        # Floor the interval: an explicit 1ms heartbeat would emit ~1000 log
        # lines per second for the whole run, which is spam, not progress.
        interval = max(float(progress_interval), _MIN_PROGRESS_INTERVAL)
    else:
        interval = None

    stop_event: "C.threading.Event | None" = None
    hb_thread = None
    if interval is not None:
        label = progress_label or (Path(str(cmd[0])).name if cmd else "command")
        started = time.monotonic()
        stop_event = C.threading.Event()

        def _heartbeat() -> None:
            while not stop_event.wait(interval):
                elapsed = max(1, int(round(time.monotonic() - started)))
                budget = f"/{int(timeout)}s" if timeout else ""
                C.info(f"still running: {label} ({elapsed}s{budget} elapsed)")

        hb_thread = C.threading.Thread(target=_heartbeat, daemon=True)
        hb_thread.start()

    popen_kwargs = {
        "shell": False,
        "cwd": cwd,
        "env": e,
        "stdin": subprocess.DEVNULL,
        "stdout": stdout_file if stdout_file is not None else (subprocess.PIPE if capture else None),
        "stderr": subprocess.PIPE if capture else (subprocess.DEVNULL if stdout_file is not None else None),
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    elif os.name == "nt":  # pragma: no cover - non-POSIX
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

    results: dict[str, tuple[str, bool]] = {}
    readers: list = []
    proc = None
    timed_out = False
    # One try/finally spans launch *and* wait: if Popen itself raises (missing
    # binary, EMFILE...) the heartbeat must still be stopped, or it logs for
    # the rest of the process lifetime.
    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
        if capture:
            streams = (("stderr", True),) if stdout_file is not None else (("stdout", False), ("stderr", True))
            for name, tail in streams:
                stream = getattr(proc, name)
                if stream is None:
                    continue
                th = threading.Thread(
                    target=_capture,
                    args=(stream, results, name, _MAX_CAPTURE_BYTES),
                    kwargs={"tail": tail, "label": shown_log}, daemon=True,
                )
                th.start()
                readers.append(th)
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_tree(proc)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:  # pragma: no cover - unkillable child
                proc.kill()
    except KeyboardInterrupt:
        # The child is in its own session, so the terminal's SIGINT reaches
        # only us; reap the group before propagating the interrupt.
        if proc is not None:
            _kill_tree(proc)
            try:
                proc.wait(timeout=5)
            except (subprocess.TimeoutExpired, OSError):
                pass
        raise
    finally:
        if stop_event is not None:
            stop_event.set()
        if hb_thread is not None:
            hb_thread.join(timeout=1.0)
        for th in readers:
            # A child that leaked a grandchild holding the pipe can keep EOF
            # away past the join deadline; warn instead of blocking the caller.
            th.join(timeout=_READER_JOIN_TIMEOUT)
            if th.is_alive():
                from .. import common as C
                C.warn(f"output reader thread for {shown_log} did not finish within "
                       f"{_READER_JOIN_TIMEOUT}s; captured output may be incomplete")

    # Truncation notes are already embedded in the retained text.
    out_text = results.get("stdout", ("", False))[0]
    err_text = results.get("stderr", ("", False))[0]

    if timed_out:
        if check:
            raise subprocess.TimeoutExpired(cmd, timeout, output=out_text, stderr=err_text)
        C.warn(f"timeout ({timeout}s): {shown_log}")
        err_tail = C.redact(err_text.strip())
        timeout_msg = f"timeout after {timeout}s"
        err_str = f"{err_tail}\n{timeout_msg}" if err_tail else timeout_msg
        return subprocess.CompletedProcess(cmd, 124, C.redact(out_text), err_str)

    p = subprocess.CompletedProcess(cmd, proc.returncode, out_text, err_text)
    if check and p.returncode != 0:
        C.die(f"command failed ({p.returncode}): {shown_log}\n{C.redact((p.stderr or '')[-2000:])}")
    return p


@dataclass
class BoundedResult:
    """Outcome of one bounded subprocess execution (see :func:`run_bounded`).

    ``stdout``/``stderr`` are the retained head/tail captures; the
    ``*_truncated`` flags say when the child emitted more than the retention
    cap, so a caller can distinguish a complete capture from a clipped one
    instead of silently parsing half a payload.
    """

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_sec: float
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    stdout_error: str = ""
    stderr_error: str = ""


def _feed_stdin(stream, payload: bytes) -> None:
    """Write a stdin payload to the child, then close the pipe.

    Runs on its own thread so a child that never reads stdin cannot deadlock
    the caller against a full pipe.  A failed write (child exited before
    consuming the payload) is not fatal: the exit status and captured streams
    still describe the run.
    """
    try:
        stream.write(payload)
        stream.flush()
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


def run_bounded(
    cmd,
    *,
    input: str | bytes | None = None,
    timeout: float | None = None,
    deadline: float | None = None,
    env: dict[str, str] | None = None,
    cwd=None,
    max_output_bytes: int = _MAX_CAPTURE_BYTES,
    max_stderr_bytes: int | None = None,
    abort_on_stdout_overflow: bool = False,
    annotate_truncation: bool = True,
    on_kill: Callable[[], None] | None = None,
) -> BoundedResult:
    """Run ``cmd`` with hard memory bounds on everything the host retains.

    The one-shot profile behind the plugin host, the AI local provider, and
    the direct analyzer launchers: argv lists only (a string is refused, as
    in :func:`run`), the child in its own session/process group, a
    credential-safe environment (same verbatim-vs-merge contract as
    :func:`run`), stdout retained as a head cap and stderr as a tail cap —
    each with a truncation flag — an optional stdin payload written from a
    worker thread (so a child that never reads it cannot deadlock the pipe),
    and on timeout (or Ctrl-C) the whole process group is killed so no
    grandchild outlives the call.  Retained output never exceeds
    ``max_output_bytes`` on stdout (or ``max_stderr_bytes`` on stderr,
    defaulting to ``max_output_bytes``); reading continues past the cap so the
    child never blocks on a full pipe unless ``abort_on_stdout_overflow=True``
    requests immediate process-group termination when stdout overflows.
    When ``annotate_truncation=False``, truncated stream text is returned
    without appending/prepending truncation marker lines.  ``on_kill``, if
    provided, runs once immediately after ``_kill_tree`` on timeout, overflow,
    or interrupt (for example, to force-remove an ephemeral container).

    ``deadline`` is an absolute ``time.monotonic()`` stamp; an
    already-expired deadline degrades to ``_DEADLINE_FLOOR`` like
    :func:`run`.  ``Popen`` failures (missing binary, fd exhaustion) raise
    ``OSError`` for the caller to classify.
    """
    from .. import common as C
    if isinstance(cmd, str):
        raise TypeError("run_bounded() requires a list of argv entries, not a string; "
                        "pass ['sh', '-c', ...] when a shell is genuinely required")
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            remaining = _DEADLINE_FLOOR
        timeout = remaining if timeout is None else min(float(timeout), remaining)
    e = _prepare_env(env)
    limit = max(1, int(max_output_bytes))
    stderr_limit = limit if max_stderr_bytes is None else max(1, int(max_stderr_bytes))
    payload: bytes | None = None
    if input is not None:
        payload = input if isinstance(input, bytes) else str(input).encode("utf-8")

    started = time.monotonic()
    shown_log = C.redact(" ".join(map(str, cmd)))
    popen_kwargs: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "stdin": subprocess.PIPE if payload is not None else subprocess.DEVNULL,
        "env": e,
    }
    if cwd is not None:
        popen_kwargs["cwd"] = str(cwd)
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    elif os.name == "nt":  # pragma: no cover - non-POSIX
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

    results: dict[str, tuple[str, bool]] = {}
    errors: dict[str, str] = {}
    workers: list[threading.Thread] = []
    proc: subprocess.Popen | None = None
    timed_out = False
    kill_lock = threading.Lock()
    kill_done = False

    def _reap_child() -> None:
        nonlocal kill_done
        if proc is None:
            return
        with kill_lock:
            if kill_done:
                return
            kill_done = True
            _kill_tree(proc)
            if on_kill is not None:
                try:
                    on_kill()
                except Exception as exc:
                    C.warn(
                        f"on_kill cleanup failed for {shown_log}: "
                        f"{type(exc).__name__}: {C.redact(str(exc))}"
                    )

    stream_workers: list[tuple[str, threading.Thread]] = []
    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
        for name, tail, stream_limit, overflow_cb in (
            ("stdout", False, limit, _reap_child if abort_on_stdout_overflow else None),
            ("stderr", True, stderr_limit, None),
        ):
            stream = getattr(proc, name)
            if stream is None:  # pragma: no cover - both pipes are requested
                continue
            th = threading.Thread(
                target=_capture,
                args=(stream, results, name, stream_limit),
                kwargs={
                    "tail": tail,
                    "label": shown_log,
                    "annotate_truncation": annotate_truncation,
                    "on_overflow": overflow_cb,
                    "errors": errors,
                },
                daemon=True,
            )
            th.start()
            workers.append(th)
            stream_workers.append((name, th))
        if payload is not None and proc.stdin is not None:
            wt = threading.Thread(target=_feed_stdin, args=(proc.stdin, payload), daemon=True)
            wt.start()
            workers.append(wt)
            stream_workers.append(("stdin", wt))
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _reap_child()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:  # pragma: no cover - unkillable child
                proc.kill()
    except KeyboardInterrupt:
        # The child is in its own session, so the terminal's SIGINT reaches
        # only us; reap the group before propagating the interrupt.
        if proc is not None:
            _reap_child()
            try:
                proc.wait(timeout=5)
            except (subprocess.TimeoutExpired, OSError):
                pass
        raise
    finally:
        for th in workers:
            # A leaked grandchild holding a pipe can keep EOF away past the
            # join deadline; give up on the remainder instead of blocking, and
            # say so — a stream still being drained must never read as a clean
            # empty capture.
            th.join(timeout=_READER_JOIN_TIMEOUT)
            if th.is_alive():
                C.warn(f"capture thread for {shown_log} did not finish within "
                       f"{_READER_JOIN_TIMEOUT}s; captured output may be incomplete")
        if proc is not None:
            for sname, sth in stream_workers:
                if sth.is_alive():
                    continue
                pipe = getattr(proc, sname, None)
                if pipe is not None:
                    try:
                        pipe.close()
                    except Exception:
                        pass

    out_text, out_trunc = results.get("stdout", ("", False))
    err_text, err_trunc = results.get("stderr", ("", False))
    rc = proc.returncode if proc is not None and proc.returncode is not None else -1
    return BoundedResult(
        returncode=rc,
        stdout=out_text,
        stderr=err_text,
        timed_out=timed_out,
        duration_sec=round(time.monotonic() - started, 6),
        stdout_truncated=bool(out_trunc),
        stderr_truncated=bool(err_trunc),
        stdout_error=errors.get("stdout", ""),
        stderr_error=errors.get("stderr", ""),
    )


def spawn_detached(
    cmd: list[str] | tuple[str, ...],
    *,
    cwd: str | os.PathLike[str] | None = None,
    env: dict[str, str] | None = None,
    inherit_env: bool = True,
    stdin: Any = subprocess.DEVNULL,
    stdout: Any = subprocess.DEVNULL,
    stderr: Any = subprocess.DEVNULL,
) -> subprocess.Popen[Any]:
    """Start a long-running background child under the shared exec contract.

    Enforces argv-list only (no shell strings), a credential-free child
    environment (pass ``inherit_env=False`` to start from ``env`` alone without
    inheriting ``os.environ``), detached session/process-group isolation
    (``start_new_session=True`` on POSIX, ``CREATE_NEW_PROCESS_GROUP`` on
    Windows), and explicit stdio handles defaulting to ``DEVNULL``.

    Callers own the returned ``Popen`` handle's lifetime and cleanup.
    """
    if isinstance(cmd, (str, bytes)):
        raise TypeError("spawn_detached() requires a list of argv entries, not a string; "
                        "pass ['sh', '-c', ...] when a shell is genuinely required")
    popen_kwargs: dict[str, Any] = {
        "shell": False,
        "env": _prepare_env(env, inherit_env=inherit_env),
        "stdin": stdin,
        "stdout": stdout,
        "stderr": stderr,
    }
    if cwd is not None:
        popen_kwargs["cwd"] = cwd
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    elif os.name == "nt":  # pragma: no cover - non-POSIX
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    return subprocess.Popen(cmd, **popen_kwargs)
