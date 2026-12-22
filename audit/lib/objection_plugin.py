"""Optional analyst-mode Objection runtime exploration plugin (GPL-3.0 boundary).

Supports two strictly read-only analyst workflows without ever replacing
SecAudit's default in-house Frida hooks (``audit/lib/dynamic/hooks.py``):

1. **Offline session transcript analysis:** Parses saved interactive Objection
   session transcripts configured via ``analyzers.objection.session_file`` or
   placed under ``work/<slug>/dynamic/objection/`` (``session.log``,
   ``objection.log``, ``objection_session.log``, ``session.txt``, ``objection.txt``).
2. **Live read-only batch inspection:** When enabled and no saved session file
   is present, executes an allowlisted set of read-only inspection commands
   (``env``, ``android keystore list``, ``android hooking list activities|services|receivers``,
   ``memory list modules``) strictly via external ``objection`` subprocesses
   against an authorized local emulator or USB ADB device (serialized via
   cross-process file lock).

HARD POLICY: ``sensepost/objection`` is **GPL-3.0-only** and must NEVER be
imported or vendored into SecAudit. Only external subprocess invocation is
permitted; remote TCP targeting (``-N``/``--network``), APK patching/signing
(``patchapk``/``signapk``), bypass/tampering commands (``disable``,
``shell_exec``, ``file upload/download``, ``sqlite``, ``memory write``), and
remote ADB serials are forbidden. All output passes through ``common.redact()``.
"""
from __future__ import annotations

import math
import os
import re
import shlex
import signal
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from . import common as C
from . import device as D
from . import frida_setup as FS
from . import inventory as INV
from . import schema as SC
from .plugin_allowlists import (
    OBJECTION_ALLOWED_COMMANDS as ALLOWED_COMMANDS,
    OBJECTION_ALLOWED_COMMAND_SET as ALLOWED_COMMAND_SET,
)

PLUGIN_NAME = "objection"
ARTEFACT_NAME = "findings.objection.json"
SESSION_RECORD_REL = "dynamic/objection/objection_session.json"
CONFIG_KEY = "analyzers.objection.enabled"

VALID_MODES = ("attach", "spawn")
DEFAULT_MODE = "attach"
DEFAULT_BINARY = "objection"
DEFAULT_TIMEOUT_SEC = 180
DEFAULT_CMD_TIMEOUT_SEC = 25
DEFAULT_MAX_FILE_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_FINDINGS = 500
DEFAULT_MAX_ITEMS_PER_RULE = 50

DEFAULT_COMMANDS = list(ALLOWED_COMMANDS)
_COMMAND_ARGV: dict[str, tuple[str, ...]] = {
    cmd: tuple(cmd.split()) for cmd in ALLOWED_COMMANDS
}

_SESSION_CANDIDATES = (
    "session.log",
    "objection.log",
    "objection_session.log",
    "session.txt",
    "objection.txt",
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
_SHELL_META_RE = re.compile(r"[;&|`$><\\]")
_URL_SCHEME_RE = re.compile(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*://|//)")
_LOCAL_SERIAL_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$")
# cgroup v2 unified-hierarchy line in `/proc/<pid>/cgroup`, e.g. `0::/uid_10263/pid_13578`.
# The captured device-supplied path is concatenated into a further adb `cat` argument,
# so the character class deliberately excludes `.`: `..` traversal segments can never match.
_CGROUP_V2_RE = re.compile(r"^0::(/[A-Za-z0-9_/-]+)$")
_VERSION_RE = re.compile(r"\bobjection\b(?:\s+version)?[:\s/]*v?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
_PROMPT_CMD_RE = re.compile(r"^(?:\([^)]*\)\s*(?:\[[^\]]*\]\s*)?#\s*|>>>\s*)(.+)$")
_FRIDA_OWN_RE = re.compile(r"frida[-_]?(?:agent|gadget)|gum-js-loop", re.IGNORECASE)
_SHARED_MUTABLE_LIB_PATH_RE = re.compile(
    r"^(?:/data/local/tmp/|/sdcard/|/mnt/sdcard/|/mnt/media_rw/|"
    r"/storage/emulated/\d+/|/storage/[A-Za-z0-9]{4}-[A-Za-z0-9]{4}/)",
    re.IGNORECASE,
)
_APP_PRIVATE_WRITABLE_PATH_RE = re.compile(
    r"^(?:/data/user/\d+/|/data/data/)",
    re.IGNORECASE,
)
_EXTERNAL_STORAGE_RE = re.compile(
    r"^(?:/sdcard/|/mnt/sdcard/|/storage/emulated/\d+/|/storage/[A-Za-z0-9]{4}-[A-Za-z0-9]{4}/)",
    re.IGNORECASE,
)
_APP_SCOPED_EXTERNAL_RE = re.compile(
    r"^(?:/sdcard/|/mnt/sdcard/|/storage/emulated/\d+/|/storage/[A-Za-z0-9]{4}-[A-Za-z0-9]{4}/)"
    r"Android/(?:data|obb)/[^/\s]+(?:/|$)",
    re.IGNORECASE,
)
_HEX_BASE_RE = re.compile(r"^0x[0-9a-fA-F]+$")
_SIZE_PREFIX_RE = re.compile(r"^(0x[0-9a-fA-F]+|\d+)\b")
# Android `env` reports absolute container filesystem paths starting with `/`; requiring `/` prevents banners from matching.
_ENV_LIST_SEP_RE = re.compile(r"^([A-Za-z0-9 _().-]+?)\s+(/\S.*)$")
_KEYSTORE_ROW_RE = re.compile(
    r"^([^\s].*?)\s{2,}(True|False|Yes|No|1|0)\s+(True|False|Yes|No|1|0)\s*$",
    re.IGNORECASE,
)
_COMPONENT_NAME_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+$")

_LIVE_LOCK = threading.Lock()

_ENV_ALLOWLIST = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "SystemRoot",
    "SystemDrive",
    "windir",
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

# frida-core's Linux injector never receives the ptrace stop when the target
# is suspended by the Android cached-apps freezer (cgroup v2 `frozen 1`); the
# attach then fails with `TimedOutError: unexpectedly timed out while waiting
# for stop from process with PID <pid>` (frida-core#1317).
_STOP_TIMEOUT_TOKEN = "unexpectedly timed out while waiting for stop"

_UNAVAILABLE_ERR_TOKENS = (
    "no such file or directory",
    "unable to connect",
    "connection refused",
    "frida-server",
    "frida server",
    "not running on the target",
    "need gadget to attach",
    "failed to attach",
    _STOP_TIMEOUT_TOKEN,
    "device not found",
    "process not found",
    "no usb device",
    "waiting for device",
)


class ObjectionStageError(C.StageUnavailable):
    """Structured error carrying the plugin contract outcome for Objection.

    Callers should inspect ``exc.outcome`` (``not_run``, ``unavailable``,
    ``timeout``, or ``error``) rather than assuming ``C.StageUnavailable``
    always implies a missing binary. ``classify_src`` (when set) preserves the
    full classification source the outcome was derived from — the exception
    ``msg`` may itself be truncated to the detail window.
    """

    def __init__(
        self,
        msg: str,
        *,
        outcome: str = "unavailable",
        classify_src: str | None = None,
    ) -> None:
        super().__init__(msg)
        self.outcome = outcome
        self.classify_src = classify_src


def _objection_cfg(cfg: C.Config | dict | None = None) -> dict[str, Any]:
    raw = C.as_config(cfg).get("analyzers", {}).get("objection", {})
    return raw if isinstance(raw, dict) else {}


def _positive_int(
    value: Any,
    default: int,
    *,
    minimum: int = 1,
) -> int:
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            return default
        parsed = int(value)
    elif isinstance(value, int):
        parsed = value
    elif isinstance(value, str) and value.strip().isdigit():
        parsed = int(value.strip())
    else:
        return default
    return parsed if parsed >= minimum else default


def _positive_timeout(
    value: Any,
    default: int,
    *,
    minimum: int = 5,
    label: str = "timeout_sec",
) -> int:
    if value is None or isinstance(value, bool):
        return default
    if not isinstance(value, (int, float)):
        C.warn(f"objection: invalid {label}={value!r}; using {default}s")
        return default
    fval = float(value)
    if not math.isfinite(fval) or fval < float(minimum):
        C.warn(f"objection: {label}={value!r} below minimum {minimum}s; using {default}s")
        return default
    return int(fval)


def is_enabled(cfg: C.Config | dict | None = None) -> bool:
    """Return True only when ``analyzers.objection.enabled`` is explicitly truthy."""
    val = _objection_cfg(cfg).get("enabled", False)
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


def configured_mode(cfg: C.Config | dict | None = None) -> str:
    """Normalize ``analyzers.objection.mode`` to ``attach`` or ``spawn``."""
    raw = str(_objection_cfg(cfg).get("mode", DEFAULT_MODE) or DEFAULT_MODE).strip().lower()
    if raw in VALID_MODES:
        return raw
    if raw:
        C.warn(f"invalid analyzers.objection.mode {raw!r}; using '{DEFAULT_MODE}'")
    return DEFAULT_MODE


def timeout_sec(cfg: C.Config | dict | None = None) -> int:
    """Resolve effective timeout budget for the Objection plugin."""
    c = C.as_config(cfg)
    sec = _objection_cfg(c)
    raw = sec.get("timeout_sec")
    label = "analyzers.objection.timeout_sec"
    if raw is None or isinstance(raw, bool):
        raw = c.get("budgets", {}).get("objection", DEFAULT_TIMEOUT_SEC)
        label = "budgets.objection"
    return _positive_timeout(raw, DEFAULT_TIMEOUT_SEC, minimum=5, label=label)


def normalize_command(raw_cmd: Any) -> str:
    """Validate and normalize one read-only Objection inspection command."""
    if not isinstance(raw_cmd, str):
        raise ObjectionStageError(
            f"analyzers.objection.commands entries must be strings, got {type(raw_cmd).__name__}",
            outcome="error",
        )
    if _CONTROL_CHAR_RE.search(raw_cmd) or _SHELL_META_RE.search(raw_cmd):
        raise ObjectionStageError(
            f"invalid control or shell character in objection command: {C.redact(raw_cmd)!r}",
            outcome="error",
        )
    norm = " ".join(raw_cmd.strip().lower().split())
    if norm not in ALLOWED_COMMAND_SET:
        raise ObjectionStageError(
            f"disallowed or mutating objection command {norm!r}; only read-only inspection "
            f"commands are permitted: {', '.join(ALLOWED_COMMANDS)}",
            outcome="error",
        )
    return norm


def configured_commands(cfg: C.Config | dict | None = None) -> list[str]:
    """Return deduplicated allowlisted Objection commands in execution order."""
    sec = _objection_cfg(cfg)
    raw = sec.get("commands")
    if raw is None:
        return list(DEFAULT_COMMANDS)
    if not isinstance(raw, (list, tuple)):
        raise ObjectionStageError(
            f"analyzers.objection.commands must be a list, got {type(raw).__name__}",
            outcome="error",
        )
    if not raw:
        return []
    out: list[str] = []
    for item in raw:
        cmd = normalize_command(item)
        if cmd not in out:
            out.append(cmd)
    return out


def _is_sensitive_env_key(key: str) -> bool:
    up = key.strip().upper()
    if up in _SENSITIVE_ENV_EXACT:
        return True
    return any(tok in up for tok in _SENSITIVE_ENV_SUBSTRINGS)


def _subprocess_env(
    cfg: C.Config | dict | None = None,
    *,
    tmpdir: Path | None = None,
) -> dict[str, str]:
    """Build an isolated child environment with host secrets and proxy overrides removed."""
    c = C.as_config(cfg)
    plugins_cfg = c.get("plugins", {})
    inherit = bool(plugins_cfg.get("inherit_env", False)) if isinstance(plugins_cfg, dict) else False
    allow_net = bool(plugins_cfg.get("allow_network", False)) if isinstance(plugins_cfg, dict) else False
    if inherit:
        env = {k: v for k, v in os.environ.items() if not _is_sensitive_env_key(k)}
    else:
        env = {k: os.environ[k] for k in _ENV_ALLOWLIST if k in os.environ}
        if not str(env.get("PATH") or "").strip():
            env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
    if not allow_net:
        for pk in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            env.pop(pk, None)
    env["SECAUDIT_PLUGIN_ISOLATED"] = "1"
    if tmpdir is not None:
        obj_home = tmpdir / "objhome"
        obj_home.mkdir(mode=0o700, parents=True, exist_ok=True)
        env["HOME"] = str(obj_home)
        env["XDG_CONFIG_HOME"] = str(obj_home)
        env["XDG_DATA_HOME"] = str(obj_home)
        env["XDG_CACHE_HOME"] = str(obj_home)
    return env


def objection_bin(cfg: C.Config | dict | None = None) -> str:
    """Resolve and validate the external ``objection`` CLI path."""
    sec = _objection_cfg(cfg)
    raw = str(sec.get("binary") or sec.get("bin") or DEFAULT_BINARY).strip()
    if not raw:
        raw = DEFAULT_BINARY
    if _CONTROL_CHAR_RE.search(raw):
        raise ObjectionStageError(
            f"invalid analyzers.objection.binary value: {raw!r}",
            outcome="error",
        )
    has_sep = (os.sep in raw) or (bool(os.altsep) and os.altsep in raw)
    if os.path.isabs(raw) or has_sep:
        raw_path = Path(raw)
        if not os.path.isabs(raw):
            if ".." in raw_path.parts:
                raise ObjectionStageError(
                    f"invalid analyzers.objection.binary path traversal: {raw!r}",
                    outcome="error",
                )
            p = (C.ROOT.resolve() / raw_path).resolve()
        else:
            p = raw_path
        if p.is_dir():
            raise ObjectionStageError(
                f"analyzers.objection.binary points to a directory: {raw}",
                outcome="error",
            )
        if not p.is_file() or not os.access(p, os.X_OK):
            raise ObjectionStageError(
                f"objection binary not found or not executable: {raw}",
                outcome="unavailable",
            )
        return str(p)

    found = C.which(raw) or C.analyzers_venv_bin(raw)
    if not found or not os.access(found, os.X_OK):
        raise ObjectionStageError(
            f"objection binary not found on PATH: {raw}",
            outcome="unavailable",
        )
    return found


def _probe_cli_capabilities(
    binary: str,
    cfg: C.Config | dict | None = None,
    *,
    deadline: float | None = None,
) -> tuple[str, str, bool, bool]:
    """Return ``(version_str, name_flag, supports_spawn, supports_no_pause)``."""
    ver = ""
    name_flag = "-n"
    supports_spawn = False
    supports_no_pause = False

    def _sub_timeout() -> float:
        if deadline is None:
            return 10.0
        rem = deadline - time.monotonic()
        if rem <= 0.5:
            raise ObjectionStageError("objection stage budget exceeded during CLI capability probe", outcome="timeout")
        return min(10.0, rem)

    with tempfile.TemporaryDirectory(prefix="secaudit-obj-probe-") as td:
        env = _subprocess_env(cfg, tmpdir=Path(td))
        try:
            res_help = subprocess.run(
                [binary, "--help"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=_sub_timeout(),
                env=env,
            )
            help_text = (res_help.stdout or "") + "\n" + (res_help.stderr or "")
            if "-n," in help_text or "--name" in help_text:
                name_flag = "-n"
            elif "-g," in help_text or "--gadget" in help_text:
                name_flag = "-g"
            supports_spawn = ("--spawn" in help_text) or ("-s," in help_text)
            supports_no_pause = ("--no-pause" in help_text) or ("-p," in help_text)
        except ObjectionStageError:
            raise
        except Exception:
            pass
        try:
            res_ver = subprocess.run(
                [binary, "version"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=_sub_timeout(),
                env=env,
            )
            if res_ver.returncode == 0:
                text = C.redact((res_ver.stdout or "") + "\n" + (res_ver.stderr or ""))
                m = _VERSION_RE.search(text)
                if m:
                    ver = m.group(1)
        except ObjectionStageError:
            raise
        except Exception:
            pass
    return ver, name_flag, supports_spawn, supports_no_pause


def _has_symlink_ancestor(path: Path, *, boundary_roots: tuple[Path, ...] = ()) -> bool:
    """Return True if *path* or any ancestor up to *boundary_roots* is a symlink."""
    cur = path
    while True:
        if cur in boundary_roots:
            return False
        if cur.is_symlink():
            return True
        parent = cur.parent
        if parent == cur:
            return False
        cur = parent


def _read_bounded_bytes(path: Path, max_bytes: int) -> bytes:
    """Safely read a regular non-symlink file up to ``max_bytes`` with O_NOFOLLOW."""
    if path.is_symlink():
        raise ObjectionStageError(
            f"objection session file must not be a symlink: {path.name}",
            outcome="error",
        )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ObjectionStageError(
            f"cannot open objection session file {path.name}: {C.redact(str(exc))}",
            outcome="error",
        ) from exc
    try:
        st = os.fstat(fd)
        if st.st_size > max_bytes:
            raise ObjectionStageError(
                f"objection session file exceeds max_file_bytes ({st.st_size} > {max_bytes})",
                outcome="error",
            )
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except ObjectionStageError:
        raise
    except OSError as exc:
        raise ObjectionStageError(
            f"failed reading objection session file {path.name}: {C.redact(str(exc))}",
            outcome="error",
        ) from exc
    if len(data) > max_bytes:
        raise ObjectionStageError(
            f"objection session file exceeds max_file_bytes ({max_bytes})",
            outcome="error",
        )
    return data


def resolve_session_file(
    workdir: Path,
    cfg: C.Config | dict | None = None,
) -> Path | None:
    """Resolve an explicitly configured or workdir-resident saved Objection transcript."""
    sec = _objection_cfg(cfg)
    max_bytes = _positive_int(sec.get("max_file_bytes"), DEFAULT_MAX_FILE_BYTES, minimum=1024)
    raw = str(sec.get("session_file") or "").strip()
    if raw:
        if _CONTROL_CHAR_RE.search(raw):
            raise ObjectionStageError("invalid analyzers.objection.session_file value", outcome="error")
        if _URL_SCHEME_RE.match(raw):
            raise ObjectionStageError(
                f"remote URLs are disallowed for analyzers.objection.session_file: {C.redact(raw)}",
                outcome="error",
            )
        cand = Path(raw)
        if ".." in cand.parts:
            raise ObjectionStageError(
                f"invalid path traversal in analyzers.objection.session_file: {raw}",
                outcome="error",
            )
        wd_root = workdir.resolve()
        repo_root = C.ROOT.resolve()
        roots = (workdir, wd_root, C.ROOT, repo_root)
        if not cand.is_absolute():
            wd_cand = workdir / cand
            cand = wd_cand if wd_cand.exists() or wd_cand.is_symlink() else (C.ROOT / cand)
        if not any(cand.is_relative_to(r) for r in roots):
            raise ObjectionStageError(
                f"objection session_file must reside within workdir or repository root: {cand}",
                outcome="error",
            )
        if cand.is_symlink() or _has_symlink_ancestor(cand, boundary_roots=roots):
            raise ObjectionStageError(
                f"objection session_file must not traverse or point to a symlink: {cand}",
                outcome="error",
            )
        cand_resolved = cand.resolve()
        if not (cand_resolved.is_relative_to(wd_root) or cand_resolved.is_relative_to(repo_root)):
            raise ObjectionStageError(
                f"objection session_file must reside within workdir or repository root: {cand}",
                outcome="error",
            )
        if not cand.exists():
            raise ObjectionStageError(
                f"objection session_file not found: {cand}",
                outcome="unavailable",
            )
        if not cand.is_file():
            raise ObjectionStageError(
                f"objection session_file is not a regular file: {cand}",
                outcome="error",
            )
        if cand.stat().st_size > max_bytes:
            raise ObjectionStageError(
                f"objection session_file exceeds max_file_bytes ({max_bytes})",
                outcome="error",
            )
        return cand

    obj_dir = workdir / "dynamic" / "objection"
    if not obj_dir.is_dir() or _has_symlink_ancestor(obj_dir, boundary_roots=(workdir, workdir.resolve())):
        return None
    obj_root = obj_dir.resolve()
    for name in _SESSION_CANDIDATES:
        cand = obj_dir / name
        if not cand.exists() or cand.is_symlink() or not cand.is_file():
            continue
        try:
            cand.resolve().relative_to(obj_root)
        except ValueError:
            continue
        if cand.stat().st_size > max_bytes:
            raise ObjectionStageError(
                f"objection session file {name} exceeds max_file_bytes ({max_bytes})",
                outcome="error",
            )
        return cand
    return None


def _validate_serial(serial: str) -> str:
    s = str(serial or "").strip()
    if not s or _CONTROL_CHAR_RE.search(s):
        raise ObjectionStageError("invalid ADB device serial", outcome="error")
    if ":" in s or not _LOCAL_SERIAL_RE.fullmatch(s):
        raise ObjectionStageError(
            f"remote ADB targets are disallowed by objection plugin ({s!r})",
            outcome="error",
        )
    return s


def _select_device(cfg: C.Config | dict | None = None) -> str:
    sec = _objection_cfg(cfg)
    explicit = str(sec.get("serial") or "").strip()
    if explicit:
        return _validate_serial(explicit)
    try:
        devices = D.list_devices()
    except OSError as exc:
        raise ObjectionStageError(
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
        except ObjectionStageError:
            continue
    if not local_serials:
        raise ObjectionStageError(
            "no authorized local emulator/USB device connected for objection",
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
    sec = _objection_cfg(cfg)
    raw = str(sec.get("package") or "").strip()
    if raw:
        if not _PKG_RE.fullmatch(raw):
            raise ObjectionStageError(
                f"invalid analyzers.objection.package name: {raw!r}",
                outcome="error",
            )
        return raw
    inv = C.read_json(workdir / "inventory.json")
    if isinstance(inv, dict):
        pkg = str(inv.get("package") or "").strip()
        if pkg and _PKG_RE.fullmatch(pkg):
            return pkg
    pkg = str(INV.package_of(apk_path, cfg=cfg) or "").strip()
    if not pkg:
        raise ObjectionStageError(
            f"could not determine package name for {apk_path.name}",
            outcome="unavailable",
        )
    if not _PKG_RE.fullmatch(pkg):
        raise ObjectionStageError(
            f"invalid package name inferred from {apk_path.name}: {pkg!r}",
            outcome="error",
        )
    return pkg


def _kill_tree(proc: subprocess.Popen[Any]) -> None:
    if os.name == "posix":
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait()
    except Exception:
        pass
    for pipe in (proc.stdout, proc.stderr):
        if pipe is not None:
            try:
                pipe.close()
            except Exception:
                pass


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


@contextmanager
def _live_objection_guard(
    workdir: Path,
    wait_budget: float = 30.0,
    *,
    deadline: float | None = None,
):
    """Serialize live Objection device sessions across threads and OS processes.

    The lockfile intentionally lives in ``workdir.parent`` (``work/``) rather than
    per-app ``workdir`` so concurrent multi-APK runs serialize access to the same
    physical/emulator ADB device, and is not unlinked in ``finally`` to avoid the
    classic POSIX ``flock`` unlink/open inode race.
    """
    try:
        import fcntl
    except ImportError:
        fcntl = None  # type: ignore[assignment]

    eff_deadline = float(deadline) if deadline is not None else (
        time.monotonic() + max(0.05, float(wait_budget))
    )
    lock_dir = workdir.parent
    lock_path = lock_dir / ".objection-live.lock"
    lock_fd: int | None = None
    acquired_thread_lock = False

    while True:
        remaining = eff_deadline - time.monotonic()
        if remaining <= 0:
            raise ObjectionStageError(
                "objection timed out waiting for active in-process device session",
                outcome="timeout",
            )
        if not _LIVE_LOCK.acquire(timeout=min(0.1, max(0.005, remaining))):
            continue

        if fcntl is None:
            acquired_thread_lock = True
            break

        try:
            if not lock_dir.is_dir():
                raise ObjectionStageError(
                    f"objection lock directory does not exist: {lock_dir}",
                    outcome="error",
                )
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            lock_fd = os.open(lock_path, flags, 0o600)
        except ObjectionStageError:
            _LIVE_LOCK.release()
            raise
        except OSError as exc:
            _LIVE_LOCK.release()
            raise ObjectionStageError(
                f"failed opening objection live lockfile {lock_path}: {C.redact(str(exc))}",
                outcome="error",
            ) from exc

        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            acquired_thread_lock = True
            break
        except BlockingIOError as exc:
            try:
                os.close(lock_fd)
            except OSError:
                pass
            lock_fd = None
            _LIVE_LOCK.release()
            remaining = eff_deadline - time.monotonic()
            if remaining <= 0:
                raise ObjectionStageError(
                    "objection timed out waiting for another live device session",
                    outcome="timeout",
                ) from exc
            time.sleep(min(0.05, max(0.005, remaining)))
        except BaseException:
            if lock_fd is not None:
                try:
                    os.close(lock_fd)
                except OSError:
                    pass
                lock_fd = None
            _LIVE_LOCK.release()
            raise

    try:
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
        if acquired_thread_lock:
            _LIVE_LOCK.release()


def _classify_cli_failure(
    raw_err: str,
    msg: str,
    *,
    classify_src: str | None = None,
) -> ObjectionStageError:
    low = raw_err.lower()
    outcome = "unavailable" if any(tok in low for tok in _UNAVAILABLE_ERR_TOKENS) else "error"
    return ObjectionStageError(msg, outcome=outcome, classify_src=classify_src)


def _prepare_target_enabled(cfg: C.Config | dict | None = None) -> bool:
    """Return True when ``analyzers.objection.prepare_target`` explicitly opts into device setup."""
    val = _objection_cfg(cfg).get("prepare_target", False)
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


_IDUND_NOISE_RE = re.compile(r"^(?:\d{2}:\d{2}:\d{2}\s+)?Unable to start idund:")


def _clean_cli_stderr(raw_err: str) -> str:
    """Return ANSI-stripped, idund-noise-dropped stderr (callers pass redacted input).

    The same cleaning the detail message applies, but without the 300-char
    truncation, so failure classification can match tokens anywhere in the
    filtered stderr while noise lines can never contribute a token.
    """
    err_lines = []
    for ln in (raw_err or "").splitlines():
        clean_ln = _ANSI_ESCAPE_RE.sub("", ln).strip()
        if not clean_ln or _IDUND_NOISE_RE.match(clean_ln):
            continue
        err_lines.append(clean_ln)
    return "\n".join(err_lines).strip()


def _extract_cli_error_detail(raw_out: str, raw_err: str) -> str:
    """Return redacted CLI error detail without letting Frida idund stderr noise mask stdout."""
    clean_err = _clean_cli_stderr(raw_err)
    if clean_err:
        return clean_err[-300:] if len(clean_err) > 300 else clean_err
    clean_out = C.redact((raw_out or "").strip())
    if clean_out:
        return clean_out[-300:] if len(clean_out) > 300 else clean_out
    return ""


def _remaining_budget(deadline: float | None, what: str) -> float | None:
    """Return remaining seconds before ``deadline`` or raise timeout when exhausted."""
    if deadline is None:
        return None
    rem = deadline - time.monotonic()
    if rem <= 1.0:
        raise ObjectionStageError(
            f"objection stage budget exceeded before {what}",
            outcome="timeout",
        )
    return rem


def _target_pids(serial: str, package: str, *, timeout: int = 15) -> list[str]:
    """Return the live PIDs of ``package`` on ``serial`` (empty when not running)."""
    p = D.adb("-s", serial, "shell", "pidof", shlex.quote(package),
              timeout=max(1, int(timeout)))
    if p.returncode != 0:
        return []
    return [tok for tok in (p.stdout or "").split() if tok.strip().isdigit()]


def _is_target_running(serial: str, package: str, *, timeout: int = 15) -> bool:
    """Return True when ``package`` has a live process on ``serial``."""
    return bool(_target_pids(serial, package, timeout=timeout))


def _proc_cgroup_v2_path(serial: str, pid: str, *, timeout: int = 10) -> str | None:
    """Return the process's cgroup v2 hierarchy path, or None when unavailable."""
    p = D.adb("-s", serial, "shell", "cat", f"/proc/{pid}/cgroup", timeout=max(1, int(timeout)))
    for ln in (p.stdout or "").splitlines():
        m = _CGROUP_V2_RE.match(ln.strip())
        if m:
            return m.group(1)
    return None


def _cgroup_frozen(serial: str, cgroup_path: str, *, timeout: int = 10) -> bool | None:
    """Return the cgroup v2 freezer flag for ``cgroup_path`` (None when unreadable).

    Reading ``cgroup.events`` requires root (or an ``adb root`` userdebug build);
    when the read fails the state is unknown and callers must proceed — the
    residual failure mode is the stop-timeout classification below, not a crash.
    Only a successful read is parsed, and only the exact ``frozen 0|1`` line is
    trusted, so error text on stdout can never yield a false freezer verdict.
    """
    p = D.adb(
        "-s", serial, "shell", "cat", f"/sys/fs/cgroup{cgroup_path}/cgroup.events",
        timeout=max(1, int(timeout)),
    )
    if p.returncode != 0:
        return None
    for ln in (p.stdout or "").splitlines():
        parts = ln.split()
        if len(parts) == 2 and parts[0] == "frozen":
            if parts[1] in ("0", "1"):
                return parts[1] == "1"
            return None
    return None


def _frozen_target_pids(
    serial: str,
    package: str,
    *,
    timeout: int = 15,
    deadline: float | None = None,
) -> list[str]:
    """Return the subset of ``package`` PIDs suspended by the cgroup v2 freezer.

    ``pidof`` lists frozen PIDs just like running ones, so a cached-apps-freezer
    suspension is invisible to the plain running check yet fatal to frida-core's
    ptrace-based injection. Returns ``[]`` on cgroup v1 / hybrid systems (no
    unified-hierarchy ``0::`` entry in ``/proc/<pid>/cgroup``), where freezer
    detection is implicitly skipped — the cached-apps freezer itself requires
    the cgroup v2 hierarchy. When ``deadline`` is given, each adb call is capped
    at the remaining stage budget so many-PID scans cannot overrun the deadline.
    """
    frozen: list[str] = []
    for pid in _target_pids(serial, package, timeout=timeout):
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0.5:
                break
            timeout = max(1, min(timeout, int(rem)))
        cg = _proc_cgroup_v2_path(serial, pid, timeout=timeout)
        if not cg:
            continue
        if _cgroup_frozen(serial, cg, timeout=timeout):
            frozen.append(pid)
    return frozen


def _unfreeze_target(serial: str, package: str, *, deadline: float | None = None) -> bool:
    """Thaw a cached-apps-freezer-frozen target via ``am unfreeze``.

    Returns the adb returncode only; callers must verify the thawed state, since
    unsupported/old ``am`` builds report failure without the freezer state being
    the blocker.
    """
    rem = _remaining_budget(deadline, f"unfreezing '{package}'")
    unfreeze_timeout = 15 if rem is None else max(1, min(15, int(rem)))
    p = D.adb("-s", serial, "shell", "am", "unfreeze", shlex.quote(package),
              timeout=unfreeze_timeout)
    return p.returncode == 0


def _is_refreeze_failure(exc: ObjectionStageError) -> bool:
    """True when a command failure matches the cached-apps-freezer attach timeout.

    Matches against ``exc.classify_src`` (the full classification source) so the
    recovery trigger uses the same window as the outcome classification — the
    exception message alone may be truncated to the 300-char detail window.
    Used to distinguish a mid-batch re-freeze (recoverable by re-thawing) from
    any other attach failure, which must propagate unchanged.
    """
    src = exc.classify_src if exc.classify_src is not None else str(exc)
    return exc.outcome == "unavailable" and _STOP_TIMEOUT_TOKEN in src


def _launch_target_app(
    serial: str,
    package: str,
    *,
    deadline: float | None = None,
) -> bool:
    """Launch ``package`` via its Android launcher intent and wait briefly for its PID."""
    rem_launch = _remaining_budget(deadline, f"launching '{package}'")
    launch_timeout = 30 if rem_launch is None else max(1, min(30, int(rem_launch)))
    p = D.adb(
        "-s", serial, "shell", "monkey",
        "-p", shlex.quote(package), "-c", "android.intent.category.LAUNCHER", "1",
        timeout=launch_timeout,
    )
    if p.returncode != 0:
        return False
    wait_cap = 10.0
    if deadline is not None:
        wait_cap = max(0.5, min(wait_cap, deadline - time.monotonic()))
    poll_until = time.monotonic() + wait_cap
    while True:
        rem_poll = poll_until - time.monotonic()
        if _is_target_running(serial, package, timeout=max(1, min(15, int(max(1.0, rem_poll))))):
            return True
        rem_poll = poll_until - time.monotonic()
        if rem_poll <= 0:
            return False
        time.sleep(min(0.3, rem_poll))


def _prepare_live_target(
    serial: str,
    *,
    apk_path: Path,
    package: str,
    mode: str,
    cfg: C.Config | dict | None = None,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Verify (and optionally bootstrap) frida-server, APK install, and running process."""
    c = C.as_config(cfg)
    prepare_target = _prepare_target_enabled(c)
    plugins_cfg = c.get("plugins", {})
    allow_net = bool(plugins_cfg.get("allow_network", False)) if isinstance(plugins_cfg, dict) else False

    rem_fs = _remaining_budget(deadline, "frida-server check")
    if prepare_target:
        if not FS.ensure_running(serial, cfg=c, offline_only=not allow_net, timeout=rem_fs):
            if deadline is not None and (deadline - time.monotonic()) <= 1.0:
                raise ObjectionStageError(
                    "objection stage budget exceeded during frida-server setup",
                    outcome="timeout",
                )
            raise ObjectionStageError(
                f"frida-server unavailable on {serial}",
                outcome="unavailable",
            )
    else:
        fs_timeout = 30 if rem_fs is None else max(1, min(30, int(rem_fs)))
        if not FS.is_running(serial, timeout=fs_timeout):
            raise ObjectionStageError(
                f"frida-server is not running on {serial} "
                "(start frida-server or set analyzers.objection.prepare_target=true)",
                outcome="unavailable",
            )

    rem_pkg = _remaining_budget(deadline, f"checking installation of '{package}'")
    pkg_timeout = 60 if rem_pkg is None else max(1, min(60, int(rem_pkg)))
    installed_here = False
    if not D.pkg_installed(serial, package, timeout=pkg_timeout):
        if not prepare_target:
            raise ObjectionStageError(
                f"target app {package} is not installed on {serial} "
                "(install it or set analyzers.objection.prepare_target=true)",
                outcome="unavailable",
            )
        rem_inst = _remaining_budget(deadline, f"installing '{apk_path.name}'")
        inst_timeout = 300 if rem_inst is None else max(1, min(300, int(rem_inst)))
        C.log(f"objection: installing {apk_path.name} on {serial}")
        if not D.install(serial, apk_path, cfg=c, timeout=inst_timeout):
            if deadline is not None and (deadline - time.monotonic()) <= 1.0:
                raise ObjectionStageError(
                    f"objection stage budget exceeded installing '{apk_path.name}'",
                    outcome="timeout",
                )
            raise ObjectionStageError(
                f"failed installing {apk_path.name} on {serial}",
                outcome="unavailable",
            )
        installed_here = True
    else:
        C.info(
            f"objection: reusing existing {package} installation on {serial} "
            "(installed APK build not verified against target file)"
        )

    launched_here = False
    unfrozen_pids: list[str] = []
    if mode == "attach":
        rem_pid = _remaining_budget(deadline, f"checking process '{package}'")
        pid_timeout = 15 if rem_pid is None else max(1, min(15, int(rem_pid)))
        if not _is_target_running(serial, package, timeout=pid_timeout):
            if not prepare_target:
                raise ObjectionStageError(
                    f"target app {package} is not running on {serial} "
                    "(launch it or set analyzers.objection.prepare_target=true)",
                    outcome="unavailable",
                )
            C.log(f"objection: launching {package} on {serial} for attach mode")
            if not _launch_target_app(serial, package, deadline=deadline):
                if deadline is not None and (deadline - time.monotonic()) <= 1.0:
                    raise ObjectionStageError(
                        f"objection stage budget exceeded launching '{package}'",
                        outcome="timeout",
                    )
                raise ObjectionStageError(
                    f"target app {package} is not running and could not be launched on {serial}",
                    outcome="unavailable",
                )
            launched_here = True
        else:
            # A process we just launched cannot be cached yet; only pre-existing
            # processes may already be suspended by the cached-apps freezer.
            rem_frz = _remaining_budget(deadline, f"freezer check for '{package}'")
            frozen_pids = _frozen_target_pids(
                serial, package,
                timeout=15 if rem_frz is None else max(1, min(15, int(rem_frz))),
                deadline=deadline,
            )
            if frozen_pids:
                if not prepare_target:
                    raise ObjectionStageError(
                        f"target app {package} is suspended by the Android cached-apps freezer "
                        f"on {serial} (frozen pid(s): {', '.join(frozen_pids)}); frida cannot attach "
                        "to a frozen process. Foreground or unfreeze it "
                        f"('adb shell am unfreeze {package}'), or set "
                        "analyzers.objection.prepare_target=true, or use "
                        "analyzers.objection.mode=spawn",
                        outcome="unavailable",
                    )
                C.log(
                    f"objection: {package} is cgroup-frozen (pid(s) {', '.join(frozen_pids)}); "
                    f"unfreezing on {serial}"
                )
                unfroze_rc = _unfreeze_target(serial, package, deadline=deadline)
                if not unfroze_rc:
                    # Old am builds or transient failures: verification below, not
                    # the exit code, decides whether the target actually thawed.
                    C.warn(
                        f"objection: 'am unfreeze {package}' failed on {serial}; "
                        "verifying freezer state directly"
                    )
                # Re-foregrounding keeps the app out of the cached state so it is
                # not re-frozen between the per-command attach/detach cycles.
                foregrounded = _launch_target_app(serial, package, deadline=deadline)
                if not foregrounded:
                    C.info(
                        f"objection: could not re-foreground {package} on {serial}; "
                        "relying on the verified thaw"
                    )
                rem_chk = _remaining_budget(deadline, f"verifying unfreeze of '{package}'")
                still_frozen = _frozen_target_pids(
                    serial, package,
                    timeout=15 if rem_chk is None else max(1, min(15, int(rem_chk))),
                    deadline=deadline,
                )
                if still_frozen:
                    diag = []
                    if not unfroze_rc:
                        diag.append("'am unfreeze' exited non-zero")
                    if not foregrounded:
                        diag.append("re-foreground launch failed")
                    suffix = f" ({'; '.join(diag)})" if diag else ""
                    raise ObjectionStageError(
                        f"target app {package} is still cgroup-frozen on {serial} after "
                        f"'am unfreeze' (frozen pid(s): {', '.join(still_frozen)}){suffix}; "
                        "frida cannot attach to a frozen process",
                        outcome="unavailable",
                    )
                # Record only pre-thaw PIDs confirmed still alive after the
                # recovery; a PID that died mid-recovery must not read as thawed.
                # A re-freeze between here and a later attach degrades through the
                # stop-timeout classification; scan_apk re-thaws once per attach
                # command when prepare_target is on (accepted residual TOCTOU).
                rem_live = deadline - time.monotonic() if deadline is not None else None
                if rem_live is None or rem_live > 1.0:
                    # Metadata-only confirmation: capped well below the 15s adb
                    # ceiling so it can never crowd out the actual commands.
                    live_after = _target_pids(
                        serial, package,
                        timeout=5 if rem_live is None else max(1, min(5, int(rem_live))),
                    )
                    unfrozen_pids = [p for p in frozen_pids if p in live_after]
    return {
        "prepare_target": prepare_target,
        "installed_here": installed_here,
        "existing_install_reused": not installed_here,
        "launched_here": launched_here,
        "unfrozen_pids": unfrozen_pids,
    }


def build_objection_argv(
    binary: str,
    serial: str,
    package: str,
    command: str,
    *,
    mode: str = DEFAULT_MODE,
    name_flag: str = "-n",
    supports_no_pause: bool = True,
) -> list[str]:
    """Construct validated non-network subprocess argv for one Objection read-only command."""
    norm_cmd = normalize_command(command)
    val_serial = _validate_serial(serial)
    if not _PKG_RE.fullmatch(package):
        raise ObjectionStageError(f"invalid target package: {package!r}", outcome="error")
    flag = name_flag if name_flag in ("-n", "-g") else "-n"
    argv = [binary, "-S", val_serial]
    if mode == "spawn":
        argv.append("-s")
        if supports_no_pause:
            argv.append("-p")
    argv.extend([flag, package, "run", *_COMMAND_ARGV[norm_cmd]])
    return argv


def _run_single_command(
    argv: list[str],
    *,
    timeout: float,
    max_output: int,
    cfg: C.Config | dict | None,
) -> tuple[str, str]:
    with tempfile.TemporaryDirectory(prefix="secaudit-obj-run-") as td:
        env = _subprocess_env(cfg, tmpdir=Path(td))
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                start_new_session=True,
            )
        except FileNotFoundError as exc:
            raise ObjectionStageError(
                f"objection binary not found: {argv[0]}",
                outcome="unavailable",
            ) from exc
        except OSError as exc:
            raise ObjectionStageError(
                f"failed running objection: {C.redact(str(exc))}",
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

        try:
            rc = proc.wait(timeout=max(1.0, float(timeout)))
        except subprocess.TimeoutExpired as exc:
            _kill_tree(proc)
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)
            raise ObjectionStageError(
                f"objection timed out running '{' '.join(argv[argv.index('run') + 1:])}'",
                outcome="timeout",
            ) from exc

        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        raw_out = "".join(out_chunks)
        raw_err = C.redact("".join(err_chunks).strip())
        if rc != 0:
            msg = f"objection exited {rc}"
            detail = _extract_cli_error_detail(raw_out, raw_err)
            if detail:
                msg += f": {detail}"
            # Classify against the full noise-filtered stderr (not only the
            # 300-char detail window), so a decisive token pushed out of the
            # tail by trailing CLI output still degrades to the right outcome;
            # filtered idund noise never contributes a token.
            classify_src = _clean_cli_stderr(raw_err) or C.redact(raw_out[-300:])
            raise _classify_cli_failure(classify_src, msg, classify_src=classify_src)
        if out_trunc[0]:
            C.warn("objection: command output truncated at max_output_bytes")
        return raw_out, raw_err


def _clean_lines(raw_text: str) -> list[str]:
    stripped = _ANSI_ESCAPE_RE.sub("", str(raw_text or ""))
    return [ln.rstrip() for ln in stripped.splitlines()]


def _is_divider_line(s: str) -> bool:
    """Return True for empty strings or ASCII table underline separator rows."""
    return not s or set(s) <= {"-", "=", " "}


def parse_env_output(raw_text: str) -> dict[str, str]:
    """Parse Objection ``env`` sandbox directory output cleanly."""
    dirs: dict[str, str] = {}
    for line in _clean_lines(raw_text):
        s = line.strip()
        if _is_divider_line(s):
            continue
        if s.lower().startswith("name") and "path" in s.lower():
            continue
        m = _ENV_LIST_SEP_RE.match(s)
        if m:
            label = C.redact(m.group(1).strip())
            path_val = C.redact(m.group(2).strip())
            if label and path_val:
                dirs[label] = path_val
    return dirs


_TRUE_BOOL_VALS = frozenset({"true", "yes", "1"})
_MOD_COL_SPLIT_RE = re.compile(r"\s{2,}")
_MOD_ROW_4COL_RE = re.compile(
    r"^(?P<name>\S+)\s+(?P<base>0x[0-9a-fA-F]+)\s+"
    r"(?P<size>(?:0x[0-9a-fA-F]+|\d+)(?:\s*\([^)]+\))?)\s+"
    r"(?P<path>\S.*)$"
)
_MOD_ROW_3COL_RE = re.compile(
    r"^(?P<base>0x[0-9a-fA-F]+)\s+"
    r"(?P<size>(?:0x[0-9a-fA-F]+|\d+)(?:\s*\([^)]+\))?)\s+"
    r"(?P<path>\S.*)$"
)


def parse_keystore_output(raw_text: str) -> list[dict[str, Any]]:
    """Parse Objection ``android keystore list`` aliases and metadata flags."""
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in _clean_lines(raw_text):
        s = line.strip()
        if _is_divider_line(s):
            continue
        low = s.lower()
        if low.startswith("alias") and "certificate" in low:
            continue
        if "no entries" in low or "empty" in low or low.startswith("0 entries"):
            continue
        m = _KEYSTORE_ROW_RE.match(s)
        if m:
            alias = C.redact(m.group(1).strip())
            if alias and alias not in seen:
                seen.add(alias)
                entries.append({
                    "alias": alias,
                    "is_key": m.group(2).lower() in _TRUE_BOOL_VALS,
                    "is_certificate": m.group(3).lower() in _TRUE_BOOL_VALS,
                })
    return entries


def parse_component_list_output(raw_text: str) -> list[str]:
    """Parse Objection ``android hooking list activities|services|receivers`` output."""
    items: list[str] = []
    seen: set[str] = set()
    for line in _clean_lines(raw_text):
        s = line.strip()
        if _is_divider_line(s):
            continue
        if s.startswith("- "):
            s = s[2:].strip()
        if not s or not _COMPONENT_NAME_RE.fullmatch(s):
            continue
        cleaned = C.redact(s)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            items.append(cleaned)
    return items


def parse_modules_output(raw_text: str) -> list[dict[str, Any]]:
    """Parse Objection ``memory list modules`` rows into module metadata dicts."""
    modules: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in _clean_lines(raw_text):
        s = line.strip()
        if _is_divider_line(s):
            continue
        low = s.lower()
        if (low.startswith("name") and ("base" in low or "path" in low)) or (
            low.startswith("base") and ("name" in low or "path" in low)
        ):
            continue

        name = base = size = path = ""
        cols4 = _MOD_COL_SPLIT_RE.split(s, maxsplit=3)
        if len(cols4) == 4 and _HEX_BASE_RE.fullmatch(cols4[1].strip()):
            name = cols4[0].strip()
            base = cols4[1].strip()
            size = cols4[2].strip()
            path = cols4[3].strip()
        else:
            m4 = _MOD_ROW_4COL_RE.match(s)
            if m4:
                name = m4.group("name").strip()
                base = m4.group("base").strip()
                size = m4.group("size").strip()
                path = m4.group("path").strip()
            else:
                cols3 = _MOD_COL_SPLIT_RE.split(s, maxsplit=2)
                if len(cols3) == 3 and _HEX_BASE_RE.fullmatch(cols3[0].strip()):
                    base = cols3[0].strip()
                    size = cols3[1].strip()
                    path = cols3[2].strip()
                    name = Path(path).name or path
                else:
                    m3 = _MOD_ROW_3COL_RE.match(s)
                    if m3:
                        base = m3.group("base").strip()
                        size = m3.group("size").strip()
                        path = m3.group("path").strip()
                        name = Path(path).name or path

        if not (base and (path or name)):
            continue
        sz_match = _SIZE_PREFIX_RE.match(size)
        size_bytes = 0
        if sz_match:
            tok = sz_match.group(1)
            try:
                size_bytes = int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10)
            except ValueError:
                size_bytes = 0
        red_name = C.redact(name)
        red_path = C.redact(path or name)
        key = red_path or red_name
        if key and key not in seen:
            seen.add(key)
            modules.append({
                "name": red_name,
                "base": base,
                "size": size,
                "size_bytes": size_bytes,
                "path": red_path,
            })
    return modules


def parse_session_transcript(raw_text: str) -> dict[str, str]:
    """Split a saved Objection interactive/batch session log by allowlisted command sections."""
    sections: dict[str, list[str]] = {}
    current_cmd: str | None = None
    for line in _clean_lines(raw_text):
        s = line.strip()
        matched_cmd: str | None = None
        m = _PROMPT_CMD_RE.match(s)
        if m:
            candidate = " ".join(m.group(1).strip().lower().split())
            if candidate in ALLOWED_COMMAND_SET:
                matched_cmd = candidate
        elif s.lower() in ALLOWED_COMMAND_SET:
            matched_cmd = s.lower()

        if matched_cmd is not None:
            current_cmd = matched_cmd
            sections.setdefault(current_cmd, [])
            continue
        if current_cmd is not None:
            sections[current_cmd].append(line)

    return {cmd: "\n".join(lines) for cmd, lines in sections.items()}


def _collect_observations(command_outputs: dict[str, str], *, package: str) -> dict[str, Any]:
    env_dirs = parse_env_output(command_outputs.get("env", "")) if "env" in command_outputs else {}
    keystore = (
        parse_keystore_output(command_outputs.get("android keystore list", ""))
        if "android keystore list" in command_outputs
        else []
    )
    activities = (
        parse_component_list_output(command_outputs.get("android hooking list activities", ""))
        if "android hooking list activities" in command_outputs
        else []
    )
    services = (
        parse_component_list_output(command_outputs.get("android hooking list services", ""))
        if "android hooking list services" in command_outputs
        else []
    )
    receivers = (
        parse_component_list_output(command_outputs.get("android hooking list receivers", ""))
        if "android hooking list receivers" in command_outputs
        else []
    )
    modules = (
        parse_modules_output(command_outputs.get("memory list modules", ""))
        if "memory list modules" in command_outputs
        else []
    )
    return {
        "package": package,
        "commands_run": sorted(command_outputs.keys()),
        "env_dirs": env_dirs,
        "keystore_entries": keystore,
        "activities": activities,
        "services": services,
        "receivers": receivers,
        "modules": modules,
    }


def _is_so_filename(path_str: str) -> bool:
    low_name = Path(path_str).name.lower()
    return low_name.endswith(".so") or ".so." in low_name


def _is_app_native_module(mod_path: str, package: str) -> bool:
    if _FRIDA_OWN_RE.search(mod_path):
        return False
    if not _is_so_filename(mod_path):
        return False
    low = mod_path.lower()
    if package and package.lower() in low:
        return True
    return low.startswith("/data/app/")


def findings_from_observations(
    obs: dict[str, Any],
    *,
    package: str = "",
    cfg: C.Config | dict | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Turn parsed Objection observations into validated canonical findings."""
    sec = _objection_cfg(cfg)
    limit = _positive_int(sec.get("max_findings"), DEFAULT_MAX_FINDINGS, minimum=1)
    loc_cap = min(C.evidence_locations_cap(cfg), DEFAULT_MAX_ITEMS_PER_RULE)
    pkg = str(package or obs.get("package") or "").strip()

    raw_findings: list[dict[str, Any]] = []

    # 1. Native shared library load classification from `memory list modules`
    mutable_mods: list[dict[str, str]] = []
    app_private_mods: list[dict[str, str]] = []
    app_native_mods: list[dict[str, str]] = []
    for mod in obs.get("modules") or []:
        if not isinstance(mod, dict):
            continue
        mpath = C.redact(str(mod.get("path") or mod.get("name") or "").strip())
        mname = C.redact(str(mod.get("name") or mpath).strip())
        if not mpath or _FRIDA_OWN_RE.search(mpath) or _FRIDA_OWN_RE.search(mname):
            continue
        rec = {
            "name": mname,
            "path": mpath,
            "base": str(mod.get("base") or ""),
            "size": str(mod.get("size") or ""),
        }
        if _is_so_filename(mpath) and _SHARED_MUTABLE_LIB_PATH_RE.search(mpath):
            mutable_mods.append(rec)
        elif _is_so_filename(mpath) and _APP_PRIVATE_WRITABLE_PATH_RE.search(mpath):
            app_private_mods.append(rec)
        elif _is_app_native_module(mpath, pkg):
            app_native_mods.append(rec)

    for mod in mutable_mods:
        raw_findings.append({
            "rule_id": "OBJECTION-MUTABLE-MODULE-LOAD",
            "title": "Native library loaded from shared or external writable storage path",
            "severity": "high",
            "confidence": "likely",
            "masvs": "MASVS-CODE-4",
            "cwe": "CWE-427",
            "cwes": ["CWE-427"],
            "description": "Objection memory module enumeration observed a native shared library loaded from world-accessible or shared writable storage outside read-only APK paths.",
            "impact": "An attacker or malicious local process able to modify shared storage could hijack native code execution.",
            "remediation": "Bundle native shared libraries strictly inside the signed APK lib/<abi>/ directory so Android loads them read-only from /data/app/.",
            "verify": "Re-run `memory list modules` and confirm application native libraries do not load from /data/local/tmp or external storage.",
            "source": PLUGIN_NAME,
            "location": mod["path"],
            "evidence": C.redact(f"Loaded mutable shared library {mod['path']} (base={mod['base']}, size={mod['size']})"),
            "snippet": "",
            "entity": {"type": "file", "id": mod["path"], "package": C.redact(pkg)},
            "occurrences": 1,
            "locations": [{
                "file": mod["path"],
                "snippet": C.redact(f"base={mod['base']} size={mod['size']}"),
            }],
        })

    if app_private_mods:
        priv_locs = [
            {
                "file": m["path"],
                "snippet": C.redact(f"base={m['base']} size={m['size']}"),
            }
            for m in app_private_mods[:loc_cap]
        ]
        raw_findings.append({
            "rule_id": "OBJECTION-APP-PRIVATE-MODULE-LOAD",
            "title": "Native library loaded from app-private writable container directory",
            "severity": "info",
            "confidence": "likely",
            "masvs": "MASVS-CODE-4",
            "cwe": "CWE-427",
            "cwes": ["CWE-427"],
            "description": "Objection memory module enumeration observed native shared library loading from the app's UID-private data container rather than read-only /data/app/ APK paths.",
            "impact": "Informational runtime observation; while UID-isolated from unrelated apps, mutable app-container libraries bypass APK signature verification.",
            "remediation": "Prefer bundling native shared libraries inside the signed APK lib/<abi>/ directory when dynamic code updates are unnecessary.",
            "verify": "Confirm any dynamically loaded native libraries in app-private storage are integrity-verified before dlopen.",
            "source": PLUGIN_NAME,
            "location": app_private_mods[0]["path"],
            "evidence": C.redact(
                f"{len(app_private_mods)} app-private native module(s): "
                + ", ".join(m["path"] for m in app_private_mods[:5])
            ),
            "snippet": "",
            "entity": {"type": "runtime", "id": "objection:app-private-modules", "package": C.redact(pkg)},
            "occurrences": len(app_private_mods),
            "locations": priv_locs,
            "locations_truncated": len(app_private_mods) > loc_cap,
        })

    if app_native_mods:
        locs = [
            {
                "file": m["path"],
                "snippet": C.redact(f"base={m['base']} size={m['size']}"),
            }
            for m in app_native_mods[:loc_cap]
        ]
        raw_findings.append({
            "rule_id": "OBJECTION-NATIVE-MODULE-LOADED",
            "title": "Application native shared libraries loaded in live runtime process",
            "severity": "info",
            "confidence": "likely",
            "masvs": "MASVS-RESILIENCE-1",
            "cwe": "CWE-200",
            "cwes": ["CWE-200"],
            "description": "Objection enumerated application-bundled native .so modules mapped into process memory.",
            "impact": "Informational runtime telemetry documenting active native attack surface.",
            "remediation": "Ensure bundled native libraries are covered by static/native hardening rules (RELRO, NX, stack canaries).",
            "verify": "Review listed .so libraries against static native scan coverage.",
            "source": PLUGIN_NAME,
            "location": app_native_mods[0]["path"],
            "evidence": C.redact(
                f"{len(app_native_mods)} application native module(s): "
                + ", ".join(m["path"] for m in app_native_mods[:5])
            ),
            "snippet": "",
            "entity": {"type": "runtime", "id": "objection:native-modules", "package": C.redact(pkg)},
            "occurrences": len(app_native_mods),
            "locations": locs,
            "locations_truncated": len(app_native_mods) > loc_cap,
        })

    # 2. KeyStore alias inventory from `android keystore list`
    ks_entries = [e for e in (obs.get("keystore_entries") or []) if isinstance(e, dict) and e.get("alias")]
    if ks_entries:
        ks_locs = [
            {
                "file": "AndroidKeyStore",
                "snippet": C.redact(
                    f"alias={e['alias']} key={bool(e.get('is_key'))} cert={bool(e.get('is_certificate'))}"
                ),
            }
            for e in ks_entries[:loc_cap]
        ]
        raw_findings.append({
            "rule_id": "OBJECTION-KEYSTORE-ALIASES",
            "title": "AndroidKeyStore entries enumerated in runtime process",
            "severity": "info",
            "confidence": "likely",
            "masvs": "MASVS-STORAGE-1",
            "cwe": "CWE-311",
            "cwes": ["CWE-311"],
            "description": "Objection enumerated non-secret AndroidKeyStore alias metadata in the running application.",
            "impact": "Informational analyst inventory verifying KeyStore-backed aliases present during runtime execution.",
            "remediation": "Confirm sensitive KeyStore keys enforce user authentication and hardware backing where appropriate.",
            "verify": "Inspect static KeyGenParameterSpec configuration for each listed KeyStore alias.",
            "source": PLUGIN_NAME,
            "location": "AndroidKeyStore",
            "evidence": C.redact(
                f"{len(ks_entries)} AndroidKeyStore alias(es): "
                + ", ".join(str(e["alias"]) for e in ks_entries[:5])
            ),
            "snippet": "",
            "entity": {"type": "runtime", "id": "objection:keystore", "package": C.redact(pkg)},
            "occurrences": len(ks_entries),
            "locations": ks_locs,
            "locations_truncated": len(ks_entries) > loc_cap,
        })

    # 3. Runtime component inventory from `android hooking list activities|services|receivers`
    comp_items: list[tuple[str, str]] = []
    for kind, key in (("activity", "activities"), ("service", "services"), ("receiver", "receivers")):
        for name in obs.get(key) or []:
            s = C.redact(str(name or "").strip())
            if s:
                comp_items.append((kind, s))
    if comp_items:
        comp_locs = [
            {
                "file": comp_name,
                "cls": comp_name,
                "facts": {"kind": kind},
            }
            for kind, comp_name in comp_items[:loc_cap]
        ]
        raw_findings.append({
            "rule_id": "OBJECTION-RUNTIME-COMPONENTS",
            "title": "Android application components observed via Objection enumeration",
            "severity": "info",
            "confidence": "likely",
            "masvs": "MASVS-PLATFORM-1",
            "cwe": "CWE-200",
            "cwes": ["CWE-200"],
            "description": "Objection listed runtime Activities, Services, and BroadcastReceivers registered by the application.",
            "impact": "Informational analyst telemetry mapping active Android IPC components in the process.",
            "remediation": "Verify exported runtime components enforce appropriate permissions and validate incoming Intents.",
            "verify": "Cross-check enumerated components with AndroidManifest.xml export/permission attributes.",
            "source": PLUGIN_NAME,
            "location": comp_items[0][1],
            "evidence": C.redact(
                f"Enumerated {len(obs.get('activities') or [])} activity(s), "
                f"{len(obs.get('services') or [])} service(s), "
                f"{len(obs.get('receivers') or [])} receiver(s)"
            ),
            "snippet": "",
            "entity": {"type": "runtime", "id": "objection:components", "package": C.redact(pkg)},
            "occurrences": len(comp_items),
            "locations": comp_locs,
            "locations_truncated": len(comp_items) > loc_cap,
        })

    # 4. Sandbox environment directories (`env`)
    env_dirs = obs.get("env_dirs") if isinstance(obs.get("env_dirs"), dict) else {}
    if env_dirs:
        sorted_env = sorted(env_dirs.items())
        has_shared_external = any(
            _EXTERNAL_STORAGE_RE.search(str(p)) and not _APP_SCOPED_EXTERNAL_RE.search(str(p))
            for p in env_dirs.values()
        )
        env_locs = [
            {
                "file": C.redact(str(path_val)),
                "snippet": C.redact(str(label)),
            }
            for label, path_val in sorted_env[:loc_cap]
        ]
        raw_findings.append({
            "rule_id": "OBJECTION-SANDBOX-ENV",
            "title": "Application sandbox environment paths mapped by Objection",
            "severity": "low" if has_shared_external else "info",
            "confidence": "likely",
            "masvs": "MASVS-STORAGE-1",
            "cwe": "CWE-276",
            "cwes": ["CWE-276"],
            "description": (
                "Objection `env` reported app container directories including shared external storage paths."
                if has_shared_external
                else "Objection `env` reported application sandbox container paths."
            ),
            "impact": (
                "Files written under shared external storage directories can be exposed to other apps or backup extraction."
                if has_shared_external
                else "Informational container-directory baseline for analyst storage verification."
            ),
            "remediation": "Keep sensitive app files strictly inside private internal storage encrypted at rest rather than external directories.",
            "verify": "Inspect files created inside the listed container directories after app interaction.",
            "source": PLUGIN_NAME,
            "location": C.redact(str(sorted_env[0][1])),
            "evidence": C.redact(
                ", ".join(f"{k}={v}" for k, v in sorted_env[:5])
            ),
            "snippet": "",
            "entity": {"type": "runtime", "id": "objection:env", "package": C.redact(pkg)},
            "occurrences": len(env_dirs),
            "locations": env_locs,
            "locations_truncated": len(env_dirs) > loc_cap,
        })

    raw_findings.sort(
        key=lambda item: (
            -C.SEV_ORDER.get(str(item.get("severity") or "info"), 0),
            str(item.get("rule_id") or ""),
            str(item.get("location") or ""),
        )
    )

    total_before_cap = len(raw_findings)
    truncated = total_before_cap > limit
    if truncated:
        C.warn(f"objection: findings truncated from {total_before_cap} to {limit}")
        raw_findings = raw_findings[:limit]

    validated: list[dict[str, Any]] = []
    for item in raw_findings:
        try:
            canon = SC.from_plugin(item, engine=PLUGIN_NAME, artefact=ARTEFACT_NAME)
            validated.append(canon.to_v1())
        except SC.SchemaValidationError as exc:
            C.warn(f"objection: skipped invalid finding {item.get('rule_id')}: {exc}")

    counts: dict[str, int] = {}
    for f in validated:
        sev = str(f.get("severity") or "info")
        counts[sev] = counts.get(sev, 0) + 1

    return validated, {
        "counts": counts,
        "total_before_cap": total_before_cap,
        "truncated": truncated,
    }


def scan_apk(
    apk_path: Path,
    workdir: Path,
    *,
    cfg: C.Config | dict | None = None,
    max_timeout: float | None = None,
) -> dict[str, Any]:
    """Run offline Objection session parsing or live read-only batch inspection."""
    c = C.as_config(cfg)
    if not is_enabled(c):
        raise ObjectionStageError(
            "disabled by config (analyzers.objection.enabled=false)",
            outcome="not_run",
        )

    mode = configured_mode(c)
    commands = configured_commands(c)
    apk_path = Path(apk_path)
    workdir = Path(workdir)
    if not apk_path.is_file():
        raise ObjectionStageError(f"APK not found: {apk_path}", outcome="error")
    workdir.mkdir(parents=True, exist_ok=True)

    stale_art = workdir / ARTEFACT_NAME
    try:
        stale_art.unlink(missing_ok=True)
    except OSError as exc:
        C.warn(f"objection: could not remove stale {ARTEFACT_NAME}: {exc}")

    sec = _objection_cfg(c)
    max_file_bytes = _positive_int(sec.get("max_file_bytes"), DEFAULT_MAX_FILE_BYTES, minimum=1024)
    max_output = _positive_int(sec.get("max_output_bytes"), DEFAULT_MAX_OUTPUT_BYTES, minimum=1024)
    budget = float(timeout_sec(c))
    if max_timeout is not None and max_timeout > 0:
        budget = min(budget, float(max_timeout))
    cmd_timeout = float(
        _positive_timeout(
            sec.get("command_timeout_sec"),
            DEFAULT_CMD_TIMEOUT_SEC,
            minimum=2,
            label="analyzers.objection.command_timeout_sec",
        )
    )

    package = _resolve_package(apk_path, workdir, cfg=c)
    session_file = resolve_session_file(workdir, cfg=c)

    command_outputs: dict[str, str] = {}
    obj_version = ""
    source_kind = ""
    live_meta: dict[str, Any] = {}
    is_offline = session_file is not None

    if session_file is not None:
        source_kind = f"file:{session_file.name}"
        raw_bytes = _read_bounded_bytes(session_file, max_file_bytes)
        parsed_outputs = parse_session_transcript(raw_bytes.decode("utf-8", errors="replace"))
        if sec.get("commands") is not None:
            allowed_set = set(commands)
            dropped = sorted(k for k in parsed_outputs if k not in allowed_set)
            if dropped:
                C.warn(
                    "objection: ignoring parsed transcript section(s) excluded by "
                    f"analyzers.objection.commands: {', '.join(dropped)}"
                )
            command_outputs = {k: v for k, v in parsed_outputs.items() if k in allowed_set}
        else:
            command_outputs = parsed_outputs
    else:
        source_kind = "live_analyst_readonly_batch"
        if not commands:
            raise ObjectionStageError(
                "analyzers.objection.commands is empty; skipping live run",
                outcome="not_run",
            )
        deadline = time.monotonic() + budget
        binary = objection_bin(c)
        obj_version, name_flag, supports_spawn, supports_no_pause = _probe_cli_capabilities(
            binary, cfg=c, deadline=deadline
        )
        if mode == "spawn" and not supports_spawn:
            raise ObjectionStageError(
                "analyzers.objection.mode='spawn' requires objection >= 1.12 (--spawn); "
                "use mode='attach' on older versions",
                outcome="error",
            )
        with _live_objection_guard(workdir, deadline=deadline):
            serial = _select_device(c)
            prep_meta = _prepare_live_target(
                serial,
                apk_path=apk_path,
                package=package,
                mode=mode,
                cfg=c,
                deadline=deadline,
            )
            live_meta = {
                "serial": serial,
                "mode": mode,
                "name_flag": name_flag,
                "supports_spawn": supports_spawn,
                "supports_no_pause": supports_no_pause,
                **prep_meta,
            }
            refreeze_recoveries = 0
            for idx, cmd_str in enumerate(commands):
                remaining = deadline - time.monotonic()
                if remaining < 1.0:
                    raise ObjectionStageError(
                        f"objection stage budget exceeded before running '{cmd_str}'",
                        outcome="timeout",
                    )
                eff_mode = mode if idx == 0 else "attach"
                argv = build_objection_argv(
                    binary,
                    serial,
                    package,
                    cmd_str,
                    mode=eff_mode,
                    name_flag=name_flag,
                    supports_no_pause=supports_no_pause,
                )
                try:
                    stdout_s, _ = _run_single_command(
                        argv,
                        timeout=min(cmd_timeout, remaining),
                        max_output=max_output,
                        cfg=c,
                    )
                except ObjectionStageError as exc:
                    # A cached-apps re-freeze between the prepare-time thaw check
                    # and a later attach surfaces as the frida-core stop-timeout.
                    # With prepare_target (device-mutation consent) re-thaw once
                    # per attach command; any other failure propagates unchanged.
                    if not (
                        eff_mode == "attach"
                        and _is_refreeze_failure(exc)
                        and _prepare_target_enabled(c)
                    ):
                        raise
                    rem_chk = _remaining_budget(deadline, f"re-thaw check for '{cmd_str}'")
                    if not _frozen_target_pids(
                        serial, package,
                        timeout=15 if rem_chk is None else max(1, min(15, int(rem_chk))),
                        deadline=deadline,
                    ):
                        raise
                    C.warn(
                        f"objection: '{cmd_str}' hit a frozen-process attach failure; "
                        f"re-thawing {package} on {serial} and retrying once"
                    )
                    unfroze_rc = _unfreeze_target(serial, package, deadline=deadline)
                    if not unfroze_rc:
                        C.warn(
                            f"objection: 'am unfreeze {package}' failed on {serial}; "
                            "verifying freezer state directly"
                        )
                    foregrounded = _launch_target_app(serial, package, deadline=deadline)
                    if not foregrounded:
                        C.info(
                            f"objection: could not re-foreground {package} on {serial}; "
                            "relying on the verified thaw"
                        )
                    rem_ver = _remaining_budget(deadline, f"verifying re-thaw of '{cmd_str}'")
                    still_frozen = _frozen_target_pids(
                        serial, package,
                        timeout=15 if rem_ver is None else max(1, min(15, int(rem_ver))),
                        deadline=deadline,
                    )
                    if still_frozen:
                        raise
                    # Same clean budget boundary as the loop top, so an exhausted
                    # budget reports "budget exceeded", not a 1s command timeout.
                    _remaining_budget(deadline, f"retrying '{cmd_str}'")
                    remaining = deadline - time.monotonic()
                    stdout_s, _ = _run_single_command(
                        argv,
                        timeout=min(cmd_timeout, remaining),
                        max_output=max_output,
                        cfg=c,
                    )
                    refreeze_recoveries += 1
                command_outputs[cmd_str] = stdout_s
            if refreeze_recoveries:
                live_meta["refreeze_recoveries"] = refreeze_recoveries

    observations = _collect_observations(command_outputs, package=package)
    findings, meta = findings_from_observations(observations, package=package, cfg=c)

    session_path = workdir / SESSION_RECORD_REL
    session_path.parent.mkdir(parents=True, exist_ok=True)
    session_doc = C.redact_data({
        "schema_version": SC.SCHEMA_VERSION,
        "engine": PLUGIN_NAME,
        "offline": is_offline,
        "source": source_kind,
        "objection_version": obj_version,
        "package": package,
        "observations": observations,
        "live": live_meta,
        "generated_at": C.now_iso(),
    })
    C.write_json(session_path, session_doc)

    out_doc = C.redact_data({
        "schema_version": SC.SCHEMA_VERSION,
        "engine": PLUGIN_NAME,
        "offline": is_offline,
        "source": source_kind,
        "objection_version": obj_version,
        # Engine provenance in the shape the plugin host forwards into the
        # run manifest (shallow str->str; empty versions are omitted).
        "tool_versions": C.provenance_tool_versions(
            (("objection", obj_version),),
        ),
        # Bare file name, like every other plugin artefact: full host paths
        # (usernames, layout) must not persist into CI-compared artefacts.
        "apk": apk_path.name,
        "package": package,
        "session_artefact": SESSION_RECORD_REL,
        "commands_run": observations["commands_run"],
        "findings": findings,
        "counts": meta["counts"],
        "total_before_cap": meta["total_before_cap"],
        "truncated": meta["truncated"],
        "generated_at": C.now_iso(),
    })
    C.write_json(workdir / ARTEFACT_NAME, out_doc)
    C.ok(
        f"{apk_path.name}: objection ran {len(observations['commands_run'])} command(s), "
        f"{len(findings)} finding(s)"
    )
    return out_doc
