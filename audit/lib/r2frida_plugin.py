"""Subprocess-only r2frida (MIT) native runtime analyzer adapter.

Invokes the external ``r2`` CLI (radare2) with ``cfg.sandbox=true`` and the
``frida://`` IO plugin strictly against an explicitly authorized local
emulator or USB ADB target, capturing live shared-library loads and process
memory mappings into ``findings.r2frida.json``.

Degrades cleanly to ``unavailable`` when ``r2``, the ``r2frida`` IO plugin,
Frida server, or an authorized Android device/emulator is absent.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import threading
from pathlib import Path
from typing import Any, Callable

from . import common as C
from . import device as D
from . import schema as SC

PLUGIN_NAME = "r2frida"
ARTEFACT_NAME = "findings.r2frida.json"
CONFIG_KEY = "analyzers.r2frida.enabled"
RULE_MUTABLE_LOAD = "R2FRIDA-MUTABLE-LIBRARY-LOAD"
RULE_RWX_MEMORY = "R2FRIDA-RWX-MEMORY"
RULE_LOADED_LIB = "R2FRIDA-NATIVE-LIB-LOADED"
TRUNCATED_RULE_ID = "R2FRIDA-FINDINGS-TRUNCATED"

DEFAULT_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_FINDINGS = 500
DEFAULT_TIMEOUT_SEC = 180
_READ_CHUNK = 65536
_MAX_STDERR_BYTES = 65536
# A version banner is a short line; anything longer is not a banner.
_ENGINE_VERSION_BANNER_MAX_CHARS = 200

PLUGIN_LICENSE_NOTE = (
    "r2frida (MIT) invoked strictly via external radare2 (LGPL-3.0-or-later) "
    "subprocess on an authorized emulator/device; never bundled or imported."
)

_SAFE_SUBPROCESS_ENV_KEYS = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TEMP",
    "TMP",
    "PYTHONNOUSERSITE",
    "SystemRoot",
    "SystemDrive",
    "windir",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
)

_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_SERIAL_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]{1,128}$")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

_SEV_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

# Frida agent/instrumentation artifacts mapped inside target address space should not
# be reported as application defects.
_FRIDA_SELF_TOKENS = (
    "frida-agent",
    "frida-gadget",
    "frida-helper",
    "frida-portal",
    "frida-server",
    "re.frida.server",
    "linjector",
    "gum-js-loop",
    "gum-",
)

# Legitimate ART/WebView JIT caches and system mappings exempt from RWX warnings.
_LEGIT_JIT_TOKENS = (
    "dalvik-jit",
    "jit-code-cache",
    "jit-zygote-cache",
    "jit-cache",
    "art-jit",
    "ashmem/dalvik",
    "/oat/",
    "v8-",
)

_SYSTEM_LIB_PREFIXES = (
    "/system/",
    "/vendor/",
    "/apex/",
    "/odm/",
    "/product/",
    "/system_ext/",
)

_MUTABLE_LIB_PATH_RE = re.compile(
    r"(?:^/(?:sdcard|storage/(?:emulated|self|[^/]+)|mnt/(?:sdcard|media_rw|[^/]+))/"
    r"|^/data/local/"
    r"|^/data/(?:user/\d+|data)/[^/]+/(?!lib/)"
    r"|\(deleted\)$)",
    re.IGNORECASE,
)

_UNAVAILABLE_STDERR_TOKENS = (
    "cannot open 'frida://",
    "cannot open file 'frida://",
    "cannot find plugin",
    "unknown uri",
    "unable to connect to remote frida-server",
    "failed to attach",
    "failed to spawn",
    "unable to find process",
    "process not found",
    "usb device not found",
    "device not found",
)


class R2FridaStageError(C.StageUnavailable):
    """Structured r2frida stage failure mapped cleanly to the plugin contract."""

    def __init__(self, message: str, *, outcome: str = "error") -> None:
        super().__init__(message)
        self.outcome = outcome


def _section(cfg: C.Config | dict[str, Any] | None = None) -> dict[str, Any]:
    raw = C.as_config(cfg).get(f"analyzers.{PLUGIN_NAME}", {})
    return raw if isinstance(raw, dict) else {}


def _as_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    if isinstance(value, str):
        text = value.strip().lower()
        if text in {"1", "true", "yes", "on"}:
            return True
        if text in {"0", "false", "no", "off", ""}:
            return False
        # Mirror lib.plugins.runner.is_enabled(): unrecognized strings are falsy.
        return default
    return bool(value)


def _positive_int(value: Any, default: int) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)) and int(value) > 0:
        return int(value)
    if isinstance(value, str) and value.strip().isdigit() and int(value.strip()) > 0:
        return int(value.strip())
    return default


def is_enabled(cfg: C.Config | dict[str, Any] | None = None) -> bool:
    """Return True only when ``analyzers.r2frida.enabled`` is explicitly truthy."""
    return _as_bool(_section(cfg).get("enabled"), default=False)


def include_system_libs(cfg: C.Config | dict[str, Any] | None = None) -> bool:
    return _as_bool(_section(cfg).get("include_system_libs"), default=False)


def timeout_sec(cfg: C.Config | dict[str, Any] | None = None) -> int:
    """Resolve r2frida stage timeout from analyzer config or stage budgets."""
    c = C.as_config(cfg)
    sec = _section(c)
    if sec.get("timeout_sec") is not None:
        return _positive_int(sec.get("timeout_sec"), DEFAULT_TIMEOUT_SEC)
    budget = c.get(f"budgets.{PLUGIN_NAME}")
    if budget is not None:
        return _positive_int(budget, DEFAULT_TIMEOUT_SEC)
    return DEFAULT_TIMEOUT_SEC


def max_output_bytes(cfg: C.Config | dict[str, Any] | None = None) -> int:
    return _positive_int(_section(cfg).get("max_output_bytes"), DEFAULT_MAX_OUTPUT_BYTES)


def max_findings(cfg: C.Config | dict[str, Any] | None = None) -> int:
    return _positive_int(_section(cfg).get("max_findings"), DEFAULT_MAX_FINDINGS)


def r2frida_bin(
    cfg: C.Config | dict[str, Any] | None = None,
    *,
    _repo_root: Path | None = None,
) -> str:
    """Resolve external ``r2`` / ``radare2`` executable without probing CWD."""
    repo_root = Path(_repo_root).resolve() if _repo_root is not None else C.ROOT.resolve()
    sec = _section(cfg)
    raw = str(sec.get("binary") or sec.get("bin") or "r2").strip()
    if not raw:
        raw = "r2"
    if raw.startswith("-") or not all(32 <= ord(ch) <= 126 for ch in raw):
        raise R2FridaStageError(
            f"invalid analyzers.r2frida.binary value: {raw!r}",
            outcome="error",
        )

    has_sep = "/" in raw or os.sep in raw
    if has_sep:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = (repo_root / raw).resolve()
            if candidate != repo_root and repo_root not in candidate.parents:
                raise R2FridaStageError(
                    f"relative binary path must stay under repository root: {raw}",
                    outcome="error",
                )
        else:
            candidate = candidate.resolve()
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise R2FridaStageError(
                f"r2 binary not found or not executable: {raw}",
                outcome="unavailable",
            )
        return str(candidate)

    # Keep only absolute PATH entries so relative dirs ("", ".", "bin") never resolve CWD binaries.
    raw_path = os.environ.get("PATH") or ""
    clean_path = os.pathsep.join(p for p in raw_path.split(os.pathsep) if p and os.path.isabs(p))
    found = shutil.which(raw, path=clean_path) if (clean_path or os.path.isabs(raw)) else None
    if not found or not os.path.isabs(found):
        raise R2FridaStageError(
            f"radare2/r2frida binary not found on PATH: {raw}",
            outcome="unavailable",
        )
    return found


def resolve_package(
    apk_path: Path,
    workdir: Path,
    cfg: C.Config | dict[str, Any] | None = None,
) -> str:
    """Resolve and strictly validate target Android package identifier."""
    sec = _section(cfg)
    pkg = str(sec.get("package") or "").strip()
    if not pkg:
        inv = C.read_json(workdir / "inventory.json") or {}
        if isinstance(inv, dict):
            pkg = str(inv.get("package") or "").strip()
    if not pkg:
        try:
            from . import inventory as INV

            pkg = str(INV.package_of(apk_path, cfg=C.as_config(cfg)) or "").strip()
        except Exception:
            pkg = ""
    if not pkg or not _PACKAGE_RE.fullmatch(pkg):
        raise R2FridaStageError(
            f"cannot resolve valid Android package name for r2frida target: {pkg or apk_path.name}",
            outcome="error",
        )
    return pkg


def _validate_serial(raw_serial: str) -> str:
    """Validate optional ADB serial stays local (never a remote TCP Frida host)."""
    serial = str(raw_serial or "").strip()
    if not serial:
        return ""
    if not _SERIAL_RE.fullmatch(serial):
        raise R2FridaStageError(
            f"invalid device serial for r2frida: {serial!r}",
            outcome="error",
        )
    low = serial.lower()
    if low in ("remote", "tcp") or low.startswith(("remote:", "tcp:")):
        raise R2FridaStageError(
            f"remote Frida targets are disallowed under local-only posture: {serial!r}",
            outcome="error",
        )
    if ("[" in serial or "]" in serial) and (not serial.startswith("[") or ":" not in serial):
        raise R2FridaStageError(
            f"invalid device serial for r2frida: {serial!r}",
            outcome="error",
        )
    if ":" in serial:
        if serial.startswith("["):
            bracket_host, sep, rest = serial[1:].partition("]")
            if not sep or (rest and not (rest.startswith(":") and rest[1:].isdigit())):
                raise R2FridaStageError(
                    f"invalid device serial for r2frida: {serial!r}",
                    outcome="error",
                )
            host = bracket_host.lower()
        elif serial.count(":") > 1:
            host = low
        else:
            host = low.rsplit(":", 1)[0]
        if host not in ("127.0.0.1", "localhost", "localhost6", "::1", "0:0:0:0:0:0:0:1"):
            raise R2FridaStageError(
                f"remote network ADB serial disallowed for r2frida: {serial!r}",
                outcome="error",
            )
    return serial


def build_frida_uri(
    package: str,
    *,
    mode: str = "spawn",
    device_id: str = "usb",
) -> str:
    """Construct validated local ``frida://[action]/usb/[device]/[target]`` URI."""
    norm_mode = str(mode or "spawn").strip().lower()
    if norm_mode not in {"spawn", "attach"}:
        raise R2FridaStageError(
            f"invalid analyzers.r2frida.mode '{mode}' (expected spawn or attach)",
            outcome="error",
        )
    if not _PACKAGE_RE.fullmatch(package):
        raise R2FridaStageError(f"invalid package name for frida URI: {package!r}", outcome="error")
    dev = str(device_id or "usb").strip()
    if dev == "usb":
        return f"frida://{norm_mode}/usb//{package}"
    dev = _validate_serial(dev)
    return f"frida://{norm_mode}/usb/{dev}/{package}"


def _engine_version(binary: str, cfg: C.Config | dict[str, Any] | None = None) -> str:
    """Best-effort version banner of the resolved radare2 binary ("" when unavailable).

    One short, offline ``r2 -v`` probe in the same sanitized child
    environment the scan uses — it never touches a device or a target and
    never fails the scan: an engine that refuses the flag (or is missing)
    simply leaves its record empty, which the artefact treats as "not
    measured" rather than an empty version.  Some r2 builds print the banner
    on stderr, so both captured streams are consulted, stdout first.  The
    first line is only recorded when it is plausibly a banner: a version
    banner is a short human-readable line, so a stream whose first line
    exceeds the banner bound (e.g. padding emitted before any version text)
    records "" instead of an arbitrary prefix of unrelated output.
    """
    try:
        res = C.run_bounded(
            [binary, "-v"],
            timeout=10,
            env=_subprocess_env(cfg),
            max_output_bytes=8192,
        )
    except Exception:
        return ""
    text = str(getattr(res, "stdout", "") or "").strip()
    if not text:
        text = str(getattr(res, "stderr", "") or "").strip()
    lines = text.splitlines()
    first = lines[0].strip() if lines else ""
    if not first or len(first) > _ENGINE_VERSION_BANNER_MAX_CHARS:
        return ""
    return first[:80]


def _subprocess_env(cfg: C.Config | dict[str, Any] | None = None) -> dict[str, str]:
    """Build minimal offline child env unless ``plugins.inherit_env`` is explicitly True."""
    c = C.as_config(cfg) if cfg is not None else {}
    if _as_bool(c.get("plugins.inherit_env"), default=False):
        return dict(os.environ)
    env = {k: os.environ[k] for k in _SAFE_SUBPROCESS_ENV_KEYS if k in os.environ}
    env["SECAUDIT_PLUGIN_ISOLATED"] = "1"
    return env


def _kill_tree(proc: subprocess.Popen[bytes]) -> None:
    """Terminate child and its process group cleanly on timeout or overflow."""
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


def _read_pipe_bounded(
    pipe: Any,
    limit: int,
    chunks: list[bytes],
    state: dict[str, Any],
    on_exceed: Callable[[], None] | None = None,
    *,
    drain_after_cap: bool = False,
) -> None:
    """Read bytes from ``pipe`` up to ``limit``, detecting overflow without extra peek blocks."""
    total = 0
    try:
        while True:
            chunk = pipe.read(_READ_CHUNK)
            if not chunk:
                break
            if not state.get("capped") and total + len(chunk) > limit:
                remaining = max(0, limit - total)
                if remaining > 0:
                    chunks.append(chunk[:remaining])
                    total += remaining
                state["capped"] = True
                if on_exceed is not None:
                    on_exceed()
                if not drain_after_cap:
                    break
            elif not state.get("capped"):
                chunks.append(chunk)
                total += len(chunk)
    except (OSError, ValueError) as exc:
        state["read_error"] = str(exc)
    finally:
        try:
            pipe.close()
        except Exception:
            pass


def _run_r2frida(
    target_uri: str,
    binary: str,
    timeout: float,
    max_bytes: int,
    *,
    cfg: C.Config | dict[str, Any] | None = None,
) -> str:
    """Execute sandboxed ``r2`` with fixed read-only r2frida JSON inspection commands."""
    cmd = [
        binary,
        "-q",
        "-e", "cfg.sandbox=true",
        "-e", "scr.color=0",
        "-e", "scr.interactive=false",
        "-e", "log.level=0",
        "-c", "\\ij;\\ilj;\\dmj",
        target_uri,
    ]
    env = _subprocess_env(cfg)
    popen_kwargs: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "stdin": subprocess.DEVNULL,
        "env": env,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
    except FileNotFoundError as exc:
        raise R2FridaStageError(
            f"radare2 binary not found: {C.redact(str(exc))}",
            outcome="unavailable",
        ) from exc
    except OSError as exc:
        raise R2FridaStageError(
            f"cannot execute radare2 binary: {C.redact(str(exc))}",
            outcome="error",
        ) from exc

    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_state: dict[str, Any] = {"capped": False, "read_error": ""}
    err_state: dict[str, Any] = {"capped": False, "read_error": ""}

    t_out = threading.Thread(
        target=_read_pipe_bounded,
        args=(proc.stdout, max_bytes, out_chunks, out_state, lambda: _kill_tree(proc)),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_read_pipe_bounded,
        args=(proc.stderr, _MAX_STDERR_BYTES, err_chunks, err_state, None),
        kwargs={"drain_after_cap": True},
        daemon=True,
    )
    t_out.start()
    t_err.start()

    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        _kill_tree(proc)
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        t_out.join(timeout=1)
        t_err.join(timeout=1)
        for pipe, thr in ((proc.stdout, t_out), (proc.stderr, t_err)):
            if pipe is not None and not thr.is_alive():
                try:
                    pipe.close()
                except OSError:
                    pass
        raise R2FridaStageError(
            f"r2frida timed out instrumenting {target_uri}",
            outcome="timeout",
        ) from exc

    t_out.join(timeout=2)
    t_err.join(timeout=2)
    for pipe, thr in ((proc.stdout, t_out), (proc.stderr, t_err)):
        if pipe is not None and not thr.is_alive():
            try:
                pipe.close()
            except OSError:
                pass

    if out_state.get("capped"):
        raise R2FridaStageError(
            f"r2frida output exceeded max_output_bytes ({max_bytes})",
            outcome="error",
        )
    if out_state.get("read_error"):
        raise R2FridaStageError(
            f"failed reading r2frida stdout: {C.redact(str(out_state['read_error']))}",
            outcome="error",
        )
    if err_state.get("read_error"):
        C.warn(f"r2frida: stderr read error: {C.redact(str(err_state['read_error']))}")
    if err_state.get("capped"):
        C.warn(f"r2frida: stderr output exceeded {_MAX_STDERR_BYTES} bytes and was truncated")

    raw_out = b"".join(out_chunks).decode("utf-8", errors="replace")
    # Redact full stderr before token checks or tail slicing so earlier secrets cannot leak.
    full_err = C.redact(b"".join(err_chunks).decode("utf-8", errors="replace").strip())
    err_lower = full_err.lower()
    raw_err = full_err[-300:]

    if any(tok in err_lower for tok in _UNAVAILABLE_STDERR_TOKENS):
        raise R2FridaStageError(
            f"r2frida runtime unavailable: {raw_err or 'plugin/device unavailable'}",
            outcome="unavailable",
        )
    if rc < 0:
        raise R2FridaStageError(
            f"r2frida killed by signal {-rc}: {raw_err or 'terminated'}",
            outcome="error",
        )
    if rc != 0 and not raw_out.strip():
        raise R2FridaStageError(
            f"r2frida exited {rc}: {raw_err or 'instrumentation failed'}",
            outcome="error",
        )
    return raw_out


def parse_r2frida_json_stream(raw_text: str) -> dict[str, Any]:
    """Decode sequential JSON blocks emitted by ``r2 -c '\\ij;\\ilj;\\dmj'`` cleanly."""
    text = _ANSI_RE.sub("", str(raw_text or "")).strip()
    if not text:
        return {"info": {}, "libraries": [], "maps": []}

    decoder = json.JSONDecoder()
    idx = 0
    length = len(text)
    info: dict[str, Any] = {}
    libraries: list[dict[str, Any]] = []
    maps: list[dict[str, Any]] = []
    found_any = False

    while idx < length:
        while idx < length and text[idx].isspace():
            idx += 1
        if idx >= length:
            break
        if text[idx] not in "{[":
            next_brace = text.find("{", idx)
            next_bracket = text.find("[", idx)
            cands = [p for p in (next_brace, next_bracket) if p >= 0]
            if not cands:
                break
            idx = min(cands)
        try:
            block, next_idx = decoder.raw_decode(text, idx)
        except json.JSONDecodeError as exc:
            if not found_any:
                raise R2FridaStageError(
                    f"r2frida returned invalid JSON stream: {exc}",
                    outcome="error",
                ) from exc
            break
        found_any = True
        idx = next_idx

        if isinstance(block, dict):
            if any(k in block for k in ("info", "libraries", "maps")):
                if isinstance(block.get("info"), dict):
                    info.update(block["info"])
                if isinstance(block.get("libraries"), list):
                    libraries.extend(x for x in block["libraries"] if isinstance(x, dict))
                if isinstance(block.get("maps"), list):
                    maps.extend(x for x in block["maps"] if isinstance(x, dict))
            else:
                info.update(block)
        elif isinstance(block, list):
            dict_items = [x for x in block if isinstance(x, dict)]
            if not dict_items:
                continue
            # Distinguish \dmj memory maps (perm + address/size) from \ilj libraries.
            if any(
                ("perm" in x or "permission" in x or "perms" in x)
                and any(k in x for k in ("addr", "addr_start", "start", "size"))
                for x in dict_items
            ):
                maps.extend(dict_items)
            else:
                libraries.extend(dict_items)

    if not found_any:
        raise R2FridaStageError("r2frida output contained no JSON payload", outcome="error")

    return {"info": info, "libraries": libraries, "maps": maps}


def _clean_text(value: Any, limit: int = 200) -> str:
    text = _CTRL_CHARS_RE.sub(" ", str(value or "")).strip()
    if len(text) > limit:
        text = text[:limit] + "..."
    return C.redact(text)


def _is_frida_self_artifact(text: str) -> bool:
    low = (text or "").lower()
    return any(tok in low for tok in _FRIDA_SELF_TOKENS)


def _is_rwx_perm(perm: str) -> bool:
    p = str(perm or "").lower()
    return "r" in p and "w" in p and "x" in p


def _is_legit_jit_region(name: str) -> bool:
    low = (name or "").lower()
    return any(tok in low for tok in _LEGIT_JIT_TOKENS)


def _is_system_lib_path(path: str) -> bool:
    low = (path or "").lower()
    return any(low.startswith(pref) for pref in _SYSTEM_LIB_PREFIXES)


def findings_from_runtime(
    parsed: dict[str, Any],
    *,
    apk_name: str,
    package: str,
    include_system: bool = False,
    limit: int = DEFAULT_MAX_FINDINGS,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Derive canonical runtime native findings from r2frida info/libs/maps."""
    info = parsed.get("info") if isinstance(parsed.get("info"), dict) else {}
    libs = parsed.get("libraries") if isinstance(parsed.get("libraries"), list) else []
    maps = parsed.get("maps") if isinstance(parsed.get("maps"), list) else []

    raw_findings: list[dict[str, Any]] = []
    seen_entities: set[tuple[str, str]] = set()
    loaded_app_libs = 0
    mutable_lib_loads = 0
    rwx_regions = 0

    for lib in libs:
        raw_path = _clean_text(lib.get("path") or lib.get("name") or "", limit=220)
        raw_name = _clean_text(lib.get("name") or Path(raw_path).name or "", limit=120)
        base_addr = _clean_text(lib.get("base") or lib.get("addr") or "", limit=40)
        if not raw_path or _is_frida_self_artifact(raw_path) or _is_frida_self_artifact(raw_name):
            continue

        if _MUTABLE_LIB_PATH_RE.search(raw_path):
            key = (RULE_MUTABLE_LOAD, raw_path)
            if key not in seen_entities:
                seen_entities.add(key)
                mutable_lib_loads += 1
                raw_findings.append({
                    "rule_id": RULE_MUTABLE_LOAD,
                    "title": f"Native library loaded from writable/mutable path: {raw_name or raw_path}",
                    "severity": "high",
                    "confidence": "confirmed",
                    "masvs": "MASVS-CODE-4",
                    "cwe": "CWE-426",
                    "location": raw_path,
                    "locations": [{"file": raw_path, "snippet": f"{raw_name} @ {base_addr}".strip()}],
                    "entity": {"type": "library", "id": f"r2frida:mutable:{raw_path}"},
                    "evidence": C.redact(f"r2frida \\ilj observed library loaded from writable path '{raw_path}' (base={base_addr or 'n/a'})"),
                    "snippet": C.redact(f"{raw_path} base={base_addr}".strip()),
                    "origin": "app",
                    "impact": (
                        "Loading native shared objects dynamically from writable application, temp, or "
                        "external storage paths allows runtime code replacement if storage is tampered with."
                    ),
                    "remediation": (
                        "Load native code exclusively via System.loadLibrary from read-only bundled APK "
                        "lib/<abi>/ directories rather than writable app or external directories."
                    ),
                    "verify": (
                        "Inspect dlopen/System.load callers targeting the flagged path and re-verify \\ilj."
                    ),
                    "extra": {"package": package, "base": base_addr, "path": raw_path},
                })
            continue

        is_sys = _is_system_lib_path(raw_path)
        if is_sys and not include_system:
            continue

        key = (RULE_LOADED_LIB, raw_path)
        if key not in seen_entities:
            seen_entities.add(key)
            if not is_sys:
                loaded_app_libs += 1
            raw_findings.append({
                "rule_id": RULE_LOADED_LIB,
                "title": f"Native library active in process memory: {raw_name or raw_path}",
                "severity": "info",
                "confidence": "confirmed",
                "masvs": "MASVS-RESILIENCE-3",
                "cwe": "CWE-1059",
                "location": raw_path,
                "locations": [{"file": raw_path, "snippet": f"{raw_name} @ {base_addr}".strip()}],
                "entity": {"type": "library", "id": f"r2frida:lib:{raw_path}"},
                "evidence": C.redact(f"r2frida \\ilj observed loaded library '{raw_path}' (base={base_addr or 'n/a'})"),
                "snippet": C.redact(f"{raw_path} base={base_addr}".strip()),
                "origin": "app",
                "impact": (
                    "Confirms native binary modules actively mapped into runtime process memory, establishing "
                    "concrete native attack-surface reachability."
                ),
                "remediation": (
                    "Pair active native libraries with ELF hardening, symbol stripping, and strict native input validation."
                ),
                "verify": "Confirm loaded .so list matches intended ABI binaries packaged in the APK.",
                "extra": {"package": package, "base": base_addr, "path": raw_path, "system": is_sys},
            })

    seen_rwx_raw: set[tuple[str, str, str]] = set()
    for reg in maps:
        perm = _clean_text(reg.get("perm") or reg.get("permission") or reg.get("perms") or "", limit=16)
        if not _is_rwx_perm(perm):
            continue
        name = _clean_text(reg.get("name") or reg.get("file") or reg.get("path") or "[anon]", limit=200)
        addr = _clean_text(reg.get("addr") or reg.get("addr_start") or reg.get("start") or "", limit=40)
        if _is_frida_self_artifact(name) or _is_legit_jit_region(name):
            continue
        raw_rwx_key = (name, addr, perm)
        if raw_rwx_key not in seen_rwx_raw:
            seen_rwx_raw.add(raw_rwx_key)
            rwx_regions += 1
        ent_id = f"r2frida:rwx:{name or 'runtime'}:{perm}"
        key = (RULE_RWX_MEMORY, ent_id)
        if key in seen_entities:
            continue
        seen_entities.add(key)
        raw_findings.append({
            "rule_id": RULE_RWX_MEMORY,
            "title": f"Writable and executable (RWX) memory mapping detected: {name}",
            "severity": "high",
            "confidence": "likely",
            "masvs": "MASVS-CODE-4",
            "cwe": "CWE-119",
            "location": name or "runtime",
            "locations": [{"file": name or "runtime", "snippet": f"{addr} perm={perm}".strip()}],
            "entity": {"type": "runtime", "id": ent_id},
            "evidence": C.redact(f"r2frida \\dmj observed RWX region '{name}' (addr={addr or 'n/a'}, perm={perm})"),
            "snippet": C.redact(f"{name} {addr} perm={perm}".strip()),
            "origin": "app",
            "impact": (
                "Simultaneous write and execute (W^X violation) memory pages allow in-memory shellcode staging, "
                "self-modifying packers, or runtime code-injection exploitation."
            ),
            "remediation": (
                "Enforce W^X page protections (mprotect/mmap without simultaneous PROT_WRITE | PROT_EXEC); "
                "transition dynamic buffers from RW to RX when JIT is unavoidable."
            ),
            "verify": "Re-inspect runtime mappings via `\\dmj` in r2frida after exercising the native feature.",
            "extra": {"package": package, "addr": addr, "perm": perm},
        })

    raw_findings.sort(
        key=lambda r: (
            _SEV_ORDER.get(str(r.get("severity") or "info").lower(), 4),
            str(r.get("rule_id") or ""),
            str((r.get("entity") or {}).get("id") or r.get("location") or ""),
        )
    )

    total_before_cap = len(raw_findings)
    if limit <= 0:
        if raw_findings:
            C.warn(f"r2frida: findings suppressed by max_findings={limit} ({total_before_cap} detected)")
        return [], {
            "package": package,
            "runtime_arch": _clean_text(info.get("arch") or "", limit=32),
            "runtime_os": _clean_text(info.get("os") or "", limit=32),
            "runtime_pid": info.get("pid"),
            "libraries_total": len(libs),
            "loaded_app_libs": loaded_app_libs,
            "mutable_lib_loads": mutable_lib_loads,
            "rwx_regions": rwx_regions,
            "truncated": bool(raw_findings),
            "total_findings_before_cap": total_before_cap,
        }

    truncated = total_before_cap > limit
    if truncated:
        keep = max(0, limit - 1)
        raw_findings = raw_findings[:keep]
        C.warn(f"r2frida: findings truncated from {total_before_cap} to {limit}")
        raw_findings.append({
            "rule_id": TRUNCATED_RULE_ID,
            "title": f"r2frida findings truncated at {limit} of {total_before_cap} items",
            "severity": "info",
            "confidence": "confirmed",
            "masvs": "MASVS-RESILIENCE-3",
            "cwe": "CWE-1059",
            "location": apk_name,
            "locations": [{"file": apk_name, "snippet": f"{limit}/{total_before_cap} retained"}],
            "entity": {"type": "file", "id": f"truncated:{apk_name}"},
            "evidence": f"Runtime findings capped at {limit} ({total_before_cap} detected).",
            "snippet": f"truncated {total_before_cap - keep} lower-priority findings",
            "origin": "app",
            "source": PLUGIN_NAME,
            "remediation": "Increase analyzers.r2frida.max_findings if full runtime enumeration is required.",
            "verify": "Re-run with a higher max_findings threshold.",
        })

    meta = {
        "package": package,
        "runtime_arch": _clean_text(info.get("arch") or "", limit=32),
        "runtime_os": _clean_text(info.get("os") or "", limit=32),
        "runtime_pid": info.get("pid"),
        "libraries_total": len(libs),
        "loaded_app_libs": loaded_app_libs,
        "mutable_lib_loads": mutable_lib_loads,
        "rwx_regions": rwx_regions,
        "truncated": truncated,
        "total_findings_before_cap": total_before_cap,
    }
    return raw_findings, meta


def scan_apk(
    apk: str | Path,
    *,
    cfg: C.Config | dict[str, Any] | None = None,
    workdir: str | Path | None = None,
    runner: Callable[[str, str, float, int], str] | None = None,
    device_lister: Callable[[], list[dict[str, Any]]] | None = None,
    _repo_root: Path | None = None,
    _timeout_cap: int | None = None,
) -> dict[str, Any]:
    """Run sandboxed r2frida native runtime instrumentation and persist ``findings.r2frida.json``."""
    c = C.as_config(cfg) if cfg is not None else C.load_config()
    if not is_enabled(c):
        raise R2FridaStageError(
            "disabled by config (analyzers.r2frida.enabled=false)",
            outcome="unavailable",
        )

    apk_path = Path(apk).resolve()
    if not apk_path.is_file():
        raise R2FridaStageError(
            f"APK file not found: {apk_path.name}",
            outcome="unavailable",
        )

    base = Path(workdir) if workdir is not None else C.workdir_for(apk_path, cfg=c)
    try:
        (base / ARTEFACT_NAME).unlink(missing_ok=True)
    except OSError as exc:
        raise R2FridaStageError(
            f"cannot clear stale {ARTEFACT_NAME}: {exc}",
            outcome="error",
        ) from exc

    binary = r2frida_bin(c, _repo_root=_repo_root)
    engine_version = _engine_version(binary, c)
    package = resolve_package(apk_path, base, c)
    sec = _section(c)
    mode = str(sec.get("mode") or "spawn").strip().lower()
    explicit_serial = _validate_serial(str(sec.get("serial") or ""))

    list_devs = device_lister if device_lister is not None else D.list_devices
    try:
        devices = list_devs()
    except OSError as exc:
        raise R2FridaStageError(
            f"ADB unavailable for r2frida device discovery: {C.redact(str(exc))}",
            outcome="unavailable",
        ) from exc
    if explicit_serial:
        serials = {str(d.get("serial") or "") for d in devices if isinstance(d, dict)}
        if explicit_serial not in serials:
            raise R2FridaStageError(
                f"configured ADB device '{explicit_serial}' not connected for r2frida",
                outcome="unavailable",
            )
        device_id = explicit_serial
    else:
        # D.list_devices() already returns only authorized targets in 'device' state;
        # auto-selection skips remote TCP serials so an unsupported setup degrades cleanly.
        local_serials: list[str] = []
        for d in devices:
            if not isinstance(d, dict):
                continue
            ser = str(d.get("serial") or "").strip()
            if not ser:
                continue
            try:
                local_serials.append(_validate_serial(ser))
            except R2FridaStageError:
                continue
        if not local_serials:
            raise R2FridaStageError(
                "no eligible local ADB device or emulator available for r2frida instrumentation",
                outcome="unavailable",
            )
        if len(devices) == 1:
            # Prefer implicit usb device specifier when a single local target is active.
            device_id = "usb"
        else:
            emulators = [s for s in local_serials if D.is_emulator(s)]
            device_id = emulators[0] if emulators else local_serials[0]

    target_uri = build_frida_uri(package, mode=mode, device_id=device_id)
    budget = float(timeout_sec(c))
    if _timeout_cap is not None and _timeout_cap > 0:
        budget = min(budget, float(_timeout_cap))

    exec_fn: Callable[[str, str, float, int], str] = (
        runner
        if runner is not None
        else (lambda uri, b, t, cap: _run_r2frida(uri, b, t, cap, cfg=c))
    )
    out_cap = max_output_bytes(c)
    raw_out = exec_fn(target_uri, binary, budget, out_cap)

    parsed = parse_r2frida_json_stream(raw_out)
    raw_findings, meta = findings_from_runtime(
        parsed,
        apk_name=apk_path.name,
        package=package,
        include_system=include_system_libs(c),
        limit=max_findings(c),
    )

    inv = C.read_json(base / "inventory.json") or {}
    apk_sha = str(inv.get("sha256") or "") if isinstance(inv, dict) else ""

    redacted = C.redact_data(raw_findings)
    findings = SC.adapt_findings(
        redacted,
        engine=PLUGIN_NAME,
        artefact=ARTEFACT_NAME,
        apk_sha256=apk_sha,
    )

    counts: dict[str, int] = {}
    for item in findings:
        sev = str(item.get("severity") or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1

    doc = {
        "schema_version": SC.SCHEMA_VERSION,
        "engine": PLUGIN_NAME,
        "apk": apk_path.name,
        "package": package,
        "offline": True,
        "license_note": PLUGIN_LICENSE_NOTE,
        "radare2_version": engine_version,
        # Engine provenance in the shape the plugin host forwards into the
        # run manifest (shallow str->str; empty versions are omitted).
        "tool_versions": C.provenance_tool_versions(
            (("radare2", engine_version),),
        ),
        "target_uri": target_uri,
        "metadata": meta,
        "counts": counts,
        "findings": findings,
        "generated_at": C.now_iso(),
    }
    redacted_doc = C.redact_data(doc)
    C.write_json(base / ARTEFACT_NAME, redacted_doc)
    return redacted_doc
