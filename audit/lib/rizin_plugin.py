"""Subprocess-only Rizin (LGPL-3.0-or-later) native binary analyzer adapter.

SecAudit invokes the external ``rizin`` CLI strictly in an isolated child
subprocess against bounded native ``lib/<abi>/*.so`` shared objects safely
streamed from the target APK ZIP (with Zip Slip, symlink, entry-size, total-
size, and library-count protections), persisting ``findings.rizin.json``.

Note: ``RIZIN-*`` import-table findings inspect structured ELF import tables
(``iij``) as intentional corroboration complementing :mod:`lib.native`'s ELF
header checks and :mod:`lib.rules_code` string rules without aliasing across
different detection primitives.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
import zipfile
from pathlib import Path
from typing import Any, Callable

from . import common as C
from . import native as NAT
from . import schema as SC

PLUGIN_NAME = "rizin"
ARTEFACT_NAME = "findings.rizin.json"
CONFIG_KEY = "analyzers.rizin.enabled"
DEFAULT_MAX_SO_BYTES = NAT.NATIVE_MAX_BYTES
DEFAULT_MAX_TOTAL_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_LIBRARIES = 40
DEFAULT_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_FINDINGS = 500
DEFAULT_TIMEOUT_SEC = 180
PLUGIN_LICENSE_NOTE = (
    "Rizin (LGPL-3.0-or-later) invoked strictly as an external offline subprocess; "
    "no LGPL code is bundled or imported into SecAudit."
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
    "XDG_RUNTIME_DIR",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_TLS_VERIFY",
    "DOCKER_CERT_PATH",
)

_ABI_PREFERENCE = (
    "arm64-v8a",
    "armeabi-v7a",
    "x86_64",
    "x86",
    "armeabi",
    "riscv64",
    "mips64",
    "mips",
)
_ABI_ORDER = {abi: idx for idx, abi in enumerate(_ABI_PREFERENCE)}

_DEFAULT_THIRDPARTY_SO_PREFIXES = (
    "libc++_shared.so",
    "libgnustl_shared.so",
    "libstlport_shared.so",
    "libflutter.so",
    "libhermes.so",
    "libjsi.so",
    "libjsc.so",
    "libfbjni.so",
    "libfolly_runtime.so",
    "libreactnativejni.so",
    "libmonodroid.so",
    "libunity.so",
    "libil2cpp.so",
)

_SEV_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

# Engine facts the documented ``ij`` output carries (the ``core`` and ``bin``
# blocks, or — on builds that flatten the bin block — the bin-level keys a
# binary inspection always reports).  A response whose info block carries none
# of these did not actually describe the inspected file.
_INFO_BIN_FACT_KEYS = (
    "arch", "bits", "nx", "pic", "canary", "relro", "stripped",
    "bintype", "os", "lang", "class", "endian", "machine",
)


def _info_has_engine_facts(info: dict[str, Any]) -> bool:
    """True when an ``ij`` info block actually describes the inspected binary."""
    if isinstance(info.get("core"), dict) or isinstance(info.get("bin"), dict):
        return True
    return any(key in info for key in _INFO_BIN_FACT_KEYS)

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_READ_CHUNK = 65536
_MAX_STDERR_BYTES = 65536

_IMPORT_RULE_GROUPS: tuple[dict[str, Any], ...] = (
    {
        "rule_id": "RIZIN-COMMAND-EXEC-IMPORT",
        "title": "Native binary imports OS command/process execution APIs",
        "severity": "high",
        "confidence": "likely",
        "masvs": "MASVS-CODE-4",
        "cwe": "CWE-78",
        "symbols": frozenset({
            "system",
            "popen",
            "wpopen",
            "execl",
            "execlp",
            "execle",
            "execv",
            "execvp",
            "execvpe",
            "execve",
            "wordexp",
        }),
        "impact": (
            "Native code importing shell or process execution helpers exposes command-"
            "injection risk if any argument originates from JNI, IPC, or network input."
        ),
        "remediation": (
            "Remove native shell/process execution calls or restrict to fixed executable "
            "paths using execve without shell parsing and strict argument allowlisting."
        ),
        "verify": "Disassemble callers of these imported symbols in Rizin to check argument provenance.",
    },
    {
        "rule_id": "RIZIN-BANNED-STRING-IMPORT",
        "title": "Native binary imports unbounded memory/string functions",
        "severity": "medium",
        "high_on_symbols": frozenset({"gets"}),
        "confidence": "likely",
        "masvs": "MASVS-CODE-4",
        "cwe": "CWE-120",
        "symbols": frozenset({
            "gets",
            "strcpy",
            "strcat",
            "sprintf",
            "vsprintf",
            "stpcpy",
            "wcscpy",
            "wcscat",
        }),
        "impact": (
            "Unbounded C string copy/formatting functions lack destination length checks "
            "and commonly introduce stack or heap buffer overflows."
        ),
        "remediation": (
            "Replace banned functions (gets, strcpy, strcat, sprintf) with bounded "
            "alternatives (fgets, snprintf, strlcpy) and build with _FORTIFY_SOURCE=2."
        ),
        "verify": "Audit xrefs to imported unsafe string APIs to confirm buffer lengths cannot overflow.",
    },
    {
        "rule_id": "RIZIN-WEAK-CRYPTO-IMPORT",
        "title": "Native binary imports deprecated weak cryptographic primitives",
        "severity": "medium",
        "confidence": "likely",
        "masvs": "MASVS-CRYPTO-1",
        "cwe": "CWE-327",
        "symbols": frozenset({
            "MD5_Init",
            "MD5_Update",
            "MD5_Final",
            "MD5",
            "EVP_md5",
            "SHA1_Init",
            "SHA1_Update",
            "SHA1_Final",
            "SHA1",
            "EVP_sha1",
            "DES_set_key",
            "DES_ecb_encrypt",
            "DES_cbc_encrypt",
            "EVP_des_ecb",
            "EVP_des_cbc",
            "EVP_rc4",
            "RC4",
        }),
        "impact": (
            "Legacy digest and cipher algorithms (MD5, SHA-1, DES, RC4) offer weakened "
            "collision resistance and confidentiality guarantees."
        ),
        "remediation": (
            "Migrate native cryptography to AES-GCM or ChaCha20-Poly1305 with SHA-256+."
        ),
        "verify": "Inspect xrefs to flagged crypto imports to confirm non-security or replace usage.",
    },
    {
        "rule_id": "RIZIN-DYNAMIC-LOADER-IMPORT",
        "title": "Native binary imports runtime shared-library loader (dlopen)",
        "severity": "low",
        "confidence": "potential",
        "masvs": "MASVS-CODE-4",
        "cwe": "CWE-426",
        "symbols": frozenset({"dlopen", "android_dlopen_ext", "dlmopen"}),
        "impact": (
            "Loading shared libraries dynamically at runtime can execute untrusted code "
            "if paths resolve outside immutable app/system read-only directories."
        ),
        "remediation": (
            "Ensure dlopen targets only fixed system libraries or read-only APK paths and "
            "never accepts writable or external storage paths."
        ),
        "verify": "Trace path arguments passed to dlopen/android_dlopen_ext in Rizin.",
    },
    {
        "rule_id": "RIZIN-ANTI-DEBUG-IMPORT",
        "title": "Native binary imports ptrace anti-debugging primitive",
        "severity": "info",
        "confidence": "potential",
        "masvs": "MASVS-RESILIENCE-4",
        "cwe": "CWE-693",
        "symbols": frozenset({"ptrace"}),
        "impact": (
            "Native ptrace self-attach or debugger probing indicates runtime anti-analysis "
            "logic that should be documented during mobile security assessment."
        ),
        "remediation": (
            "Confirm anti-tamper protections complement rather than replace server-side "
            "integrity controls."
        ),
        "verify": "Review ptrace call sites in the native library for anti-debug behavior.",
    },
)


class RizinStageError(C.StageUnavailable):
    """Structured stage failure carrying plugin-host outcome status."""

    def __init__(self, message: str, *, outcome: str = "error") -> None:
        super().__init__(message)
        self.outcome = outcome


def _section(cfg: C.Config | dict[str, Any] | None) -> dict[str, Any]:
    raw = C.as_config(cfg).get("analyzers.rizin", {})
    return dict(raw) if isinstance(raw, dict) else {}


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
    """Return True only when ``analyzers.rizin.enabled`` is explicitly truthy."""
    return _as_bool(_section(cfg).get("enabled"), default=False)


def timeout_sec(cfg: C.Config | dict[str, Any] | None = None) -> int:
    """Resolve total Rizin stage timeout from analyzer config or stage budgets."""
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


def max_so_bytes(cfg: C.Config | dict[str, Any] | None = None) -> int:
    return _positive_int(_section(cfg).get("max_so_bytes"), DEFAULT_MAX_SO_BYTES)


def max_total_bytes(cfg: C.Config | dict[str, Any] | None = None) -> int:
    return _positive_int(_section(cfg).get("max_total_bytes"), DEFAULT_MAX_TOTAL_BYTES)


def max_libraries(cfg: C.Config | dict[str, Any] | None = None) -> int:
    return _positive_int(_section(cfg).get("max_libraries"), DEFAULT_MAX_LIBRARIES)


def max_findings(cfg: C.Config | dict[str, Any] | None = None) -> int:
    return _positive_int(_section(cfg).get("max_findings"), DEFAULT_MAX_FINDINGS)


def rizin_bin(cfg: C.Config | dict[str, Any] | None = None) -> str:
    """Resolve the ``rizin`` executable without probing CWD for bare command names."""
    sec = _section(cfg)
    raw = str(sec.get("binary") or sec.get("bin") or "rizin").strip()
    if not raw:
        raw = "rizin"
    if raw.startswith("-") or "\x00" in raw or any(ord(ch) < 32 for ch in raw):
        raise RizinStageError(
            f"invalid analyzers.rizin.binary value: {raw!r}",
            outcome="unavailable",
        )

    has_sep = "/" in raw or os.sep in raw
    if has_sep:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = (C.ROOT / raw).resolve()
            if C.ROOT not in candidate.parents and candidate != C.ROOT:
                raise RizinStageError(
                    f"relative binary path must stay under repository root: {raw}",
                    outcome="unavailable",
                )
        else:
            candidate = candidate.resolve()
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise RizinStageError(
                f"rizin binary not found or not executable: {raw}",
                outcome="unavailable",
            )
        return str(candidate)

    found = shutil.which(raw)
    if not found:
        if raw == "rizin":
            container_img = C.has_analyzer_container(cfg)
            if container_img:
                return f"docker:{container_img}"
        raise RizinStageError(
            f"rizin binary not found on PATH: {raw}",
            outcome="unavailable",
        )
    return found


def _subprocess_env(cfg: C.Config | dict[str, Any] | None = None) -> dict[str, str]:
    """Build minimal child env unless ``plugins.inherit_env`` is explicitly True."""
    c = C.as_config(cfg) if cfg is not None else {}
    if _as_bool(c.get("plugins.inherit_env"), default=False):
        return dict(os.environ)
    env = {k: os.environ[k] for k in _SAFE_SUBPROCESS_ENV_KEYS if k in os.environ}
    env["SECAUDIT_PLUGIN_ISOLATED"] = "1"
    return env


def _kill_tree(proc: subprocess.Popen[Any]) -> None:
    """Terminate child and its process group cleanly without orphaning processes."""
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:  # pragma: no cover - non-POSIX
            proc.kill()
    except (ProcessLookupError, OSError, AttributeError):
        try:
            proc.kill()
        except Exception:
            pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _is_safe_so_member(info: zipfile.ZipInfo) -> tuple[str, str, str] | None:
    """Validate an APK ZIP entry as ``lib/<abi>/<name>.so`` without symlinks or traversal.

    Returns ``(normalized_member_path, abi, basename)`` or ``None``.
    """
    if stat.S_ISLNK((info.external_attr >> 16) & 0o170000):
        return None
    raw = info.filename.replace("\\", "/")
    if not raw or raw.startswith("/") or "\x00" in raw or raw.endswith("/"):
        return None
    parts = [p for p in raw.split("/") if p]
    if len(parts) != 3 or parts[0] != "lib":
        return None
    if any(p in (".", "..") or not _SAFE_SEGMENT_RE.match(p) for p in parts):
        return None
    abi, fname = parts[1], parts[2]
    if not fname.lower().endswith(".so"):
        return None
    if abi not in NAT.ANDROID_ABIS and not _SAFE_SEGMENT_RE.match(abi):
        return None
    return f"lib/{abi}/{fname}", abi, fname


def _is_thirdparty_so(filename: str) -> bool:
    """Match bundled third-party runtime shared libraries including versioned SONAMEs."""
    low = filename.lower()
    if low.startswith("libcronet"):
        return True
    return any(low == pref or low.startswith(f"{pref}.") for pref in _DEFAULT_THIRDPARTY_SO_PREFIXES)


def _extract_native_libs(
    apk_path: Path,
    dest_dir: Path,
    *,
    skip_thirdparty: bool,
    per_file_cap: int,
    total_cap: int,
    lib_cap: int,
) -> tuple[list[tuple[Path, str, str]], dict[str, Any]]:
    """Safely stream bundled ``lib/<abi>/*.so`` files from *apk_path* within one ZIP handle.

    Deduplicates duplicate ZIP member paths, enforces Zip Slip and symlink rejection,
    and bounds both per-entry and cumulative uncompressed byte counts while streaming.
    """
    extracted: list[tuple[Path, str, str]] = []
    skipped_thirdparty = 0
    skipped_cap: list[str] = []
    duplicate_members = 0
    total_written = 0
    discovered_count = 0
    dest_resolved = dest_dir.resolve()

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            seen_members: set[str] = set()
            candidates: list[tuple[zipfile.ZipInfo, str, str, str]] = []
            for info in zf.infolist():
                parsed = _is_safe_so_member(info)
                if parsed is None:
                    continue
                member_path, abi, fname = parsed
                if member_path in seen_members:
                    duplicate_members += 1
                    continue
                seen_members.add(member_path)
                candidates.append((info, member_path, abi, fname))

            discovered_count = len(candidates)
            candidates.sort(key=lambda t: (_ABI_ORDER.get(t[2], 99), t[1]))

            for info, member_path, abi, fname in candidates:
                if skip_thirdparty and _is_thirdparty_so(fname):
                    skipped_thirdparty += 1
                    continue
                if len(extracted) >= lib_cap:
                    skipped_cap.append(member_path)
                    continue
                if info.file_size > per_file_cap or total_written >= total_cap:
                    skipped_cap.append(member_path)
                    continue

                out_path = (dest_dir / member_path).resolve()
                if dest_resolved not in out_path.parents:
                    skipped_cap.append(member_path)
                    continue
                out_path.parent.mkdir(parents=True, exist_ok=True)

                written = 0
                oversized = False
                try:
                    with zf.open(info, "r") as src, out_path.open("wb") as dst:
                        while True:
                            chunk = src.read(_READ_CHUNK)
                            if not chunk:
                                break
                            written += len(chunk)
                            if written > per_file_cap or (total_written + written) > total_cap:
                                oversized = True
                                break
                            dst.write(chunk)
                except (OSError, zipfile.BadZipFile, RuntimeError):
                    out_path.unlink(missing_ok=True)
                    skipped_cap.append(member_path)
                    continue

                if oversized:
                    out_path.unlink(missing_ok=True)
                    skipped_cap.append(member_path)
                    continue

                total_written += written
                extracted.append((out_path, member_path, abi))
    except (OSError, zipfile.BadZipFile) as exc:
        raise RizinStageError(
            f"failed to read APK archive ({apk_path.name}): {exc}",
            outcome="error",
        ) from exc

    stats = {
        "libraries_discovered": discovered_count,
        "libraries_extracted": len(extracted),
        "libraries_skipped_thirdparty": skipped_thirdparty,
        "libraries_skipped_cap": len(skipped_cap),
        "duplicate_zip_members": duplicate_members,
        "extracted_bytes": total_written,
    }
    return extracted, stats


def parse_rizin_json_stream(raw_text: str) -> dict[str, Any]:
    """Decode sequential JSON blocks returned by ``rizin -c 'ij;iij'`` cleanly.

    Skips leading non-JSON warning/banner noise up to the first JSON container,
    accepting sequential ``ij`` + ``iij`` streams or combined JSON dicts.
    """
    text = str(raw_text or "").strip()
    if not text:
        return {}

    first_brace = text.find("{")
    first_bracket = text.find("[")
    starts = [idx for idx in (first_brace, first_bracket) if idx != -1]
    if not starts:
        raise json.JSONDecodeError("no JSON object or array found in rizin output", text, 0)

    pos = min(starts)
    decoder = json.JSONDecoder()
    length = len(text)
    parsed_items: list[Any] = []
    while pos < length:
        while pos < length and text[pos].isspace():
            pos += 1
        if pos >= length:
            break
        val, next_pos = decoder.raw_decode(text, pos)
        parsed_items.append(val)
        pos = next_pos

    info_obj: dict[str, Any] = {}
    imports_list: list[Any] = []

    for item in parsed_items:
        if isinstance(item, dict):
            if "imports" in item and isinstance(item["imports"], list):
                imports_list = item["imports"]
            if "info" in item and isinstance(item["info"], dict):
                info_obj = item["info"]
            else:
                info_obj.update(item)
        elif isinstance(item, list):
            if not imports_list:
                imports_list = item

    return {"info": info_obj, "imports": imports_list}


def _looks_like_valid_elf(so_path: Path) -> bool:
    """Return True only if *so_path* opens cleanly with an ELF magic header."""
    try:
        with so_path.open("rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def _read_pipe_bounded(
    stream: Any,
    limit: int,
    on_overflow: Callable[[], None] | None = None,
) -> tuple[bytes, bool]:
    """Read *stream* in chunks up to *limit*; trigger *on_overflow* immediately if hit."""
    if stream is None:
        return b"", False
    buf = bytearray()
    overflowed = False
    try:
        while True:
            chunk = stream.read(_READ_CHUNK)
            if not chunk:
                break
            if len(buf) + len(chunk) >= limit:
                overflowed = True
                remaining = max(0, limit - len(buf))
                if remaining:
                    buf.extend(chunk[:remaining])
                if on_overflow is not None:
                    on_overflow()
                break
            buf.extend(chunk)
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass
    return bytes(buf), overflowed


def _run_rizin_on_so(
    so_path: Path,
    member_path: str,
    binary: str,
    timeout: float,
    max_bytes: int,
    *,
    cfg: C.Config | dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute ``rizin -q -e ... -c 'ij;iij'`` on one ``.so`` with streaming caps."""
    container_name = ""
    if binary.startswith("docker:"):
        image = binary[len("docker:"):]
        container_name = f"secaudit-rz-{os.getpid()}-{secrets.token_hex(4)}"
        cmd = C.docker_analyzer_run_cmd(
            image,
            [
                "rizin",
                "-q",
                "-e",
                "log.level=0",
                "-e",
                "scr.color=0",
                "-e",
                "bin.demangle=false",
                "-c",
                "ij;iij",
                "/in/target.so",
            ],
            mounts=((so_path, "/in/target.so"),),
            container_name=container_name,
        )
    else:
        cmd = [
            binary,
            "-q",
            "-e",
            "log.level=0",
            "-e",
            "scr.color=0",
            "-e",
            "bin.demangle=false",
            "-c",
            "ij;iij",
            str(so_path),
        ]
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": _subprocess_env(cfg),
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
    except OSError as exc:
        raise RizinStageError(
            f"cannot run rizin binary: {C.redact(str(exc))}",
            outcome="unavailable",
        ) from exc

    out_result: list[tuple[bytes, bool]] = []
    err_result: list[tuple[bytes, bool]] = []

    def _on_overflow() -> None:
        _kill_tree(proc)
        if container_name:
            C.docker_rm_force(container_name)

    def _stdout_worker() -> None:
        out_result.append(
            _read_pipe_bounded(proc.stdout, max_bytes, on_overflow=_on_overflow)
        )

    def _stderr_worker() -> None:
        err_result.append(_read_pipe_bounded(proc.stderr, _MAX_STDERR_BYTES))

    t_out = threading.Thread(target=_stdout_worker, daemon=True)
    t_err = threading.Thread(target=_stderr_worker, daemon=True)
    t_out.start()
    t_err.start()

    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        _kill_tree(proc)
        if container_name:
            C.docker_rm_force(container_name)
        t_out.join(timeout=2)
        t_err.join(timeout=2)
        raise RizinStageError(
            f"rizin timed out analyzing {member_path}",
            outcome="timeout",
        ) from exc

    t_out.join(timeout=5)
    t_err.join(timeout=5)

    stdout_bytes, stdout_overflow = out_result[0] if out_result else (b"", False)
    stderr_bytes, _ = err_result[0] if err_result else (b"", False)
    stderr_s = C.redact(stderr_bytes.decode("utf-8", errors="replace").strip())[:240]

    if stdout_overflow or len(stdout_bytes) >= max_bytes:
        return {
            "scanner_error": f"rizin output for {member_path} reached max_output_bytes ({max_bytes})",
        }

    raw_out = stdout_bytes.decode("utf-8", errors="replace")
    if proc.returncode != 0 and not raw_out.strip():
        msg = f"rizin exited {proc.returncode} on {member_path}: {stderr_s or 'parse failure'}"
        if not _looks_like_valid_elf(so_path):
            return {"elf_error": msg}
        return {"scanner_error": msg}

    try:
        parsed = parse_rizin_json_stream(raw_out)
    except json.JSONDecodeError as exc:
        if not _looks_like_valid_elf(so_path):
            return {"elf_error": f"non-ELF or corrupt header in {member_path}"}
        return {"scanner_error": f"rizin returned malformed JSON on {member_path}: {exc}"}

    if proc.returncode != 0 and not parsed.get("info") and not parsed.get("imports"):
        msg = f"rizin failed on {member_path} (exit {proc.returncode}): {stderr_s}"
        if not _looks_like_valid_elf(so_path):
            return {"elf_error": msg}
        return {"scanner_error": msg}

    return parsed


def _normalize_import_name(raw_name: Any) -> str:
    """Normalize ELF import symbol (strip ``sym.imp.`` / ``imp.`` / ``@GLIBC`` suffixes)."""
    s = str(raw_name or "").strip()
    for prefix in ("sym.imp.", "imp.", "sym."):
        if s.startswith(prefix):
            s = s[len(prefix):]
    if "@" in s:
        s = s.split("@", 1)[0]
    return s.strip()


def findings_from_analyses(
    lib_results: list[dict[str, Any]],
    apk_name: str,
    *,
    limit: int = DEFAULT_MAX_FINDINGS,
    timed_out: list[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Convert per-library Rizin inspection dicts into raw SecAudit findings + metadata.

    ``timed_out`` carries member paths the engine never produced output for
    (per-library or stage timeout); they count as unverified output so a
    timeout-degraded run is disclosed, never read as a clean negative.
    """
    raw_findings: list[dict[str, Any]] = []
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    rizin_version = ""
    inspected_metadata: list[dict[str, Any]] = []
    parse_errors = 0
    scanner_errors: list[str] = []
    # Libraries whose engine output could not be characterized against the
    # expected ``ij;iij`` structure (recognized info block + imports list).
    unverified_libraries: list[str] = []
    timed_out_libraries = [str(m) for m in (timed_out or [])]

    def _add(item: dict[str, Any]) -> None:
        entity = item.get("entity") if isinstance(item.get("entity"), dict) else {}
        eid = str(entity.get("id") or item.get("location") or "")
        key = (str(item.get("rule_id") or ""), eid)
        existing = by_key.get(key)
        if existing is not None:
            for loc in item.get("locations") or []:
                if loc not in existing["locations"] and len(existing["locations"]) < 15:
                    existing["locations"].append(loc)
            snip = str(item.get("snippet") or "")
            if snip and snip not in str(existing.get("snippet") or "") and len(str(existing.get("snippet") or "")) < 400:
                existing["snippet"] = f"{existing['snippet']}; {snip}"
            return
        item.setdefault("source", PLUGIN_NAME)
        by_key[key] = item
        raw_findings.append(item)

    for entry in lib_results:
        member_path = str(entry.get("member") or "")
        abi = str(entry.get("abi") or "")
        lib_name = Path(member_path).name if member_path else "unknown.so"

        if entry.get("scanner_error"):
            parse_errors += 1
            msg = C.redact(str(entry["scanner_error"]))[:220]
            scanner_errors.append(msg)
            unverified_libraries.append(member_path)
            C.warn(f"rizin: {msg}")
            continue

        elf_err = entry.get("elf_error") or entry.get("error")
        if elf_err:
            parse_errors += 1
            err_s = C.redact(str(elf_err))[:220]
            _add(
                {
                    "rule_id": "RIZIN-CORRUPT-ELF",
                    "title": "Rizin encountered malformed or non-ELF native library",
                    "severity": "low",
                    "confidence": "potential",
                    "masvs": "MASVS-RESILIENCE-3",
                    "cwe": "CWE-345",
                    "location": member_path,
                    "locations": [{"file": member_path, "abi": abi, "snippet": err_s}],
                    "entity": {"type": "library", "id": lib_name},
                    "evidence": err_s,
                    "snippet": err_s,
                    "origin": "app",
                    "remediation": (
                        "Verify the shared library is a valid stripped ELF built with "
                        "standard NDK toolchains rather than packed or truncated."
                    ),
                    "verify": f"Run `rizin -q -c ij {member_path}` or `readelf -h` to inspect headers.",
                }
            )
            continue

        info = entry.get("info") if isinstance(entry.get("info"), dict) else {}
        core_info = info.get("core") if isinstance(info.get("core"), dict) else {}
        bin_info = info.get("bin") if isinstance(info.get("bin"), dict) else info
        if not rizin_version and core_info.get("version"):
            rizin_version = str(core_info.get("version") or "").strip()[:32]

        # A response counts as characterized only when both halves of the
        # ``ij;iij`` contract arrived: an info block carrying engine facts
        # (the ``core``/``bin`` blocks the ``ij`` command documents) and an
        # imports list (possibly empty — a genuine no-import negative).  A
        # missing half, or an info block that describes nothing, is partial
        # output, never a silent negative.
        if (
            not info
            or not _info_has_engine_facts(info)
            or not isinstance(entry.get("imports"), list)
        ):
            unverified_libraries.append(member_path)

        inspected_metadata.append(
            {
                "member": member_path,
                "abi": abi,
                "arch": str(bin_info.get("arch") or ""),
                "bits": bin_info.get("bits"),
                "nx": bin_info.get("nx"),
                "pic": bin_info.get("pic"),
                "canary": bin_info.get("canary"),
                "relro": bin_info.get("relro"),
                "stripped": bin_info.get("stripped"),
                "import_count": len(entry.get("imports") or []),
            }
        )

        raw_imports = entry.get("imports") if isinstance(entry.get("imports"), list) else []
        norm_imports = sorted(
            {
                _normalize_import_name(imp.get("name") if isinstance(imp, dict) else imp)
                for imp in raw_imports
                if (isinstance(imp, dict) and imp.get("name")) or isinstance(imp, str)
            }
            - {""}
        )
        imp_set = set(norm_imports)

        for spec in _IMPORT_RULE_GROUPS:
            matched = sorted(imp_set & spec["symbols"])
            if not matched:
                continue
            sev = spec["severity"]
            if spec.get("high_on_symbols") and (set(matched) & spec["high_on_symbols"]):
                sev = "high"
            sample = ", ".join(matched[:15])
            if len(matched) > 15:
                sample += f" (+{len(matched) - 15} more)"
            snip = f"[{abi or 'native'}] {lib_name} imports: {sample}"
            _add(
                {
                    "rule_id": spec["rule_id"],
                    "title": spec["title"],
                    "severity": sev,
                    "confidence": spec["confidence"],
                    "masvs": spec["masvs"],
                    "cwe": spec["cwe"],
                    "location": member_path,
                    "locations": [{"file": member_path, "abi": abi, "snippet": snip}],
                    "entity": {"type": "library", "id": lib_name},
                    "evidence": snip,
                    "snippet": snip,
                    "origin": "app",
                    "impact": spec["impact"],
                    "remediation": spec["remediation"],
                    "verify": spec["verify"],
                }
            )

    # Output conformance: a run whose libraries all characterized cleanly
    # (complete ij;iij structure with engine-version evidence) may legitimately
    # report zero findings.  Scanner errors, responses missing half of the
    # expected structure, or a run with no engine-version evidence at all must
    # never read as a clean bill, so they are recorded in metadata *and* emitted
    # as an explicit finding.  The structure is only *required* where a
    # supported-version contract establishes it; an unknown version is disclosed
    # rather than rejected so valid output from an unrecorded engine still lands.
    if unverified_libraries or timed_out_libraries or (lib_results and not rizin_version):
        reasons: list[str] = []
        if scanner_errors:
            reasons.append(f"{len(scanner_errors)} scanner error(s)")
        if unverified_libraries:
            reasons.append(
                f"{len(unverified_libraries)} library/libraries without a verifiable ij;iij output structure"
            )
        if timed_out_libraries:
            reasons.append(
                f"{len(timed_out_libraries)} library/libraries timed out before inspection completed"
            )
        if lib_results and not rizin_version:
            reasons.append("no engine version evidence")
        affected = sorted({Path(m).name or m for m in [*unverified_libraries, *timed_out_libraries]})
        sample = ", ".join(affected[:10])
        evidence = (
            f"Rizin native inspection incomplete for {apk_name}: {'; '.join(reasons)}"
            + (f" (libraries: {sample})" if sample else "")
            + ". Findings from this engine may be missing; empty output is not proof of a clean result."
        )
        _add(
            {
                "rule_id": "RIZIN-SCAN-INCOMPLETE",
                "title": "Rizin native analysis incomplete or unverifiable",
                "severity": "info",
                "confidence": "confirmed",
                "masvs": "MASVS-RESILIENCE-3",
                "cwe": "CWE-1059",
                "location": apk_name,
                "locations": [{"file": apk_name, "snippet": C.redact("; ".join(reasons))[:200]}],
                "entity": {"type": "file", "id": f"unverified:{apk_name}"},
                "evidence": C.redact(evidence),
                "snippet": C.redact("; ".join(reasons))[:200],
                "origin": "app",
                "remediation": (
                    "Re-run with a supported rizin version and adequate "
                    "analyzers.rizin timeout_sec/max_output_bytes so every bundled "
                    "library returns a complete ij;iij inspection."
                ),
                "verify": (
                    "Compare metadata.scanner_errors, metadata.libraries_unverified, and "
                    "metadata.timed_out_libraries in findings.rizin.json against the bundled "
                    "library count, then re-run the plugin."
                ),
            }
        )

    raw_findings.sort(
        key=lambda r: (
            _SEV_ORDER.get(str(r.get("severity") or "info").lower(), 4),
            str(r.get("rule_id") or ""),
            str((r.get("entity") or {}).get("id") or r.get("location") or ""),
        )
    )
    total_before_cap = len(raw_findings)
    truncated = total_before_cap > limit
    if truncated:
        keep = max(0, limit - 1) if limit >= 1 else 0
        raw_findings = raw_findings[:keep]
        C.warn(f"rizin: findings truncated from {total_before_cap} to {limit}")
        if limit >= 1:
            raw_findings.append(
                {
                    "rule_id": "RIZIN-FINDINGS-TRUNCATED",
                    "title": f"Rizin findings truncated at {limit} of {total_before_cap} items",
                    "severity": "info",
                    "confidence": "confirmed",
                    "masvs": "MASVS-RESILIENCE-3",
                    "cwe": "CWE-1059",
                    "location": apk_name,
                    "locations": [{"file": apk_name, "snippet": f"{limit}/{total_before_cap} retained"}],
                    "entity": {"type": "file", "id": f"truncated:{apk_name}"},
                    "evidence": f"Severity-sorted findings capped at {limit} ({total_before_cap} detected).",
                    "snippet": f"truncated {total_before_cap - keep} lower-priority findings",
                    "origin": "app",
                    "source": PLUGIN_NAME,
                    "remediation": "Increase analyzers.rizin.max_findings if full coverage is required.",
                    "verify": "Re-run with a higher max_findings threshold.",
                }
            )

    meta = {
        "rizin_version": rizin_version,
        "apk": apk_name,
        "libraries_inspected": len(inspected_metadata),
        "parse_errors": parse_errors,
        "scanner_errors": scanner_errors[:20],
        "libraries_unverified": unverified_libraries[:20],
        "libraries": inspected_metadata,
        "truncated": truncated,
    }
    return raw_findings, meta


def scan_apk(
    apk: str | Path,
    *,
    cfg: C.Config | dict[str, Any] | None = None,
    workdir: str | Path | None = None,
    runner: Callable[[Path, str, str, float, int], dict[str, Any]] | None = None,
    _timeout_cap: int | None = None,
) -> dict[str, Any]:
    """Run offline Rizin inspection across bundled native libraries and persist ``findings.rizin.json``."""
    c = C.as_config(cfg) if cfg is not None else C.load_config()
    if not is_enabled(c):
        raise RizinStageError(
            "disabled by config (analyzers.rizin.enabled=false)",
            outcome="unavailable",
        )

    apk_path = Path(apk).resolve()
    if not apk_path.is_file():
        raise RizinStageError(
            f"APK file not found: {apk_path.name}",
            outcome="unavailable",
        )

    binary = rizin_bin(c)
    # When the analyzer sidecar route runs the engine, capture the image's
    # immutable identity up front so the artefact can record exactly what
    # executed (never re-resolved after the fact).
    container_identity: dict[str, str] | None = (
        C.analyzer_container_identity(c) if binary.startswith("docker:") else None
    )
    base = Path(workdir) if workdir is not None else C.workdir_for(apk_path, cfg=c)
    total_budget = float(timeout_sec(c))
    if _timeout_cap is not None and _timeout_cap > 0:
        total_budget = min(total_budget, float(_timeout_cap))
    deadline = time.monotonic() + total_budget

    out_cap = max_output_bytes(c)
    so_cap = max_so_bytes(c)
    tot_cap = max_total_bytes(c)
    lib_cap = max_libraries(c)
    find_cap = max_findings(c)
    skip_tp = _as_bool(_section(c).get("skip_thirdparty"), default=True)

    lib_results: list[dict[str, Any]] = []
    timed_out_libs: list[str] = []

    exec_fn: Callable[[Path, str, str, float, int], dict[str, Any]] = (
        runner
        if runner is not None
        else (lambda so, mp, b, t, cap: _run_rizin_on_so(so, mp, b, t, cap, cfg=c))
    )

    with tempfile.TemporaryDirectory(prefix="secaudit-rizin-") as tmpdir:
        extracted, extract_stats = _extract_native_libs(
            apk_path,
            Path(tmpdir),
            skip_thirdparty=skip_tp,
            per_file_cap=so_cap,
            total_cap=tot_cap,
            lib_cap=lib_cap,
        )

        total_libs = len(extracted)
        for idx, (so_path, member_path, abi) in enumerate(extracted):
            remaining = deadline - time.monotonic()
            if remaining <= 0.5:
                timed_out_libs.extend(m for _, m, _ in extracted[idx:])
                C.warn(f"rizin: overall stage timeout exhausted before inspecting {member_path}")
                break
            libs_left = max(1, total_libs - idx)
            slice_timeout = min(remaining, max(5.0, remaining / libs_left))
            try:
                res = exec_fn(so_path, member_path, binary, slice_timeout, out_cap)
            except RizinStageError as exc:
                if exc.outcome == "timeout" and total_libs > 1:
                    timed_out_libs.append(member_path)
                    C.warn(f"rizin: {exc}")
                    continue
                raise
            if isinstance(res, dict):
                item = dict(res)
                item["member"] = member_path
                item["abi"] = abi
                lib_results.append(item)

    if extracted and not lib_results and timed_out_libs:
        raise RizinStageError(
            f"rizin exceeded timeout inspecting native libraries ({', '.join(timed_out_libs[:5])})",
            outcome="timeout",
        )

    raw_findings, meta = findings_from_analyses(
        lib_results,
        apk_path.name,
        limit=find_cap,
        timed_out=timed_out_libs,
    )
    meta.update(extract_stats)
    if timed_out_libs:
        meta["timed_out_libraries"] = timed_out_libs

    inv = C.read_json(base / "inventory.json") or {}
    apk_sha = str(inv.get("sha256") or "") if isinstance(inv, dict) else ""

    redacted = C.redact_data(raw_findings)
    findings = SC.adapt_findings(
        redacted,
        engine=PLUGIN_NAME,
        artefact=ARTEFACT_NAME,
        tool_version=meta.get("rizin_version", ""),
        apk_sha256=apk_sha,
    )

    counts: dict[str, int] = {}
    for item in findings:
        sev = str(item.get("severity") or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1

    incomplete_finding = next(
        (f for f in findings if str(f.get("rule_id") or "") == "RIZIN-SCAN-INCOMPLETE"),
        None,
    )
    doc: dict[str, Any] = {
        "schema_version": SC.SCHEMA_VERSION,
        "engine": PLUGIN_NAME,
        "apk": apk_path.name,
        "offline": True,
        "license_note": PLUGIN_LICENSE_NOTE,
        "rizin_version": meta.get("rizin_version", ""),
        # Engine provenance in the shape the plugin host forwards into the
        # run manifest: the engine version plus, when the analyzer sidecar
        # executed the engine, the image reference and immutable image ID.
        "tool_versions": C.provenance_tool_versions(
            (("rizin", meta.get("rizin_version")),),
            container=container_identity,
        ),
        "skipped_thirdparty_libs": extract_stats.get("libraries_skipped_thirdparty", 0),
        "metadata": meta,
        "counts": counts,
        "findings": findings,
        "generated_at": C.now_iso(),
    }
    if incomplete_finding is not None:
        # Surface incomplete/unverified native inspection through the shared
        # scan_health contract so the plugin host records ``partial`` rather
        # than ``ok`` in run_manifest.json.
        doc["scan_health"] = {
            "status": "partial",
            "reason": C.redact(
                str(incomplete_finding.get("snippet") or "rizin scan incomplete")
            )[:240],
        }
    redacted_doc = C.redact_data(doc)
    C.write_json(base / ARTEFACT_NAME, redacted_doc)
    return redacted_doc
