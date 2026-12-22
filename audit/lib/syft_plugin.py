"""Subprocess-only Syft (Apache-2.0) SBOM and package inventory analyzer adapter.

SecAudit invokes the external ``syft`` CLI strictly in an isolated child
subprocess against local APK files (using the explicit ``file:<path>`` target
scheme so filenames can never trigger remote registry/OCI resolution), with
update checks disabled, streaming bounded pipe caps, and process-group
timeout cleanup. Outputs ``findings.syft.json`` and optionally a schema-
validated supplementary CycloneDX 1.5 BOM (``sbom.syft.cdx.json``).
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable

from . import common as C
from . import sbom as SB
from . import schema as SC

PLUGIN_NAME = "syft"
ARTEFACT_NAME = "findings.syft.json"
CDX_ARTEFACT_NAME = "sbom.syft.cdx.json"
CONFIG_KEY = "analyzers.syft.enabled"
RULE_ID = "SYFT-COMPONENT"
TRUNCATED_RULE_ID = "SYFT-FINDINGS-TRUNCATED"

DEFAULT_MAX_APK_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_OUTPUT_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_FINDINGS = 500
DEFAULT_TIMEOUT_SEC = 180
SAMPLE_LOC_CAP = 15
_READ_CHUNK = 65536
_MAX_STDERR_BYTES = 65536

PLUGIN_LICENSE_NOTE = (
    "Syft (Apache-2.0) invoked strictly as an external offline subprocess; "
    "never bundled or imported into SecAudit."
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

_COPYLEFT_RE = re.compile(r"\b[AL]?GPL(?:-[0-9.]+)?(?:-only|-or-later)?\b", re.IGNORECASE)
_HOST_ABS_PATH_RE = re.compile(
    r"^(?:[A-Za-z]:/|/(?:tmp|var|home|Users|private|mnt|media|opt|root|srv|Volumes|etc|usr|in)(?:/|$))"
)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


class SyftStageError(C.StageUnavailable):
    """Structured Syft stage failure mapped cleanly to the plugin contract."""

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
    """Return True only when ``analyzers.syft.enabled`` is explicitly truthy."""
    return _as_bool(_section(cfg).get("enabled"), default=False)


def export_cyclonedx_enabled(cfg: C.Config | dict[str, Any] | None = None) -> bool:
    return _as_bool(_section(cfg).get("export_cyclonedx"), default=True)


def timeout_sec(cfg: C.Config | dict[str, Any] | None = None) -> int:
    """Resolve Syft stage timeout from analyzer config or stage budgets."""
    c = C.as_config(cfg)
    sec = _section(c)
    if sec.get("timeout_sec") is not None:
        return _positive_int(sec.get("timeout_sec"), DEFAULT_TIMEOUT_SEC)
    budget = c.get(f"budgets.{PLUGIN_NAME}")
    if budget is not None:
        return _positive_int(budget, DEFAULT_TIMEOUT_SEC)
    return DEFAULT_TIMEOUT_SEC


def max_apk_bytes(cfg: C.Config | dict[str, Any] | None = None) -> int:
    return _positive_int(_section(cfg).get("max_apk_bytes"), DEFAULT_MAX_APK_BYTES)


def max_output_bytes(cfg: C.Config | dict[str, Any] | None = None) -> int:
    return _positive_int(_section(cfg).get("max_output_bytes"), DEFAULT_MAX_OUTPUT_BYTES)


def max_findings(cfg: C.Config | dict[str, Any] | None = None) -> int:
    return _positive_int(_section(cfg).get("max_findings"), DEFAULT_MAX_FINDINGS)


def syft_bin(
    cfg: C.Config | dict[str, Any] | None = None,
    *,
    _repo_root: Path | None = None,
) -> str:
    """Resolve the ``syft`` executable without probing CWD for bare command names."""
    repo_root = Path(_repo_root).resolve() if _repo_root is not None else C.ROOT.resolve()
    sec = _section(cfg)
    raw = str(sec.get("binary") or sec.get("bin") or "syft").strip()
    if not raw:
        raw = "syft"
    if raw.startswith("-") or not all(32 <= ord(ch) <= 126 for ch in raw):
        raise SyftStageError(
            f"invalid analyzers.syft.binary value: {raw!r}",
            outcome="error",
        )

    has_sep = "/" in raw or os.sep in raw
    if has_sep:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = (repo_root / raw).resolve()
            if candidate != repo_root and repo_root not in candidate.parents:
                raise SyftStageError(
                    f"relative binary path must stay under repository root: {raw}",
                    outcome="error",
                )
        else:
            candidate = candidate.resolve()
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise SyftStageError(
                f"syft binary not found or not executable: {raw}",
                outcome="unavailable",
            )
        return str(candidate)

    # Strip empty and relative CWD entries from PATH so shutil.which never resolves ./syft.
    raw_path = os.environ.get("PATH") or ""
    clean_path = os.pathsep.join(part for part in raw_path.split(os.pathsep) if part and part != ".")
    found = shutil.which(raw, path=clean_path) if clean_path else None
    if not found or os.path.dirname(found) in ("", "."):
        if raw == "syft":
            container_img = C.has_analyzer_container(cfg)
            if container_img:
                return f"docker:{container_img}"
        raise SyftStageError(
            f"syft binary not found on PATH: {raw}",
            outcome="unavailable",
        )
    return found


def _subprocess_env(cfg: C.Config | dict[str, Any] | None = None) -> dict[str, str]:
    """Build minimal offline child env unless ``plugins.inherit_env`` is explicitly True."""
    c = C.as_config(cfg) if cfg is not None else {}
    if _as_bool(c.get("plugins.inherit_env"), default=False):
        env = dict(os.environ)
    else:
        env = {k: os.environ[k] for k in _SAFE_SUBPROCESS_ENV_KEYS if k in os.environ}
        env["SECAUDIT_PLUGIN_ISOLATED"] = "1"
    env["SYFT_CHECK_FOR_APP_UPDATE"] = "false"
    env["DO_NOT_TRACK"] = "1"
    return env


def _kill_tree(proc: subprocess.Popen[bytes]) -> None:
    """Terminate child and its process group cleanly on timeout or output overflow."""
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
    """Read bytes from ``pipe`` up to ``limit``, detecting overflow in one read pass."""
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


def _run_syft(
    apk_path: Path,
    binary: str,
    timeout: float,
    max_bytes: int,
    *,
    cfg: C.Config | dict[str, Any] | None = None,
) -> str:
    """Run ``syft scan -q -o syft-json file:<apk>`` with streaming cap & process-group kill."""
    env = _subprocess_env(cfg)
    container_name = ""
    if binary.startswith("docker:"):
        image = binary[len("docker:"):]
        apk_abs = Path(os.path.abspath(str(apk_path)))
        container_name = f"secaudit-syft-{os.getpid()}-{secrets.token_hex(4)}"
        cmd = C.docker_analyzer_run_cmd(
            image,
            ["syft", "scan", "-q", "-o", "syft-json", "file:/in/target.apk"],
            mounts=((apk_abs, "/in/target.apk"),),
            env=env,
            container_name=container_name,
        )
    else:
        cmd = [binary, "scan", "-q", "-o", "syft-json", f"file:{os.path.abspath(str(apk_path))}"]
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
        raise SyftStageError(
            f"syft binary not found: {C.redact(str(exc))}",
            outcome="unavailable",
        ) from exc
    except OSError as exc:
        raise SyftStageError(
            f"cannot execute syft binary: {C.redact(str(exc))}",
            outcome="error",
        ) from exc

    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_state: dict[str, Any] = {"capped": False, "read_error": ""}
    err_state: dict[str, Any] = {"capped": False, "read_error": ""}

    def _on_overflow() -> None:
        _kill_tree(proc)
        if container_name:
            C.docker_rm_force(container_name)

    t_out = threading.Thread(
        target=_read_pipe_bounded,
        args=(proc.stdout, max_bytes, out_chunks, out_state, _on_overflow),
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
        if container_name:
            C.docker_rm_force(container_name)
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        t_out.join(timeout=1)
        t_err.join(timeout=1)
        raise SyftStageError(
            f"syft timed out scanning {apk_path.name}",
            outcome="timeout",
        ) from exc

    t_out.join(timeout=2)
    t_err.join(timeout=2)

    if out_state.get("capped"):
        raise SyftStageError(
            f"syft output exceeded max_output_bytes ({max_bytes})",
            outcome="error",
        )
    if out_state.get("read_error"):
        raise SyftStageError(
            f"failed reading syft stdout: {C.redact(str(out_state['read_error']))}",
            outcome="error",
        )
    if err_state.get("read_error"):
        C.warn(f"syft: stderr read error: {C.redact(str(err_state['read_error']))}")
    if err_state.get("capped"):
        C.warn(f"syft: stderr output exceeded {_MAX_STDERR_BYTES} bytes and was truncated")

    raw_out = b"".join(out_chunks).decode("utf-8", errors="replace")
    raw_err = C.redact(b"".join(err_chunks).decode("utf-8", errors="replace").strip()[-300:])

    if rc == 124:
        raise SyftStageError(
            f"syft timed out scanning {apk_path.name}",
            outcome="timeout",
        )
    if rc < 0:
        raise SyftStageError(
            f"syft killed by signal {-rc}: {raw_err or 'terminated'}",
            outcome="error",
        )
    if rc != 0:
        raise SyftStageError(
            f"syft exited {rc}: {raw_err or 'scan failure'}",
            outcome="error",
        )
    return raw_out


def _clean_text(value: Any, limit: int = 200) -> str:
    text = _CTRL_CHARS_RE.sub(" ", str(value or "")).strip()
    if len(text) > limit:
        text = text[:limit] + "..."
    return C.redact(text)


def _sanitize_archive_loc(raw_loc: str, apk_path: Path) -> str:
    """Strip host filesystem prefixes and normalize Syft location strings to APK-relative."""
    loc = str(raw_loc or "").strip().replace("\\", "/")
    if not loc:
        return apk_path.name
    abs_apk = str(apk_path.resolve()).replace("\\", "/")
    if loc == abs_apk or loc == "/in/target.apk":
        return apk_path.name
    if loc.startswith(abs_apk + "!/"):
        loc = loc[len(abs_apk) + 2:]
    elif loc.startswith("/in/target.apk!/"):
        loc = loc[len("/in/target.apk!/"):]
    elif "!" in loc:
        tail = loc.split("!", 1)[-1].lstrip("/")
        if tail:
            loc = tail
    if _HOST_ABS_PATH_RE.match(loc):
        # Never expose host extraction or home directories outside archive-inner paths.
        loc = Path(loc.rstrip("/")).name or apk_path.name
    else:
        loc = loc.lstrip("/")
    return _clean_text(loc or apk_path.name, limit=180)


def _extract_licenses(raw_lics: Any) -> list[str]:
    out: list[str] = []
    if not isinstance(raw_lics, list):
        return out
    for item in raw_lics:
        val = ""
        if isinstance(item, str):
            val = item.strip()
        elif isinstance(item, dict):
            lic_inner = item.get("license")
            if isinstance(lic_inner, dict):
                val = str(lic_inner.get("id") or lic_inner.get("name") or "").strip()
            if not val:
                val = str(
                    item.get("spdxExpression")
                    or item.get("expression")
                    or item.get("value")
                    or item.get("id")
                    or item.get("name")
                    or ""
                ).strip()
        val = _clean_text(val, limit=80)
        if val and val not in out:
            out.append(val)
    return out[:10]


def _maven_coords_from_purl(purl: str) -> tuple[str, str]:
    """Return ``(group, artifact)`` strictly for ``pkg:maven/`` PURLs."""
    if not purl.startswith("pkg:maven/"):
        return "", ""
    body = purl[len("pkg:maven/"):].split("?", 1)[0].split("#", 1)[0]
    body = body.split("@", 1)[0]
    parts = [urllib.parse.unquote(p) for p in body.split("/") if p]
    if len(parts) >= 2:
        return parts[0], parts[1]
    return "", ""


def _parse_artifacts_syft_json(doc: dict[str, Any], apk_path: Path) -> tuple[list[dict[str, Any]], str]:
    """Normalize Syft JSON output into intermediate component dicts and tool version."""
    desc = doc.get("descriptor") if isinstance(doc.get("descriptor"), dict) else {}
    tool_ver = _clean_text(desc.get("version") or "", limit=32)

    artifacts = doc.get("artifacts")
    if artifacts is None:
        artifacts = []
    if not isinstance(artifacts, list):
        raise SyftStageError("invalid Syft JSON: 'artifacts' must be a list", outcome="error")

    items: list[dict[str, Any]] = []
    for art in artifacts:
        if not isinstance(art, dict):
            continue
        name = _clean_text(art.get("name") or "", limit=160)
        if not name:
            continue
        version = _clean_text(art.get("version") or "", limit=80)
        pkg_type = _clean_text(art.get("type") or "library", limit=64).lower() or "library"
        language = _clean_text(art.get("language") or "", limit=48).lower()
        found_by = _clean_text(art.get("foundBy") or "", limit=80)
        purl = _clean_text(art.get("purl") or "", limit=240)
        cpes = [
            _clean_text(c, limit=180)
            for c in (art.get("cpes") or [])
            if isinstance(c, str) and c.strip()
        ][:5]
        licenses = _extract_licenses(art.get("licenses"))

        meta_d = art.get("metadata") if isinstance(art.get("metadata"), dict) else {}
        pom_props = meta_d.get("pomProperties") if isinstance(meta_d.get("pomProperties"), dict) else {}
        group, maven_art = _maven_coords_from_purl(purl)
        if not group and pom_props.get("groupId"):
            group = _clean_text(pom_props.get("groupId"), limit=120)
        artifact_name = maven_art or _clean_text(pom_props.get("artifactId") or name, limit=160)

        locs: list[str] = []
        raw_locs = art.get("locations") if isinstance(art.get("locations"), list) else []
        for litem in raw_locs:
            raw_p = litem.get("path") if isinstance(litem, dict) else litem
            norm_p = _sanitize_archive_loc(str(raw_p or ""), apk_path)
            if norm_p and norm_p not in locs:
                locs.append(norm_p)
        if not locs:
            locs = [apk_path.name]

        items.append({
            "name": name,
            "artifact": artifact_name,
            "group": group,
            "version": version,
            "type": pkg_type,
            "language": language,
            "found_by": found_by,
            "purl": purl,
            "cpes": cpes,
            "licenses": licenses,
            "locations": locs[:SAMPLE_LOC_CAP],
        })
    return items, tool_ver


def _parse_components_cyclonedx(doc: dict[str, Any], apk_path: Path) -> tuple[list[dict[str, Any]], str]:
    """Fallback parser when Syft emits CycloneDX JSON format directly."""
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    tools = meta.get("tools")
    tool_ver = ""
    if isinstance(tools, list):
        for t in tools:
            if isinstance(t, dict) and "syft" in str(t.get("name") or "").lower():
                tool_ver = _clean_text(t.get("version") or "", limit=32)
                break
    elif isinstance(tools, dict) and isinstance(tools.get("components"), list):
        for t in tools["components"]:
            if isinstance(t, dict) and "syft" in str(t.get("name") or "").lower():
                tool_ver = _clean_text(t.get("version") or "", limit=32)
                break

    comps = doc.get("components")
    if comps is None:
        comps = []
    if not isinstance(comps, list):
        raise SyftStageError("invalid CycloneDX JSON: 'components' must be a list", outcome="error")

    items: list[dict[str, Any]] = []
    for c in comps:
        if not isinstance(c, dict):
            continue
        name = _clean_text(c.get("name") or "", limit=160)
        if not name:
            continue
        group = _clean_text(c.get("group") or "", limit=120)
        version = _clean_text(c.get("version") or "", limit=80)
        purl = _clean_text(c.get("purl") or "", limit=240)
        pkg_type = _clean_text(c.get("type") or "library", limit=64).lower() or "library"
        if purl.startswith("pkg:maven/") and not group:
            group, _ = _maven_coords_from_purl(purl)
        licenses = _extract_licenses(c.get("licenses"))
        cpe = _clean_text(c.get("cpe") or "", limit=180)
        items.append({
            "name": name,
            "artifact": name,
            "group": group,
            "version": version,
            "type": pkg_type,
            "language": "",
            "found_by": "syft-cyclonedx",
            "purl": purl,
            "cpes": [cpe] if cpe else [],
            "licenses": licenses,
            "locations": [apk_path.name],
        })
    return items, tool_ver


def parse_syft_output(
    raw_stdout: str,
    *,
    apk_path: Path,
    limit: int = DEFAULT_MAX_FINDINGS,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Parse Syft JSON output into redacted canonical findings and SBOM dependencies."""
    text = str(raw_stdout or "").strip()
    if not text:
        return [], [], {"syft_version": "", "components_total": 0, "truncated": False}

    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise SyftStageError(f"syft returned invalid JSON: {exc}", outcome="error") from exc

    if not isinstance(doc, dict):
        raise SyftStageError("syft JSON root must be an object", outcome="error")

    if "artifacts" in doc:
        parsed_items, tool_ver = _parse_artifacts_syft_json(doc, apk_path)
    elif doc.get("bomFormat") == "CycloneDX" or "components" in doc:
        parsed_items, tool_ver = _parse_components_cyclonedx(doc, apk_path)
    elif not doc:
        return [], [], {"syft_version": "", "components_total": 0, "truncated": False}
    else:
        keys = ", ".join(sorted(str(k) for k in doc)[:8])
        raise SyftStageError(
            f"unrecognized Syft JSON schema (expected 'artifacts' or CycloneDX 'components'; keys: {keys})",
            outcome="error",
        )

    grouped: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for item in parsed_items:
        key = (
            item["type"],
            item["group"].lower(),
            item["name"].lower(),
            item["version"].lower(),
        )
        existing = grouped.get(key)
        if existing is None:
            grouped[key] = {
                **item,
                "occurrences": 1,
                "locations": list(item["locations"]),
                "licenses": list(item["licenses"]),
                "cpes": list(item["cpes"]),
            }
        else:
            existing["occurrences"] += 1
            if not existing["purl"] and item["purl"]:
                existing["purl"] = item["purl"]
            for loc in item["locations"]:
                if loc not in existing["locations"] and len(existing["locations"]) < SAMPLE_LOC_CAP:
                    existing["locations"].append(loc)
            for lic in item["licenses"]:
                if lic not in existing["licenses"] and len(existing["licenses"]) < 10:
                    existing["licenses"].append(lic)
            for cpe in item["cpes"]:
                if cpe not in existing["cpes"] and len(existing["cpes"]) < 5:
                    existing["cpes"].append(cpe)

    def _sort_key(rec: dict[str, Any]) -> tuple[int, str, str, str]:
        has_copyleft = any(_COPYLEFT_RE.search(lic) for lic in rec["licenses"])
        return (
            0 if has_copyleft else 1,
            rec["group"].lower(),
            rec["name"].lower(),
            rec["version"].lower(),
        )

    sorted_items = sorted(grouped.values(), key=_sort_key)

    sbom_deps: list[dict[str, Any]] = []
    raw_findings: list[dict[str, Any]] = []

    for rec in sorted_items:
        name = rec["name"]
        group = rec["group"]
        version = rec["version"]
        purl = rec["purl"]
        pkg_type = rec["type"]
        licenses = rec["licenses"]
        copyleft = [lic for lic in licenses if _COPYLEFT_RE.search(lic)]
        locs = rec["locations"]
        primary_loc = locs[0] if locs else apk_path.name
        display_name = f"{group}:{name}" if group else name
        coord_label = f"{display_name}@{version}" if version else display_name
        confidence = "confirmed" if (version or purl) else "likely"
        entity_id = purl or f"syft:{pkg_type}:{display_name}" + (f"@{version}" if version else "")

        lic_note = f"; licenses: {', '.join(licenses)}" if licenses else ""
        copyleft_note = " [copyleft license notice]" if copyleft else ""
        evidence = (
            f"Syft [{pkg_type}] identified component '{coord_label}' in {primary_loc}"
            f"{lic_note}{copyleft_note}"
        )

        # Build dependency record compatible with lib.sbom.build_cyclonedx without
        # triggering spurious maven PURL conversion for non-Maven ecosystems.
        is_maven = (
            pkg_type in {"java-archive", "jenkins-plugin", "jar", "aar", "war", "ear", "pom"}
            or purl.startswith("pkg:maven/")
        )
        dep_entry: dict[str, Any] = {
            "fileName": Path(primary_loc).name or name,
            "group": group if is_maven else "",
            "artifact": rec["artifact"],
            "version": version,
            "sha1": "",
            "identifiers": [purl] if purl else [],
            "source": PLUGIN_NAME,
        }
        sbom_deps.append(dep_entry)

        raw_findings.append({
            "rule_id": RULE_ID,
            "title": f"Third-party component catalogued: {coord_label}",
            "severity": "info",
            "confidence": confidence,
            "masvs": "MASVS-CODE-3",
            "cwe": "CWE-1357",
            "location": primary_loc,
            "locations": [{"file": ln, "snippet": coord_label} for ln in locs],
            "entity": {"type": "library", "id": entity_id},
            "dependency": display_name,
            "version": version,
            "evidence": C.redact(evidence),
            "snippet": C.redact(f"{pkg_type}: {coord_label}" + (f" ({purl})" if purl else "")),
            "occurrences": rec["occurrences"],
            "origin": "app",
            "impact": (
                "Bundled third-party components enlarge the application supply-chain and "
                "vulnerability surface and require version, CVE, and license tracking."
            ),
            "remediation": (
                "Verify every catalogued dependency is approved, kept up to date against CVE "
                "advisories, and compatible with organizational licensing policies."
            ),
            "verify": (
                "Compare Syft component coordinates against CycloneDX SBOM output (`sbom.cdx.json`) "
                "and dependency build manifests."
            ),
            "extra": {
                "type": pkg_type,
                "language": rec["language"],
                "found_by": rec["found_by"],
                "purl": purl,
                "cpes": rec["cpes"],
                "licenses": licenses,
                "copyleft_licenses": copyleft,
            },
        })

    total_before_cap = len(raw_findings)
    if limit <= 0:
        if raw_findings:
            C.warn(f"syft: findings suppressed by max_findings={limit} ({total_before_cap} catalogued)")
        return [], sbom_deps, {
            "syft_version": tool_ver,
            "components_total": total_before_cap,
            "truncated": bool(raw_findings),
        }

    truncated = total_before_cap > limit
    if truncated:
        keep = max(0, limit - 1)
        raw_findings = raw_findings[:keep]
        C.warn(f"syft: findings truncated from {total_before_cap} to {limit}")
        raw_findings.append({
            "rule_id": TRUNCATED_RULE_ID,
            "title": f"Syft component findings truncated at {limit} of {total_before_cap} items",
            "severity": "info",
            "confidence": "confirmed",
            "masvs": "MASVS-CODE-3",
            "cwe": "CWE-1357",
            "location": apk_path.name,
            "locations": [{"file": apk_path.name, "snippet": f"{limit}/{total_before_cap} retained"}],
            "entity": {"type": "file", "id": f"truncated:{apk_path.name}"},
            "evidence": f"Component findings capped at {limit} ({total_before_cap} catalogued).",
            "snippet": f"truncated {total_before_cap - keep} lower-priority components",
            "origin": "app",
            "source": PLUGIN_NAME,
            "remediation": "Increase analyzers.syft.max_findings if full finding itemisation is needed.",
            "verify": "Re-run with a higher max_findings threshold or inspect sbom.syft.cdx.json.",
        })

    return raw_findings, sbom_deps, {
        "syft_version": tool_ver,
        "components_total": total_before_cap,
        "truncated": truncated,
    }


def scan_apk(
    apk: str | Path,
    *,
    cfg: C.Config | dict[str, Any] | None = None,
    workdir: str | Path | None = None,
    runner: Callable[[Path, str, float, int], str] | None = None,
    _repo_root: Path | None = None,
    _timeout_cap: int | None = None,
) -> dict[str, Any]:
    """Run offline Syft SBOM/package discovery and persist ``findings.syft.json``."""
    c = C.as_config(cfg) if cfg is not None else C.load_config()
    if not is_enabled(c):
        raise SyftStageError(
            "disabled by config (analyzers.syft.enabled=false)",
            outcome="unavailable",
        )

    apk_path = Path(apk).resolve()
    if not apk_path.is_file():
        raise SyftStageError(
            f"APK file not found: {apk_path.name}",
            outcome="unavailable",
        )

    try:
        apk_size = apk_path.stat().st_size
    except OSError as exc:
        raise SyftStageError(
            f"cannot stat APK {apk_path.name}: {exc}",
            outcome="error",
        ) from exc

    apk_cap = max_apk_bytes(c)
    if apk_size <= 0:
        raise SyftStageError(f"APK file is empty: {apk_path.name}", outcome="error")
    if apk_size > apk_cap:
        raise SyftStageError(
            f"APK exceeds max_apk_bytes ({apk_size} > {apk_cap})",
            outcome="error",
        )

    base = Path(workdir) if workdir is not None else C.workdir_for(apk_path, cfg=c)
    for stale_name in (ARTEFACT_NAME, CDX_ARTEFACT_NAME):
        try:
            (base / stale_name).unlink(missing_ok=True)
        except OSError as exc:
            raise SyftStageError(
                f"cannot clear stale {stale_name}: {exc}",
                outcome="error",
            ) from exc

    binary = syft_bin(c, _repo_root=_repo_root)
    # When the analyzer sidecar route runs the engine, capture the image's
    # immutable identity up front so the artefact can record exactly what
    # executed (never re-resolved after the fact).
    container_identity: dict[str, str] | None = (
        C.analyzer_container_identity(c) if binary.startswith("docker:") else None
    )
    budget = float(timeout_sec(c))
    if _timeout_cap is not None and _timeout_cap > 0:
        budget = min(budget, float(_timeout_cap))
    deadline = time.monotonic() + budget

    exec_fn: Callable[[Path, str, float, int], str] = (
        runner
        if runner is not None
        else (lambda target, b, t, cap: _run_syft(target, b, t, cap, cfg=c))
    )
    out_cap = max_output_bytes(c)
    raw_stdout = exec_fn(apk_path, binary, budget, out_cap)

    if time.monotonic() > deadline:
        raise SyftStageError(
            f"syft timed out processing {apk_path.name}",
            outcome="timeout",
        )

    raw_findings, sbom_deps, meta = parse_syft_output(
        raw_stdout,
        apk_path=apk_path,
        limit=max_findings(c),
    )

    try:
        inv = C.read_json(base / "inventory.json") or {}
    except OSError:
        inv = {}
    if not isinstance(inv, dict):
        inv = {}
    apk_sha = str(inv.get("sha256") or "")
    if not apk_sha:
        from . import aab as AAB
        aab_meta = AAB.resolve_aab_meta(apk_path, cfg=c)
        if not aab_meta and AAB.is_aab(apk_path):
            doc = C.read_json(base / "aab_extract" / "aab_meta.json")
            if isinstance(doc, dict):
                aab_meta = doc
        if aab_meta and aab_meta.get("aab_sha256"):
            apk_sha = str(aab_meta["aab_sha256"])
        elif aab_meta and aab_meta.get("source_aab"):
            src_aab = Path(str(aab_meta["source_aab"]))
            if src_aab.is_file():
                try:
                    apk_sha = C.sha256_file(src_aab)
                except OSError:
                    apk_sha = ""
    if not apk_sha:
        try:
            apk_sha = C.sha256_file(apk_path)
        except OSError:
            apk_sha = ""
    app_name = C.redact(str(inv.get("package") or base.name or apk_path.stem or "unknown"))
    badging = inv.get("badging") if isinstance(inv.get("badging"), dict) else {}
    firsts = badging.get("firsts") if isinstance(badging.get("firsts"), dict) else {}
    app_version = C.redact(str(firsts.get("versionName") or ""))

    cdx_doc: dict[str, Any] | None = None
    cdx_written = ""
    if export_cyclonedx_enabled(c):
        redacted_deps = C.redact_data(SB.dedupe_dependencies(sbom_deps))
        cdx_doc = SB.build_cyclonedx(
            redacted_deps,
            name=app_name,
            version=app_version,
            apk_sha256=apk_sha,
        )
        cdx_errors = SB.validate_cyclonedx(cdx_doc)
        if cdx_errors:
            raise SyftStageError(
                "syft CycloneDX SBOM failed schema validation: " + "; ".join(cdx_errors[:3]),
                outcome="error",
            )
        cdx_written = CDX_ARTEFACT_NAME

    if time.monotonic() > deadline:
        raise SyftStageError(
            f"syft timed out writing artefacts for {apk_path.name}",
            outcome="timeout",
        )

    redacted = C.redact_data(raw_findings)
    findings = SC.adapt_findings(
        redacted,
        engine=PLUGIN_NAME,
        artefact=ARTEFACT_NAME,
        tool_version=meta.get("syft_version", ""),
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
        "offline": True,
        "license_note": PLUGIN_LICENSE_NOTE,
        "syft_version": meta.get("syft_version", ""),
        # Engine provenance in the shape the plugin host forwards into the
        # run manifest: the engine version plus, when the analyzer sidecar
        # executed the engine, the image reference and immutable image ID.
        "tool_versions": C.provenance_tool_versions(
            (("syft", meta.get("syft_version")),),
            container=container_identity,
        ),
        "components_total": meta.get("components_total", 0),
        "cyclonedx_artefact": cdx_written,
        "metadata": {
            **meta,
            "apk_bytes": apk_size,
            "cyclonedx_exported": bool(cdx_written),
        },
        "counts": counts,
        "findings": findings,
        "generated_at": C.now_iso(),
    }
    redacted_doc = C.redact_data(doc)
    # Write canonical findings artefact first so failed runs never leave orphaned CDX SBOMs.
    C.write_json(base / ARTEFACT_NAME, redacted_doc)
    if cdx_doc is not None:
        C.write_json(base / CDX_ARTEFACT_NAME, cdx_doc)
    return redacted_doc
