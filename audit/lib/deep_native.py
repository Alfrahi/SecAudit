"""Optional deep-native analysis plugins (capa / Ghidra headless) for flagged .so.

Both tools run strictly as external subprocesses on the *small set* of bundled
native libraries that the in-repo ELF stage already flagged (hardening gaps,
JNI exports) - never on every ``.so`` and never in default runs.  This module
is the mapping layer: tool output becomes canonical findings with plugin-local
rule ids (``CAPA-*`` / ``GHIDRA-*``), ``potential`` confidence only, redacted
text, and ``code_flows``-free structured extras.

Analyst-triggered only: each manifest additionally carries ``analyst_mode``,
which requires ``analyzers.<name>.analyst_mode: true`` in config on top of the
double gate (``analyzers.<name>.enabled`` + ``SECAUDIT_EXPERIMENTAL=1``).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

from . import assessment_context as AC
from . import common as C
from . import masvs_taxonomy as MT
from . import schema as SC

EXPERIMENTAL_ENV = "SECAUDIT_EXPERIMENTAL"

CAPA_ARTEFACT = "findings.capa.json"
GHIDRA_ARTEFACT = "findings.ghidra.json"
DEFAULT_MAX_LIBRARIES = 10
DEFAULT_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_FINDINGS = 300
DEFAULT_TIMEOUT_SEC = 600

# One short probe for an engine's version banner; never part of a scan budget.
_ENGINE_VERSION_TIMEOUT_SEC = 15

CAPA_LICENSE_NOTE = (
    "capa (Apache-2.0) is an optional external capability-extractor invoked "
    "strictly via subprocess; no capa code is imported or bundled into SecAudit."
)
GHIDRA_LICENSE_NOTE = (
    "Ghidra (Apache-2.0) is an optional external reverse-engineering framework "
    "invoked strictly via its headless analyzer subprocess; no Ghidra code is "
    "imported or bundled into SecAudit."
)

_ALLOWED_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})


class DeepNativeError(ValueError):
    """Analyst configuration error for a deep-native plugin (maps to error, not unavailable)."""


def _section(cfg: C.Config | dict | None, name: str) -> dict[str, Any]:
    c = C.as_config(cfg)
    analyzers = c.get("analyzers") if isinstance(c.get("analyzers"), dict) else {}
    sec = analyzers.get(name)
    return sec if isinstance(sec, dict) else {}


def is_enabled_for(cfg: C.Config | dict | None, name: str) -> bool:
    """Config gate only (``analyzers.<name>.enabled``); gates beyond that live elsewhere."""
    val = _section(cfg, name).get("enabled", False)
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


def analyst_mode_for(cfg: C.Config | dict | None, name: str) -> bool:
    """True when the operator explicitly enabled analyst mode for this tool."""
    val = _section(cfg, name).get("analyst_mode", False)
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


def experimental_gate_ok() -> bool:
    """Second gate shared with the other experimental plugins."""
    return os.environ.get(EXPERIMENTAL_ENV, "").strip() == "1"


def _clean_text(val: Any, limit: int = 300) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(val or ""))
    return C.redact(text).strip()[:limit]


def _int_opt(cfg: C.Config | dict | None, name: str, key: str, default: int) -> int:
    try:
        return max(1, int(_section(cfg, name).get(key) or default))
    except (TypeError, ValueError):
        return default


def _static_input_verdict(
    base: Path,
    cfg: C.Config | dict | None,
    *,
    apk: Path | str | None = None,
) -> tuple[str, str]:
    """Verdict for the static result/native inputs against the current target.

    The flagged-library surface and every ``.so`` under it come from the build
    the static stage analyzed, so provenance must come from ``static.json`` —
    falling back to ``inventory.json`` would compare the inventory against
    itself and accept stale native trees.  When ``apk`` is supplied and an
    inventory identity exists, a rebuilt input file overrides the comparison
    basis so a stale inventory cannot vouch for cached inputs.  An unknown
    recorded target hash degrades to ``unverified`` instead of inventing a
    verdict.
    """
    ident = AC.current_target(base, cfg=cfg)
    if not ident.known:
        return AC.UNVERIFIED, ""
    if apk is not None and Path(apk).is_file():
        apk_sha = AC.hash_input_file(apk)
        if apk_sha and apk_sha not in ident.accepted_hashes:
            ident = AC.TargetIdentity(
                canonical_path=str(Path(apk).resolve()),
                sha256=apk_sha,
                effective_sha256=apk_sha,
                format=ident.format,
                package=ident.package,
                display_path=Path(apk).name,
                identity_recorded=ident.identity_recorded,
            )
    static_doc = C.read_json(base / "static.json") or {}
    if not isinstance(static_doc, dict):
        static_doc = {}
    doc_target = AC.doc_target_identity(static_doc, "hash")
    if doc_target is None:
        return (
            AC.LEGACY,
            "static result records no target hash; run the static stage for this build",
        )
    if not doc_target.get("package"):
        doc_target = {
            **doc_target,
            "package": str(static_doc.get("package") or ""),
        }
    return AC.compare_target(doc_target, ident)


def _ensure_current_static_input(
    base: Path, *, cfg: C.Config, apk: Path | str | None = None,
) -> None:
    """Refuse native analysis when its inputs may belong to another build."""
    verdict, reason = _static_input_verdict(base, cfg, apk=apk)
    if verdict in (AC.STALE, AC.FOREIGN, AC.LEGACY):
        raise DeepNativeStageError(
            f"static/native inputs are not verifiably from this build: {reason}",
            outcome="unavailable",
        )


def flagged_libraries(
    workdir: Path | str,
    static_doc: dict[str, Any] | None = None,
    *,
    max_libraries: int = DEFAULT_MAX_LIBRARIES,
) -> list[Path]:
    """Resolve the .so files the ELF stage flagged, newest-static-first.

    Flagged sources are the NATIVE-HARDENING-*/NATIVE-JNI-EXPORT/NATIVE-*
    finding locations in ``static.json`` (fallback: every bundled ``lib/<abi>/*.so``
    under the decode tree when no static result exists, capped and sorted so
    the selection stays deterministic).  A static.json that *exists* with a
    findings list is treated as a valid (possibly empty) result: unresolved
    flags do **not** widen the surface.  Location strings come from
    APK-derived data, so every resolved path must stay inside ``workdir``.
    """
    base = Path(workdir).resolve()
    found: list[Path] = []
    if static_doc is None:
        static_doc = C.read_json(base / "static.json") or {}
    findings = static_doc.get("findings") if isinstance(static_doc, dict) else None
    if isinstance(findings, list):
        for f in findings:
            if not isinstance(f, dict):
                continue
            rid = str(f.get("rule_id") or "")
            if not rid.upper().startswith("NATIVE-"):
                continue
            candidates: list[str] = []
            first = str(f.get("location") or "").strip()
            if first:
                candidates.append(first)
            locs = f.get("locations")
            if isinstance(locs, list):
                for loc in locs:
                    if isinstance(loc, dict):
                        file_ref = str(loc.get("file") or "").strip()
                        if file_ref:
                            candidates.append(file_ref)
            for loc in candidates:
                path = _resolve_so(base, loc)
                if path is not None and path not in found:
                    found.append(path)
                if len(found) >= max_libraries:
                    return sorted(found)[:max_libraries]
    if not found:
        # Only fall back to the whole decode tree when there is no static
        # result at all; a static result whose flags do not resolve keeps the
        # "flagged libraries only" promise instead of silently widening it.
        findings = static_doc.get("findings") if isinstance(static_doc, dict) else None
        if not isinstance(findings, list):
            decoded = base / "apktool"
            if decoded.is_dir():
                for so in sorted(decoded.glob("lib/*/*.so")):
                    if so.is_symlink() or not so.is_file():
                        continue
                    try:
                        resolved = so.resolve()
                    except (OSError, RuntimeError):
                        continue
                    if not resolved.is_relative_to(base):
                        continue
                    found.append(resolved)
                    if len(found) >= max_libraries:
                        break
    return sorted(found)[:max_libraries]


def _resolve_so(base: Path, loc: str) -> Path | None:
    """Resolve one untrusted location string to a real .so inside ``base``.

    ``base`` is the app work directory (untrusted static.json must not be able
    to point an analyzer at a file outside it), so both the relative
    ``apktool/``-rooted join and any absolute path are validated for
    containment before the file is accepted.
    """
    if not loc:
        return None
    cleaned = loc.split(":", 1)[0].strip()
    if not cleaned.endswith(".so"):
        return None
    if Path(cleaned).is_absolute():
        candidates = [Path(cleaned)]
    else:
        candidates = [base / "apktool" / cleaned, base / cleaned]
    try:
        base_resolved = base.resolve()
    except (OSError, RuntimeError):
        return None
    for cand in candidates:
        if cand.is_symlink():
            continue
        try:
            resolved = cand.resolve()
        except (OSError, RuntimeError):
            continue
        if not resolved.is_file() or resolved.suffix != ".so":
            continue
        if not resolved.is_relative_to(base_resolved):
            continue  # escapes the work directory: untrusted input, rejected
        return resolved
    return None


def _sanitized_env(c: C.Config) -> dict[str, str]:
    """Minimal environment for the tool child (shared posture via common.child_env).

    The experimental gate is already enforced in this process (the plugin
    entry checked it before the tool launches), so the tool child needs no
    extra variables.
    """
    return C.child_env(c)


# ---------------------------------------------------------------------------
# capa mapping layer: capa capability rules -> canonical findings
# ---------------------------------------------------------------------------

# capa rule names are lowercase natural phrases; matches are anchored on word
# boundaries so unrelated capabilities never inherit another mapping.
CAPA_RULE_MAP: tuple[dict[str, Any], ...] = (
    {
        "match": r"check for debugger(?: via .*)?",
        "rule_id": "CAPA-ANTI-DEBUG-CAPABILITY",
        "title": "Native library contains anti-debug capability",
        "severity": "medium",
        "maswe": "MASWE-0064",
        "cwe": "CWE-693",
        "remediation": ("Anti-analysis checks alone are not a security control; remove them or "
                        "pair them with attestation so the signal is server-verified."),
        "verify": "Confirm the capa rule name in the artefact and locate the check in the decompiled native code.",
    },
    {
        "match": r"(?:resolve|encrypt|decrypt|hash) data .*?(?:rc4|xor)",
        "rule_id": "CAPA-WEAK-CRYPTO-CAPABILITY",
        "title": "Native library uses weak or hand-rolled crypto",
        "severity": "medium",
        "maswe": "MASWE-0007",
        "cwe": "CWE-327",
        "remediation": ("Replace hand-rolled RC4/XOR routines with vetted primitives and keep keys "
                        "in the platform keystore."),
        "verify": "Confirm the capa rule name in the artefact and review the routine in the decompiled native code.",
    },
    {
        "match": r"execute (?:a )?command(?: in .*)?",
        "rule_id": "CAPA-COMMAND-EXEC-CAPABILITY",
        "title": "Native library can execute commands",
        "severity": "high",
        "maswe": "MASWE-0050",
        "cwe": "CWE-78",
        "remediation": ("Remove native command execution paths; no library shipped in an app should "
                        "spawn processes from untrusted input."),
        "verify": "Confirm the capa rule name in the artefact and trace which inputs reach the exec call.",
    },
    {
        "match": r"(?:link|resolve) function(?: at runtime| by .*)? on runtime",
        "rule_id": "CAPA-DYNAMIC-RESOLVE-CAPABILITY",
        "title": "Native library resolves functions dynamically at runtime",
        "severity": "medium",
        "maswe": "MASWE-0049",
        "cwe": "CWE-693",
        "remediation": ("Avoid dlsym-based dynamic resolution of sensitive APIs; declare imports so the "
                        "linker and review tools can see them."),
        "verify": "Confirm the capa rule name in the artefact and list the dynamically resolved symbols.",
    },
    {
        "match": r"act as tcp (?:client|server)|create tcp (?:socket|connection)",
        "rule_id": "CAPA-NETWORK-CAPABILITY",
        "title": "Native library implements raw network capability",
        "severity": "medium",
        "maswe": "MASWE-0026",
        "cwe": "CWE-319",
        "remediation": ("Prefer the platform network stack with TLS; if raw sockets are required, "
                        "declare and review every endpoint."),
        "verify": "Confirm the capa rule name in the artefact and identify the endpoints contacted.",
    },
    {
        "match": r"(?:enumerate|query|read) (?:process|system|operating system) .*(?:memory|information)",
        "rule_id": "CAPA-SYSTEM-PROBE-CAPABILITY",
        "title": "Native library probes system or process internals",
        "severity": "low",
        "maswe": "MASWE-0065",
        "cwe": "CWE-200",
        "remediation": ("Remove probing of process/system internals unrelated to app functionality."),
        "verify": "Confirm the capa rule name in the artefact and justify each probe in review notes.",
    },
)


def _capa_mapping(rule_name: str) -> dict[str, Any] | None:
    """Map a capa rule name to the curated canonical mapping (word-boundary anchored)."""
    name = rule_name.lower()
    for entry in CAPA_RULE_MAP:
        if re.search(entry["match"], name):
            return entry
    return None


def _maswe_to_masvs(maswe: str) -> str:
    """Best-effort MASVS control for a MASWE id from the vendored catalogue."""
    if not maswe:
        return ""
    try:
        for w in MT.load_catalog("maswe_v1.json").get("weaknesses") or []:
            if isinstance(w, dict) and w.get("id") == maswe:
                controls = w.get("masvs") or []
                if controls:
                    return str(controls[0])
    except Exception:
        pass
    C.warn(f"deep-native: no MASVS control mapped for {maswe}")
    return ""


def parse_capa_output(payload: Any, library: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Map capa JSON output for one library to raw findings + meta.

    Only capability rules with a curated mapping become findings; unmapped
    rules are counted in meta so the mapping can be extended deliberately.
    Every finding carries ``confidence: "potential"`` - capability evidence
    corroborates, it never promotes.
    """
    rules = payload.get("rules") if isinstance(payload, dict) else None
    if not isinstance(rules, dict):
        raise ValueError("unrecognized capa output shape (no rules map)")

    lib_loc = _clean_text(library.name, limit=160)
    findings: list[dict[str, Any]] = []
    unmatched: list[str] = []
    skipped = 0
    hit_cap = False
    for name, rule in sorted(rules.items()):
        if not isinstance(rule, dict):
            skipped += 1
            continue
        mapping = _capa_mapping(str(name))
        if mapping is None:
            unmatched.append(str(name))
            continue
        meta = rule.get("meta") if isinstance(rule.get("meta"), dict) else {}
        findings.append({
            "rule_id": mapping["rule_id"],
            "title": mapping["title"],
            "severity": mapping["severity"],
            "masvs": _maswe_to_masvs(str(mapping["maswe"])),
            "cwe": mapping["cwe"],
            "confidence": "potential",
            "location": lib_loc,
            "evidence": _clean_text(
                f"capa matched rule '{name}' in {lib_loc} "
                f"({len(rule.get('matches') or {})} match site(s))", limit=300,
            ),
            "snippet": _clean_text(str(meta.get("description") or name), limit=240),
            "impact": _clean_text(
                f"Static capability analysis of {lib_loc} observed: {mapping['title']}.",
                limit=240,
            ),
            "remediation": _clean_text(mapping["remediation"], limit=400),
            "verify": _clean_text(mapping["verify"], limit=400),
            "source": "capa",
            "occurrences": max(1, len(rule.get("matches") or {})),
            "extra": {
                "library": lib_loc,
                "capa_rule": _clean_text(str(name), limit=160),
                "match_sites": len(rule.get("matches") or {}),
            },
        })
        if len(findings) >= DEFAULT_MAX_FINDINGS:
            hit_cap = True
            break

    meta = {
        "library": library.name,
        "capa_rules_seen": len(rules),
        "mapped": len(findings),
        "unmapped": len(unmatched),
        # Only the findings cap truncates; unmatched/malformed rules are counted
        # separately so a run that merely matched little is not reported as truncated.
        "truncated": hit_cap,
    }
    return findings, meta


def enforce_confidence_ceiling(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deep-native output never promotes confidence: cap everything at ``potential``.

    A missing/None confidence is normalized to the ceiling as well.
    """
    for f in findings:
        if str(f.get("confidence") or "") not in ("", "potential"):
            f["confidence"] = "potential"
    return findings


def _persist_doc(
    base: Path,
    artefact: str,
    *,
    engine: str,
    apk_path: Path,
    findings: list[dict[str, Any]],
    meta: dict[str, Any],
    license_note: str,
    cfg: C.Config,
    tool_versions: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Adapt raw findings through the canonical schema and write the artefact.

    The gate booleans recorded in the document are the *resolved* config state
    (experimental env switch, analyst mode), not assumptions.
    """
    inv = C.read_json(base / "inventory.json") or {}
    apk_sha = str(inv.get("sha256") or "") if isinstance(inv, dict) else ""
    adapted = SC.adapt_findings(
        C.redact_data(findings),
        engine=engine,
        artefact=artefact,
        apk_sha256=apk_sha,
    )
    enforce_confidence_ceiling(adapted)

    counts: dict[str, int] = {}
    for item in adapted:
        sev = str(item.get("severity") or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1

    doc: dict[str, Any] = {
        "schema_version": SC.SCHEMA_VERSION,
        "engine": engine,
        "apk": apk_path.name,
        "offline": True,
        "experimental": experimental_gate_ok(),
        "analyst_mode": analyst_mode_for(cfg, engine),
        "confidence_ceiling": "potential",
        "license_note": license_note,
        # Engine provenance in the shape the plugin host forwards into the run
        # manifest (shallow str->str; empty values are omitted).
        "tool_versions": {
            k: v for k, v in sorted((tool_versions or {}).items()) if str(v).strip()
        },
        "counts": counts,
        "meta": meta,
        "findings": adapted,
        "assessment": AC.assessment_block(base, apk=apk_path, cfg=cfg),
        "generated_at": C.now_iso(),
    }
    C.write_json(base / artefact, C.redact_data(doc))
    return doc


def _library_timeout(cfg: C.Config | dict | None, name: str) -> int:
    return _int_opt(cfg, name, "timeout_sec", DEFAULT_TIMEOUT_SEC)


def _engine_version(cmd: list[str], *, cfg: C.Config) -> str:
    """Best-effort version banner of one analyzer ("" when unavailable).

    One short, sanitized-env probe that never fails the scan: an engine that
    refuses ``--version`` simply leaves its record empty.
    """
    try:
        res = C.run_bounded(
            cmd,
            timeout=_ENGINE_VERSION_TIMEOUT_SEC,
            env=_sanitized_env(cfg),
            max_output_bytes=8192,
            # Version banners are recorded verbatim in tool_versions, so the
            # capture must stay byte-exact (masking opt-out).
            redact_output=False,
        )
    except Exception:
        return ""
    line = (getattr(res, "stdout", "") or "").strip().splitlines()
    if not line:
        return ""
    first = line[0].strip()
    return first[:80] if first else ""


def _ghidra_home_version(launcher: list[str]) -> str:
    """Ghidra's version from its distribution's application.properties ("" when absent).

    ``analyzeHeadless --version`` is not a headless-safe invocation, so the
    version comes from the properties file next to the resolved launcher.  The
    probe only reads the real installation directory the launcher resolves to —
    never the working directory — and a launcher that cannot be resolved to an
    existing file records no version instead of guessing.
    """
    if not launcher:
        return ""
    try:
        exe = Path(launcher[0]).resolve()
    except OSError:
        return ""
    if not exe.is_file():
        return ""
    for parent in [exe.parent, *exe.parents]:
        props = parent / "Ghidra" / "application.properties"
        if props.is_file():
            try:
                for raw in props.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = raw.strip()
                    if line.lower().startswith("application.version="):
                        return line.split("=", 1)[1].strip()[:80]
            except OSError:
                return ""
    return ""


def _run_tool(cmd: list[str], *, cfg: C.Config, timeout: int, max_bytes: int) -> str:
    """Run one analyzer subprocess with the caller's config (sanitized env).

    The environment posture (``plugins.inherit_env``, ``plugins.allow_network``
    and the forwarded experimental gate) must reflect the config the caller
    resolved, never a fresh read of the on-disk config.
    """
    try:
        # Defense in depth against a check-then-use swap: re-verify the
        # launcher is still a runnable file immediately before exec.
        exe = cmd[0]
        if os.sep in exe or os.path.isabs(exe):
            if not (Path(exe).is_file() and os.access(exe, os.X_OK)):
                raise DeepNativeStageError(f"analyzer binary not runnable: {exe}", outcome="error")
        res = C.run_bounded(
            cmd,
            timeout=timeout,
            env=_sanitized_env(cfg),
            max_output_bytes=max_bytes,
            # The analyzer's capability/import JSON on stdout is parsed by
            # the caller of this helper, so the capture must stay byte-exact
            # (masking opt-out; mapped findings are redacted at load/render).
            redact_output=False,
        )
    except FileNotFoundError as exc:
        raise DeepNativeStageError(
            f"deep-native analyzer not found: {C.redact(str(exc))}",
            outcome="unavailable",
        ) from exc
    except OSError as exc:
        raise DeepNativeStageError(
            f"cannot run deep-native analyzer: {C.redact(str(exc))}",
            outcome="error",
        ) from exc
    if res.timed_out or res.returncode == 124:
        # The bounded executor killed the whole process group, so a worker the
        # analyzer spawned cannot outlive this stage.
        raise DeepNativeStageError(
            f"deep-native analyzer timed out after {timeout}s",
            outcome="timeout",
        )
    if res.returncode != 0:
        detail = _clean_text(res.stderr or res.stdout or f"exit status {res.returncode}", limit=200)
        raise DeepNativeStageError(
            f"deep-native analyzer failed (exit {res.returncode}): {detail}",
            outcome="error",
        )
    if res.stdout_truncated:
        raise DeepNativeStageError(
            "deep-native analyzer output exceeded max_output_bytes",
            outcome="error",
        )
    return res.stdout or ""


class DeepNativeStageError(C.StageUnavailable):
    """Structured deep-native stage failure carrying plugin-host outcome classification."""

    def __init__(self, message: str, *, outcome: str = "error") -> None:
        super().__init__(message)
        self.outcome = outcome


def _raise_all_libs_failed(tool: str, libs: list[Path], per_lib: list[dict[str, Any]]) -> None:
    """Raise ``DeepNativeStageError`` with ``timeout`` only when every library timed out."""
    all_timed_out = bool(per_lib) and all(m.get("timed_out") for m in per_lib)
    first_err = per_lib[0].get("error") if per_lib else "unknown"
    raise DeepNativeStageError(
        f"{tool} failed on every flagged library ({len(libs)}); first error: {first_err}",
        outcome="timeout" if all_timed_out else "error",
    )


def _resolve_tool_path(binary: str) -> str | None:
    """Resolve a configured analyzer path, keeping a relative path inside the repo.

    A *relative* ``binary`` is rooted at the repository and must not escape it
    (``../../etc/capa`` resolves outside and is refused): the check applies to
    the resolved path, not the pre-resolved candidate (``C.ROOT / "../.."`` is
    itself absolute).  An *absolute* path is an explicit operator decision and
    is used as configured.  A PATH lookup wins first; there is a brief
    check-then-use window on the returned path, accepted for local tooling.
    """
    found = shutil.which(binary)
    if found:
        return found if os.access(found, os.X_OK) else None
    raw = Path(binary)
    if raw.is_absolute():
        cand = raw
    else:
        cand = C.ROOT / raw
    try:
        resolved = cand.resolve()
    except OSError:
        return None
    if not raw.is_absolute():
        root = C.ROOT.resolve()
        if resolved != root and root not in resolved.parents:
            return None  # escapes the repository root
    if resolved.is_file() and os.access(resolved, os.X_OK):
        return str(resolved)
    return None


def capa_bin(cfg: C.Config | dict | None = None) -> str | None:
    """Resolve the capa executable: config override or PATH lookup."""
    binary = str(_section(cfg, "capa").get("binary") or "").strip()
    if binary:
        return _resolve_tool_path(binary)
    found = shutil.which("capa")
    return found if (found and os.access(found, os.X_OK)) else None


def _read_tool_output_file(out_file: Path, *, tool: str, max_bytes: int) -> str:
    """Read a tool-written JSON output file, refusing oversized output.

    The file is written by the external analyzer itself, not through the
    bounded stdout path, so its size must be checked before ``read_text``
    loads it whole into memory.
    """
    if not out_file.is_file():
        return ""
    try:
        out_size = out_file.stat().st_size
        if out_size > max_bytes:
            raise DeepNativeStageError(
                f"{tool} output exceeded {max_bytes} bytes ({out_size})",
                outcome="error",
            )
        return out_file.read_text(encoding="utf-8", errors="replace")
    except DeepNativeStageError:
        raise
    except OSError as exc:
        raise DeepNativeStageError(
            f"{tool} output could not be read: {exc}",
            outcome="error",
        ) from exc


def scan_capa(
    apk: Path | str,
    *,
    cfg: C.Config | dict | None = None,
    workdir: Path | str | None = None,
) -> dict[str, Any]:
    """Run capa over the flagged native libraries and persist findings.capa.json."""
    c = C.as_config(cfg)
    if not is_enabled_for(c, "capa"):
        raise DeepNativeStageError(
            "disabled by config (analyzers.capa.enabled=false)",
            outcome="unavailable",
        )
    if not analyst_mode_for(c, "capa"):
        raise DeepNativeError("analyst mode not enabled (analyzers.capa.analyst_mode=false)")
    if not experimental_gate_ok():
        raise DeepNativeStageError(
            f"experimental gate not set (export {EXPERIMENTAL_ENV}=1 to opt in)",
            outcome="unavailable",
        )

    apk_path = Path(apk).resolve()
    if not apk_path.is_file():
        raise DeepNativeStageError(f"target APK not found: {apk}", outcome="unavailable")
    binary = capa_bin(c)
    if binary is None:
        raise DeepNativeStageError(
            "capa binary not found (set analyzers.capa.binary, or PATH)",
            outcome="unavailable",
        )

    base = (Path(workdir) if workdir is not None else C.workdir_for(apk_path, cfg=c)).resolve()
    base.mkdir(parents=True, exist_ok=True)
    _ensure_current_static_input(base, cfg=c, apk=apk_path)

    libs = flagged_libraries(
        base,
        max_libraries=_int_opt(c, "capa", "max_libraries", DEFAULT_MAX_LIBRARIES),
    )
    if not libs:
        raise DeepNativeStageError(
            "no native libraries found under workdir; run static stage first",
            outcome="unavailable",
        )

    timeout = _library_timeout(c, "capa")
    max_bytes = _int_opt(c, "capa", "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)
    max_findings = _int_opt(c, "capa", "max_findings", DEFAULT_MAX_FINDINGS)
    findings: list[dict[str, Any]] = []
    per_lib: list[dict[str, Any]] = []
    # Per-library timeout (each flagged library under 10 minutes by default);
    # the plugin host's overall timeout still bounds the whole run.
    for lib in libs:
        lib_meta: dict[str, Any] = {"library": _clean_text(lib.name, limit=160)}
        try:
            with tempfile.TemporaryDirectory(prefix="secaudit-capa-") as tmp_dir:
                out_file = Path(tmp_dir) / "capa.json"
                cmd = [binary, "--quiet", "--json", "--output", str(out_file), str(lib)]
                _run_tool(cmd, cfg=c, timeout=timeout, max_bytes=max_bytes)
                raw = _read_tool_output_file(out_file, tool="capa", max_bytes=max_bytes)
            if not raw.strip():
                raise ValueError("capa produced no output for this library")
            payload = json.loads(raw)
            lib_findings, parsed_meta = parse_capa_output(payload, lib)
        except C.StageUnavailable as exc:
            # One failing library must not deny results for the rest.
            lib_meta["error"] = _clean_text(str(exc), limit=200)
            if getattr(exc, "outcome", "") == "timeout" or "timed out" in str(exc).lower():
                lib_meta["timed_out"] = True
            per_lib.append(lib_meta)
            continue
        except ValueError as exc:
            lib_meta["error"] = _clean_text(f"invalid capa output: {exc}", limit=200)
            per_lib.append(lib_meta)
            continue
        lib_meta.update(parsed_meta)
        findings.extend(lib_findings)
        per_lib.append(lib_meta)
        if len(findings) >= max_findings:
            findings = findings[:max_findings]
            per_lib[-1]["truncated"] = True
            break

    if not any(m and not m.get("error") for m in per_lib):
        _raise_all_libs_failed("capa", libs, per_lib)

    meta = {
        "libraries_flagged": len(libs),
        "libraries_analyzed": sum(1 for m in per_lib if not m.get("error")),
        "libraries_failed": sum(1 for m in per_lib if m.get("error")),
        "per_library": per_lib,
        "truncated": any(m.get("truncated") for m in per_lib),
    }
    return _persist_doc(
        base, CAPA_ARTEFACT,
        engine="capa", apk_path=apk_path, findings=findings, meta=meta,
        license_note=CAPA_LICENSE_NOTE, cfg=c,
        tool_versions={"capa": _engine_version([binary, "--version"], cfg=c)},
    )


# ---------------------------------------------------------------------------
# Ghidra headless mapping layer: exported/import summary -> canonical findings
# ---------------------------------------------------------------------------

# Import symbol prefixes that indicate a capability worth surfacing.  Matching
# is anchored on the symbol name; every mapping is plugin-local (GHIDRA-*).
GHIDRA_IMPORT_MAP: tuple[dict[str, Any], ...] = (
    {
        "symbols": ("dlopen", "dlsym"),
        "rule_id": "GHIDRA-DYNAMIC-LOADER-IMPORT",
        "title": "Native library resolves code dynamically at runtime",
        "severity": "medium",
        "maswe": "MASWE-0049",
        "cwe": "CWE-693",
        "canonical_rule_id": None,
        "remediation": ("Declare all linked code statically; dlopen/dlsym hide behaviour from the "
                        "linker and from review tools."),
        "verify": "Confirm the import symbols in the artefact and list what is resolved at runtime.",
    },
    {
        "symbols": ("system", "popen", "execl", "execle", "execlp", "execv", "execvp"),
        "rule_id": "GHIDRA-COMMAND-EXEC-IMPORT",
        "title": "Native library imports process-execution functions",
        "severity": "high",
        "maswe": "MASWE-0050",
        "cwe": "CWE-78",
        "canonical_rule_id": None,
        "remediation": ("Remove native process-execution paths; no app library should spawn commands "
                        "from untrusted input."),
        "verify": "Confirm the import symbols in the artefact and trace which inputs can reach them.",
    },
    {
        "symbols": ("ssl_read", "ssl_write", "SSL_read", "SSL_write"),
        "rule_id": "GHIDRA-SSL-INTERCEPT-IMPORT",
        "title": "Native library imports raw SSL I/O functions",
        "severity": "medium",
        "maswe": "MASWE-0026",
        "cwe": "CWE-319",
        "canonical_rule_id": None,
        "remediation": ("Prefer the platform TLS stack; raw SSL I/O bypasses certificate validation "
                        "unless carefully implemented."),
        "verify": "Confirm the import symbols in the artefact and review how certificates are validated.",
    },
)

_GHIDRA_SCRIPT = "SecAuditExports.py"


def _ghidra_launcher(cfg: C.Config | dict | None = None) -> list[str] | None:
    """Resolve the headless analyzer: analyzeHeadless on PATH or under ghidra_home."""
    sec = _section(cfg, "ghidra")
    binary = str(sec.get("binary") or "").strip()
    home = str(sec.get("ghidra_home") or "").strip()
    found = shutil.which("analyzeHeadless")
    if found:
        return [found]
    candidates: list[str] = []
    if binary:
        resolved = _resolve_tool_path(binary)
        if resolved:
            candidates.append(resolved)
    if home:
        base_home = Path(home) if Path(home).is_absolute() else (C.ROOT / home)
        try:
            home_resolved = base_home.resolve()
        except OSError:
            home_resolved = base_home
        if not Path(home).is_absolute():
            root = C.ROOT.resolve()
            if home_resolved != root and root not in home_resolved.parents:
                return None  # relative home escaping the repository root
        for sub in ("support", "server"):
            cand = home_resolved / sub / "analyzeHeadless"
            if cand.is_file() and os.access(cand, os.X_OK):
                candidates.append(str(cand))
    for cand in candidates:
        if Path(cand).is_file():
            return [cand]
    return None


def _map_ghidra_summary(payload: dict[str, Any], library: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Map one library's exported/import summary JSON to raw findings + meta."""
    imports = payload.get("imports") if isinstance(payload.get("imports"), list) else []
    exports = payload.get("exports") if isinstance(payload.get("exports"), list) else []
    raw_names: list[str] = []
    for entry in imports:
        # Entries are normally {"name": ...} objects, but tolerate bare strings
        # or malformed items instead of crashing the whole stage.
        name = entry.get("name") if isinstance(entry, dict) else entry
        name = str(name or "").strip()
        if name:
            raw_names.append(name)
    names = sorted(set(raw_names))
    lib_loc = _clean_text(library.name, limit=160)
    findings: list[dict[str, Any]] = []
    for mapping in GHIDRA_IMPORT_MAP:
        hit = [n for n in names if n in mapping["symbols"]]
        if not hit:
            continue
        maswe = str(mapping["maswe"])
        findings.append({
            "rule_id": mapping["rule_id"],
            "canonical_rule_id": mapping.get("canonical_rule_id") or None,
            "title": mapping["title"],
            "severity": mapping["severity"],
            "masvs": _maswe_to_masvs(maswe),
            "cwe": mapping["cwe"],
            "confidence": "potential",
            "location": lib_loc,
            "evidence": _clean_text(
                f"Ghidra import table of {lib_loc} contains {', '.join(hit)}", limit=300,
            ),
            "snippet": _clean_text(", ".join(hit), limit=240),
            "impact": _clean_text(f"Import analysis of {lib_loc}: {mapping['title']}.", limit=240),
            "remediation": _clean_text(mapping["remediation"], limit=400),
            "verify": _clean_text(mapping["verify"], limit=400),
            "source": "ghidra",
            "occurrences": len(hit),
            "extra": {"library": lib_loc, "symbols": hit},
        })
    # Exported JNI surface corroborates the in-repo ELF stage's JNI-export rule.
    jni_exports = [e for e in exports if str(e).startswith("Java_")]
    if jni_exports:
        findings.append({
            "rule_id": "GHIDRA-JNI-EXPORTS",
            "canonical_rule_id": "NATIVE-JNI-EXPORT",
            "title": "Native library exports a JNI surface",
            "severity": "info",
            "masvs": "MASVS-PLATFORM-1",
            "cwe": "CWE-20",
            "confidence": "potential",
            "location": lib_loc,
            "evidence": _clean_text(
                f"Ghidra export table of {lib_loc} exposes {len(jni_exports)} JNI symbol(s)",
                limit=300,
            ),
            "snippet": _clean_text(", ".join(jni_exports[:8]), limit=240),
            "impact": _clean_text(
                f"{lib_loc} exposes native methods callable from Java; validate every "
                "entry point's arguments.", limit=240,
            ),
            "remediation": ("Validate all arguments of exported JNI functions; avoid exposing "
                            "capabilities broader than the Java layer needs."),
            "verify": ("Confirm the exported symbols in the artefact and that the in-repo ELF stage's "
                       "NATIVE-JNI-EXPORT finding covers the same library."),
            "source": "ghidra",
            "occurrences": len(jni_exports),
            "extra": {"library": lib_loc, "jni_symbols": jni_exports[:16]},
        })
    meta = {
        "library": library.name,
        "imports_seen": len(names),
        "exports_seen": len(exports),
        "truncated": False,
    }
    return findings, meta


def scan_ghidra(
    apk: Path | str,
    *,
    cfg: C.Config | dict | None = None,
    workdir: Path | str | None = None,
) -> dict[str, Any]:
    """Run Ghidra headless over the flagged native libraries and persist findings.ghidra.json."""
    c = C.as_config(cfg)
    if not is_enabled_for(c, "ghidra"):
        raise DeepNativeStageError(
            "disabled by config (analyzers.ghidra.enabled=false)",
            outcome="unavailable",
        )
    if not analyst_mode_for(c, "ghidra"):
        raise DeepNativeError("analyst mode not enabled (analyzers.ghidra.analyst_mode=false)")
    if not experimental_gate_ok():
        raise DeepNativeStageError(
            f"experimental gate not set (export {EXPERIMENTAL_ENV}=1 to opt in)",
            outcome="unavailable",
        )

    apk_path = Path(apk).resolve()
    if not apk_path.is_file():
        raise DeepNativeStageError(f"target APK not found: {apk}", outcome="unavailable")
    launcher = _ghidra_launcher(c)
    if launcher is None:
        raise DeepNativeStageError(
            "ghidra analyzeHeadless not found (set analyzers.ghidra.binary or .ghidra_home, or PATH)",
            outcome="unavailable",
        )
    script_dir = C.ROOT / "audit" / "plugins" / "ghidra" / "scripts"
    if not (script_dir / _GHIDRA_SCRIPT).is_file():
        raise DeepNativeStageError(
            f"ghidra post-script missing: {script_dir / _GHIDRA_SCRIPT}",
            outcome="error",
        )

    base = (Path(workdir) if workdir is not None else C.workdir_for(apk_path, cfg=c)).resolve()
    base.mkdir(parents=True, exist_ok=True)
    _ensure_current_static_input(base, cfg=c, apk=apk_path)

    libs = flagged_libraries(
        base,
        max_libraries=_int_opt(c, "ghidra", "max_libraries", DEFAULT_MAX_LIBRARIES),
    )
    if not libs:
        raise DeepNativeStageError(
            "no native libraries found under workdir; run static stage first",
            outcome="unavailable",
        )

    timeout = _library_timeout(c, "ghidra")
    max_bytes = _int_opt(c, "ghidra", "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)
    max_findings = _int_opt(c, "ghidra", "max_findings", DEFAULT_MAX_FINDINGS)
    findings: list[dict[str, Any]] = []
    per_lib: list[dict[str, Any]] = []
    # Per-library timeout (each flagged library under 10 minutes by default);
    # the plugin host's overall timeout still bounds the whole run.
    for lib in libs:
        lib_meta: dict[str, Any] = {"library": _clean_text(lib.name, limit=160)}
        try:
            with tempfile.TemporaryDirectory(prefix="secaudit-ghidra-") as tmp_dir:
                project_dir = Path(tmp_dir) / "project"
                project_dir.mkdir(parents=True, exist_ok=True)
                out_file = Path(tmp_dir) / "summary.json"
                cmd = [
                    *launcher,
                    str(project_dir), "SecAuditDeepNative",
                    "-import", str(lib),
                    "-scriptPath", str(script_dir),
                    "-postScript", _GHIDRA_SCRIPT, str(out_file),
                    "-deleteProject",
                ]
                _run_tool(cmd, cfg=c, timeout=timeout, max_bytes=max_bytes)
                raw = _read_tool_output_file(out_file, tool="ghidra", max_bytes=max_bytes)
            if not raw.strip():
                raise ValueError("ghidra post-script produced no output for this library")
            payload = json.loads(raw)
            lib_findings, parsed_meta = _map_ghidra_summary(payload, lib)
        except C.StageUnavailable as exc:
            # One failing library must not deny results for the rest.
            lib_meta["error"] = _clean_text(str(exc), limit=200)
            if getattr(exc, "outcome", "") == "timeout" or "timed out" in str(exc).lower():
                lib_meta["timed_out"] = True
            per_lib.append(lib_meta)
            continue
        except ValueError as exc:
            lib_meta["error"] = _clean_text(f"invalid ghidra output: {exc}", limit=200)
            per_lib.append(lib_meta)
            continue
        lib_meta.update(parsed_meta)
        findings.extend(lib_findings)
        per_lib.append(lib_meta)
        if len(findings) >= max_findings:
            findings = findings[:max_findings]
            per_lib[-1]["truncated"] = True
            break

    if not any(m and not m.get("error") for m in per_lib):
        _raise_all_libs_failed("ghidra", libs, per_lib)

    meta = {
        "libraries_flagged": len(libs),
        "libraries_analyzed": sum(1 for m in per_lib if not m.get("error")),
        "libraries_failed": sum(1 for m in per_lib if m.get("error")),
        "per_library": per_lib,
        "truncated": any(m.get("truncated") for m in per_lib),
    }
    return _persist_doc(
        base, GHIDRA_ARTEFACT,
        engine="ghidra", apk_path=apk_path, findings=findings, meta=meta,
        license_note=GHIDRA_LICENSE_NOTE, cfg=c,
        tool_versions={"ghidra": _ghidra_home_version(launcher)},
    )
