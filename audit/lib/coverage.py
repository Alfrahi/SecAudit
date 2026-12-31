"""Stage coverage: which engines actually produced result files for an app.

`report` renders whatever result JSON exists under ``work/<package>/``, so a
report produced after `static` alone used to read exactly like a full
assessment - the methodology prose listed every stage regardless of what ran.
This module derives a per-app *stage table* from the result files themselves
(the apktool/jadx trees are intermediates, but `clean` deliberately keeps
every JSON), so the reader - and a pipeline gating on `report --fail-on` -
can see which stages ran and how fresh their results are.

Pure data + pure functions: no subprocess, no device, no config side effects.
The output is prose only; it is never fed to scoring, the severity table or
the MASVS coverage table.

Layout: the dynamic driver's metrics (parsing ``dynamic/findings.json`` into
the ``dynamic_coverage`` detail dict and rendering its summary/section) live
in ``coverage_dynamic.py`` as a one-way leaf — this module imports them and
re-exports the render entry points so every ``COV.*`` call site keeps
resolving, but the stage table itself never grows artefact-parsing concerns.
The assessment profiles stay here deliberately: they are policy over the
stage table's own data (which stages exist, which artefacts prove them), not
a separate concern.
"""
from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

from . import artifact_health as AH
from . import assessment_context as AC
from . import common as C
from .coverage_dynamic import (
    _clean_reason,
    dynamic_coverage_details,
    dynamic_coverage_summary as dynamic_coverage_summary,
    render_dynamic_coverage_section as render_dynamic_coverage_section,
)

# Result artefact per core stage, relative to work/<package>/.  Every path
# listed is a JSON file that clean.py preserves (see its module docstring), so
# a stage that ran keeps reporting its coverage after `clean` reclaimed the
# apktool/jadx trees.  Optional external plugins (such as `findings.apkid.json`)
# are intentionally excluded from core STAGES so missing optional binaries do
# not alter the 6-stage coverage table or stage gate; control-level coverage in
# `coverage_engine.py` evaluates plugin status separately.
STAGE_ARTEFACTS = {
    "inventory": "inventory.json",
    "static": "static.json",
    "sca": "sca.json",
    "mobsf": "mobsf.json",
    "dynamic": "dynamic/findings.json",
    "zap": "dynamic/zap/zap_passive.json",
}

# Stable stage order for tables.  A dict literal is ordered, but being
# explicit keeps the rendered column order independent of the dict above.
STAGES = tuple(STAGE_ARTEFACTS)

# List key each artefact counts its items from.  ZAP exports ZAP-style
# "alerts" (report.load_findings reads the same key) so it needs an override.
COUNTS_KEY = {"zap": "alerts"}

# Stages whose artefact carries no findings list at all (inventory.json holds
# metadata only), so they count 0 instead of guessing a key.
NO_COUNTS = {"inventory"}

# Human-readable description of the surfaces each stage speaks for.  Pure
# data, mirroring the rules-module pattern.
STAGE_COVERS = {
    "inventory": "signer certificate + manifest metadata",
    "static": "code, manifest, resource and native .so rules",
    "sca": "bundled library CVEs",
    "mobsf": "second static engine cross-check",
    "dynamic": "runtime crypto/storage/network/TLS/WebView/IPC/logs/device privacy (IDs, SMS, location)",
    "zap": "passive proxy traffic alerts",
}

IOS_STAGE_COVERS = {
    "inventory": "Info.plist, provisioning entitlements + Mach-O metadata",
    "static": "Info.plist, entitlements, Mach-O hardening/imports + iOS cross-platform assets",
    "sca": "OWASP dependency-check (Android JAR/DEX; iOS uses SBOM frameworks/CocoaPods/SPM)",
    "mobsf": "second static engine cross-check (.ipa)",
    "dynamic": "runtime Keychain, NSURLSession/CFNetwork, SecTrust/SSL, LocalAuthentication, WKWebView, pasteboard/NSLog",
    "zap": "passive proxy traffic alerts",
}

# Platforms each stage applies to.  Mirrors the pipeline registry's platform
# declarations (``lib.pipeline.CORE_STAGES`` plus the plugin manifests: a
# plugin manifest that declares no platforms is Android-only by the same safe
# default the plugin host uses); a consistency test pins the two sources
# together, so a new stage must update both.  A required stage whose platform
# set excludes the target's platform is *not applicable* for that target — it
# is dropped from the gate's required set instead of failing it.
STAGE_PLATFORMS: dict[str, frozenset[str]] = {
    "inventory": frozenset({"android", "ios"}),
    "static": frozenset({"android", "ios"}),
    "sca": frozenset({"android"}),
    "apkid": frozenset({"android"}),
    "sbom": frozenset({"android", "ios"}),
    "mobsf": frozenset({"android", "ios"}),
    "dynamic": frozenset({"android", "ios"}),
    "zap": frozenset({"android", "ios"}),
    # Optional analyzers: only the three the iOS pipeline runs declare both
    # platforms in their manifests; every other plugin keeps the host's
    # Android-only default.
    "osv_scanner": frozenset({"android", "ios"}),
    "syft": frozenset({"android", "ios"}),
    "mitmproxy": frozenset({"android", "ios"}),
    "rizin": frozenset({"android"}),
    "exodus": frozenset({"android"}),
    "r2frida": frozenset({"android"}),
    "semgrep": frozenset({"android"}),
    "flowdroid": frozenset({"android"}),
    "capa": frozenset({"android"}),
    "ghidra": frozenset({"android"}),
    "androguard": frozenset({"android"}),
    "objection": frozenset({"android"}),
}

def _findings_count(stage: str, path: Path) -> int:
    """Number of items a result file reports for its stage."""
    if stage in NO_COUNTS:
        return 0
    key = COUNTS_KEY.get(stage, "findings")
    data = C.read_json(path)
    if not isinstance(data, dict):
        return 0
    items = data.get(key)
    return len(items) if isinstance(items, (list, tuple)) else 0


def _stage_list_key(stage: str) -> str | None:
    """The artefact list key a stage's items are counted from (None = no list)."""
    if stage in NO_COUNTS:
        return None
    return COUNTS_KEY.get(stage, "findings")


# Legacy engine documents record their target hash under engine-specific keys
# (the same records the SBOM stage reuses); every identity-aware artefact
# carries the additive ``assessment`` block instead.
_ENGINE_SHA_FIELDS: dict[str, tuple[str, ...]] = {
    "static": ("hash",),
    "sca": ("apk_sha256",),
    "mobsf": ("apk_sha256", "hash"),
}


def _stage_identity_verdict(
    stage: str, data: Any, cur: "AC.TargetIdentity",
) -> tuple[str, str]:
    """Identity verdict for one stage artefact ("" when not verifiable here).

    Mirrors the report loader's per-source rules: the inventory stage is the
    identity anchor itself and is never self-compared, a ZAP artefact compares
    its ``capture.target`` block (missing block or missing target hash degrades
    to ``legacy`` so identity-aware work directories quarantine it), and every
    other stage compares its recorded hash — the additive ``assessment`` block,
    or the engine's own canonical target-hash field.
    """
    if stage == "inventory":
        return "", ""
    if not isinstance(data, dict):
        return AC.LEGACY, "artefact records no target identity"
    if stage == "zap":
        cap = data.get("capture")
        if not isinstance(cap, dict):
            return AC.LEGACY, "artefact records no capture identity"
        return AC.compare_target(cap.get("target"), cur)
    target = AC.doc_target_identity(data, *_ENGINE_SHA_FIELDS.get(stage, ()))
    if target is not None and stage == "static" and not target.get("package"):
        target = {**target, "package": str(data.get("package") or "")}
    return AC.compare_target(target, cur)


def _zap_supersession_dynamic_document(
    base: Path,
    cur: AC.TargetIdentity,
    *,
    cfg: C.Config | dict | None = None,
) -> dict[str, Any] | None:
    """The dynamic findings document a ZAP capture gate may consult, or None.

    Mirrors the report loader's pairing rule: only a readable, current-target
    ``dynamic/findings.json`` may supersede a ZAP capture.  A quarantined or
    identity-mismatched document is not evidence about this target's runs, so
    it must not quarantine this target's capture either; a missing or
    unreadable document contributes nothing (the status-marker path of the
    shared supersession helper still applies).
    """
    if not (base / "dynamic" / "findings.json").is_file():
        return None
    health, data = AH.read_artefact(base, "dynamic/findings.json", list_key="findings")
    if health["status"] not in (AH.STATUS_OK, AH.STATUS_VALID_EMPTY):
        return None
    if not isinstance(data, dict):
        return None
    verdict, _vreason = AC.compare_target(AC.doc_target_identity(data), cur)
    if AC.quarantine_verdict(verdict, identity_recorded=cur.identity_recorded, cfg=cfg):
        return None
    return data


def _artefact_interrupted_reason(stage: str, data: Any) -> str:
    """Self-declared deadline-interruption reason inside a parsed stage artefact.

    Deadline-partial artefacts carry a valid target identity so downstream
    inventory/diff consumers can attribute them to the current build.  Inspect
    the artefact itself — not only ``<stage>.status.json`` — so a missing or
    older status marker can never turn a timed-out target into a clean
    zero-finding stage.
    """
    if not isinstance(data, dict):
        return ""
    raw_int = data.get("interrupted")
    if isinstance(raw_int, str) and raw_int.strip():
        detail = str(data.get("reason") or "").strip()
        if detail and detail not in raw_int:
            return f"{raw_int.strip()}: {detail}"
        return raw_int.strip()
    if raw_int is True:
        detail = str(data.get("reason") or "").strip()
        return f"stage interrupted: {detail}" if detail else "stage interrupted"
    cov = data.get("coverage")
    if isinstance(cov, dict):
        cov_int = cov.get("interrupted")
        if isinstance(cov_int, str) and cov_int.strip():
            return cov_int.strip()
        if cov_int is True:
            return "stage interrupted"
    if stage == "sca":
        db_state = str(data.get("db_state") or "").strip()
        if db_state.lower().startswith("stage deadline exceeded"):
            return db_state
    return ""


def stage_status(
    base: Path,
    stale_after_days: int = 30,
    *,
    cfg: C.Config | dict | None = None,
) -> dict:
    """Per-stage run/freshness status for one app's work directory.

    ``stale_after_days`` marks a result that ran but is old enough that it
    may no longer describe the APK (rebuilt app, expired engagement); it
    never changes the exit status, only what the report says.

    Markers with ``error``, ``timeout``, ``unavailable``, or ``not_run``
    status override a missing or older artefact by setting ``ran=False`` and
    pointing ``file`` at the status marker; ``partial`` keeps ``ran=True``.

    An artefact that exists but cannot be trusted (truncated, corrupt, wrong
    shape, symlinked, oversized) is downgraded to ``status=error`` with
    ``ran=False`` and the strict reader's capped reason, so unusable evidence
    cannot pass for a clean zero-finding stage.  The full strict-read record
    is kept on the entry's additive ``health`` key.

    An artefact whose recorded target identity names another build of this
    package (or a legacy identity-less artefact on an identity-aware work
    directory, without the operator's trust override) is downgraded the same
    way: it describes a different assessment, not current coverage.
    """
    base = Path(base)
    now = time.time()
    out: dict[str, dict] = {}
    cur_identity: AC.TargetIdentity | None = None
    for stage in STAGES:
        marker = base / f"{stage}.status.json"
        # A symlinked marker is never followed: its recorded status would be
        # borrowed from wherever the link points, so the stage earns no
        # credit from it (the artefact itself is strict-read below).
        marker_symlink = marker.is_symlink()
        marker_data = (
            C.read_json(marker) if marker.exists() and not marker_symlink else None
        )

        path = base / STAGE_ARTEFACTS[stage]
        ran = path.exists() and not marker_symlink
        status_val = "ok" if ran else "not_run"
        reason = None
        if marker_symlink:
            status_val = "error"
            reason = "symlinked status marker refused"

        if marker_data and isinstance(marker_data, dict):
            m_status = marker_data.get("status")
            if m_status in ("not_run", "partial"):
                if not ran or marker.stat().st_mtime >= path.stat().st_mtime:
                    ran = False if m_status == "not_run" else ran
                    status_val = m_status
                    reason = marker_data.get("reason")
            elif m_status in ("error", "timeout", "unavailable"):
                if not ran or marker.stat().st_mtime >= path.stat().st_mtime:
                    ran = False
                    status_val = m_status
                    reason = marker_data.get("reason")
            elif m_status == "ok":
                status_val = "ok" if ran else "not_run"

        entry: dict[str, Any] = {
            "stage": stage,
            "file": str(path) if ran else (str(marker) if marker.exists() else None),
            "status": status_val,
            "reason": reason,
            "ran": ran,
            "age_days": None,
            "stale": False,
            "findings": 0,
            "covers": STAGE_COVERS.get(stage, ""),
        }
        if entry["ran"]:
            health, data = AH.read_artefact(
                base, STAGE_ARTEFACTS[stage], list_key=_stage_list_key(stage)
            )
            entry["health"] = health
            if health["status"] in AH.UNUSABLE_STATUSES:
                entry["ran"] = False
                entry["status"] = "error"
                entry["reason"] = health.get("reason") or health["status"]
                entry["findings"] = 0
            else:
                if cur_identity is None:
                    cur_identity = AC.current_target(base, cfg=cfg)
                verdict = ""
                if cur_identity.known:
                    verdict, vreason = _stage_identity_verdict(stage, data, cur_identity)
                    if verdict:
                        note: dict[str, Any] = {"verdict": verdict}
                        if vreason:
                            note["reason"] = _clean_reason(vreason)
                        health["identity"] = note
                        if AC.quarantine_verdict(
                            verdict,
                            identity_recorded=cur_identity.identity_recorded,
                            cfg=cfg,
                        ):
                            entry["ran"] = False
                            entry["status"] = "error"
                            entry["reason"] = _clean_reason(
                                vreason or f"evidence is {verdict} for this target"
                            )
                            entry["findings"] = 0
                            out[stage] = entry
                            continue
                if stage == "zap":
                    # The report loader quarantines a run-superseded capture
                    # (a newer failing status marker, or a newer different-run
                    # dynamic findings document); the stage table must agree
                    # or it would credit a capture the loader dropped.  Same
                    # shared helper, same dynamic-document pairing rule.
                    from . import report_load as RL  # lazy: keep the loader out of the import graph

                    superseded = RL.zap_capture_superseded_reason(
                        base,
                        data if isinstance(data, dict) else {},
                        _zap_supersession_dynamic_document(base, cur_identity, cfg=cfg),
                    )
                    if superseded:
                        entry["ran"] = False
                        entry["status"] = "error"
                        entry["reason"] = _clean_reason(superseded)
                        entry["findings"] = 0
                        out[stage] = entry
                        continue
                try:
                    entry["age_days"] = round(max(0.0, now - path.stat().st_mtime) / 86400.0, 1)
                except OSError:
                    entry["age_days"] = None
                entry["stale"] = entry["age_days"] is not None and entry["age_days"] > stale_after_days
                declared = health.get("declared")
                if stage in NO_COUNTS or not isinstance(declared, int):
                    entry["findings"] = _findings_count(stage, path)
                else:
                    entry["findings"] = declared
                if isinstance(data, dict):
                    int_reason = _artefact_interrupted_reason(stage, data)
                    if int_reason:
                        entry["interrupted"] = True
                        if entry["status"] == "ok":
                            entry["status"] = "partial"
                        existing = str(entry.get("reason") or "").strip()
                        if int_reason not in existing:
                            entry["reason"] = _clean_reason(
                                f"{existing}; {int_reason}" if existing else int_reason
                            )
                if stage == "dynamic":
                    dyn_cov = dynamic_coverage_details(path)
                    if dyn_cov is not None:
                        entry["dynamic_coverage"] = dyn_cov
                elif stage == "sca" and isinstance(data, dict):
                    from .sca import osv_db_partial_state  # lazy: keep stage modules out of import graph

                    osv_health = data.get("osv_db_health")
                    osv_partial = osv_db_partial_state(str(data.get("db_state") or ""))
                    if isinstance(osv_health, dict):
                        entry["osv_db_health"] = osv_health
                    osv_bad = (
                        isinstance(osv_health, dict)
                        and str(osv_health.get("status") or "").strip().lower()
                        in ("truncated", "invalid")
                    )
                    if osv_bad or osv_partial:
                        if entry["status"] == "ok":
                            entry["status"] = "partial"
                        note_txt = osv_partial or (
                            f"osv db {osv_health.get('status')}"
                            if isinstance(osv_health, dict)
                            else "osv db partial"
                        )
                        existing = str(entry.get("reason") or "").strip()
                        if note_txt not in existing:
                            entry["reason"] = _clean_reason(
                                f"{existing}; {note_txt}" if existing else note_txt
                            )
        out[stage] = entry
    return out


def missing_stages(status: dict, with_reasons: bool = False) -> list[str]:
    """Stages whose result artefact is absent or unusable (never ran / cleaned
    away / corrupt, truncated, symlinked or otherwise rejected by the strict
    artefact reader)."""
    out = []
    for s in status.values():
        if not s.get("ran") or s.get("interrupted"):
            if with_reasons and s.get("reason"):
                out.append(f"{s['stage']} ({_clean_reason(s['reason'])})")
            else:
                out.append(s["stage"])
    return out


def stale_stages(status: dict) -> list[str]:
    """Stages that ran but whose results are older than the staleness window."""
    return [s["stage"] for s in status.values() if s.get("stale")]


def ran_count(status: dict) -> int:
    return sum(1 for s in status.values() if s.get("ran"))


def _age_label(entry: dict) -> str:
    if not entry.get("ran") or entry.get("age_days") is None:
        return "—"
    days = entry["age_days"]
    return "today" if days == 0 else f"{days:g}d"


def _result_label(entry: dict) -> str:
    if not entry.get("ran"):
        status = entry.get("status")
        reason = _clean_reason(entry.get("reason")) if entry.get("reason") else ""
        if status in ("error", "timeout", "unavailable"):
            if reason:
                return f"{status} ({reason})"
            return f"**{status}**"
        if reason:
            return f"not run ({reason})"
        return "**not run**"
    if entry.get("status") == "partial":
        if entry.get("reason"):
            return f"partial ({_clean_reason(entry['reason'])})"
        return "partial"
    if entry.get("stale"):
        return f"stale ({_age_label(entry)})"
    return "ran"


def coverage_table(status: dict, *, platform: str = "") -> str:
    """Markdown table of stage coverage, ready to drop into a report."""
    is_ios = str(platform or "").strip().lower() == "ios"
    # "Raw items", not "Findings": the count is the raw artefact list length
    # (ZAP's `alerts`, pre cross-engine dedupe, pre §1 partitioning), so it
    # must not read as the report's deduped primary-defect population.
    rows = ["| Stage | Result | Age | Raw items | Covers |",
            "|---|---|---|---|---|"]
    for stage in STAGES:
        entry = status.get(stage) or {}
        covers_val = IOS_STAGE_COVERS.get(stage, "") if is_ios else entry.get("covers", "")
        if not covers_val:
            covers_val = entry.get("covers", "")
        if stage == "dynamic" and entry.get("dynamic_coverage"):
            dyn_sum = dynamic_coverage_summary(entry["dynamic_coverage"])
            if dyn_sum:
                covers_val = f"{covers_val} ({_clean_reason(dyn_sum)})"
        rows.append(
            f"| {stage} | {_result_label(entry)} | {_age_label(entry)} "
            f"| {entry.get('findings', 0)} | {covers_val} |"
        )
    return "\n".join(rows)


def inline_summary(status: dict) -> str:
    """One-line "<n>/<total>" summary for cross-app tables."""
    ran = ran_count(status)
    text = f"{ran}/{len(STAGES)}"
    not_run_names: list[str] = []
    failed_labels: list[str] = []
    for s in status.values():
        if s.get("ran"):
            continue
        st = s.get("status")
        if st in ("error", "timeout", "unavailable"):
            failed_labels.append(f"{s['stage']} ({st})")
        else:
            not_run_names.append(s["stage"])
    parts: list[str] = []
    if not_run_names:
        parts.append(f"{', '.join(not_run_names)} not run")
    parts.extend(failed_labels)
    if parts:
        text += f" ({', '.join(parts)})"
    return text


_OPTIONAL_PLUGIN_ARTEFACTS: tuple[tuple[str, str], ...] = (
    ("apkid", "findings.apkid.json"),
    ("osv_scanner", "findings.osv_scanner.json"),
    ("rizin", "findings.rizin.json"),
    ("exodus", "findings.exodus.json"),
    ("syft", "findings.syft.json"),
    ("r2frida", "findings.r2frida.json"),
    ("semgrep", "findings.semgrep.json"),
    ("flowdroid", "findings.flowdroid.json"),
    ("capa", "findings.capa.json"),
    ("ghidra", "findings.ghidra.json"),
    ("androguard", "findings.androguard.json"),
    ("mitmproxy", "findings.mitmproxy.json"),
    ("objection", "findings.objection.json"),
)

# Optional-analyzer stage name -> its result artefact (relative to the work
# directory).  Plugin stages are not core stages, so the stage table does not
# track them; a profile may still require one (the mitmproxy alternative to
# the ZAP proxy), and the gate resolves its state from this map.
PLUGIN_STAGE_ARTEFACTS: dict[str, str] = dict(_OPTIONAL_PLUGIN_ARTEFACTS)

# Pipeline stages that sit outside the six-stage coverage table but carry a
# result JSON and a status marker of their own.  A profile may require one
# (the SBOM export), and the gate resolves its state like a plugin stage's:
# marker status plus a strict read of the artefact.
EXTRA_CORE_STAGE_ARTEFACTS: dict[str, str] = {
    "sbom": "sbom.cdx.json",
}


def known_stage_names() -> set[str]:
    """Every stage name a coverage profile may require."""
    return {
        *STAGE_ARTEFACTS,
        *EXTRA_CORE_STAGE_ARTEFACTS,
        *PLUGIN_STAGE_ARTEFACTS,
    }


# Assessment profiles: which stages an assessment *requires* so a pipeline can
# gate on intentionally required evidence instead of the fixed six-stage list.
# Built-in profiles are data here; operators may override or add profiles under
# ``config.json: coverage_profiles`` (mirrored in ``default_config()``, so the
# config drift gate covers them).  Semantics:
#
# - ``required`` stages must have run, with a fresh usable result, or the
#   stage gate fails (exit 4) — for every gate mode when the stage is stale;
# - a required stage whose platform set (``STAGE_PLATFORMS``) excludes the
#   target's platform is *not applicable* and is dropped from the required set
#   instead of failing it (an Android-only dependency scan never gates an iOS
#   target);
# - every stage outside the required set is an intentional skip for that
#   assessment: absent evidence there is disclosed in the report as before but
#   never fails the stage gate.
BUILTIN_PROFILES: dict[str, dict[str, Any]] = {
    "android_static": {
        "description": (
            "Android offline static assessment (no device, no external "
            "services); the dependency scan is declared optional"
        ),
        "required": ["inventory", "static", "sbom"],
        "optional": ["sca"],
    },
    "ios_static": {
        "description": (
            "iOS static assessment (Info.plist, entitlements, Mach-O, "
            "cross-platform assets); the Android-only dependency stage and "
            "the runtime/proxy stages are intentionally out of scope"
        ),
        "required": ["inventory", "static", "sbom"],
    },
    "full_local": {
        "description": (
            "Full local assessment: every static stage plus the MobSF "
            "cross-check, the dependency scan, the device runtime and the "
            "passive proxy (ZAP)"
        ),
        "required": ["inventory", "static", "sca", "sbom", "mobsf", "dynamic", "zap"],
    },
    "mitmproxy_dynamic": {
        "description": (
            "Device runtime assessment whose traffic capture is the offline "
            "mitmproxy observer instead of the ZAP proxy"
        ),
        "required": ["inventory", "static", "sbom", "dynamic", "mitmproxy"],
    },
}

_PROFILE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def known_profile_names(cfg: C.Config | dict | None = None) -> list[str]:
    """All selectable profile names (built-ins plus config-defined ones)."""
    return sorted({*BUILTIN_PROFILES, *config_profiles(cfg)})


def config_profiles(cfg: C.Config | dict | None = None) -> dict[str, dict[str, Any]]:
    """Operator-defined profiles from ``config.json: coverage_profiles``.

    Malformed entries are skipped with a warning: a broken profile definition
    must not take down the report stage that merely wants to look one up.
    """
    out: dict[str, dict[str, Any]] = {}
    section = C.as_config(cfg).get("coverage_profiles")
    if not isinstance(section, dict):
        return out
    for name, spec in section.items():
        sname = str(name).strip()
        if not _PROFILE_NAME_RE.match(sname) or not isinstance(spec, dict):
            C.warn(f"coverage_profiles entry '{name}' is not a valid profile definition; ignoring it")
            continue
        required = spec.get("required")
        if not isinstance(required, list) or not required \
                or not all(isinstance(s, str) and s.strip() for s in required):
            C.warn(f"coverage_profiles profile '{sname}' needs a non-empty 'required' stage list; ignoring it")
            continue
        cleaned = dict(spec)
        cleaned["required"] = [str(s).strip() for s in required if isinstance(s, str) and s.strip()]
        optional = spec.get("optional")
        if isinstance(optional, list):
            cleaned["optional"] = [str(s).strip() for s in optional if isinstance(s, str) and s.strip()]
        out[sname] = cleaned
    return out


def resolve_profile(name: str | None, cfg: C.Config | dict | None = None) -> dict[str, Any] | None:
    """Resolve a profile name to a normalized profile record (``None`` = off).

    A config-defined profile wins over a built-in of the same name, so an
    operator can narrow a built-in without touching code.  An unknown name
    raises ``ValueError`` — a typo must fail loudly instead of silently
    downgrading the gate to the fixed behaviour.
    """
    wanted = str(name or "").strip()
    if not wanted:
        return None
    cfgp = config_profiles(cfg)
    if wanted in cfgp:
        source = "config"
        spec = cfgp[wanted]
    elif wanted in BUILTIN_PROFILES:
        source = "builtin"
        spec = dict(BUILTIN_PROFILES[wanted])
    else:
        raise ValueError(
            f"unknown coverage profile: '{wanted}' (expected one of {', '.join(known_profile_names(cfg))})"
        )
    # Stage names are normalized to the lowercase form every stage table and
    # gate key uses, so a mixed-case config entry cannot validate cleanly and
    # then mismatch the document's stage keys.
    required = [str(s).strip().lower() for s in (spec.get("required") or []) if str(s).strip()]
    if not required:
        raise ValueError(f"coverage profile '{wanted}' declares no required stages")
    known = known_stage_names()
    unknown = [s for s in required if s not in known]
    if unknown:
        raise ValueError(
            f"coverage profile '{wanted}' requires unknown stage(s): {', '.join(unknown)} "
            f"(expected one of {', '.join(sorted(known))})"
        )
    profile: dict[str, Any] = {
        "name": wanted,
        "source": source,
        "description": str(spec.get("description") or "").strip(),
        "required": required,
    }
    optional = [str(s).strip().lower() for s in (spec.get("optional") or []) if str(s).strip()]
    if optional:
        profile["optional"] = optional
    return profile


def stage_applicable_to(stage: str, platform: str | None) -> bool:
    """True when ``stage`` applies to ``platform`` (unknown stage: both)."""
    plats = STAGE_PLATFORMS.get(str(stage or "").strip().lower())
    if plats is None:
        return True
    if not platform:
        return True
    return str(platform).strip().lower() in plats


def required_stages_for(
    profile: dict[str, Any] | None,
    platform: str | None,
) -> list[str]:
    """The profile's required stages, minus the ones not applicable to ``platform``.

    ``profile=None`` (profiles off) returns ``[]``: callers treat that as "no
    selection", never as "nothing required".
    """
    if not profile:
        return []
    return [
        s for s in profile.get("required") or []
        if stage_applicable_to(s, platform)
    ]


def _required_artefact(stage: str) -> str | None:
    """The work-dir relative artefact a stage's gate verdict keys on."""
    stage = str(stage or "").strip().lower()
    if stage in STAGE_ARTEFACTS:
        return STAGE_ARTEFACTS[stage]
    if stage in EXTRA_CORE_STAGE_ARTEFACTS:
        return EXTRA_CORE_STAGE_ARTEFACTS[stage]
    return PLUGIN_STAGE_ARTEFACTS.get(stage)


def required_stage_outcomes(
    base: Path,
    stages: list[str],
    *,
    stale_after_days: int = 30,
    cfg: C.Config | dict | None = None,
) -> dict[str, dict[str, Any]]:
    """Run/freshness verdicts for the required stages of one app.

    Covers core stages (via :func:`stage_status`), the extra core stages
    outside the six-stage table (SBOM), and optional-analyzer stages (marker
    status + strict artefact read), so a profile can require e.g. the SBOM
    export or the mitmproxy observer exactly like a core stage.  A stage name
    that no stage table knows raises ``KeyError`` — a required stage that
    resolves to nothing must fail loudly, never read as satisfied.  The verdict
    vocabulary matches the stage table's: ``ran`` False for missing/failed/
    unusable evidence, ``stale`` for results older than the staleness window.
    """
    base = Path(base)
    stages = [str(s).strip().lower() for s in (stages or []) if str(s).strip()]
    unknown = [s for s in stages if s not in known_stage_names()]
    if unknown:
        raise KeyError(f"unknown required stage(s): {', '.join(unknown)}")
    if not stages:
        return {}
    now = time.time()
    out: dict[str, dict[str, Any]] = {}
    core_stages = [s for s in stages if s in STAGE_ARTEFACTS]
    if core_stages:
        core = stage_status(base, stale_after_days=stale_after_days, cfg=cfg)
        for s in core_stages:
            entry = core.get(s) or {}
            out[s] = {
                "stage": s,
                "ran": bool(entry.get("ran")),
                "stale": bool(entry.get("stale")),
                "status": str(entry.get("status") or "not_run"),
                "reason": entry.get("reason"),
                "artefact": STAGE_ARTEFACTS[s],
                **({"interrupted": True} if entry.get("interrupted") else {}),
            }

    def _sbom_recorded_sha(data: Any) -> str:
        """App SHA-256 the CycloneDX document itself records ("" when absent).

        The SBOM writer stamps the audited application's digest on the
        ``metadata.component`` hashes; anything malformed along that walk
        (non-object levels, non-list hashes, a non-digest content) records no
        identity, so the comparison degrades to the legacy verdict instead
        of trusting a partially-shaped document.
        """
        if not isinstance(data, dict):
            return ""
        metadata = data.get("metadata")
        if not isinstance(metadata, dict):
            return ""
        component = metadata.get("component")
        if not isinstance(component, dict):
            return ""
        hashes = component.get("hashes")
        if not isinstance(hashes, list):
            return ""
        for entry in hashes:
            if isinstance(entry, dict) and str(entry.get("alg") or "").strip().upper() == "SHA-256":
                return AC._sha256_hex(entry.get("content"))
        return ""

    def _marker_state(stage: str, artefact: str) -> dict[str, Any]:
        path = base / artefact
        marker = base / f"{stage}.status.json"
        # A symlinked marker is refused outright: following it would let a
        # link planted in the work dir borrow another run's recorded status
        # (or crash the reader on a non-object document).  The artefact
        # itself gets the same refusal through the strict reader below,
        # which also walks intermediate directories; the marker is read
        # permissively, so its final component is checked here.
        marker_refused = marker.is_symlink()
        marker_data: Any = None
        marker_invalid = False
        if marker_refused:
            marker_invalid = True
        elif marker.exists():
            marker_data = C.read_json(marker)
            if not isinstance(marker_data, dict):
                # Present but unreadable or not a JSON object (e.g. a list):
                # never credit the stage on a marker whose recorded status
                # cannot be read as the object the writer emits.
                marker_invalid = True
                marker_data = None
        m_status = str((marker_data or {}).get("status") or "").strip().lower()
        m_reason = (marker_data or {}).get("reason")
        int_reason = ""
        ran = path.exists() and not marker_invalid
        status_val = "ok" if ran else "not_run"
        reason = None
        if marker_invalid:
            status_val = "error"
            reason = (
                "symlinked status marker refused"
                if marker_refused
                else "status marker is not a readable JSON object"
            )
        # Any recorded non-success marker status (error, timeout, unavailable,
        # not_run, denied_network, ...) overrides a missing or older artefact
        # — the same freshness rule the core stage table applies — so the
        # recorded failure state and its reason reach the gate message.
        if m_status and m_status not in ("ok", "ran_no_findings", "partial"):
            if not ran or marker.stat().st_mtime >= path.stat().st_mtime:
                ran = False
                status_val = m_status
                reason = m_reason
        stale = False
        if ran:
            # The SBOM document is a component inventory, not a findings list,
            # so its strict read carries no list key.
            list_key: str | None = None if artefact in (
                EXTRA_CORE_STAGE_ARTEFACTS.values()
            ) else "findings"
            health, data = AH.read_artefact(base, artefact, list_key=list_key)
            if health["status"] in AH.UNUSABLE_STATUSES:
                ran = False
                status_val = "error"
                reason = health.get("reason") or health["status"]
            else:
                int_reason = _artefact_interrupted_reason(stage, data)
                if int_reason:
                    if status_val == "ok":
                        status_val = "partial"
                    existing = str(reason or "").strip()
                    if int_reason not in existing:
                        reason = _clean_reason(
                            f"{existing}; {int_reason}" if existing else int_reason
                        )
                # The CycloneDX document earns SBOM coverage only for the
                # target it names: a document built from another build's
                # bytes (or a legacy identity-less document on an
                # identity-aware work directory) describes a different
                # assessment, so it must not satisfy the profile gate.
                if artefact in EXTRA_CORE_STAGE_ARTEFACTS.values():
                    sbom_cur = AC.current_target(base, cfg=cfg)
                    if sbom_cur.known:
                        recorded = _sbom_recorded_sha(data)
                        doc_target = {"sha256": recorded} if recorded else None
                        verdict, vreason = AC.compare_target(doc_target, sbom_cur)
                        if AC.quarantine_verdict(
                            verdict,
                            identity_recorded=sbom_cur.identity_recorded,
                            cfg=cfg,
                        ):
                            ran = False
                            status_val = "error"
                            reason = _clean_reason(
                                vreason or f"SBOM artefact is {verdict} for this target"
                            )
                if ran:
                    try:
                        age = round(max(0.0, now - path.stat().st_mtime) / 86400.0, 1)
                    except OSError:
                        age = None
                else:
                    age = None
                stale = age is not None and age > stale_after_days
        else:
            int_reason = ""
        return {
            "stage": stage,
            "ran": ran,
            "stale": stale,
            "status": status_val,
            "reason": reason,
            "artefact": artefact,
            **({"interrupted": True} if int_reason else {}),
        }

    for s in stages:
        if s in out:
            continue
        artefact = PLUGIN_STAGE_ARTEFACTS.get(s) or EXTRA_CORE_STAGE_ARTEFACTS.get(s)
        if artefact is None:
            continue
        out[s] = _marker_state(s, artefact)
    return out


def filter_gate_failures(
    failures: list[str],
    required: list[str] | None,
) -> list[str]:
    """Scope stage-gate failure items to the profile's required stages.

    ``failures`` mixes stage names with artefact-health failure strings of the
    form ``"<artefact>: <status> (<reason>)"``.  With a required set active, a
    failure stays only when it names a required stage directly or an artefact
    a required stage keys on; everything else is an intentional skip.  With
    ``required=None`` (profiles off) the list passes through unchanged.
    """
    if required is None:
        return list(failures)
    req = {str(s).strip().lower() for s in (required or [])}
    req_artefacts = {_required_artefact(s) for s in req} - {None}
    out: list[str] = []
    for item in failures:
        name = str(item).strip().lower()
        artefact = name.split(":", 1)[0].strip()
        if name in req or (artefact and artefact in req_artefacts):
            out.append(item)
    return out


def profile_metadata(
    profile: dict[str, Any] | None,
    required: list[str] | None = None,
) -> dict[str, Any] | None:
    """Sanitized, machine-readable profile record for reports/coverage JSON."""
    if not profile:
        return None
    doc: dict[str, Any] = {
        "name": str(profile.get("name") or ""),
        "source": str(profile.get("source") or ""),
        "required": list(profile.get("required") or []),
    }
    if profile.get("description"):
        doc["description"] = str(profile["description"])
    if profile.get("optional"):
        doc["optional"] = list(profile["optional"])
    if required is not None:
        doc["required_for_target"] = list(required)
    return doc


def plugin_status_notes(
    base: Path,
    cfg: C.Config | dict | None = None,
    *,
    platform: str = "android",
) -> dict[str, dict[str, Any]]:
    """Return status records for optional plugins that ran, failed, or are explicitly enabled.

    Keeps disabled-and-unattempted plugins out of report summaries so default
    runs stay concise, while surfacing explicit plugin failures (``unavailable``,
    ``error``, ``timeout``, ``denied_network``) and executed plugin outcomes.
    """
    cfg_d = C.as_config(cfg) if cfg is not None else {}
    analyzers_val = cfg_d.get("analyzers")
    analyzers = analyzers_val if isinstance(analyzers_val, dict) else {}
    osv_cfg_val = cfg_d.get("osv")
    osv_cfg = osv_cfg_val if isinstance(osv_cfg_val, dict) else {}
    manifest = C.load_run_manifest(base)
    out: dict[str, dict[str, Any]] = {}
    is_ios = str(platform or "").strip().lower() == "ios"

    for name, artefact in _OPTIONAL_PLUGIN_ARTEFACTS:
        if is_ios and name not in ("osv_scanner", "syft", "mitmproxy"):
            continue
        if name == "apkid":
            enabled = False  # default-enabled core slot; surface only when manifest/artefact records it
        elif name == "osv_scanner":
            enabled = bool(osv_cfg.get("scanner_enabled") or (analyzers.get("osv_scanner") or {}).get("enabled"))
        else:
            enabled = bool((analyzers.get(name) or {}).get("enabled"))

        marker_val = manifest.get(name)
        marker = marker_val if isinstance(marker_val, dict) else {}
        pm_status = str(marker.get("status") or "").strip().lower()
        reason = str(marker.get("reason") or "").strip()
        art_exists = (base / artefact).exists()

        if not pm_status and art_exists:
            pm_status = "ok"
        elif not pm_status and enabled:
            pm_status = "not_run"
            reason = reason or "enabled in config but did not run"

        if not pm_status:
            continue
        if pm_status == "not_run" and not enabled and not reason:
            continue
        if pm_status == "not_run" and not enabled and name == "apkid":
            continue

        entry: dict[str, Any] = {
            "status": pm_status,
            "enabled": enabled or art_exists or pm_status in ("ok", "ran_no_findings", "partial"),
        }
        if reason:
            entry["reason"] = C.redact(reason)
        if art_exists:
            entry["artefact"] = artefact
            # Strict read of a pre-existing plugin artefact: the current-run
            # host already rejects malformed output; this covers artefacts
            # that were corrupted or replaced after the plugin ran.
            phealth, pdata = AH.read_artefact(base, artefact, list_key="findings")
            if phealth["status"] in (AH.STATUS_PARTIAL, AH.STATUS_REJECTED,
                                     AH.STATUS_INVALID, AH.STATUS_UNREADABLE,
                                     AH.STATUS_STALE_TARGET):
                entry["health"] = phealth
            # A healthy artefact that self-declares an incomplete engine scan
            # keeps that verdict visible even when no partial stage marker
            # exists (a direct plugin run left none): a clean status must not
            # survive a recorded incompleteness, while absence of the block
            # (older artefacts) carries no claim in either direction.
            if str(entry.get("status")) in ("ok", "ran_no_findings"):
                scan_partial = AH.scan_health_reason(pdata)
                if scan_partial:
                    entry["status"] = "partial"
                    if not entry.get("reason"):
                        entry["reason"] = scan_partial
        if marker.get("duration_sec") is not None:
            entry["duration_sec"] = marker["duration_sec"]
        out[name] = entry
    return out
