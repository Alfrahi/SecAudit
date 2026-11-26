"""Report rendering: per-app markdown + machine-readable JSON + cross-app summary."""
from __future__ import annotations

import datetime
import hashlib
import html
import json
import math
import os
import re
from pathlib import Path
from typing import Any, NamedTuple

from . import common as C
from . import coverage as COV
from . import coverage_engine as CE
from . import rules_code as RC
from . import rules_manifest as RM
from . import schema as SC

# Rules that describe a good defensive control, not a defect.  Component and
# permission inventories are *not* controls even though they are informational.
POSITIVE_IDS = {
    "MANIFEST-PINNING", "PLAT-ENCRYPTED-SP", "DYN-DETECTOR", "PLAT-TAPJACKING-PROTECTED",
    "NET-CERT-PINNING", "SECRET-GOOGLE-API", "NATIVE-CERT-PINNING", "STORE-ENCRYPTED-DB",
    "WEB-ASSET-LOADER", "WEB-RENDER-CRASH", "DYN-SSL-PINNING-ACTIVE",
    "MANIFEST-SIGNING-MODERN",
}

# Cross-engine duplicates.  Shared single source of truth with schema.py.
DEDUPE_ALIASES = SC.CANONICAL_ALIASES

TEMPLATE = """# Security Assessment Report — {pkg}

**Target:** {pkg} ({version})
**APK:** `{apk}`
**SHA-256:** `{sha}`
**Assessed:** {ts}
**Method:** OWASP MASVS v2 / MASTG static + dynamic (client-side only)
{framework}{engagement}
_{honesty_note}_

## 1. Summary

| Severity | Count |
|---|---|
{sev_table}

**Risk score: {score}/100** — {rating}

### 1.1 Stage coverage

{coverage}

_Stages marked **not run** (or stale) were not part of this result; absent
evidence is not evidence of absence._{coverage_notes}{control_coverage}{rule_summary}

## 2. Coverage by MASVS control

{masvs_table}

_No failures for a control means no defect was *detected*, not that the
control was exhaustively verified; "positive" rows are controls observed in
the app (for example `EncryptedSharedPreferences` in use)._

## 3. Positive controls / public configuration

{positives}

## 4. Findings

{findings}
{third_party}
## 5. Methodology

1. Inventory: certificate + manifest metadata (`audit inventory`).
2. Static: apktool decode + jadx decompile + MASVS-aligned rule scan.
3. Native: ASCII strings of bundled `lib/<abi>/*.so` for endpoints and secrets.
4. Dependency scan: OWASP dependency-check against bundled libraries.
5. Static cross-check: MobSF rule engine (Docker, REST API).
6. Dynamic: Frida hooks on a local emulator — crypto, storage, network, TLS
   trust, WebView, IPC, logging.
7. Proxy: ZAP in **passive** mode only; no active scanning of third parties.
   Observation scope: {zap_scope}.
8. Binary/SDK triage (optional plugin): APKiD invoked strictly via subprocess
   (`apkid -j`) when installed and enabled (`analyzers.apkid.enabled`);
   GPL-3.0-or-later / Commercial dual-license (rules are not bundled or imported).

## 6. Limitations

- Client-side assessment: server-side behaviour was not attacked or probed.
- Native libraries (`.so`) and non-Java frameworks (Flutter/React Native)
  yield partial coverage.
- Runtime testing was performed with test accounts owned by the operator.
{framework_limit}{third_party_limit}{static_limit}{suppressed}{arbitration_section}{sbom_section}{appendix_b}
"""

# Frameworks whose application logic is not Java.  They are a coverage
# statement, never a defect, and `info` severity keeps them out of the score.
_OPAQUE_NAMES = {"flutter", "react-native", "cordova", "capacitor", "unity", "xamarin"}

# Marginal penalty and maximum contribution per severity.  The cap/diminishing
# curve prevents a long list of repeated low-value issues (or the same issue
# reported by both static analysis and MobSF) from saturating the score at 0,
# while the weights ensure a single critical/high issue materially lowers it.
SEV_WEIGHT = {"critical": 40.0, "high": 18.0, "medium": 6.0, "low": 2.0, "info": 0.0}
SEV_CAP = {"critical": 80.0, "high": 50.0, "medium": 25.0, "low": 10.0, "info": 0.0}
SCORE_FLOOR = 5
CONF_RANK = {"confirmed": 3, "likely": 2, "potential": 1, "info": 0}
CONF_WEIGHT = {"confirmed": 1.0, "likely": 0.75, "potential": 0.35}


def _canonical_rule_id(rule_id: str | None) -> str:
    return SC._canonical_rule_id(rule_id)


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def _sources(finding: dict) -> set[str]:
    src = finding.get("sources")
    if isinstance(src, (list, tuple, set)):
        return {str(s) for s in src if s}
    source = str(finding.get("source") or "").strip()
    return {source} if source else set()


def _engine_sources(finding: dict) -> set[str]:
    """Sources for dedupe decisions, inferring an engine when it is omitted.

    Findings loaded from the pipeline always carry ``source``; this fallback
    keeps direct/partial callers (and older result files) working.
    """
    sources = _sources(finding)
    if sources:
        return sources
    dynamic = str(finding.get("rule_id") or "").lower().startswith("dyn-")
    return {"dynamic"} if dynamic else {"static"}


def _engagement_block(cfg: C.Config | dict | None = None) -> str:
    """Engagement metadata for the report header.

    `project.*` in config.json is tracked configuration (names only, never
    credentials), so an empty engagement simply omits the line instead of
    inventing an authorization reference.
    """
    proj = C.as_config(cfg).get("project", {}) or {}
    rows = [("Engagement", proj.get("name")),
            ("Reference", proj.get("engagement")),
            ("Authorization", proj.get("authorization_ref"))]
    lines = [f"**{label}:** {str(value).strip()}"
             for label, value in rows if value and str(value).strip()]
    return ("\n" + "\n".join(lines) + "\n") if lines else ""


def _zap_scope_note(cfg: C.Config | dict | None = None) -> str:
    """Describe the passive proxy's declared observation boundary."""
    # Local import keeps report rendering decoupled from the ZAP controller.
    from . import zap as Z
    scope = Z.configured_scope(cfg=cfg)
    if scope == "observed":
        return ("**observed hosts** — every host contacted by the app under test "
                "on the authorised device/emulator, not a pre-declared target list")
    # Reserved for a future declared-scope vocabulary; today only "observed"
    # is valid, so configured_scope never returns anything else.
    return f"**{scope}**"


def _active(findings: list[dict]) -> list[dict]:
    """Findings that still count: everything not suppressed as an accepted risk."""
    return [f for f in findings if not f.get("suppressed")]


def _stale_after_days(cfg: C.Config | dict | None = None) -> int:
    """Result age after which a stage is reported as stale (config: report)."""
    cfg_report = C.as_config(cfg).get("report") or {}
    try:
        days = int(cfg_report.get("stale_after_days", 30))
    except (TypeError, ValueError):
        return 30
    return days if days > 0 else 30


def _framework_of(inv: dict, slug: str, cfg: C.Config | dict | None = None) -> dict:
    """Detected runtime framework, from inventory.json then static.json.

    `analyse_apk` writes the fingerprint into both files; inventory is read
    first because it survives `clean` even when static.json does not, and the
    apktool tree it was derived from is gone by then.
    """
    framework = inv.get("framework")
    if isinstance(framework, dict) and framework.get("name"):
        return framework
    static = C.read_json(C.work_dir(cfg=cfg) / slug / "static.json") or {}
    fallback = static.get("framework")
    return fallback if isinstance(fallback, dict) else {}


def _framework_block(framework: dict) -> str:
    """Header line naming the detected runtime and the markers behind it."""
    if not framework or not framework.get("name"):
        return ""
    name = str(framework.get("name"))
    if name in ("java", "unknown", "native"):
        # Native is already covered by the native .so rule surface.
        return ""
    line = f"\n**Framework:** {name}"
    if framework.get("language"):
        line += f" (application logic in {framework['language']})"
    markers = ", ".join(framework.get("evidence") or [])
    if markers:
        line += f" — detected via {markers}"
    return line + "\n"


def _framework_limit(framework: dict) -> str:
    """Limitations bullet for runtimes Java-level rules cannot see into."""
    if not framework or framework.get("name") not in _OPAQUE_NAMES:
        return ""
    return (f"\n- Application logic is "
            f"{framework.get('language') or framework['name']} bytecode; "
            f"code-level rules covered the Android platform layer only.")


def _static_coverage_limit(static_cov: dict | None) -> str:
    """Limitations bullets for static-stage caps, skips, and fallbacks."""
    if not isinstance(static_cov, dict):
        return ""
    notes: list[str] = []
    for raw_note in (static_cov.get("notes") or []):
        text = str(raw_note or "").strip()
        if text and text not in notes:
            notes.append(text)
    if not notes:
        if static_cov.get("fallback") == "smali":
            notes.append("jadx produced no Java sources; fell back to smali scan")
        if static_cov.get("decompile") == "partial":
            err_n = static_cov.get("decompile_error_files")
            suffix = f" ({err_n} file(s))" if err_n else ""
            notes.append(f"jadx partial decompilation{suffix}")
        if static_cov.get("decode") == "failed":
            notes.append("apktool decode failed; manifest/resource coverage may be incomplete")
        res = static_cov.get("resource_scan")
        if isinstance(res, dict):
            if res.get("binary_skipped"):
                notes.append(f"resource scan skipped {res['binary_skipped']} binary or NUL-byte file(s)")
            if res.get("file_size_skipped"):
                notes.append(f"resource scan skipped {res['file_size_skipped']} oversized file(s)")
            if res.get("total_cap_reached"):
                notes.append(
                    f"resource scan truncated at {res.get('total_bytes_limit', 'configured')} bytes total cap"
                )
        nat = static_cov.get("native_scan")
        if isinstance(nat, dict) and nat.get("libraries_skipped_cap"):
            notes.append(
                f"native scan skipped {nat['libraries_skipped_cap']} library/libraries exceeding size cap"
            )
    if not notes:
        return ""
    return "".join(f"- Static coverage limitation: {C.redact(n)}.\n" for n in notes)


def _is_positive(f: dict) -> bool:
    return bool(f.get("positive")) or f.get("rule_id") in POSITIVE_IDS


def _masvs_table(findings: list[dict]) -> str:
    """Findings grouped by MASVS control with the worst severity per control.

    Controls whose only findings were suppressed are still listed, marked
    `accepted risk`, so the table mirrors what was tested and decided.
    """
    active_by: dict[str, list[dict]] = {}
    suppressed_by: dict[str, list[dict]] = {}
    for f in findings:
        if f.get("suppressed"):
            suppressed_by.setdefault(str(f.get("masvs") or "unmapped"), []).append(f)
        else:
            active_by.setdefault(str(f.get("masvs") or "unmapped"), []).append(f)
    controls = sorted(set(active_by) | set(suppressed_by))
    if not controls:
        header = "| Control | Findings | Worst severity | Result | Examples |"
        return header + "\n|---|---|---|---|---|\n| unmapped | 0 | — | — | — |"
    rows = ["| Control | Findings | Worst severity | Result | Examples |",
            "|---|---|---|---|---|"]
    for control in controls:
        fs = active_by.get(control, [])
        numsup = len(suppressed_by.get(control, []))
        defects = [f for f in fs if not _is_positive(f)]
        positives = [f for f in fs if _is_positive(f)]
        everything = fs + suppressed_by.get(control, [])
        worst = max((str(f.get("severity", "info")) for f in everything),
                    key=lambda s: C.SEV_ORDER.get(s, 0))
        if defects and C.SEV_ORDER.get(worst, 0) > C.SEV_ORDER.get("info"):
            verdict = "fail"
        elif defects:
            verdict = "info"
        elif positives:
            verdict = "positive"
        elif numsup:
            verdict = "accepted risk"
        else:
            verdict = "info"
        examples = "; ".join(sorted({C.redact(str(f.get("title", ""))) for f in defects})[:3]) or "—"
        rows.append(f"| {control} | {len(defects)} | {C.SEV_LABEL.get(worst, worst)} "
                    f"| {verdict} | {examples} |")
    return "\n".join(rows)


def _known_rule_ids() -> set[str]:
    """Return the set of known SecAudit rule IDs and canonical aliases."""
    ids: set[str] = {"SCA-CVE"}
    try:
        from . import masvs_taxonomy as MT
        ids.update(MT.rule_taxonomy().keys())
    except (ImportError, FileNotFoundError, OSError, AttributeError):
        pass
    for r in list(RC.RULES) + list(RC.NATIVE_RULES) + list(RC.SMALI_RULES):
        if r.get("id"):
            ids.add(str(r["id"]))
    ids.update(RM.MANIFEST_RULES.keys())
    for alias, canon in SC.CANONICAL_ALIASES.items():
        ids.add(alias)
        ids.add(canon)
    return ids


def _finding_id_of(f: dict) -> str:
    """Return a finding's stable finding_id, computing it lazily for raw dicts."""
    fid = str(f.get("finding_id") or "").strip()
    if fid:
        return fid
    try:
        return SC.adapt_finding(f).finding_id
    except SC.SchemaValidationError:
        return ""


def _entity_id_and_type(f: dict) -> tuple[str, str]:
    """Return ``(entity_id, entity_type)`` for a finding dict."""
    ent = f.get("entity")
    if isinstance(ent, dict) and ent.get("id"):
        return str(ent.get("id") or "").strip(), str(ent.get("type") or "").strip()
    try:
        adapted = SC.adapt_finding(f)
        return adapted.entity.id, adapted.entity.type
    except SC.SchemaValidationError:
        loc = str(f.get("location") or f.get("cls") or "").strip()
        if loc and not loc.startswith(("http://", "https://")):
            loc = re.sub(r":\d+(?::\d+)?$", "", loc)
        return loc, ""


def _rule_matches_entry(entry_rule: str, f: dict) -> bool:
    """True if ``entry_rule`` matches raw, canonical, or alias rule IDs of ``f``."""
    target = entry_rule.strip()
    if not target:
        return False
    candidates = {
        str(f.get("rule_id") or "").strip(),
        str(f.get("canonical_rule_id") or "").strip(),
        _canonical_rule_id(str(f.get("rule_id") or "").strip()),
    }
    for alias in (f.get("also_reported_as") or []):
        if alias:
            candidates.add(str(alias).strip())
    if target in candidates:
        return True
    t_low = target.lower()
    return any(c.lower() == t_low for c in candidates if c)


def _entity_matches_entry(entry_entity: Any, f: dict) -> bool:
    """True if ``entry_entity`` (string ID or ``{id, type?}`` dict) matches ``f``."""
    f_eid, f_etype = _entity_id_and_type(f)
    if not f_eid:
        return False
    if isinstance(entry_entity, dict):
        eid = str(entry_entity.get("id") or "").strip()
        etype = str(entry_entity.get("type") or "").strip()
        if not eid or eid != f_eid:
            return False
        if etype and etype != f_etype:
            return False
        return True
    if isinstance(entry_entity, str):
        return entry_entity.strip() == f_eid
    return False


def _entry_label(entry: dict) -> str:
    fid = str(entry.get("finding_id") or "").strip()
    rid = str(entry.get("rule_id") or "").strip()
    ent = entry.get("entity")
    if fid and rid:
        return f"finding_id={fid} ({rid})"
    if fid:
        return f"finding_id={fid}"
    if ent and rid:
        ent_id = ent.get("id") if isinstance(ent, dict) else str(ent)
        return f"entity={ent_id} ({rid})"
    return rid or "unknown"


def _resolve_ref_date(today: datetime.date | str | None) -> datetime.date:
    """Parse ``today`` or fall back to current date with a warning if invalid."""
    if today is None:
        return datetime.date.today()
    parsed = C.parse_iso_date(today)
    if parsed is None:
        C.warn(f"invalid 'today' date {today!r}; falling back to current date", module="report")
        return datetime.date.today()
    return parsed


def load_baseline(
    *,
    validate: bool = True,
    today: datetime.date | str | None = None,
) -> list[dict]:
    """Accepted-risk suppressions from audit/baseline.json.

    Supports v2 (``finding_id`` and ``entity``+``rule_id`` scoped entries with
    ``expires``) and legacy v1 (rule-wide ``rule_id``) entries. Unparsable
    structures are ignored so a syntax error cannot silently disable reporting.
    """
    data = C.read_json(C.baseline_path(), {}) or {}
    if not isinstance(data, dict):
        if validate:
            C.warn("baseline root must be a JSON object", module="report")
        return []
    entries = data.get("suppressions")
    if not isinstance(entries, list):
        if validate and entries is not None:
            C.warn("baseline 'suppressions' must be a JSON array", module="report")
        return []
    if validate:
        for w in C.validate_baseline_data(data, known_rules=_known_rule_ids(), today=today):
            C.warn(w, module="report")
    return [
        e for e in entries
        if isinstance(e, dict) and (str(e.get("finding_id") or "").strip() or str(e.get("rule_id") or "").strip())
    ]


def _expired_baseline_entries(
    package: str | None = None,
    *,
    today: datetime.date | str | None = None,
) -> list[dict]:
    """Return expired baseline entries applicable to ``package`` (or unscoped)."""
    entries = load_baseline(validate=False)
    ref_date = _resolve_ref_date(today)
    expired: list[dict] = []
    for e in entries:
        pkg_scope = str(e.get("package") or "").strip()
        if pkg_scope and pkg_scope != (package or ""):
            continue
        exp_raw = e.get("expires")
        if exp_raw is None or str(exp_raw).strip() == "":
            continue
        exp_date = C.parse_iso_date(exp_raw)
        if exp_date is not None and ref_date > exp_date:
            expired.append(dict(e))
    return expired


def apply_baseline(
    findings: list[dict],
    package: str | None = None,
    *,
    cfg: C.Config | dict | None = None,
    today: datetime.date | str | None = None,
) -> list[dict]:
    """Mark suppressed findings; they no longer affect score or summary tables.

    Under baseline v2 (default, ``report.baseline_v2: true``):
    - ``finding_id``-scoped entries suppress only the matching finding instance.
    - ``entity`` + ``rule_id`` entries suppress matching entity/rule instances.
    - Legacy rule-wide entries (``rule_id`` without ``finding_id`` or ``entity``)
      still suppress matching rules, emit a ``legacy_scope=true`` warning, and
      carry ``legacy_scope=True`` metadata.
    - Entries with ``expires`` past ``today`` are skipped with a warning.
    - Unknown ``rule_id`` values and unmatched scoped entries emit warnings.
    """
    entries = load_baseline(validate=False)
    if not entries:
        return findings

    v2_enabled = bool(C.as_config(cfg).get("report.baseline_v2", True))
    ref_date = _resolve_ref_date(today)
    if not v2_enabled:
        for e in entries:
            scope = str(e.get("package") or "").strip()
            if scope and scope != (package or ""):
                continue
            exp_raw = e.get("expires")
            exp_str = str(exp_raw).strip() if exp_raw is not None else ""
            if exp_str:
                exp_date = C.parse_iso_date(exp_str)
                if exp_date is None:
                    C.warn(
                        f"baseline entry {_entry_label(e)} has invalid expires '{exp_str}' (not applied)",
                        module="report",
                    )
                    continue
                if ref_date > exp_date:
                    C.warn(
                        f"baseline entry {_entry_label(e)} expired on {exp_date.isoformat()} (not applied)",
                        module="report",
                    )
                    continue
            e_rid = str(e.get("rule_id") or "").strip()
            if not e_rid:
                continue
            for f in findings:
                if f.get("suppressed"):
                    continue
                if not _rule_matches_entry(e_rid, f):
                    continue
                f["suppressed"] = True
                f["suppression"] = {
                    "reason": str(e.get("reason") or "accepted risk"),
                    "by": str(e.get("by") or ""),
                    "date": str(e.get("date") or ""),
                    "scope": scope or "all packages",
                }
        return findings

    for w in C.check_rule_id_typos(entries, _known_rule_ids()):
        C.warn(w, module="report")

    raw_data = C.read_json(C.baseline_path(), {}) or {}
    if isinstance(raw_data, dict) and isinstance(raw_data.get("suppressions"), list):
        for idx, raw_e in enumerate(raw_data["suppressions"]):
            if isinstance(raw_e, dict):
                r_fid = str(raw_e.get("finding_id") or "").strip()
                r_rid = str(raw_e.get("rule_id") or "").strip()
                r_ent = raw_e.get("entity")
                if not r_fid and not r_rid and r_ent is not None and str(r_ent).strip():
                    C.warn(
                        f"baseline entry [{idx}] has 'entity' without 'finding_id' or 'rule_id' (ignored)",
                        module="report",
                    )

    for e in entries:
        pkg_scope = str(e.get("package") or "").strip()
        if pkg_scope and pkg_scope != (package or ""):
            continue

        exp_raw = e.get("expires")
        exp_str = str(exp_raw).strip() if exp_raw is not None else ""
        if exp_str:
            exp_date = C.parse_iso_date(exp_str)
            if exp_date is None:
                C.warn(
                    f"baseline entry {_entry_label(e)} has invalid expires '{exp_str}' (not applied)",
                    module="report",
                )
                continue
            if ref_date is not None and ref_date > exp_date:
                C.warn(
                    f"baseline entry {_entry_label(e)} expired on {exp_date.isoformat()} (not applied)",
                    module="report",
                )
                continue

        e_fid = str(e.get("finding_id") or "").strip()
        e_ent = e.get("entity")
        e_rid = str(e.get("rule_id") or "").strip()

        if e_fid:
            scope_type = "finding_id"
            legacy_scope = False
            scope_label = f"finding_id:{e_fid}" + (f" ({pkg_scope})" if pkg_scope else "")
        elif e_ent is not None and str(e_ent).strip():
            if isinstance(e_ent, dict) and not str(e_ent.get("id") or "").strip():
                C.warn(f"baseline entry {_entry_label(e)} has empty entity id (not applied)", module="report")
                continue
            scope_type = "entity"
            legacy_scope = False
            ent_id = e_ent.get("id") if isinstance(e_ent, dict) else str(e_ent).strip()
            scope_label = f"entity:{ent_id}" + (f" ({pkg_scope})" if pkg_scope else "")
        else:
            scope_type = "rule_wide"
            legacy_scope = True
            scope_label = f"rule-wide ({pkg_scope or 'all packages'})"
            C.warn(
                f"baseline entry for '{e_rid}' uses legacy rule-wide scope "
                "(legacy_scope=true); migrate to finding_id or entity scope",
                module="report",
            )

        matched_any = False
        for f in findings:
            if f.get("suppressed"):
                continue
            if scope_type == "finding_id":
                f_fid = _finding_id_of(f)
                if not f_fid or f_fid != e_fid:
                    continue
                if e_rid and not _rule_matches_entry(e_rid, f):
                    continue
                if e_ent is not None and str(e_ent).strip() and not _entity_matches_entry(e_ent, f):
                    continue
            elif scope_type == "entity":
                if e_rid and not _rule_matches_entry(e_rid, f):
                    continue
                if not _entity_matches_entry(e_ent, f):
                    continue
            else:
                if not e_rid or not _rule_matches_entry(e_rid, f):
                    continue

            matched_any = True
            f["suppressed"] = True
            sup_meta: dict[str, Any] = {
                "reason": str(e.get("reason") or "accepted risk"),
                "by": str(e.get("by") or ""),
                "date": str(e.get("date") or ""),
                "scope": scope_label,
                "scope_type": scope_type,
                "legacy_scope": legacy_scope,
            }
            if exp_str:
                sup_meta["expires"] = exp_str
            if pkg_scope:
                sup_meta["package"] = pkg_scope
            f_fid_val = _finding_id_of(f)
            if f_fid_val:
                sup_meta["finding_id"] = f_fid_val
            if scope_type == "entity":
                sup_meta["entity"] = e_ent.get("id") if isinstance(e_ent, dict) else str(e_ent).strip()
            f["suppression"] = sup_meta

        if not matched_any and findings:
            if scope_type in ("finding_id", "entity") or pkg_scope:
                C.warn(
                    f"baseline entry {_entry_label(e)} matched no finding "
                    "(verify identifier for typos or stale entries)",
                    module="report",
                )
    return findings


def migrate_baseline(
    data: dict[str, Any],
    findings: list[dict[str, Any]] | dict[str, list[dict[str, Any]]] | None = None,
    *,
    default_expires: str = "",
    expires_days: int = 90,
    today: datetime.date | str | None = None,
) -> dict[str, Any]:
    """Convert a v1 baseline dict into an instance-scoped v2 baseline dict.

    When ``findings`` (a list of finding dicts, or a ``{package: findings}``
    mapping) are provided, legacy rule-wide entries are expanded into
    ``finding_id``-scoped v2 entries for every matching finding. Unmatched
    legacy entries are retained with ``legacy_scope=True`` and an expiry date.
    """
    ref_date = C.parse_iso_date(today) if today is not None else datetime.date.today()
    if default_expires:
        exp_default = default_expires
    elif ref_date is not None:
        exp_default = (ref_date + datetime.timedelta(days=max(1, int(expires_days)))).isoformat()
    else:
        exp_default = ""

    by_pkg: dict[str, list[dict[str, Any]]] = {}
    flat_mode = isinstance(findings, list)
    if isinstance(findings, dict):
        for pkg_name, flist in findings.items():
            if isinstance(flist, list):
                by_pkg[str(pkg_name or "")] = flist
    elif flat_mode:
        for f in findings:
            if not isinstance(f, dict):
                continue
            pkg_name = str(f.get("_apk_package") or f.get("package") or "").strip()
            by_pkg.setdefault(pkg_name, []).append(f)

    raw_entries = (data.get("suppressions") if isinstance(data, dict) else None) or []
    out_entries: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()

    def _append_unique(item: dict[str, Any]) -> None:
        key = (
            str(item.get("finding_id") or ""),
            str(item.get("rule_id") or ""),
            str(item.get("package") or ""),
        )
        if key not in seen_keys:
            seen_keys.add(key)
            out_entries.append(item)

    for entry in raw_entries:
        if not isinstance(entry, dict):
            continue
        fid = str(entry.get("finding_id") or "").strip()
        rid = str(entry.get("rule_id") or "").strip()
        ent = entry.get("entity")
        pkg_scope = str(entry.get("package") or "").strip()
        exp_val = str(entry.get("expires") or "").strip() or exp_default

        if fid or ent:
            migrated = dict(entry)
            if exp_val:
                migrated["expires"] = exp_val
            _append_unique(migrated)
            continue

        if not rid:
            continue

        candidate_pairs: list[tuple[str, dict[str, Any]]] = []
        for pkg_name, flist in by_pkg.items():
            if pkg_scope and pkg_name and pkg_scope != pkg_name:
                continue
            if pkg_scope and not pkg_name and not flat_mode:
                continue
            for f in flist:
                if _rule_matches_entry(rid, f):
                    candidate_pairs.append((pkg_scope or pkg_name, f))

        if candidate_pairs:
            for matched_pkg, f in candidate_pairs:
                f_fid = _finding_id_of(f)
                f_eid, _ = _entity_id_and_type(f)
                canon_rid = str(
                    f.get("canonical_rule_id")
                    or _canonical_rule_id(str(f.get("rule_id") or rid))
                )
                v2_entry: dict[str, Any] = {}
                if f_fid:
                    v2_entry["finding_id"] = f_fid
                v2_entry["rule_id"] = canon_rid
                if f_eid:
                    v2_entry["entity"] = f_eid
                if matched_pkg:
                    v2_entry["package"] = matched_pkg
                if exp_val:
                    v2_entry["expires"] = exp_val
                v2_entry["reason"] = str(entry.get("reason") or "accepted risk")
                if entry.get("by"):
                    v2_entry["by"] = str(entry["by"])
                if entry.get("date"):
                    v2_entry["date"] = str(entry["date"])
                _append_unique(v2_entry)
        else:
            fallback = dict(entry)
            if exp_val:
                fallback["expires"] = exp_val
            fallback["legacy_scope"] = True
            _append_unique(fallback)

    result: dict[str, Any] = {
        "version": 2,
    }
    if isinstance(data, dict) and "_doc" in data:
        result["_doc"] = data["_doc"]
    if isinstance(data, dict) and "_example" in data:
        result["_example"] = data["_example"]
    result["suppressions"] = out_entries
    return result


def _worst_severity(findings: list[dict]) -> str:
    return max((str(f.get("severity", "info")) for f in findings),
               key=lambda s: C.SEV_ORDER.get(s, 0), default="info")


_evidence_locations_cap = C.evidence_locations_cap


def _occurrence_count(f: dict) -> int:
    """Return a finding's occurrence count, falling back to locations length or 1."""
    extra = f.get("extra")
    extra_occ = extra.get("occurrences") if isinstance(extra, dict) else None
    for raw in (f.get("occurrences"), extra_occ):
        if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
            return raw
    locs = f.get("locations") or []
    return max(1, len(locs)) if isinstance(locs, list) else 1


def _rule_occurrences(findings: list[dict]) -> list[dict]:
    """Aggregate finding counts and total occurrences per rule ID."""
    grouped: dict[str, list[dict]] = {}
    for f in findings:
        rid = str(f.get("rule_id") or "UNKNOWN")
        grouped.setdefault(rid, []).append(f)
    rows: list[dict] = []
    for rid, fs in grouped.items():
        rows.append({
            "rule_id": rid,
            "severity": _worst_severity(fs),
            "findings": len(fs),
            "occurrences": sum(_occurrence_count(f) for f in fs),
        })
    rows.sort(key=lambda r: (-r["occurrences"], -C.SEV_ORDER.get(r["severity"], 0), r["rule_id"]))
    return rows


def _rule_occurrences_section(findings: list[dict]) -> str:
    """Render a compact Section 1.3 table of per-rule occurrence counts."""
    rows = _rule_occurrences(findings)
    if not rows:
        return ""
    lines = [
        "\n### 1.3 Occurrences by rule\n",
        "| Rule | Worst severity | Findings | Occurrences |",
        "|---|---|---|---|",
    ]
    for row in rows:
        sev_label = C.SEV_LABEL.get(row["severity"], row["severity"])
        lines.append(
            f"| `{_clean_cell(row['rule_id'])}` | {sev_label} | {row['findings']} | {row['occurrences']} |"
        )
    return "\n".join(lines) + "\n"


def _merge_into(dst: dict, src: dict, cfg: C.Config | dict | None = None) -> None:
    """Merge a duplicate finding into dst, keeping the strongest attributes."""
    dst_extra = dst.get("extra")
    src_extra = src.get("extra")
    had_occ = (
        "occurrences" in dst
        or "occurrences" in src
        or (isinstance(dst_extra, dict) and "occurrences" in dst_extra)
        or (isinstance(src_extra, dict) and "occurrences" in src_extra)
    )
    dst_occ = _occurrence_count(dst)
    src_occ = _occurrence_count(src)
    if C.SEV_ORDER.get(src.get("severity", "info"), 0) > C.SEV_ORDER.get(dst.get("severity", "info"), 0):
        dst["severity"] = src["severity"]
    if CONF_RANK.get(src.get("confidence", ""), 0) > CONF_RANK.get(dst.get("confidence", ""), 0):
        dst["confidence"] = src["confidence"]
    for key in ("cwe", "description", "impact", "remediation", "verify", "version", "osv_id"):
        if not dst.get(key) and src.get(key):
            dst[key] = src[key]
    if src.get("note"):
        if dst.get("note"):
            if src["note"] not in dst["note"]:
                dst["note"] = f"{dst['note']}; {src['note']}"
        else:
            dst["note"] = src["note"]
    if src.get("cvss") is not None:
        if dst.get("cvss") is None or float(src["cvss"]) > float(dst["cvss"]):
            dst["cvss"] = src["cvss"]
    aliases_set = set(dst.get("aliases") or [])
    aliases_set.update(src.get("aliases") or [])
    if aliases_set:
        dst["aliases"] = sorted(aliases_set)
    cwes_list = list(dst.get("cwes") or [])
    for c in (src.get("cwes") or []):
        if c not in cwes_list:
            cwes_list.append(c)
    if cwes_list:
        dst["cwes"] = cwes_list
    refs_list = list(dst.get("references") or [])
    for r in (src.get("references") or []):
        if r not in refs_list:
            refs_list.append(r)
    if refs_list:
        dst["references"] = refs_list[:10]
    if not dst.get("evidence") and src.get("evidence"):
        dst["evidence"] = src["evidence"]
    for key in ("location", "snippet", "cvss", "cve", "dependency"):
        if not dst.get(key) and src.get(key):
            dst[key] = src[key]
    locs = list(dst.get("locations") or [])
    for loc in src.get("locations") or []:
        if loc not in locs:
            locs.append(loc)
    # Cross-engine merges retain both primary locations as well as any
    # structured locations (static findings carry file:line details).
    for primary in (dst.get("location"), src.get("location")):
        if primary:
            known = {str(l.get("file")) for l in locs if isinstance(l, dict)}
            covered = str(primary) in known or any(
                known_file and str(primary).startswith(f"{known_file}:")
                for known_file in known)
            if not covered:
                locs.append({"file": primary})
    cap = _evidence_locations_cap(cfg=cfg)
    if len(locs) > cap:
        dst["locations"] = locs[:cap]
        dst["locations_truncated"] = True
        dst.setdefault("extra", {})["locations_truncated"] = True
    elif locs:
        dst["locations"] = locs
        is_trunc = bool(
            dst.get("locations_truncated")
            or dst.get("extra", {}).get("locations_truncated")
            or src.get("locations_truncated")
            or src.get("extra", {}).get("locations_truncated")
        )
        dst["locations_truncated"] = is_trunc
        if is_trunc:
            dst.setdefault("extra", {})["locations_truncated"] = True
    if had_occ or len(locs) > 1:
        # Cross-engine merges combine views of the same underlying issue, so
        # keep the highest explicit occurrence count (avoiding double-counting
        # and path-spelling inflation across engines) or fall back to len(locs).
        occ_total = max(dst_occ, src_occ) if had_occ else len(locs)
        dst["occurrences"] = occ_total
        if isinstance(dst.get("extra"), dict) and "occurrences" in dst["extra"]:
            dst["extra"]["occurrences"] = occ_total
    sources = sorted(_sources(dst) | _sources(src))
    if sources:
        dst["sources"] = sources
        dst["source"] = "+".join(sources)
    aliases = set(dst.get("also_reported_as") or [])
    if src.get("rule_id") and src.get("rule_id") != dst.get("rule_id"):
        aliases.add(str(src["rule_id"]))
    aliases.update(src.get("also_reported_as") or [])
    if aliases:
        dst["also_reported_as"] = sorted(aliases)
    for k in ("reachability", "reachability_annotation"):
        if not dst.get(k) and src.get(k):
            dst[k] = src[k]
    if src.get("origin") == "app" and dst.get("origin") == "sdk":
        dst["origin"] = "app"
        dst["sdk_package"] = ""
    elif not dst.get("origin") and src.get("origin"):
        dst["origin"] = src["origin"]
    if not dst.get("sdk_package") and src.get("sdk_package"):
        dst["sdk_package"] = src["sdk_package"]

    # Preserve baseline suppression state regardless of merge order; prefer
    # instance-scoped metadata over legacy rule-wide metadata if both sides
    # carry a suppression.
    if src.get("suppressed"):
        if not dst.get("suppressed"):
            dst["suppressed"] = True
            if isinstance(src.get("suppression"), dict):
                dst["suppression"] = dict(src["suppression"])
        elif isinstance(src.get("suppression"), dict):
            dst_sup = dst.get("suppression")
            src_sup = src["suppression"]
            if not isinstance(dst_sup, dict) or (
                dst_sup.get("legacy_scope") and not src_sup.get("legacy_scope")
            ):
                dst["suppression"] = dict(src_sup)


def _cve_aliases(f: dict) -> set[str]:
    """Collect all CVE identifiers and vulnerability aliases from a finding."""
    aliases = set()
    for key in ("cve", "osv_id"):
        val = str(f.get(key) or "").strip().upper()
        if val:
            aliases.add(val)
    for a in (f.get("aliases") or []):
        if isinstance(a, str) and a.strip():
            aliases.add(a.strip().upper())
    for text_field in ("title", "evidence", "snippet"):
        text = str(f.get(text_field) or "")
        for m in re.finditer(r"CVE-\d{4}-\d+", text, re.IGNORECASE):
            aliases.add(m.group(0).upper())
    return aliases


def _merge_duplicates(
    findings: list[dict],
    cfg: C.Config | dict | None = None,
    log_summary: bool = True,
) -> list[dict]:
    """Canonicalise rule IDs and merge cross-engine duplicates.

    Findings from the same engine with different evidence are preserved (for
    example five separate exported components), but a MobSF observation, or a
    static and dynamic observation of the same canonical rule, is folded into
    one finding with both sources.
    """
    merged: list[dict] = []
    exact: dict[tuple, dict] = {}
    by_rule: dict[str, list[dict]] = {}
    merge_stats: dict[str, dict] = {}

    def _fold(dst: dict, src: dict, reason: str, canon_rule: str) -> None:
        _merge_into(dst, src, cfg=cfg)
        entry = merge_stats.setdefault(canon_rule or "UNKNOWN", {"count": 0, "reasons": set()})
        entry["count"] += 1
        entry["reasons"].add(reason)

    for original in findings:
        f = dict(original)
        raw_id = str(f.get("rule_id") or "")
        canonical = _canonical_rule_id(raw_id)
        f["rule_id"] = canonical
        if raw_id and raw_id != canonical:
            f["also_reported_as"] = [raw_id]
        if not _sources(f):
            # Infer before the canonical ID strips the DYN- prefix.
            f["source"] = next(iter(_engine_sources(original)))
        key = (canonical, _norm(f.get("evidence", ""))[:120], _norm(f.get("location", "")))
        if key in exact:
            _fold(exact[key], f, "exact", canonical)
            continue
        rule_hits = by_rule.setdefault(canonical, [])
        if canonical == "SCA-CVE":
            match = None
            f_aliases = _cve_aliases(f)
            f_dep = _norm(f.get("dependency") or f.get("location") or "")
            f_ver = _norm(f.get("version") or "")
            if f_aliases:
                for candidate in rule_hits:
                    c_aliases = _cve_aliases(candidate)
                    if f_aliases & c_aliases:
                        c_dep = _norm(candidate.get("dependency") or candidate.get("location") or "")
                        c_ver = _norm(candidate.get("version") or "")
                        f_base = Path(f_dep).name if f_dep else ""
                        c_base = Path(c_dep).name if c_dep else ""
                        dep_matches = not f_dep or not c_dep or f_dep == c_dep or (f_base and c_base and f_base == c_base)
                        ver_matches = not f_ver or not c_ver or f_ver == c_ver
                        if dep_matches and ver_matches:
                            match = candidate
                            break
            if match is not None:
                _fold(match, f, "cve", canonical)
                exact[key] = match
                continue
        elif "mobsf" in _sources(f):
            # Prefer folding engine duplicates into the local static/dynamic
            # finding rather than creating a second entry.
            match = next((m for m in rule_hits if "mobsf" not in _sources(m)), None)
            if match is not None:
                _fold(match, f, "mobsf", canonical)
                exact[key] = match
                continue
        else:
            # Fold a MobSF observation into our own finding, then handle the
            # static <-> dynamic case.  Both engines can independently report
            # the same canonical issue (e.g. CRYPTO-ECB / DYN-CRYPTO-ECB) and
            # must produce one finding with both sources.
            sources = _engine_sources(f)
            match = next((m for m in rule_hits if _sources(m) == {"mobsf"}), None)
            if match is None:
                for candidate in rule_hits:
                    other = _engine_sources(candidate)
                    if other & {"static", "dynamic"} and not (sources & other):
                        match = candidate
                        break
            if match is not None:
                _fold(match, f, "cross-engine", canonical)
                exact[key] = match
                continue
        merged.append(f)
        exact[key] = f
        rule_hits.append(f)

    if log_summary and merge_stats:
        total_folded = sum(v["count"] for v in merge_stats.values())
        ordered = sorted(merge_stats.items(), key=lambda kv: (-kv[1]["count"], kv[0]))
        parts = [
            f"{C.redact(rule_id)} x{info['count']} ({'+'.join(sorted(info['reasons']))})"
            for rule_id, info in ordered[:8]
        ]
        if len(ordered) > 8:
            parts.append(f"+{len(ordered) - 8} more rule(s)")
        C.info(
            f"deduplicated {total_folded} finding(s) ({len(findings)} -> {len(merged)}): {', '.join(parts)}",
            module="report",
        )
    return merged


def _active_weights(include_potential: bool = False, cfg: C.Config | dict | None = None) -> dict[str, float]:
    """Active evidence weighting per confidence band.

    When include_potential is True, all bands are weighted at 1.0 (unweighted).
    Otherwise, reads report.confidence_weights from config with fallback to CONF_WEIGHT.
    Guarded against partial dicts, non-numeric values, and out-of-range floats.
    """
    if include_potential:
        return {"confirmed": 1.0, "likely": 1.0, "potential": 1.0}
    weights = dict(CONF_WEIGHT)
    cfg_weights = (C.as_config(cfg).get("report") or {}).get("confidence_weights")
    if isinstance(cfg_weights, dict):
        for k in ("confirmed", "likely", "potential"):
            if k in cfg_weights:
                val = cfg_weights[k]
                num = None
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    num = float(val)
                elif isinstance(val, str):
                    try:
                        num = float(val)
                    except (ValueError, TypeError):
                        pass
                if num is not None:
                    weights[k] = min(1.0, max(0.0, num))
    return weights


def _is_refuted(f: dict) -> bool:
    """True if a finding has been refuted by runtime evidence arbitration."""
    return (f.get("arbitration") or {}).get("state") == "refuted_by_observation"


def _is_lead(f: dict) -> bool:
    """True if a finding is an unverified potential defect lead for analyst triage.

    Excludes positive defensive controls. All potential findings (including
    informational confirmation leads such as absence of pinning or flag secure,
    and demoted transformation checks) are segregated into Appendix B.
    Findings flagged as unreachable at runtime due to undeclared permissions
    are also segregated into Appendix B as analyst triage leads.
    """
    if _is_positive(f):
        return False
    if _is_refuted(f):
        return False
    sev = str(f.get("severity", "info")).lower()
    if sev not in SEV_WEIGHT:
        return False
    if f.get("reachability") == "permission_not_declared" and sev == "info":
        return True
    conf = str(f.get("confidence", "potential")).lower()
    return CONF_RANK.get(conf, 1) == 1


def partition_app_findings(
    app_findings: list[dict],
    include_potential: bool = False,
) -> tuple[list[dict], list[dict], list[dict]]:
    """Partition non-SDK findings into (primary, potential_leads, refuted)."""
    refuted = [f for f in app_findings if _is_refuted(f)]
    if include_potential:
        primary = [f for f in app_findings if not _is_refuted(f)]
        leads: list[dict] = []
    else:
        primary = [f for f in app_findings if not _is_lead(f) and not _is_refuted(f)]
        leads = [f for f in app_findings if _is_lead(f) and not _is_refuted(f)]
    return primary, leads, refuted


def _thirdparty_weight(cfg: C.Config | dict | None = None) -> float:
    val = C.as_config(cfg).get("scan.thirdparty_weight", 0.5)
    try:
        num = float(val)
        return min(1.0, max(0.0, num))
    except (ValueError, TypeError):
        return 0.5


def _sdk_findings_cap(cfg: C.Config | dict | None = None) -> int:
    val = C.as_config(cfg).get("scan.sdk_findings_cap", 20)
    try:
        num = int(val)
        return max(1, num)
    except (ValueError, TypeError):
        return 20


def _score(findings: list[dict], min_confidence: str = "potential",
           include_potential: bool = False,
           cfg: C.Config | dict | None = None) -> tuple[int, str]:
    counts: dict[str, int] = {}
    weighted: dict[str, float] = {}
    confident: dict[str, int] = {}

    weights = _active_weights(include_potential=include_potential, cfg=cfg)
    min_rank = CONF_RANK.get(str(min_confidence).lower(), 1)
    tp_weight = _thirdparty_weight(cfg=cfg)

    for f in _merge_duplicates(findings, cfg=cfg, log_summary=False):
        if f.get("positive") or f.get("suppressed"):
            # Suppressed findings are accepted risks recorded in
            # audit/baseline.json; they must not move the risk score.
            continue
        origin = f.get("origin", "app") or "app"
        if origin == "platform":
            # Platform code is excluded from the score.
            continue
        sev = str(f.get("severity", "info")).lower()
        if sev not in SEV_WEIGHT or sev == "info":
            continue
        conf = str(f.get("confidence", "potential")).lower()
        if CONF_RANK.get(conf, 1) < min_rank:
            continue

        counts[sev] = counts.get(sev, 0) + 1
        w = weights.get(conf, weights.get("potential", 0.35))
        if origin == "sdk":
            w *= tp_weight
        weighted[sev] = weighted.get(sev, 0.0) + w

        if include_potential or conf in ("confirmed", "likely"):
            if origin == "app" or sev == "critical":
                confident[sev] = confident.get(sev, 0) + 1

    if not weighted or not any(v > 0 for v in weighted.values()):
        return 100, "no material findings"

    penalty = 0.0
    for sev, count in weighted.items():
        weight = SEV_WEIGHT[sev]
        cap = SEV_CAP[sev]
        # Diminishing returns: the first issue of a class matters most, while
        # the total contribution asymptotically approaches the severity cap.
        penalty += cap * (1.0 - math.exp(-(count * weight) / cap))
    score = max(SCORE_FLOOR, min(100, round(100 - penalty)))
    rating = ("critical" if score < 30 else "poor" if score < 55 else
              "acceptable" if score < 75 else "good")

    # Severity clamps: the numeric curve must never let a critical issue look
    # acceptable (or two criticals look merely poor).  A score below 30 without
    # a critical finding in the confident bucket is labelled "critical (score)"
    # so the rating never asserts a critical defect that was not detected.  That
    # label describes the score, not a finding, so --fail-on continues to gate
    # on detected finding severity.
    critical = confident.get("critical", 0)
    high = confident.get("high", 0)
    if critical >= 2 or (critical == 1 and score < 30):
        score = min(score, 29)
        rating = "critical"
    elif critical == 1:
        score = min(score, 54)
        rating = "poor"
    elif score < 30:
        score = min(score, 29)
        rating = "critical (score)"
    elif high >= 1:
        score = min(score, 74)
        rating = "acceptable" if score >= 55 else "poor"
    return score, rating


def _format_weight(val: float) -> str:
    """Format confidence weight, preserving one decimal place for whole numbers (e.g. 1.0)."""
    return f"{val:.1f}" if val.is_integer() else f"{val:g}"


def _honesty_note(potential_count: int, weights: dict[str, float], include_potential: bool = False) -> str:
    if include_potential:
        return "Risk score unweighted (--include-potential active; potential leads weighted 1.0)."
    return (
        f"Risk score weights evidence (confirmed {_format_weight(weights['confirmed'])} / "
        f"likely {_format_weight(weights['likely'])} / potential {_format_weight(weights['potential'])}); "
        f"{potential_count} potential lead(s) are itemised in Appendix B and cannot gate the build."
    )


def _appendix_b(
    potential_leads: list[dict],
    weights: dict[str, float],
    include_potential: bool = False,
    cfg: C.Config | dict | None = None,
) -> str:
    """Render Appendix B listing heuristic potential leads segregated from primary findings."""
    pot_w = weights.get("potential", 0.35)
    policy = (
        f"Potential findings represent heuristic leads that carry reduced weight ({_format_weight(pot_w)}) "
        "in the risk score and cannot gate the build."
    )
    if include_potential:
        return (
            "\n## Appendix B — Analyst triage (unverified leads)\n\n"
            "**Count:** 0 (all leads included in primary findings via `--include-potential`)\n\n"
            f"_{policy}_\n\n"
            "None.\n"
        )
    count = len(potential_leads)
    blocks = "\n".join(_block(f, i, cfg=cfg) for i, f in enumerate(potential_leads, 1)) if potential_leads else "None.\n"
    return (
        f"\n## Appendix B — Analyst triage (unverified leads)\n\n"
        f"**Count:** {count}\n\n"
        f"_{policy}_\n\n"
        f"{blocks}"
    )


def _thirdparty_section(sdk_findings: list[dict], cap: int | None = None,
                        weight: float | None = None,
                        cfg: C.Config | dict | None = None) -> str:
    """Render the Third-Party Dependencies section grouped by package."""
    if not sdk_findings:
        return ""
    if cap is None:
        cap = _sdk_findings_cap(cfg=cfg)
    if weight is None:
        weight = _thirdparty_weight(cfg=cfg)

    by_pkg: dict[str, list[dict]] = {}
    for f in sdk_findings:
        pkg_name = f.get("sdk_package") or "unclassified-sdk"
        by_pkg.setdefault(pkg_name, []).append(f)

    pkg_blocks: list[str] = []
    idx = 1
    for raw_pkg in sorted(by_pkg.keys()):
        p_findings = by_pkg[raw_pkg]
        total = len(p_findings)
        itemised = p_findings[:cap]
        omitted = max(0, total - cap)
        pkg_name = C.redact(raw_pkg)

        sev_counts: dict[str, int] = {}
        for f in p_findings:
            s = f.get("severity", "info")
            sev_counts[s] = sev_counts.get(s, 0) + 1
        sev_summary = ", ".join(
            f"{count} {sev}" for sev, count in sorted(
                sev_counts.items(), key=lambda x: -C.SEV_ORDER.get(x[0], 0)
            )
        )

        blocks = "\n".join(_block(f, idx + i, cfg=cfg) for i, f in enumerate(itemised))
        idx += len(itemised)
        cap_note = f"\n_{omitted} findings in {pkg_name} not itemised (cap {cap})._\n" if omitted > 0 else ""
        pkg_blocks.append(
            f"### {pkg_name} ({total} finding(s) — {sev_summary})\n\n"
            f"{blocks}"
            f"{cap_note}"
        )

    w_str = _format_weight(weight)
    return (
        "\n## 4.1 Third-Party Dependencies\n\n"
        f"_Third-party SDK findings are weighted at {w_str} in the risk score "
        f"and capped at {cap} findings per package._\n\n"
        + "\n\n".join(pkg_blocks)
        + "\n"
    )


SEV_DOWNGRADE = {
    "critical": "high",
    "high": "medium",
    "medium": "low",
    "low": "info",
    "info": "info",
}

NO_CONFIRM_ON_INFO_RULES: set[str] = {
    "CRYPTO-LEGACY",
}


def apply_arbitration(findings: list[dict], observations: list[dict] | None = None,
                      cfg: C.Config | dict | None = None) -> list[dict]:
    """Merge dynamic control observations onto findings by canonical rule ID.

    Three-state evidence arbitration:
    - corroborated: dynamic observed the defect -> keep severity, elevate confidence to confirmed
    - refuted_by_observation: dynamic observed the defensive control -> downgrade 1 band and annotate
    - unverified: no dynamic observation on that rule -> unchanged

    Never removes findings; respects report.dynamic_arbitration config flag.
    """
    cfg_report = C.as_config(cfg).get("report") or {}
    if not cfg_report.get("dynamic_arbitration", True):
        return findings

    if observations is None:
        return findings

    obs_by_rule: dict[str, list[dict]] = {}
    for obs in observations:
        if not isinstance(obs, dict):
            continue
        rid = _canonical_rule_id(obs.get("rule_id", ""))
        obs_by_rule.setdefault(rid, []).append(obs)

    for f in findings:
        if f.get("arbitration"):
            continue
        cid = _canonical_rule_id(f.get("rule_id", ""))
        rule_obs = obs_by_rule.get(cid)
        if not rule_obs:
            continue

        corroborated_obs = [o for o in rule_obs if o.get("observation") == "corroborated"]
        refuted_obs = [o for o in rule_obs if o.get("observation") in ("refuted_by_observation", "refuted")]

        if corroborated_obs:
            best_obs = corroborated_obs[0]
            if cid in NO_CONFIRM_ON_INFO_RULES and str(f.get("severity", "info")).lower() == "info":
                pass
            else:
                f["confidence"] = "confirmed"
            f["arbitration"] = {
                "state": "corroborated",
                "evidence": best_obs.get("evidence", ""),
                "count": sum(o.get("count", 1) for o in corroborated_obs),
                "observation": best_obs,
            }
        elif refuted_obs:
            best_obs = refuted_obs[0]
            orig_sev = str(f.get("severity", "info")).lower()
            new_sev = SEV_DOWNGRADE.get(orig_sev, orig_sev)
            f["severity"] = new_sev
            f["arbitration"] = {
                "state": "refuted_by_observation",
                "original_severity": orig_sev,
                "downgraded_severity": new_sev,
                "evidence": best_obs.get("evidence", ""),
                "count": sum(o.get("count", 1) for o in refuted_obs),
                "observation": best_obs,
            }

    return findings


def _arbitration_section(refuted: list[dict]) -> str:
    """Render the Evidence arbitration section for findings downgraded by dynamic observation."""
    if not refuted:
        return ""
    lines = [
        "\n## Evidence arbitration\n",
        "Findings downgraded based on defensive controls observed on instrumented execution paths. "
        "One execution path cannot clear another path; findings are downgraded and annotated, never removed.\n",
    ]
    for f in refuted:
        arb = f.get("arbitration") or {}
        orig = arb.get("original_severity", f.get("severity"))
        curr = f.get("severity")
        loc = C.redact(str(f.get("location") or "unknown"))
        snip = (f.get("snippet") or "").strip().split("\n")[0]
        static_desc = snip or f.get("evidence") or f.get("title")
        static_desc = C.redact(str(static_desc))
        count = arb.get("count", 1)
        dyn_ev = C.redact(str(arb.get("evidence") or "defensive control observed"))
        status_desc = f"downgraded {orig} → {curr}" if orig != curr else f"refuted at {curr} severity"
        lines.append(
            f"- **{f['title']}** (`{f.get('rule_id')}`) — {status_desc}\n"
            f"  - static: {static_desc} at `{loc}`\n"
            f"  - dynamic: {dyn_ev} observed {count}×\n"
        )
    return "\n".join(lines)


def _clean_cell(val: str | None) -> str:
    if val is None:
        return "n/a"
    s = C.redact(str(val).strip())
    s = s.replace("\r", "").replace("\n", " ").replace("|", "\\|").replace("`", "'")
    return s or "n/a"


def _sbom_section(dependencies: list[dict], sca_ran: bool = True) -> str:
    """Render the Software Bill of Materials (SBOM) section."""
    if not sca_ran:
        return (
            "\n## Software Bill of Materials (SBOM)\n\n"
            "SCA stage was not run; bundled library inventory not assessed.\n"
        )
    if not dependencies:
        return (
            "\n## Software Bill of Materials (SBOM)\n\n"
            "No bundled libraries identified (DEX-only application).\n"
        )
    rows = []
    for d in dependencies:
        fn = _clean_cell(d.get("fileName"))
        ver = _clean_cell(d.get("version"))
        group = d.get("group")
        artifact = d.get("artifact")
        coord = _clean_cell(f"{group}:{artifact}" if (group and artifact) else None)
        sha1 = _clean_cell(d.get("sha1"))
        ids = d.get("identifiers") or []
        ids_str = _clean_cell(", ".join(str(i) for i in ids) if ids else None)
        rows.append(f"| `{fn}` | {ver} | {coord} | `{sha1}` | {ids_str} |")
    header = (
        "\n## Software Bill of Materials (SBOM)\n\n"
        "| Library | Version | Coordinates | SHA-1 | Identifiers |\n"
        "|---|---|---|---|---|\n"
    )
    return header + "\n".join(rows) + "\n"


def _table(findings: list[dict]) -> str:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
    lines = []
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {C.SEV_LABEL[sev]} | {counts.get(sev, 0)} |")
    return "\n".join(lines)


def _block(f: dict, idx: int, cfg: C.Config | dict | None = None) -> str:
    # Everything that reaches a report passes through common.redact(): ZAP
    # alerts embed the request URL (whose query string can carry ?token=...)
    # and ZAP's own evidence text, and evidence lines are built by every
    # engine.  Redaction is idempotent, so this is applied regardless of the
    # rule, on top of static.py's scan-time snippet redaction.
    f = redact_finding(f)
    loc = str(f.get("location") or "")
    ev = str(f.get("evidence") or "")
    # Dynamic findings carry the hooked method/class; keep it visible even
    # after the finding was canonicalised onto a static rule id.
    detail = f.get("method") or f.get("cls")
    if detail:
        ev += f" [runtime call: {C.redact(str(detail))}]"
    snip = (f.get("snippet") or "").strip()
    if snip:
        snip = C.redact(snip)
        snip = f"\n```text\n{snip[:600]}\n```"
    cve = f" (CVSS {f.get('cvss')})" if f.get("cvss") else ""
    cap = _evidence_locations_cap(cfg=cfg)
    files = f.get("files") or []
    extra = ""
    if files:
        safe_files = [str(x).replace("`", "'") for x in files[:cap]]
        extra = "\n**Files:** " + ", ".join(f"`{x}`" for x in safe_files)
        if len(files) > cap:
            extra += f" _(truncated; cap {cap})_"
    f_extra = f.get("extra") if isinstance(f.get("extra"), dict) else {}
    raw_locs = f.get("locations") or f_extra.get("locations") or []
    is_loc_trunc = bool(
        f.get("locations_truncated")
        or f_extra.get("locations_truncated")
        or len(raw_locs) > cap
    )
    if raw_locs:
        more = []
        for item in raw_locs[:cap]:
            if not isinstance(item, dict) or not item.get("file"):
                continue
            fname = str(item["file"]).replace("`", "'")
            line = item.get("line")
            more.append(f"`{fname}:{line}`" if line else f"`{fname}`")
        if more:
            trunc_note = f" _(truncated; cap {cap})_" if is_loc_trunc else ""
            extra += "\n**More:** " + ", ".join(more) + trunc_note
        elif is_loc_trunc:
            extra += f"\n**More:** _(additional locations truncated; cap {cap})_"
    elif is_loc_trunc:
        extra += f"\n**More:** _(additional locations truncated; cap {cap})_"

    cwe = f.get("cwe") or f.get("cwes") or ""
    if isinstance(cwe, (list, tuple)):
        cwe = ", ".join(str(c.get("id") if isinstance(c, dict) else c) for c in cwe)
    lines = []
    for label, key in (("CWE", None), ("Description", "description"),
                       ("Impact", "impact"), ("Remediation", "remediation"),
                       ("Verification", "verify")):
        value = cwe if key is None else f.get(key)
        if value:
            lines.append(f"- **{label}:** {value}")
    arb = f.get("arbitration") or {}
    arb_state = arb.get("state")
    if arb_state == "corroborated":
        lines.append(f"- **Arbitration:** Corroborated by runtime observation ({C.redact(str(arb.get('evidence')))})")
    elif arb_state == "refuted_by_observation":
        lines.append(f"- **Arbitration:** Downgraded from {arb.get('original_severity')} based on runtime observation ({C.redact(str(arb.get('evidence')))})")
    metadata = ("\n" + "\n".join(lines)) if lines else ""
    reach = f.get("reachability_annotation")
    if not reach and f.get("reachability") == "permission_not_declared":
        rid = _canonical_rule_id(str(f.get("rule_id") or ""))
        req = RC.PERMISSION_REQUIREMENTS.get(rid)
        if req:
            req_perms, _ = req
            short_names = " or ".join(p.split(".")[-1] for p in req_perms)
            reach = f"(unreachable at runtime — no {short_names} declared)"
    reach_suffix = f" {reach}" if reach else ""
    title = f"{f['title']}{reach_suffix}"
    note_line = f"\n- **Note:** {C.redact(str(f['note']))}" if f.get("note") else ""
    alias_line = f"\n- **Also Reported As:** {', '.join(f['also_reported_as'])}" if f.get("also_reported_as") else ""
    occ = _occurrence_count(f)
    occ_line = f"\n- **Occurrences:** {occ}" if occ > 1 else ""
    return f"""### {idx}. {title}

- **ID:** {f.get('rule_id')}{alias_line}
- **Severity:** {C.SEV_LABEL.get(f.get('severity', 'info'), f.get('severity'))}
- **MASVS:** {f.get('masvs') or '—'}
- **Confidence:** {f.get('confidence', 'potential')}
- **Source:** {f.get('source', 'static')}
- **Location:** `{loc}`{occ_line}
- **Evidence:** {ev}{cve}{extra}{metadata}{snip}{note_line}
"""


_CODE_RULES_BY_ID = {
    r["id"]: r for r in list(RC.NATIVE_RULES) + list(RC.SMALI_RULES) + list(RC.RULES)
}


def _backfill_metadata(f: dict) -> dict:
    """Fill missing rule metadata from the rule tables, keyed by canonical id.

    Dynamic and ZAP findings carry no remediation/verify of their own; a
    dynamic-only observation of a rule that also exists statically (e.g.
    DYN-PRIV-SMS -> PRIV-SMS) must still render Impact/Remediation/Verify.
    Code rules keep their prose in the RULES dicts (note/cwe), manifest rules
    in MANIFEST_RULES; RULE_META only carries remediation/verify.
    """
    rid = _canonical_rule_id(str(f.get("rule_id") or ""))
    meta = RC.RULE_META.get(rid) or RM.MANIFEST_RULES.get(rid) or {}
    rule = _CODE_RULES_BY_ID.get(rid) or {}
    note = rule.get("note") or ""
    fallbacks = {
        "description": meta.get("description") or note,
        "impact": meta.get("impact") or note,
        "remediation": meta.get("remediation") or "",
        "verify": meta.get("verify") or "",
        "cwe": meta.get("cwe") or rule.get("cwe") or "",
    }
    for key, val in fallbacks.items():
        if val and not str(f.get(key) or "").strip():
            f[key] = val
    # Engine-local ids (DYN-*, ZAP-*) have no rule-table entry; give them a
    # generic action instead of rendering an empty Remediation/Verification.
    raw = str(f.get("rule_id") or "")
    if raw.upper().startswith(("DYN-", "ZAP-")):
        if not str(f.get("remediation") or "").strip():
            f["remediation"] = ("Re-run the dynamic/proxy stage so this surface is actually "
                                "observed; until then treat the absence of evidence as a coverage gap, not a pass.")
        if not str(f.get("verify") or "").strip():
            f["verify"] = ("Confirm the corresponding hook installs and fires (no DYN-COVERAGE-GAP/"
                           "DYN-HOOK-ERROR) and that the event appears in dynamic/events.json.")
    elif raw.upper().startswith("SCA-"):
        if not str(f.get("remediation") or "").strip():
            f["remediation"] = ("Upgrade the vulnerable dependency to a patched version or "
                                "replace it with an actively maintained alternative.")
        if not str(f.get("verify") or "").strip():
            f["verify"] = ("Confirm the dependency version in the build configuration (build.gradle) "
                           "is updated and rerun the SCA scan.")
    return f


def load_findings(slug: str, cfg: C.Config | dict | None = None) -> list[dict]:
    c = C.as_config(cfg)
    base = C.work_dir(cfg=c) / slug
    out: list[dict] = []
    for name in ("static.json", "sca.json", "mobsf.json"):
        d = C.read_json(base / name)
        if d and d.get("findings"):
            src = name.split(".")[0]
            for f in d["findings"]:
                if not isinstance(f, dict):
                    C.warn(f"{src}: rejected non-object finding")
                    continue
                item = dict(f)
                item.setdefault("source", src)
                try:
                    out.append(SC.adapt_finding(item, engine=src, artefact=name).to_v1())
                except SC.SchemaValidationError as exc:
                    C.warn(f"{src}: rejected invalid finding: {exc}")
    dyn = C.read_json(base / "dynamic" / "findings.json")
    if dyn:
        for f in dyn.get("findings", []):
            try:
                out.append(SC.from_dynamic(f, artefact="dynamic/findings.json").to_v1())
            except SC.SchemaValidationError as exc:
                C.warn(f"dynamic: rejected invalid finding: {exc}")
    zapd = C.read_json(base / "dynamic" / "zap" / "zap_passive.json")
    if zapd:
        for a in zapd.get("alerts", []):
            try:
                out.append(SC.from_zap(a, artefact="dynamic/zap/zap_passive.json").to_v1())
            except SC.SchemaValidationError as exc:
                C.warn(f"zap: rejected invalid alert: {exc}")
    plugin_files: list[Path] = []
    if base.is_dir():
        for p in sorted(base.glob("findings.*.json")):
            if p.name != "findings.all.json":
                plugin_files.append(p)
    # findings.apkid.json and other subprocess plugin outputs load through SC.from_plugin
    for p in plugin_files:
        pdata = C.read_json(p)
        if not isinstance(pdata, dict) or not pdata.get("findings"):
            continue
        eng = str(pdata.get("engine") or p.name.split(".")[1] or "plugin").strip()
        for item in pdata.get("findings", []):
            if not isinstance(item, dict):
                C.warn(f"{eng}: rejected non-object plugin finding")
                continue
            try:
                out.append(SC.from_plugin(item, engine=eng, artefact=p.name).to_v1())
            except SC.SchemaValidationError as exc:
                C.warn(f"{eng}: rejected invalid plugin finding: {exc}")
    out = [_backfill_metadata(f) for f in out]
    pkg = str((C.read_json(C.work_dir(cfg=c) / slug / "inventory.json") or {}).get("package") or "")
    # Apply baseline before canonicalisation so raw engine rule IDs (e.g.
    # MOBSF-* / DYN-*) and pre-merge finding_id entries match directly.
    apply_baseline(out, package=pkg or None, cfg=c)
    uniq = _merge_duplicates(out, cfg=c)
    obs_file = base / "dynamic" / "observations.json"
    observations = C.read_json(obs_file) if obs_file.exists() else None
    if isinstance(observations, dict):
        observations = observations.get("observations", [])
    if isinstance(observations, list):
        apply_arbitration(uniq, observations, cfg=c)
    return sorted(uniq, key=lambda f: -C.SEV_ORDER.get(f.get("severity", "info"), 0))


class RenderResult(NamedTuple):
    """Result of render_app: (report_path, findings)."""
    path: Path
    findings: list[dict]


class _SafeDict(dict):
    _OPTIONAL_KEYS = frozenset({"rule_summary", "control_coverage", "static_limit"})

    def __missing__(self, key: str) -> str:
        if key not in self._OPTIONAL_KEYS:
            C.warn(f"report template missing expected context key: '{key}'")
        return ""


def redact_finding(f: dict) -> dict:
    """Return a deep copy of finding with all string values redacted."""
    return C.redact_data(dict(f)) if isinstance(f, dict) else C.redact_data(f)


_PRE_RENDERED_SECTIONS = frozenset({
    "findings",
    "appendix_b",
    "third_party",
    "suppressed",
    "arbitration_section",
    "sbom_section",
    "positives",
    "masvs_table",
    "control_coverage",
    "rule_summary",
    "coverage",
})


def render_markdown(findings: list[dict], context: dict | None = None,
                    cfg: C.Config | dict | None = None) -> str:
    """Render findings into Markdown report format."""
    if context:
        safe_ctx = {}
        for k, v in context.items():
            if k in _PRE_RENDERED_SECTIONS:
                safe_ctx[k] = v
            else:
                safe_ctx[k] = C.redact_data(v)
        return TEMPLATE.format_map(_SafeDict(safe_ctx))
    lines = ["# SecAudit Report", "", f"Total findings: {len(findings)}", ""]
    for i, f in enumerate(findings, 1):
        lines.append(_block(f, i, cfg=cfg))
    return "\n".join(lines)


def _ensure_canonical_v1(f: dict) -> dict:
    if isinstance(f, dict) and f.get("finding_id") and f.get("schema_version"):
        return f
    try:
        return SC.adapt_finding(f).to_v1()
    except SC.SchemaValidationError as exc:
        C.warn(f"report: finding failed canonical normalization: {exc}")
        return f


def _as_v1(f: dict) -> dict:
    """Convert canonical schema v2 dicts to flat v1 dicts for renderers."""
    if isinstance(f, dict) and isinstance(f.get("evidence"), dict):
        try:
            return SC.Finding.from_dict(f).to_v1()
        except SC.SchemaValidationError as exc:
            C.warn(f"report: canonical finding failed conversion: {exc}")
    return f


def render_json(findings: list[dict], context: dict | None = None) -> str:
    """Render findings and metadata into machine-readable JSON format."""
    raw_ctx = context or {}
    ctx = {k: v for k, v in raw_ctx.items()
           if k not in ("suppressed_findings", "potential_leads", "rule_summary", "control_coverage")
           and isinstance(v, (str, int, float, bool, list, dict))}
    redacted_ctx = redact_finding(ctx)
    redacted_findings = [redact_finding(_ensure_canonical_v1(f)) for f in findings]
    doc: dict[str, Any] = {
        "schema_version": SC.SCHEMA_VERSION,
        "metadata": redacted_ctx,
        "findings": redacted_findings,
    }
    if "suppressed_findings" in raw_ctx and isinstance(raw_ctx["suppressed_findings"], list):
        doc["suppressed"] = [redact_finding(_ensure_canonical_v1(f)) for f in raw_ctx["suppressed_findings"]]
    if "potential_leads" in raw_ctx and isinstance(raw_ctx["potential_leads"], list):
        doc["leads"] = [redact_finding(_ensure_canonical_v1(f)) for f in raw_ctx["potential_leads"]]
    return json.dumps(doc, indent=2, default=str)


def _sarif_masvs_taxonomy() -> tuple[dict[str, Any], dict[str, int]]:
    """Build the OWASP MASVS v2.1.0 SARIF taxonomy component and control index map."""
    controls: list[dict[str, str]] = []
    try:
        from . import masvs_taxonomy as MT
        doc = MT.load_catalog("masvs_v2.json")
        for c in doc.get("controls", []):
            if not isinstance(c, dict):
                continue
            cid = str(c.get("id") or "").strip()
            if cid:
                controls.append({
                    "id": cid,
                    "name": cid,
                    "shortDescription": {"text": str(c.get("statement") or cid)},
                })
        if not controls:
            C.warn("sarif: MASVS taxonomy catalog yielded no controls; omitting taxonomy taxa", module="report")
    except (ImportError, FileNotFoundError, OSError, AttributeError, KeyError, ValueError, TypeError) as exc:
        C.warn(f"sarif: unable to load MASVS taxonomy ({exc}); omitting taxonomy taxa", module="report")
        controls = []
    idx_map = {c["id"]: i for i, c in enumerate(controls)}
    taxonomy: dict[str, Any] = {
        "name": "OWASP-MASVS",
        "version": "2.1.0",
        "organization": "OWASP",
        "informationUri": "https://mas.owasp.org/MASVS/",
        "shortDescription": {
            "text": "OWASP Mobile Application Security Verification Standard (MASVS) v2.1.0",
        },
    }
    if controls:
        taxonomy["taxa"] = controls
    return taxonomy, idx_map


def _sarif_rule_metadata(
    f: dict,
    rule_id: str,
    sev: str,
    level: str,
    masvs_idx: dict[str, int],
) -> dict[str, Any]:
    """Build a SARIF reportingDescriptor with helpUri, tags, and MASVS relationship."""
    title = str(f.get("title", rule_id))
    desc = str(f.get("description") or f.get("impact") or title)
    remediation = str(f.get("remediation") or "")

    tax = f.get("taxonomy") if isinstance(f.get("taxonomy"), dict) else {}
    masvs_list = [str(x).strip() for x in (tax.get("masvs") or []) if str(x).strip()]
    if not masvs_list and f.get("masvs"):
        masvs_list = [str(f["masvs"]).strip()]
    maswe_list = [str(x).strip() for x in (tax.get("maswe") or []) if str(x).strip()]
    cwe_list = [str(x).strip() for x in (tax.get("cwe") or []) if str(x).strip()]
    if not cwe_list and f.get("cwe"):
        raw_cwe = str(f["cwe"]).strip()
        if raw_cwe and raw_cwe != "None":
            cwe_list = [raw_cwe]

    primary_masvs = next((m for m in masvs_list if m.startswith("MASVS-")), "")
    if primary_masvs:
        help_uri = f"https://mas.owasp.org/MASVS/controls/{primary_masvs}"
    elif cwe_list and re.search(r"(\d+)", cwe_list[0]):
        cwe_num = re.search(r"(\d+)", cwe_list[0]).group(1)
        help_uri = f"https://cwe.mitre.org/data/definitions/{cwe_num}.html"
    else:
        help_uri = "https://github.com/0Dev/SecAudit#rules"

    tags: list[str] = ["security", "android"]
    for item in masvs_list + maswe_list + cwe_list:
        if item and item not in tags:
            tags.append(item)

    rule_entry: dict[str, Any] = {
        "id": rule_id,
        "name": re.sub(r"[^A-Za-z0-9_]+", "_", title).strip("_") or rule_id,
        "shortDescription": {"text": title},
        "fullDescription": {"text": desc},
        "defaultConfiguration": {"level": level},
        "helpUri": help_uri,
        "properties": {
            "security-severity": (
                "9.0" if sev == "critical"
                else "7.0" if sev == "high"
                else "4.0" if sev == "medium"
                else "2.0"
            ),
            "tags": tags,
        },
    }
    if remediation:
        rule_entry["help"] = {"text": remediation}
    relationships = []
    for ctrl in masvs_list:
        if ctrl in masvs_idx:
            relationships.append({
                "target": {
                    "id": ctrl,
                    "index": masvs_idx[ctrl],
                    "toolComponent": {"name": "OWASP-MASVS", "index": 0},
                },
                "kinds": ["relevant"],
            })
    if relationships:
        rule_entry["relationships"] = relationships
    return rule_entry


def _sarif_dynamic_discriminator(f: dict, rule_id: str, loc_uri: str) -> str:
    """Return a non-empty discriminator for runtime/dynamic findings, or '' for static file hits."""
    sources = _sources(f)
    is_dynamic = (
        "dynamic" in sources
        or rule_id.upper().startswith("DYN-")
        or loc_uri == "runtime"
    )
    if not is_dynamic:
        return ""
    cls_val = str(f.get("cls") or "").strip()
    method_val = str(f.get("method") or "").strip()
    ev_key = str(f.get("event") or "").strip()
    parts = [p for p in (cls_val, method_val, ev_key) if p]
    if parts:
        return "#".join(parts)
    ent = f.get("entity")
    if isinstance(ent, dict):
        ent_id = str(ent.get("id") or "").strip()
        if ent_id and ent_id != f"{rule_id}@runtime":
            return ent_id
    ev_text = str(f.get("evidence") or "").strip()
    if ev_text:
        return f"ev:{hashlib.sha256(ev_text.encode('utf-8')).hexdigest()}"
    return str(f.get("finding_id") or "runtime")


def render_sarif(findings: list[dict], context: dict | None = None) -> str:
    """Render findings into SARIF 2.1.0 JSON format."""
    sev_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    masvs_taxonomy, masvs_idx = _sarif_masvs_taxonomy()
    sarif_rules: dict[str, dict] = {}
    sarif_results: list[dict] = []

    for raw_f in findings:
        f = redact_finding(raw_f)
        rule_id = str(f.get("rule_id", "UNKNOWN"))
        title = str(f.get("title", rule_id))
        sev = str(f.get("severity", "info")).lower()
        level = sev_map.get(sev, "note")

        if rule_id not in sarif_rules:
            sarif_rules[rule_id] = _sarif_rule_metadata(f, rule_id, sev, level, masvs_idx)

        locations = []
        raw_locs = f.get("locations") or []
        if not raw_locs and f.get("location"):
            raw_locs = [{"file": f.get("location")}]

        for loc in raw_locs:
            if isinstance(loc, dict):
                file_str = str(loc.get("file", ""))
                line_val = loc.get("line")
            else:
                file_str = str(loc)
                line_val = None

            if ":" in file_str and not line_val:
                parts = file_str.rsplit(":", 1)
                if parts[1].isdigit():
                    file_str, line_val = parts[0], int(parts[1])

            artifact_loc = {"uri": file_str or "unknown"}
            region: dict = {}
            if line_val:
                try:
                    line_int = int(line_val)
                    if line_int > 0:
                        region["startLine"] = line_int
                except (ValueError, TypeError):
                    pass

            loc_entry: dict = {
                "physicalLocation": {
                    "artifactLocation": artifact_loc,
                }
            }
            if region:
                loc_entry["physicalLocation"]["region"] = region
            locations.append(loc_entry)

        if not locations:
            locations = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": "unknown"}
                }
            }]

        first_loc = locations[0]["physicalLocation"]
        loc_uri = first_loc["artifactLocation"]["uri"]
        loc_line = first_loc.get("region", {}).get("startLine", 1)
        disc = _sarif_dynamic_discriminator(f, rule_id, loc_uri)
        fp_src = f"{rule_id}:{loc_uri}:{loc_line}:{disc}" if disc else f"{rule_id}:{loc_uri}:{loc_line}"
        fp_hash = hashlib.sha256(fp_src.encode()).hexdigest()

        result_entry = {
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": f"{title}: {f.get('evidence', '')}" if f.get("evidence") else title
            },
            "locations": locations,
            "partialFingerprints": {
                "primaryLocationHash": fp_hash,
            },
        }
        sarif_results.append(result_entry)

    sarif_doc = {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos02/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SecAudit",
                        "version": C.package_version(),
                        "informationUri": "https://github.com/0Dev/SecAudit",
                        "rules": list(sarif_rules.values()),
                    }
                },
                "taxonomies": [masvs_taxonomy],
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)


def _markdown_to_html(text: str) -> str:
    lines = text.splitlines()
    out = []
    in_code = False
    code_lines = []
    in_table = False
    table_header = True
    in_list = False

    def close_blocks():
        nonlocal in_table, in_list, table_header
        res = []
        if in_table:
            res.append("</table>")
            in_table = False
            table_header = True
        if in_list:
            res.append("</ul>")
            in_list = False
        return res

    for line in lines:
        s = line.strip()
        if s.startswith("```"):
            if in_code:
                out.append("<pre><code>" + html.escape("\n".join(code_lines)) + "</code></pre>")
                code_lines = []
                in_code = False
            else:
                out.extend(close_blocks())
                in_code = True
            continue
        if in_code:
            code_lines.append(line)
            continue

        if s.startswith("|") and s.endswith("|"):
            if not in_table:
                out.extend(close_blocks())
                out.append("<table>")
                in_table = True
                table_header = True
            cells = [c.strip() for c in s[1:-1].split("|")]
            if all(re.match(r"^:?-+:?$", c) for c in cells):
                table_header = False
                continue
            tag = "th" if table_header else "td"
            row = "".join(f"<{tag}>" + html.escape(c) + f"</{tag}>" for c in cells)
            out.append(f"<tr>{row}</tr>")
            continue
        elif in_table:
            out.extend(close_blocks())

        if s.startswith("- "):
            if not in_list:
                out.extend(close_blocks())
                out.append("<ul>")
                in_list = True
            item = html.escape(s[2:])
            item = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", item)
            item = re.sub(r"`([^`]+)`", r"<code>\1</code>", item)
            out.append(f"<li>{item}</li>")
            continue
        elif in_list:
            out.extend(close_blocks())

        if s.startswith("#"):
            out.extend(close_blocks())
            m = re.match(r"^(#+)\s*(.*)$", s)
            if m:
                level = min(6, len(m.group(1)))
                htext = html.escape(m.group(2))
                out.append(f"<h{level}>{htext}</h{level}>")
                continue

        if s.startswith(">"):
            out.extend(close_blocks())
            btext = html.escape(s[1:].strip())
            out.append(f"<blockquote>{btext}</blockquote>")
            continue

        if not s:
            out.extend(close_blocks())
            continue

        out.extend(close_blocks())
        p = html.escape(s)
        p = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", p)
        p = re.sub(r"`([^`]+)`", r"<code>\1</code>", p)
        out.append(f"<p>{p}</p>")

    out.extend(close_blocks())
    return "\n".join(out)


def render_html(findings: list[dict], context: dict | None = None,
                cfg: C.Config | dict | None = None) -> str:
    """Render findings into self-contained HTML report format."""
    md_text = render_markdown(findings, context=context, cfg=cfg)
    title = C.redact(str((context or {}).get("pkg", "SecAudit Report")))
    body_html = _markdown_to_html(md_text)
    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n"
        f"<title>SecAudit Report - {html.escape(str(title))}</title>\n"
        "<style>\n"
        "body { font-family: -apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, Helvetica, Arial, sans-serif; line-height: 1.6; color: #24292e; max-width: 960px; margin: 40px auto; padding: 0 20px; }\n"
        "h1, h2, h3, h4 { border-bottom: 1px solid #eaecef; padding-bottom: 0.3em; margin-top: 24px; margin-bottom: 16px; }\n"
        "table { border-collapse: collapse; width: 100%; margin: 16px 0; }\n"
        "th, td { border: 1px solid #dfe2e5; padding: 6px 13px; text-align: left; }\n"
        "th { background-color: #f6f8fa; font-weight: 600; }\n"
        "tr:nth-child(2n) { background-color: #f8f8f8; }\n"
        "code { background-color: rgba(27,31,35,0.05); border-radius: 3px; padding: 0.2em 0.4em; font-family: monospace; font-size: 85%; }\n"
        "pre { background-color: #f6f8fa; border-radius: 3px; padding: 16px; overflow: auto; line-height: 1.45; }\n"
        "pre code { background-color: transparent; padding: 0; }\n"
        "blockquote { margin: 0; padding: 0 1em; color: #6a737d; border-left: 0.25em solid #dfe2e5; }\n"
        "ul { padding-left: 2em; }\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        f"{body_html}\n"
        "</body>\n"
        "</html>\n"
    )


def render(findings: list[dict], fmt: str = "markdown", context: dict | None = None,
           cfg: C.Config | dict | None = None) -> str:
    """Render findings behind a unified format dispatch."""
    norm_findings = [_as_v1(f) for f in findings]
    fmt_norm = str(fmt).lower().strip()
    if fmt_norm in ("markdown", "md"):
        return render_markdown(norm_findings, context=context, cfg=cfg)
    elif fmt_norm == "json":
        return render_json(norm_findings, context=context)
    elif fmt_norm == "sarif":
        return render_sarif(norm_findings, context=context)
    elif fmt_norm == "html":
        return render_html(norm_findings, context=context, cfg=cfg)
    raise ValueError(f"unsupported report format: '{fmt}' (supported: markdown, json, sarif, html)")


def render_app(apk: Path, include_potential: bool = False,
               cfg: C.Config | dict | None = None,
               fmt: str = "markdown") -> RenderResult:
    c = C.as_config(cfg)
    slug = C.workdir_for(apk, cfg=c).name
    findings = [redact_finding(f) for f in load_findings(slug, cfg=c)]
    active = _active(findings)
    suppressed = [f for f in findings if f.get("suppressed")]
    inv = C.read_json(C.work_dir(cfg=c) / slug / "inventory.json") or {}
    score, rating = _score(findings, include_potential=include_potential, cfg=c)
    pos = [f for f in active if _is_positive(f)]
    pos_block = "\n".join(f"- {C.redact(str(f['title']))} — {C.redact(str(f.get('evidence') or ''))}"
                          for f in pos[:10]) or "- none detected"
    weights = _active_weights(include_potential=include_potential, cfg=c)
    sdk_findings = [f for f in active if f.get("origin") == "sdk"]
    app_findings = [f for f in active if f.get("origin") != "sdk"]
    primary, potential_leads, refuted = partition_app_findings(app_findings, include_potential=include_potential)
    honesty_note = _honesty_note(len(potential_leads), weights=weights, include_potential=include_potential)

    sev_table = _table(primary)
    if potential_leads:
        sev_table += f"\n| Heuristic leads (Appendix B) | {len(potential_leads)} |"
    if sdk_findings:
        sev_table += f"\n| Third-party SDK findings | {len(sdk_findings)} |"
    if suppressed:
        sev_table += f"\n| Suppressed (accepted risk) | {len(suppressed)} |"
    if refuted:
        sev_table += f"\n| Evidence arbitration (downgraded) | {len(refuted)} |"
    def _format_sup_line(f: dict) -> str:
        sup = f.get("suppression") or {}
        reason = C.redact(str(sup.get("reason") or "accepted risk"))
        scope_str = C.redact(str(sup.get("scope") or "all packages"))
        expires_str = C.redact(str(sup.get("expires") or "none"))
        legacy_tag = " — `[legacy_scope=true]`" if sup.get("legacy_scope") else ""
        signoff = (
            f" — signed off by {C.redact(str(sup.get('by')))}"
            + (f" on {C.redact(str(sup.get('date')))}" if sup.get("date") else "")
            if sup.get("by") else ""
        )
        return (
            f"- **{C.redact(str(f['title']))}** (`{f.get('rule_id')}`) — "
            f"{reason} — scope: `{scope_str}` — expires: `{expires_str}`"
            f"{legacy_tag}{signoff}"
        )

    sup_block = "\n".join(_format_sup_line(f) for f in suppressed)
    pkg_name = str(inv.get("package") or "")
    v2_enabled = bool(c.get("report.baseline_v2", True))
    expired_entries = _expired_baseline_entries(package=pkg_name or None) if v2_enabled else []
    expired_block = ""
    if expired_entries:
        exp_lines = []
        for ex in expired_entries:
            ex_id = _entry_label(ex)
            ex_pkg = str(ex.get("package") or "all packages")
            ex_date = str(ex.get("expires") or "")
            ex_reason = C.redact(str(ex.get("reason") or "accepted risk"))
            exp_lines.append(
                f"- `{C.redact(ex_id)}` (package: `{C.redact(ex_pkg)}`, expired: `{C.redact(ex_date)}`) — "
                f"{ex_reason} — **not applied**"
            )
        expired_block = "\n### Expired baseline entries (not applied)\n\n" + "\n".join(exp_lines) + "\n"

    sup_section = ""
    if suppressed or expired_entries:
        sup_section = ("\n## 7. Suppressed findings (accepted risk)\n\n"
                       "Listed for completeness; excluded from the score and summary "
                       "tables.  Edit `audit/baseline.json` to change the list.\n\n"
                       + (sup_block + "\n" if sup_block else "_No active suppressions applied._\n")
                       + expired_block)

    ver = ""
    badging = (inv.get("badging") or {}).get("lines", {})
    pkg_line = (badging.get("package") or [""])[0]
    m = re.search(r"versionName='([^']+)'", pkg_line)
    if m:
        ver = m.group(1)
    elif badging.get("versionName"):
        ver = badging["versionName"][0]
    # Which engines produced this app's results, and how old they are.  The
    # apktool/jadx trees are gone after `clean`, but every stage's result JSON
    # survives it, so coverage stays truthful through the whole lifecycle.
    status = COV.stage_status(C.work_dir(cfg=c) / slug, stale_after_days=_stale_after_days(cfg=c))
    _, cov_doc = CE.write_coverage(
        C.work_dir(cfg=c) / slug,
        findings,
        package=inv.get("package") or slug,
        stage_status=status,
        stale_after_days=_stale_after_days(cfg=c),
    )
    framework = _framework_of(inv, slug, cfg=c)
    appendix_b = _appendix_b(potential_leads, weights=weights, include_potential=include_potential, cfg=c)
    tp_weight = _thirdparty_weight(cfg=c)
    tp_cap = _sdk_findings_cap(cfg=c)
    tp_section = _thirdparty_section(sdk_findings, cap=tp_cap, weight=tp_weight, cfg=c)
    tp_limit = ""
    if sdk_findings:
        tp_limit = (f"- Third-party SDK findings are weighted at {_format_weight(tp_weight)} "
                    f"and itemisation is capped at {tp_cap} findings per package.\n")
    static_data = C.read_json(C.work_dir(cfg=c) / slug / "static.json") or {}
    static_cov = static_data.get("coverage") if isinstance(static_data, dict) else None
    static_limit = _static_coverage_limit(static_cov)
    arbitration_section = _arbitration_section(refuted)
    sca_file = C.work_dir(cfg=c) / slug / "sca.json"
    sca_data = C.read_json(sca_file)
    has_sca = bool(sca_file.exists() and isinstance(sca_data, dict))
    has_dependencies = bool(has_sca and "dependencies" in sca_data)
    dependencies = (sca_data.get("dependencies") or []) if has_dependencies else []
    sbom_section = _sbom_section(dependencies, sca_ran=has_dependencies)
    db_state = str(sca_data.get("db_state") or "") if has_sca else ""
    coverage_notes = ""
    for s in status.values():
        if not s.get("ran") and s.get("reason"):
            coverage_notes += f"\n\n_Coverage note ({s['stage']}): not run: {s['stage']} ({s['reason']})._"
    if "osv: not run" in db_state:
        m = re.search(r"osv:\s*not run(?:\s*\([^)]*\))?", db_state)
        reason = m.group(0) if m else "osv: not run (offline/disabled)"
        coverage_notes += f"\n\n_Coverage note (SCA): {reason}._"
    elif "osv: failed" in db_state:
        m = re.search(r"osv:\s*failed(?:\s*\([^)]*\))?", db_state)
        reason = m.group(0) if m else "osv: failed"
        coverage_notes += f"\n\n_Coverage note (SCA): {reason}._"
    elif "osv: queried" in db_state:
        m = re.search(r"osv:\s*queried(?:\s*\([^)]*\))?", db_state)
        reason = m.group(0) if m else "osv: queried"
        coverage_notes += f"\n\n_Coverage note (SCA): {reason}._"

    context = {
        "pkg": inv.get("package") or slug,
        "version": ver,
        "apk": str(apk),
        "sha": inv.get("sha256", "n/a"),
        "ts": C.now_iso(),
        "sev_table": sev_table,
        "engagement": _engagement_block(cfg=c),
        "masvs_table": _masvs_table(app_findings),
        "score": score,
        "rating": rating,
        "positives": pos_block,
        "coverage": COV.coverage_table(status),
        "coverage_notes": coverage_notes,
        "control_coverage": CE.render_control_coverage_section(cov_doc),
        "control_coverage_summary": cov_doc["summary"],
        "rule_summary": _rule_occurrences_section(primary),
        "rule_occurrences": _rule_occurrences(primary),
        "zap_scope": _zap_scope_note(cfg=c),
        "framework": _framework_block(framework),
        "framework_limit": _framework_limit(framework),
        "findings": "\n".join(_block(f, i, cfg=c) for i, f in enumerate(primary, 1)) or "None.",
        "third_party": tp_section,
        "third_party_limit": tp_limit,
        "static_limit": static_limit,
        "suppressed": sup_section,
        "suppressed_findings": [redact_finding(f) for f in suppressed],
        "potential_leads": [redact_finding(f) for f in potential_leads],
        "arbitration_section": arbitration_section,
        "sbom_section": sbom_section,
        "honesty_note": honesty_note,
        "appendix_b": appendix_b,
    }
    curated_findings = primary
    text = render(curated_findings, fmt=fmt, context=context, cfg=c)
    ext_map = {"markdown": "md", "md": "md", "json": "json", "sarif": "sarif", "html": "html"}
    ext = ext_map.get(fmt.lower(), "md")
    out = C.reports_dir(cfg=c) / f"{slug}-report.{ext}"
    out.write_text(text, encoding="utf-8")
    redacted_all = [redact_finding(f) for f in findings]
    C.write_json(C.reports_dir(cfg=c) / f"{slug}-findings.json", redacted_all)
    # Persist findings.all.json through the same write-time redaction boundary.
    C.write_json(C.work_dir(cfg=c) / slug / "findings.all.json", redacted_all)
    return RenderResult(out, findings)


def _parse_existing_summary(text: str) -> tuple[dict[str, str], dict[str, str]]:
    """Extract existing application rows and coverage notes from SUMMARY.md."""
    rows: dict[str, str] = {}
    notes: dict[str, str] = {}
    in_table = False
    in_notes = False
    for line in text.splitlines():
        line_s = line.strip()
        if line_s.startswith("| Application |") or line_s.startswith("|---|"):
            in_table = True
            continue
        if in_table and line_s.startswith("|"):
            parts = [p.strip() for p in line_s.split("|")[1:-1]]
            if parts and parts[0]:
                app_name = parts[0]
                rows[app_name] = line_s
            continue
        elif in_table and not line_s.startswith("|"):
            in_table = False

        if line_s.startswith("### Stage coverage notes"):
            in_notes = True
            continue
        if in_notes:
            if line_s.startswith("Generated ") or line_s.startswith("#"):
                in_notes = False
                continue
            m = re.match(r"^-\s*`([^`]+)`:\s*(.*)$", line_s)
            if m:
                app_name = m.group(1)
                notes[app_name] = line_s
    return rows, notes


def run(apks: list[Path], fail_on: str | None = None,
        fail_on_confidence: str | None = None,
        include_potential: bool = False,
        fail_on_coverage: bool = False,
        coverage_gate: str = "stage",
        fmt: str = "markdown",
        cfg: C.Config | dict | None = None) -> int:
    if not apks:
        C.warn("no APKs to report on")
        return 1
    c = C.as_config(cfg)
    rendered: list[tuple[Path, Path, list[dict]]] = []
    for apk in apks:
        res = render_app(apk, include_potential=include_potential, cfg=c, fmt=fmt)
        rendered.append((apk, res.path, res.findings))
        C.ok(f"report -> {res.path}")
    summary = C.reports_dir(cfg=c) / "SUMMARY.md"
    existing_rows: dict[str, str] = {}
    existing_notes: dict[str, str] = {}
    if summary.exists():
        try:
            existing_rows, existing_notes = _parse_existing_summary(summary.read_text(encoding="utf-8"))
        except Exception as exc:
            C.warn(f"cannot read existing {summary}: {exc}")
    current_rows: dict[str, str] = {}
    current_notes: dict[str, str] = {}
    worst_eligible = "info"
    coverage_status: dict[str, dict] = {}
    app_bases: dict[str, Path] = {}
    stale_days = _stale_after_days(cfg=c)
    if fail_on_confidence is not None:
        effective_conf = str(fail_on_confidence).lower()
    elif include_potential:
        effective_conf = "potential"
    else:
        effective_conf = "likely"
    min_conf_rank = CONF_RANK.get(effective_conf, 2)
    for apk, _, findings in rendered:
        slug = C.workdir_for(apk, cfg=c).name
        base = C.work_dir(cfg=c) / slug
        # A proxy session that was never attributed to an app produces alerts
        # no report will read; say so instead of silently dropping them.
        orphan = C.work_dir(cfg=c) / "zap" / "zap_passive.json"
        if orphan.exists() and not (base / "dynamic" / "zap" / "zap_passive.json").exists():
            C.warn(f"passive ZAP alerts in {orphan} are not attributed to any app; "
                   f"re-run `zap export --apk <apk>` to include them in reports")
        inv = C.read_json(base / "inventory.json") or {}
        fs = _active(findings)
        score, rating = _score(fs, include_potential=include_potential, cfg=c)
        app_fs = [f for f in fs if f.get("origin") != "sdk"]
        sdk_fs = [f for f in fs if f.get("origin") == "sdk"]
        primary_fs, lead_fs, refuted_fs = partition_app_findings(app_fs, include_potential=include_potential)
        eligible = [
            f for f in fs
            if f.get("origin") != "platform"
            and CONF_RANK.get(str(f.get("confidence", "potential")).lower(), 1) >= min_conf_rank
        ]
        worst_eligible = max((worst_eligible, _worst_severity(eligible)), key=lambda s: C.SEV_ORDER.get(s, 0))
        substantive = primary_fs + sdk_fs
        crit = sum(1 for f in substantive if f.get("severity") == "critical")
        high = sum(1 for f in substantive if f.get("severity") == "high")
        med = sum(1 for f in substantive if f.get("severity") == "medium")
        total_parts = [str(len(primary_fs))]
        if lead_fs:
            total_parts.append(f"+{len(lead_fs)} leads")
        if sdk_fs:
            total_parts.append(f"+{len(sdk_fs)} sdk")
        if refuted_fs:
            total_parts.append(f"+{len(refuted_fs)} arbitrated")
        total_str = f"{len(primary_fs)} ({', '.join(total_parts[1:])})" if len(total_parts) > 1 else str(len(primary_fs))
        status = COV.stage_status(base, stale_after_days=stale_days)
        app_key = C.redact(inv.get("package") or slug)
        coverage_status[app_key] = status
        app_bases[app_key] = base
        current_rows[app_key] = (f"| {app_key} | {score}/100 ({rating}) "
                                 f"| {crit} | {high} | {med} | {total_str} "
                                 f"| {COV.inline_summary(status)} |")
    for name, status in coverage_status.items():
        gaps = []
        if COV.missing_stages(status):
            gaps.append("not run: " + ", ".join(COV.missing_stages(status, with_reasons=True)))
        if COV.stale_stages(status):
            gaps.append(f"stale (older than {stale_days}d): "
                        + ", ".join(COV.stale_stages(status)))
        app_base = app_bases.get(name)
        if app_base:
            sca_data = C.read_json(app_base / "sca.json") or {}
            db_state = str(sca_data.get("db_state") or "")
            if "osv: not run" in db_state:
                m = re.search(r"osv:\s*not run(?:\s*\([^)]*\))?", db_state)
                reason = m.group(0) if m else "osv: not run (offline/disabled)"
                gaps.append(reason)
            elif "osv: failed" in db_state:
                m = re.search(r"osv:\s*failed(?:\s*\([^)]*\))?", db_state)
                reason = m.group(0) if m else "osv: failed"
                gaps.append(reason)
        if gaps:
            current_notes[name] = f"- `{name}`: " + "; ".join(gaps)

    merged_rows = dict(existing_rows)
    merged_rows.update(current_rows)

    merged_notes = dict(existing_notes)
    for name in current_rows:
        if name in current_notes:
            merged_notes[name] = current_notes[name]
        else:
            merged_notes.pop(name, None)

    notes_block = ""
    if merged_notes:
        notes_block = ("\n### Stage coverage notes\n\n" + "\n".join(merged_notes.values()) + "\n")
    body = ("\n# Engagement Summary\n\n"
            "| Application | Risk | Critical | High | Medium | Total | Coverage |\n"
            "|---|---|---|---|---|---|---|\n" + "\n".join(merged_rows.values()) + notes_block + "\n"
            f"Generated {C.now_iso()}. Client-side assessment only.\n")
    summary.write_text(body, encoding="utf-8")
    C.ok(f"summary -> {summary}")
    if fail_on_coverage:
        gate = str(coverage_gate or "stage").lower().strip()
        if gate not in CE.GATE_MODES:
            raise ValueError(f"unsupported coverage gate: '{coverage_gate}'")
        if gate == "stage":
            incomplete = [name for name, status in coverage_status.items()
                          if COV.missing_stages(status) or COV.stale_stages(status)]
            if incomplete:
                C.err(f"stage coverage incomplete or stale for {', '.join(incomplete)} - "
                      f"failing as requested by --fail-on-coverage")
                return 4
            C.ok("--fail-on-coverage: stage coverage is complete and fresh across all apps")
        else:
            gate_failures: dict[str, list[str]] = {}
            for name, status in coverage_status.items():
                app_base = app_bases.get(name)
                if app_base is None:
                    gate_failures[name] = [name]
                    continue
                cov_doc = C.read_json(app_base / "coverage.json")
                if not isinstance(cov_doc, dict) or cov_doc.get("schema_version") != CE.SCHEMA_VERSION:
                    app_findings = load_findings(app_base.name, cfg=c)
                    _, cov_doc = CE.write_coverage(
                        app_base,
                        app_findings,
                        package=name,
                        stage_status=status,
                        stale_after_days=stale_days,
                    )
                failed_items = CE.check_coverage_gate(cov_doc, gate=gate)
                if failed_items:
                    gate_failures[name] = failed_items
            if gate_failures:
                detail = "; ".join(
                    f"{name}: {len(items)} {gate}(s) ({', '.join(items[:5])}{'...' if len(items) > 5 else ''})"
                    for name, items in gate_failures.items()
                )
                C.err(f"{gate} coverage gate failed ({detail}) - failing as requested by --fail-on-coverage")
                return 4
            C.ok(f"--fail-on-coverage ({gate}): coverage gate passed across all apps")
    if fail_on:
        incomplete = [name for name, status in coverage_status.items()
                      if COV.missing_stages(status) or COV.stale_stages(status)]
        if incomplete:
            # Additive warning only: the gate still decides on severity, but a
            # pipeline should not mistake a partial assessment for a complete one.
            C.warn(f"stage coverage incomplete for {', '.join(incomplete)} - "
                   f"gating on partial data")
        threshold = C.SEV_ORDER.get(str(fail_on).lower(), 0)
        if threshold and C.SEV_ORDER.get(worst_eligible, 0) >= threshold:
            C.err(f"findings at or above {fail_on} severity with {effective_conf}+ confidence (worst: {worst_eligible}) - "
                  f"failing as requested by --fail-on")
            return 3
        C.ok(f"--fail-on {fail_on} (confidence: {effective_conf}): worst eligible severity across apps is {worst_eligible}")
    return 0
