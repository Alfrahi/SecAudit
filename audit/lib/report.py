"""Report rendering facade.

The report pipeline is split into focused modules so each concern has a clear
seam; this module re-exports their public surface so callers keep importing
``lib.report`` unchanged:

- ``report_common``    — shared constants and low-level helpers
- ``report_baseline``  — accepted-risk baseline loading/matching/migration
- ``report_arbitrate`` — static/runtime evidence arbitration
- ``report_load``      — finding loading and canonicalisation
- ``report_score``     — risk scoring and finding partitioning
- ``report_render``    — markdown/json/sarif/html format renderers

The per-app driver (``render_app``) and cross-app ``run`` live here because they
compose every stage and are the monkeypatch seams callers patch on this module.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, NamedTuple

# Module aliases kept available for callers that reach through the report
# module (e.g. report.C.redact); the split submodules use the same objects.
from . import analyst_review as AR
from . import artifact_health as AH
from . import assessment_context as AC
from . import common as C
from . import correlate as CORR
from . import coverage as COV
from . import coverage_engine as CE
from . import rules_code as RC
from . import rules_manifest as RM
from . import schema as SC

from .report_common import (
    CONF_RANK,
    CONF_WEIGHT,
    DEDUPE_ALIASES,
    POSITIVE_IDS,
    SCORE_FLOOR,
    SEV_CAP,
    SEV_WEIGHT,
    _canonical_rule_id,
    _clean_cell,
    _evidence_locations_cap,
    _format_weight,
    _is_positive,
    _norm,
    _occurrence_count,
    _sources,
    _worst_severity,
)
from .report_baseline import (
    _entity_id_and_type,
    _entity_matches_entry,
    _entry_label,
    _expired_baseline_entries,
    apply_baseline,
    load_baseline,
    migrate_baseline,
)
from .report_arbitrate import (
    NO_CONFIRM_ON_INFO_RULES,
    SEV_DOWNGRADE,
    _arbitration_section,
    apply_arbitration,
    apply_taint_corroboration,
)
from .report_load import (
    _backfill_metadata,
    _corroborate_webview_trust,
    load_endpoint_evidence,
    load_findings,
    load_findings_with_diagnostics,
)
from .report_score import (
    _active_weights,
    _honesty_note,
    _is_lead,
    _is_refuted,
    _merge_duplicates,
    _merge_into,
    _rule_occurrences,
    _rule_occurrences_section,
    _score,
    _sdk_findings_cap,
    _thirdparty_weight,
    explain_score,
    format_explain_score_text,
    folded_lead_count,
    partition_app_findings,
)
from .report_diff import (
    DEFAULT_BUNDLE_MAX_ARTEFACT_BYTES,
    compare_reports,
    export_evidence_bundle,
    format_compare_text,
)
from . import report_render as RR
from .report_render import (
    _PROVENANCE_ICONS,
    _SOURCE_DISPLAY_ORDER,
    _active,
    _appendix_b,
    _block,
    _engagement_block,
    _ensure_canonical_v1,
    _format_source,
    _framework_block,
    _framework_limit,
    _framework_of,
    _masvs_table,
    _reachability_section,
    _sbom_section,
    _stale_after_days,
    _static_coverage_limit,
    _table,
    _thirdparty_section,
    _zap_scope_note,
    RenderResult,
    redact_finding,
    render,
    render_endpoint_section,
    render_analyst_review_section,
    render_html,
    render_json,
    render_markdown,
    render_sarif,
    SarifValidationError,
    SARIF_SCHEMA,
    IOS_TEMPLATE,
    TEMPLATE,
)


# Storage cap for a refused render's reason in the per-target outcome and the
# run-manifest entry it feeds: enough for the schema path and first violations,
# small enough that a pathological message cannot bloat the manifest.
_RENDER_REFUSAL_REASON_CAP = 240


class ReportTargetOutcome(NamedTuple):
    """Per-target outcome of one report batch, for truthful status recording.

    ``status`` is ``ok`` when the app's report was rendered and written and
    ``error`` when rendering was refused for this app.  ``path`` is the
    rendered report path (``None`` when refused), ``findings`` the loaded
    finding count (0 when refused), and ``reason`` the capped, redacted
    refusal reason (``None`` when ok).  The reason is redacted here so the
    run-manifest entry it feeds never carries finding or secret material.
    """
    target: Path
    path: Path | None
    status: str
    findings: int
    reason: str | None = None


class ReportRunResult(int):
    """Exit code of one report batch plus its per-target render outcomes.

    Subclasses ``int`` so every consumer of the public ``run()`` contract —
    equality against a bare code, truthiness, ``isinstance(rc, int)``,
    ``SystemExit(rc)`` — keeps working unchanged.  ``outcomes`` carries the
    per-target detail the CLI stage wrapper records into the run manifest;
    code that replaces ``run`` (a test double returning a plain ``int``)
    simply has no ``outcomes`` detail to consume.
    """

    outcomes: tuple[ReportTargetOutcome, ...] = ()

    def __new__(cls, rc: int, outcomes: tuple[ReportTargetOutcome, ...] = ()) -> "ReportRunResult":
        self = super().__new__(cls, rc)
        self.outcomes = tuple(outcomes)
        return self


def _compact_coverage_payload(cov_doc: dict, plugins_status: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return compact structured coverage summary without full rule-list bloat.

    ``artefact_health`` is included only when it fails integrity, so healthy
    payloads (and the reports embedding them) stay byte-identical to earlier
    output while unusable-evidence runs surface exactly what was rejected.
    """
    ah = cov_doc.get("artefact_health")
    return {
        "stages": cov_doc.get("stages", {}),
        "summary": cov_doc.get("summary", {}),
        "controls": [
            {
                "id": ctrl.get("id"),
                "group": ctrl.get("group"),
                "status": ctrl.get("status"),
                "findings": ctrl.get("findings", 0),
                "weaknesses_automated": ctrl.get("weaknesses_automated", 0),
                "weaknesses_not_automated": ctrl.get("weaknesses_not_automated", 0),
                "weaknesses_total": ctrl.get("weaknesses_total", 0),
            }
            for ctrl in (cov_doc.get("controls") or [])
        ],
        **({"plugins": plugins_status} if plugins_status else {}),
        **(
            {"artefact_health": ah}
            if isinstance(ah, dict) and not ah.get("integrity_ok", True) else {}
        ),
        **({"crossplatform": cov_doc["crossplatform"]} if "crossplatform" in cov_doc else {}),
        **({"dynamic": cov_doc["dynamic"]} if "dynamic" in cov_doc else {}),
        # Only when an assessment profile was selected, so payloads without
        # one stay byte-identical to earlier output.
        **({"profile": cov_doc["profile"]} if isinstance(cov_doc.get("profile"), dict) else {}),
        # Only when a plugin artefact carried a non-fresh identity verdict, so
        # healthy payloads stay byte-identical while a quarantined plugin is
        # visible to CI consumers of the compact report.
        **({"plugin_identity": cov_doc["plugin_identity"]} if "plugin_identity" in cov_doc else {}),
    }


def _compact_reachability_payload(comp_graph: dict, wv_trust: dict) -> dict[str, Any]:
    """Return compact structured component-graph and WebView trust summaries."""
    return {
        **({"component_graph": comp_graph.get("summary", {})} if isinstance(comp_graph, dict) and comp_graph.get("summary") else {}),
        **({"webview_trust": wv_trust.get("summary", {})} if isinstance(wv_trust, dict) and wv_trust.get("summary") else {}),
    }


def _resolve_report_platform(
    apk: Path,
    inv: dict[str, Any],
    static_data: dict[str, Any],
    findings: list[dict[str, Any]],
) -> str:
    """Resolve target platform from inventory, static metadata, path, or rule prefixes."""
    inv_plat = str(inv.get("platform") or "").strip().lower()
    if inv_plat in ("ios", "android"):
        return inv_plat
    if isinstance(static_data, dict):
        st_plat = str(static_data.get("platform") or "").strip().lower()
        if st_plat in ("ios", "android"):
            return st_plat
        cov = static_data.get("coverage") if isinstance(static_data.get("coverage"), dict) else {}
        if str(cov.get("code_engine") or "").strip().lower() == "ios-ipa":
            return "ios"
    if str(apk).lower().endswith(".ipa"):
        return "ios"
    if any(str(f.get("rule_id") or "").upper().startswith(("IOS-", "DYN-IOS-")) for f in findings):
        return "ios"
    return "android"


def _deps_from_cdx(path: Path) -> list[dict] | None:
    """Read CycloneDX library components for SBOM rendering when ``sca.json`` is absent."""
    doc = C.read_json(path)
    if not isinstance(doc, dict):
        return None
    raw_comps = doc.get("components")
    if not isinstance(raw_comps, list):
        return []
    out: list[dict] = []
    for comp in raw_comps:
        if not isinstance(comp, dict):
            continue
        props = {
            str(p.get("name") or ""): str(p.get("value") or "")
            for p in (comp.get("properties") or [])
            if isinstance(p, dict)
        }
        hashes = comp.get("hashes") or []
        sha1 = ""
        for h in hashes:
            if isinstance(h, dict) and str(h.get("alg") or "").upper() == "SHA-1":
                sha1 = str(h.get("content") or "")
                break
        purl = str(comp.get("purl") or "").strip()
        out.append({
            "fileName": props.get("secaudit:fileName") or str(comp.get("name") or ""),
            "group": str(comp.get("group") or ""),
            "artifact": str(comp.get("name") or ""),
            "version": str(comp.get("version") or ""),
            "sha1": sha1,
            "identifiers": [purl] if purl else [],
        })
    return out


def _engagement_info(cfg: C.Config | dict | None = None) -> dict[str, str]:
    """Structured non-empty engagement metadata from ``project.*`` config."""
    proj = C.as_config(cfg).get("project", {}) or {}
    out: dict[str, str] = {}
    for key in ("name", "engagement", "authorization_ref"):
        val = str(proj.get(key) or "").strip()
        if val:
            out[key] = val
    return out


def _required_stage_gap_labels(outcomes_map: dict[str, dict]) -> list[str]:
    """Human-readable gap labels for a profile's required-stage verdicts.

    Shared by the SUMMARY coverage notes and the stage-gate failure message so
    the two cannot drift apart: one gap always reads the same in both places.
    """
    gaps: list[str] = []
    for stage, outcome in outcomes_map.items():
        if outcome.get("ran") and not outcome.get("stale"):
            continue
        if outcome.get("stale"):
            gaps.append(f"{stage} (stale)")
        elif outcome.get("reason"):
            gaps.append(f"{stage} ({COV._clean_reason(outcome['reason'])})")
        else:
            gaps.append(stage)
    return gaps


def _osv_state_note(db_state: str, keyword: str) -> str:
    """The ``osv: <keyword>`` segment of a sca.json db_state, or ``""``.

    An OSV reason may carry parenthesised detail with one nesting level
    ("2 finding(s)", "detail(s) failed"): match balanced parentheses when
    they close, falling back to a truncation at the first ``)`` so the
    reason never vanishes entirely on deeper or unbalanced exception text.
    """
    m = re.search(
        rf"osv:\s*{keyword}(?:\s*\((?:[^()]|\([^()]*\))*\)|\s*\([^)]*)?",
        db_state,
    )
    return m.group(0) if m else ""


def _sca_db_state_note(db_state: str) -> str:
    """The no-work state sca.json's db_state self-declares, or ``""``.

    Delegates to the db_state's owner (``lib.sca``) so the §1.1 coverage
    note and the pipeline's partial marker can never drift apart; the
    reason names the dependency-check half explicitly.
    """
    from .sca import no_dependency_state  # lazy: stage module stays out of the facade import graph

    return no_dependency_state(db_state)


def _sca_osv_db_note(db_state: str) -> str:
    """The offline-database health state sca.json's db_state self-declares, or ``""``.

    A truncated or invalid OSV database qualifies every CVE verdict: the
    note names the state so ``0`` findings never reads as "no vulnerable
    libraries" when the corpus was only read in part.
    """
    from .sca import osv_db_partial_state  # lazy: stage module stays out of the facade import graph

    return osv_db_partial_state(db_state)


def render_app(apk: Path, include_potential: bool = False,
               cfg: C.Config | dict | None = None,
               fmt: str = "markdown",
               *,
               compact_json: bool = False,
               coverage_profile: dict[str, Any] | None = None,
               required_stages: list[str] | None = None) -> RenderResult:
    c = C.as_config(cfg)
    slug = C.workdir_for(apk, cfg=c).name
    # Redaction is applied exactly once, by the canonical adapter at load time
    # (that is what ``finding_id`` hashes, and what makes the id content-derived
    # and stable across runs).  The report stage must not add a second
    # redaction pass before scoring: redaction is idempotent per value, but a
    # second pass over the *list* re-keys the score's internal re-correlation
    # on re-redacted evidence and can collapse findings that the loader kept
    # apart, leaving §1 counts and the score's breakdown disagreeing.  Every
    # renderer and every persisted artefact below still redacts explicitly.
    raw_findings, load_health = load_findings_with_diagnostics(slug, cfg=c)
    # Persist the loader's health document (best-effort) so the coverage
    # engine's overlay sees the item-level verdicts; the in-process copy below
    # remains the authoritative gate signal regardless of this write.
    AH.persist_health_document(C.work_dir(cfg=c) / slug, load_health)
    # The identity this report was rendered against: every quarantined or
    # verified verdict in the health document was measured against it.
    app_base = C.work_dir(cfg=c) / slug
    target_identity = AC.current_target(app_base, cfg=c).to_dict()
    run_identity = AC.current_run(cfg=c).to_dict()
    score, rating = _score(raw_findings, include_potential=include_potential, cfg=c)
    score_basis = explain_score(raw_findings, include_potential=include_potential, cfg=c)
    active = _active(raw_findings)
    suppressed = [f for f in raw_findings if f.get("suppressed")]
    inv = C.read_json(C.work_dir(cfg=c) / slug / "inventory.json") or {}
    score_explanation = (
        f"\n```text\n{format_explain_score_text(score_basis)}\n```\n"
        if bool(c.get("report.explain_score_in_report", True))
        else ""
    )
    pos = [f for f in active if _is_positive(f)]
    pos_lines = [
        f"- {C.redact(str(f.get('title', 'Untitled finding')))} — {C.redact(str(f.get('evidence') or ''))}"
        for f in pos[:10]
    ]
    if len(pos) > 10:
        pos_lines.append(f"- _Showing 10 of {len(pos)} positive controls detected._")
    pos_block = "\n".join(pos_lines) or "- none detected"
    weights = _active_weights(include_potential=include_potential, cfg=c)
    # One population per number: positive controls are defects nowhere.  They
    # are rendered from §3 and the JSON ``positives`` bucket only, so every
    # population below (§1 table, §4 blocks, §2 rows, SUMMARY columns, the
    # JSON ``findings`` list) is derived from this defects-only list.
    defects = [f for f in active if not _is_positive(f)]
    sdk_findings = [f for f in defects if f.get("origin") == "sdk"]
    app_findings = [f for f in defects if f.get("origin") != "sdk"]
    primary, potential_leads, refuted = partition_app_findings(app_findings, include_potential=include_potential)
    # The partition empties potential_leads under --include-potential; this
    # recomputes the folded lead population so Appendix B and the JSON/SARIF
    # lead counts state how many leads were folded.
    folded_lead_n = folded_lead_count(app_findings) if include_potential else 0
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
    needs_review_count = sum(
        1 for f in active
        if f.get("needs_review")
        or (isinstance(f.get("correlation"), dict) and f["correlation"].get("needs_review"))
    )
    if needs_review_count:
        sev_table += f"\n| Needs review (correlation conflict/ambiguous/unattributed evidence) | {needs_review_count} |"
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
            f"- **{C.redact(str(f.get('title', 'Untitled finding')))}** (`{f.get('rule_id')}`) — "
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
    elif inv.get("version_name"):
        ver = str(inv.get("version_name") or "")
    elif inv.get("version"):
        ver = str(inv.get("version") or "")
    static_data = C.read_json(C.work_dir(cfg=c) / slug / "static.json") or {}
    platform_val = _resolve_report_platform(apk, inv, static_data if isinstance(static_data, dict) else {}, raw_findings)
    # Which engines produced this app's results, and how old they are.  The
    # apktool/jadx trees are gone after `clean`, but every stage's result JSON
    # survives it, so coverage stays truthful through the whole lifecycle.
    status = COV.stage_status(C.work_dir(cfg=c) / slug, stale_after_days=_stale_after_days(cfg=c), cfg=c)
    _, cov_doc = CE.write_coverage(
        C.work_dir(cfg=c) / slug,
        raw_findings,
        package=inv.get("package") or slug,
        stage_status=status,
        stale_after_days=_stale_after_days(cfg=c),
        platform=platform_val,
        coverage_profile=coverage_profile,
        include_potential=include_potential,
        cfg=c,
    )
    framework = _framework_of(inv, slug, cfg=c)
    appendix_b = _appendix_b(
        potential_leads, weights=weights, include_potential=include_potential, cfg=c,
        folded_lead_count=folded_lead_n,
    )
    # Optional AI triage: experimental, double-gated, rendered only inside
    # Appendix B.  Disabled (the default) contributes nothing, so reports stay
    # byte-identical; the module never touches findings, score, or gates.
    # Triage targets the unverified (potential-confidence) findings: the normal
    # partition puts them in potential_leads, while --include-potential folds
    # them into the primary list, so fall back to that list there.
    from . import ai as _AI

    ai_leads = potential_leads or [
        f for f in primary if str(f.get("confidence") or "").lower() == "potential"
    ]
    appendix_b += _AI.render_appendix(ai_leads, cfg=c)
    tp_weight = _thirdparty_weight(cfg=c)
    tp_cap = _sdk_findings_cap(cfg=c)
    tp_section = _thirdparty_section(sdk_findings, cap=tp_cap, weight=tp_weight, cfg=c)
    tp_limit = ""
    if sdk_findings:
        tp_limit = (f"- Third-party SDK findings are weighted at {_format_weight(tp_weight)} "
                    f"and itemisation is capped at {tp_cap} findings per package.\n")
    static_cov = static_data.get("coverage") if isinstance(static_data, dict) else None
    static_limit = _static_coverage_limit(static_cov)
    # The component graph is read from static.json first: it is always written
    # there by the stage and survives `clean` with the other result JSON.  The
    # standalone component_graph.json is the fallback for a static.json that
    # predates the graph (or a bundle that carries only the standalone file);
    # the WebView trust model has no standalone artefact, so it comes from
    # static.json alone and is simply absent when it was never produced.
    comp_graph = (
        static_data.get("component_graph")
        if isinstance(static_data, dict) and isinstance(static_data.get("component_graph"), dict)
        else (C.read_json(C.work_dir(cfg=c) / slug / "component_graph.json") or {})
    )
    wv_trust = (
        static_data.get("webview_trust")
        if isinstance(static_data, dict) and isinstance(static_data.get("webview_trust"), dict)
        else {}
    )
    reachability_summary = _reachability_section(comp_graph, wv_trust)
    arbitration_section = _arbitration_section(refuted)
    sca_file = C.work_dir(cfg=c) / slug / "sca.json"
    sca_data = C.read_json(sca_file)
    has_sca = bool(sca_file.exists() and isinstance(sca_data, dict))
    has_dependencies = bool(has_sca and "dependencies" in sca_data)
    dependencies = (sca_data.get("dependencies") or []) if has_dependencies else []
    sbom_ran_or_sca = has_dependencies
    if platform_val == "ios" and not has_dependencies:
        cdx_deps = _deps_from_cdx(C.work_dir(cfg=c) / slug / "sbom.cdx.json")
        if cdx_deps is not None:
            dependencies = cdx_deps
            sbom_ran_or_sca = True
    sbom_section = _sbom_section(dependencies, sca_ran=sbom_ran_or_sca, platform=platform_val)
    db_state = str(sca_data.get("db_state") or "") if has_sca else ""
    coverage_notes = ""
    for s in status.values():
        if not s.get("ran") and s.get("reason"):
            st_label = s.get("status")
            prefix = st_label if st_label in ("error", "timeout", "unavailable") else "not run"
            reason_clean = COV._clean_reason(s["reason"], escape_pipes=False)
            coverage_notes += f"\n\n_Coverage note ({s['stage']}): {prefix}: {s['stage']} ({reason_clean})._"
    if "osv: not run" in db_state:
        coverage_notes += f"\n\n_Coverage note (SCA): {_osv_state_note(db_state, 'not run')}._"
    elif "osv: failed" in db_state:
        coverage_notes += f"\n\n_Coverage note (SCA): {_osv_state_note(db_state, 'failed')}._"
    elif "osv: queried" in db_state:
        coverage_notes += f"\n\n_Coverage note (SCA): {_osv_state_note(db_state, 'queried')}._"
    # Independent of the OSV half: the dependency-identification state says
    # whether the CVE matching itself had anything to work on.  A "ran" sca
    # row with 0 identified dependencies means the scan effectively did no
    # work, so say so instead of letting `0` read as "no vulnerable libraries".
    no_dep_state = _sca_db_state_note(db_state)
    if no_dep_state:
        coverage_notes += f"\n\n_Coverage note (SCA): {no_dep_state}._"
    # Independent of both halves above: the offline-database health says
    # whether the OSV corpus itself was read completely.  A truncated or
    # invalid database qualifies every CVE verdict built on it.
    osv_db_state = _sca_osv_db_note(db_state)
    if osv_db_state:
        coverage_notes += f"\n\n_Coverage note (SCA): {osv_db_state}._"
    xplat_cov = static_cov.get("crossplatform_scan") if isinstance(static_cov, dict) else None
    if isinstance(xplat_cov, dict):
        scanned_b = int(xplat_cov.get("text_scanned_bytes", 0)) + int(
            xplat_cov.get("binary_strings_scanned_bytes", 0)
        )
        ext_b = xplat_cov.get("binary_string_bytes_extracted")
        ext_part = f" (extracted={ext_b}B)" if ext_b is not None else ""
        # Published extraction depth (fingerprint / strings-config / api-usage)
        # and the aggregate decompression truncation flag are additive: older
        # artefacts without them simply omit the segments.
        depth_part = ""
        depth = xplat_cov.get("extraction_depth")
        if isinstance(depth, dict) and depth.get("max"):
            depth_part = f", extraction_depth={depth.get('max')}"
        if isinstance(depth, dict) and depth.get("control_data_flow"):
            depth_part += f" (control/data-flow: {depth.get('control_data_flow')})"
        decomp_part = ""
        if xplat_cov.get("decompression_truncated"):
            decomp_part = (
                f", xalz_decompressed={xplat_cov.get('decompressed_bytes', 0)}B (truncated)"
            )
        coverage_notes += (
            f"\n\n_Coverage note (cross-platform static): framework={xplat_cov.get('framework', 'unknown')}, "
            f"artifacts={xplat_cov.get('artifacts_scanned', 0)}/{xplat_cov.get('artifacts_found', 0)}, "
            f"scanned={scanned_b}B (text={xplat_cov.get('text_scanned_bytes', 0)}B, "
            f"binary_strings={xplat_cov.get('binary_strings_scanned_bytes', 0)}B{ext_part}), "
            f"opaque={xplat_cov.get('opaque_bytes', 0)}B, "
            f"cap_skipped={xplat_cov.get('skipped_cap_bytes', 0)}B"
            f"{decomp_part}{depth_part}._"
        )
    dyn_cov = (status.get("dynamic") or {}).get("dynamic_coverage")
    if isinstance(dyn_cov, dict):
        dyn_note = COV._clean_reason(COV.dynamic_coverage_summary(dyn_cov), escape_pipes=False)
        if dyn_note:
            coverage_notes += f"\n\n_Coverage note (dynamic): {dyn_note}._"
    plugins_status = COV.plugin_status_notes(C.work_dir(cfg=c) / slug, cfg=c, platform=platform_val)
    for pname, pinfo in sorted(plugins_status.items()):
        pst = str(pinfo.get("status") or "")
        if pst in ("unavailable", "error", "timeout", "denied_network", "not_run", "partial"):
            preason = COV._clean_reason(pinfo.get("reason") or pst, escape_pipes=False)
            coverage_notes += f"\n\n_Coverage note (plugin {pname}): {pst} ({preason})._"
        phealth = pinfo.get("health")
        if isinstance(phealth, dict):
            coverage_notes += (
                f"\n\n_Coverage note (plugin {pname}): artefact {phealth.get('status')}"
                f" ({COV._clean_reason(phealth.get('reason') or phealth.get('status'), escape_pipes=False)})._"
            )
    # Unusable stage evidence must be visible in the report prose too, and a
    # partly-rejected artefact keeps its accepted/rejected split on the record
    # instead of silently shrinking the engine's finding population.  Notes are
    # only added when there is something to surface, so healthy runs stay
    # byte-identical to earlier reports.
    if isinstance(load_health, dict) and not load_health.get("integrity_ok", True):
        for failure in (load_health.get("integrity_failures") or [])[:10]:
            coverage_notes += (
                "\n\n_Coverage note (artefact integrity): "
                f"{COV._clean_reason(failure, escape_pipes=False)}._"
            )
    if isinstance(load_health, dict):
        for rel, rec in sorted((load_health.get("artefacts") or {}).items()):
            if isinstance(rec, dict) and rec.get("status") == "partial":
                coverage_notes += (
                    f"\n\n_Coverage note (artefact {COV._clean_reason(rel, escape_pipes=False)}): "
                    f"{rec.get('accepted', 0)} finding(s) accepted, "
                    f"{rec.get('rejected', 0)} rejected"
                    f" ({COV._clean_reason(rec.get('reason') or 'partial', escape_pipes=False)})._"
                )

    ts_iso = C.now_iso()
    eng_info = _engagement_info(cfg=c)
    # Capture metadata from the ZAP artefact (additive; absent on legacy
    # exports) drives the proxy capture-boundary prose so the methodology
    # states the attribution that actually happened.
    zap_art = C.read_json(C.work_dir(cfg=c) / slug / "dynamic" / "zap" / "zap_passive.json") or {}
    zap_capture = zap_art.get("capture") if isinstance(zap_art.get("capture"), dict) else None
    # Sanitized endpoint evidence (additive): runtime hooks + passive proxy
    # captures joined through their recorded target/capture identity.  The
    # section renders only when evidence exists, so runs without network
    # evidence keep their previous report shape.
    endpoint_view = load_endpoint_evidence(slug, cfg=c)
    endpoint_section = RR.render_endpoint_section(endpoint_view)
    # Analyst review sidecar (additive, opt-in): tester verdicts keyed by
    # finding_id.  Loaded only when ``report.analyst_review`` is enabled, so
    # reports for runs that never asked for review metadata stay byte-identical;
    # loading it never mutates findings, the score, or the baseline — the
    # renderers annotate only.
    reviews: dict[str, dict] = {}
    if bool(c.get("report.analyst_review", False)):
        reviews = AR.load_analyst_reviews(app_base, cfg=c)
    # Only §4's primary finding blocks carry per-finding review bullets; the
    # section below must therefore account for every review not attached
    # there — including verdicts recorded against suppressed, third-party,
    # arbitrated, or Appendix-B findings, which would otherwise be invisible.
    primary_ids = {str(f.get("finding_id") or "") for f in primary}
    analyst_review_section = (
        RR.render_analyst_review_section(reviews, primary_ids) if reviews else ""
    )
    # The score's population is deliberately broader than §1's (leads and
    # third-party SDK findings carry weight); state the relationship next to
    # the score instead of leaving the reader to diff the numbers.  The
    # consumed count comes from the score's own breakdown, so it is exact
    # even after cross-engine dedupe.  Only render_app emits this prose
    # (mirroring score_explanation, which build_json_report_doc also omits);
    # JSON consumers read the exact counts from metadata.score_basis.
    scored_total = sum(
        int(v.get("count", 0)) for v in (score_basis.get("severities") or {}).values()
        if isinstance(v, dict)
    )
    score_population = (
        f"_Population: §1 counts primary defects only ({len(primary)} above); the risk score "
        f"additionally weighs heuristic leads (Appendix B) and third-party SDK findings at "
        f"`scan.thirdparty_weight` = {_format_weight(_thirdparty_weight(cfg=c))} — "
        f"{scored_total} scorable finding(s) consumed. Positive controls, suppressed, and "
        f"arbitrated-downgraded findings never move the score._\n"
    )
    # §2 aggregates by control, so the positive controls it reports as
    # "positive" rows are re-added here explicitly: they left `primary` above
    # (defects-only) but remain part of the control-coverage picture.
    masvs_population = primary + pos + refuted + [f for f in suppressed if f.get("origin") != "sdk"]
    masvs_pop_note = (
        "\n_Population: primary defects (including potential leads via `--include-potential`), "
        "positive controls, and arbitration-downgraded first-party findings "
        "(excluding third-party SDK findings; suppressed-only controls appear as `accepted risk`)._\n"
        if include_potential
        else "\n_Population: primary defects (`confirmed`/`likely`), positive controls, and "
        "arbitration-downgraded first-party findings (excluding Appendix B potential leads and "
        "third-party SDK findings; suppressed-only controls appear as `accepted risk`)._\n"
    )
    context = {
        "pkg": inv.get("package") or slug,
        **({"platform": platform_val} if platform_val == "ios" else {}),
        "version": ver,
        "apk": str(apk),
        "sha": inv.get("sha256", "n/a"),
        "ts": ts_iso,
        "generated_at": ts_iso,
        "include_potential": include_potential,
        "sev_table": sev_table,
        "engagement": _engagement_block(cfg=c),
        "identity_lines": RR._identity_lines(target_identity, run_identity),
        "target_identity": target_identity,
        "run_identity": run_identity,
        **({"engagement_info": eng_info} if eng_info else {}),
        "masvs_table": _masvs_table(masvs_population),
        "masvs_population_note": masvs_pop_note,
        "score": score,
        "rating": rating,
        "score_basis": score_basis,
        "score_population": score_population,
        "score_explanation": score_explanation,
        "positives": pos_block,
        "coverage": COV.coverage_table(status, platform=platform_val),
        "coverage_notes": coverage_notes,
        "control_coverage": CE.render_control_coverage_section(cov_doc),
        **({"dynamic_coverage": COV.render_dynamic_coverage_section(dyn_cov), "dynamic_coverage_data": dyn_cov} if isinstance(dyn_cov, dict) else {}),
        "control_coverage_summary": cov_doc["summary"],
        "rule_summary": _rule_occurrences_section(primary),
        "rule_occurrences": _rule_occurrences(primary),
        "zap_scope": _zap_scope_note(cfg=c, capture=zap_capture),
        **({"zap_capture": zap_capture} if zap_capture else {}),
        "framework": _framework_block(framework),
        "framework_limit": _framework_limit(framework, platform=platform_val),
        "findings": "\n".join(
            _block(f, i, cfg=c, review=reviews.get(str(f.get("finding_id") or "")))
            for i, f in enumerate(primary, 1)
        ) or "None.",
        "third_party": tp_section,
        "reachability_summary": reachability_summary,
        **({"endpoint_section": endpoint_section} if endpoint_section else {}),
        **({"endpoint_evidence": endpoint_view} if endpoint_view.get("has_evidence") else {}),
        "analyst_review_section": analyst_review_section,
        **({"analyst_reviews": [dict(rev) for _fid, rev in reviews.items()]} if reviews else {}),
        "third_party_limit": tp_limit,
        "static_limit": static_limit,
        "suppressed": sup_section,
        "suppressed_findings": [redact_finding(f) for f in suppressed],
        "potential_leads": [redact_finding(f) for f in potential_leads],
        "folded_lead_count": folded_lead_n,
        "arbitration_section": arbitration_section,
        "sbom_section": sbom_section,
        "honesty_note": honesty_note,
        "appendix_b": appendix_b,
        "framework_info": framework if isinstance(framework, dict) else {},
        "positive_findings": [redact_finding(f) for f in pos],
        "sdk_findings_list": [redact_finding(f) for f in sdk_findings],
        "refuted_findings_list": [redact_finding(f) for f in refuted],
        "coverage_data": _compact_coverage_payload(cov_doc, plugins_status=plugins_status),
        **(
            {"coverage_profile": COV.profile_metadata(coverage_profile, required=required_stages)}
            if coverage_profile else {}
        ),
        "reachability_data": _compact_reachability_payload(comp_graph, wv_trust),
        **(
            {"artefact_health": cov_doc.get("artefact_health")}
            if isinstance(cov_doc.get("artefact_health"), dict)
            and not cov_doc["artefact_health"].get("integrity_ok", True)
            else {}
        ),
    }
    curated_findings = primary
    text = render(curated_findings, fmt=fmt, context=context, cfg=c, compact_json=compact_json)
    ext_map = {"markdown": "md", "md": "md", "json": "json", "sarif": "sarif", "html": "html"}
    ext = ext_map.get(fmt.lower(), "md")
    out = C.reports_dir(cfg=c) / f"{slug}-report.{ext}"
    out.write_text(text, encoding="utf-8")
    redacted_all = [redact_finding(f) for f in raw_findings]
    C.write_json(C.reports_dir(cfg=c) / f"{slug}-findings.json", redacted_all)
    # Persist findings.all.json through the same write-time redaction boundary.
    C.write_json(C.work_dir(cfg=c) / slug / "findings.all.json", redacted_all)
    # In-process loaded findings as the loader produced them: ``run`` re-uses
    # them for the SUMMARY row and the ``--fail-on`` gate so both agree with the
    # score computed above over the same list.  They are already single-pass
    # redacted (see above); every rendered or persisted artefact redacts
    # independently.  The artefact-health document rides along so the run-level
    # integrity gate sees the same evidence the report was built from.
    return RenderResult(out, raw_findings, load_health if isinstance(load_health, dict) else None)


def build_json_report_doc(
    apk: Path,
    *,
    include_potential: bool = False,
    cfg: C.Config | dict | None = None,
    compact_json: bool = False,
    coverage_profile: dict[str, Any] | None = None,
    required_stages: list[str] | None = None,
) -> dict[str, Any]:
    """Build the curated SecAudit JSON report payload matching ``render_app`` schema."""
    c = C.as_config(cfg)
    slug = C.workdir_for(apk, cfg=c).name
    # Same boundary as render_app: the loader redacts each finding once (it is
    # what finding_id hashes); this driver scores the loader's list directly
    # instead of redacting a second time, and render_json redacts every record
    # it emits.
    raw_findings, load_health = load_findings_with_diagnostics(slug, cfg=c)
    AH.persist_health_document(C.work_dir(cfg=c) / slug, load_health)
    active = _active(raw_findings)
    suppressed = [f for f in raw_findings if f.get("suppressed")]
    inv = C.read_json(C.work_dir(cfg=c) / slug / "inventory.json") or {}
    static_data = C.read_json(C.work_dir(cfg=c) / slug / "static.json") or {}
    framework = inv.get("framework") or static_data.get("framework") or {}
    score, rating = _score(raw_findings, include_potential=include_potential, cfg=c)
    score_basis = explain_score(raw_findings, include_potential=include_potential, cfg=c)
    pos = [f for f in active if _is_positive(f)]
    weights = _active_weights(include_potential=include_potential, cfg=c)
    # Same defects-only population render_app uses: positive controls are
    # listed in doc["positives"] only, never inside doc["findings"].
    defects = [f for f in active if not _is_positive(f)]
    sdk_findings = [f for f in defects if f.get("origin") == "sdk"]
    app_findings = [f for f in defects if f.get("origin") != "sdk"]
    primary, potential_leads, refuted = partition_app_findings(app_findings, include_potential=include_potential)
    # Same helper render_app uses: the partition empties potential_leads under
    # --include-potential, and the folded count must not drift from §1.
    folded_lead_n = folded_lead_count(app_findings) if include_potential else 0
    honesty_note = _honesty_note(len(potential_leads), weights=weights, include_potential=include_potential)
    platform_val = _resolve_report_platform(apk, inv, static_data if isinstance(static_data, dict) else {}, raw_findings)
    ts_iso = C.now_iso()
    eng_info = _engagement_info(cfg=c)
    target_identity = AC.current_target(C.work_dir(cfg=c) / slug, cfg=c).to_dict()
    endpoint_view = load_endpoint_evidence(slug, cfg=c)
    context: dict[str, Any] = {
        "pkg": inv.get("package") or slug,
        **({"platform": platform_val} if platform_val == "ios" else {}),
        "apk": str(apk),
        "sha": inv.get("sha256", "n/a"),
        "target_identity": target_identity,
        "run_identity": AC.current_run(cfg=c).to_dict(),
        "ts": ts_iso,
        "generated_at": ts_iso,
        "include_potential": include_potential,
        **({"engagement_info": eng_info} if eng_info else {}),
        "score": score,
        "rating": rating,
        "score_basis": score_basis,
        "honesty_note": honesty_note,
        "suppressed_findings": [redact_finding(f) for f in suppressed],
        "potential_leads": [redact_finding(f) for f in potential_leads],
        # Only when integrity fails, so healthy payloads stay byte-identical.
        **(
            {"artefact_health": load_health}
            if isinstance(load_health, dict) and not load_health.get("integrity_ok", True)
            else {}
        ),
        # How many leads --include-potential folded into the primary findings
        # instead of listing them (0 otherwise), so JSON/SARIF consumers can
        # reconstruct the full lead population the way Appendix B states it.
        "folded_lead_count": folded_lead_n,
        # Part of every JSON report (render_json emits the buckets in both
        # modes), not only --compact-json, so default-format snapshots carry
        # the full population a cross-run comparison gates on.
        "positive_findings": [redact_finding(f) for f in pos],
        "sdk_findings_list": [redact_finding(f) for f in sdk_findings],
        "refuted_findings_list": [redact_finding(f) for f in refuted],
        # Additive sanitized endpoint evidence (records, gaps, controlled
        # pinning verdict); omitted entirely when the run produced none, so
        # pre-endpoint consumers see an unchanged payload shape.
        **({"endpoint_evidence": endpoint_view} if endpoint_view.get("has_evidence") else {}),
    }
    plugins_status = COV.plugin_status_notes(C.work_dir(cfg=c) / slug, cfg=c, platform=platform_val)
    if compact_json:
        stale_days = int(c.get("report.stale_after_days", 30) or 30)
        cov_doc = CE.evaluate_coverage(
            C.work_dir(cfg=c) / slug,
            raw_findings,
            package=inv.get("package") or slug,
            stale_after_days=stale_days,
            platform=platform_val,
            include_potential=include_potential,
            cfg=c,
            coverage_profile=coverage_profile,
        )
        comp_graph = (
            static_data.get("component_graph")
            if isinstance(static_data, dict) and isinstance(static_data.get("component_graph"), dict)
            else (C.read_json(C.work_dir(cfg=c) / slug / "component_graph.json") or {})
        )
        wv_trust = (
            static_data.get("webview_trust")
            if isinstance(static_data, dict) and isinstance(static_data.get("webview_trust"), dict)
            else {}
        )
        context.update({
            "version": inv.get("version_name") or inv.get("version") or "?",
            "framework_info": framework if isinstance(framework, dict) else {},
            "coverage_data": _compact_coverage_payload(cov_doc, plugins_status=plugins_status),
            "reachability_data": _compact_reachability_payload(comp_graph, wv_trust),
        })
    else:
        dyn_cov = COV.dynamic_coverage_details(C.work_dir(cfg=c) / slug / "dynamic" / "findings.json")
        if isinstance(dyn_cov, dict):
            context["dynamic_coverage_data"] = dyn_cov
        if plugins_status:
            context["plugin_status"] = plugins_status
    if coverage_profile:
        context["coverage_profile"] = COV.profile_metadata(coverage_profile, required=required_stages)
    return json.loads(render_json(primary, context=context, compact=compact_json))


# Provenance label appended to SUMMARY.md rows and coverage notes that were
# carried over from a previous run (kept inside the last cell / after the
# note text, so re-parsing stays idempotent).
_CARRIED_MARKER = "_(from previous run)_"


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
        cfg: C.Config | dict | None = None,
        *,
        compact_json: bool = False,
        coverage_profile: str | None = None) -> int:
    """Render every app's report and return the documented exit code.

    The return value is the plain exit-code contract (0/1/3/4, see the CLI
    docs), carried as a :class:`ReportRunResult` so the CLI stage wrapper can
    additionally read the per-target render outcomes (``.outcomes``) and
    record per-target status truthfully: ``ok`` only for apps whose report
    was actually rendered, ``error`` with a capped, redacted reason for the
    refused ones.  Gate outcomes (3/4) stay distinct from the render-failure
    exit (1); the outcomes describe rendering only, whatever the gates decided.

    ``coverage_profile`` selects an assessment profile by name (resolvable in
    ``config.json: coverage_profiles`` or the built-ins).  With a profile
    active, the stage gate and the run-level staleness check judge only the
    profile's required stages — per target platform — instead of the fixed
    six-stage list; stages the profile leaves out are intentional skips and
    never fail ``--fail-on-coverage``.  Without a profile the fixed behaviour
    is unchanged.
    """
    outcomes: list[ReportTargetOutcome] = []
    if not apks:
        C.warn("no APKs to report on")
        return ReportRunResult(1, outcomes)
    c = C.as_config(cfg)
    # One loud resolution up front: an unknown profile name is a caller error
    # and must fail the run (the CLI turns this into exit 2) rather than
    # silently downgrading to the fixed gate.
    profile = COV.resolve_profile(coverage_profile, cfg=c) if coverage_profile else None
    rendered: list[tuple[Path, Path, list[dict], dict | None]] = []
    failed: list[str] = []
    required_by_slug: dict[str, list[str]] = {}
    for apk in apks:
        if profile:
            slug_pre = C.workdir_for(apk, cfg=c).name
            pre_static = C.read_json(C.work_dir(cfg=c) / slug_pre / "static.json") or {}
            pre_inv = C.read_json(C.work_dir(cfg=c) / slug_pre / "inventory.json") or {}
            # Empty findings: the profile gate keys on inventory/static/path
            # provenance; the findings-based platform fallback stays a
            # render-time concern and never changes which stages a gate
            # requires.
            app_platform = _resolve_report_platform(
                apk, pre_inv, pre_static if isinstance(pre_static, dict) else {}, [])
            app_required = COV.required_stages_for(profile, app_platform)
            required_by_slug[slug_pre] = app_required
        else:
            app_required = None
        try:
            res = render_app(
                apk,
                include_potential=include_potential,
                cfg=c,
                fmt=fmt,
                compact_json=compact_json,
                coverage_profile=profile,
                required_stages=app_required,
            )
        except SarifValidationError as exc:
            # A schema-invalid SARIF document is a defect in *this* app's
            # findings, so nothing is written for it - but one bad finding must
            # not abort reporting for every other app in the run, and the
            # operator must be told which app refused to render and why.
            reason = C.redact(str(exc))[:_RENDER_REFUSAL_REASON_CAP]
            outcomes.append(ReportTargetOutcome(
                target=apk, path=None, status="error", findings=0, reason=reason))
            failed.append(f"{apk.name}: {exc}")
            C.err(f"report refused for {apk.name}: {exc}")
            continue
        rendered.append((apk, res.path, res.findings,
                         res.health if isinstance(res.health, dict) else None))
        outcomes.append(ReportTargetOutcome(
            target=apk, path=res.path, status="ok", findings=len(res.findings)))
        C.ok(f"report -> {res.path}")
    if not rendered:
        C.err("no applications could be reported on"
              + (f" ({'; '.join(failed)})" if failed else ""))
        return ReportRunResult(1, outcomes)
    summary = C.reports_dir(cfg=c) / "SUMMARY.md"
    existing_rows: dict[str, str] = {}
    existing_notes: dict[str, str] = {}
    if summary.exists():
        try:
            existing_rows, existing_notes = _parse_existing_summary(summary.read_text(encoding="utf-8"))
        except Exception as exc:
            C.warn(f"cannot read existing {summary}: {exc}")
        else:
            # A SUMMARY without a recognisable application table yields no
            # rows: every carried row would silently vanish and the rewrite
            # would read as a fresh single-app run, so say so — even when the
            # coverage notes below it are still parsable.
            if not existing_rows:
                C.warn(f"existing {summary.name} has no parsable application rows; "
                       "previous summary rows will not be carried over")
    current_rows: dict[str, str] = {}
    current_notes: dict[str, str] = {}
    worst_eligible = "info"
    coverage_status: dict[str, dict] = {}
    app_bases: dict[str, Path] = {}
    integrity: dict[str, list[str]] = {}
    required_by_app: dict[str, list[str]] = {}
    # One verdict view per app over the profile's required stages, computed
    # once (in the notes loop below) and shared with the stage gate, so the
    # SUMMARY disclosure and the gate verdict can never disagree.
    profile_outcomes: dict[str, dict[str, dict]] = {}
    stale_days = _stale_after_days(cfg=c)
    if fail_on_confidence is not None:
        effective_conf = str(fail_on_confidence).lower()
    elif include_potential:
        effective_conf = "potential"
    else:
        effective_conf = "likely"
    min_conf_rank = CONF_RANK.get(effective_conf, 2)
    for apk, _, findings, res_health in rendered:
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
        # One population per number: the SUMMARY severity columns, the Total,
        # and the --fail-on gate all derive from the same defects-only lists
        # §1 counts.  Positive controls are defects nowhere; third-party SDK
        # findings are a labelled extra population (weighted in the score,
        # annotated here, and gated run-over-run by --fail-on-regression).
        defect_fs = [f for f in fs if not _is_positive(f)]
        app_fs = [f for f in defect_fs if f.get("origin") != "sdk"]
        sdk_fs = [f for f in defect_fs if f.get("origin") == "sdk"]
        primary_fs, lead_fs, refuted_fs = partition_app_findings(app_fs, include_potential=include_potential)
        # The gate pool is the §1 population plus the labelled lead bucket:
        # with the default `likely` threshold the confidence filter holds
        # potential-confidence leads out, so the gate equals §1; an explicit
        # `--fail-on-confidence potential` (or --include-potential folding
        # leads into primary) admits them on purpose.  Third-party SDK
        # findings never gate --fail-on SEV; third-party *regressions* gate
        # via --fail-on-regression instead.
        eligible = [
            f for f in primary_fs + lead_fs
            if f.get("origin") != "platform"
            # Arbitration-downgraded findings stay visible in the report's
            # arbitration section but must not gate the build: the gate has to
            # agree with the §1/SUMMARY severity counts the anchor row shows.
            and not _is_refuted(f)
            and CONF_RANK.get(str(f.get("confidence", "potential")).lower(), 1) >= min_conf_rank
        ]
        worst_eligible = max((worst_eligible, _worst_severity(eligible)), key=lambda s: C.SEV_ORDER.get(s, 0))
        crit = sum(1 for f in primary_fs if f.get("severity") == "critical")
        high = sum(1 for f in primary_fs if f.get("severity") == "high")
        med = sum(1 for f in primary_fs if f.get("severity") == "medium")
        total_parts = [str(len(primary_fs))]
        if lead_fs:
            total_parts.append(f"+{len(lead_fs)} leads")
        if sdk_fs:
            total_parts.append(f"+{len(sdk_fs)} sdk")
        if refuted_fs:
            total_parts.append(f"+{len(refuted_fs)} arbitrated")
        total_str = f"{len(primary_fs)} ({', '.join(total_parts[1:])})" if len(total_parts) > 1 else str(len(primary_fs))
        status = COV.stage_status(base, stale_after_days=stale_days, cfg=c)
        app_key = C.redact(inv.get("package") or slug)
        coverage_status[app_key] = status
        app_bases[app_key] = base
        if profile:
            required_by_app[app_key] = required_by_slug.get(slug, list(profile.get("required") or []))
        # Strict artefact-health over the evidence this report was built from:
        # a corrupt, truncated, wrong-shaped or symlinked stage artefact — or
        # one whose every finding was rejected — fails the run's integrity
        # instead of reading as a clean partial assessment.  The render result
        # carries the loader's in-process document (independent of whether the
        # health file could be persisted); the strict disk read is only the
        # fallback for results constructed without one.
        health_doc = res_health if res_health is not None else AH.load_health_document(base)
        if not health_doc.get("integrity_ok", True):
            integrity[app_key] = list(
                health_doc.get("integrity_failures") or ["unusable stage artefact(s)"]
            )
            C.err(
                f"stage artefact integrity failure for {app_key}: "
                + "; ".join(health_doc.get("integrity_failures") or [])
            )
        current_rows[app_key] = (f"| {app_key} | {score}/100 ({rating}) "
                                 f"| {crit} | {high} | {med} | {total_str} "
                                 f"| {COV.inline_summary(status)} |")
    for name, status in coverage_status.items():
        gaps = []
        not_run_items = []
        failed_items = []
        for s in status.values():
            if s.get("ran"):
                continue
            reason_clean = COV._clean_reason(s.get("reason")) if s.get("reason") else ""
            st = s.get("status")
            if st in ("error", "timeout", "unavailable"):
                failed_items.append(f"{s['stage']} ({st}: {reason_clean})" if reason_clean else f"{s['stage']} ({st})")
            else:
                not_run_items.append(f"{s['stage']} ({reason_clean})" if reason_clean else s["stage"])
        if not_run_items:
            gaps.append("not run: " + ", ".join(not_run_items))
        if failed_items:
            gaps.append("failed: " + ", ".join(failed_items))
        if COV.stale_stages(status):
            gaps.append(f"stale (older than {stale_days}d): "
                        + ", ".join(COV.stale_stages(status)))
        app_base = app_bases.get(name)
        if app_base:
            # The strict reader refuses unusable evidence for findings; this
            # permissive read only feeds the coverage *notes*, so a corrupt or
            # wrong-shaped sca.json yields no db_state note instead of crashing
            # the summary.
            sca_data = C.read_json(app_base / "sca.json")
            if not isinstance(sca_data, dict):
                sca_data = {}
            db_state = str(sca_data.get("db_state") or "")
            if "osv: not run" in db_state:
                gaps.append(_osv_state_note(db_state, "not run"))
            elif "osv: failed" in db_state:
                gaps.append(_osv_state_note(db_state, "failed"))
            # "osv: queried" is deliberately absent here: the SUMMARY notes
            # list records coverage *problems* (not run / failed / stale), and
            # a successful OSV query is not one — its provenance note lives in
            # the per-app §1.1 only.
            no_dep_state = _sca_db_state_note(db_state)
            if no_dep_state:
                gaps.append(no_dep_state)
            # A truncated or invalid offline OSV database is a coverage
            # problem for the same reason: the CVE verdict is qualified.
            osv_db_state = _sca_osv_db_note(db_state)
            if osv_db_state:
                gaps.append(osv_db_state)
        if profile:
            # Under a profile, a required stage the six-stage table does not
            # track (SBOM export, an optional analyzer) has no row of its own
            # in §1.1 — its gate-relevant gap is recorded here so the SUMMARY
            # discloses what the gate judged, not only the stderr message.
            app_base = app_bases.get(name)
            if app_base is not None:
                outcomes_map = COV.required_stage_outcomes(
                    app_base,
                    required_by_app.get(name, []),
                    stale_after_days=stale_days,
                    cfg=c,
                )
                profile_outcomes[name] = outcomes_map
                req_gaps = _required_stage_gap_labels(outcomes_map)
                if req_gaps:
                    gaps.append(
                        f"required by profile '{profile.get('name')}': "
                        + ", ".join(req_gaps)
                    )
        if gaps:
            current_notes[name] = C.redact(f"- `{name}`: " + "; ".join(gaps))

    merged_rows = dict(existing_rows)
    merged_rows.update(current_rows)

    # Apps not re-rendered this run keep their previous row verbatim — a
    # deliberate cross-run high-water mark so incremental runs do not erase
    # other apps.  A reader must be able to tell carried data apart from this
    # run's numbers, so carried rows (and their coverage notes) are labelled
    # inside the last cell; the app-name key is untouched, making the marker
    # idempotent under _parse_existing_summary on the next run.
    for name, row in merged_rows.items():
        if name in current_rows or _CARRIED_MARKER in row:
            continue
        trimmed = row.rstrip()
        body = trimmed[:-1].rstrip() if trimmed.endswith("|") else trimmed
        merged_rows[name] = f"{body} {_CARRIED_MARKER} |"

    merged_notes = dict(existing_notes)
    for name in current_rows:
        if name in current_notes:
            merged_notes[name] = current_notes[name]
        else:
            merged_notes.pop(name, None)
    for name, note in merged_notes.items():
        if name in current_rows or _CARRIED_MARKER in note:
            continue
        merged_notes[name] = note.rstrip() + f" {_CARRIED_MARKER}"

    notes_block = ""
    if merged_notes:
        notes_block = ("\n### Stage coverage notes\n\n" + "\n".join(merged_notes.values()) + "\n")
    body = C.redact(
        "\n# Engagement Summary\n\n"
        "| Application | Risk | Critical | High | Medium | Total | Coverage |\n"
        "|---|---|---|---|---|---|---|\n" + "\n".join(merged_rows.values()) + notes_block + "\n"
        f"Generated {C.now_iso()}. Client-side assessment only.\n"
    )
    summary.write_text(body, encoding="utf-8")
    C.ok(f"summary -> {summary}")
    if fail_on_coverage:
        gate = str(coverage_gate or "stage").lower().strip()
        if gate not in CE.GATE_MODES:
            raise ValueError(f"unsupported coverage gate: '{coverage_gate}'")
        # Under a profile, one unified verdict view over the required stages
        # (core, SBOM, and plugin stages alike) drives both the stale pre-check
        # below and the stage gate — computed once in the notes loop above, so
        # the SUMMARY disclosure and the gate verdict share one evidence read:
        # a profile may require a stage the six-stage table does not track,
        # and staleness of a required stage must fail every gate mode exactly
        # like staleness of a tracked one.
        # Staleness is a property of the *artefacts*, not of the gate's
        # granularity: every mode re-reads the same ``stage_status``, so a
        # stale stage must fail the gate identically for {stage,control,test}.
        # Otherwise `--coverage-gate control` passes on month-old results while
        # `--coverage-gate stage` refuses them.  Under a profile the verdict is
        # scoped to the required stages (per target platform): a stale result
        # of an intentionally skipped stage stays disclosed, never fatal.
        if profile:
            stale_apps = {
                name: sorted(
                    s for s, o in outcomes_map.items() if o.get("stale")
                )
                for name, outcomes_map in profile_outcomes.items()
                if any(o.get("stale") for o in outcomes_map.values())
            }
        else:
            stale_apps = {
                name: COV.stale_stages(status)
                for name, status in coverage_status.items()
                if COV.stale_stages(status)
            }
        if stale_apps:
            detail = "; ".join(
                f"{name}: {', '.join(stages)}" for name, stages in sorted(stale_apps.items())
            )
            C.err(f"stage results are stale (older than {stale_days}d) for {detail} - "
                  f"failing as requested by --fail-on-coverage")
            return ReportRunResult(4, outcomes)
        if gate == "stage":
            if profile:
                # Profile mode: judge exactly the required stages (per target
                # platform) through the unified verdict view.  Integrity
                # failures are scoped the same way here; the report's own
                # exit-1 integrity contract below still fires for every
                # unusable core artefact regardless of the profile.
                incomplete: list[str] = []
                for name in sorted(coverage_status):
                    outcomes_map = profile_outcomes.get(name) or {}
                    gaps = _required_stage_gap_labels(outcomes_map)
                    scoped_integrity = COV.filter_gate_failures(
                        integrity.get(name, []), required_by_app.get(name, [])
                    )
                    gaps.extend(x for x in scoped_integrity if x not in gaps)
                    if gaps:
                        incomplete.append(f"{name}: {', '.join(gaps)}")
                if incomplete:
                    C.err(f"required stage coverage incomplete or stale for "
                          f"{'; '.join(incomplete)} - "
                          f"failing as requested by --fail-on-coverage")
                    return ReportRunResult(4, outcomes)
                C.ok("--fail-on-coverage (profile "
                     f"{profile.get('name')}): required stage coverage is complete and fresh across all apps")
            else:
                incomplete = [name for name, status in coverage_status.items()
                              if COV.missing_stages(status) or COV.stale_stages(status)]
                # Unusable stage evidence fails the stage gate too: the gate must
                # agree with check_coverage_gate's stage mode, where an
                # artefact-health integrity failure fails every mode.
                incomplete += [
                    name for name in sorted(integrity) if name not in incomplete
                ]
                if incomplete:
                    C.err(f"stage coverage incomplete or stale for {', '.join(incomplete)} - "
                          f"failing as requested by --fail-on-coverage")
                    return ReportRunResult(4, outcomes)
                C.ok("--fail-on-coverage: stage coverage is complete and fresh across all apps")
        else:
            gate_failures: dict[str, list[str]] = {}
            for name, status in coverage_status.items():
                app_base = app_bases.get(name)
                if app_base is None:
                    gate_failures[name] = [name]
                    continue
                cov_doc = C.read_json(app_base / "coverage.json")
                if (
                    not isinstance(cov_doc, dict)
                    or cov_doc.get("schema_version") != CE.SCHEMA_VERSION
                    or not isinstance(cov_doc.get("artefact_health"), dict)
                ):
                    # A document from before artefact-health existed (same
                    # schema version, no health block) must be regenerated, or
                    # the gate below would never see integrity failures.
                    app_findings = load_findings(app_base.name, cfg=c)
                    _, cov_doc = CE.write_coverage(
                        app_base,
                        app_findings,
                        package=name,
                        stage_status=status,
                        stale_after_days=stale_days,
                        include_potential=include_potential,
                        cfg=c,
                        coverage_profile=profile,
                    )
                failed_items = list(CE.check_coverage_gate(cov_doc, gate=gate))
                # The run's own integrity verdict (loader-derived, independent
                # of the persisted health file) fails the control/test gate as
                # well; deduped against what the coverage document already
                # reported.
                failed_items += [f for f in integrity.get(name, []) if f not in failed_items]
                if failed_items:
                    gate_failures[name] = failed_items
            if gate_failures:
                detail = "; ".join(
                    f"{name}: {len(items)} {gate}(s) ({', '.join(items[:5])}{'...' if len(items) > 5 else ''})"
                    for name, items in gate_failures.items()
                )
                C.err(f"{gate} coverage gate failed ({detail}) - failing as requested by --fail-on-coverage")
                return ReportRunResult(4, outcomes)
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
            if failed:
                # Exit 3 (the security gate) wins over the partial-render exit
                # 1, so say plainly that the report is also incomplete - the
                # exit code alone cannot carry both signals.
                C.warn(f"note: the rendered report is also incomplete: {'; '.join(failed)}")
            if integrity:
                C.warn(f"note: the rendered report also has stage artefact integrity failures: "
                       f"{', '.join(sorted(integrity))}")
            return ReportRunResult(3, outcomes)
        C.ok(f"--fail-on {fail_on} (confidence: {effective_conf}): worst eligible severity across apps is {worst_eligible}")
    if integrity:
        # A malformed, truncated, wrong-shaped or fully-rejected stage artefact
        # must never yield a successful clean run: the report rendered what
        # could be loaded, but its evidence is incomplete, so exit 1 - the same
        # partial-report contract as a refused render - instead of 0.
        detail = "; ".join(
            f"{name}: {'; '.join(failures)}"
            for name, failures in sorted(integrity.items())
        )
        C.err(f"report integrity failure: unusable stage artefacts ({detail})")
        return ReportRunResult(1, outcomes)
    if failed:
        # Some apps rendered and are in the summary; the ones that refused are
        # not.  Exit 1 rather than 0 so a pipeline reading the exit code cannot
        # mistake a partial report for a complete one.
        C.err(f"report incomplete: {len(failed)} of {len(apks)} app(s) failed to render - "
              + "; ".join(failed))
        return ReportRunResult(1, outcomes)
    return ReportRunResult(0, outcomes)

__all__ = [
    "C", "CORR", "COV", "CE", "RC", "RM", "SC", "AR",
    "POSITIVE_IDS", "DEDUPE_ALIASES", "SEV_WEIGHT", "SEV_CAP", "SCORE_FLOOR",
    "CONF_RANK", "CONF_WEIGHT", "IOS_TEMPLATE", "TEMPLATE", "RenderResult",
    "load_baseline", "apply_baseline", "migrate_baseline", "load_findings",
    "load_findings_with_diagnostics",
    "load_endpoint_evidence",
    "apply_arbitration", "apply_taint_corroboration", "partition_app_findings", "redact_finding",
    "render", "render_app", "render_markdown", "render_json", "render_sarif",
    "render_endpoint_section", "render_analyst_review_section",
    "render_html", "SarifValidationError", "SARIF_SCHEMA", "run", "build_json_report_doc",
    "compare_reports", "format_compare_text", "export_evidence_bundle",
    "DEFAULT_BUNDLE_MAX_ARTEFACT_BYTES",
    "explain_score", "format_explain_score_text",
    "_canonical_rule_id", "_norm", "_sources", "_is_positive",
    "_worst_severity", "_occurrence_count", "_clean_cell", "_format_weight",
    "_evidence_locations_cap",
    "_entity_id_and_type", "_entity_matches_entry",
    "_entry_label", "_expired_baseline_entries",
    "SEV_DOWNGRADE", "NO_CONFIRM_ON_INFO_RULES",
    "_arbitration_section",
    "_backfill_metadata", "_corroborate_webview_trust",
    "_rule_occurrences", "_rule_occurrences_section",
    "_merge_into", "_merge_duplicates", "_active_weights",
    "_is_lead", "folded_lead_count", "_thirdparty_weight", "_sdk_findings_cap", "_score",
    "_honesty_note", "_engagement_block", "_zap_scope_note",
    "_active", "_stale_after_days", "_framework_of", "_framework_block",
    "_framework_limit", "_static_coverage_limit", "_masvs_table", "_appendix_b",
    "_thirdparty_section", "_reachability_section", "_table", "_PROVENANCE_ICONS",
    "_SOURCE_DISPLAY_ORDER", "_format_source", "_block",
    "_ensure_canonical_v1",
    "_sbom_section",
]
