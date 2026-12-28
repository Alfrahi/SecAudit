"""The immutable per-app report view model.

``render_app`` (markdown/json/sarif/html) and ``build_json_report_doc`` (the
JSON snapshot behind compare, history and the CI diff gates) used to assemble
their populations independently: loading findings, scoring, partitioning into
the defect buckets, resolving the target/run identity and reading the
inventory/static artefacts happened twice, and every new population had to be
added to both drivers in lockstep or the formats silently disagreed.

This module is the one production path: :func:`build_view_model` loads and
partitions exactly once per app and returns a frozen :class:`ReportViewModel`.
Both drivers consume it and add only their presentation concerns (markdown
sections, compact-JSON shape), so the finding buckets, the score, the score
basis, the target/run provenance and the render options are identical in every
format by construction.

The model is deliberately a data carrier: it renders nothing and writes
nothing except the artefact-health / coverage documents it is explicitly asked
to persist (the rendering driver persists them so the coverage tables and the
run gates see the same evidence the report was built from).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import analyst_review as AR
from . import artifact_health as AH
from . import assessment_context as AC
from . import common as C
from . import coverage as COV
from . import coverage_engine as CE
from . import schema as SC
from .report_common import _is_positive
from .report_load import load_endpoint_evidence, load_findings_with_diagnostics
from .report_render import _stale_after_days
from .report_score import (
    _active_weights,
    _honesty_note,
    _score,
    explain_score,
    folded_lead_count,
    partition_app_findings,
)

#: Version of the JSON report *envelope* (the document-level metadata the
#: report stage adds alongside the finding populations).  Independent of the
#: canonical finding schema version: findings stay finding-v1 while the
#: envelope carrying them evolves.
REPORT_ENVELOPE_VERSION = "1.0"

_ENVELOPE_KIND = "secaudit-app-report"


def _badging_version(inv: dict) -> str:
    """The app version as the inventory stage observed it ("" when unknown)."""
    badging = (inv.get("badging") or {}).get("lines", {})
    pkg_line = (badging.get("package") or [""])[0]
    m = re.search(r"versionName='([^']+)'", pkg_line)
    if m:
        return m.group(1)
    if badging.get("versionName"):
        return badging["versionName"][0]
    if inv.get("version_name"):
        return str(inv.get("version_name") or "")
    if inv.get("version"):
        return str(inv.get("version") or "")
    return ""


def resolve_platform(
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
        cov_raw = static_data.get("coverage")
        cov = cov_raw if isinstance(cov_raw, dict) else {}
        if str(cov.get("code_engine") or "").strip().lower() == "ios-ipa":
            return "ios"
    if str(apk).lower().endswith(".ipa"):
        return "ios"
    if any(str(f.get("rule_id") or "").upper().startswith(("IOS-", "DYN-IOS-")) for f in findings):
        return "ios"
    return "android"


def engagement_info(cfg: C.Config | dict | None = None) -> dict[str, str]:
    """Structured non-empty engagement metadata from ``project.*`` config."""
    proj = C.as_config(cfg).get("project", {}) or {}
    out: dict[str, str] = {}
    for key in ("name", "engagement", "authorization_ref"):
        val = str(proj.get(key) or "").strip()
        if val:
            out[key] = val
    return out


def report_timestamp(cfg: C.Config | dict | None = None) -> str:
    """The report stage's generation timestamp.

    The wall clock by default; under ``report.deterministic`` a pinned
    ``SOURCE_DATE_EPOCH`` / ``report.source_date_epoch`` value, so the report
    stage's outputs (per-app reports, SARIF `generated_at`, SUMMARY) carry a
    reproducible timestamp instead of the time of rendering.
    """
    c = C.as_config(cfg)
    if bool(c.get("report.deterministic", False)):
        epoch = C.source_date_epoch(c, section="report")
        if epoch is not None:
            return C.fixed_now_iso(epoch)
    return C.now_iso()


@dataclass(frozen=True)
class ReportViewModel:
    """One immutable per-app population shared by every output format.

    Finding buckets are ordered tuples (the loaders' order — severity sorted
    upstream) so no consumer can silently reorder or append to a shared
    population; the drivers materialise lists only where a renderer needs one.
    """

    # Render options the populations were computed under.
    include_potential: bool
    compact_json: bool
    coverage_profile: dict[str, Any] | None
    required_stages: tuple[str, ...] | None
    # Target and run provenance.
    apk: str
    slug: str
    platform: str
    target_identity: dict[str, Any]
    run_identity: dict[str, Any]
    # Inventory / static artefact content the report is built on.
    inventory: dict[str, Any]
    static_data: dict[str, Any]
    framework: dict[str, Any]
    package: str
    version: str
    sha256: str
    # Finding populations.  ``findings`` is everything the loader accepted;
    # every other bucket is derived from it exactly once.
    findings: tuple[dict, ...]
    active: tuple[dict, ...]
    suppressed: tuple[dict, ...]
    positives: tuple[dict, ...]
    defects: tuple[dict, ...]
    sdk_findings: tuple[dict, ...]
    app_findings: tuple[dict, ...]
    primary: tuple[dict, ...]
    potential_leads: tuple[dict, ...]
    refuted: tuple[dict, ...]
    folded_lead_count: int
    # Score basis: the one score the formats share, and its exact breakdown.
    score: int
    rating: str
    score_basis: dict[str, Any]
    weights: dict[str, float]
    honesty_note: str
    # Evidence and coverage context (unrendered).
    generated_at: str
    engagement_info: dict[str, str]
    endpoint_view: dict[str, Any]
    reviews: dict[str, dict]
    zap_capture: dict[str, Any] | None
    coverage_status: dict[str, dict]
    cov_doc: dict[str, Any] | None
    plugins_status: dict[str, Any]
    comp_graph: dict[str, Any]
    wv_trust: dict[str, Any]
    load_health: dict[str, Any] | None


def report_envelope(vm: ReportViewModel) -> dict[str, Any]:
    """The report-envelope block: producer/run/config/target provenance.

    Names what produced a report independently of the finding schema the
    findings themselves declare.  Everything is derived from the sanitized run
    identity and the target identity — versions, digests and identity records
    only.  Toolkit configuration values, toolkit host locations and
    credentials never enter; the target identity names the assessed input by
    the same contract every stage artefact already follows.
    """
    run = vm.run_identity if isinstance(vm.run_identity, dict) else {}
    return {
        "schema_version": REPORT_ENVELOPE_VERSION,
        "kind": _ENVELOPE_KIND,
        "generated_at": vm.generated_at,
        "producer": {
            "name": "SecAudit",
            "version": str(run.get("toolkit_version") or ""),
            "source_revision": str(run.get("source_revision") or ""),
            "source_dirty": bool(run.get("source_dirty")),
        },
        "run_id": str(run.get("run_id") or ""),
        "config_sha256": str(run.get("config_sha256") or ""),
        "rules_sha256": str(run.get("rules_sha256") or ""),
        "catalog_sha256": str(run.get("catalog_sha256") or ""),
        "finding_schema_version": SC.SCHEMA_VERSION,
        "platform": vm.platform,
        "package": vm.package,
        "target": vm.target_identity,
    }


def history_doc(vm: ReportViewModel) -> dict[str, Any]:
    """The continuous-assessment document for one app, from the shared buckets.

    Same split the rendered JSON report uses: third-party findings are
    recorded as sdk (not first-party primary), refuted findings are tracked
    instead of dropped, and positive controls land in their own bucket —
    primary is defects-only, matching the report's population.
    """
    return {
        "metadata": {"pkg": vm.slug},
        "findings": list(vm.primary),
        "leads": list(vm.potential_leads),
        "suppressed": list(vm.suppressed),
        "sdk_findings": list(vm.sdk_findings),
        "refuted_findings": list(vm.refuted),
        "positives": list(vm.positives),
    }


def build_view_model(
    apk: Path,
    *,
    cfg: C.Config | dict | None = None,
    include_potential: bool = False,
    compact_json: bool = False,
    coverage_profile: dict[str, Any] | None = None,
    required_stages: list[str] | None = None,
    persist_health: bool = True,
    persist_coverage: bool = True,
    with_coverage: bool = True,
) -> ReportViewModel:
    """Load and partition one app's population exactly once.

    ``persist_health`` writes the loader's artefact-health document next to the
    results (the report drivers' contract); the history reader that re-consumes
    an already-rendered population passes ``False``.  ``with_coverage``
    evaluates the coverage document at all; ``persist_coverage`` additionally
    writes ``coverage.json`` for the gates (the rendering driver's behaviour —
    snapshot builders evaluate read-only).
    """
    c = C.as_config(cfg)
    slug = C.workdir_for(apk, cfg=c).name
    app_base = C.work_dir(cfg=c) / slug
    # Redaction is applied exactly once, by the canonical adapter at load time
    # (that is what ``finding_id`` hashes, and what makes the id content-derived
    # and stable across runs).  The report stage must not add a second
    # redaction pass before scoring: redaction is idempotent per value, but a
    # second pass over the *list* re-keys the score's internal re-correlation
    # on re-redacted evidence and can collapse findings that the loader kept
    # apart, leaving §1 counts and the score's breakdown disagreeing.  Every
    # renderer and every persisted artefact redacts explicitly.
    raw_findings, load_health = load_findings_with_diagnostics(slug, cfg=c)
    if persist_health:
        AH.persist_health_document(app_base, load_health)
    # The identity this report was rendered against: every quarantined or
    # verified verdict in the health document was measured against it.
    target_identity = AC.current_target(app_base, cfg=c).to_dict()
    run_identity = AC.current_run(cfg=c).to_dict()
    inv = C.read_json(app_base / "inventory.json") or {}
    static_data = C.read_json(app_base / "static.json") or {}
    platform_val = resolve_platform(
        apk, inv, static_data if isinstance(static_data, dict) else {}, raw_findings
    )
    score, rating = _score(raw_findings, include_potential=include_potential, cfg=c)
    score_basis = explain_score(raw_findings, include_potential=include_potential, cfg=c)
    active = [f for f in raw_findings if not f.get("suppressed")]
    suppressed = [f for f in raw_findings if f.get("suppressed")]
    pos = [f for f in active if _is_positive(f)]
    weights = _active_weights(include_potential=include_potential, cfg=c)
    # One population per number: positive controls are defects nowhere.  They
    # are rendered from §3 and the JSON ``positives`` bucket only, so every
    # population below (§1 table, §4 blocks, §2 rows, SUMMARY columns, the
    # JSON ``findings`` list) is derived from this defects-only list.
    defects = [f for f in active if not _is_positive(f)]
    sdk_findings = [f for f in defects if f.get("origin") == "sdk"]
    app_findings = [f for f in defects if f.get("origin") != "sdk"]
    primary, potential_leads, refuted = partition_app_findings(
        app_findings, include_potential=include_potential
    )
    # The partition empties potential_leads under --include-potential; this
    # recomputes the folded lead population so Appendix B and the JSON/SARIF
    # lead counts state how many leads were folded.
    folded_lead_n = folded_lead_count(app_findings) if include_potential else 0
    honesty_note = _honesty_note(
        len(potential_leads), weights=weights, include_potential=include_potential
    )
    # Deterministic-report mode pins the report's own generation timestamps;
    # the default stays on the wall clock.
    ts_iso = report_timestamp(c)

    cov_doc: dict[str, Any] | None = None
    coverage_status: dict[str, dict] = {}
    if with_coverage:
        stale_days = _stale_after_days(c)
        coverage_status = COV.stage_status(app_base, stale_after_days=stale_days, cfg=c)
        coverage_kwargs: dict[str, Any] = dict(
            package=inv.get("package") or slug,
            stale_after_days=stale_days,
            platform=platform_val,
            include_potential=include_potential,
            cfg=c,
            coverage_profile=coverage_profile,
        )
        if persist_coverage:
            _, cov_doc = CE.write_coverage(
                app_base,
                raw_findings,
                stage_status=coverage_status,
                **coverage_kwargs,
            )
        else:
            cov_doc = CE.evaluate_coverage(
                app_base,
                raw_findings,
                **coverage_kwargs,
            )
    plugins_status = COV.plugin_status_notes(app_base, cfg=c, platform=platform_val)
    # The component graph is read from static.json first: it is always written
    # there by the stage and survives `clean` with the other result JSON.  The
    # standalone component_graph.json is the fallback for a static.json that
    # predates the graph (or a bundle that carries only the standalone file);
    # the WebView trust model has no standalone artefact, so it comes from
    # static.json alone and is simply absent when it was never produced.
    cg_raw = static_data.get("component_graph") if isinstance(static_data, dict) else None
    comp_graph: dict[str, Any] = (
        cg_raw if isinstance(cg_raw, dict)
        else (C.read_json(app_base / "component_graph.json") or {})
    )
    wv_raw = static_data.get("webview_trust") if isinstance(static_data, dict) else None
    wv_trust: dict[str, Any] = wv_raw if isinstance(wv_raw, dict) else {}
    # Sanitized endpoint evidence (additive): runtime hooks + passive proxy
    # captures joined through their recorded target/capture identity.
    endpoint_view = load_endpoint_evidence(slug, cfg=c)
    # Analyst review sidecar (additive, opt-in): tester verdicts keyed by
    # finding_id, loaded only when enabled so runs that never asked for review
    # metadata keep their previous shape.
    reviews: dict[str, dict] = {}
    if bool(c.get("report.analyst_review", False)):
        reviews = AR.load_analyst_reviews(app_base, cfg=c)
    # Capture metadata from the ZAP artefact (additive; absent on legacy
    # exports) drives the proxy capture-boundary prose.
    zap_art = C.read_json(app_base / "dynamic" / "zap" / "zap_passive.json") or {}
    zap_capture = zap_art.get("capture") if isinstance(zap_art.get("capture"), dict) else None
    # Same precedence the framework renderer applies: inventory.json first
    # (it survives `clean` even when static.json does not), then static.json.
    framework = inv.get("framework") or static_data.get("framework") or {}

    return ReportViewModel(
        include_potential=include_potential,
        compact_json=compact_json,
        coverage_profile=coverage_profile,
        # None (no selection) and () (a profile that requires nothing for this
        # platform) are different render outcomes — keep both distinct.
        required_stages=None if required_stages is None else tuple(required_stages),
        apk=str(apk),
        slug=slug,
        platform=platform_val,
        target_identity=target_identity,
        run_identity=run_identity,
        inventory=inv if isinstance(inv, dict) else {},
        static_data=static_data if isinstance(static_data, dict) else {},
        framework=framework if isinstance(framework, dict) else {},
        package=str(inv.get("package") or slug),
        version=_badging_version(inv),
        sha256=str(inv.get("sha256", "n/a")),
        findings=tuple(raw_findings),
        active=tuple(active),
        suppressed=tuple(suppressed),
        positives=tuple(pos),
        defects=tuple(defects),
        sdk_findings=tuple(sdk_findings),
        app_findings=tuple(app_findings),
        primary=tuple(primary),
        potential_leads=tuple(potential_leads),
        refuted=tuple(refuted),
        folded_lead_count=folded_lead_n,
        score=score,
        rating=rating,
        score_basis=score_basis,
        weights=weights,
        honesty_note=honesty_note,
        generated_at=ts_iso,
        engagement_info=engagement_info(c),
        endpoint_view=endpoint_view,
        reviews=reviews,
        zap_capture=zap_capture,
        coverage_status=coverage_status,
        cov_doc=cov_doc,
        plugins_status=plugins_status,
        comp_graph=comp_graph,
        wv_trust=wv_trust,
        load_health=load_health if isinstance(load_health, dict) else None,
    )
