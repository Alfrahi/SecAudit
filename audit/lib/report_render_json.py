"""JSON and compact-JSON report renderers.

Imported by the ``report_render`` compatibility facade.
"""
from __future__ import annotations

import json
from typing import Any

from . import common as C
from . import remediation_examples as REMEX
from . import schema as SC
from .report_render_common import (
    _ensure_canonical_v1,
    _with_heuristic_cvss,
    compliance_summary,
    cvss_enabled,
    enabled_compliance_frameworks,
    owasp_top10_enabled,
    owasp_top10_summary,
    redact_finding,
)
from .report_score import CVSS_HEURISTIC_DISCLAIMER, SCORE_LEGEND, posture_grade

_MARKDOWN_CONTEXT_KEYS = frozenset({
    "sev_table",
    "engagement",
    "score_explanation",
    "score_population",
    "masvs_table",
    "masvs_population_note",
    "positives",
    "coverage",
    "coverage_notes",
    "dynamic_coverage",
    "control_coverage",
    "rule_summary",
    "zap_scope",
    "framework",
    "framework_limit",
    "findings",
    "third_party",
    "reachability_summary",
    "third_party_limit",
    "static_limit",
    "suppressed",
    "arbitration_section",
    "sbom_section",
    "analyst_review_section",
    "appendix_b",
    "compare_section",
    "owasp_top10_section",
    "compliance_section",
    "cvss_disclaimer",
})

_NON_METADATA_CONTEXT_KEYS = frozenset({
    "suppressed_findings",
    "potential_leads",
    # Emitted as the documented top-level leads_folded_count; a copy in
    # metadata would duplicate it.
    "folded_lead_count",
    "rule_summary",
    "control_coverage",
    "dynamic_coverage",
    "reachability_summary",
    "framework_info",
    "positive_findings",
    "sdk_findings_list",
    "refuted_findings_list",
    "coverage_data",
    "reachability_data",
    "dynamic_coverage_data",
    # Emitted as the documented top-level endpoint_evidence block; the
    # pre-rendered markdown section and a metadata copy of it would both
    # duplicate it.
    "endpoint_evidence",
    "endpoint_section",
    # Emitted as the documented top-level report envelope; a metadata copy
    # would duplicate the document-level provenance.
    "report_envelope",
    # Pre-rendered markdown only: the structured review data rides
    # metadata.analyst_reviews, so a metadata copy of the markdown blob
    # would duplicate it.
    "analyst_review_section",
    # Pre-rendered markdown only: the executive summary is a presentation
    # rollup of the same populations the JSON carries structured (findings,
    # score, coverage), so a metadata copy would duplicate them.
    "executive_summary",
    "compare_diff",
})


def _remediation_examples_map(*finding_sources: Any) -> dict[str, Any]:
    """Catalog before/after snippets for the rule IDs present in *finding_sources*.

    Returns a rule-id-keyed map (canonicalised like the report layer does) so a
    JSON consumer gets one example per rule instead of one per finding.  Rules
    without a catalog entry contribute nothing, and the caller omits the whole
    field when the map is empty, so payloads never carry an empty shell.
    """
    examples: dict[str, Any] = {}
    for source in finding_sources:
        if not isinstance(source, (list, tuple)):
            continue
        for f in source:
            if not isinstance(f, dict):
                continue
            rid = SC._canonical_rule_id(str(f.get("rule_id") or "").strip())
            if not rid or rid in examples:
                continue
            ex = REMEX.examples_for(rid)
            if ex:
                examples[rid] = ex
    return examples


def render_json(
    findings: list[dict],
    context: dict | None = None,
    *,
    compact: bool = False,
    cfg: C.Config | dict | None = None,
) -> str:
    """Render findings and metadata into machine-readable JSON format."""
    raw_ctx = context or {}
    use_heuristic_cvss = cvss_enabled(cfg)
    any_heuristic_cvss = False

    def _emit_finding(raw_f: dict) -> dict:
        nonlocal any_heuristic_cvss
        norm_f = _ensure_canonical_v1(raw_f)
        norm_f, applied = _with_heuristic_cvss(norm_f, use_heuristic=use_heuristic_cvss)
        if applied:
            any_heuristic_cvss = True
        return redact_finding(norm_f)

    excluded = _NON_METADATA_CONTEXT_KEYS | (_MARKDOWN_CONTEXT_KEYS if compact else frozenset())
    ctx = {
        k: v for k, v in raw_ctx.items()
        if k not in excluded
        and isinstance(v, (str, int, float, bool, list, dict))
    }
    if compact:
        if isinstance(raw_ctx.get("framework_info"), dict):
            ctx["framework"] = raw_ctx["framework_info"]
        if isinstance(raw_ctx.get("reachability_data"), dict):
            ctx["reachability"] = raw_ctx["reachability_data"]
    elif isinstance(raw_ctx.get("dynamic_coverage_data"), dict):
        ctx["dynamic_coverage"] = raw_ctx["dynamic_coverage_data"]
    # Score legibility: the posture grade and scale legend ride the metadata
    # beside score/rating.  Derived from the same band outcome the score
    # printed when the caller did not supply them, so both JSON modes stay
    # self-explanatory about the penalty-based scale.  A context without a
    # score or rating (bare findings) carries neither.
    has_score_basis = bool(raw_ctx.get("rating")) or raw_ctx.get("score") is not None
    if "posture_grade" not in ctx and raw_ctx.get("rating"):
        ctx["posture_grade"] = posture_grade(str(raw_ctx["rating"]))
    if "score_legend" not in ctx and has_score_basis:
        ctx["score_legend"] = SCORE_LEGEND
    redacted_ctx = redact_finding(ctx)
    redacted_findings = [_emit_finding(f) for f in findings]
    doc: dict[str, Any] = {
        "schema_version": SC.SCHEMA_VERSION,
        **({"compact": True} if compact else {}),
        "metadata": redacted_ctx,
        "findings": redacted_findings,
    }
    if compact:
        doc["suppressed"] = [
            _emit_finding(f)
            for f in (raw_ctx.get("suppressed_findings") or [])
            if isinstance(f, dict)
        ]
        doc["leads"] = [
            _emit_finding(f)
            for f in (raw_ctx.get("potential_leads") or [])
            if isinstance(f, dict)
        ]
        doc["leads_folded_count"] = int(raw_ctx.get("folded_lead_count") or 0)
        cov_raw = raw_ctx.get("coverage_data")
        cov_data = dict(cov_raw) if isinstance(cov_raw, dict) else {}
        if "dynamic" not in cov_data and isinstance(raw_ctx.get("dynamic_coverage_data"), dict):
            cov_data["dynamic"] = raw_ctx["dynamic_coverage_data"]
        doc["coverage"] = redact_finding(cov_data)
    else:
        if "suppressed_findings" in raw_ctx and isinstance(raw_ctx["suppressed_findings"], list):
            doc["suppressed"] = [_emit_finding(f) for f in raw_ctx["suppressed_findings"]]
        if "potential_leads" in raw_ctx and isinstance(raw_ctx["potential_leads"], list):
            doc["leads"] = [_emit_finding(f) for f in raw_ctx["potential_leads"]]
        # Unconditional in both modes (mirrors the compact branch) so the
        # lead-count contract does not depend on the caller's context shape.
        doc["leads_folded_count"] = int(raw_ctx.get("folded_lead_count") or 0)
    # Third-party, arbitration-refuted, and positive-control findings are part
    # of every JSON report (not only --compact-json) so a cross-run comparison
    # of default-format snapshots sees the full gating population instead of
    # silently missing third-party regressions.
    doc["positives"] = [
        redact_finding(_ensure_canonical_v1(f))
        for f in (raw_ctx.get("positive_findings") or [])
        if isinstance(f, dict)
    ]
    doc["sdk_findings"] = [
        _emit_finding(f)
        for f in (raw_ctx.get("sdk_findings_list") or [])
        if isinstance(f, dict)
    ]
    doc["refuted_findings"] = [
        _emit_finding(f)
        for f in (raw_ctx.get("refuted_findings_list") or [])
        if isinstance(f, dict)
    ]
    # Sanitized endpoint evidence (records, gaps, controlled pinning verdict)
    # in both JSON modes, like the positive/sdk/refuted buckets: consumers of
    # either format see the same evidence population.  Absent entirely when
    # the run produced none.
    if isinstance(raw_ctx.get("endpoint_evidence"), dict):
        doc["endpoint_evidence"] = redact_finding(raw_ctx["endpoint_evidence"])
    # Document-level provenance as the top-level ``report`` envelope (see
    # report_view.report_envelope): producer/run/config/target identity that is
    # independent of the finding schema version the findings declare.  Redacted
    # defensively here even though the builder already sanitises every field.
    if isinstance(raw_ctx.get("report_envelope"), dict):
        doc["report"] = redact_finding(raw_ctx["report_envelope"])
    # Optional before/after remediation snippets as a top-level, rule-id-keyed
    # map covering every rule this document reports (findings, leads,
    # suppressions, and the sdk/refuted/positive buckets).  The field rides
    # beside ``findings`` rather than inside them, so the finding-v1 schema is
    # untouched, and it is omitted entirely when no catalog entry matches.
    examples = _remediation_examples_map(
        findings,
        *(raw_ctx.get(key) or [] for key in (
            "suppressed_findings",
            "potential_leads",
            "positive_findings",
            "sdk_findings_list",
            "refuted_findings_list",
        )),
    )
    if examples:
        doc["remediation_examples"] = redact_finding(examples)
    # Opt-in OWASP Mobile Top 10 (2024), compliance framework mappings, and
    # heuristic CVSS disclaimer: omitted entirely when disabled so default
    # payloads stay byte-identical.
    if owasp_top10_enabled(cfg):
        doc["owasp_top10"] = C.redact_data(owasp_top10_summary(findings))
    comp_fws = enabled_compliance_frameworks(cfg)
    if comp_fws:
        doc["compliance"] = {
            fw: redact_finding(compliance_summary(findings, fw))
            for fw in comp_fws
        }
    if any_heuristic_cvss:
        doc["cvss_disclaimer"] = CVSS_HEURISTIC_DISCLAIMER
    if compact:
        return json.dumps(doc, separators=(",", ":"), default=str)
    return json.dumps(doc, indent=2, default=str)
