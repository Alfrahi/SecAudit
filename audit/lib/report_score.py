"""Risk scoring, confidence weighting, and finding partitioning.

Computes the 0-100 risk score from active (non-suppressed, non-platform)
findings with per-severity diminishing-returns caps, partitions findings into
primary / potential-lead / refuted buckets, and aggregates per-rule occurrence
counts.  Suppressed findings never move the score.
"""
from __future__ import annotations

import math
from types import MappingProxyType
from typing import Any

from . import common as C
from . import correlate as CORR
from .report_common import (
    CONF_RANK,
    CONF_WEIGHT,
    SCORE_FLOOR,
    SEV_CAP,
    SEV_WEIGHT,
    _clean_cell,
    _format_weight,
    _is_positive,
    _occurrence_count,
    _worst_severity,
)


#: Letter posture grades derived from the existing band labels.  A
#: presentation mapping only: no thresholds are defined here, every entry
#: reuses the rating ``_compute_score_breakdown`` already produced.  The
#: score-clamp label ("critical (score)") maps to the worst grade exactly
#: like a detected-critical rating — the grade summarises the band outcome,
#: while that label keeps describing the score rather than a finding.
POSTURE_GRADE_BY_RATING: dict[str, str] = {
    "no material findings": "A",
    "good": "B",
    "acceptable": "C",
    "poor": "D",
    "critical": "E",
    "critical (score)": "E",
}

#: One-line scale legend rendered next to every risk score instance: the
#: score is penalty-based, so a low number means high risk.
SCORE_LEGEND = (
    "0 = critical risk, 100 = secure posture; the grade reflects unresolved findings."
)


def posture_grade(rating: str) -> str:
    """Map a score rating to its A-E posture grade.

    Pure derivation from the band label the scoring module already produced.
    An unrecognised or missing label maps to the worst grade, so a future
    band can never render as a better posture than the evidence supports.
    """
    return POSTURE_GRADE_BY_RATING.get(
        str(rating or "").strip().lower(),
        POSTURE_GRADE_BY_RATING["critical"],
    )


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


def _merge_into(
    dst: dict,
    src: dict,
    cfg: C.Config | dict | None = None,
    *,
    promote_confidence: bool = False,
) -> None:
    """Merge a duplicate finding into dst without elevating confidence by default."""
    CORR.merge_into(dst, src, cfg=cfg, promote_confidence=promote_confidence)


def _merge_duplicates(
    findings: list[dict],
    cfg: C.Config | dict | None = None,
    log_summary: bool = True,
    *,
    promote_confidence: bool = False,
) -> list[dict]:
    """Canonicalise rule IDs and merge cross-engine duplicates via correlate module."""
    return CORR.correlate_findings(
        findings,
        cfg=cfg,
        promote_confidence=promote_confidence,
        log_summary=log_summary,
    )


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
    arb = f.get("arbitration")
    # Tolerate malformed shapes: compare inputs include operator-supplied
    # snapshot files, and a non-dict arbitration field must degrade to
    # "not refuted" rather than crash the comparison.
    return isinstance(arb, dict) and arb.get("state") == "refuted_by_observation"


def _is_unattributed_cross_engine_duplicate(f: dict) -> bool:
    """True for a cross-engine duplicate that could not be attributed to a site.

    A report of a rule that several local findings already report stays
    unmerged when it carries no entity naming one of them; correlation keeps
    it, flags it ``needs_review`` and records the candidate findings it may
    duplicate.  The underlying defect is still counted through those local
    findings, so counting each unattributed copy again would score one defect
    once per unresolved duplicate.  Such a copy stays visible in the report
    (flagged for review) but never moves the score.  Combined auxiliary
    provenance (e.g. ``mobsf``+``semgrep`` from an exact-duplicate fold
    between copies) qualifies the same way as a single-engine report.
    """
    corr = f.get("correlation")
    if not isinstance(corr, dict) or corr.get("state") != "ambiguous":
        return False
    srcs = CORR.engine_sources(f)
    return bool(srcs) and srcs <= {"mobsf", "semgrep", "flowdroid"} and "mobsf" in srcs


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


def folded_lead_count(app_findings: list[dict]) -> int:
    """Number of heuristic leads in the app population, regardless of mode.

    ``partition_app_findings(include_potential=True)`` folds exactly this
    population into its primary list and empties its leads list, so callers
    that need to state how many leads were folded use this single pass.
    ``_is_lead`` already excludes positive controls and refuted findings.
    """
    return sum(1 for f in app_findings if _is_lead(f))


def partition_app_findings(
    app_findings: list[dict],
    include_potential: bool = False,
) -> tuple[list[dict], list[dict], list[dict]]:
    """Partition caller-supplied app findings into (primary, potential_leads, refuted).

    The caller is expected to remove third-party (``origin == "sdk"``)
    findings first; this function does not filter by origin itself.
    Arbitration-refuted findings always come back in ``refuted``.  Every
    other positive control is excluded from all three buckets — ``primary``
    is the defects-only population that §1, the SUMMARY severity columns,
    and the ``--fail-on`` gate all count.  The exclusion is enforced here
    *as well as* by each caller, not instead: callers still capture positive
    controls themselves (they render them from §3 and the JSON ``positives``
    bucket, and must keep them out of their own third-party lists), while
    this filter guarantees ``primary``/``leads`` stay defects-only even when
    a caller forgets.
    """
    refuted = [f for f in app_findings if _is_refuted(f)]
    defects = [f for f in app_findings if not _is_refuted(f) and not _is_positive(f)]
    if include_potential:
        primary = list(defects)
        leads: list[dict] = []
    else:
        primary = [f for f in defects if not _is_lead(f)]
        leads = [f for f in defects if _is_lead(f)]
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


def _compute_score_breakdown(
    findings: list[dict],
    min_confidence: str = "potential",
    include_potential: bool = False,
    cfg: C.Config | dict | None = None,
) -> dict[str, Any]:
    """Compute the severity-weighted risk score, rating, and arithmetic breakdown."""
    counts: dict[str, int] = {}
    weighted: dict[str, float] = {}
    confident: dict[str, int] = {}

    weights = _active_weights(include_potential=include_potential, cfg=cfg)
    min_rank = CONF_RANK.get(str(min_confidence).lower(), 1)
    tp_weight = _thirdparty_weight(cfg=cfg)

    for f in _merge_duplicates(findings, cfg=cfg, log_summary=False, promote_confidence=False):
        if _is_positive(f) or f.get("suppressed"):
            # Positive controls and accepted-risk baseline suppressions
            # recorded in audit/baseline.json must not move the risk score.
            continue
        if _is_refuted(f):
            # Arbitration-downgraded findings are reported in the Evidence
            # arbitration section and the SUMMARY's "arbitrated" bucket, not
            # in the §1 severity counts: scoring them as well made "High 0"
            # sit next to a score and a --fail-on gate that both counted them.
            continue
        if _is_unattributed_cross_engine_duplicate(f):
            # Counted through the local findings it may duplicate; see helper.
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
            # Third-party critical findings still trigger severity clamps;
            # non-critical third-party findings (high/medium/low) contribute
            # to the numeric score at scan.thirdparty_weight without clamping.
            if origin == "app" or sev == "critical":
                confident[sev] = confident.get(sev, 0) + 1

    if not weighted or not any(v > 0 for v in weighted.values()):
        return {
            "score": 100,
            "rating": "no material findings",
            "posture_grade": posture_grade("no material findings"),
            "raw_score": 100,
            "total_penalty": 0.0,
            "clamp_applied": None,
            "severities": {},
        }

    sev_breakdown: dict[str, dict[str, Any]] = {}
    total_penalty = 0.0
    for sev, weight_sum in weighted.items():
        weight = SEV_WEIGHT[sev]
        cap = SEV_CAP[sev]
        # Diminishing returns: the first issue of a class matters most, while
        # the total contribution asymptotically approaches the severity cap.
        p = cap * (1.0 - math.exp(-(weight_sum * weight) / cap))
        total_penalty += p
        sev_breakdown[sev] = {
            "count": counts[sev],
            "total_weight": round(weight_sum, 6),
            "severity_weight": weight,
            "severity_cap": cap,
            "penalty": round(p, 6),
        }

    raw_score = max(SCORE_FLOOR, min(100, round(100 - total_penalty)))
    score = raw_score
    rating = ("critical" if score < 30 else "poor" if score < 55 else
              "acceptable" if score < 75 else "good")

    # Severity clamps: the numeric curve must never let a critical issue look
    # acceptable (or two criticals look merely poor).  A score below 30 without
    # a critical finding in the confident bucket is labelled "critical (score)"
    # so the rating never asserts a critical defect that was not detected.  That
    # label describes the score, not a finding, so --fail-on continues to gate
    # on detected finding severity.
    clamp_applied: str | None = None
    critical = confident.get("critical", 0)
    high = confident.get("high", 0)
    if critical >= 2 or (critical == 1 and score < 30):
        score = min(score, 29)
        rating = "critical"
        clamp_applied = "critical >= 2 or (critical == 1 and score < 30) -> <= 29"
    elif critical == 1:
        score = min(score, 54)
        rating = "poor"
        clamp_applied = "critical == 1 -> <= 54"
    elif score < 30:
        score = min(score, 29)
        rating = "critical (score)"
        clamp_applied = "score < 30 without confident critical -> <= 29"
    elif high >= 1:
        score = min(score, 74)
        rating = "acceptable" if score >= 55 else "poor"
        clamp_applied = "high >= 1 -> <= 74"

    return {
        "score": score,
        "rating": rating,
        "posture_grade": posture_grade(rating),
        "raw_score": raw_score,
        "total_penalty": round(total_penalty, 6),
        "clamp_applied": clamp_applied,
        "severities": sev_breakdown,
    }


def _score(findings: list[dict], min_confidence: str = "potential",
           include_potential: bool = False,
           cfg: C.Config | dict | None = None) -> tuple[int, str]:
    breakdown = _compute_score_breakdown(
        findings,
        min_confidence=min_confidence,
        include_potential=include_potential,
        cfg=cfg,
    )
    return int(breakdown["score"]), str(breakdown["rating"])


def explain_score(
    findings: list[dict],
    min_confidence: str = "potential",
    include_potential: bool = False,
    cfg: C.Config | dict | None = None,
) -> dict[str, Any]:
    """Return an exact arithmetic breakdown of ``_score()``."""
    return _compute_score_breakdown(
        findings,
        min_confidence=min_confidence,
        include_potential=include_potential,
        cfg=cfg,
    )


def format_explain_score_text(exp: dict[str, Any]) -> str:
    """Format an ``explain_score()`` dict into a human-readable breakdown."""
    lines = [
        f"Score: {exp['score']} ({exp['rating']})",
        f"Base: 100 - total_penalty({exp['total_penalty']:.4f}) -> raw_score={exp['raw_score']}",
    ]
    for sev in ("critical", "high", "medium", "low"):
        info = (exp.get("severities") or {}).get(sev)
        if info:
            lines.append(
                f"  {sev}: count={info['count']} total_weight={info['total_weight']:.4f} "
                f"weight={info['severity_weight']} cap={info['severity_cap']} "
                f"penalty={info['penalty']:.4f}"
            )
    if exp.get("clamp_applied"):
        lines.append(f"Clamp: {exp['clamp_applied']}")
    return "\n".join(lines)


def _honesty_note(potential_count: int, weights: dict[str, float], include_potential: bool = False) -> str:
    if include_potential:
        return (
            "Risk score unweighted (--include-potential active; potential leads weighted 1.0 "
            "and eligible for --fail-on unless an explicit stricter --fail-on-confidence is selected)."
        )
    return (
        f"Risk score weights evidence (confirmed {_format_weight(weights['confirmed'])} / "
        f"likely {_format_weight(weights['likely'])} / potential {_format_weight(weights['potential'])}); "
        f"{potential_count} potential lead(s) are itemised in Appendix B and cannot fail the --fail-on "
        "severity gate unless --fail-on-confidence potential is selected (a new lead can still trip "
        "--fail-on-regression)."
    )


#: Frozen mapping from static finding context to CVSS v3.1 base metrics.
#: Derived CVSS scores are heuristic estimates from static context, not
#: authoritative CVSS assessments — users must not treat them as such.
CVSS_METRIC_MAP: MappingProxyType[str, Any] = MappingProxyType({
    "version": "3.1",
    "ac": "L",
    "pr": "N",
    "scope": "U",
    "remote_families": frozenset({"network", "webview", "ipc", "deeplink", "remote"}),
    "local_families": frozenset({"storage", "platform", "privacy", "crypto", "secrets", "auth", "resilience"}),
    "ui_required_rules": frozenset({
        "IPC-CLIPBOARD-LEAK",
        "PRIV-CLIPBOARD-SENSITIVE",
        "AUTH-BIOMETRIC-NO-CRYPTO",
        "AUTH-BIOMETRIC-CREDENTIAL-FALLBACK",
        "PLAT-DEEPLINK-UNVALIDATED",
        "MANIFEST-EXPORTED-COMPONENTS",
        "MANIFEST-EXPORTED-NO-PERM",
    }),
    "integrity_families": frozenset({"network"}),
    "availability_families": frozenset({"dos", "availability"}),
    "default_av": "N",
    "default_impact_dim": "C",
})

CVSS_HEURISTIC_DISCLAIMER = (
    "Heuristic CVSS v3.1 base-score estimate derived from static finding "
    "context; not an authoritative CVSS assessment."
)


def _cvss_family(finding: dict) -> str:
    """Derive a coarse rule family from rule_id/masvs for heuristic CVSS mapping."""
    rid = str(finding.get("rule_id") or "").upper()
    masvs = str(finding.get("masvs") or "").upper()
    if "DOS" in rid or "AVAIL" in rid:
        return "dos"
    if rid.startswith("NET-") or masvs.startswith("MASVS-NETWORK"):
        return "network"
    if rid.startswith("WEB-") or "WEBVIEW" in rid:
        return "webview"
    if "DEEPLINK" in rid:
        return "deeplink"
    if rid.startswith("IPC-") or "EXPORTED" in rid:
        return "ipc"
    if rid.startswith("STORE-") or (rid.startswith("DYN-") and "STORE" in rid) or masvs.startswith("MASVS-STORAGE-1"):
        return "storage"
    if rid.startswith(("SECRET-", "KT-COMPANION-SECRET")) or masvs.startswith("MASVS-STORAGE-2"):
        return "secrets"
    if rid.startswith("CRYPTO-") or masvs.startswith("MASVS-CRYPTO"):
        return "crypto"
    if rid.startswith(("PRIV-", "LOG-")) or masvs.startswith("MASVS-PRIVACY"):
        return "privacy"
    if rid.startswith("AUTH-") or masvs.startswith("MASVS-AUTH"):
        return "auth"
    if rid.startswith("RES-") or masvs.startswith("MASVS-RESILIENCE"):
        return "resilience"
    if rid.startswith(("PLAT-", "MANIFEST-")) or masvs.startswith("MASVS-PLATFORM"):
        return "platform"
    return "unknown"


def _cvss_impact_level(severity: str, confidence: str) -> str:
    """Map finding severity + confidence to CVSS v3.1 impact metric (H/L/N)."""
    sev = str(severity or "").strip().lower()
    conf = str(confidence or "").strip().lower()
    if sev in ("low", "info"):
        return "N"
    if sev in ("critical", "high") and conf in ("confirmed", "likely"):
        return "H"
    return "L"


def compute_cvss_base(finding: dict) -> dict[str, Any] | None:
    """Compute a deterministic heuristic CVSS v3.1 base-score dict for *finding*.

    Returns ``{"base_score": float, "vector": str, "version": "3.1"}`` or
    ``None`` if vector validation fails.  Scores are heuristic estimates from
    static context, not authoritative CVSS assessments.
    """
    from . import schema as SC

    rid = str(finding.get("rule_id") or "").upper()
    family = _cvss_family(finding)
    if family in CVSS_METRIC_MAP["remote_families"]:
        av = "N"
    elif family in CVSS_METRIC_MAP["local_families"]:
        av = "L"
    else:
        av = CVSS_METRIC_MAP["default_av"]
    ui = "R" if rid in CVSS_METRIC_MAP["ui_required_rules"] else "N"
    level = _cvss_impact_level(
        str(finding.get("severity") or ""),
        str(finding.get("confidence") or ""),
    )
    if family in CVSS_METRIC_MAP["integrity_families"]:
        c_val, i_val, a_val = "N", level, "N"
    elif family in CVSS_METRIC_MAP["availability_families"]:
        c_val, i_val, a_val = "N", "N", level
    else:
        default_dim = CVSS_METRIC_MAP["default_impact_dim"]
        c_val = level if default_dim == "C" else "N"
        i_val = level if default_dim == "I" else "N"
        a_val = level if default_dim == "A" else "N"

    vector = (
        f"CVSS:{CVSS_METRIC_MAP['version']}"
        f"/AV:{av}/AC:{CVSS_METRIC_MAP['ac']}/PR:{CVSS_METRIC_MAP['pr']}"
        f"/UI:{ui}/S:{CVSS_METRIC_MAP['scope']}"
        f"/C:{c_val}/I:{i_val}/A:{a_val}"
    )
    score = SC.cvss_score_from_vector(vector)
    if score is None:
        return None
    return {
        "base_score": score,
        "vector": vector,
        "version": str(CVSS_METRIC_MAP["version"]),
    }
