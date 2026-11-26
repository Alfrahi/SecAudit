"""Shared constants and low-level helpers for report rendering.

These pure helpers and lookup tables are imported by the baseline, arbitration,
loading, scoring, and rendering modules so every report path agrees on the same
severity weights, confidence vocabulary, and redaction primitives.
"""
from __future__ import annotations

import re

from . import common as C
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

# Marginal penalty and maximum contribution per severity.  The cap/diminishing
# curve prevents a long list of repeated low-value issues (or the same issue
# reported by both static analysis and MobSF) from saturating the score at 0,
# while the weights ensure a single critical/high issue materially lowers it.
SEV_WEIGHT = {"critical": 40.0, "high": 18.0, "medium": 6.0, "low": 2.0, "info": 0.0}
SEV_CAP = {"critical": 80.0, "high": 50.0, "medium": 25.0, "low": 10.0, "info": 0.0}
SCORE_FLOOR = 5
CONF_RANK = {"confirmed": 3, "likely": 2, "potential": 1, "info": 0}
CONF_WEIGHT = {"confirmed": 1.0, "likely": 0.75, "potential": 0.35}

# Evidence-location cap used when rendering file/line lists.  Bound to the
# common helper so a single config change governs every renderer.
_evidence_locations_cap = C.evidence_locations_cap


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
    keeps direct/partial callers (and older result files) working. It infers the
    engine from the rule-id prefix (``dyn-``/``zap-``/``sca-``/``mobsf-``) and
    otherwise assumes static analysis.
    """
    sources = _sources(finding)
    if sources:
        return sources
    rid = str(finding.get("rule_id") or "").lower()
    for prefix, engine in (("dyn-", "dynamic"), ("zap-", "zap"),
                           ("sca-", "sca"), ("mobsf-", "mobsf")):
        if rid.startswith(prefix):
            return {engine}
    return {"static"}


def _is_positive(f: dict) -> bool:
    return bool(f.get("positive")) or f.get("rule_id") in POSITIVE_IDS


def _worst_severity(findings: list[dict]) -> str:
    return max((str(f.get("severity", "info")) for f in findings),
               key=lambda s: C.SEV_ORDER.get(s, 0), default="info")


def _occurrence_count(f: dict) -> int:
    """Return a finding's occurrence count, falling back to locations length or 1."""
    extra = f.get("extra")
    extra_occ = extra.get("occurrences") if isinstance(extra, dict) else None
    for raw in (f.get("occurrences"), extra_occ):
        if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
            return raw
    locs = f.get("locations") or []
    return max(1, len(locs)) if isinstance(locs, list) else 1


def _clean_cell(val: str | None) -> str:
    if val is None:
        return "n/a"
    s = C.redact(str(val).strip())
    s = s.replace("\r", "").replace("\n", " ").replace("|", "\\|").replace("`", "'")
    return s or "n/a"


def _format_weight(val: float) -> str:
    """Format confidence weight, preserving one decimal place for whole numbers (e.g. 1.0)."""
    return f"{val:.1f}" if val.is_integer() else f"{val:g}"
