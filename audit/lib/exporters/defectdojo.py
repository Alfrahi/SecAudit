"""DefectDojo Generic Findings Import payload builder.

Emits ``{"findings": [...]}`` — the document shape DefectDojo's generic
parser imports — with one record per exported defect.  Field semantics
follow the importer's model: ``severity`` uses DefectDojo's capitalized
enum, ``cwe`` is the numeric CWE identifier, and ``unique_id_from_tool``
carries the content-derived finding id so re-imports deduplicate instead of
duplicating.  ``verified`` is true only for findings the toolchain reported
at ``confirmed`` confidence; everything else is exported as active but
unverified.  CVSS v4 vectors are deliberately kept out of the
``cvssv3``/``cvssv3_score`` fields — the field names would mislabel the
semantics — so such findings carry their score in the description metadata
instead.  The ``mitigation`` field carries the finding's recorded
remediation when one exists (the report loader backfills it for every
meta-bearing rule); for meta-less families the builder composes a
mitigation paragraph from the finding's own description, impact, and
verification prose, and only a finding carrying no prose at all falls
back to the bare placeholder.  Like every exporter in this package the
builder performs no network I/O: the operator uploads the generated
payload with their own tooling.
"""
from __future__ import annotations

import re
from typing import Any

from .base import (
    canonical_rule_id_of,
    finding_id_of,
    finding_metadata,
    fenced,
    location_parts,
    masvs_controls_of,
    one_line,
    prose,
    resolve_cvss,
    truncate,
)

#: Prose caps.  DefectDojo stores descriptions unbounded, so the cap is a
#: defensive bound on pathological evidence blobs, not an importer limit.
DEFECTDOJO_TITLE_MAX = 500
DEFECTDOJO_DESCRIPTION_MAX = 65536

#: DefectDojo's capitalized severity enum.  An unrecognized severity is
#: reported as ``Medium`` with a note in the description — the same
#: never-silently-downgraded posture the proxy-alert adapter applies.
DEFECTDOJO_SEVERITY = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}

_NO_MITIGATION = "No remediation guidance recorded for this rule."
_NO_IMPACT = "See description for the observed weakness."

_CWE_NUMBER_RE = re.compile(r"(\d+)\s*$")


def cwe_number(cwe: Any) -> int | None:
    """The numeric CWE identifier DefectDojo expects, or ``None`` when absent."""
    m = _CWE_NUMBER_RE.search(str(cwe or ""))
    return int(m.group(1)) if m else None


def _tags(f: dict, meta: dict[str, Any]) -> list[str]:
    """Stable tag set: source tool, platform, rule id, and MASVS controls."""
    tags = ["secaudit"]
    platform = str(meta.get("platform") or "").strip()
    if platform:
        tags.append(platform)
    tags.append(canonical_rule_id_of(f))
    tags.extend(masvs_controls_of(f))
    out: list[str] = []
    for tag in tags:
        tag = tag.strip()
        if tag and tag not in out:
            out.append(tag)
    return out


def _description(f: dict, meta: dict[str, Any], unknown_severity: str) -> str:
    """Description prose, fenced evidence, and a compact metadata footer."""
    parts: list[str] = []
    summary = prose(f.get("description")) or prose(f.get("snippet")) or one_line(f.get("title"))
    if summary:
        parts.append(summary)
    evidence = prose(f.get("evidence"))
    if evidence and evidence != summary:
        parts.append(f"Evidence:\n{fenced(evidence)}")
    footer = "; ".join(f"{label}: {value}" for label, value in finding_metadata(f, meta))
    parts.append(f"Metadata: {footer}")
    if unknown_severity:
        parts.append(
            f"Note: severity '{unknown_severity}' was not recognized by the exporter "
            "and is reported as Medium."
        )
    return "\n\n".join(parts)


def _mitigation(f: dict) -> str:
    """Directive remediation, or a paragraph composed from the finding itself.

    Recorded remediation always wins.  When a finding carries none —
    the meta-less plugin-local families whose rule ids deliberately have
    no rule-table entry — the mitigation is composed from the finding's
    own recorded weakness, impact, and verification prose so the tracker
    record carries finding-specific direction instead of the bare
    placeholder.  The composition invents no guidance beyond what the
    finding already states; the placeholder remains only for a finding
    with no usable prose at all.
    """
    remediation = prose(f.get("remediation"))
    if remediation:
        return remediation
    parts: list[str] = []
    summary = prose(f.get("description")) or prose(f.get("snippet")) or one_line(f.get("title"))
    if summary:
        parts.append(f"Remediate the observed weakness: {summary}")
    impact = prose(f.get("impact"))
    if impact and impact != summary:
        parts.append(impact)
    verify = prose(f.get("verify"))
    if verify:
        parts.append(f"Verify the fix: {verify}")
    return "\n\n".join(parts) or _NO_MITIGATION


def _dd_finding(f: dict, meta: dict[str, Any]) -> dict[str, Any]:
    """One DefectDojo Generic Findings Import record."""
    raw_severity = str(f.get("severity") or "info").strip().lower()
    severity = DEFECTDOJO_SEVERITY.get(raw_severity)
    unknown_severity = "" if severity else raw_severity
    if severity is None:
        severity = "Medium"
    score, v3_vector, v4_vector = resolve_cvss(f)
    file_path, line = location_parts(f)
    record: dict[str, Any] = {
        "title": truncate(
            one_line(f.get("title")) or f"SecAudit finding ({canonical_rule_id_of(f)})",
            DEFECTDOJO_TITLE_MAX,
            label="title",
            one_line=True,
        ),
        "severity": severity,
        "description": truncate(
            _description(f, meta, unknown_severity),
            DEFECTDOJO_DESCRIPTION_MAX,
            label="description",
        ),
        "mitigation": truncate(
            _mitigation(f),
            DEFECTDOJO_DESCRIPTION_MAX,
            label="mitigation",
        ),
        "impact": truncate(
            prose(f.get("impact")) or _NO_IMPACT,
            DEFECTDOJO_DESCRIPTION_MAX,
            label="impact",
        ),
        "unique_id_from_tool": finding_id_of(f),
        "active": True,
        "verified": str(f.get("confidence") or "").strip().lower() == "confirmed",
        "tags": _tags(f, meta),
    }
    cwe = cwe_number(f.get("cwe"))
    if cwe is not None:
        record["cwe"] = cwe
    # Only a CVSS v3 vector (or a bare score with no vector at all) may fill
    # the v3-typed fields; a v4 vector would mislabel its semantics, so the
    # score stays in the description metadata for that case.
    if v3_vector is not None:
        record["cvssv3"] = v3_vector
    if score is not None and v4_vector is None:
        record["cvssv3_score"] = round(score, 1)
    if file_path:
        record["file_path"] = file_path
    if line is not None:
        record["line"] = line
    return record


def build_payload(findings: list[dict], meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build the DefectDojo Generic Findings Import document."""
    return {"findings": [_dd_finding(f, dict(meta or {})) for f in findings]}
