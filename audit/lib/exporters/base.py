"""Shared helpers for the offline-first tracker payload exporters.

This module is the package's dependency leaf: the per-tracker builders
(``defectdojo``, ``jira``, ``github_issues``) and the package facade
(``__init__.py``) import from here, so the population guard, truncation
markers, CVSS classification and identity-key helpers never depend on any
single tracker.

The exporters convert normalized SecAudit findings into ready-to-import JSON
payloads and are deliberately offline-first: they only *generate* payload
files — no HTTP client, no credentials, and no outbound traffic — so the
operator uploads them with their own tooling and the toolkit's network
posture stays untouched.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

from .. import common as C
from .. import schema as SC
from ..report_common import _canonical_rule_id, _is_positive
from ..report_score import _is_refuted


def truncate(text: Any, limit: int, *, label: str = "text", one_line: bool = False) -> str:
    """Cap *text* at *limit* characters behind an explicit truncation marker.

    Tracker field limits (summary/title/body caps) are enforced visibly: the
    marker states both the cap and the original length, so a cut field can
    never pass for complete content.  ``one_line`` keeps the marker on the
    same line (titles and summaries must stay single-line); the default
    places it after a blank line so a body marker is never mistaken for
    prose.  A non-positive limit leaves the value unchanged, and a limit too
    small to hold the marker keeps the marker (every call site uses limits
    well above the marker's length, so the marker can never dominate).
    """
    value = str(text or "")
    if limit <= 0 or len(value) <= limit:
        return value
    marker = f"[truncated at {limit} of {len(value)} characters]"
    keep = max(limit - len(marker) - 2, 0)
    body = value[:keep].rstrip()
    if one_line:
        return f"{body} {marker}".strip()
    return f"{body}\n\n{marker}"


def prose(text: Any) -> str:
    """Line-ending-normalized, outer-trimmed text for a payload field."""
    return str(text or "").replace("\r\n", "\n").replace("\r", "\n").strip()


def one_line(text: Any) -> str:
    """Whitespace-collapsed single-line text for titles and summaries."""
    return re.sub(r"\s+", " ", str(text or "")).strip()


def fenced(text: Any) -> str:
    """Wrap text in a Markdown code fence that cannot collide with its content.

    The fence grows one backtick past the longest run already present in the
    text, so evidence that itself contains fenced code still renders as one
    block instead of splitting the surrounding document.
    """
    value = str(text or "")
    fence = "```"
    while fence in value:
        fence += "`"
    return f"{fence}\n{value}\n{fence}"


def resolve_cvss(f: dict) -> tuple[float | None, str | None, str | None]:
    """Reconciled ``(score, v3_vector, v4_vector)`` triple for one finding.

    The pair goes through the schema's reconciliation (an explicit score
    wins; a vector survives only when it parses), then the vector is
    classified by the version it declares so a CVSS v4 vector is never
    written into a v3-typed field downstream.
    """
    score, vector = SC.resolve_cvss_pair(f.get("cvss"), f.get("cvss_vector"))
    text = str(vector or "").strip()
    v3 = text if text.startswith(("CVSS:3.0/", "CVSS:3.1/")) else None
    v4 = text if text.startswith("CVSS:4.0/") else None
    return score, v3, v4


def location_parts(f: dict) -> tuple[str, int | None]:
    """Split a finding's ``file:line`` location into ``(path, line)``.

    Same shape the canonical loader records: the trailing ``:<line>`` suffix
    is the line, everything before it the path; URLs and suffix-less values
    carry no line.
    """
    loc = str(f.get("location") or "").strip()
    if not loc or loc.startswith(("http://", "https://")):
        return loc, None
    m = re.search(r":(\d+)$", loc)
    if not m:
        return loc, None
    return loc[: m.start()], int(m.group(1))


def masvs_controls_of(f: dict) -> list[str]:
    """Every MASVS control the finding maps to, in stable first-seen order."""
    controls = [str(f.get("masvs") or "").strip()]
    extra = f.get("masvs_controls")
    if isinstance(extra, (list, tuple)):
        controls.extend(str(c).strip() for c in extra)
    out: list[str] = []
    for control in controls:
        if control and control not in out:
            out.append(control)
    return out


def severity_label(f: dict) -> str:
    """Display label for a finding's severity (the raw value when unrecognized)."""
    sev = str(f.get("severity") or "info").strip().lower()
    return C.SEV_LABEL.get(sev, sev)


def _entity_of(f: dict) -> dict[str, Any]:
    """The finding's entity record, or an empty dict for a malformed one."""
    entity = f.get("entity")
    return entity if isinstance(entity, dict) else {}


def canonical_rule_id_of(f: dict) -> str:
    """The canonical rule id a dedupe key anchors on (``UNKNOWN`` when absent)."""
    return _canonical_rule_id(str(f.get("rule_id") or "").strip()) or "UNKNOWN"


def finding_id_of(f: dict) -> str:
    """The finding's content-derived identity, re-derived when absent.

    Loader-produced findings always carry ``finding_id`` (a SHA-256 prefix
    over canonical rule, entity and redacted evidence); a raw dict gets the
    same derivation so both paths name one defect identically.
    """
    fid = str(f.get("finding_id") or "").strip()
    if fid:
        return fid
    entity_id = (
        str(_entity_of(f).get("id") or "").strip()
        or str(f.get("location") or "").strip()
    )
    evidence_hash = (
        str(f.get("evidence_sha256") or "").strip()
        or SC.make_evidence_sha256(str(f.get("evidence") or ""))
    )
    return SC.make_finding_id(canonical_rule_id_of(f), entity_id, evidence_hash)


def location_hash(f: dict) -> str:
    """First 16 hex of SHA-256 over the entity identity and primary location."""
    parts = (
        str(_entity_of(f).get("type") or ""),
        str(_entity_of(f).get("id") or ""),
        str(f.get("location") or ""),
    )
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:16]


def dedupe_key(f: dict) -> str:
    """Deterministic re-import idempotence key for one finding.

    Composed of the canonical rule id, the content-derived ``finding_id``
    (itself hashed over the entity identity and redacted evidence) and the
    entity/location hash — the same ingredients every run, so re-exporting an
    unchanged population yields byte-identical keys and a tracker's
    deduplication keys on content instead of on import order.
    """
    return f"secaudit:{canonical_rule_id_of(f)}:{finding_id_of(f)}:{location_hash(f)}"


#: ``verification_state`` values that mark a finding as refuted and therefore
#: not a defect.  The canonical states are ``runtime_refuted`` (runtime
#: evidence showed the allegation does not hold) and ``manually_refuted``
#: (an analyst recorded a refutation); the arbitration spelling
#: ``refuted_by_observation`` is kept because raw loader output can still
#: carry it before ``finding_semantics`` normalises the state.
_REFUTED_VERIFICATION_STATES = frozenset({
    "refuted_by_observation",
    "runtime_refuted",
    "manually_refuted",
})


def defects_only(findings: Any) -> list[dict]:
    """The export population: the report's primary defects, and nothing else.

    Positive controls (defensive patterns), baseline-suppressed findings
    (accepted risk) and findings an evidence arbitration downgraded as
    refuted are dropped here — at the boundary, so no caller can leak
    non-defects into an external tracker.  Refutation is honored in both
    representations the pipeline produces: the arbitration record the
    loader attaches and the derived ``verification_state`` metadata
    (``runtime_refuted`` / ``manually_refuted``, plus the legacy
    ``refuted_by_observation`` spelling) — the comparison is
    case-insensitive so a differently-cased copy cannot slip through.
    Third-party SDK findings are excluded upstream: the report stage feeds
    the §4 primary population.  The result is ordered deterministically
    (worst severity first, then rule id, then finding id) so payload order
    never depends on the caller's input order.
    """
    kept: list[dict] = []
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        if finding.get("suppressed") or _is_positive(finding) or _is_refuted(finding):
            continue
        state = str(finding.get("verification_state") or "").strip().lower()
        if state in _REFUTED_VERIFICATION_STATES:
            continue
        kept.append(finding)
    kept.sort(key=lambda item: (
        -C.SEV_ORDER.get(str(item.get("severity") or "info").strip().lower(), 0),
        canonical_rule_id_of(item),
        finding_id_of(item),
    ))
    return kept


def finding_metadata(f: dict, meta: dict[str, Any]) -> list[tuple[str, str]]:
    """Label/value provenance pairs describing one finding, shared by bodies.

    Every payload describes the same identity, taxonomy, CVSS and target
    provenance the report shows; ``meta`` carries the run-level target facts
    (``package``, ``version``, ``platform``, ``sha256``, ``generated_at``)
    and stays optional — a pair is only emitted when its value is known.
    """
    pairs: list[tuple[str, str]] = [("Rule", canonical_rule_id_of(f))]
    confidence = str(f.get("confidence") or "").strip()
    severity = severity_label(f)
    pairs.append(("Severity", f"{severity} ({confidence} confidence)" if confidence else severity))
    controls = masvs_controls_of(f)
    if controls:
        pairs.append(("MASVS", ", ".join(controls)))
    cwe = str(f.get("cwe") or "").strip()
    if cwe:
        pairs.append(("CWE", cwe))
    score, v3, v4 = resolve_cvss(f)
    if score is not None:
        vector = v3 or v4 or ""
        pairs.append(("CVSS", f"{score:.1f}" + (f" ({vector})" if vector else "")))
    loc = str(f.get("location") or "").strip()
    if loc:
        pairs.append(("Location", loc))
    package = str(meta.get("package") or "").strip()
    if package:
        target = package
        version = str(meta.get("version") or "").strip()
        if version:
            target += f" {version}"
        platform = str(meta.get("platform") or "").strip()
        if platform:
            target += f" ({platform})"
        pairs.append(("Target", target))
    sha = str(meta.get("sha256") or "").strip()
    if sha:
        pairs.append(("Target SHA-256", sha))
    generated = str(meta.get("generated_at") or "").strip()
    if generated:
        pairs.append(("Reported", generated))
    pairs.append(("Dedupe key", dedupe_key(f)))
    return pairs


def markdown_body(f: dict, meta: dict[str, Any]) -> str:
    """The shared Markdown finding body for prose-oriented trackers.

    Sections: summary prose, fenced evidence, impact, remediation,
    verification guidance, and the metadata block.  Empty sections are
    omitted entirely rather than rendered as placeholders.
    """
    sections: list[str] = []
    summary = prose(f.get("description"))
    if summary:
        sections.append(f"## Summary\n\n{summary}")
    evidence = prose(f.get("evidence")) or prose(f.get("snippet"))
    if evidence:
        sections.append(f"## Evidence\n\n{fenced(evidence)}")
    impact = prose(f.get("impact"))
    if impact:
        sections.append(f"## Impact\n\n{impact}")
    remediation = prose(f.get("remediation"))
    if remediation:
        sections.append(f"## Remediation\n\n{remediation}")
    verify = prose(f.get("verify"))
    if verify:
        sections.append(f"## Verification\n\n{verify}")
    metadata = "\n".join(f"- {label}: {value}" for label, value in finding_metadata(f, meta))
    sections.append(f"## Metadata\n\n{metadata}")
    return "\n\n".join(sections)
