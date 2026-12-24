"""Offline-first vulnerability-management and issue-tracker payload exporters.

Converts the report's primary defect population into ready-to-import JSON
payloads for external tracking surfaces (DefectDojo Generic Findings Import,
Jira bulk-issue import, GitHub Issues).  The exporters are deliberately
offline-first: payload *generation* only — no HTTP client, no credentials,
and no outbound traffic — so the operator uploads the files with their own
tooling and the toolkit's network posture stays untouched.

Security posture, applied at this boundary regardless of the caller:

- the complete payload document passes through the shared redaction layer
  (:func:`lib.common.redact_data`) immediately before the write — the same
  write-time redaction boundary every rendered report artefact applies — so
  a secret-shaped literal can never reach an external tracker;
- positive controls, baseline-suppressed findings, and findings refuted by
  evidence arbitration are excluded from every payload (defects nowhere,
  issues nowhere);
- deduplication keys are content-derived (canonical rule id, ``finding_id``,
  entity/location hash), so re-exporting an unchanged population yields
  byte-identical keys and re-imports deduplicate instead of duplicating;
- payloads are written atomically (sibling temp file + rename) with sorted
  keys, so a crash mid-write can never leave a truncated import file behind.

Structure: :mod:`base` is the shared leaf (population guard, truncation,
CVSS classification, identity keys, body composition); each tracker owns its
field mapping and field-length caps; this facade owns the dispatch table and
the write boundary.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .. import common as C
from . import base as B
from . import defectdojo, github_issues, jira
from .base import (
    canonical_rule_id_of,
    defects_only,
    dedupe_key,
    finding_id_of,
    finding_metadata,
    fenced,
    location_hash,
    location_parts,
    markdown_body,
    masvs_controls_of,
    one_line,
    prose,
    resolve_cvss,
    severity_label,
    truncate,
)

#: Tracker payload builders keyed by the ``--export-tracker`` value.
BUILDERS: dict[str, Any] = {
    "defectdojo": defectdojo.build_payload,
    "jira": jira.build_payload,
    "github": github_issues.build_payload,
}

#: Tracker names accepted by ``--export-tracker``, in stable order.  The CLI
#: declares the same tuple (without importing this package, keeping the
#: orchestrator's lazy-import discipline); tests pin the two together.
TRACKERS: tuple[str, ...] = ("defectdojo", "jira", "github")


def build_payload(
    tracker: str, findings: list[dict] | None, meta: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Build one tracker's import payload from a finding population.

    ``findings`` goes through the defects-only population guard first, so
    positive controls, baseline-suppressed and refuted findings never reach
    a payload no matter what the caller passed.
    """
    name = str(tracker or "").strip().lower()
    builder = BUILDERS.get(name)
    if builder is None:
        raise ValueError(
            f"unknown tracker export target: '{tracker}' (supported: {', '.join(TRACKERS)})"
        )
    return builder(defects_only(findings), dict(meta or {}))


def payload_path(tracker: str, slug: str, *, cfg: C.Config | dict | None = None) -> Path:
    """Where a target's payload lands: ``reports/<slug>-<tracker>.json``."""
    name = str(tracker or "").strip().lower()
    return C.reports_dir(cfg=cfg) / f"{str(slug or 'target').strip()}-{name}.json"


def export_tracker(
    tracker: str,
    findings: list[dict] | None,
    *,
    slug: str,
    meta: dict[str, Any] | None = None,
    cfg: C.Config | dict | None = None,
) -> Path:
    """Generate and atomically write one tracker payload for one target.

    Returns the written payload path.  Raises ``ValueError`` for an unknown
    tracker and ``OSError`` when the payload cannot be written; callers
    record both instead of letting a failed export read as success.
    """
    doc = build_payload(tracker, findings, meta)
    out = payload_path(tracker, slug, cfg=cfg)
    # Write-time redaction boundary: the whole document is redacted here,
    # after composition and immediately before the atomic write, so every
    # exported string — prose, evidence, metadata — is covered regardless of
    # which builder produced it.
    return C.write_json(out, C.redact_data(doc), sort_keys=True)


__all__ = [
    "B",
    "BUILDERS",
    "TRACKERS",
    "build_payload",
    "canonical_rule_id_of",
    "defectdojo",
    "defects_only",
    "dedupe_key",
    "export_tracker",
    "finding_id_of",
    "finding_metadata",
    "fenced",
    "github_issues",
    "jira",
    "location_hash",
    "location_parts",
    "markdown_body",
    "masvs_controls_of",
    "one_line",
    "payload_path",
    "prose",
    "resolve_cvss",
    "severity_label",
    "truncate",
]
