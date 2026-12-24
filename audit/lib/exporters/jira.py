"""Jira bulk-issue payload builder.

Emits ``{"issues": [...]}`` with one record per exported defect: a
``summary`` capped at Jira's 255-character limit, a clean-Markdown
``description`` capped at the API's field limit, a ``priority`` mapped from
the finding's severity and CVSS base score, sanitized ``labels`` (platform,
rule id, MASVS controls), and a deterministic ``dedupe_key`` an import
workflow can key idempotence on.  Project and issue-type selection belong to
the operator's import workflow; the payload carries the tracker-neutral
fields a bulk import maps onto them.  Like every exporter in this package
the builder performs no network I/O.
"""
from __future__ import annotations

import re
from typing import Any

from .base import (
    canonical_rule_id_of,
    dedupe_key,
    markdown_body,
    masvs_controls_of,
    one_line,
    resolve_cvss,
    truncate,
)

#: Jira hard limits, enforced with explicit truncation markers.
JIRA_SUMMARY_MAX = 255
JIRA_DESCRIPTION_MAX = 32767

#: Jira's priority scale by SecAudit severity.  An unrecognized severity maps
#: to ``Medium`` — the never-silently-downgraded posture the proxy-alert
#: adapter applies — and a CVSS base score can escalate, never de-escalate,
#: the severity-derived priority.
JIRA_PRIORITY = {
    "critical": "Highest",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Lowest",
}

_PRIORITY_RANK = {"Lowest": 0, "Low": 1, "Medium": 2, "High": 3, "Highest": 4}

#: The CVSS 3.x/4.0 severity bands, applied to any reconciled base score.
_CVSS_BANDS = ((9.0, "Highest"), (7.0, "High"), (4.0, "Medium"), (0.0, "Low"))

_LABEL_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]")


def priority_name(severity: Any, cvss: float | None) -> str:
    """Map severity/CVSS onto Jira's priority scale, escalating on CVSS."""
    name = JIRA_PRIORITY.get(str(severity or "").strip().lower(), "Medium")
    if cvss is None:
        return name
    band = "Lowest" if cvss <= 0.0 else next(
        label for floor, label in _CVSS_BANDS if cvss >= floor
    )
    return band if _PRIORITY_RANK[band] > _PRIORITY_RANK[name] else name


def sanitize_label(value: Any) -> str:
    """One label a tracker accepts: whitespace collapsed, charset reduced.

    Jira labels cannot contain whitespace; the reduced ``[A-Za-z0-9._-]``
    charset serves both Jira and GitHub, whose labels share the same practical
    constraints.  An empty result means the value carries no usable label.
    """
    text = _LABEL_SAFE_RE.sub("", re.sub(r"\s+", "-", str(value or "").strip()))
    return text.strip("-._")


def build_payload(findings: list[dict], meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build the Jira bulk-issue import document."""
    issues = [_jira_issue(f, dict(meta or {})) for f in findings]
    return {"issues": issues}


def _jira_issue(f: dict, meta: dict[str, Any]) -> dict[str, Any]:
    """One Jira issue record."""
    rule = canonical_rule_id_of(f)
    title = one_line(f.get("title")) or f"SecAudit finding ({rule})"
    score, _v3, _v4 = resolve_cvss(f)
    labels = _labels(f, meta)
    return {
        "summary": truncate(f"[{rule}] {title}", JIRA_SUMMARY_MAX, label="summary", one_line=True),
        "description": truncate(
            markdown_body(f, meta), JIRA_DESCRIPTION_MAX, label="description"
        ),
        "priority": {"name": priority_name(f.get("severity"), score)},
        "labels": labels,
        "dedupe_key": dedupe_key(f),
    }


def _labels(f: dict, meta: dict[str, Any]) -> list[str]:
    """Sanitized, order-stable labels: source tool, platform, rule, MASVS."""
    raw = ["secaudit", str(meta.get("platform") or ""), canonical_rule_id_of(f)]
    raw.extend(masvs_controls_of(f))
    out: list[str] = []
    for value in raw:
        label = sanitize_label(value)
        if label and label not in out:
            out.append(label)
    return out
