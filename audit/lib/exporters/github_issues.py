"""GitHub Issues payload builder.

Emits ``{"issues": [...]}`` with one record per exported defect: a ``title``
capped at GitHub's 256-character limit, a redacted Markdown ``body`` (evidence
summary, impact, remediation, verification guidance, and the MASVS/CWE/CVSS
metadata block) capped at the API's 65536-character limit, and sanitized
``labels`` capped at GitHub's per-issue count and length limits.  Repository
selection and milestone/assignee mapping belong to the operator's import
workflow.  Like every exporter in this package the builder performs no
network I/O.
"""
from __future__ import annotations

from typing import Any

from .base import (
    canonical_rule_id_of,
    markdown_body,
    masvs_controls_of,
    one_line,
    truncate,
)
from .jira import sanitize_label

#: GitHub hard limits, enforced with explicit truncation markers.
GITHUB_TITLE_MAX = 256
GITHUB_BODY_MAX = 65536
GITHUB_LABEL_MAX = 50
GITHUB_LABEL_COUNT_MAX = 20


def build_payload(findings: list[dict], meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build the GitHub Issues import document."""
    issues = [_github_issue(f, dict(meta or {})) for f in findings]
    return {"issues": issues}


def _github_issue(f: dict, meta: dict[str, Any]) -> dict[str, Any]:
    """One GitHub issue record."""
    rule = canonical_rule_id_of(f)
    title = one_line(f.get("title")) or f"SecAudit finding ({rule})"
    return {
        "title": truncate(f"[{rule}] {title}", GITHUB_TITLE_MAX, label="title", one_line=True),
        "body": truncate(markdown_body(f, meta), GITHUB_BODY_MAX, label="body"),
        "labels": _labels(f, meta),
    }


def _labels(f: dict, meta: dict[str, Any]) -> list[str]:
    """Sanitized labels, capped to GitHub's per-issue count and length limits.

    A label longer than the limit is omitted rather than truncated — a cut
    tag is not a tag — and the list keeps the first ``GITHUB_LABEL_COUNT_MAX``
    survivors in their stable order.
    """
    raw = ["secaudit", str(meta.get("platform") or ""), canonical_rule_id_of(f)]
    raw.extend(masvs_controls_of(f))
    out: list[str] = []
    for value in raw:
        label = sanitize_label(value)
        if label and len(label) <= GITHUB_LABEL_MAX and label not in out:
            out.append(label)
    return out[:GITHUB_LABEL_COUNT_MAX]
