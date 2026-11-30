"""Continuous assessment: version-to-version finding deltas and trend history.

This module turns repeated runs of the same app into a durable, comparable
trend.  Two cooperating pieces:

- ``record_history`` maintains ``work/<slug>/finding_history.json``: a stable
  finding key -> shape mapping (bucket, rule, last severity/confidence, and a
  ``runs_seen`` counter), so an analyst (or CI) can ask which findings are new,
  fixed, or regressed between app versions without diffing by hand.  Entries are
  never dropped, so history grows with the number of distinct findings the app
  has ever had (a small JSON document by construction) and a finding that
  disappears can still be classified as ``absent``.  Recording is opt-in via
  ``report.history_enabled`` (default ``false`` - this experimental capability is
  never default-on).
- ``regression_findings`` turns a ``report_diff.compare_reports`` result into
  the regression set used by the ``--fail-on-regression`` gate, which CI can
  wire to ``--compare PREVIOUS.json``.

Everything here is deterministic given the same reports: no timestamps enter the
history records, no randomness, no ordering dependence beyond sorted keys.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import common as C

HISTORY_NAME = "finding_history.json"
HISTORY_SCHEMA_VERSION = "1.0"


def history_path(workdir: Path | str, cfg: C.Config | dict | None = None) -> Path:
    """Path of the per-app finding history file."""
    return Path(workdir) / HISTORY_NAME


def is_history_enabled(cfg: C.Config | dict | None = None) -> bool:
    """Opt-in gate for history recording (default off).

    Strict boolean, matching the ``report.history_enabled`` schema entry
    (``KNOWN_CONFIG_SCHEMA`` declares ``(bool,)`` and warns on strings).
    """
    c = C.as_config(cfg)
    rep = c.get("report") if isinstance(c.get("report"), dict) else {}
    val = rep.get("history_enabled", False)
    return isinstance(val, bool) and val


def _collect(doc: Any) -> dict[str, dict[str, Any]]:
    """Index a report document's findings by key with their bucket and shape.

    The key is the same one ``report_diff`` uses for comparison
    (``finding_id`` with a rule/location fallback), so a finding that reaches
    ``--compare`` is also tracked in history - neither view silently drops
    findings the other one sees.
    """
    from .report_diff import _finding_key

    out: dict[str, dict[str, Any]] = {}
    if not isinstance(doc, dict):
        return out
    for bucket, key in (("primary", "findings"), ("leads", "leads"), ("suppressed", "suppressed")):
        items = doc.get(key)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            eff = "suppressed" if item.get("suppressed") else bucket
            fid = _finding_key(item)
            if fid:
                out[fid] = {
                    "bucket": eff,
                    "rule_id": str(item.get("rule_id") or ""),
                    "severity": str(item.get("severity") or "info"),
                    "confidence": str(item.get("confidence") or ""),
                }
    return out


def record_history(workdir: Path | str, doc: Any, *, cfg: C.Config | dict | None = None) -> dict[str, Any]:
    """Merge one report's findings into the durable per-app history.

    Existing entries never disappear: a finding present again refreshes its
    ``last_seen`` bucket/shape; a finding missing from the current report keeps
    its entry so the next comparison can still classify it.  Returns the
    updated history document (also written atomically).
    """
    base = Path(workdir)
    base.mkdir(parents=True, exist_ok=True)
    path = history_path(base, cfg)
    history = C.read_json(path)
    if not isinstance(history, dict):
        history = {"schema_version": HISTORY_SCHEMA_VERSION, "findings": {}}
    entries = history.setdefault("findings", {})
    if not isinstance(entries, dict):
        entries = {}
        history["findings"] = entries

    current = _collect(doc)
    for fid, shape in sorted(current.items()):
        prev = entries.get(fid) if isinstance(entries.get(fid), dict) else None
        if prev is None:
            entries[fid] = {
                "rule_id": shape["rule_id"],
                "bucket": shape["bucket"],
                "severity": shape["severity"],
                "confidence": shape["confidence"],
                "last_severity": shape["severity"],
                "last_confidence": shape["confidence"],
                "runs_seen": 1,
            }
        else:
            prev["bucket"] = shape["bucket"]
            prev["last_severity"] = shape["severity"]
            prev["last_confidence"] = shape["confidence"]
            try:
                prev["runs_seen"] = int(prev.get("runs_seen", 1)) + 1
            except (TypeError, ValueError):
                prev["runs_seen"] = 2
    C.write_json(path, history)
    return history


def trend_summary(workdir: Path | str, doc: Any | None = None,
                  *, cfg: C.Config | dict | None = None) -> dict[str, Any]:
    """Summarise the durable history, optionally against the current report.

    With ``doc`` supplied, the current run's findings are classified as
    ``new`` (in the report, never seen before), ``recurring`` (seen before),
    or ``absent`` (in history, not in the current report) - the
    version-to-version delta set.  Without it, only the history totals are
    reported.
    """
    history = C.read_json(history_path(workdir, cfg))
    entries = history.get("findings") if isinstance(history, dict) else None
    if not isinstance(entries, dict):
        entries = {}
    summary: dict[str, Any] = {
        "schema_version": HISTORY_SCHEMA_VERSION,
        "tracked_findings": len(entries),
        "by_bucket": {"primary": 0, "leads": 0, "suppressed": 0},
    }
    for entry in entries.values():
        if not isinstance(entry, dict):
            continue
        # Clamp to the known buckets so a malformed/foreign entry cannot add
        # keys the renderers do not know.
        bucket = str(entry.get("bucket") or "primary")
        if bucket not in summary["by_bucket"]:
            bucket = "primary"
        summary["by_bucket"][bucket] += 1
    if doc is not None:
        current = _collect(doc)
        new = sorted(fid for fid in current if fid not in entries)
        recurring = sorted(fid for fid in current if fid in entries)
        absent = sorted(fid for fid in entries if fid not in current)
        summary["delta"] = {
            "new": new,
            "recurring": recurring,
            "absent": absent,
            "new_count": len(new),
            "absent_count": len(absent),
        }
    return summary


def regression_findings(diff: dict[str, Any]) -> list[dict[str, Any]]:
    """The regression set of a ``compare_reports`` result (new + worsened)."""
    if not isinstance(diff, dict):
        return []
    out: list[dict[str, Any]] = []
    for key in ("new", "regressed"):
        items = diff.get(key)
        if isinstance(items, list):
            out.extend(item for item in items if isinstance(item, dict))
    return out


def format_trend_text(summary: dict[str, Any]) -> str:
    """Render a deterministic, human-readable trend summary for CI logs."""
    lines = [
        f"Trend: tracked={summary.get('tracked_findings', 0)} "
        f"primary={summary.get('by_bucket', {}).get('primary', 0)} "
        f"leads={summary.get('by_bucket', {}).get('leads', 0)} "
        f"suppressed={summary.get('by_bucket', {}).get('suppressed', 0)}",
    ]
    delta = summary.get("delta")
    if isinstance(delta, dict):
        lines.append(
            f"Delta: new={delta.get('new_count', 0)} "
            f"absent={delta.get('absent_count', 0)} "
            f"recurring={len(delta.get('recurring') or [])}"
        )
        for fid in (delta.get("new") or [])[:20]:
            lines.append(f"  - new: {fid}")
        if len(delta.get("new") or []) > 20:
            lines.append(f"  ... ({len(delta['new']) - 20} more new)")
    return "\n".join(lines)
