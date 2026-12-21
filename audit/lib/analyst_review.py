"""Analyst review sidecar: tester verdicts recorded beside, never inside, findings.

``analyst_review.json`` lives in the target's work directory next to the
canonical result JSONs and carries one structured record per reviewed finding:
the content-derived ``finding_id``, a fixed-vocabulary ``verdict``, the
reviewer and date, exploitation context, reproduction steps, and evidence
references.  It is review metadata, not evidence:

- loading it never mutates the finding list, the risk score, the accepted-risk
  baseline, or any gate — the renderers annotate additively;
- a review can never rewrite a finding's evidence, severity, or confidence;
- every text field passes through the shared redaction sink like all other
  report-bound prose, so a pasted token in a reproduction note cannot reach a
  rendered report verbatim.

The loader is deliberately tolerant of hand-authored files: malformed entries
are dropped with a counted warning (never silently), valid entries survive,
and an unreadable or wrong-shaped sidecar degrades to "no reviews" instead of
failing the report.  The document shape is additionally described by the
vendored ``audit/schemas/analyst-review-v1.schema.json`` for external
validators; the structural checks below are the runtime authority.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from . import common as C

REVIEW_FILE = "analyst_review.json"
SIDECAR_SCHEMA_VERSION = "1.0"

# Fixed verdict vocabulary.  A review records the tester's conclusion about a
# finding; it never re-derives severity or confidence from it.
VERDICTS: tuple[str, ...] = (
    "confirmed_exploitable",
    "confirmed",
    "not_exploitable",
    "false_positive",
    "needs_more_info",
)

# Optional workflow state of the review itself (a draft verdict is visible but
# flagged as unfinished).
REVIEW_STATUSES: tuple[str, ...] = ("draft", "final")

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Bounds that keep one careless paste from ballooning a report: generous for
# real review notes, hard enough that a ten-megabyte prose blob cannot enter
# a finding block.
MAX_REVIEWS = 500
MAX_TEXT_CHARS = 20000
MAX_STEPS = 50
MAX_REFERENCES = 50
MAX_LIST_ITEM_CHARS = 2000

_TEXT_FIELDS = ("exploitation_context", "notes")
_LIST_FIELDS = ("reproduction_steps", "evidence_references")


def _clip_text(value: str, problems: list[str], label: str) -> str:
    text = str(value)
    if len(text) > MAX_TEXT_CHARS:
        problems.append(f"{label} clipped from {len(text)} to {MAX_TEXT_CHARS} characters")
        return text[:MAX_TEXT_CHARS] + " … (truncated)"
    return text


def _is_blank(value: Any) -> bool:
    """True for a value that carries no content: absent, empty, or whitespace."""
    if value in (None, ""):
        return True
    return isinstance(value, str) and not value.strip()


def validate_review_entry(item: Any) -> tuple[dict | None, str]:
    """Validate one review entry; return ``(entry, "")`` or ``(None, reason)``.

    A missing or unusable ``finding_id``/``verdict`` drops the whole entry.
    Every other defect — a malformed date, a non-string field, an over-long
    text — is a *field-level* problem: the field is dropped and the problem is
    reported, but the verdict survives.  Unknown keys are reported so a typo
    cannot silently swallow review content, and list items are coerced to
    strings (hand-authored tolerance) while their count and length are capped.
    """
    if not isinstance(item, dict):
        return None, "entry is not an object"
    finding_id = str(item.get("finding_id") or "").strip()
    if not finding_id:
        return None, "entry records no finding_id"
    verdict = str(item.get("verdict") or "").strip().lower()
    if verdict not in VERDICTS:
        return None, f"entry for {finding_id[:24]} has an unknown verdict {item.get('verdict')!r}"

    entry: dict[str, Any] = {"finding_id": finding_id, "verdict": verdict}
    unknown = sorted(k for k in item if k not in {
        "finding_id", "verdict", "status", "reviewer", "date",
        "exploitation_context", "notes", "reproduction_steps",
        "evidence_references",
    })
    field_problems: list[str] = []

    def _problem(msg: str) -> None:
        field_problems.append(f"entry for {finding_id[:24]}: {msg}")

    reviewer = item.get("reviewer")
    if not _is_blank(reviewer):
        if isinstance(reviewer, str):
            entry["reviewer"] = _clip_text(reviewer.strip(), field_problems, "reviewer")
        else:
            _problem("reviewer must be a string; dropping the field")
    date = item.get("date")
    if not _is_blank(date):
        # A malformed date is a field defect, not an invalid review: drop the
        # field so the verdict survives, and surface the drop with the other
        # field-level problems.
        if isinstance(date, str) and _DATE_RE.match(date.strip()):
            entry["date"] = date.strip()
        else:
            _problem(f"malformed date {date!r} (expected YYYY-MM-DD)")
    status = item.get("status")
    if not _is_blank(status):
        status_norm = status.strip().lower() if isinstance(status, str) else status
        if status_norm in REVIEW_STATUSES:
            entry["status"] = status_norm
        else:
            _problem(f"unknown status {status!r}")
    for field in _TEXT_FIELDS:
        raw = item.get(field)
        if _is_blank(raw):
            continue
        if isinstance(raw, str):
            entry[field] = _clip_text(raw, field_problems, field)
        else:
            _problem(f"{field} must be a string; dropping the field")
    for field in _LIST_FIELDS:
        raw = item.get(field)
        if _is_blank(raw):
            continue
        if not isinstance(raw, list):
            _problem(f"{field} must be a list; dropping the field")
            continue
        cap = MAX_STEPS if field == "reproduction_steps" else MAX_REFERENCES
        items = [str(x).strip() for x in raw if str(x or "").strip()]
        if len(items) > cap:
            _problem(f"{field} clipped from {len(items)} to {cap} items")
            items = items[:cap]
        clipped_items = [i for i in items if len(i) > MAX_LIST_ITEM_CHARS]
        if clipped_items:
            _problem(
                f"{field} item(s) clipped to {MAX_LIST_ITEM_CHARS} characters"
                f" ({len(clipped_items)} over the bound)"
            )
        items = [i[:MAX_LIST_ITEM_CHARS] for i in items]
        if items:
            entry[field] = items
    notes: list[str] = []
    if unknown:
        notes.append("unknown key(s): " + ", ".join(unknown))
    notes.extend(field_problems)
    return entry, "; ".join(notes)


def load_analyst_reviews(base: Path | str, *, cfg: C.Config | dict | None = None) -> dict[str, dict]:
    """Load ``<base>/analyst_review.json`` as ``{finding_id: review}``.

    Returns ``{}`` when the sidecar is absent, unreadable, or malformed —
    review metadata must never break a report.  Malformed entries and dropped
    fields are warned with a single aggregated line per problem kind.  The
    returned dicts are redacted through the shared sink so no secret-shaped
    value can survive into a rendered report.
    """
    del cfg  # the sidecar is a work-directory property, like the artefacts it reviews
    base = Path(base)
    path = base / REVIEW_FILE
    if not path.is_file():
        return {}
    doc = C.read_json(path)
    if not isinstance(doc, dict):
        C.warn(f"{REVIEW_FILE}: not a JSON object; ignoring analyst review metadata")
        return {}
    declared = str(doc.get("schema_version") or "").strip()
    if declared and declared != SIDECAR_SCHEMA_VERSION:
        C.warn(f"{REVIEW_FILE}: unsupported schema_version {declared!r}; "
               f"ignoring analyst review metadata (expected {SIDECAR_SCHEMA_VERSION!r})")
        return {}
    raw_reviews = doc.get("reviews")
    if not isinstance(raw_reviews, list):
        C.warn(f"{REVIEW_FILE}: 'reviews' is not a list; ignoring analyst review metadata")
        return {}
    if len(raw_reviews) > MAX_REVIEWS:
        C.warn(f"{REVIEW_FILE}: {len(raw_reviews)} review entries exceed the "
               f"{MAX_REVIEWS}-entry bound; keeping the first {MAX_REVIEWS}")
        raw_reviews = raw_reviews[:MAX_REVIEWS]
    out: dict[str, dict] = {}
    unknown_keys: list[str] = []
    dropped = 0
    duplicates = 0
    for item in raw_reviews:
        entry, note = validate_review_entry(item)
        if entry is None:
            dropped += 1
            if note:
                C.warn(f"{REVIEW_FILE}: {note}; dropping the entry")
            continue
        if note:
            unknown_keys.append(note)
        if entry["finding_id"] in out:
            duplicates += 1
        out[entry["finding_id"]] = entry
    if dropped:
        C.warn(f"{REVIEW_FILE}: dropped {dropped} malformed review entr"
               f"{'y' if dropped == 1 else 'ies'}")
    if duplicates:
        C.warn(f"{REVIEW_FILE}: {duplicates} duplicate finding_id entr"
               f"{'y' if duplicates == 1 else 'ies'}; the last one wins")
    if unknown_keys:
        C.warn(f"{REVIEW_FILE}: " + "; ".join(sorted(set(unknown_keys))))
    return C.redact_data(out) if out else {}
