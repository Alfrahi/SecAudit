"""Shared helpers and types for per-format report renderers.

Leaf module imported by ``report_render_md``, ``report_render_json``,
``report_render_sarif``, ``report_render_html``, and the ``report_render``
facade so cross-format rendering stays strictly acyclic.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, NamedTuple

from . import common as C
from . import schema as SC
from .report_common import _clean_prose

# Single inline-code delimiter used to wrap cleaned values in report prose.
_CODE_SPAN = "`"

# Markdown structure the remediation-example block uses.  Both the Markdown
# renderer (emitter) and the HTML renderer (parser) share these exact strings:
# a label paragraph followed by one fenced code block pairs up into the
# collapsed before/after block the finding cards render.
_REMEX_INTRO_PREFIX = "**Remediation example ("
_REMEX_INSECURE_LABEL = "Insecure pattern:"
_REMEX_SECURE_LABEL = "Secure pattern:"


class RenderResult(NamedTuple):
    """Result of render_app: (report_path, findings).

    ``findings`` is the loaded list, as the loader produced it: single-pass
    redacted by the canonical adapter once (what ``finding_id`` hashes), so the
    caller (``report.run``) derives the SUMMARY row and the ``--fail-on`` gate
    from the same list the score was computed from.  It is never written out;
    every rendered or persisted artefact redacts independently.

    ``health`` carries the loader's in-process artefact-health document (None
    when constructed without one) so the run-level integrity gate derives its
    verdict from the same evidence the report was built from, independent of
    whether the health document could be persisted to disk.

    ``view_model`` is the immutable per-app population the report was rendered
    from (None when constructed without one): ``report.run`` consumes its
    buckets for the SUMMARY row and gates so the summary numbers are the same
    populations every output format shows, without a second load-and-partition
    pass.  Test doubles that construct a bare RenderResult keep working — the
    run driver falls back to deriving buckets from ``findings``.
    """
    path: Path
    findings: list[dict]
    health: dict | None = None
    view_model: Any = None


def redact_finding(f: dict) -> dict:
    """Return a deep copy of finding with all string values redacted."""
    return C.redact_data(dict(f)) if isinstance(f, dict) else C.redact_data(f)


def _ensure_canonical_v1(f: dict) -> dict:
    if isinstance(f, dict) and f.get("finding_id") and f.get("schema_version"):
        return f
    try:
        return SC.adapt_finding(f).to_v1()
    except SC.SchemaValidationError as exc:
        C.warn(f"report: finding failed canonical normalization: {exc}")
        return f


def _as_v1(f: dict) -> dict:
    """Convert canonical schema v2 dicts to flat v1 dicts for renderers."""
    if isinstance(f, dict) and isinstance(f.get("evidence"), dict):
        try:
            return SC.Finding.from_dict(f).to_v1()
        except SC.SchemaValidationError as exc:
            C.warn(f"report: canonical finding failed conversion: {exc}")
    return f


def _prose_code(val) -> str:
    """Prose-clean *val* for rendering inside a backtick code span.

    ``_clean_prose`` neutralises CR/LF so nothing can mint a new line, but a
    code span's delimiter itself is a backtick: an unbalanced one would leave
    the span open downstream, so it is swapped for an apostrophe the same way
    the ``Files:`` entries and ``_clean_cell`` handle it.
    """
    return _clean_prose(val).replace("`", "'")
