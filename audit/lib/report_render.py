"""Report format renderers: compatibility facade over per-format modules.

Re-exports the per-format renderers and helpers from ``report_render_common``,
``report_render_md``, ``report_render_json``, ``report_render_sarif``,
``report_render_html``, and ``report_render_pdf`` behind a single stable
surface for ``report.py`` and external callers/tests.  ``render()`` dispatches
the text formats (markdown/json/sarif/html); the opt-in ``pdf`` format returns
bytes and is dispatched by ``report.render_app`` through :func:`render_pdf`.
"""
from __future__ import annotations

import json
from typing import Any

from . import common as C
from . import report_render_html as _html_mod
from . import report_render_sarif as _sarif_mod
from .report_render_common import (
    RenderResult,
    _CODE_SPAN,
    _as_v1,
    _ensure_canonical_v1,
    _prose_code,
    redact_finding,
)
from .report_render_html import (
    _heading_slug,
    _inline_html,
    _markdown_to_html,
)
from .report_render_json import (
    _MARKDOWN_CONTEXT_KEYS,
    _NON_METADATA_CONTEXT_KEYS,
    render_json,
)
from .report_render_md import (
    IOS_TEMPLATE,
    TEMPLATE,
    _DERIVATION_LABELS,
    _ENDPOINT_GAP_LINES_SHOWN,
    _ENDPOINT_ROWS_SHOWN,
    _OPAQUE_NAMES,
    _PINNING_PROSE,
    _PRE_RENDERED_SECTIONS,
    _PROVENANCE_ICONS,
    _SOURCE_DISPLAY_ORDER,
    _TRUST_BEHAVIOR_LABELS,
    _SafeDict,
    _active,
    _analyst_review_lines,
    _appendix_b,
    _block,
    _build_finding_anchors,
    _endpoint_row,
    _engagement_block,
    _format_source,
    _framework_block,
    _framework_limit,
    _framework_of,
    _identity_lines,
    _masvs_table,
    _reachability_section,
    _sbom_section,
    _stale_after_days,
    _static_coverage_limit,
    _table,
    _thirdparty_section,
    _zap_capture_boundary_note,
    _zap_scope_note,
    executive_summary,
    render_analyst_review_section,
    render_compare_summary_markdown,
    render_endpoint_section,
    render_markdown,
)
from .report_render_pdf import (
    PdfBackendUnavailable,
    PdfRenderError,
    find_chromium,
    render_pdf,
)
from .report_render_sarif import (
    SarifValidationError,
    _SARIF_PRECISION,
    _SARIF_SECURITY_SEVERITY,
    _SOURCE_LANGUAGE_EXT,
    _URI_SCHEME_RE,
    _infer_source_language,
    _normalize_sarif_uri,
    _sarif_dynamic_discriminator,
    _sarif_fingerprint_discriminator,
    _sarif_masvs_taxonomy,
    _sarif_rule_metadata,
)

# Patchable facade attributes forwarded to ``report_render_sarif``.
SARIF_SCHEMA = _sarif_mod.SARIF_SCHEMA
_SARIF_VALIDATORS = _sarif_mod._SARIF_VALIDATORS


def _sarif_validator():
    """Compile (and cache) a validator for the vendored SARIF 2.1.0 schema."""
    return _sarif_mod._sarif_validator(
        schema_path=SARIF_SCHEMA,
        validators=_SARIF_VALIDATORS,
        json_loads=json.loads,
    )


def _validate_sarif(doc: Any) -> list[str]:
    """Validate a SARIF document against the vendored schema; [] when valid."""
    return _sarif_mod._validate_sarif(
        doc,
        schema_path=SARIF_SCHEMA,
        validators=_SARIF_VALIDATORS,
        json_loads=json.loads,
    )


def render_sarif(
    findings: list[dict],
    context: dict | None = None,
    *,
    cfg: C.Config | dict | None = None,
) -> str:
    """Render findings (and any Appendix B leads) into SARIF 2.1.0 JSON format."""
    return _sarif_mod.render_sarif(
        findings,
        context=context,
        cfg=cfg,
        validate_fn=_validate_sarif,
    )


def render_html(
    findings: list[dict],
    context: dict | None = None,
    cfg: C.Config | dict | None = None,
) -> str:
    """Render findings into self-contained HTML report format."""
    return _html_mod.render_html(
        findings,
        context=context,
        cfg=cfg,
        markdown_fn=render_markdown,
    )


def render(
    findings: list[dict],
    fmt: str = "markdown",
    context: dict | None = None,
    cfg: C.Config | dict | None = None,
    *,
    compact_json: bool = False,
) -> str:
    """Render findings behind a unified format dispatch.

    Text formats only: the opt-in ``pdf`` format returns PDF bytes and is
    dispatched by ``report.render_app`` through :func:`render_pdf`.
    """
    norm_findings = [_as_v1(f) for f in findings]
    fmt_norm = str(fmt).lower().strip()
    if fmt_norm in ("markdown", "md"):
        return render_markdown(norm_findings, context=context, cfg=cfg)
    elif fmt_norm == "json":
        return render_json(norm_findings, context=context, compact=compact_json, cfg=cfg)
    elif fmt_norm == "sarif":
        return render_sarif(norm_findings, context=context, cfg=cfg)
    elif fmt_norm == "html":
        return render_html(norm_findings, context=context, cfg=cfg)
    raise ValueError(
        f"unsupported report format: '{fmt}' (supported: markdown, json, sarif, html; "
        "pdf is dispatched by the report stage via render_pdf)")


__all__ = [
    "IOS_TEMPLATE",
    "PdfBackendUnavailable",
    "PdfRenderError",
    "RenderResult",
    "SARIF_SCHEMA",
    "SarifValidationError",
    "TEMPLATE",
    "_CODE_SPAN",
    "_DERIVATION_LABELS",
    "_ENDPOINT_GAP_LINES_SHOWN",
    "_ENDPOINT_ROWS_SHOWN",
    "_MARKDOWN_CONTEXT_KEYS",
    "_NON_METADATA_CONTEXT_KEYS",
    "_OPAQUE_NAMES",
    "_PINNING_PROSE",
    "_PRE_RENDERED_SECTIONS",
    "_PROVENANCE_ICONS",
    "_SARIF_PRECISION",
    "_SARIF_SECURITY_SEVERITY",
    "_SARIF_VALIDATORS",
    "_SOURCE_DISPLAY_ORDER",
    "_SOURCE_LANGUAGE_EXT",
    "_SafeDict",
    "_TRUST_BEHAVIOR_LABELS",
    "_URI_SCHEME_RE",
    "_active",
    "_analyst_review_lines",
    "_appendix_b",
    "_as_v1",
    "_block",
    "_build_finding_anchors",
    "_endpoint_row",
    "_engagement_block",
    "_ensure_canonical_v1",
    "_format_source",
    "_framework_block",
    "_framework_limit",
    "_framework_of",
    "_heading_slug",
    "_identity_lines",
    "_inline_html",
    "_infer_source_language",
    "_markdown_to_html",
    "_masvs_table",
    "_normalize_sarif_uri",
    "_prose_code",
    "_reachability_section",
    "_sarif_dynamic_discriminator",
    "_sarif_fingerprint_discriminator",
    "_sarif_masvs_taxonomy",
    "_sarif_rule_metadata",
    "_sarif_validator",
    "_sbom_section",
    "_stale_after_days",
    "_static_coverage_limit",
    "_table",
    "_thirdparty_section",
    "_validate_sarif",
    "_zap_capture_boundary_note",
    "_zap_scope_note",
    "executive_summary",
    "find_chromium",
    "json",
    "redact_finding",
    "render",
    "render_analyst_review_section",
    "render_compare_summary_markdown",
    "render_endpoint_section",
    "render_html",
    "render_json",
    "render_markdown",
    "render_pdf",
    "render_sarif",
]
