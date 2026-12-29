"""Shared helpers and types for per-format report renderers.

Leaf module imported by ``report_render_md``, ``report_render_json``,
``report_render_sarif``, ``report_render_html``, and the ``report_render``
facade so cross-format rendering stays strictly acyclic.
"""
from __future__ import annotations

import base64
import re
from pathlib import Path
from typing import Any, NamedTuple

from . import common as C
from . import schema as SC
from .report_common import _clean_cell, _clean_prose, _is_positive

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


def _heading_slug(text: str, seen: dict[str, int]) -> str:
    """Derive a deterministic, unique lowercase HTML/Markdown anchor slug."""
    base = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "section"
    cnt = seen.get(base, 0) + 1
    seen[base] = cnt
    return base if cnt == 1 else f"{base}-{cnt}"


# --- Opt-in report branding (``report.branding``) -------------------------
#
# Branding is presentation-only and entirely opt-in: every field defaults to
# empty, so the shipped report is neutral (no byline, no footer, no logo) and
# a third party adopting the toolkit ships none of its naming into their
# clients' reports.  The helpers here are the single read surface both the
# Markdown and HTML renderers share.

#: Upper bound on an embedded logo's file size.  The logo lands inline in
#: every rendered HTML/PDF document as a base64 ``data:`` URI, so a path
#: pointed at something huge must be refused, not embedded.
_BRANDING_LOGO_MAX_BYTES = 512 * 1024

#: Accepted logo formats as ``(magic bytes, MIME type)`` pairs.  The format is
#: sniffed from the file's leading bytes — never trusted from the extension —
#: and anything else is refused.
_LOGO_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
)


#: Misconfigured-block warnings already emitted this process, so one render
#: (which reads the block for the byline, the footer, and the logo) reports a
#: shape problem once instead of once per read.
_WARNED_BRANDING_SHAPES: set[str] = set()


def _branding_section(cfg: C.Config | dict | None = None) -> dict:
    """The ``report.branding`` block, or ``{}`` (warned once) when malformed."""
    branding = C.as_config(cfg).get("report.branding") or {}
    if not isinstance(branding, dict):
        if "not-an-object" not in _WARNED_BRANDING_SHAPES:
            _WARNED_BRANDING_SHAPES.add("not-an-object")
            C.warn("report.branding must be an object; rendering unbranded")
        return {}
    return branding


def _branding_fields(cfg: C.Config | dict | None = None) -> dict[str, str]:
    """The non-empty, prose-safe ``report.branding`` presentation fields.

    Values are redacted and newline-flattened so a configured organization
    name or footer can never mint markdown structure in the middle of a
    report, and backticks are swapped so no code span is left open.  An
    unset, blank, or misconfigured field is simply absent from the result —
    a blank-looking value is checked before escaping, because an escaped
    newline would survive as visible text — which every renderer treats as
    "render unbranded".
    """
    branding = _branding_section(cfg)
    out: dict[str, str] = {}
    for key in ("organization_name", "footer_text"):
        raw = branding.get(key)
        if raw is None or not str(raw).strip():
            continue
        val = _prose_code(raw)
        if val:
            out[key] = val
    return out


def _logo_data_uri(cfg: C.Config | dict | None = None) -> str:
    """A ``data:`` URI for the configured logo, or "" when refused.

    ``report.branding.logo_path`` must point at an existing regular file of at
    most :data:`_BRANDING_LOGO_MAX_BYTES` bytes whose content sniffs as PNG or
    JPEG; anything else — missing, unreadable, oversized, or an unrecognised
    magic — is refused with a warning and the report renders unbranded rather
    than failing.  Relative paths resolve against the project root like every
    other configured path.  The base64 body is generated here from the file's
    bytes and deliberately never passed through ``C.redact()``: a secret-shape
    pattern matching inside the encoded body would silently corrupt the image.
    """
    raw = str(_branding_section(cfg).get("logo_path") or "").strip()
    if not raw:
        return ""
    path = C.P(raw)
    try:
        if not path.is_file():
            C.warn(f"branding logo not found, rendering without it: {C.redact(raw)}")
            return ""
        if path.stat().st_size > _BRANDING_LOGO_MAX_BYTES:
            C.warn(
                f"branding logo exceeds the {_BRANDING_LOGO_MAX_BYTES // 1024} KiB cap "
                f"({path.stat().st_size} bytes), rendering without it: {C.redact(raw)}"
            )
            return ""
        data = path.read_bytes()
    except OSError as exc:
        C.warn(f"branding logo unreadable, rendering without it: {C.redact(raw)} ({exc})")
        return ""
    if len(data) > _BRANDING_LOGO_MAX_BYTES:
        # The file grew between the size check and the read (or the platform
        # reports directory sizes oddly): refuse rather than embed oversize.
        C.warn(
            f"branding logo exceeds the {_BRANDING_LOGO_MAX_BYTES // 1024} KiB cap "
            f"({len(data)} bytes), rendering without it: {C.redact(raw)}"
        )
        return ""
    for magic, mime in _LOGO_SIGNATURES:
        if data.startswith(magic):
            encoded = base64.b64encode(data).decode("ascii")
            return f"data:{mime};base64,{encoded}"
    C.warn(f"branding logo must be a PNG or JPEG file, rendering without it: {C.redact(raw)}")
    return ""


# --- Opt-in heuristic CVSS v3.1 overlay -----------------------------------

def cvss_enabled(cfg: C.Config | dict | None = None) -> bool:
    """Return True only when ``report.cvss_enabled`` is strictly ``True``."""
    rep = C.as_config(cfg).get("report", {})
    return isinstance(rep, dict) and rep.get("cvss_enabled", False) is True


def _resolve_finding_cvss(
    f: dict,
    *,
    use_heuristic: bool = False,
) -> tuple[float | None, str | None, bool]:
    """Return ``(score, vector, is_heuristic)`` without mutating *f*."""
    score, vec = SC.resolve_cvss_pair(f.get("cvss"), f.get("cvss_vector"))
    if score is not None:
        return score, vec, False
    if not use_heuristic or not isinstance(f, dict) or _is_positive(f):
        return None, None, False
    from . import report_score as _RS

    h = _RS.compute_cvss_base(f)
    if not isinstance(h, dict):
        return None, None, False
    h_score = h.get("base_score")
    h_vec = h.get("vector")
    if isinstance(h_score, (int, float)) and not isinstance(h_score, bool):
        return float(h_score), (str(h_vec) if h_vec else None), True
    return None, None, False


def _with_heuristic_cvss(f: dict, *, use_heuristic: bool) -> tuple[dict, bool]:
    """Return ``(finding_copy_or_orig, heuristic_applied)`` without mutating *f*."""
    if not use_heuristic or not isinstance(f, dict) or _is_positive(f):
        return f, False
    score, vec, is_h = _resolve_finding_cvss(f, use_heuristic=True)
    if not is_h or score is None:
        return f, False
    out = dict(f)
    out["cvss"] = score
    if vec:
        out["cvss_vector"] = vec
    out["cvss_heuristic"] = True
    return out, True


# --- Opt-in OWASP Mobile Top 10 (M1-M10) overlay --------------------------

def owasp_top10_enabled(cfg: C.Config | dict | None = None) -> bool:
    """Return True only when ``report.owasp_top10_enabled`` is strictly ``True``."""
    rep = C.as_config(cfg).get("report", {})
    return isinstance(rep, dict) and rep.get("owasp_top10_enabled", False) is True


def owasp_top10_summary(findings: list[dict]) -> list[dict[str, Any]]:
    """Aggregate findings across OWASP Mobile Top 10 (M1-M10) categories."""
    from . import masvs_taxonomy as MT

    top10_doc = MT.load_catalog("owasp_mobile_top10.json")
    tax_doc = MT.load_catalog("rule_taxonomy.json")
    rules = tax_doc.get("rules", {}) if isinstance(tax_doc, dict) else {}
    cats = top10_doc.get("categories", []) if isinstance(top10_doc, dict) else []
    counts: dict[str, int] = {}
    for f in findings:
        rid = str(f.get("rule_id") or "")
        entry = rules.get(rid) if isinstance(rules, dict) else None
        cid = str(entry.get("owasp_top10_category") or "") if isinstance(entry, dict) else ""
        if cid:
            counts[cid] = counts.get(cid, 0) + 1
    rows: list[dict[str, Any]] = []
    for cat in cats:
        if not isinstance(cat, dict):
            continue
        cid = str(cat.get("id") or "")
        rows.append({
            "id": cid,
            "title": str(cat.get("title") or ""),
            "count": counts.get(cid, 0),
        })
    return rows


def render_owasp_top10_markdown(
    findings: list[dict],
    cfg: C.Config | dict | None = None,
) -> str:
    """Render an additive OWASP Mobile Top 10 table when enabled in config."""
    if not owasp_top10_enabled(cfg):
        return ""
    rows = owasp_top10_summary(findings)
    if not rows:
        return ""
    lines = [
        "\n### OWASP Mobile Top 10 (2024) Overview\n",
        "| Category | Title | Findings |",
        "|---|---|---|",
    ]
    for row in rows:
        cid = _clean_cell(row["id"]).replace("`", "'")
        title = _clean_cell(row["title"])
        lines.append(f"| `{cid}` | {title} | {row['count']} |")
    return "\n".join(lines) + "\n"


# --- Opt-in compliance framework overlays (PCI-DSS, GDPR, SOC 2) ----------

COMPLIANCE_FRAMEWORKS: tuple[str, ...] = ("pci_dss", "gdpr", "soc2")


def enabled_compliance_frameworks(cfg: C.Config | dict | None = None) -> list[str]:
    """Return validated compliance framework IDs from ``report.compliance_frameworks``."""
    rep = C.as_config(cfg).get("report", {})
    raw = rep.get("compliance_frameworks", []) if isinstance(rep, dict) else []
    if not isinstance(raw, list):
        C.warn(f"report.compliance_frameworks expected list, got {type(raw).__name__}")
        return []
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            C.warn(f"ignoring non-string entry in report.compliance_frameworks: {type(item).__name__}")
            continue
        name = item.strip().lower().replace("-", "_")
        if name not in COMPLIANCE_FRAMEWORKS:
            C.warn(f"ignoring unknown compliance framework: {item!r}")
            continue
        if name not in out:
            out.append(name)
    return out


def compliance_summary(findings: list[dict], framework: str) -> dict[str, Any]:
    """Aggregate Android/shared findings against one compliance framework catalog."""
    from . import masvs_taxonomy as MT

    fw = str(framework or "").strip().lower().replace("-", "_")
    if fw not in COMPLIANCE_FRAMEWORKS:
        raise ValueError(f"unknown compliance framework: {framework!r}")
    fw_doc = MT.load_catalog(f"compliance/{fw}.json")
    tax_doc = MT.load_catalog("rule_taxonomy.json")
    rules = tax_doc.get("rules", {}) if isinstance(tax_doc, dict) else {}
    controls = fw_doc.get("controls", []) if isinstance(fw_doc, dict) else []
    counts: dict[str, int] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        rid = str(f.get("rule_id") or "")
        entry = rules.get(rid) if isinstance(rules, dict) else None
        comp = entry.get("compliance") if isinstance(entry, dict) else None
        cids = comp.get(fw) if isinstance(comp, dict) else None
        if isinstance(cids, list):
            for cid in dict.fromkeys(str(c or "") for c in cids):
                if cid:
                    counts[cid] = counts.get(cid, 0) + 1
    rows = [
        {
            "id": str(ctrl.get("id") or ""),
            "title": str(ctrl.get("title") or ""),
            "count": counts.get(str(ctrl.get("id") or ""), 0),
        }
        for ctrl in controls
        if isinstance(ctrl, dict)
    ]
    return {
        "framework": fw,
        "title": str(fw_doc.get("title") or fw),
        "version": str(fw_doc.get("version") or ""),
        "controls": rows,
    }


def render_compliance_markdown(
    findings: list[dict],
    cfg: C.Config | dict | None = None,
) -> str:
    """Render additive compliance mapping tables for configured frameworks."""
    frameworks = enabled_compliance_frameworks(cfg)
    if not frameworks:
        return ""
    sections: list[str] = []
    for fw in frameworks:
        summary = compliance_summary(findings, fw)
        title = _clean_cell(summary["title"])
        version = _clean_cell(summary["version"])
        header = f"{title} ({version})" if version else title
        lines = [
            f"\n### Compliance Mapping: {header}\n",
            "| Control | Title | Findings |",
            "|---|---|---|",
        ]
        for row in summary["controls"]:
            cid = _clean_cell(row["id"]).replace("`", "'")
            ctitle = _clean_cell(row["title"])
            lines.append(f"| `{cid}` | {ctitle} | {row['count']} |")
        sections.append("\n".join(lines) + "\n")
    return "\n".join(sections)
