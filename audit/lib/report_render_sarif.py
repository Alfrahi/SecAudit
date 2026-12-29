"""SARIF 2.1.0 report renderer and vendored schema validator.

Imported by the ``report_render`` compatibility facade.  ``jsonschema`` is
imported lazily inside ``_sarif_validator`` so non-SARIF consumers of
``lib.report`` do not require it at import time.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable

from . import common as C
from . import remediation_examples as REMEX
from .report_common import _is_positive, _sources
from .report_render_common import _resolve_finding_cvss, cvss_enabled, redact_finding
from .report_score import CVSS_HEURISTIC_DISCLAIMER

_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")

SARIF_SCHEMA = Path(__file__).resolve().parent.parent / "schemas" / "sarif-schema-2.1.0.json"

_SARIF_VALIDATORS: dict[str, Any] = {}


class SarifValidationError(ValueError):
    """A rendered SARIF document violates the vendored 2.1.0 schema."""



def _sarif_validator(
    *,
    schema_path: Path | None = None,
    validators: dict[str, Any] | None = None,
    json_loads: Callable[[str], Any] | None = None,
):
    """Compile (and cache) a validator for the vendored SARIF 2.1.0 schema.

    Mirrors ``sbom._validator_for``: ``validator_for`` picks the draft the
    schema declares (draft-07 here), ``check_schema`` proves the vendored file
    itself is well-formed, and format checking is enabled because SARIF
    constrains URIs to RFC 3986 - a broken URI is a rejected upload even though
    plain structural validation passes.

    ``jsonschema`` is imported here rather than at module level so the
    markdown/json/html renderers - and every other consumer of ``lib.report``
    - do not require a SARIF-only dependency, and so the "schema unavailable"
    path below is reachable instead of dead code.
    """
    import jsonschema

    schema_file = SARIF_SCHEMA if schema_path is None else schema_path
    cache = _SARIF_VALIDATORS if validators is None else validators
    loads = json.loads if json_loads is None else json_loads
    key = str(schema_file)
    validator = cache.get(key)
    if validator is None:
        schema = loads(schema_file.read_text(encoding="utf-8"))
        # Guard the schema file itself: a swapped/rebundled schema that merely
        # parses would silently redefine what "valid SARIF" means here.  Both
        # the file identity ($id) and the version the schema claims in its
        # title are checked - a v2.0.0 document renamed to the 2.1.0 filename
        # is still not SARIF 2.1.0.
        schema_id = str(schema.get("$id") or "")
        schema_title = str(schema.get("title") or "")
        if not schema_id.endswith("sarif-schema-2.1.0.json") \
                or "Version 2.1.0" not in schema_title:
            raise SarifValidationError(
                f"vendored SARIF schema is not 2.1.0 "
                f"($id {schema_id!r}, title {schema_title!r}); "
                "refusing to validate against an unexpected schema"
            )
        validator_cls = jsonschema.validators.validator_for(schema)
        validator_cls.check_schema(schema)
        validator = validator_cls(schema, format_checker=jsonschema.FormatChecker())
        cache[key] = validator
    return validator


def _validate_sarif(
    doc: Any,
    *,
    schema_path: Path | None = None,
    validators: dict[str, Any] | None = None,
    json_loads: Callable[[str], Any] | None = None,
) -> list[str]:
    """Validate a SARIF document against the vendored schema; [] when valid."""
    try:
        # str() the path parts: a mixed int/str path (array index vs object key
        # under one parent) would make a plain list() comparison raise TypeError
        # and turn a validation report into an unhandled stage error.
        validator = _sarif_validator(
            schema_path=schema_path,
            validators=validators,
            json_loads=json_loads,
        )
        errors = sorted(validator.iter_errors(doc),
                        key=lambda e: [str(p) for p in e.path])
    except SarifValidationError:
        raise
    except Exception as exc:
        # A missing/corrupt vendored schema or library is a SecAudit packaging
        # error, not a report defect: report it as such rather than emitting an
        # unvalidated document as though it had passed.
        raise SarifValidationError(f"SARIF schema unavailable: {exc}") from exc
    return [f"{'.'.join(str(p) for p in e.path) or '<root>'}: {e.message}" for e in errors]


def _remex_help_parts(remex: dict[str, Any]) -> tuple[str, str]:
    """Plain-text and Markdown help fragments for one catalog entry.

    Snippets pass through ``C.redact()`` like every report-bound text.  The
    pair maps onto SARIF's ``multiformatMessageString`` (``text`` required,
    ``markdown`` optional), so both stays schema-valid.
    """
    language = str(remex.get("language") or "")
    insecure = C.redact(str(remex.get("insecure") or "")).strip("\n")
    secure = C.redact(str(remex.get("secure") or "")).strip("\n")
    note = str(remex.get("note") or "").strip()
    plain = f"Insecure pattern:\n{insecure}\n\nSecure pattern:\n{secure}"
    markdown = (
        f"**Insecure pattern:**\n\n```{language}\n{insecure}\n```\n\n"
        f"**Secure pattern:**\n\n```{language}\n{secure}\n```"
    )
    if note:
        plain += f"\n\nNote: {note}"
        markdown += f"\n\n_{note}_"
    return plain, markdown


def _sarif_masvs_taxonomy() -> tuple[dict[str, Any], dict[str, int]]:
    """Build the OWASP MASVS v2.1.0 SARIF taxonomy component and control index map."""
    controls: list[dict[str, Any]] = []
    try:
        from . import masvs_taxonomy as MT
        doc = MT.load_catalog("masvs_v2.json")
        for c in doc.get("controls", []):
            if not isinstance(c, dict):
                continue
            cid = str(c.get("id") or "").strip()
            if cid:
                controls.append({
                    "id": cid,
                    "name": cid,
                    "shortDescription": {"text": str(c.get("statement") or cid)},
                })
        if not controls:
            C.warn("sarif: MASVS taxonomy catalog yielded no controls; omitting taxonomy taxa", module="report")
    except (ImportError, FileNotFoundError, OSError, AttributeError, KeyError, ValueError, TypeError) as exc:
        C.warn(f"sarif: unable to load MASVS taxonomy ({exc}); omitting taxonomy taxa", module="report")
        controls = []
    idx_map = {c["id"]: i for i, c in enumerate(controls)}
    taxonomy: dict[str, Any] = {
        "name": "OWASP-MASVS",
        "version": "2.1.0",
        "organization": "OWASP",
        "informationUri": "https://mas.owasp.org/MASVS/",
        "shortDescription": {
            "text": "OWASP Mobile Application Security Verification Standard (MASVS) v2.1.0",
        },
    }
    if controls:
        taxonomy["taxa"] = controls
    return taxonomy, idx_map


def _sarif_rule_metadata(
    f: dict,
    rule_id: str,
    sev: str,
    level: str,
    masvs_idx: dict[str, int],
    *,
    platform: str = "",
    cvss_score: float | None = None,
    cvss_vector: str | None = None,
    cvss_heuristic: bool = False,
) -> dict[str, Any]:
    """Build a SARIF reportingDescriptor with helpUri, tags, and MASVS relationship."""
    title = str(f.get("title", rule_id))
    desc = str(f.get("description") or f.get("impact") or title)
    remediation = str(f.get("remediation") or "")

    tax_raw = f.get("taxonomy")
    tax = tax_raw if isinstance(tax_raw, dict) else {}
    masvs_list = [str(x).strip() for x in (tax.get("masvs") or []) if str(x).strip()]
    if not masvs_list and f.get("masvs"):
        masvs_list = [str(f["masvs"]).strip()]
    maswe_list = [str(x).strip() for x in (tax.get("maswe") or []) if str(x).strip()]
    cwe_list = [str(x).strip() for x in (tax.get("cwe") or []) if str(x).strip()]
    if not cwe_list and f.get("cwe"):
        raw_cwe = str(f["cwe"]).strip()
        if raw_cwe and raw_cwe != "None":
            cwe_list = [raw_cwe]

    primary_masvs = next((m for m in masvs_list if m.startswith("MASVS-")), "")
    help_uri = ""
    if primary_masvs:
        help_uri = f"https://mas.owasp.org/MASVS/controls/{primary_masvs}"
    elif cwe_list and (cwe_m := re.search(r"(\d+)", cwe_list[0])):
        cwe_num = cwe_m.group(1)
        help_uri = f"https://cwe.mitre.org/data/definitions/{cwe_num}.html"
    elif (info_uri := C.package_url()):
        help_uri = f"{info_uri.rstrip('/')}#rules"

    is_ios_rule = (
        str(platform or "").strip().lower() == "ios"
        or str(rule_id).upper().startswith(("IOS-", "DYN-IOS-"))
    )
    tags: list[str] = ["security", "ios" if is_ios_rule else "android"]
    for item in masvs_list + maswe_list + cwe_list:
        if item and item not in tags:
            tags.append(item)

    rule_props: dict[str, Any] = {
        "security-severity": (
            f"{cvss_score:.1f}"
            if cvss_score is not None
            else _SARIF_SECURITY_SEVERITY.get(sev, "2.0")
        ),
        "tags": tags,
    }
    if cvss_score is not None:
        rule_props["cvss"] = cvss_score
    if cvss_vector is not None:
        rule_props["cvss-vector"] = cvss_vector
    if cvss_heuristic and cvss_score is not None:
        rule_props["cvss_heuristic"] = True
    rule_entry: dict[str, Any] = {
        "id": rule_id,
        "name": re.sub(r"[^A-Za-z0-9_]+", "_", title).strip("_") or rule_id,
        "shortDescription": {"text": title},
        "fullDescription": {"text": desc},
        "defaultConfiguration": {"level": level},
        **({"helpUri": help_uri} if help_uri else {}),
        "properties": rule_props,
    }
    # Before/after remediation snippets ride inside the rule's help block:
    # ``text`` keeps the plain remediation guidance (plus a plain-text snippet
    # rendering), and ``markdown`` carries the language-tagged fenced pair the
    # multiformatMessageString schema allows.
    remex = REMEX.examples_for(rule_id)
    if remediation or remex:
        help_text = str(remediation or "")
        help_markdown = str(remediation or "")
        if remex:
            plain, markdown = _remex_help_parts(remex)
            help_text = f"{help_text}\n\n{plain}" if help_text else plain
            help_markdown = f"{help_markdown}\n\n{markdown}" if help_markdown else markdown
        rule_entry["help"] = {"text": help_text}
        if remex:
            rule_entry["help"]["markdown"] = help_markdown
    relationships = []
    for ctrl in masvs_list:
        if ctrl in masvs_idx:
            relationships.append({
                "target": {
                    "id": ctrl,
                    "index": masvs_idx[ctrl],
                    "toolComponent": {"name": "OWASP-MASVS", "index": 0},
                },
                "kinds": ["relevant"],
            })
    if relationships:
        rule_entry["relationships"] = relationships
    return rule_entry


def _sarif_dynamic_discriminator(f: dict, rule_id: str, loc_uri: str) -> str:
    """Return a non-empty discriminator for runtime/dynamic findings, or '' for static file hits."""
    sources = _sources(f)
    is_dynamic = (
        "dynamic" in sources
        or rule_id.upper().startswith("DYN-")
        or loc_uri == "runtime"
    )
    if not is_dynamic:
        return ""
    cls_val = str(f.get("cls") or "").strip()
    method_val = str(f.get("method") or "").strip()
    ev_key = str(f.get("event") or "").strip()
    parts = [p for p in (cls_val, method_val, ev_key) if p]
    if parts:
        return "#".join(parts)
    ent = f.get("entity")
    if isinstance(ent, dict):
        ent_id = str(ent.get("id") or "").strip()
        if ent_id and ent_id != f"{rule_id}@runtime":
            return ent_id
    ev_text = str(f.get("evidence") or "").strip()
    if ev_text:
        return f"ev:{hashlib.sha256(ev_text.encode('utf-8')).hexdigest()}"
    return str(f.get("finding_id") or "runtime")


_SARIF_PRECISION = {
    "confirmed": "very-high",
    "likely": "high",
    "potential": "medium",
}

_SARIF_SECURITY_SEVERITY = {
    "critical": "9.0",
    "high": "7.0",
    "medium": "4.0",
    "low": "2.0",
    "info": "2.0",
}


def _normalize_sarif_uri(file_str: str, f: dict, rule_id: str, ctx_platform: str) -> tuple[str, str]:
    """Normalize non-file / directory locations to valid relative SARIF artifact URIs.

    Returns ``(normalized_uri, logical_location_if_rewritten)``.
    """
    raw = str(file_str or "").strip()
    ent_raw = f.get("entity")
    ent = ent_raw if isinstance(ent_raw, dict) else {}
    ent_type = str(ent.get("type") or "").strip().lower()
    ent_id = str(ent.get("id") or "").strip()
    rid_up = rule_id.upper()
    is_ios = ctx_platform == "ios" or rid_up.startswith(("IOS-", "DYN-IOS-"))

    if raw in ("", "unknown"):
        if rid_up.startswith("MANIFEST-") or ent_type == "manifest":
            return "AndroidManifest.xml", raw or "unknown"
        if ent_type == "file" and ent_id and not ent_id.endswith("/") and ent_id not in ("unknown", "APK signature"):
            return ent_id, raw or "unknown"
        if is_ios:
            return "Info.plist", raw or "unknown"
        return "AndroidManifest.xml", raw or "unknown"

    if raw == "APK signature":
        return "META-INF/MANIFEST.MF", raw

    if raw.endswith("/"):
        if raw == "res/xml/" and (
            rid_up == "MANIFEST-PINNING"
            or "network_security_config" in (str(f.get("verify") or "") + str(f.get("evidence") or ""))
        ):
            return "res/xml/network_security_config.xml", raw
        trimmed = raw.rstrip("/")
        return (trimmed or ("Info.plist" if is_ios else "AndroidManifest.xml")), raw

    return raw, ""


def _sarif_fingerprint_discriminator(f: dict, rule_id: str, loc_uri: str) -> str:
    """Return a non-colliding, line-independent per-finding discriminator for SARIF."""
    fid = str(f.get("finding_id") or "").strip()
    if fid:
        return f"fid:{fid}"

    dyn_disc = _sarif_dynamic_discriminator(f, rule_id, loc_uri)
    if dyn_disc:
        return dyn_disc

    parts: list[str] = []
    ent_raw = f.get("entity")
    ent = ent_raw if isinstance(ent_raw, dict) else {}
    ent_id = str(ent.get("id") or "").strip()
    if ent_id and ent_id not in ("unknown", rule_id):
        parts.append(f"ent:{ent_id}")

    cls_val = str(f.get("cls") or "").strip()
    method_val = str(f.get("method") or "").strip()
    if cls_val or method_val:
        parts.append(f"sym:{cls_val}#{method_val}")
    else:
        rjk_raw = f.get("runtime_join_key")
        rjk = rjk_raw if isinstance(rjk_raw, dict) else {}
        rjk_disc = str(rjk.get("discriminator") or "").strip()
        if rjk_disc and rjk_disc != ent_id:
            parts.append(f"rjk:{rjk_disc}")

    ev_text = str(f.get("evidence") or "").strip()
    if ev_text:
        parts.append(f"ev:{hashlib.sha256(ev_text.encode('utf-8')).hexdigest()[:16]}")

    return "|".join(parts)


_SOURCE_LANGUAGE_EXT = {
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".smali": "smali",
    ".xml": "xml",
    ".json": "json",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".swift": "swift",
    ".m": "objective-c",
    ".mm": "objective-cpp",
    ".c": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cs": "csharp",
    ".plist": "xml",
}


def _infer_source_language(uri: str) -> str:
    sfx = Path(uri.split("#", 1)[0]).suffix.lower()
    return _SOURCE_LANGUAGE_EXT.get(sfx, "")


def render_sarif(
    findings: list[dict],
    context: dict | None = None,
    *,
    cfg: C.Config | dict | None = None,
    validate_fn: Callable[[Any], list[str]] | None = None,
) -> str:
    """Render findings (and any Appendix B leads) into SARIF 2.1.0 JSON format."""
    use_heuristic_cvss = cvss_enabled(cfg)
    any_heuristic_cvss = False
    sev_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    ctx = context or {}
    ctx_platform = str(ctx.get("platform") or "").strip().lower()
    include_potential = bool(ctx.get("include_potential", False))
    masvs_taxonomy, masvs_idx = _sarif_masvs_taxonomy()
    sarif_rules: dict[str, dict] = {}
    sarif_results: list[dict] = []

    combined: list[tuple[dict, bool]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for raw_f in findings:
        if not isinstance(raw_f, dict):
            continue
        k = (
            str(raw_f.get("finding_id") or ""),
            str(raw_f.get("rule_id") or ""),
            str(raw_f.get("location") or ""),
        )
        # Register unconditionally: a hand-built finding without a canonical
        # finding_id must still de-duplicate against a twin sharing its
        # (rule, location) identity instead of being emitted twice.
        seen_keys.add(k)
        is_pot = (
            not include_potential
            and not _is_positive(raw_f)
            and not raw_f.get("suppressed")
            and str(raw_f.get("confidence") or "").lower() == "potential"
        )
        combined.append((raw_f, is_pot))

    for lead_f in (ctx.get("potential_leads") or []):
        if not isinstance(lead_f, dict):
            continue
        k = (
            str(lead_f.get("finding_id") or ""),
            str(lead_f.get("rule_id") or ""),
            str(lead_f.get("location") or ""),
        )
        if k in seen_keys:
            continue
        seen_keys.add(k)
        combined.append((lead_f, True))

    # Accepted-risk suppressions live in §7 of the Markdown report and in the
    # JSON report's ``suppressed`` array; a SARIF-only CI consumer had no way
    # to see that a finding was found and accepted, so a baseline-cleared
    # critical looked *absent*.  Re-append them here (already redacted by the
    # caller) so the renderer's own ``suppressions`` block is populated.
    for sup_f in (ctx.get("suppressed_findings") or []):
        if not isinstance(sup_f, dict):
            continue
        k = (
            str(sup_f.get("finding_id") or ""),
            str(sup_f.get("rule_id") or ""),
            str(sup_f.get("location") or ""),
        )
        if k in seen_keys:
            continue
        seen_keys.add(k)
        combined.append((sup_f, False))

    # Third-party SDK findings and arbitration-refuted findings are part of the
    # JSON report's population (``sdk_findings`` / ``refuted_findings``); a
    # SARIF-only consumer used to see neither, so an app whose only defects are
    # third-party rendered ``results: []`` and a refuted row read as absent
    # rather than arbitrated.  Re-append them here the same way (already
    # redacted by the caller); each result is flagged with an ``origin`` /
    # ``arbitration`` property below so a consumer can filter.  Appending
    # before the worst-finding aggregation keeps every reportingDescriptor's
    # level honest for these buckets too.
    for bucket_key in ("sdk_findings_list", "refuted_findings_list"):
        is_sdk_bucket = bucket_key == "sdk_findings_list"
        for extra_f in (ctx.get(bucket_key) or []):
            if not isinstance(extra_f, dict):
                continue
            k = (
                str(extra_f.get("finding_id") or ""),
                str(extra_f.get("rule_id") or ""),
                str(extra_f.get("location") or ""),
            )
            if k in seen_keys:
                continue
            seen_keys.add(k)
            # Same lead rule the primary list applies: an unverified
            # potential-confidence third-party row is as heuristic as a
            # first-party one, so it renders as review + ``properties.lead``
            # instead of a hard fail (and folds to fail only when
            # ``include_potential`` admits potential findings everywhere).
            # Refuted rows are adjudicated, not heuristic, so they never take
            # the lead flag; their kind is decided by ``is_refuted`` below.
            is_pot = bool(
                is_sdk_bucket
                and not include_potential
                and not _is_positive(extra_f)
                and not extra_f.get("suppressed")
                and str(extra_f.get("confidence") or "").lower() == "potential"
            )
            combined.append((extra_f, is_pot))

    # A rule's ``defaultConfiguration`` level / security-severity must describe
    # the rule's *worst* finding, not whichever instance the renderer happened
    # to visit first: a low-severity example ahead of a critical one made the
    # reportingDescriptor advertise a weaker level than the results below it.
    # Aggregate over *every* combined result - including the leads and
    # suppressions appended above - then emit each descriptor once.
    worst_by_rule: dict[str, tuple[str, str, float | None, str | None, bool]] = {}
    for raw_f, _is_lead in combined:
        rid = str(raw_f.get("rule_id") or "UNKNOWN")
        sev = str(raw_f.get("severity", "info")).lower()
        # Same derivation the result entry below uses, so a descriptor can
        # never claim a weaker level than one of its own results.
        level = "note" if _is_positive(raw_f) else sev_map.get(sev, "note")
        f_cvss, f_vec, f_cvss_h = _resolve_finding_cvss(
            raw_f, use_heuristic=use_heuristic_cvss
        )
        cur = worst_by_rule.get(rid)
        if cur is None:
            worst_by_rule[rid] = (sev, level, f_cvss, f_vec, f_cvss_h)
        else:
            w_sev, w_lvl, w_cvss, w_vec, w_cvss_h = cur
            sev_rank = C.SEV_ORDER.get(sev, 0)
            w_sev_rank = C.SEV_ORDER.get(w_sev, 0)
            if sev_rank > w_sev_rank:
                w_sev, w_lvl, w_cvss, w_vec, w_cvss_h = sev, level, f_cvss, f_vec, f_cvss_h
            elif sev_rank == w_sev_rank:
                if f_cvss is not None and (w_cvss is None or f_cvss > w_cvss):
                    w_cvss, w_vec, w_cvss_h = f_cvss, f_vec, f_cvss_h
                elif (
                    f_cvss is not None
                    and f_cvss == w_cvss
                    and not f_cvss_h
                    and w_cvss_h
                ):
                    w_cvss, w_vec, w_cvss_h = f_cvss, f_vec, False
                elif (
                    f_cvss is not None
                    and f_cvss == w_cvss
                    and f_cvss_h == w_cvss_h
                    and f_vec is not None
                    and (w_vec is None or f_vec < w_vec)
                ):
                    w_vec, w_cvss_h = f_vec, f_cvss_h
            worst_by_rule[rid] = (w_sev, w_lvl, w_cvss, w_vec, w_cvss_h)

    for raw_f, is_lead in combined:
        f = redact_finding(raw_f)
        rule_id = str(f.get("rule_id", "UNKNOWN"))
        title = str(f.get("title", rule_id))
        sev = str(f.get("severity", "info")).lower()
        conf = str(f.get("confidence", "potential")).lower()
        is_pos = _is_positive(f)
        # The refuted-bucket state.  Malformed arbitration shapes degrade to
        # "not refuted" the same way report_score._is_refuted does, so an
        # operator-supplied snapshot can never crash the render.  Only
        # refuted_by_observation is surfaced (below and for the result kind):
        # it is the only arbitration state that moves a finding into its own
        # population — corroborated/conflicting rows stay primary defects.
        arb_raw = f.get("arbitration")
        arb_prop = arb_raw if isinstance(arb_raw, dict) else {}
        arb_state = str(arb_prop.get("state") or "").strip()
        is_refuted = arb_state == "refuted_by_observation"
        level = "note" if is_pos else sev_map.get(sev, "note")

        if rule_id not in sarif_rules:
            worst_sev, worst_level, worst_cvss, worst_vec, worst_cvss_h = worst_by_rule.get(
                rule_id, (sev, level, None, None, False)
            )
            sarif_rules[rule_id] = _sarif_rule_metadata(
                f,
                rule_id,
                worst_sev,
                worst_level,
                masvs_idx,
                platform=ctx_platform,
                cvss_score=worst_cvss,
                cvss_vector=worst_vec,
                cvss_heuristic=worst_cvss_h,
            )

        locations: list[dict[str, Any]] = []
        raw_locs = f.get("locations") or []
        if not raw_locs and f.get("location"):
            raw_locs = [{"file": f.get("location")}]

        for loc in raw_locs:
            loc_snip = ""
            if isinstance(loc, dict):
                file_str = str(loc.get("file", "")).strip()
                line_val = loc.get("line")
                loc_snip = C.redact(str(loc.get("snippet") or "")).strip()
            else:
                file_str = str(loc).strip()
                line_val = None
            if not loc_snip and not locations:
                loc_snip = C.redact(str(f.get("snippet") or "")).strip()

            if ":" in file_str and not line_val and not _URI_SCHEME_RE.match(file_str):
                parts = file_str.rsplit(":", 1)
                if parts[1].isdigit():
                    file_str, line_val = parts[0], int(parts[1])

            norm_uri, logical_loc = _normalize_sarif_uri(file_str, f, rule_id, ctx_platform)
            artifact_loc = {"uri": norm_uri}
            region: dict = {}
            if line_val:
                try:
                    line_int = int(line_val)
                    if line_int > 0:
                        region["startLine"] = line_int
                except (ValueError, TypeError):
                    pass
            if loc_snip and "startLine" in region:
                region["snippet"] = {"text": loc_snip[:300]}

            phys: dict[str, Any] = {"artifactLocation": artifact_loc}
            if region:
                phys["region"] = region
            if logical_loc:
                phys["properties"] = {"logicalLocation": logical_loc}
            locations.append({"physicalLocation": phys})

        if not locations:
            norm_uri, logical_loc = _normalize_sarif_uri("", f, rule_id, ctx_platform)
            phys_fallback: dict[str, Any] = {"artifactLocation": {"uri": norm_uri}}
            if logical_loc:
                phys_fallback["properties"] = {"logicalLocation": logical_loc}
            locations = [{"physicalLocation": phys_fallback}]

        seen_locs: set[tuple[str, Any, Any]] = set()
        unique_locs: list[dict[str, Any]] = []
        for loc in locations:
            phys = loc.get("physicalLocation", {})
            uri = str(phys.get("artifactLocation", {}).get("uri") or "")
            reg = phys.get("region", {})
            key = (uri, reg.get("startLine"), reg.get("endLine"))
            if key not in seen_locs:
                seen_locs.add(key)
                unique_locs.append(loc)
        locations = unique_locs

        first_loc = locations[0]["physicalLocation"]
        loc_uri = first_loc["artifactLocation"]["uri"]
        loc_line = first_loc.get("region", {}).get("startLine", 1)
        disc = _sarif_fingerprint_discriminator(f, rule_id, loc_uri)
        fp_src = f"{rule_id}:{loc_uri}:{disc}" if disc else f"{rule_id}:{loc_uri}"
        line_fp_src = f"{rule_id}:{loc_uri}:{loc_line}:{disc}" if disc else f"{rule_id}:{loc_uri}:{loc_line}"
        fp_hash = hashlib.sha256(fp_src.encode()).hexdigest()
        line_fp_hash = hashlib.sha256(line_fp_src.encode()).hexdigest()

        result_kind = (
            "informational"
            if (is_pos or rule_id in ("MANIFEST-EXPORTED-COMPONENTS", "MANIFEST-FRAMEWORK"))
            else (
                "review"
                # A refuted row is a finding the tool itself concluded is a
                # false positive (dynamic evidence observed the defensive
                # control); like a heuristic lead it must never read as an
                # open fail, so a SARIF-only CI gate does not trip on defects
                # SecAudit refuted — mirroring the JSON contract where
                # refuted findings never score and never gate.
                if (is_lead or is_refuted) and not f.get("suppressed")
                else "fail"
            )
        )
        result_entry: dict[str, Any] = {
            "ruleId": rule_id,
            "kind": result_kind,
            "level": level,
            "message": {
                "text": f"{title}: {f.get('evidence', '')}" if f.get("evidence") else title
            },
            "locations": locations,
            "partialFingerprints": {
                "primaryLocationHash": fp_hash,
                "primaryLocationLineHash": line_fp_hash,
            },
        }
        if len(locations) > 1:
            result_entry["relatedLocations"] = [
                {"id": idx, "physicalLocation": loc["physicalLocation"]}
                for idx, loc in enumerate(locations[1:], 1)
            ]
        explicit_flows = f.get("code_flows") if isinstance(f.get("code_flows"), list) else None
        if explicit_flows:
            flow_locs = []
            for step in explicit_flows:
                if not isinstance(step, dict):
                    continue
                step_uri, step_logical = _normalize_sarif_uri(str(step.get("file") or ""), f, rule_id, ctx_platform)
                step_phys: dict[str, Any] = {
                    "artifactLocation": {"uri": step_uri},
                    **({"region": {"startLine": int(step["line"])}} if str(step.get("line") or "").isdigit() and int(step["line"]) > 0 else {}),
                }
                if step_logical:
                    step_phys["properties"] = {"logicalLocation": step_logical}
                flow_locs.append({"location": {"physicalLocation": step_phys}})
            if flow_locs:
                result_entry["codeFlows"] = [{"threadFlows": [{"locations": flow_locs}]}]
        if f.get("suppressed"):
            supp: dict[str, Any] = {"kind": "external"}
            sup_raw = f.get("suppression")
            sup_obj = sup_raw if isinstance(sup_raw, dict) else {}
            reason = str(
                f.get("suppressed_reason")
                or sup_obj.get("reason")
                or f.get("suppression_reason")
                or f.get("reason")
                or ""
            ).strip()
            if reason:
                supp["justification"] = reason
            result_entry["suppressions"] = [supp]
        elif is_pos:
            result_entry["suppressions"] = [{
                "kind": "inSource",
                "justification": "Positive security control",
            }]
        corr = f.get("correlation") if isinstance(f.get("correlation"), dict) else None
        needs_rev = bool(f.get("needs_review") or (corr and corr.get("needs_review")))
        res_srcs = sorted(_sources(f))
        reach_prop = str(f.get("reachability") or "").strip()
        reach_note_prop = str(f.get("reachability_annotation") or "").strip()
        extra_raw = f.get("extra")
        f_extra_sarif = extra_raw if isinstance(extra_raw, dict) else {}
        pre_reach_prop = str(
            f.get("pre_reachability_severity")
            or f_extra_sarif.get("pre_reachability_severity")
            or ""
        ).strip()
        corrob_prop = f.get("corroboration") if isinstance(f.get("corroboration"), dict) else None
        tb_prop = str(f.get("trust_boundary") or "").strip()
        tb_note_prop = str(f.get("trust_boundary_annotation") or "").strip()
        rt_urls_prop = [C.redact(str(u)) for u in (f.get("runtime_webview_urls") or []) if str(u).strip()][:5]
        rt_bridges_prop = [C.redact(str(b)) for b in (f.get("runtime_webview_bridges") or []) if str(b).strip()][:5]

        res_cvss, res_cvss_vec, res_cvss_h = _resolve_finding_cvss(
            f, use_heuristic=use_heuristic_cvss
        )
        if res_cvss_h and res_cvss is not None:
            any_heuristic_cvss = True
        props: dict[str, Any] = {
            "severity": sev,
            "confidence": conf,
            "security-severity": (
                f"{res_cvss:.1f}"
                if res_cvss is not None
                else _SARIF_SECURITY_SEVERITY.get(sev, "2.0")
            ),
            "precision": _SARIF_PRECISION.get(conf, "medium"),
        }
        if res_cvss is not None:
            props["cvss"] = res_cvss
        if res_cvss_vec is not None:
            props["cvss-vector"] = res_cvss_vec
        if res_cvss_h and res_cvss is not None:
            props["cvss_heuristic"] = True
        # Optional finding-v1.1 semantics metadata, exposed additively so a
        # SARIF consumer can filter defect/indicator/control/coverage rows
        # exactly like the JSON finding fields.  Exploitability appears only
        # when a producer recorded it.
        kind_prop = str(f.get("finding_kind") or "").strip()
        vstate_prop = str(f.get("verification_state") or "").strip()
        expl_prop = str(f.get("exploitability") or "").strip()
        eq_prop = f.get("evidence_quality") if isinstance(f.get("evidence_quality"), dict) else {}
        if kind_prop:
            props["findingKind"] = kind_prop
        if vstate_prop:
            props["verificationState"] = vstate_prop
        if expl_prop:
            props["exploitability"] = expl_prop
        if eq_prop:
            props["evidenceQuality"] = eq_prop
        if is_lead:
            props["lead"] = True
        # Bucket flags for the appended SDK / refuted populations (and for any
        # result carrying the same field), so a SARIF consumer can filter
        # third-party and arbitrated rows exactly like the JSON buckets.
        if str(f.get("origin") or "").strip().lower() == "sdk":
            props["origin"] = "sdk"
        if is_refuted:
            props["arbitration"] = arb_state
        src_lang = _infer_source_language(locations[0]["physicalLocation"]["artifactLocation"]["uri"]) if locations else ""
        if src_lang:
            props["sourceLanguage"] = src_lang
        if res_srcs:
            props["sources"] = res_srcs
        if needs_rev:
            props["needsReview"] = True
        if corr:
            props["correlation"] = corr
        if isinstance(f.get("runtime_join_key"), dict):
            props["runtimeJoinKey"] = f["runtime_join_key"]
        if reach_prop and reach_prop != "unknown":
            props["reachability"] = reach_prop
        if reach_note_prop:
            props["reachabilityAnnotation"] = reach_note_prop
        reach_ev_prop = f.get("reachability_evidence")
        if isinstance(reach_ev_prop, list) and reach_ev_prop and reach_prop and reach_prop != "unknown":
            props["reachabilityEvidence"] = C.redact_data(reach_ev_prop)
        if pre_reach_prop:
            props["preReachabilitySeverity"] = pre_reach_prop
        if corrob_prop:
            props["corroboration"] = C.redact_data(corrob_prop)
        # Managed IL semantic provenance (extractor, assembly, type, method,
        # IL offset, metadata token) travels with the finding so a SARIF
        # consumer can audit exactly which recovered instructions back the claim.
        il_prov = f.get("il_provenance") or f_extra_sarif.get("il_provenance")
        if isinstance(il_prov, dict) and il_prov:
            props["semanticProvenance"] = C.redact_data(il_prov)
        if tb_prop:
            props["trustBoundary"] = tb_prop
        if tb_note_prop:
            props["trustBoundaryAnnotation"] = tb_note_prop
        if rt_urls_prop:
            props["runtimeWebviewUrls"] = rt_urls_prop
        if rt_bridges_prop:
            props["runtimeWebviewBridges"] = rt_bridges_prop
        result_entry["properties"] = props
        sarif_results.append(result_entry)

    info_uri = C.package_url()
    driver: dict[str, Any] = {
        "name": "SecAudit",
        "version": C.package_version(),
        **({"informationUri": info_uri} if info_uri else {}),
        "rules": list(sarif_rules.values()),
    }
    cov_raw = ctx.get("coverage_data")
    cov_data = cov_raw if isinstance(cov_raw, dict) else {}
    stages_raw = cov_data.get("stages")
    stages_map = stages_raw if isinstance(stages_raw, dict) else {}
    # executionSuccessful is the headline completeness flag a CI consumer reads
    # before the stage_coverage properties block.  It flipped to False only
    # for error/timeout, so a run whose stages were ``not_run`` or
    # ``unavailable`` still advertised a complete assessment.  ``partial`` is
    # a stage that ran and produced usable artefacts, so it stays True.
    # Unusable stage artefacts (corrupt/truncated/fully-rejected findings
    # documents) also flip it: a run whose evidence could not be trusted is
    # not a successful execution, even when every stage state says ran.
    health_raw = cov_data.get("artefact_health")
    health = health_raw if isinstance(health_raw, dict) else {}
    exec_ok = not any(
        isinstance(st, dict) and st.get("state") in ("error", "timeout", "unavailable", "not_run")
        for st in stages_map.values()
    ) and bool(health.get("integrity_ok", True))
    run_props: dict[str, Any] = {}
    if ctx.get("pkg"):
        run_props["package"] = ctx["pkg"]
    if ctx.get("sha"):
        run_props["sha256"] = ctx["sha"]
    ident_raw = ctx.get("run_identity")
    run_identity = ident_raw if isinstance(ident_raw, dict) else {}
    if run_identity.get("run_id"):
        run_props["run_id"] = run_identity["run_id"]
    if ctx.get("generated_at") or ctx.get("ts"):
        run_props["generated_at"] = ctx.get("generated_at") or ctx.get("ts")
    run_props["platform"] = ctx_platform or "android"
    if ctx.get("score") is not None:
        run_props["score"] = ctx["score"]
    if ctx.get("rating"):
        run_props["rating"] = ctx["rating"]
    if stages_map:
        run_props["stage_coverage"] = stages_map
    if "potential_leads" in ctx:
        # The full lead population: segregated Appendix-B leads plus any leads
        # --include-potential folded into the primary findings (which empty
        # potential_leads, so len() alone would under-report in that mode).
        run_props["leads_count"] = (
            int(ctx.get("folded_lead_count") or 0) + len(ctx.get("potential_leads") or [])
        )
    if "suppressed_findings" in ctx:
        run_props["suppressed_count"] = len(ctx.get("suppressed_findings") or [])
    if "sdk_findings_list" in ctx:
        run_props["sdk_count"] = len(ctx.get("sdk_findings_list") or [])
    if "refuted_findings_list" in ctx:
        run_props["refuted_count"] = len(ctx.get("refuted_findings_list") or [])
    if ctx.get("honesty_note"):
        run_props["honesty_note"] = ctx["honesty_note"]
    plugins_prop = cov_data.get("plugins") if isinstance(cov_data.get("plugins"), dict) else ctx.get("plugin_status")
    if isinstance(plugins_prop, dict) and plugins_prop:
        run_props["plugin_status"] = plugins_prop
    # Artefact health is only surfaced when there is something to surface: a
    # healthy run stays byte-identical to earlier output.
    if health and not health.get("integrity_ok", True):
        run_props["artefact_health"] = health
    if any_heuristic_cvss:
        run_props["cvss_disclaimer"] = CVSS_HEURISTIC_DISCLAIMER

    run_obj: dict[str, Any] = {
        "tool": {
            "driver": driver,
        },
        "invocations": [{"executionSuccessful": exec_ok}],
        "taxonomies": [masvs_taxonomy],
        "results": sarif_results,
        "properties": C.redact_data(run_props),
    }
    sarif_doc = {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos02/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [run_obj],
    }
    # Validate before returning, exactly like the SBOM stage validates both
    # documents against their vendored schemas before anything is written: a
    # SARIF consumer (CI upload, code-scanning merge protection) rejects the
    # whole file on one violation, and that rejection would look like an
    # "empty" scan rather than a broken report.  The document is the one that
    # gets written - nothing is fixed up, silently or otherwise.
    validator_fn = _validate_sarif if validate_fn is None else validate_fn
    errors = validator_fn(sarif_doc)
    if errors:
        raise SarifValidationError(
            "SARIF report failed schema validation: "
            + "; ".join(errors[:5])
            + (f" (+{len(errors) - 5} more)" if len(errors) > 5 else "")
        )
    return json.dumps(sarif_doc, indent=2)
