"""Report format renderers: per-app Markdown, JSON, SARIF, and HTML.

Provides the per-app format renderers (``render``, ``render_markdown``,
``render_json``, ``render_sarif``, ``render_html``), finding redaction, and
supporting section builders; ``report.py`` drives per-app assembly
(``render_app``) and cross-app ``SUMMARY.md`` / gate evaluation (``run``).
"""
from __future__ import annotations

import hashlib
import html
import json
import re
from pathlib import Path
from typing import Any, NamedTuple

from . import common as C
from . import rules_code as RC
from . import schema as SC
from .report_common import (
    _canonical_rule_id,
    _clean_cell,
    _clean_prose,
    _evidence_locations_cap,
    _format_weight,
    _is_positive,
    _norm,
    _occurrence_count,
    _sources,
)
from .report_score import _sdk_findings_cap, _thirdparty_weight

_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")

SARIF_SCHEMA = Path(__file__).resolve().parent.parent / "schemas" / "sarif-schema-2.1.0.json"

_SARIF_VALIDATORS: dict[str, Any] = {}


class SarifValidationError(ValueError):
    """A rendered SARIF document violates the vendored 2.1.0 schema."""


def _sarif_validator():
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

    key = str(SARIF_SCHEMA)
    validator = _SARIF_VALIDATORS.get(key)
    if validator is None:
        schema = json.loads(SARIF_SCHEMA.read_text(encoding="utf-8"))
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
        _SARIF_VALIDATORS[key] = validator
    return validator


def _validate_sarif(doc: Any) -> list[str]:
    """Validate a SARIF document against the vendored schema; [] when valid."""
    try:
        # str() the path parts: a mixed int/str path (array index vs object key
        # under one parent) would make a plain list() comparison raise TypeError
        # and turn a validation report into an unhandled stage error.
        errors = sorted(_sarif_validator().iter_errors(doc),
                        key=lambda e: [str(p) for p in e.path])
    except SarifValidationError:
        raise
    except Exception as exc:
        # A missing/corrupt vendored schema or library is a SecAudit packaging
        # error, not a report defect: report it as such rather than emitting an
        # unvalidated document as though it had passed.
        raise SarifValidationError(f"SARIF schema unavailable: {exc}") from exc
    return [f"{'.'.join(str(p) for p in e.path) or '<root>'}: {e.message}" for e in errors]

TEMPLATE = """# Security Assessment Report — {pkg}

**Target:** {pkg} ({version})
**APK:** `{apk}`
**SHA-256:** `{sha}`
{identity_lines}**Assessed:** {ts}
**Method:** OWASP MASVS v2 / MASTG static + dynamic (client-side only)
{framework}{engagement}
_{honesty_note}_

## 1. Summary

| Severity | Count |
|---|---|
{sev_table}

**Risk score: {score}/100** — {rating}
{score_population}{score_explanation}
### 1.1 Stage coverage

{coverage}

_Stages marked **not run** (or stale) were not part of this result; absent
evidence is not evidence of absence._ _Raw items counts entries in each
stage's result file before cross-engine dedupe and §1 partitioning, so it can
legitimately exceed §1's totals; inventory carries metadata only and counts 0._{coverage_notes}{dynamic_coverage}{control_coverage}{rule_summary}

## 2. Coverage by MASVS control

{masvs_table}
{masvs_population_note}
_No failures for a control means no defect was *detected*, not that the
control was exhaustively verified; "positive" rows are controls observed in
the app (for example `CertificatePinner` or encrypted DataStore in use)._

## 3. Positive controls / public configuration

{positives}

## 4. Findings

{findings}
{third_party}
{reachability_summary}{endpoint_section}
## 5. Methodology

1. Inventory: certificate + manifest metadata (`audit inventory`).
2. Static: apktool decode + jadx decompile + MASVS-aligned rule scan.
3. Native: ASCII strings of bundled `lib/<abi>/*.so` for endpoints and secrets.
4. Dependency scan: OWASP dependency-check against bundled libraries.
5. Static cross-check: MobSF rule engine (Docker, REST API).
6. Dynamic: Frida hooks on a local emulator — crypto, storage, network, TLS
   trust, WebView, IPC, logging.
7. Proxy: ZAP in **passive** mode only; no active scanning of third parties.
   Observation scope: {zap_scope}.
8. Binary/SDK triage (optional plugin): APKiD invoked strictly via subprocess
   (`apkid -j`) when installed and enabled (`analyzers.apkid.enabled`);
   GPL-3.0-or-later / Commercial dual-license (rules are not bundled or imported).

## 6. Limitations

- Client-side assessment: server-side behaviour was not attacked or probed.
- Native libraries (`.so`) and non-Java frameworks (Flutter/React Native)
  yield partial coverage.
- Runtime testing was performed with test accounts owned by the operator.
{framework_limit}{third_party_limit}{static_limit}{suppressed}{arbitration_section}{sbom_section}{analyst_review_section}{appendix_b}
"""

IOS_TEMPLATE = """# Security Assessment Report — {pkg}

**Target:** {pkg} ({version})
**IPA:** `{apk}`
**SHA-256:** `{sha}`
{identity_lines}**Assessed:** {ts}
**Method:** OWASP MASVS v2 / MASTG static + dynamic (client-side only)
{framework}{engagement}
_{honesty_note}_

## 1. Summary

| Severity | Count |
|---|---|
{sev_table}

**Risk score: {score}/100** — {rating}
{score_population}{score_explanation}
### 1.1 Stage coverage

{coverage}

_Stages marked **not run** (or stale) were not part of this result; absent
evidence is not evidence of absence._ _Raw items counts entries in each
stage's result file before cross-engine dedupe and §1 partitioning, so it can
legitimately exceed §1's totals; inventory carries metadata only and counts 0._{coverage_notes}{dynamic_coverage}{control_coverage}{rule_summary}

## 2. Coverage by MASVS control

{masvs_table}
{masvs_population_note}
_No failures for a control means no defect was *detected*, not that the
control was exhaustively verified; "positive" rows are controls observed in
the app (for example encrypted Mach-O binary or biometric Keychain ACLs in use)._

## 3. Positive controls / public configuration

{positives}

## 4. Findings

{findings}
{third_party}
{reachability_summary}{endpoint_section}
## 5. Methodology

1. Inventory: Info.plist, provisioning entitlements, and Mach-O binary metadata (`audit inventory --platform ios`).
2. Static: bounded ZIP inspection of `Info.plist`, entitlements, Mach-O headers/load commands, and MASVS-aligned iOS rules.
3. Native: bounded Mach-O binary inspection (PIE, FairPlay `cryptid`, stack canaries, ARC, banned C string/memory imports, plus optional `rizin`/`ipsw`) and cross-platform bundle extraction (`Frameworks/App.framework/App`, Unity `global-metadata.dat`, `*.jsbundle`).
4. Dependency inventory (SBOM): `Frameworks/*.framework/Info.plist`, CocoaPods (`Podfile.lock`/`Manifest.lock`), and Swift Package Manager (`Package.resolved`), plus optional offline OSV/Syft plugins.
5. Static cross-check: MobSF `.ipa` rule engine (Docker, REST API).
6. Dynamic: Frida ObjC/Swift hooks on USB iOS device, Simulator, or Frida-Gadget attach — Keychain, NSURLSession/CFNetwork, SecTrust/SSL, LocalAuthentication, WKWebView/UIWebView, pasteboard/NSLog.
7. Proxy: ZAP in **passive** mode only (or optional read-only mitmproxy capture); no active scanning of third parties.
   Observation scope: {zap_scope}.

## 6. Limitations

- Client-side assessment: server-side behaviour was not attacked or probed.
- Mach-O static inspection covers binary hardening, load commands, and string/symbol imports; full ARM64 decompilation is outside the core static stage.
- Non-native frameworks (Flutter/React Native/Unity) yield partial coverage over extracted bundles/metadata.
- Runtime testing was performed with test accounts owned by the operator.
{framework_limit}{third_party_limit}{static_limit}{suppressed}{arbitration_section}{sbom_section}{analyst_review_section}{appendix_b}
"""

# Frameworks whose application logic is not Java.  They are a coverage
# statement, never a defect, and `info` severity keeps them out of the score.
_OPAQUE_NAMES = {"flutter", "react-native", "cordova", "capacitor", "unity", "xamarin"}


def _engagement_block(cfg: C.Config | dict | None = None) -> str:
    """Engagement metadata for the report header.

    `project.*` in config.json is tracked configuration (names only, never
    credentials), so an empty engagement simply omits the line instead of
    inventing an authorization reference.
    """
    proj = C.as_config(cfg).get("project", {}) or {}
    rows = [("Engagement", proj.get("name")),
            ("Reference", proj.get("engagement")),
            ("Authorization", proj.get("authorization_ref"))]
    lines = [f"**{label}:** {str(value).strip()}"
             for label, value in rows if value and str(value).strip()]
    return ("\n" + "\n".join(lines) + "\n") if lines else ""


_DERIVATION_LABELS = {
    "aab_universal": "AAB analyzed via generated universal APK",
    "aab_base_extract": "AAB analyzed via extracted base module",
    "gadget_repackage": "runtime evidence from a Frida-Gadget repackaged build, not the original signed APK",
}


def _identity_lines(target: dict | None, run: dict | None) -> str:
    """Target/run provenance lines for the report header.

    Rendered only for what the run actually recorded: the run context when an
    identity-aware run produced this report, and the derivation note when the
    evidence does not describe the original signed input directly.
    """
    run_d = run if isinstance(run, dict) else {}
    target_d = target if isinstance(target, dict) else {}
    lines: list[str] = []
    if run_d.get("run_id"):
        lines.append(f"**Run:** `{run_d['run_id']}`")
    if run_d.get("toolkit_version"):
        rev = str(run_d.get("source_revision") or "")
        suffix = f" ({rev[:12]})" if rev else ""
        lines.append(f"**Toolkit:** {run_d['toolkit_version']}{suffix}")
    derivation = str(target_d.get("derivation") or "")
    if derivation and derivation != "original":
        label = _DERIVATION_LABELS.get(derivation, derivation)
        lines.append(f"**Evidence derivation:** {label}")
    return ("\n" + "\n".join(lines) + "\n") if lines else ""


def _zap_capture_boundary_note(capture: dict) -> str:
    """Describe what the proxy capture could (and could not) attribute.

    Derived from the additive ``capture`` block the ZAP artefact records, so
    the methodology states the boundary that was actually observed instead of
    claiming every proxied host belonged to the target app.  Returns "" for an
    artefact without capture metadata (legacy export), leaving the prose
    unchanged.
    """
    if not isinstance(capture, dict):
        return ""
    iso = capture.get("isolation") if isinstance(capture.get("isolation"), dict) else {}
    mode = str(iso.get("mode") or "")
    parts: list[str] = []
    if mode == "unisolated":
        parts.append(
            "the shared ZAP session could not be isolated for this target, so no proxy "
            "alert was attributed to it"
        )
    elif mode == "manual":
        parts.append(
            "proxy alerts were exported from a shared session outside an isolated "
            "per-target capture window"
        )
    elif mode in ("clean_session", "quarantined"):
        cid = str(capture.get("capture_id") or "")[:8]
        pre = iso.get("pre_existing_alerts")
        pre_bit = ""
        if isinstance(pre, int) and pre > 0:
            pre_bit = f", {pre} pre-existing daemon alert(s) quarantined"
        parts.append(
            f"captured in a per-target ZAP session (capture {cid}{pre_bit})"
        )
    if mode in ("clean_session", "quarantined", "manual"):
        parts.append(
            "an alert is attributed to this target only when its host also appears in "
            "this target's own runtime or static evidence"
        )
    attr = capture.get("attribution") if isinstance(capture.get("attribution"), dict) else {}
    counts = capture.get("counts") if isinstance(capture.get("counts"), dict) else {}
    unattr = counts.get("unattributed_alerts")
    if isinstance(unattr, int) and unattr > 0:
        hosts = attr.get("unattributed_hosts")
        host_bit = ""
        if isinstance(hosts, list) and hosts:
            shown = ", ".join(str(h) for h in hosts[:5])
            more = max(0, len(hosts) - 5)
            host_bit = f" (hosts: {shown}" + (f", +{more} more" if more else "") + ")"
        parts.append(
            f"{unattr} proxy alert(s) on hosts not seen in the target's own evidence were "
            f"kept out of the findings as unattributed device/background traffic{host_bit}"
        )
    return "; ".join(parts)


def _zap_scope_note(
    cfg: C.Config | dict | None = None,
    capture: dict | None = None,
) -> str:
    """Describe the passive proxy's declared observation boundary."""
    # Local import keeps report rendering decoupled from the ZAP controller.
    from . import zap as Z
    scope = Z.configured_scope(cfg=cfg)
    if scope == "observed":
        note = ("**observed hosts** — every host contacted by the app under test "
                "on the authorised device/emulator, not a pre-declared target list")
    else:
        # Reserved for a future declared-scope vocabulary; today only "observed"
        # is valid, so configured_scope never returns anything else.
        note = f"**{scope}**"
    boundary = _zap_capture_boundary_note(capture if isinstance(capture, dict) else {})
    # The report templates already close the sentence after the placeholder.
    return f"{note}. Capture boundary: {boundary}" if boundary else note


# Bounded rendering for the endpoint section, mirroring the evidence caps:
# a chatty capture must not be able to inflate the report without limit.
_ENDPOINT_ROWS_SHOWN = 25
_ENDPOINT_GAP_LINES_SHOWN = 10

_TRUST_BEHAVIOR_LABELS: dict[str, str] = {
    "chain_accepted_platform": "platform trust accepted (normal)",
    "chain_accepted_custom": "custom trust manager accepted (chain validity unknown)",
    "chain_rejected_platform": "platform trust rejected",
    "chain_rejected_custom": "custom trust manager rejected",
    "hostname_mismatch_accepted": "hostname mismatch accepted",
    "hostname_verified": "hostname verified",
    "pin_check_active": "pin set validated (accepted)",
    "pin_check_failed": "pin set rejected the chain",
    "app_challenge_rejected": "app rejected the TLS challenge (not pin proof)",
    "verification_disabled": "TLS verification disabled",
    "bypassed_by_unpin": "validation bypassed by unpin mode",
    "webview_ssl_error_proceeded": "WebView proceeded through SSL error",
    "webview_ssl_error_cancelled": "WebView cancelled on SSL error",
    "trust_observed": "trust decision observed",
}

_PINNING_PROSE = {
    "custom_pinning_enforced": (
        "custom certificate pinning **enforced**: the controlled evidence shows a pin "
        "set being evaluated (or a known-valid chain rejected by the app's own trust "
        "logic in the baseline run and accepted once validation was neutralised)"
    ),
    "custom_pinning_failed": (
        "custom certificate pinning **rejected** a presented chain (pin check failed); "
        "the pin set exists and enforced itself during the session"
    ),
    "not_established": (
        "custom pinning **not established**: no controlled trust evidence was recorded. "
        "An unpin-mode acceptance alone, a successful proxy exchange, or a cancelled "
        "challenge is never a pinning conclusion — controlled baseline/unpin pairs or "
        "direct pin validation are required"
    ),
}


def _endpoint_row(rec: dict) -> str:
    method = str(rec.get("method") or "")
    scheme = str(rec.get("scheme") or "")
    host = str(rec.get("host") or "")
    port = rec.get("port")
    host_part = f"{host}:{port}" if port else host
    endpoint = f"{scheme}://{host_part}" if scheme else host_part
    trust = rec.get("trust") if isinstance(rec.get("trust"), dict) else {}
    if not endpoint and not trust.get("behavior"):
        # Neither an endpoint nor a trust decision: nothing renderable.
        return ""
    if not endpoint:
        # A significant trust decision the event could not tie to a host
        # (a pin rejection, a verification disablement): rendered with a
        # placeholder endpoint so the evidence stays visible.
        endpoint = "—"
    behavior = _TRUST_BEHAVIOR_LABELS.get(
        str(trust.get("behavior") or ""), _clean_cell(str(trust.get("behavior") or "")))
    outcome_bits: list[str] = []
    phase = str(rec.get("phase") or "")
    if phase:
        outcome_bits.append(phase)
    outcome = str(rec.get("outcome") or "")
    if outcome:
        outcome_bits.append(outcome)
    if rec.get("status_code") is not None:
        outcome_bits.append(f"HTTP {rec.get('status_code')}")
    if rec.get("transport") == "non_http":
        outcome_bits.append("non-HTTP transport")
    run_mode = str(rec.get("run_mode") or "")
    sources = str(rec.get("source") or "")
    occ = int(rec.get("occurrences") or 1)
    occ_bit = f" ({occ} obs)" if occ > 1 else ""
    template = str(rec.get("path_template") or "")
    return (
        f"| {_clean_cell(method) or '—'} | {_clean_cell(endpoint)}{occ_bit} "
        f"| {_clean_cell(template) or '—'} "
        f"| {_clean_cell(', '.join(outcome_bits)) or '—'} "
        f"| {_clean_cell(behavior) or '—'} | {_clean_cell(run_mode) or '—'} "
        f"| {_clean_cell(sources)} |"
    )


def render_endpoint_section(view: dict | None) -> str:
    """Render the sanitized endpoint-observation section, '' without evidence.

    Additive by contract: no endpoint artefacts (or an evidence-free view)
    render nothing, so reports without runtime/proxy network evidence are
    byte-identical to earlier runs.
    """
    if not isinstance(view, dict) or not view.get("has_evidence"):
        return ""
    rows = [r for r in (view.get("endpoints") or []) if isinstance(r, dict)]
    if not rows:
        return ""
    # Deterministic order: hostname, then template, then method — so the same
    # evidence renders identically across runs.
    rows.sort(key=lambda r: (
        str(r.get("host") or ""), str(r.get("path_template") or ""),
        str(r.get("method") or ""), str(r.get("source") or "")))
    shown = rows[:_ENDPOINT_ROWS_SHOWN]
    more = len(rows) - len(shown)
    lines = [
        "#### Endpoint observations (sanitized)",
        "",
        "Shared view over the runtime hooks and the passive proxy captures. Query,",
        "authorization and cookie **values** and request-body contents are never",
        "recorded; paths are normalized templates and proxy rows remain capture-scoped,",
        "not per-host app attribution.",
        "",
        "| Method | Endpoint | Path template | Outcome | TLS trust behavior | Run | Source |",
        "|---|---|---|---|---|---|---|",
    ]
    lines.extend(r for r in (_endpoint_row(rec) for rec in shown) if r)
    if more > 0:
        lines.append("")
        lines.append(f"_…and {more} further distinct endpoint(s) (capped at {_ENDPOINT_ROWS_SHOWN} rows)._")
    if view.get("truncated"):
        from . import network_evidence as NE
        lines.append("")
        lines.append(
            f"_The merged endpoint list itself was truncated at "
            f"{NE.MAX_ENDPOINTS} records; some observations are not shown._")
    pin = view.get("pinning") if isinstance(view.get("pinning"), dict) else {}
    prose = _PINNING_PROSE.get(str(pin.get("verdict") or "not_established"))
    if prose:
        pin_hosts = pin.get("pin_hosts") or []
        host_bit = ""
        if pin_hosts:
            host_bit = f" (hosts: {', '.join(str(h) for h in pin_hosts[:5])})"
        basis = str(pin.get("basis") or "")
        basis_bit = f" — basis: `{basis}`" if basis else ""
        lines.append("")
        lines.append(f"**Pinning verdict:** {prose}{host_bit}{basis_bit}.")
    gaps = [g for g in (view.get("gaps") or []) if isinstance(g, dict) and g.get("gap")]
    if gaps:
        from . import network_evidence as NE
        lines.append("")
        lines.append("**Coverage gaps:**")
        for g in gaps[:_ENDPOINT_GAP_LINES_SHOWN]:
            reason = _clean_cell(NE.gap_label(str(g.get("gap"))))
            detail = _clean_cell(str(g.get("reason") or ""))
            lines.append(f"- {reason}" + (f" ({detail})" if detail else ""))
        hidden = len(gaps) - _ENDPOINT_GAP_LINES_SHOWN
        if hidden > 0:
            lines.append(f"- …and {hidden} further gap(s)")
    # The template inlines this section directly after the reachability
    # summary, so the leading blank line is the section's own separation —
    # the same pattern the optional coverage sections use.
    return "\n" + "\n".join(lines) + "\n"


def _active(findings: list[dict]) -> list[dict]:
    """Findings that still count: everything not suppressed as an accepted risk."""
    return [f for f in findings if not f.get("suppressed")]


def _stale_after_days(cfg: C.Config | dict | None = None) -> int:
    """Result age after which a stage is reported as stale (config: report)."""
    cfg_report = C.as_config(cfg).get("report") or {}
    try:
        days = int(cfg_report.get("stale_after_days", 30))
    except (TypeError, ValueError):
        return 30
    return days if days > 0 else 30


def _framework_of(inv: dict, slug: str, cfg: C.Config | dict | None = None) -> dict:
    """Detected runtime framework, from inventory.json then static.json.

    `analyse_apk` writes the fingerprint into both files; inventory is read
    first because it survives `clean` even when static.json does not, and the
    apktool tree it was derived from is gone by then.
    """
    framework = inv.get("framework")
    if isinstance(framework, dict) and framework.get("name"):
        return framework
    static = C.read_json(C.work_dir(cfg=cfg) / slug / "static.json") or {}
    fallback = static.get("framework")
    return fallback if isinstance(fallback, dict) else {}


def _framework_block(framework: dict) -> str:
    """Header line naming the detected runtime and the markers behind it."""
    if not framework or not framework.get("name"):
        return ""
    name = str(framework.get("name"))
    if name in ("java", "unknown", "native"):
        # Native is already covered by the native .so rule surface.
        return ""
    line = f"\n**Framework:** {name}"
    if framework.get("language"):
        line += f" (application logic in {framework['language']})"
    markers = ", ".join(framework.get("evidence") or [])
    if markers:
        line += f" — detected via {markers}"
    return line + "\n"


def _framework_limit(framework: dict, *, platform: str = "") -> str:
    """Limitations bullet for runtimes platform-bytecode rules cannot see into."""
    if not framework or framework.get("name") not in _OPAQUE_NAMES:
        return ""
    lang = framework.get("language") or framework["name"]
    if str(platform or "").strip().lower() == "ios":
        return (f"\n- Application logic is {lang} bytecode/bundle; "
                f"static rules covered Info.plist, entitlements, Mach-O headers, and extracted bundle strings only.")
    return (f"\n- Application logic is "
            f"{lang} bytecode; "
            f"code-level rules covered the Android platform layer only.")


def _static_coverage_limit(static_cov: dict | None) -> str:
    """Limitations bullets for static-stage caps, skips, and fallbacks."""
    if not isinstance(static_cov, dict):
        return ""
    notes: list[str] = []
    for raw_note in (static_cov.get("notes") or []):
        text = str(raw_note or "").strip()
        if text and text not in notes:
            notes.append(text)
    if not notes:
        if static_cov.get("fallback") == "smali":
            total_r = static_cov.get("code_rules_total")
            cov_r = static_cov.get("code_rules_smali_covered")
            skip_r = static_cov.get("code_rules_skipped_fallback")
            if total_r is not None and cov_r is not None:
                notes.append(
                    f"jadx produced no Java sources; smali fallback covers {cov_r}/{total_r} "
                    f"code rules ({skip_r} Java-AST/Kotlin rules skipped)"
                )
            else:
                notes.append("jadx produced no Java sources; fell back to smali scan")
        if static_cov.get("decompile") == "partial":
            err_n = static_cov.get("decompile_error_files")
            suffix = f" ({err_n} file(s))" if err_n else ""
            notes.append(f"jadx partial decompilation{suffix}")
        if static_cov.get("decode") == "failed":
            notes.append("apktool decode failed; manifest/resource coverage may be incomplete")
        res = static_cov.get("resource_scan")
        if isinstance(res, dict):
            if res.get("binary_skipped"):
                notes.append(f"resource scan skipped {res['binary_skipped']} binary or NUL-byte file(s)")
            if res.get("file_size_skipped"):
                notes.append(f"resource scan skipped {res['file_size_skipped']} oversized file(s)")
            if res.get("total_cap_reached"):
                notes.append(
                    f"resource scan truncated at {res.get('total_bytes_limit', 'configured')} bytes total cap"
                )
        nat = static_cov.get("native_scan")
        if isinstance(nat, dict) and nat.get("libraries_skipped_cap"):
            notes.append(
                f"native scan skipped {nat['libraries_skipped_cap']} library/libraries exceeding size cap"
            )
        xp = static_cov.get("crossplatform_scan")
        if isinstance(xp, dict):
            ext_b = xp.get("binary_string_bytes_extracted")
            ext_part = f" (extracted={ext_b}B)" if ext_b is not None else ""
            depth_part = ""
            depth = xp.get("extraction_depth")
            if isinstance(depth, dict) and depth.get("max"):
                depth_part = f", depth={depth.get('max')}"
            sem_part = ""
            sem = xp.get("semantic_recovery")
            if isinstance(sem, dict) and sem.get("enabled"):
                states = sem.get("states") or {}
                if states:
                    sem_part = "; il recovery: " + ", ".join(
                        f"{k}={v}" for k, v in sorted(states.items())
                    )
                if sem.get("truncated"):
                    sem_part += " (truncated)"
            elif isinstance(sem, dict) and sem.get("enabled") is False:
                sem_part = "; il recovery: disabled"
            decomp_part = (
                f", xalz_decompressed={xp.get('decompressed_bytes', 0)}B (truncated)"
                if xp.get("decompression_truncated")
                else ""
            )
            notes.append(
                f"cross-platform assets ({xp.get('framework', 'unknown')}): "
                f"{xp.get('artifacts_scanned', 0)}/{xp.get('artifacts_found', 0)} artifact(s), "
                f"text={xp.get('text_scanned_bytes', 0)}B, "
                f"binary_strings={xp.get('binary_strings_scanned_bytes', 0)}B{ext_part}, "
                f"opaque={xp.get('opaque_bytes', 0)}B, "
                f"cap_skipped={xp.get('skipped_cap_bytes', 0)}B"
                f"{decomp_part}{depth_part}{sem_part}"
            )
    if not notes:
        return ""
    return "".join(f"- Static coverage limitation: {C.redact(n)}.\n" for n in notes)


def _masvs_table(findings: list[dict]) -> str:
    """Findings grouped by MASVS control with the worst severity per control.

    Controls whose only findings were suppressed are still listed, marked
    `accepted risk`, so the table mirrors what was tested and decided.

    A finding mapped to several MASVS controls is counted under each of them:
    flattening to a single control under-counted every other control the rule
    covers (``to_v1`` preserves the full list in ``masvs_controls``).
    """
    active_by: dict[str, list[dict]] = {}
    suppressed_by: dict[str, list[dict]] = {}

    def _controls_of(f: dict) -> list[str]:
        raw = [str(f.get("masvs") or "").strip()]
        raw.extend(str(x).strip() for x in (f.get("masvs_controls") or []) if str(x).strip())
        # CLEANED control ids so plugin-supplied values that differ only by
        # whitespace/newline/pipe render (and count) as one row, and a
        # whitespace-only value takes the `unmapped` bucket, not a bare "" cell.
        out: list[str] = []
        for r in raw:
            key = _clean_cell(r or "unmapped")
            if key and key not in out:
                out.append(key)
        return out or ["unmapped"]

    for f in findings:
        for control_key in _controls_of(f):
            if f.get("suppressed"):
                suppressed_by.setdefault(control_key, []).append(f)
            else:
                active_by.setdefault(control_key, []).append(f)
    controls = sorted(set(active_by) | set(suppressed_by))
    if not controls:
        header = "| Control | Findings | Worst severity | Result | Examples |"
        return header + "\n|---|---|---|---|---|\n| unmapped | 0 | — | — | — |"
    rows = ["| Control | Findings | Worst severity | Result | Examples |",
            "|---|---|---|---|---|"]
    for control in controls:
        fs = active_by.get(control, [])
        sups = suppressed_by.get(control, [])
        numsup = len(sups)
        defects = [f for f in fs if not _is_positive(f)]
        positives = [f for f in fs if _is_positive(f)]
        if defects:
            worst = max(
                (str(f.get("severity", "info")) for f in defects),
                key=lambda s: C.SEV_ORDER.get(s, 0),
            )
        elif positives:
            worst = "info"
        elif numsup:
            worst = max(
                (str(f.get("severity", "info")) for f in sups),
                key=lambda s: C.SEV_ORDER.get(s, 0),
            )
        else:
            worst = "info"
        if defects and C.SEV_ORDER.get(worst, 0) > C.SEV_ORDER.get("info"):
            verdict = "fail"
        elif defects:
            verdict = "info"
        elif positives:
            verdict = "positive"
        elif numsup:
            verdict = "accepted risk"
        else:
            verdict = "info"
        examples = "; ".join(sorted({_clean_cell(f.get("title")) for f in defects})[:3]) or "—"
        # _clean_cell also on the control id: plugin-supplied `masvs` values are
        # not trusted data, and a `|` or newline would corrupt the table row.
        # _clean_cell already applied when bucketing (see above).
        rows.append(f"| {control} | {len(defects)} | {C.SEV_LABEL.get(worst, worst)} "
                    f"| {verdict} | {examples} |")
    return "\n".join(rows)


def _appendix_b(
    potential_leads: list[dict],
    weights: dict[str, float],
    include_potential: bool = False,
    cfg: C.Config | dict | None = None,
    *,
    folded_lead_count: int = 0,
) -> str:
    """Render Appendix B listing heuristic potential leads segregated from primary findings.

    ``folded_lead_count`` is the number of leads ``--include-potential`` folded
    into the primary population (the partition empties ``potential_leads`` in
    that mode, so the caller must supply the count): the section must state it
    rather than read as "no leads found".
    """
    pot_w = weights.get("potential", 0.35)
    if include_potential:
        # The branch's own facts: weights are 1.0 and the folded leads sit in
        # the primary population, so they are eligible for `--fail-on` — but
        # an explicit stricter `--fail-on-confidence` still overrides that.
        policy = (
            "Potential findings represent heuristic leads; `--include-potential` weights them 1.0 "
            "(unweighted) in the risk score and counts them in §1 and itemises them in §4; "
            "they are eligible for `--fail-on` unless an explicit stricter "
            "`--fail-on-confidence` is selected."
        )
        listing = (
            "None.\n" if folded_lead_count == 0
            else f"All {folded_lead_count} lead(s) from this app are counted in §1 and itemised in §4 "
            "as potential findings (`--include-potential`).\n"
        )
        return (
            "\n## Appendix B — Analyst triage (unverified leads)\n\n"
            f"**Count:** {folded_lead_count} (all leads included in the primary findings via "
            "`--include-potential`)\n\n"
            f"_{policy}_\n\n"
            f"{listing}"
        )
    policy = (
        f"Potential findings represent heuristic leads that carry reduced weight ({_format_weight(pot_w)}) "
        "in the risk score and cannot fail `--fail-on` unless `--fail-on-confidence potential` "
        "is selected; a new lead can still trip `--fail-on-regression`."
    )
    ordered_leads = sorted(potential_leads, key=C.finding_sort_key)
    count = len(ordered_leads)
    blocks = "\n".join(_block(f, i, cfg=cfg, label_prefix="B") for i, f in enumerate(ordered_leads, 1)) if ordered_leads else "None.\n"
    return (
        f"\n## Appendix B — Analyst triage (unverified leads)\n\n"
        f"**Count:** {count}\n\n"
        f"_{policy}_\n\n"
        f"{blocks}"
    )


def _thirdparty_section(sdk_findings: list[dict], cap: int | None = None,
                        weight: float | None = None,
                        cfg: C.Config | dict | None = None) -> str:
    """Render the Third-Party Dependencies section grouped by package."""
    if not sdk_findings:
        return ""
    if cap is None:
        cap = _sdk_findings_cap(cfg=cfg)
    if weight is None:
        weight = _thirdparty_weight(cfg=cfg)

    by_pkg: dict[str, list[dict]] = {}
    for f in sdk_findings:
        pkg_name = f.get("sdk_package") or "unclassified-sdk"
        by_pkg.setdefault(pkg_name, []).append(f)

    pkg_blocks: list[str] = []
    idx = 1
    for raw_pkg in sorted(by_pkg.keys()):
        p_findings = by_pkg[raw_pkg]
        total = len(p_findings)
        itemised = p_findings[:cap]
        omitted = max(0, total - cap)
        pkg_name = _clean_cell(raw_pkg)

        sev_counts: dict[str, int] = {}
        for f in p_findings:
            s = f.get("severity", "info")
            sev_counts[s] = sev_counts.get(s, 0) + 1
        sev_summary = ", ".join(
            f"{count} {sev}" for sev, count in sorted(
                sev_counts.items(), key=lambda x: -C.SEV_ORDER.get(x[0], 0)
            )
        )

        # Packages are h4 children of the "### 4.1" section and their finding
        # blocks h5, so the whole subsection nests under §4 instead of every
        # heading rendering as a sibling.
        blocks = "\n".join(_block(f, idx + i, cfg=cfg, heading_level=5) for i, f in enumerate(itemised))
        idx += len(itemised)
        cap_note = f"\n_{omitted} findings in {pkg_name} not itemised (cap {cap})._\n" if omitted > 0 else ""
        pkg_blocks.append(
            f"#### {pkg_name} ({total} finding(s) — {sev_summary})\n\n"
            f"{blocks}"
            f"{cap_note}"
        )

    w_str = _format_weight(weight)
    return (
        # An h3 subsection of §4 Findings, where the template places it: a
        # "##"-level heading carrying a subsection number read as a top-level
        # section numbered 4.1.
        "\n### 4.1 Third-Party Dependencies\n\n"
        f"_Third-party SDK findings are weighted at {w_str} in the risk score "
        f"and capped at {cap} findings per package._\n\n"
        + "\n\n".join(pkg_blocks)
        + "\n"
    )


def _table(findings: list[dict]) -> str:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
    lines = []
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {C.SEV_LABEL[sev]} | {counts.get(sev, 0)} |")
    return "\n".join(lines)


_PROVENANCE_ICONS = {
    "static": "📄",
    "dynamic": "⚡",
    "mobsf": "🛡️",
    "sca": "📦",
    "zap": "🌐",
    "apkid": "🧬",
    "semgrep": "🔍",
    "androguard": "🔬",
    "rizin": "⚙️",
    "exodus": "🏷️",
    "syft": "📜",
    "r2frida": "🎛️",
    "mitmproxy": "🛰️",
    "objection": "🧪",
}
_SOURCE_DISPLAY_ORDER = ("static", "dynamic", "mobsf", "sca", "zap", "apkid", "semgrep", "androguard", "rizin", "exodus", "syft", "r2frida", "mitmproxy", "objection")


def _format_source(f: dict) -> str:
    """Render engine provenance with icons for linked cross-engine findings."""
    srcs = _sources(f)
    corr = f.get("correlation") if isinstance(f.get("correlation"), dict) else {}
    is_linked = (len(srcs) > 1) or (corr.get("state") == "linked")
    if not is_linked:
        return _clean_prose(f.get("source") or "static")
    order_idx = {name: i for i, name in enumerate(_SOURCE_DISPLAY_ORDER)}
    ordered = sorted((_clean_prose(s) for s in srcs), key=lambda s: (order_idx.get(s, 99), s))
    badges = " + ".join(f"{_PROVENANCE_ICONS.get(s, '🔹')} {s}" for s in ordered)
    return f"{badges} (source: {'+'.join(ordered)})"


def _analyst_review_lines(review: dict | None) -> str:
    """The additive per-finding review bullets for one analyst review entry.

    The review is analyst-authored metadata layered over the finding; it never
    rewrites severity, confidence, or evidence, so it renders only as extra
    bullets after the finding's own metadata.  Every value is prose-cleaned
    like the other report-bound fields, and the fixed verdict vocabulary
    renders inside a code span so it reads as a recorded state, not prose.
    """
    if not isinstance(review, dict) or not review:
        return ""
    verdict = _prose_code(review.get("verdict"))
    parts = [f"{_CODE_SPAN}{verdict}{_CODE_SPAN}"] if verdict else []
    who = _clean_prose(review.get("reviewer"))
    when = _clean_prose(review.get("date"))
    if who and when:
        parts.append(f"by {who} on {when}")
    elif who:
        parts.append(f"by {who}")
    elif when:
        parts.append(f"on {when}")
    status = _prose_code(review.get("status"))
    if status:
        parts.append(f"status: {_CODE_SPAN}{status}{_CODE_SPAN}")
    lines = [f"- **Analyst Review:** {', '.join(parts)}"] if parts else []
    context = _clean_prose(review.get("exploitation_context"))
    if context:
        lines.append(f"  - **Context:** {context}")
    steps = [str(s) for s in (review.get("reproduction_steps") or []) if str(s or "").strip()]
    if steps:
        lines.append("- **Reproduction:**")
        lines.extend(f"  {i}. {_clean_prose(s)}" for i, s in enumerate(steps[:10], 1))
        if len(steps) > 10:
            lines.append(f"  _({len(steps) - 10} more step(s) in the review sidecar)_")
    refs = [_prose_code(r) for r in (review.get("evidence_references") or []) if str(r or "").strip()]
    if refs:
        shown = ", ".join(f"{_CODE_SPAN}{r}{_CODE_SPAN}" for r in refs[:8])
        lines.append(f"- **Review Evidence:** {shown}"
                     + (f" _(truncated; {len(refs)} total)_" if len(refs) > 8 else ""))
    notes = _clean_prose(review.get("notes"))
    if notes:
        lines.append(f"- **Review Notes:** {notes}")
    return ("\n" + "\n".join(lines)) if lines else ""


def render_analyst_review_section(
    reviews: dict[str, dict] | None,
    rendered_finding_ids: set[str] | None = None,
) -> str:
    """The additive §8 section for reviews not attached to a §4 finding block.

    Only the report's primary finding blocks carry per-finding review bullets;
    every other recorded verdict would silently vanish — one whose id names a
    suppressed, third-party, arbitrated, or Appendix-B finding, or one whose
    id matches nothing at all (a fixed or re-derived finding, or a typo).
    Those are listed here so the tester's on-record verdicts stay auditable.
    """
    reviews = reviews or {}
    rendered = rendered_finding_ids if isinstance(rendered_finding_ids, set) else set()
    unmatched = [(fid, rev) for fid, rev in reviews.items() if fid not in rendered]
    if not unmatched:
        return ""
    lines = ["\n## 8. Analyst review (verdicts not attached to a §4 finding)\n",
             "These review verdicts are not shown inside a finding block above: "
             "the id names a finding that is suppressed, third-party, "
             "arbitration-downgraded, a positive control, or an Appendix-B lead — "
             "or matches no finding in this report (the finding was fixed, "
             "re-derived under a new id, or the id was mistyped). They are listed "
             "so every recorded verdict stays auditable:\n"]
    for fid, rev in unmatched:
        verdict = _prose_code(rev.get("verdict")) or "unknown"
        who = _clean_prose(rev.get("reviewer"))
        when = _clean_prose(rev.get("date"))
        meta = " ".join(x for x in (f"by {who}" if who else "", f"on {when}" if when else "") if x)
        lines.append(f"- `{_prose_code(fid)}` — {_CODE_SPAN}{verdict}{_CODE_SPAN}"
                     + (f" ({meta})" if meta else ""))
        context = _clean_prose(rev.get("exploitation_context"))
        if context:
            lines.append(f"  - **Context:** {context}")
        steps = [str(s) for s in (rev.get("reproduction_steps") or []) if str(s or "").strip()]
        for i, s in enumerate(steps[:10], 1):
            lines.append(f"  {i}. {_clean_prose(s)}")
        refs = [_prose_code(r) for r in (rev.get("evidence_references") or []) if str(r or "").strip()]
        if refs:
            lines.append("  - **Review Evidence:** " + ", ".join(
                f"{_CODE_SPAN}{r}{_CODE_SPAN}" for r in refs[:8]))
        notes = _clean_prose(rev.get("notes"))
        if notes:
            lines.append(f"  - **Review Notes:** {notes}")
    return "\n".join(lines) + "\n"


def _block(f: dict, idx: int, cfg: C.Config | dict | None = None, *,
           label_prefix: str = "", heading_level: int = 3, review: dict | None = None) -> str:
    # Everything that reaches a report passes through common.redact(): ZAP
    # alerts embed the request URL (whose query string can carry ?token=...)
    # and ZAP's own evidence text, and evidence lines are built by every
    # engine.  Redaction is idempotent, so this is applied regardless of the
    # rule, on top of static.py's scan-time snippet redaction.
    f = redact_finding(f)
    # Location lands inside a one-line code span: an embedded newline would
    # close the span and let the remainder mint its own list/heading line,
    # and an unbalanced backtick would leave the span open downstream.
    loc = _prose_code(f.get("location"))
    # Evidence, method/class names and notes are app/tool-derived text that
    # lands inside one-line bullets: neutralise line/escape injection there
    # (``_clean_prose``) while keeping the value readable.
    ev = _clean_prose(f.get("evidence"))
    # Only label a call as runtime when dynamic instrumentation actually observed it.
    detail = f.get("method") or f.get("cls")
    if detail:
        srcs = _sources(f)
        rid_upper = _clean_prose(f.get("rule_id")).upper()
        clean_detail = _clean_prose(str(detail))
        if "dynamic" in srcs or rid_upper.startswith(("DYN-", "DYN-IOS-")):
            ev += f" [runtime call: {clean_detail}]"
        elif f.get("method"):
            ev += f" [static call site: {clean_detail}]"
        else:
            ev += f" [static class: {clean_detail}]"
    snip = (f.get("snippet") or "").strip()
    if snip:
        snip = C.redact(snip)
        if len(snip) > 600:
            rem = len(snip) - 600
            snip = f"{snip[:600]}\n... (truncated at 600 chars; {rem} more)"
        # The snippet is intentionally multiline app/tool text and is not
        # otherwise escaped, so its content could contain a ``` run that
        # closes a fixed fence and injects report structure.  Use a fence one
        # longer than the longest backtick run in the payload (min 3);
        # _markdown_to_html closes a fence only at >= its opening length.
        longest_run = max((len(m.group(0)) for m in re.finditer(r"`+", snip)), default=0)
        fence = "`" * max(3, longest_run + 1)
        snip = f"\n{fence}text\n{snip}\n{fence}"
    cvss_val, cvss_vec = SC.resolve_cvss_pair(f.get("cvss"), f.get("cvss_vector"))
    if cvss_val is not None:
        cve = f" (CVSS {cvss_val:.1f}, `{_prose_code(cvss_vec)}`)" if cvss_vec else f" (CVSS {cvss_val:.1f})"
    else:
        cve = ""
    cap = _evidence_locations_cap(cfg=cfg)
    files = f.get("files") or []
    extra = ""
    if files:
        # Zip member names are attacker-controlled (a crafted APK can carry a
        # "\n" in an entry name): prose-clean them, then neutralise backticks
        # because each entry renders inside its own code span.
        safe_files = [_clean_prose(x).replace("`", "'") for x in files[:cap]]
        extra = "\n**Files:** " + ", ".join(f"`{x}`" for x in safe_files)
        if len(files) > cap:
            extra += f" _(truncated; cap {cap})_"
    f_extra = f.get("extra") if isinstance(f.get("extra"), dict) else {}
    raw_locs = f.get("locations") or f_extra.get("locations") or []
    is_loc_trunc = bool(
        f.get("locations_truncated")
        or f_extra.get("locations_truncated")
        or len(raw_locs) > cap
    )
    if raw_locs:
        more = []
        loc_snips: list[tuple[str, str]] = []
        seen_loc_snip: set[tuple[str, str]] = set()
        primary_snip_norm = _norm(f.get("snippet") or "")
        for item in raw_locs[:cap]:
            if not isinstance(item, dict) or not item.get("file"):
                continue
            # Same trust model as Files: decoded-APK paths, prose-cleaned so a
            # newline or backtick cannot mint a line or break the code span.
            fname = _prose_code(item["file"])
            line = item.get("line")
            loc_lbl = f"{fname}:{line}" if line else fname
            more.append(f"`{loc_lbl}`")
            item_snip = C.redact(str(item.get("snippet") or "")).strip()
            item_snip_1line = re.sub(r"\s+", " ", item_snip)[:120]
            if (
                item_snip_1line
                and _norm(item_snip_1line) != primary_snip_norm
                and (loc_lbl, item_snip_1line) not in seen_loc_snip
            ):
                seen_loc_snip.add((loc_lbl, item_snip_1line))
                loc_snips.append((loc_lbl, item_snip_1line.replace("`", "'")))
        if more:
            trunc_note = f" _(truncated; cap {cap})_" if is_loc_trunc else ""
            extra += "\n**More:** " + ", ".join(more) + trunc_note
            for s_lbl, s_txt in loc_snips[:3]:
                extra += f"\n  - `{s_lbl}`: `{s_txt}`"
        elif is_loc_trunc:
            extra += f"\n**More:** _(additional locations truncated; cap {cap})_"
    elif is_loc_trunc:
        extra += f"\n**More:** _(additional locations truncated; cap {cap})_"

    cwe = f.get("cwe") or f.get("cwes") or ""
    if isinstance(cwe, (list, tuple)):
        cwe = ", ".join(str(c.get("id") if isinstance(c, dict) else c) for c in cwe)
    lines = []
    desc_norm = _norm(f.get("description") or "")
    for label, key in (("CWE", None), ("Description", "description"),
                       ("Impact", "impact"), ("Remediation", "remediation"),
                       ("Verification", "verify")):
        raw_value = cwe if key is None else f.get(key)
        if key == "impact" and raw_value and desc_norm and _norm(str(raw_value)) == desc_norm:
            continue
        # Defence in depth: load-time redaction already ran, but these fields
        # are still app/plugin-derived prose (CWE ids included — external
        # analyzers supply them) — same CR/LF escaping as evidence/note so a
        # newline cannot mint a bespoke list item here.
        value = _clean_prose(raw_value)
        if value:
            lines.append(f"- **{label}:** {value}")
    arb = f.get("arbitration") or {}
    arb_state = arb.get("state")
    arb_tier = _clean_prose(arb.get("match_tier"))
    if arb_state == "corroborated":
        msg = f"- **Arbitration:** Corroborated by runtime observation ({_clean_prose(arb.get('evidence'))})"
        if arb_tier:
            msg += f" — call-site match: {arb_tier}"
        lines.append(msg)
    elif arb_state == "refuted_by_observation":
        msg = f"- **Arbitration:** Downgraded from {_clean_prose(arb.get('original_severity'))} based on runtime observation ({_clean_prose(arb.get('evidence'))})"
        if arb_tier:
            msg += f" — call-site match: {arb_tier}"
        lines.append(msg)
    corrob = f.get("corroboration") if isinstance(f.get("corroboration"), dict) else {}
    if corrob.get("state") == "taint_corroborated":
        c_eng = _clean_prose(corrob.get("engine") or "flowdroid")
        c_rid = _prose_code(corrob.get("rule_id") or "FLOW")
        c_flows = int(corrob.get("flows") or 0)
        c_ev = _clean_prose(corrob.get("evidence") or "").strip()
        c_msg = f"Taint flow corroborated via {c_eng} (`{c_rid}`, {c_flows} step(s))"
        if c_ev:
            c_msg += f" — {c_ev}"
        lines.append(f"- **Corroboration:** {c_msg}")
    merged_ev = f.get("merged_evidence") if isinstance(f.get("merged_evidence"), list) else []
    if merged_ev:
        ev_parts = []
        for entry in merged_ev[:3]:
            if not isinstance(entry, dict):
                continue
            m_eng = _clean_prose(entry.get("engine") or "external")
            m_rid = _clean_prose(entry.get("rule_id") or "")
            m_txt = _clean_prose(entry.get("evidence") or entry.get("snippet") or "").strip()
            if m_txt:
                tag = f"{m_eng}/{m_rid}" if m_rid else m_eng
                ev_parts.append(f"{tag}: {m_txt[:140]}")
        if ev_parts:
            lines.append(f"- **Additional Engine Evidence:** {'; '.join(ev_parts)}")
    corr = f.get("correlation") if isinstance(f.get("correlation"), dict) else {}
    if corr.get("state") == "linked":
        tier_label = _clean_prose(corr.get("match_tier") or "linked")
        join_key = _clean_prose(corr.get("join_key") or "").replace("`", "'")
        join_suffix = f" (join: `{join_key}`)" if join_key else ""
        lines.append(f"- **Correlation:** Linked static+dynamic evidence via {tier_label}{join_suffix}")
    if f.get("needs_review") or corr.get("needs_review") or corr.get("state") in ("conflicting", "ambiguous"):
        rev_reason = _clean_prose(corr.get("reason") or "conflicting or ambiguous correlation requires manual review")
        lines.append(f"- **Review Status:** `needs_review` — {rev_reason}")
    reach_val = str(f.get("reachability") or "").strip()
    reach_note = str(f.get("reachability_annotation") or "").strip()
    if reach_val and reach_val != "unknown" and reach_val != "permission_not_declared":
        r_text = f"`{_prose_code(reach_val)}`" + (f" — {_clean_prose(reach_note)}" if reach_note else "")
        lines.append(f"- **Reachability:** {r_text}")
    elif reach_note and reach_val != "permission_not_declared":
        lines.append(f"- **Reachability:** {_clean_prose(reach_note)}")
    reach_ev = f.get("reachability_evidence")
    if isinstance(reach_ev, list) and reach_ev and reach_val not in ("", "unknown"):
        ev_parts: list[str] = []
        for e_item in reach_ev[:3]:
            if not isinstance(e_item, dict):
                continue
            e_kind = str(e_item.get("kind") or "").strip()
            if e_kind == "reference":
                e_parts = [f"`{_prose_code(e_item.get('from') or '')}` → "
                           f"`{_prose_code(e_item.get('to') or '')}`"]
                e_file = str(e_item.get("file") or "").strip()
                if e_file:
                    e_parts.append(_clean_prose(e_file))
                ev_parts.append(" (" + ", ".join(e_parts) + ")")
            elif e_kind == "entry_point":
                ev_parts.append(f"(manifest entry point `{_prose_code(e_item.get('class') or '')}`)")
            elif e_kind == "negative_scan":
                try:
                    files_n = int(e_item.get("files_scanned") or 0)
                except (TypeError, ValueError):
                    files_n = 0
                ev_parts.append(f"(no inbound references across {files_n} scanned file(s))")
        if ev_parts:
            lines.append(f"- **Reachability Evidence:** {'; '.join(ev_parts)}")
    tb_val = str(f.get("trust_boundary") or "").strip()
    tb_note = str(f.get("trust_boundary_annotation") or "").strip()
    if tb_val or tb_note:
        tb_text = (f"`{_prose_code(tb_val)}`" if tb_val else "") + (
            f" — {_clean_prose(tb_note)}" if (tb_val and tb_note) else _clean_prose(tb_note)
        )
        lines.append(f"- **Trust Boundary:** {tb_text}")
    rt_urls = [str(u) for u in (f.get("runtime_webview_urls") or []) if str(u).strip()]
    if rt_urls:
        lines.append(f"- **Runtime WebView URLs:** {', '.join(_CODE_SPAN + _prose_code(u) + _CODE_SPAN for u in rt_urls[:5])}")
    rt_bridges = [str(b) for b in (f.get("runtime_webview_bridges") or []) if str(b).strip()]
    if rt_bridges:
        lines.append(f"- **Runtime WebView Bridges:** {', '.join(_CODE_SPAN + _prose_code(b) + _CODE_SPAN for b in rt_bridges[:5])}")
    metadata = ("\n" + "\n".join(lines)) if lines else ""
    reach_suffix = ""
    if reach_val == "permission_not_declared":
        reach_msg = reach_note
        if not reach_msg:
            rid = _canonical_rule_id(str(f.get("rule_id") or ""))
            req = RC.PERMISSION_REQUIREMENTS.get(rid)
            if req:
                req_perms, _ = req
                short_names = " or ".join(p.split(".")[-1] for p in req_perms)
                reach_msg = f"(unreachable at runtime — no {short_names} declared)"
        # The suffix lands inside the block heading, above all bullets.
        reach_msg = _clean_prose(reach_msg)
        if reach_msg:
            reach_suffix = f" {reach_msg}"
    clean_title = _clean_cell(f.get("title"))
    if clean_title in ("n/a", ""):
        clean_title = "Untitled finding"
    title = f"{clean_title}{reach_suffix}"
    note_line = f"\n- **Note:** {_clean_prose(f.get('note'))}" if f.get("note") else ""
    alias_line = (f"\n- **Also Reported As:** {', '.join(map(_clean_prose, f['also_reported_as']))}"
                  if f.get("also_reported_as") else "")
    # Optional finding-v1.1 semantics metadata: fixed-vocabulary values plus a
    # tool-derived evidence summary, all prose-cleaned like every other
    # app/tool-derived field.  Exploitability is shown only when recorded —
    # the toolkit never synthesizes a claim for it.
    semantics_lines = ""
    kind_val = _prose_code(f.get("finding_kind"))
    if kind_val:
        semantics_lines += f"\n- **Kind:** {_CODE_SPAN}{kind_val}{_CODE_SPAN}"
    state_val = _prose_code(f.get("verification_state"))
    if state_val:
        semantics_lines += f"\n- **Verification:** {_CODE_SPAN}{state_val}{_CODE_SPAN}"
    eq = f.get("evidence_quality") if isinstance(f.get("evidence_quality"), dict) else {}
    if eq:
        eq_level = _prose_code(eq.get("level"))
        eq_summary = _clean_prose(eq.get("summary"))
        eq_line = f"\n- **Evidence Quality:** {_CODE_SPAN}{eq_level}{_CODE_SPAN}" if eq_level \
            else "\n- **Evidence Quality:**"
        if eq_summary:
            eq_line += f" — {eq_summary}"
        semantics_lines += eq_line
    expl_val = _prose_code(f.get("exploitability"))
    if expl_val:
        semantics_lines += f"\n- **Exploitability:** {_CODE_SPAN}{expl_val}{_CODE_SPAN}"
    occ = _occurrence_count(f)
    occ_line = f"\n- **Occurrences:** {occ}" if occ > 1 else ""
    # Analyst review metadata is additive: the verdict bullets sit after the
    # finding's own metadata and never replace or reinterpret it.
    review_lines = _analyst_review_lines(review)
    source_line = _format_source(f)
    rid = _clean_prose(f.get("rule_id"))
    hashes = "#" * max(2, min(6, int(heading_level)))
    return f"""{hashes} {label_prefix}{idx}. {title}

- **ID:** {rid}{alias_line}
- **Severity:** {C.SEV_LABEL.get(f.get('severity', 'info'), f.get('severity'))}
- **MASVS:** {_clean_cell(f.get('masvs')) if str(f.get('masvs') or '').strip() else '—'}
- **Confidence:** {f.get('confidence', 'potential')}{semantics_lines}
- **Source:** {source_line}
- **Location:** `{loc}`{occ_line}
- **Evidence:** {ev}{cve}{extra}{metadata}{snip}{note_line}{review_lines}
"""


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


class _SafeDict(dict):
    _OPTIONAL_KEYS = frozenset({
        "rule_summary",
        "control_coverage",
        "dynamic_coverage",
        "static_limit",
        "reachability_summary",
        "endpoint_section",
        "analyst_review_section",
        "score_explanation",
        "score_population",
        "masvs_population_note",
        "identity_lines",
    })

    def __missing__(self, key: str) -> str:
        if key not in self._OPTIONAL_KEYS:
            C.warn(f"report template missing expected context key: '{key}'")
        return ""


def redact_finding(f: dict) -> dict:
    """Return a deep copy of finding with all string values redacted."""
    return C.redact_data(dict(f)) if isinstance(f, dict) else C.redact_data(f)


_PRE_RENDERED_SECTIONS = frozenset({
    "findings",
    "appendix_b",
    "third_party",
    "reachability_summary",
    "endpoint_section",
    "suppressed",
    "arbitration_section",
    "sbom_section",
    "analyst_review_section",
    "positives",
    "masvs_table",
    "masvs_population_note",
    "control_coverage",
    "dynamic_coverage",
    "rule_summary",
    "coverage",
    "score_explanation",
})


def render_markdown(findings: list[dict], context: dict | None = None,
                    cfg: C.Config | dict | None = None) -> str:
    """Render findings into Markdown report format."""
    if context:
        safe_ctx = {}
        for k, v in context.items():
            if k in _PRE_RENDERED_SECTIONS:
                safe_ctx[k] = v
            else:
                safe_ctx[k] = C.redact_data(v)
        tmpl = IOS_TEMPLATE if str(safe_ctx.get("platform") or "").strip().lower() == "ios" else TEMPLATE
        return tmpl.format_map(_SafeDict(safe_ctx))
    lines = ["# SecAudit Report", "", f"Total findings: {len(findings)}", ""]
    for i, f in enumerate(findings, 1):
        lines.append(_block(f, i, cfg=cfg))
    return "\n".join(lines)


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


_MARKDOWN_CONTEXT_KEYS = frozenset({
    "sev_table",
    "engagement",
    "score_explanation",
    "score_population",
    "masvs_table",
    "masvs_population_note",
    "positives",
    "coverage",
    "coverage_notes",
    "dynamic_coverage",
    "control_coverage",
    "rule_summary",
    "zap_scope",
    "framework",
    "framework_limit",
    "findings",
    "third_party",
    "reachability_summary",
    "third_party_limit",
    "static_limit",
    "suppressed",
    "arbitration_section",
    "sbom_section",
    "analyst_review_section",
    "appendix_b",
})

_NON_METADATA_CONTEXT_KEYS = frozenset({
    "suppressed_findings",
    "potential_leads",
    # Emitted as the documented top-level leads_folded_count; a copy in
    # metadata would duplicate it.
    "folded_lead_count",
    "rule_summary",
    "control_coverage",
    "dynamic_coverage",
    "reachability_summary",
    "framework_info",
    "positive_findings",
    "sdk_findings_list",
    "refuted_findings_list",
    "coverage_data",
    "reachability_data",
    "dynamic_coverage_data",
    # Emitted as the documented top-level endpoint_evidence block; the
    # pre-rendered markdown section and a metadata copy of it would both
    # duplicate it.
    "endpoint_evidence",
    "endpoint_section",
    # Emitted as the documented top-level report envelope; a metadata copy
    # would duplicate the document-level provenance.
    "report_envelope",
    # Pre-rendered markdown only: the structured review data rides
    # metadata.analyst_reviews, so a metadata copy of the markdown blob
    # would duplicate it.
    "analyst_review_section",
})


def render_json(
    findings: list[dict],
    context: dict | None = None,
    *,
    compact: bool = False,
) -> str:
    """Render findings and metadata into machine-readable JSON format."""
    raw_ctx = context or {}
    excluded = _NON_METADATA_CONTEXT_KEYS | (_MARKDOWN_CONTEXT_KEYS if compact else frozenset())
    ctx = {
        k: v for k, v in raw_ctx.items()
        if k not in excluded
        and isinstance(v, (str, int, float, bool, list, dict))
    }
    if compact:
        if isinstance(raw_ctx.get("framework_info"), dict):
            ctx["framework"] = raw_ctx["framework_info"]
        if isinstance(raw_ctx.get("reachability_data"), dict):
            ctx["reachability"] = raw_ctx["reachability_data"]
    elif isinstance(raw_ctx.get("dynamic_coverage_data"), dict):
        ctx["dynamic_coverage"] = raw_ctx["dynamic_coverage_data"]
    redacted_ctx = redact_finding(ctx)
    redacted_findings = [redact_finding(_ensure_canonical_v1(f)) for f in findings]
    doc: dict[str, Any] = {
        "schema_version": SC.SCHEMA_VERSION,
        **({"compact": True} if compact else {}),
        "metadata": redacted_ctx,
        "findings": redacted_findings,
    }
    if compact:
        doc["suppressed"] = [
            redact_finding(_ensure_canonical_v1(f))
            for f in (raw_ctx.get("suppressed_findings") or [])
            if isinstance(f, dict)
        ]
        doc["leads"] = [
            redact_finding(_ensure_canonical_v1(f))
            for f in (raw_ctx.get("potential_leads") or [])
            if isinstance(f, dict)
        ]
        doc["leads_folded_count"] = int(raw_ctx.get("folded_lead_count") or 0)
        cov_data = dict(raw_ctx.get("coverage_data")) if isinstance(raw_ctx.get("coverage_data"), dict) else {}
        if "dynamic" not in cov_data and isinstance(raw_ctx.get("dynamic_coverage_data"), dict):
            cov_data["dynamic"] = raw_ctx["dynamic_coverage_data"]
        doc["coverage"] = redact_finding(cov_data)
    else:
        if "suppressed_findings" in raw_ctx and isinstance(raw_ctx["suppressed_findings"], list):
            doc["suppressed"] = [redact_finding(_ensure_canonical_v1(f)) for f in raw_ctx["suppressed_findings"]]
        if "potential_leads" in raw_ctx and isinstance(raw_ctx["potential_leads"], list):
            doc["leads"] = [redact_finding(_ensure_canonical_v1(f)) for f in raw_ctx["potential_leads"]]
        # Unconditional in both modes (mirrors the compact branch) so the
        # lead-count contract does not depend on the caller's context shape.
        doc["leads_folded_count"] = int(raw_ctx.get("folded_lead_count") or 0)
    # Third-party, arbitration-refuted, and positive-control findings are part
    # of every JSON report (not only --compact-json) so a cross-run comparison
    # of default-format snapshots sees the full gating population instead of
    # silently missing third-party regressions.
    doc["positives"] = [
        redact_finding(_ensure_canonical_v1(f))
        for f in (raw_ctx.get("positive_findings") or [])
        if isinstance(f, dict)
    ]
    doc["sdk_findings"] = [
        redact_finding(_ensure_canonical_v1(f))
        for f in (raw_ctx.get("sdk_findings_list") or [])
        if isinstance(f, dict)
    ]
    doc["refuted_findings"] = [
        redact_finding(_ensure_canonical_v1(f))
        for f in (raw_ctx.get("refuted_findings_list") or [])
        if isinstance(f, dict)
    ]
    # Sanitized endpoint evidence (records, gaps, controlled pinning verdict)
    # in both JSON modes, like the positive/sdk/refuted buckets: consumers of
    # either format see the same evidence population.  Absent entirely when
    # the run produced none.
    if isinstance(raw_ctx.get("endpoint_evidence"), dict):
        doc["endpoint_evidence"] = redact_finding(raw_ctx["endpoint_evidence"])
    # Document-level provenance as the top-level ``report`` envelope (see
    # report_view.report_envelope): producer/run/config/target identity that is
    # independent of the finding schema version the findings declare.  Redacted
    # defensively here even though the builder already sanitises every field.
    if isinstance(raw_ctx.get("report_envelope"), dict):
        doc["report"] = redact_finding(raw_ctx["report_envelope"])
    if compact:
        return json.dumps(doc, separators=(",", ":"), default=str)
    return json.dumps(doc, indent=2, default=str)


def _sarif_masvs_taxonomy() -> tuple[dict[str, Any], dict[str, int]]:
    """Build the OWASP MASVS v2.1.0 SARIF taxonomy component and control index map."""
    controls: list[dict[str, str]] = []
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
) -> dict[str, Any]:
    """Build a SARIF reportingDescriptor with helpUri, tags, and MASVS relationship."""
    title = str(f.get("title", rule_id))
    desc = str(f.get("description") or f.get("impact") or title)
    remediation = str(f.get("remediation") or "")

    tax = f.get("taxonomy") if isinstance(f.get("taxonomy"), dict) else {}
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
    elif cwe_list and re.search(r"(\d+)", cwe_list[0]):
        cwe_num = re.search(r"(\d+)", cwe_list[0]).group(1)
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
    rule_entry: dict[str, Any] = {
        "id": rule_id,
        "name": re.sub(r"[^A-Za-z0-9_]+", "_", title).strip("_") or rule_id,
        "shortDescription": {"text": title},
        "fullDescription": {"text": desc},
        "defaultConfiguration": {"level": level},
        **({"helpUri": help_uri} if help_uri else {}),
        "properties": rule_props,
    }
    if remediation:
        rule_entry["help"] = {"text": remediation}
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
    ent = f.get("entity") if isinstance(f.get("entity"), dict) else {}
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
    ent = f.get("entity") if isinstance(f.get("entity"), dict) else {}
    ent_id = str(ent.get("id") or "").strip()
    if ent_id and ent_id not in ("unknown", rule_id):
        parts.append(f"ent:{ent_id}")

    cls_val = str(f.get("cls") or "").strip()
    method_val = str(f.get("method") or "").strip()
    if cls_val or method_val:
        parts.append(f"sym:{cls_val}#{method_val}")
    else:
        rjk = f.get("runtime_join_key") if isinstance(f.get("runtime_join_key"), dict) else {}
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


def render_sarif(findings: list[dict], context: dict | None = None) -> str:
    """Render findings (and any Appendix B leads) into SARIF 2.1.0 JSON format."""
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
    worst_by_rule: dict[str, tuple[str, str, float | None, str | None]] = {}
    for raw_f, _is_lead in combined:
        rid = str(raw_f.get("rule_id") or "UNKNOWN")
        sev = str(raw_f.get("severity", "info")).lower()
        # Same derivation the result entry below uses, so a descriptor can
        # never claim a weaker level than one of its own results.
        level = "note" if _is_positive(raw_f) else sev_map.get(sev, "note")
        f_cvss, f_vec = SC.resolve_cvss_pair(raw_f.get("cvss"), raw_f.get("cvss_vector"))
        cur = worst_by_rule.get(rid)
        if cur is None:
            worst_by_rule[rid] = (sev, level, f_cvss, f_vec)
        else:
            w_sev, w_lvl, w_cvss, w_vec = cur
            sev_rank = C.SEV_ORDER.get(sev, 0)
            w_sev_rank = C.SEV_ORDER.get(w_sev, 0)
            if sev_rank > w_sev_rank:
                w_sev, w_lvl, w_cvss, w_vec = sev, level, f_cvss, f_vec
            elif sev_rank == w_sev_rank:
                if f_cvss is not None and (w_cvss is None or f_cvss > w_cvss):
                    w_cvss, w_vec = f_cvss, f_vec
                elif (
                    f_cvss is not None
                    and f_cvss == w_cvss
                    and f_vec is not None
                    and (w_vec is None or f_vec < w_vec)
                ):
                    w_vec = f_vec
            worst_by_rule[rid] = (w_sev, w_lvl, w_cvss, w_vec)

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
        arb_prop = f.get("arbitration") if isinstance(f.get("arbitration"), dict) else {}
        arb_state = str(arb_prop.get("state") or "").strip()
        is_refuted = arb_state == "refuted_by_observation"
        level = "note" if is_pos else sev_map.get(sev, "note")

        if rule_id not in sarif_rules:
            worst_sev, worst_level, worst_cvss, worst_vec = worst_by_rule.get(
                rule_id, (sev, level, None, None)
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
            )

        locations = []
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
            sup_obj = f.get("suppression") if isinstance(f.get("suppression"), dict) else {}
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
        f_extra_sarif = f.get("extra") if isinstance(f.get("extra"), dict) else {}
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

        res_cvss, res_cvss_vec = SC.resolve_cvss_pair(f.get("cvss"), f.get("cvss_vector"))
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
    cov_data = ctx.get("coverage_data") if isinstance(ctx.get("coverage_data"), dict) else {}
    stages_map = cov_data.get("stages") if isinstance(cov_data.get("stages"), dict) else {}
    # executionSuccessful is the headline completeness flag a CI consumer reads
    # before the stage_coverage properties block.  It flipped to False only
    # for error/timeout, so a run whose stages were ``not_run`` or
    # ``unavailable`` still advertised a complete assessment.  ``partial`` is
    # a stage that ran and produced usable artefacts, so it stays True.
    # Unusable stage artefacts (corrupt/truncated/fully-rejected findings
    # documents) also flip it: a run whose evidence could not be trusted is
    # not a successful execution, even when every stage state says ran.
    health = cov_data.get("artefact_health") if isinstance(cov_data.get("artefact_health"), dict) else {}
    exec_ok = not any(
        isinstance(st, dict) and st.get("state") in ("error", "timeout", "unavailable", "not_run")
        for st in stages_map.values()
    ) and bool(health.get("integrity_ok", True))
    run_props: dict[str, Any] = {}
    if ctx.get("pkg"):
        run_props["package"] = ctx["pkg"]
    if ctx.get("sha"):
        run_props["sha256"] = ctx["sha"]
    run_identity = ctx.get("run_identity") if isinstance(ctx.get("run_identity"), dict) else {}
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
    errors = _validate_sarif(sarif_doc)
    if errors:
        raise SarifValidationError(
            "SARIF report failed schema validation: "
            + "; ".join(errors[:5])
            + (f" (+{len(errors) - 5} more)" if len(errors) > 5 else "")
        )
    return json.dumps(sarif_doc, indent=2)


def _inline_html(text: str) -> str:
    """Escape HTML and apply safe inline bold/code formatting without nesting inside code spans."""
    parts = re.split(r"(`[^`\n]*`)", text)
    rendered: list[str] = []
    for part in parts:
        if len(part) >= 2 and part.startswith("`") and part.endswith("`"):
            rendered.append(f"<code>{html.escape(part[1:-1])}</code>")
        else:
            escaped = html.escape(part)
            escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
            rendered.append(escaped)
    return "".join(rendered)


def _prose_code(val) -> str:
    """Prose-clean *val* for rendering inside a backtick code span.

    ``_clean_prose`` neutralises CR/LF so nothing can mint a new line, but a
    code span's delimiter itself is a backtick: an unbalanced one would leave
    the span open downstream, so it is swapped for an apostrophe the same way
    the ``Files:`` entries and ``_clean_cell`` handle it.
    """
    return _clean_prose(val).replace("`", "'")


# Single inline-code delimiter used to wrap cleaned values in report prose.
_CODE_SPAN = "`"


def _heading_slug(text: str, seen: dict[str, int]) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "section"
    cnt = seen.get(base, 0) + 1
    seen[base] = cnt
    return base if cnt == 1 else f"{base}-{cnt}"


def _markdown_to_html(text: str) -> str:
    lines = text.splitlines()
    out: list[str] = []
    toc: list[tuple[str, str]] = []
    seen_slugs: dict[str, int] = {}
    in_code = False
    open_fence_len = 0
    code_lines: list[str] = []
    in_table = False
    table_header = True
    in_list = False
    para_groups: list[list[str]] = []
    first_h1_idx: int | None = None

    def close_blocks() -> list[str]:
        nonlocal in_table, in_list, table_header
        res: list[str] = []
        if para_groups:
            lines_html = [_inline_html(" ".join(grp)) for grp in para_groups if grp]
            para_groups.clear()
            res.append("<p>" + "<br>\n".join(lines_html) + "</p>")
        if in_table:
            res.append("</table>")
            in_table = False
            table_header = True
        if in_list:
            res.append("</ul>")
            in_list = False
        return res

    _SEV_BADGE_RE = re.compile(r"^\*\*Severity:\*\*\s*(Critical|High|Medium|Low|Informational)\b", re.IGNORECASE)

    for line in lines:
        s = line.strip()
        if s.startswith("```"):
            run_len = len(s) - len(s.lstrip("`"))
            if in_code:
                # A closing fence must be backticks only and at least as long
                # as the opening one: a shorter or content-bearing run inside
                # the block is literal text, not a terminator.
                if run_len >= open_fence_len and s == _CODE_SPAN * run_len:
                    out.append("<pre><code>" + html.escape("\n".join(code_lines)) + "</code></pre>")
                    code_lines = []
                    in_code = False
                    open_fence_len = 0
                else:
                    code_lines.append(line)
            else:
                out.extend(close_blocks())
                in_code = True
                open_fence_len = run_len
            continue
        if in_code:
            code_lines.append(line)
            continue

        if s.startswith("|") and s.endswith("|"):
            if not in_table:
                out.extend(close_blocks())
                out.append("<table>")
                in_table = True
                table_header = True
            cells = [c.strip() for c in s[1:-1].split("|")]
            if all(re.match(r"^:?-+:?$", c) for c in cells):
                table_header = False
                continue
            tag = "th" if table_header else "td"
            row = "".join(f"<{tag}>{_inline_html(c)}</{tag}>" for c in cells)
            out.append(f"<tr>{row}</tr>")
            continue
        elif in_table:
            out.extend(close_blocks())

        if s.startswith("- "):
            if not in_list:
                out.extend(close_blocks())
                out.append("<ul>")
                in_list = True
            body = s[2:]
            m_sev = _SEV_BADGE_RE.match(body)
            if m_sev:
                sev_lbl = m_sev.group(1)
                sev_cls = sev_lbl.lower()
                item = f"<strong>Severity:</strong> <span class=\"badge sev-{sev_cls}\">{html.escape(sev_lbl)}</span>"
            else:
                item = _inline_html(body)
            out.append(f"<li>{item}</li>")
            continue
        elif in_list and line.startswith("  ") and s and out and out[-1].endswith("</li>"):
            out[-1] = out[-1][:-5] + " " + _inline_html(s) + "</li>"
            continue
        elif in_list:
            out.extend(close_blocks())

        if s.startswith("#"):
            out.extend(close_blocks())
            m = re.match(r"^(#+)\s*(.*)$", s)
            if m:
                level = min(6, len(m.group(1)))
                raw_heading = m.group(2)
                slug = _heading_slug(raw_heading, seen_slugs)
                if level == 1 and first_h1_idx is None:
                    # The h1 is about to become element len(out), so that is
                    # the index the TOC must be inserted at to precede it
                    # (the +1 here would land the nav *after* the title).
                    first_h1_idx = len(out)
                elif level == 2:
                    toc.append((slug, raw_heading))
                out.append(f'<h{level} id="{html.escape(slug)}">{_inline_html(raw_heading)}</h{level}>')
                continue

        if s.startswith(">"):
            out.extend(close_blocks())
            out.append(f"<blockquote>{_inline_html(s[1:].strip())}</blockquote>")
            continue

        if not s:
            out.extend(close_blocks())
            continue

        if para_groups and s.startswith("**"):
            para_groups.append([s])
        elif para_groups:
            para_groups[-1].append(s)
        else:
            para_groups.append([s])

    out.extend(close_blocks())
    if toc:
        toc_items = "".join(
            f'<li><a href="#{html.escape(slug)}">{html.escape(label)}</a></li>'
            for slug, label in toc
        )
        toc_html = f'<nav class="toc"><strong>Contents</strong><ul>{toc_items}</ul></nav>'
        insert_at = first_h1_idx if first_h1_idx is not None else 0
        out.insert(insert_at, toc_html)
    return "\n".join(out)


def render_html(findings: list[dict], context: dict | None = None,
                cfg: C.Config | dict | None = None) -> str:
    """Render findings into self-contained HTML report format."""
    md_text = render_markdown(findings, context=context, cfg=cfg)
    title = C.redact(str((context or {}).get("pkg", "SecAudit Report")))
    body_html = _markdown_to_html(md_text)
    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\">\n"
        f"<title>SecAudit Report - {html.escape(str(title))}</title>\n"
        "<style>\n"
        "body { font-family: -apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, Helvetica, Arial, sans-serif; line-height: 1.6; color: #24292e; max-width: 960px; margin: 40px auto; padding: 0 20px; }\n"
        "h1, h2, h3, h4 { border-bottom: 1px solid #eaecef; padding-bottom: 0.3em; margin-top: 24px; margin-bottom: 16px; }\n"
        "nav.toc { background: #f6f8fa; border: 1px solid #dfe2e5; border-radius: 6px; padding: 12px 18px; margin: 16px 0; }\n"
        "nav.toc ul { margin: 6px 0 0 0; padding-left: 1.4em; }\n"
        "nav.toc a { color: #0366d6; text-decoration: none; }\n"
        ".badge { display: inline-block; padding: 1px 8px; border-radius: 12px; font-size: 85%; font-weight: 600; color: #fff; }\n"
        ".sev-critical { background-color: #b60205; }\n"
        ".sev-high { background-color: #d93f0b; }\n"
        ".sev-medium { background-color: #dbab09; color: #24292e; }\n"
        ".sev-low { background-color: #0e8a16; }\n"
        ".sev-informational { background-color: #6a737d; }\n"
        "table { border-collapse: collapse; width: 100%; margin: 16px 0; }\n"
        "th, td { border: 1px solid #dfe2e5; padding: 6px 13px; text-align: left; }\n"
        "th { background-color: #f6f8fa; font-weight: 600; }\n"
        "tr:nth-child(2n) { background-color: #f8f8f8; }\n"
        "code { background-color: rgba(27,31,35,0.05); border-radius: 3px; padding: 0.2em 0.4em; font-family: monospace; font-size: 85%; }\n"
        "pre { background-color: #f6f8fa; border-radius: 3px; padding: 16px; overflow: auto; line-height: 1.45; }\n"
        "pre code { background-color: transparent; padding: 0; }\n"
        "blockquote { margin: 0; padding: 0 1em; color: #6a737d; border-left: 0.25em solid #dfe2e5; }\n"
        "ul { padding-left: 2em; }\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        f"{body_html}\n"
        "</body>\n"
        "</html>\n"
    )


def render(findings: list[dict], fmt: str = "markdown", context: dict | None = None,
           cfg: C.Config | dict | None = None, *, compact_json: bool = False) -> str:
    """Render findings behind a unified format dispatch."""
    norm_findings = [_as_v1(f) for f in findings]
    fmt_norm = str(fmt).lower().strip()
    if fmt_norm in ("markdown", "md"):
        return render_markdown(norm_findings, context=context, cfg=cfg)
    elif fmt_norm == "json":
        return render_json(norm_findings, context=context, compact=compact_json)
    elif fmt_norm == "sarif":
        return render_sarif(norm_findings, context=context)
    elif fmt_norm == "html":
        return render_html(norm_findings, context=context, cfg=cfg)
    raise ValueError(f"unsupported report format: '{fmt}' (supported: markdown, json, sarif, html)")


def _sbom_section(dependencies: list[dict], sca_ran: bool = True, *, platform: str = "") -> str:
    """Render the Software Bill of Materials (SBOM) section."""
    is_ios = str(platform or "").strip().lower() == "ios"
    if not sca_ran:
        msg = (
            "SBOM stage was not run; bundled framework inventory not assessed.\n"
            if is_ios
            else "SCA stage was not run; bundled library inventory not assessed.\n"
        )
        return "\n## Software Bill of Materials (SBOM)\n\n" + msg
    if not dependencies:
        msg = (
            "No bundled libraries identified (native iOS application without embedded frameworks or lockfiles).\n"
            if is_ios
            else "No bundled libraries identified (DEX-only application).\n"
        )
        return "\n## Software Bill of Materials (SBOM)\n\n" + msg
    rows = []
    for d in dependencies:
        fn = _clean_cell(d.get("fileName"))
        ver = _clean_cell(d.get("version"))
        group = d.get("group")
        artifact = d.get("artifact")
        coord = _clean_cell(f"{group}:{artifact}" if (group and artifact) else None)
        sha1 = _clean_cell(d.get("sha1"))
        ids = d.get("identifiers") or []
        ids_str = _clean_cell(", ".join(str(i) for i in ids) if ids else None)
        rows.append(f"| `{fn}` | {ver} | {coord} | `{sha1}` | {ids_str} |")
    header = (
        "\n## Software Bill of Materials (SBOM)\n\n"
        "| Library | Version | Coordinates | SHA-1 | Identifiers |\n"
        "|---|---|---|---|---|\n"
    )
    return header + "\n".join(rows) + "\n"


def _reachability_section(
    component_graph: dict | None,
    webview_trust: dict | None = None,
) -> str:
    """Render component/permission reachability and WebView trust-boundary tables in §4."""
    cg = component_graph if isinstance(component_graph, dict) else {}
    wv = webview_trust if isinstance(webview_trust, dict) else {}
    comps = [c for c in (cg.get("components") or []) if isinstance(c, dict)]
    wv_entries = [e for e in (wv.get("entries") or []) if isinstance(e, dict)]
    if not comps and not wv_entries:
        return ""

    parts: list[str] = ["\n### Component Reachability & WebView Trust Boundaries\n"]
    if comps:
        parts.extend([
            "| Component | Type | Exported | Guard / Permission | Reachability | Entry Points / Extras |",
            "|---|---|---|---|---|---|",
        ])
        cap = 50
        for comp in comps[:cap]:
            cname = _clean_cell(comp.get("name") or comp.get("id"))
            ctag = _clean_cell(comp.get("tag"))
            exp_str = "yes" if comp.get("effective_exported") else "no"
            perm = comp.get("effective_permission")
            if perm:
                lvl = comp.get("protection_level") or "declared"
                inh = " (inherited)" if comp.get("inherited_permission") else ""
                guard_str = _clean_cell(f"{perm} [{lvl}]{inh}")
            elif comp.get("provider_read_permission") or comp.get("provider_write_permission"):
                guard_str = _clean_cell(
                    f"r={comp.get('provider_read_permission') or 'none'}, "
                    f"w={comp.get('provider_write_permission') or 'none'}"
                )
            else:
                guard_str = "none"
            reach = _clean_cell(comp.get("reachability") or "unknown")
            eps = list(comp.get("entrypoints") or [])
            extras = list(comp.get("consumes_extras") or [])
            detail_bits: list[str] = []
            if eps:
                detail_bits.append(", ".join(str(x) for x in eps[:3]))
            if extras:
                detail_bits.append("extras: " + ", ".join(str(x) for x in extras[:4]))
            if comp.get("open_file", {}).get("present"):
                canon = "canonicalized" if comp["open_file"].get("canonicalized") else "UNSAFE openFile()"
                detail_bits.append(canon)
            detail_str = _clean_cell("; ".join(detail_bits) if detail_bits else "—")
            parts.append(f"| `{cname}` | {ctag} | {exp_str} | {guard_str} | `{reach}` | {detail_str} |")
        if len(comps) > cap:
            parts.append(f"\n_({len(comps) - cap} additional components omitted; see `component_graph.json`)_")
        summary = cg.get("summary") or {}
        trunc_note = (
            " (graph truncated at configured node/edge cap; chains beyond cap may be omitted)"
            if summary.get("truncated")
            else ""
        )
        parts.append(
            f"\n- **Graph summary:** {summary.get('components_total', len(comps))} component(s), "
            f"{summary.get('exported_total', 0)} exported, "
            f"{summary.get('unresolved_edges', 0)} unresolved edge(s)"
            + (f", {summary.get('applinks_unverified', 0)} unverified App Link(s)" if summary.get("applinks_unverified") else "")
            + f".{trunc_note}"
        )

    if wv_entries:
        parts.extend([
            "\n#### WebView Trust-Boundary Model\n",
            "| Class | Verdict | Content Origins | Bridge / Settings |",
            "|---|---|---|---|",
        ])
        for entry in wv_entries[:30]:
            wcls = _clean_cell(entry.get("cls") or entry.get("file"))
            verdict = _clean_cell(entry.get("verdict") or "unverified_origin")
            origins = ", ".join(
                str(ld.get("origin") or ld.get("origin_class"))
                for ld in (entry.get("loads") or [])[:3]
            ) or "none statically observed"
            surface_bits: list[str] = []
            bridges = [str(b.get("name") or "bridge") for b in (entry.get("bridges") or [])]
            if bridges:
                surface_bits.append(f"bridges: {', '.join(bridges[:3])}")
            msg_listeners = entry.get("message_listeners") or []
            if msg_listeners:
                ml_names = [
                    f"{ml.get('name') or 'webMessage'}{'(wildcard *)' if ml.get('wildcard_origin') else ''}"
                    for ml in msg_listeners[:3]
                ]
                surface_bits.append(f"webMessageListener: {', '.join(ml_names)}")
            if entry.get("universal_access_from_file_urls"):
                surface_bits.append("universalFromFileURLs=true")
            elif entry.get("file_access_from_file_urls"):
                surface_bits.append("fileAccessFromFileURLs=true")
            elif entry.get("file_access"):
                surface_bits.append("allowFileAccess=true")
            if entry.get("content_access_exposed"):
                surface_bits.append(f"allowContentAccess={entry.get('allow_content_access', 'default')}")
            if entry.get("has_asset_loader"):
                surface_bits.append("WebViewAssetLoader")
            if entry.get("js_injections"):
                surface_bits.append(f"evaluateJs={len(entry['js_injections'])}")
            if entry.get("js_enabled"):
                surface_bits.append("js=true")
            else:
                surface_bits.append("js=false")
            if entry.get("ssl_error_proceed"):
                surface_bits.append("sslProceed")
            parts.append(
                f"| `{wcls}` | `{verdict}` | {_clean_cell(origins)} | {_clean_cell('; '.join(surface_bits))} |"
            )

    return "\n".join(parts) + "\n"
