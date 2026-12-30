"""Markdown report renderer: templates, tables, finding blocks, and sections.

Imported by the ``report_render`` compatibility facade and ``report_render_html``.
"""
from __future__ import annotations

import re

from . import common as C
from . import coverage as COV
from . import remediation_examples as REMEX
from . import rules_code as RC
from .report_common import (
    CONF_RANK,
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
from .report_render_common import (
    _CODE_SPAN,
    _REMEX_INSECURE_LABEL,
    _REMEX_INTRO_PREFIX,
    _REMEX_SECURE_LABEL,
    _branding_fields,
    _heading_slug,
    _prose_code,
    _resolve_finding_cvss,
    cvss_enabled,
    redact_finding,
    render_compliance_markdown,
    render_owasp_top10_markdown,
)
from .report_score import (
    _is_refuted,
    CVSS_HEURISTIC_DISCLAIMER,
    SCORE_LEGEND,
    _sdk_findings_cap,
    _thirdparty_weight,
    posture_grade,
)

TEMPLATE = """# Security Assessment Report — {pkg}

**Target:** {pkg} ({version})
**APK:** `{apk}`
**SHA-256:** `{sha}`
{identity_lines}**Assessed:** {ts}
**Method:** OWASP MASVS v2 / MASTG static + dynamic (client-side only)
{framework}{engagement}{branding_header}
_{honesty_note}_

{executive_summary}{compare_section}## 1. Summary

| Severity | Count |
|---|---|
{sev_table}

**Risk score: {score}/100** — {rating}{posture_grade_suffix}

_{score_legend}_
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
{owasp_top10_section}{compliance_section}
## 3. Positive controls / public configuration

{positives}

## 4. Findings

{cvss_disclaimer}{findings}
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
{framework_limit}{third_party_limit}{static_limit}{suppressed}{arbitration_section}{sbom_section}{analyst_review_section}{appendix_b}{branding_footer}
"""

IOS_TEMPLATE = """# Security Assessment Report — {pkg}

**Target:** {pkg} ({version})
**IPA:** `{apk}`
**SHA-256:** `{sha}`
{identity_lines}**Assessed:** {ts}
**Method:** OWASP MASVS v2 / MASTG static + dynamic (client-side only)
{framework}{engagement}{branding_header}
_{honesty_note}_

{executive_summary}{compare_section}## 1. Summary

| Severity | Count |
|---|---|
{sev_table}

**Risk score: {score}/100** — {rating}{posture_grade_suffix}

_{score_legend}_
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
{owasp_top10_section}{compliance_section}
## 3. Positive controls / public configuration

{positives}

## 4. Findings

{cvss_disclaimer}{findings}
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
{framework_limit}{third_party_limit}{static_limit}{suppressed}{arbitration_section}{sbom_section}{analyst_review_section}{appendix_b}{branding_footer}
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


def _branding_header(cfg: C.Config | dict | None = None) -> str:
    """Byline block naming the configured organization ("" when unbranded).

    Rendered in the header, after the engagement lines, so a report carries
    the assessor's identity only when `report.branding.organization_name` is
    set — the default stays client-safe with no byline at all.
    """
    org = _branding_fields(cfg).get("organization_name")
    return f"\n**Prepared by:** {org}\n" if org else ""


def _branding_footer(cfg: C.Config | dict | None = None) -> str:
    """Footer block for the configured footer text ("" when unbranded).

    Rendered as a blockquote at the very end of the document, which both the
    Markdown report and the HTML/PDF conversion (muted, bordered quote)
    present as a footer.
    """
    text = _branding_fields(cfg).get("footer_text")
    return f"\n> {text}\n" if text else ""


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
    iso_raw = capture.get("isolation")
    iso = iso_raw if isinstance(iso_raw, dict) else {}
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
    attr_raw = capture.get("attribution")
    attr = attr_raw if isinstance(attr_raw, dict) else {}
    counts_raw = capture.get("counts")
    counts = counts_raw if isinstance(counts_raw, dict) else {}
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
    trust_raw = rec.get("trust")
    trust = trust_raw if isinstance(trust_raw, dict) else {}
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
    pin_raw = view.get("pinning")
    pin = pin_raw if isinstance(pin_raw, dict) else {}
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


def _controls_of(f: dict) -> list[str]:
    """The (cleaned) MASVS control ids a finding reports against.

    A finding mapped to several MASVS controls counts under each of them:
    flattening to a single control under-counted every other control the rule
    covers (``to_v1`` preserves the full list in ``masvs_controls``).
    """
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


def _masvs_table(findings: list[dict]) -> str:
    """Findings grouped by MASVS control with the worst severity per control.

    Controls whose only findings were suppressed are still listed, marked
    `accepted risk`, so the table mirrors what was tested and decided.
    """
    active_by: dict[str, list[dict]] = {}
    suppressed_by: dict[str, list[dict]] = {}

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
        defects = [f for f in fs if not _is_positive(f) and not _is_refuted(f)]
        positives = [f for f in fs if _is_positive(f)]
        refuted = [f for f in fs if not _is_positive(f) and _is_refuted(f)]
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
        if defects and C.SEV_ORDER.get(worst, 0) > C.SEV_ORDER.get("info", 0):
            verdict = "fail"
        elif defects:
            verdict = "info"
        elif positives:
            verdict = "positive"
        elif numsup:
            verdict = "accepted risk"
        elif refuted:
            verdict = "refuted"
        else:
            verdict = "info"
        examples = "; ".join(sorted({_clean_cell(f.get("title")) for f in defects})[:3]) or "—"
        # _clean_cell also on the control id: plugin-supplied `masvs` values are
        # not trusted data, and a `|` or newline would corrupt the table row.
        # _clean_cell already applied when bucketing (see above).
        rows.append(f"| {control} | {len(defects)} | {C.SEV_LABEL.get(worst, worst)} "
                    f"| {verdict} | {examples} |")
    return "\n".join(rows)


# Executive summary bounds: a stakeholder-facing opening section must stay
# scannable, so the priority list and the domain rollup are capped.
_PRIORITY_ITEMS_SHOWN = 5
_PRIORITY_REMEDIATION_CHARS = 240
_DOMAIN_ROWS_SHOWN = 12

# MASVS v2 control ids carry their domain as the prefix (MASVS-NETWORK-1);
# anything else (plugin-supplied or legacy shapes) is grouped verbatim so no
# value is silently dropped from the readiness rollup.
_MASVS_DOMAIN_RE = re.compile(r"^(MASVS-[A-Z]+)-\d+$", re.IGNORECASE)

# Plain-language consequence of a stage not running, for non-developer
# readers.  Each phrase restates what the stage covers (``coverage.py:
# STAGE_COVERS``) as the gap its absence leaves; it never asserts a result.
_STAGE_GAP_PHRASES = {
    "inventory": "the app's identity and signing metadata were not verified",
    "static": "the app's code, manifest, resources and native libraries were not scanned",
    "sca": "bundled libraries were not checked against known vulnerability databases",
    "mobsf": "the second static engine's independent cross-check did not run",
    "dynamic": "the app was not exercised at runtime, so behaviour that only appears while it runs was not observed",
    "zap": "network traffic was not observed through the passive proxy",
}


def _masvs_domain(control: str) -> str:
    """The MASVS v2 domain of a control id (``MASVS-NETWORK-1`` -> ``MASVS-NETWORK``)."""
    m = _MASVS_DOMAIN_RE.match(control.strip())
    return m.group(1) if m else control


def _highest_cvss(
    findings: list[dict],
    *,
    use_heuristic: bool = False,
) -> tuple[float, str | None, bool] | None:
    """The highest resolved CVSS base score in ``findings``, with vector and heuristic flag."""
    best: tuple[float, str | None, bool] | None = None
    for f in findings:
        cvss, vec, is_h = _resolve_finding_cvss(f, use_heuristic=use_heuristic)
        if cvss is not None and (
            best is None
            or cvss > best[0]
            or (cvss == best[0] and best[2] and not is_h)
        ):
            best = (cvss, vec, is_h)
    return best


def _exec_priority_sort_key(f: dict, *, use_heuristic_cvss: bool = False) -> tuple:
    """Priority order for remediation items: severity, CVSS, confidence, rule id."""
    cvss, _vec, _is_h = _resolve_finding_cvss(f, use_heuristic=use_heuristic_cvss)
    conf = str(f.get("confidence", "potential")).lower()
    return (
        -C.SEV_ORDER.get(str(f.get("severity", "info")), 0),
        -(cvss if cvss is not None else -1.0),
        -CONF_RANK.get(conf, CONF_RANK.get("info", 0)),
        _clean_prose(f.get("rule_id")),
    )


def _exec_priority_item(
    f: dict,
    *,
    use_heuristic_cvss: bool = False,
    anchor: str | None = None,
) -> str:
    """One priority-action bullet for the executive summary.

    A single Markdown list item by contract: the HTML converter folds
    consecutive paragraph lines into one run, so the item (and its
    remediation guidance) must live on one line to keep its structure in
    both output formats.
    """
    f = redact_finding(f)
    sev = str(f.get("severity", "info"))
    sev_label = C.SEV_LABEL.get(sev, sev)
    conf = str(f.get("confidence", "potential"))
    cvss, vec, is_h = _resolve_finding_cvss(f, use_heuristic=use_heuristic_cvss)
    bits = [f"{sev_label} severity", f"{_clean_prose(conf)} confidence"]
    if cvss is not None:
        h_tag = " heuristic" if is_h else ""
        bits.append(f"CVSS {cvss:.1f}{h_tag}" + (f" (`{_prose_code(vec)}`)" if vec else ""))
    rid = _prose_code(f.get("rule_id"))
    title = _clean_cell(f.get("title"))
    if title in ("n/a", ""):
        title = "Untitled finding"
    if anchor:
        link_label = title.replace("[", "").replace("]", "").replace("*", "")
        heading_part = f"**[{link_label}](#{anchor})**"
    else:
        heading_part = f"**{title}**"
    # The bits are each built from fixed vocabulary, cleaned prose, numeric
    # scores, or code-spanned vectors already; a second _clean_cell pass here
    # would strip the vector's backtick span, so they join directly.
    line = f"- {heading_part} ({_clean_cell(rid)}) — " + ", ".join(bits)
    loc = _prose_code(f.get("location"))
    if loc:
        line += f" — `{loc}`"
    rem = _clean_prose(f.get("remediation"))
    if rem:
        if len(rem) > _PRIORITY_REMEDIATION_CHARS:
            rem = rem[:_PRIORITY_REMEDIATION_CHARS].rstrip() + "… (truncated)"
        line += f" — Remediation: {rem}"
    return line


def _exec_domain_rows(
    primary: list[dict],
    positives: list[dict],
) -> list[tuple[str, int, str, int]]:
    """Roll the §1/§3 populations up into per-domain readiness rows.

    Returns ``(domain, defects, worst raw severity, observed controls)``
    tuples sorted by worst severity, then defect count, then domain name —
    the same ordering principle the report uses everywhere (worst first).
    The raw severity is kept unlabelled so the sort cannot confuse the
    display label with the ordering value.
    """
    defects_by: dict[str, list[dict]] = {}
    positive_domains: dict[str, int] = {}
    for f in primary:
        for control in _controls_of(f):
            defects_by.setdefault(_masvs_domain(control), []).append(f)
    for f in positives:
        for control in _controls_of(f):
            domain = _masvs_domain(control)
            positive_domains[domain] = positive_domains.get(domain, 0) + 1
    rows: list[tuple[str, int, str, int]] = []
    for domain in sorted(set(defects_by) | set(positive_domains)):
        defects = defects_by.get(domain, [])
        worst = max(
            (str(f.get("severity", "info")) for f in defects),
            key=lambda s: C.SEV_ORDER.get(s, 0),
            default="info",
        )
        rows.append((domain, len(defects), worst, positive_domains.get(domain, 0)))
    rows.sort(key=lambda r: (
        -C.SEV_ORDER.get(r[2], 0), -r[1], _clean_cell(r[0])))
    return rows


def _coverage_caveat(coverage_status: dict | None, stale_days: int) -> str:
    """Plain-language sentence on which assessment stages ran and which did not.

    Restates the §1.1 stage table for non-developer readers: ran/not-run,
    failed, and stale stages, each with the consequence of the gap.  Never
    asserts a result — a stage that did not run is a gap, not a pass.
    """
    status = coverage_status if isinstance(coverage_status, dict) else {}
    if not status:
        return "Stage-coverage information was not available for this run."
    ran = [str(s["stage"]) for s in status.values()
           if s.get("ran") and isinstance(s.get("stage"), str)]
    not_run: list[str] = []
    failed: list[str] = []
    for s in status.values():
        if s.get("ran") or not isinstance(s.get("stage"), str):
            continue
        st = s.get("status")
        reason = _clean_cell(COV._clean_reason(s.get("reason"), escape_pipes=False)) \
            if s.get("reason") else ""
        if st in ("error", "timeout", "unavailable"):
            failed.append(f"{s['stage']} ({reason})" if reason else s["stage"])
        else:
            not_run.append(s["stage"])
    stale = [str(s["stage"]) for s in status.values()
             if s.get("stale") and isinstance(s.get("stage"), str)]
    parts: list[str] = []
    if ran:
        parts.append(
            f"{len(ran)} of {len(status)} assessment stages ran ({', '.join(sorted(ran))})"
        )
    if not_run:
        gaps = "; ".join(
            f"{stage} — {_STAGE_GAP_PHRASES.get(stage, 'its surfaces were not assessed')}"
            for stage in sorted(not_run))
        parts.append(f"not run: {gaps}")
    if failed:
        gaps = "; ".join(
            f"{stage} — {_STAGE_GAP_PHRASES.get(stage.split(' (')[0], 'its surfaces were not assessed')}"
            for stage in failed)
        parts.append(f"failed: {gaps}")
    if stale:
        parts.append(
            f"results for {', '.join(sorted(stale))} are older than {stale_days} days "
            f"and may no longer describe this build"
        )
    sentence = "; ".join(parts) + "." if parts else \
        f"no assessment stage results were available (staleness window: {stale_days} days)."
    return (
        f"{sentence} A stage that did not run leaves its surfaces untested — "
        "the absence of findings there is not evidence of safety."
    )


def executive_summary(
    primary: list[dict],
    score: int,
    rating: str,
    coverage_status: dict | None,
    positives: list[dict] | None = None,
    cfg: C.Config | dict | None = None,
    *,
    max_priority_items: int = _PRIORITY_ITEMS_SHOWN,
    finding_anchors: dict[int, str] | None = None,
) -> str:
    """Render the executive summary section for non-developer stakeholders.

    Every value is derived from populations the report already counts:
    ``primary`` is the §1 defect population, ``score``/``rating`` the §1 risk
    line, ``coverage_status`` the §1.1 stage table, and ``positives`` the §3
    positive controls.  The prose adds ordering and plain-language caveats
    only — it never invents findings, severities, or assurances of safety.
    Rendered as Markdown ahead of §1 so both the Markdown report and the
    HTML print layout (which converts the same Markdown) carry it.
    """
    primary = [f for f in (primary or []) if isinstance(f, dict)]
    positives = [f for f in (positives or []) if isinstance(f, dict)]
    lines: list[str] = ["## Executive summary", ""]
    use_h_cvss = cvss_enabled(cfg)
    cvss, vec, is_h_cvss = _highest_cvss(primary, use_heuristic=use_h_cvss) or (None, None, False)
    posture = (
        f"**Risk posture:** risk score {int(score)}/100 — {_clean_cell(str(rating))}"
        f" (posture grade {posture_grade(str(rating))})"
    )
    if cvss is not None:
        h_label = " heuristic" if is_h_cvss else ""
        posture += (f". Highest CVSS base score among the reported findings: {cvss:.1f}{h_label}"
                    + (f" (`{_prose_code(vec)}`)" if vec else ""))
    posture += "."
    lines.append(posture)
    lines.append("")
    # The score is penalty-based, so a low number means high risk; state the
    # scale direction beside the score so it cannot be read as a health score.
    lines.append(f"_{SCORE_LEGEND}_")
    lines.append("")

    # Priority actions carry actionable severities only: informational
    # entries (inventories, observations) are §4 material, not remediation
    # priorities, so they never headline the stakeholder list.
    actionable = [
        f for f in primary
        if C.SEV_ORDER.get(str(f.get("severity", "info")), 0) > C.SEV_ORDER["info"]
    ]
    ranked = sorted(actionable, key=lambda f: _exec_priority_sort_key(f, use_heuristic_cvss=use_h_cvss))
    if ranked:
        shown = ranked[:max(1, int(max_priority_items))]
        lines.append("**Priority actions:**")
        lines.append("")
        lines.extend(
            _exec_priority_item(
                f,
                use_heuristic_cvss=use_h_cvss,
                anchor=(finding_anchors.get(id(f)) if finding_anchors else None),
            )
            for f in shown
        )
        if len(primary) > len(shown):
            lines.append("")
            lines.append(f"_{len(primary) - len(shown)} further finding(s) are itemised in §4._")
    else:
        lines.append(
            "**Priority actions:** none — no findings at an actionable severity were "
            "reported (informational entries, if any, are itemised in §4)."
        )
    lines.append("")

    domain_rows = _exec_domain_rows(primary, positives)
    if domain_rows:
        lines.append("**MASVS domain readiness:**")
        lines.append("")
        lines.append("| Domain | Defects | Worst severity | Controls observed |")
        lines.append("|---|---|---|---|")
        lines.extend(
            f"| {_clean_cell(domain)} | {defects} | {C.SEV_LABEL.get(worst, worst) if defects else '—'} "
            f"| {observed} |"
            for domain, defects, worst, observed in domain_rows[:_DOMAIN_ROWS_SHOWN]
        )
        hidden = len(domain_rows) - _DOMAIN_ROWS_SHOWN
        if hidden > 0:
            lines.append(f"| _(+{hidden} further domain(s) in §2)_ | | | |")
        lines.append("")
        lines.append(
            "_Readiness is per observed domain only: a domain with no defect "
            "was not proven safe, and domains absent here were not exercised "
            "by this assessment (see §2 for the per-control detail)._"
        )
        lines.append("")

    lines.append(f"**Assessment coverage:** {_coverage_caveat(coverage_status, _stale_after_days(cfg))}")
    lines.append("")
    # Trailing blank line so the next template heading (§1) keeps its blank
    # separator when the placeholder is immediately followed by text.
    lines.append("")
    return "\n".join(lines)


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
    corr_raw = f.get("correlation")
    corr = corr_raw if isinstance(corr_raw, dict) else {}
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


def _remex_fence(language: str, code: str) -> str:
    """Render one catalog snippet as a language-tagged fenced code block.

    The snippet is catalog-authored but still passes through ``C.redact()`` as
    defence in depth (every text reaching a report does), and the fence is one
    backtick longer than the longest backtick run inside the payload so a
    future snippet edit can never close the block early.
    """
    text = C.redact(code).strip("\n")
    longest_run = max((len(m.group(0)) for m in re.finditer(r"`+", text)), default=0)
    fence = "`" * max(3, longest_run + 1)
    return f"{fence}{language}\n{text}\n{fence}"


def _remediation_example_block(f: dict) -> str:
    """Optional before/after secure-coding snippets for the finding's rule.

    Snippets come from the vendored ``catalog/remediation_examples.json``;
    rules without an entry render nothing, so the report only grows where
    guidance exists.  The intro paragraph and the exact label paragraphs are
    structural markers the HTML renderer pairs with the following code blocks.
    """
    ex = REMEX.examples_for(f.get("rule_id"))
    if not ex:
        return ""
    lang = REMEX.language_label(ex["language"])
    # Built from the shared prefix so the HTML renderer's marker match can
    # never drift from what this emitter produces.
    intro = f"{_REMEX_INTRO_PREFIX}{lang}):** insecure vs. secure pattern."
    note = _clean_prose(ex.get("note"))
    if note:
        intro += f" — {note}"
    # Leading blank line: the block follows the last metadata bullet, and the
    # empty element makes the intro a standalone paragraph instead of a lazy
    # continuation of that bullet in strict Markdown readers.
    parts = [
        "",
        "",
        intro,
        "",
        _REMEX_INSECURE_LABEL,
        _remex_fence(ex["language"], ex["insecure"]),
        "",
        _REMEX_SECURE_LABEL,
        _remex_fence(ex["language"], ex["secure"]),
    ]
    return "\n".join(parts)


def _block_title(f: dict) -> str:
    """Compute the rendered §4 heading title (without index prefix) for a redacted finding."""
    reach_val = str(f.get("reachability") or "").strip()
    reach_note = str(f.get("reachability_annotation") or "").strip()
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
        reach_msg = _clean_prose(reach_msg)
        if reach_msg:
            reach_suffix = f" {reach_msg}"
    clean_title = _clean_cell(f.get("title"))
    if clean_title in ("n/a", ""):
        clean_title = "Untitled finding"
    return f"{clean_title}{reach_suffix}"


_PRE_FINDING_SLUGS: tuple[str, ...] = (
    "executive-summary",
    "comparison-with-previous-run",
    "1-summary",
    "1-1-stage-coverage",
    "2-coverage-by-masvs-control",
    "3-positive-controls-public-configuration",
    "4-findings",
)


def _build_finding_anchors(primary: list[dict]) -> dict[int, str]:
    """Build ``{id(finding): heading_slug}`` matching ``_block()`` headings in §4.

    Pre-seeds ``seen`` with the fixed headings emitted ahead of §4 so a
    finding whose numbered title collides with an earlier section heading
    (e.g. finding ``#1`` titled ``Summary``) receives the same deduplicated
    slug as the HTML renderer.
    """
    seen: dict[str, int] = {slug: 1 for slug in _PRE_FINDING_SLUGS}
    anchors: dict[int, str] = {}
    for idx, f in enumerate(primary, 1):
        if not isinstance(f, dict):
            continue
        rf = redact_finding(f)
        anchors[id(f)] = _heading_slug(f"{idx}. {_block_title(rf)}", seen)
    return anchors


def render_compare_summary_markdown(diff: dict | None) -> str:
    """Render a concise Markdown diff summary right after the Executive Summary.

    Returns ``""`` when *diff* is ``None`` or not a mapping, keeping default
    reports byte-identical when ``--compare`` is not used.
    """
    if not isinstance(diff, dict) or not diff:
        return ""
    s_raw = diff.get("summary")
    summary = s_raw if isinstance(s_raw, dict) else {}
    lines = [
        "## Comparison with previous run",
        "",
        "| Metric | Count |",
        "|---|---|",
    ]
    for label, key in (
        ("New", "new"),
        ("Fixed", "fixed"),
        ("Regressed", "regressed"),
        ("Improved", "improved"),
        ("Unchanged", "unchanged"),
        ("Unmeasured", "unmeasured"),
    ):
        val = summary.get(key, 0)
        count = int(val) if isinstance(val, (int, float)) and not isinstance(val, bool) else 0
        lines.append(f"| {label} | {count} |")
    delta_raw = diff.get("score_delta")
    if isinstance(delta_raw, (int, float)) and not isinstance(delta_raw, bool):
        delta = int(delta_raw)
        sign = "+" if delta > 0 else ""
        lines.append("")
        lines.append(f"**Score delta:** {sign}{delta}")
    churn = diff.get("identity_churn")
    if isinstance(churn, list) and churn:
        lines.append("")
        lines.append(f"**Identity churn:** {len(churn)} finding(s)")
    stage_changes = diff.get("stage_coverage_changes")
    if isinstance(stage_changes, list) and stage_changes:
        lines.append("")
        lines.append("**Stage coverage changes:**")
        for entry in stage_changes[:10]:
            lines.append(f"- {_clean_prose(entry)}")
    lines.append("")
    lines.append("")
    return "\n".join(lines)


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
    cvss_val, cvss_vec, is_h_cvss = _resolve_finding_cvss(f, use_heuristic=cvss_enabled(cfg))
    if cvss_val is not None:
        h_tag = " heuristic" if is_h_cvss else ""
        cve = f" (CVSS {cvss_val:.1f}{h_tag}, `{_prose_code(cvss_vec)}`)" if cvss_vec else f" (CVSS {cvss_val:.1f}{h_tag})"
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
    extra_raw = f.get("extra")
    f_extra = extra_raw if isinstance(extra_raw, dict) else {}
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
    # Tolerate malformed shapes: compare inputs include operator-supplied
    # snapshot files, so a truthy non-dict arbitration field must degrade to
    # "no arbitration" instead of raising AttributeError — the same posture
    # as report_score._is_refuted and the SARIF renderer.
    arb_raw = f.get("arbitration")
    arb = arb_raw if isinstance(arb_raw, dict) else {}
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
    corrob_raw = f.get("corroboration")
    corrob = corrob_raw if isinstance(corrob_raw, dict) else {}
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
        ev_parts: list[str] = []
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
    corr_raw = f.get("correlation")
    corr = corr_raw if isinstance(corr_raw, dict) else {}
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
        ev_parts = []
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
    title = _block_title(f)
    note_line = f"\n- **Note:** {_clean_prose(f.get('note'))}" if f.get("note") else ""
    remex_block = _remediation_example_block(f)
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
- **Evidence:** {ev}{cve}{extra}{metadata}{snip}{note_line}{review_lines}{remex_block}
"""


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
        "executive_summary",
        "compare_section",
        "branding_header",
        "branding_footer",
        "owasp_top10_section",
        "compliance_section",
        "cvss_disclaimer",
    })

    def __missing__(self, key: str) -> str:
        if key not in self._OPTIONAL_KEYS:
            C.warn(f"report template missing expected context key: '{key}'")
        return ""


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
    "executive_summary",
    "compare_section",
    "owasp_top10_section",
    "compliance_section",
    "cvss_disclaimer",
})


def _any_heuristic_cvss(findings: list[dict], cfg: C.Config | dict | None = None) -> bool:
    if not cvss_enabled(cfg):
        return False
    return any(
        isinstance(f, dict)
        and _resolve_finding_cvss(f, use_heuristic=True)[2]
        for f in findings
    )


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
        # Score legibility: derive the posture grade and scale legend from
        # the rating the context already carries when the caller did not
        # supply them, so every markdown render states the scale beside the
        # score.  Without a rating no grade is invented and the suffix
        # renders as nothing.
        grade_val = str(safe_ctx.get("posture_grade") or "")
        if not grade_val:
            rating_val = str(safe_ctx.get("rating") or "")
            grade_val = posture_grade(rating_val) if rating_val else ""
        safe_ctx["posture_grade_suffix"] = f" — posture grade {grade_val}" if grade_val else ""
        if "score_legend" not in safe_ctx:
            safe_ctx["score_legend"] = SCORE_LEGEND
        # Opt-in branding: the byline and footer come from `report.branding`,
        # never from the caller's context, so a caller cannot inject branding
        # a run's configuration did not ask for.  Unset fields render nothing.
        safe_ctx["branding_header"] = _branding_header(cfg)
        safe_ctx["branding_footer"] = _branding_footer(cfg)
        # Opt-in report overlays (OWASP Top 10, compliance mappings, and the
        # heuristic CVSS disclaimer): empty strings when disabled so default
        # renders stay byte-identical.
        if "owasp_top10_section" not in safe_ctx:
            safe_ctx["owasp_top10_section"] = render_owasp_top10_markdown(findings, cfg=cfg)
        if "compare_section" not in safe_ctx:
            diff_raw = context.get("compare_diff")
            safe_ctx["compare_section"] = render_compare_summary_markdown(
                diff_raw if isinstance(diff_raw, dict) else None
            )
        if "compliance_section" not in safe_ctx:
            safe_ctx["compliance_section"] = render_compliance_markdown(findings, cfg=cfg)
        if "cvss_disclaimer" not in safe_ctx:
            leads_raw = context.get("potential_leads")
            leads_list = leads_raw if isinstance(leads_raw, list) else []
            sdk_raw = context.get("sdk_findings_list")
            sdk_list = sdk_raw if isinstance(sdk_raw, list) else []
            if (
                _any_heuristic_cvss(findings, cfg=cfg)
                or _any_heuristic_cvss(leads_list, cfg=cfg)
                or _any_heuristic_cvss(sdk_list, cfg=cfg)
            ):
                safe_ctx["cvss_disclaimer"] = f"_{CVSS_HEURISTIC_DISCLAIMER}_\n\n"
            else:
                safe_ctx["cvss_disclaimer"] = ""
        tmpl = IOS_TEMPLATE if str(safe_ctx.get("platform") or "").strip().lower() == "ios" else TEMPLATE
        return tmpl.format_map(_SafeDict(safe_ctx))
    lines = ["# SecAudit Report", "", f"Total findings: {len(findings)}", ""]
    if _any_heuristic_cvss(findings, cfg=cfg):
        lines.extend([f"_{CVSS_HEURISTIC_DISCLAIMER}_", ""])
    owasp_md = render_owasp_top10_markdown(findings, cfg=cfg)
    if owasp_md:
        lines.append(owasp_md)
    comp_md = render_compliance_markdown(findings, cfg=cfg)
    if comp_md:
        lines.append(comp_md)
    for i, f in enumerate(findings, 1):
        lines.append(_block(f, i, cfg=cfg))
    return "\n".join(lines)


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
