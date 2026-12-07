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
    _evidence_locations_cap,
    _format_weight,
    _is_positive,
    _occurrence_count,
    _sources,
)
from .report_score import _sdk_findings_cap, _thirdparty_weight

_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")

TEMPLATE = """# Security Assessment Report — {pkg}

**Target:** {pkg} ({version})
**APK:** `{apk}`
**SHA-256:** `{sha}`
**Assessed:** {ts}
**Method:** OWASP MASVS v2 / MASTG static + dynamic (client-side only)
{framework}{engagement}
_{honesty_note}_

## 1. Summary

| Severity | Count |
|---|---|
{sev_table}

**Risk score: {score}/100** — {rating}

### 1.1 Stage coverage

{coverage}

_Stages marked **not run** (or stale) were not part of this result; absent
evidence is not evidence of absence._{coverage_notes}{dynamic_coverage}{control_coverage}{rule_summary}

## 2. Coverage by MASVS control

{masvs_table}

_No failures for a control means no defect was *detected*, not that the
control was exhaustively verified; "positive" rows are controls observed in
the app (for example `CertificatePinner` or encrypted DataStore in use)._

## 3. Positive controls / public configuration

{positives}

## 4. Findings

{findings}
{third_party}
{reachability_summary}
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
{framework_limit}{third_party_limit}{static_limit}{suppressed}{arbitration_section}{sbom_section}{appendix_b}
"""

IOS_TEMPLATE = """# Security Assessment Report — {pkg}

**Target:** {pkg} ({version})
**IPA:** `{apk}`
**SHA-256:** `{sha}`
**Assessed:** {ts}
**Method:** OWASP MASVS v2 / MASTG static + dynamic (client-side only)
{framework}{engagement}
_{honesty_note}_

## 1. Summary

| Severity | Count |
|---|---|
{sev_table}

**Risk score: {score}/100** — {rating}

### 1.1 Stage coverage

{coverage}

_Stages marked **not run** (or stale) were not part of this result; absent
evidence is not evidence of absence._{coverage_notes}{dynamic_coverage}{control_coverage}{rule_summary}

## 2. Coverage by MASVS control

{masvs_table}

_No failures for a control means no defect was *detected*, not that the
control was exhaustively verified; "positive" rows are controls observed in
the app (for example encrypted Mach-O binary or biometric Keychain ACLs in use)._

## 3. Positive controls / public configuration

{positives}

## 4. Findings

{findings}
{third_party}
{reachability_summary}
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
{framework_limit}{third_party_limit}{static_limit}{suppressed}{arbitration_section}{sbom_section}{appendix_b}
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


def _zap_scope_note(cfg: C.Config | dict | None = None) -> str:
    """Describe the passive proxy's declared observation boundary."""
    # Local import keeps report rendering decoupled from the ZAP controller.
    from . import zap as Z
    scope = Z.configured_scope(cfg=cfg)
    if scope == "observed":
        return ("**observed hosts** — every host contacted by the app under test "
                "on the authorised device/emulator, not a pre-declared target list")
    # Reserved for a future declared-scope vocabulary; today only "observed"
    # is valid, so configured_scope never returns anything else.
    return f"**{scope}**"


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
            notes.append(
                f"cross-platform assets ({xp.get('framework', 'unknown')}): "
                f"{xp.get('artifacts_scanned', 0)}/{xp.get('artifacts_found', 0)} artifact(s), "
                f"text={xp.get('text_scanned_bytes', 0)}B, "
                f"binary_strings={xp.get('binary_strings_scanned_bytes', 0)}B, "
                f"opaque={xp.get('opaque_bytes', 0)}B, "
                f"cap_skipped={xp.get('skipped_cap_bytes', 0)}B"
            )
    if not notes:
        return ""
    return "".join(f"- Static coverage limitation: {C.redact(n)}.\n" for n in notes)


def _masvs_table(findings: list[dict]) -> str:
    """Findings grouped by MASVS control with the worst severity per control.

    Controls whose only findings were suppressed are still listed, marked
    `accepted risk`, so the table mirrors what was tested and decided.
    """
    active_by: dict[str, list[dict]] = {}
    suppressed_by: dict[str, list[dict]] = {}
    for f in findings:
        if f.get("suppressed"):
            suppressed_by.setdefault(str(f.get("masvs") or "unmapped"), []).append(f)
        else:
            active_by.setdefault(str(f.get("masvs") or "unmapped"), []).append(f)
    controls = sorted(set(active_by) | set(suppressed_by))
    if not controls:
        header = "| Control | Findings | Worst severity | Result | Examples |"
        return header + "\n|---|---|---|---|---|\n| unmapped | 0 | — | — | — |"
    rows = ["| Control | Findings | Worst severity | Result | Examples |",
            "|---|---|---|---|---|"]
    for control in controls:
        fs = active_by.get(control, [])
        numsup = len(suppressed_by.get(control, []))
        defects = [f for f in fs if not _is_positive(f)]
        positives = [f for f in fs if _is_positive(f)]
        everything = fs + suppressed_by.get(control, [])
        worst = max((str(f.get("severity", "info")) for f in everything),
                    key=lambda s: C.SEV_ORDER.get(s, 0))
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
        rows.append(f"| {control} | {len(defects)} | {C.SEV_LABEL.get(worst, worst)} "
                    f"| {verdict} | {examples} |")
    return "\n".join(rows)


def _appendix_b(
    potential_leads: list[dict],
    weights: dict[str, float],
    include_potential: bool = False,
    cfg: C.Config | dict | None = None,
) -> str:
    """Render Appendix B listing heuristic potential leads segregated from primary findings."""
    pot_w = weights.get("potential", 0.35)
    policy = (
        f"Potential findings represent heuristic leads that carry reduced weight ({_format_weight(pot_w)}) "
        "in the risk score and cannot gate the build."
    )
    if include_potential:
        return (
            "\n## Appendix B — Analyst triage (unverified leads)\n\n"
            "**Count:** 0 (all leads included in primary findings via `--include-potential`)\n\n"
            f"_{policy}_\n\n"
            "None.\n"
        )
    count = len(potential_leads)
    blocks = "\n".join(_block(f, i, cfg=cfg) for i, f in enumerate(potential_leads, 1)) if potential_leads else "None.\n"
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

        blocks = "\n".join(_block(f, idx + i, cfg=cfg) for i, f in enumerate(itemised))
        idx += len(itemised)
        cap_note = f"\n_{omitted} findings in {pkg_name} not itemised (cap {cap})._\n" if omitted > 0 else ""
        pkg_blocks.append(
            f"### {pkg_name} ({total} finding(s) — {sev_summary})\n\n"
            f"{blocks}"
            f"{cap_note}"
        )

    w_str = _format_weight(weight)
    return (
        "\n## 4.1 Third-Party Dependencies\n\n"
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
        return str(f.get("source") or "static")
    order_idx = {name: i for i, name in enumerate(_SOURCE_DISPLAY_ORDER)}
    ordered = sorted(srcs, key=lambda s: (order_idx.get(s, 99), s))
    badges = " + ".join(f"{_PROVENANCE_ICONS.get(s, '🔹')} {s}" for s in ordered)
    return f"{badges} (source: {'+'.join(ordered)})"


def _block(f: dict, idx: int, cfg: C.Config | dict | None = None) -> str:
    # Everything that reaches a report passes through common.redact(): ZAP
    # alerts embed the request URL (whose query string can carry ?token=...)
    # and ZAP's own evidence text, and evidence lines are built by every
    # engine.  Redaction is idempotent, so this is applied regardless of the
    # rule, on top of static.py's scan-time snippet redaction.
    f = redact_finding(f)
    loc = str(f.get("location") or "")
    ev = str(f.get("evidence") or "")
    # Dynamic findings carry the hooked method/class; keep it visible even
    # after the finding was canonicalised onto a static rule id.
    detail = f.get("method") or f.get("cls")
    if detail:
        ev += f" [runtime call: {C.redact(str(detail))}]"
    snip = (f.get("snippet") or "").strip()
    if snip:
        snip = C.redact(snip)
        snip = f"\n```text\n{snip[:600]}\n```"
    cve = f" (CVSS {f.get('cvss')})" if f.get("cvss") else ""
    cap = _evidence_locations_cap(cfg=cfg)
    files = f.get("files") or []
    extra = ""
    if files:
        safe_files = [str(x).replace("`", "'") for x in files[:cap]]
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
        for item in raw_locs[:cap]:
            if not isinstance(item, dict) or not item.get("file"):
                continue
            fname = str(item["file"]).replace("`", "'")
            line = item.get("line")
            more.append(f"`{fname}:{line}`" if line else f"`{fname}`")
        if more:
            trunc_note = f" _(truncated; cap {cap})_" if is_loc_trunc else ""
            extra += "\n**More:** " + ", ".join(more) + trunc_note
        elif is_loc_trunc:
            extra += f"\n**More:** _(additional locations truncated; cap {cap})_"
    elif is_loc_trunc:
        extra += f"\n**More:** _(additional locations truncated; cap {cap})_"

    cwe = f.get("cwe") or f.get("cwes") or ""
    if isinstance(cwe, (list, tuple)):
        cwe = ", ".join(str(c.get("id") if isinstance(c, dict) else c) for c in cwe)
    lines = []
    for label, key in (("CWE", None), ("Description", "description"),
                       ("Impact", "impact"), ("Remediation", "remediation"),
                       ("Verification", "verify")):
        value = cwe if key is None else f.get(key)
        if value:
            lines.append(f"- **{label}:** {value}")
    arb = f.get("arbitration") or {}
    arb_state = arb.get("state")
    if arb_state == "corroborated":
        lines.append(f"- **Arbitration:** Corroborated by runtime observation ({C.redact(str(arb.get('evidence')))})")
    elif arb_state == "refuted_by_observation":
        lines.append(f"- **Arbitration:** Downgraded from {arb.get('original_severity')} based on runtime observation ({C.redact(str(arb.get('evidence')))})")
    corr = f.get("correlation") if isinstance(f.get("correlation"), dict) else {}
    if corr.get("state") == "linked":
        tier_label = C.redact(str(corr.get("match_tier") or "linked"))
        join_key = C.redact(str(corr.get("join_key") or ""))
        join_suffix = f" (join: `{join_key}`)" if join_key else ""
        lines.append(f"- **Correlation:** Linked static+dynamic evidence via {tier_label}{join_suffix}")
    if f.get("needs_review") or corr.get("needs_review") or corr.get("state") in ("conflicting", "ambiguous"):
        rev_reason = C.redact(str(corr.get("reason") or "conflicting or ambiguous correlation requires manual review"))
        lines.append(f"- **Review Status:** `needs_review` — {rev_reason}")
    reach_val = str(f.get("reachability") or "").strip()
    reach_note = str(f.get("reachability_annotation") or "").strip()
    if reach_val and reach_val != "unknown" and reach_val != "permission_not_declared":
        r_text = f"`{C.redact(reach_val)}`" + (f" — {C.redact(reach_note)}" if reach_note else "")
        lines.append(f"- **Reachability:** {r_text}")
    elif reach_note and reach_val != "permission_not_declared":
        lines.append(f"- **Reachability:** {C.redact(reach_note)}")
    tb_val = str(f.get("trust_boundary") or "").strip()
    tb_note = str(f.get("trust_boundary_annotation") or "").strip()
    if tb_val or tb_note:
        tb_text = (f"`{C.redact(tb_val)}`" if tb_val else "") + (
            f" — {C.redact(tb_note)}" if (tb_val and tb_note) else C.redact(tb_note)
        )
        lines.append(f"- **Trust Boundary:** {tb_text}")
    rt_urls = [str(u) for u in (f.get("runtime_webview_urls") or []) if str(u).strip()]
    if rt_urls:
        lines.append(f"- **Runtime WebView URLs:** {', '.join(f'`{C.redact(u)}`' for u in rt_urls[:5])}")
    rt_bridges = [str(b) for b in (f.get("runtime_webview_bridges") or []) if str(b).strip()]
    if rt_bridges:
        lines.append(f"- **Runtime WebView Bridges:** {', '.join(f'`{C.redact(b)}`' for b in rt_bridges[:5])}")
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
        if reach_msg:
            reach_suffix = f" {reach_msg}"
    clean_title = _clean_cell(f.get("title"))
    if clean_title in ("n/a", ""):
        clean_title = "Untitled finding"
    title = f"{clean_title}{reach_suffix}"
    note_line = f"\n- **Note:** {C.redact(str(f['note']))}" if f.get("note") else ""
    alias_line = f"\n- **Also Reported As:** {', '.join(f['also_reported_as'])}" if f.get("also_reported_as") else ""
    occ = _occurrence_count(f)
    occ_line = f"\n- **Occurrences:** {occ}" if occ > 1 else ""
    source_line = _format_source(f)
    return f"""### {idx}. {title}

- **ID:** {f.get('rule_id')}{alias_line}
- **Severity:** {C.SEV_LABEL.get(f.get('severity', 'info'), f.get('severity'))}
- **MASVS:** {f.get('masvs') or '—'}
- **Confidence:** {f.get('confidence', 'potential')}
- **Source:** {source_line}
- **Location:** `{loc}`{occ_line}
- **Evidence:** {ev}{cve}{extra}{metadata}{snip}{note_line}
"""


class RenderResult(NamedTuple):
    """Result of render_app: (report_path, findings)."""
    path: Path
    findings: list[dict]


class _SafeDict(dict):
    _OPTIONAL_KEYS = frozenset({"rule_summary", "control_coverage", "dynamic_coverage", "static_limit", "reachability_summary"})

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
    "suppressed",
    "arbitration_section",
    "sbom_section",
    "positives",
    "masvs_table",
    "control_coverage",
    "dynamic_coverage",
    "rule_summary",
    "coverage",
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
    "masvs_table",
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
    "honesty_note",
    "appendix_b",
})

_NON_METADATA_CONTEXT_KEYS = frozenset({
    "suppressed_findings",
    "potential_leads",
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
        cov_data = dict(raw_ctx.get("coverage_data")) if isinstance(raw_ctx.get("coverage_data"), dict) else {}
        if "dynamic" not in cov_data and isinstance(raw_ctx.get("dynamic_coverage_data"), dict):
            cov_data["dynamic"] = raw_ctx["dynamic_coverage_data"]
        doc["coverage"] = redact_finding(cov_data)
    else:
        if "suppressed_findings" in raw_ctx and isinstance(raw_ctx["suppressed_findings"], list):
            doc["suppressed"] = [redact_finding(_ensure_canonical_v1(f)) for f in raw_ctx["suppressed_findings"]]
        if "potential_leads" in raw_ctx and isinstance(raw_ctx["potential_leads"], list):
            doc["leads"] = [redact_finding(_ensure_canonical_v1(f)) for f in raw_ctx["potential_leads"]]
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

    rule_entry: dict[str, Any] = {
        "id": rule_id,
        "name": re.sub(r"[^A-Za-z0-9_]+", "_", title).strip("_") or rule_id,
        "shortDescription": {"text": title},
        "fullDescription": {"text": desc},
        "defaultConfiguration": {"level": level},
        **({"helpUri": help_uri} if help_uri else {}),
        "properties": {
            "security-severity": (
                "9.0" if sev == "critical"
                else "7.0" if sev == "high"
                else "4.0" if sev == "medium"
                else "2.0"
            ),
            "tags": tags,
        },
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


def render_sarif(findings: list[dict], context: dict | None = None) -> str:
    """Render findings into SARIF 2.1.0 JSON format."""
    sev_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    ctx_platform = str((context or {}).get("platform") or "").strip().lower()
    masvs_taxonomy, masvs_idx = _sarif_masvs_taxonomy()
    sarif_rules: dict[str, dict] = {}
    sarif_results: list[dict] = []

    for raw_f in findings:
        f = redact_finding(raw_f)
        rule_id = str(f.get("rule_id", "UNKNOWN"))
        title = str(f.get("title", rule_id))
        sev = str(f.get("severity", "info")).lower()
        level = sev_map.get(sev, "note")

        if rule_id not in sarif_rules:
            sarif_rules[rule_id] = _sarif_rule_metadata(
                f, rule_id, sev, level, masvs_idx, platform=ctx_platform,
            )

        locations = []
        raw_locs = f.get("locations") or []
        if not raw_locs and f.get("location"):
            raw_locs = [{"file": f.get("location")}]

        for loc in raw_locs:
            if isinstance(loc, dict):
                file_str = str(loc.get("file", "")).strip()
                line_val = loc.get("line")
            else:
                file_str = str(loc).strip()
                line_val = None

            if ":" in file_str and not line_val and not _URI_SCHEME_RE.match(file_str):
                parts = file_str.rsplit(":", 1)
                if parts[1].isdigit():
                    file_str, line_val = parts[0], int(parts[1])

            artifact_loc = {"uri": file_str or "unknown"}
            region: dict = {}
            if line_val:
                try:
                    line_int = int(line_val)
                    if line_int > 0:
                        region["startLine"] = line_int
                except (ValueError, TypeError):
                    pass

            loc_entry: dict = {
                "physicalLocation": {
                    "artifactLocation": artifact_loc,
                }
            }
            if region:
                loc_entry["physicalLocation"]["region"] = region
            locations.append(loc_entry)

        if not locations:
            locations = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": "unknown"}
                }
            }]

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
        disc = _sarif_dynamic_discriminator(f, rule_id, loc_uri)
        fp_src = f"{rule_id}:{loc_uri}:{loc_line}:{disc}" if disc else f"{rule_id}:{loc_uri}:{loc_line}"
        fp_hash = hashlib.sha256(fp_src.encode()).hexdigest()

        result_entry = {
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": f"{title}: {f.get('evidence', '')}" if f.get("evidence") else title
            },
            "locations": locations,
            "partialFingerprints": {
                "primaryLocationHash": fp_hash,
            },
        }
        if len(locations) > 1:
            result_entry["relatedLocations"] = [
                {"id": idx, "physicalLocation": loc["physicalLocation"]}
                for idx, loc in enumerate(locations[1:], 1)
            ]
        explicit_flows = f.get("code_flows") if isinstance(f.get("code_flows"), list) else None
        if explicit_flows:
            flow_locs = [
                {
                    "location": {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(step.get("file") or "unknown")},
                            **({"region": {"startLine": int(step["line"])}} if str(step.get("line") or "").isdigit() and int(step["line"]) > 0 else {}),
                        }
                    }
                }
                for step in explicit_flows
                if isinstance(step, dict)
            ]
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
        corr = f.get("correlation") if isinstance(f.get("correlation"), dict) else None
        needs_rev = bool(f.get("needs_review") or (corr and corr.get("needs_review")))
        res_srcs = sorted(_sources(f))
        reach_prop = str(f.get("reachability") or "").strip()
        reach_note_prop = str(f.get("reachability_annotation") or "").strip()
        tb_prop = str(f.get("trust_boundary") or "").strip()
        tb_note_prop = str(f.get("trust_boundary_annotation") or "").strip()
        rt_urls_prop = [C.redact(str(u)) for u in (f.get("runtime_webview_urls") or []) if str(u).strip()][:5]
        rt_bridges_prop = [C.redact(str(b)) for b in (f.get("runtime_webview_bridges") or []) if str(b).strip()][:5]
        has_reach_props = bool(
            (reach_prop and reach_prop != "unknown")
            or reach_note_prop
            or tb_prop
            or tb_note_prop
            or rt_urls_prop
            or rt_bridges_prop
        )
        if corr or needs_rev or len(res_srcs) > 1 or has_reach_props:
            props: dict[str, Any] = {}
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
    sarif_doc = {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos02/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": driver,
                },
                "taxonomies": [masvs_taxonomy],
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)


def _markdown_to_html(text: str) -> str:
    lines = text.splitlines()
    out = []
    in_code = False
    code_lines = []
    in_table = False
    table_header = True
    in_list = False

    def close_blocks():
        nonlocal in_table, in_list, table_header
        res = []
        if in_table:
            res.append("</table>")
            in_table = False
            table_header = True
        if in_list:
            res.append("</ul>")
            in_list = False
        return res

    for line in lines:
        s = line.strip()
        if s.startswith("```"):
            if in_code:
                out.append("<pre><code>" + html.escape("\n".join(code_lines)) + "</code></pre>")
                code_lines = []
                in_code = False
            else:
                out.extend(close_blocks())
                in_code = True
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
            row = "".join(f"<{tag}>" + html.escape(c) + f"</{tag}>" for c in cells)
            out.append(f"<tr>{row}</tr>")
            continue
        elif in_table:
            out.extend(close_blocks())

        if s.startswith("- "):
            if not in_list:
                out.extend(close_blocks())
                out.append("<ul>")
                in_list = True
            item = html.escape(s[2:])
            item = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", item)
            item = re.sub(r"`([^`]+)`", r"<code>\1</code>", item)
            out.append(f"<li>{item}</li>")
            continue
        elif in_list:
            out.extend(close_blocks())

        if s.startswith("#"):
            out.extend(close_blocks())
            m = re.match(r"^(#+)\s*(.*)$", s)
            if m:
                level = min(6, len(m.group(1)))
                htext = html.escape(m.group(2))
                out.append(f"<h{level}>{htext}</h{level}>")
                continue

        if s.startswith(">"):
            out.extend(close_blocks())
            btext = html.escape(s[1:].strip())
            out.append(f"<blockquote>{btext}</blockquote>")
            continue

        if not s:
            out.extend(close_blocks())
            continue

        out.extend(close_blocks())
        p = html.escape(s)
        p = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", p)
        p = re.sub(r"`([^`]+)`", r"<code>\1</code>", p)
        out.append(f"<p>{p}</p>")

    out.extend(close_blocks())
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
        f"<title>SecAudit Report - {html.escape(str(title))}</title>\n"
        "<style>\n"
        "body { font-family: -apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, Helvetica, Arial, sans-serif; line-height: 1.6; color: #24292e; max-width: 960px; margin: 40px auto; padding: 0 20px; }\n"
        "h1, h2, h3, h4 { border-bottom: 1px solid #eaecef; padding-bottom: 0.3em; margin-top: 24px; margin-bottom: 16px; }\n"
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
