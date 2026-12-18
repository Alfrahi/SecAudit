"""Load and canonicalise findings from every engine's result artefacts.

Reads static/sca/mobsf/dynamic/zap/plugin JSON, relocates work-directory paths
out of each engine's list so finding identity is content-derived, validates
through the canonical schema, backfills rule metadata, applies the accepted-risk
baseline prior to cross-engine merge, then correlates and arbitrates across
engines.
"""
from __future__ import annotations

from pathlib import Path

from . import common as C
from . import correlate as CORR
from . import rules_code as RC
from . import rules_manifest as RM
from . import schema as SC
from .static_common import relocate_work_paths
from .report_arbitrate import apply_arbitration, apply_taint_corroboration
from .report_baseline import apply_baseline
from .report_common import _canonical_rule_id

_CODE_RULES_BY_ID = {
    r["id"]: r for r in list(RC.NATIVE_RULES) + list(RC.SMALI_RULES) + list(RC.RULES)
}


def _relocate_engine_findings(items: list, base: Path) -> list:
    """Rewrite work-directory paths out of one engine's findings.

    ``finding_id`` is derived from the evidence and location strings, so a
    finding that embeds the absolute work-directory path changes identity every
    time the pipeline runs from another directory - silently invalidating the
    accepted-risk suppressions keyed on that id and making every run-to-run diff
    report the finding as both new and fixed.

    The static stage relocates when it *writes* ``static.json``; the other engine
    stages do not, and neither does an artifact restored from the static cache or
    written by an earlier build.  Relocating every engine's list here - once,
    before canonicalisation, so the hash is taken over the rewritten text - is
    what makes identity content-derived for all engines rather than only for the
    static one.  Re-running it over already-relocated findings is a no-op.
    """
    try:
        return relocate_work_paths(items, base)
    except OSError as exc:
        # A work dir that cannot be resolved must not stop a report; the
        # findings simply keep the paths their engine wrote.
        C.warn(f"could not relocate work-dir paths under {base}: {exc}")
        return items


def _backfill_metadata(f: dict) -> dict:
    """Fill missing rule metadata from the rule tables, keyed by canonical id.

    Dynamic and ZAP findings carry no remediation/verify of their own; a
    dynamic-only observation of a rule that also exists statically (e.g.
    DYN-PRIV-SMS -> PRIV-SMS) must still render Impact/Remediation/Verify.
    Code rules keep their prose in the RULES dicts (note/cwe), manifest rules
    in MANIFEST_RULES; RULE_META only carries remediation/verify.
    """
    rid = _canonical_rule_id(str(f.get("rule_id") or ""))
    meta = RC.RULE_META.get(rid) or RM.MANIFEST_RULES.get(rid) or {}
    rule = _CODE_RULES_BY_ID.get(rid) or {}
    note = rule.get("note") or ""
    fallbacks = {
        "description": meta.get("description") or note,
        "impact": meta.get("impact") or note,
        "remediation": meta.get("remediation") or "",
        "verify": meta.get("verify") or "",
        "cwe": meta.get("cwe") or rule.get("cwe") or "",
    }
    for key, val in fallbacks.items():
        if val and not str(f.get(key) or "").strip():
            f[key] = val
    # Engine-local ids (DYN-*, ZAP-*) have no rule-table entry; give them a
    # generic action instead of rendering an empty Remediation/Verification.
    raw = str(f.get("rule_id") or "")
    if raw.upper().startswith(("IOS-", "DYN-IOS-")):
        from .ios import rules_ios as RI
        ios_meta = RI.IOS_RULE_META.get(raw.upper(), {})
        for key in ("title", "description", "impact", "remediation", "verify", "cwe", "masvs"):
            if ios_meta.get(key) and not str(f.get(key) or "").strip():
                f[key] = ios_meta[key]
    if raw.upper().startswith("XPLAT-"):
        from . import static_crossplatform as SX
        xp_meta = SX.CROSSPLATFORM_RULE_META.get(raw.upper(), {})
        for key in ("description", "impact", "remediation", "verify", "cwe"):
            if xp_meta.get(key) and not str(f.get(key) or "").strip():
                f[key] = xp_meta[key]
    if raw.upper().startswith(("DYN-", "ZAP-")):
        if not str(f.get("remediation") or "").strip():
            f["remediation"] = ("Re-run the dynamic/proxy stage so this surface is actually "
                                "observed; until then treat the absence of evidence as a coverage gap, not a pass.")
        if not str(f.get("verify") or "").strip():
            f["verify"] = ("Confirm the corresponding hook installs and fires (no DYN-COVERAGE-GAP/"
                           "DYN-HOOK-ERROR) and that the event appears in dynamic/events.json.")
    elif raw.upper().startswith("FLOW-"):
        # Taint-analysis findings corroborate but never promote confidence; the
        # flowspec carries their remediation, this is only a fallback.
        if not str(f.get("remediation") or "").strip():
            f["remediation"] = ("Review the taint path in the taint artefact (rendered as SARIF "
                                "codeFlows); remove or validate the source->sink flow. Taint "
                                "results are potential-confidence leads, not confirmed defects.")
        if not str(f.get("verify") or "").strip():
            f["verify"] = ("Re-run the taint plugin and confirm the source->sink path still "
                           "appears; treat the finding as a lead until manually confirmed.")
    elif raw.upper().startswith("SCA-"):
        if not str(f.get("remediation") or "").strip():
            f["remediation"] = ("Upgrade the vulnerable dependency to a patched version or "
                                "replace it with an actively maintained alternative.")
        if not str(f.get("verify") or "").strip():
            f["verify"] = ("Confirm the dependency version in the build configuration (build.gradle) "
                           "is updated and rerun the SCA scan.")
    return f


def _corroborate_webview_trust(findings: list[dict]) -> list[dict]:
    """Corroborate static WebView trust boundaries with runtime 06_webview observations.

    Keeps confidence unchanged (merging runtime observations must not promote
    static confidence labels on its own).

    The runtime events carry no Java-class anchor for the WebView that called
    loadUrl()/addJavascriptInterface(), so a URL observed anywhere in the app is
    app-level evidence, not evidence about a specific finding's surface.  It
    therefore only *annotates*, and promotes ``trust_boundary`` only where the
    static analyser had no more specific verdict than ``unverified_origin``; the
    annotation text says so explicitly so a reader cannot mistake it for
    class-attributed evidence.
    """
    runtime_urls: list[str] = []
    runtime_bridges: list[str] = []
    for f in findings:
        srcs = set(f.get("sources") or ([f.get("source")] if f.get("source") else []))
        rid = str(f.get("rule_id") or "")
        if "dynamic" not in srcs and not rid.startswith("DYN-"):
            continue
        if rid in ("DYN-WEBVIEW-LOAD", "DYN-WEBVIEW-HTTP", "DYN-WEB-OBS") or (
            rid == "NET-CLEARTEXT" and "webview" in str(f.get("evidence") or "").lower()
        ):
            ev = str(f.get("evidence") or "").strip()
            if ev and ev not in runtime_urls:
                runtime_urls.append(C.redact(ev[:160]))
        if rid in ("DYN-WEBVIEW-BRIDGE", "WEB-JS-BRIDGE"):
            ev = str(f.get("evidence") or "").strip()
            if ev and ev not in runtime_bridges:
                runtime_bridges.append(C.redact(ev[:120]))

    if not runtime_urls and not runtime_bridges:
        return findings

    has_remote_dyn = any(
        u.startswith(("http://", "https://")) and not u.startswith("https://appassets.androidplatform.net/")
        for u in runtime_urls
    )
    for f in findings:
        canon = _canonical_rule_id(str(f.get("rule_id") or ""))
        if canon not in ("WEB-JS-BRIDGE", "WEB-FILE-ACCESS", "WEB-UNIVERSAL-FILE-ACCESS", "WEB-INTENT-REDIRECT", "WEB-SSL-ERROR", "WEB-JS-ENABLED"):
            continue
        if runtime_urls:
            f["runtime_webview_urls"] = list(runtime_urls[:5])
        if runtime_bridges and canon == "WEB-JS-BRIDGE":
            f["runtime_webview_bridges"] = list(runtime_bridges[:5])
        if has_remote_dyn and canon == "WEB-JS-BRIDGE":
            if f.get("trust_boundary") in (None, "", "unverified_origin"):
                f["trust_boundary"] = "remote_or_untrusted_to_bridge"
            prev_note = str(f.get("trust_boundary_annotation") or "").strip()
            dyn_note = f"app-level runtime URL(s), not class-attributed: {', '.join(runtime_urls[:3])}"
            f["trust_boundary_annotation"] = f"{prev_note}; {dyn_note}" if prev_note else dyn_note
        elif runtime_urls:
            prev_note = str(f.get("trust_boundary_annotation") or "").strip()
            dyn_note = f"app-level runtime URL(s), not class-attributed: {', '.join(runtime_urls[:3])}"
            if dyn_note not in prev_note:
                f["trust_boundary_annotation"] = f"{prev_note}; {dyn_note}" if prev_note else dyn_note
        elif runtime_bridges and canon == "WEB-JS-BRIDGE":
            prev_note = str(f.get("trust_boundary_annotation") or "").strip()
            dyn_note = f"app-level runtime bridge(s), not class-attributed: {', '.join(runtime_bridges[:3])}"
            if dyn_note not in prev_note:
                f["trust_boundary_annotation"] = f"{prev_note}; {dyn_note}" if prev_note else dyn_note
    return findings


def load_findings(slug: str, cfg: C.Config | dict | None = None) -> list[dict]:
    c = C.as_config(cfg)
    base = C.work_dir(cfg=c) / slug
    out: list[dict] = []
    for name in ("static.json", "sca.json", "mobsf.json"):
        d = C.read_json(base / name)
        if d and d.get("findings"):
            src = name.split(".")[0]
            accepted = 0
            rejected = 0
            for f in _relocate_engine_findings(d["findings"], base):
                if not isinstance(f, dict):
                    C.warn(f"{src}: rejected non-object finding")
                    rejected += 1
                    continue
                item = dict(f)
                item.setdefault("source", src)
                try:
                    out.append(SC.adapt_finding(item, engine=src, artefact=name).to_v1())
                    accepted += 1
                except (SC.SchemaValidationError, KeyError, AttributeError, TypeError) as exc:
                    C.warn(f"{src}: rejected invalid finding: {exc}")
                    rejected += 1
            if rejected and not accepted:
                C.warn(f"{src}: all {rejected} finding(s) in {name} failed validation; report counts will differ from stage summary")
    dyn = C.read_json(base / "dynamic" / "findings.json")
    if dyn:
        dyn_items = _relocate_engine_findings(dyn.get("findings", []) or [], base)
        accepted = 0
        rejected = 0
        for f in dyn_items:
            try:
                out.append(SC.from_dynamic(f, artefact="dynamic/findings.json").to_v1())
                accepted += 1
            except (SC.SchemaValidationError, KeyError, AttributeError, TypeError) as exc:
                C.warn(f"dynamic: rejected invalid finding: {exc}")
                rejected += 1
        if rejected and not accepted:
            C.warn(f"dynamic: all {rejected} finding(s) failed validation; report counts will differ from stage summary")
    zapd = C.read_json(base / "dynamic" / "zap" / "zap_passive.json")
    if zapd:
        # A capture-aware artefact carries the identity of the target its
        # capture window was opened for.  Evidence captured for another target
        # (a copy artefact in the wrong work directory, a stale work dir
        # re-used for a rebuilt app) must not become this target's findings.
        # An artefact without a capture block (older export) loads unchanged.
        zap_items = zapd.get("alerts", []) or []
        cap = zapd.get("capture") if isinstance(zapd, dict) else None
        if isinstance(cap, dict):
            cap_target = cap.get("target")
            if isinstance(cap_target, dict) and str(cap_target.get("package") or "").strip():
                inv_now = C.read_json(base / "inventory.json") or {}
                cur_pkg = str(inv_now.get("package") or "").strip()
                cur_sha = str(inv_now.get("sha256") or "").strip().lower()
                art_pkg = str(cap_target.get("package") or "").strip()
                art_sha = str(cap_target.get("sha256") or "").strip().lower()
                mismatch = bool(cur_pkg) and art_pkg != cur_pkg
                if not mismatch and art_sha and cur_sha:
                    mismatch = art_sha != cur_sha
                if mismatch:
                    C.warn(
                        f"zap: capture identity {art_pkg!r} does not match this target "
                        f"({cur_pkg or 'unknown package'}); dropping "
                        f"{len(zap_items)} alert(s) captured for another target"
                    )
                    zap_items = []
            else:
                C.warn(
                    "zap: capture block records no target identity; the alerts cannot "
                    "be verified as this target's capture and load unverified"
                )
        zap_items = _relocate_engine_findings(zap_items, base)
        accepted = 0
        rejected = 0
        for a in zap_items:
            try:
                out.append(SC.from_zap(a, artefact="dynamic/zap/zap_passive.json").to_v1())
                accepted += 1
            except (SC.SchemaValidationError, KeyError, AttributeError, TypeError) as exc:
                C.warn(f"zap: rejected invalid alert: {exc}")
                rejected += 1
        if rejected and not accepted:
            C.warn(f"zap: all {rejected} alert(s) failed validation; report counts will differ from stage summary")
    plugin_files: list[Path] = []
    if base.is_dir():
        for p in sorted(base.glob("findings.*.json")):
            if p.name != "findings.all.json":
                plugin_files.append(p)
    # findings.apkid.json and other subprocess plugin outputs load through SC.from_plugin
    for p in plugin_files:
        pdata = C.read_json(p)
        if not isinstance(pdata, dict) or not pdata.get("findings"):
            continue
        eng = str(pdata.get("engine") or p.name.split(".")[1] or "plugin").strip()
        accepted = 0
        rejected = 0
        for item in _relocate_engine_findings(pdata.get("findings", []) or [], base):
            if not isinstance(item, dict):
                C.warn(f"{eng}: rejected non-object plugin finding")
                rejected += 1
                continue
            try:
                out.append(SC.from_plugin(item, engine=eng, artefact=p.name).to_v1())
                accepted += 1
            except (SC.SchemaValidationError, KeyError, AttributeError, TypeError) as exc:
                C.warn(f"{eng}: rejected invalid plugin finding: {exc}")
                rejected += 1
        if rejected and not accepted:
            C.warn(f"{eng}: all {rejected} plugin finding(s) in {p.name} failed validation")
    out = [_backfill_metadata(f) for f in out]
    if not bool(c.get("report.include_comment_only", False)):
        out = [
            f for f in out
            if not (
                f.get("comment_only")
                or (isinstance(f.get("extra"), dict) and f["extra"].get("comment_only"))
            )
        ]
    pkg = str((C.read_json(C.work_dir(cfg=c) / slug / "inventory.json") or {}).get("package") or "")
    # Schema adaptation (SC.adapt_finding/from_*) already populated finding_id,
    # canonical_rule_id, and source_records while keeping raw engine rule_id
    # intact.  Apply baseline before correlate_findings() merges across engines
    # so raw engine rule IDs (e.g. MOBSF-* / DYN-*) and per-engine finding_id
    # entries match directly.
    apply_baseline(out, package=pkg or None, cfg=c)
    obs_file = base / "dynamic" / "observations.json"
    observations = C.read_json(obs_file) if obs_file.exists() else None
    if isinstance(observations, dict):
        observations = observations.get("observations", [])
    obs_list = observations if isinstance(observations, list) else None
    uniq = CORR.correlate_findings(
        out,
        observations=obs_list,
        cfg=c,
        promote_confidence=False,
        log_summary=True,
    )
    if obs_list is not None:
        apply_arbitration(uniq, obs_list, cfg=c)
    apply_taint_corroboration(uniq, cfg=c)
    _corroborate_webview_trust(uniq)
    return sorted(uniq, key=C.finding_sort_key)
