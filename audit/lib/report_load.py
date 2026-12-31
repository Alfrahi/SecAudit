"""Load and canonicalise findings from every engine's result artefacts.

Reads static/sca/mobsf/dynamic/zap/plugin JSON, relocates work-directory paths
out of each engine's list so finding identity is content-derived, validates
through the canonical schema, backfills rule metadata, applies the accepted-risk
baseline prior to cross-engine merge, then correlates and arbitrates across
engines.

Every stage artefact is consumed through the strict ``artifact_health`` reader
(not the permissive ``read_json`` fallback), so a truncated, corrupt,
wrong-shaped or symlinked pre-existing result file is recorded as unusable
evidence — and counted, never silently read as a zero-finding engine — while
``load_findings`` keeps its exact public signature for existing callers.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from . import artifact_health as AH
from . import assessment_context as AC
from . import common as C
from . import correlate as CORR
from . import finding_semantics as FS
from . import rules_code as RC
from . import rules_manifest as RM
from . import schema as SC
from .static_common import relocate_work_paths
from .report_arbitrate import apply_arbitration, apply_taint_corroboration
from .report_baseline import apply_baseline
from .report_common import _canonical_rule_id

_CODE_RULES_BY_ID: dict[str, dict[str, Any]] = {
    r["id"]: r for r in list(RC.NATIVE_RULES) + list(RC.SMALI_RULES) + list(RC.RULES)
}


def _parse_iso_timestamp(value: Any) -> float | None:
    """Parse an ISO-8601 timestamp string into epoch seconds, or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            return None
        return dt.timestamp()
    except (TypeError, ValueError):
        return None


def _first_iso_ts(*values: Any) -> float | None:
    """Return the first non-None parsed ISO-8601 timestamp (preserving epoch 0.0)."""
    for value in values:
        ts = _parse_iso_timestamp(value)
        if ts is not None:
            return ts
    return None


def _is_newer_artefact(
    other_ts: float | None,
    zap_ts: float | None,
    other_path: Path,
    zap_path: Path,
) -> bool:
    """True when ``other_path`` is strictly newer than ``zap_path``.

    Uses parsed ISO timestamps when both are present, breaking 1-second
    ``C.now_iso()`` ties via filesystem mtime.
    """
    if other_ts is not None and zap_ts is not None:
        if other_ts > zap_ts:
            return True
        if other_ts < zap_ts:
            return False
    try:
        return other_path.stat().st_mtime > zap_path.stat().st_mtime
    except OSError:
        return False


# ZAP stage-marker statuses that record a completed export.  ``dynamic/run.py``
# writes the marker immediately after a successful capture export, so either
# value is the signature of a capture from the invocation it was recorded in.
_ZAP_COMPLETED_MARKER_STATUSES = ("ok", "partial")


def _zap_stage_completed(base: Path) -> bool:
    """True when ``zap.status.json`` records a completed ZAP capture export.

    A failing ``dynamic.status.json`` written after such a marker belongs to
    the same invocation (a partial persist, an instrumentation failure after
    the export) and must not supersede the healthy capture that invocation
    produced.
    """
    md = C.read_json(base / "zap.status.json")
    if not isinstance(md, dict):
        return False
    return str(md.get("status") or "") in _ZAP_COMPLETED_MARKER_STATUSES


def zap_capture_superseded_reason(
    base: Path,
    zapd: dict[str, Any],
    dyn_findings: dict[str, Any] | None,
) -> str:
    """Return a reason if ``zap_passive.json`` predates a newer dynamic/ZAP attempt.

    Standalone ``zap export --apk`` runs (no newer dynamic failure marker or
    newer different-run ``dynamic/findings.json``) and captures sharing the
    current dynamic ``run_id`` load normally.  Only a strictly newer failing
    ``zap.status.json`` / ``dynamic.status.json`` marker or a strictly newer
    identity-verified ``dynamic/findings.json`` from a different ``run_id``
    supersedes the earlier capture.  A failing ``dynamic.status.json`` never
    supersedes while ``zap.status.json`` records a completed export
    (``ok``/``partial``): that marker is written by the same dynamic
    invocation that exported the capture, and a dynamic phase that failed
    after the export must not quarantine the healthy same-run capture.

    Shared with ``coverage.stage_status()`` so the stage table and the report
    loader agree on which ZAP captures are current.
    """
    raw_cap = zapd.get("capture")
    cap: dict[str, Any] = raw_cap if isinstance(raw_cap, dict) else {}
    raw_cap_run = cap.get("run")
    cap_run: dict[str, Any] = raw_cap_run if isinstance(raw_cap_run, dict) else {}
    zap_run_id = str(cap_run.get("run_id") or "").strip()
    zap_ts = _first_iso_ts(cap.get("ended_at"), zapd.get("generated_at"), cap.get("started_at"))
    zap_path = base / "dynamic" / "zap" / "zap_passive.json"

    for marker_name in ("zap.status.json", "dynamic.status.json"):
        marker = base / marker_name
        if not marker.is_file():
            continue
        md = C.read_json(marker)
        if not isinstance(md, dict):
            continue
        m_status = str(md.get("status") or "")
        if m_status not in ("error", "timeout", "unavailable", "not_run"):
            continue
        if marker_name == "dynamic.status.json" and _zap_stage_completed(base):
            # Same-invocation protection: the completed-export marker means
            # this capture belongs to the invocation whose dynamic phase
            # failed afterwards; only a newer attempt that produced no
            # completed ZAP export supersedes it.  Cross-run captures are
            # still caught below by the different-run_id findings check.
            continue
        m_ts = _first_iso_ts(md.get("recorded_at"), md.get("timestamp"), md.get("generated_at"))
        if _is_newer_artefact(m_ts, zap_ts, marker, zap_path):
            detail = str(md.get("reason") or m_status).strip()
            label = marker_name.removesuffix(".status.json")
            return (
                f"capture superseded by newer {label} status ({m_status}: {detail})"
                if detail and detail != m_status
                else f"capture superseded by newer {label} status ({m_status})"
            )

    if isinstance(dyn_findings, dict):
        dyn_path = base / "dynamic" / "findings.json"
        raw_assess = dyn_findings.get("assessment")
        assess: dict[str, Any] = raw_assess if isinstance(raw_assess, dict) else {}
        raw_doc_run = assess.get("run")
        doc_run: dict[str, Any] = raw_doc_run if isinstance(raw_doc_run, dict) else {}
        doc_run_id = str(doc_run.get("run_id") or "").strip()
        if doc_run_id and (not zap_run_id or doc_run_id != zap_run_id):
            doc_ts = _first_iso_ts(
                dyn_findings.get("generated_at"),
                dyn_findings.get("timestamp"),
                dyn_findings.get("recorded_at"),
            )
            if _is_newer_artefact(doc_ts, zap_ts, dyn_path, zap_path):
                return (
                    "capture from earlier run is superseded by newer dynamic/findings.json "
                    f"(run_id {doc_run_id[:16]})"
                )
    return ""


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


def _validate_items(
    health: dict,
    items: list,
    adapt,
    *,
    engine: str,
    out: list[dict],
) -> None:
    """Adapt one artefact's raw items into canonical findings, counting rejects.

    Every rejected item is counted on the artefact's health record (never
    silently dropped) and warned with its redacted validation error; the
    counts land in the persisted artefact-health document.
    """
    accepted = 0
    rejected = 0
    first_error = ""
    for item in items:
        if not isinstance(item, dict):
            C.warn(f"{engine}: rejected non-object finding")
            rejected += 1
            if not first_error:
                first_error = f"non-object item ({type(item).__name__})"
            continue
        try:
            out.append(adapt(item))
            accepted += 1
        except (SC.SchemaValidationError, KeyError, AttributeError, TypeError) as exc:
            C.warn(f"{engine}: rejected invalid finding: {exc}")
            rejected += 1
            if not first_error:
                first_error = str(exc)
    AH.record_items(health, accepted, rejected, detail=first_error)
    if health.get("status") == AH.STATUS_REJECTED:
        C.warn(
            f"{engine}: all {rejected} finding(s) in {health.get('artefact')} failed "
            "validation; report counts will differ from stage summary"
        )


# Findings-bearing artefacts: an integrity failure here (unusable file, or
# every item rejected) must fail the report/coverage integrity verdict.
# inventory.json is metadata the report degrades without, so it is recorded
# but never fails integrity.
_EVIDENCE_ARTEFACTS = frozenset({
    "static.json", "sca.json", "mobsf.json",
    "dynamic/findings.json", "dynamic/zap/zap_passive.json",
})


def load_findings_with_diagnostics(
    slug: str, cfg: C.Config | dict | None = None
) -> tuple[list[dict], dict]:
    """Load every engine's findings and return them with the artefact-health doc.

    The health document distinguishes missing, unreadable, invalid,
    valid-empty, partly-rejected, fully-rejected and stale-target artefacts so
    a malformed result file can never pass for a clean zero-finding engine.
    This function is a pure read plus diagnosis: it writes nothing.  Report
    drivers persist the returned document with
    ``artifact_health.persist_health_document`` so the coverage tables and the
    run gate can overlay the item-level verdicts later.

    Every artefact is also verified against the current target identity
    (``assessment_context``): evidence recorded for a different build of the
    same package is quarantined as ``stale_target`` and contributes nothing to
    findings, score, gates, coverage or arbitration.  Legacy artefacts that
    record no identity at all are quarantined on an identity-aware work
    directory (one whose inventory carries the recorded identity), unless the
    operator sets ``report.trust_legacy_artefacts``; elsewhere they load with a
    visible note.
    """
    c = C.as_config(cfg)
    base = C.work_dir(cfg=c) / slug
    out: list[dict] = []
    artefacts: dict[str, dict] = {}
    cur = AC.current_target(base, cfg=c)

    def _read(rel: str, list_key: str | None = "findings") -> tuple[dict, Any]:
        health, data = AH.read_artefact(base, rel, list_key=list_key)
        health["core"] = rel in _EVIDENCE_ARTEFACTS or rel.startswith("findings.")
        artefacts[rel] = health
        return health, data

    def _gate(
        health: dict, rel: str, doc_target: dict | None, *, n_items: int
    ) -> bool:
        """Record the identity verdict; False when the artefact is quarantined."""
        verdict, reason = AC.compare_target(doc_target, cur)
        note: dict[str, Any] = {"verdict": verdict}
        if reason:
            note["reason"] = AH.cap_reason(reason)
        health["identity"] = note
        if not AC.quarantine_verdict(verdict, identity_recorded=cur.identity_recorded, cfg=c):
            if verdict in (AC.LEGACY, AC.UNVERIFIED):
                # Kept, but visibly not verified: the report must not read
                # uncomparable evidence as confirmed-current.
                C.warn(f"{rel}: {reason or 'identity could not be verified'}; "
                       "loading without target verification")
            return True
        C.warn(
            f"{rel}: {reason or verdict}; quarantining {n_items} item(s) so they "
            "cannot be attributed to this target"
        )
        health["status"] = AH.STATUS_STALE_TARGET
        health["reason"] = AH.cap_reason(reason or verdict)
        health["accepted"] = 0
        health["rejected"] = 0
        health["dropped"] = n_items
        return False

    # inventory.json first: the health record is always collected, and the
    # parsed document feeds the baseline package and the ZAP capture check.
    _inv_health, inv_doc = _read("inventory.json", list_key=None)
    inv_now = inv_doc if isinstance(inv_doc, dict) else {}
    pkg = str(inv_now.get("package") or "")
    if cur.known:
        # Visible drift check: the input file the apk.path marker names no
        # longer matches the recorded target identity, so the work directory
        # was keyed to an older build.  The recorded identity stays the
        # comparison basis (every artefact was stamped against it), but the
        # drift itself is never silent.
        marker = base / "apk.path"
        marker_sha = ""
        if marker.is_file():
            try:
                marker_target = Path(marker.read_text(errors="replace").strip())
            except OSError:
                marker_target = None
            if marker_target and marker_target.is_file():
                marker_sha = AC.hash_input_file(marker_target)
        if marker_sha and marker_sha not in cur.accepted_hashes:
            drift = AH.cap_reason(
                "input file at apk.path no longer matches the recorded target "
                "identity; re-run the inventory stage for this build"
            )
            C.warn(f"inventory.json: {drift}")
            prev = _inv_health.get("identity") if isinstance(_inv_health, dict) else None
            _inv_health["identity"] = {
                "verdict": AC.STALE,
                "reason": drift,
                **({"prior": prev} if isinstance(prev, dict) else {}),
            }

    for name in ("static.json", "sca.json", "mobsf.json"):
        src = name.split(".")[0]
        health, d = _read(name)
        if health["status"] not in (AH.STATUS_OK, AH.STATUS_VALID_EMPTY):
            continue
        engine_sha_keys = {
            "static": ("hash",),
            "sca": ("apk_sha256",),
            "mobsf": ("apk_sha256", "hash"),
        }[src]
        doc_target = AC.doc_target_identity(d, *engine_sha_keys)
        if doc_target is not None and not doc_target.get("package"):
            doc_target = {**doc_target, "package": str(d.get("package") or "")}
        if not _gate(health, name, doc_target, n_items=len(d["findings"] or [])):
            continue
        # Static-SCA-MobSF findings carry their engine as `source`; keep the
        # item's own value if the artefact recorded one.
        def _adapt(item, _src=src, _name=name):
            prepared = dict(item)
            prepared.setdefault("source", _src)
            return SC.adapt_finding(prepared, engine=_src, artefact=_name).to_v1()
        _validate_items(health, _relocate_engine_findings(d["findings"] or [], base),
                        _adapt, engine=src, out=out)

    health, dyn = _read("dynamic/findings.json")
    dyn_valid_for_target = False
    if health["status"] in (AH.STATUS_OK, AH.STATUS_VALID_EMPTY):
        dyn_items = dyn.get("findings", []) or []
        if _gate(health, "dynamic/findings.json", AC.doc_target_identity(dyn),
                 n_items=len(dyn_items)):
            dyn_valid_for_target = True
            _validate_items(
                health,
                _relocate_engine_findings(dyn_items, base),
                lambda item: SC.from_dynamic(item, artefact="dynamic/findings.json").to_v1(),
                engine="dynamic", out=out,
            )

    health, zapd = _read("dynamic/zap/zap_passive.json", list_key="alerts")
    if health["status"] in (AH.STATUS_OK, AH.STATUS_VALID_EMPTY):
        # A capture-aware artefact carries the identity of the target its
        # capture window was opened for.  Evidence captured for another target
        # (a copy artefact in the wrong work directory, a stale work dir
        # re-used for a rebuilt app) must not become this target's findings.
        # An artefact without a capture block (older export) is legacy
        # evidence: on an identity-aware work directory it is quarantined,
        # elsewhere it loads with a visible note.
        zap_items = zapd.get("alerts", []) or []
        cap = zapd.get("capture") if isinstance(zapd, dict) else None
        zap_loadable = True
        if not isinstance(cap, dict):
            if not _gate(health, "dynamic/zap/zap_passive.json", None,
                         n_items=len(zap_items)):
                zap_loadable = False
            else:
                C.warn(
                    "zap: artefact records no capture identity; the alerts cannot "
                    "be verified as this target's capture and load unverified"
                )
        else:
            cap_target = cap.get("target") if isinstance(cap.get("target"), dict) else None
            cmp_cur = (
                cur if (cur.package or not pkg)
                else AC.TargetIdentity(
                    canonical_path=cur.canonical_path,
                    sha256=cur.sha256,
                    effective_sha256=cur.effective_sha256,
                    format=cur.format,
                    package=pkg,
                    display_path=cur.display_path,
                    derivation=cur.derivation,
                    derived=cur.derived,
                    identity_recorded=cur.identity_recorded,
                )
            )
            verdict, vreason = AC.compare_target(cap_target, cmp_cur)
            # Pre-identity callers/tests may record shorter hex digests in both
            # inventory.json and capture.target.sha256; reject an explicit
            # mismatch there as stale instead of ignoring non-64-char strings.
            if verdict in (AC.LEGACY, AC.UNVERIFIED) and isinstance(cap_target, dict):
                raw_art_sha = str(cap_target.get("sha256") or "").strip().lower()
                raw_cur_sha = str(inv_now.get("sha256") or "").strip().lower()
                if raw_art_sha and raw_cur_sha and raw_art_sha != raw_cur_sha:
                    verdict = AC.STALE
                    vreason = (
                        f"capture sha256 {raw_art_sha[:16]}... does not match "
                        f"this target ({raw_cur_sha[:16]}...)"
                    )
            note: dict[str, Any] = {"verdict": verdict}
            if vreason:
                note["reason"] = AH.cap_reason(vreason)
            health["identity"] = note
            if AC.quarantine_verdict(
                verdict, identity_recorded=cur.identity_recorded, cfg=c
            ):
                C.warn(
                    f"zap: {vreason or verdict}; capture identity does not match this target; "
                    f"quarantining {len(zap_items)} alert(s) so they cannot be attributed "
                    "to this target"
                )
                health["status"] = AH.STATUS_STALE_TARGET
                health["reason"] = AH.cap_reason(vreason or verdict)
                health["accepted"] = 0
                health["rejected"] = 0
                health["dropped"] = len(zap_items)
                zap_items = []
                zap_loadable = False
            elif verdict in (AC.LEGACY, AC.UNVERIFIED):
                C.warn(
                    f"zap: {vreason or 'capture target identity could not be verified'}; "
                    "alerts load without target verification"
                )
        if zap_loadable:
            superseded_reason = zap_capture_superseded_reason(
                base,
                zapd if isinstance(zapd, dict) else {},
                dyn if (dyn_valid_for_target and isinstance(dyn, dict)) else None,
            )
            if superseded_reason:
                C.warn(
                    f"zap: {superseded_reason}; quarantining {len(zap_items)} alert(s) "
                    "so a superseded capture is not attributed as current"
                )
                health["status"] = AH.STATUS_STALE_TARGET
                health["reason"] = AH.cap_reason(superseded_reason)
                health["accepted"] = 0
                health["rejected"] = 0
                health["dropped"] = len(zap_items)
                zap_items = []
                zap_loadable = False
        if zap_items and zap_loadable:
            _validate_items(
                health,
                _relocate_engine_findings(zap_items, base),
                lambda item: SC.from_zap(item, artefact="dynamic/zap/zap_passive.json").to_v1(),
                engine="zap", out=out,
            )

    # findings.apkid.json and other subprocess plugin outputs load through
    # SC.from_plugin; a pre-existing artefact that the strict reader cannot
    # parse or shape-check is recorded unhealthy instead of silently skipped
    # (the plugin host's current-run rejection is a separate contract).
    plugin_files: list[Path] = []
    if base.is_dir():
        for p in sorted(base.glob("findings.*.json")):
            if p.name != "findings.all.json":
                plugin_files.append(p)
    for p in plugin_files:
        health, pdata = _read(p.name)
        if health["status"] not in (AH.STATUS_OK, AH.STATUS_VALID_EMPTY):
            continue
        eng = str(pdata.get("engine") or p.name.split(".")[1] or "plugin").strip()
        plugin_items = pdata.get("findings", []) or []
        if not _gate(health, p.name, AC.doc_target_identity(pdata), n_items=len(plugin_items)):
            continue
        _validate_items(
            health,
            _relocate_engine_findings(plugin_items, base),
            lambda item, _eng=eng, _name=p.name: SC.from_plugin(item, engine=_eng, artefact=_name).to_v1(),
            engine=eng, out=out,
        )

    # Runtime observations drive correlation and arbitration; stale or legacy
    # ones must neither corroborate nor refute this target's findings.
    # observations.json persists as a bare observation list (no identity block
    # of its own), so its authority is paired to the dynamic findings document
    # the same persist step wrote: a quarantined findings document means
    # quarantined observations, and a findings-less observations file is
    # standalone legacy evidence governed by the identity-awareness gate.
    obs_health, obs_raw = AH.read_artefact(
        base,
        "dynamic/observations.json",
        list_key="observations",
        allow_root_list=True,
    )
    obs_health["core"] = False
    if obs_health["status"] in (AH.STATUS_OK, AH.STATUS_VALID_EMPTY):
        if isinstance(obs_raw, dict):
            obs_raw = obs_raw.get("observations")
        if not isinstance(obs_raw, list):
            obs_health["status"] = AH.STATUS_INVALID
            obs_health["reason"] = AH.cap_reason(
                "observations.json is neither a list nor an observations object"
            )
            obs_raw = None
    else:
        obs_raw = None
    artefacts["dynamic/observations.json"] = obs_health
    obs_items: list | None = None
    if isinstance(obs_raw, list):
        dyn_health = artefacts.get("dynamic/findings.json") or {}
        dyn_identity = dyn_health.get("identity") if isinstance(dyn_health, dict) else None
        dyn_verdict = str((dyn_identity or {}).get("verdict") or "")
        if dyn_health.get("status") != AH.STATUS_MISSING:
            findings_usable = dyn_health.get("status") in (
                AH.STATUS_OK, AH.STATUS_VALID_EMPTY
            ) and not AC.quarantine_verdict(
                dyn_verdict or AC.LEGACY,
                identity_recorded=cur.identity_recorded,
                cfg=c,
            )
            if findings_usable:
                obs_health["identity"] = {
                    "verdict": AC.FRESH,
                    "reason": "paired to the verified dynamic findings document",
                }
                obs_items = [o for o in obs_raw if isinstance(o, dict)]
            else:
                reason = (
                    "runtime observations are paired to the dynamic findings document, "
                    "which is not usable current evidence for this target"
                )
                obs_health["identity"] = {
                    "verdict": dyn_verdict or AC.LEGACY,
                    "reason": AH.cap_reason(reason),
                }
                if obs_health["status"] in (AH.STATUS_OK, AH.STATUS_VALID_EMPTY):
                    obs_health["status"] = AH.STATUS_STALE_TARGET
                    obs_health["reason"] = AH.cap_reason(reason)
                    obs_health["dropped"] = len(obs_raw)
                C.warn(f"dynamic/observations.json: {reason}")
        else:
            if _gate(obs_health, "dynamic/observations.json", None,
                     n_items=len(obs_raw)):
                obs_items = [o for o in obs_raw if isinstance(o, dict)]

    out = [_backfill_metadata(f) for f in out]
    if not C.config_bool(c, "report.include_comment_only", False):
        out = [
            f for f in out
            if not (
                f.get("comment_only")
                or (isinstance(f.get("extra"), dict) and f["extra"].get("comment_only"))
            )
        ]
    # Schema adaptation (SC.adapt_finding/from_*) already populated finding_id,
    # canonical_rule_id, and source_records while keeping raw engine rule_id
    # intact.  Apply baseline before correlate_findings() merges across engines
    # so raw engine rule IDs (e.g. MOBSF-* / DYN-*) and per-engine finding_id
    # entries match directly.
    doc = AH.health_document(artefacts, package=pkg)
    doc["generated_at"] = C.now_iso()
    doc["target_identity"] = cur.to_dict()
    apply_baseline(out, package=pkg or None, cfg=c)
    obs_list = obs_items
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
    # Semantics metadata describes the post-correlation, post-arbitration
    # population: a runtime source joined by correlation, or a runtime
    # verdict, must be reflected in the verification state and the engine
    # provenance summary, not the pre-merge values derived at adaptation.
    for f in uniq:
        engines = sorted(CORR.engine_sources(f))
        FS.refresh_verification_state(f, engines)
        FS.refresh_evidence_quality(f, engines)
    if c.get("report.verification_enabled", False) is True:
        sidecar = load_verification_sidecar(C.work_dir(cfg=c) / slug)
        apply_verification_sidecar(uniq, sidecar)
    return sorted(uniq, key=C.finding_sort_key), doc


def load_findings(slug: str, cfg: C.Config | dict | None = None) -> list[dict]:
    """Load canonicalised findings for one app (compat wrapper).

    Read-only, exactly as before: existing callers only need the merged
    finding list, and neither this wrapper nor the diagnostics loader writes
    anything.  The health document is available through
    ``load_findings_with_diagnostics``.
    """
    return load_findings_with_diagnostics(slug, cfg)[0]


# Sanitized endpoint evidence is additive review evidence alongside the core
# result documents: its health is recorded in the endpoint view's own metadata
# (and the artefact carries the same identity block as the dynamic findings it
# was derived from), but a malformed endpoint artefact degrades the endpoint
# section — it must not fail report integrity the way a truncated
# dynamic/findings.json does, because the findings document itself remains
# the authoritative dynamic result.
_ENDPOINT_ARTEFACT = "dynamic/endpoints.json"


def _endpoint_pairing(
    base: Path, cur: AC.TargetIdentity, c: C.Config | dict
) -> tuple[str, str, dict]:
    """Pairing verdict and final proxy state from the dynamic findings document.

    The endpoint artefact is derived from the same session as
    ``dynamic/findings.json`` (one persist step writes both), so its
    loadability is paired to that document exactly like the runtime
    observations are: quarantined findings mean quarantined session evidence.
    The same document carries the driver's *final* proxy state (stamped after
    the export attempt), which is what the proxy-lifecycle gaps derive from —
    the persist-time view read ``exported=False`` by construction, so only
    this stamped state can distinguish a failed export from a successful one.
    """
    dyn_health, dyn_doc = AH.read_artefact(base, "dynamic/findings.json", list_key="findings")
    if dyn_health.get("status") == AH.STATUS_MISSING:
        return AC.LEGACY, "no dynamic findings document exists to pair the endpoint artefact to", {}
    verdict, reason = AC.compare_target(AC.doc_target_identity(dyn_doc), cur)
    runtime = dyn_doc.get("runtime") if isinstance(dyn_doc, dict) else {}
    proxy_raw = runtime.get("proxy") if isinstance(runtime, dict) else None
    proxy = proxy_raw if isinstance(proxy_raw, dict) else {}
    if dyn_health.get("status") not in (AH.STATUS_OK, AH.STATUS_VALID_EMPTY):
        return (verdict or AC.LEGACY), (reason or "the dynamic findings document is not usable evidence"), proxy
    if AC.quarantine_verdict(verdict, identity_recorded=cur.identity_recorded, cfg=c):
        return verdict, reason or "the paired dynamic findings document is not current evidence", proxy
    return AC.FRESH, "", proxy


def _endpoint_list(val: Any) -> list:
    """The record list an artefact key holds, [] for any other shape.

    The ZAP and mitmproxy artefacts are read without a list key (their
    endpoints block is additive), so a mangled scalar there must degrade to
    no records rather than raise out of the loader.
    """
    return val if isinstance(val, list) else []


def _persisted_session_gaps(doc: dict) -> list[dict]:
    """The session gaps an endpoint artefact recorded, proxy gaps excluded.

    Proxy-lifecycle gaps are derived at load time from the dynamic findings
    document's final stamped proxy state, which is authoritative: the
    persist step runs before the export, so an artefact written by an older
    build can carry a proxy gap the final state disproves (a successful
    export recorded as failed).  Persisted copies of those two gaps are
    therefore dropped here, never double-rendered against the derived ones.
    """
    from . import network_evidence as NE

    proxy_gap_names = {NE.GAP_PROXY_NOT_APPLIED, NE.GAP_PROXY_EXPORT_FAILED}
    out: list[dict] = []
    for g in _endpoint_list(doc.get("gaps")):
        if not isinstance(g, dict) or not g.get("gap"):
            continue
        if str(g.get("gap")) in proxy_gap_names:
            continue
        out.append(g)
    return out


def _gate_endpoint_records(
    artefact: str,
    health: dict,
    records: Any,
    verdict: str,
    reason: str,
    cur: AC.TargetIdentity,
    c: C.Config | dict,
) -> list[dict]:
    """Apply one identity verdict to an endpoint record list."""
    n = len(records) if isinstance(records, list) else 0
    if verdict == AC.FRESH:
        return [r for r in records if isinstance(r, dict)]
    if AC.quarantine_verdict(verdict, identity_recorded=cur.identity_recorded, cfg=c):
        health["status"] = AH.STATUS_STALE_TARGET
        health["reason"] = AH.cap_reason(reason or verdict)
        health["dropped"] = n
        C.warn(f"{artefact}: {reason or verdict}; dropping {n} endpoint record(s)")
        return []
    # legacy/unverified: loaded with a visible note, like uncomparable evidence.
    C.warn(f"{artefact}: {reason or 'identity could not be verified'}; "
           "loading endpoint records without target verification")
    return [r for r in records if isinstance(r, dict)]


def load_endpoint_evidence(
    slug: str, cfg: C.Config | dict | None = None
) -> dict:
    """Load the sanitized endpoint-observation view for one app.

    Purely additive over the existing loader: returns a redacted,
    schema-versioned view dict — ``endpoints`` (records merged per source),
    ``gaps`` (explicit coverage gaps), ``pinning`` (the controlled
    custom-pinning verdict), ``sources``/``counts`` (per-engine bookkeeping)
    and ``health`` (per-artefact load outcomes) — or an empty-view marker
    when no endpoint evidence exists.  Records join only through the identity
    their producer recorded (target/capture/run): proxy evidence stays
    capture-scoped and is never promoted into app attribution here.
    """
    from . import network_evidence as NE

    c = C.as_config(cfg)
    base = C.work_dir(cfg=c) / slug
    cur = AC.current_target(base, cfg=c)
    view: dict[str, Any] = {
        "schema_version": NE.ENDPOINT_SCHEMA_VERSION,
        "endpoints": [],
        "gaps": [],
        "pinning": {"verdict": "not_established", "basis": NE.PIN_BASIS_NONE, "pin_hosts": []},
        "sources": {},
        "counts": {},
        "health": {},
        "has_evidence": False,
    }
    records: list[dict] = []
    gaps: list[dict] = []

    # 1. Frida-derived session evidence (identity-paired to dynamic findings).
    # The pairing read also yields the run's *final* proxy state, whose
    # lifecycle gaps apply whether or not an endpoint artefact exists (an
    # older run with a failed export has no endpoint artefact at all) — but
    # only while the paired session itself is usable evidence: a quarantined
    # session's proxy health is quarantined with it.
    verdict, reason, final_proxy = _endpoint_pairing(base, cur, c)
    if not AC.quarantine_verdict(verdict, identity_recorded=cur.identity_recorded, cfg=c):
        gaps.extend(NE.proxy_gaps(final_proxy))
    health, doc = AH.read_artefact(base, _ENDPOINT_ARTEFACT, list_key="endpoints")
    health["core"] = False
    view["health"][_ENDPOINT_ARTEFACT] = {
        "status": health.get("status"),
        "declared": health.get("declared"),
    }
    if health.get("status") in (AH.STATUS_OK, AH.STATUS_VALID_EMPTY):
        # The artefact's own recorded identity is checked too, so a copy
        # written into the wrong work directory cannot pass through the
        # pairing verdict above.
        own = AC.compare_target(AC.doc_target_identity(doc), cur)
        if AC.quarantine_verdict(own[0], identity_recorded=cur.identity_recorded, cfg=c):
            verdict, reason = own
        recs = _gate_endpoint_records(
            _ENDPOINT_ARTEFACT, health, _endpoint_list(doc.get("endpoints")),
            verdict, reason, cur, c,
        )
        records.extend(recs)
        gaps.extend(_persisted_session_gaps(doc))
        view["health"][_ENDPOINT_ARTEFACT]["accepted"] = len(recs)
        view["health"][_ENDPOINT_ARTEFACT]["pairing"] = verdict
    elif health.get("status") != AH.STATUS_MISSING:
        C.warn(f"{_ENDPOINT_ARTEFACT}: {health.get('reason') or health.get('status')}; "
               "endpoint evidence unavailable")

    # 2. ZAP proxy evidence (already host-join-attributed at export time; the
    # capture block's target identity is re-verified at load).  Read without a
    # list key: an artefact from before the additive endpoints block is valid
    # evidence that simply carries no endpoint records.
    zap_health, zap_doc = AH.read_artefact(
        base, "dynamic/zap/zap_passive.json", list_key=None)
    zap_ep_health = {
        "status": zap_health.get("status"),
        "declared": None,
    }
    view["health"]["dynamic/zap/zap_passive.json#endpoints"] = zap_ep_health
    if zap_health.get("status") in (AH.STATUS_OK, AH.STATUS_VALID_EMPTY):
        cap = zap_doc.get("capture") if isinstance(zap_doc.get("capture"), dict) else {}
        cap_target = cap.get("target") if isinstance(cap.get("target"), dict) else None
        ep_cur = cur
        if not ep_cur.package:
            inv_pkg_doc = C.read_json(base / "inventory.json")
            inv_pkg = (
                str(inv_pkg_doc.get("package") or "").strip()
                if isinstance(inv_pkg_doc, dict) else ""
            )
            if inv_pkg:
                ep_cur = AC.TargetIdentity(
                    canonical_path=ep_cur.canonical_path,
                    sha256=ep_cur.sha256,
                    effective_sha256=ep_cur.effective_sha256,
                    format=ep_cur.format,
                    package=inv_pkg,
                    display_path=ep_cur.display_path,
                    derivation=ep_cur.derivation,
                    derived=ep_cur.derived,
                    identity_recorded=ep_cur.identity_recorded,
                )
        verdict, reason = AC.compare_target(cap_target, ep_cur)
        recs = _gate_endpoint_records(
            "dynamic/zap/zap_passive.json#endpoints",
            zap_ep_health, _endpoint_list(zap_doc.get("endpoints")),
            verdict, reason, cur, c,
        )
        records.extend(recs)
        zap_ep_health["accepted"] = len(recs)
        cap_counts = cap.get("counts")
        counts = cap_counts if isinstance(cap_counts, dict) else {}
        unattr = counts.get("unattributed_alerts")
        if isinstance(unattr, int) and not isinstance(unattr, bool) and unattr > 0:
            gaps.append({
                "gap": NE.GAP_PROXY_UNATTRIBUTED,
                "reason": f"{unattr} proxy alert(s) were kept as unattributed device/background traffic",
            })

    # 3. mitmproxy observer evidence (capture-scoped identity block).  Same
    # tolerant read as the ZAP artefact: no endpoints block is a valid legacy
    # artefact, not a malformed one.
    mp_health, mp_doc = AH.read_artefact(
        base, "dynamic/mitmproxy/mitmproxy_passive.json", list_key=None)
    mp_ep_health = {
        "status": mp_health.get("status"),
        "declared": None,
    }
    view["health"]["dynamic/mitmproxy/mitmproxy_passive.json#endpoints"] = mp_ep_health
    if mp_health.get("status") in (AH.STATUS_OK, AH.STATUS_VALID_EMPTY):
        verdict, reason = AC.compare_target(AC.doc_target_identity(mp_doc), cur)
        recs = _gate_endpoint_records(
            "dynamic/mitmproxy/mitmproxy_passive.json#endpoints",
            mp_ep_health, _endpoint_list(mp_doc.get("endpoints")),
            verdict, reason, cur, c,
        )
        records.extend(recs)
        mp_ep_health["accepted"] = len(recs)
    elif mp_health.get("status") != AH.STATUS_MISSING:
        C.warn("dynamic/mitmproxy/mitmproxy_passive.json: "
               f"{mp_health.get('reason') or mp_health.get('status')}; "
               "observer endpoint evidence unavailable")

    merged, truncated = NE.merge_observations(records)
    view["endpoints"] = merged
    view["has_evidence"] = bool(merged)
    if truncated:
        view["truncated"] = True
    view["gaps"] = gaps
    view["pinning"] = NE.pin_verdict(merged)
    sources: dict[str, int] = {}
    transports: dict[str, int] = {}
    for rec in merged:
        src = str(rec.get("source") or "")
        sources[src] = sources.get(src, 0) + 1
        tr = str(rec.get("transport") or "")
        transports[tr] = transports.get(tr, 0) + 1
    view["sources"] = sources
    view["counts"] = {
        "endpoints": len(merged),
        "by_source": sources,
        "by_transport": transports,
        "occurrences": sum(int(r.get("occurrences") or 1) for r in merged),
    }
    return C.redact_data(view)


def load_verification_sidecar(workdir: Path) -> dict[str, dict]:
    """Load validated manual entries from ``<workdir>/verification.json`` (fail-closed)."""
    import json

    from .report_common import VERIFICATION_SCHEMA_VERSION, VERIFICATION_SIDECAR_NAME

    path = Path(workdir) / VERIFICATION_SIDECAR_NAME
    if not path.exists() and not path.is_symlink():
        return {}
    if path.is_symlink():
        C.warn(f"ignoring symlinked verification sidecar: {path}")
        return {}
    if not path.is_file():
        C.warn(f"ignoring non-file verification sidecar: {path}")
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        C.warn(f"ignoring unreadable verification sidecar {path}: {type(exc).__name__}")
        return {}
    if not isinstance(raw, dict):
        C.warn(f"ignoring invalid verification sidecar {path}: expected JSON object")
        return {}
    sv = raw.get("schema_version")
    if sv is not None and sv != VERIFICATION_SCHEMA_VERSION:
        C.warn(f"ignoring verification sidecar {path}: unsupported schema_version {sv!r}")
        return {}
    entries = raw.get("entries")
    if not isinstance(entries, dict):
        C.warn(f"ignoring invalid verification sidecar {path}: missing entries object")
        return {}
    cleaned: dict[str, dict] = {}
    for key, entry in entries.items():
        if not isinstance(key, str) or not key.strip() or not isinstance(entry, dict):
            continue
        state = FS.normalize_verification_state(entry.get("state"))
        if state not in FS.MANUAL_VERIFICATION_STATES:
            continue
        item: dict[str, Any] = {"state": state}
        expl = FS.normalize_exploitability(entry.get("exploitability"))
        if expl:
            item["exploitability"] = expl
        for meta_k in ("reason", "by", "date", "entity", "rule_id"):
            val = entry.get(meta_k)
            if isinstance(val, str) and val.strip():
                item[meta_k] = val.strip()
        cleaned[key.strip()] = item
    return cleaned


def apply_verification_sidecar(
    findings: list[dict],
    sidecar: dict[str, dict],
) -> None:
    """Apply manual verification sidecar entries onto loaded findings in place.

    Matches by ``finding_id`` first, then by unambiguous ``(entity, rule_id)``
    fallback for findings whose evidence location moved (colliding keys are
    skipped rather than guessing).  Findings without a matching entry default
    to ``unverified`` if they carry no ``verification_state``.  Never mutates
    ``finding_id`` or scoring fields.
    """
    by_entity_rule: dict[tuple[str, str], dict | None] = {}
    for sc_entry in sidecar.values():
        ent = str(sc_entry.get("entity") or "").strip()
        rid = str(sc_entry.get("rule_id") or "").strip()
        if ent and rid:
            key = (ent, rid)
            if key in by_entity_rule:
                by_entity_rule[key] = None
            else:
                by_entity_rule[key] = sc_entry
    for f in findings:
        if not isinstance(f, dict):
            continue
        fid = str(f.get("finding_id") or "").strip()
        entry: dict | None = sidecar.get(fid) if fid else None
        if entry is None:
            raw_ent = f.get("entity")
            ent_key = (
                str(raw_ent.get("join_id") or raw_ent.get("name") or "")
                if isinstance(raw_ent, dict)
                else str(raw_ent or "")
            ).strip()
            rid = str(f.get("rule_id") or "").strip()
            if ent_key and rid:
                entry = by_entity_rule.get((ent_key, rid))
        if entry is not None:
            f["verification_state"] = entry["state"]
            if entry.get("exploitability"):
                f["exploitability"] = entry["exploitability"]
            meta = {
                k: entry[k]
                for k in ("reason", "by", "date")
                if entry.get(k)
            }
            if meta:
                f["verification"] = meta
        elif not FS.normalize_verification_state(f.get("verification_state")):
            f["verification_state"] = "unverified"
