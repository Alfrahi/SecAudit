"""Three-state evidence arbitration between static findings and runtime observations.

Dynamic control observations are joined onto findings by canonical rule ID and
entity anchors: a corroborating observation elevates confidence, a refuting one
downgrades severity one band and annotates the finding, and no observation
leaves it unchanged.  Findings are never removed.
"""
from __future__ import annotations

from typing import Any

from . import common as C
from . import correlate as CORR
from .report_common import _canonical_rule_id

SEV_DOWNGRADE = {
    "critical": "high",
    "high": "medium",
    "medium": "low",
    "low": "info",
    "info": "info",
}

NO_CONFIRM_ON_INFO_RULES: set[str] = {
    "CRYPTO-LEGACY",
}

# Marker embedded in the unattributed-observation review note.  The
# idempotency guard in _flag_unattributed_observation keys on it, so the
# writer and the guard cannot drift apart on a rewording.
_UNATTRIBUTED_MARKER = "carry no entity anchors"


def _obs_count(obs: dict) -> int:
    """Tolerant observation hit count: malformed values degrade to one hit.

    ``observations.json`` is read back without validation, so a malformed
    ``count`` must never abort the report stage.
    """
    try:
        return max(1, int(obs.get("count", 1)))
    except (TypeError, ValueError):
        return 1


def _obs_anchors(obs: dict) -> list[dict[str, Any]]:
    """Extract normalized entity anchors from an arbitration observation record."""
    out: list[dict[str, Any]] = []
    if obs.get("cls") or obs.get("smali_class") or obs.get("method"):
        a = CORR._build_anchor(
            raw_cls=str(obs.get("cls") or ""),
            raw_smali=str(obs.get("smali_class") or ""),
            raw_method=str(obs.get("method") or ""),
            is_dynamic=True,
        )
        if a:
            out.append(a)
    for ent in (obs.get("entities") or []):
        if isinstance(ent, dict):
            a = CORR._build_anchor(
                raw_cls=str(ent.get("cls") or ""),
                raw_smali=str(ent.get("smali_class") or ""),
                raw_method=str(ent.get("method") or ""),
                is_dynamic=True,
            )
            if a and a not in out:
                out.append(a)
    return out


def _obs_matches_finding(obs: dict, f_anchors: list[dict[str, Any]]) -> bool:
    """True if an observation applies to ``f`` (entity-scoped when entity context exists).

    An observation without entity anchors cannot be attributed to any one
    site: it stays rule-wide only for findings that lack entity context too,
    and never silently applies to an entity-scoped finding (the caller
    flags those for review instead).
    """
    o_anchors = _obs_anchors(obs)
    if CORR.has_entity_context(f_anchors):
        if not o_anchors:
            return False
        tier, _ = CORR.match_pair(f_anchors, o_anchors)
        return tier in ("exact_method", "class_fallback", "smali_fallback")
    return True


def _flag_unattributed_observation(f: dict, cid: str, unattributed: list[dict],
                                   attributed_applied: bool) -> None:
    """Flag a finding whose rule has unattributable runtime observations.

    The finding is neither refuted nor promoted by them; ``needs_review``
    keeps the unattributed dynamic evidence visible for manual attribution.
    An already-recorded unattributed note is never duplicated (re-flagging
    the same finding is a no-op), and a pre-existing ``correlation.reason``
    is preserved and appended to rather than replaced.
    """
    hits = sum(_obs_count(o) for o in unattributed)
    states = ", ".join(sorted({str(o.get("observation") or "") for o in unattributed if o.get("observation")}))
    note = (
        f"{hits} runtime occurrence(s) across {len(unattributed)} observation(s) on this rule"
        f"{f' ({states})' if states else ''} {_UNATTRIBUTED_MARKER} and cannot be "
        f"attributed to this finding"
        f"{'; the arbitration above used attributed evidence only' if attributed_applied else ''}"
    )
    existing_corr = f.get("correlation") if isinstance(f.get("correlation"), dict) else {}
    prior_reason = str(existing_corr.get("reason") or "")
    if _UNATTRIBUTED_MARKER in prior_reason:
        return
    f["correlation"] = {
        **existing_corr,
        "needs_review": True,
        "rule_family": cid,
        "reason": f"{prior_reason}; {note}; review manually" if prior_reason else f"{note}; review manually",
    }
    f["needs_review"] = True


def apply_arbitration(findings: list[dict], observations: list[dict] | None = None,
                      cfg: C.Config | dict | None = None) -> list[dict]:
    """Merge dynamic control observations onto findings by canonical rule ID.

    Three-state evidence arbitration:
    - corroborated: dynamic observed the defect -> keep severity, elevate confidence to confirmed
    - corroborated + refuted_by_observation (conflicting): keep severity and preserve
      original confidence (avoid jumping to confirmed); annotate ``conflicting`` and
      ``needs_review=True`` when ``report.correlation`` is enabled
    - refuted_by_observation: dynamic observed the defensive control -> downgrade 1 band and annotate
    - unverified: no dynamic observation on that rule -> unchanged

    When both an observation and a finding carry entity context, matching is
    scoped by entity ``(class/smali, method)``: the observation must agree
    with the finding's entity before it refutes or promotes it.  An
    observation whose anchors lack any class/file context stays rule-wide
    only for findings that lack entity context too; against entity-scoped
    findings it is never applied silently — the finding is flagged
    ``needs_review`` so the unattributed dynamic evidence stays visible for
    manual attribution (that flag is governed by ``report.dynamic_arbitration``
    alone, not by ``report.correlation``).
    Never removes findings; respects ``report.dynamic_arbitration`` config flag.

    ``report.correlation`` only suppresses the ``conflicting``/``needs_review``
    annotation when both corroborating and refuting observations are present;
    it does not gate confidence preservation or corroborated/refuted arbitration,
    which are governed by ``report.dynamic_arbitration``.
    """
    cfg_report = C.as_config(cfg).get("report") or {}
    if not cfg_report.get("dynamic_arbitration", True):
        return findings

    if observations is None:
        return findings

    corr_enabled = bool(cfg_report.get("correlation", True))
    obs_by_rule: dict[str, list[dict]] = {}
    for obs in observations:
        if not isinstance(obs, dict):
            continue
        rid = _canonical_rule_id(obs.get("rule_id", ""))
        obs_by_rule.setdefault(rid, []).append(obs)

    for f in findings:
        if f.get("arbitration"):
            continue
        cid = _canonical_rule_id(f.get("rule_id", ""))
        rule_obs = obs_by_rule.get(cid)
        if not rule_obs:
            continue

        f_anchors = CORR.extract_anchors(f)
        scoped_obs = [o for o in rule_obs if _obs_matches_finding(o, f_anchors)]
        # Observations whose anchors lack any class/file context (entityless,
        # method-only, or framework-class-only) cannot be attributed to a
        # specific site: against an entity-scoped finding they no longer
        # refute or promote it (previously one entityless observation applied
        # to every site of the rule at once), so the finding is flagged for
        # review instead of being arbitrated by unattributable evidence.
        # The flag is a visibility act, not a correlation merge: it is gated
        # only by report.dynamic_arbitration, never by report.correlation.
        unattributed: list[dict] = []
        if CORR.has_entity_context(f_anchors):
            unattributed = [
                o for o in rule_obs
                if not CORR.has_entity_context(_obs_anchors(o))
            ]
        if not scoped_obs:
            if unattributed:
                _flag_unattributed_observation(f, cid, unattributed, attributed_applied=False)
            continue

        corroborated_obs = [o for o in scoped_obs if o.get("observation") == "corroborated"]
        refuted_obs = [o for o in scoped_obs if o.get("observation") in ("refuted_by_observation", "refuted")]
        has_conflict = bool(corroborated_obs and refuted_obs)

        if has_conflict and corr_enabled:
            existing_corr = f.get("correlation") if isinstance(f.get("correlation"), dict) else {}
            f["correlation"] = {
                **existing_corr,
                "state": "conflicting",
                "needs_review": True,
                "rule_family": cid,
                "reason": "Runtime observations both corroborated and refuted this rule across execution paths",
            }
            f["needs_review"] = True

        if corroborated_obs:
            best_obs = corroborated_obs[0]
            # Avoid promoting confidence to confirmed when refuting observations
            # contradict the corroborating evidence on the same rule/entity.
            if not has_conflict:
                if cid in NO_CONFIRM_ON_INFO_RULES and str(f.get("severity", "info")).lower() == "info":
                    pass
                else:
                    f["confidence"] = "confirmed"
            f["arbitration"] = {
                "state": "corroborated",
                "evidence": best_obs.get("evidence", ""),
                "count": sum(_obs_count(o) for o in corroborated_obs),
                "observation": best_obs,
            }
        elif refuted_obs:
            best_obs = refuted_obs[0]
            orig_sev = str(f.get("severity", "info")).lower()
            new_sev = SEV_DOWNGRADE.get(orig_sev, orig_sev)
            f["severity"] = new_sev
            f["arbitration"] = {
                "state": "refuted_by_observation",
                "original_severity": orig_sev,
                "downgraded_severity": new_sev,
                "evidence": best_obs.get("evidence", ""),
                "count": sum(_obs_count(o) for o in refuted_obs),
                "observation": best_obs,
            }

        if unattributed:
            # Attributed evidence above decided the arbitration state; the
            # unattributable observations on this rule still could not be
            # attributed to this site and must not stay invisible.
            _flag_unattributed_observation(f, cid, unattributed, attributed_applied=True)

    return findings


def apply_taint_corroboration(
    findings: list[dict],
    cfg: C.Config | dict | None = None,
) -> list[dict]:
    """Attach non-promoting FlowDroid taint corroboration metadata onto matching static findings.

    Handles both FlowDroid findings folded into a static finding by ``correlate_findings``
    and separate ``FLOW-*`` findings sharing a canonical rule ID and compatible entity
    anchors. Never promotes finding confidence.
    """
    _ = cfg
    flow_candidates: list[dict] = [
        item for item in findings
        if isinstance(item, dict)
        and (
            "flowdroid" in CORR.sources_of(item)
            or str(item.get("rule_id") or "").startswith("FLOW-")
        )
    ]
    if not flow_candidates:
        return findings

    flow_anchors: list[tuple[dict, str, list[dict[str, Any]]]] = []
    for fl in flow_candidates:
        if CORR.sources_of(fl) != {"flowdroid"}:
            continue
        canon = str(
            fl.get("canonical_rule_id")
            or _canonical_rule_id(str(fl.get("rule_id") or ""))
        ).strip()
        if canon:
            flow_anchors.append((fl, canon, CORR.extract_anchors(fl)))

    by_canon_non_flow: dict[str, list[dict]] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        if CORR.sources_of(f) == {"flowdroid"}:
            continue
        canon = str(
            f.get("canonical_rule_id")
            or _canonical_rule_id(str(f.get("rule_id") or ""))
        ).strip()
        if canon:
            by_canon_non_flow.setdefault(canon, []).append(f)

    for f in findings:
        if not isinstance(f, dict) or f.get("positive"):
            continue
        srcs = CORR.sources_of(f)
        if srcs == {"flowdroid"}:
            continue
        canon = str(
            f.get("canonical_rule_id")
            or _canonical_rule_id(str(f.get("rule_id") or ""))
        ).strip()
        if not canon:
            continue

        if "flowdroid" in srcs and len(srcs) > 1:
            fd_rec = next(
                (
                    r for r in (f.get("source_records") or [])
                    if isinstance(r, dict) and r.get("engine") == "flowdroid"
                ),
                {},
            )
            fd_ev_entry = next(
                (
                    m for m in (f.get("merged_evidence") or [])
                    if isinstance(m, dict) and m.get("engine") == "flowdroid"
                ),
                {},
            )
            fd_rid = str(
                fd_rec.get("rule_id")
                or fd_ev_entry.get("rule_id")
                or next((a for a in (f.get("also_reported_as") or []) if str(a).startswith("FLOW-")), "")
                or "FLOW"
            )
            f_extra = f.get("extra") if isinstance(f.get("extra"), dict) else {}
            corrob: dict[str, Any] = {
                "state": "taint_corroborated",
                "engine": "flowdroid",
                "rule_id": fd_rid,
                "flows": len(f.get("code_flows") or []),
                "evidence": C.redact(str(fd_ev_entry.get("evidence") or f.get("evidence") or ""))[:240],
            }
            src_loc = str(f.get("source_location") or f_extra.get("source_location") or "").strip()
            if src_loc:
                corrob["source_location"] = C.redact(src_loc)
            if fd_ev_entry.get("location"):
                corrob["sink_location"] = C.redact(str(fd_ev_entry["location"]))
            f["corroboration"] = corrob
            continue

        f_anchors = CORR.extract_anchors(f)
        single_cand = len(by_canon_non_flow.get(canon) or []) == 1
        for fl, fl_canon, fl_anch in flow_anchors:
            if fl is f or fl_canon != canon:
                continue
            tier, _ = CORR.match_pair(f_anchors, fl_anch)
            if tier in ("exact_method", "class_fallback", "smali_fallback") or (
                tier == "no_context" and single_cand and not CORR.has_entity_context(fl_anch)
            ):
                fl_rid = str(
                    next((a for a in (fl.get("also_reported_as") or []) if str(a).startswith("FLOW-")), "")
                    or fl.get("rule_id")
                    or "FLOW"
                )
                fl_extra = fl.get("extra") if isinstance(fl.get("extra"), dict) else {}
                corrob = {
                    "state": "taint_corroborated",
                    "engine": "flowdroid",
                    "rule_id": fl_rid,
                    "flows": len(fl.get("code_flows") or []),
                    "evidence": C.redact(str(fl.get("evidence") or ""))[:240],
                }
                src_loc = str(fl.get("source_location") or fl_extra.get("source_location") or "").strip()
                if src_loc:
                    corrob["source_location"] = C.redact(src_loc)
                if fl.get("location"):
                    corrob["sink_location"] = C.redact(str(fl["location"]))
                f["corroboration"] = corrob
                if not f.get("code_flows") and isinstance(fl.get("code_flows"), list):
                    f["code_flows"] = C.redact_data(list(fl["code_flows"]))
                break

    return findings


def _arbitration_section(refuted: list[dict]) -> str:
    """Render the Evidence arbitration section for findings downgraded by dynamic observation."""
    if not refuted:
        return ""
    lines = [
        "\n## Evidence arbitration\n",
        "Findings downgraded based on defensive controls observed on instrumented execution paths. "
        "One execution path cannot clear another path; findings are downgraded and annotated, never removed.\n",
    ]
    for f in refuted:
        arb = f.get("arbitration") or {}
        orig = arb.get("original_severity", f.get("severity"))
        curr = f.get("severity")
        loc = C.redact(str(f.get("location") or "unknown"))
        snip = (f.get("snippet") or "").strip().split("\n")[0]
        static_desc = snip or f.get("evidence") or f.get("title")
        static_desc = C.redact(str(static_desc))
        count = arb.get("count", 1)
        dyn_ev = C.redact(str(arb.get("evidence") or "defensive control observed"))
        status_desc = f"downgraded {orig} → {curr}" if orig != curr else f"refuted at {curr} severity"
        lines.append(
            f"- **{f.get('title', 'Untitled finding')}** (`{f.get('rule_id')}`) — {status_desc}\n"
            f"  - static: {static_desc} at `{loc}`\n"
            f"  - dynamic: {dyn_ev} observed {count}×\n"
        )
    return "\n".join(lines)
