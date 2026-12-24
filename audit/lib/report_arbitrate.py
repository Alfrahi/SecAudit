"""Three-state evidence arbitration between static findings and runtime observations.

Dynamic control observations are joined onto findings by canonical rule ID and
entity anchors.  Authority to refute or promote requires a defensible
call-site identity: the observation and the finding must agree on class AND
method, or their method pair must be a reviewed semantic equivalence
(``_SEMANTIC_CALLSITE_MAPPINGS``) within one class.  Class- or smali-level
agreement alone never clears or confirms anything — it flags the finding for
review instead.  A corroborating observation elevates confidence, a refuting
one downgrades severity one band and annotates the finding, and no observation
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

# Arbitration match tiers recorded on the finding so a reviewer can audit why
# an observation was allowed to refute or promote it.  ``exact_method`` and
# ``semantic_callsite`` are authoritative call-site identities;
# ``unique_candidate`` attributes an entity-scoped observation to a finding
# that names no entity because the finding is the rule's only site;
# ``rule_wide`` is the entityless-on-both-sides case where no site identity
# exists to disagree with.
_TIER_EXACT = "exact_method"
_TIER_SEMANTIC = "semantic_callsite"
_TIER_UNIQUE = "unique_candidate"
_TIER_RULE_WIDE = "rule_wide"
_AUTHORITATIVE_TIERS = frozenset({_TIER_EXACT, _TIER_SEMANTIC, _TIER_UNIQUE, _TIER_RULE_WIDE})

# Marker embedded in the unattributed-observation review note.  The
# idempotency guard in _flag_unattributed_observation keys on it, so the
# writer and the guard cannot drift apart on a rewording.
_UNATTRIBUTED_MARKER = "carry no entity anchors"

# Marker embedded in the unresolved-call-site review note (class-level
# agreement without an exact or reviewed call-site match, and entity-scoped
# evidence that cannot be attributed to an entityless finding).  The
# idempotency guard keys on it the same way.
_CALLSITE_REVIEW_MARKER = "cannot clear or confirm this finding"

# Reviewed semantic call-site equivalences for evidence arbitration.
#
# Each entry maps one canonical rule id to the method-name pairs that describe
# the same call site from the static and the runtime side.  A static finding
# anchors the callback that implements the defect (e.g. the onReceivedSslError
# override a WebView SSL rule flags), while the runtime observation records the
# framework action taken inside it (SslErrorHandler.proceed / .cancel).  Within
# one class those two spellings are the same call site, so the observation may
# arbitrate the finding; between different classes the equivalence never
# applies.  Every entry is a deliberate, reviewed decision: an unmapped method
# pair in the same class is a different call site and must never clear or
# confirm anything on class-level agreement alone.  Method tokens are
# normalized by ``_method_key`` before lookup, so an explicitly reviewed
# overload or event-style spelling matches its bare counterpart.
_SEMANTIC_CALLSITE_MAPPINGS: dict[str, frozenset[frozenset[str]]] = {
    "WEB-SSL-ERROR": frozenset({
        frozenset({"onreceivedsslerror", "proceed"}),
        frozenset({"onreceivedsslerror", "cancel"}),
    }),
}


def _method_key(name: str) -> str:
    """Comparable call-site method token for arbitration matching.

    Java/Kotlin method names never contain a dot, so a dotted value is
    event-style notation (``SslErrorHandler.proceed``) whose last segment is
    the method; a parenthesized suffix is an overload-signature spelling of the
    same method.  Both normalize away, case-insensitively, before comparison so
    equivalent spellings of one method match while genuinely different method
    names still disagree.
    """
    s = str(name or "").strip()
    if not s:
        return ""
    s = s.split("(", 1)[0].strip()
    if "." in s:
        s = s.rsplit(".", 1)[1].strip()
    return s.lower()


def _semantic_callsite_match(cid: str, f_method: str, o_method: str) -> bool:
    """True when ``(f_method, o_method)`` is a reviewed equivalence for ``cid``."""
    table = _SEMANTIC_CALLSITE_MAPPINGS.get(cid)
    if not table:
        return False
    k_f, k_o = _method_key(f_method), _method_key(o_method)
    if not k_f or not k_o or k_f == k_o:
        return False
    return frozenset({k_f, k_o}) in table


def _strict_same_class(fa: dict[str, Any], oa: dict[str, Any]) -> bool:
    """True for exact class identity (outer-class agreement is not enough).

    The curated equivalences rename the *method* of one call site; widening the
    class half to outer-class agreement would let an observation anchored in an
    enclosing class clear a finding inside an anonymous inner class of it, so
    the equivalence requires the class itself to agree.
    """
    f_cls, o_cls = str(fa.get("class_name") or ""), str(oa.get("class_name") or "")
    if f_cls and f_cls == o_cls:
        return True
    f_sm, o_sm = str(fa.get("smali_class") or ""), str(oa.get("smali_class") or "")
    if f_sm and f_sm == o_sm:
        return True
    f_file, o_file = str(fa.get("file") or ""), str(oa.get("file") or "")
    return bool(f_file) and f_file.lower() == o_file.lower()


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


def _callsite_authority(
    cid: str,
    f_anchors: list[dict[str, Any]],
    o_anchors: list[dict[str, Any]],
) -> tuple[str, str]:
    """Classify a runtime observation's authority over an entity-scoped finding.

    Returns ``(tier, reason)``.  Only ``exact_method`` (class and method agree)
    and ``semantic_callsite`` (a reviewed equivalence from
    ``_SEMANTIC_CALLSITE_MAPPINGS`` within one class) are authoritative: they may
    refute or promote.  Class-level agreement without a comparable method
    (``class_only``) and concrete but different method names in the same class
    (``method_mismatch``) describe an unresolved or a different call site and
    never arbitrate — the caller surfaces ``class_only`` for review.  An empty
    tier means the observation names a different class entirely and is evidence
    for some other site.
    """
    semantic: tuple[str, str] | None = None
    mismatch = ""
    class_only = ""
    for fa in f_anchors:
        for oa in o_anchors:
            if not CORR._classes_compatible(fa, oa):
                continue
            f_m = str(fa.get("method") or "")
            o_m = str(oa.get("method") or "")
            k_f, k_o = _method_key(f_m), _method_key(o_m)
            if k_f and k_o:
                if k_f == k_o:
                    return _TIER_EXACT, f"observation and finding agree on class and method ({f_m or k_f})"
                if semantic is None and _strict_same_class(fa, oa) and _semantic_callsite_match(cid, f_m, o_m):
                    cls_p = str(fa.get("class_name") or oa.get("class_name") or "")
                    semantic = (
                        _TIER_SEMANTIC,
                        f"reviewed call-site equivalence for {cid} in {cls_p}: {f_m} <-> {o_m}",
                    )
                elif not mismatch:
                    mismatch = (
                        f"observation names a different call site in the same class "
                        f"(method '{o_m}' vs this finding's '{f_m}')"
                    )
            elif not class_only:
                cls_p = str(fa.get("class_name") or oa.get("class_name") or "")
                class_only = (
                    f"observation agrees on class {cls_p} but names no comparable method"
                )
    if semantic is not None:
        return semantic
    if mismatch:
        return "method_mismatch", mismatch
    if class_only:
        return "class_only", class_only
    return "", ""


def _append_review_note(f: dict, cid: str, note: str, marker: str) -> None:
    """Append a ``needs_review`` note to a finding's correlation reason.

    An already-recorded note carrying ``marker`` is never duplicated
    (re-flagging the same finding is a no-op), and a pre-existing
    ``correlation.reason`` is preserved and appended to rather than replaced.
    """
    raw_corr = f.get("correlation")
    existing_corr: dict[str, Any] = raw_corr if isinstance(raw_corr, dict) else {}
    prior_reason = str(existing_corr.get("reason") or "")
    if marker in prior_reason:
        return
    f["correlation"] = {
        **existing_corr,
        "needs_review": True,
        "rule_family": cid,
        "reason": f"{prior_reason}; {note}; review manually" if prior_reason else f"{note}; review manually",
    }
    f["needs_review"] = True


def _obs_note_prefix(observations: list[dict]) -> str:
    """Shared ``N runtime occurrence(s) across M observation(s)`` note prefix."""
    hits = sum(_obs_count(o) for o in observations)
    states = ", ".join(sorted({
        str(o.get("observation") or "") for o in observations if o.get("observation")
    }))
    return (
        f"{hits} runtime occurrence(s) across {len(observations)} observation(s) on this rule"
        f"{f' ({states})' if states else ''}"
    )


def _flag_unattributed_observation(f: dict, cid: str, unattributed: list[dict],
                                   attributed_applied: bool) -> None:
    """Flag a finding whose rule has unattributable runtime observations.

    The finding is neither refuted nor promoted by them; ``needs_review``
    keeps the unattributed dynamic evidence visible for manual attribution.
    """
    note = (
        f"{_obs_note_prefix(unattributed)} {_UNATTRIBUTED_MARKER} and cannot be "
        f"attributed to this finding"
        f"{'; the arbitration above used attributed evidence only' if attributed_applied else ''}"
    )
    _append_review_note(f, cid, note, _UNATTRIBUTED_MARKER)


def _flag_unresolved_callsite(f: dict, cid: str, unresolved: list[dict], detail: str) -> None:
    """Flag a finding whose rule has runtime evidence with no defensible call-site match.

    The observations agree with the finding's class but not with an exact or
    reviewed call site (or carry entity anchors that cannot be attributed to an
    entityless finding).  Such evidence must never refute or promote the
    finding; ``needs_review`` keeps it visible for manual attribution instead
    of a silent class-level clearance.
    """
    note = (
        f"{_obs_note_prefix(unresolved)} {detail} and {_CALLSITE_REVIEW_MARKER} "
        "without an exact method or reviewed call-site match"
    )
    _append_review_note(f, cid, note, _CALLSITE_REVIEW_MARKER)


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

    Refuting or promoting requires a defensible call-site identity.  When the
    finding carries entity context, an observation arbitrates it only when
    their anchors agree on class AND method, or when the method pair is a
    reviewed semantic equivalence (``_SEMANTIC_CALLSITE_MAPPINGS``) within one
    class.  Class- or smali-level agreement alone never clears or confirms:
    those observations flag the finding ``needs_review`` so the unresolved
    dynamic evidence stays visible for manual attribution.

    An observation whose anchors lack any class/file context (entityless,
    method-only, or framework-class-only) cannot be attributed to any one
    site: it stays rule-wide only for findings that lack entity context too,
    and never silently applies to an entity-scoped finding — those are flagged
    ``needs_review`` (that flag is governed by ``report.dynamic_arbitration``
    alone, not by ``report.correlation``).  Conversely, entity-scoped evidence
    reaches an entityless finding only when that finding is the rule's only
    site, so the attribution is unique; with several sites the evidence could
    belong to any of them and is flagged for review instead.

    Every applied observation records its match tier and reason on the finding
    (``arbitration.match_tier`` / ``arbitration.match_reason``) so a reviewer
    can audit why the evidence was allowed to arbitrate.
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

    # Entity-scoped evidence may attribute to a finding without entity context
    # only when that finding is the rule's sole site: with several sites the
    # observation could belong to any of them and must not clear them all.
    rule_finding_counts: dict[str, int] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        rid = _canonical_rule_id(f.get("rule_id", ""))
        if rid:
            rule_finding_counts[rid] = rule_finding_counts.get(rid, 0) + 1

    for f in findings:
        if f.get("arbitration"):
            continue
        cid = _canonical_rule_id(f.get("rule_id", ""))
        rule_obs = obs_by_rule.get(cid)
        if not rule_obs:
            continue

        f_anchors = CORR.extract_anchors(f)
        f_entity = CORR.has_entity_context(f_anchors)
        # attributed: observations with a defensible call-site identity, keyed
        # by normalized observation state, each with its match tier and reason.
        attributed: dict[str, list[tuple[dict, str, str]]] = {}
        unattributed: list[dict] = []
        unresolved: list[dict] = []
        for o in rule_obs:
            state = "refuted_by_observation" if o.get("observation") == "refuted" else str(o.get("observation") or "")
            if state not in ("corroborated", "refuted_by_observation"):
                continue
            o_anchors = _obs_anchors(o)
            if not CORR.has_entity_context(o_anchors):
                if f_entity:
                    # Entityless evidence (no class/file context) cannot be
                    # attributed to a specific site: against an entity-scoped
                    # finding it never refutes or promotes (one anchorless
                    # observation must not apply to every site of the rule at
                    # once), so the finding is flagged for review instead.
                    unattributed.append(o)
                    continue
                # An entityless finding has no site an entityless observation
                # could disagree with: rule-wide arbitration stays.
                attributed.setdefault(state, []).append((
                    o,
                    _TIER_RULE_WIDE,
                    "rule-wide arbitration: neither the observation nor the finding carries entity context",
                ))
                continue
            if not f_entity:
                if rule_finding_counts.get(cid, 0) == 1:
                    attributed.setdefault(state, []).append((
                        o,
                        _TIER_UNIQUE,
                        "observation attributed by uniqueness: this finding is the rule's only site and names no entity",
                    ))
                else:
                    unresolved.append(o)
                continue
            tier, reason = _callsite_authority(cid, f_anchors, o_anchors)
            if tier in _AUTHORITATIVE_TIERS:
                attributed.setdefault(state, []).append((o, tier, reason))
            elif tier == "class_only":
                unresolved.append(o)
            # method_mismatch and cross-class observations name another call
            # site: they neither arbitrate this finding nor flag it.

        corroborated_obs = attributed.get("corroborated") or []
        refuted_obs = attributed.get("refuted_by_observation") or []
        has_conflict = bool(corroborated_obs and refuted_obs)

        if has_conflict and corr_enabled:
            raw_corr = f.get("correlation")
            existing_corr: dict[str, Any] = raw_corr if isinstance(raw_corr, dict) else {}
            f["correlation"] = {
                **existing_corr,
                "state": "conflicting",
                "needs_review": True,
                "rule_family": cid,
                "reason": "Runtime observations both corroborated and refuted this rule across execution paths",
            }
            f["needs_review"] = True

        if corroborated_obs:
            best_obs, best_tier, best_reason = corroborated_obs[0]
            # Avoid promoting confidence to confirmed when refuting observations
            # contradict the corroborating evidence on the same call site.
            if not has_conflict:
                if cid in NO_CONFIRM_ON_INFO_RULES and str(f.get("severity", "info")).lower() == "info":
                    pass
                else:
                    f["confidence"] = "confirmed"
            f["arbitration"] = {
                "state": "corroborated",
                "match_tier": best_tier,
                "match_reason": C.redact(best_reason),
                "evidence": best_obs.get("evidence", ""),
                "count": sum(_obs_count(o) for o, _, _ in corroborated_obs),
                "observation": best_obs,
            }
        elif refuted_obs:
            best_obs, best_tier, best_reason = refuted_obs[0]
            orig_sev = str(f.get("severity", "info")).lower()
            new_sev = SEV_DOWNGRADE.get(orig_sev, orig_sev)
            f["severity"] = new_sev
            f["arbitration"] = {
                "state": "refuted_by_observation",
                "original_severity": orig_sev,
                "downgraded_severity": new_sev,
                "match_tier": best_tier,
                "match_reason": C.redact(best_reason),
                "evidence": best_obs.get("evidence", ""),
                "count": sum(_obs_count(o) for o, _, _ in refuted_obs),
                "observation": best_obs,
            }

        if unresolved:
            # Class-level agreement without a defensible call-site identity (or
            # entity-scoped evidence an entityless finding cannot uniquely
            # claim) must not stay invisible either: it can neither refute nor
            # promote, and the review flag says why.
            if f_entity:
                detail = "agree with this finding's class but name no exact or reviewed call site"
            else:
                detail = (
                    "carry entity anchors that cannot be attributed to this finding "
                    f"({rule_finding_counts.get(cid, 0)} findings of this rule exist and it names no entity)"
                )
            _flag_unresolved_callsite(f, cid, unresolved, detail)

        if unattributed:
            # Attributed evidence above decided the arbitration state; the
            # unattributable observations on this rule still could not be
            # attributed to this site and must not stay invisible.
            _flag_unattributed_observation(
                f, cid, unattributed, attributed_applied=bool(corroborated_obs or refuted_obs))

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
            raw_extra = f.get("extra")
            f_extra: dict[str, Any] = raw_extra if isinstance(raw_extra, dict) else {}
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
                raw_fl_extra = fl.get("extra")
                fl_extra: dict[str, Any] = raw_fl_extra if isinstance(raw_fl_extra, dict) else {}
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
        tier = str(arb.get("match_tier") or "").strip()
        tier_note = f" — call-site match: {C.redact(tier)}" if tier else ""
        status_desc = f"downgraded {orig} → {curr}" if orig != curr else f"refuted at {curr} severity"
        lines.append(
            f"- **{f.get('title', 'Untitled finding')}** (`{f.get('rule_id')}`) — {status_desc}\n"
            f"  - static: {static_desc} at `{loc}`\n"
            f"  - dynamic: {dyn_ev} observed {count}×{tier_note}\n"
        )
    return "\n".join(lines)
