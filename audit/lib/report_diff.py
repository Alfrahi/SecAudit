"""Cross-run report comparison and evidence bundle export helpers.

``compare_reports`` classifies findings across runs by content-derived
``finding_id``.  Bucket transitions dominate severity/confidence deltas, with
suppression as the dominant signal (newly-suppressed = improved, unsuppressed
= regressed).  A finding that regains a gating bucket from a non-gating one
(an arbitration refutation lifted, or a positive control now reported as a
defect) gates again, so that transition is a regression.  SDK findings take
part in new/worsened detection like primary findings — they carry score
weight and gate run-over-run regressions, though they never gate the per-run
``--fail-on SEV`` threshold.  Refuted (arbitration-downgraded) and
positive-control findings never gate or score, so their appearance,
disappearance, and moves out of a gating bucket are unchanged-count only.

Absence is only remediation when the surface that produces the finding was
measured again.  When a document's per-stage source health is available (an
explicit ``coverage.stage_status()`` mapping, or a compact report's embedded
``coverage.stages`` block), a missing finding whose source stage did not run,
errored, went stale, or whose evidence cannot be verified against the target
is classified ``unmeasured`` — never ``fixed`` — and carries the stage and
reason.  Documents without health information keep the prior behavior, so
older snapshots compare exactly as before.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from . import common as C
from .coverage_engine import rule_stage
from .report_common import CONF_RANK, _is_positive
from .report_score import _is_refuted

_BUNDLE_EXACT_JSONS = frozenset({
    "inventory.json",
    "static.json",
    "component_graph.json",
    "sca.json",
    "mobsf.json",
    "coverage.json",
    "findings.all.json",
    "run_manifest.json",
    # Analyst review sidecar: tester verdicts travel with the evidence they
    # review so a restored bundle carries the same annotations.
    "analyst_review.json",
})

# Default per-artefact inclusion cap for evidence bundles.  events.json is an
# intermediate that can grow into hundreds of megabytes on a chatty session;
# every artefact larger than the cap is *named* in the bundle manifest's
# ``skipped`` list (and warned on stderr) instead of being included silently or
# read unbounded into memory.
DEFAULT_BUNDLE_MAX_ARTEFACT_BYTES = 67108864

# Streaming chunk for bundle writes: artefacts are hashed and zipped in
# fixed-size chunks so memory stays bounded regardless of artefact size.
_BUNDLE_STREAM_CHUNK = 1024 * 1024

# Buckets that never score and never gate: their items cannot regress or
# improve a run, so compare_reports keeps them out of the new/fixed/regressed/
# improved lists entirely (unchanged-count only).
_NON_GATING_BUCKETS = frozenset({"refuted", "positive"})

# Buckets whose items gate the cross-run comparison: they carry score weight
# or participate in transition classification, so regaining one of them from
# a non-gating state is a regression.
_GATING_BUCKETS = frozenset({"primary", "leads", "sdk"})

# Stage statuses that mean the surface produced incomplete or no trustworthy
# evidence this run: a previously reported finding absent from an error,
# timed-out, unavailable, skipped, or partial scan (e.g. truncated offline CVE
# DB or engine errors/skipped files) must classify as ``unmeasured``, never
# ``fixed``.
_UNMEASURED_STATUSES = frozenset({"error", "timeout", "unavailable", "not_run", "partial"})

# Identity verdicts that leave a stage's evidence unverifiable for the
# current target: the stage may have run, but its silence proves nothing
# about this build.  ``stale``/``foreign`` artefacts are quarantined upstream
# (they already read as not-run here); ``legacy`` is deliberately absent —
# it loads with a visible note wherever identity enforcement is off, so it is
# not by itself an unmeasured surface.
_UNMEASURED_IDENTITY_VERDICTS = frozenset({"stale", "foreign", "unverified"})

# Upper bound for a stage reason copied into the diff document.
_UNMEASURED_REASON_CAP = 300


def _finding_key(f: dict[str, Any]) -> str:
    fid = str(f.get("finding_id") or "").strip()
    if fid:
        return fid
    rid = str(f.get("rule_id") or "")
    loc = str(f.get("location") or "").strip()
    if not loc:
        raw_locs = f.get("locations")
        if isinstance(raw_locs, list) and raw_locs:
            first = raw_locs[0]
            if isinstance(first, dict):
                f_file = str(first.get("file") or "").strip()
                f_line = first.get("line")
                loc = f"{f_file}:{f_line}" if f_file and f_line else f_file
            elif first:
                loc = str(first).strip()
    if loc:
        return f"{rid}:{loc}"
    # Deterministic digest avoids collapsing distinct unlocated findings onto `rule_id:`
    raw_bytes = json.dumps(f, sort_keys=True, default=str).encode("utf-8")
    return f"{rid}:sha256:{hashlib.sha256(raw_bytes).hexdigest()[:12]}"


def _collect_bucketed_findings(doc: dict[str, Any]) -> dict[str, tuple[str, dict[str, Any]]]:
    """Flatten every report finding bucket with provenance.

    Besides ``findings``/``leads``/``suppressed`` this reads the JSON keys
    ``sdk_findings``/``refuted_findings``/``positives`` (part of every JSON
    report, compact or not) so a cross-run comparison sees the whole
    population: a brand-new third-party finding in ``sdk_findings`` must trip
    the regression gate instead of rendering as ``new=0``.

    The bucket is derived from the item's own state before the list it was
    found in: a ``suppressed`` flag wins first, then arbitration refutation
    (``arbitration.state == "refuted_by_observation"``), then a positive
    control.  That keeps the classification independent of report format — a
    refuted SDK finding or a positive control is non-gating no matter which
    list carries it.  Current JSON reports (compact and default) list
    positive controls in ``positives`` only; older snapshots or hand-built
    documents may additionally carry them inside ``findings``, and the
    field-derived state classifies every copy identically.  The field
    precedence above is per entry: when the same key is listed under two
    buckets with different states (only possible in hand-built documents),
    the later list listed here wins.  That rule is deterministic, and the
    winning bucket decides the gate outcome.
    """
    out: dict[str, tuple[str, dict[str, Any]]] = {}
    for bucket, key in (
        ("primary", "findings"),
        ("leads", "leads"),
        ("sdk", "sdk_findings"),
        ("refuted", "refuted_findings"),
        ("positive", "positives"),
        ("suppressed", "suppressed"),
    ):
        items = doc.get(key)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            eff_bucket = bucket
            if item.get("suppressed"):
                eff_bucket = "suppressed"
            elif _is_refuted(item):
                eff_bucket = "refuted"
            elif _is_positive(item):
                eff_bucket = "positive"
            out[_finding_key(item)] = (eff_bucket, item)
    return out


def _reason_text(reason: Any) -> str:
    """Collapse, redact, and bound a stage reason for the diff document."""
    text = " ".join(str(reason or "").split())
    return C.redact(text)[:_UNMEASURED_REASON_CAP]


def _doc_status_block(
    doc: dict[str, Any], explicit: Any, *, label: str,
) -> dict[str, Any] | None:
    """The per-stage source-health mapping for one compared document.

    An explicit mapping (a ``coverage.stage_status()`` result) wins; without
    one, a compact report's embedded ``coverage.stages`` block is used.
    Documents carrying neither have no health information: every stage reads
    unknown and the comparison keeps its prior behavior.  A non-dict explicit
    value is caller error — warned about, then ignored in the fail-safe
    direction.
    """
    if explicit is not None:
        if isinstance(explicit, dict):
            return explicit
        C.warn(f"compare: {label} source status is not a dict; "
               "source health cannot be evaluated for it")
        return None
    cov = doc.get("coverage") if isinstance(doc, dict) else None
    if isinstance(cov, dict) and isinstance(cov.get("stages"), dict):
        return cov["stages"]
    return None


def _stage_health(block: dict[str, Any], stage: str) -> tuple[str, str]:
    """Health of one stage under a source-status mapping.

    Returns ``("measured", "")`` when the stage produced trustworthy
    evidence, ``("unmeasured", reason)`` when it did not (missing, errored,
    stale, or unverifiable evidence), and ``("unknown", "")`` when the
    mapping says nothing about the stage.  Unknown never reclassifies: a
    stage the mapping does not name (an optional plugin outside the core
    status table, or health information that was never supplied) must keep
    the prior comparison behavior instead of manufacturing unmeasured
    states, while a stage it names with an unreadable entry fails closed.
    """
    if stage not in block:
        return ("unknown", "")
    entry = block.get(stage)
    if not isinstance(entry, dict):
        return ("unmeasured", "stage status is unreadable")
    ran = bool(entry.get("ran"))
    status = str(entry.get("status") or entry.get("state") or "").strip().lower()
    if not ran or status in _UNMEASURED_STATUSES:
        reason = _reason_text(entry.get("reason"))
        return ("unmeasured", reason or f"stage result is {status or 'not_run'}")
    if entry.get("stale"):
        return ("unmeasured", "stage result is stale")
    health = entry.get("health")
    if isinstance(health, dict):
        identity = health.get("identity")
        if isinstance(identity, dict):
            verdict = str(identity.get("verdict") or "").strip().lower()
            if verdict in _UNMEASURED_IDENTITY_VERDICTS:
                return ("unmeasured", f"stage evidence is {verdict} for this target")
    return ("measured", "")


def _finding_stage_names(f: dict[str, Any]) -> list[str]:
    """The pipeline stages whose evidence a finding is built from.

    Correlated findings join their engines with ``+`` in ``source``; the
    absence of such a finding proves nothing while any contributing engine is
    unmeasured, so every name is returned.  Without a usable ``source`` the
    canonical rule-to-stage routing decides.
    """
    raw = f.get("source")
    names: list[str] = []
    if isinstance(raw, str):
        for part in raw.split("+"):
            name = part.strip().lower()
            if name and name not in names:
                names.append(name)
    if not names:
        names.append(rule_stage(str(f.get("canonical_rule_id") or f.get("rule_id") or "")))
    return names


def _absence_health(
    block: dict[str, Any] | None, f: dict[str, Any],
) -> tuple[str, str, str]:
    """Health verdict for a finding's absence from the owning document.

    Returns ``(health, stage, reason)``.  Any unmeasured contributing stage
    makes the absence unmeasured (the first one names the item); a document
    without health information — or a stage it does not name — leaves the
    absence to the prior classification.
    """
    if not isinstance(block, dict):
        return ("unknown", "", "")
    fallback = ("measured", "", "")
    for stage in _finding_stage_names(f):
        state, reason = _stage_health(block, stage)
        if state == "unmeasured":
            return ("unmeasured", stage, reason)
        if state == "unknown" and fallback[0] == "measured":
            fallback = ("unknown", stage, "")
    return fallback


def _finite_number(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    fval = float(val)
    return fval if math.isfinite(fval) else None


def _doc_package(doc: dict[str, Any]) -> str:
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    return str(meta.get("pkg") or doc.get("package") or "")


def _doc_score(doc: dict[str, Any]) -> float | None:
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    raw = meta.get("score") if "score" in meta else doc.get("score")
    return _finite_number(raw)


def compare_reports(
    current: dict[str, Any] | Any,
    previous: dict[str, Any] | Any,
    *,
    current_status: dict[str, Any] | None = None,
    previous_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare two JSON report payloads by ``finding_id`` across report buckets.

    Bucket transitions are evaluated before severity/confidence deltas, and
    suppression is the dominant signal: a finding that became suppressed
    (accepted risk) no longer gates or scores, so it is an improvement no
    matter how its severity or confidence moved, while lifting a suppression
    stays a regression.  A finding that regains a gating bucket from a
    non-gating one (an arbitration refutation lifted, or a positive control
    now reported as a defect) gates again and is a regression; the mirror
    move (gating to refuted/positive) stays unchanged-count only — leaving
    the gating population is a documented policy, never a silent fix.  SDK
    findings participate like primary findings for new/worsened detection
    (they carry score weight and gate run-over-run regressions; they never
    gate the per-run ``--fail-on SEV`` threshold).  Refuted and positive
    items never gate or score, so apart from reactivation they are
    unchanged-count only in every direction: appearing, persisting,
    disappearing, or moving between a non-gating bucket and a gating one
    never produces new/fixed/regressed/improved entries beyond the rules
    above (their effect is visible in the score delta instead).

    Source health turns absence into information.  ``current_status`` /
    ``previous_status`` accept a ``coverage.stage_status()`` mapping for the
    run each document describes; without one, a compact report's embedded
    ``coverage.stages`` block is read.  A finding missing from a document
    whose stage for it did not run, errored, went stale, or whose evidence is
    unverifiable for the target is classified ``unmeasured`` (the item names
    the stage and reason) instead of ``fixed`` — and a finding first recorded
    by a document whose stage for it was unmeasured is not counted ``new``.
    Health that is unavailable keeps the prior behavior, so snapshots without
    any health fields compare exactly as before.

    A document without an ``sdk_findings`` key never recorded third-party
    findings (older default-format snapshots), so its SDK population is
    "not measured" rather than empty: SDK-bucket items are not classified
    new/fixed against such a document, which keeps a report-format change
    from manufacturing gate trips.
    """
    cur_doc: dict[str, Any] = current if isinstance(current, dict) else {}
    prev_doc: dict[str, Any] = previous if isinstance(previous, dict) else {}
    cur_map = _collect_bucketed_findings(cur_doc)
    prev_map = _collect_bucketed_findings(prev_doc)
    cur_status = _doc_status_block(cur_doc, current_status, label="current")
    prev_status = _doc_status_block(prev_doc, previous_status, label="previous")
    # A document records its third-party population iff "sdk_findings" is a
    # list — every JSON report emits the key, empty or not.  An absent OR
    # malformed (null/string/dict) key counts as "not measured": the fail-safe
    # direction for a gate, since a malformed snapshot then stays silent
    # instead of manufacturing false new/fixed classifications.  A malformed
    # value is warned about so an operator knows their snapshot's third-party
    # population is not being gated.
    for label, doc in (("previous", prev_doc), ("current", cur_doc)):
        if "sdk_findings" in doc and not isinstance(doc.get("sdk_findings"), list):
            C.warn(f"compare: {label} snapshot's sdk_findings is not a list; "
                   "its third-party population cannot be gated")
    prev_sdk_measured = isinstance(prev_doc.get("sdk_findings"), list)
    cur_sdk_measured = isinstance(cur_doc.get("sdk_findings"), list)

    new_findings: list[dict[str, Any]] = []
    fixed_findings: list[dict[str, Any]] = []
    regressed_findings: list[dict[str, Any]] = []
    improved_findings: list[dict[str, Any]] = []
    unmeasured_findings: list[dict[str, Any]] = []
    unchanged_count = 0
    sup_new = 0
    sup_unchanged = 0
    sup_removed = 0

    def _transition_item(
        key: str, f: dict[str, Any], pf: dict[str, Any],
        prev_bucket: str, cur_bucket: str,
    ) -> dict[str, Any]:
        return {
            "finding_id": key,
            "rule_id": f.get("rule_id"),
            "title": f.get("title"),
            "location": f.get("location"),
            "previous_severity": pf.get("severity"),
            "current_severity": f.get("severity"),
            "previous_confidence": pf.get("confidence"),
            "current_confidence": f.get("confidence"),
            "previous_bucket": prev_bucket,
            "current_bucket": cur_bucket,
        }

    def _unmeasured_item(
        key: str, known: dict[str, Any], side_bucket: str | None,
        *, from_previous: bool, stage: str, reason: str,
    ) -> dict[str, Any]:
        """Diff entry for an absence that proves nothing.

        ``from_previous`` marks a finding the previous snapshot recorded but
        the current run's source could not re-measure; the mirror direction
        marks a finding the previous snapshot's source could not have
        measured, so ``new`` is not established either.
        """
        return {
            "finding_id": key,
            "rule_id": known.get("rule_id"),
            "title": known.get("title"),
            "location": known.get("location"),
            "previous_severity": known.get("severity") if from_previous else None,
            "current_severity": None if from_previous else known.get("severity"),
            "previous_confidence": known.get("confidence") if from_previous else None,
            "current_confidence": None if from_previous else known.get("confidence"),
            "previous_bucket": side_bucket if from_previous else None,
            "current_bucket": None if from_previous else side_bucket,
            "state": "unmeasured",
            "stage": stage,
            "reason": reason,
        }

    for key, (cur_bucket, f) in cur_map.items():
        if key not in prev_map:
            if cur_bucket == "suppressed":
                sup_new += 1
                unchanged_count += 1
            elif cur_bucket in _NON_GATING_BUCKETS:
                # A refuted/positive item's first appearance is not a new
                # defect: neither bucket gates or scores.
                unchanged_count += 1
            elif cur_bucket == "sdk" and not prev_sdk_measured:
                # The previous document never recorded third-party findings;
                # classifying this one as new would trip the gate on a
                # report-format change rather than on an app change.
                unchanged_count += 1
            else:
                health, stage, reason = _absence_health(prev_status, f)
                if health == "unmeasured":
                    # The previous run's source for this finding yielded no
                    # trustworthy evidence, so "new" is not established.
                    unmeasured_findings.append(_unmeasured_item(
                        key, f, cur_bucket, from_previous=False,
                        stage=stage, reason=reason))
                else:
                    new_findings.append(f)
            continue

        prev_bucket, pf = prev_map[key]
        was_suppressed = prev_bucket == "suppressed"
        is_suppressed = cur_bucket == "suppressed"
        if was_suppressed and is_suppressed:
            sup_unchanged += 1
            unchanged_count += 1
            continue

        if (
            prev_bucket in _NON_GATING_BUCKETS
            and cur_bucket in _GATING_BUCKETS
        ):
            # Reactivation: a finding that regained a gating state (an
            # arbitration refutation lifted, or a positive control now
            # reported as a defect) gates again, so it is a regression no
            # matter how its severity or confidence moved.
            regressed_findings.append(_transition_item(key, f, pf, prev_bucket, cur_bucket))
            continue

        if prev_bucket in _NON_GATING_BUCKETS or cur_bucket in _NON_GATING_BUCKETS:
            # Refuted/positive items are unchanged-count only in every
            # other direction (including leaving a gating bucket); the
            # score delta reflects any gating-population change.
            unchanged_count += 1
            continue

        cur_sev = C.SEV_ORDER.get(str(f.get("severity", "info")).lower(), 0)
        prev_sev = C.SEV_ORDER.get(str(pf.get("severity", "info")).lower(), 0)
        cur_conf = CONF_RANK.get(str(f.get("confidence", "potential")).lower(), 1)
        prev_conf = CONF_RANK.get(str(pf.get("confidence", "potential")).lower(), 1)

        if was_suppressed and not is_suppressed:
            # Unsuppression re-activates a previously accepted risk.
            regressed_findings.append(_transition_item(key, f, pf, prev_bucket, cur_bucket))
        elif not was_suppressed and is_suppressed:
            # Newly-suppressed dominates any severity/confidence movement:
            # the accepted risk removes the finding from the gate entirely.
            improved_findings.append(_transition_item(key, f, pf, prev_bucket, cur_bucket))
        elif (
            (prev_bucket == "leads" and cur_bucket == "primary")
            or cur_sev > prev_sev
            or cur_conf > prev_conf
        ):
            regressed_findings.append(_transition_item(key, f, pf, prev_bucket, cur_bucket))
        elif (
            (prev_bucket == "primary" and cur_bucket == "leads")
            or cur_sev < prev_sev
            or cur_conf < prev_conf
        ):
            improved_findings.append(_transition_item(key, f, pf, prev_bucket, cur_bucket))
        else:
            unchanged_count += 1

    for key, (prev_bucket, pf) in prev_map.items():
        if key not in cur_map:
            if prev_bucket == "suppressed":
                sup_removed += 1
            elif prev_bucket in _NON_GATING_BUCKETS:
                # A non-gating item leaving the report is not a fix.
                unchanged_count += 1
            elif prev_bucket == "sdk" and not cur_sdk_measured:
                # The current document does not record third-party findings,
                # so their absence proves nothing and is not a fix.
                unchanged_count += 1
            else:
                health, stage, reason = _absence_health(cur_status, pf)
                if health == "unmeasured":
                    # The surface that produced this finding yielded no
                    # trustworthy evidence this run: its absence is
                    # unmeasured, never remediation.
                    unmeasured_findings.append(_unmeasured_item(
                        key, pf, prev_bucket, from_previous=True,
                        stage=stage, reason=reason))
                else:
                    fixed_findings.append(pf)

    # Detect identity churn: findings with the same (rule_id, entity_id) that moved between fixed and new
    def _entity_pair(item: dict[str, Any]) -> tuple[str, str]:
        rid = str(item.get("canonical_rule_id") or item.get("rule_id") or "").strip()
        ent = item.get("entity") if isinstance(item.get("entity"), dict) else {}
        eid = str(ent.get("id") or "").strip()
        if not eid or eid.lower() == "unknown":
            cls_v = str(item.get("cls") or "").strip()
            loc_v = str(item.get("location") or "").split(":", 1)[0].strip()
            loc_clean = loc_v if loc_v and loc_v.lower() != "unknown" else ""
            eid = cls_v or loc_clean
        return rid, eid

    fixed_by_entity: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for pf in fixed_findings:
        ep = _entity_pair(pf)
        if ep[0] and ep[1]:
            fixed_by_entity.setdefault(ep, []).append(pf)

    identity_churn: list[dict[str, Any]] = []
    for nf in new_findings:
        ep = _entity_pair(nf)
        if ep in fixed_by_entity and fixed_by_entity[ep]:
            pf = fixed_by_entity[ep].pop(0)
            identity_churn.append({
                "rule_id": ep[0],
                "entity_id": ep[1],
                "previous_finding_id": str(pf.get("finding_id") or ""),
                "current_finding_id": str(nf.get("finding_id") or ""),
                "previous_location": str(pf.get("location") or ""),
                "current_location": str(nf.get("location") or ""),
            })

    cur_score = _doc_score(cur_doc)
    prev_score = _doc_score(prev_doc)
    score_delta = (
        round(cur_score) - round(prev_score)
        if cur_score is not None and prev_score is not None
        else None
    )

    return {
        "schema_version": "1.0",
        "current_package": _doc_package(cur_doc),
        "previous_package": _doc_package(prev_doc),
        "score_delta": score_delta,
        "summary": {
            "new": len(new_findings),
            "fixed": len(fixed_findings),
            "regressed": len(regressed_findings),
            "improved": len(improved_findings),
            "unchanged": unchanged_count,
            "unmeasured": len(unmeasured_findings),
        },
        "suppressed_delta": {
            "new": sup_new,
            "unchanged": sup_unchanged,
            "removed": sup_removed,
        },
        "new": new_findings,
        "fixed": fixed_findings,
        "regressed": regressed_findings,
        "improved": improved_findings,
        "unmeasured": unmeasured_findings,
        "identity_churn": identity_churn,
    }


def format_compare_text(diff: dict[str, Any]) -> str:
    """Format a ``compare_reports`` dict into a concise human-readable summary."""
    s = diff.get("summary", {})
    lines = [
        f"Compare: new={s.get('new', 0)}, fixed={s.get('fixed', 0)}, "
        f"regressed={s.get('regressed', 0)}, improved={s.get('improved', 0)}, "
        f"unchanged={s.get('unchanged', 0)}, unmeasured={s.get('unmeasured', 0)}"
    ]
    if diff.get("score_delta") is not None:
        delta = int(diff["score_delta"])
        sign = "+" if delta > 0 else ""
        lines.append(f"Score delta: {sign}{delta}")
    churn = diff.get("identity_churn") or []
    if churn:
        lines.append(f"Identity churn detected ({len(churn)}):")
        for ch in churn[:10]:
            lines.append(
                f"  - [{ch.get('rule_id')}] {ch.get('entity_id')}: "
                f"{ch.get('previous_finding_id', '')[:8]} -> {ch.get('current_finding_id', '')[:8]}"
            )
    for label, key in (
        ("New", "new"),
        ("Regressed", "regressed"),
        ("Improved", "improved"),
        ("Fixed", "fixed"),
        ("Unmeasured", "unmeasured"),
    ):
        items = diff.get(key) or []
        if items:
            lines.append(f"{label} ({len(items)}):")
            for item in items[:20]:
                fid = item.get("finding_id") or _finding_key(item)
                rid = item.get("rule_id", "")
                loc = item.get("location", "")
                suffix = ""
                if key == "unmeasured":
                    suffix = f" [{item.get('stage', '')}] {item.get('reason', '')}"
                lines.append(f"  - [{fid}] {rid} ({loc}){suffix}")
            if len(items) > 20:
                lines.append(f"  ... ({len(items) - 20} more)")
    return "\n".join(lines)


def _allowed_bundle_files(wd: Path, *, exclude: Path | None = None) -> list[Path]:
    """Collect canonical SecAudit JSON artefacts inside *wd*, skipping caches/intermediaries."""
    found: list[Path] = []
    seen: set[Path] = set()
    wd_resolved = wd.resolve()

    def _add(p: Path) -> None:
        if not p.is_file() or p.is_symlink():
            return
        rp = p.resolve()
        if not rp.is_relative_to(wd_resolved):
            return
        if exclude is not None and rp == exclude:
            return
        if rp not in seen:
            seen.add(rp)
            found.append(p)

    for entry in sorted(wd.iterdir()):
        if entry.name in _BUNDLE_EXACT_JSONS:
            _add(entry)
        elif (entry.name.startswith("sbom.") or entry.name.startswith("findings.")) and entry.name.endswith(".json"):
            _add(entry)

    dyn_dir = wd / "dynamic"
    if dyn_dir.is_dir() and not dyn_dir.is_symlink():
        _add(dyn_dir / "findings.json")
        _add(dyn_dir / "endpoints.json")
        # Root dynamic raw evidence: observations.json drives arbitration and
        # events.json is the raw session the findings were derived from, so a
        # bundle without them cannot defend a corroborated/refuted verdict.
        # Both are large-capability additions and are subject to the bundle's
        # per-artefact cap at export time.
        _add(dyn_dir / "events.json")
        _add(dyn_dir / "observations.json")
        for sub in sorted(dyn_dir.iterdir()):
            if sub.is_dir() and not sub.is_symlink():
                for jf in sorted(sub.glob("*.json")):
                    _add(jf)
    return found


def _bundle_artefact_cap(cfg: C.Config | dict | None = None) -> int:
    """The per-artefact inclusion cap from ``report.bundle_max_artefact_bytes``."""
    c = C.as_config(cfg)
    val = c.get("report.bundle_max_artefact_bytes")
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        return DEFAULT_BUNDLE_MAX_ARTEFACT_BYTES
    return val


def export_evidence_bundle(
    workdir: Path,
    out_zip: Path,
    *,
    extra_files: list[Path] | None = None,
    cfg: C.Config | dict | None = None,
    max_artefact_bytes: int | None = None,
) -> Path:
    """Package canonical JSON artefacts and extra reports into an atomic zip with SHA-256 manifest.

    Every artefact is streamed into the archive in fixed-size chunks (hashed as
    it goes), so memory stays bounded whatever the artefact sizes.  An artefact
    larger than ``report.bundle_max_artefact_bytes`` (overridable per call via
    ``max_artefact_bytes``) is never silently included: it is left out and
    recorded, with its size and the reason, in the bundle manifest's
    ``skipped`` list and on stderr.  The manifest keeps its ``schema_version``
    and ``files`` shape, so existing consumers read bundles written before and
    after the cap identically.
    """
    wd = Path(workdir)
    if not wd.is_dir():
        raise FileNotFoundError(f"work directory not found: {wd}")

    out_zip = Path(out_zip)
    if out_zip.suffix.lower() == ".json":
        raise ValueError(f"bundle destination must be a archive path, not .json: {out_zip}")

    cap = int(max_artefact_bytes) if max_artefact_bytes is not None else _bundle_artefact_cap(cfg)
    out_resolved = out_zip.resolve()
    wd_resolved = wd.resolve()
    candidates = _allowed_bundle_files(wd, exclude=out_resolved)
    seen_resolved = {p.resolve() for p in candidates}
    for p in extra_files or []:
        pp = Path(p)
        if pp.is_file() and not pp.is_symlink():
            rp = pp.resolve()
            if rp != out_resolved and rp not in seen_resolved:
                seen_resolved.add(rp)
                candidates.append(pp)

    if not candidates:
        raise ValueError(f"no canonical artefacts found to bundle in {wd}")

    out_zip.parent.mkdir(parents=True, exist_ok=True)
    manifest: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    used_arcnames: set[str] = set()

    def _unique_arcname(p: Path) -> str:
        rp = p.resolve()
        base_path = rp.relative_to(wd_resolved) if rp.is_relative_to(wd_resolved) else Path(p.name)
        base = base_path.as_posix()
        if base not in used_arcnames and base != "bundle_manifest.json":
            used_arcnames.add(base)
            return base
        idx = 2
        while True:
            cand_name = f"{base_path.stem}_{idx}{base_path.suffix}"
            cand = (base_path.parent / cand_name).as_posix()
            if cand not in used_arcnames and cand != "bundle_manifest.json":
                used_arcnames.add(cand)
                return cand
            idx += 1

    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".secaudit-bundle-", suffix=".tmp", dir=str(out_zip.parent))
    os.close(tmp_fd)
    tmp_path = Path(tmp_name)
    try:
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for p in candidates:
                arcname = _unique_arcname(p)
                try:
                    size = p.stat().st_size
                except OSError as exc:
                    skipped.append({
                        "path": arcname,
                        "bytes": None,
                        "reason": f"artefact size could not be read: {C.redact(str(exc))[:120]}",
                    })
                    C.warn(f"bundle: skipped {arcname}: {C.redact(str(exc))[:120]}")
                    continue
                if size > cap:
                    skipped.append({
                        "path": arcname,
                        "bytes": size,
                        "reason": (
                            f"exceeds the {cap}-byte per-artefact evidence-bundle cap "
                            "(report.bundle_max_artefact_bytes)"
                        ),
                    })
                    C.warn(
                        f"bundle: skipped {arcname} ({size} bytes): exceeds the per-artefact "
                        f"cap ({cap} bytes); raise report.bundle_max_artefact_bytes to include it"
                    )
                    continue
                sha = hashlib.sha256()
                written = 0
                with zf.open(arcname, "w", force_zip64=size > 0xFFFFFFFF) as zout, \
                        p.open("rb") as fin:
                    while True:
                        chunk = fin.read(_BUNDLE_STREAM_CHUNK)
                        if not chunk:
                            break
                        sha.update(chunk)
                        zout.write(chunk)
                        written += len(chunk)
                manifest.append({"path": arcname, "bytes": written, "sha256": sha.hexdigest()})
            bundle_doc: dict[str, Any] = {"schema_version": "1.0", "files": manifest}
            if skipped:
                bundle_doc["skipped"] = skipped
            zf.writestr(
                "bundle_manifest.json",
                json.dumps(bundle_doc, indent=2),
            )
        os.replace(tmp_path, out_zip)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return out_zip
