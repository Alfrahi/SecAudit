"""Control-level MASVS/MASWE/MASTG coverage engine with pessimistic roll-up.

Consumes the per-app stage run manifest (``coverage.stage_status`` +
``*.status.json`` markers), canonical findings, and the vendored OWASP
MASVS v2.1.0 / MASWE v1.0.0 / MASTG v2.0.0 catalogues to produce
``work/<slug>/coverage.json`` and Markdown §1.2 control coverage tables.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from . import artifact_health as AH
from . import assessment_context as AC
from . import common as C
from . import coverage as COV
from .report_common import _is_positive
from .report_score import _is_refuted
from . import deep_native as DN
from . import masvs_taxonomy as MT
from . import rules_code as RC

SCHEMA_VERSION = "1.1"

STATUS_VOCAB = (
    "covered",
    "partial",
    "tested_no_finding",
    "not_automated",
    "not_run",
    "unavailable",
    "timeout",
    "error",
    "not_tested",
)

# Pessimistic roll-up order (higher rank = worse / more pessimistic):
# not_tested > error > timeout > unavailable > not_run > not_automated > partial > tested_no_finding > covered
# ``not_automated`` means "no rule in the catalogue implements this weakness"
# — a known automation gap, less pessimistic than a stage that should have
# run and did not (not_run), but never a clean bill (below partial).
STATUS_RANK = {
    "covered": 0,
    "tested_no_finding": 1,
    "partial": 2,
    "not_automated": 3,
    "not_run": 4,
    "unavailable": 5,
    "timeout": 6,
    "error": 7,
    "not_tested": 8,
}

ROLLUP_ORDER = tuple(
    sorted(STATUS_VOCAB, key=lambda s: STATUS_RANK[s], reverse=True)
)

# ``not_automated`` is deliberately absent: a weakness with no implementing
# rule is a catalogue gap, not a run deficiency, so a control that is not
# automatable must never fail --fail-on-coverage.
FAIL_STATUSES = frozenset({"not_tested", "error", "timeout", "unavailable", "not_run"})

# Weakness statuses that can mean automation actually executed.  A weakness
# counts toward ``weaknesses_automated`` only when its roll-up status is in
# this set AND at least one of its evidence rules actually ran this run (see
# ``rule_executed``): a stage that errored or never ran contributes nothing,
# and neither does a weakness whose every evidence rule was forced-partial by
# an engine fallback.  ``not_automated`` weaknesses are counted separately as
# ``weaknesses_not_automated``.
AUTOMATED_STATUSES = frozenset({"covered", "tested_no_finding", "partial"})

GATE_MODES = ("stage", "control", "test")


def rollup_status(statuses: Iterable[str]) -> str:
    """Return the most pessimistic status from ``statuses`` (empty -> ``not_tested``)."""
    valid = [s for s in statuses if s in STATUS_RANK]
    if not valid:
        return "not_tested"
    return max(valid, key=lambda s: STATUS_RANK[s])


def rule_stage(rule_id: str) -> str:
    """Map a canonical rule ID to the pipeline stage that executes it."""
    rid = str(rule_id or "").upper()
    if rid.startswith("DYN-"):
        return "dynamic"
    if rid.startswith("ZAP-"):
        return "zap"
    if rid.startswith("SCA-"):
        return "sca"
    if rid.startswith("MOBSF-"):
        return "mobsf"
    if rid.startswith(("PACKER-", "TRACKER-")):
        return "apkid"
    if rid.startswith("RIZIN-"):
        return "rizin"
    if rid.startswith("EXODUS-"):
        return "exodus"
    if rid.startswith("SYFT-"):
        return "syft"
    if rid.startswith("R2FRIDA-"):
        return "r2frida"
    if rid.startswith("MITM-"):
        return "mitmproxy"
    if rid.startswith("OBJECTION-"):
        return "objection"
    if rid.startswith("SEMGREP-"):
        return "semgrep"
    if rid.startswith("ANDROGUARD-"):
        return "androguard"
    if rid.startswith("FLOW-"):
        return "flowdroid"
    if rid.startswith("CAPA-"):
        return "capa"
    if rid.startswith("GHIDRA-"):
        return "ghidra"
    return "static"


def _effective_stage_state(
    stage: str,
    stage_status: dict[str, dict],
    run_manifest: dict[str, dict],
) -> str:
    """Resolve a stage's effective execution state from status + manifest markers."""
    entry = stage_status.get(stage) or {}
    marker = run_manifest.get(stage) or {}
    m_status = str(marker.get("status") or "").lower().strip()
    e_status = str(entry.get("status") or "").lower().strip()
    ran = bool(entry.get("ran"))

    if m_status in ("error", "timeout", "unavailable", "denied_network"):
        return m_status
    if m_status == "not_run" and not ran:
        return m_status
    if e_status in ("error", "timeout", "unavailable", "denied_network", "not_run"):
        return e_status
    if not ran:
        if m_status in ("error", "timeout", "unavailable", "denied_network", "not_run"):
            return m_status
        return "not_run"
    if e_status == "partial" or m_status == "partial":
        return "partial"
    return "ok"


def _index_findings_by_rule(
    findings: list[dict],
) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
    """Count non-suppressed non-positive findings (including refuted), positives, and suppressed per rule ID."""
    defects: dict[str, int] = Counter()
    positives: dict[str, int] = Counter()
    suppressed: dict[str, int] = Counter()
    for f in findings:
        raw_rid = str(f.get("rule_id") or "").strip()
        canon_rid = str(f.get("canonical_rule_id") or "").strip()
        rids = {r for r in (raw_rid, canon_rid) if r}
        for rid in rids:
            if f.get("suppressed"):
                suppressed[rid] += 1
            elif f.get("positive"):
                positives[rid] += 1
            else:
                defects[rid] += 1
    return defects, positives, suppressed


# Code rules gated to a minimum target SDK (both ``scan_code`` and
# ``scan_smali`` skip them as inapplicable when the app's ``targetSdkVersion``
# is lower).
MIN_TARGET_SDK_BY_RULE = {
    r["id"]: int(r.get("min_target_sdk") or 0) for r in RC.RULES
}


_ENCRYPTED_MACHO_STRING_RULES = frozenset({
    "IOS-MACHO-CLEARTEXT",
    "IOS-MACHO-SECRET",
    "IOS-MACHO-SQL-INJECTION",
    "IOS-MACHO-CRYPTO-CCRYPT",
    "IOS-MACHO-CRYPTO-ECB",
    "IOS-MACHO-UIWEBVIEW",
    "IOS-MACHO-ALLOW-ANY-HTTPS",
    "IOS-MACHO-TLS-VALIDATION",
    "IOS-MACHO-PASTEBOARD",
    "IOS-MACHO-NSUSERDEFAULTS",
    "IOS-MACHO-DOCUMENT-PICKER",
    "IOS-MACHO-CUSTOM-KEYBOARD",
    "IOS-MACHO-ANTIDEBUG",
})


def _evaluate_rule_status(
    rule_id: str,
    stage_states: dict[str, str],
    defects_by_rule: dict[str, int],
    positives_by_rule: dict[str, int],
    suppressed_by_rule: dict[str, int],
    *,
    partial_rules: set[str] | frozenset[str] = frozenset(),
) -> str:
    """Evaluate a single rule's coverage status for the current run."""
    stage = rule_stage(rule_id)
    st = stage_states.get(stage, "not_run")
    if st in ("not_run", "unavailable", "timeout", "error"):
        return st
    if st == "partial" or rule_id in partial_rules:
        return "partial"
    has_finding = bool(
        defects_by_rule.get(rule_id)
        or positives_by_rule.get(rule_id)
        or suppressed_by_rule.get(rule_id)
    )
    return "partial" if has_finding else "tested_no_finding"


def _resolve_coverage_platform(
    wd: Path,
    findings: list[dict],
    static_doc: dict[str, Any] | None,
    platform: str | None = None,
) -> str:
    """Determine target platform (``'ios'`` or ``'android'``) for MASTG catalog selection."""
    explicit = str(platform or "").strip().lower()
    if explicit in ("ios", "android"):
        return explicit
    inv_doc = C.read_json(wd / "inventory.json")
    if isinstance(inv_doc, dict):
        inv_plat = str(inv_doc.get("platform") or "").strip().lower()
        if inv_plat == "ios":
            return "ios"
    if isinstance(static_doc, dict):
        st_plat = str(static_doc.get("platform") or "").strip().lower()
        code_engine = str(((static_doc.get("coverage") or {}) if isinstance(static_doc.get("coverage"), dict) else {}).get("code_engine") or "").strip().lower()
        if st_plat == "ios" or code_engine == "ios-ipa":
            return "ios"
    if any(str(f.get("rule_id") or "").upper().startswith(("IOS-", "DYN-IOS-")) for f in findings):
        return "ios"
    return "android"


def _finding_controls(f: dict) -> list[str]:
    """The catalogue control ids one finding reports against.

    Mirrors the report table's multi-control rule (``_controls_of``): a
    finding mapped to several MASVS controls counts under each of them —
    bucketing by the single ``masvs`` field under-counted every other
    control the rule covers (``to_v1`` preserves the full list in
    ``masvs_controls``).  No ``unmapped`` bucket here: the coverage tables
    iterate the vendored catalogue, so an unmapped finding simply appears
    under no control.
    """
    out: list[str] = []
    raw = [str(f.get("masvs") or "").strip()]
    raw.extend(str(x).strip() for x in (f.get("masvs_controls") or []) if str(x).strip())
    for cid in raw:
        if cid and cid not in out:
            out.append(cid)
    return out


def _is_potential_lead(f: dict) -> bool:
    """True for non-positive, non-suppressed heuristic leads segregated to Appendix B."""
    if f.get("suppressed") or f.get("positive"):
        return False
    sev = str(f.get("severity", "info")).lower()
    if f.get("reachability") == "permission_not_declared" and sev == "info":
        return True
    return str(f.get("confidence", "potential")).lower() == "potential"


def _plugin_artefact_state(
    wd: Path,
    partefact: str,
    cur: "AC.TargetIdentity",
    cfg: C.Config | dict | None,
) -> tuple[str | None, dict[str, Any]]:
    """Execution state one plugin artefact may claim, after its identity check.

    Returns ``(state, note)``: ``state`` is the stage state to record (``None``
    when the artefact may count as it did before identity existed) and ``note``
    is the additive identity record for the coverage document.  A stale or
    foreign artefact — or a legacy identity-less one on an identity-aware work
    directory without the operator's trust override — is an ``error`` state, so
    rules backed by another build's output take the gate-failing roll-up
    instead of ``tested_no_finding``.  A healthy artefact that self-declares an
    incomplete engine scan (``scan_health`` partial) claims ``partial``
    execution for its stage, never a clean bill.
    """
    health, data = AH.read_artefact(wd, partefact, list_key="findings")
    if health["status"] in AH.UNUSABLE_STATUSES:
        return "error", {
            "verdict": health["status"],
            "reason": AH.cap_reason(health.get("reason") or health["status"]),
        }
    partial_reason = AH.scan_health_reason(data)
    if not cur.known:
        # Nothing to compare against: keep the pre-identity behavior, visibly.
        return ("partial", {"verdict": AC.UNVERIFIED}) if partial_reason \
            else (None, {"verdict": AC.UNVERIFIED})
    verdict, vreason = AC.compare_target(AC.doc_target_identity(data), cur)
    note: dict[str, Any] = {"verdict": verdict}
    if vreason:
        note["reason"] = AH.cap_reason(vreason)
    if AC.quarantine_verdict(verdict, identity_recorded=cur.identity_recorded, cfg=cfg):
        note["reason"] = AH.cap_reason(vreason or f"artefact is {verdict} for this target")
        return "error", note
    if partial_reason:
        return "partial", note
    return None, note


def evaluate_coverage(
    workdir: Path | str,
    findings: list[dict],
    *,
    package: str = "",
    stage_status: dict[str, dict] | None = None,
    stale_after_days: int = 30,
    platform: str | None = None,
    include_potential: bool = False,
    cfg: C.Config | dict | None = None,
    coverage_profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute control, weakness, and MASTG test coverage for one app."""
    wd = Path(workdir)
    # A table computed here came from COV.stage_status itself, so its dynamic
    # entry already reflects everything a re-run could derive (the fallback
    # below must not call it a second time); a caller-supplied table may
    # predate the dynamic-coverage extraction and keeps the re-derivation.
    status_is_fresh_stage_table = stage_status is None
    status = stage_status if stage_status is not None else COV.stage_status(wd, stale_after_days=stale_after_days, cfg=cfg)
    run_manifest = C.load_run_manifest(wd)
    stage_states = {
        s: _effective_stage_state(s, status, run_manifest)
        for s in COV.STAGES
    }
    # Evaluate optional APKiD subprocess plugin independently of core 6-stage COV.STAGES
    # so PACKER-*/TRACKER-* control coverage reflects plugin availability truthfully.
    plugin_identity: dict[str, dict[str, Any]] = {}
    cur_identity: AC.TargetIdentity | None = None
    for pname, partefact in (
        ("apkid", "findings.apkid.json"),
        ("rizin", "findings.rizin.json"),
        ("exodus", "findings.exodus.json"),
        ("syft", "findings.syft.json"),
        ("r2frida", "findings.r2frida.json"),
        ("semgrep", "findings.semgrep.json"),
        ("flowdroid", "findings.flowdroid.json"),
        ("capa", DN.CAPA_ARTEFACT),
        ("ghidra", DN.GHIDRA_ARTEFACT),
        ("androguard", "findings.androguard.json"),
        ("mitmproxy", "findings.mitmproxy.json"),
        ("objection", "findings.objection.json"),
    ):
        ppath = wd / partefact
        pmarker = run_manifest.get(pname) or {}
        pm_status = str(pmarker.get("status") or "").lower().strip()
        if pm_status in ("error", "timeout", "unavailable"):
            stage_states[pname] = pm_status
        elif ppath.exists():
            if cur_identity is None:
                cur_identity = AC.current_target(wd, cfg=cfg)
            pstate, pnote = _plugin_artefact_state(wd, partefact, cur_identity, cfg)
            if pstate is not None:
                stage_states[pname] = pstate
            # Healthy (fresh) artefacts keep the coverage document unchanged;
            # every other verdict is recorded so the tables can say why a
            # plugin reads error or loaded unverified.
            if pnote is not None and pnote.get("verdict") != AC.FRESH:
                plugin_identity[pname] = pnote
            if pstate is None:
                stage_states[pname] = "partial" if pm_status == "partial" else "ok"
        elif pm_status in ("not_run", "partial"):
            stage_states[pname] = pm_status
        else:
            stage_states[pname] = "not_run"

    static_doc = C.read_json(wd / "static.json")
    resolved_platform = _resolve_coverage_platform(
        wd,
        findings,
        static_doc if isinstance(static_doc, dict) else None,
        platform=platform,
    )
    is_ios = resolved_platform == "ios"

    masvs_doc = MT.load_catalog("masvs_v2.json")
    maswe_doc = MT.load_catalog("maswe_v1.json")
    mastg_doc = MT.load_catalog("mastg_v2_ios.json" if is_ios else "mastg_v2_android.json")
    rule_tax = MT.rule_taxonomy(platform=resolved_platform)

    defects_by_rule, positives_by_rule, suppressed_by_rule = _index_findings_by_rule(findings)

    static_cov = (static_doc.get("coverage") or {}) if isinstance(static_doc, dict) else {}
    partial_rules: set[str] = set()
    if (
        is_ios
        and isinstance(static_cov, dict)
        and static_cov.get("string_rules_skipped_encrypted")
    ):
        # Encrypted Mach-O: string scanning was skipped, so those rules ran at
        # reduced capability (existing iOS mechanism).
        partial_rules |= set(_ENCRYPTED_MACHO_STRING_RULES)
    code_engine = (
        str(static_cov.get("code_engine") or "").strip().lower()
        if isinstance(static_cov, dict) else ""
    )
    if code_engine == "smali":
        # Pure smali fallback (jadx produced no sources): only SMALI_RULES
        # executed, so code rules without a smali implementation never ran and
        # must not read as "tested, nothing found" — they take ``partial``,
        # mirroring the encrypted-Mach-O mechanism above.  The artefact
        # counter ``coverage.code_rules_skipped_fallback`` records the same
        # cardinality (``RC.SMALI_UNCOVERED_CODE_RULES`` is its source of
        # truth).  ``jadx``/``jadx+smali`` runs executed the full RULES set and
        # are deliberately not downgraded here.
        partial_rules |= set(RC.SMALI_UNCOVERED_CODE_RULES)

    # The app's targetSdkVersion, normalized exactly like static.py does
    # (0 = unknown, and an unknown SDK never gates a rule).
    target_sdk = 0
    if isinstance(static_doc, dict):
        md = static_doc.get("manifest")
        if isinstance(md, dict):
            try:
                target_sdk = int(str((md.get("sdk") or {}).get("targetSdkVersion") or 0) or 0)
            except ValueError:
                target_sdk = 0

    # Whether each rule's engine actually executed this run.  A rule forced to
    # "partial" by an engine-limitation mechanism (smali fallback, encrypted
    # Mach-O) did not run, so a weakness whose every evidence rule was forced
    # must not be credited as automated coverage — the §1.2
    # weaknesses_automated ratio would otherwise be inflated.  The same holds
    # for rules skipped as inapplicable (min_target_sdk above the app's
    # targetSdkVersion) in both jadx and smali modes: skipped-as-inapplicable
    # is not evidence of coverage.
    # Known conservatism: an inapplicable rule's *status* is not remodelled
    # (jadx mode keeps the pre-existing tested_no_finding, smali mode its
    # forced partial) — only the automated-coverage credit is withheld.
    rule_executed = {
        rid: stage_states.get(rule_stage(rid)) in ("ok", "partial")
        and rid not in partial_rules
        and not (
            bool(target_sdk)
            and MIN_TARGET_SDK_BY_RULE.get(rid, 0) > target_sdk
        )
        for rid in rule_tax
    }

    # Evaluate every mapped rule
    rule_statuses = {
        rid: _evaluate_rule_status(
            rid,
            stage_states,
            defects_by_rule,
            positives_by_rule,
            suppressed_by_rule,
            partial_rules=partial_rules,
        )
        for rid in rule_tax
    }

    # Build reverse indices from rule_taxonomy
    test_to_rules: dict[str, list[str]] = {}
    maswe_to_rules: dict[str, list[str]] = {}
    control_to_rules: dict[str, list[str]] = {}
    for rid, meta in sorted(rule_tax.items()):
        cid = str(meta.get("masvs") or "")
        if cid:
            control_to_rules.setdefault(cid, []).append(rid)
        for wid in meta.get("maswe") or ():
            maswe_to_rules.setdefault(str(wid), []).append(rid)
        for tid in meta.get("mastg_tests") or ():
            test_to_rules.setdefault(str(tid), []).append(rid)

    # Evaluate all 114 MASTG Android tests
    tests_out: list[dict[str, Any]] = []
    for test in mastg_doc.get("tests", []):
        tid = str(test["id"])
        mapped_rules = test_to_rules.get(tid, [])
        if test.get("status") == "placeholder":
            # The MASTG catalogue itself flags the test as not yet written: a
            # permanent catalogue hole that is deliberately surfaced loudly as
            # not_tested (gate-failing) rather than hidden.
            t_status = "not_tested"
        elif not mapped_rules:
            # An active test the platform taxonomy maps no rule to: no
            # automation exists for it, so it reads not_automated — the same
            # catalogue-gap treatment as unmapped weaknesses — and never fails
            # the test gate the way a run deficiency does.
            t_status = "not_automated"
        else:
            t_status = rollup_status(rule_statuses[r] for r in mapped_rules)
        tests_out.append({
            "id": tid,
            "title": test.get("title", ""),
            "maswe": list(test.get("maswe") or []),
            "types": list(test.get("types") or []),
            "catalog_status": test.get("status", "active"),
            "status": t_status,
            "evidence_rules": mapped_rules,
        })

    # Evaluate all 78 MASWE weaknesses
    weaknesses_out: list[dict[str, Any]] = []
    weakness_status_map: dict[str, str] = {}
    for w in maswe_doc.get("weaknesses", []):
        wid = str(w["id"])
        mapped_rules = maswe_to_rules.get(wid, [])
        if not mapped_rules:
            # Catalogue gap: no rule in this platform's taxonomy implements the
            # weakness, so nothing about it is automatable.  ``not_automated``
            # says "no automation exists"; the former ``not_tested`` read as a
            # run deficiency (worst roll-up rank) and poisoned the whole
            # control — and the coverage gate — regardless of real evidence.
            w_status = "not_automated"
        else:
            w_status = rollup_status(rule_statuses[r] for r in mapped_rules)
        weakness_status_map[wid] = w_status
        weaknesses_out.append({
            "id": wid,
            "title": w.get("title", ""),
            "masvs": list(w.get("masvs") or []),
            "status": w_status,
            "evidence_rules": mapped_rules,
        })

    # Group findings per MASVS control (a multi-control finding counts
    # under each control it covers, like the report's own table).
    findings_by_ctrl: dict[str, list[dict]] = {}
    for f in findings:
        for cid in _finding_controls(f):
            findings_by_ctrl.setdefault(cid, []).append(f)

    # Evaluate all 24 MASVS controls
    controls_out: list[dict[str, Any]] = []
    for ctrl in masvs_doc.get("controls", []):
        cid = str(ctrl["id"])
        ctrl_weaknesses = [
            w["id"] for w in maswe_doc.get("weaknesses", [])
            if cid in (w.get("masvs") or [])
        ]
        w_statuses = [weakness_status_map.get(wid, "not_tested") for wid in ctrl_weaknesses]
        if w_statuses and all(s == "not_automated" for s in w_statuses):
            # No weakness of this control has any automation: label the control
            # itself not_automated instead of pretending it was not tested.
            c_status = "not_automated"
        else:
            c_status = rollup_status(w_statuses)
            if c_status == "not_automated":
                # Mixed control: the automatable weaknesses ran (or a real run
                # deficiency dominates the roll-up); the catalogue gaps only
                # make the control partially automatable, never a clean bill.
                c_status = "partial"
        c_findings = findings_by_ctrl.get(cid, [])
        first_party = [f for f in c_findings if f.get("origin") != "sdk"]
        active_defects = [
            f for f in first_party
            if not f.get("suppressed")
            and not _is_positive(f)
            and not _is_refuted(f)
            and (include_potential or not _is_potential_lead(f))
        ]
        c_leads = [
            f for f in first_party
            if not f.get("suppressed")
            and not _is_positive(f)
            and not _is_refuted(f)
            and not include_potential
            and _is_potential_lead(f)
        ]
        c_suppressed = [f for f in c_findings if f.get("suppressed")]
        # Positive controls are identified the same way scoring identifies
        # them (flag or POSITIVE_IDS membership), not by the flag alone.
        c_positive = [f for f in c_findings if not f.get("suppressed") and _is_positive(f)]

        observed_rules = {
            str(f.get("canonical_rule_id") or f.get("rule_id") or "")
            for f in first_party
            if (f.get("canonical_rule_id") or f.get("rule_id"))
            and (include_potential or not _is_potential_lead(f))
        }
        control_rule_set = set(control_to_rules.get(cid, []))
        evidence_rules = sorted(control_rule_set | observed_rules)
        # A weakness counts as automated only when its roll-up status indicates
        # automation AND at least one of its evidence rules actually executed
        # this run: a forced-partial weakness (engine fallback) ran nothing,
        # and not_run/error ran nothing usable.  Catalogue gaps are counted
        # separately so a consumer can tell "partial execution" from
        # "partial + unautomatable".
        automated_weaknesses = sum(
            1 for wid in ctrl_weaknesses
            if weakness_status_map.get(wid) in AUTOMATED_STATUSES
            and any(rule_executed[r] for r in maswe_to_rules.get(wid, ()))
        )
        not_automated_weaknesses = sum(
            1 for wid in ctrl_weaknesses if weakness_status_map.get(wid) == "not_automated"
        )

        controls_out.append({
            "id": cid,
            "group": ctrl.get("group", ""),
            "statement": ctrl.get("statement", ""),
            "status": c_status,
            "findings": len(active_defects),
            "leads": len(c_leads),
            "suppressed": len(c_suppressed),
            "positive": len(c_positive),
            "weaknesses_total": len(ctrl_weaknesses),
            "weaknesses_automated": automated_weaknesses,
            "weaknesses_not_automated": not_automated_weaknesses,
            "evidence_rules": evidence_rules,
            "maswe": ctrl_weaknesses,
        })

    ctrl_counts = dict(Counter(c["status"] for c in controls_out))
    weakness_counts = dict(Counter(w["status"] for w in weaknesses_out))
    test_counts = dict(Counter(t["status"] for t in tests_out))

    stages_out: dict[str, dict[str, Any]] = {}
    for s in COV.STAGES:
        s_info = status.get(s) or {}
        s_entry: dict[str, Any] = {
            "state": stage_states[s],
            "ran": bool(s_info.get("ran")),
            "stale": bool(s_info.get("stale")),
            "reason": s_info.get("reason"),
        }
        if isinstance(s_info.get("osv_db_health"), dict):
            s_entry["osv_db_health"] = dict(s_info["osv_db_health"])
        if s_info.get("interrupted"):
            s_entry["interrupted"] = True
        stages_out[s] = s_entry

    out_doc: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        **({"platform": "ios"} if is_ios else {}),
        "package": package,
        "generated_at": C.now_iso(),
        "status_vocabulary": list(STATUS_VOCAB),
        "rollup_order": list(ROLLUP_ORDER),
        "stages": stages_out,
        "summary": {
            "controls_total": len(controls_out),
            "controls_by_status": ctrl_counts,
            "weaknesses_total": len(weaknesses_out),
            "weaknesses_by_status": weakness_counts,
            "tests_total": len(tests_out),
            "tests_by_status": test_counts,
        },
        "controls": controls_out,
        "weaknesses": weaknesses_out,
        "tests": tests_out,
    }
    if isinstance(static_doc, dict):
        static_cov = static_doc.get("coverage")
        if isinstance(static_cov, dict) and isinstance(static_cov.get("crossplatform_scan"), dict):
            out_doc["crossplatform"] = dict(static_cov["crossplatform_scan"])
    if plugin_identity:
        out_doc["plugin_identity"] = plugin_identity
    # Additive, only when an assessment profile was selected: the sanitized
    # profile record (name, source, declared and platform-resolved required
    # stages) so a consumer can tell an intentionally scoped assessment from a
    # partial run.  The stage table above stays complete either way — skipped
    # stages are disclosed, never hidden.
    if isinstance(coverage_profile, dict) and coverage_profile.get("name"):
        resolved_required = COV.required_stages_for(coverage_profile, resolved_platform)
        out_doc["profile"] = C.redact_data(
            COV.profile_metadata(coverage_profile, required=resolved_required)
        )
        if resolved_required:
            out_doc["stage_outcomes"] = C.redact_data(
                COV.required_stage_outcomes(
                    wd, resolved_required, stale_after_days=stale_after_days, cfg=cfg,
                )
            )
    dyn_entry = status.get("dynamic")
    dyn_cov: dict[str, Any] | None
    if isinstance(dyn_entry, dict):
        dyn_cov = dyn_entry.get("dynamic_coverage") if dyn_entry.get("ran") else None
        if (
            dyn_cov is None
            and dyn_entry.get("ran")
            and not status_is_fresh_stage_table
            and (dyn_entry.get("health") or {}).get("status") not in AH.UNUSABLE_STATUSES
        ):
            # Caller-supplied table only: re-derive from a fresh stage table.
            # A table produced by COV.stage_status above already carries every
            # detail a second call would return (None again).
            dyn_cov = (COV.stage_status(wd, stale_after_days=stale_after_days, cfg=cfg).get("dynamic") or {}).get("dynamic_coverage")
    else:
        dyn_cov = (COV.stage_status(wd, stale_after_days=stale_after_days, cfg=cfg).get("dynamic") or {}).get("dynamic_coverage")
    if isinstance(dyn_cov, dict):
        out_doc["dynamic"] = dyn_cov
    # Additive: strict per-artefact health over the core stage results and the
    # optional plugin artefacts, with the loader's item-level accepted/rejected
    # records overlaid.  An artefact that is corrupt, truncated, wrong-shaped
    # or whose findings were all rejected fails integrity here instead of
    # reading as a clean zero-finding engine in the tables above.
    out_doc["artefact_health"] = C.redact_data(AH.load_health_document(wd))
    return out_doc


def write_coverage(
    workdir: Path | str,
    findings: list[dict],
    *,
    package: str = "",
    stage_status: dict[str, dict] | None = None,
    stale_after_days: int = 30,
    platform: str | None = None,
    include_potential: bool = False,
    cfg: C.Config | dict | None = None,
    coverage_profile: dict[str, Any] | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Evaluate coverage and persist ``coverage.json`` inside ``workdir``."""
    wd = Path(workdir)
    doc = evaluate_coverage(
        wd,
        findings,
        package=package,
        stage_status=stage_status,
        stale_after_days=stale_after_days,
        platform=platform,
        include_potential=include_potential,
        cfg=cfg,
        coverage_profile=coverage_profile,
    )
    doc = C.redact_data(doc)
    out = wd / "coverage.json"
    C.write_json(out, doc)
    return out, doc


def render_control_coverage_section(cov_doc: dict[str, Any]) -> str:
    """Render Report §1.2 control coverage matrix for all 24 MASVS controls."""
    controls = cov_doc.get("controls") or []
    if not controls:
        return ""
    lines = [
        "\n### 1.2 Control coverage (MASVS v2.1.0)\n",
        "| Control | Group | Status | Weaknesses | Findings | Evidence Rules |",
        "|---|---|---|---|---|---|",
    ]
    for ctrl in controls:
        rules = ctrl.get("evidence_rules") or []
        rule_preview = ", ".join(f"`{r}`" for r in rules[:3])
        if len(rules) > 3:
            rule_preview += f" (+{len(rules) - 3})"
        if not rule_preview:
            rule_preview = "—"
        w_ratio = f"{ctrl.get('weaknesses_automated', 0)}/{ctrl.get('weaknesses_total', 0)}"
        gaps = int(ctrl.get("weaknesses_not_automated") or 0)
        if gaps:
            w_ratio += f" (+{gaps} gaps)"
        lines.append(
            f"| {ctrl['id']} | {ctrl.get('group', '')} | `{ctrl['status']}` "
            f"| {w_ratio} | {ctrl.get('findings', 0)} | {rule_preview} |"
        )
    by_status = (cov_doc.get("summary") or {}).get("controls_by_status") or {}
    parts = [f"`{st}`: {by_status[st]}" for st in ROLLUP_ORDER if by_status.get(st)]
    if parts:
        lines.append("")
        lines.append(
            f"_Control coverage ({len(controls)} controls, pessimistic roll-up): "
            + ", ".join(parts) + "._"
        )
    return "\n".join(lines) + "\n"


def _osv_db_unhealthy(info: Any) -> bool:
    if not isinstance(info, dict):
        return False
    db_health = info.get("osv_db_health")
    return (
        isinstance(db_health, dict)
        and str(db_health.get("status") or "").strip().lower() in ("truncated", "invalid")
    )


def _stage_interrupted(info: Any) -> bool:
    return isinstance(info, dict) and bool(info.get("interrupted"))


def check_coverage_gate(
    cov_doc: dict[str, Any],
    gate: str = "stage",
    required_stages: list[str] | None = None,
    stage_outcomes: dict[str, dict[str, Any]] | None = None,
) -> list[str]:
    """Return failing item IDs for ``gate`` in ``{stage, control, test}``.

    With ``required_stages`` set (a coverage profile's required set, already
    resolved for the target's platform), the ``stage`` mode judges exactly
    those stages: a missing, stale or unusable result of an intentionally
    skipped stage is disclosed by the report but never fails the gate.  Non-core
    required stages (SBOM export, optional analyzers) are checked against
    ``stage_outcomes`` (or ``cov_doc["stage_outcomes"]`` when recorded) so
    fresh, completed non-core stages pass instead of failing solely because
    they sit outside the six-stage table.  The default ``None`` keeps the
    fixed six-stage behaviour.
    """
    mode = str(gate or "stage").lower().strip()
    if mode not in GATE_MODES:
        raise ValueError(f"unsupported coverage gate: '{gate}' (expected one of {GATE_MODES})")
    # Unusable stage evidence (corrupt/truncated/wrong-shaped artefacts, or a
    # findings document whose every item was rejected) fails every gate mode:
    # the gate must never hand a clean verdict to a report built on rejected
    # evidence.  Under a profile the verdict is scoped to the required stages'
    # artefacts; the report-level integrity contract still refuses to exit 0
    # on any unusable core artefact regardless of this gate.
    health_raw = cov_doc.get("artefact_health")
    health = health_raw if isinstance(health_raw, dict) else {}
    failures = list(health.get("integrity_failures") or []) \
        if not health.get("integrity_ok", True) else []
    if mode == "stage":
        stages = cov_doc.get("stages") or {}
        failures.extend(
            s for s, info in stages.items()
            if (
                not info.get("ran")
                or info.get("stale")
                or _osv_db_unhealthy(info)
                or _stage_interrupted(info)
            )
        )
        if required_stages is not None:
            outcomes = (
                stage_outcomes
                if stage_outcomes is not None
                else (
                    cov_doc.get("stage_outcomes")
                    if isinstance(cov_doc.get("stage_outcomes"), dict)
                    else {}
                )
            )
            doc_stages = set(stages)
            for s in required_stages:
                if s in doc_stages:
                    continue
                extra = outcomes.get(s) if isinstance(outcomes, dict) else None
                if not isinstance(extra, dict):
                    failures.append(s)
                    continue
                if (
                    not extra.get("ran")
                    or extra.get("stale")
                    or str(extra.get("status") or "").strip().lower()
                    in ("error", "timeout", "unavailable", "denied_network", "not_run")
                    or _osv_db_unhealthy(extra)
                    or _stage_interrupted(extra)
                ):
                    failures.append(s)
        return COV.filter_gate_failures(failures, required_stages)
    if mode == "control":
        failures.extend(
            c["id"] for c in (cov_doc.get("controls") or [])
            if c.get("status") in FAIL_STATUSES
        )
        return failures
    failures.extend(
        t["id"] for t in (cov_doc.get("tests") or [])
        if t.get("status") in FAIL_STATUSES
    )
    return failures
