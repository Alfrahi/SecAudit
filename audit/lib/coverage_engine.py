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

from . import common as C
from . import coverage as COV
from . import deep_native as DN
from . import masvs_taxonomy as MT

SCHEMA_VERSION = "1.0"

STATUS_VOCAB = (
    "covered",
    "partial",
    "tested_no_finding",
    "not_run",
    "unavailable",
    "timeout",
    "error",
    "not_tested",
)

# Pessimistic roll-up order (higher rank = worse / more pessimistic):
# not_tested > error > timeout > unavailable > not_run > partial > tested_no_finding > covered
STATUS_RANK = {
    "covered": 0,
    "tested_no_finding": 1,
    "partial": 2,
    "not_run": 3,
    "unavailable": 4,
    "timeout": 5,
    "error": 6,
    "not_tested": 7,
}

ROLLUP_ORDER = tuple(
    sorted(STATUS_VOCAB, key=lambda s: STATUS_RANK[s], reverse=True)
)

FAIL_STATUSES = frozenset({"not_tested", "error", "timeout", "unavailable", "not_run"})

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

    if m_status in ("error", "timeout", "unavailable"):
        return m_status
    if m_status == "not_run" and not ran:
        return m_status
    if e_status in ("error", "timeout", "unavailable", "not_run"):
        return e_status
    if not ran:
        if m_status in ("error", "timeout", "unavailable", "not_run"):
            return m_status
        return "not_run"
    if e_status == "partial" or m_status == "partial":
        return "partial"
    return "ok"


def _index_findings_by_rule(
    findings: list[dict],
) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
    """Count active defects, positive controls, and suppressed findings per canonical rule ID."""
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


def _is_potential_lead(f: dict) -> bool:
    """True for non-positive, non-suppressed heuristic leads segregated to Appendix B."""
    if f.get("suppressed") or f.get("positive"):
        return False
    sev = str(f.get("severity", "info")).lower()
    if f.get("reachability") == "permission_not_declared" and sev == "info":
        return True
    return str(f.get("confidence", "potential")).lower() == "potential"


def evaluate_coverage(
    workdir: Path | str,
    findings: list[dict],
    *,
    package: str = "",
    stage_status: dict[str, dict] | None = None,
    stale_after_days: int = 30,
    platform: str | None = None,
    include_potential: bool = False,
) -> dict[str, Any]:
    """Compute control, weakness, and MASTG test coverage for one app."""
    wd = Path(workdir)
    status = stage_status if stage_status is not None else COV.stage_status(wd, stale_after_days=stale_after_days)
    run_manifest = C.load_run_manifest(wd)
    stage_states = {
        s: _effective_stage_state(s, status, run_manifest)
        for s in COV.STAGES
    }
    # Evaluate optional APKiD subprocess plugin independently of core 6-stage COV.STAGES
    # so PACKER-*/TRACKER-* control coverage reflects plugin availability truthfully.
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
    partial_rules = (
        _ENCRYPTED_MACHO_STRING_RULES
        if (is_ios and isinstance(static_cov, dict) and static_cov.get("string_rules_skipped_encrypted"))
        else frozenset()
    )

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
        if test.get("status") == "placeholder" or not mapped_rules:
            t_status = "not_tested"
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
            w_status = "not_tested"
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

    # Group findings per MASVS control
    findings_by_ctrl: dict[str, list[dict]] = {}
    for f in findings:
        cid = str(f.get("masvs") or "").strip()
        if cid:
            findings_by_ctrl.setdefault(cid, []).append(f)

    # Evaluate all 24 MASVS controls
    controls_out: list[dict[str, Any]] = []
    for ctrl in masvs_doc.get("controls", []):
        cid = str(ctrl["id"])
        ctrl_weaknesses = [
            w["id"] for w in maswe_doc.get("weaknesses", [])
            if cid in (w.get("masvs") or [])
        ]
        c_status = rollup_status(weakness_status_map.get(wid, "not_tested") for wid in ctrl_weaknesses)
        c_findings = findings_by_ctrl.get(cid, [])
        first_party = [f for f in c_findings if f.get("origin") != "sdk"]
        active_defects = [
            f for f in first_party
            if not f.get("suppressed")
            and not f.get("positive")
            and (include_potential or not _is_potential_lead(f))
        ]
        c_leads = [
            f for f in first_party
            if not f.get("suppressed")
            and not f.get("positive")
            and not include_potential
            and _is_potential_lead(f)
        ]
        c_suppressed = [f for f in c_findings if f.get("suppressed")]
        c_positive = [f for f in c_findings if not f.get("suppressed") and f.get("positive")]

        observed_rules = {
            str(f.get("canonical_rule_id") or f.get("rule_id") or "")
            for f in first_party
            if (f.get("canonical_rule_id") or f.get("rule_id"))
            and (include_potential or not _is_potential_lead(f))
        }
        mapped_rules = set(control_to_rules.get(cid, []))
        evidence_rules = sorted(mapped_rules | observed_rules)
        automated_weaknesses = sum(
            1 for wid in ctrl_weaknesses if weakness_status_map.get(wid) != "not_tested"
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
            "evidence_rules": evidence_rules,
            "maswe": ctrl_weaknesses,
        })

    ctrl_counts = dict(Counter(c["status"] for c in controls_out))
    weakness_counts = dict(Counter(w["status"] for w in weaknesses_out))
    test_counts = dict(Counter(t["status"] for t in tests_out))

    out_doc: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        **({"platform": "ios"} if is_ios else {}),
        "package": package,
        "generated_at": C.now_iso(),
        "status_vocabulary": list(STATUS_VOCAB),
        "rollup_order": list(ROLLUP_ORDER),
        "stages": {
            s: {
                "state": stage_states[s],
                "ran": bool((status.get(s) or {}).get("ran")),
                "stale": bool((status.get(s) or {}).get("stale")),
                "reason": (status.get(s) or {}).get("reason"),
            }
            for s in COV.STAGES
        },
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
    dyn_cov = COV.dynamic_coverage_details(wd / "dynamic" / "findings.json")
    if isinstance(dyn_cov, dict):
        out_doc["dynamic"] = dyn_cov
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


def check_coverage_gate(
    cov_doc: dict[str, Any],
    gate: str = "stage",
) -> list[str]:
    """Return failing item IDs for ``gate`` in ``{stage, control, test}``."""
    mode = str(gate or "stage").lower().strip()
    if mode not in GATE_MODES:
        raise ValueError(f"unsupported coverage gate: '{gate}' (expected one of {GATE_MODES})")
    if mode == "stage":
        stages = cov_doc.get("stages") or {}
        return [
            s for s, info in stages.items()
            if not info.get("ran") or info.get("stale")
        ]
    if mode == "control":
        return [
            c["id"] for c in (cov_doc.get("controls") or [])
            if c.get("status") in FAIL_STATUSES
        ]
    return [
        t["id"] for t in (cov_doc.get("tests") or [])
        if t.get("status") in FAIL_STATUSES
    ]
