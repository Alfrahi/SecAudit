"""Precision and recall evaluation harness over labelled fixture expectations."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import plistlib
import shutil
import struct
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any
from unittest import mock

from . import common as C

VALID_EXPECTED = frozenset({"fire", "silent"})
VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
VALID_CONFIDENCES = frozenset({"confirmed", "likely", "potential"})

DEFAULT_THRESHOLDS: dict[str, float | int] = {
    "min_precision": 0.95,
    "min_recall": 0.95,
    "max_fp": 0,
    "max_fn": 0,
    "max_mismatches": 0,
    "max_unlabelled": 0,
    "min_rule_coverage": 0.0,
    "min_positive_rule_coverage": 0.0,
}


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent.parent


BASELINE_REPORT_PATH = _repo_root() / "tests" / "precision" / "BASELINE.md"
SYNTHETIC_LABELS_DIR = _repo_root() / "tests" / "precision" / "synthetic" / "labels"
SYNTHETIC_CASES_DIR = _repo_root() / "tests" / "precision" / "synthetic" / "cases"
IOS_SYNTHETIC_LABELS_DIR = _repo_root() / "tests" / "precision" / "synthetic" / "ios_labels"
IOS_SYNTHETIC_CASES_DIR = _repo_root() / "tests" / "precision" / "synthetic" / "ios_cases"

HIGH_RISK_TP_RULES: tuple[str, ...] = (
    "CRYPTO-INSECURE-PRNG",
    "STORE-SQLI",
    "STORE-UNENCRYPTED-REALM",
    "STORE-UNENCRYPTED-ROOM",
    "STORE-UNENCRYPTED-MMKV",
    "IPC-INTENT-REDIRECT",
    "IPC-PENDING-MUTABLE",
    "AUTH-BIOMETRIC-NO-CRYPTO",
    "NET-TLS-VERSION",
    "NET-WEAK-CIPHER-SUITE",
    "WEB-INTENT-REDIRECT",
    "WEB-INTENT-SCHEME",
    "WEB-HTTPAUTH-PROCEED",
    "CODE-ZIP-SLIP",
    "CODE-DESERIALIZE",
    "CHAIN-UNTRUSTED-KEY-MATERIAL",
)

HIGH_RISK_IOS_TP_RULES: tuple[str, ...] = (
    "IOS-PLIST-ATS-ARBITRARY-LOADS",
    "IOS-ENT-DEBUGGABLE",
    "IOS-ENT-PRIVILEGED-SANDBOX",
    "IOS-MACHO-CRYPTO-ECB",
    "IOS-MACHO-ALLOW-ANY-HTTPS",
    "IOS-MACHO-NO-PIE",
    "IOS-MACHO-SECRET",
    "IOS-MACHO-CLEARTEXT",
)


def active_rule_ids() -> set[str]:
    """Return the deduplicated set of active code, native, smali, and manifest rule IDs."""
    from . import rules_code as RC
    from . import rules_manifest as RM

    ids: set[str] = set()
    for rule_list in (RC.RULES, RC.NATIVE_RULES, RC.SMALI_RULES):
        for entry in rule_list:
            rid = str(entry.get("id") or "").strip()
            if rid:
                ids.add(rid)
    for rid in RM.MANIFEST_RULES:
        if str(rid).strip():
            ids.add(str(rid).strip())
    return ids


def active_xplat_rule_ids() -> set[str]:
    """Return the active cross-platform static extractor rule IDs."""
    from . import static_crossplatform as SX

    return {str(rid).strip() for rid in SX.CROSSPLATFORM_RULE_META if str(rid).strip()}


def active_ios_rule_ids() -> set[str]:
    """Return the active iOS static analysis rule IDs (``IOS-*``)."""
    from .ios import rules_ios as RI

    return {
        str(rid).strip()
        for rid in RI.IOS_RULE_META
        if str(rid).strip().startswith("IOS-")
    }


def _safe_div(num: int, den: int) -> float | None:
    return (num / den) if den > 0 else None


def _f1_score(precision: float | None, recall: float | None) -> float | None:
    if precision is None or recall is None or (precision + recall) == 0.0:
        return None
    return 2.0 * precision * recall / (precision + recall)


def _normalize_enum_list(
    raw: Any,
    field: str,
    allowed: frozenset[str],
    rule_id: str,
    source: str,
) -> list[str]:
    values = [raw] if isinstance(raw, str) else raw
    if not isinstance(values, list) or not values:
        raise ValueError(f"{source}: rule '{rule_id}' field '{field}' must be a non-empty string or list")
    normalized: list[str] = []
    for item in values:
        if not isinstance(item, str) or item.lower() not in allowed:
            raise ValueError(
                f"{source}: rule '{rule_id}' invalid {field} {item!r} "
                f"(expected one of {sorted(allowed)})"
            )
        norm = item.lower()
        if norm not in normalized:
            normalized.append(norm)
    return normalized


def validate_expectation(data: Any, source: str = "<expectation>") -> dict[str, Any]:
    """Validate and normalize a fixture expectation specification."""
    if not isinstance(data, dict):
        raise ValueError(f"{source}: expectation root must be a JSON object")

    package = data.get("package")
    if not isinstance(package, str) or not package.strip():
        raise ValueError(f"{source}: missing or invalid non-empty 'package' string")

    raw_rules = data.get("rules")
    if not isinstance(raw_rules, dict) or not raw_rules:
        raise ValueError(f"{source}: 'rules' must be a non-empty JSON object")

    norm_rules: dict[str, dict[str, Any]] = {}
    for rule_id, spec in raw_rules.items():
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError(f"{source}: rule IDs must be non-empty strings")
        if not isinstance(spec, dict):
            raise ValueError(f"{source}: rule '{rule_id}' expectation must be a JSON object")

        expected = spec.get("expected")
        if expected not in VALID_EXPECTED:
            raise ValueError(
                f"{source}: rule '{rule_id}' has invalid expected={expected!r} "
                f"(must be 'fire' or 'silent')"
            )

        entry: dict[str, Any] = {"expected": expected}
        if "reason" in spec:
            reason = spec["reason"]
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"{source}: rule '{rule_id}' 'reason' must be a non-empty string")
            entry["reason"] = reason.strip()

        if expected == "silent":
            if "severity" in spec or "confidence" in spec:
                raise ValueError(
                    f"{source}: silent rule '{rule_id}' must not declare 'severity' or 'confidence'"
                )
        else:
            if "severity" in spec:
                entry["severity"] = _normalize_enum_list(
                    spec["severity"], "severity", VALID_SEVERITIES, rule_id, source
                )
            if "confidence" in spec:
                entry["confidence"] = _normalize_enum_list(
                    spec["confidence"], "confidence", VALID_CONFIDENCES, rule_id, source
                )

        norm_rules[rule_id] = entry

    out: dict[str, Any] = {
        "package": package.strip(),
        "rules": norm_rules,
    }
    if isinstance(data.get("apk"), str) and data["apk"].strip():
        out["apk"] = data["apk"].strip()
    if isinstance(data.get("notes"), str) and data["notes"].strip():
        out["notes"] = data["notes"].strip()
    return out


def load_expectations(labels_dir: Path | None = None) -> dict[str, dict[str, Any]]:
    """Load and validate all fixture expectation files from ``labels_dir``."""
    base = Path(labels_dir) if labels_dir is not None else (_repo_root() / "tests" / "precision")
    if not base.exists() or not base.is_dir():
        raise ValueError(f"Precision labels directory not found: {base}")

    files = sorted(p for p in base.glob("*.json") if p.is_file())
    if not files:
        raise ValueError(f"No expectation JSON files found in: {base}")

    expectations: dict[str, dict[str, Any]] = {}
    for path in files:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"{path}: unable to load expectation JSON: {exc}") from exc
        norm = validate_expectation(raw, source=str(path))
        pkg = norm["package"]
        if pkg in expectations:
            raise ValueError(f"{path}: duplicate expectation package '{pkg}'")
        expectations[pkg] = norm
    return expectations


def load_findings_from_inputs(inputs_dir: Path | None = None) -> dict[str, list[dict[str, Any]]]:
    """Load normalized fixture static findings from ``tests/golden/inputs``."""
    base = Path(inputs_dir) if inputs_dir is not None else (_repo_root() / "tests" / "golden" / "inputs")
    if not base.exists() or not base.is_dir():
        raise ValueError(f"Fixture inputs directory not found: {base}")

    findings_by_app: dict[str, list[dict[str, Any]]] = {}
    for static_path in sorted(base.glob("*/static.json")):
        data = C.read_json(static_path)
        if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
            raise ValueError(
                f"{static_path}: invalid static.json (expected JSON object with 'findings' list)"
            )
        pkg = str(data.get("package") or static_path.parent.name)
        findings_by_app[pkg] = data["findings"]
    return findings_by_app


def evaluate_fixture(
    expectation: dict[str, Any],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Evaluate labelled rule expectations against observed findings for one fixture.

    This is the fixture/rule regression score: one TP/FP/TN/FN event per
    labelled rule per fixture, so author-designed fixture behaviour stays
    regression-tested.  It deliberately does not count same-rule extra hits or
    missed same-rule occurrences as separate confusion events - occurrence-level
    evaluation for that lives in ``quality_metrics`` and must not be folded in
    here, because the two metrics answer different questions.
    """
    by_rule: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        rid = str(finding.get("rule_id") or "")
        if rid:
            by_rule.setdefault(rid, []).append(finding)

    tp = fp = tn = fn = 0
    mismatches: list[dict[str, Any]] = []
    rule_results: dict[str, dict[str, Any]] = {}

    for rule_id, spec in sorted(expectation["rules"].items()):
        matched = by_rule.get(rule_id, [])
        expected = spec["expected"]
        sev_mismatch = False
        conf_mismatch = False

        if expected == "fire":
            if matched:
                tp += 1
                outcome = "TP"
                observed_sevs = sorted(
                    {str(s).lower() for f in matched if (s := f.get("severity"))}
                )
                observed_confs = sorted(
                    {str(c).lower() for f in matched if (c := f.get("confidence"))}
                )
                # Every observed finding for a labelled "fire" rule must stay within
                # the expected severity/confidence set so regressions are not masked.
                if "severity" in spec and (
                    not observed_sevs or not all(s in spec["severity"] for s in observed_sevs)
                ):
                    sev_mismatch = True
                    mismatches.append({
                        "package": expectation["package"],
                        "rule_id": rule_id,
                        "field": "severity",
                        "expected": spec["severity"],
                        "observed": observed_sevs,
                    })
                if "confidence" in spec and (
                    not observed_confs or not all(c in spec["confidence"] for c in observed_confs)
                ):
                    conf_mismatch = True
                    mismatches.append({
                        "package": expectation["package"],
                        "rule_id": rule_id,
                        "field": "confidence",
                        "expected": spec["confidence"],
                        "observed": observed_confs,
                    })
            else:
                fn += 1
                outcome = "FN"
        else:
            if matched:
                fp += 1
                outcome = "FP"
            else:
                tn += 1
                outcome = "TN"

        rule_results[rule_id] = {
            "expected": expected,
            "outcome": outcome,
            "count": len(matched),
            "severity_mismatch": sev_mismatch,
            "confidence_mismatch": conf_mismatch,
        }

    unlabelled_fired = sorted(rid for rid in by_rule if rid not in expectation["rules"])
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    return {
        "package": expectation["package"],
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "f1": round(f1, 4) if (f1 := _f1_score(precision, recall)) is not None else None,
        "mismatches": mismatches,
        "unlabelled_fired": unlabelled_fired,
        "rule_results": rule_results,
    }


def evaluate_corpus(
    expectations: dict[str, dict[str, Any]],
    findings_by_app: dict[str, list[dict[str, Any]]],
    *,
    known_rules: set[str] | None = None,
) -> dict[str, Any]:
    """Compute per-fixture, per-rule, and overall fixture/rule regression metrics.

    The result carries ``metric: "fixture_rule_regression"`` to make explicit
    that these numbers measure regression fidelity against author-designed
    labelled fixtures, not occurrence-level or field detection quality.
    """
    per_fixture: dict[str, dict[str, Any]] = {}
    rule_acc: dict[str, dict[str, Any]] = {}

    total_tp = total_fp = total_tn = total_fn = 0
    total_mismatches = 0
    total_unlabelled = 0

    for pkg in sorted(expectations):
        if pkg not in findings_by_app:
            raise ValueError(f"Missing findings for labelled fixture '{pkg}'")
        res = evaluate_fixture(expectations[pkg], findings_by_app[pkg])
        per_fixture[pkg] = res
        total_tp += res["tp"]
        total_fp += res["fp"]
        total_tn += res["tn"]
        total_fn += res["fn"]
        total_mismatches += len(res["mismatches"])
        total_unlabelled += len(res["unlabelled_fired"])

        for rule_id, rr in res["rule_results"].items():
            acc = rule_acc.setdefault(
                rule_id,
                {
                    "tp": 0,
                    "fp": 0,
                    "tn": 0,
                    "fn": 0,
                    "severity_mismatches": 0,
                    "confidence_mismatches": 0,
                    "fixtures": 0,
                },
            )
            acc["fixtures"] += 1
            acc[rr["outcome"].lower()] += 1
            if rr["severity_mismatch"]:
                acc["severity_mismatches"] += 1
            if rr["confidence_mismatch"]:
                acc["confidence_mismatches"] += 1

    by_rule: dict[str, dict[str, Any]] = {}
    for rule_id, acc in sorted(rule_acc.items()):
        prec = _safe_div(acc["tp"], acc["tp"] + acc["fp"])
        rec = _safe_div(acc["tp"], acc["tp"] + acc["fn"])
        f1 = _f1_score(prec, rec)
        by_rule[rule_id] = {
            **acc,
            "precision": round(prec, 4) if prec is not None else None,
            "recall": round(rec, 4) if rec is not None else None,
            "f1": round(f1, 4) if f1 is not None else None,
        }

    overall_prec = _safe_div(total_tp, total_tp + total_fp)
    overall_rec = _safe_div(total_tp, total_tp + total_fn)
    overall_f1 = _f1_score(overall_prec, overall_rec)

    known = set(known_rules) if known_rules is not None else active_rule_ids()
    asserted_known = known & set(by_rule)
    unasserted_ids = sorted(known - set(by_rule))
    rule_cov = 1.0 if not known else _safe_div(len(asserted_known), len(known))
    pos_covered = sum(
        1 for rid in asserted_known
        if (by_rule[rid]["tp"] + by_rule[rid]["fn"]) > 0
    )
    neg_only = len(asserted_known) - pos_covered
    pos_cov = 1.0 if not known else _safe_div(pos_covered, len(known))
    unlabelled_rules = sorted({
        rid for fx in per_fixture.values() for rid in fx.get("unlabelled_fired", [])
    })

    # Per-surface recall breakdown (manifest, native, code)
    by_surface: dict[str, dict[str, Any]] = {}
    for surf in ("manifest", "native", "code"):
        s_tp = s_fn = 0
        for rid, rm in by_rule.items():
            if rid.startswith("MANIFEST-"):
                r_surf = "manifest"
            elif rid.startswith(("NATIVE-", "IOS-MACHO-")):
                r_surf = "native"
            else:
                r_surf = "code"
            if r_surf == surf:
                s_tp += int(rm["tp"])
                s_fn += int(rm["fn"])
        s_rec = _safe_div(s_tp, s_tp + s_fn)
        by_surface[surf] = {
            "tp": s_tp,
            "fn": s_fn,
            "recall": round(s_rec, 4) if s_rec is not None else None,
        }

    # Obfuscated parity vs baseline vuln fixture when both are evaluated
    obf_parity: dict[str, Any] | None = None
    if "com.secaudit.fixture" in findings_by_app and "com.secaudit.fixture.obfuscated" in findings_by_app:
        base_fired = {
            str(f.get("rule_id") or "")
            for f in findings_by_app["com.secaudit.fixture"]
            if f.get("rule_id")
        }
        obf_fired = {
            str(f.get("rule_id") or "")
            for f in findings_by_app["com.secaudit.fixture.obfuscated"]
            if f.get("rule_id")
        }
        shared = base_fired & obf_fired
        obf_rec = _safe_div(len(shared), len(base_fired))
        obf_parity = {
            "baseline_rules": len(base_fired),
            "obfuscated_rules": len(obf_fired),
            "matched_rules": len(shared),
            "recall_vs_baseline": round(obf_rec, 4) if obf_rec is not None else None,
            "missing_in_obfuscated": sorted(base_fired - obf_fired),
        }

    overall_out: dict[str, Any] = {
        "metric": "fixture_rule_regression",
        "fixtures": len(per_fixture),
        "labelled_assertions": total_tp + total_fp + total_tn + total_fn,
        "tp": total_tp,
        "fp": total_fp,
        "tn": total_tn,
        "fn": total_fn,
        "precision": round(overall_prec, 4) if overall_prec is not None else None,
        "recall": round(overall_rec, 4) if overall_rec is not None else None,
        "f1": round(overall_f1, 4) if overall_f1 is not None else None,
        "mismatches": total_mismatches,
        "unlabelled_findings": total_unlabelled,
        "active_rules_total": len(known),
        "asserted_rules": len(asserted_known),
        "unasserted_rules": len(unasserted_ids),
        "rule_coverage": round(rule_cov, 4) if rule_cov is not None else 0.0,
        "rules_with_positive_coverage": pos_covered,
        "negative_only_rules": neg_only,
        "positive_rule_coverage": round(pos_cov, 4) if pos_cov is not None else 0.0,
    }
    if obf_parity is not None and obf_parity["recall_vs_baseline"] is not None:
        overall_out["obfuscated_vs_baseline_recall"] = obf_parity["recall_vs_baseline"]

    return {
        "overall": overall_out,
        "unasserted_rule_ids": unasserted_ids,
        "unlabelled_rule_ids": unlabelled_rules,
        "by_surface": by_surface,
        **({"obfuscated_parity": obf_parity} if obf_parity is not None else {}),
        "by_fixture": per_fixture,
        "by_rule": by_rule,
    }


def _fmt_rule_list(rules: list[str], limit: int = 8) -> str:
    if not rules:
        return ""
    shown = ", ".join(rules[:limit])
    if len(rules) > limit:
        shown += f", +{len(rules) - limit} more"
    return f" (rules: {shown})"


def _missing_outcome_rules(
    by_rule: dict[str, dict[str, Any]],
    required: Any,
    outcome_key: str,
) -> list[str]:
    """Return sorted required rule IDs lacking at least one assertion in ``outcome_key``."""
    missing: list[str] = []
    for rid in sorted({str(r).strip() for r in (required or []) if str(r).strip()}):
        if int((by_rule.get(rid) or {}).get(outcome_key, 0)) < 1:
            missing.append(rid)
    return missing


def check_thresholds(
    report: dict[str, Any],
    thresholds: dict[str, Any] | None = None,
) -> tuple[bool, list[str]]:
    """Verify aggregate precision/recall/FP/FN metrics against configured thresholds."""
    cfg = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    overall = report.get("overall", {})
    by_rule = report.get("by_rule", {}) or {}
    failures: list[str] = []

    precision = overall.get("precision")
    recall = overall.get("recall")
    fp = int(overall.get("fp", 0))
    fn = int(overall.get("fn", 0))
    mismatches = int(overall.get("mismatches", 0))
    unlabelled = int(overall.get("unlabelled_findings", 0))
    rule_cov = overall.get("rule_coverage")

    min_precision = float(cfg["min_precision"])
    min_recall = float(cfg["min_recall"])
    max_fp = int(cfg["max_fp"])
    max_fn = int(cfg["max_fn"])
    max_mismatches = int(cfg["max_mismatches"])
    max_unlabelled = int(cfg.get("max_unlabelled", 0))
    min_rule_coverage = float(cfg.get("min_rule_coverage", 0.0))
    min_pos_rule_coverage = float(cfg.get("min_positive_rule_coverage", 0.0))
    pos_rule_cov = overall.get("positive_rule_coverage")
    if pos_rule_cov is None and "rules_with_positive_coverage" in overall:
        total_active = int(overall.get("active_rules_total", 0))
        pos_count = int(overall["rules_with_positive_coverage"])
        if total_active == 0:
            pos_rule_cov = 1.0 if pos_count == 0 else None
        else:
            raw_pos = _safe_div(min(pos_count, total_active), total_active)
            pos_rule_cov = round(raw_pos, 4) if raw_pos is not None else 0.0

    fp_rules = [rid for rid, rm in sorted(by_rule.items()) if int(rm.get("fp", 0)) > 0]
    fn_rules = [rid for rid, rm in sorted(by_rule.items()) if int(rm.get("fn", 0)) > 0]
    mm_rules = [
        rid for rid, rm in sorted(by_rule.items())
        if int(rm.get("severity_mismatches", 0)) + int(rm.get("confidence_mismatches", 0)) > 0
    ]
    unlabelled_rules = list(report.get("unlabelled_rule_ids") or [])
    if not unlabelled_rules:
        unlabelled_rules = sorted({
            rid
            for fx in (report.get("by_fixture") or {}).values()
            if isinstance(fx, dict)
            for rid in (fx.get("unlabelled_fired") or [])
        })

    if precision is not None and precision < min_precision:
        failures.append(f"Precision {precision:.4f} is below threshold {min_precision:.4f}")
    if recall is not None and recall < min_recall:
        failures.append(f"Recall {recall:.4f} is below threshold {min_recall:.4f}")
    if fp > max_fp:
        failures.append(f"False positives {fp} exceed threshold {max_fp}{_fmt_rule_list(fp_rules)}")
    if fn > max_fn:
        failures.append(f"False negatives {fn} exceed threshold {max_fn}{_fmt_rule_list(fn_rules)}")
    if mismatches > max_mismatches:
        failures.append(
            f"Severity/confidence mismatches {mismatches} exceed threshold {max_mismatches}"
            f"{_fmt_rule_list(mm_rules)}"
        )
    if unlabelled > max_unlabelled:
        failures.append(
            f"Unlabelled rule hits {unlabelled} exceed threshold {max_unlabelled}"
            f"{_fmt_rule_list(unlabelled_rules)}"
        )
    if min_rule_coverage > 0.0 and (rule_cov is None or float(rule_cov) < min_rule_coverage):
        cov_val = float(rule_cov) if rule_cov is not None else 0.0
        failures.append(
            f"Active rule assertion coverage {cov_val:.4f} is below threshold {min_rule_coverage:.4f}"
        )
    if min_pos_rule_coverage > 0.0 and (pos_rule_cov is None or float(pos_rule_cov) < min_pos_rule_coverage):
        pos_val = float(pos_rule_cov) if pos_rule_cov is not None else 0.0
        failures.append(
            f"Positive rule assertion coverage {pos_val:.4f} is below threshold {min_pos_rule_coverage:.4f}"
        )

    missing_tp = _missing_outcome_rules(by_rule, cfg.get("required_tp_rules"), "tp")
    if missing_tp:
        failures.append(
            f"Required true-positive rules missing (TP=0): {len(missing_tp)}"
            f"{_fmt_rule_list(missing_tp)}"
        )
    missing_tn = _missing_outcome_rules(by_rule, cfg.get("required_tn_rules"), "tn")
    if missing_tn:
        failures.append(
            f"Required negative-control rules missing (TN=0): {len(missing_tn)}"
            f"{_fmt_rule_list(missing_tn)}"
        )
    min_obf_rec = float(cfg.get("min_obfuscated_vs_baseline_recall") or 0.0)
    obf_rec_obs = overall.get("obfuscated_vs_baseline_recall")
    if min_obf_rec > 0.0 and obf_rec_obs is not None and float(obf_rec_obs) < min_obf_rec:
        failures.append(
            f"Obfuscated recall vs baseline {float(obf_rec_obs):.4f} is below threshold {min_obf_rec:.4f}"
        )

    return (len(failures) == 0, failures)


def _fmt_rate(val: float | None) -> str:
    return f"{val * 100:.1f}%" if val is not None else "n/a"


def format_markdown_report(
    report: dict[str, Any],
    threshold_result: tuple[bool, list[str]] | None = None,
) -> str:
    """Render deterministic markdown summary tables for the precision harness."""
    overall = report["overall"]
    active_total = int(overall.get("active_rules_total", 0))
    asserted_total = int(overall.get("asserted_rules", 0))
    pos_total = int(overall.get("rules_with_positive_coverage", 0))
    neg_only_total = int(
        overall.get("negative_only_rules", max(0, asserted_total - pos_total))
    )
    pos_cov_val = overall.get("positive_rule_coverage")
    if pos_cov_val is None:
        if active_total == 0:
            pos_cov_val = 1.0 if pos_total == 0 else None
        else:
            pos_cov_val = round(min(pos_total, active_total) / active_total, 4)
    has_na_recall = any(rm.get("recall") is None for rm in (report.get("by_rule") or {}).values())
    lines = [
        "## Fixture Precision & Recall Harness Report",
        "",
        f"- **Fixtures Evaluated:** {overall['fixtures']}",
        f"- **Labelled Assertions:** {overall['labelled_assertions']}",
        (
            f"- **Counts:** TP={overall['tp']}, FP={overall['fp']}, "
            f"TN={overall['tn']}, FN={overall['fn']}"
        ),
        (
            f"- **Metrics:** Precision={_fmt_rate(overall['precision'])}, "
            f"Recall={_fmt_rate(overall['recall'])}, F1={_fmt_rate(overall['f1'])}"
        ),
        (
            f"- **Metadata Mismatches:** {overall['mismatches']} | "
            f"**Unlabelled Rule Hits:** {overall['unlabelled_findings']}"
        ),
        (
            f"- **Active Rule Coverage:** {asserted_total}/{active_total} "
            f"({_fmt_rate(overall.get('rule_coverage'))})"
        ),
        (
            f"- **Positively Asserted Rules:** {pos_total}/{active_total} "
            f"({_fmt_rate(pos_cov_val)})"
        ),
        f"- **Negative-Only Rules:** {neg_only_total}",
    ]
    if neg_only_total > 0 or has_na_recall:
        lines.append(
            "- **Recall Note:** `n/a` in per-rule metrics denotes negative-only coverage "
            "(no expected-fire assertion), not 100% recall."
        )

    if threshold_result is not None:
        passed, reasons = threshold_result
        status = "PASS" if passed else "WARN"
        lines.append(f"- **Threshold Status:** {status}")
        for reason in reasons:
            lines.append(f"  - {C.redact(reason)}")

    lines.extend([
        "",
        "### Per-Fixture Summary",
        "| Fixture | TP | FP | TN | FN | Precision | Recall | Unlabelled |",
        "|---|---|---|---|---|---|---|---|",
    ])
    for pkg, fx in sorted(report["by_fixture"].items()):
        lines.append(
            f"| {C.redact(pkg)} | {fx['tp']} | {fx['fp']} | {fx['tn']} | {fx['fn']} | "
            f"{_fmt_rate(fx['precision'])} | {_fmt_rate(fx['recall'])} | "
            f"{len(fx['unlabelled_fired'])} |"
        )

    lines.extend([
        "",
        "### Per-Rule FP/FN Breakdown",
        "| Rule ID | TP | FP | TN | FN | Precision | Recall | Mismatches |",
        "|---|---|---|---|---|---|---|---|",
    ])
    for rule_id, rm in sorted(report["by_rule"].items()):
        mm = rm["severity_mismatches"] + rm["confidence_mismatches"]
        lines.append(
            f"| {C.redact(rule_id)} | {rm['tp']} | {rm['fp']} | {rm['tn']} | {rm['fn']} | "
            f"{_fmt_rate(rm['precision'])} | {_fmt_rate(rm['recall'])} | {mm} |"
        )

    return "\n".join(lines)


def format_json_report(
    report: dict[str, Any],
    threshold_result: tuple[bool, list[str]] | None = None,
) -> str:
    """Render deterministic JSON output for the precision harness."""
    payload = dict(report)
    if threshold_result is not None:
        passed, reasons = threshold_result
        payload["thresholds"] = {"passed": passed, "failures": reasons}
    return json.dumps(payload, indent=2, sort_keys=True)


def run_harness(
    *,
    labels_dir: Path | None = None,
    inputs_dir: Path | None = None,
    apks: list[Path] | None = None,
    skip_decompile: bool = True,
    thresholds: dict[str, Any] | None = None,
    known_rules: set[str] | None = None,
) -> tuple[dict[str, Any], tuple[bool, list[str]]]:
    """Load expectations and findings, evaluate metrics, and check thresholds."""
    expectations = load_expectations(labels_dir)
    if apks:
        from . import precision as P

        findings_by_app = P.collect_app_findings(apks, skip_decompile=skip_decompile)
    else:
        findings_by_app = load_findings_from_inputs(inputs_dir)
    report = evaluate_corpus(expectations, findings_by_app, known_rules=known_rules)
    return report, check_thresholds(report, thresholds)


def load_synthetic_findings(
    cases_dir: Path | None = None,
    *,
    cfg: C.Config | dict[str, Any] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Evaluate decoded/decompiled synthetic source cases through ``static.analyse_apk``."""
    from . import static as S

    base = Path(cases_dir) if cases_dir is not None else SYNTHETIC_CASES_DIR
    if not base.exists() or not base.is_dir():
        raise ValueError(f"Synthetic cases directory not found: {base}")

    case_dirs = sorted(
        p for p in base.iterdir()
        if p.is_dir() and (p / "apktool" / "AndroidManifest.xml").is_file()
    )
    if not case_dirs:
        raise ValueError(f"No synthetic cases (with apktool/AndroidManifest.xml) found in {base}")

    if cfg is None and not C.CONFIG:
        C.load_config()
    base_cfg = C.as_config(cfg).copy()
    findings_by_app: dict[str, list[dict[str, Any]]] = {}

    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        work_root = tmp_root / "work"
        reports_root = tmp_root / "reports"
        apks_root = tmp_root / "apks"
        work_root.mkdir(parents=True, exist_ok=True)
        reports_root.mkdir(parents=True, exist_ok=True)
        apks_root.mkdir(parents=True, exist_ok=True)

        run_cfg = dict(base_cfg)
        run_cfg["paths"] = {
            **dict(base_cfg.get("paths") or {}),
            "work": str(work_root),
            "reports": str(reports_root),
        }
        run_cfg["cache"] = {**dict(base_cfg.get("cache") or {}), "enabled": False}

        for case_dir in case_dirs:
            md = S.parse_manifest(case_dir / "apktool" / "AndroidManifest.xml")
            pkg = str(md.get("package_attr") or case_dir.name)
            if pkg in findings_by_app:
                raise ValueError(f"{case_dir}: duplicate synthetic package '{pkg}'")
            fake_apk = apks_root / f"{pkg}.apk"
            fake_apk.write_bytes(b"PK\x03\x04" + pkg.encode("utf-8"))
            apk_sha = C.sha256_file(fake_apk)

            slug_dir = work_root / C.slugify(pkg)
            shutil.copytree(case_dir / "apktool", slug_dir / "apktool")
            if (case_dir / "jadx").is_dir():
                shutil.copytree(case_dir / "jadx", slug_dir / "jadx")
            (slug_dir / "apk.path").write_text(str(fake_apk.resolve()), encoding="utf-8")
            C.write_json(slug_dir / "inventory.json", {
                "package": pkg,
                "sha256": apk_sha,
                "cert": {
                    "v1": False,
                    "v2": True,
                    "v3": True,
                    "v31": False,
                    "signers": [{"sha256": "0" * 64}],
                },
                "badging": {},
            })

            with mock.patch.object(S, "decode", return_value=slug_dir / "apktool"):
                with contextlib.redirect_stdout(io.StringIO()):
                    res = S.analyse_apk(fake_apk, skip_decompile=True, cfg=run_cfg)
            findings_by_app[pkg] = list(res.get("findings") or [])

    return findings_by_app


def build_synthetic_macho(spec: dict[str, Any]) -> bytes:
    """Build a valid minimal little-endian 64-bit Mach-O binary from a declarative spec."""
    cputype = int(spec.get("cputype", 0x0100000C))
    pie = bool(spec.get("pie", True))
    flags = 0x200000 if pie else 0x0
    cryptid = spec.get("cryptid", 0)
    symbols = [str(s) for s in (spec.get("symbols") or []) if str(s)]
    cstrings = [str(s) for s in (spec.get("cstrings") or []) if str(s)]
    objc_selectors = [str(s) for s in (spec.get("objc_selectors") or []) if str(s)]
    objc_classes = [str(s) for s in (spec.get("objc_classes") or []) if str(s)]
    entitlements = spec.get("entitlements")

    cmds_meta: list[tuple[str, Any]] = []
    if cryptid is not None:
        cmds_meta.append((
            "enc",
            struct.pack("<IIIII", 0x2C, 24, 0x4000, 0x1000, int(cryptid)) + b"\x00" * 4,
        ))
    text_sections: list[tuple[bytes, bytes]] = []
    if cstrings:
        text_sections.append((
            b"__cstring",
            b"\x00".join(s.encode("utf-8") for s in cstrings) + b"\x00",
        ))
    if objc_selectors:
        text_sections.append((
            b"__objc_methnames",
            b"\x00".join(s.encode("utf-8") for s in objc_selectors) + b"\x00",
        ))
    if objc_classes:
        text_sections.append((
            b"__objc_classname",
            b"\x00".join(s.encode("utf-8") for s in objc_classes) + b"\x00",
        ))
    if text_sections:
        cmds_meta.append(("seg_text", text_sections))
    if symbols:
        strtab = bytearray(b"\x00")
        nlist_table = bytearray()
        for sym in symbols:
            str_off = len(strtab)
            strtab.extend(sym.encode("ascii", errors="ignore") + b"\x00")
            nlist_table.extend(struct.pack("<IBBHQ", str_off, 0x01, 0, 0, 0))
        cmds_meta.append(("sym", (bytes(nlist_table), bytes(strtab), len(symbols))))
    if isinstance(entitlements, dict):
        ent_xml = plistlib.dumps(entitlements, fmt=plistlib.FMT_XML)
        ent_blob = struct.pack(">II", 0xFADE7171, 8 + len(ent_xml)) + ent_xml
        cs_off = 12 + 8
        total_cs_len = cs_off + len(ent_blob)
        superblob = (
            struct.pack(">III", 0xFADE0CC0, total_cs_len, 1)
            + struct.pack(">II", 5, cs_off)
            + ent_blob
        )
        cmds_meta.append(("cs", superblob))

    hdr_size = 32
    sizeofcmds = 0
    for kind, data in cmds_meta:
        if kind == "enc":
            sizeofcmds += 24
        elif kind == "seg_text":
            sizeofcmds += 72 + 80 * len(data)
        elif kind == "sym":
            sizeofcmds += 24
        elif kind == "cs":
            sizeofcmds += 16

    cursor = hdr_size + sizeofcmds
    load_cmds: list[bytes] = []
    tail_blobs = bytearray()

    for kind, data in cmds_meta:
        if kind == "enc":
            load_cmds.append(data)
        elif kind == "seg_text":
            sect_hdrs = bytearray()
            for sect_name, sect_blob in data:
                sect_off = cursor
                tail_blobs.extend(sect_blob)
                cursor += len(sect_blob)
                sect_hdrs.extend(
                    struct.pack(
                        "<16s16sQQIIIIIIII",
                        sect_name[:16].ljust(16, b"\x00"),
                        b"__TEXT".ljust(16, b"\x00"),
                        0,
                        len(sect_blob),
                        sect_off,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                    )
                )
            seg_cmdsize = 72 + 80 * len(data)
            seg_hdr = struct.pack(
                "<II16sQQQQIIII",
                0x19,
                seg_cmdsize,
                b"__TEXT".ljust(16, b"\x00"),
                0,
                cursor,
                0,
                cursor,
                7,
                5,
                len(data),
                0,
            )
            load_cmds.append(seg_hdr + bytes(sect_hdrs))
        elif kind == "sym":
            nlist_bytes, strtab_bytes, nsyms = data
            symoff = cursor
            tail_blobs.extend(nlist_bytes)
            cursor += len(nlist_bytes)
            stroff = cursor
            tail_blobs.extend(strtab_bytes)
            cursor += len(strtab_bytes)
            load_cmds.append(
                struct.pack("<IIIIII", 0x2, 24, symoff, nsyms, stroff, len(strtab_bytes))
            )
        elif kind == "cs":
            dataoff = cursor
            datasize = len(data)
            tail_blobs.extend(data)
            cursor += datasize
            load_cmds.append(struct.pack("<IIII", 0x1D, 16, dataoff, datasize))

    header = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,
        cputype,
        0,
        2,
        len(load_cmds),
        sizeofcmds,
        flags,
        0,
    )
    return header + b"".join(load_cmds) + bytes(tail_blobs)


def load_ios_synthetic_findings(
    cases_dir: Path | None = None,
    *,
    cfg: C.Config | dict[str, Any] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Pack declarative synthetic ``.ipa`` cases and evaluate through ``ios.analyse_ipa``."""
    from . import ios as IOS

    base = Path(cases_dir) if cases_dir is not None else IOS_SYNTHETIC_CASES_DIR
    if not base.exists() or not base.is_dir():
        raise ValueError(f"iOS synthetic cases directory does not exist: {base}")
    case_dirs = sorted(
        p for p in base.iterdir()
        if p.is_dir() and (p / "Payload").is_dir()
    )
    if not case_dirs:
        raise ValueError(f"No iOS synthetic cases (with Payload/) found in {base}")

    if cfg is None and not C.CONFIG:
        C.load_config()
    base_cfg = C.as_config(cfg).copy()
    findings_by_app: dict[str, list[dict[str, Any]]] = {}

    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        work_root = tmp_root / "work"
        reports_root = tmp_root / "reports"
        ipas_root = tmp_root / "ipas"
        work_root.mkdir(parents=True, exist_ok=True)
        reports_root.mkdir(parents=True, exist_ok=True)
        ipas_root.mkdir(parents=True, exist_ok=True)

        run_cfg = dict(base_cfg)
        run_cfg["paths"] = {
            **dict(base_cfg.get("paths") or {}),
            "work": str(work_root),
            "reports": str(reports_root),
        }
        run_cfg["cache"] = {**dict(base_cfg.get("cache") or {}), "enabled": False}

        for case_dir in case_dirs:
            macho_specs: dict[str, dict[str, Any]] = {}
            specs_file = case_dir / "macho_specs.json"
            if specs_file.is_file():
                macho_specs = json.loads(specs_file.read_text(encoding="utf-8"))

            tmp_ipa = ipas_root / f"{case_dir.name}.ipa"
            written_paths: set[str] = set()
            with zipfile.ZipFile(tmp_ipa, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                payload_dir = case_dir / "Payload"
                for fp in sorted(p for p in payload_dir.rglob("*") if p.is_file()):
                    rel = fp.relative_to(case_dir).as_posix()
                    zf.write(fp, rel)
                    written_paths.add(rel)
                for rel_bin, m_spec in sorted(macho_specs.items()):
                    norm_rel = str(rel_bin).replace("\\", "/").lstrip("/")
                    if norm_rel in written_paths:
                        raise ValueError(f"{case_dir}: duplicate binary path '{norm_rel}' in macho_specs.json")
                    zf.writestr(norm_rel, build_synthetic_macho(m_spec))
                    written_paths.add(norm_rel)

            with contextlib.redirect_stdout(io.StringIO()):
                res = IOS.analyse_ipa(tmp_ipa, cfg=run_cfg, run_optional_tools=False)
            pkg = str(res.get("package") or case_dir.name)
            if pkg in findings_by_app:
                raise ValueError(f"{case_dir}: duplicate synthetic iOS bundle id '{pkg}'")
            findings_by_app[pkg] = list(res.get("findings") or [])

    return findings_by_app


def _merge_corpus(
    expectations: dict[str, dict[str, Any]],
    findings_by_app: dict[str, list[dict[str, Any]]],
    extra_expectations: dict[str, dict[str, Any]],
    extra_findings: dict[str, list[dict[str, Any]]],
    *,
    label: str,
) -> None:
    overlap = sorted(set(expectations) & set(extra_expectations))
    if overlap:
        raise ValueError(f"Duplicate package(s) across {label} expectations: {', '.join(overlap)}")
    expectations.update(extra_expectations)
    findings_by_app.update(extra_findings)


def run_synthetic_harness(
    *,
    synthetic_labels_dir: Path | None = None,
    synthetic_cases_dir: Path | None = None,
    include_golden: bool = False,
    include_ios: bool = False,
    ios_labels_dir: Path | None = None,
    ios_cases_dir: Path | None = None,
    labels_dir: Path | None = None,
    inputs_dir: Path | None = None,
    thresholds: dict[str, Any] | None = None,
    known_rules: set[str] | None = None,
    cfg: C.Config | dict[str, Any] | None = None,
) -> tuple[dict[str, Any], tuple[bool, list[str]]]:
    """Evaluate labelled synthetic precision cases, optionally merged with golden and/or iOS fixtures."""
    expectations = load_expectations(synthetic_labels_dir or SYNTHETIC_LABELS_DIR)
    findings_by_app = load_synthetic_findings(synthetic_cases_dir, cfg=cfg)

    if include_golden:
        _merge_corpus(
            expectations,
            findings_by_app,
            load_expectations(labels_dir),
            load_findings_from_inputs(inputs_dir),
            label="golden and synthetic",
        )

    eff_known: set[str] | None
    if known_rules is not None:
        eff_known = set(known_rules)
    elif synthetic_cases_dir is None or include_ios:
        eff_known = active_rule_ids() | active_xplat_rule_ids()
    else:
        eff_known = active_rule_ids()

    if include_ios:
        _merge_corpus(
            expectations,
            findings_by_app,
            load_expectations(ios_labels_dir or IOS_SYNTHETIC_LABELS_DIR),
            load_ios_synthetic_findings(ios_cases_dir, cfg=cfg),
            label="Android/XPLAT and iOS",
        )
        if known_rules is None and eff_known is not None:
            eff_known |= active_ios_rule_ids()

    report = evaluate_corpus(expectations, findings_by_app, known_rules=eff_known)
    effective_thresholds: dict[str, Any] = {
        "required_tp_rules": HIGH_RISK_TP_RULES + (HIGH_RISK_IOS_TP_RULES if include_ios else ()),
        "required_tn_rules": HIGH_RISK_TP_RULES + (HIGH_RISK_IOS_TP_RULES if include_ios else ()),
        **(thresholds or {}),
    }
    return report, check_thresholds(report, effective_thresholds)


def run_ios_synthetic_harness(
    *,
    ios_labels_dir: Path | None = None,
    ios_cases_dir: Path | None = None,
    thresholds: dict[str, Any] | None = None,
    known_rules: set[str] | None = None,
    cfg: C.Config | dict[str, Any] | None = None,
) -> tuple[dict[str, Any], tuple[bool, list[str]]]:
    """Evaluate labelled synthetic iOS precision cases across all ``IOS-*`` static rules."""
    expectations = load_expectations(ios_labels_dir or IOS_SYNTHETIC_LABELS_DIR)
    findings_by_app = load_ios_synthetic_findings(ios_cases_dir, cfg=cfg)
    eff_known = set(known_rules) if known_rules is not None else active_ios_rule_ids()
    report = evaluate_corpus(expectations, findings_by_app, known_rules=eff_known)
    effective_thresholds: dict[str, Any] = {
        "required_tp_rules": HIGH_RISK_IOS_TP_RULES,
        "required_tn_rules": HIGH_RISK_IOS_TP_RULES,
        **(thresholds or {}),
    }
    return report, check_thresholds(report, effective_thresholds)


def check_or_write_baseline(
    report: dict[str, Any],
    threshold_result: tuple[bool, list[str]],
    *,
    baseline_path: Path | None = None,
    write: bool = False,
) -> tuple[bool, str]:
    """Write or verify the deterministic markdown baseline report."""
    target = Path(baseline_path) if baseline_path is not None else BASELINE_REPORT_PATH
    rendered = format_markdown_report(report, threshold_result).rstrip() + "\n"
    if write:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered, encoding="utf-8")
        return True, f"Wrote precision baseline report to {target}"
    if not target.exists():
        return False, f"Precision baseline report missing: {target} (re-run with --write-baseline)"
    existing = target.read_text(encoding="utf-8")
    if existing != rendered:
        return False, f"Precision baseline report drifted from {target} (re-run with --write-baseline)"
    return True, f"Precision baseline report matches {target}"


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for running the fixture precision/recall harness."""
    parser = argparse.ArgumentParser(
        description="Evaluate precision and recall against labelled fixture expectations."
    )
    parser.add_argument("--labels-dir", help="Directory of expectation JSON files")
    parser.add_argument("--inputs-dir", help="Directory of fixture static.json inputs")
    parser.add_argument(
        "--apks",
        nargs="*",
        help="Optional APK paths or work dirs to evaluate instead of golden inputs",
    )
    parser.add_argument(
        "--full-decompile",
        action="store_true",
        help="Force fresh static analysis when evaluating --apks",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument("--min-precision", type=float, default=DEFAULT_THRESHOLDS["min_precision"])
    parser.add_argument("--min-recall", type=float, default=DEFAULT_THRESHOLDS["min_recall"])
    parser.add_argument("--max-fp", type=int, default=DEFAULT_THRESHOLDS["max_fp"])
    parser.add_argument("--max-fn", type=int, default=DEFAULT_THRESHOLDS["max_fn"])
    parser.add_argument(
        "--max-mismatches",
        type=int,
        default=DEFAULT_THRESHOLDS["max_mismatches"],
    )
    parser.add_argument(
        "--max-unlabelled",
        type=int,
        default=DEFAULT_THRESHOLDS["max_unlabelled"],
    )
    parser.add_argument(
        "--min-rule-coverage",
        type=float,
        default=DEFAULT_THRESHOLDS["min_rule_coverage"],
    )
    parser.add_argument(
        "--min-positive-rule-coverage",
        type=float,
        default=DEFAULT_THRESHOLDS["min_positive_rule_coverage"],
    )
    parser.add_argument(
        "--write-baseline",
        action="store_true",
        help="Write rendered baseline report to tests/precision/BASELINE.md",
    )
    parser.add_argument(
        "--check-baseline",
        action="store_true",
        help="Verify committed baseline report matches current harness output",
    )
    parser.add_argument(
        "--baseline-path",
        help="Optional override path for --write-baseline / --check-baseline",
    )
    parser.add_argument(
        "--include-synthetic",
        action="store_true",
        help="Evaluate synthetic precision cases alongside golden fixtures",
    )
    parser.add_argument(
        "--synthetic-only",
        action="store_true",
        help="Evaluate only the synthetic precision corpus instead of golden fixtures",
    )
    parser.add_argument(
        "--synthetic-labels-dir",
        help="Override directory of synthetic expectation JSON files",
    )
    parser.add_argument(
        "--synthetic-cases-dir",
        help="Override directory of synthetic case source trees",
    )
    parser.add_argument(
        "--ios-only",
        action="store_true",
        help="Evaluate only the synthetic iOS precision corpus across IOS-* static rules",
    )
    parser.add_argument(
        "--include-ios",
        action="store_true",
        help="Include synthetic iOS precision cases alongside synthetic/golden Android evaluation",
    )
    parser.add_argument(
        "--ios-labels-dir",
        help="Override directory of iOS synthetic expectation JSON files",
    )
    parser.add_argument(
        "--ios-cases-dir",
        help="Override directory of iOS synthetic case source trees",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero when precision/recall/FP/FN thresholds fail (default: advisory)",
    )
    parser.add_argument(
        "--occurrence",
        action="store_true",
        help="Also evaluate the occurrence-level quality corpus (tests/quality/occurrence)",
    )
    parser.add_argument(
        "--occurrence-only",
        action="store_true",
        help="Evaluate only the occurrence-level quality corpus instead of fixture corpora",
    )
    parser.add_argument(
        "--occurrence-labels-dir",
        help="Override directory tree of occurrence label JSON files",
    )
    parser.add_argument(
        "--occurrence-cases-dir",
        help="Override occurrence corpus root (contains cases/ and labels/ layouts)",
    )
    parser.add_argument(
        "--occurrence-strict",
        action="store_true",
        help="Exit non-zero when the occurrence corpus-integrity gate fails",
    )
    parser.add_argument(
        "--occ-include-holdout",
        action="store_true",
        help="Also evaluate the reserved holdout cases (reported separately, never gated)",
    )
    parser.add_argument(
        "--occ-min-support",
        type=int,
        default=None,
        help="Minimum labelled support for occurrence rates (default: harness floor)",
    )
    args = parser.parse_args(argv)

    if args.include_synthetic and args.synthetic_only:
        print("ERROR: --include-synthetic and --synthetic-only cannot be combined", file=sys.stderr)
        return 2
    if args.occurrence and args.occurrence_only:
        print("ERROR: --occurrence and --occurrence-only cannot be combined", file=sys.stderr)
        return 2
    if args.occurrence_only and (
        args.include_synthetic or args.synthetic_only or args.ios_only or args.include_ios
    ):
        print(
            "ERROR: --occurrence-only cannot be combined with fixture/synthetic/iOS corpus modes",
            file=sys.stderr,
        )
        return 2
    if args.occurrence_only and (args.labels_dir or args.inputs_dir):
        print(
            "ERROR: --labels-dir/--inputs-dir configure the fixture corpus; --occurrence-only "
            "evaluates only the occurrence corpus (use --occurrence-labels-dir/--occurrence-cases-dir)",
            file=sys.stderr,
        )
        return 2
    if (args.occurrence or args.occurrence_only) and args.apks:
        print("ERROR: occurrence modes cannot be combined with --apks", file=sys.stderr)
        return 2
    if (args.occurrence or args.occurrence_only) and (args.check_baseline or args.write_baseline):
        print(
            "ERROR: --check-baseline/--write-baseline apply only to the fixture/rule baseline",
            file=sys.stderr,
        )
        return 2
    if (args.occurrence_strict or args.occ_include_holdout) and not (
        args.occurrence or args.occurrence_only
    ):
        print(
            "ERROR: --occurrence-strict/--occ-include-holdout require --occurrence or --occurrence-only",
            file=sys.stderr,
        )
        return 2
    if args.ios_only and (args.include_synthetic or args.synthetic_only or args.include_ios):
        print("ERROR: --ios-only cannot be combined with --include-synthetic, --synthetic-only, or --include-ios", file=sys.stderr)
        return 2
    if (args.include_synthetic or args.synthetic_only or args.ios_only or args.include_ios) and args.apks:
        print("ERROR: synthetic/iOS modes cannot be combined with --apks", file=sys.stderr)
        return 2
    if (args.include_synthetic or args.synthetic_only or args.ios_only or args.include_ios) and (args.check_baseline or args.write_baseline):
        print(
            "ERROR: --check-baseline/--write-baseline apply only to the 4-fixture baseline",
            file=sys.stderr,
        )
        return 2
    if args.include_ios and not (args.include_synthetic or args.synthetic_only):
        print(
            "ERROR: --include-ios requires --include-synthetic or --synthetic-only (or use --ios-only)",
            file=sys.stderr,
        )
        return 2

    C.load_config()
    thresholds: dict[str, Any] = {
        "min_precision": args.min_precision,
        "min_recall": args.min_recall,
        "max_fp": args.max_fp,
        "max_fn": args.max_fn,
        "max_mismatches": args.max_mismatches,
        "max_unlabelled": args.max_unlabelled,
        "min_rule_coverage": args.min_rule_coverage,
        "min_positive_rule_coverage": args.min_positive_rule_coverage,
    }
    occurrence_report: dict[str, Any] | None = None
    occurrence_gate_result: tuple[bool, list[str]] | None = None
    report: dict[str, Any] | None = None
    threshold_result: tuple[bool, list[str]] | None = None
    try:
        if args.occurrence_only:
            from . import quality_metrics as QM

            occurrence_report, occurrence_gate_result = QM.build_occurrence_report(
                labels_dir=Path(args.occurrence_labels_dir) if args.occurrence_labels_dir else None,
                cases_dir=Path(args.occurrence_cases_dir) if args.occurrence_cases_dir else None,
                min_support=(
                    args.occ_min_support
                    if args.occ_min_support is not None
                    else QM.DEFAULT_MIN_SUPPORT
                ),
                include_holdout=bool(args.occ_include_holdout),
            )
        else:
            if args.ios_only:
                report, threshold_result = run_ios_synthetic_harness(
                    ios_labels_dir=Path(args.ios_labels_dir) if args.ios_labels_dir else None,
                    ios_cases_dir=Path(args.ios_cases_dir) if args.ios_cases_dir else None,
                    thresholds=thresholds,
                )
            elif args.include_synthetic or args.synthetic_only:
                report, threshold_result = run_synthetic_harness(
                    synthetic_labels_dir=Path(args.synthetic_labels_dir) if args.synthetic_labels_dir else None,
                    synthetic_cases_dir=Path(args.synthetic_cases_dir) if args.synthetic_cases_dir else None,
                    include_golden=bool(args.include_synthetic),
                    include_ios=bool(args.include_ios),
                    ios_labels_dir=Path(args.ios_labels_dir) if args.ios_labels_dir else None,
                    ios_cases_dir=Path(args.ios_cases_dir) if args.ios_cases_dir else None,
                    labels_dir=Path(args.labels_dir) if args.labels_dir else None,
                    inputs_dir=Path(args.inputs_dir) if args.inputs_dir else None,
                    thresholds=thresholds,
                )
            else:
                report, threshold_result = run_harness(
                    labels_dir=Path(args.labels_dir) if args.labels_dir else None,
                    inputs_dir=Path(args.inputs_dir) if args.inputs_dir else None,
                    apks=[Path(p) for p in args.apks] if args.apks else None,
                    skip_decompile=not args.full_decompile,
                    thresholds=thresholds,
                )
            if args.occurrence:
                from . import quality_metrics as QM

                occurrence_report, occurrence_gate_result = QM.build_occurrence_report(
                    labels_dir=Path(args.occurrence_labels_dir) if args.occurrence_labels_dir else None,
                    cases_dir=Path(args.occurrence_cases_dir) if args.occurrence_cases_dir else None,
                    min_support=(
                        args.occ_min_support
                        if args.occ_min_support is not None
                        else QM.DEFAULT_MIN_SUPPORT
                    ),
                    include_holdout=bool(args.occ_include_holdout),
                )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    baseline_path = Path(args.baseline_path) if args.baseline_path else None
    if args.write_baseline and report is not None:
        _ok, msg = check_or_write_baseline(
            report, threshold_result, baseline_path=baseline_path, write=True
        )
        print(msg, file=sys.stderr)

    occurrence_passed = True
    if occurrence_report is not None:
        if occurrence_gate_result is None:
            raise RuntimeError("occurrence_gate_result missing when occurrence_report is present")
        occurrence_passed = occurrence_gate_result[0]
        occurrence_report = dict(occurrence_report)
        occurrence_report["gate"] = {
            "passed": occurrence_passed,
            "failures": list(occurrence_gate_result[1]),
        }

    if args.format == "json":
        payload: dict[str, Any] = {}
        if report is not None:
            payload.update(json.loads(format_json_report(report, threshold_result)))
        if occurrence_report is not None:
            payload["occurrence"] = occurrence_report
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        sections: list[str] = []
        if report is not None:
            sections.append(format_markdown_report(report, threshold_result))
        if occurrence_report is not None:
            from . import quality_metrics as QM

            section = QM.format_occurrence_markdown(occurrence_report)
            status = "PASS" if occurrence_passed else "FAIL"
            section += f"\n\n- **Occurrence Gate Status:** {status}"
            for failure in occurrence_gate_result[1] if occurrence_gate_result else []:
                section += f"\n  - {C.redact(failure)}"
            sections.append(section)
        print("\n\n".join(sections))

    passed = bool(threshold_result[0]) if report is not None and threshold_result else True
    if args.check_baseline and report is not None:
        base_ok, base_msg = check_or_write_baseline(
            report, threshold_result, baseline_path=baseline_path, write=False
        )
        if not base_ok:
            print(f"ERROR: {base_msg}", file=sys.stderr)
            return 1
    if args.strict and not passed:
        return 1
    if args.occurrence_strict and not occurrence_passed:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
