"""Self-tests and baseline fixture checks for audit/lib/precision_harness.py."""
from __future__ import annotations

import copy
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT / "audit") not in sys.path:
    sys.path.insert(0, str(ROOT / "audit"))

from lib import precision as P
from lib import precision_harness as PH
from lib import rules_code as RC
from lib import rules_manifest as RM


class TestPrecisionHarness(unittest.TestCase):
    """Unit and baseline integration tests for the precision/recall harness."""

    def test_validate_expectation_normalizes_and_rejects_invalid(self):
        valid = PH.validate_expectation({
            "package": "com.example.app",
            "rules": {
                "CRYPTO-ECB": {
                    "expected": "fire",
                    "severity": "HIGH",
                    "confidence": ["Likely", "confirmed"],
                    "reason": "ECB cipher call",
                },
                "NET-TRUST-ALL": {
                    "expected": "silent",
                    "reason": "Clean pinning present",
                },
            },
        })
        self.assertEqual(valid["rules"]["CRYPTO-ECB"]["severity"], ["high"])
        self.assertEqual(valid["rules"]["CRYPTO-ECB"]["confidence"], ["likely", "confirmed"])

        invalid_cases = [
            (["not a dict"], "JSON object"),
            ({"rules": {"R1": {"expected": "fire"}}}, "'package'"),
            ({"package": "com.x", "rules": {}}, "non-empty JSON object"),
            ({"package": "com.x", "rules": {"R1": {"expected": "maybe"}}}, "invalid expected"),
            (
                {"package": "com.x", "rules": {"R1": {"expected": "silent", "severity": "high"}}},
                "must not declare",
            ),
            (
                {"package": "com.x", "rules": {"R1": {"expected": "fire", "confidence": "info"}}},
                "invalid confidence",
            ),
            (
                {"package": "com.x", "rules": {"R1": {"expected": "fire", "reason": "   "}}},
                "non-empty string",
            ),
        ]
        for payload, pattern in invalid_cases:
            with self.subTest(pattern=pattern):
                with self.assertRaisesRegex(ValueError, pattern):
                    PH.validate_expectation(payload)

    def test_load_expectations_rejects_missing_and_duplicate_packages(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            with self.assertRaisesRegex(ValueError, "not found"):
                PH.load_expectations(base / "missing")

            empty = base / "empty"
            empty.mkdir()
            with self.assertRaisesRegex(ValueError, "No expectation JSON"):
                PH.load_expectations(empty)

            dup = base / "dup"
            dup.mkdir()
            doc = json.dumps({"package": "com.dup", "rules": {"R1": {"expected": "fire"}}})
            (dup / "a.json").write_text(doc, encoding="utf-8")
            (dup / "b.json").write_text(doc, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate expectation package"):
                PH.load_expectations(dup)

    def test_threshold_arithmetic_precision_recall_f1(self):
        expectations = {
            "com.app": PH.validate_expectation({
                "package": "com.app",
                "rules": {
                    "R_TP_1": {"expected": "fire"},
                    "R_TP_2": {"expected": "fire"},
                    "R_TP_3": {"expected": "fire"},
                    "R_FN": {"expected": "fire"},
                    "R_FP": {"expected": "silent"},
                    "R_TN_1": {"expected": "silent"},
                    "R_TN_2": {"expected": "silent"},
                },
            })
        }
        findings = {
            "com.app": [
                {"rule_id": "R_TP_1", "severity": "high", "confidence": "likely"},
                {"rule_id": "R_TP_2", "severity": "high", "confidence": "likely"},
                {"rule_id": "R_TP_3", "severity": "high", "confidence": "likely"},
                {"rule_id": "R_FP", "severity": "medium", "confidence": "potential"},
                {"rule_id": "R_UNLABELLED", "severity": "low", "confidence": "potential"},
            ]
        }
        report = PH.evaluate_corpus(expectations, findings)
        ov = report["overall"]
        self.assertEqual((ov["tp"], ov["fp"], ov["tn"], ov["fn"]), (3, 1, 2, 1))
        self.assertAlmostEqual(ov["precision"], 0.75)
        self.assertAlmostEqual(ov["recall"], 0.75)
        self.assertAlmostEqual(ov["f1"], 0.75)
        self.assertEqual(ov["unlabelled_findings"], 1)

        passed, failures = PH.check_thresholds(report)
        self.assertFalse(passed)
        self.assertTrue(any("Precision" in f for f in failures))
        self.assertTrue(any("Recall" in f for f in failures))
        self.assertTrue(any("False positives" in f for f in failures))
        self.assertTrue(any("False negatives" in f for f in failures))

        # Edge case: zero positives fired and zero expected fire -> precision/recall None
        silent_only = {
            "com.silent": PH.validate_expectation({
                "package": "com.silent",
                "rules": {"R1": {"expected": "silent"}},
            })
        }
        silent_rep = PH.evaluate_corpus(silent_only, {"com.silent": []})
        self.assertIsNone(silent_rep["overall"]["precision"])
        self.assertIsNone(silent_rep["overall"]["recall"])
        self.assertIsNone(silent_rep["overall"]["f1"])
        self.assertTrue(PH.check_thresholds(silent_rep)[0])

    def test_metadata_mismatch_detection(self):
        exp = {
            "com.app": PH.validate_expectation({
                "package": "com.app",
                "rules": {
                    "CRYPTO-ECB": {
                        "expected": "fire",
                        "severity": "high",
                        "confidence": "likely",
                    }
                },
            })
        }
        rep = PH.evaluate_corpus(
            exp,
            {"com.app": [{"rule_id": "CRYPTO-ECB", "severity": "low", "confidence": "potential"}]},
        )
        self.assertEqual(rep["overall"]["mismatches"], 2)
        passed, failures = PH.check_thresholds(rep)
        self.assertFalse(passed)
        self.assertTrue(any("mismatches" in f for f in failures))

    def test_four_fixtures_produce_deterministic_baseline_report(self):
        rep1, thresh1 = PH.run_harness()
        rep2, thresh2 = PH.run_harness()
        self.assertTrue(thresh1[0], thresh1[1])
        self.assertEqual(rep1["overall"]["fixtures"], 4)
        self.assertEqual(rep1["overall"]["fp"], 0)
        self.assertEqual(rep1["overall"]["fn"], 0)
        self.assertEqual(rep1["overall"]["mismatches"], 0)
        self.assertEqual(rep1["overall"]["unlabelled_findings"], 0)
        self.assertEqual(rep1["overall"]["precision"], 1.0)
        self.assertEqual(rep1["overall"]["recall"], 1.0)

        md1 = PH.format_markdown_report(rep1, thresh1)
        md2 = PH.format_markdown_report(rep2, thresh2)
        self.assertEqual(md1, md2)
        self.assertIn("Fixture Precision & Recall Harness Report", md1)
        self.assertIn("Per-Rule FP/FN Breakdown", md1)
        self.assertIn("Threshold Status:** PASS", md1)

        js1 = PH.format_json_report(rep1, thresh1)
        js2 = PH.format_json_report(rep2, thresh2)
        self.assertEqual(js1, js2)

    def test_broken_rule_fails_strict_threshold_and_warns_in_advisory(self):
        expectations = PH.load_expectations()
        findings = copy.deepcopy(PH.load_findings_from_inputs())
        # Simulate a broken rule: CRYPTO-ECB stops firing on vuln and false-positives on clean
        findings["com.secaudit.fixture"] = [
            f for f in findings["com.secaudit.fixture"] if f.get("rule_id") != "CRYPTO-ECB"
        ]
        findings["com.secaudit.fixture.clean"].append(
            {"rule_id": "CRYPTO-ECB", "severity": "high", "confidence": "likely"}
        )

        with mock.patch.object(PH, "load_expectations", return_value=expectations):
            with mock.patch.object(PH, "load_findings_from_inputs", return_value=findings):
                out_adv = io.StringIO()
                with mock.patch("sys.stdout", out_adv):
                    rc_adv = PH.main([])
                self.assertEqual(rc_adv, 0)
                self.assertIn("Threshold Status:** WARN", out_adv.getvalue())

                out_strict = io.StringIO()
                with mock.patch("sys.stdout", out_strict):
                    rc_strict = PH.main(["--strict"])
                self.assertEqual(rc_strict, 1)
                self.assertIn("False positives 1", out_strict.getvalue())
                self.assertIn("False negatives 1", out_strict.getvalue())

    def test_cli_subprocess_runs_on_labelled_fixtures(self):
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "precision_harness.py"),
                "--strict",
                "--format",
                "json",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["overall"]["fixtures"], 4)
        self.assertEqual(payload["overall"]["precision"], 1.0)
        self.assertEqual(payload["overall"]["recall"], 1.0)
        self.assertTrue(payload["thresholds"]["passed"])

    def test_expectation_rule_ids_exist_in_active_rules_and_max_mismatches_cli(self):
        known_ids = (
            {r["id"] for r in RC.RULES}
            | {r["id"] for r in RC.NATIVE_RULES}
            | {r["id"] for r in RC.SMALI_RULES}
            | set(RM.MANIFEST_RULES.keys())
        )
        expectations = PH.load_expectations()
        for pkg, exp in expectations.items():
            unknown = sorted(rid for rid in exp["rules"] if rid not in known_ids)
            self.assertEqual(unknown, [], f"{pkg} references unknown rule(s): {unknown}")

        # Verify --max-mismatches CLI flag relaxes mismatch threshold when requested
        findings = copy.deepcopy(PH.load_findings_from_inputs())
        for f in findings["com.secaudit.fixture"]:
            if f.get("rule_id") == "CRYPTO-ECB":
                f["severity"] = "low"
        with mock.patch.object(PH, "load_findings_from_inputs", return_value=findings):
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                rc_fail = PH.main(["--strict", "--max-mismatches", "0"])
                rc_pass = PH.main(["--strict", "--max-mismatches", "1"])
            self.assertEqual(rc_fail, 1)
            self.assertEqual(rc_pass, 0)

    def test_run_harness_apks_workdir_and_rejects_corrupt_static_json(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            labels = root / "labels"
            labels.mkdir()
            (labels / "com.work.json").write_text(
                json.dumps({
                    "package": "com.work",
                    "rules": {"CRYPTO-ECB": {"expected": "fire", "severity": "high"}},
                }),
                encoding="utf-8",
            )
            work = root / "work" / "com.work"
            work.mkdir(parents=True)
            (work / "static.json").write_text(
                json.dumps({
                    "package": "com.work",
                    "findings": [{"rule_id": "CRYPTO-ECB", "severity": "high", "confidence": "likely"}],
                }),
                encoding="utf-8",
            )
            report, (passed, failures) = PH.run_harness(labels_dir=labels, apks=[work])
            self.assertTrue(passed, failures)
            self.assertEqual(report["overall"]["tp"], 1)

            bad_inputs = root / "bad_inputs" / "com.work"
            bad_inputs.mkdir(parents=True)
            (bad_inputs / "static.json").write_text('{"package": "com.work"}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid static.json"):
                PH.load_findings_from_inputs(root / "bad_inputs")

    def test_active_rule_coverage_and_published_baseline_match(self):
        report, thresh = PH.run_harness(thresholds={"min_rule_coverage": 1.0})
        self.assertTrue(thresh[0], thresh[1])
        ov = report["overall"]
        self.assertEqual(ov["active_rules_total"], len(PH.active_rule_ids()))
        self.assertEqual(ov["asserted_rules"], ov["active_rules_total"])
        self.assertEqual(ov["unasserted_rules"], 0)
        self.assertEqual(ov["rule_coverage"], 1.0)
        self.assertEqual(report["unasserted_rule_ids"], [])
        self.assertGreaterEqual(ov["rules_with_positive_coverage"], 50)
        self.assertEqual(ov["negative_only_rules"], ov["asserted_rules"] - ov["rules_with_positive_coverage"])
        self.assertAlmostEqual(
            ov["positive_rule_coverage"],
            round(ov["rules_with_positive_coverage"] / ov["active_rules_total"], 4),
        )

        ok, msg = PH.check_or_write_baseline(report, thresh, write=False)
        self.assertTrue(ok, msg)

        baseline_md = PH.BASELINE_REPORT_PATH.read_text(encoding="utf-8")
        self.assertIn("**Positively Asserted Rules:** 50/164 (30.5%)", baseline_md)
        self.assertIn("**Negative-Only Rules:** 114", baseline_md)
        self.assertIn("`n/a` in per-rule metrics denotes negative-only coverage", baseline_md)

        with tempfile.TemporaryDirectory() as td:
            tmp_base = Path(td) / "BASELINE.md"
            ok_w, _ = PH.check_or_write_baseline(report, thresh, baseline_path=tmp_base, write=True)
            self.assertTrue(ok_w)
            self.assertEqual(
                PH.main(["--strict", "--min-rule-coverage", "1.0", "--check-baseline", "--baseline-path", str(tmp_base)]),
                0,
            )
            tmp_base.write_text("# stale\n", encoding="utf-8")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc_drift = PH.main(["--check-baseline", "--baseline-path", str(tmp_base)])
            self.assertEqual(rc_drift, 1)
            self.assertIn("drifted", err.getvalue())

    def test_broken_rule_threshold_names_offending_rules_and_min_rule_coverage(self):
        expectations = PH.load_expectations()
        findings = copy.deepcopy(PH.load_findings_from_inputs())
        findings["com.secaudit.fixture"] = [
            f for f in findings["com.secaudit.fixture"] if f.get("rule_id") != "CRYPTO-ECB"
        ]
        findings["com.secaudit.fixture.clean"].append(
            {"rule_id": "CRYPTO-ECB", "severity": "high", "confidence": "likely"}
        )
        rep = PH.evaluate_corpus(expectations, findings)
        passed, failures = PH.check_thresholds(rep)
        self.assertFalse(passed)
        self.assertTrue(any("CRYPTO-ECB" in f and "False positives" in f for f in failures))
        self.assertTrue(any("CRYPTO-ECB" in f and "False negatives" in f for f in failures))

        # Rule coverage threshold rejects partial expectations when enforced
        partial = {"com.secaudit.fixture": copy.deepcopy(expectations["com.secaudit.fixture"])}
        partial["com.secaudit.fixture"]["rules"] = {"CRYPTO-ECB": {"expected": "fire"}}
        partial_rep = PH.evaluate_corpus(
            partial,
            {"com.secaudit.fixture": findings["com.secaudit.fixture"]},
        )
        cov_ok, cov_failures = PH.check_thresholds(partial_rep, {"min_rule_coverage": 1.0})
        self.assertFalse(cov_ok)
        self.assertTrue(any("Active rule assertion coverage" in f for f in cov_failures))

    def test_precision_module_harness_integration_and_ci_advisory_step(self):
        h_rep, h_thresh = P.evaluate_labelled_fixtures(thresholds={"min_rule_coverage": 1.0})
        self.assertTrue(h_thresh[0], h_thresh[1])
        vol = P.summarise_findings(PH.load_findings_from_inputs())
        combined = P.format_combined_report(vol, h_rep, h_thresh)
        self.assertIn("Static Analysis Precision & Distribution Summary", combined)
        self.assertIn("Fixture Precision & Recall Harness Report", combined)

        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = P.main(["--harness"])
        self.assertEqual(rc, 0)
        self.assertIn("Per-Rule FP/FN Breakdown", out.getvalue())

        ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertNotIn("continue-on-error: true", ci_text)
        self.assertIn("scripts/precision_harness.py --strict --min-rule-coverage 1.0 --check-baseline", ci_text)
        self.assertIn("scripts/precision_harness.py --include-synthetic --strict", ci_text)

    def test_unlabelled_findings_threshold_and_empty_rule_set_coverage(self):
        expectations = {
            "com.app": PH.validate_expectation({
                "package": "com.app",
                "rules": {"CRYPTO-ECB": {"expected": "fire"}},
            })
        }
        findings = {
            "com.app": [
                {"rule_id": "CRYPTO-ECB", "severity": "high", "confidence": "likely"},
                {"rule_id": "UNLABELLED-SURPRISE", "severity": "medium", "confidence": "likely"},
            ]
        }
        rep = PH.evaluate_corpus(expectations, findings, known_rules={"CRYPTO-ECB"})
        passed_strict, failures = PH.check_thresholds(rep)
        self.assertFalse(passed_strict)
        self.assertTrue(any("UNLABELLED-SURPRISE" in f and "Unlabelled" in f for f in failures))
        self.assertTrue(PH.check_thresholds(rep, {"max_unlabelled": 1})[0])

        # Empty known-rule universe satisfies min_rule_coverage=1.0 vacuously.
        empty_rep = PH.evaluate_corpus(
            expectations,
            {"com.app": [{"rule_id": "CRYPTO-ECB"}]},
            known_rules=set(),
        )
        self.assertEqual(empty_rep["overall"]["rule_coverage"], 1.0)
        self.assertTrue(PH.check_thresholds(empty_rep, {"min_rule_coverage": 1.0})[0])

    def test_precision_evaluate_labelled_fixtures_forwards_known_rules(self):
        rep, thresh = P.evaluate_labelled_fixtures(
            known_rules={"CRYPTO-ECB", "NET-CLEARTEXT"},
            thresholds={"min_rule_coverage": 1.0},
        )
        self.assertTrue(thresh[0], thresh[1])
        self.assertEqual(rep["overall"]["active_rules_total"], 2)
        self.assertEqual(rep["overall"]["rule_coverage"], 1.0)

    def test_synthetic_precision_corpus_verifies_high_risk_tp_and_tn_recall(self):
        report, (passed, failures) = PH.run_synthetic_harness()
        self.assertTrue(passed, failures)
        overall = report["overall"]
        self.assertEqual(overall["fixtures"], 9)
        self.assertEqual(overall["fp"], 0)
        self.assertEqual(overall["fn"], 0)
        self.assertEqual(overall["mismatches"], 0)
        self.assertEqual(overall["unlabelled_findings"], 0)
        self.assertEqual(overall["precision"], 1.0)
        self.assertEqual(overall["recall"], 1.0)
        self.assertEqual(overall["rules_with_positive_coverage"], 155)
        self.assertEqual(overall["negative_only_rules"], 21)
        self.assertEqual(overall["positive_rule_coverage"], 0.8289)

        by_rule = report["by_rule"]
        for rid in PH.HIGH_RISK_TP_RULES:
            self.assertIn(rid, by_rule, f"High-risk rule {rid} missing from synthetic evaluation")
            metrics = by_rule[rid]
            self.assertGreaterEqual(metrics["tp"], 1, f"{rid} must have verified TP >= 1")
            self.assertGreaterEqual(metrics["tn"], 1, f"{rid} must have verified TN >= 1")
            self.assertEqual(metrics["fp"], 0, f"{rid} recorded false positives")
            self.assertEqual(metrics["fn"], 0, f"{rid} recorded false negatives")
            self.assertEqual(metrics["precision"], 1.0)
            self.assertEqual(metrics["recall"], 1.0)
        for rid in PH.active_xplat_rule_ids():
            self.assertIn(rid, by_rule, f"Cross-platform rule {rid} missing from synthetic evaluation")
            self.assertGreaterEqual(by_rule[rid]["tp"], 1, f"{rid} must have verified TP >= 1")

        # Verify synthetic secret patterns trigger redaction and never appear raw in static findings.
        vuln_dump = json.dumps(PH.load_synthetic_findings()["com.secaudit.synthetic.vuln"])
        for sample_token in (
            "AKIAIOSFODNN7EXAMPLE",
            "T000SYNTH01",
            "SynthTestSigValue000000",
            "sk_live_000000000000000000000000Synth",
            "AIzaSyD00000000000000000000000000Synth1",
            "MIIEpAIBAAKCAQEA000SYNTHETICTESTKEYDATA000",
        ):
            self.assertNotIn(sample_token, vuln_dump)

    def test_combined_synthetic_cli_and_required_outcome_thresholds(self):
        out_syn = io.StringIO()
        with mock.patch("sys.stdout", out_syn):
            rc_syn = PH.main(["--strict", "--synthetic-only", "--format", "json"])
        self.assertEqual(rc_syn, 0)
        payload_syn = json.loads(out_syn.getvalue())
        self.assertTrue(payload_syn["thresholds"]["passed"])
        self.assertEqual(payload_syn["overall"]["fixtures"], 9)

        out_all = io.StringIO()
        with mock.patch("sys.stdout", out_all):
            rc_all = PH.main([
                "--strict",
                "--include-synthetic",
                "--min-rule-coverage", "1.0",
                "--min-positive-rule-coverage", "1.0",
                "--format", "json",
            ])
        self.assertEqual(rc_all, 0)
        payload_all = json.loads(out_all.getvalue())
        self.assertTrue(payload_all["thresholds"]["passed"])
        self.assertEqual(payload_all["overall"]["fixtures"], 13)
        self.assertEqual(payload_all["overall"]["fp"], 0)
        self.assertEqual(payload_all["overall"]["fn"], 0)
        self.assertEqual(payload_all["overall"]["mismatches"], 0)
        self.assertEqual(payload_all["overall"]["unlabelled_findings"], 0)
        self.assertEqual(payload_all["overall"]["rule_coverage"], 1.0)
        self.assertEqual(payload_all["overall"]["rules_with_positive_coverage"], 187)
        self.assertEqual(payload_all["overall"]["negative_only_rules"], 0)
        self.assertEqual(payload_all["overall"]["positive_rule_coverage"], 1.0)

        # Required TP/TN rule thresholds catch zero-TP or zero-TN rules explicitly.
        base_rep, _ = PH.run_harness()
        tp_ok, tp_failures = PH.check_thresholds(base_rep, {"required_tp_rules": ["CRYPTO-INSECURE-PRNG"]})
        self.assertFalse(tp_ok)
        self.assertTrue(any("Required true-positive rules missing" in f and "CRYPTO-INSECURE-PRNG" in f for f in tp_failures))

        tn_ok, tn_failures = PH.check_thresholds(base_rep, {"required_tn_rules": ["CRYPTO-NOIV"]})
        self.assertFalse(tn_ok)
        self.assertTrue(any("Required negative-control rules missing" in f and "CRYPTO-NOIV" in f for f in tn_failures))

        # Conflicting CLI flags are rejected before running evaluation.
        for bad_args in (
            ["--include-synthetic", "--synthetic-only"],
            ["--synthetic-only", "--check-baseline"],
            ["--include-synthetic", "--apks", "apks/sec-fixture.apk"],
            ["--ios-only", "--include-synthetic"],
            ["--ios-only", "--check-baseline"],
            ["--include-ios"],
        ):
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc_bad = PH.main(bad_args)
            self.assertEqual(rc_bad, 2)
            self.assertIn("ERROR:", err.getvalue())

    def test_ios_precision_harness_covers_all_active_ios_rules_and_merged_corpus(self):
        out_ios = io.StringIO()
        with mock.patch("sys.stdout", out_ios):
            rc_ios = PH.main([
                "--strict",
                "--ios-only",
                "--min-precision", "1.0",
                "--min-recall", "1.0",
                "--max-fp", "0",
                "--max-fn", "0",
                "--max-mismatches", "0",
                "--max-unlabelled", "0",
                "--min-rule-coverage", "1.0",
                "--format", "json",
            ])
        self.assertEqual(rc_ios, 0)
        payload_ios = json.loads(out_ios.getvalue())
        self.assertTrue(payload_ios["thresholds"]["passed"])
        ov_ios = payload_ios["overall"]
        self.assertEqual(ov_ios["fixtures"], 5)
        self.assertEqual(ov_ios["precision"], 1.0)
        self.assertEqual(ov_ios["recall"], 1.0)
        self.assertEqual(ov_ios["active_rules_total"], len(PH.active_ios_rule_ids()))
        self.assertEqual(ov_ios["rules_with_positive_coverage"], 44)
        self.assertEqual(ov_ios["negative_only_rules"], 0)
        # Positive AND hard-negative parity with the Android corpus: every
        # active IOS-* rule must hold at least one labelled fire and one
        # labelled silent assertion across the iOS fixtures.
        for rid, rm in payload_ios["by_rule"].items():
            self.assertGreaterEqual(rm["tp"], 1, f"{rid} lacks positive coverage")
            self.assertGreaterEqual(rm["tn"], 1, f"{rid} lacks hard-negative coverage")
            self.assertEqual(rm["fp"], 0, f"{rid} recorded false positives")
            self.assertEqual(rm["fn"], 0, f"{rid} recorded false negatives")

        out_merged = io.StringIO()
        with mock.patch("sys.stdout", out_merged):
            rc_merged = PH.main([
                "--strict",
                "--include-synthetic",
                "--include-ios",
                "--min-rule-coverage", "1.0",
                "--format", "json",
            ])
        self.assertEqual(rc_merged, 0)
        payload_merged = json.loads(out_merged.getvalue())
        self.assertTrue(payload_merged["thresholds"]["passed"])
        ov_merged = payload_merged["overall"]
        self.assertEqual(ov_merged["fixtures"], 18)
        self.assertEqual(ov_merged["active_rules_total"], 231)
        self.assertEqual(ov_merged["rules_with_positive_coverage"], 231)
        self.assertEqual(ov_merged["negative_only_rules"], 0)
        self.assertEqual(ov_merged["positive_rule_coverage"], 1.0)
        self.assertEqual(ov_merged["unlabelled_findings"], 0)

    def test_surface_recall_obfuscated_parity_and_cross_engine_merge(self):
        from lib import correlate as CORR

        # Verify evaluate_corpus populates by_surface and obfuscated_parity metrics
        report, _ = PH.run_synthetic_harness()
        self.assertIn("by_surface", report)
        self.assertIn("code", report["by_surface"])
        self.assertIn("manifest", report["by_surface"])

        base_exp = {"package": "com.secaudit.fixture", "rules": {"NET-CLEARTEXT": {"expected": "fire"}, "CRYPTO-ECB": {"expected": "fire"}}}
        obf_exp = {"package": "com.secaudit.fixture.obfuscated", "rules": {"NET-CLEARTEXT": {"expected": "fire"}, "CRYPTO-ECB": {"expected": "fire"}}}
        rep_pair = PH.evaluate_corpus(
            {"com.secaudit.fixture": base_exp, "com.secaudit.fixture.obfuscated": obf_exp},
            {
                "com.secaudit.fixture": [{"rule_id": "NET-CLEARTEXT"}, {"rule_id": "CRYPTO-ECB"}],
                "com.secaudit.fixture.obfuscated": [{"rule_id": "NET-CLEARTEXT"}],
            },
            known_rules={"NET-CLEARTEXT", "CRYPTO-ECB"},
        )
        self.assertEqual(rep_pair["overall"]["obfuscated_vs_baseline_recall"], 0.5)
        ok, msgs = PH.check_thresholds(rep_pair, {"min_precision": 1.0, "min_recall": 0.5, "max_fp": 0, "max_fn": 5, "min_obfuscated_vs_baseline_recall": 0.7})
        self.assertFalse(ok)
        self.assertTrue(any("Obfuscated recall vs baseline" in m for m in msgs))

        # Verify precision evaluation remains accurate after cross-engine correlation merges
        merged = CORR.correlate_findings([
            {"rule_id": "NET-CLEARTEXT", "severity": "high", "confidence": "likely", "location": "Api.java:10", "cls": "com.example.Api", "method": "call", "sources": ["static"]},
            {"rule_id": "FLOW-DEVICE-ID-NETWORK", "canonical_rule_id": "NET-CLEARTEXT", "severity": "high", "confidence": "potential", "location": "Api.java:10", "cls": "com.example.Api", "method": "call", "sources": ["flowdroid"], "code_flows": [{"file": "Api.java", "line": 10}]},
        ], log_summary=False)
        fx_eval = PH.evaluate_fixture({"package": "com.example", "rules": {"NET-CLEARTEXT": {"expected": "fire", "confidence": ["likely"], "severity": ["high"]}}}, merged)
        self.assertEqual(fx_eval["tp"], 1)
        self.assertEqual(fx_eval["mismatches"], [])

    def test_positive_and_negative_only_summary_metrics_and_floor(self):
        expectations = {
            "com.app": PH.validate_expectation({
                "package": "com.app",
                "rules": {
                    "CRYPTO-ECB": {"expected": "fire"},
                    "CRYPTO-LEGACY": {"expected": "silent"},
                    "EXTRA-OUTSIDE-KNOWN": {"expected": "fire"},
                },
            })
        }
        findings = {"com.app": [{"rule_id": "CRYPTO-ECB"}, {"rule_id": "EXTRA-OUTSIDE-KNOWN"}]}
        rep = PH.evaluate_corpus(expectations, findings, known_rules={"CRYPTO-ECB", "CRYPTO-LEGACY"})
        ov = rep["overall"]
        self.assertEqual(ov["active_rules_total"], 2)
        self.assertEqual(ov["asserted_rules"], 2)
        self.assertEqual(ov["rules_with_positive_coverage"], 1)
        self.assertEqual(ov["negative_only_rules"], 1)
        self.assertEqual(ov["positive_rule_coverage"], 0.5)

        md_neg = PH.format_markdown_report(rep, (True, []))
        self.assertIn("- **Active Rule Coverage:** 2/2 (100.0%)", md_neg)
        self.assertIn("- **Positively Asserted Rules:** 1/2 (50.0%)", md_neg)
        self.assertIn("- **Negative-Only Rules:** 1", md_neg)
        self.assertIn("`n/a` in per-rule metrics denotes negative-only coverage", md_neg)

        ok_low, _ = PH.check_thresholds(rep, {"min_positive_rule_coverage": 0.5})
        self.assertTrue(ok_low)
        ok_high, failures = PH.check_thresholds(rep, {"min_positive_rule_coverage": 0.75})
        self.assertFalse(ok_high)
        self.assertTrue(any("Positive rule assertion coverage 0.5000" in f for f in failures))

        # When every asserted rule has positive coverage, omit the negative-only n/a note.
        full_pos_rep = PH.evaluate_corpus(
            {"com.app": PH.validate_expectation({"package": "com.app", "rules": {"CRYPTO-ECB": {"expected": "fire"}}})},
            {"com.app": [{"rule_id": "CRYPTO-ECB"}]},
            known_rules={"CRYPTO-ECB"},
        )
        md_full = PH.format_markdown_report(full_pos_rep, (True, []))
        self.assertIn("- **Positively Asserted Rules:** 1/1 (100.0%)", md_full)
        self.assertIn("- **Negative-Only Rules:** 0", md_full)
        self.assertNotIn("`n/a` in per-rule metrics", md_full)

        # Fallback computation for legacy report dicts omitting negative_only_rules/positive_rule_coverage.
        legacy_rep = copy.deepcopy(rep)
        del legacy_rep["overall"]["negative_only_rules"]
        del legacy_rep["overall"]["positive_rule_coverage"]
        md_legacy = PH.format_markdown_report(legacy_rep, (True, []))
        self.assertIn("- **Positively Asserted Rules:** 1/2 (50.0%)", md_legacy)
        self.assertIn("- **Negative-Only Rules:** 1", md_legacy)
        ok_legacy, _ = PH.check_thresholds(legacy_rep, {"min_positive_rule_coverage": 0.75})
        self.assertFalse(ok_legacy)

        # Legacy fallback rounds consistently with evaluate_corpus and never divides by zero.
        rounding_rep = {
            "overall": {
                "fixtures": 1,
                "labelled_assertions": 3,
                "tp": 2,
                "fp": 0,
                "tn": 1,
                "fn": 0,
                "precision": 1.0,
                "recall": 1.0,
                "f1": 1.0,
                "mismatches": 0,
                "unlabelled_findings": 0,
                "active_rules_total": 3,
                "asserted_rules": 3,
                "rule_coverage": 1.0,
                "rules_with_positive_coverage": 2,
            },
            "by_fixture": {},
            "by_rule": {},
        }
        self.assertTrue(PH.check_thresholds(rounding_rep, {"min_positive_rule_coverage": 0.6667})[0])

        malformed_rep = copy.deepcopy(rounding_rep)
        malformed_rep["overall"]["active_rules_total"] = 0
        malformed_rep["overall"]["rules_with_positive_coverage"] = 2
        self.assertIn("**Positively Asserted Rules:** 2/0 (n/a)", PH.format_markdown_report(malformed_rep))

        # CLI enforces --min-positive-rule-coverage against the 4-fixture baseline.
        cli_out = io.StringIO()
        with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", cli_out):
            rc_fail = PH.main(["--strict", "--min-positive-rule-coverage", "0.5"])
        self.assertEqual(rc_fail, 1)
        self.assertIn("Positive rule assertion coverage", cli_out.getvalue())
