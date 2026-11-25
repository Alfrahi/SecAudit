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
