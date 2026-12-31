"""Report core: scoring and deduplication, baseline and coverage, summary scope, the renderers, render_app's result mapping, and deduplication logging."""

import copy
import io
import json
import math
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
from lib import common as C
from lib import coverage as COV
from lib import report as R
from lib import report_render_common as RRC
from lib import report_render_md as RMD
from lib import report_render_pdf as P
from lib import report_view as RV
from lib import rules_code as RC


class TestReportScoringAndDeduplication(unittest.TestCase):
    def test_inventory_is_not_a_positive_control(self):
        self.assertNotIn("MANIFEST-EXPORTED-COMPONENTS", R.POSITIVE_IDS)
        self.assertNotIn("MOBSF-COMPONENTS", R.POSITIVE_IDS)

    def test_cross_engine_alias_merges_into_one_finding(self):
        findings = [
            {"rule_id": "CRYPTO-ECB", "severity": "high", "confidence": "likely",
             "evidence": "static evidence", "location": "A.java", "source": "static"},
            {"rule_id": "MOBSF-android_aes_ecb", "severity": "high",
             "confidence": "likely", "evidence": "mobsf evidence",
             "location": "B.java", "source": "mobsf"},
        ]
        merged = R._merge_duplicates(findings)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["rule_id"], "CRYPTO-ECB")
        self.assertEqual(set(merged[0]["sources"]), {"static", "mobsf"})

    def test_duplicate_alias_does_not_reduce_score_twice(self):
        one = [{"rule_id": "CRYPTO-ECB", "severity": "high",
                "confidence": "likely", "evidence": "a", "source": "static"}]
        dup = one + [{"rule_id": "MOBSF-android_aes_ecb", "severity": "high",
                      "confidence": "likely", "evidence": "b", "source": "mobsf"}]
        self.assertEqual(R._score(one)[0], R._score(dup)[0])

    def test_one_critical_finding_is_never_good_or_acceptable(self):
        findings = [{"rule_id": "CRIT-1", "severity": "critical",
                     "confidence": "confirmed", "evidence": "critical issue",
                     "location": "A.java"}]
        score, rating = R._score(findings)
        self.assertIn(rating, ("poor", "critical"))
        self.assertNotIn(rating, ("good", "acceptable"))
        self.assertLessEqual(score, 54)

    def test_two_critical_findings_are_critical(self):
        findings = [{"rule_id": f"CRIT-{i}", "severity": "critical",
                     "confidence": "confirmed", "evidence": f"critical {i}",
                     "location": f"file{i}.java"} for i in range(2)]
        score, rating = R._score(findings)
        self.assertEqual(rating, "critical")
        self.assertLessEqual(score, 29)

    def test_one_hundred_high_findings_are_at_most_poor(self):
        findings = [{"rule_id": f"HIGH-{i}", "severity": "high",
                     "confidence": "confirmed", "evidence": f"high {i}",
                     "location": f"file{i}.java"} for i in range(100)]
        score, rating = R._score(findings)
        self.assertIn(rating, ("poor", "critical"))
        self.assertLessEqual(score, 54)

    def test_zero_critical_low_score_uses_score_qualified_rating(self):
        # The high and medium caps (50 + 25) exhaust the penalty without any
        # critical finding, leaving the weighted score below 30.
        findings = (
            [{"rule_id": f"HIGH-{i}", "severity": "high",
              "confidence": "confirmed", "evidence": f"high {i}",
              "location": f"High{i}.java"} for i in range(100)]
            + [{"rule_id": f"MED-{i}", "severity": "medium",
                "confidence": "confirmed", "evidence": f"medium {i}",
                "location": f"Medium{i}.java"} for i in range(100)]
        )
        score, rating = R._score(findings)
        self.assertLess(score, 30)
        self.assertEqual(rating, "critical (score)")
        self.assertFalse(any(f["severity"] == "critical" for f in findings))

    def test_single_critical_low_score_keeps_plain_critical_rating(self):
        findings = (
            [{"rule_id": "CRIT-1", "severity": "critical",
              "confidence": "confirmed", "evidence": "critical issue",
              "location": "Critical.java"}]
            + [{"rule_id": f"HIGH-{i}", "severity": "high",
                "confidence": "confirmed", "evidence": f"high {i}",
                "location": f"High{i}.java"} for i in range(100)]
            + [{"rule_id": f"MED-{i}", "severity": "medium",
                "confidence": "confirmed", "evidence": f"medium {i}",
                "location": f"Medium{i}.java"} for i in range(100)]
        )
        score, rating = R._score(findings)
        self.assertLess(score, 30)
        self.assertEqual(rating, "critical")

    def test_static_and_dynamic_crypto_ecb_merge_into_one_finding(self):
        findings = [
            {"rule_id": "CRYPTO-ECB", "severity": "high",
             "confidence": "likely", "evidence": "static ECB evidence",
             "location": "Crypto.java:12", "source": "static",
             "locations": [{"file": "Crypto.java", "line": 12}]},
            {"rule_id": "DYN-CRYPTO-ECB", "severity": "high",
             "confidence": "confirmed", "evidence": "runtime ECB evidence",
             "location": "runtime", "source": "dynamic"},
        ]
        merged = R._merge_duplicates(findings)
        self.assertEqual(len(merged), 1)
        finding = merged[0]
        self.assertEqual(finding["rule_id"], "CRYPTO-ECB")
        self.assertEqual(set(finding["sources"]), {"static", "dynamic"})
        self.assertEqual(finding["confidence"], "likely")
        self.assertTrue(finding["evidence"])
        self.assertIn("DYN-CRYPTO-ECB", finding["also_reported_as"])
        locations = {ln.get("file") for ln in finding.get("locations", [])
                     if isinstance(ln, dict)}
        self.assertIn("Crypto.java", locations)
        self.assertIn("runtime", locations)

    def test_merge_helpers_default_to_not_promoting_confidence(self):
        dst = {
            "rule_id": "CRYPTO-ECB", "severity": "high",
            "confidence": "potential", "evidence": "static ECB",
            "location": "Crypto.java:12", "source": "static",
        }
        src = {
            "rule_id": "DYN-CRYPTO-ECB", "severity": "high",
            "confidence": "confirmed", "evidence": "runtime ECB",
            "location": "runtime", "source": "dynamic",
        }
        R._merge_into(dst, src)
        self.assertEqual(dst["confidence"], "potential")

        R._merge_into(dst, src, promote_confidence=True)
        self.assertEqual(dst["confidence"], "confirmed")

        findings = [
            {
                "rule_id": "CRYPTO-ECB", "severity": "high",
                "confidence": "likely", "evidence": "static ECB",
                "location": "Crypto.java:12", "source": "static",
            },
            {
                "rule_id": "DYN-CRYPTO-ECB", "severity": "high",
                "confidence": "confirmed", "evidence": "runtime ECB",
                "location": "runtime", "source": "dynamic",
            },
        ]
        merged_default = R._merge_duplicates([dict(f) for f in findings])
        self.assertEqual(merged_default[0]["confidence"], "likely")

        merged_promoted = R._merge_duplicates(
            [dict(f) for f in findings], promote_confidence=True
        )
        self.assertEqual(merged_promoted[0]["confidence"], "confirmed")

    def test_report_block_tolerates_malformed_truthy_non_dict_arbitration(self):
        # Compare inputs include operator-supplied snapshot files: a truthy
        # non-dict arbitration field must degrade to "no arbitration" exactly
        # like report_score._is_refuted and the SARIF renderer, never raise.
        block = R._block({
            "rule_id": "CRYPTO-ECB", "title": "Weak cipher mode",
            "severity": "high", "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely", "evidence": "AES/ECB",
            "arbitration": "refuted_by_observation",
        }, 1)
        self.assertIn("### 1. Weak cipher mode", block)
        self.assertNotIn("Arbitration:", block)
        # A well-formed dict still renders its arbitration line.
        kept = R._block({
            "rule_id": "CRYPTO-ECB", "title": "Weak cipher mode",
            "severity": "high", "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely", "evidence": "AES/ECB",
            "arbitration": {"state": "corroborated", "evidence": "runtime call"},
        }, 1)
        self.assertIn("Corroborated by runtime observation", kept)

    def test_report_block_renders_impact(self):
        block = R._block({
            "rule_id": "CRYPTO-ECB", "title": "Weak cipher mode",
            "severity": "high", "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely", "evidence": "AES/ECB",
            "impact": "ECB leaks plaintext structure.",
        }, 1)
        self.assertIn("**Impact:**", block)
        self.assertIn("ECB leaks plaintext structure.", block)

    def test_report_block_does_not_shadow_location_with_locations_list(self):
        block = R._block({
            "rule_id": "CRYPTO-ECB", "title": "Weak cipher mode",
            "severity": "high", "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely", "evidence": "AES/ECB",
            "location": "com/example/Crypto.java:42",
            "locations": [{"file": "com/example/Crypto.java", "line": 42, "snippet": "..."}],
        }, 1)
        self.assertIn("- **Location:** `com/example/Crypto.java:42`", block)
        self.assertNotIn("- **Location:** `{'file':", block)

    def test_score_does_not_saturate_on_many_findings(self):
        findings = [
            {"rule_id": f"RULE-{i}", "severity": "high", "confidence": "confirmed",
             "evidence": f"evidence {i}", "location": f"file{i}.java"}
            for i in range(100)
        ]
        score, _ = R._score(findings)
        self.assertGreaterEqual(score, R.SCORE_FLOOR)
        self.assertLessEqual(score, 100)

    def test_report_block_renders_remediation_and_cwe(self):
        block = R._block({
            "rule_id": "MANIFEST-DEBUGGABLE", "title": "Debuggable",
            "severity": "high", "masvs": "MASVS-RESILIENCE-1",
            "confidence": "confirmed", "evidence": "x", "cwe": "CWE-489",
            "remediation": "Build release variants with debuggable=false.",
        }, 1)
        self.assertIn("CWE-489", block)
        self.assertIn("Remediation", block)

    def test_confidence_weighted_scoring_monotonicity(self):
        """Higher confidence findings produce strictly greater risk penalty."""
        base_medium = {"rule_id": "TEST-MED", "severity": "medium",
                       "evidence": "ev", "location": "A.java"}
        score_pot, _ = R._score([{**base_medium, "confidence": "potential"}])
        score_lik, _ = R._score([{**base_medium, "confidence": "likely"}])
        score_conf, _ = R._score([{**base_medium, "confidence": "confirmed"}])

        self.assertGreater(score_pot, score_lik)
        self.assertGreater(score_lik, score_conf)

    def test_potential_critical_finding_does_not_clamp_score(self):
        """Potential findings are heuristic leads and do not trigger severity clamps."""
        findings = [{"rule_id": "CRIT-POTENTIAL", "severity": "critical",
                     "confidence": "potential", "evidence": "heuristic issue",
                     "location": "A.java"}]
        score, rating = R._score(findings)
        self.assertGreater(score, 54)
        self.assertNotIn(rating, ("poor", "critical"))

    def test_likely_or_confirmed_critical_finding_clamps_score(self):
        """Confirmed or likely critical findings trigger the poor severity clamp."""
        likely_findings = [{"rule_id": "CRIT-LIKELY", "severity": "critical",
                            "confidence": "likely", "evidence": "likely issue",
                            "location": "A.java"}]
        score_lik, rating_lik = R._score(likely_findings)
        self.assertLessEqual(score_lik, 54)
        self.assertEqual(rating_lik, "poor")

        conf_findings = [{"rule_id": "CRIT-CONF", "severity": "critical",
                          "confidence": "confirmed", "evidence": "confirmed issue",
                          "location": "A.java"}]
        score_conf, rating_conf = R._score(conf_findings)
        self.assertLessEqual(score_conf, 54)
        self.assertEqual(rating_conf, "poor")

    def test_two_confident_critical_findings_clamp_to_critical_rating(self):
        """Two critical findings with confirmed or likely confidence clamp to critical."""
        findings = [
            {"rule_id": "CRIT-1", "severity": "critical", "confidence": "confirmed",
             "evidence": "issue 1", "location": "A.java"},
            {"rule_id": "CRIT-2", "severity": "critical", "confidence": "likely",
             "evidence": "issue 2", "location": "B.java"},
        ]
        score, rating = R._score(findings)
        self.assertLessEqual(score, 29)
        self.assertEqual(rating, "critical")

    def test_include_potential_flag_reproduces_unweighted_score(self):
        """Passing include_potential weights all bands at 1.0 and includes potential in clamps."""
        findings = [{"rule_id": "CRIT-POTENTIAL", "severity": "critical",
                     "confidence": "potential", "evidence": "heuristic issue",
                     "location": "A.java"}]
        score, rating = R._score(findings, include_potential=True)
        self.assertLessEqual(score, 54)
        self.assertEqual(rating, "poor")

        # Numeric equality with pre-change legacy calculation
        legacy_penalty = 80.0 * (1.0 - math.exp(-(1.0 * 40.0) / 80.0))
        legacy_score = max(5, min(100, round(100 - legacy_penalty)))
        legacy_clamped = min(legacy_score, 54)
        self.assertEqual(score, legacy_clamped)

    def test_confidence_weights_config_override(self):
        """Custom confidence weights configured in report.confidence_weights are respected."""
        base_finding = [{"rule_id": "TEST-LIKELY", "severity": "medium",
                         "confidence": "likely", "evidence": "ev", "location": "A.java"}]
        score_default, _ = R._score(base_finding)

        custom_cfg = {"report": {"confidence_weights": {"confirmed": 1.0, "likely": 0.1, "potential": 0.05}}}
        with mock.patch.dict(C.CONFIG, custom_cfg):
            score_custom, _ = R._score(base_finding)
            # Lighter likely weight means less penalty, resulting in a higher health score
            self.assertGreater(score_custom, score_default)

    def test_active_weights_clamps_out_of_range(self):
        """Out-of-range weights are safely clamped to [0.0, 1.0]."""
        custom_cfg = {"report": {"confidence_weights": {"confirmed": 1.5, "likely": -0.2, "potential": 0.5}}}
        with mock.patch.dict(C.CONFIG, custom_cfg):
            weights = R._active_weights()
            self.assertEqual(weights["confirmed"], 1.0)
            self.assertEqual(weights["likely"], 0.0)
            self.assertEqual(weights["potential"], 0.5)

    def test_min_confidence_filters_lower_confidence_findings(self):
        """Passing min_confidence excludes findings below that confidence threshold from score."""
        findings = [
            {"rule_id": "F-LIKELY", "severity": "medium", "confidence": "likely", "evidence": "e"},
            {"rule_id": "F-POTENTIAL", "severity": "medium", "confidence": "potential", "evidence": "e"},
        ]
        score_all, _ = R._score(findings, min_confidence="potential")
        score_filtered, _ = R._score(findings, min_confidence="likely")
        # Excluding the potential finding produces a higher score (less penalty)
        self.assertGreater(score_filtered, score_all)

    def test_lead_predicate_segregates_potential_leads(self):
        """Positive controls and confirmed/likely findings stay in primary, while potential leads move to triage."""
        self.assertFalse(R._is_lead({"rule_id": "PLAT-ENCRYPTED-SP", "severity": "info", "confidence": "likely"}))
        self.assertFalse(R._is_lead({"rule_id": "PLAT-ENCRYPTED-SP", "severity": "info", "positive": True, "confidence": "confirmed"}))
        # A conditional WebView configuration observation is the weakest vocabulary
        # tier, so it is triaged for the analyst instead of gating as a defect.
        self.assertTrue(R._is_lead({"rule_id": "WEB-JS-ENABLED", "severity": "low", "confidence": "potential"}))
        self.assertFalse(R._is_lead({"rule_id": "MANIFEST-FRAMEWORK", "severity": "info", "confidence": "likely"}))
        # Potential leads (including informational confirmation leads) are segregated into Appendix B
        self.assertTrue(R._is_lead({"rule_id": "CRYPTO-NOIV", "severity": "info", "confidence": "potential"}))
        self.assertTrue(R._is_lead({"rule_id": "MANIFEST-NO-PINNING", "severity": "info", "confidence": "potential"}))
        self.assertTrue(R._is_lead({"rule_id": "MANIFEST-FLAG-SECURE", "severity": "info", "confidence": "potential"}))

    def test_appendix_b_lists_unverified_leads_and_excludes_them_from_primary(self):
        """Report separates confirmed/likely primary findings from unverified potential leads in Appendix B."""
        temp_dir = tempfile.TemporaryDirectory()
        try:
            root = Path(temp_dir.name)
            work = root / "work"
            reports = root / "reports"
            slug_dir = work / "com.example.app"
            slug_dir.mkdir(parents=True)
            reports.mkdir(parents=True)
            apk = root / "app.apk"
            (slug_dir / "apk.path").write_text(str(apk))
            (slug_dir / "inventory.json").write_text(json.dumps({"package": "com.example.app"}))
            static_findings = [
                {"rule_id": "CONF-1", "title": "Confirmed Vulnerability",
                 "severity": "high", "confidence": "confirmed",
                 "evidence": "proven issue", "location": "A.java", "source": "static"},
                {"rule_id": "INFO-1", "title": "Informational Component",
                 "severity": "info", "confidence": "likely",
                 "evidence": "component info", "location": "Manifest.xml", "source": "static"},
                {"rule_id": "LEAD-1", "title": "Potential Heuristic Lead 1",
                 "severity": "medium", "confidence": "potential",
                 "evidence": "heuristic 1", "location": "B.java", "source": "static"},
                {"rule_id": "LEAD-2", "title": "Potential Heuristic Lead 2",
                 "severity": "low", "confidence": "potential",
                 "evidence": "heuristic 2", "location": "C.java", "source": "static"},
            ]
            (slug_dir / "static.json").write_text(json.dumps({"findings": static_findings}))

            with mock.patch.dict(os.environ, {
                "SECAUDIT_WORK_DIR": str(work),
                "SECAUDIT_REPORTS_DIR": str(reports),
            }):
                out_path = R.render_app(apk).path
                self.assertTrue(out_path.exists())
                report_text = out_path.read_text(encoding="utf-8")

                # Header honesty note mentions count of potential leads (byte-faithful to plan)
                self.assertIn(
                    "Risk score weights evidence (confirmed 1.0 / likely 0.75 / potential 0.35); "
                    "2 potential lead(s) are itemised in Appendix B and cannot fail the --fail-on "
                    "severity gate unless --fail-on-confidence potential is selected (a new lead "
                    "can still trip --fail-on-regression).",
                    report_text,
                )

                # Section 1 severity table contains confirmed defect and lead row
                self.assertIn("| High | 1 |", report_text)
                self.assertIn("| Heuristic leads (Appendix B) | 2 |", report_text)

                # Section 4 contains confirmed and info findings, and excludes potential leads
                findings_section = report_text.split("## 4. Findings")[1].split("## 5. Methodology")[0]
                self.assertIn("Confirmed Vulnerability", findings_section)
                self.assertIn("Informational Component", findings_section)
                self.assertNotIn("Potential Heuristic Lead 1", findings_section)
                self.assertNotIn("Potential Heuristic Lead 2", findings_section)

                # Appendix B section contains both potential leads and correct count
                self.assertIn("## Appendix B — Analyst triage (unverified leads)", report_text)
                appendix_section = report_text.split("## Appendix B — Analyst triage (unverified leads)")[1]
                self.assertIn("**Count:** 2", appendix_section)
                self.assertIn("Potential Heuristic Lead 1", appendix_section)
                self.assertIn("Potential Heuristic Lead 2", appendix_section)
                self.assertNotIn("Confirmed Vulnerability", appendix_section)
                self.assertNotIn("Informational Component", appendix_section)

                # Test rendering with include_potential=True
                out_unweighted = R.render_app(apk, include_potential=True).path
                unweighted_text = out_unweighted.read_text(encoding="utf-8")
                self.assertIn(
                    "Risk score unweighted (--include-potential active; potential leads weighted 1.0 "
                    "and eligible for --fail-on unless an explicit stricter --fail-on-confidence is selected).",
                    unweighted_text,
                )
                findings_unweighted = unweighted_text.split("## 4. Findings")[1].split("## 5. Methodology")[0]
                self.assertIn("Confirmed Vulnerability", findings_unweighted)
                self.assertIn("Potential Heuristic Lead 1", findings_unweighted)
                self.assertIn("Potential Heuristic Lead 2", findings_unweighted)
                appendix_unweighted = unweighted_text.split("## Appendix B — Analyst triage (unverified leads)")[1]
                # The leads are folded into §1 as potential findings now, so
                # Appendix B must state how many were folded — it must not
                # read as "no leads found", and it must not re-itemise them.
                self.assertIn(
                    "**Count:** 2 (all leads included in the primary findings via `--include-potential`)",
                    appendix_unweighted,
                )
                # The honesty sentence states the branch's own facts: weight
                # 1.0 (unweighted), §1 counting plus §4 itemisation, and gate
                # eligibility subject to an explicit stricter threshold.
                self.assertIn(
                    "`--include-potential` weights them 1.0 (unweighted) in the risk score "
                    "and counts them in §1 and itemises them in §4; they are eligible for "
                    "`--fail-on` unless an explicit stricter `--fail-on-confidence` is selected.",
                    appendix_unweighted,
                )
                self.assertIn(
                    "All 2 lead(s) from this app are counted in §1 and itemised in §4 as potential findings",
                    appendix_unweighted,
                )
                self.assertNotIn("None.", appendix_unweighted)
                self.assertNotIn("Potential Heuristic Lead 1", appendix_unweighted)
                self.assertNotIn("Potential Heuristic Lead 2", appendix_unweighted)

                # The machine-readable lead-count contract: with the leads
                # folded, the JSON buckets are empty and the folded count is
                # 2 in the written JSON, the compact JSON, and the SARIF run
                # property.
                doc_u = R.build_json_report_doc(apk, include_potential=True)
                self.assertEqual(doc_u["leads"], [])
                self.assertEqual(doc_u["leads_folded_count"], 2)
                self.assertNotIn("folded_lead_count", doc_u.get("metadata") or {})
                compact_doc = json.loads(R.render_json(doc_u["findings"], context={
                    "potential_leads": [], "folded_lead_count": 2,
                    "suppressed_findings": doc_u["suppressed"],
                }, compact=True))
                self.assertEqual(compact_doc["leads_folded_count"], 2)
                sarif_u = json.loads(R.render_sarif(doc_u["findings"], context={
                    "pkg": "com.example.app", "potential_leads": [], "folded_lead_count": 2,
                }))
                self.assertEqual(sarif_u["runs"][0]["properties"]["leads_count"], 2)
        finally:
            temp_dir.cleanup()


class TestPostureGrade(unittest.TestCase):
    """The A-E posture grade derived from the existing band outcome only."""

    def test_every_rating_maps_to_its_grade(self):
        self.assertEqual(R.posture_grade("no material findings"), "A")
        self.assertEqual(R.posture_grade("good"), "B")
        self.assertEqual(R.posture_grade("acceptable"), "C")
        self.assertEqual(R.posture_grade("poor"), "D")
        self.assertEqual(R.posture_grade("critical"), "E")

    def test_score_clamp_label_maps_to_the_worst_grade(self):
        # "critical (score)" describes the score, not a detected finding, but
        # the grade must still summarise it as the worst posture band.
        self.assertEqual(R.posture_grade("critical (score)"), "E")

    def test_unknown_rating_defaults_to_the_worst_grade(self):
        self.assertEqual(R.posture_grade("mystery band"), "E")
        self.assertEqual(R.posture_grade(""), "E")

    def test_breakdown_carries_the_grade_from_its_own_rating(self):
        empty = R.explain_score([])
        self.assertEqual(empty["rating"], "no material findings")
        self.assertEqual(empty["posture_grade"], "A")
        self.assertEqual(empty["score"], 100)

        findings = [{"rule_id": "HIGH-1", "severity": "high",
                     "confidence": "confirmed", "evidence": "e",
                     "location": "A.java"}]
        single_high = R.explain_score(findings)
        self.assertEqual(single_high["posture_grade"], "C")

        many = [{"rule_id": f"HIGH-{i}", "severity": "high",
                 "confidence": "confirmed", "evidence": f"e{i}",
                 "location": f"f{i}.java"} for i in range(30)]
        clamped = R.explain_score(many)
        self.assertEqual(clamped["rating"], "poor")
        self.assertEqual(clamped["posture_grade"], "D")

    def test_grade_matches_the_clamped_rating_end_to_end(self):
        # Zero-critical low-score population: the rating is the score-qualified
        # clamp label and the grade is still the worst band.
        findings = (
            [{"rule_id": f"HIGH-{i}", "severity": "high",
              "confidence": "confirmed", "evidence": f"high {i}",
              "location": f"High{i}.java"} for i in range(100)]
            + [{"rule_id": f"MED-{i}", "severity": "medium",
                "confidence": "confirmed", "evidence": f"medium {i}",
                "location": f"Medium{i}.java"} for i in range(100)]
        )
        breakdown = R.explain_score(findings)
        self.assertLess(breakdown["score"], 30)
        self.assertEqual(breakdown["rating"], "critical (score)")
        self.assertEqual(breakdown["posture_grade"], "E")


class TestReportBaselineAndCoverage(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.baseline_file = self.root / "baseline.json"

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def test_masvs_table_verdicts(self):
        findings = [
            {"rule_id": "NET-TRUST-ALL", "title": "TLS trust-all", "severity": "critical",
             "masvs": "MASVS-NETWORK-2", "evidence": "e"},
            {"rule_id": "STORE-ENCRYPTED-DATASTORE", "title": "Encrypted DataStore", "severity": "info",
             "masvs": "MASVS-STORAGE-1", "positive": True, "evidence": "e"},
            {"rule_id": "MANIFEST-SDK", "title": "old target sdk", "severity": "info",
             "masvs": "MASVS-RESILIENCE-2", "evidence": "e"},
        ]
        self.assertNotIn("PLAT-ENCRYPTED-SP", RC.POSITIVE)
        self.assertNotIn("PLAT-ENCRYPTED-SP", R.POSITIVE_IDS)
        self.assertIn("STORE-ENCRYPTED-DATASTORE", RC.POSITIVE)
        self.assertIn("STORE-ENCRYPTED-DATASTORE", R.POSITIVE_IDS)
        table = R._masvs_table(findings)
        self.assertIn("| MASVS-NETWORK-2 | 1 | Critical | fail |", table)
        self.assertIn("| MASVS-STORAGE-1 | 0 | Informational | positive |", table)
        self.assertIn("| MASVS-RESILIENCE-2 | 1 | Informational | info |", table)

    def test_masvs_table_ignores_suppressed(self):
        findings = [
            {"rule_id": "X", "title": "t", "severity": "critical",
             "masvs": "MASVS-NETWORK-2", "suppressed": True, "evidence": "e"},
        ]
        self.assertIn("| MASVS-NETWORK-2 | 0 | Critical | accepted risk |", R._masvs_table(findings))

    def test_masvs_table_sanitises_plugin_supplied_control_ids(self):
        # Plugin findings may carry a free-form `masvs` value; a raw pipe or
        # newline in it must not corrupt the §2 table structure.
        findings = [
            {"rule_id": "RIZIN-X", "title": "t", "severity": "high",
             "masvs": "MASVS-PLATFORM-1 | injected || row", "evidence": "e"},
        ]
        table = R._masvs_table(findings)
        self.assertIn("MASVS-PLATFORM-1 \\| injected", table)
        row = [ln for ln in table.splitlines() if "injected" in ln][0]
        # 5 columns => exactly 4 " | " separators; every raw pipe inside the
        # control cell is escaped, so the row structure survives.
        self.assertEqual(row.count(" | "), 4, row)
        # Plugin findings whose masvs strings differ only by trailing
        # whitespace collapse into ONE control row.
        findings.append({"rule_id": "RIZIN-Y", "title": "t2", "severity": "high",
                         "masvs": "MASVS-PLATFORM-1 | injected || row\n", "evidence": "e"})
        table2 = R._masvs_table(findings)
        self.assertEqual(len([ln for ln in table2.splitlines() if "MASVS-PLATFORM-1" in ln]), 1)

    def test_masvs_table_buckets_on_the_cleaned_control_id(self):
        # Whitespace-only values take the `unmapped` bucket (not a bare "n/a"
        # cell), and values differing only by an embedded newline collapse into
        # one Control row instead of two rows rendering the same cell.
        ws_only = [{"rule_id": "X", "title": "t", "severity": "high",
                    "masvs": "   ", "evidence": "e"}]
        self.assertIn("| unmapped | 1 | High | fail |", R._masvs_table(ws_only))
        embedded = [
            {"rule_id": "X", "title": "t", "severity": "high",
             "masvs": "MASVS-A\nB", "evidence": "e"},
            {"rule_id": "Y", "title": "t2", "severity": "high",
             "masvs": "MASVS-A B", "evidence": "e"},
        ]
        table = R._masvs_table(embedded)
        self.assertEqual(len([ln for ln in table.splitlines() if "MASVS-A B" in ln]), 1)
        self.assertIn("| MASVS-A B | 2 | High | fail |", table)

    def test_report_block_neutralises_embedded_newlines_in_untrusted_prose(self):
        # Every CR/LF in an evidence/note/method value must be escaped, not
        # only a value that IS a bare newline - otherwise app- or tool-derived
        # text mints its own heading/list/table line out of the finding block.
        for field, value in (
            ("evidence", "api_key=SECRET\n### Injected heading\nmore"),
            ("note", "note line\n- injected item"),
            ("method", "androidx.work.Worker\n## Fake Section"),
            ("cls", "com.evil\n> quoted injection"),
        ):
            with self.subTest(field=field):
                base = {"rule_id": "X", "title": "t", "severity": "high",
                        "confidence": "likely"}
                clean = R._block({**base, field: "clean single line value"}, 1)
                block = R._block({**base, field: value}, 1)
                # Same number of rendered lines as a clean value: the untrusted
                # text cannot mint an extra heading/list/quote line.
                self.assertEqual(len(block.splitlines()), len(clean.splitlines()), block)
                self.assertIn("\\n", block, "the escaped newline must stay visible")
                self.assertNotIn("\n###", block, block)
                # The rendered lines stay exactly the finding's own bullets.
                self.assertEqual(
                    [ln.split(":**")[0] for ln in block.splitlines()][1:],
                    [ln.split(":**")[0] for ln in clean.splitlines()][1:],
                    block,
                )

    def test_report_block_renders_dash_for_missing_masvs(self):
        # _clean_cell maps None to the truthy "n/a", so a missing masvs must be
        # guarded BEFORE the helper to keep rendering the "—" placeholder.
        block = R._block({
            "rule_id": "X", "title": "t", "severity": "high",
            "confidence": "likely", "evidence": "e",
        }, 1)
        self.assertIn("- **MASVS:** —", block)
        self.assertNotIn("n/a", block)

    def test_report_block_sanitises_plugin_supplied_masvs(self):
        # The per-finding MASVS line is prose, not a table cell - a plugin value
        # carrying a pipe/newline must still render as ONE line.
        block = R._block({
            "rule_id": "RIZIN-X", "title": "t", "severity": "high",
            "masvs": "MASVS-PLATFORM-1 | injected\n## Fake Section",
            "confidence": "likely", "evidence": "e",
        }, 1)
        masvs_lines = [ln for ln in block.splitlines() if "MASVS:" in ln]
        self.assertEqual(len(masvs_lines), 1, masvs_lines)
        # The value stays inlined on its own line: the block must have exactly
        # as many lines as the same finding with a clean masvs value (the
        # plugin string cannot mint an extra heading/list/table line).
        clean = R._block({
            "rule_id": "RIZIN-X", "title": "t", "severity": "high",
            "masvs": "MASVS-PLATFORM-1", "confidence": "likely", "evidence": "e",
        }, 1)
        self.assertEqual(len(block.splitlines()), len(clean.splitlines()), block)

    def test_baseline_suppresses_and_removes_from_score(self):
        self.baseline_file.write_text(json.dumps({"suppressions": [
            {"rule_id": "RULE-X", "reason": "accepted by CISO", "by": "ana", "date": "2026-01-10"},
        ]}))
        findings = [{"rule_id": "RULE-X", "severity": "critical", "confidence": "confirmed",
                     "evidence": "e", "location": "l"}]
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file):
            R.apply_baseline(findings)
            self.assertTrue(findings[0]["suppressed"])
            self.assertEqual(findings[0]["suppression"]["reason"], "accepted by CISO")
            self.assertEqual(findings[0]["suppression"]["by"], "ana")
            score, rating = R._score(findings)
            self.assertEqual(score, 100)
            self.assertEqual(rating, "no material findings")

    def test_baseline_package_scope_is_enforced(self):
        self.baseline_file.write_text(json.dumps({"suppressions": [
            {"rule_id": "RULE-X", "reason": "r", "package": "com.other"},
            {"rule_id": "RULE-Y", "reason": "r"},
        ]}))
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file):
            unmatch = [{"rule_id": "RULE-X", "severity": "high", "evidence": "e"}]
            R.apply_baseline(unmatch, package="com.example")
            self.assertFalse(unmatch[0].get("suppressed"))
            match = [{"rule_id": "RULE-X", "severity": "high", "evidence": "e"}]
            R.apply_baseline(match, package="com.other")
            self.assertTrue(match[0].get("suppressed"))
            unscoped = [{"rule_id": "RULE-Y", "severity": "high", "evidence": "e"}]
            R.apply_baseline(unscoped, package="com.example")
            self.assertTrue(unscoped[0].get("suppressed"))

    def test_baseline_garbage_is_ignored(self):
        self.baseline_file.write_text("{ not json")
        with mock.patch.object(C, "baseline_path", return_value=self.baseline_file):
            findings = [{"rule_id": "RULE-X", "severity": "high", "evidence": "e"}]
            R.apply_baseline(findings)
            self.assertEqual(R.load_baseline(), [])
            self.assertFalse(findings[0].get("suppressed"))

    def test_baseline_cli_report_stage_suppresses_finding(self):
        import audit as A

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wd = root / "work"
            rd = root / "reports"
            apk = root / "app.apk"
            apk.write_bytes(b"PK\x03\x04")
            slug_dir = wd / "com.example.cli"
            slug_dir.mkdir(parents=True)
            (slug_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            (slug_dir / "inventory.json").write_text(
                json.dumps({"package": "com.example.cli", "sha256": "deadbeef"}),
                encoding="utf-8",
            )
            (slug_dir / "static.json").write_text(
                json.dumps({
                    "findings": [
                        {
                            "rule_id": "CRYPTO-ECB",
                            "title": "ECB mode",
                            "severity": "high",
                            "confidence": "confirmed",
                            "evidence": "Cipher.getInstance(\"AES/ECB\")",
                            "location": "Foo.java:10",
                        },
                        {
                            "rule_id": "LOG-SENSITIVE",
                            "title": "Sensitive log",
                            "severity": "medium",
                            "confidence": "likely",
                            "evidence": "Log.d(\"tok\", t)",
                            "location": "Foo.java:20",
                        },
                    ]
                }),
                encoding="utf-8",
            )
            self.baseline_file.write_text(json.dumps({
                "suppressions": [{
                    "rule_id": "CRYPTO-ECB",
                    "package": "com.example.cli",
                    "expires": "2099-12-31",
                    "reason": "cli regression test",
                    "by": "qa",
                    "date": "2026-12-06",
                }]
            }))
            argv = [
                "audit.py",
                "--work-dir", str(wd),
                "--reports-dir", str(rd),
                "report",
                "--apk", str(apk),
                "--format", "json",
            ]
            prev_cfg = C.CONFIG
            try:
                with mock.patch.dict(os.environ, {}, clear=False), \
                     mock.patch.object(C, "baseline_path", return_value=self.baseline_file), \
                     mock.patch.object(sys, "argv", argv):
                    rc = A.main()
            finally:
                C.CONFIG = prev_cfg
            self.assertEqual(rc, 0)
            doc = json.loads((rd / "com.example.cli-report.json").read_text(encoding="utf-8"))
            self.assertEqual(len(doc.get("suppressed") or []), 1)
            self.assertEqual(doc["suppressed"][0]["rule_id"], "CRYPTO-ECB")
            active_rules = [f["rule_id"] for f in doc.get("findings") or []]
            self.assertEqual(active_rules, ["LOG-SENSITIVE"])

    def test_engagement_block_tracks_config(self):
        C.CONFIG = {"project": {"name": "Engagement Name", "engagement": "ref-1",
                                "authorization_ref": "auth-2"}}
        block = R._engagement_block()
        self.assertIn("Engagement Name", block)
        self.assertIn("ref-1", block)
        self.assertIn("auth-2", block)
        C.CONFIG = {"project": {}}
        self.assertEqual(R._engagement_block(), "")

    def test_report_run_fail_on_gate(self):
        work = self.root / "work"
        pkg_dir = work / "com.example"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": "com.example"}))
        (pkg_dir / "static.json").write_text(json.dumps({"findings": [
            {"rule_id": "HIGH-1", "title": "high issue", "severity": "high",
             "confidence": "confirmed", "evidence": "e", "location": "l"}]}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            self.assertEqual(R.run([apk], fail_on="high"), 3)
            self.assertEqual(R.run([apk], fail_on="critical"), 0)

    def test_report_run_fail_on_confidence_threshold(self):
        """Build gating only fails on findings meeting the minimum confidence threshold."""
        work = self.root / "work"
        pkg_dir = work / "com.example.potential"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "potential_app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": "com.example.potential"}))
        (pkg_dir / "static.json").write_text(json.dumps({"findings": [
            {"rule_id": "POT-HIGH", "title": "Potential High Finding", "severity": "high",
             "confidence": "potential", "evidence": "heuristic high", "location": "P.java"}]}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            # Default fail-on-confidence is "likely", so a potential high does NOT fail the build
            self.assertEqual(R.run([apk], fail_on="high"), 0)
            # Explicitly requiring potential confidence DOES fail the build
            self.assertEqual(R.run([apk], fail_on="high", fail_on_confidence="potential"), 3)
            # Confirmed requirement does NOT fail
            self.assertEqual(R.run([apk], fail_on="high", fail_on_confidence="confirmed"), 0)

    def test_fail_on_confidence_honored_when_include_potential_active(self):
        """Explicitly passed fail_on_confidence is honored even when include_potential is true."""
        work = self.root / "work"
        pkg_dir = work / "com.example.potential"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "potential_app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": "com.example.potential"}))
        (pkg_dir / "static.json").write_text(json.dumps({"findings": [
            {"rule_id": "POT-HIGH", "title": "Potential High Finding", "severity": "high",
             "confidence": "potential", "evidence": "heuristic high", "location": "P.java"}]}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            # include_potential alone enables potential findings to trigger the gate
            self.assertEqual(R.run([apk], fail_on="high", include_potential=True), 3)
            # explicit fail_on_confidence="confirmed" overrides include_potential for the gate
            self.assertEqual(R.run([apk], fail_on="high", fail_on_confidence="confirmed", include_potential=True), 0)

    def test_gate_and_summary_derive_from_the_section1_population(self):
        """§1 High == SUMMARY High == gate-eligible High for a mixed population.

        The population carries one first-party defect, a heuristic lead, a
        third-party SDK finding, a positive control, and an arbitration-refuted
        finding — only the first is a defect, and every number that claims to
        count defects must agree on that.
        """
        work = self.root / "work"
        pkg = "com.example.popmix"
        pkg_dir = work / pkg
        pkg_dir.mkdir(parents=True)
        apk = self.root / "popmix.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": pkg}))
        findings = [
            {"rule_id": "DEFECT-HIGH", "title": "Defect High", "severity": "high",
             "confidence": "likely", "evidence": "e", "location": "A.java:1"},
            {"rule_id": "LEAD-LOW", "title": "Heuristic lead", "severity": "low",
             "confidence": "potential", "evidence": "e", "location": "B.java:2"},
            {"rule_id": "SCA-CVE-2026-9999", "title": "Third-party CVE", "severity": "high",
             "confidence": "likely", "evidence": "e", "location": "libs/sdk.jar",
             "origin": "sdk", "sdk_package": "com.thirdparty.sdk"},
            {"rule_id": "MANIFEST-PINNING", "title": "Pinning configured", "severity": "info",
             "confidence": "confirmed", "evidence": "pin-set", "location": "res/xml/"},
            {"rule_id": "NET-TRUST-ALL", "title": "Permissive TrustManager", "severity": "high",
             "confidence": "likely", "evidence": "TrustManager", "location": "C.java:3",
             "arbitration": {"state": "refuted_by_observation"}},
        ]
        (pkg_dir / "static.json").write_text(json.dumps({"findings": findings}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            reports = Path(os.environ["SECAUDIT_REPORTS_DIR"])
            R.run([apk])
            md = (reports / f"{pkg}-report.md").read_text(encoding="utf-8")
            sec1 = md.split("## 1. Summary", 1)[1].split("### 1.1", 1)[0]
            self.assertIn("| High | 1 |", sec1)
            row = next(line for line in (reports / "SUMMARY.md").read_text(encoding="utf-8").splitlines()
                       if line.startswith(f"| {pkg} |"))
            cells = [c.strip() for c in row.split("|")[1:-1]]
            # SUMMARY severity columns equal §1: the lead, the third-party
            # finding, and the refuted finding are labelled extras.
            self.assertEqual([cells[2], cells[3], cells[4]], ["0", "1", "0"])
            self.assertIn("+1 leads", cells[5])
            self.assertIn("+1 sdk", cells[5])
            self.assertIn("+1 arbitrated", cells[5])
            # The gate answers the same question §1 does: the defect high
            # gates; the third-party high, the refuted high, and the lead do not.
            self.assertEqual(R.run([apk], fail_on="high"), 3)
            self.assertEqual(R.run([apk], fail_on="critical"), 0)

            # Same population with the first-party defect demoted: now the only
            # high finding is the third-party one, and all three numbers drop
            # to 0 together — third-party findings never gate --fail-on SEV
            # (run-over-run third-party regressions gate via
            # --fail-on-regression instead).
            findings[0]["severity"] = "medium"
            (pkg_dir / "static.json").write_text(json.dumps({"findings": findings}))
            R.run([apk])
            md = (reports / f"{pkg}-report.md").read_text(encoding="utf-8")
            sec1 = md.split("## 1. Summary", 1)[1].split("### 1.1", 1)[0]
            self.assertIn("| High | 0 |", sec1)
            row = next(line for line in (reports / "SUMMARY.md").read_text(encoding="utf-8").splitlines()
                       if line.startswith(f"| {pkg} |"))
            cells = [c.strip() for c in row.split("|")[1:-1]]
            self.assertEqual([cells[2], cells[3], cells[4]], ["0", "0", "1"])
            self.assertEqual(R.run([apk], fail_on="high"), 0)

    def test_summary_risk_cell_carries_the_posture_grade(self):
        """The SUMMARY Risk cell names the band and the derived A-E grade."""
        work = self.root / "work"
        pkg = "com.example.summarygrade"
        pkg_dir = work / pkg
        pkg_dir.mkdir(parents=True)
        apk = self.root / "summarygrade.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": pkg}))
        (pkg_dir / "static.json").write_text(json.dumps({"findings": [
            {"rule_id": "DEFECT-HIGH", "title": "Defect High", "severity": "high",
             "confidence": "likely", "evidence": "e", "location": "A.java:1"},
        ]}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            reports = Path(os.environ["SECAUDIT_REPORTS_DIR"])
            R.run([apk])
            summary = (reports / "SUMMARY.md").read_text(encoding="utf-8")
            row = next(line for line in summary.splitlines()
                       if line.startswith(f"| {pkg} |"))
            cells = [c.strip() for c in row.split("|")[1:-1]]
            self.assertRegex(cells[1], r"^\d+/100 \(acceptable, grade C\)$")
            self.assertEqual(len(cells), 7)

    def test_high_severity_positive_control_never_gates(self):
        """A positive control keeps its rule severity, not a defect role.

        The gate pool is built from defects-only lists, so even a
        high-severity positive control must stay out of §1, the SUMMARY
        severity columns, and the --fail-on eligible set.
        """
        work = self.root / "work"
        pkg = "com.example.positive"
        pkg_dir = work / pkg
        pkg_dir.mkdir(parents=True)
        apk = self.root / "positive.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": pkg}))
        (pkg_dir / "static.json").write_text(json.dumps({"findings": [
            # Flag-based positive control at defect severity: the flag, not
            # the rule id, must keep it out of every defect population.
            {"rule_id": "CUSTOM-CONTROL", "title": "Defensive control",
             "severity": "high", "confidence": "confirmed",
             "evidence": "control observed", "location": "D.java:1",
             "positive": True},
        ]}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            reports = Path(os.environ["SECAUDIT_REPORTS_DIR"])
            R.run([apk])
            md = (reports / f"{pkg}-report.md").read_text(encoding="utf-8")
            sec1 = md.split("## 1. Summary", 1)[1].split("### 1.1", 1)[0]
            self.assertIn("| High | 0 |", sec1)
            sec3 = md.split("## 3. Positive controls / public configuration", 1)[1].split("## 4.", 1)[0]
            self.assertIn("Defensive control", sec3)
            row = next(line for line in (reports / "SUMMARY.md").read_text(encoding="utf-8").splitlines()
                       if line.startswith(f"| {pkg} |"))
            cells = [c.strip() for c in row.split("|")[1:-1]]
            self.assertEqual([cells[2], cells[3], cells[4]], ["0", "0", "0"])
            self.assertEqual(R.run([apk], fail_on="high"), 0)
            self.assertEqual(R.run([apk], fail_on="critical"), 0)

    def test_sarif_carries_sdk_refuted_suppressed_and_primary_buckets(self):
        """A SARIF-only consumer sees the full population a JSON consumer sees.

        Third-party SDK and arbitration-refuted findings used to be absent
        from SARIF entirely, so an app whose defects were third-party
        rendered ``results: []`` and a refuted row read as absent rather than
        arbitrated.  Every bucket is flagged with its own property so a
        consumer can filter, and baseline-suppressed rows keep their
        ``suppressions`` block.
        """
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        work = self.root / "work"
        pkg = "com.example.sarifbuckets"
        pkg_dir = work / pkg
        pkg_dir.mkdir(parents=True)
        apk = self.root / "buckets.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": pkg}))
        (pkg_dir / "static.json").write_text(json.dumps({"findings": [
            {"rule_id": "DEFECT-HIGH", "title": "Defect High", "severity": "high",
             "confidence": "likely", "evidence": "e", "location": "A.java:1"},
            # Critical third-party row: its reportingDescriptor must advertise
            # the worst level across the whole rule, including this bucket.
            {"rule_id": "SCA-CVE-2026-9999", "title": "Third-party CVE", "severity": "critical",
             "confidence": "likely", "evidence": "e", "location": "libs/sdk.jar",
             "origin": "sdk", "sdk_package": "com.thirdparty.sdk"},
            {"rule_id": "NET-TRUST-ALL", "title": "Permissive TrustManager", "severity": "high",
             "confidence": "likely", "evidence": "TrustManager", "location": "C.java:3",
             "arbitration": {"state": "refuted_by_observation"}},
            {"rule_id": "SECRET-ASSIGN", "title": "Hardcoded key", "severity": "high",
             "confidence": "confirmed", "evidence": "token", "location": "S.java:9",
             "suppressed": True, "suppressed_reason": "accepted test credential"},
        ]}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            res = R.render_app(apk, fmt="sarif")
            doc = json.loads(res.path.read_text(encoding="utf-8"))
        schema = C.read_json(R.SARIF_SCHEMA)
        jsonschema.validate(instance=doc, schema=schema)
        run = doc["runs"][0]
        by_id = {r["ruleId"]: r for r in run["results"]}
        self.assertEqual(set(by_id), {"DEFECT-HIGH", "SCA-CVE-2026-9999", "NET-TRUST-ALL", "SECRET-ASSIGN"})

        # Primary defect: plain fail result, no bucket flags.
        self.assertEqual(by_id["DEFECT-HIGH"]["kind"], "fail")
        self.assertNotIn("origin", by_id["DEFECT-HIGH"]["properties"])
        self.assertNotIn("arbitration", by_id["DEFECT-HIGH"]["properties"])
        # Third-party finding: fail result flagged for filtering.
        self.assertEqual(by_id["SCA-CVE-2026-9999"]["kind"], "fail")
        self.assertEqual(by_id["SCA-CVE-2026-9999"]["properties"]["origin"], "sdk")
        # Refuted finding: present and flagged, not silently absent — and it
        # must not read as an open fail: the tool itself concluded it is a
        # false positive, so a SARIF-only CI gate must not trip on it (the
        # JSON gate never admits refuted findings either).
        self.assertEqual(by_id["NET-TRUST-ALL"]["kind"], "review")
        self.assertNotIn("lead", by_id["NET-TRUST-ALL"]["properties"])
        self.assertEqual(by_id["NET-TRUST-ALL"]["properties"]["arbitration"], "refuted_by_observation")
        # Accepted risk keeps its external suppressions block.
        self.assertEqual(by_id["SECRET-ASSIGN"]["suppressions"][0]["kind"], "external")
        self.assertEqual(by_id["SECRET-ASSIGN"]["suppressions"][0]["justification"],
                         "accepted test credential")
        # Run-level counts mirror the JSON buckets.
        self.assertEqual(run["properties"]["sdk_count"], 1)
        self.assertEqual(run["properties"]["refuted_count"], 1)
        # The critical third-party row must drive its rule's advertised level.
        rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(rules["SCA-CVE-2026-9999"]["defaultConfiguration"]["level"], "error")

    def test_sarif_sdk_only_app_reports_non_empty_results(self):
        """An app whose only defects are third-party must not render ``results: []``."""
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        work = self.root / "work"
        pkg = "com.example.sdkonly"
        pkg_dir = work / pkg
        pkg_dir.mkdir(parents=True)
        apk = self.root / "sdkonly.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": pkg}))
        (pkg_dir / "static.json").write_text(json.dumps({"findings": [
            {"rule_id": "SCA-CVE-2026-0001", "title": "Third-party CVE", "severity": "high",
             "confidence": "likely", "evidence": "e", "location": "libs/only.jar",
             "origin": "sdk", "sdk_package": "com.thirdparty.only"},
        ]}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            res = R.render_app(apk, fmt="sarif")
            doc = json.loads(res.path.read_text(encoding="utf-8"))
        schema = C.read_json(R.SARIF_SCHEMA)
        jsonschema.validate(instance=doc, schema=schema)
        run = doc["runs"][0]
        self.assertEqual(len(run["results"]), 1)
        self.assertEqual(run["results"][0]["ruleId"], "SCA-CVE-2026-0001")
        self.assertEqual(run["results"][0]["properties"]["origin"], "sdk")
        self.assertEqual(run["properties"]["sdk_count"], 1)

    def test_sarif_potential_sdk_finding_follows_the_first_party_lead_model(self):
        """An unverified potential-confidence third-party row is a lead, not a fail.

        A first-party potential finding renders as ``kind: "review"`` with
        ``properties.lead`` (and folds to fail only under
        ``--include-potential``); a third-party row of equal confidence must
        not be presented as a hard fail while the verified ones above it are.
        """
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        work = self.root / "work"
        pkg = "com.example.sdklead"
        pkg_dir = work / pkg
        pkg_dir.mkdir(parents=True)
        apk = self.root / "sdklead.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": pkg}))
        (pkg_dir / "static.json").write_text(json.dumps({"findings": [
            {"rule_id": "SCA-CVE-2026-0002", "title": "Unverified third-party lead",
             "severity": "high", "confidence": "potential", "evidence": "e",
             "location": "libs/lead.jar", "origin": "sdk",
             "sdk_package": "com.thirdparty.lead"},
        ]}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            schema = C.read_json(R.SARIF_SCHEMA)
            doc = json.loads(R.render_app(apk, fmt="sarif").path.read_text(encoding="utf-8"))
            jsonschema.validate(instance=doc, schema=schema)
            result = doc["runs"][0]["results"][0]
            self.assertEqual(result["kind"], "review")
            self.assertEqual(result["properties"]["lead"], True)
            self.assertEqual(result["properties"]["origin"], "sdk")
            # Same fold rule as first-party leads: --include-potential admits
            # potential findings everywhere, so the row becomes a plain fail.
            doc_pot = json.loads(
                R.render_app(apk, fmt="sarif", include_potential=True).path.read_text(encoding="utf-8")
            )
            jsonschema.validate(instance=doc_pot, schema=schema)
            result_pot = doc_pot["runs"][0]["results"][0]
            self.assertEqual(result_pot["kind"], "fail")
            self.assertNotIn("lead", result_pot["properties"])
            self.assertEqual(result_pot["properties"]["origin"], "sdk")

    def test_report_warns_about_unattributed_zap_export(self):
        work = self.root / "work"
        pkg_dir = work / "com.example"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": "com.example"}))
        (work / "zap").mkdir(parents=True)
        (work / "zap" / "zap_passive.json").write_text("{}")
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        captured: list[str] = []
        with mock.patch.dict(os.environ, env):
            with mock.patch.object(C, "warn", side_effect=captured.append):
                self.assertEqual(R.run([apk]), 0)
        self.assertTrue(any("zap export --apk" in m for m in captured))


    def test_zap_alerts_with_integer_cweid_are_ingested(self):
        # ZAP's API returns cweid as a list of ints; report.load_findings used
        # to crash on that with AttributeError, so no ZAP export could ever
        # be merged into a report.
        work = self.root / "work"
        pkg_dir = work / "com.example"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": "com.example"}))
        (pkg_dir / "dynamic" / "zap").mkdir(parents=True)
        (pkg_dir / "dynamic" / "zap" / "zap_passive.json").write_text(json.dumps(
            {"alerts": [{"alert": "X-Content-Type-Options Header Not Set", "risk": "medium",
                         "url": "https://api.example.test/a", "evidence": "header absent",
                         "cweid": [693]}]}))
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}):
            findings = R.load_findings("com.example")
        zap = [f for f in findings if f.get("source") == "zap"]
        self.assertEqual(len(zap), 1)
        self.assertEqual(zap[0]["severity"], "medium")
        self.assertEqual(zap[0].get("cwes"), [693])


class TestReportSummaryScope(unittest.TestCase):
    def setUp(self):
        C.load_config()
        self._orig_config = copy.deepcopy(C.CONFIG)

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._orig_config)

    def test_sequential_single_app_runs_merge_summary_rows(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()

            app1_work = work / "com.app1"
            app1_work.mkdir()
            apk1 = p / "app1.apk"
            apk1.write_bytes(b"PK...")
            (app1_work / "apk.path").write_text(str(apk1))
            C.write_json(app1_work / "inventory.json", {"package": "com.app1", "sha256": "111"})
            C.write_json(app1_work / "static.json", {"package": "com.app1", "findings": []})

            app2_work = work / "com.app2"
            app2_work.mkdir()
            apk2 = p / "app2.apk"
            apk2.write_bytes(b"PK...")
            (app2_work / "apk.path").write_text(str(apk2))
            C.write_json(app2_work / "inventory.json", {"package": "com.app2", "sha256": "222"})
            C.write_json(app2_work / "static.json", {"package": "com.app2", "findings": []})

            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)

                R.run([apk1])
                s1 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("com.app1", s1)
                self.assertNotIn("com.app2", s1)

                R.run([apk2])
                s2 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("com.app1", s2)
                self.assertIn("com.app2", s2)

    def test_re_running_app_updates_row_in_place(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()

            app1_work = work / "com.app1"
            app1_work.mkdir()
            apk1 = p / "app1.apk"
            apk1.write_bytes(b"PK...")
            (app1_work / "apk.path").write_text(str(apk1))
            C.write_json(app1_work / "inventory.json", {"package": "com.app1", "sha256": "111"})
            C.write_json(app1_work / "static.json", {"package": "com.app1", "findings": []})

            app2_work = work / "com.app2"
            app2_work.mkdir()
            apk2 = p / "app2.apk"
            apk2.write_bytes(b"PK...")
            (app2_work / "apk.path").write_text(str(apk2))
            C.write_json(app2_work / "inventory.json", {"package": "com.app2", "sha256": "222"})
            C.write_json(app2_work / "static.json", {"package": "com.app2", "findings": []})

            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)

                R.run([apk1])
                R.run([apk2])

                updated_findings = [{
                    "rule_id": "TEST-CRIT",
                    "title": "Critical Defect",
                    "severity": "critical",
                    "confidence": "confirmed",
                    "source": "static",
                    "origin": "app",
                }]
                C.write_json(app1_work / "static.json", {"package": "com.app1", "findings": updated_findings})

                R.run([apk1])
                s3 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("com.app1", s3)
                self.assertIn("com.app2", s3)
                self.assertIn("critical", s3.lower())

    def test_carried_over_summary_rows_are_labelled_from_previous_run(self):
        """Rows kept for apps not re-rendered this run must be identifiable."""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()

            apk_paths = {}
            for app in ("com.app1", "com.app2"):
                app_work = work / app
                app_work.mkdir()
                apk = p / f"{app}.apk"
                apk.write_bytes(b"PK...")
                (app_work / "apk.path").write_text(str(apk))
                C.write_json(app_work / "inventory.json", {"package": app, "sha256": app})
                C.write_json(app_work / "static.json", {"package": app, "findings": []})
                apk_paths[app] = apk

            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)

                def row_for(text, app):
                    return next(line for line in text.splitlines() if line.startswith(f"| {app} |"))

                R.run([apk_paths["com.app1"]])
                s1 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertNotIn("_(from previous run)_", s1)

                # app1 is carried into app2's run: labelled, app2 fresh.
                R.run([apk_paths["com.app2"]])
                s2 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("_(from previous run)_", row_for(s2, "com.app1"))
                self.assertNotIn("_(from previous run)_", row_for(s2, "com.app2"))

                def note_for(text, app):
                    notes_part = text.split("### Stage coverage notes")[-1]
                    return next(line for line in notes_part.splitlines() if line.startswith(f"- `{app}`:"))

                # The carried app's note is labelled; the fresh app's note is
                # not (asserted per app, not on the whole notes tail).
                self.assertIn("_(from previous run)_", note_for(s2, "com.app1"))
                self.assertNotIn("_(from previous run)_", note_for(s2, "com.app2"))

                # Re-rendering refreshes the row and drops the label.
                R.run([apk_paths["com.app1"]])
                s3 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertNotIn("_(from previous run)_", row_for(s3, "com.app1"))
                self.assertNotIn("_(from previous run)_", note_for(s3, "com.app1"))
                # app2 is carried a second time: row and note each labelled
                # exactly once (no marker accumulation across carries).
                self.assertEqual(row_for(s3, "com.app2").count("_(from previous run)_"), 1)
                self.assertEqual(note_for(s3, "com.app2").count("_(from previous run)_"), 1)

    def test_carried_row_survives_deleted_work_dir(self):
        """A carried row comes from the previous summary, not from disk state."""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()

            app_work = work / "com.app1"
            app_work.mkdir()
            apk1 = p / "app1.apk"
            apk1.write_bytes(b"PK...")
            (app_work / "apk.path").write_text(str(apk1))
            C.write_json(app_work / "inventory.json", {"package": "com.app1", "sha256": "111"})
            C.write_json(app_work / "static.json", {"package": "com.app1", "findings": []})

            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)

                R.run([apk1])
                # The app's work dir is gone (cleaned or moved); its summary
                # row must survive as a labelled carried row, not vanish.
                shutil.rmtree(app_work)
                apk2 = p / "app2.apk"
                apk2.write_bytes(b"PK...")
                app2_work = work / "com.app2"
                app2_work.mkdir()
                (app2_work / "apk.path").write_text(str(apk2))
                C.write_json(app2_work / "inventory.json", {"package": "com.app2", "sha256": "222"})
                C.write_json(app2_work / "static.json", {"package": "com.app2", "findings": []})
                R.run([apk2])
                s2 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                row1 = next(line for line in s2.splitlines() if line.startswith("| com.app1 |"))
                self.assertIn("_(from previous run)_", row1)

    def test_coverage_notes_merge_and_stale_removal(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()

            app1_work = work / "com.app1"
            app1_work.mkdir()
            apk1 = p / "app1.apk"
            apk1.write_bytes(b"PK...")
            (app1_work / "apk.path").write_text(str(apk1))
            C.write_json(app1_work / "inventory.json", {"package": "com.app1", "sha256": "111"})
            C.write_json(app1_work / "static.json", {"package": "com.app1", "findings": []})
            C.record_stage_status(app1_work, "dynamic", "not_run", "no device")

            app2_work = work / "com.app2"
            app2_work.mkdir()
            apk2 = p / "app2.apk"
            apk2.write_bytes(b"PK...")
            (app2_work / "apk.path").write_text(str(apk2))
            C.write_json(app2_work / "inventory.json", {"package": "com.app2", "sha256": "222"})
            C.write_json(app2_work / "static.json", {"package": "com.app2", "findings": []})

            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)

                # 1. Run app1: coverage note for app1 should be present
                R.run([apk1])
                s1 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("### Stage coverage notes", s1)
                self.assertIn("`com.app1`: not run: ", s1)
                self.assertIn("dynamic (no device)", s1)

                # 2. Run app2: app1 note should still be preserved
                R.run([apk2])
                s2 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("com.app1", s2)
                self.assertIn("com.app2", s2)
                self.assertIn("`com.app1`: not run: ", s2)

                # 3. Simulate all stages ran for app1
                for st in ("inventory", "static", "sca", "mobsf", "dynamic"):
                    C.record_stage_status(app1_work, st, "ok")
                clean_status = {st: {"stage": st, "ran": True} for st in COV.STAGES}
                with mock.patch("lib.coverage.stage_status", return_value=clean_status):
                    R.run([apk1])
                s3 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("com.app1", s3)
                notes_part = s3.split("### Stage coverage notes")[-1] if "### Stage coverage notes" in s3 else ""
                self.assertNotIn("`com.app1`", notes_part)

    def test_rowless_summary_with_parsable_notes_warns_about_lost_rows(self):
        """No parsable application rows must be disclosed even when notes parse."""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_work = work / "com.app1"
            app_work.mkdir()
            apk = p / "app1.apk"
            apk.write_bytes(b"PK...")
            (app_work / "apk.path").write_text(str(apk))
            C.write_json(app_work / "inventory.json", {"package": "com.app1", "sha256": "111"})
            C.write_json(app_work / "static.json", {"package": "com.app1", "findings": []})
            # Damaged SUMMARY: application table header gone, but one valid
            # note line survives — the row loss must still be disclosed.
            (reports / "SUMMARY.md").write_text(
                "### Stage coverage notes\n\n- `com.app0`: not run: static\n",
                encoding="utf-8",
            )
            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    R.run([apk])
                self.assertIn("no parsable application rows", buf.getvalue())

    def test_carried_ragged_row_is_repaired_and_labelled(self):
        """A carried row without a closing pipe still ends as a well-formed row."""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_work = work / "com.app1"
            app_work.mkdir()
            apk = p / "app1.apk"
            apk.write_bytes(b"PK...")
            (app_work / "apk.path").write_text(str(apk))
            C.write_json(app_work / "inventory.json", {"package": "com.app1", "sha256": "111"})
            C.write_json(app_work / "static.json", {"package": "com.app1", "findings": []})
            # Hand-edited SUMMARY: a complete-but-ragged carried row (no
            # closing pipe, so one cell short of the 7-cell header).
            (reports / "SUMMARY.md").write_text(
                "# Engagement Summary\n\n"
                "| Application | Risk | Critical | High | Medium | Total | Coverage |\n"
                "|---|---|---|---|---|---|---|\n"
                "| com.app0 | 10/100 (good) | 0 | 0 | 0 | 0 | static ok\n",
                encoding="utf-8",
            )
            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)
                R.run([apk])
                s2 = (reports / "SUMMARY.md").read_text(encoding="utf-8")
                row0 = next(line for line in s2.splitlines() if line.startswith("| com.app0 |"))
                self.assertTrue(row0.endswith("|"), row0)
                self.assertEqual(len([c for c in row0.split("|") if c.strip() != ""]), 7)
                self.assertIn("_(from previous run)_", row0)

    def test_unreadable_existing_summary_handled_gracefully(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()

            app1_work = work / "com.app1"
            app1_work.mkdir()
            apk1 = p / "app1.apk"
            apk1.write_bytes(b"PK...")
            (app1_work / "apk.path").write_text(str(apk1))
            C.write_json(app1_work / "inventory.json", {"package": "com.app1", "sha256": "111"})
            C.write_json(app1_work / "static.json", {"package": "com.app1", "findings": []})

            summary = reports / "SUMMARY.md"
            summary.write_text("Malformed content without table\n### Stage coverage notes\nmalformed note line\n", encoding="utf-8")

            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)

                rc = R.run([apk1])
                self.assertEqual(rc, 0)
                content = summary.read_text(encoding="utf-8")
                self.assertIn("| Application |", content)
                self.assertIn("com.app1", content)


class TestRenderAppResult(unittest.TestCase):
    def setUp(self):
        C.load_config()
        self._orig_config = copy.deepcopy(C.CONFIG)

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._orig_config)

    def _seed_mixed_population(self, work: Path, pkg: str) -> Path:
        """Defect + positive control + third-party + refuted finding on disk."""
        app_work = work / pkg
        app_work.mkdir(parents=True)
        apk = work.parent / "app.apk"
        apk.write_bytes(b"PK...")
        (app_work / "apk.path").write_text(str(apk))
        C.write_json(app_work / "inventory.json", {"package": pkg, "sha256": "abc"})
        C.write_json(app_work / "static.json", {
            "package": pkg,
            "findings": [
                {"rule_id": "NET-CLEARTEXT", "title": "Cleartext HTTP",
                 "severity": "high", "confidence": "likely",
                 "masvs": "MASVS-NETWORK-1", "evidence": "http://api.example.test",
                 "location": "com/example/A.java:1"},
                {"rule_id": "MANIFEST-PINNING", "title": "Certificate pinning configured",
                 "severity": "info", "confidence": "confirmed",
                 "masvs": "MASVS-NETWORK-2", "evidence": "pin-set configured",
                 "location": "res/xml/network_security_config.xml"},
                {"rule_id": "MANIFEST-EXPORTED", "title": "Exported SDK receiver",
                 "severity": "medium", "confidence": "likely",
                 "masvs": "MASVS-PLATFORM-1", "evidence": "exported SDK receiver",
                 "location": "AndroidManifest.xml:20", "origin": "sdk",
                 "sdk_package": "com.analytics.sdk"},
                {"rule_id": "NET-TRUST-ALL", "title": "Permissive TrustManager",
                 "severity": "high", "confidence": "likely",
                 "masvs": "MASVS-NETWORK-3", "evidence": "Custom TrustManager",
                 "location": "com/example/Pin.java:3",
                 "arbitration": {"state": "refuted_by_observation"}},
            ],
        })
        return apk

    def test_positive_controls_are_defects_nowhere(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            apk = self._seed_mixed_population(work, "com.example.mixed")

            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)

                res_md = R.render_app(apk)
                md = res_md.path.read_text(encoding="utf-8")
                sec1 = md.split("## 1. Summary", 1)[1].split("### 1.1", 1)[0]
                # The positive control is a defensive control, not a defect: it
                # is absent from the §1 severity counts ...
                self.assertIn("| High | 1 |", sec1)
                self.assertIn("| Informational | 0 |", sec1)
                # ... absent from the §4 finding blocks ...
                sec4 = md.split("## 4. Findings", 1)[1].split("## 5. Methodology", 1)[0]
                self.assertIn("NET-CLEARTEXT", sec4)
                self.assertNotIn("MANIFEST-PINNING", sec4)
                # ... present in §3 positive controls ...
                sec3 = md.split("## 3. Positive controls / public configuration", 1)[1].split("## 4.", 1)[0]
                self.assertIn("Certificate pinning configured", sec3)
                # ... and §2 still reports the control as an observed strength.
                sec2 = md.split("## 2. Coverage by MASVS control", 1)[1].split("## 3.", 1)[0]
                self.assertIn("| MASVS-NETWORK-2 | 0 | Informational | positive |", sec2)
                # The §1/score relationship is self-describing next to the score.
                self.assertIn("Population: §1 counts primary defects only (1 above)", sec1)

                res_json = R.render_app(apk, fmt="json")
                doc = json.loads(res_json.path.read_text(encoding="utf-8"))
                self.assertEqual([f["rule_id"] for f in doc["findings"]], ["NET-CLEARTEXT"])
                self.assertEqual([f["rule_id"] for f in doc["positives"]], ["MANIFEST-PINNING"])

                res_compact = R.render_app(apk, fmt="json", compact_json=True)
                compact_doc = json.loads(res_compact.path.read_text(encoding="utf-8"))
                listed = ([f["rule_id"] for f in compact_doc["findings"]]
                          + [f["rule_id"] for f in compact_doc["positives"]])
                self.assertEqual(listed.count("MANIFEST-PINNING"), 1)
                self.assertEqual(listed.count("NET-CLEARTEXT"), 1)

    def test_render_app_returns_render_result_and_properties(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()

            app_work = work / "com.test"
            app_work.mkdir()
            apk = p / "test.apk"
            apk.write_bytes(b"PK...")
            (app_work / "apk.path").write_text(str(apk))
            C.write_json(app_work / "inventory.json", {"package": "com.test", "sha256": "abc"})
            C.write_json(app_work / "static.json", {"package": "com.test", "findings": []})

            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)

                res = R.render_app(apk)
                self.assertIsInstance(res, tuple)
                self.assertEqual(res.path, res[0])
                self.assertEqual(res.findings, res[1])
                self.assertTrue(res.path.exists())
                self.assertTrue(len(res.path.read_text(encoding="utf-8")) > 0)

                res2 = R.render_app(apk)
                self.assertEqual(res2.path, res.path)
                self.assertEqual(res2.findings, res.findings)

    def test_run_reuses_findings_without_second_load(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()

            app_work = work / "com.test"
            app_work.mkdir()
            apk = p / "test.apk"
            apk.write_bytes(b"PK...")
            (app_work / "apk.path").write_text(str(apk))
            C.write_json(app_work / "inventory.json", {"package": "com.test", "sha256": "abc"})
            C.write_json(app_work / "static.json", {"package": "com.test", "findings": []})

            with mock.patch.dict("os.environ", {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                C.CONFIG.setdefault("paths", {})["work"] = str(work)
                C.CONFIG.setdefault("paths", {})["reports"] = str(reports)

                with mock.patch.object(RV, "load_findings_with_diagnostics",
                                       wraps=RV.load_findings_with_diagnostics) as spy_lf:
                    rc = R.run([apk])
                    self.assertEqual(rc, 0)
                    # One load per run: the render driver builds the view model
                    # once and the summary/gates reuse its populations.
                    self.assertEqual(spy_lf.call_count, 1)


class TestReportRenderers(unittest.TestCase):
    """Report renderer interface and multi-format output tests."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()
        self.td = tempfile.TemporaryDirectory()
        self.p = Path(self.td.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def test_render_dispatch_and_formats(self):
        findings = [
            {
                "rule_id": "TEST-RULE-1",
                "title": "Sample Finding",
                "severity": "high",
                "confidence": "likely",
                "evidence": "http://example.com/api",
                "location": "com/example/Foo.java:42",
                "description": "Sample description",
                "remediation": "Sample remediation",
            }
        ]
        context = {"pkg": "com.example.app", "sev_table": "| High | 1 |"}

        # Markdown
        md = R.render(findings, fmt="markdown", context=context)
        self.assertIn("com.example.app", md)

        # JSON
        json_str = R.render(findings, fmt="json", context=context)
        parsed = json.loads(json_str)
        self.assertEqual(parsed["metadata"]["pkg"], "com.example.app")
        self.assertEqual(len(parsed["findings"]), 1)

        # HTML
        html_str = R.render(findings, fmt="html", context=context)
        self.assertIn("<!DOCTYPE html>", html_str)
        self.assertIn("com.example.app", html_str)

        # SARIF
        sarif_str = R.render(findings, fmt="sarif", context=context)
        sarif_doc = json.loads(sarif_str)
        self.assertEqual(sarif_doc["version"], "2.1.0")
        self.assertEqual(sarif_doc["runs"][0]["tool"]["driver"]["name"], "SecAudit")
        self.assertEqual(len(sarif_doc["runs"][0]["results"]), 1)
        res0 = sarif_doc["runs"][0]["results"][0]
        self.assertEqual(res0["ruleId"], "TEST-RULE-1")
        self.assertEqual(res0["level"], "error")
        self.assertEqual(res0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "com/example/Foo.java")
        self.assertEqual(res0["locations"][0]["physicalLocation"]["region"]["startLine"], 42)
        self.assertIn("primaryLocationHash", res0["partialFingerprints"])

        # Unknown format raises ValueError
        with self.assertRaises(ValueError):
            R.render(findings, fmt="unsupported_format")

    def test_posture_grade_and_legend_reach_every_score_bearing_format(self):
        findings = [{"rule_id": "TEST-RULE-1", "title": "Sample Finding",
                     "severity": "high", "confidence": "likely",
                     "evidence": "http://example.com/api",
                     "location": "com/example/Foo.java:42"}]
        context = {"pkg": "com.example.app", "sev_table": "| High | 1 |",
                   "score": 60, "rating": "acceptable"}

        md = R.render(findings, fmt="markdown", context=dict(context))
        self.assertIn("**Risk score: 60/100** — acceptable — posture grade C", md)
        self.assertIn(R.SCORE_LEGEND, md)

        # The markdown fallback also derives the grade when the caller
        # supplied only the rating.
        md_rating_only = R.render(findings, fmt="markdown", context={
            "pkg": "com.example.app", "sev_table": "| High | 1 |",
            "rating": "acceptable"})
        self.assertIn("posture grade C", md_rating_only)

        # A score without a rating renders neither a grade nor a dangling
        # grade label, and no grade is invented.
        md_score_only = R.render(findings, fmt="markdown", context={
            "pkg": "com.example.app", "sev_table": "| High | 1 |", "score": 60})
        self.assertIn("**Risk score: 60/100**", md_score_only)
        self.assertNotIn("posture grade", md_score_only)

        doc = json.loads(R.render(findings, fmt="json", context=dict(context)))
        self.assertEqual(doc["metadata"]["posture_grade"], "C")
        self.assertEqual(doc["metadata"]["score_legend"], R.SCORE_LEGEND)
        compact = json.loads(R.render_json(findings, context=dict(context),
                                           compact=True))
        self.assertEqual(compact["metadata"]["posture_grade"], "C")
        self.assertEqual(compact["metadata"]["score_legend"], R.SCORE_LEGEND)

        html_str = R.render(findings, fmt="html", context=dict(context))
        self.assertIn("posture grade C", html_str)
        self.assertIn(R.SCORE_LEGEND, html_str)

        # SARIF has no place for the aggregate score presentation.
        sarif_doc = json.loads(R.render(findings, fmt="sarif", context=dict(context)))
        sarif_text = json.dumps(sarif_doc)
        self.assertNotIn("posture grade", sarif_text)
        self.assertNotIn(R.SCORE_LEGEND, sarif_text)
        self.assertNotIn("posture_grade", sarif_doc["runs"][0].get("properties", {}))

    def test_report_labels_low_score_without_critical_findings(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_dir = work / "com.example.scored"
            app_dir.mkdir()
            apk = p / "scored.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json",
                         {"package": "com.example.scored", "sha256": "abc"})
            # The high and medium caps (50 + 25) drive the weighted score
            # below 30 while the report contains no critical finding.
            findings = (
                [{"rule_id": f"HIGH-{i}", "title": f"High {i}",
                  "severity": "high", "confidence": "confirmed",
                  "evidence": f"high {i}", "location": f"H{i}.java"}
                 for i in range(100)]
                + [{"rule_id": f"MED-{i}", "title": f"Medium {i}",
                    "severity": "medium", "confidence": "confirmed",
                    "evidence": f"medium {i}", "location": f"M{i}.java"}
                   for i in range(100)]
            )
            C.write_json(app_dir / "static.json",
                         {"package": "com.example.scored", "findings": findings})
            score, rating = R._score(findings)
            self.assertLess(score, 30)
            self.assertEqual(rating, "critical (score)")
            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            res = R.render_app(apk, cfg=cfg, fmt="markdown")
            text = res.path.read_text(encoding="utf-8")
            self.assertIn(f"**Risk score: {score}/100** — {rating}", text)
            self.assertNotIn(f"**Risk score: {score}/100** — critical\n", text)

    def test_sarif_schema_validation(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")

        schema_path = ROOT / "audit" / "schemas" / "sarif-schema-2.1.0.json"
        self.assertTrue(schema_path.exists(), f"Vendored official SARIF 2.1.0 schema missing at {schema_path}")
        sarif_schema = C.read_json(schema_path)

        findings = [
            {"rule_id": "RULE-A", "title": "Critical A", "severity": "critical", "location": "A.java:10"},
            {"rule_id": "RULE-B", "title": "High B", "severity": "high", "location": "B.java:20"},
            {"rule_id": "RULE-C", "title": "Medium C", "severity": "medium", "location": "C.java:30"},
            {"rule_id": "RULE-D", "title": "Low D", "severity": "low", "location": "D.java:40"},
            {"rule_id": "RULE-E", "title": "Info E", "severity": "info", "location": "E.java:50"},
        ]
        sarif_str = R.render_sarif(findings)
        doc = json.loads(sarif_str)
        jsonschema.validate(instance=doc, schema=sarif_schema)

    def test_sarif_preserves_uri_with_port_and_validates_schema(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")

        schema_path = ROOT / "audit" / "schemas" / "sarif-schema-2.1.0.json"
        sarif_schema = C.read_json(schema_path)
        findings = [
            {
                "rule_id": "DYN-NET-CLEARTEXT",
                "title": "Cleartext HTTP",
                "severity": "high",
                "location": "http://10.0.2.2:8080",
            },
            {
                "rule_id": "NET-TLS",
                "title": "HTTPS endpoint",
                "severity": "info",
                "locations": [
                    {"file": "https://api.example.com:8443"},
                    {"file": "ws://localhost:9000"},
                    {"file": "content://com.example.provider/items:123"},
                    {"file": "  src/App.java:42  "},
                ],
            },
        ]
        doc = json.loads(R.render_sarif(findings))
        jsonschema.validate(instance=doc, schema=sarif_schema)

        results = doc["runs"][0]["results"]
        loc0 = results[0]["locations"][0]["physicalLocation"]
        self.assertEqual(loc0["artifactLocation"]["uri"], "http://10.0.2.2:8080")
        self.assertNotIn("region", loc0)

        locs1 = [ln["physicalLocation"] for ln in results[1]["locations"]]
        self.assertEqual(locs1[0]["artifactLocation"]["uri"], "https://api.example.com:8443")
        self.assertNotIn("region", locs1[0])
        self.assertEqual(locs1[1]["artifactLocation"]["uri"], "ws://localhost:9000")
        self.assertNotIn("region", locs1[1])
        self.assertEqual(locs1[2]["artifactLocation"]["uri"], "content://com.example.provider/items:123")
        self.assertNotIn("region", locs1[2])
        self.assertEqual(locs1[3]["artifactLocation"]["uri"], "src/App.java")
        self.assertEqual(locs1[3]["region"]["startLine"], 42)

    def test_sarif_render_validates_against_the_vendored_schema(self):
        """Every rendered SARIF document is schema-valid, as the SBOM stage's is.

        The validator is cached and per-process, so re-rendering the same
        findings must not accumulate errors (a stale cached validator would
        look like "the schema says this is invalid" on a document that JSON
        round-trips fine).
        """
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")

        findings = [
            {"rule_id": "RULE-A", "title": "Critical A", "severity": "critical",
             "location": "A.java:10"},
            {"rule_id": "DYN-NET-CLEARTEXT", "title": "Cleartext HTTP",
             "severity": "high", "location": "http://10.0.2.2:8080"},
            {"rule_id": "WEB-SSL-ERROR", "title": "TLS error",
             "severity": "critical", "confidence": "likely",
             "evidence": "handler.proceed()", "snippet": "handler.proceed();"},
        ]
        for _ in range(3):
            doc = json.loads(R.render_sarif(findings))
            schema = C.read_json(R.SARIF_SCHEMA)
            jsonschema.validate(instance=doc, schema=schema)

    def test_sarif_write_refuses_an_invalid_document(self):
        """A broken document is refused, never written as if it were valid."""
        from lib import report_render as RR

        bad = {"version": "2.1.0", "runs": [{"results": [{"notAResult": True}]}]}
        errors = RR._validate_sarif(bad)
        self.assertTrue(errors, "the validator must reject a structurally invalid run")
        with mock.patch.object(RR, "_validate_sarif", return_value=errors):
            with self.assertRaises(R.SarifValidationError) as ctx:
                RR.render_sarif([{"rule_id": "X", "title": "T", "severity": "high",
                                  "location": "X.java"}])
        self.assertIn("SARIF report failed schema validation", str(ctx.exception))
        # The message names the failing path, not just "invalid".
        self.assertIn("runs", str(ctx.exception))
        # Nothing is written by the failed render: the stage records the error.
        self.assertEqual(RR._validate_sarif({"version": "2.1.0", "runs": []}), [])

    def test_sarif_validation_error_names_the_vendored_schema_path(self):
        from lib import report_render as RR

        self.assertEqual(RR.SARIF_SCHEMA.name, "sarif-schema-2.1.0.json")
        self.assertTrue(RR.SARIF_SCHEMA.is_file())
        # A missing/corrupt schema is a packaging error, reported as such.
        with mock.patch.object(RR, "SARIF_SCHEMA", RR.SARIF_SCHEMA.with_name("nope.json")):
            with self.assertRaises(R.SarifValidationError) as ctx:
                RR._validate_sarif({"version": "2.1.0", "runs": []})
        self.assertIn("SARIF schema unavailable", str(ctx.exception))

    def test_sarif_validator_refuses_an_unexpected_schema_identity(self):
        """A swapped schema file must not silently redefine "valid SARIF"."""
        from lib import report_render as RR

        real = json.loads(RR.SARIF_SCHEMA.read_text(encoding="utf-8"))
        self.assertTrue(str(real.get("$id") or "").endswith("sarif-schema-2.1.0.json"),
                        real.get("$id"))
        swapped = dict(real, **{"$id": "https://example.invalid/not-sarif.json"})
        # The compiled validator is cached, so start from an empty cache.
        with mock.patch.dict(RR._SARIF_VALIDATORS, {}, clear=True), \
             mock.patch.object(RR.json, "loads", return_value=swapped):
            with self.assertRaises(R.SarifValidationError) as ctx:
                RR._validate_sarif({"version": "2.1.0", "runs": []})
        self.assertIn("not 2.1.0", str(ctx.exception))
        # A v2.0.0 document renamed to the 2.1.0 filename is still not SARIF
        # 2.1.0: the schema's own version claim is checked too.
        relabelled = dict(real, **{"title": "SARIF Version 2.0.0 JSON Schema"})
        with mock.patch.dict(RR._SARIF_VALIDATORS, {}, clear=True), \
             mock.patch.object(RR.json, "loads", return_value=relabelled):
            with self.assertRaises(R.SarifValidationError):
                RR._validate_sarif({"version": "2.1.0", "runs": []})
        # A real validation still works afterwards (cache repopulated).
        self.assertEqual(RR._validate_sarif({"version": "2.1.0", "runs": []}), [])

    def test_report_render_imports_without_jsonschema(self):
        """lib.report must not require a SARIF-only dependency to import.

        jsonschema is imported lazily inside the validators (report_render and
        schema._validator): without this, every markdown/JSON/HTML consumer of
        ``lib.report`` would need it just to load the module, and the graceful
        "schema unavailable" path could never be reached (the ImportError
        would fire first).  The block is the portable ``sys.modules[name] =
        None`` idiom: the previous meta_path finder probe relied on the
        legacy ``find_module`` protocol, which 3.12+ never calls - the
        blocker went inert there and the test passed vacuously while the
        module-level import the probe exists to catch was real (found while
        screening the P09 Python matrix, where 3.11 faithfully propagated the
        blocker's ImportError).
        """
        import subprocess

        probe = "\n".join([
            "import sys",
            f"sys.path.insert(0, {str(ROOT / 'audit')!r})",
            "sys.modules['jsonschema'] = None",
            "from lib import report_render as RR",
            "from lib import report as R",
            "print('imported', bool(R.SARIF_SCHEMA))",
        ])
        res = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("imported True", res.stdout)

    def test_one_invalid_app_does_not_abort_reporting_for_the_others(self):
        """A schema-invalid document refuses that app, not the whole run.

        Previously an uncaught SarifValidationError escaped render_app() and
        the per-app loop, so a single finding with a broken URI meant no
        report at all - and no SUMMARY - for any app.
        """
        from lib import report_render as RR

        good_apk, bad_apk, cfg = self._two_workdirs_one_failing_sarif()
        with mock.patch.object(RR, "render_sarif", side_effect=RR.SarifValidationError("boom")):
            rc = R.run([bad_apk], fail_on=None, cfg=cfg, fmt="sarif")
        self.assertEqual(rc, 1, "the app that failed to render must fail the run")
        reports_dir = Path(cfg.get("paths.reports"))
        self.assertFalse((reports_dir / "com.example.app-report.sarif").exists(),
                         "nothing is written for a refused app")

        # Now fail validation only for the one app whose SARIF is broken: the
        # healthy app must still render and land in the summary.
        def _validate(doc):
            pkg = (((doc.get("runs") or [{}])[0].get("properties") or {}).get("package"))
            return ["runs.0.properties.package: simulated invalid URI"] if pkg == "com.example.app" else []

        with mock.patch.object(RR, "_validate_sarif", side_effect=_validate):
            rc = R.run([bad_apk, good_apk], cfg=cfg, fmt="sarif")
        self.assertEqual(rc, 1, "a partial report must not exit 0")
        summary = (reports_dir / "SUMMARY.md").read_text(encoding="utf-8")
        self.assertIn("good.example", summary, "the healthy app must still be reported")
        self.assertTrue((reports_dir / "good.example-report.sarif").exists())
        self.assertFalse((reports_dir / "com.example.app-report.sarif").exists())

    def test_missing_vendored_schema_refuses_apps_instead_of_aborting(self):
        """A packaging error is loud and per-app, not a stage abort.

        An incomplete checkout / broken CI cache removes the schema file.  The
        error is a SarifValidationError like any other, so each app is refused
        with a message naming the missing file, nothing unvalidated is written,
        and the run exits 1 - it does not raise past run() and kill the stage.
        Degrading to an accept-everything validator would instead write SARIF
        that only looks validated.
        """
        from lib import report_render as RR

        good_apk, bad_apk, cfg = self._two_workdirs_one_failing_sarif()
        reports_dir = Path(cfg.get("paths.reports"))
        missing = RR.SARIF_SCHEMA.with_name("sarif-schema-missing.json")
        with mock.patch.object(RR, "SARIF_SCHEMA", missing), \
             mock.patch.dict(RR._SARIF_VALIDATORS, {}, clear=True):
            rc = R.run([bad_apk, good_apk], cfg=cfg, fmt="sarif")
        self.assertEqual(rc, 1)
        self.assertEqual(list(reports_dir.glob("*.sarif")), [],
                         "no unvalidated SARIF may be written")
        self.assertFalse((reports_dir / "SUMMARY.md").exists())

    def _two_workdirs_one_failing_sarif(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        work, reports = root / "work", root / "reports"
        work.mkdir()
        reports.mkdir()
        cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
        paths = []
        for slug, pkg in (("com.example.app", "com.example.app"),
                          ("good.example", "good.example")):
            app = work / slug
            app.mkdir()
            apk = root / f"{slug}.apk"
            apk.write_bytes(b"PK\x03\x04")
            (app / "apk.path").write_text(str(apk), encoding="utf-8")
            C.write_json(app / "inventory.json", {"package": pkg})
            C.write_json(app / "static.json", {"package": pkg, "findings": [
                {"rule_id": "WEB-SSL-ERROR", "title": "WebView proceeds through TLS errors",
                 "severity": "critical", "confidence": "likely",
                 "evidence": "handler.proceed()",
                 "location": "W.java:10", "sources": ["static"]},
            ]})
            paths.append(apk)
        return paths[0], paths[1], cfg

    def test_report_formats_redact_secrets(self):
        token = "ghp_123456789012345678901234567890123456"
        zap_url = f"https://example.com/callback?token={token}"
        findings = [{
            "rule_id": "TEST-REDACT",
            "title": f"Proxy Alert with secret {token}",
            "severity": "high",
            "confidence": "likely",
            "evidence": f"Request URL: {zap_url}",
            "location": zap_url,
            "snippet": f"token = '{token}'",
        }]
        for fmt in ("markdown", "html", "json", "sarif"):
            rendered = R.render(findings, fmt=fmt)
            self.assertNotIn(token, rendered, f"Secret token leaked in {fmt} format")
            self.assertIn("[REDACTED]", rendered, f"Redaction marker missing in {fmt} format")

        # End-to-end render_app test with suppressed finding, lead, and ZAP alert containing secret
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_dir = work / "com.example.app"
            app_dir.mkdir()
            apk = p / "app.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json", {"package": "com.example.app", "sha256": "abc"})

            active_findings = [
                {"rule_id": "ACTIVE-FINDING", "title": f"Active {token}", "severity": "high", "confidence": "confirmed",
                 "evidence": f"URL {zap_url}", "location": zap_url, "snippet": f"sec={token}"},
                {"rule_id": "SUPPRESSED-FINDING", "title": f"Suppressed {token}", "severity": "critical", "confidence": "confirmed",
                 "suppressed": True, "suppression": {"reason": f"accepted {token}", "by": "owner", "date": "2026-01-01"},
                 "evidence": f"secret {token}", "location": zap_url},
                {"rule_id": "LEAD-FINDING", "title": f"Lead {token}", "severity": "low", "confidence": "potential",
                 "evidence": f"lead {token}", "location": zap_url, "note": f"check {token}"},
            ]
            C.write_json(app_dir / "static.json", {"package": "com.example.app", "findings": active_findings})

            zap_dir = app_dir / "dynamic" / "zap"
            zap_dir.mkdir(parents=True)
            C.write_json(zap_dir / "zap_passive.json", {"alerts": [
                {"alert": f"Alert {token}", "risk": "Medium", "url": zap_url, "evidence": f"param {token}"}
            ]})

            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            for fmt, _ext in (("markdown", "md"), ("html", "html"), ("json", "json"), ("sarif", "sarif")):
                res = R.render_app(apk, cfg=cfg, fmt=fmt)
                content = res.path.read_text(encoding="utf-8")
                self.assertNotIn(token, content, f"Secret token leaked in render_app output for {fmt}")

            # Inspect JSON report structure specifically
            json_report = json.loads((reports / "com.example.app-report.json").read_text(encoding="utf-8"))
            self.assertNotIn("suppressed_findings", json_report.get("metadata", {}))
            self.assertNotIn("potential_leads", json_report.get("metadata", {}))
            meta_str = json.dumps(json_report.get("metadata", {}))
            self.assertNotIn(token, meta_str)
            suppressed_str = json.dumps(json_report.get("suppressed", []))
            self.assertNotIn(token, suppressed_str)
            leads_str = json.dumps(json_report.get("leads", []))
            self.assertNotIn(token, leads_str)
            findings_str = json.dumps(json_report.get("findings", []))
            self.assertNotIn(token, findings_str)

            # Also check exported reports/<slug>-findings.json
            exp_findings = (reports / "com.example.app-findings.json").read_text(encoding="utf-8")
            self.assertNotIn(token, exp_findings)

    def test_json_and_sarif_curated_findings_and_include_potential(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_dir = work / "com.example.app"
            app_dir.mkdir()
            apk = p / "app.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json", {"package": "com.example.app", "sha256": "abc"})
            findings = [
                {"rule_id": "ACTIVE-HIGH", "title": "Active High", "severity": "high", "confidence": "confirmed", "location": "A.java:1"},
                {"rule_id": "SUPPRESSED-CRIT", "title": "Suppressed Crit", "severity": "critical", "confidence": "confirmed", "suppressed": True, "location": "B.java:2"},
                {"rule_id": "LEAD-LOW", "title": "Lead Low", "severity": "low", "confidence": "potential", "location": "C.java:3"},
            ]
            C.write_json(app_dir / "static.json", {"package": "com.example.app", "findings": findings})

            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            # Default (include_potential=False): suppressed and lead excluded from primary findings
            res_json = R.render_app(apk, cfg=cfg, fmt="json", include_potential=False)
            json_doc = json.loads(res_json.path.read_text())
            primary_ids = [f["rule_id"] for f in json_doc["findings"]]
            self.assertIn("ACTIVE-HIGH", primary_ids)
            self.assertNotIn("SUPPRESSED-CRIT", primary_ids)
            self.assertNotIn("LEAD-LOW", primary_ids)

            res_sarif = R.render_app(apk, cfg=cfg, fmt="sarif", include_potential=False)
            sarif_doc = json.loads(res_sarif.path.read_text())
            sarif_by_id = {r["ruleId"]: r for r in sarif_doc["runs"][0]["results"]}
            self.assertIn("ACTIVE-HIGH", sarif_by_id)
            self.assertEqual(sarif_by_id["ACTIVE-HIGH"]["kind"], "fail")
            # Accepted-risk suppressions now reach SARIF as externally
            # suppressed results, so a SARIF-only consumer no longer reads an
            # accepted risk as an absent finding.  They stay out of the
            # JSON/markdown *findings* lists above.
            self.assertIn("SUPPRESSED-CRIT", sarif_by_id)
            self.assertEqual(sarif_by_id["SUPPRESSED-CRIT"]["suppressions"][0]["kind"], "external")
            self.assertIn("LEAD-LOW", sarif_by_id)
            self.assertEqual(sarif_by_id["LEAD-LOW"]["kind"], "review")

            # With include_potential=True: lead is included in primary findings, suppressed remains excluded
            res_json_pot = R.render_app(apk, cfg=cfg, fmt="json", include_potential=True)
            json_pot_doc = json.loads(res_json_pot.path.read_text())
            primary_pot_ids = [f["rule_id"] for f in json_pot_doc["findings"]]
            self.assertIn("ACTIVE-HIGH", primary_pot_ids)
            self.assertIn("LEAD-LOW", primary_pot_ids)
            self.assertNotIn("SUPPRESSED-CRIT", primary_pot_ids)

            res_sarif_pot = R.render_app(apk, cfg=cfg, fmt="sarif", include_potential=True)
            sarif_pot_doc = json.loads(res_sarif_pot.path.read_text())
            sarif_pot_by_id = {r["ruleId"]: r for r in sarif_pot_doc["runs"][0]["results"]}
            self.assertIn("ACTIVE-HIGH", sarif_pot_by_id)
            self.assertIn("LEAD-LOW", sarif_pot_by_id)
            self.assertEqual(sarif_pot_by_id["LEAD-LOW"]["kind"], "fail")
            # The suppressed row is present in SARIF (population != suppression),
            # while it stays out of the JSON findings list above.
            self.assertEqual(sarif_pot_by_id["SUPPRESSED-CRIT"]["suppressions"][0]["kind"], "external")

    def test_static_findings_never_claim_runtime_call_and_masvs_table_uses_primary_only(self):
        static_method = {
            "rule_id": "NET-TRUST-ALL",
            "title": "TLS trust",
            "severity": "critical",
            "masvs": "MASVS-NETWORK-2",
            "confidence": "likely",
            "evidence": "1 occurrence",
            "location": "Net.java:10",
            "source": "static",
            "cls": "com.example.Net",
            "method": "checkServerTrusted",
        }
        static_cls = {
            "rule_id": "MANIFEST-EXPORTED-NO-PERM",
            "title": "Exported component",
            "severity": "high",
            "masvs": "MASVS-PLATFORM-2",
            "confidence": "confirmed",
            "evidence": "service .SyncService",
            "location": "AndroidManifest.xml",
            "source": "static",
            "cls": "com.example.SyncService",
        }
        b_m = R._block(static_method, 1)
        b_c = R._block(static_cls, 2)
        self.assertNotIn("runtime call:", b_m)
        self.assertNotIn("runtime call:", b_c)
        self.assertIn("[static call site: checkServerTrusted]", b_m)
        self.assertIn("[static class: com.example.SyncService]", b_c)

        # Positives never inflate worst severity in _masvs_table, and leads excluded in render_app §2
        tbl = R._masvs_table([
            {"rule_id": "POS-HIGH", "title": "Positive", "severity": "high", "masvs": "MASVS-STORAGE-1", "positive": True, "evidence": "e"},
            {"rule_id": "SUP-CRIT", "title": "Suppressed", "severity": "critical", "masvs": "MASVS-CRYPTO-1", "suppressed": True, "evidence": "e"},
            {"rule_id": "ACT-LOW", "title": "Active", "severity": "low", "masvs": "MASVS-CRYPTO-1", "evidence": "e"},
        ])
        self.assertIn("| MASVS-STORAGE-1 | 0 | Informational | positive |", tbl)
        self.assertIn("| MASVS-CRYPTO-1 | 1 | Low | fail |", tbl)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_dir = work / "com.example.pop"
            app_dir.mkdir()
            apk = p / "pop.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json", {"package": "com.example.pop", "sha256": "abc"})
            C.write_json(app_dir / "static.json", {
                "package": "com.example.pop",
                "findings": [
                    static_method,
                    {
                        "rule_id": "LOG-SENSITIVE",
                        "title": "Log",
                        "severity": "medium",
                        "confidence": "potential",
                        "masvs": "MASVS-PRIVACY-1",
                        "location": "Log.java:5",
                        "evidence": "Log.d",
                    },
                ],
            })
            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            md = R.render_app(apk, cfg=cfg, fmt="markdown").path.read_text()
            self.assertNotIn("runtime call:", md)
            self.assertIn("| MASVS-NETWORK-2 | 1 | Critical | fail |", md)
            self.assertNotIn("| MASVS-PRIVACY-1 |", md.split("## 2. Coverage by MASVS control", 1)[1].split("## 3.", 1)[0])
            self.assertIn("penalty=", md.split("### 1.1", 1)[0])

    def test_render_app_supports_format_extensions(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_dir = work / "com.example.app"
            app_dir.mkdir()
            apk = p / "app.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json", {"package": "com.example.app", "sha256": "abc"})
            C.write_json(app_dir / "static.json", {"package": "com.example.app", "findings": []})

            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            for fmt, ext in (("markdown", "md"), ("json", "json"), ("sarif", "sarif"), ("html", "html")):
                res = R.render_app(apk, cfg=cfg, fmt=fmt)
                self.assertTrue(res.path.name.endswith(f".{ext}"))
                self.assertTrue(res.path.exists())


class TestExecutiveSummary(unittest.TestCase):
    """Executive summary derivation: strictly report data, plain language."""

    def _finding(self, rid, sev, conf, *, cvss=None, vec=None, masvs="MASVS-NETWORK-1",
                 title=None, remediation=None):
        f = {
            "rule_id": rid, "title": title or rid, "severity": sev,
            "confidence": conf, "masvs": masvs, "evidence": f"evidence {rid}",
            "location": f"src/{rid}.java:1",
        }
        if cvss is not None:
            f["cvss"] = cvss
        if vec is not None:
            f["cvss_vector"] = vec
        if remediation is not None:
            f["remediation"] = remediation
        return f

    def _status(self, **stages):
        out = {}
        for stage, patch in stages.items():
            entry = {"stage": stage, "ran": True, "stale": False, "status": "ok"}
            entry.update(patch)
            out[stage] = entry
        return out

    def test_empty_findings_states_score_and_no_priority_actions(self):
        es = R.executive_summary(
            [], 100, "no material findings",
            self._status(static={"ran": True}, dynamic={"ran": False}))
        self.assertIn("## Executive summary", es)
        self.assertIn("risk score 100/100 — no material findings", es)
        self.assertNotIn("Highest CVSS", es)
        self.assertIn("**Priority actions:** none", es)
        self.assertIn("dynamic", es)
        self.assertIn("not evidence of safety", es)

    def test_posture_grade_and_scale_legend_beside_the_score(self):
        # The penalty-based scale must be stated wherever the executive
        # summary prints the score, so a low score cannot read as healthy.
        es = R.executive_summary([], 100, "no material findings", self._status(static={}))
        self.assertIn("no material findings (posture grade A)", es)
        self.assertIn(R.SCORE_LEGEND, es)

        es_crit = R.executive_summary([], 5, "critical", self._status(static={}))
        self.assertIn("critical (posture grade E)", es_crit)
        self.assertIn(R.SCORE_LEGEND, es_crit)

    def test_critical_findings_rank_by_severity_cvss_confidence(self):
        findings = [
            self._finding("HIGH-1", "high", "confirmed", cvss=6.0),
            self._finding("CRIT-VEC", "critical", "likely", cvss=9.1,
                          vec="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
            self._finding("INFO-1", "info", "confirmed"),
            self._finding("CRIT-PLAIN", "critical", "confirmed"),
        ]
        es = R.executive_summary(findings, 12, "critical", self._status(static={}))
        item_lines = [ln for ln in es.splitlines() if ln.startswith("- ")]
        self.assertEqual(len(item_lines), 3, "informational entries are not priority actions")
        # Order is severity, then CVSS descending, then confidence: the
        # CVSS-bearing critical first, then the CVSS-less critical, then the
        # confirmed high.
        self.assertIn("CRIT-VEC", item_lines[0])
        self.assertIn("9.1", item_lines[0])
        self.assertIn("CVSS:3.1/", item_lines[0])
        self.assertIn("CRIT-PLAIN", item_lines[1])
        self.assertIn("HIGH-1", item_lines[2])

    def test_priority_items_capped_with_pointer_to_section4(self):
        findings = [
            self._finding(f"RULE-{i}", "high", "likely", masvs=f"MASVS-CODE-{i % 4 + 1}")
            for i in range(9)
        ]
        es = R.executive_summary(findings, 40, "poor", self._status(static={}),
                                 max_priority_items=3)
        items = [ln for ln in es.splitlines() if ln.startswith("- ")]
        self.assertEqual(len(items), 3)
        self.assertIn("6 further finding(s) are itemised in §4", es)

    def test_partial_stage_coverage_caveat_names_gaps_in_plain_language(self):
        status = self._status(
            inventory={},
            static={"ran": True, "stale": True},
            sca={"ran": False, "status": "error", "reason": "dependency-check exited 2"},
            mobsf={"ran": False},
            dynamic={"ran": False},
            zap={"ran": False},
        )
        es = R.executive_summary([], 100, "no material findings", status)
        self.assertIn("2 of 6 assessment stages ran", es)
        self.assertIn("failed: sca", es)
        self.assertIn("bundled libraries were not checked", es)
        self.assertIn("the app was not exercised at runtime", es)
        self.assertIn("results for static are older than 30 days", es)
        self.assertIn("the absence of findings there is not evidence of safety", es)

    def test_highest_cvss_line_uses_resolved_pair(self):
        # A contradictory cvss/vector pair resolves to the explicit score with
        # the vector dropped, and the summary must agree with that resolution.
        findings = [
            self._finding("A", "high", "likely", cvss=7.4,
                          vec="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
        ]
        es = R.executive_summary(findings, 55, "poor", self._status(static={}))
        self.assertIn("Highest CVSS base score among the reported findings: 7.4", es)
        self.assertNotIn("CVSS:3.1/", es)

    def test_domain_rollup_counts_defects_and_positive_controls(self):
        findings = [
            self._finding("A", "high", "likely", masvs="MASVS-NETWORK-1"),
            self._finding("B", "medium", "likely", masvs="MASVS-NETWORK-2"),
            self._finding("C", "critical", "confirmed", masvs="MASVS-STORAGE-1"),
        ]
        positives = [self._finding("P", "info", "confirmed", masvs="MASVS-NETWORK-3")]
        es = R.executive_summary(findings, 20, "critical", self._status(static={}),
                                  positives=positives)
        self.assertIn("| MASVS-NETWORK | 2 | High | 1 |", es)
        self.assertIn("| MASVS-STORAGE | 1 | Critical | 0 |", es)
        self.assertIn("was not proven safe", es)

    def test_render_app_carries_section_in_markdown_and_html_not_json(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_dir = work / "com.example.exec"
            app_dir.mkdir()
            apk = p / "app.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json",
                         {"package": "com.example.exec", "sha256": "abc"})
            C.write_json(app_dir / "static.json", {"package": "com.example.exec", "findings": [
                {"rule_id": "NET-CLEARTEXT", "title": "Cleartext HTTP",
                 "severity": "high", "confidence": "likely",
                 "masvs": "MASVS-NETWORK-1", "evidence": "http://api.example.test",
                 "location": "com/example/A.java:1"},
            ]})
            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})

            md = R.render_app(apk, cfg=cfg, fmt="markdown").path.read_text(encoding="utf-8")
            self.assertIn("## Executive summary", md)
            self.assertLess(md.index("## Executive summary"), md.index("## 1. Summary"))
            self.assertIn("**Priority actions:**", md)
            self.assertIn("Cleartext HTTP", md.split("## Executive summary", 1)[1]
                          .split("## 1. Summary", 1)[0])

            html_doc = R.render_app(apk, cfg=cfg, fmt="html").path.read_text(encoding="utf-8")
            self.assertIn('<h2 id="executive-summary">Executive summary</h2>', html_doc)

            doc = json.loads(R.render_app(apk, cfg=cfg, fmt="json").path.read_text(encoding="utf-8"))
            self.assertNotIn("executive_summary", doc["metadata"])
            compact = json.loads(R.render_app(apk, cfg=cfg, fmt="json", compact_json=True)
                                 .path.read_text(encoding="utf-8"))
            self.assertNotIn("executive_summary", compact["metadata"])

    def test_domain_rows_capped_with_overflow_note(self):
        # Non-MASVS control ids group verbatim, so a pathological population
        # can mint many domain rows; the rollup must stay bounded and name
        # the overflow instead of rendering an unbounded table.
        findings = [
            self._finding(f"R{i}", "high", "likely", masvs=f"custom-control-{i + 1}")
            for i in range(15)
        ]
        es = R.executive_summary(findings, 40, "poor", self._status(static={}))
        displayed = [ln for ln in es.splitlines() if ln.startswith("| custom-control-")]
        self.assertEqual(len(displayed), 12)
        self.assertIn("(+3 further domain(s) in §2)", es)


class TestPdfExport(unittest.TestCase):
    """Opt-in PDF export: backend dispatch, honest failure, safe subprocess."""

    def setUp(self):
        self._orig_config = copy.deepcopy(C.CONFIG)
        C.load_config()

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._orig_config)

    def _apk_in(self, p: Path, pkg: str = "com.example.pdf") -> Path:
        work = p / "work"
        reports = p / "reports"
        work.mkdir(exist_ok=True)
        reports.mkdir(exist_ok=True)
        app_dir = work / pkg
        app_dir.mkdir(exist_ok=True)
        apk = p / "app.apk"
        apk.write_bytes(b"PK")
        (app_dir / "apk.path").write_text(str(apk))
        C.write_json(app_dir / "inventory.json", {"package": pkg, "sha256": "abc"})
        C.write_json(app_dir / "static.json", {"package": pkg, "findings": []})
        return apk

    def test_render_pdf_dispatches_to_injected_backend_with_html(self):
        seen: dict[str, object] = {}

        def fake_backend(html_text: str) -> bytes:
            seen["html"] = html_text
            return b"%PDF-1.7 mocked"

        data = P.render_pdf(
            [{"rule_id": "R1", "title": "T", "severity": "high",
              "confidence": "likely", "evidence": "e", "location": "A.java"}],
            context={"pkg": "com.example.app", "sev_table": "| High | 1 |"},
            backends=[fake_backend],
        )
        self.assertEqual(data, b"%PDF-1.7 mocked")
        html_text = str(seen["html"])
        self.assertIn("Content-Security-Policy", html_text)
        self.assertIn("com.example.app", html_text)

    def test_render_pdf_falls_back_when_first_backend_fails(self):
        calls: list[str] = []

        def broken(_html: str) -> bytes:
            calls.append("broken")
            raise RuntimeError("renderer exploded")

        def working(_html: str) -> bytes:
            calls.append("working")
            return b"%PDF-1.7 fallback"

        data = P.render_pdf([], context={"pkg": "x"}, backends=[broken, working])
        self.assertEqual(data, b"%PDF-1.7 fallback")
        self.assertEqual(calls, ["broken", "working"])

    def test_render_pdf_refuses_non_pdf_output(self):
        with self.assertRaises(P.PdfRenderError):
            P.render_pdf([], context={"pkg": "x"}, backends=[lambda _h: b"not a pdf"])

    def test_render_pdf_refuses_empty_output(self):
        with self.assertRaises(P.PdfRenderError):
            P.render_pdf([], context={"pkg": "x"}, backends=[lambda _h: b""])

    def test_no_backend_fails_with_actionable_guidance_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk = self._apk_in(p)
            cfg = C.Config({"paths": {"work": str(p / "work"), "reports": str(p / "reports")}})
            with mock.patch.object(P, "_weasyprint_available", return_value=False), \
                 mock.patch.object(P, "find_chromium", return_value=None):
                with self.assertRaises(P.PdfBackendUnavailable) as cm:
                    R.render_app(apk, cfg=cfg, fmt="pdf")
            msg = str(cm.exception)
            self.assertIn("secaudit[pdf]", msg)
            self.assertIn("weasyprint", msg)
            self.assertIn("Chromium", msg)
            self.assertIn("No report file was written", msg)
            self.assertFalse((p / "reports" / "com.example.pdf-report.pdf").exists())

    def test_report_run_refuses_pdf_and_exits_nonzero_without_backend(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk = self._apk_in(p, "com.example.pdfgate")
            cfg = C.Config({"paths": {"work": str(p / "work"), "reports": str(p / "reports")}})
            with mock.patch.object(P, "_weasyprint_available", return_value=False), \
                 mock.patch.object(P, "find_chromium", return_value=None):
                rc = R.run([apk], fmt="pdf", cfg=cfg)
            self.assertEqual(rc, 1)
            self.assertFalse((p / "reports" / "com.example.pdfgate-report.pdf").exists())
            # The per-target outcome records the refusal honestly; the stored
            # reason is capped, so the leading actionable part must survive.
            outcomes = getattr(rc, "outcomes", ())
            self.assertEqual(len(outcomes), 1)
            self.assertEqual(outcomes[0].status, "error")
            self.assertIn("none is installed", outcomes[0].reason)
            self.assertIn("weasyprint", outcomes[0].reason)

    def test_chromium_backend_uses_argv_list_and_safe_headless_flags(self):
        from subprocess import CompletedProcess

        captured: dict[str, object] = {}

        def fake_run(cmd, *args, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            src = Path(str(cmd[-1]).removeprefix("file://"))
            captured["src_mode"] = src.stat().st_mode & 0o777
            captured["tmp_dir"] = src.parent
            dst = next(a for a in cmd if str(a).startswith("--print-to-pdf="))
            Path(str(dst).split("=", 1)[1]).write_bytes(b"%PDF-1.4 headless")
            return CompletedProcess(cmd, 0, "", "")

        with tempfile.TemporaryDirectory() as td:
            browser = str(Path(td) / "chromium-bin")
            with mock.patch.object(P.C, "run", side_effect=fake_run), \
                 mock.patch.object(P, "find_chromium", return_value=browser), \
                 mock.patch.object(P, "_weasyprint_available", return_value=False):
                data = P.render_pdf([], context={"pkg": "x"})
        self.assertEqual(data, b"%PDF-1.4 headless")
        cmd = captured["cmd"]
        self.assertIsInstance(cmd, list)
        self.assertEqual(cmd[0], browser)
        self.assertIn("--headless", cmd)
        self.assertIn("--disable-background-networking", cmd)
        self.assertIn("--disable-javascript", cmd)
        self.assertIn("--host-resolver-rules=MAP * ~NOTFOUND", cmd)
        self.assertIn("--no-pdf-header-footer", cmd)
        self.assertNotIn("--no-sandbox", cmd)
        profile_arg = next(a for a in cmd if str(a).startswith("--user-data-dir="))
        profile_dir = Path(str(profile_arg).split("=", 1)[1])
        tmp_dir = captured["tmp_dir"]
        self.assertEqual(profile_dir.parent, tmp_dir)
        self.assertEqual(captured["src_mode"], 0o600)
        self.assertFalse(tmp_dir.exists())
        self.assertTrue(any(str(a).startswith("--print-to-pdf=") for a in cmd))
        self.assertTrue(cmd[-1].startswith("file://"))
        kwargs = captured["kwargs"]
        self.assertNotIn("shell", kwargs)
        self.assertEqual(kwargs.get("timeout"), P._CHROMIUM_TIMEOUT_SEC)

    def test_chromium_backend_refuses_non_pdf_output_file(self):
        from subprocess import CompletedProcess

        def fake_run(cmd, *args, **kwargs):
            dst = next(a for a in cmd if str(a).startswith("--print-to-pdf="))
            Path(str(dst).split("=", 1)[1]).write_bytes(b"<html>not a pdf</html>")
            return CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(P.C, "run", side_effect=fake_run), \
             mock.patch.object(P, "find_chromium", return_value="/usr/bin/chromium"), \
             mock.patch.object(P, "_weasyprint_available", return_value=False):
            with self.assertRaises(P.PdfRenderError) as cm:
                P.render_pdf([], context={"pkg": "x"})
        self.assertIn("not a PDF document", str(cm.exception))

    def test_chromium_backend_names_failure_on_nonzero_exit(self):
        from subprocess import CompletedProcess

        def fake_run(cmd, *args, **kwargs):
            return CompletedProcess(cmd, 3, "", "profile lock error")

        with mock.patch.object(P.C, "run", side_effect=fake_run), \
             mock.patch.object(P, "find_chromium", return_value="/usr/bin/chromium"), \
             mock.patch.object(P, "_weasyprint_available", return_value=False):
            with self.assertRaises(P.PdfRenderError) as cm:
                P.render_pdf([], context={"pkg": "x"})
        self.assertIn("exit 3", str(cm.exception))
        self.assertIn("profile lock error", str(cm.exception))

    def test_external_url_fetcher_blocked_and_data_allowed(self):
        with self.assertRaises(ValueError):
            P._deny_external_fetcher("https://evil.example/tracker.png")
        with self.assertRaises(ValueError):
            P._deny_external_fetcher("file:///etc/passwd")
        try:
            import weasyprint  # noqa: F401
        except Exception:
            self.skipTest("weasyprint not installed")
        # A data: URL is resolved inline by WeasyPrint's own fetcher (no
        # network); only the scheme gate is asserted here.
        result = P._deny_external_fetcher("data:text/plain,hello")
        self.assertIsNotNone(result)


class TestDeduplicationLogging(unittest.TestCase):
    """Finding deduplication logs auditable merge summaries without leaking noise."""

    def test_cross_engine_and_exact_merges_log_summary(self):
        findings = [
            {"rule_id": "CRYPTO-ECB", "severity": "high", "confidence": "likely",
             "evidence": "static ECB", "location": "A.java", "source": "static"},
            {"rule_id": "MOBSF-android_aes_ecb", "severity": "high", "confidence": "likely",
             "evidence": "mobsf ECB", "location": "B.java", "source": "mobsf"},
            {"rule_id": "DYN-CRYPTO-ECB", "severity": "high", "confidence": "confirmed",
             "evidence": "dyn ECB", "location": "runtime", "source": "dynamic"},
            {"rule_id": "WEB-JS-ENABLED", "severity": "medium", "confidence": "confirmed",
             "evidence": "setJavaScriptEnabled(true)", "location": "W.java:10", "source": "static"},
            {"rule_id": "WEB-JS-ENABLED", "severity": "medium", "confidence": "confirmed",
             "evidence": "setJavaScriptEnabled(true)", "location": "W.java:10", "source": "static"},
        ]
        infos: list[tuple[str, str]] = []
        with mock.patch.object(C, "info", side_effect=lambda msg="", **kw: infos.append((msg, kw.get("module", "")))):
            merged = R._merge_duplicates(findings)

        self.assertEqual(len(merged), 2)
        self.assertEqual(len(infos), 1)
        msg, mod = infos[0]
        self.assertEqual(mod, "report")
        self.assertIn("deduplicated 3 finding(s) (5 -> 2)", msg)
        self.assertIn("CRYPTO-ECB x2 (cross-engine+mobsf)", msg)
        self.assertIn("WEB-JS-ENABLED x1 (exact)", msg)

    def test_cve_merge_logged_with_cve_reason(self):
        findings = [
            {"rule_id": "SCA-CVE", "cve": "CVE-2023-0001", "dependency": "foo-1.0.jar",
             "version": "1.0", "evidence": "e1", "location": "foo-1.0.jar", "source": "sca"},
            {"rule_id": "SCA-OSV", "osv_id": "GHSA-xxxx", "aliases": ["CVE-2023-0001"],
             "dependency": "foo-1.0.jar", "version": "1.0", "evidence": "e2", "location": "foo-1.0.jar", "source": "sca-osv"},
        ]
        infos: list[str] = []
        with mock.patch.object(C, "info", side_effect=lambda msg="", **kw: infos.append(msg)):
            merged = R._merge_duplicates(findings)

        self.assertEqual(len(merged), 1)
        self.assertEqual(len(infos), 1)
        self.assertIn("SCA-CVE x1 (cve)", infos[0])

    def test_no_duplicates_emits_no_log_and_score_suppresses_log(self):
        unique = [
            {"rule_id": "CRYPTO-ECB", "severity": "high", "confidence": "likely", "evidence": "a", "source": "static"},
            {"rule_id": "WEB-JS-ENABLED", "severity": "medium", "confidence": "likely", "evidence": "b", "source": "static"},
        ]
        dup = unique + [
            {"rule_id": "MOBSF-android_aes_ecb", "severity": "high", "confidence": "likely", "evidence": "c", "source": "mobsf"},
        ]
        with mock.patch.object(C, "info") as m_info:
            R._merge_duplicates(unique)
            R._merge_duplicates(dup, log_summary=False)
            R._score(dup)
        m_info.assert_not_called()

    def test_truncates_long_rule_list_in_summary_log(self):
        findings = []
        for i in range(10):
            f = {"rule_id": f"RULE-{i:02d}", "severity": "low", "confidence": "likely",
                 "evidence": f"ev-{i}", "location": f"F{i}.java", "source": "static"}
            findings.extend([f, dict(f)])
        infos: list[str] = []
        with mock.patch.object(C, "info", side_effect=lambda msg="", **kw: infos.append(msg)):
            merged = R._merge_duplicates(findings)

        self.assertEqual(len(merged), 10)
        self.assertEqual(len(infos), 1)
        self.assertIn("deduplicated 10 finding(s) (20 -> 10)", infos[0])
        self.assertIn("+2 more rule(s)", infos[0])

    def test_summary_log_ordering_unknown_bucket_and_secret_safety(self):
        findings = [
            {"rule_id": "RULE-B", "severity": "low", "confidence": "likely",
             "evidence": 'ed.putString("token", "multi word secret")',
             "snippet": 'password="top-secret-snippet"',
             "location": "https://host/cb?api_key=leak_url_key", "source": "static"},
            {"rule_id": "RULE-B", "severity": "low", "confidence": "likely",
             "evidence": 'ed.putString("token", "multi word secret")',
             "snippet": 'password="top-secret-snippet"',
             "location": "https://host/cb?api_key=leak_url_key", "source": "static"},
            {"rule_id": "RULE-A", "severity": "low", "confidence": "likely",
             "evidence": "a", "location": "A.java", "source": "static"},
            {"rule_id": "RULE-A", "severity": "low", "confidence": "likely",
             "evidence": "a", "location": "A.java", "source": "static"},
            {"rule_id": "RULE-A", "severity": "low", "confidence": "likely",
             "evidence": "a", "location": "A.java", "source": "static"},
            {"rule_id": "", "severity": "low", "confidence": "likely",
             "evidence": "u", "location": "U.java", "source": "static"},
            {"rule_id": "", "severity": "low", "confidence": "likely",
             "evidence": "u", "location": "U.java", "source": "static"},
        ]
        infos: list[str] = []
        with mock.patch.object(C, "info", side_effect=lambda msg="", **kw: infos.append(msg)):
            merged = R._merge_duplicates(findings)

        self.assertEqual(len(merged), 3)
        self.assertEqual(len(infos), 1)
        msg = infos[0]
        # Highest fold count first (RULE-A x2), then RULE-B x1 and UNKNOWN x1 alphabetically.
        self.assertIn("RULE-A x2 (exact), RULE-B x1 (exact), UNKNOWN x1 (exact)", msg)
        for secret in ("multi word secret", "top-secret-snippet", "leak_url_key"):
            self.assertNotIn(secret, msg)

    def test_comment_only_nested_extra_filtered_and_explain_score_config(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            work.mkdir()
            reports.mkdir()
            app_dir = work / "com.example.cmt"
            app_dir.mkdir()
            apk = p / "cmt.apk"
            apk.write_bytes(b"PK")
            (app_dir / "apk.path").write_text(str(apk))
            C.write_json(app_dir / "inventory.json", {"package": "com.example.cmt", "sha256": "abc"})
            C.write_json(app_dir / "static.json", {
                "package": "com.example.cmt",
                "findings": [
                    {
                        "rule_id": "NET-CLEARTEXT",
                        "title": "Cleartext HTTP endpoint in code",
                        "severity": "info",
                        "confidence": "potential",
                        "masvs": "MASVS-NETWORK-1",
                        "location": "Net.java:10",
                        "evidence": "1 occurrence(s) across 1 file(s)",
                        "extra": {"comment_only": True, "occurrences": 1},
                    },
                    {
                        "rule_id": "IPC-EXEC",
                        "title": "Command execution via Runtime.exec",
                        "severity": "high",
                        "confidence": "likely",
                        "masvs": "MASVS-CODE-4",
                        "location": "Exec.java:20",
                        "evidence": "Runtime.exec called",
                    },
                ],
            })

            cfg_default = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            loaded_filtered = R.load_findings("com.example.cmt", cfg=cfg_default)
            self.assertEqual([f["rule_id"] for f in loaded_filtered], ["IPC-EXEC"])
            md_with_explain = R.render_app(apk, cfg=cfg_default, fmt="markdown").path.read_text()
            self.assertIn("penalty=", md_with_explain.split("### 1.1", 1)[0])

            cfg_include = C.Config({
                "paths": {"work": str(work), "reports": str(reports)},
                "report": {"include_comment_only": True, "explain_score_in_report": False},
            })
            loaded_all = R.load_findings("com.example.cmt", cfg=cfg_include)
            self.assertEqual(sorted(f["rule_id"] for f in loaded_all), ["IPC-EXEC", "NET-CLEARTEXT"])
            md_no_explain = R.render_app(apk, cfg=cfg_include, fmt="markdown").path.read_text()
            self.assertNotIn("penalty=", md_no_explain.split("### 1.1", 1)[0])


class TestAnalystReviewSchema(unittest.TestCase):
    """The vendored review sidecar schema matches the loader's accepted shape."""

    SCHEMA = ROOT / "audit" / "schemas" / "analyst-review-v1.schema.json"

    def _validator(self):
        import jsonschema

        schema = json.loads(self.SCHEMA.read_text(encoding="utf-8"))
        jsonschema.Draft7Validator.check_schema(schema)
        return jsonschema.Draft7Validator(schema)

    def test_schema_accepts_every_document_the_loader_accepts(self):
        validator = self._validator()
        doc = {
            "schema_version": "1.0",
            "reviews": [{
                "finding_id": "0123abcd",
                "verdict": "confirmed_exploitable",
                "status": "final",
                "reviewer": "tester",
                "date": "2026-12-20",
                "exploitation_context": "context",
                "notes": "notes",
                "reproduction_steps": ["step"],
                "evidence_references": ["dynamic/events.json"],
            }],
        }
        validator.validate(doc)
        for verdict in ("confirmed", "not_exploitable", "false_positive", "needs_more_info"):
            doc["reviews"][0]["verdict"] = verdict
            validator.validate(doc)
        # A minimal entry the loader keeps is also schema-valid.
        validator.validate({"schema_version": "1.0",
                            "reviews": [{"finding_id": "f", "verdict": "confirmed"}]})

    def test_schema_rejects_documents_the_loader_drops(self):
        import jsonschema

        validator = self._validator()
        for bad in (
            {"reviews": []},                                        # no schema_version
            {"schema_version": "2.0", "reviews": []},               # unknown version
            {"schema_version": "1.0"},                              # no reviews list
            {"schema_version": "1.0", "reviews": [{"verdict": "confirmed"}]},
            {"schema_version": "1.0", "reviews": [{"finding_id": "f"}]},
            {"schema_version": "1.0", "reviews": [{"finding_id": "f", "verdict": "sure"}]},
            {"schema_version": "1.0", "reviews": [{"finding_id": "f", "verdict": "confirmed",
                                                   "status": "published"}]},
            {"schema_version": "1.0", "reviews": [{"finding_id": "f", "verdict": "confirmed",
                                                   "date": "20-12-2026"}]},
            {"schema_version": "1.0", "reviews": [{"finding_id": "f", "verdict": "confirmed",
                                                   "unexpected": True}]},
        ):
            with self.assertRaises(jsonschema.ValidationError):
                validator.validate(bad)

    def test_loader_and_schema_agree_on_the_verdict_vocabulary(self):
        # The module's runtime vocabulary is the schema's enum: neither side
        # may drift from the other.
        schema = json.loads(self.SCHEMA.read_text(encoding="utf-8"))
        enum = schema["definitions"]["review"]["properties"]["verdict"]["enum"]
        self.assertEqual(sorted(enum), sorted(R.AR.VERDICTS))
        self.assertEqual(schema["definitions"]["review"]["properties"]["status"]["enum"],
                         list(R.AR.REVIEW_STATUSES))


class TestReportBranding(unittest.TestCase):
    """Opt-in report branding and the neutral default identity.

    Every `report.branding` field ships empty, so the default render carries
    no engagement line, no byline, and no footer — a report delivered to a
    client never names someone else's engagement.  When fields are set the
    byline/footer ride the rendered Markdown (MD, HTML, and the offline PDF
    conversion) and the logo is embedded as a data URI; a refused logo never
    fails the report.
    """

    def setUp(self):
        self.old_config = C.CONFIG
        C.CONFIG = C.Config({"project": {"name": "", "engagement": "", "authorization_ref": ""}})
        self.td = tempfile.TemporaryDirectory()
        self.p = Path(self.td.name)
        self.findings = [{"rule_id": "TEST-1", "title": "t", "severity": "high",
                          "confidence": "likely", "evidence": "e", "location": "A.java:1"}]
        self.context = {
            "pkg": "com.example.app", "sev_table": "| High | 1 |",
            "engagement": R._engagement_block(),
            "findings": "None.", "positives": "None.",
        }

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def _png(self, name="logo.png", payload=b"rest"):
        path = self.p / name
        path.write_bytes(b"\x89PNG\r\n\x1a\n" + payload)
        return path

    def _branded_cfg(self, **fields):
        branding = {"organization_name": "", "footer_text": "", "logo_path": ""}
        branding.update(fields)
        return {"report": {"branding": branding}}

    @staticmethod
    def _body(html_out: str) -> str:
        """Everything after the inline stylesheet, so CSS class names cannot
        satisfy (or defeat) a substring assertion about rendered elements."""
        return html_out.split("</style>", 1)[1]

    # -- the neutral default ------------------------------------------------

    def test_default_render_is_neutral_in_every_format(self):
        md = R.render(self.findings, fmt="markdown", context=dict(self.context))
        self.assertNotIn("Engagement", md)
        self.assertNotIn("Prepared by", md)
        self.assertNotIn("\n> ", md)
        # The header keeps its single blank line between the Method line and
        # the honesty note — no dangling engagement label, no extra gap.
        self.assertIn("client-side only)\n\n_", md)
        self.assertNotIn("client-side only)\n\n\n", md)

        html_out = R.render(self.findings, fmt="html", context=dict(self.context))
        body = self._body(html_out)
        self.assertNotIn("Engagement", body)
        self.assertNotIn("Prepared by", body)
        self.assertNotIn("report-logo", body)
        self.assertNotIn("<blockquote>", body)

        doc = json.loads(R.render(self.findings, fmt="json", context=dict(self.context)))
        self.assertEqual(doc["metadata"].get("engagement"), "")
        self.assertNotIn("engagement_info", doc["metadata"])

    def test_empty_engagement_fields_render_no_dangling_labels(self):
        # The header omits each line whose value is blank rather than
        # rendering a dangling label — including a blank-only value.
        C.CONFIG = C.Config({"project": {"name": "  ", "engagement": "", "authorization_ref": None}})
        self.assertEqual(R._engagement_block(), "")
        md = R.render(self.findings, fmt="markdown", context=dict(self.context))
        self.assertNotIn("Engagement:", md)
        self.assertNotIn("Reference:", md)
        self.assertNotIn("Authorization:", md)

    # -- the byline and footer ----------------------------------------------

    def test_organization_name_renders_as_a_byline_in_markdown_and_html(self):
        cfg = self._branded_cfg(organization_name="Acme Security Ltd")
        md = R.render(self.findings, fmt="markdown", context=dict(self.context), cfg=cfg)
        self.assertIn("**Prepared by:** Acme Security Ltd", md)
        html_out = R.render(self.findings, fmt="html", context=dict(self.context), cfg=cfg)
        self.assertIn("<strong>Prepared by:</strong> Acme Security Ltd", html_out)

    def test_byline_applies_to_the_ios_template_too(self):
        cfg = self._branded_cfg(organization_name="Acme Security Ltd")
        ctx = dict(self.context, platform="ios")
        md = R.render(self.findings, fmt="markdown", context=ctx, cfg=cfg)
        self.assertIn("**Prepared by:** Acme Security Ltd", md)

    def test_footer_text_renders_at_the_end_of_markdown_and_html(self):
        cfg = self._branded_cfg(footer_text="Confidential - Client X")
        md = R.render(self.findings, fmt="markdown", context=dict(self.context), cfg=cfg)
        self.assertTrue(md.rstrip().endswith("> Confidential - Client X"), md[-120:])
        html_out = R.render(self.findings, fmt="html", context=dict(self.context), cfg=cfg)
        self.assertIn("<blockquote>Confidential - Client X</blockquote>", html_out)

    def test_branding_text_cannot_mint_markdown_structure(self):
        cfg = self._branded_cfg(organization_name="Evil\n## minted heading\n---",
                                footer_text="foot\n# note")
        md = R.render(self.findings, fmt="markdown", context=dict(self.context), cfg=cfg)
        self.assertIn("Evil\\n## minted heading\\n---", md)
        self.assertIn("foot\\n# note", md)
        self.assertNotIn("\n## minted heading", md)

    def test_branding_values_are_redacted_before_rendering(self):
        # A secret-shaped branding value reaches the report only as its
        # provider-prefixed mask: the prefix says which kind of credential
        # was pasted, the value itself never renders, in any format.
        raw = "Acme ghp_" + "A" * 39
        cfg = self._branded_cfg(organization_name=raw, footer_text="Footer " + raw)
        md = R.render(self.findings, fmt="markdown", context=dict(self.context), cfg=cfg)
        self.assertNotIn("A" * 39, md)
        self.assertIn("ghp_[REDACTED]", md)
        html_out = R.render(self.findings, fmt="html", context=dict(self.context), cfg=cfg)
        self.assertNotIn("A" * 39, html_out)
        self.assertIn("ghp_[REDACTED]", self._body(html_out))

    # -- the logo -------------------------------------------------------------

    def test_logo_embeds_as_a_data_uri_in_html(self):
        png = self._png()
        cfg = self._branded_cfg(logo_path=str(png), organization_name="Acme Security Ltd")
        html_out = R.render(self.findings, fmt="html", context=dict(self.context), cfg=cfg)
        self.assertIn('<div class="report-logo"><img src="data:image/png;base64,', html_out)
        self.assertIn('alt="Acme Security Ltd"', html_out)
        self.assertNotIn("report-logo", R.render(self.findings, fmt="markdown",
                                                 context=dict(self.context), cfg=cfg))
        # The CSP is untouched: data: stays the only permitted image source.
        self.assertIn("default-src 'none'", html_out)
        self.assertIn("img-src data:", html_out)

    def test_logo_formats_are_sniffed_not_trusted(self):
        png = self._png()
        jpeg = self.p / "logo.dat"
        jpeg.write_bytes(b"\xff\xd8\xff\xe0rest")
        self.assertTrue(RRC._logo_data_uri(self._branded_cfg(logo_path=str(png)))
                        .startswith("data:image/png;base64,"))
        self.assertTrue(RRC._logo_data_uri(self._branded_cfg(logo_path=str(jpeg)))
                        .startswith("data:image/jpeg;base64,"))
        # A GIF (or any other magic) is refused regardless of its extension.
        gif = self.p / "logo.png"
        gif.write_bytes(b"GIF89a" + b"rest")
        self.assertEqual(RRC._logo_data_uri(self._branded_cfg(logo_path=str(gif))), "")
        html_out = R.render(self.findings, fmt="html", context=dict(self.context),
                            cfg=self._branded_cfg(logo_path=str(gif)))
        self.assertNotIn("report-logo", self._body(html_out))

    def test_unusable_logo_warns_and_renders_unbranded(self):
        missing = self._branded_cfg(logo_path=str(self.p / "no-such-logo.png"))
        directory = self._branded_cfg(logo_path=str(self.p))
        oversized = self._branded_cfg(logo_path=str(self._png(payload=b"x" * (512 * 1024))))
        for label, cfg in (("missing", missing), ("directory", directory),
                           ("oversized", oversized)):
            with self.subTest(case=label):
                with mock.patch.object(C, "warn") as warn:
                    self.assertEqual(RRC._logo_data_uri(cfg), "")
                    self.assertTrue(warn.called, label)
                html_out = R.render(self.findings, fmt="html",
                                    context=dict(self.context), cfg=cfg)
                self.assertNotIn("report-logo", self._body(html_out))

    def test_logo_at_the_byte_cap_still_embeds(self):
        png = self._png(payload=b"x" * (512 * 1024 - 8))
        with mock.patch.object(C, "warn") as warn:
            uri = RRC._logo_data_uri(self._branded_cfg(logo_path=str(png)))
        self.assertTrue(uri.startswith("data:image/png;base64,"))
        self.assertFalse(warn.called)

    def test_logo_refused_when_it_grows_past_the_cap_before_the_read(self):
        # The size gate runs on the directory entry, so a file that grows
        # between the check and the read must still be refused — the read
        # bytes are re-measured before anything is embedded.
        png = self._png(payload=b"x" * (512 * 1024 - 8))
        real_read = Path.read_bytes

        def growing_read(self, *args, **kwargs):
            data = real_read(self, *args, **kwargs)
            if self == png:
                return data + b"x"
            return data

        with mock.patch.object(Path, "read_bytes", growing_read), \
                mock.patch.object(C, "warn") as warn:
            self.assertEqual(RRC._logo_data_uri(self._branded_cfg(logo_path=str(png))), "")
        self.assertTrue(any("exceeds the 512 KiB cap" in str(c) for c in warn.call_args_list))

    def test_misconfigured_branding_block_renders_unbranded(self):
        # One render reads the block for the byline, the footer, and the
        # logo; the shape warning fires once per process, not once per read.
        RRC._WARNED_BRANDING_SHAPES.clear()
        with mock.patch.object(C, "warn") as warn:
            self.assertEqual(RRC._branding_fields({"report": {"branding": "oops"}}), {})
            self.assertEqual(RRC._logo_data_uri({"report": {"branding": "oops"}}), "")
            self.assertEqual(warn.call_count, 1)
            self.assertIn("must be an object", warn.call_args[0][0])

    def test_whitespace_only_branding_fields_render_nothing(self):
        # A blank-looking value is dropped before escaping (an escaped
        # newline would survive as visible text), so neither a dangling
        # byline label nor an empty footer blockquote can render.
        cfg = self._branded_cfg(organization_name="   ", footer_text="\n\t")
        self.assertEqual(RRC._branding_fields(cfg), {})
        self.assertEqual(RMD._branding_header(cfg), "")
        self.assertEqual(RMD._branding_footer(cfg), "")
        md = R.render(self.findings, fmt="markdown", context=dict(self.context), cfg=cfg)
        self.assertNotIn("Prepared by", md)
        self.assertNotIn("\n> ", md)
        html_out = R.render(self.findings, fmt="html", context=dict(self.context), cfg=cfg)
        self.assertNotIn("Prepared by", self._body(html_out))
        self.assertNotIn("<blockquote>", self._body(html_out))

    # -- the PDF passthrough ---------------------------------------------------

    def test_pdf_receives_the_branded_html_unchanged(self):
        png = self._png()
        cfg = self._branded_cfg(organization_name="Acme Security Ltd",
                                footer_text="Confidential",
                                logo_path=str(png))
        captured: list[str] = []

        def fake_backend(html_text: str) -> bytes:
            captured.append(html_text)
            return b"%PDF-1.7 mocked"

        R.render_pdf(self.findings, context=dict(self.context), cfg=cfg,
                     backends=[fake_backend])
        self.assertEqual(len(captured), 1)
        html_out = captured[0]
        self.assertIn("data:image/png;base64,", html_out)
        self.assertIn("<strong>Prepared by:</strong> Acme Security Ltd", html_out)
        self.assertIn("<blockquote>Confidential</blockquote>", html_out)
        self.assertIn("img-src data:", html_out)

    def test_unbranded_pdf_html_carries_no_branding(self):
        captured: list[str] = []

        def fake_backend(html_text: str) -> bytes:
            captured.append(html_text)
            return b"%PDF-1.7 mocked"

        R.render_pdf(self.findings, context=dict(self.context),
                     backends=[fake_backend])
        self.assertEqual(len(captured), 1)
        self.assertNotIn("report-logo", self._body(captured[0]))
        self.assertNotIn("Prepared by", captured[0])


class TestExecutiveNavAndCompareSection(unittest.TestCase):
    """Cross-links from executive summary to §4 anchors and optional compare diff section."""

    def _findings(self):
        return [
            {
                "rule_id": "NET-CLEARTEXT",
                "title": "Cleartext HTTP traffic allowed",
                "severity": "high",
                "confidence": "confirmed",
                "masvs": "MASVS-NETWORK-1",
                "location": "AndroidManifest.xml:10",
                "evidence": "usesCleartextTraffic=true",
            },
            {
                "rule_id": "CRYPTO-ECB",
                "title": "AES/ECB mode in use",
                "severity": "medium",
                "confidence": "likely",
                "masvs": "MASVS-CRYPTO-1",
                "location": "Crypto.java:42",
                "evidence": "AES/ECB/PKCS5Padding",
            },
        ]

    def _ctx(self, findings, *, compare_diff=None):
        anchors = R._build_finding_anchors(findings)
        ctx = {
            "pkg": "com.example.nav",
            "version": "1.0",
            "apk": "app.apk",
            "sha": "0" * 64,
            "ts": "2026-01-01T00:00:00Z",
            "honesty_note": "note",
            "sev_table": "| High | 1 |",
            "score": 65,
            "rating": "acceptable",
            "coverage": "| static | ran |",
            "masvs_table": "| MASVS-NETWORK-1 | 1 |",
            "positives": "- none",
            "zap_scope": "observed",
            "findings": "\n".join(R._block(f, i) for i, f in enumerate(findings, 1)),
            "executive_summary": R.executive_summary(
                findings, 65, "acceptable", {}, finding_anchors=anchors
            ),
        }
        if compare_diff is not None:
            ctx["compare_diff"] = compare_diff
        return ctx

    def test_priority_anchors_match_rendered_html_heading_ids(self):
        import re

        findings = self._findings()
        ctx = self._ctx(findings)
        md = R.render_markdown(findings, context=ctx)
        self.assertIn("(#1-cleartext-http-traffic-allowed)", md)
        self.assertIn("(#2-aes-ecb-mode-in-use)", md)
        html_out = R.render_html(findings, context=ctx)
        hrefs = re.findall(r'<a href="#([a-z0-9-]+)">', html_out)
        ids = set(re.findall(r'id="([a-z0-9-]+)"', html_out))
        self.assertIn("1-cleartext-http-traffic-allowed", hrefs)
        self.assertIn("2-aes-ecb-mode-in-use", hrefs)
        for href in hrefs:
            self.assertIn(href, ids)

    def test_standalone_executive_summary_omits_links(self):
        findings = self._findings()
        es = R.executive_summary(findings, 65, "acceptable", {})
        self.assertIn("**Cleartext HTTP traffic allowed**", es)
        self.assertNotIn("](#", es)

    def test_compare_section_omitted_without_diff(self):
        findings = self._findings()
        ctx = self._ctx(findings)
        md = R.render_markdown(findings, context=ctx)
        self.assertNotIn("## Comparison with previous run", md)
        html_out = R.render_html(findings, context=ctx)
        self.assertNotIn("Comparison with previous run", html_out)

    def test_compare_section_renders_counts_delta_and_omits_from_json_metadata(self):
        findings = self._findings()
        diff = R.compare_reports(
            {"package": "com.example.nav", "score": 65, "findings": findings},
            {"package": "com.example.nav", "score": 80, "findings": findings[1:]},
        )
        diff["stage_coverage_changes"] = ["dynamic: not_run -> ran"]
        ctx = self._ctx(findings, compare_diff=diff)
        md = R.render_markdown(findings, context=ctx)
        self.assertIn("## Comparison with previous run", md)
        self.assertLess(md.index("## Executive summary"), md.index("## Comparison with previous run"))
        self.assertLess(md.index("## Comparison with previous run"), md.index("## 1. Summary"))
        self.assertIn("| New | 1 |", md)
        self.assertIn("| Unchanged | 1 |", md)
        self.assertIn("**Score delta:** -15", md)
        self.assertIn("dynamic: not_run -> ran", md)
        html_out = R.render_html(findings, context=ctx)
        self.assertIn("Comparison with previous run", html_out)
        doc = json.loads(R.render_json(findings, context=ctx))
        self.assertNotIn("compare_section", doc["metadata"])
        self.assertNotIn("compare_diff", doc["metadata"])

    def test_anchor_edge_cases_asterisks_and_heading_collision(self):
        import re

        findings = [
            {
                "rule_id": "CUSTOM-SUMMARY",
                "title": "Summary",
                "severity": "high",
                "confidence": "confirmed",
                "masvs": "MASVS-PLATFORM-1",
                "location": "A.java:1",
                "evidence": "ev",
            },
            {
                "rule_id": "CUSTOM-STARS",
                "title": "Foo **bar** *baz*",
                "severity": "high",
                "confidence": "confirmed",
                "masvs": "MASVS-PLATFORM-1",
                "location": "B.java:2",
                "evidence": "ev",
            },
        ]
        ctx = self._ctx(findings)
        html_out = R.render_html(findings, context=ctx)
        hrefs = re.findall(r'<a href="#([a-z0-9-]+)">', html_out)
        ids = set(re.findall(r'id="([a-z0-9-]+)"', html_out))
        self.assertIn("1-summary-2", hrefs)
        self.assertIn("1-summary-2", ids)
        self.assertIn('<strong><a href="#2-foo-bar-baz">Foo bar baz</a></strong>', html_out)
        for href in hrefs:
            self.assertIn(href, ids)


class TestHtmlVisualSummaryAndBadges(unittest.TestCase):
    """Inline SVG visual summary, semantics badges, extra filters, and CSP/XSS invariants."""

    def _ctx(self, **extra):
        ctx = {
            "pkg": "com.example.visual",
            "version": "1.0",
            "apk": "app.apk",
            "sha": "0" * 64,
            "ts": "2026-01-01T00:00:00Z",
            "honesty_note": "note",
            "sev_table": "| High | 0 |",
            "score": 72,
            "rating": "acceptable",
            "coverage": "| static | ran |",
            "masvs_table": "| unmapped | 0 |",
            "positives": "- none",
            "zap_scope": "observed",
        }
        ctx.update(extra)
        return ctx

    def test_svg_renders_cleanly_for_zero_and_populated_findings(self):
        html_empty = R.render_html([], context=self._ctx(score=100, rating="no material findings"))
        self.assertIn('class="visual-summary"', html_empty)
        self.assertIn('role="img"', html_empty)
        self.assertIn("No findings", html_empty)
        self.assertNotIn("NaN", html_empty)

        findings = [
            {
                "rule_id": "NET-CLEARTEXT",
                "title": "Cleartext HTTP",
                "severity": "high",
                "confidence": "confirmed",
                "masvs": "MASVS-NETWORK-1",
                "location": "AndroidManifest.xml:10",
                "evidence": "usesCleartextTraffic=true",
            },
            {
                "rule_id": "CRYPTO-ECB",
                "title": "AES/ECB",
                "severity": "medium",
                "confidence": "likely",
                "masvs": "MASVS-CRYPTO-1",
                "location": "C.java:4",
                "evidence": "AES/ECB",
            },
        ]
        html_pop = R.render_html(findings, context=self._ctx(findings="\n".join(R._block(f, i) for i, f in enumerate(findings, 1))))
        self.assertIn("Risk score 72 out of 100", html_pop)
        self.assertIn("MASVS-NETWORK", html_pop)
        self.assertIn("MASVS-CRYPTO", html_pop)
        self.assertIn('data-masvs="MASVS-NETWORK"', html_pop)
        self.assertIn('id="confidence-filter"', html_pop)
        self.assertIn('id="masvs-filter"', html_pop)
        self.assertIn('id="verification-filter"', html_pop)
        self.assertNotIn("NaN", html_pop)

    def test_score_clamping_handles_nan_inf_and_out_of_range(self):
        from lib import report_render_html as RH

        self.assertIsNone(RH._clamp_score(None))
        self.assertIsNone(RH._clamp_score(float("nan")))
        self.assertIsNone(RH._clamp_score(float("inf")))
        self.assertIsNone(RH._clamp_score(True))
        self.assertEqual(RH._clamp_score(-10), 0)
        self.assertEqual(RH._clamp_score(150), 100)

    def test_csp_preserves_default_src_none_and_exact_script_hash(self):
        import base64
        import hashlib
        from lib import report_render_html as RH

        html_out = R.render_html([], context=self._ctx())
        expected_hash = base64.b64encode(
            hashlib.sha256(RH._FILTER_SCRIPT.encode("utf-8")).digest()
        ).decode("ascii")
        self.assertIn("default-src 'none'", html_out)
        self.assertIn(f"script-src 'sha256-{expected_hash}'", html_out)
        for forbidden in ("innerHTML", "outerHTML", "document.write", "eval("):
            self.assertNotIn(forbidden, RH._FILTER_SCRIPT)

    def test_semantics_badges_and_unknown_neutral_fallback(self):
        findings = [
            {
                "rule_id": "NET-CLEARTEXT",
                "title": "Cleartext HTTP",
                "severity": "high",
                "confidence": "confirmed",
                "masvs": "MASVS-NETWORK-1",
                "location": "AndroidManifest.xml:10",
                "evidence": "ev",
                "finding_kind": "defect",
                "verification_state": "manually_validated",
                "evidence_quality": {"level": "high", "summary": "direct call"},
                "exploitability": "proven",
                "remediation": "Disable cleartext traffic.",
                "verify": "Confirm TLS-only connections.",
            },
            {
                "rule_id": "CUSTOM-UNKNOWN",
                "title": "Unknown semantics",
                "severity": "low",
                "confidence": "likely",
                "masvs": "MASVS-PLATFORM-1",
                "location": "X.java:1",
                "evidence": "ev",
                "verification_state": "custom_state",
            },
        ]
        html_out = R.render_html(
            findings,
            context=self._ctx(findings="\n".join(R._block(f, i) for i, f in enumerate(findings, 1))),
        )
        self.assertIn('<span class="badge kind-defect">defect</span>', html_out)
        self.assertIn('<span class="badge verif-manually_validated">manually_validated</span>', html_out)
        self.assertIn('<span class="badge quality-high">high</span>', html_out)
        self.assertIn('<span class="badge expl-proven">proven</span>', html_out)
        self.assertIn('<span class="badge badge-neutral">custom_state</span>', html_out)
        self.assertIn('data-verification="manually_validated"', html_out)
        self.assertNotIn('data-verification="Confirm TLS-only connections."', html_out)

    def test_xss_payloads_strictly_escaped_in_svg_badges_and_data_attrs(self):
        import re

        xss = '<img src=x onerror="alert(1)">'
        findings = [
            {
                "rule_id": f"RULE-{xss}",
                "title": f"Title {xss}",
                "severity": "high",
                "confidence": "confirmed",
                "masvs": f"MASVS-CUSTOM-{xss}",
                "location": "X.java:1",
                "evidence": "ev",
                "verification_state": xss,
                "evidence_quality": {"level": xss},
                "exploitability": xss,
            }
        ]
        html_out = R.render_html(
            findings,
            context=self._ctx(
                rating=xss,
                findings="\n".join(R._block(f, i) for i, f in enumerate(findings, 1)),
            ),
        )
        self.assertNotIn('<img src=x onerror="alert(1)">', html_out)
        self.assertNotIn("<script>alert(1)</script>", html_out)
        # Strip quoted attribute values so escaped text inside aria-label/data-*
        # is not confused with an actual HTML event-handler attribute.
        tags_only = re.sub(r'="[^"]*"', '=""', html_out)
        self.assertIsNone(re.search(r"<[a-zA-Z][^>]*\son[a-z]+\s*=", tags_only))
        # Long/unrecognized MASVS labels are truncated in SVG text (full escaped label kept in <title>).
        self.assertIn("\u2026</text>", html_out)
        for cls in ("verif-unverified", "expl-possible", "expl-unknown", "expl-not-applicable", "expl-not_applicable"):
            self.assertIn(f".{cls}", html_out)

    def test_refuted_only_control_renders_zero_defects_and_refuted_verdict(self):
        refuted_finding = {
            "rule_id": "NET-CLEARTEXT",
            "title": "Refuted cleartext finding",
            "severity": "high",
            "confidence": "confirmed",
            "masvs": "MASVS-NETWORK-1",
            "location": "Net.java:10",
            "evidence": "http://api.backend.test",
            "arbitration": {"state": "refuted_by_observation"},
        }
        table = R._masvs_table([refuted_finding])
        self.assertIn("| MASVS-NETWORK-1 | 0 | Informational | refuted | — |", table)
        self.assertNotIn("| fail |", table)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            reports = root / "reports"
            wd = work / "com.example.refuted"
            wd.mkdir(parents=True)
            apk = root / "app.apk"
            apk.write_bytes(b"PK\x03\x04")
            (wd / "apk.path").write_text(str(apk), encoding="utf-8")
            C.write_json(wd / "inventory.json", {
                "package": "com.example.refuted",
                "sha256": C.sha256_file(apk),
                "version_name": "1.0.0",
            })
            C.write_json(wd / "static.json", {
                "package": "com.example.refuted",
                "findings": [refuted_finding],
            })
            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            res = R.render_app(apk, cfg=cfg, fmt="markdown")
            md = res.path.read_text(encoding="utf-8")
            self.assertIn("rendered as `refuted`, not counted as defects", md)
            self.assertIn("| MASVS-NETWORK-1 | 0 | Informational | refuted | — |", md)
            cov = C.read_json(wd / "coverage.json")
            ctrl = next(c for c in cov["controls"] if c["id"] == "MASVS-NETWORK-1")
            self.assertEqual(ctrl["findings"], 0)
            self.assertEqual(ctrl["leads"], 0)

    def test_exec_summary_heuristic_cvss_headline_and_ranking(self):
        # NET-CLEARTEXT (7.5) has a higher heuristic CVSS than LOG-SENSITIVE
        # (6.2); with report.cvss_enabled true, the headline must label the
        # score heuristic and priority ranking must follow heuristic CVSS.
        f_low_h = {
            "rule_id": "LOG-SENSITIVE",
            "title": "Sensitive log",
            "severity": "high",
            "confidence": "confirmed",
            "masvs": "MASVS-STORAGE-2",
            "location": "A.java:1",
            "evidence": "Log.d",
        }
        f_high_h = {
            "rule_id": "NET-CLEARTEXT",
            "title": "Cleartext HTTP",
            "severity": "high",
            "confidence": "confirmed",
            "masvs": "MASVS-NETWORK-1",
            "location": "B.java:2",
            "evidence": "http://api.backend.test",
        }
        status = {"inventory": {"ran": True, "status": "ok"}, "static": {"ran": True, "status": "ok"}}
        es_off = R.executive_summary([f_low_h, f_high_h], 60, "fair", status, cfg={"report": {"cvss_enabled": False}})
        self.assertNotIn("Highest CVSS base score", es_off)
        self.assertLess(es_off.index("Sensitive log"), es_off.index("Cleartext HTTP"))

        es_on = R.executive_summary([f_low_h, f_high_h], 60, "fair", status, cfg={"report": {"cvss_enabled": True}})
        self.assertIn("Highest CVSS base score among the reported findings: 7.5 heuristic", es_on)
        self.assertLess(es_on.index("Cleartext HTTP"), es_on.index("Sensitive log"))

        # Tie between authoritative and heuristic 7.5 prefers authoritative
        # regardless of input order (no "heuristic" suffix in the headline).
        f_auth = {
            **f_low_h,
            "cvss": 7.5,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        }
        for pair in ([f_high_h, f_auth], [f_auth, f_high_h]):
            es_tie = R.executive_summary(pair, 60, "fair", status, cfg={"report": {"cvss_enabled": True}})
            self.assertIn(
                "Highest CVSS base score among the reported findings: 7.5 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`).",
                es_tie,
            )

    def test_cross_format_contradiction_canary_stale_and_unhealthy_dynamic(self):
        import os
        import time

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            reports = root / "reports"
            slug = "com.example.canary"
            wd = work / slug
            (wd / "dynamic").mkdir(parents=True)
            apk = root / "app.apk"
            apk.write_bytes(b"PK\x03\x04canary")
            (wd / "apk.path").write_text(str(apk), encoding="utf-8")
            C.write_json(wd / "inventory.json", {
                "package": slug,
                "sha256": C.sha256_file(apk),
                "version_name": "3.2.1",
            })
            static_path = wd / "static.json"
            C.write_json(static_path, {
                "package": slug,
                "findings": [{
                    "rule_id": "NET-CLEARTEXT",
                    "title": "Cleartext HTTP",
                    "severity": "high",
                    "confidence": "confirmed",
                    "masvs": "MASVS-NETWORK-1",
                    "location": "Net.java:10",
                    "evidence": "http://api.backend.test",
                }],
            })
            # Age static.json beyond the default 30-day staleness window.
            old_ts = time.time() - (45 * 86400)
            os.utime(static_path, (old_ts, old_ts))
            # Parseable but unhealthy dynamic artefact (missing findings list).
            C.write_json(wd / "dynamic" / "findings.json", {
                "package": slug,
                "exercise_coverage": {
                    "mode": "deep",
                    "counts": {"activities_exercised": 1},
                    "targets_discovered": {"activities": 2},
                },
            })
            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})

            md = R.render_app(apk, cfg=cfg, fmt="markdown").path.read_text(encoding="utf-8")
            full_json = json.loads(R.render_app(apk, cfg=cfg, fmt="json").path.read_text(encoding="utf-8"))
            non_compact = R.build_json_report_doc(apk, cfg=cfg, compact_json=False)
            compact = R.build_json_report_doc(apk, cfg=cfg, compact_json=True)
            sarif = json.loads(R.render_app(apk, cfg=cfg, fmt="sarif").path.read_text(encoding="utf-8"))
            cov = C.read_json(wd / "coverage.json")

            # Stale stage and unhealthy dynamic agree across every format.
            self.assertTrue(cov["stages"]["static"]["stale"])
            self.assertFalse(cov["stages"]["dynamic"]["ran"])
            self.assertNotIn("dynamic", cov)
            self.assertNotIn("dynamic", compact["coverage"])
            self.assertNotIn("dynamic_coverage", full_json.get("metadata", {}))
            self.assertNotIn("dynamic_coverage", non_compact.get("metadata", {}))
            self.assertIn("| dynamic | error (", md)
            self.assertNotIn("Dynamic Runtime & Exercise Coverage", md)
            self.assertFalse(sarif["runs"][0]["invocations"][0]["executionSuccessful"])
            self.assertTrue(sarif["runs"][0]["properties"]["stage_coverage"]["static"]["stale"])
            self.assertEqual(full_json["metadata"]["version"], "3.2.1")
            self.assertEqual(non_compact["metadata"]["version"], "3.2.1")
            self.assertEqual(compact["metadata"]["version"], "3.2.1")


if __name__ == "__main__":
    unittest.main()
