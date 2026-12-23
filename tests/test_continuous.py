"""Tests for continuous assessment: finding history, trend deltas, and the
differential-regression CLI (`scripts/compare_runs.py`)."""
from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "audit"))
sys.path.insert(0, str(ROOT))

import audit as CLI  # noqa: E402
from lib import common as C  # noqa: E402
from lib import continuous as CT  # noqa: E402
from lib import report as R  # noqa: E402
from lib import report_view as RV  # noqa: E402


def _doc(findings: list[dict], package: str = "com.example.app",
         leads: list[dict] | None = None) -> dict:
    doc: dict = {
        "schema_version": "1.0",
        "metadata": {"pkg": package, "score": 42},
        "findings": findings,
    }
    if leads:
        doc["leads"] = leads
    return doc


def _finding(fid: str, rule: str = "NET-CLEARTEXT", severity: str = "high",
             confidence: str = "likely") -> dict:
    return {
        "finding_id": fid,
        "rule_id": rule,
        "title": f"{rule} issue",
        "severity": severity,
        "confidence": confidence,
        "location": "com/example/A.java:1",
    }


class TestHistoryRecording(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.wd = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_records_and_merges_without_losing_entries(self):
        first = CT.record_history(self.wd, _doc([_finding("a" * 16), _finding("b" * 16)]))
        self.assertEqual(len(first["findings"]), 2)
        second = CT.record_history(self.wd, _doc([_finding("a" * 16)]))
        # The missing finding keeps its entry; the seen one refreshes its count.
        self.assertEqual(len(second["findings"]), 2)
        self.assertEqual(second["findings"]["a" * 16]["runs_seen"], 2)
        self.assertEqual(second["findings"]["b" * 16]["runs_seen"], 1)

    def test_history_is_persisted_and_reloadable(self):
        CT.record_history(self.wd, _doc([_finding("c" * 16)]))
        reloaded = C.read_json(CT.history_path(self.wd))
        self.assertIn("c" * 16, reloaded["findings"])

    def test_records_leads_and_suppressed_buckets(self):
        # Real report shape: potential leads live in the `leads` list.
        lead = _finding("d" * 16, confidence="potential")
        sup = _finding("e" * 16)
        sup["suppressed"] = True
        CT.record_history(self.wd, _doc([], leads=[lead]))
        CT.record_history(self.wd, _doc([sup]))
        entries = C.read_json(CT.history_path(self.wd))["findings"]
        self.assertEqual(entries["d" * 16]["bucket"], "leads")
        self.assertEqual(entries["e" * 16]["bucket"], "suppressed")

    def test_recording_is_disabled_by_default(self):
        self.assertFalse(CT.is_history_enabled(C.load_config()))

    def test_history_gate_is_strict_boolean(self):
        self.assertTrue(CT.is_history_enabled(
            C.Config({"report": {"history_enabled": True}})))
        # Strict per the config schema (report.history_enabled is (bool,)):
        # a string value is not coerced to enabled.
        self.assertFalse(CT.is_history_enabled(
            C.Config({"report": {"history_enabled": "yes"}})))
        self.assertFalse(CT.is_history_enabled(
            C.Config({"report": {"history_enabled": False}})))

    def test_finding_without_id_is_still_tracked(self):
        # A finding lacking finding_id must not vanish from history: the same
        # rule/location key report_diff uses for comparison is applied here.
        no_id = {
            "rule_id": "NET-CLEARTEXT",
            "title": "Cleartext HTTP",
            "severity": "high",
            "confidence": "likely",
            "location": "com/example/A.java:1",
        }
        CT.record_history(self.wd, _doc([no_id]))
        entries = C.read_json(CT.history_path(self.wd))["findings"]
        self.assertEqual(len(entries), 1)
        key = next(iter(entries))
        self.assertTrue(key.startswith("NET-CLEARTEXT:"))

    def test_bucket_is_clamped_to_known_values(self):
        CT.record_history(self.wd, _doc([_finding("a" * 16)]))
        path = CT.history_path(self.wd)
        history = C.read_json(path)
        history["findings"]["a" * 16]["bucket"] = "corrupted"
        path.write_text(json.dumps(history), encoding="utf-8")
        summary = CT.trend_summary(self.wd)
        self.assertEqual(summary["by_bucket"]["primary"], 1)
        self.assertNotIn("corrupted", summary["by_bucket"])

    def test_runs_seen_zero_is_incremented_not_reset(self):
        CT.record_history(self.wd, _doc([_finding("a" * 16)]))
        path = CT.history_path(self.wd)
        history = C.read_json(path)
        history["findings"]["a" * 16]["runs_seen"] = 0
        path.write_text(json.dumps(history), encoding="utf-8")
        history = CT.record_history(self.wd, _doc([_finding("a" * 16)]))
        # 0 is a real value: it increments to 1 rather than being treated as 1.
        self.assertEqual(history["findings"]["a" * 16]["runs_seen"], 1)

    def test_failed_write_leaves_previous_history_intact(self):
        CT.record_history(self.wd, _doc([_finding("a" * 16)]))
        before = CT.history_path(self.wd).read_text(encoding="utf-8")
        with mock.patch("json.dumps", side_effect=RuntimeError("disk hiccup")):
            with self.assertRaises(RuntimeError):
                CT.record_history(self.wd, _doc([_finding("b" * 16)]))
        # Atomic write semantics: the previous document survives a failed write.
        self.assertEqual(CT.history_path(self.wd).read_text(encoding="utf-8"), before)
        leftovers = list(self.wd.glob(".finding_history.json.*.tmp"))
        self.assertEqual(leftovers, [])


class TestTrendSummary(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.wd = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_delta_classifies_new_recurring_absent(self):
        CT.record_history(self.wd, _doc([_finding("a" * 16), _finding("b" * 16)]))
        summary = CT.trend_summary(self.wd, _doc([_finding("a" * 16), _finding("f" * 16)]))
        delta = summary["delta"]
        self.assertEqual(delta["new"], ["f" * 16])
        self.assertEqual(delta["recurring"], ["a" * 16])
        self.assertEqual(delta["absent"], ["b" * 16])
        self.assertEqual(delta["new_count"], 1)
        self.assertEqual(delta["absent_count"], 1)

    def test_summary_without_doc_reports_totals(self):
        CT.record_history(self.wd, _doc([_finding("a" * 16)]))
        summary = CT.trend_summary(self.wd)
        self.assertEqual(summary["tracked_findings"], 1)
        self.assertEqual(summary["by_bucket"]["primary"], 1)
        self.assertNotIn("delta", summary)

    def test_empty_history_is_safe(self):
        summary = CT.trend_summary(self.wd, _doc([_finding("a" * 16)]))
        self.assertEqual(summary["delta"]["new_count"], 1)

    def test_format_trend_text_is_deterministic(self):
        CT.record_history(self.wd, _doc([_finding("a" * 16)]))
        s1 = CT.format_trend_text(CT.trend_summary(self.wd, _doc([_finding("a" * 16)])))
        s2 = CT.format_trend_text(CT.trend_summary(self.wd, _doc([_finding("a" * 16)])))
        self.assertEqual(s1, s2)
        self.assertIn("new=", s1)

    def test_trend_summary_counts_every_bucket_and_renders_them(self):
        # History entries recorded with the extended bucket vocabulary are
        # counted under their real category instead of folding into primary.
        sdk = dict(_finding("s" * 16, rule="SCA-CVE-2026-1234", severity="high"),
                   origin="sdk")
        refuted = dict(_finding("r" * 16, severity="high"),
                       arbitration={"state": "refuted_by_observation"})
        positive = dict(_finding("p" * 16, rule="MANIFEST-PINNING", severity="info"),
                        positive=True)
        doc = {
            "metadata": {"pkg": "com.example.app"},
            "findings": [_finding("a" * 16), positive],
            "leads": [_finding("l" * 16, rule="CRYPTO-STATIC-IV", severity="medium")],
            "suppressed": [dict(_finding("x" * 16, severity="low"), suppressed=True)],
            "sdk_findings": [sdk],
            "refuted_findings": [refuted],
        }
        CT.record_history(self.wd, doc)
        summary = CT.trend_summary(self.wd)
        self.assertEqual(summary["by_bucket"], {
            "primary": 1, "leads": 1, "suppressed": 1,
            "sdk": 1, "refuted": 1, "positive": 1,
        })
        self.assertIn("sdk=1 refuted=1 positive=1", CT.format_trend_text(summary))


class TestTrendPopulation(unittest.TestCase):
    """The history doc's primary bucket is exactly the report's §1 population."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.apk = root / "app.apk"
        self.apk.write_bytes(b"PK")
        app_dir = root / "work" / "com.example.app"
        app_dir.mkdir(parents=True)
        (app_dir / "apk.path").write_text(str(self.apk))
        C.write_json(app_dir / "inventory.json", {"package": "com.example.app", "sha256": "abc"})
        C.write_json(app_dir / "static.json", {"package": "com.example.app", "findings": []})
        self.cfg = C.Config({
            "paths": {"work": str(root / "work"), "reports": str(root / "reports")},
            "report": {"history_enabled": True},
        })

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def _findings() -> list[dict]:
        return [
            _finding("a" * 16, severity="high", confidence="confirmed"),
            _finding("b" * 16, rule="AUTH-BIOMETRIC-NO-CRYPTO", severity="high",
                     confidence="potential"),
            {**_finding("c" * 16, rule="SCA-CVE", severity="medium",
                        confidence="confirmed"), "origin": "sdk"},
            {**_finding("d" * 16, rule="KT-COMPANION-SECRET", severity="info",
                        confidence="likely"), "positive": True},
            {**_finding("e" * 16, severity="high", confidence="confirmed"),
             "suppressed": True},
        ]

    def _capture_trend_doc(self, include_potential: bool) -> tuple[dict, dict]:
        """Run the report stage, returning (history doc, §1 JSON doc).

        Both documents are produced under the same mocked loader, so their
        populations come from one and the same finding list.
        """
        captured: dict = {}
        real = CT.record_history

        def spy(wd, doc, **kw):
            captured["doc"] = doc
            return real(wd, doc, **kw)

        findings = self._findings()
        args = SimpleNamespace(include_potential=include_potential)
        with mock.patch.object(R, "run", return_value=0), \
                mock.patch.object(RV, "load_findings_with_diagnostics",
                                  return_value=(findings, {})), \
                mock.patch.object(CT, "record_history", spy):
            CLI._run_report_stage(R, [self.apk], args, cfg=self.cfg, strict=False)
            ref = R.build_json_report_doc(self.apk, include_potential=include_potential,
                                          cfg=self.cfg)
        return captured["doc"], ref

    def test_trend_primary_matches_report_section_1(self):
        doc, ref = self._capture_trend_doc(include_potential=False)
        # sdk findings, positive controls and suppressed entries never leak
        # into primary: the trend tracks the same defects-only population §1.
        self.assertEqual([f["finding_id"] for f in doc["findings"]], ["a" * 16])
        self.assertEqual([f["finding_id"] for f in doc["leads"]], ["b" * 16])
        self.assertEqual([f["finding_id"] for f in doc["sdk_findings"]], ["c" * 16])
        self.assertEqual([f["finding_id"] for f in doc["positives"]], ["d" * 16])
        self.assertEqual([f["finding_id"] for f in doc["suppressed"]], ["e" * 16])
        self.assertEqual(
            [f["finding_id"] for f in ref["findings"]],
            [f["finding_id"] for f in doc["findings"]])

    def test_trend_primary_follows_include_potential_like_section_1(self):
        doc, ref = self._capture_trend_doc(include_potential=True)
        self.assertEqual(
            sorted(f["finding_id"] for f in doc["findings"]),
            sorted(["a" * 16, "b" * 16]))
        self.assertEqual(
            sorted(f["finding_id"] for f in ref["findings"]),
            sorted(f["finding_id"] for f in doc["findings"]))


class TestRegressionGate(unittest.TestCase):
    def test_regression_findings_includes_new_and_regressed(self):
        cur = _doc([_finding("a" * 16), _finding("b" * 16)])
        prev = _doc([])
        diff = R.compare_reports(cur, prev)
        self.assertEqual(len(CT.regression_findings(diff)), 2)

    def test_no_regressions_on_identical_reports(self):
        doc = _doc([_finding("a" * 16)])
        self.assertEqual(CT.regression_findings(R.compare_reports(doc, doc)), [])

    def test_fixed_findings_are_not_regressions(self):
        cur = _doc([])
        prev = _doc([_finding("a" * 16)])
        self.assertEqual(CT.regression_findings(R.compare_reports(cur, prev)), [])


    def test_collect_sees_every_bucket_compare_reports_sees(self):
        # Parity contract: history tracking derives keys and buckets through
        # the same helper as the regression gate, so a finding that reaches
        # --compare is also recorded in history (and field-derived states
        # classify identically in both views).
        sdk = dict(_finding("s" * 16, rule="SCA-CVE-2026-1234", severity="high"),
                   origin="sdk")
        refuted = dict(_finding("r" * 16, severity="high"),
                       arbitration={"state": "refuted_by_observation"})
        positive = dict(_finding("p" * 16, rule="MANIFEST-PINNING", severity="info"),
                        positive=True)
        doc = {
            "metadata": {"pkg": "com.example.app"},
            "findings": [positive],
            "leads": [],
            "suppressed": [],
            "sdk_findings": [sdk],
            "refuted_findings": [refuted],
            "positives": [positive],
        }
        collected = CT._collect(doc)
        self.assertEqual(collected["s" * 16]["bucket"], "sdk")
        self.assertEqual(collected["r" * 16]["bucket"], "refuted")
        self.assertEqual(collected["p" * 16]["bucket"], "positive")


class TestRegressionGateClassification(unittest.TestCase):
    """Suppression-dominant classification and non-gating bucket semantics.

    Bucket transitions dominate severity/confidence deltas: suppression is an
    accepted risk that no longer gates, so newly-suppressed is improved even
    when severity/confidence increased, while unsuppression stays regressed.
    SDK findings behave like primary for new/worsened detection (they score
    and gate); refuted/positive items are unchanged-count only.
    """

    @staticmethod
    def _doc_with(findings: list[dict], suppressed: list[dict] | None = None,
                  sdk: list[dict] | None = None, refuted: list[dict] | None = None,
                  positives: list[dict] | None = None, score: float = 50.0) -> dict:
        return {
            "schema_version": "2.0",
            "metadata": {"pkg": "com.example.app", "score": score},
            "findings": findings,
            "suppressed": suppressed or [],
            "sdk_findings": sdk or [],
            "refuted_findings": refuted or [],
            "positives": positives or [],
        }

    def test_newly_suppressed_finding_is_improved_not_regressed(self):
        prev = self._doc_with([_finding("a" * 16, severity="high", confidence="likely")])
        suppressed = _finding("a" * 16, severity="critical", confidence="confirmed")
        suppressed["suppressed"] = True
        cur = self._doc_with([], suppressed=[suppressed])
        diff = R.compare_reports(cur, prev)
        self.assertEqual(diff["summary"]["improved"], 1)
        self.assertEqual(diff["summary"]["regressed"], 0)
        self.assertEqual(CT.regression_findings(diff), [])
        # The severity/confidence movement is recorded on the improved item
        # for transparency, alongside the bucket transition.
        item = diff["improved"][0]
        self.assertEqual(item["previous_severity"], "high")
        self.assertEqual(item["current_severity"], "critical")
        self.assertEqual(item["previous_bucket"], "primary")
        self.assertEqual(item["current_bucket"], "suppressed")

    def test_unsuppressed_finding_stays_regressed(self):
        prev = self._doc_with([], suppressed=[_finding("a" * 16, severity="low")])
        cur = self._doc_with([_finding("a" * 16, severity="low")])
        diff = R.compare_reports(cur, prev)
        self.assertEqual(diff["summary"]["regressed"], 1)
        self.assertEqual(diff["summary"]["improved"], 0)
        self.assertEqual(len(CT.regression_findings(diff)), 1)

    def test_new_sdk_finding_is_detected_like_primary(self):
        prev = self._doc_with([])
        sdk = dict(_finding("s" * 16, rule="SCA-CVE-2026-1234", severity="critical"),
                   origin="sdk")
        cur = self._doc_with([], sdk=[sdk], score=60.0)
        diff = R.compare_reports(cur, prev)
        self.assertEqual(diff["summary"]["new"], 1)
        self.assertEqual(len(CT.regression_findings(diff)), 1)

    def test_worsened_sdk_finding_is_regressed(self):
        sdk_prev = dict(_finding("s" * 16, rule="SCA-CVE-2026-1234", severity="medium"),
                        origin="sdk")
        sdk_cur = dict(_finding("s" * 16, rule="SCA-CVE-2026-1234", severity="critical"),
                       origin="sdk")
        diff = R.compare_reports(self._doc_with([], sdk=[sdk_cur]),
                                 self._doc_with([], sdk=[sdk_prev]))
        self.assertEqual(diff["summary"]["regressed"], 1)
        self.assertEqual(len(CT.regression_findings(diff)), 1)

    def test_disappeared_sdk_finding_is_fixed(self):
        sdk = dict(_finding("s" * 16, rule="SCA-CVE-2026-1234", severity="high"),
                   origin="sdk")
        diff = R.compare_reports(self._doc_with([]), self._doc_with([], sdk=[sdk]))
        self.assertEqual(diff["summary"]["fixed"], 1)
        self.assertEqual(CT.regression_findings(diff), [])

    def test_refuted_and_positive_items_are_unchanged_count_only(self):
        refuted = dict(_finding("r" * 16, severity="high"),
                       arbitration={"state": "refuted_by_observation"})
        positive = dict(_finding("p" * 16, rule="MANIFEST-PINNING", severity="info"),
                        positive=True)
        prev = self._doc_with([])
        cur = self._doc_with([], refuted=[refuted], positives=[positive])
        diff = R.compare_reports(cur, prev)
        self.assertEqual(diff["summary"], {
            "new": 0, "fixed": 0, "regressed": 0, "improved": 0, "unchanged": 2,
            "unmeasured": 0,
        })
        self.assertEqual(CT.regression_findings(diff), [])
        # Disappearing non-gating items are not fixes either.
        diff2 = R.compare_reports(prev, cur)
        self.assertEqual(diff2["summary"], {
            "new": 0, "fixed": 0, "regressed": 0, "improved": 0, "unchanged": 2,
            "unmeasured": 0,
        })
        self.assertEqual(CT.regression_findings(diff2), [])

    def test_gating_to_refuted_transition_is_unchanged_count_only(self):
        refuted = dict(_finding("a" * 16, severity="critical", confidence="confirmed"),
                       arbitration={"state": "refuted_by_observation"})
        diff = R.compare_reports(self._doc_with([], refuted=[refuted]),
                                 self._doc_with([_finding("a" * 16, severity="high")]))
        self.assertEqual(diff["summary"]["improved"], 0)
        self.assertEqual(diff["summary"]["regressed"], 0)
        self.assertEqual(diff["summary"]["unchanged"], 1)
        self.assertEqual(CT.regression_findings(diff), [])

    def test_refuted_sdk_finding_is_non_gating_wherever_it_is_listed(self):
        # Arbitration applies to third-party findings too: a refuted SDK item
        # is listed under "sdk_findings", and its refuted state - not the
        # containing list - must decide that it does not gate.
        sdk = dict(_finding("s" * 16, rule="SCA-CVE-2026-1234", severity="critical"),
                   origin="sdk", arbitration={"state": "refuted_by_observation"})
        diff = R.compare_reports(self._doc_with([], sdk=[sdk]), self._doc_with([]))
        self.assertEqual(diff["summary"]["new"], 0)
        self.assertEqual(diff["summary"]["unchanged"], 1)
        self.assertEqual(CT.regression_findings(diff), [])

    def test_positive_control_in_primary_findings_is_non_gating(self):
        # Default-format reports list positive controls inside "findings";
        # the positive state, not the containing list, keeps them non-gating.
        positive = dict(_finding("p" * 16, rule="MANIFEST-PINNING", severity="info"),
                        positive=True)
        diff = R.compare_reports(self._doc_with([positive]), self._doc_with([]))
        self.assertEqual(diff["summary"]["new"], 0)
        self.assertEqual(diff["summary"]["unchanged"], 1)
        self.assertEqual(CT.regression_findings(diff), [])

    def test_sdk_findings_not_measured_by_the_other_document_are_not_classified(self):
        # A document without an sdk_findings key (older default-format
        # snapshot) never recorded third-party findings: its SDK population is
        # "not measured", so a report-format change must not manufacture gate
        # trips in either direction.
        sdk = dict(_finding("s" * 16, rule="SCA-CVE-2026-1234", severity="critical"),
                   origin="sdk")
        old_prev = {
            "schema_version": "2.0",
            "metadata": {"pkg": "com.example.app"},
            "findings": [], "leads": [], "suppressed": [],
        }
        diff = R.compare_reports(self._doc_with([], sdk=[sdk]), old_prev)
        self.assertEqual(diff["summary"]["new"], 0)
        self.assertEqual(CT.regression_findings(diff), [])
        diff2 = R.compare_reports(old_prev, self._doc_with([], sdk=[sdk]))
        self.assertEqual(diff2["summary"]["fixed"], 0)
        self.assertEqual(diff2["summary"]["unchanged"], 1)
        self.assertEqual(CT.regression_findings(diff2), [])

    def test_malformed_arbitration_field_degrades_to_not_refuted(self):
        # Compare inputs include operator-supplied snapshot files: a malformed
        # arbitration field must not crash the comparison.  An unparseable
        # state is treated as not refuted (fail-closed toward gating).
        item = dict(_finding("m" * 16, severity="high"),
                    arbitration="refuted_by_observation")
        diff = R.compare_reports(self._doc_with([item]), self._doc_with([]))
        self.assertEqual(diff["summary"]["new"], 1)

    def test_malformed_rule_id_degrades_without_crashing(self):
        # A non-string rule_id must not crash the positive-control check
        # (set membership on an unhashable value); the item still gates like
        # a plain finding.
        for bad in (["bad"], {"a": 1}, 42, None):
            item = {"rule_id": bad, "severity": "high", "confidence": "likely",
                    "location": "A.java:1"}
            diff = R.compare_reports(self._doc_with([item]), self._doc_with([]))
            self.assertEqual(diff["summary"]["new"], 1)
        # An explicit positive flag still wins even with a malformed rule_id.
        flagged = {"rule_id": ["bad"], "positive": True, "severity": "info",
                   "confidence": "confirmed", "location": "A.java:1"}
        diff2 = R.compare_reports(self._doc_with([flagged]), self._doc_with([]))
        self.assertEqual(diff2["summary"]["new"], 0)
        self.assertEqual(diff2["summary"]["unchanged"], 1)

    def test_malformed_sdk_findings_value_warns_and_stays_not_measured(self):
        # A snapshot whose sdk_findings value is malformed (present but not a
        # list) warns the operator and stays "not measured" — the fail-safe
        # direction for the gate.
        sdk = dict(_finding("s" * 16, rule="SCA-CVE-2026-1234", severity="critical"),
                   origin="sdk")
        prev = {"schema_version": "2.0", "metadata": {"pkg": "com.example.app"},
                "findings": [], "sdk_findings": {"corrupted": True}}
        with mock.patch.object(C, "warn") as warn:
            diff = R.compare_reports(self._doc_with([], sdk=[sdk]), prev)
        self.assertEqual(diff["summary"]["new"], 0)
        self.assertEqual(CT.regression_findings(diff), [])
        self.assertTrue(
            any("sdk_findings is not a list" in str(call) for call in warn.call_args_list),
            "expected a warning about the malformed sdk_findings value",
        )

    def test_positive_control_listed_in_findings_and_positives_classifies_once(self):
        # Every JSON report lists positive controls in both "findings" and
        # "positives"; field derivation classifies both copies identically, so
        # the control is counted once and never gates.
        positive = dict(_finding("p" * 16, rule="MANIFEST-PINNING", severity="info"),
                        positive=True)
        diff = R.compare_reports(self._doc_with([positive], positives=[positive]),
                                 self._doc_with([]))
        self.assertEqual(diff["summary"], {
            "new": 0, "fixed": 0, "regressed": 0, "improved": 0, "unchanged": 1,
            "unmeasured": 0,
        })
        self.assertEqual(CT.regression_findings(diff), [])


class TestSourceAwareTransitions(unittest.TestCase):
    """Source-health classification of cross-run transitions.

    A finding that regains a gating bucket (refutation lifted, positive
    control turned defect) gates again and regresses.  An absence is only
    remediation when the stage that produces the finding measured the
    surface again: a missing/error/stale/unverified source classifies the
    absence as unmeasured, while health that is unavailable keeps the prior
    behavior so older snapshots compare exactly as before.
    """

    @staticmethod
    def _doc_with(findings: list[dict] | None = None, *,
                  suppressed: list[dict] | None = None,
                  sdk: list[dict] | None = None,
                  refuted: list[dict] | None = None,
                  positives: list[dict] | None = None,
                  coverage: dict | None = None) -> dict:
        doc = {
            "schema_version": "2.0",
            "metadata": {"pkg": "com.example.app", "score": 50.0},
            "findings": findings or [],
            "suppressed": suppressed or [],
            "sdk_findings": sdk or [],
            "refuted_findings": refuted or [],
            "positives": positives or [],
        }
        if coverage is not None:
            doc["coverage"] = coverage
        return doc

    @staticmethod
    def _sca_finding() -> dict:
        return dict(_finding("c" * 16, rule="SCA-CVE-2026-1234", severity="high"),
                    source="sca")

    def test_reactivated_refuted_finding_is_a_regression(self):
        for severity in ("high", "critical"):
            with self.subTest(severity=severity):
                refuted = dict(_finding("r" * 16, severity=severity,
                                        confidence="confirmed"),
                               arbitration={"state": "refuted_by_observation"})
                prev = self._doc_with(refuted=[refuted])
                cur = self._doc_with([_finding("r" * 16, severity=severity,
                                               confidence="confirmed")])
                diff = R.compare_reports(cur, prev)
                self.assertEqual(diff["summary"]["regressed"], 1)
                self.assertEqual(diff["summary"]["unchanged"], 0)
                self.assertEqual(len(CT.regression_findings(diff)), 1)
                item = diff["regressed"][0]
                self.assertEqual(item["previous_bucket"], "refuted")
                self.assertEqual(item["current_bucket"], "primary")

    def test_positive_control_becoming_defect_is_a_regression(self):
        # A finding recorded as a positive control that comes back as a
        # defect gates again.  The rule here is not itself a positive rule,
        # so the previous bucket comes from the item's own positive flag and
        # the current bucket from its absence.
        positive = dict(_finding("p" * 16, severity="info"), positive=True)
        prev = self._doc_with(positives=[positive])
        defect = _finding("p" * 16, severity="medium", confidence="confirmed")
        diff = R.compare_reports(self._doc_with([defect]), prev)
        self.assertEqual(diff["summary"]["regressed"], 1)
        self.assertEqual(len(CT.regression_findings(diff)), 1)
        item = diff["regressed"][0]
        self.assertEqual(item["previous_bucket"], "positive")
        self.assertEqual(item["current_bucket"], "primary")

    def test_gating_to_positive_transition_is_unchanged_and_never_fixed(self):
        # Documented policy: leaving the gating population (here into the
        # positive-control bucket) is unchanged-count only — it is never
        # reported as fixed or improved.
        positive = dict(_finding("a" * 16, rule="MANIFEST-PINNING", severity="info"),
                        positive=True)
        diff = R.compare_reports(self._doc_with(positives=[positive]),
                                 self._doc_with([_finding("a" * 16, severity="low")]))
        self.assertEqual(diff["summary"]["fixed"], 0)
        self.assertEqual(diff["summary"]["improved"], 0)
        self.assertEqual(diff["summary"]["unchanged"], 1)

    def test_missing_source_stage_makes_absence_unmeasured(self):
        prev = self._doc_with([self._sca_finding()])
        status = {"sca": {"stage": "sca", "ran": False, "status": "not_run"}}
        diff = R.compare_reports(self._doc_with([]), prev, current_status=status)
        self.assertEqual(diff["summary"]["fixed"], 0)
        self.assertEqual(diff["summary"]["unmeasured"], 1)
        self.assertEqual(CT.regression_findings(diff), [])
        item = diff["unmeasured"][0]
        self.assertEqual(item["state"], "unmeasured")
        self.assertEqual(item["stage"], "sca")
        self.assertEqual(item["previous_bucket"], "primary")
        self.assertIsNone(item["current_bucket"])
        self.assertIn("not_run", item["reason"])

    def test_errored_source_stage_makes_absence_unmeasured_with_reason(self):
        prev = self._doc_with([self._sca_finding()])
        status = {"sca": {"ran": False, "status": "error",
                          "reason": "dependency-check failed for this target"}}
        diff = R.compare_reports(self._doc_with([]), prev, current_status=status)
        self.assertEqual(diff["summary"]["fixed"], 0)
        self.assertEqual(diff["summary"]["unmeasured"], 1)
        self.assertIn("dependency-check failed", diff["unmeasured"][0]["reason"])

    def test_partial_source_stage_makes_absence_unmeasured(self):
        prev = self._doc_with([self._sca_finding()])
        status = {"sca": {"ran": True, "status": "partial",
                          "reason": "osv db truncated: cap reached"}}
        diff = R.compare_reports(self._doc_with([]), prev, current_status=status)
        self.assertEqual(diff["summary"]["fixed"], 0)
        self.assertEqual(diff["summary"]["unmeasured"], 1)
        self.assertEqual(diff["unmeasured"][0]["stage"], "sca")
        self.assertIn("osv db truncated", diff["unmeasured"][0]["reason"])

    def test_stale_source_stage_makes_absence_unmeasured(self):
        prev = self._doc_with([self._sca_finding()])
        status = {"sca": {"ran": True, "status": "ok", "stale": True}}
        diff = R.compare_reports(self._doc_with([]), prev, current_status=status)
        self.assertEqual(diff["summary"]["fixed"], 0)
        self.assertEqual(diff["summary"]["unmeasured"], 1)
        self.assertIn("stale", diff["unmeasured"][0]["reason"])

    def test_unverified_source_stage_makes_absence_unmeasured(self):
        # The stage ran, but its evidence cannot be verified against the
        # current target, so its silence proves nothing.
        prev = self._doc_with([self._sca_finding()])
        status = {"sca": {"ran": True, "status": "ok",
                          "health": {"identity": {"verdict": "unverified"}}}}
        diff = R.compare_reports(self._doc_with([]), prev, current_status=status)
        self.assertEqual(diff["summary"]["fixed"], 0)
        self.assertEqual(diff["summary"]["unmeasured"], 1)
        self.assertIn("unverified", diff["unmeasured"][0]["reason"])

    def test_healthy_source_absence_is_still_fixed(self):
        prev = self._doc_with([self._sca_finding()])
        status = {"sca": {"ran": True, "status": "ok", "stale": False}}
        diff = R.compare_reports(self._doc_with([]), prev, current_status=status)
        self.assertEqual(diff["summary"]["fixed"], 1)
        self.assertEqual(diff["summary"]["unmeasured"], 0)
        self.assertEqual(CT.regression_findings(diff), [])

    def test_stage_absent_from_status_mapping_keeps_fixed(self):
        # Health that says nothing about the finding's stage must not
        # reclassify it: an optional plugin outside the core status table
        # (or a partial mapping) keeps the prior behavior.
        prev = self._doc_with([self._sca_finding()])
        status = {"dynamic": {"ran": True, "status": "ok"}}
        diff = R.compare_reports(self._doc_with([]), prev, current_status=status)
        self.assertEqual(diff["summary"]["fixed"], 1)
        self.assertEqual(diff["summary"]["unmeasured"], 0)

    def test_absent_health_keeps_prior_fixed_behavior(self):
        # Old snapshots carry no health fields: the comparison must not
        # silently reinterpret them.
        prev = self._doc_with([self._sca_finding()])
        diff = R.compare_reports(self._doc_with([]), prev)
        self.assertEqual(diff["summary"]["fixed"], 1)
        self.assertEqual(diff["summary"]["unmeasured"], 0)

    def test_embedded_coverage_block_drives_unmeasured(self):
        # Compact reports embed coverage.stages; the comparison reads it when
        # no explicit status mapping is passed, and an explicit mapping wins.
        prev = self._doc_with([self._sca_finding()])
        cur = self._doc_with([], coverage={"stages": {
            "sca": {"ran": False, "state": "not_run", "reason": "sca did not run"},
        }})
        diff = R.compare_reports(cur, prev)
        self.assertEqual(diff["summary"]["unmeasured"], 1)
        self.assertEqual(diff["summary"]["fixed"], 0)
        diff2 = R.compare_reports(
            cur, prev, current_status={"sca": {"ran": True, "status": "ok"}})
        self.assertEqual(diff2["summary"]["fixed"], 1)
        self.assertEqual(diff2["summary"]["unmeasured"], 0)

    def test_new_finding_from_unmeasured_previous_source_is_not_new(self):
        cur = self._doc_with([self._sca_finding()])
        prev = self._doc_with([])
        status = {"sca": {"ran": False, "status": "error", "reason": "sca failed"}}
        diff = R.compare_reports(cur, prev, previous_status=status)
        self.assertEqual(diff["summary"]["new"], 0)
        self.assertEqual(diff["summary"]["unmeasured"], 1)
        self.assertEqual(CT.regression_findings(diff), [])
        item = diff["unmeasured"][0]
        self.assertIsNone(item["previous_bucket"])
        self.assertEqual(item["current_bucket"], "primary")
        # Without previous health the prior behavior holds: the finding is new.
        diff2 = R.compare_reports(cur, prev)
        self.assertEqual(diff2["summary"]["new"], 1)
        self.assertEqual(diff2["summary"]["unmeasured"], 0)

    def test_sdk_absence_with_unmeasured_source_is_unmeasured(self):
        # The sdk_findings key is present (the third-party population was
        # recorded), but the stage whose engine produced the CVE did not run:
        # the source-aware generalization of the SDK not-measured handling
        # keeps this absence unmeasured instead of fixed.
        sdk = dict(_finding("s" * 16, rule="SCA-CVE-2026-1234", severity="high"),
                   origin="sdk", source="sca")
        prev = self._doc_with(sdk=[sdk])
        cur = self._doc_with(sdk=[])
        status = {"sca": {"ran": False, "status": "error", "reason": "sca failed"}}
        diff = R.compare_reports(cur, prev, current_status=status)
        self.assertEqual(diff["summary"]["fixed"], 0)
        self.assertEqual(diff["summary"]["unmeasured"], 1)

    def test_multi_source_absence_is_unmeasured_when_any_engine_is(self):
        f = dict(_finding("m" * 16, severity="high"), source="static+dynamic")
        prev = self._doc_with([f])
        down_dynamic = {"dynamic": {"ran": False, "status": "error",
                                    "reason": "no device"}}
        diff = R.compare_reports(self._doc_with([]), prev, current_status=down_dynamic)
        self.assertEqual(diff["summary"]["unmeasured"], 1)
        self.assertEqual(diff["unmeasured"][0]["stage"], "dynamic")
        both_healthy = {
            "static": {"ran": True, "status": "ok"},
            "dynamic": {"ran": True, "status": "ok"},
        }
        diff2 = R.compare_reports(self._doc_with([]), prev,
                                  current_status=both_healthy)
        self.assertEqual(diff2["summary"]["fixed"], 1)
        self.assertEqual(diff2["summary"]["unmeasured"], 0)

    def test_stage_derivation_falls_back_to_rule_routing(self):
        # Without a source field the canonical rule-to-stage routing decides.
        prev = self._doc_with([_finding("c" * 16, rule="SCA-CVE-2026-1234",
                                        severity="high")])
        status = {"sca": {"ran": False, "status": "not_run"}}
        diff = R.compare_reports(self._doc_with([]), prev, current_status=status)
        self.assertEqual(diff["summary"]["unmeasured"], 1)
        self.assertEqual(diff["unmeasured"][0]["stage"], "sca")

    def test_suppression_dominance_holds_with_health_present(self):
        status = {"static": {"ran": True, "status": "ok"}}
        prev = self._doc_with([_finding("a" * 16, severity="high")])
        suppressed = dict(_finding("a" * 16, severity="critical"), suppressed=True)
        diff = R.compare_reports(self._doc_with(suppressed=[suppressed]), prev,
                                 current_status=status)
        self.assertEqual(diff["summary"]["improved"], 1)
        self.assertEqual(diff["summary"]["regressed"], 0)
        lifted_prev = self._doc_with(
            suppressed=[dict(_finding("b" * 16, severity="low"), suppressed=True)])
        diff2 = R.compare_reports(self._doc_with([_finding("b" * 16, severity="low")]),
                                  lifted_prev, current_status=status)
        self.assertEqual(diff2["summary"]["regressed"], 1)
        self.assertEqual(diff2["summary"]["improved"], 0)

    def test_malformed_status_mapping_warns_and_keeps_prior_behavior(self):
        prev = self._doc_with([self._sca_finding()])
        with mock.patch.object(C, "warn") as warn:
            diff = R.compare_reports(self._doc_with([]), prev,
                                     current_status="garbage")
        self.assertEqual(diff["summary"]["fixed"], 1)
        self.assertTrue(
            any("source status is not a dict" in str(call)
                for call in warn.call_args_list),
            "expected a warning about the malformed source status",
        )

    def test_malformed_status_entries_fail_closed(self):
        # A claimed status entry that cannot be read must not pass for a
        # measured surface; a malformed embedded coverage block is ignored
        # (prior behavior).
        prev = self._doc_with([self._sca_finding()])
        for bad in ("garbage", 42, None, ["sca"]):
            with self.subTest(entry=bad):
                diff = R.compare_reports(self._doc_with([]), prev,
                                         current_status={"sca": bad})
                self.assertEqual(diff["summary"]["unmeasured"], 1)
                self.assertEqual(diff["summary"]["fixed"], 0)
        cur = self._doc_with([], coverage={"stages": "garbage"})
        diff2 = R.compare_reports(cur, prev)
        self.assertEqual(diff2["summary"]["fixed"], 1)
        self.assertEqual(diff2["summary"]["unmeasured"], 0)

    def test_unmeasured_reason_is_redacted_and_bounded(self):
        long_reason = "sca failed: api_key=supersecretvalue1234567890 " + "x" * 1000
        prev = self._doc_with([self._sca_finding()])
        status = {"sca": {"ran": False, "status": "error", "reason": long_reason}}
        diff = R.compare_reports(self._doc_with([]), prev, current_status=status)
        reason = diff["unmeasured"][0]["reason"]
        self.assertNotIn("supersecretvalue1234567890", reason)
        self.assertIn("[REDACTED]", reason)
        self.assertLessEqual(len(reason), 300)

    def test_format_compare_text_renders_unmeasured_section(self):
        prev = self._doc_with([self._sca_finding()])
        status = {"sca": {"ran": False, "status": "not_run"}}
        diff = R.compare_reports(self._doc_with([]), prev, current_status=status)
        text = R.format_compare_text(diff)
        self.assertIn("unmeasured=1", text)
        self.assertIn("Unmeasured (1):", text)
        self.assertIn("[sca]", text)
        # Fixed items still render the same way as before.
        diff2 = R.compare_reports(self._doc_with([]), prev,
                                  current_status={"sca": {"ran": True, "status": "ok"}})
        text2 = R.format_compare_text(diff2)
        self.assertIn("unmeasured=0", text2)
        self.assertIn("Fixed (1):", text2)


class TestCompareRunsCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.script = ROOT / "scripts" / "compare_runs.py"

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, name: str, doc: dict) -> Path:
        path = self.root / name
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def _run(self, *args) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(self.script), *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60,
        )

    def test_self_compare_is_clean(self):
        doc = _doc([_finding("a" * 16)])
        path = self._write("rep.json", doc)
        proc = self._run(str(path), str(path), "--fail-on-regressed")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("new=0, fixed=0", proc.stdout)

    def test_malformed_snapshot_items_do_not_crash_the_cli(self):
        # scripts/compare_runs.py must tolerate malformed finding items the
        # way compare_reports does (exit by content, never a traceback).
        malformed = {"metadata": {"pkg": "com.example.app"},
                     "findings": [{"rule_id": ["bad"], "severity": "high"}]}
        path = self._write("bad.json", malformed)
        proc = self._run(str(path), str(path), "--fail-on-regressed")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("no regressions", proc.stdout)

    def test_regression_gate_exits_three(self):
        prev = self._write("prev.json", _doc([]))
        cur = self._write("cur.json", _doc([_finding("a" * 16)]))
        proc = self._run(str(cur), str(prev), "--fail-on-regressed")
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertIn("REGRESSIONS: 1", proc.stdout)

    def test_newly_suppressed_report_exits_zero(self):
        # Suppression is an accepted risk that no longer gates: a finding
        # whose severity/confidence increased while being suppressed must not
        # trip the regression gate.
        prev = self._write("prev.json", _doc([_finding("a" * 16, severity="high",
                                                       confidence="likely")]))
        suppressed = _finding("a" * 16, severity="critical", confidence="confirmed")
        suppressed["suppressed"] = True
        cur = self._write("cur.json", {**_doc([]), "suppressed": [suppressed]})
        proc = self._run(str(cur), str(prev), "--fail-on-regressed")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("regressed=0, improved=1", proc.stdout)
        self.assertIn("no regressions", proc.stdout)

    def test_new_sdk_finding_in_compact_doc_exits_three(self):
        # Compact-JSON docs carry third-party findings in "sdk_findings"; the
        # gate must see them like primary findings.
        prev = self._write("prev.json", {**_doc([]), "sdk_findings": []})
        sdk = dict(_finding("s" * 16, rule="SCA-CVE-2026-1234", severity="critical"),
                   origin="sdk")
        cur = self._write("cur.json", {**_doc([]), "sdk_findings": [sdk]})
        proc = self._run(str(cur), str(prev), "--fail-on-regressed")
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertIn("new=1", proc.stdout)

    def test_embedded_stage_health_makes_absence_unmeasured_in_cli(self):
        # A compact-format current snapshot embeds coverage.stages: the CLI
        # reads it, so an SCA CVE absent while SCA did not run is unmeasured
        # (exit 0) instead of being reported as fixed.
        prev = self._write("prev.json", {**_doc([]), "findings": [
            dict(_finding("c" * 16, rule="SCA-CVE-2026-1234", severity="high"),
                 source="sca")]})
        cur = self._write("cur.json", {**_doc([]), "coverage": {"stages": {
            "sca": {"ran": False, "state": "not_run", "reason": "not run"}}}})
        proc = self._run(str(cur), str(prev), "--fail-on-regressed")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("fixed=0", proc.stdout)
        self.assertIn("unmeasured=1", proc.stdout)
        self.assertIn("no regressions", proc.stdout)

    def test_no_gate_flag_reports_zero_exit(self):
        prev = self._write("prev.json", _doc([]))
        cur = self._write("cur.json", _doc([_finding("a" * 16)]))
        proc = self._run(str(cur), str(prev))
        self.assertEqual(proc.returncode, 0)

    def test_out_document_is_deterministic(self):
        prev = self._write("prev.json", _doc([_finding("a" * 16)]))
        cur = self._write("cur.json", _doc([_finding("a" * 16), _finding("b" * 16)]))
        out_a = self.root / "a.json"
        out_b = self.root / "b.json"
        self._run(str(cur), str(prev), "--out", str(out_a))
        self._run(str(cur), str(prev), "--out", str(out_b))
        self.assertEqual(out_a.read_text(), out_b.read_text())
        doc = json.loads(out_a.read_text())
        self.assertEqual(doc["summary"]["new"], 1)

    def test_missing_input_exits_two(self):
        proc = self._run(str(self.root / "nope.json"), str(self.root / "nope2.json"))
        self.assertEqual(proc.returncode, 2)

    def test_non_report_input_exits_two(self):
        bad = self.root / "bad.json"
        bad.write_text('{"hello": 1}', encoding="utf-8")
        good = self._write("good.json", _doc([]))
        proc = self._run(str(bad), str(good))
        self.assertEqual(proc.returncode, 2)

    def test_package_mismatch_exits_two(self):
        a = self._write("a.json", _doc([], package="com.example.one"))
        b = self._write("b.json", _doc([], package="com.example.two"))
        proc = self._run(str(a), str(b))
        self.assertEqual(proc.returncode, 2)


class TestReportStageIntegration(unittest.TestCase):
    """--compare writes a diff artefact and --fail-on-regression gates."""

    def test_parser_accepts_fail_on_regression(self):
        p = CLI.build_parser()
        args = p.parse_args(["report", "--compare", "prev.json", "--fail-on-regression"])
        self.assertTrue(args.fail_on_regression)

    def test_report_stage_returns_three_on_regression(self):
        A = CLI

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            reports = root / "reports"
            slug = "com.example.difftest"
            app_dir = work / slug
            app_dir.mkdir(parents=True)
            reports.mkdir(parents=True)
            apk = root / "diff.apk"
            apk.write_bytes(b"PK\x03\x04dummy")
            (app_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            C.write_json(app_dir / "inventory.json", {"package": slug, "sha256": "abcd"})
            C.write_json(app_dir / "static.json", {
                "schema_version": "1.0",
                "package": slug,
                "findings": [{
                    "rule_id": "NET-CLEARTEXT",
                    "title": "Cleartext HTTP",
                    "severity": "high",
                    "masvs": "MASVS-NETWORK-1",
                    "confidence": "likely",
                    "evidence": "http://api.example.test",
                    "location": "com/example/A.java:1",
                    "source": "static",
                }],
            })
            prev_report = root / "prev.json"
            prev_report.write_text(json.dumps({
                "metadata": {"pkg": slug},
                "findings": [],
            }), encoding="utf-8")
            cfg = C.Config({
                "paths": {"work": str(work), "reports": str(reports)},
                "report": {"confidence_weights": {"confirmed": 1.0, "likely": 0.75,
                                                  "potential": 0.35},
                           "dynamic_arbitration": True, "correlation": True},
                "scan": {"skip_thirdparty_paths": []},
            })
            args = A.build_parser().parse_args(
                ["report", "--apk", str(apk), "--compare", str(prev_report),
                 "--fail-on-regression", "--format", "markdown"])
            buf = io.StringIO()
            with mock.patch.object(C, "baseline_path", return_value=root / "baseline.json"), \
                    mock.patch.object(C, "load_config", return_value=cfg), \
                    mock.patch.object(C, "workdir_for", return_value=app_dir), \
                    redirect_stdout(buf):
                rc = A._run_report_stage(R, [apk], args, cfg=cfg, strict=False)
            self.assertEqual(rc, 3)
            diff_path = reports / f"{slug}-compare.json"
            self.assertTrue(diff_path.is_file())
            diff_doc = json.loads(diff_path.read_text(encoding="utf-8"))
            self.assertEqual(diff_doc["summary"]["new"], 1)

    def test_report_stage_unmeasured_source_is_not_reported_as_fixed(self):
        # An SCA CVE from the previous snapshot disappears while this run's
        # SCA stage errored: the diff must classify the absence as unmeasured
        # (naming the stage) instead of fixed, and the gate must not read
        # remediation into it.
        A = CLI
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            reports = root / "reports"
            slug = "com.example.srcaware"
            app_dir = work / slug
            app_dir.mkdir(parents=True)
            reports.mkdir(parents=True)
            apk = root / "srcaware.apk"
            apk.write_bytes(b"PK\x03\x04dummy")
            (app_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            C.write_json(app_dir / "inventory.json", {"package": slug, "sha256": "abcd"})
            C.write_json(app_dir / "static.json", {
                "schema_version": "1.0",
                "package": slug,
                "findings": [],
            })
            C.write_json(app_dir / "sca.status.json", {
                "status": "error",
                "reason": "dependency-check failed for this target",
            })
            prev_report = root / "prev.json"
            prev_report.write_text(json.dumps({
                "metadata": {"pkg": slug},
                "findings": [{
                    "finding_id": "c" * 16,
                    "rule_id": "SCA-CVE-2026-1234",
                    "title": "Vulnerable bundled library",
                    "severity": "high",
                    "confidence": "confirmed",
                    "location": "libs/vuln.jar",
                    "source": "sca",
                }],
            }), encoding="utf-8")
            cfg = C.Config({
                "paths": {"work": str(work), "reports": str(reports)},
                "report": {"confidence_weights": {"confirmed": 1.0, "likely": 0.75,
                                                  "potential": 0.35},
                           "dynamic_arbitration": True, "correlation": True},
                "scan": {"skip_thirdparty_paths": []},
            })
            args = A.build_parser().parse_args(
                ["report", "--apk", str(apk), "--compare", str(prev_report),
                 "--format", "markdown"])
            buf = io.StringIO()
            with mock.patch.object(C, "baseline_path", return_value=root / "baseline.json"), \
                    mock.patch.object(C, "load_config", return_value=cfg), \
                    redirect_stdout(buf):
                rc = A._run_report_stage(R, [apk], args, cfg=cfg, strict=False)
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertIn("unmeasured=1", buf.getvalue())
            diff_doc = json.loads(
                (reports / f"{slug}-compare.json").read_text(encoding="utf-8"))
            self.assertEqual(diff_doc["summary"]["fixed"], 0)
            self.assertEqual(diff_doc["summary"]["unmeasured"], 1)
            self.assertEqual(diff_doc["unmeasured"][0]["stage"], "sca")
            self.assertIn("dependency-check failed",
                          diff_doc["unmeasured"][0]["reason"])

    def _seed_sdk_diff_app(self, root: Path) -> tuple[object, object, object, str, object]:
        """Seed a one-SDK-finding app for default-format --compare stage tests."""
        work = root / "work"
        reports = root / "reports"
        slug = "com.example.sdkdiff"
        app_dir = work / slug
        app_dir.mkdir(parents=True)
        reports.mkdir(parents=True)
        apk = root / "sdkdiff.apk"
        apk.write_bytes(b"PK\x03\x04dummy")
        (app_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
        C.write_json(app_dir / "inventory.json", {"package": slug, "sha256": "abcd"})
        C.write_json(app_dir / "static.json", {
            "schema_version": "1.0",
            "package": slug,
            "findings": [{
                "rule_id": "MANIFEST-EXPORTED",
                "title": "Exported SDK component",
                "severity": "high",
                "masvs": "MASVS-PLATFORM-1",
                "confidence": "likely",
                "evidence": "exported SDK activity",
                "location": "AndroidManifest.xml:20",
                "origin": "sdk",
                "sdk_package": "com.analytics.sdk",
                "source": "static",
            }],
        })
        cfg = C.Config({
            "paths": {"work": str(work), "reports": str(reports)},
            "report": {"confidence_weights": {"confirmed": 1.0, "likely": 0.75,
                                              "potential": 0.35},
                       "dynamic_arbitration": True, "correlation": True},
            "scan": {"skip_thirdparty_paths": []},
        })
        return CLI, apk, cfg, slug, reports

    def _run_sdk_diff_stage(self, apk, cfg, prev_report: Path) -> tuple[int, Path, object]:
        A = CLI
        args = A.build_parser().parse_args(
            ["report", "--apk", str(apk), "--compare", str(prev_report),
             "--fail-on-regression", "--format", "json"])
        buf = io.StringIO()
        root = Path(cfg.get("paths.work")).parent
        with mock.patch.object(C, "baseline_path", return_value=root / "baseline.json"), \
                mock.patch.object(C, "load_config", return_value=cfg), \
                redirect_stdout(buf):
            rc = A._run_report_stage(R, [apk], args, cfg=cfg, strict=False)
        diff_path = Path(cfg.get("paths.reports")) / "com.example.sdkdiff-compare.json"
        return rc, diff_path, buf

    def test_report_stage_default_json_gates_on_new_sdk_finding(self):
        # The default (non-compact) `report --compare` path must see the
        # third-party bucket: the stage compares default-format JSON
        # documents, and a brand-new SDK finding trips --fail-on-regression.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            A, apk, cfg, slug, reports = self._seed_sdk_diff_app(root)
            prev_report = root / "prev.json"
            prev_report.write_text(json.dumps({
                "metadata": {"pkg": slug},
                "findings": [],
                "sdk_findings": [],
            }), encoding="utf-8")
            rc, diff_path, _buf = self._run_sdk_diff_stage(apk, cfg, prev_report)
            self.assertEqual(rc, 3)
            diff_doc = json.loads(diff_path.read_text(encoding="utf-8"))
            self.assertEqual(diff_doc["summary"]["new"], 1)

    def test_report_stage_old_snapshot_without_sdk_bucket_does_not_trip(self):
        # A previous snapshot from before the buckets existed never recorded
        # third-party findings: upgrading the snapshot format must not fail
        # the gate on findings it could not have measured.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            A, apk, cfg, slug, reports = self._seed_sdk_diff_app(root)
            prev_report = root / "prev.json"
            prev_report.write_text(json.dumps({
                "metadata": {"pkg": slug},
                "findings": [],
            }), encoding="utf-8")
            rc, diff_path, _buf = self._run_sdk_diff_stage(apk, cfg, prev_report)
            self.assertEqual(rc, 0)
            diff_doc = json.loads(diff_path.read_text(encoding="utf-8"))
            self.assertEqual(diff_doc["summary"]["new"], 0)
            self.assertEqual(diff_doc["summary"]["unchanged"], 1)

    def test_report_stage_history_records_every_bucket(self):
        # Production history documents are split like the compare documents:
        # third-party findings are recorded as sdk (not first-party primary)
        # and arbitration-refuted findings are tracked instead of dropped.
        A = CLI
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            reports = root / "reports"
            slug = "com.example.histbuckets"
            app_dir = work / slug
            app_dir.mkdir(parents=True)
            reports.mkdir(parents=True)
            apk = root / "histb.apk"
            apk.write_bytes(b"PK\x03\x04dummy")
            (app_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            C.write_json(app_dir / "inventory.json", {"package": slug, "sha256": "abcd"})
            C.write_json(app_dir / "static.json", {
                "schema_version": "1.0",
                "package": slug,
                "findings": [
                    {"rule_id": "NET-CLEARTEXT", "title": "Cleartext HTTP",
                     "severity": "high", "masvs": "MASVS-NETWORK-1",
                     "confidence": "likely", "evidence": "http://api.example.test",
                     "location": "com/example/A.java:1", "source": "static"},
                    {"rule_id": "MANIFEST-EXPORTED", "title": "Exported SDK component",
                     "severity": "medium", "masvs": "MASVS-PLATFORM-1",
                     "confidence": "likely", "evidence": "exported SDK activity",
                     "location": "AndroidManifest.xml:20", "origin": "sdk",
                     "sdk_package": "com.analytics.sdk", "source": "static"},
                    {"rule_id": "NET-TRUST-ALL", "title": "Permissive TrustManager",
                     "severity": "high", "masvs": "MASVS-NETWORK-2",
                     "confidence": "likely", "evidence": "Custom TrustManager",
                     "location": "src/Pin.java:3",
                     "arbitration": {"state": "refuted_by_observation"},
                     "source": "static"},
                    {"rule_id": "MANIFEST-PINNING", "title": "Pinning configured",
                     "severity": "info", "masvs": "MASVS-NETWORK-2",
                     "confidence": "confirmed", "evidence": "pin-set configured",
                     "location": "res/xml/", "positive": True, "source": "static"},
                ],
            })
            cfg = C.Config({
                "paths": {"work": str(work), "reports": str(reports)},
                "report": {
                    "confidence_weights": {"confirmed": 1.0, "likely": 0.75, "potential": 0.35},
                    "dynamic_arbitration": True, "correlation": True,
                    "history_enabled": True,
                },
                "scan": {"skip_thirdparty_paths": []},
            })
            args = A.build_parser().parse_args(["report", "--apk", str(apk), "--format", "markdown"])
            buf = io.StringIO()
            with mock.patch.object(C, "baseline_path", return_value=root / "baseline.json"), \
                    mock.patch.object(C, "load_config", return_value=cfg), \
                    mock.patch.object(C, "workdir_for", return_value=app_dir), \
                    redirect_stdout(buf):
                rc = A._run_report_stage(R, [apk], args, cfg=cfg, strict=False)
            self.assertEqual(rc, 0)
            self.assertIn("sdk=1 refuted=1 positive=1", buf.getvalue())
            history = C.read_json(CT.history_path(app_dir))
            buckets = {e["rule_id"]: e["bucket"] for e in history["findings"].values()}
            self.assertEqual(buckets["NET-CLEARTEXT"], "primary")
            self.assertEqual(buckets["MANIFEST-EXPORTED"], "sdk")
            self.assertEqual(buckets["NET-TRUST-ALL"], "refuted")
            self.assertEqual(buckets["MANIFEST-PINNING"], "positive")

    def test_report_stage_history_computes_delta_before_recording(self):
        """History delta reports new/recurring/absent counts accurately across runs."""
        A = CLI

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            reports = root / "reports"
            slug = "com.example.hist"
            app_dir = work / slug
            app_dir.mkdir(parents=True)
            reports.mkdir(parents=True)
            apk = root / "hist.apk"
            apk.write_bytes(b"PK\x03\x04dummy")
            (app_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            C.write_json(app_dir / "inventory.json", {"package": slug, "sha256": "abcd"})

            def _write_static(items: list[dict]) -> None:
                C.write_json(app_dir / "static.json", {
                    "schema_version": "1.0",
                    "package": slug,
                    "findings": items,
                })

            finding_a = {
                "rule_id": "NET-CLEARTEXT",
                "title": "Cleartext HTTP",
                "severity": "high",
                "masvs": "MASVS-NETWORK-1",
                "confidence": "likely",
                "evidence": "http://api-a.example.test",
                "location": "com/example/A.java:10",
                "source": "static",
            }
            finding_b = {
                "rule_id": "CRYPTO-ECB",
                "title": "ECB Mode",
                "severity": "high",
                "masvs": "MASVS-CRYPTO-1",
                "confidence": "confirmed",
                "evidence": "AES/ECB/PKCS5Padding",
                "location": "com/example/B.java:20",
                "source": "static",
            }
            finding_c = {
                "rule_id": "LOG-SENSITIVE",
                "title": "Sensitive Log",
                "severity": "medium",
                "masvs": "MASVS-PRIVACY-1",
                "confidence": "likely",
                "evidence": "Log.d token=ghp_123456789012345678901234567890123456",
                "location": "com/example/C.java:30",
                "source": "static",
            }

            cfg = C.Config({
                "paths": {"work": str(work), "reports": str(reports)},
                "report": {
                    "confidence_weights": {"confirmed": 1.0, "likely": 0.75, "potential": 0.35},
                    "dynamic_arbitration": True,
                    "correlation": True,
                    "history_enabled": True,
                },
                "scan": {"skip_thirdparty_paths": []},
            })
            args = A.build_parser().parse_args(["report", "--apk", str(apk), "--format", "markdown"])

            with mock.patch.object(C, "baseline_path", return_value=root / "baseline.json"), \
                    mock.patch.object(C, "load_config", return_value=cfg), \
                    mock.patch.object(C, "workdir_for", return_value=app_dir):
                # Run 1: finding_a + finding_b -> 2 new, 0 recurring, 0 absent
                _write_static([finding_a, finding_b])
                buf1 = io.StringIO()
                with redirect_stdout(buf1):
                    rc1 = A._run_report_stage(R, [apk], args, cfg=cfg, strict=False)
                self.assertEqual(rc1, 0)
                out1 = buf1.getvalue()
                self.assertIn("Trend: tracked=2 primary=2 leads=0 suppressed=0", out1)
                self.assertIn("Delta: new=2 absent=0 recurring=0", out1)

                # Run 2: finding_a (recurring), finding_b removed (absent), finding_c added (new)
                _write_static([finding_a, finding_c])
                buf2 = io.StringIO()
                with redirect_stdout(buf2):
                    rc2 = A._run_report_stage(R, [apk], args, cfg=cfg, strict=False)
                self.assertEqual(rc2, 0)
                out2 = buf2.getvalue()
                self.assertIn("Trend: tracked=3 primary=3 leads=0 suppressed=0", out2)
                self.assertIn("Delta: new=1 absent=1 recurring=1", out2)
                self.assertNotIn("ghp_123456789012345678901234567890123456", out2)

                history = C.read_json(CT.history_path(app_dir))
                self.assertEqual(len(history["findings"]), 3)


class TestReportStageHistoryOutcome(unittest.TestCase):
    """History records only targets whose report actually rendered."""

    def test_refused_target_records_no_history_and_sibling_records(self):
        from lib import report_render as RR

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            reports = root / "reports"
            work.mkdir()
            reports.mkdir()
            cfg = C.Config({
                "paths": {"work": str(work), "reports": str(reports)},
                "report": {"history_enabled": True},
            })
            apps = {}
            apks = []
            for slug, findings in (
                ("com.example.bad", [{
                    "rule_id": "NET-CLEARTEXT", "title": "Cleartext HTTP",
                    "severity": "high", "masvs": "MASVS-NETWORK-1",
                    "confidence": "likely", "evidence": "http://api.example.test",
                    "location": "com/example/A.java:1", "source": "static",
                }]),
                ("good.example", [{
                    "rule_id": "CRYPTO-ECB", "title": "ECB Mode",
                    "severity": "high", "masvs": "MASVS-CRYPTO-1",
                    "confidence": "confirmed", "evidence": "AES/ECB",
                    "location": "com/example/B.java:2", "source": "static",
                }]),
            ):
                app_dir = work / slug
                app_dir.mkdir()
                apk = root / f"{slug}.apk"
                apk.write_bytes(b"PK\x03\x04dummy")
                (app_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
                C.write_json(app_dir / "inventory.json", {"package": slug, "sha256": "abcd"})
                C.write_json(app_dir / "static.json", {
                    "schema_version": "1.0", "package": slug, "findings": findings,
                })
                apps[slug] = app_dir
                apks.append(apk)

            def _validate(doc):
                pkg = (((doc.get("runs") or [{}])[0].get("properties") or {}).get("package"))
                return ["runs.0.properties.package: simulated invalid URI"] if pkg == "com.example.bad" else []

            args = CLI.build_parser().parse_args(
                ["report", "--apk", str(apks[0]), "--format", "sarif"])
            with mock.patch.object(C, "baseline_path", return_value=root / "baseline.json"), \
                    mock.patch.object(C, "load_config", return_value=cfg), \
                    mock.patch.object(RR, "_validate_sarif", side_effect=_validate):
                rc = CLI._run_report_stage(R, apks, args, cfg=cfg, strict=False)
            self.assertEqual(rc, 1)
            self.assertFalse(CT.history_path(apps["com.example.bad"]).exists(),
                             "a target whose report was refused must not enter history")
            history = C.read_json(CT.history_path(apps["good.example"]))
            self.assertIn("CRYPTO-ECB",
                          {e["rule_id"] for e in history["findings"].values()})
