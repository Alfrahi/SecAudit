"""Occurrence-level quality metrics: label schema, semantic entity matching,
occurrence evaluation and aggregation, holdout reservation, and metric-oracle
mutants over the committed synthetic corpus."""
from __future__ import annotations

import copy
import io
import json
import shutil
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

from lib import precision_harness as PH  # noqa: E402
from lib import quality_metrics as QM  # noqa: E402

_CORPUS_ROOT = QM.OCCURRENCE_CORPUS_DIR


def _label_doc(
    pkg: str = "com.test.app",
    *,
    role: str = "tuning",
    platform: str = "android",
    occurrences: list[dict] | None = None,
    input_path: str = "cases/android/com.test.app",
    sha: str = "a" * 64,
    app_family: str | None = None,
    schema: str | None = None,
) -> dict:
    doc = {
        "schema": schema or QM.OCCURRENCE_SCHEMA_VERSION,
        "package": pkg,
        "platform": platform,
        "role": role,
        "input": {"kind": "synthetic-android", "path": input_path, "sha256": sha},
        "occurrences": occurrences if occurrences is not None else [_occ()],
    }
    if app_family:
        doc["app_family"] = app_family
    return doc


def _occ(**overrides) -> dict:
    occ = {
        "id": "occ-1",
        "rule": "CRYPTO-ECB",
        "bucket": "defect",
        "expect": "finding",
        "entity": {"class": "com.test.app.Site", "method": "siteOne"},
        "severity": "high",
        "confidence": "likely",
    }
    occ.update(overrides)
    return occ


def _absent(**overrides) -> dict:
    """An absence expectation: clean surface, no severity/confidence allowed."""
    occ = {
        "id": "clean-1",
        "rule": "CRYPTO-ECB",
        "bucket": "clean_surface",
        "expect": "absence",
        "entity": {"class": "com.test.app.Clean", "method": "gcm"},
    }
    occ.update(overrides)
    return occ


def _code_finding(
    rule: str = "CRYPTO-ECB",
    cls: str = "com.test.app.Site",
    method: str = "siteOne",
    *,
    finding_id: str = "f000000000000001",
    severity: str = "high",
    confidence: str = "likely",
    positive: bool | None = None,
    locations: list[dict] | None = None,
    canonical: str | None = None,
    reachability: str | None = None,
    entity: dict | None = None,
) -> dict:
    finding = {
        "rule_id": rule,
        "canonical_rule_id": canonical or rule,
        "finding_id": finding_id,
        "severity": severity,
        "confidence": confidence,
        "cls": cls,
        "method": method,
        "entity": entity or {"type": "method", "id": f"{cls}#{method}", "package": ""},
    }
    if positive is not None:
        finding["positive"] = positive
    if locations is not None:
        finding["locations"] = locations
    if reachability is not None:
        finding["reachability"] = reachability
    return finding


class _CorpusCache:
    """Load the committed occurrence corpus once per test session."""

    loaded = False
    docs: dict | None = None
    findings: dict | None = None

    @classmethod
    def get(cls) -> tuple[dict, dict]:
        if not cls.loaded:
            cls.docs = QM.load_occurrence_label_docs()
            cls.findings = QM.load_occurrence_findings(cls.docs)
            cls.loaded = True
        return cls.docs, cls.findings


class TestOccurrenceLabelSchema(unittest.TestCase):
    """Validation and normalization of occurrence label documents."""

    def test_valid_document_normalizes_enums_and_defaults(self):
        absent_occ = {
            k: v for k, v in _occ(
                id="b",
                bucket="clean_surface",
                expect="absence",
                entity={"class": "com.test.app.Clean", "method": "gcm"},
            ).items()
            if k not in ("severity", "confidence")
        }
        absent_occ["review"] = {"status": "pending", "reviewers": "rev-a"}
        absent_occ["aliases"] = ["obf.Class"]
        absent_occ["rule_aliases"] = ["PLUGIN-RULE"]
        doc = QM.validate_occurrence_labels(_label_doc(
            occurrences=[
                _occ(id="a", severity="HIGH", confidence=["Likely", "confirmed"]),
                absent_occ,
            ],
            app_family="com.test.family",
        ))
        self.assertEqual(doc["package"], "com.test.app")
        self.assertEqual(doc["app_family"], "com.test.family")
        self.assertEqual(doc["role"], "tuning")
        occs = {o["id"]: o for o in doc["occurrences"]}
        self.assertEqual(occs["a"]["severity"], ["high"])
        self.assertEqual(occs["a"]["confidence"], ["likely", "confirmed"])
        self.assertEqual(occs["b"]["bucket"], "clean_surface")
        self.assertEqual(occs["b"]["review"]["status"], "pending")
        self.assertEqual(occs["b"]["review"]["reviewers"], ["rev-a"])
        self.assertEqual(occs["b"]["aliases"], ["obf.Class"])
        self.assertEqual(occs["b"]["rule_aliases"], ["PLUGIN-RULE"])
        self.assertNotIn("severity", occs["b"])

        doc_default_family = QM.validate_occurrence_labels(_label_doc())
        self.assertEqual(doc_default_family["app_family"], doc_default_family["package"])

    def test_notes_are_preserved(self):
        doc = _label_doc()
        doc["notes"] = "why this corpus exists"
        norm = QM.validate_occurrence_labels(doc)
        self.assertEqual(norm["notes"], "why this corpus exists")

    def test_invalid_documents_are_rejected(self):
        cases: list[tuple[dict, str]] = [
            (_label_doc(schema="occurrence-expectations-v0"), "unsupported occurrence label schema"),
            (_label_doc(pkg=" "), "'package'"),
            (_label_doc(role="dev"), "'role' must be one of"),
            (_label_doc(platform="windows"), "'platform' must be one of"),
            (_label_doc(input_path=""), "'input.path'"),
            (_label_doc(sha="xyz"), "64-character lowercase hex"),
            (_label_doc(sha="A" * 64), "lowercase hex"),
            (_label_doc(occurrences=[]), "non-empty JSON list"),
            (_label_doc(occurrences=[_occ(bucket="maybe")]), "'bucket' must be one of"),
            (_label_doc(occurrences=[_occ(expect="sometimes")]), "'expect' must be one of"),
            (
                _label_doc(occurrences=[_occ(bucket="clean_surface", expect="absence", severity="high")]),
                "must not declare",
            ),
            (
                _label_doc(occurrences=[_occ(entity={"method": "only"})]),
                "declares a method without a class",
            ),
            (
                _label_doc(occurrences=[_occ(entity={"class": "", "method": "", "id": ""})]),
                "needs a non-empty",
            ),
            (_label_doc(occurrences=[_occ(id=" ")]), "occurrence 'id'"),
            # contradictory bucket/expect combinations are rejected
            (
                _label_doc(occurrences=[_occ(bucket="clean_surface")]),
                "bucketed clean_surface but expects",
            ),
            (
                _label_doc(occurrences=[_absent(bucket="indicator")]),
                "expects absence with bucket",
            ),
            (
                _label_doc(occurrences=[_absent(bucket="positive_control")]),
                "expects absence with bucket",
            ),
            (_label_doc(occurrences=[_occ(), _occ()]), "duplicate occurrence id"),
            (
                _label_doc(occurrences=[
                    _occ(id="one", entity={"class": "C", "method": "m"}),
                    _occ(id="two", entity={"class": "C", "method": "m"}),
                ]),
                "ambiguous entity keys",
            ),
            (
                # a method-less label on the same class collides with a pinned one
                _label_doc(occurrences=[
                    _occ(id="one", entity={"class": "C", "method": "m"}),
                    _occ(id="two", entity={"class": "C"}),
                ]),
                "ambiguous entity keys",
            ),
            (
                # alias overlap on one rule is also ambiguous
                _label_doc(occurrences=[
                    _occ(id="one", entity={"class": "C", "method": "m"}),
                    _occ(id="two", entity={"class": "D", "method": "m"}, aliases=["C"]),
                ]),
                "ambiguous entity keys",
            ),
            (_label_doc(occurrences=[_occ(reachability="somewhere")]), "'reachability' must be one of"),
            (_label_doc(occurrences=[_occ(severity="fatal")]), "invalid severity"),
            (_label_doc(occurrences=[_occ(confidence="sure")]), "invalid confidence"),
            (_label_doc(occurrences=[_occ(review={"status": "maybe"})]), "review status must be one of"),
            # unknown keys are rejected so misspellings cannot become unlabelled
            ({**_label_doc(), "severities": "high"}, "unknown field"),
            ({**_label_doc(), "input": {"kind": "synthetic-android", "path": "x", "sha256": "a" * 64, "extra": 1}}, "unknown field"),
            ({**_label_doc(), "occurrences": [{**_occ(), "sevrity": "high"}]}, "unknown field"),
        ]
        for payload, pattern in cases:
            with self.subTest(pattern=pattern):
                with self.assertRaisesRegex(ValueError, pattern):
                    QM.validate_occurrence_labels(payload)

    def test_same_class_different_methods_are_distinct(self):
        doc = QM.validate_occurrence_labels(_label_doc(occurrences=[
            _occ(id="one", entity={"class": "com.test.app.Sites", "method": "one"}),
            _occ(id="two", entity={"class": "com.test.app.Sites", "method": "two"}),
        ]))
        self.assertEqual(len(doc["occurrences"]), 2)


class TestEntityMatching(unittest.TestCase):
    """Semantic entity attribution: spellings fold, line numbers never matter."""

    def test_normalize_class_folds_smali_and_java_spellings(self):
        self.assertEqual(QM.normalize_class("Lcom/foo/Bar;"), "com.foo.Bar")
        self.assertEqual(QM.normalize_class("com/foo/Bar"), "com.foo.Bar")
        self.assertEqual(QM.normalize_class("com.foo.Bar"), "com.foo.Bar")
        self.assertEqual(QM.normalize_class("com/foo/Bar.java"), "com.foo.Bar")
        self.assertNotEqual(QM.normalize_class("com.foo.Bar"), QM.normalize_class("com.foo.Bar$Baz"))

    def test_class_method_and_alias_matching(self):
        occ = QM.validate_occurrence_labels(_label_doc(occurrences=[
            _occ(id="a", entity={"class": "com.test.app.Sites", "method": "siteOne"}, aliases=["obf.a"]),
        ]))["occurrences"][0]

        yes, _ = QM.entity_matches(_code_finding(cls="com.test.app.Sites", method="siteOne"), occ)
        self.assertTrue(yes)
        # smali spelling of the same class still matches
        yes, _ = QM.entity_matches(_code_finding(cls="Lcom/test/app/Sites;", method="siteOne"), occ)
        self.assertTrue(yes)
        # obfuscated alias spelling matches
        yes, _ = QM.entity_matches(_code_finding(cls="obf.a", method="siteOne"), occ)
        self.assertTrue(yes)
        # undeclared spelling does not
        yes, _ = QM.entity_matches(_code_finding(cls="obf.b", method="siteOne"), occ)
        self.assertFalse(yes)
        # wrong method does not
        yes, _ = QM.entity_matches(_code_finding(cls="com.test.app.Sites", method="siteTwo"), occ)
        self.assertFalse(yes)
        # method-less label pins the class only
        occ_class_only = QM.validate_occurrence_labels(_label_doc(occurrences=[
            _occ(id="a", entity={"class": "com.test.app.Sites"}),
        ]))["occurrences"][0]
        yes, _ = QM.entity_matches(_code_finding(cls="com.test.app.Sites", method="anything"), occ_class_only)
        self.assertTrue(yes)

    def test_rule_matching_uses_canonical_id_and_declared_aliases_only(self):
        occ = QM.validate_occurrence_labels(_label_doc(occurrences=[
            _occ(id="a", rule="CRYPTO-ECB"),
        ]))["occurrences"][0]
        # raw id match
        self.assertTrue(QM.rule_matches(_code_finding("CRYPTO-ECB"), occ))
        # plugin-emitted id with preserved canonical id still matches
        plugin_finding = _code_finding("mobsf-android_aes_ecb", canonical="CRYPTO-ECB")
        self.assertTrue(QM.rule_matches(plugin_finding, occ))
        # declared rule alias matches even without canonical id
        occ_alias = QM.validate_occurrence_labels(_label_doc(occurrences=[
            _occ(id="a", rule="CRYPTO-ECB", rule_aliases=["PLUGIN-ECB"]),
        ]))["occurrences"][0]
        self.assertTrue(QM.rule_matches(_code_finding("PLUGIN-ECB", canonical=""), occ_alias))
        # undeclared drift matches nothing
        drifted = _code_finding("SOMETHING-ELSE", canonical="SOMETHING-ELSE")
        self.assertFalse(QM.rule_matches(drifted, occ))

    def test_file_entity_matching(self):
        occ = QM.validate_occurrence_labels(_label_doc(platform="ios", occurrences=[
            _occ(id="a", rule="IOS-MACHO-CRYPTO-ECB", entity={"type": "file", "id": "Payload/App.app/Main"}),
        ]))["occurrences"][0]
        finding = _code_finding(
            "IOS-MACHO-CRYPTO-ECB",
            cls="",
            method="",
            entity={"type": "file", "id": "Payload/App.app/Main", "package": ""},
        )
        yes, _ = QM.entity_matches(finding, occ)
        self.assertTrue(yes)
        other = _code_finding(
            "IOS-MACHO-CRYPTO-ECB",
            cls="",
            method="",
            entity={"type": "file", "id": "Payload/App.app/Other", "package": ""},
        )
        yes, _ = QM.entity_matches(other, occ)
        self.assertFalse(yes)

    def test_reachability_conflict_fails_attribution_but_unknown_is_flagged(self):
        occ = QM.validate_occurrence_labels(_label_doc(occurrences=[
            _occ(id="a", entity={"class": "com.test.app.Sites", "method": "siteOne"}, reachability="exported"),
        ]))["occurrences"][0]
        matching = _code_finding(cls="com.test.app.Sites", reachability="exported")
        yes, detail = QM.entity_matches(matching, occ)
        self.assertTrue(yes)
        self.assertFalse(detail.get("reachability_unverified"))

        conflicting = _code_finding(cls="com.test.app.Sites", reachability="internal")
        yes, detail = QM.entity_matches(conflicting, occ)
        self.assertFalse(yes)
        self.assertEqual(detail.get("reachability_conflict"), {"labelled": "exported", "observed": "internal"})

        silent = _code_finding(cls="com.test.app.Sites")  # carries no reachability information
        yes, detail = QM.entity_matches(silent, occ)
        self.assertTrue(yes)
        self.assertTrue(detail.get("reachability_unverified"))

    def test_component_reachability_falls_back_to_component_reachability_field(self):
        self.assertEqual(
            QM.finding_reachability({"component_reachability": {"exported": True}}),
            "exported",
        )
        self.assertEqual(
            QM.finding_reachability({"component_reachability": {"exported": False}}),
            "internal",
        )
        self.assertEqual(QM.finding_reachability({}), "unknown")


class TestOccurrenceEvaluator(unittest.TestCase):
    """Occurrence-level confusion behaviour: every label and every hit counts."""

    @staticmethod
    def _doc(occurrences: list[dict]) -> dict:
        return QM.validate_occurrence_labels(_label_doc(occurrences=occurrences))

    def test_merged_locations_expand_into_individual_observations(self):
        finding = _code_finding(
            locations=[
                {"cls": "com.test.app.Sites", "method": "one", "confidence": "likely"},
                {"cls": "com.test.app.Sites", "method": "two", "confidence": "likely"},
                {"cls": "com.test.app.Other", "method": "three", "confidence": "likely"},
            ],
        )
        observations = QM.expand_observations([finding])
        self.assertEqual(len(observations), 3)
        self.assertEqual([o["method"] for o in observations], ["one", "two", "three"])
        self.assertEqual([o["occurrence_index"] for o in observations], [0, 1, 2])
        self.assertTrue(all(o["occurrence_count"] == 3 for o in observations))
        # plain findings stay a single observation
        self.assertEqual(len(QM.expand_observations([_code_finding()])), 1)

    def test_multiple_occurrences_under_one_rule_count_individually(self):
        doc = self._doc([
            _occ(id="s1", entity={"class": "com.test.app.Sites", "method": "one"}),
            _occ(id="s2", entity={"class": "com.test.app.Sites", "method": "two"}),
            _occ(id="s3", entity={"class": "com.test.app.Other", "method": "three"}),
        ])
        finding = _code_finding(
            locations=[
                {"cls": "com.test.app.Sites", "method": "one", "confidence": "likely"},
                {"cls": "com.test.app.Sites", "method": "two", "confidence": "likely"},
                {"cls": "com.test.app.Other", "method": "three", "confidence": "likely"},
            ],
        )
        result = QM.evaluate_case(doc, [finding])
        self.assertEqual(
            [o["outcome"] for o in result["occurrences"]],
            ["TP", "TP", "TP"],
        )
        self.assertEqual(result["counts"], {"tp": 3, "fp": 0, "tn": 0, "fn": 0, "unreviewed": 0})

        # the detector loses one site: that occurrence reads FN while its
        # siblings stay TP - the miss is no longer invisible behind the rule TP
        merged = dict(finding)
        merged["locations"] = finding["locations"][:2]
        result = QM.evaluate_case(doc, [merged])
        outcomes = {o["id"]: o["outcome"] for o in result["occurrences"]}
        self.assertEqual(outcomes, {"s1": "TP", "s2": "TP", "s3": "FN"})
        self.assertEqual(result["counts"]["fn"], 1)

    def test_extra_hit_under_already_tp_rule_is_counted_not_hidden(self):
        doc = self._doc([_occ(id="s1", entity={"class": "com.test.app.Site", "method": "one"})])
        good = _code_finding(method="one", finding_id="a" * 16)
        extra = _code_finding(method="unlabelledSite", cls="com.test.app.Site", finding_id="b" * 16)
        result = QM.evaluate_case(doc, [good, extra])
        self.assertEqual(result["counts"]["tp"], 1)
        self.assertEqual(result["counts"]["fp"], 1)
        self.assertEqual(len(result["extra_hits"]), 1)
        self.assertEqual(
            result["extra_hits"][0]["reason"],
            "extra hit of a labelled rule with no matching labelled occurrence",
        )
        self.assertEqual(result["extra_hits"][0]["finding"]["method"], "unlabelledSite")

        # a second finding on the *same* labelled entity is attributed to the
        # already-matched occurrence and still visible as an extra hit
        dup = _code_finding(method="one", finding_id="c" * 16)
        result = QM.evaluate_case(doc, [good, dup])
        self.assertEqual(result["counts"]["tp"], 1)
        self.assertEqual(result["counts"]["fp"], 1)
        self.assertEqual(
            result["extra_hits"][0]["reason"],
            "extra hit for already-matched occurrence 's1' of rule 'CRYPTO-ECB'",
        )

    def test_wrong_entity_detection_reads_fn_plus_extra_hit(self):
        doc = self._doc([_occ(id="s1", entity={"class": "com.test.app.Sites", "method": "one"})])
        misplaced = _code_finding(cls="com.test.app.Wrong", method="elsewhere")
        result = QM.evaluate_case(doc, [misplaced])
        self.assertEqual(result["counts"]["fn"], 1)
        self.assertEqual(result["counts"]["fp"], 1)
        self.assertEqual(result["extra_hits"][0]["reason"], "extra hit of a labelled rule with no matching labelled occurrence")

    def test_metadata_mismatch_parks_occurrence_as_unreviewed(self):
        doc = self._doc([_occ(id="s1", severity=["high"], confidence=["likely"])])
        result = QM.evaluate_case(doc, [_code_finding(severity="low", confidence="potential")])
        self.assertEqual(result["counts"]["unreviewed"], 1)
        self.assertEqual(result["counts"]["tp"], 0)
        self.assertIn("severity mismatch", result["occurrences"][0]["reason"])
        self.assertIn("confidence mismatch", result["occurrences"][0]["reason"])

    def test_positive_defect_polarity_swap_is_unreviewed(self):
        defect_doc = self._doc([_occ(id="d1", bucket="defect")])
        result = QM.evaluate_case(defect_doc, [_code_finding(positive=True)])
        self.assertEqual(result["counts"]["unreviewed"], 1)
        self.assertIn("positive-control finding", result["occurrences"][0]["reason"])

        control_doc = self._doc([
            _occ(id="p1", bucket="positive_control", entity={"class": "com.test.app.Site", "method": "siteOne"}),
        ])
        result = QM.evaluate_case(control_doc, [_code_finding(positive=False)])
        self.assertEqual(result["counts"]["unreviewed"], 1)
        self.assertIn("positive-control label matched a defect-polarity finding", result["occurrences"][0]["reason"])
        # a genuine positive-control finding stays TP
        result = QM.evaluate_case(control_doc, [_code_finding(positive=True)])
        self.assertEqual(result["counts"]["tp"], 1)

    def test_pending_review_parks_matched_and_unmatched_occurrences(self):
        doc = self._doc([
            _occ(id="p1", review={"status": "pending"}),
            _occ(id="p2", entity={"class": "com.test.app.Site", "method": "missing"}, review={"status": "pending"}),
        ])
        result = QM.evaluate_case(doc, [_code_finding()])
        self.assertEqual(result["counts"]["unreviewed"], 2)
        self.assertEqual(result["counts"]["tp"], 0)
        self.assertEqual(result["counts"]["fn"], 0)

    def test_absence_labels_hold_as_tn_and_violate_as_fp_with_provenance(self):
        doc = self._doc([
            _absent(id="clean1", entity={"class": "com.test.app.Clean", "method": "gcm"}),
            _absent(id="clean2", entity={"class": "com.test.app.Clean", "method": "md5"}),
        ])
        quiet = QM.evaluate_case(doc, [])
        self.assertEqual(quiet["counts"]["tn"], 2)
        self.assertEqual(quiet["counts"]["fp"], 0)

        violating = _code_finding(cls="com.test.app.Clean", method="gcm")
        noisy = QM.evaluate_case(doc, [violating])
        self.assertEqual(noisy["counts"]["tn"], 1)
        self.assertEqual(noisy["counts"]["fp"], 1)
        violated = [o for o in noisy["occurrences"] if o["id"] == "clean1"][0]
        self.assertEqual(violated["outcome"], "FP")
        self.assertEqual(violated["matched_findings"][0]["finding_id"], "f000000000000001")

    def test_unlabelled_rules_are_counted_separately_not_as_fp(self):
        doc = self._doc([_occ(id="s1")])
        result = QM.evaluate_case(doc, [
            _code_finding(),
            _code_finding("NET-CLEARTEXT", finding_id="d" * 16),
            _code_finding("NET-CLEARTEXT", cls="other.Cls", method="m2", finding_id="e" * 16),
        ])
        self.assertEqual(result["counts"]["fp"], 0)
        self.assertEqual(result["unlabelled"], {"NET-CLEARTEXT": 2})
        self.assertEqual(result["unlabelled_findings"], 2)

    def test_evaluation_is_deterministic(self):
        doc = self._doc([
            _occ(id="s1"),
            _occ(id="s2", entity={"class": "com.test.app.Sites", "method": "two"}),
            _absent(id="clean"),
        ])
        findings = [
            _code_finding(method="two", finding_id="b" * 16),
            _code_finding(finding_id="a" * 16),
            _code_finding("LOG-SENSITIVE", finding_id="c" * 16),
        ]
        one = json.dumps(QM.evaluate_case(doc, findings), sort_keys=True)
        two = json.dumps(QM.evaluate_case(doc, copy.deepcopy(findings)), sort_keys=True)
        self.assertEqual(one, two)

    def test_malformed_finding_entries_fail_loudly(self):
        doc = self._doc([_occ(id="s1")])
        cases = [
            ([None], r"findings\[0\]"),
            (["garbage"], r"findings\[0\]"),
            ([42], r"findings\[0\]"),
            ([{"locations": ["not-a-dict"], "rule_id": "R"}], r"locations\[0\]"),
        ]
        for bad, pattern in cases:
            with self.subTest(pattern=pattern):
                with self.assertRaisesRegex(ValueError, pattern):
                    QM.evaluate_case(doc, bad)


class TestAggregationAndSupport(unittest.TestCase):
    """Support floors, macro/micro aggregation, and bucket splits."""

    @staticmethod
    def _case(pkg: str, tp: int, fn: int = 0, fp: int = 0, tn: int = 0, unreviewed: int = 0) -> dict:
        counts = {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "unreviewed": unreviewed}
        return {
            "package": pkg,
            "app_family": pkg,
            "platform": "android",
            "role": "tuning",
            "counts": counts,
            "occurrences": [],
            "extra_hits": [],
            "unlabelled": {},
            "unlabelled_findings": 0,
        }

    def test_below_support_rates_are_not_estimated_never_100_percent(self):
        block = QM._rate_block({"tp": 2, "fp": 0, "tn": 0, "fn": 0, "unreviewed": 0}, min_support=5)
        self.assertEqual(block["precision_support"], 2)
        self.assertIsNone(block["precision"])
        self.assertIsNone(block["recall"])
        self.assertTrue(block["precision_not_estimated"])
        self.assertTrue(block["recall_not_estimated"])

        estimated = QM._rate_block({"tp": 5, "fp": 0, "tn": 0, "fn": 0, "unreviewed": 0}, min_support=5)
        self.assertEqual(estimated["precision"], 1.0)
        self.assertFalse(estimated["precision_not_estimated"])

    def test_zero_support_is_never_estimated_even_with_a_zero_floor(self):
        # a rule whose every occurrence is unreviewed has no measurable support;
        # lowering the floor to zero must not turn that into a rate
        block = QM._rate_block({"tp": 0, "fp": 0, "tn": 0, "fn": 0, "unreviewed": 2}, min_support=0)
        self.assertEqual(block["recall_support"], 0)
        self.assertIsNone(block["recall"])
        self.assertTrue(block["recall_not_estimated"])

    def test_micro_macro_and_per_rule_aggregation(self):
        cases = [
            self._case("com.one", tp=4, fp=1, tn=2, fn=0),
            self._case("com.two", tp=2, fn=2),
            self._case("com.three", tp=6, tn=1),
        ]
        agg = QM.aggregate_cases(cases, min_support=5)
        self.assertEqual(agg["cases"], 3)
        self.assertEqual((agg["tp"], agg["fp"], agg["tn"], agg["fn"]), (12, 1, 3, 2))
        self.assertEqual(agg["precision"], round(12 / 13, 4))
        self.assertEqual(agg["recall"], round(12 / 14, 4))
        # macro: mean of per-app rates that cleared the floor
        # com.one precision 4/5 estimated (support 5), recall support 4 -> not estimated
        # com.two support 2 -> nothing estimated; com.three precision 1.0, recall 1.0
        self.assertEqual(agg["macro"]["apps_precision_estimated"], 2)
        self.assertAlmostEqual(agg["macro"]["precision_mean"], (4 / 5 + 1.0) / 2)
        self.assertEqual(agg["macro"]["apps_recall_estimated"], 1)
        self.assertAlmostEqual(agg["macro"]["recall_mean"], 1.0)
        self.assertIn("com.one", agg["by_app"])
        self.assertEqual(agg["by_app"]["com.one"]["extra_hits"], 0)

    def test_extra_hits_flow_into_fp_and_stay_listed(self):
        # evaluate_case already folds extra hits into counts["fp"]
        case = self._case("com.one", tp=1, fp=1)
        case["extra_hits"] = [{"finding": {"rule_id": "R"}, "reason": "extra hit"}]
        agg = QM.aggregate_cases([case], min_support=1)
        self.assertEqual(agg["fp"], 1)
        self.assertEqual(agg["extra_hits"], 1)

    def test_bucket_split(self):
        occs = [
            {"outcome": "TP", "bucket": "defect", "rule": "R1"},
            {"outcome": "FN", "bucket": "defect", "rule": "R1"},
            {"outcome": "TP", "bucket": "indicator", "rule": "R2"},
            {"outcome": "TP", "bucket": "positive_control", "rule": "R3"},
            {"outcome": "TN", "bucket": "clean_surface", "rule": "R1"},
            {"outcome": "FP", "bucket": "clean_surface", "rule": "R1"},
        ]
        case = self._case("com.one", tp=3, fp=1, tn=1, fn=1)
        case["occurrences"] = occs
        agg = QM.aggregate_cases([case], min_support=1)
        self.assertEqual(
            agg["by_bucket"]["defect"],
            {"labelled": 2, "tp": 1, "fp": 0, "tn": 0, "fn": 1, "unreviewed": 0},
        )
        self.assertEqual(agg["by_bucket"]["clean_surface"]["tn"], 1)
        self.assertEqual(agg["by_bucket"]["clean_surface"]["fp"], 1)
        self.assertEqual(agg["by_bucket"]["positive_control"]["tp"], 1)

    def test_aggregation_is_deterministic(self):
        cases = [self._case("com.two", tp=1), self._case("com.one", tp=2, fn=1)]
        one = json.dumps(QM.aggregate_cases(copy.deepcopy(cases)), sort_keys=True)
        two = json.dumps(QM.aggregate_cases(list(reversed(copy.deepcopy(cases)))), sort_keys=True)
        self.assertEqual(one, two)


class TestCommittedOccurrenceCorpus(unittest.TestCase):
    """Integration over the committed corpus: load once, evaluate, gate, holdout."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.docs, cls.findings = _CorpusCache.get()
        cls.tuning_docs = {p: e for p, e in cls.docs.items() if e["doc"]["role"] == "tuning"}
        cls.tuning_cases = QM.evaluate_labelled_cases(cls.tuning_docs, cls.findings)
        cls.tuning = QM.aggregate_cases(cls.tuning_cases, min_support=QM.DEFAULT_MIN_SUPPORT)

    def test_tuning_corpus_evaluates_clean(self):
        self.assertEqual(
            {k: self.tuning[k] for k in ("tp", "fp", "tn", "fn", "unreviewed")},
            {"tp": 75, "fp": 0, "tn": 34, "fn": 0, "unreviewed": 0},
        )
        self.assertEqual(self.tuning["extra_hits"], 0)

    def test_same_rule_occurrences_are_counted_individually_on_real_corpus(self):
        ecb = self.tuning["by_rule"]["CRYPTO-ECB"]
        self.assertEqual(ecb["tp"], 5)
        self.assertEqual(ecb["tn"], 2)
        self.assertEqual(ecb["fn"], 0)
        multi = [c for c in self.tuning_cases if c["package"] == "com.secaudit.occ.multi"][0]
        ecb_outcomes = [o for o in multi["occurrences"] if o["rule"] == "CRYPTO-ECB"]
        self.assertEqual(len(ecb_outcomes), 5)
        self.assertEqual(
            [o["outcome"] for o in ecb_outcomes],
            ["TN", "TP", "TP", "TP", "TP"],  # ordered by label id; the clean surface sorts first
        )

    def test_buckets_and_positive_controls_reported_separately(self):
        buckets = self.tuning["by_bucket"]
        self.assertEqual(buckets["defect"]["tp"], 61)
        self.assertEqual(buckets["indicator"]["tp"], 9)
        self.assertEqual(buckets["positive_control"]["tp"], 5)
        self.assertEqual(buckets["clean_surface"]["tn"], 34)
        control = [
            o
            for c in self.tuning_cases
            for o in c["occurrences"]
            if o["bucket"] == "positive_control"
        ]
        self.assertEqual(len(control), 5)
        self.assertTrue(all(o["matched_findings"][0]["positive"] for o in control))

    def test_below_support_rules_report_not_estimated(self):
        low = self.tuning["by_rule"]["IOS-MACHO-CRYPTO-ECB"]
        self.assertLess(low["recall_support"], QM.DEFAULT_MIN_SUPPORT)
        self.assertIsNone(low["recall"])
        self.assertTrue(low["recall_not_estimated"])
        enough = self.tuning["by_rule"]["CRYPTO-ECB"]
        self.assertGreaterEqual(enough["recall_support"], QM.DEFAULT_MIN_SUPPORT)
        self.assertIsNotNone(enough["recall"])

    def test_holdout_reserved_frozen_and_excluded_from_tuning(self):
        rep, (passed, failures) = QM.build_occurrence_report()
        self.assertTrue(passed, failures)
        holdout = rep["holdout"]
        self.assertTrue(holdout["frozen"], holdout["drift"])
        self.assertEqual(holdout["holdout_cases"], ["com.secaudit.occ.holdout"])
        self.assertFalse(holdout["evaluated"])
        self.assertIsNone(holdout["overall"])
        # the holdout case never leaks into tuning aggregates
        self.assertNotIn("com.secaudit.occ.holdout", rep["tuning"]["by_app"])
        self.assertEqual(rep["tuning"]["cases"], 9)

    def test_holdout_evaluated_only_on_explicit_request_and_advisory(self):
        rep, _ = QM.build_occurrence_report(include_holdout=True)
        self.assertTrue(rep["holdout"]["evaluated"])
        ho = rep["holdout"]["overall"]
        self.assertEqual(
            {k: ho[k] for k in ("tp", "fp", "tn", "fn", "unreviewed")},
            {"tp": 3, "fp": 0, "tn": 1, "fn": 0, "unreviewed": 0},
        )
        # holdout support stays below the floor: reported, not estimated
        self.assertTrue(ho["recall_not_estimated"])
        # tuning aggregates are untouched by holdout evaluation
        self.assertNotIn("com.secaudit.occ.holdout", rep["tuning"]["by_app"])

    def test_holdout_manifest_drift_is_detected_and_gated(self):
        with tempfile.TemporaryDirectory() as td:
            manifest = Path(td) / "holdout_manifest.json"
            doc = json.loads(QM.HOLDOUT_MANIFEST_PATH.read_text(encoding="utf-8"))
            first_label = next(iter(doc["entries"]))
            doc["entries"][first_label] = "0" * 64
            manifest.write_text(json.dumps(doc), encoding="utf-8")
            rep, (passed, failures) = QM.build_occurrence_report(holdout_manifest_path=manifest)
            self.assertFalse(passed)
            self.assertFalse(rep["holdout"]["frozen"])
            self.assertTrue(any("drifted" in f for f in failures))

    def test_missing_holdout_manifest_entry_is_detected(self):
        with tempfile.TemporaryDirectory() as td:
            manifest = Path(td) / "holdout_manifest.json"
            manifest.write_text(json.dumps({"schema": QM.HOLDOUT_MANIFEST_SCHEMA, "entries": {}}), encoding="utf-8")
            rep, (passed, failures) = QM.build_occurrence_report(holdout_manifest_path=manifest)
            self.assertFalse(passed)
            self.assertTrue(any("no entry" in f for f in failures))
            self.assertFalse(rep["holdout"]["frozen"])

    def test_gate_requires_a_reserved_holdout(self):
        passed, failures = QM.occurrence_gate({
            "tuning": {"fp": 0, "fn": 0, "unreviewed": 0},
            "provenance": {"stale_inputs": []},
            "holdout": {"frozen": True, "drift": [], "holdout_cases": []},
        })
        self.assertFalse(passed)
        self.assertTrue(any("Holdout reservation is empty" in f for f in failures))

    def test_gate_requires_a_non_empty_tuning_corpus(self):
        passed, failures = QM.occurrence_gate({
            "tuning": {"cases": 0, "fp": 0, "fn": 0, "unreviewed": 0},
            "provenance": {"stale_inputs": []},
            "holdout": {"frozen": True, "drift": [], "holdout_cases": ["com.secaudit.occ.holdout"]},
        })
        self.assertFalse(passed)
        self.assertTrue(any("Tuning corpus is empty" in f for f in failures))

    def test_gate_is_quiet_on_a_clean_report(self):
        passed, failures = QM.occurrence_gate({
            "tuning": {"cases": 3, "fp": 0, "fn": 0, "unreviewed": 0},
            "provenance": {"stale_inputs": []},
            "holdout": {"frozen": True, "drift": [], "holdout_cases": ["com.secaudit.occ.holdout"]},
        })
        self.assertTrue(passed, failures)

    def test_negative_min_support_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "non-negative"):
            QM.build_occurrence_report(min_support=-1)
        # a zero floor estimates every rate that has non-zero support
        rep, _ = QM.build_occurrence_report(min_support=0)
        for rm in rep["tuning"]["by_rule"].values():
            if rm["precision_support"] > 0:
                self.assertFalse(rm["precision_not_estimated"])
                self.assertIsNotNone(rm["precision"])

    def test_missing_findings_raise_a_clear_error(self):
        with self.assertRaisesRegex(ValueError, "No findings supplied"):
            QM.evaluate_labelled_cases(self.docs, {})

    def test_corpus_and_label_provenance_is_recorded(self):
        rep, _ = QM.build_occurrence_report()
        prov = rep["provenance"]
        self.assertEqual(len(prov["detector_hash"]), 64)
        self.assertEqual(QM.detector_hash(), QM.detector_hash())
        for pkg, entry in prov["cases"].items():
            self.assertEqual(entry["input_match"], True, pkg)
            self.assertEqual(len(entry["labels_sha256"]), 64)
            self.assertEqual(len(entry["input_sha256_computed"]), 64)
            self.assertTrue(entry["labels_path"].startswith("tests/quality/occurrence/labels/"), pkg)
            self.assertTrue(entry["input_path"].startswith("cases/"), pkg)

    def test_report_rendering_is_deterministic(self):
        rep1, gate1 = QM.build_occurrence_report()
        rep2, gate2 = QM.build_occurrence_report()
        self.assertEqual(
            json.dumps(rep1, sort_keys=True),
            json.dumps(rep2, sort_keys=True),
        )
        self.assertEqual(
            QM.format_occurrence_markdown(rep1),
            QM.format_occurrence_markdown(rep2),
        )
        self.assertEqual(gate1, gate2)
        md = QM.format_occurrence_markdown(rep1)
        self.assertIn("Not a field-quality estimate", md)
        self.assertIn("not estimated", md)
        self.assertIn("Reserved Holdout", md)

    def test_markdown_renders_extra_hits_and_holdout_drift(self):
        report = {
            "schema": QM.REPORT_SCHEMA_VERSION,
            "provenance": {
                "detector_hash": "0" * 64,
                "min_support": 5,
                "stale_inputs": [],
                "cases": {},
            },
            "tuning": {
                "cases": 1,
                "occurrences": 1,
                "tp": 1, "fp": 1, "tn": 0, "fn": 0, "unreviewed": 0,
                "precision": 0.5, "recall": 1.0,
                "precision_support": 2, "recall_support": 1,
                "precision_not_estimated": False, "recall_not_estimated": False,
                "min_support": 5, "tn_held": 0,
                "extra_hits": 1,
                "unlabelled_findings": 0,
                "by_bucket": {},
                "by_rule": {},
                "by_app": {},
                "macro": {
                    "apps": 1, "apps_precision_estimated": 1, "apps_recall_estimated": 1,
                    "precision_mean": 0.5, "recall_mean": 1.0,
                    "precision_not_estimated": False, "recall_not_estimated": False,
                },
                "extra_hit_details": [{
                    "finding": {
                        "rule_id": "CRYPTO-ECB", "class": "com.x.Extra", "method": "site",
                        "entity_id": "", "finding_id": "f" * 16,
                    },
                    "reason": "extra hit of a labelled rule with no matching labelled occurrence",
                }],
            },
            "holdout": {
                "schema": QM.HOLDOUT_MANIFEST_SCHEMA,
                "frozen": False,
                "drift": ["holdout label file drifted from the frozen manifest"],
                "holdout_cases": [],
                "evaluated": False,
                "overall": None,
            },
        }
        md = QM.format_occurrence_markdown(report)
        self.assertIn("| CRYPTO-ECB | com.x.Extra | site |", md)
        self.assertIn("extra hit of a labelled rule", md)
        self.assertIn("**Reservation frozen:** NO", md)
        self.assertIn("drift: holdout label file drifted", md)
        self.assertIn("**Counts:** TP=1, FP=1, TN=0, FN=0, unreviewed=0", md)
        self.assertIn("**Extra hits:** 1", md)

    def test_stale_input_health_mutant_fails_the_gate(self):
        labels, findings = QM.build_mutant(
            self.docs, self.findings, "stale_input_health"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "labels").mkdir()
            for _pkg, entry in labels.items():
                rel = entry["path"].relative_to(QM.OCCURRENCE_CORPUS_DIR / "labels")
                dest = root / "labels" / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(json.dumps(entry["doc"]), encoding="utf-8")
            shutil.copytree(QM.OCCURRENCE_CORPUS_DIR / "cases", root / "cases")
            rep, (passed, failures) = QM.build_occurrence_report(
                labels_dir=root / "labels", cases_dir=root
            )
        self.assertFalse(passed)
        self.assertTrue(any("hash drifted" in f for f in failures))
        self.assertTrue(rep["provenance"]["stale_inputs"])

    def test_tuning_corpus_uses_only_synthetic_source_built_inputs(self):
        for pkg, entry in self.docs.items():
            doc = entry["doc"]
            self.assertTrue(pkg.startswith("com.secaudit."), pkg)
            kind = doc["input"]["kind"]
            self.assertIn(kind, QM.VALID_INPUT_KINDS, pkg)
            case_path = (QM.OCCURRENCE_CORPUS_DIR / doc["input"]["path"]).resolve()
            corpus_root = QM.OCCURRENCE_CORPUS_DIR.resolve()
            self.assertTrue(str(case_path).startswith(str(corpus_root)), pkg)
        # no prebuilt binaries are committed in the corpus tree
        for p in _CORPUS_ROOT.rglob("*"):
            if p.is_file():
                self.assertNotIn(p.suffix, {".apk", ".ipa", ".aab"}, p)


class TestOccurrenceCorpusCountGuards(unittest.TestCase):
    """Shrinkage guards: the tuning corpus keeps a defensible size per domain.

    Domains are keyed by rule-id family, so a labelled rule whose family has
    no domain mapping fails the guard instead of silently not counting.
    Counts cover tuning documents only; the frozen holdout reservation is
    pinned separately by its manifest and never inflates the tuning floors.
    """

    _DOMAINS_BY_PREFIX = (
        ("CRYPTO-", "crypto"),
        ("IOS-MACHO-CRYPTO-", "crypto"),
        ("NET-", "network"),
        ("STORE-", "storage"),
        ("MANIFEST-", "manifest"),
        ("SECRET-", "secrets"),
        ("KT-", "secrets"),
        ("WEB-", "webview_ipc"),
        ("IPC-", "webview_ipc"),
        ("CHAIN-", "webview_ipc"),
        ("PRIV-", "webview_ipc"),
    )
    _EXPECTED_DOMAINS = {"crypto", "network", "storage", "webview_ipc", "manifest", "secrets"}
    _TOTAL_FLOOR = 60
    _DOMAIN_TOTAL_FLOOR = 12
    _DOMAIN_FINDING_FLOOR = 6
    _DOMAIN_ABSENCE_FLOOR = 3

    @classmethod
    def _domain_for_rule(cls, rule: str) -> str | None:
        for prefix, domain in cls._DOMAINS_BY_PREFIX:
            if rule.startswith(prefix):
                return domain
        return None

    @classmethod
    def _tuning_counts(cls) -> tuple[dict[str, dict[str, int]], int]:
        docs = QM.load_occurrence_label_docs()
        counts: dict[str, dict[str, int]] = {}
        total = 0
        for entry in docs.values():
            doc = entry["doc"]
            if doc["role"] != "tuning":
                continue
            for occ in doc["occurrences"]:
                domain = cls._domain_for_rule(str(occ["rule"]))
                if domain is None:
                    raise AssertionError(
                        f"labelled rule {occ['rule']!r} in {doc['package']} maps to no corpus domain"
                    )
                bucket = counts.setdefault(domain, {"total": 0, "finding": 0, "absence": 0})
                bucket["total"] += 1
                bucket["finding" if occ["expect"] == "finding" else "absence"] += 1
                total += 1
        return counts, total

    def test_tuning_corpus_meets_total_floor_across_six_domains(self):
        counts, total = self._tuning_counts()
        self.assertEqual(set(counts), self._EXPECTED_DOMAINS)
        self.assertGreaterEqual(total, self._TOTAL_FLOOR)
        self.assertEqual(sum(c["total"] for c in counts.values()), total)

    def test_each_domain_meets_per_domain_minimums(self):
        counts, _total = self._tuning_counts()
        for domain in sorted(self._EXPECTED_DOMAINS):
            with self.subTest(domain=domain):
                c = counts[domain]
                self.assertGreaterEqual(c["total"], self._DOMAIN_TOTAL_FLOOR, domain)
                self.assertGreaterEqual(c["finding"], self._DOMAIN_FINDING_FLOOR, domain)
                self.assertGreaterEqual(c["absence"], self._DOMAIN_ABSENCE_FLOOR, domain)

    def test_holdout_occurrences_do_not_count_toward_tuning_floors(self):
        docs = QM.load_occurrence_label_docs()
        tuning_total = sum(
            len(e["doc"]["occurrences"]) for e in docs.values() if e["doc"]["role"] == "tuning"
        )
        holdout_total = sum(
            len(e["doc"]["occurrences"]) for e in docs.values() if e["doc"]["role"] == "holdout"
        )
        _counts, counted_total = self._tuning_counts()
        self.assertEqual(counted_total, tuning_total)
        self.assertEqual(holdout_total, 4)
        self.assertGreater(tuning_total + holdout_total, tuning_total)


class TestMetricOracleMutants(unittest.TestCase):
    """Each registered mutant must move the metric in its documented direction."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.docs, cls.findings = _CorpusCache.get()
        cls.tuning_docs = {p: e for p, e in cls.docs.items() if e["doc"]["role"] == "tuning"}

    @staticmethod
    def _counts(labels: dict, findings: dict) -> dict:
        cases = QM.evaluate_labelled_cases(labels, findings)
        agg = QM.aggregate_cases(cases, min_support=QM.DEFAULT_MIN_SUPPORT)
        return {k: agg[k] for k in ("tp", "fp", "tn", "fn", "unreviewed", "extra_hits")}

    @staticmethod
    def _gate(labels: dict, findings: dict) -> tuple[bool, list[str]]:
        cases = QM.evaluate_labelled_cases(labels, findings)
        agg = QM.aggregate_cases(cases, min_support=QM.DEFAULT_MIN_SUPPORT)
        rep = {
            "tuning": agg,
            "provenance": {"stale_inputs": []},
            "holdout": {"frozen": True, "drift": [], "holdout_cases": ["com.secaudit.occ.holdout"]},
        }
        return QM.occurrence_gate(rep)

    def test_baseline_is_clean_before_mutating(self):
        counts = self._counts(self.tuning_docs, self.findings)
        self.assertEqual(counts["fp"], 0)
        self.assertEqual(counts["fn"], 0)
        self.assertEqual(counts["unreviewed"], 0)

    def test_mutant_registry_documents_every_oracle(self):
        self.assertEqual(
            sorted(QM.MUTANTS),
            [
                "detector_disabled",
                "extra_same_rule_hit",
                "label_plugin_id_drift",
                "missed_occurrence",
                "positive_defect_swap",
                "stale_input_health",
                "wrong_entity",
            ],
        )
        for name, description in QM.MUTANTS.items():
            self.assertTrue(description.strip(), name)

    def test_unknown_mutant_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unknown mutant"):
            QM.build_mutant(self.tuning_docs, self.findings, "not_a_mutant")

    def test_detector_disabled_produces_fn_and_strict_failure(self):
        labels, findings = QM.build_mutant(self.tuning_docs, self.findings, "detector_disabled")
        counts = self._counts(labels, findings)
        self.assertEqual(counts["tp"], 0)
        self.assertGreater(counts["fn"], 0)
        passed, failures = self._gate(labels, findings)
        self.assertFalse(passed)
        self.assertTrue(any("False-negative" in f for f in failures))
        # mutants never touch the caller's corpus
        self.assertEqual(self._counts(self.tuning_docs, self.findings)["fn"], 0)

    def test_wrong_entity_fails_attribution(self):
        labels, findings = QM.build_mutant(self.tuning_docs, self.findings, "wrong_entity")
        counts = self._counts(labels, findings)
        self.assertGreaterEqual(counts["fn"], 1)
        self.assertGreaterEqual(counts["extra_hits"], 1)
        self.assertGreaterEqual(counts["fp"], 1)
        passed, _ = self._gate(labels, findings)
        self.assertFalse(passed)

    def test_missed_occurrence_is_visible_beside_its_sibling_tp(self):
        labels, findings = QM.build_mutant(self.tuning_docs, self.findings, "missed_occurrence")
        counts = self._counts(labels, findings)
        self.assertGreaterEqual(counts["fn"], 1)
        # the sibling occurrence of the same rule stays a true positive
        self.assertEqual(counts["tp"], 74)
        passed, failures = self._gate(labels, findings)
        self.assertFalse(passed)
        self.assertTrue(any("False-negative" in f for f in failures))

    def test_extra_same_rule_hit_increments_fp_under_tp_rule(self):
        labels, findings = QM.build_mutant(self.tuning_docs, self.findings, "extra_same_rule_hit")
        counts = self._counts(labels, findings)
        self.assertEqual(counts["tp"], 75)  # every original TP survives
        self.assertGreaterEqual(counts["fp"], 1)
        self.assertGreaterEqual(counts["extra_hits"], 1)
        passed, failures = self._gate(labels, findings)
        self.assertFalse(passed)
        self.assertTrue(any("False-positive" in f for f in failures))

    def test_positive_defect_swap_degrades_to_unreviewed(self):
        labels, findings = QM.build_mutant(self.tuning_docs, self.findings, "positive_defect_swap")
        counts = self._counts(labels, findings)
        self.assertGreaterEqual(counts["unreviewed"], 1)
        passed, failures = self._gate(labels, findings)
        self.assertFalse(passed)
        self.assertTrue(any("Unreviewed" in f for f in failures))

    def test_label_plugin_id_drift_is_not_silently_relabelled(self):
        labels, findings = QM.build_mutant(self.tuning_docs, self.findings, "label_plugin_id_drift")
        counts = self._counts(labels, findings)
        self.assertGreaterEqual(counts["fn"], 1)
        # the detector's hits under the original rule stay visible as extra hits
        self.assertGreaterEqual(counts["extra_hits"], 1)
        passed, _ = self._gate(labels, findings)
        self.assertFalse(passed)

    def test_declared_plugin_alias_still_matches(self):
        # the drift mutant's counterpart: a finding carrying a declared alias id
        # (with canonical id preserved) must keep matching its label
        labels, findings = QM.build_mutant(self.tuning_docs, self.findings, "label_plugin_id_drift")
        # declare the drifted id as a rule alias on the affected occurrence
        for pkg in sorted(labels):
            doc = labels[pkg]["doc"]
            for occ in doc["occurrences"]:
                if occ["rule"].endswith("-DRIFTED"):
                    occ["rule_aliases"] = [occ["rule"].replace("-DRIFTED", "")]
                    occ["rule"] = occ["rule"].replace("-DRIFTED", "")
        counts = self._counts(labels, findings)
        self.assertEqual(counts["fn"], 0)


class TestOccurrenceCli(unittest.TestCase):
    """Additive CLI wiring: occurrence modes extend, never replace, existing output."""

    def test_occurrence_only_json_is_gated_and_complete(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = PH.main(["--occurrence-only", "--format", "json"])
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(sorted(payload.keys()), ["occurrence"])
        occ = payload["occurrence"]
        self.assertTrue(occ["gate"]["passed"], occ["gate"]["failures"])
        self.assertEqual(
            {k: occ["tuning"][k] for k in ("tp", "fp", "tn", "fn", "unreviewed")},
            {"tp": 75, "fp": 0, "tn": 34, "fn": 0, "unreviewed": 0},
        )
        self.assertFalse(occ["holdout"]["evaluated"])
        self.assertEqual(occ["schema"], QM.REPORT_SCHEMA_VERSION)

    def test_occurrence_only_markdown_renders_sections_and_gate(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = PH.main(["--occurrence-only"])
        self.assertEqual(rc, 0)
        md = out.getvalue()
        self.assertIn("Occurrence-Level Quality Metrics", md)
        self.assertIn("Occurrence Gate Status:** PASS", md)
        self.assertNotIn("Fixture Precision & Recall Harness Report", md)

    def test_occurrence_include_holdout_reports_advisory_results(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = PH.main(["--occurrence-only", "--occ-include-holdout", "--format", "json"])
        self.assertEqual(rc, 0)
        occ = json.loads(out.getvalue())["occurrence"]
        self.assertTrue(occ["holdout"]["evaluated"])
        self.assertEqual(occ["holdout"]["overall"]["tp"], 3)

    def test_additive_mode_keeps_fixture_output_and_appends_occurrence(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = PH.main(["--occurrence"])
        self.assertEqual(rc, 0)
        md = out.getvalue()
        self.assertIn("Fixture Precision & Recall Harness Report", md)
        self.assertIn("Occurrence-Level Quality Metrics", md)

        out_json = io.StringIO()
        with mock.patch("sys.stdout", out_json):
            rc = PH.main(["--occurrence", "--format", "json"])
        self.assertEqual(rc, 0)
        payload = json.loads(out_json.getvalue())
        self.assertEqual(payload["overall"]["metric"], "fixture_rule_regression")
        self.assertIn("occurrence", payload)

    def test_default_run_has_no_occurrence_payload(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = PH.main(["--format", "json"])
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertNotIn("occurrence", payload)
        self.assertEqual(payload["overall"]["metric"], "fixture_rule_regression")

    def test_conflicting_flags_are_rejected(self):
        for bad_args in (
            ["--occurrence", "--occurrence-only"],
            ["--occurrence-only", "--include-synthetic"],
            ["--occurrence-only", "--synthetic-only"],
            ["--occurrence-only", "--ios-only"],
            ["--occurrence-only", "--include-ios"],
            ["--occurrence-only", "--apks", "apks/sec-fixture-vuln.apk"],
            ["--occurrence-only", "--check-baseline"],
            ["--occurrence-only", "--write-baseline"],
            ["--occurrence-only", "--labels-dir", "tests/precision"],
            ["--occurrence-only", "--inputs-dir", "tests/golden/inputs"],
            ["--occurrence", "--apks", "apks/sec-fixture-vuln.apk"],
            ["--occurrence", "--check-baseline"],
            # gate flags without an occurrence mode would silently do nothing
            ["--occurrence-strict"],
            ["--occ-include-holdout"],
            ["--occurrence-strict", "--occ-include-holdout"],
        ):
            err = io.StringIO()
            with mock.patch("sys.stderr", err), mock.patch("sys.stdout", io.StringIO()):
                rc = PH.main(bad_args)
            self.assertEqual(rc, 2, bad_args)
            self.assertIn("ERROR:", err.getvalue(), bad_args)

    def test_occurrence_strict_and_support_floor_flags_are_accepted(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = PH.main([
                "--occurrence-only",
                "--occurrence-strict",
                "--occ-min-support", "3",
                "--format", "json",
            ])
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["occurrence"]["gate"]["passed"])
        # with a floor of 3 the three-occurrence legacy rule becomes estimable
        legacy_rule = payload["occurrence"]["tuning"]["by_rule"]["CRYPTO-LEGACY"]
        self.assertEqual(legacy_rule["min_support"], 3)
        self.assertEqual(legacy_rule["recall_support"], 3)
        self.assertIsNotNone(legacy_rule["recall"])
        # while the two-occurrence iOS rule still stays below the floor
        ios_rule = payload["occurrence"]["tuning"]["by_rule"]["IOS-MACHO-CRYPTO-ECB"]
        self.assertTrue(ios_rule["recall_not_estimated"])
        self.assertIsNone(ios_rule["recall"])

    def test_direct_module_cli_lists_mutants(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = QM.main(["--list-mutants"])
        self.assertEqual(rc, 0)
        for name in QM.MUTANTS:
            self.assertIn(name, out.getvalue())

    def test_direct_module_cli_runs_json_markdown_and_strict(self):
        err = io.StringIO()
        out_json = io.StringIO()
        with mock.patch("sys.stdout", out_json), mock.patch("sys.stderr", err):
            rc = QM.main(["--format", "json", "--strict", "--include-holdout"])
        self.assertEqual(rc, 0, err.getvalue())
        payload = json.loads(out_json.getvalue())
        self.assertEqual(payload["schema"], QM.REPORT_SCHEMA_VERSION)
        self.assertTrue(payload["holdout"]["evaluated"])

        out_md = io.StringIO()
        with mock.patch("sys.stdout", out_md), mock.patch("sys.stderr", err):
            rc = QM.main(["--include-holdout"])
        self.assertEqual(rc, 0, err.getvalue())
        md = out_md.getvalue()
        self.assertIn("Holdout counts (advisory, never gated)", md)
        self.assertIn("Holdout precision:", md)

        # a broken corpus path fails with a clear error and exit 1
        err = io.StringIO()
        with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
            rc = QM.main(["--labels-dir", "tests/does-not-exist"])
        self.assertEqual(rc, 1)
        self.assertIn("ERROR:", err.getvalue())

    def test_direct_module_cli_strict_fails_on_gate_failure(self):
        # a labels dir whose corpus has no holdout must fail under --strict
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "labels").mkdir()
            (root / "cases").mkdir()
            src = _CorpusCache.get()[0]["com.secaudit.occ.multi"]
            (root / "labels" / "com.secaudit.occ.multi.json").write_text(
                json.dumps(src["doc"]), encoding="utf-8"
            )
            shutil.copytree(
                QM.OCCURRENCE_CORPUS_DIR / "cases" / "android",
                root / "cases" / "android",
            )
            err = io.StringIO()
            with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
                rc = QM.main([
                    "--labels-dir", str(root / "labels"),
                    "--cases-dir", str(root),
                    "--strict",
                ])
            self.assertEqual(rc, 1)
            self.assertIn("GATE:", err.getvalue())

    def test_script_wrapper_runs_occurrence_mode(self):
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "precision_harness.py"),
                "--occurrence-only",
                "--format",
                "json",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["occurrence"]["gate"]["passed"])

    def test_entity_matches_enforces_structured_source_sink_and_runtime_trigger(self):
        occ = {
            "entity": {"class": "com.example.Main", "method": "run"},
            "source": "Intent.getStringExtra",
            "sink": "WebView.loadUrl",
            "runtime_trigger": "exported activity launch",
        }
        # Prose-only finding without structured fields matches with *_unverified flags.
        bare = {
            "rule_id": "CHAIN-EXPORTED-INPUT-SINK",
            "source": "static",
            "location": "com/example/Main.java",
            "entity": {"type": "method", "id": "com.example.Main#run"},
        }
        ok, detail = QM.entity_matches(bare, occ)
        self.assertTrue(ok)
        self.assertTrue(detail["source_unverified"])
        self.assertTrue(detail["sink_unverified"])
        self.assertTrue(detail["runtime_trigger_unverified"])

        # Conflicting structured sink rejects attribution.
        wrong_sink = {**bare, "extra": {"data_source": "Intent.getStringExtra", "sink": "Log.d"}}
        ok_s, detail_s = QM.entity_matches(wrong_sink, occ)
        self.assertFalse(ok_s)
        self.assertIn("sink_conflict", detail_s)

        # Conflicting structured source rejects attribution (never uses engine name finding["source"]).
        wrong_src = {**bare, "extra": {"data_source": "SharedPreferences.getString"}}
        ok_src, detail_src = QM.entity_matches(wrong_src, occ)
        self.assertFalse(ok_src)
        self.assertIn("source_conflict", detail_src)

        # Conflicting runtime trigger rejects attribution.
        wrong_trig = {**bare, "extra": {"runtime_trigger": "background worker"}}
        ok_t, detail_t = QM.entity_matches(wrong_trig, occ)
        self.assertFalse(ok_t)
        self.assertIn("runtime_trigger_conflict", detail_t)

        # Matching structured attributes succeed cleanly with no unverified flags.
        matched = {
            **bare,
            "extra": {
                "data_source": "intent.getstringextra",
                "sink": "WebView.loadUrl",
                "runtime_trigger": "exported activity launch",
            },
        }
        ok_m, detail_m = QM.entity_matches(matched, occ)
        self.assertTrue(ok_m)
        self.assertEqual(detail_m, {})
