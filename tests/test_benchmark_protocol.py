"""Synthetic protocol tests for the plugin adoption benchmark.

Exercises ``scripts/benchmark_protocol.py`` end to end against a synthetic
plugin in a temporary plugins root: no external analyzer is installed,
launched, or needed.  Each scenario proves one gate-semantics property:

- a run that emits nothing on every fixture always rejects (the labelled
  true-positive gate measures zero), and ``ran_no_findings`` never reads as
  adoption evidence;
- unlabelled rule hits block the false-positive measurement (they are never
  counted as zero false positives);
- a missing or disagreeing labelled true positive fails;
- time budgets are enforced on their documented basis (per APK vs per flagged
  library, scaled by the artefact's reported library count);
- malformed, stale or partial label/scan evidence fails closed;
- the document separates input-derived deterministic fields from measured
  values, and commits raw provenance (hashes, versions, command shape,
  environment, per-run status);
- the existing rejected ``BENCHMARK.md`` records and the plugin host's
  enablement gates are untouched by a benchmark run.
"""
from __future__ import annotations

import dataclasses
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "audit")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from lib import common as C  # noqa: E402
from lib import quality_metrics as QM  # noqa: E402
from lib.plugins import runner as PR  # noqa: E402
from scripts import benchmark_protocol as BP  # noqa: E402

PLUGIN_NAME = "benchsynth"
TP_RULE = "SYNTH-TAINT-FLOW"
OTHER_RULE = "SYNTH-OTHER-FLOW"

FIXTURE_VULN = ROOT / "apks" / "sec-fixture-vuln.apk"
FIXTURE_CLEAN = ROOT / "apks" / "sec-fixture-clean.apk"

# The runner is launched by the real plugin host as a separate interpreter
# (stdlib only: plugin children get a minimal environment without the repo's
# audit tree on sys.path, and the host adapts the raw findings itself); the
# per-APK payload is embedded so each test scripts its own behaviour.
_RUNNER_TEMPLATE = '''#!/usr/bin/env python3
"""Synthetic benchmark plugin: writes the scripted findings artefact."""
import argparse
import json
import time
from pathlib import Path

ARTEFACT = "findings.{name}.json"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apk", required=True)
    parser.add_argument("--workdir", default=None)
    args = parser.parse_args()
    wd = Path(args.workdir) if args.workdir else Path.cwd()
    wd.mkdir(parents=True, exist_ok=True)
    script = json.loads({script!r})
    apk_name = Path(args.apk).name
    payload = script.get(apk_name) or {{}}
    if payload.get("sleep"):
        time.sleep(30)
    doc = {{
        "engine": "{name}",
        "apk": apk_name,
        "meta": payload.get("meta") or {{}},
        "counts": {{}},
        "findings": payload.get("findings") or [],
    }}
    if payload.get("scan_health"):
        doc["scan_health"] = payload["scan_health"]
    if payload.get("engine_version"):
        doc["{name}_version"] = payload["engine_version"]
    (wd / ARTEFACT).write_text(json.dumps(doc), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _raw_finding(rule: str, cls: str, method: str, *, severity: str = "high",
                 confidence: str = "potential") -> dict:
    """A raw finding the synthetic plugin emits (the host adapts it to canonical)."""
    return {
        "rule_id": rule,
        "canonical_rule_id": rule,
        "title": f"Synthetic {rule} on {cls}",
        "severity": severity,
        "confidence": confidence,
        "entity": {"type": "method", "id": f"{cls}#{method}", "package": "com.bench"},
        "location": f"{cls.replace('.', '/')}.java:1",
        "evidence": "synthetic benchmark finding",
        "masvs": "MASVS-CRYPTO-1",
        "cwe": "CWE-327",
    }


def _tp_occ(index: int, rule: str = TP_RULE, *, severity: str = "high") -> dict:
    """A labelled occurrence expecting a finding on one entity."""
    return {
        "id": f"tp-{index}",
        "rule": rule,
        "bucket": "defect",
        "expect": "finding",
        "entity": {"class": f"com.bench.Site{index}", "method": "site"},
        "severity": severity,
        "confidence": "potential",
    }


def _absent_occ(index: int, rule: str = TP_RULE) -> dict:
    """A labelled clean surface expecting silence."""
    return {
        "id": f"clean-{index}",
        "rule": rule,
        "bucket": "clean_surface",
        "expect": "absence",
        "entity": {"class": f"com.bench.Clean{index}", "method": "safe"},
    }


class _BenchCase(unittest.TestCase):
    """Shared scaffolding: temp plugins/labels roots and a real base config."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.plugins_root = self.base / "plugins"
        self.plugins_root.mkdir()
        self.labels_root = self.base / "labels"
        self.labels_root.mkdir()
        self.cfg = C.load_config()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def make_plugin(self, script: dict, *, name: str = PLUGIN_NAME, timeout_sec: int = 60) -> None:
        pdir = self.plugins_root / name
        pdir.mkdir(parents=True, exist_ok=True)
        manifest = {
            "name": name,
            "version": "1.0",
            "description": "synthetic benchmark protocol plugin",
            "license": "MIT (synthetic test fixture)",
            "offline": True,
            "network": "denied",
            "command": [name, "--apk", "<apk>"],
            "config_key": f"analyzers.{name}.enabled",
            "artefact": f"findings.{name}.json",
            "stage": name,
            "timeout_sec": timeout_sec,
            "entry": f"{name}/runner.py",
        }
        (pdir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
        (pdir / "runner.py").write_text(
            _RUNNER_TEMPLATE.format(name=name, script=json.dumps(script)), encoding="utf-8",
        )

    def write_labels(self, pkg: str, apk: Path, occurrences: list[dict],
                     *, name: str = PLUGIN_NAME, sha256: str | None = None) -> None:
        base = self.labels_root / name
        base.mkdir(parents=True, exist_ok=True)
        doc = {
            "schema": QM.OCCURRENCE_SCHEMA_VERSION,
            "package": pkg,
            "platform": "android",
            "role": "tuning",
            "input": {
                "kind": "synthetic-android",
                "path": apk.relative_to(ROOT).as_posix(),
                "sha256": sha256 if sha256 is not None else C.sha256_file(apk),
            },
            "occurrences": occurrences,
        }
        (base / f"{pkg}.json").write_text(json.dumps(doc), encoding="utf-8")

    def run_bench(self, apks: list[Path], *, name: str = PLUGIN_NAME) -> dict:
        return BP.run_benchmark(
            name, apks, None,
            plugins_root=self.plugins_root, cfg=self.cfg, labels_root=self.labels_root,
        )

    def label_both_apks(self, *, tp_count: int = 5, tp_rule: str = TP_RULE,
                        tp_severity: str = "high") -> None:
        """Standard complete corpus: labelled TPs on vuln, clean surfaces on clean."""
        self.write_labels(
            "com.bench.vuln", FIXTURE_VULN,
            [_tp_occ(i, tp_rule, severity=tp_severity) for i in range(tp_count)],
        )
        self.write_labels("com.bench.clean", FIXTURE_CLEAN, [_absent_occ(0, OTHER_RULE)])


class TestGateSemantics(_BenchCase):
    """A benchmark can only pass with complete, labelled engine evidence."""

    def test_zero_findings_on_every_fixture_cannot_pass(self):
        # Every run is an honest ran_no_findings, the label corpus is complete,
        # and the run is still rejected: the TP gate measures zero, and the FP
        # gate stays unmeasured instead of reading as a perfect 0.0.
        self.make_plugin({})
        self.label_both_apks()
        doc = self.run_bench([FIXTURE_VULN, FIXTURE_CLEAN])
        self.assertTrue(doc["verdict"].startswith("rejected"), doc["verdict"])
        self.assertEqual(doc["measured"]["statuses"], ["ran_no_findings"])
        gates = doc["measured"]["gate_results"]
        self.assertIs(gates["runs_healthy"]["passed"], True)
        self.assertIs(gates["labelled_true_positives"]["passed"], False)
        self.assertEqual(gates["labelled_true_positives"]["true_tp"], 0)
        self.assertIs(gates["labelled_false_positives"]["passed"], None)
        self.assertIn("labelled_true_positives", doc["verdict_reasons"][0])

    def test_unlabelled_rule_hits_block_fp_measurement(self):
        # A fired rule the label universe does not cover is not counted as a
        # false positive and not silently ignored: the FP gate becomes
        # unmeasurable and the benchmark rejects.
        script = {
            FIXTURE_VULN.name: {"findings": [_raw_finding("SYNTH-UNLABELLED", "com.bench.Site0", "site")]},
        }
        self.make_plugin(script)
        self.label_both_apks(tp_count=1)
        doc = self.run_bench([FIXTURE_VULN, FIXTURE_CLEAN])
        gates = doc["measured"]["gate_results"]
        self.assertIs(gates["label_universe"]["passed"], False)
        self.assertEqual(gates["label_universe"]["unknown_label_rate"], 1.0)
        # The unlabelled hit is excluded from the FP math (not counted, not
        # assumed clean) and the FP gate itself stays unmeasured.
        self.assertEqual(gates["labelled_false_positives"]["fp"], 0)
        self.assertIs(gates["labelled_false_positives"]["passed"], None)
        self.assertTrue(doc["verdict"].startswith("rejected"), doc["verdict"])
        self.assertEqual(doc["measured"]["evaluation"]["unlabelled_findings"], 1)

    def test_disagreeing_true_positive_is_not_adoption_evidence(self):
        # The label demands critical; the engine emits high.  The evaluator
        # parks the match as unreviewed, so no qualifying TP exists.
        script = {
            FIXTURE_VULN.name: {"findings": [_raw_finding(TP_RULE, "com.bench.Site0", "site", severity="high")]},
        }
        self.make_plugin(script)
        self.label_both_apks(tp_count=1, tp_severity="critical")
        doc = self.run_bench([FIXTURE_VULN, FIXTURE_CLEAN])
        gates = doc["measured"]["gate_results"]
        self.assertIs(gates["labelled_true_positives"]["passed"], False)
        self.assertEqual(gates["labelled_true_positives"]["true_tp"], 0)
        self.assertEqual(gates["labelled_true_positives"]["labelled_tp_in_scope"], 0)
        self.assertEqual(doc["measured"]["evaluation"]["unreviewed"], 1)
        self.assertTrue(doc["verdict"].startswith("rejected"), doc["verdict"])

    def test_tp_package_scope_counts_only_the_required_case(self):
        # A gate scoped to one labelled package ignores TPs measured elsewhere.
        spec = dataclasses.replace(BP.DEFAULT_GATES, tp_packages=("com.bench.clean",))
        script = {
            FIXTURE_VULN.name: {"findings": [_raw_finding(TP_RULE, "com.bench.Site0", "site")]},
        }
        self.make_plugin(script)
        self.label_both_apks(tp_count=1)
        with mock.patch.dict(BP.GATE_REGISTRY, {PLUGIN_NAME: spec}):
            doc = self.run_bench([FIXTURE_VULN, FIXTURE_CLEAN])
        gates = doc["measured"]["gate_results"]
        self.assertIs(gates["labelled_true_positives"]["passed"], False)
        self.assertEqual(gates["labelled_true_positives"]["true_tp"], 0)
        self.assertEqual(gates["labelled_true_positives"]["packages"], ["com.bench.clean"])

    def test_complete_labelled_evidence_is_the_only_pass(self):
        # Five labelled TPs measured on the vulnerable fixture, clean surfaces
        # held, every observed rule covered, budgets met: the one path to
        # "gates met" through the default (undocumented-plugin) gates.
        script = {
            FIXTURE_VULN.name: {
                "findings": [
                    _raw_finding(TP_RULE, f"com.bench.Site{i}", "site") for i in range(5)
                ],
            },
        }
        self.make_plugin(script)
        self.label_both_apks(tp_count=5)
        doc = self.run_bench([FIXTURE_VULN, FIXTURE_CLEAN])
        self.assertTrue(doc["verdict"].startswith("gates met"), doc["verdict"])
        self.assertEqual(doc["verdict_reasons"], [])
        gates = doc["measured"]["gate_results"]
        self.assertEqual({name: gate["passed"] for name, gate in gates.items()},
                         {name: True for name in gates})
        evaluation = doc["measured"]["evaluation"]
        self.assertEqual(evaluation["tp"], 5)
        self.assertEqual(evaluation["fp"], 0)
        self.assertEqual(evaluation["unknown_label_rate"], 0.0)
        self.assertEqual(doc["measured"]["statuses"], ["ok", "ran_no_findings"])

    def test_false_positives_over_the_documented_rate_fail(self):
        # 5 TP + 2 FP over labelled surfaces: a 28.6% false-discovery rate
        # against the 20% ceiling.
        script = {
            FIXTURE_VULN.name: {
                "findings": [
                    _raw_finding(TP_RULE, f"com.bench.Site{i}", "site") for i in range(5)
                ],
            },
            FIXTURE_CLEAN.name: {
                "findings": [
                    _raw_finding(TP_RULE, f"com.bench.Clean{i}", "safe") for i in range(2)
                ],
            },
        }
        self.make_plugin(script)
        self.write_labels(
            "com.bench.vuln", FIXTURE_VULN, [_tp_occ(i) for i in range(5)],
        )
        self.write_labels("com.bench.clean", FIXTURE_CLEAN, [_absent_occ(i) for i in range(2)])
        doc = self.run_bench([FIXTURE_VULN, FIXTURE_CLEAN])
        gates = doc["measured"]["gate_results"]
        self.assertIs(gates["labelled_false_positives"]["passed"], False)
        self.assertEqual(gates["labelled_false_positives"]["fp"], 2)
        self.assertGreater(gates["labelled_false_positives"]["fp_rate"], 0.20)
        self.assertTrue(doc["verdict"].startswith("rejected"), doc["verdict"])

    def test_below_support_floor_fp_rate_stays_unmeasured(self):
        # One labelled hit cannot produce a meaningful rate: the evaluator's
        # support floor keeps the gate unmeasured rather than exact-but-vacuous.
        script = {
            FIXTURE_VULN.name: {"findings": [_raw_finding(TP_RULE, "com.bench.Site0", "site")]},
        }
        self.make_plugin(script)
        self.label_both_apks(tp_count=1)
        doc = self.run_bench([FIXTURE_VULN, FIXTURE_CLEAN])
        gates = doc["measured"]["gate_results"]
        self.assertIs(gates["labelled_true_positives"]["passed"], True)
        self.assertIs(gates["labelled_false_positives"]["passed"], None)
        self.assertEqual(gates["labelled_false_positives"]["support"], 1)
        self.assertTrue(doc["verdict"].startswith("rejected"), doc["verdict"])
        self.assertTrue(any("labelled_false_positives" in reason for reason in doc["verdict_reasons"]))


class TestBudgetGates(_BenchCase):
    """Time/RSS budgets enforced on each plugin's documented basis."""

    def _run_with_gates(self, spec, script):
        self.make_plugin(script)
        self.label_both_apks(tp_count=5)
        with mock.patch.dict(BP.GATE_REGISTRY, {PLUGIN_NAME: spec}):
            return self.run_bench([FIXTURE_VULN, FIXTURE_CLEAN])

    def test_per_apk_budget_enforced(self):
        # A per-APK budget smaller than any real subprocess run must fail.
        spec = dataclasses.replace(BP.DEFAULT_GATES, max_minutes_per_apk=0.000001)
        doc = self._run_with_gates(spec, {})
        gate = doc["measured"]["gate_results"]["budget_time"]
        self.assertIs(gate["passed"], False)
        self.assertEqual(gate["basis"], BP.BUDGET_PER_APK)
        self.assertEqual(gate["over_budget_runs"], [FIXTURE_VULN.name, FIXTURE_CLEAN.name])
        self.assertTrue(doc["verdict"].startswith("rejected"), doc["verdict"])

    def test_per_library_budget_scales_with_reported_libraries(self):
        # The budget unit is the library count the artefact itself reports.
        spec = dataclasses.replace(
            BP.DEFAULT_GATES,
            budget_basis=BP.BUDGET_PER_FLAGGED_LIBRARY,
            max_minutes_per_apk=None,
            max_minutes_per_library=0.000001,
        )
        script = {
            FIXTURE_VULN.name: {"meta": {"libraries_analyzed": 2, "libraries_flagged": 2}},
            FIXTURE_CLEAN.name: {"meta": {"libraries_analyzed": 2, "libraries_flagged": 2}},
        }
        doc = self._run_with_gates(spec, script)
        gate = doc["measured"]["gate_results"]["budget_time"]
        self.assertIs(gate["passed"], False)
        self.assertEqual(gate["basis"], BP.BUDGET_PER_FLAGGED_LIBRARY)
        self.assertEqual(gate["max_minutes_per_library"], 0.000001)
        self.assertEqual(
            doc["measured"]["runs"][0]["libraries_analyzed"], 2,
        )

    def test_per_library_budget_unmeasured_without_library_count(self):
        # A healthy run whose artefact reports no library count cannot claim
        # the scaled budget: the gate stays unmeasured and the run rejects.
        spec = dataclasses.replace(
            BP.DEFAULT_GATES,
            budget_basis=BP.BUDGET_PER_FLAGGED_LIBRARY,
            max_minutes_per_apk=None,
            max_minutes_per_library=10.0,
        )
        doc = self._run_with_gates(spec, {})
        gate = doc["measured"]["gate_results"]["budget_time"]
        self.assertIs(gate["passed"], None)
        self.assertEqual(gate["unmeasured_runs"], [FIXTURE_VULN.name, FIXTURE_CLEAN.name])
        self.assertTrue(doc["verdict"].startswith("rejected"), doc["verdict"])
        self.assertTrue(any("budget_time" in reason for reason in doc["verdict_reasons"]))

    def test_rss_budget_uses_the_sampled_tree_peak(self):
        # Both memory measures are recorded; the gate consumes the tree peak
        # (which covers the plugin process *and* its analyzer children).
        doc = self._run_with_gates(BP.DEFAULT_GATES, {})
        run = doc["measured"]["runs"][0]
        self.assertIsInstance(run["ru_maxrss_kb"], int)
        self.assertGreater(run["ru_maxrss_kb"], 0)
        if BP._PROC_AVAILABLE:
            self.assertIsInstance(run["tree_peak_rss_kb"], int)
            self.assertGreater(run["tree_peak_rss_kb"], 0)
            self.assertEqual(run["rss_source"], "proc_tree_sample")
        else:
            self.assertIsNone(run["tree_peak_rss_kb"])
            self.assertEqual(run["rss_source"], "rusage_children_floor")

    def test_rss_budget_enforced(self):
        spec = dataclasses.replace(BP.DEFAULT_GATES, max_peak_rss_mb=0.001)
        doc = self._run_with_gates(spec, {})
        gate = doc["measured"]["gate_results"]["budget_rss"]
        self.assertIs(gate["passed"], False)
        self.assertEqual(gate["over_budget_runs"], [FIXTURE_VULN.name, FIXTURE_CLEAN.name])


class TestFailClosedInputs(_BenchCase):
    """Malformed, stale or incomplete evidence rejects - it never measures."""

    def test_undiscovered_plugin_rejects(self):
        doc = BP.run_benchmark("no-such-plugin", [FIXTURE_VULN], None,
                               plugins_root=self.plugins_root, cfg=self.cfg)
        self.assertTrue(doc["verdict"].startswith("rejected"), doc["verdict"])
        self.assertEqual(doc["measured"]["runs"], [])
        self.assertIs(doc["measured"]["gate_results"]["runs_healthy"]["passed"], False)
        self.assertEqual(doc["deterministic"]["apks"][0]["apk"], FIXTURE_VULN.name)

    def test_missing_label_corpus_fails_closed(self):
        self.make_plugin({})
        doc = self.run_bench([FIXTURE_VULN])
        gate = doc["measured"]["gate_results"]["label_universe"]
        self.assertIs(gate["passed"], False)
        self.assertTrue(gate["problems"])
        self.assertTrue(doc["verdict"].startswith("rejected"), doc["verdict"])

    def test_malformed_label_document_fails_closed(self):
        self.make_plugin({})
        self.write_labels("com.bench.vuln", FIXTURE_VULN, [_tp_occ(0)])
        # Corrupt the committed label document after writing it.
        path = self.labels_root / PLUGIN_NAME / "com.bench.vuln.json"
        path.write_text('{"schema": "not-the-real-schema"}', encoding="utf-8")
        doc = self.run_bench([FIXTURE_VULN])
        gate = doc["measured"]["gate_results"]["label_universe"]
        self.assertIs(gate["passed"], False)
        self.assertTrue(any("unusable" in problem for problem in gate["problems"]))

    def test_stale_label_input_hash_fails_closed(self):
        # The label pins a hash the APK no longer carries: the case must not
        # contribute a measurement.
        self.make_plugin({
            FIXTURE_VULN.name: {"findings": [_raw_finding(TP_RULE, "com.bench.Site0", "site")]},
        })
        self.write_labels("com.bench.vuln", FIXTURE_VULN, [_tp_occ(0)], sha256="f" * 64)
        self.write_labels("com.bench.clean", FIXTURE_CLEAN, [_absent_occ(0, OTHER_RULE)])
        doc = self.run_bench([FIXTURE_VULN, FIXTURE_CLEAN])
        gate = doc["measured"]["gate_results"]["label_universe"]
        self.assertIs(gate["passed"], False)
        self.assertTrue(any("stale" in problem for problem in gate["problems"]))
        case = doc["deterministic"]["labels"]["cases"]["com.bench.vuln"]
        self.assertFalse(case["input_match"])
        self.assertTrue(doc["verdict"].startswith("rejected"), doc["verdict"])

    def test_unlabelled_apk_in_the_run_fails_closed(self):
        self.make_plugin({})
        self.write_labels("com.bench.vuln", FIXTURE_VULN, [_tp_occ(0)])
        doc = self.run_bench([FIXTURE_VULN, FIXTURE_CLEAN])
        gate = doc["measured"]["gate_results"]["label_universe"]
        self.assertIs(gate["passed"], False)
        self.assertIn(f"{FIXTURE_CLEAN.name}: no label document pins this APK",
                      gate["problems"])

    def test_label_input_path_outside_the_repository_is_refused(self):
        # A label doc may only pin fixture APKs inside the tree; an escaping
        # input path can never be verified against the benchmarked target.
        self.make_plugin({})
        self.write_labels(
            "com.bench.vuln", FIXTURE_VULN, [_tp_occ(0)],
            sha256=C.sha256_file(FIXTURE_VULN),
        )
        path = self.labels_root / PLUGIN_NAME / "com.bench.vuln.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        doc["input"]["path"] = "../outside/sec-fixture-vuln.apk"
        path.write_text(json.dumps(doc), encoding="utf-8")
        result = self.run_bench([FIXTURE_VULN])
        gate = result["measured"]["gate_results"]["label_universe"]
        self.assertIs(gate["passed"], False)
        self.assertTrue(any("escapes the repository" in problem for problem in gate["problems"]))
        self.assertTrue(result["verdict"].startswith("rejected"), result["verdict"])

    def test_label_doc_binding_requires_the_benchmarked_apk_path(self):
        # A same-named copy elsewhere must not inherit labels pinned to the
        # repository fixture: binding is by resolved path, and a mismatch
        # leaves the APK unlabelled (gate fails) instead of mis-measuring.
        copy = self.base / "sec-fixture-vuln.apk"
        copy.write_bytes(FIXTURE_VULN.read_bytes())
        self.make_plugin({})
        self.label_both_apks(tp_count=1)
        doc = self.run_bench([copy])
        gate = doc["measured"]["gate_results"]["label_universe"]
        self.assertIs(gate["passed"], False)
        self.assertTrue(any("does not resolve to the benchmarked APK" in problem
                            for problem in gate["problems"]))
        self.assertNotIn("label_package", doc["measured"]["runs"][0])

    def test_evaluation_failure_fails_closed(self):
        self.make_plugin({
            FIXTURE_VULN.name: {"findings": [_raw_finding(TP_RULE, "com.bench.Site0", "site")]},
        })
        self.label_both_apks(tp_count=1)
        with mock.patch.object(BP.QM, "evaluate_case", side_effect=ValueError("boom")):
            doc = self.run_bench([FIXTURE_VULN, FIXTURE_CLEAN])
        gate = doc["measured"]["gate_results"]["label_universe"]
        self.assertIs(gate["passed"], False)
        self.assertTrue(any("occurrence evaluation failed" in problem for problem in gate["problems"]))
        self.assertTrue(doc["verdict"].startswith("rejected"), doc["verdict"])

    def test_partial_scan_is_not_a_healthy_run(self):
        # An artefact that self-declares an incomplete scan can never read as
        # a clean zero-finding run.
        script = {
            FIXTURE_VULN.name: {"scan_health": {"status": "partial", "reason": "engine reported skipped targets"}},
        }
        self.make_plugin(script)
        self.label_both_apks(tp_count=1)
        doc = self.run_bench([FIXTURE_VULN, FIXTURE_CLEAN])
        gate = doc["measured"]["gate_results"]["runs_healthy"]
        self.assertIs(gate["passed"], False)
        self.assertIn(FIXTURE_VULN.name, gate["detail"])
        self.assertEqual(doc["measured"]["runs"][0].get("partial_reason"),
                         "engine reported skipped targets")
        self.assertTrue(doc["verdict"].startswith("rejected"), doc["verdict"])

    def test_plugin_timeout_is_not_a_healthy_run(self):
        script = {
            FIXTURE_VULN.name: {"sleep": True},
        }
        self.make_plugin(script, timeout_sec=1)
        self.label_both_apks(tp_count=1)
        doc = self.run_bench([FIXTURE_VULN])
        gate = doc["measured"]["gate_results"]["runs_healthy"]
        self.assertIs(gate["passed"], False)
        self.assertEqual(doc["measured"]["runs"][0]["status"], "timeout")
        self.assertTrue(doc["verdict"].startswith("rejected"), doc["verdict"])


class TestDocumentShape(_BenchCase):
    """Deterministic vs measured separation and raw provenance."""

    def _passing_doc(self) -> dict:
        script = {
            FIXTURE_VULN.name: {
                "findings": [
                    _raw_finding(TP_RULE, f"com.bench.Site{i}", "site") for i in range(5)
                ],
                "engine_version": "9.9.9-synthetic",
            },
        }
        self.make_plugin(script)
        self.label_both_apks(tp_count=5)
        return self.run_bench([FIXTURE_VULN, FIXTURE_CLEAN])

    def test_deterministic_block_is_reproducible(self):
        # Two runs over identical inputs produce byte-identical deterministic
        # blocks; only the measured block carries run-time facts.
        doc1 = self._passing_doc()
        doc2 = self._passing_doc()
        self.assertEqual(doc1["deterministic"], doc2["deterministic"])
        self.assertNotEqual(doc1["measured_at"], "")
        for doc in (doc1, doc2):
            run = doc["measured"]["runs"][0]
            self.assertIsInstance(run["duration_sec"], (int, float))
            self.assertIn("tree_peak_rss_kb", run)
            self.assertIn("ru_maxrss_kb", run)
            self.assertIn("rss_samples", run)

    def test_measured_side_is_not_claimed_deterministic(self):
        # The measured half records this run's outcomes; statuses stay within
        # the plugin host's fixed vocabulary for real runs.
        doc = self._passing_doc()
        self.assertEqual(doc["schema"], BP.DOCUMENT_SCHEMA)
        for status in doc["measured"]["statuses"]:
            self.assertIn(status, PR.CONTRACT_STATUSES)
        measured = doc["measured"]
        self.assertIn("gate_results", measured)
        self.assertIn("evaluation", measured)
        # The deterministic half never embeds wall-clock facts.
        self.assertNotIn("duration_sec", json.dumps(doc["deterministic"]))

    def test_raw_provenance_is_committed(self):
        doc = self._passing_doc()
        det = doc["deterministic"]
        # Fixture identity: hash and size for every benchmarked APK.
        self.assertEqual(det["apks"][0]["sha256"], C.sha256_file(FIXTURE_VULN))
        self.assertGreater(det["apks"][0]["bytes"], 0)
        # Label identity: the label file's own hash plus its pinned input hash.
        case = det["labels"]["cases"]["com.bench.vuln"]
        self.assertEqual(case["input_sha256_recorded"], C.sha256_file(FIXTURE_VULN))
        self.assertTrue(case["input_match"])
        self.assertRegex(case["labels_sha256"], r"^[0-9a-f]{64}$")
        self.assertNotEqual(case["labels_sha256"], case["input_sha256_recorded"])
        # Engine identity from the artefact and the launch shape.
        run = doc["measured"]["runs"][0]
        self.assertEqual(run["engine_versions"].get("benchsynth_version"), "9.9.9-synthetic")
        self.assertEqual(
            det["command_shape"],
            ["<venv-python>", f"{PLUGIN_NAME}/runner.py", "--apk", "<apk>", "--workdir", "<workdir>"],
        )
        self.assertEqual(det["plugin_manifest"]["entry"], f"{PLUGIN_NAME}/runner.py")
        self.assertEqual(det["plugin_manifest"]["config_key"], f"analyzers.{PLUGIN_NAME}.enabled")
        # Environment and evaluator identity.
        self.assertEqual(det["environment"]["python_version"],
                         ".".join(str(p) for p in sys.version_info[:3]))
        self.assertTrue(det["environment"]["experimental_env_applied_to_children"])
        self.assertEqual(det["evaluator"]["module"], "lib.quality_metrics")
        self.assertEqual(det["gates"]["documented"], False)
        self.assertEqual(det["gates"]["budget_basis"], BP.BUDGET_PER_APK)
        # Per-run status is committed verbatim.
        self.assertIn("status", run)
        self.assertIn("reason", run)


class TestCompatibility(_BenchCase):
    """The protocol changes nothing it measures."""

    def test_committed_rejected_records_are_untouched(self):
        records = [
            ROOT / "audit" / "plugins" / name / "BENCHMARK.md"
            for name in ("flowdroid", "capa", "ghidra")
        ]
        before = {path: path.read_bytes() for path in records}
        for content in before.values():
            self.assertIn(b"Rejected for adoption", content)
        # A real-registry benchmark (tool absent here) must not modify them.
        doc = BP.run_benchmark("flowdroid", [FIXTURE_VULN], None, cfg=self.cfg)
        self.assertTrue(doc["verdict"].startswith("rejected"), doc["verdict"])
        for path, content in before.items():
            self.assertEqual(path.read_bytes(), content, str(path))

    def test_benchmark_enables_nothing_and_leaks_no_config(self):
        self.make_plugin({})
        self.label_both_apks(tp_count=1)
        before = json.dumps(dict(C.load_config()), sort_keys=True)
        self.run_bench([FIXTURE_VULN, FIXTURE_CLEAN])
        after_cfg = C.load_config()
        self.assertEqual(json.dumps(dict(after_cfg), sort_keys=True), before)
        section = (after_cfg.get("analyzers") or {}).get(PLUGIN_NAME)
        self.assertFalse(section)  # no enablement written back
        # The default-off contract still holds through the plugin host.
        manifest = PR.discover(self.plugins_root)[PLUGIN_NAME]
        self.assertFalse(PR.is_enabled(manifest, after_cfg))

    def test_gate_registry_matches_documented_records(self):
        spec = BP.gates_for("flowdroid")
        self.assertTrue(spec.documented)
        self.assertEqual(spec.budget_basis, BP.BUDGET_PER_APK)
        self.assertEqual(spec.max_minutes_per_apk, 5.0)
        self.assertEqual(spec.max_peak_rss_mb, 4096.0)
        self.assertEqual(spec.max_fp_rate, 0.20)
        self.assertEqual(spec.min_true_tp, 1)
        self.assertEqual(spec.tp_min_severities, ("critical", "high"))
        self.assertIn("com.secaudit.fixture", spec.tp_packages)
        for name in ("capa", "ghidra"):
            spec = BP.gates_for(name)
            self.assertTrue(spec.documented)
            self.assertEqual(spec.budget_basis, BP.BUDGET_PER_FLAGGED_LIBRARY)
            self.assertEqual(spec.max_minutes_per_library, 10.0)
            self.assertIsNone(spec.max_minutes_per_apk)
            self.assertEqual(spec.min_true_tp, 1)
        # A plugin without its own record gets the conservative default,
        # labelled as such.
        spec = BP.gates_for("rizin")
        self.assertFalse(spec.documented)
        self.assertEqual(spec.budget_basis, BP.BUDGET_PER_APK)
        self.assertEqual(spec.min_true_tp, 1)


if __name__ == "__main__":
    unittest.main()
