"""Tests for continuous assessment: finding history, trend deltas, and the
differential-regression CLI (`scripts/compare_runs.py`)."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "audit"))
sys.path.insert(0, str(ROOT))

import audit as CLI  # noqa: E402
from lib import common as C  # noqa: E402
from lib import continuous as CT  # noqa: E402
from lib import report as R  # noqa: E402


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

    def test_regression_gate_exits_three(self):
        prev = self._write("prev.json", _doc([]))
        cur = self._write("cur.json", _doc([_finding("a" * 16)]))
        proc = self._run(str(cur), str(prev), "--fail-on-regressed")
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertIn("REGRESSIONS: 1", proc.stdout)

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
