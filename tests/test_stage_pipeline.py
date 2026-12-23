"""Stage contract: stage coverage, not_run handling, coverage gating, `all` orchestration, parallel jobs, temp-directory hygiene, timeout progress, and the device layer."""

import ast
import contextlib
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from subprocess import CompletedProcess
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
import audit as A  # noqa: E402
from lib import common as C
from lib import coverage as COV
from lib import inventory as INV
from lib import report as R
from lib import static as S


class TestStageCoverage(unittest.TestCase):
    """Stage coverage must come from result files, not from assumptions."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.app = self.root / "com.example"

    def tearDown(self):
        self.td.cleanup()

    def _result(self, rel, payload):
        path = self.app / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_missing_stages_are_reported_as_not_run(self):
        status = COV.stage_status(self.app)
        self.assertEqual(COV.missing_stages(status), list(COV.STAGES))
        self.assertFalse(any(entry["ran"] for entry in status.values()))
        table = COV.coverage_table(status)
        self.assertIn("**not run**", table)
        self.assertIn("0/6", COV.inline_summary(status))

    def test_present_result_is_ran_with_its_findings_count(self):
        self._result("static.json", {"findings": [
            {"rule_id": "A", "severity": "high"}, {"rule_id": "B", "severity": "low"}]})
        self._result("inventory.json", {"package": "com.example"})
        status = COV.stage_status(self.app)
        self.assertTrue(status["static"]["ran"])
        self.assertEqual(status["static"]["findings"], 2)
        self.assertEqual(COV.ran_count(status), 2)
        summary = COV.inline_summary(status)
        self.assertTrue(summary.startswith("2/6"))
        self.assertIn("sca, mobsf, dynamic, zap not run", summary)
    def test_zap_stage_counts_alerts_not_findings(self):
        self._result("dynamic/zap/zap_passive.json",
                     {"alerts": [{"alert": "a"}, {"alert": "b"}, {"alert": "c"}]})
        status = COV.stage_status(self.app)
        self.assertTrue(status["zap"]["ran"])
        self.assertEqual(status["zap"]["findings"], 3)

    def test_inventory_result_has_no_findings_list(self):
        self._result("inventory.json", {"package": "com.example", "sha256": "abc"})
        status = COV.stage_status(self.app)
        self.assertTrue(status["inventory"]["ran"])
        self.assertEqual(status["inventory"]["findings"], 0)

    def test_old_result_is_marked_stale(self):
        path = self._result("static.json", {"findings": []})
        old = time.time() - 90 * 86400
        os.utime(path, (old, old))
        status = COV.stage_status(self.app, stale_after_days=30)
        self.assertTrue(status["static"]["stale"])
        self.assertEqual(COV.stale_stages(status), ["static"])
        self.assertIn("stale", COV.coverage_table(status))
        # A wider window accepts the same result as current.
        fresh = COV.stage_status(self.app, stale_after_days=365)
        self.assertFalse(fresh["static"]["stale"])
        self.assertEqual(COV.stale_stages(fresh), [])

    def test_todays_result_is_not_stale_and_reads_as_today(self):
        self._result("static.json", {"findings": []})
        status = COV.stage_status(self.app)
        self.assertEqual(status["static"]["age_days"], 0)
        self.assertFalse(status["static"]["stale"])
        self.assertIn("| today |", COV.coverage_table(status))

    def test_table_describes_what_each_stage_covers(self):
        self._result("static.json", {"findings": []})
        table = COV.coverage_table(COV.stage_status(self.app))
        self.assertIn("| Stage | Result | Age | Raw items | Covers |", table)
        self.assertIn("native .so rules", table)

    def test_raw_items_column_counts_raw_artefact_entries(self):
        # The §1.1 count is the raw artefact list length (pre cross-engine
        # dedupe, pre §1 partitioning) — the header must not label it
        # "Findings", which would read as the report's deduped population.
        self._result("static.json", {"findings": [
            {"rule_id": "A", "severity": "high"}, {"rule_id": "B", "severity": "high"}]})
        table = COV.coverage_table(COV.stage_status(self.app))
        self.assertIn("| Stage | Result | Age | Raw items | Covers |", table)
        self.assertNotIn("| Stage | Result | Age | Findings | Covers |", table)
        self.assertIn("| static | ran | today | 2 |", table)

    def test_fail_on_gate_is_additive_over_incomplete_coverage(self):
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
        captured: list[str] = []
        with mock.patch.dict(os.environ, env):
            with mock.patch.object(C, "warn", side_effect=captured.append):
                self.assertEqual(R.run([apk], fail_on="high"), 3)
                self.assertEqual(R.run([apk], fail_on="critical"), 0)
        self.assertTrue(any("gating on partial data" in m for m in captured))

    def test_summary_lists_missing_stages(self):
        work = self.root / "work"
        pkg_dir = work / "com.example"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": "com.example"}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            self.assertEqual(R.run([apk]), 0)
        summary = (self.root / "reports" / "SUMMARY.md").read_text()
        self.assertIn("| Coverage |", summary)
        self.assertIn("`com.example`: not run: static, sca, mobsf, dynamic, zap", summary)
        report = (self.root / "reports" / "com.example-report.md").read_text()
        self.assertIn("### 1.1 Stage coverage", report)
        self.assertIn("**not run**", report)

    def test_dynamic_exercise_and_process_coverage_surface_in_coverage_and_reports(self):
        work = self.root / "work"
        reports = self.root / "reports"
        pkg = "com.example.dyncov"
        pkg_dir = work / pkg
        (pkg_dir / "dynamic").mkdir(parents=True)
        apk = self.root / "app.apk"
        apk.write_bytes(b"PK\x03\x04")
        (pkg_dir / "apk.path").write_text(str(apk), encoding="utf-8")
        C.write_json(pkg_dir / "inventory.json", {"package": pkg, "sha256": "deadbeef"})
        C.write_json(pkg_dir / "static.json", {"package": pkg, "findings": []})
        C.write_json(pkg_dir / "dynamic" / "findings.json", {
            "schema_version": "2.0",
            "findings": [],
            "counts": {},
            "skipped_events": 0,
            "process_coverage": {
                "spawned_pid": 1001,
                "child_gating_enabled": False,
                "child_gating_requested": True,
                "child_gating_fallback_reason": "unsupported on mock",
                "instrumented_pids": [1001],
                "observed_processes": [
                    {"pid": 1001, "name": pkg},
                    {"pid": 1002, "name": f"{pkg}:remote"},
                ],
                "uninstrumented_processes": [{"pid": 1002, "name": f"{pkg}:remote"}],
            },
            "exercise_coverage": {
                "mode": "full",
                "clear_data": False,
                "source": "static.json",
                "targets_discovered": {"activities": 2, "deeplinks": 1, "broadcasts": 1, "total": 4},
                "exercised": [
                    {"kind": "activity", "target": f"{pkg}.SubActivity"},
                    {"kind": "deeplink", "target": "myapp://open/home"},
                ],
                "skipped": [
                    {"kind": "broadcast", "target": f"{pkg}.BootReceiver:BOOT_COMPLETED", "reason": "protected_system_action"},
                ],
                "counts": {
                    "activities_exercised": 1,
                    "activities_skipped": 1,
                    "deeplinks_exercised": 1,
                    "deeplinks_skipped": 0,
                    "broadcasts_exercised": 0,
                    "broadcasts_skipped": 1,
                    "ui_steps": 3,
                    "ui_taps": 2,
                    "monkey_events": 25,
                    "off_package_recoveries": 0,
                    "exercised_total": 4,
                    "skipped_total": 2,
                },
            },
        })

        cfg = C.as_config({"paths": {"work": str(work), "reports": str(reports)}})
        status = COV.stage_status(pkg_dir)
        self.assertIn("dynamic_coverage", status["dynamic"])
        table = COV.coverage_table(status)
        self.assertIn("exercise=full", table)
        self.assertIn("clear_data=False", table)

        res_md = R.render_app(apk, cfg=cfg, fmt="markdown")
        md = res_md.path.read_text(encoding="utf-8")
        self.assertIn("_Coverage note (dynamic):", md)
        self.assertIn("#### Dynamic Runtime & Exercise Coverage", md)
        self.assertIn("`full`", md)
        self.assertIn("Exported activities exercised | 1/2", md)
        self.assertIn("Deep-link URIs exercised | 1/1", md)
        self.assertIn("protected_system_action", md)

        res_json = R.render_app(apk, cfg=cfg, fmt="json", compact_json=False)
        jdoc = json.loads(res_json.path.read_text(encoding="utf-8"))
        self.assertIn("dynamic_coverage", jdoc["metadata"])
        self.assertEqual(jdoc["metadata"]["dynamic_coverage"]["exercise"]["mode"], "full")

        res_compact = R.render_app(apk, cfg=cfg, fmt="json", compact_json=True)
        cdoc = json.loads(res_compact.path.read_text(encoding="utf-8"))
        self.assertIn("dynamic", cdoc["coverage"])
        self.assertEqual(cdoc["coverage"]["dynamic"]["process"]["uninstrumented_count"], 1)

        # Direct render_json(..., compact=True) caller passing dynamic_coverage_data must not drop it
        direct_compact = json.loads(R.render_json(
            [],
            context={"pkg": pkg, "dynamic_coverage_data": {"exercise": {"mode": "ui"}}},
            compact=True,
        ))
        self.assertEqual(direct_compact["coverage"]["dynamic"]["exercise"]["mode"], "ui")
        self.assertNotIn("dynamic_coverage", direct_compact["metadata"])

        # Malformed non-list / non-int untrusted values in dynamic/findings.json must not crash
        C.write_json(pkg_dir / "dynamic" / "findings.json", {
            "schema_version": "2.0",
            "findings": [],
            "process_coverage": {
                "child_gating_enabled": True,
                "instrumented_pids": {"bad": 1},
                "observed_processes": "bad",
                "uninstrumented_processes": 123,
            },
            "exercise_coverage": {
                "mode": "full",
                "clear_data": True,
                "targets_discovered": {"activities": "not-an-int", "deeplinks": True, "broadcasts": -4, "total": None},
                "exercised": {"not": "a list"},
                "skipped": "not-a-list",
                "counts": {"activities_exercised": "oops", "ui_taps": "NaN"},
            },
        })
        malformed_status = COV.stage_status(pkg_dir)
        dcov = malformed_status["dynamic"]["dynamic_coverage"]
        self.assertEqual(dcov["exercise"]["targets_discovered"]["activities"], 0)
        self.assertEqual(dcov["exercise"]["targets_discovered"]["deeplinks"], 0)
        self.assertEqual(dcov["exercise"]["targets_discovered"]["broadcasts"], 0)
        self.assertEqual(dcov["process"]["instrumented_count"], 0)
        self.assertIn("dynamic", COV.render_dynamic_coverage_section(dcov).lower())

        # A truncated event collection is surfaced as truncation, not read as
        # a complete session, and malformed values degrade to zeroes.
        C.write_json(pkg_dir / "dynamic" / "findings.json", {
            "schema_version": "2.0",
            "findings": [],
            "event_truncation": {
                "dropped_events": "not-an-int",
                "retained_events": None,
                "dropped_by_hook": {"logs": 12, "quiet": 0},
            },
        })
        dcov = COV.stage_status(pkg_dir)["dynamic"]["dynamic_coverage"]
        self.assertNotIn("event_truncation", dcov,
                         "a non-count drop total must not invent truncation")
        # With neither exercise nor process coverage recorded, and no real
        # truncation to report, there is no coverage payload at all.
        self.assertEqual(dcov, {})

        C.write_json(pkg_dir / "dynamic" / "findings.json", {
            "schema_version": "2.0",
            "findings": [],
            "event_truncation": {
                "dropped_events": 37,
                "retained_events": 963,
                "dropped_by_hook": {"logs": 30, "ipc": 7},
            },
        })
        dcov = COV.stage_status(pkg_dir)["dynamic"]["dynamic_coverage"]
        self.assertEqual(dcov["event_truncation"],
                         {"dropped_events": 37, "retained_events": 963,
                          "dropped_by_hook": {"ipc": 7, "logs": 30}})
        summary_line = COV.dynamic_coverage_summary(dcov)
        self.assertIn("events_dropped=37", summary_line)
        self.assertIn("retained=963", summary_line)
        section = COV.render_dynamic_coverage_section(dcov)
        self.assertIn("| Hook events dropped by the collection cap | 37", section)
        self.assertIn("loudest: logs=30", section)

    def test_dynamic_skipped_events_surface_in_coverage(self):
        # Classifier drops (malformed events, unknown hooks, noisy-tag log
        # chatter) and log-tag-filter engagements (including sensitive lines
        # the filter kept and reported) are measurable rather than silent:
        # a non-zero count is surfaced in the summary and the section.
        pkg_dir = self.root / "work" / "com.example.dyncov"
        findings_path = pkg_dir / "dynamic" / "findings.json"
        C.write_json(findings_path, {
            "schema_version": "2.0",
            "findings": [],
            "skipped_events": 5,
            "skipped": {"logs": 3, "crypto": 2},
            "filtered_events": 3,
            "filtered": {"logs": 3},
        })
        dcov = COV.stage_status(pkg_dir)["dynamic"]["dynamic_coverage"]
        self.assertEqual(dcov["skipped_events"], {"total": 5, "by_hook": {"crypto": 2, "logs": 3}})
        self.assertEqual(dcov["log_filter"], {"engaged": 3, "by_hook": {"logs": 3}})
        summary_line = COV.dynamic_coverage_summary(dcov)
        self.assertIn("events_skipped=5", summary_line)
        self.assertIn("tag_filter_engaged=3", summary_line)
        section = COV.render_dynamic_coverage_section(dcov)
        self.assertIn("| Hook events skipped by the classifier | 5", section)
        self.assertIn("loudest: logs=3", section)
        self.assertIn("| Log-tag filter engagements (drops and sensitive lines reported) | 3", section)

        # The whole report-shape surface is pinned end-to-end: a skipped-only
        # dynamic run gains the coverage section, the §1.1 note, and the
        # default- and compact-JSON payloads.
        (pkg_dir / "apk.path").write_text(str(self.root / "app.apk"), encoding="utf-8")
        C.write_json(pkg_dir / "inventory.json", {"package": "com.example.dyncov", "sha256": "deadbeef"})
        C.write_json(pkg_dir / "static.json", {"package": "com.example.dyncov", "findings": []})
        apk = self.root / "app.apk"
        apk.write_bytes(b"PK\x03\x04")
        cfg = C.as_config({"paths": {"work": str(self.root / "work"),
                                     "reports": str(self.root / "reports")}})
        res_md = R.render_app(apk, cfg=cfg, fmt="markdown")
        md = res_md.path.read_text(encoding="utf-8")
        self.assertIn("#### Dynamic Runtime & Exercise Coverage", md)
        self.assertIn("| Hook events skipped by the classifier | 5", md)
        self.assertIn("events_skipped=5", md)
        self.assertIn("| Log-tag filter engagements (drops and sensitive lines reported) | 3", md)

        res_json = R.render_app(apk, cfg=cfg, fmt="json", compact_json=False)
        jdoc = json.loads(res_json.path.read_text(encoding="utf-8"))
        self.assertEqual(jdoc["metadata"]["dynamic_coverage"]["skipped_events"]["total"], 5)
        self.assertEqual(jdoc["metadata"]["dynamic_coverage"]["log_filter"]["engaged"], 3)

        res_compact = R.render_app(apk, cfg=cfg, fmt="json", compact_json=True)
        cdoc = json.loads(res_compact.path.read_text(encoding="utf-8"))
        self.assertEqual(cdoc["coverage"]["dynamic"]["skipped_events"]["total"], 5)
        self.assertEqual(cdoc["coverage"]["dynamic"]["log_filter"]["engaged"], 3)

        # A hand-edited artefact whose top-level total disagrees with its
        # per-hook map must not lose the breakdown or render inconsistent
        # numbers: the map is primary and the total is derived from it, both
        # when the total is missing and when it disagrees.
        C.write_json(findings_path, {
            "schema_version": "2.0",
            "findings": [],
            "skipped": {"logs": 3},
        })
        dcov = COV.stage_status(pkg_dir)["dynamic"]["dynamic_coverage"]
        self.assertEqual(dcov["skipped_events"], {"total": 3, "by_hook": {"logs": 3}})

        C.write_json(findings_path, {
            "schema_version": "2.0",
            "findings": [],
            "skipped_events": 2,
            "skipped": {"logs": 9},
        })
        dcov = COV.stage_status(pkg_dir)["dynamic"]["dynamic_coverage"]
        self.assertEqual(dcov["skipped_events"], {"total": 9, "by_hook": {"logs": 9}})

        # A map-less artefact falls back to the recorded total.
        C.write_json(findings_path, {
            "schema_version": "2.0",
            "findings": [],
            "skipped_events": 4,
        })
        dcov = COV.stage_status(pkg_dir)["dynamic"]["dynamic_coverage"]
        self.assertEqual(dcov["skipped_events"], {"total": 4, "by_hook": {}})

        # A persistence-failure artefact must not read as classifier skips:
        # the loss lives under unrepresented_events, and neither counter
        # section may be invented from it.
        C.write_json(findings_path, {
            "schema_version": "2.0",
            "findings": [],
            "partial": True,
            "unrepresented_events": 7,
        })
        status = COV.stage_status(pkg_dir)["dynamic"]
        self.assertNotIn("dynamic_coverage", status,
                         "a persistence-failure artefact must not render as classifier skips")

        # A clean session must not invent a coverage note: zero drops and
        # zero engagements alongside real truncation add neither section.
        C.write_json(findings_path, {
            "schema_version": "2.0",
            "findings": [],
            "skipped_events": 0,
            "skipped": {"logs": "not-an-int"},
            "filtered_events": 0,
            "filtered": {"logs": -3},
            "event_truncation": {"dropped_events": 2, "retained_events": 8,
                                 "dropped_by_hook": {"logs": 2}},
        })
        clean = COV.stage_status(pkg_dir)["dynamic"]["dynamic_coverage"]
        self.assertIn("event_truncation", clean)
        self.assertNotIn("skipped_events", clean)
        self.assertNotIn("log_filter", clean)

        # Malformed counts degrade to zeroes rather than crashing the
        # renderer or inventing truncation/skip notes.
        C.write_json(findings_path, {
            "schema_version": "2.0",
            "findings": [],
            "skipped_events": "nope",
            "skipped": {"logs": -3},
            "filtered_events": "nope",
            "filtered": {"logs": None},
            "event_truncation": {"dropped_events": "not-an-int",
                                 "dropped_by_hook": {"logs": 12, "quiet": 0}},
        })
        dcov = COV.stage_status(pkg_dir)["dynamic"]["dynamic_coverage"]
        self.assertEqual(dcov, {})


class TestStageNotRun(unittest.TestCase):
    """Tests for stage-level not_run results when prerequisites are missing."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="secaudit-test-notrun-"))
        self.old_config = dict(C.CONFIG)
        self.old_env = dict(os.environ)
        os.environ["SECAUDIT_WORK_DIR"] = str(self.root / "work")
        os.environ["SECAUDIT_REPORTS_DIR"] = str(self.root / "reports")
        C.load_config()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.old_env)
        C.CONFIG.clear()
        C.CONFIG.update(self.old_config)
        shutil.rmtree(self.root, ignore_errors=True)

    def test_static_decode_unavailable_records_not_run_and_continues(self):
        from lib import static as S

        apk = self.root / "sample.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", b"dummy")

        def fake_decode(*args, **kwargs):
            raise C.StageUnavailable("apktool missing")

        with mock.patch.object(S, "decode", side_effect=fake_decode):
            ret = A.main(["all", "--apk", str(apk), "--skip", "dynamic", "--skip", "mobsf", "--skip", "sca"])
            self.assertEqual(ret, 0)

            base = C.workdir_for(apk)
            status_file = base / "static.status.json"
            self.assertTrue(status_file.is_file())
            status_data = C.read_json(status_file)
            self.assertEqual(status_data.get("status"), "not_run")
            self.assertEqual(status_data.get("reason"), "apktool missing")

            summary_file = self.root / "reports" / "SUMMARY.md"
            self.assertTrue(summary_file.is_file())
            summary_content = summary_file.read_text(encoding="utf-8")
            self.assertIn("not run: static (apktool missing)", summary_content)

            ret_strict = A.main(["static", "--apk", str(apk), "--strict"])
            self.assertEqual(ret_strict, 2)

    def test_all_flow_records_marker_in_resolved_package_dir_when_stem_differs(self):
        from lib import inventory as INV, static as S

        apk = self.root / "my-custom-stem.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", b"dummy")

        def fake_inventory(target_apk, **kwargs):
            pkg = "com.mycompany.discoveredpkg"
            outdir = C.work_dir() / C.slugify(pkg)
            outdir.mkdir(parents=True, exist_ok=True)
            data = {"package": pkg, "sha256": "abcdef123456"}
            C.write_json(outdir / "inventory.json", data)
            (outdir / "apk.path").write_text(str(Path(target_apk).resolve()), encoding="utf-8")
            return data

        def fake_decode(*args, **kwargs):
            raise C.StageUnavailable("apktool missing")

        with mock.patch.object(INV, "inventory", side_effect=fake_inventory), \
             mock.patch.object(S, "decode", side_effect=fake_decode):
            ret = A.main(["all", "--apk", str(apk), "--skip", "dynamic", "--skip", "mobsf", "--skip", "sca"])
            self.assertEqual(ret, 0)

            resolved_dir = C.workdir_for(apk)
            self.assertEqual(resolved_dir.name, "com.mycompany.discoveredpkg")

            package_marker = resolved_dir / "static.status.json"
            self.assertTrue(package_marker.is_file())
            status_data = C.read_json(package_marker)
            self.assertEqual(status_data.get("status"), "not_run")
            self.assertEqual(status_data.get("reason"), "apktool missing")

            stem_dir = C.work_dir() / C.slugify(apk.stem)
            self.assertFalse((stem_dir / "static.status.json").exists())

            summary_file = self.root / "reports" / "SUMMARY.md"
            self.assertTrue(summary_file.is_file())
            summary_content = summary_file.read_text(encoding="utf-8")
            self.assertIn("not run: static (apktool missing)", summary_content)

    def test_stage_unavailable_is_runtime_error_and_does_not_inherit_system_exit(self):
        self.assertTrue(issubclass(C.StageUnavailable, RuntimeError))
        self.assertFalse(issubclass(C.StageUnavailable, SystemExit))
        exc = C.StageUnavailable("tool missing")
        self.assertIsInstance(exc, Exception)
        self.assertNotIsInstance(exc, SystemExit)


class TestDeviceLayer(unittest.TestCase):
    """Tests for device management layer correctness."""

    def test_run_root_returns_completed_process(self):
        from lib import device as D

        fake_res = subprocess.CompletedProcess(args=["adb"], returncode=0, stdout="uid=0(root)", stderr="")
        with mock.patch.object(D, "adb", return_value=fake_res), \
             mock.patch.object(D, "root_state", return_value="root"):
            p = D.run_root("emulator-5554", "id")
            self.assertIsInstance(p, subprocess.CompletedProcess)
            self.assertEqual(p.returncode, 0)
            self.assertEqual(p.stdout, "uid=0(root)")

    def test_push_ca_chmod_failure_returns_false_and_warns(self):
        from lib import device as D

        captured_warnings = []
        with tempfile.NamedTemporaryFile() as tf:
            pem_path = Path(tf.name)

            def fake_run_root(serial, cmd, timeout=120):
                if "chmod" in cmd:
                    return subprocess.CompletedProcess(args=[cmd], returncode=1, stdout="", stderr="Permission denied")
                return subprocess.CompletedProcess(args=[cmd], returncode=0, stdout="", stderr="")

            fake_adb = subprocess.CompletedProcess(args=["adb"], returncode=0, stdout="", stderr="")

            with mock.patch.object(D, "root_state", return_value="root"), \
                 mock.patch.object(D, "run_root", side_effect=fake_run_root), \
                 mock.patch.object(D, "adb", return_value=fake_adb), \
                 mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                success = D.push_ca("emulator-5554", pem_path)
                self.assertFalse(success)
                self.assertTrue(any("CA install step failed" in w and "chmod" in w for w in captured_warnings))

    def test_screen_runs_screencap_once_and_handles_failure(self):
        from lib import device as D

        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "screenshot.png"
            screencap_calls = []

            def fake_run(cmd, *args, **kwargs):
                screencap_calls.append((cmd, kwargs))
                return subprocess.CompletedProcess(args=cmd, returncode=1)

            with mock.patch.object(C, "run", side_effect=fake_run):
                ok = D.screen("emulator-5554", out_file)
                self.assertFalse(ok)
                self.assertEqual(len(screencap_calls), 1)
                self.assertFalse(screencap_calls[0][1].get("capture", True))
                self.assertIsNotNone(screencap_calls[0][1].get("stdout_file"))

            screencap_calls.clear()

            def fake_run_ok(cmd, *args, **kwargs):
                screencap_calls.append((cmd, kwargs))
                stdout_file = kwargs.get("stdout_file")
                if stdout_file:
                    stdout_file.write(b"PNG-DATA")
                return subprocess.CompletedProcess(args=cmd, returncode=0)

            with mock.patch.object(C, "run", side_effect=fake_run_ok):
                ok = D.screen("emulator-5554", out_file)
                self.assertTrue(ok)
                self.assertEqual(len(screencap_calls), 1)
                self.assertEqual(out_file.read_bytes(), b"PNG-DATA")


class TestAllPipelineOrchestration(unittest.TestCase):
    def setUp(self):
        C.load_config()
        self.fixture_apk = ROOT / "apks" / "sec-fixture-vuln.apk"
        self._orig_config = copy.deepcopy(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.work_dir = Path(self.td.name) / "work"
        self.reports_dir = Path(self.td.name) / "reports"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        C.CONFIG.setdefault("paths", {})["work"] = str(self.work_dir)
        C.CONFIG.setdefault("paths", {})["reports"] = str(self.reports_dir)
        self._env_patch = mock.patch.dict("os.environ", {
            "SECAUDIT_WORK_DIR": str(self.work_dir),
            "SECAUDIT_REPORTS_DIR": str(self.reports_dir),
        })
        self._env_patch.start()

    def tearDown(self):
        self._env_patch.stop()
        self.td.cleanup()
        C.CONFIG.clear()
        C.CONFIG.update(self._orig_config)

    def test_all_pipeline_stage_order_and_propagation(self):
        call_log = []

        def fake_inv(apk, **kwargs):
            call_log.append(("inventory", apk, kwargs))
            return {"package": "com.example.fixture", "sha256": "abcdef123456"}

        def fake_static(apk, **kwargs):
            call_log.append(("static", apk, kwargs))
            return {"package": "com.example.fixture", "counts": {"high": 1}}

        def fake_dyn(apks, **kwargs):
            call_log.append(("dynamic", apks, kwargs))

        def fake_rep(apks, **kwargs):
            call_log.append(("report", apks, kwargs))
            return 0

        with mock.patch("lib.inventory.inventory", side_effect=fake_inv), \
             mock.patch("lib.static.analyse_apk", side_effect=fake_static), \
             mock.patch("lib.sca.run") as m_sca, \
             mock.patch("lib.mobsf.run") as m_mob, \
             mock.patch("lib.dynamic.run", side_effect=fake_dyn), \
             mock.patch("lib.report.run", side_effect=fake_rep):

            rc = A.main([
                "all",
                "--apk", str(self.fixture_apk),
                "--skip", "sca",
                "--skip", "mobsf",
                "--with-dynamic",
                "--duration", "42",
                "--spoof",
                "--hide-root",
                "--unpin",
                "--proxy",
            ])

            self.assertEqual(rc, 0)
            stages = [c[0] for c in call_log]
            self.assertEqual(stages, ["inventory", "static", "dynamic", "report"])
            self.assertFalse(m_sca.called)
            self.assertFalse(m_mob.called)

            # Assert cfg was propagated to every stage
            self.assertIsNotNone(call_log[0][2].get("cfg"))
            self.assertIsNotNone(call_log[1][2].get("cfg"))
            self.assertIsNotNone(call_log[3][2].get("cfg"))

            dyn_call = call_log[2]
            self.assertEqual(dyn_call[0], "dynamic")
            dyn_kwargs = dyn_call[2]
            self.assertIsNotNone(dyn_kwargs.get("cfg"))
            self.assertEqual(dyn_kwargs.get("duration"), 42)
            self.assertTrue(dyn_kwargs.get("via_proxy"))
            opts = dyn_kwargs.get("opts") or {}
            self.assertTrue(opts.get("spoof"))
            self.assertTrue(opts.get("hideRoot"))
            self.assertTrue(opts.get("unpin"))

            self.assertEqual(call_log[-1][0], "report")

    def test_report_fail_on_exit_code_propagation(self):
        with mock.patch("lib.inventory.inventory", return_value={"package": "com.test", "sha256": "123"}), \
             mock.patch("lib.static.analyse_apk", return_value={"package": "com.test", "counts": {}}), \
             mock.patch("lib.report.run", return_value=3) as m_rep:

            rc = A.main([
                "all",
                "--apk", str(self.fixture_apk),
                "--skip", "sca",
                "--skip", "mobsf",
                "--fail-on", "high",
            ])

            self.assertEqual(rc, 3)
            self.assertEqual(m_rep.call_args[1].get("fail_on"), "high")

    def test_skip_report(self):
        with mock.patch("lib.inventory.inventory", return_value={"package": "com.test", "sha256": "123"}), \
             mock.patch("lib.static.analyse_apk", return_value={"package": "com.test", "counts": {}}), \
             mock.patch("lib.report.run") as m_rep:

            rc = A.main([
                "all",
                "--apk", str(self.fixture_apk),
                "--skip", "sca",
                "--skip", "mobsf",
                "--skip", "report",
            ])

            self.assertEqual(rc, 0)
            self.assertFalse(m_rep.called)

    def test_strict_exit_code_on_stage_failure(self):
        with mock.patch("lib.inventory.inventory", return_value={"package": "com.test", "sha256": "123"}), \
             mock.patch("lib.static.analyse_apk", side_effect=C.StageUnavailable("static stage failure")), \
             mock.patch("lib.report.run") as m_rep:

            rc = A.main([
                "all",
                "--apk", str(self.fixture_apk),
                "--strict",
                "--skip", "sca",
                "--skip", "mobsf",
            ])

            self.assertEqual(rc, 2)
            self.assertFalse(m_rep.called)


class TestCoverageGating(unittest.TestCase):
    """--fail-on-coverage and exit code 4 tests."""

    def test_fail_on_coverage_triggers_exit_4(self):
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
            C.record_stage_status(app_dir, "inventory", "not_run", "tool missing")
            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})

            with mock.patch("lib.report.render_app") as mock_render:
                mock_render.return_value = R.RenderResult(reports / "com.example.app-report.md", [])
                code = R.run([apk], fail_on_coverage=True, cfg=cfg)
                self.assertEqual(code, 4)

    def test_fail_on_coverage_passes_when_all_stages_complete(self):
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
            C.write_json(app_dir / "sca.json", {"package": "com.example.app", "findings": []})
            C.write_json(app_dir / "mobsf.json", {"package": "com.example.app", "findings": []})
            (app_dir / "dynamic" / "zap").mkdir(parents=True)
            C.write_json(app_dir / "dynamic" / "findings.json", {"package": "com.example.app", "findings": []})
            C.write_json(app_dir / "dynamic" / "zap" / "zap_passive.json", {"alerts": []})

            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            with mock.patch("lib.report.render_app") as mock_render:
                mock_render.return_value = R.RenderResult(reports / "com.example.app-report.md", [])
                code = R.run([apk], fail_on_coverage=True, cfg=cfg)
                self.assertEqual(code, 0)

    def test_fail_on_coverage_with_fail_on_precedence(self):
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
            # Static stage not run -> coverage incomplete
            cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)}})
            code = R.run([apk], fail_on="critical", fail_on_coverage=True, cfg=cfg)
            # Coverage gate returns exit 4 before fail_on evaluation
            self.assertEqual(code, 4)


class TestReportStageOutcomeRecording(unittest.TestCase):
    """The report stage marker records each target's real render outcome.

    ``report.run()`` returns its exit code carrying one outcome per target, so
    the stage wrapper can mark a target whose report was refused as ``error``
    — with a capped, redacted reason and no artefact claims — instead of
    counting every existing work directory as a successful render.
    """

    def setUp(self):
        self._orig_config = copy.deepcopy(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        self.work = root / "work"
        self.reports = root / "reports"
        self.work.mkdir()
        self.reports.mkdir()

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._orig_config)
        self.td.cleanup()

    def _seed_app(self, slug: str, findings: list[dict]) -> tuple[Path, Path]:
        app = self.work / slug
        app.mkdir(parents=True)
        apk = Path(self.td.name) / f"{slug}.apk"
        apk.write_bytes(b"PK\x03\x04")
        (app / "apk.path").write_text(str(apk), encoding="utf-8")
        C.write_json(app / "inventory.json", {"package": slug, "sha256": "abcd"})
        if findings:
            C.write_json(app / "static.json", {"package": slug, "findings": findings})
        return apk, app

    @staticmethod
    def _high_finding() -> list[dict]:
        return [{
            "rule_id": "NET-CLEARTEXT", "title": "Cleartext HTTP",
            "severity": "high", "masvs": "MASVS-NETWORK-1",
            "confidence": "likely", "evidence": "http://api.example.test",
            "location": "com/example/A.java:1", "source": "static",
        }]

    def _cfg(self) -> C.Config:
        return C.Config({"paths": {"work": str(self.work), "reports": str(self.reports)}})

    def _stage_args(self, *extra: str):
        return A.build_parser().parse_args(["report", *extra])

    def _marker(self, app: Path) -> dict:
        return C.read_json(app / "report.status.json") or {}

    def _validate_only(self, broken_pkg: str, problem: str):
        def _validate(doc):
            pkg = (((doc.get("runs") or [{}])[0].get("properties") or {}).get("package"))
            return [problem] if pkg == broken_pkg else []
        return _validate

    def _run_stage(self, apks, args, cfg, validate=None, run_rc=None):
        """Run the report stage wrapper under an isolated config/baseline.

        ``validate`` replaces the SARIF schema validator (``None`` leaves the
        real one); ``run_rc`` replaces ``report.run`` with a bare exit code
        (a stand-in for an embedding that returns no per-target detail).
        """
        patches = [
            mock.patch.object(C, "baseline_path",
                              return_value=Path(self.td.name) / "baseline.json"),
            mock.patch.object(C, "load_config", return_value=cfg),
        ]
        if validate is not None:
            patches.append(mock.patch("lib.report_render._validate_sarif", side_effect=validate))
        if run_rc is not None:
            patches.append(mock.patch.object(R, "run", return_value=run_rc))
        with contextlib.ExitStack() as stack:
            for patch_obj in patches:
                stack.enter_context(patch_obj)
            return A._run_report_stage(R, apks, args, cfg=cfg, strict=False)

    def test_refused_target_records_error_and_sibling_records_ok(self):
        bad_apk, bad_app = self._seed_app("com.example.bad", self._high_finding())
        good_apk, good_app = self._seed_app("good.example", self._high_finding())
        cfg = self._cfg()
        args = self._stage_args("--apk", str(bad_apk), "--format", "sarif")
        rc = self._run_stage([bad_apk, good_apk], args, cfg, validate=self._validate_only(
            "com.example.bad", "runs.0.properties.package: simulated invalid URI"))
        self.assertEqual(rc, 1)

        good_marker = self._marker(good_app)
        self.assertEqual(good_marker.get("status"), "ok")
        self.assertIsNone(good_marker.get("reason"))
        # Only artefacts the render actually produced are claimed, and their
        # hashes are recorded.
        self.assertEqual(sorted(good_marker.get("artefacts") or []),
                         ["coverage.json", "findings.all.json"])
        hashes = good_marker.get("artefact_hashes") or {}
        self.assertIn("findings.all.json", hashes)
        self.assertIn("coverage.json", hashes)
        self.assertTrue((self.reports / "good.example-report.sarif").is_file(),
                        "the healthy sibling must still render (partial render)")

        bad_marker = self._marker(bad_app)
        self.assertEqual(bad_marker.get("status"), "error")
        self.assertIn("schema validation", str(bad_marker.get("reason") or ""))
        self.assertEqual(bad_marker.get("artefacts") or [], [])
        self.assertFalse((self.reports / "com.example.bad-report.sarif").exists(),
                         "nothing is written for a refused render")

    def test_refused_reason_is_redacted_and_capped(self):
        apk, app = self._seed_app("com.example.cap", self._high_finding())
        cfg = self._cfg()
        args = self._stage_args("--apk", str(apk), "--format", "sarif")
        problem = ("runs.0.properties.package: simulated invalid URI "
                   "ghp_123456789012345678901234567890123456 " + "x" * 400)
        rc = self._run_stage([apk], args, cfg, validate=self._validate_only(
            "com.example.cap", problem))
        self.assertEqual(rc, 1)
        reason = str(self._marker(app).get("reason") or "")
        self.assertLessEqual(len(reason), 240)
        self.assertNotIn("ghp_123456789012345678901234567890123456", reason)
        self.assertIn("[REDACTED]", reason)

    def test_all_refused_targets_record_error_and_none_records_ok(self):
        apk1, app1 = self._seed_app("com.example.one", self._high_finding())
        apk2, app2 = self._seed_app("com.example.two", self._high_finding())
        cfg = self._cfg()
        args = self._stage_args("--apk", str(apk1), "--format", "sarif")
        rc = self._run_stage([apk1, apk2], args, cfg, validate=lambda doc: [
            "runs.0.properties.package: simulated invalid URI"])
        self.assertEqual(rc, 1)
        for app in (app1, app2):
            self.assertEqual(self._marker(app).get("status"), "error")
        ok_markers = [p for p in sorted(self.work.glob("*/report.status.json"))
                      if (C.read_json(p) or {}).get("status") == "ok"]
        self.assertEqual(ok_markers, [])

    def test_severity_gate_exit_is_not_recorded_as_render_failure(self):
        apk, app = self._seed_app("com.example.gate", self._high_finding())
        cfg = self._cfg()
        args = self._stage_args("--apk", str(apk), "--fail-on", "high")
        rc = self._run_stage([apk], args, cfg)
        self.assertEqual(rc, 3)
        marker = self._marker(app)
        self.assertEqual(marker.get("status"), "ok")
        self.assertIsNone(marker.get("reason"))

    def test_coverage_gate_exit_is_not_recorded_as_render_failure(self):
        apk, app = self._seed_app("com.example.cov", [])
        cfg = self._cfg()
        args = self._stage_args("--apk", str(apk), "--fail-on-coverage")
        rc = self._run_stage([apk], args, cfg)
        self.assertEqual(rc, 4)
        marker = self._marker(app)
        self.assertEqual(marker.get("status"), "ok")
        self.assertIsNone(marker.get("reason"))

    def test_refused_target_stays_error_under_gate_exit(self):
        # A gate exit (3/4) never relabels a refused render as ok: the gate
        # outcome and the per-target render outcome are recorded independently.

        bad_apk, bad_app = self._seed_app("com.example.bad", self._high_finding())
        good_apk, good_app = self._seed_app("good.example", self._high_finding())
        cfg = self._cfg()
        args = self._stage_args("--apk", str(bad_apk), "--format", "sarif",
                                "--fail-on", "high")
        rc = self._run_stage([bad_apk, good_apk], args, cfg, validate=self._validate_only(
            "com.example.bad", "runs.0.properties.package: simulated invalid URI"))
        self.assertEqual(rc, 3)
        self.assertEqual(self._marker(bad_app).get("status"), "error")
        self.assertEqual(self._marker(good_app).get("status"), "ok")

    def test_bare_failure_exit_records_no_ok_marker(self):
        # A replacement run() returning a bare exit code carries no per-target
        # detail: a failing code vouches for no target, so no ok is recorded.
        apk, app = self._seed_app("com.example.stub", self._high_finding())
        cfg = self._cfg()
        args = self._stage_args("--apk", str(apk))
        rc = self._run_stage([apk], args, cfg, run_rc=1)
        self.assertEqual(rc, 1)
        self.assertFalse((app / "report.status.json").exists())

    def test_bare_success_exit_still_records_ok_for_existing_targets(self):
        apk, app = self._seed_app("com.example.stub", self._high_finding())
        cfg = self._cfg()
        args = self._stage_args("--apk", str(apk))
        rc = self._run_stage([apk], args, cfg, run_rc=0)
        self.assertEqual(rc, 0)
        self.assertEqual(self._marker(app).get("status"), "ok")


class TestParallelJobs(unittest.TestCase):
    """Parallel APK execution via --jobs flag."""

    def test_all_pipeline_parallel_jobs_dispatches_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk_dir = p / "apks"
            apk_dir.mkdir()
            apk1 = apk_dir / "app1.apk"
            apk2 = apk_dir / "app2.apk"
            apk1.write_bytes(b"PK")
            apk2.write_bytes(b"PK")

            cfg_file = p / "config.json"
            cfg_file.write_text(json.dumps({"paths": {"apks": str(apk_dir), "work": str(p / "work"), "reports": str(p / "reports")}}))

            with mock.patch("lib.inventory.inventory") as mock_inv, \
                 mock.patch("lib.static.analyse_apk", return_value={"package": "pkg", "counts": {}}) as mock_static, \
                 mock.patch("lib.sca.run") as mock_sca, \
                 mock.patch("lib.mobsf.run") as mock_mobsf, \
                 mock.patch("lib.report.run", return_value=0) as mock_report:
                rc = A.main(["all", "--config", str(cfg_file), "--jobs", "2", "--skip", "dynamic"])
                self.assertEqual(rc, 0)
                self.assertEqual(mock_inv.call_count, 2)
                self.assertEqual(mock_static.call_count, 2)
                self.assertEqual(mock_sca.call_count, 2)
                self.assertEqual(mock_mobsf.call_count, 2)
                mock_report.assert_called_once()

    def test_parallel_jobs_serialises_shared_services(self):
        import threading
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk_dir = p / "apks"
            apk_dir.mkdir()
            apk1 = apk_dir / "app1.apk"
            apk2 = apk_dir / "app2.apk"
            apk1.write_bytes(b"PK")
            apk2.write_bytes(b"PK")

            cfg_file = p / "config.json"
            cfg_file.write_text(json.dumps({"paths": {"apks": str(apk_dir), "work": str(p / "work"), "reports": str(p / "reports")}}))

            active_services = 0
            max_active = 0
            lock = threading.Lock()

            def _mobsf_action(*args, **kwargs):
                nonlocal active_services, max_active
                with lock:
                    active_services += 1
                    if active_services > max_active:
                        max_active = active_services
                time.sleep(0.02)
                with lock:
                    active_services -= 1

            def _dynamic_action(*args, **kwargs):
                nonlocal active_services, max_active
                with lock:
                    active_services += 1
                    if active_services > max_active:
                        max_active = active_services
                time.sleep(0.02)
                with lock:
                    active_services -= 1

            with mock.patch("lib.inventory.inventory"), \
                 mock.patch("lib.static.analyse_apk", return_value={"package": "pkg", "counts": {}}), \
                 mock.patch("lib.sca.run"), \
                 mock.patch("lib.mobsf.run", side_effect=_mobsf_action), \
                 mock.patch("lib.dynamic.run", side_effect=_dynamic_action), \
                 mock.patch("lib.report.run", return_value=0):
                rc = A.main(["all", "--config", str(cfg_file), "--jobs", "2", "--with-dynamic"])
                self.assertEqual(rc, 0)
                self.assertEqual(max_active, 1, "MobSF and dynamic must be mutually serialised")

    def test_parallel_jobs_strict_error_propagation(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk_dir = p / "apks"
            apk_dir.mkdir()
            apk1 = apk_dir / "app1.apk"
            apk2 = apk_dir / "app2.apk"
            apk1.write_bytes(b"PK")
            apk2.write_bytes(b"PK")

            cfg_file = p / "config.json"
            cfg_file.write_text(json.dumps({"paths": {"apks": str(apk_dir), "work": str(p / "work"), "reports": str(p / "reports")}}))

            with mock.patch("lib.inventory.inventory", side_effect=C.StageUnavailable("tool missing")):
                rc = A.main(["all", "--config", str(cfg_file), "--jobs", "2", "--strict"])
                self.assertEqual(rc, 2)

    def test_parallel_jobs_runs_stages_concurrently(self):
        import threading
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk_dir = p / "apks"
            apk_dir.mkdir()
            apk1 = apk_dir / "app1.apk"
            apk2 = apk_dir / "app2.apk"
            apk1.write_bytes(b"PK")
            apk2.write_bytes(b"PK")

            cfg_file = p / "config.json"
            cfg_file.write_text(json.dumps({"paths": {"apks": str(apk_dir), "work": str(p / "work"), "reports": str(p / "reports")}}))

            concurrent_workers = 0
            max_concurrent = 0
            lock = threading.Lock()
            barrier = threading.Barrier(2)

            def _static_action(*args, **kwargs):
                nonlocal concurrent_workers, max_concurrent
                with lock:
                    concurrent_workers += 1
                    if concurrent_workers > max_concurrent:
                        max_concurrent = concurrent_workers
                try:
                    barrier.wait(timeout=2.0)
                except threading.BrokenBarrierError:
                    pass
                with lock:
                    concurrent_workers -= 1
                return {"package": "pkg", "counts": {}}

            with mock.patch("lib.inventory.inventory"), \
                 mock.patch("lib.static.analyse_apk", side_effect=_static_action), \
                 mock.patch("lib.sca.run"), \
                 mock.patch("lib.mobsf.run"), \
                 mock.patch("lib.report.run", return_value=0):
                rc = A.main(["all", "--config", str(cfg_file), "--jobs", "2", "--skip", "dynamic"])
                self.assertEqual(rc, 0)
                self.assertEqual(max_concurrent, 2, "Unsynchronized stages must run in parallel")


class TestTempDirCleanup(unittest.TestCase):
    """Temporary scratch and fallback directories are cleaned reliably."""

    def setUp(self):
        self.old_fallback = dict(C._FALLBACK_DIRS)
        self.old_temps = set(C._TEMP_DIRS)
        C._FALLBACK_DIRS.clear()
        C._TEMP_DIRS.clear()

    def tearDown(self):
        C.cleanup_temp_dirs(include_empty_fallbacks=True)
        C._FALLBACK_DIRS.clear()
        C._FALLBACK_DIRS.update(self.old_fallback)
        C._TEMP_DIRS.clear()
        C._TEMP_DIRS.update(self.old_temps)

    def test_temp_dir_context_cleans_on_success_and_exception(self):
        with C.temp_dir() as td:
            self.assertTrue(td.is_dir())
            self.assertEqual(td.stat().st_mode & 0o777, 0o700)
            (td / "scratch.txt").write_text("x", encoding="utf-8")
            self.assertIn(td, C._TEMP_DIRS)
        self.assertFalse(td.exists())
        self.assertNotIn(td, C._TEMP_DIRS)

        captured_path = None
        with self.assertRaises(RuntimeError):
            with C.temp_dir() as td2:
                captured_path = td2
                (td2 / "scratch.txt").write_text("y", encoding="utf-8")
                raise RuntimeError("boom")
        self.assertIsNotNone(captured_path)
        self.assertFalse(captured_path.exists())

    def test_cleanup_removes_empty_fallback_but_preserves_populated_fallback(self):
        with tempfile.TemporaryDirectory() as root:
            empty_fb = Path(root) / "secaudit-work-empty"
            empty_fb.mkdir()
            populated_fb = Path(root) / "secaudit-reports-full"
            populated_fb.mkdir()
            report_file = populated_fb / "app-report.md"
            report_file.write_text("# Report", encoding="utf-8")

            C._FALLBACK_DIRS["work"] = empty_fb
            C._FALLBACK_DIRS["reports"] = populated_fb

            removed = C.cleanup_temp_dirs(include_empty_fallbacks=True)
            self.assertEqual(removed, 1)
            self.assertFalse(empty_fb.exists())
            self.assertTrue(report_file.exists())

    def test_cleanup_skips_symlinks_and_respects_empty_flag(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / "external"
            target.mkdir()
            (target / "keep.txt").write_text("keep", encoding="utf-8")
            link = Path(root) / "secaudit-tmp-link"
            link.symlink_to(target)
            C._TEMP_DIRS.add(link)

            empty_fb = Path(root) / "secaudit-work-empty"
            empty_fb.mkdir()
            C._FALLBACK_DIRS["work"] = empty_fb

            removed = C.cleanup_temp_dirs(include_empty_fallbacks=False)
            self.assertEqual(removed, 0)
            self.assertTrue(target.exists() and (target / "keep.txt").exists())
            self.assertTrue(empty_fb.exists())

            removed2 = C.cleanup_temp_dirs(include_empty_fallbacks=True)
            self.assertEqual(removed2, 1)
            self.assertFalse(empty_fb.exists())

    def test_is_writable_leaves_no_probe_files(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / "work"
            self.assertTrue(C._is_writable(target))
            self.assertEqual(list(target.iterdir()), [])

    def test_static_move_failure_cleans_old_apktool_only_on_decode_success(self):
        manifest_xml = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.pkg.moved">\n'
            '    <application android:label="MovedApp" />\n'
            '</manifest>'
        )
        for decode_succeeds in (True, False):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                work = root / "work"
                apk = root / "app_stem.apk"
                apk.write_bytes(b"PK")
                stem_apktool = work / "app_stem" / "apktool"

                def fake_decode(_apk, outdir):
                    outdir.mkdir(parents=True, exist_ok=True)
                    (outdir / "AndroidManifest.xml").write_text(manifest_xml, encoding="utf-8")
                    if outdir == stem_apktool:
                        return outdir
                    return outdir if decode_succeeds else None

                with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(root / "reports")}), \
                     mock.patch.object(S, "decode", side_effect=fake_decode), \
                     mock.patch.object(S, "decompile", return_value=None), \
                     mock.patch.object(INV, "inventory", return_value={"package": "com.pkg.moved", "cert": {"v2": True}, "badging": {}}), \
                     mock.patch.object(S.shutil, "move", side_effect=OSError("EXDEV")):
                    S.analyse_apk(apk, skip_decompile=True, cfg={"paths": {"work": str(work)}})

                if decode_succeeds:
                    self.assertFalse(stem_apktool.exists())
                else:
                    self.assertTrue(stem_apktool.exists())

    def test_atexit_cleanup_is_registered(self):
        src = (Path(C.__file__).parent / "paths.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        registered = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "atexit"
            and node.func.attr == "register"
            and node.args
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id == "cleanup_temp_dirs"
        ]
        self.assertEqual(len(registered), 1)


class TestTimeoutProgressHandling(unittest.TestCase):
    """Long-running subprocess calls report periodic progress and retain timeout output."""

    @staticmethod
    def _sleep_cmd(seconds: float) -> list[str]:
        return [sys.executable, "-c", f"import time; time.sleep({seconds})"]

    def test_progress_heartbeats_emitted_during_slow_command(self):
        msgs: list[str] = []

        with mock.patch.object(C, "info", side_effect=lambda msg="", **kw: msgs.append(msg)):
            res = C.run(self._sleep_cmd(0.2), timeout=120, progress_interval=0.01,
                        progress_label="jadx decompile")

        self.assertEqual(res.returncode, 0)
        self.assertGreaterEqual(len(msgs), 2)
        self.assertTrue(all("still running: jadx decompile" in m and "/120s elapsed" in m for m in msgs))

    def test_default_heartbeat_activated_for_long_timeout(self):
        waits: list[float] = []

        class FakeEvent:
            def wait(self, interval):
                waits.append(interval)
                return True

            def set(self):
                pass

        class FakeThread:
            def __init__(self, target=None, daemon=False):
                self._target = target

            def start(self):
                if self._target:
                    self._target()

            def join(self, timeout=None):
                pass

        fake_threading = type("FakeThreading", (), {"Event": FakeEvent, "Thread": FakeThread})()
        with mock.patch.object(C, "threading", fake_threading):
            C.run([sys.executable, "-c", "pass"], timeout=600)

        self.assertEqual(waits, [30.0])

    def test_progress_disabled_when_interval_zero_or_short_timeout(self):
        msgs: list[str] = []
        created: list = []

        class SpyThreading:
            Event = staticmethod(lambda: None)

            @staticmethod
            def Thread(*args, **kwargs):
                created.append((args, kwargs))
                raise AssertionError("Thread should not be created")

        with mock.patch.object(C, "info", side_effect=msgs.append), \
             mock.patch.object(C, "threading", SpyThreading()):
            C.run([sys.executable, "-c", "pass"], timeout=10, capture=False)
            C.run([sys.executable, "-c", "pass"], timeout=120, progress_interval=0, capture=False)
        self.assertEqual(created, [])
        self.assertEqual(msgs, [])

    def test_timeout_preserves_partial_stdout_and_stderr(self):
        script = (
            "import sys, time;"
            "print('decoded 12 classes');"
            "print('WARN: slow smali', file=sys.stderr);"
            "sys.stdout.flush(); sys.stderr.flush();"
            "time.sleep(30)"
        )
        warns: list[str] = []
        with mock.patch.object(C, "warn", side_effect=warns.append):
            res = C.run([sys.executable, "-c", script], timeout=0.3, check=False)

        self.assertEqual(res.returncode, 124)
        self.assertIn("decoded 12 classes", res.stdout)
        self.assertIn("WARN: slow smali", res.stderr)
        self.assertIn("timeout after 0.3s", res.stderr)
        self.assertEqual(len(warns), 1)
        self.assertIn("timeout (0.3s)", warns[0])

    @unittest.skipUnless(os.name == "posix", "process-group reaping is POSIX-specific")
    def test_timeout_reaps_grandchildren_not_just_the_direct_child(self):
        # The direct child spawns a grandchild in the same process group; a
        # plain kill would leave the grandchild alive to write its marker.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            marker = root / "grandchild-survived"
            grand = root / "grand.py"
            grand.write_text(
                "import sys, time\n"
                "time.sleep(1.2)\n"
                "open(sys.argv[1], 'w').write('alive')\n",
                encoding="utf-8",
            )
            parent = root / "parent.py"
            parent.write_text(
                "import subprocess, sys, time\n"
                "subprocess.Popen([sys.executable, sys.argv[1], sys.argv[2]])\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            res = C.run([sys.executable, str(parent), str(grand), str(marker)], timeout=0.5)
            self.assertEqual(res.returncode, 124)
            time.sleep(1.5)  # past the grandchild's write deadline
            self.assertFalse(marker.exists(),
                             "a timed-out command must not leave an orphaned grandchild")

    def test_timeout_with_check_true_reraises_and_stops_heartbeat(self):
        with self.assertRaises(subprocess.TimeoutExpired) as ctx:
            C.run(self._sleep_cmd(30), timeout=0.2, check=True, progress_interval=0.05)
        self.assertEqual(ctx.exception.timeout, 0.2)

    def test_capture_false_nonzero_and_heartbeat_do_not_crash(self):
        with mock.patch.object(C, "err") as m_err:
            with self.assertRaises(SystemExit) as cm:
                C.run([sys.executable, "-c", "import sys; sys.exit(1)",
                       "--nvdApiKey", "super-secret-nvd-key"],
                      capture=False, check=True, progress_interval=0.05)
        self.assertEqual(cm.exception.code, 2)
        err_msg = m_err.call_args[0][0]
        self.assertNotIn("super-secret-nvd-key", err_msg)
        self.assertIn("--nvdApiKey [REDACTED]", err_msg)

    def test_cli_flag_and_stderr_secrets_redacted_on_failure_and_timeout(self):
        leaky = (
            "import sys, time;"
            "print('api_key=leaky_stdout_secret');"
            "print('token=leaky_stderr_secret', file=sys.stderr);"
            "sys.stdout.flush(); sys.stderr.flush();"
            "time.sleep(30)"
        )
        warns: list[str] = []
        with mock.patch.object(C, "warn", side_effect=warns.append):
            res = C.run([sys.executable, "-c", leaky, "--nvdApiKey", "nvd-secret-1234"],
                        timeout=0.3, check=False)
        self.assertNotIn("nvd-secret-1234", warns[0])
        self.assertIn("--nvdApiKey [REDACTED]", warns[0])
        self.assertNotIn("leaky_stdout_secret", res.stdout)
        self.assertNotIn("leaky_stderr_secret", res.stderr)

        failing = "import sys; sys.stderr.write('password=stderr_pw\\n'); sys.exit(1)"
        with mock.patch.object(C, "err") as m_err:
            with self.assertRaises(SystemExit):
                C.run([sys.executable, "-c", failing, "--nvdApiKey=inline-secret"], check=True)
        err_msg = m_err.call_args[0][0]
        self.assertNotIn("inline-secret", err_msg)
        self.assertNotIn("stderr_pw", err_msg)

    def test_static_and_sca_pass_progress_labels(self):
        from lib import sca as SCA

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk = root / "app.apk"
            apk.write_bytes(b"PK")
            tool_bin = root / "tool"
            tool_bin.write_text("#!/bin/sh\n", encoding="utf-8")

            seen_labels: list[str | None] = []

            def fake_run(cmd, **kwargs):
                seen_labels.append(kwargs.get("progress_label"))
                return CompletedProcess(cmd, 0, "", "")

            with mock.patch.object(C, "tool", return_value=str(tool_bin)), \
                 mock.patch.object(C, "java_bin", return_value="java"), \
                 mock.patch.object(C, "run", side_effect=fake_run):
                S.decode(apk, root / "ap")
                S.decompile(apk, root / "jd")
                SCA._run_dc([apk], root / "dc", "proj")

        self.assertEqual(seen_labels, ["apktool decode", "jadx decompile", "dependency-check"])


class TestStageDeadlineContract(unittest.TestCase):
    """A stage hands one wall-clock deadline to every child it launches."""

    @staticmethod
    def _sleep_cmd(seconds: float) -> list[str]:
        return [sys.executable, "-c", f"import time; time.sleep({seconds})"]

    def test_deadline_caps_a_longer_explicit_timeout(self):
        # A child that would outlive the stage's remaining budget is reaped at
        # the deadline even when the caller's own timeout is much larger.
        deadline = time.monotonic() + 0.3
        p = C.run(self._sleep_cmd(30), timeout=60, deadline=deadline, check=False)
        self.assertEqual(p.returncode, 124)
        self.assertIn("timeout after 0.3s", p.stderr)

    def test_deadline_is_narrower_or_wider_than_timeout_whichever_binds(self):
        # deadline already far out -> the explicit timeout still binds.
        deadline = time.monotonic() + 60
        p = C.run(self._sleep_cmd(5), timeout=1, deadline=deadline, check=False)
        self.assertEqual(p.returncode, 124)
        self.assertIn("timeout after 1s", p.stderr)
        # timeout generous -> the deadline binds.
        deadline = time.monotonic() + 0.3
        p = C.run(self._sleep_cmd(30), timeout=600, deadline=deadline, check=False)
        self.assertEqual(p.returncode, 124)
        self.assertIn("timeout after 0.3s", p.stderr)

    def test_exhausted_deadline_still_launches_and_reaps(self):
        # An already-expired budget degrades to the floor rather than refusing
        # to launch: the caller keeps the ordinary 124/TimeoutExpired
        # contract, and the process group is still reaped.
        deadline = time.monotonic() - 5
        p = C.run(self._sleep_cmd(30), deadline=deadline, check=False)
        self.assertEqual(p.returncode, 124)
        with self.assertRaises(subprocess.TimeoutExpired):
            C.run(self._sleep_cmd(30), deadline=deadline, check=True)

    def test_no_deadline_leaves_timeout_semantics_untouched(self):
        # A caller that never passes a deadline keeps the exact contract it
        # always had: an int timeout logs as an int, a short command succeeds,
        # and check=True still raises TimeoutExpired.
        p = C.run([sys.executable, "-c", "print('ok')"])
        self.assertEqual((p.returncode, p.stdout.strip()), (0, "ok"))

        p = C.run(self._sleep_cmd(5), timeout=1, check=False)
        self.assertEqual(p.returncode, 124)
        self.assertIn("timeout after 1s", p.stderr)  # int form, not "1.0s"

        with self.assertRaises(subprocess.TimeoutExpired):
            C.run(self._sleep_cmd(5), timeout=1, check=True)

    @unittest.skipUnless(os.name == "posix", "process-group reaping is POSIX-specific")
    def test_deadline_expiry_reaps_grandchildren_not_just_the_direct_child(self):
        # The deadline reap goes through the same process-group kill as the
        # ordinary timeout: a grandchild in the child's group dies with it.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            marker = root / "grandchild-survived"
            grand = root / "grand.py"
            grand.write_text(
                "import sys, time\n"
                "time.sleep(1.2)\n"
                "open(sys.argv[1], 'w').write('alive')\n",
                encoding="utf-8",
            )
            parent = root / "parent.py"
            parent.write_text(
                "import subprocess, sys, time\n"
                "subprocess.Popen([sys.executable, sys.argv[1], sys.argv[2]])\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            deadline = time.monotonic() + 0.5
            res = C.run([sys.executable, str(parent), str(grand), str(marker)],
                        deadline=deadline)
            self.assertEqual(res.returncode, 124)
            time.sleep(1.5)  # past the grandchild's write deadline
            self.assertFalse(marker.exists(),
                             "a deadline-reaped command must not leave an orphaned grandchild")


if __name__ == "__main__":
    unittest.main()
