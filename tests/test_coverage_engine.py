"""Tests for the control-level coverage engine, coverage.json, §1.2, and --coverage-gate."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "audit"))

import audit as CLI
from lib import common as C
from lib import coverage as COV
from lib import coverage_engine as CE
from lib import masvs_taxonomy as MT
from lib import pipeline as PL
from lib import report as R
from lib import rules_code as RC


class TestCoverageZapSupersessionAgreement(unittest.TestCase):
    """The stage table must agree with the report loader on ZAP capture currency.

    The loader quarantines a run-superseded capture (a newer failing status
    marker, or a newer different-run dynamic findings document);
    ``coverage.stage_status()`` must downgrade the ``zap`` stage the same way
    so the §1.1 stage table never credits evidence the report dropped.
    """

    def _zap_workdir(self, root: Path, *, zap_doc: dict, dyn_doc: dict | None = None,
                     zap_status: dict | None = None, dyn_status: dict | None = None) -> Path:
        wd = root / "work" / "com.example.demo"
        (wd / "dynamic" / "zap").mkdir(parents=True)
        apk = root / "demo.apk"
        apk.write_bytes(b"PK")
        (wd / "apk.path").write_text(str(apk))
        C.write_json(wd / "inventory.json", {
            "package": "com.example.demo",
            "sha256": "a" * 64,
            "assessment": {"target": {"package": "com.example.demo", "sha256": "a" * 64}},
        })
        C.write_json(wd / "dynamic" / "zap" / "zap_passive.json", zap_doc)
        if dyn_doc is not None:
            C.write_json(wd / "dynamic" / "findings.json", dyn_doc)
        if zap_status is not None:
            C.write_json(wd / "zap.status.json", zap_status)
        if dyn_status is not None:
            C.write_json(wd / "dynamic.status.json", dyn_status)
        return wd

    def _zap_doc(self, *, run_id: str, ended_at: str) -> dict:
        return {
            "schema_version": "1.0",
            "scanners": {},
            "sites": ["http://example.com"],
            "alerts": [{
                "id": "1",
                "alert": "X-Content-Type-Options Header Missing",
                "risk": "Low",
                "confidence": "Medium",
                "url": "http://example.com/",
            }],
            "generated_at": ended_at,
            "capture": {
                "capture_schema_version": 1,
                "capture_id": "cap-1",
                "target": {"package": "com.example.demo", "sha256": "a" * 64},
                "started_at": ended_at,
                "ended_at": ended_at,
                "run": {"run_id": run_id, "started_at": ended_at},
                "isolation": {"mode": "clean_session"},
            },
        }

    def test_superseded_capture_downgrades_zap_stage_like_the_loader(self):
        import os

        # A newer different-run dynamic findings document supersedes the
        # capture: the loader quarantines it, so the stage table must too.
        with tempfile.TemporaryDirectory() as td:
            wd = self._zap_workdir(
                Path(td),
                zap_doc=self._zap_doc(run_id="run-1", ended_at="2026-01-01T10:00:00+0000"),
                dyn_doc={
                    "package": "com.example.demo",
                    "findings": [],
                    "assessment": {
                        "target": {"package": "com.example.demo", "sha256": "a" * 64},
                        "run": {"run_id": "run-2", "started_at": "2026-01-01T11:00:00+0000"},
                    },
                },
            )
            os.utime(wd / "dynamic" / "zap" / "zap_passive.json", (1000, 1000))
            os.utime(wd / "dynamic" / "findings.json", (2000, 2000))
            status = COV.stage_status(wd)
            self.assertFalse(status["zap"]["ran"])
            self.assertEqual(status["zap"]["status"], "error")
            self.assertIn("superseded", str(status["zap"]["reason"]))
            self.assertEqual(status["zap"]["findings"], 0)

    def test_completed_same_run_export_is_not_downgraded_by_dynamic_failure(self):
        import os

        # A completed-export ZAP marker protects the same-invocation capture
        # from the dynamic phase's later failure, exactly like the loader.
        with tempfile.TemporaryDirectory() as td:
            wd = self._zap_workdir(
                Path(td),
                zap_doc=self._zap_doc(run_id="run-1", ended_at="2026-01-01T10:00:00+0000"),
                zap_status={"status": "ok", "recorded_at": "2026-01-01T10:00:00+0000"},
                dyn_status={
                    "status": "error",
                    "reason": "dynamic results were only partially persisted",
                    "recorded_at": "2026-01-01T10:00:01+0000",
                },
            )
            os.utime(wd / "dynamic" / "zap" / "zap_passive.json", (1000, 1000))
            os.utime(wd / "dynamic.status.json", (2000, 2000))
            status = COV.stage_status(wd)
            self.assertTrue(status["zap"]["ran"])
            self.assertEqual(status["zap"]["status"], "ok")

    def test_foreign_target_dynamic_document_does_not_supersede_capture(self):
        import os

        # The loader keeps a valid current-target capture when the newer
        # dynamic document belongs to a different target; so must the stage
        # table.
        with tempfile.TemporaryDirectory() as td:
            wd = self._zap_workdir(
                Path(td),
                zap_doc=self._zap_doc(run_id="run-1", ended_at="2026-01-01T10:00:00+0000"),
                dyn_doc={
                    "package": "com.example.demo",
                    "findings": [],
                    "assessment": {
                        "target": {"package": "com.example.demo", "sha256": "b" * 64},
                        "run": {"run_id": "run-foreign", "started_at": "2026-01-01T12:00:00+0000"},
                    },
                },
            )
            os.utime(wd / "dynamic" / "zap" / "zap_passive.json", (1000, 1000))
            os.utime(wd / "dynamic" / "findings.json", (2000, 2000))
            status = COV.stage_status(wd)
            self.assertTrue(status["zap"]["ran"])
            self.assertEqual(status["zap"]["status"], "ok")
            self.assertEqual(status["zap"]["findings"], 1)


class TestCoverageFindingBucketing(unittest.TestCase):
    """§1.2 control bucketing matches scoring: multi-control and positive ids."""

    def test_multi_control_finding_counts_under_every_control(self):
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td) / "work" / "com.example.app"
            wd.mkdir(parents=True)
            findings = [
                {"rule_id": "R1", "severity": "high", "confidence": "confirmed",
                 "masvs": "MASVS-CRYPTO-1",
                 "masvs_controls": ["MASVS-CRYPTO-1", "MASVS-CRYPTO-2"]},
            ]
            doc = CE.evaluate_coverage(wd, findings, package="com.example.app")
            by = {c["id"]: c for c in doc["controls"]}
            self.assertEqual(by["MASVS-CRYPTO-1"]["findings"], 1)
            self.assertEqual(by["MASVS-CRYPTO-2"]["findings"], 1,
                             "a multi-control finding must count under every control it covers")
            self.assertEqual(by["MASVS-CRYPTO-1"]["leads"], 0)

    def test_positive_ids_membership_counts_as_positive_without_the_flag(self):
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td) / "work" / "com.example.app"
            wd.mkdir(parents=True)
            findings = [
                # POSITIVE_IDS member whose positive flag was not persisted
                # (operator-supplied snapshot): scoring treats it as a
                # positive control, so the coverage tables must too.
                {"rule_id": "STORE-ENCRYPTED-DATASTORE", "severity": "info",
                 "confidence": "confirmed", "masvs": "MASVS-STORAGE-1"},
            ]
            doc = CE.evaluate_coverage(wd, findings, package="com.example.app")
            by = {c["id"]: c for c in doc["controls"]}
            self.assertEqual(by["MASVS-STORAGE-1"]["positive"], 1)
            self.assertEqual(by["MASVS-STORAGE-1"]["findings"], 0,
                             "a positive control must not count as an active defect")


class TestCoverageDynamicCoverageFallback(unittest.TestCase):
    """The dynamic-coverage re-derivation runs only for caller-supplied tables."""

    def _workdir_with_plain_dynamic(self, td: Path) -> Path:
        wd = Path(td) / "work" / "com.example.app"
        (wd / "dynamic").mkdir(parents=True)
        # A healthy dynamic artefact whose document carries no coverage
        # details: COV.stage_status runs it and derives no dynamic_coverage.
        C.write_json(wd / "dynamic" / "findings.json",
                     {"package": "com.example.app", "findings": []})
        return wd

    def test_internally_computed_table_never_rederives_dynamic_coverage(self):
        with tempfile.TemporaryDirectory() as td:
            wd = self._workdir_with_plain_dynamic(Path(td))
            with mock.patch.object(COV, "stage_status", wraps=COV.stage_status) as spy:
                CE.evaluate_coverage(wd, [], package="com.example.app")
            self.assertEqual(
                spy.call_count, 1,
                "the table COV.stage_status produced must not be re-derived "
                "for the same inputs",
            )

    def test_caller_supplied_table_keeps_the_rederivation(self):
        with tempfile.TemporaryDirectory() as td:
            wd = self._workdir_with_plain_dynamic(Path(td))
            supplied = {
                "dynamic": {"stage": "dynamic", "ran": True, "status": "ok",
                            "findings": 0, "health": {"status": "ok"}},
            }
            with mock.patch.object(COV, "stage_status", wraps=COV.stage_status) as spy:
                CE.evaluate_coverage(wd, [], package="com.example.app",
                                     stage_status=supplied)
            self.assertEqual(
                spy.call_count, 1,
                "a caller-supplied table may predate the coverage extraction "
                "and still gets one re-derivation call",
            )


class TestCoverageRollup(unittest.TestCase):
    """Pessimistic status vocabulary and roll-up ordering."""

    def test_rollup_pessimistic_order(self):
        # ``not_automated`` sits between not_run and partial: a weakness with
        # no implementing rule is a known catalogue gap — less pessimistic than
        # a stage that should have run and did not, but never a clean bill.
        ordered = [
            "not_tested",
            "error",
            "timeout",
            "unavailable",
            "not_run",
            "not_automated",
            "partial",
            "tested_no_finding",
            "covered",
        ]
        for i, worse in enumerate(ordered):
            for better in ordered[i + 1:]:
                self.assertEqual(
                    CE.rollup_status([better, worse]),
                    worse,
                    f"expected {worse} to dominate {better}",
                )

    def test_rollup_empty_defaults_to_not_tested(self):
        self.assertEqual(CE.rollup_status([]), "not_tested")
        self.assertEqual(CE.rollup_status(["unknown_status"]), "not_tested")


class TestCoverageEngineEvaluation(unittest.TestCase):
    """Control, weakness, and MASTG test evaluation over stage manifest + findings."""

    def _make_workdir(self, root: Path, *, with_dynamic: bool = False) -> tuple[Path, Path]:
        work = root / "work"
        reports = root / "reports"
        work.mkdir()
        reports.mkdir()
        app_dir = work / "com.example.app"
        app_dir.mkdir()
        apk = root / "app.apk"
        apk.write_bytes(b"PK")
        (app_dir / "apk.path").write_text(str(apk))
        C.write_json(app_dir / "inventory.json", {"package": "com.example.app", "sha256": "abc"})
        C.write_json(app_dir / "static.json", {
            "package": "com.example.app",
            "findings": [
                {
                    "rule_id": "NET-TRUST-ALL",
                    "title": "TLS trust-all",
                    "severity": "critical",
                    "confidence": "confirmed",
                    "masvs": "MASVS-NETWORK-2",
                    "location": "Net.java:10",
                    "evidence": "TrustManager",
                }
            ],
        })
        if with_dynamic:
            (app_dir / "dynamic").mkdir()
            C.write_json(app_dir / "dynamic" / "findings.json", {
                "package": "com.example.app",
                "findings": [],
            })
        return apk, app_dir

    def test_static_only_run_marks_dynamic_controls_not_run_and_all_24_present(self):
        with tempfile.TemporaryDirectory() as td:
            _, app_dir = self._make_workdir(Path(td), with_dynamic=False)
            findings = R.load_findings("com.example.app", cfg=C.Config({"paths": {"work": str(Path(td) / "work")}}))
            out_path, doc = CE.write_coverage(app_dir, findings, package="com.example.app")
            self.assertTrue(out_path.exists())
            saved = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["schema_version"], CE.SCHEMA_VERSION)

            controls = {c["id"]: c for c in saved["controls"]}
            self.assertEqual(set(controls), MT.valid_masvs_controls())
            self.assertEqual(len(controls), 24)
            self.assertEqual(len(saved["weaknesses"]), 78)
            self.assertEqual(len(saved["tests"]), 114)

            # Counts reconcile with summary
            self.assertEqual(sum(saved["summary"]["controls_by_status"].values()), 24)
            self.assertEqual(sum(saved["summary"]["weaknesses_by_status"].values()), 78)
            self.assertEqual(sum(saved["summary"]["tests_by_status"].values()), 114)

            # Dynamic-dependent controls are not_run when dynamic did not run
            self.assertEqual(controls["MASVS-NETWORK-2"]["status"], "not_run")
            self.assertEqual(controls["MASVS-PLATFORM-2"]["status"], "not_run")
            self.assertEqual(controls["MASVS-CODE-2"]["status"], "not_run")
            # MASVS-PRIVACY-3 mixes one automatable weakness (its rules are
            # dynamic-stage, so not_run here) with three catalogue gaps: the
            # gaps no longer poison the control to not_tested — the run
            # deficiency dominates the roll-up instead.
            self.assertEqual(controls["MASVS-PRIVACY-3"]["status"], "not_run")
            # MASVS-PRIVACY-4 has no implementing rule at all: the control
            # itself reads not_automated (a known automation gap), never
            # not_tested, and must not fail --fail-on-coverage.
            self.assertEqual(controls["MASVS-PRIVACY-4"]["status"], "not_automated")
            self.assertEqual(controls["MASVS-PRIVACY-4"]["weaknesses_automated"], 0)
            # Static-only controls with all weaknesses mapped are partial / tested_no_finding (never covered)
            self.assertIn(controls["MASVS-CODE-1"]["status"], ("partial", "tested_no_finding"))
            self.assertEqual(controls["MASVS-RESILIENCE-2"]["status"], "tested_no_finding")
            for c in saved["controls"]:
                self.assertNotEqual(c["status"], "covered")

    def test_dynamic_run_transitions_dynamic_controls_from_not_run(self):
        with tempfile.TemporaryDirectory() as td:
            _, app_dir = self._make_workdir(Path(td), with_dynamic=True)
            cfg = C.Config({"paths": {"work": str(Path(td) / "work")}})
            findings = R.load_findings("com.example.app", cfg=cfg)
            doc = CE.evaluate_coverage(app_dir, findings, package="com.example.app")
            controls = {c["id"]: c for c in doc["controls"]}
            self.assertEqual(controls["MASVS-NETWORK-2"]["status"], "partial")
            self.assertEqual(controls["MASVS-PLATFORM-2"]["status"], "tested_no_finding")
            self.assertEqual(controls["MASVS-CODE-2"]["status"], "tested_no_finding")
            self.assertEqual(controls["MASVS-STORAGE-1"]["status"], "tested_no_finding")
            self.assertEqual(controls["MASVS-AUTH-2"]["status"], "tested_no_finding")
            self.assertEqual(controls["MASVS-PLATFORM-3"]["status"], "tested_no_finding")
            self.assertEqual(controls["MASVS-PRIVACY-1"]["status"], "tested_no_finding")

    def test_stage_error_marker_propagates_to_control(self):
        with tempfile.TemporaryDirectory() as td:
            _, app_dir = self._make_workdir(Path(td), with_dynamic=False)
            C.record_stage_status(app_dir, "dynamic", "error", "frida crashed")
            doc = CE.evaluate_coverage(app_dir, [], package="com.example.app")
            controls = {c["id"]: c for c in doc["controls"]}
            self.assertEqual(controls["MASVS-NETWORK-2"]["status"], "error")

    def test_stage_error_marker_not_masked_when_artefact_exists(self):
        with tempfile.TemporaryDirectory() as td:
            _, app_dir = self._make_workdir(Path(td), with_dynamic=True)
            C.record_stage_status(app_dir, "dynamic", "error", "frida crashed mid-run")
            doc = CE.evaluate_coverage(app_dir, [], package="com.example.app")
            controls = {c["id"]: c for c in doc["controls"]}
            self.assertEqual(controls["MASVS-NETWORK-2"]["status"], "error")

    def test_stage_status_reports_error_timeout_unavailable_over_stale_artefact(self):
        import os

        for failure_status in ("error", "timeout", "unavailable"):
            with tempfile.TemporaryDirectory() as td:
                _, app_dir = self._make_workdir(Path(td), with_dynamic=True)
                sca_art = app_dir / "sca.json"
                C.write_json(sca_art, {"findings": []})
                # Ensure marker mtime is strictly newer than the stale artefact.
                past = sca_art.stat().st_mtime - 5.0
                os.utime(sca_art, (past, past))
                C.record_stage_status(app_dir, "sca", failure_status, f"sca {failure_status}")

                status = COV.stage_status(app_dir)
                self.assertEqual(status["sca"]["status"], failure_status)
                self.assertFalse(status["sca"]["ran"])
                self.assertEqual(status["sca"]["reason"], f"sca {failure_status}")
                self.assertEqual(status["sca"]["file"], str(app_dir / "sca.status.json"))
                self.assertIn("sca", COV.missing_stages(status))
                self.assertIn(f"sca ({failure_status})", COV.inline_summary(status))

                table = COV.coverage_table(status)
                self.assertIn(f"| sca | {failure_status} (sca {failure_status}) |", table)

                doc = CE.evaluate_coverage(app_dir, [], package="com.example.app")
                self.assertFalse(doc["stages"]["sca"]["ran"])
                self.assertEqual(doc["stages"]["sca"]["state"], failure_status)
                rendered_sec = CE.render_control_coverage_section(doc)
                self.assertIn("### 1.2 Control coverage", rendered_sec)

                # Also verify a stage with mapped controls (dynamic -> MASVS-NETWORK-2) propagates cleanly
                dyn_art = app_dir / "dynamic" / "findings.json"
                past_dyn = dyn_art.stat().st_mtime - 5.0
                os.utime(dyn_art, (past_dyn, past_dyn))
                C.record_stage_status(app_dir, "dynamic", failure_status, f"dynamic {failure_status}")
                dyn_status = COV.stage_status(app_dir)
                self.assertEqual(dyn_status["dynamic"]["status"], failure_status)
                self.assertFalse(dyn_status["dynamic"]["ran"])
                dyn_doc = CE.evaluate_coverage(app_dir, [], package="com.example.app")
                controls = {c["id"]: c for c in dyn_doc["controls"]}
                self.assertEqual(controls["MASVS-NETWORK-2"]["status"], failure_status)

    def test_render_app_uses_cfg_work_dir_for_stage_and_control_coverage(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk, app_dir = self._make_workdir(p, with_dynamic=True)
            cfg = C.Config({"paths": {"work": str(p / "work"), "reports": str(p / "reports")}})
            res = R.render_app(apk, cfg=cfg, fmt="markdown")
            md = res.path.read_text(encoding="utf-8")
            # Dynamic ran in cfg's work dir, not default ROOT/work
            self.assertIn("| dynamic | ran |", md)
            saved = json.loads((app_dir / "coverage.json").read_text(encoding="utf-8"))
            self.assertTrue(saved["stages"]["dynamic"]["ran"])

    def test_report_section_1_2_contains_all_24_controls_and_writes_coverage_json(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk, app_dir = self._make_workdir(p, with_dynamic=False)
            cfg = C.Config({"paths": {"work": str(p / "work"), "reports": str(p / "reports")}})
            res = R.render_app(apk, cfg=cfg, fmt="markdown")
            md = res.path.read_text(encoding="utf-8")

            self.assertIn("### 1.2 Control coverage (MASVS v2.1.0)", md)
            for cid in sorted(MT.valid_masvs_controls()):
                self.assertIn(f"| {cid} |", md)
            # not_tested no longer appears at control level: weaknesses with no
            # implementing rule read not_automated (and never poison the
            # control), while not_run still discloses stages that did not run.
            self.assertIn("`not_automated`", md)
            self.assertIn("`not_run`", md)
            self.assertNotIn("`not_tested`", md)
            self.assertTrue((app_dir / "coverage.json").exists())


class TestCoverageHonesty(unittest.TestCase):
    """Catalogue gaps, smali fallback, and automated-weakness counting."""

    def _workdir(self, root: Path, *, coverage: dict | None = None, complete: bool = False) -> Path:
        work = root / "work"
        app_dir = work / "com.example.app"
        app_dir.mkdir(parents=True)
        apk = root / "app.apk"
        apk.write_bytes(b"PK")
        (app_dir / "apk.path").write_text(str(apk))
        C.write_json(app_dir / "inventory.json", {"package": "com.example.app", "sha256": "abc"})
        static_doc = {"package": "com.example.app", "findings": []}
        if coverage is not None:
            static_doc["coverage"] = coverage
        C.write_json(app_dir / "static.json", static_doc)
        if complete:
            C.write_json(app_dir / "sca.json", {"package": "com.example.app", "findings": []})
            C.write_json(app_dir / "mobsf.json", {"package": "com.example.app", "findings": []})
            (app_dir / "dynamic" / "zap").mkdir(parents=True)
            C.write_json(app_dir / "dynamic" / "findings.json", {"package": "com.example.app", "findings": []})
            C.write_json(app_dir / "dynamic" / "zap" / "zap_passive.json", {"alerts": []})
        return app_dir

    def test_weakness_without_mapped_rules_is_not_automated_and_never_fails_the_gate(self):
        with tempfile.TemporaryDirectory() as td:
            app_dir = self._workdir(Path(td))
            doc = CE.evaluate_coverage(app_dir, [], package="com.example.app")
            ws = {w["id"]: w for w in doc["weaknesses"]}
            gaps = [w for w in ws.values() if not w["evidence_rules"]]
            self.assertTrue(gaps)
            for w in gaps:
                self.assertEqual(w["status"], "not_automated")
            # The vocabulary documents the new status and its roll-up position,
            # and the gate must never fail on a catalogue gap.
            self.assertIn("not_automated", CE.STATUS_VOCAB)
            self.assertIn("not_automated", CE.ROLLUP_ORDER)
            self.assertNotIn("not_automated", CE.FAIL_STATUSES)
            controls = {c["id"]: c for c in doc["controls"]}
            self.assertEqual(controls["MASVS-PRIVACY-4"]["status"], "not_automated")
            self.assertEqual(controls["MASVS-PRIVACY-4"]["weaknesses_automated"], 0)
            self.assertNotIn(
                "MASVS-PRIVACY-4",
                CE.check_coverage_gate(doc, gate="control"),
                "a control with no automatable weakness must not fail the gate",
            )
            # Direct not_run exclusion: in a static-only run the dynamic-stage
            # weakness of MASVS-NETWORK-2 never ran, so it is not automated.
            self.assertEqual(controls["MASVS-NETWORK-2"]["status"], "not_run")
            self.assertEqual(controls["MASVS-NETWORK-2"]["weaknesses_automated"], 0)

    def test_mixed_control_reads_partial_not_not_tested(self):
        with tempfile.TemporaryDirectory() as td:
            app_dir = self._workdir(Path(td), complete=True)
            doc = CE.evaluate_coverage(app_dir, [], package="com.example.app")
            controls = {c["id"]: c for c in doc["controls"]}
            weakness_status = {w["id"]: w["status"] for w in doc["weaknesses"]}
            # Pick a control whose automatable weaknesses all ran clean yet
            # still has catalogue gaps: pre-change the gap dragged such a
            # control down to not_tested (and failed the gate); now the
            # control reads partial and the gap shows in weaknesses_automated.
            mixed = [
                cid for cid, c in controls.items()
                if 0 < c["weaknesses_automated"] < c["weaknesses_total"]
                and all(
                    # no run-deficiency status among the control's weaknesses
                    weakness_status.get(wid) in {"covered", "tested_no_finding", "partial", "not_automated"}
                    for wid in c["maswe"]
                )
            ]
            self.assertTrue(mixed)
            gate_failures = CE.check_coverage_gate(doc, gate="control")
            for cid in mixed:
                self.assertEqual(controls[cid]["status"], "partial", cid)
                self.assertNotIn(cid, gate_failures)

    def test_weaknesses_automated_excludes_run_deficiencies(self):
        with tempfile.TemporaryDirectory() as td:
            app_dir = self._workdir(Path(td))
            C.record_stage_status(app_dir, "dynamic", "error", "frida crashed")
            doc = CE.evaluate_coverage(app_dir, [], package="com.example.app")
            controls = {c["id"]: c for c in doc["controls"]}
            c = controls["MASVS-NETWORK-2"]
            self.assertEqual(c["status"], "error")
            self.assertEqual(c["weaknesses_total"], 1)
            # A failed stage is not automation: the counter must not credit it.
            self.assertEqual(c["weaknesses_automated"], 0)

    def test_smali_fallback_marks_unimplemented_code_rules_partial(self):
        # Weaknesses whose evidence rules are all static-stage and all without
        # a smali implementation: on a pure smali fallback run they never
        # executed and must read partial, not tested_no_finding.
        tax = MT.rule_taxonomy(platform="android")
        uncovered = RC.SMALI_UNCOVERED_CODE_RULES
        targets = sorted(
            wid for wid, rules in (
                (str(w["id"]), [r for r, m in tax.items() if str(w["id"]) in (m.get("maswe") or [])])
                for w in MT.load_catalog("maswe_v1.json").get("weaknesses", [])
            )
            if rules and all(r in uncovered for r in rules)
        )
        self.assertTrue(targets)
        # MASVS-AUTH-2 carries three pure-uncovered static weaknesses plus one
        # dynamic-stage weakness (not_run in a static-only workdir): under
        # jadx the three executed and count as automated; under the smali
        # fallback they were forced-partial without executing, so none may be
        # credited as automated coverage.
        for eng, expected_status, expected_automated in (
            ("jadx", "tested_no_finding", 3),
            ("smali", "partial", 0),
        ):
            with tempfile.TemporaryDirectory() as td:
                app_dir = self._workdir(Path(td), coverage={
                    "code_engine": eng,
                    "code_rules_total": 109,
                    "code_rules_smali_covered": 52,
                    "code_rules_skipped_fallback": 57,
                })
                doc = CE.evaluate_coverage(app_dir, [], package="com.example.app")
                ws = {w["id"]: w["status"] for w in doc["weaknesses"]}
                for wid in targets:
                    self.assertEqual(
                        ws[wid], expected_status,
                        f"weakness {wid} under code_engine={eng}",
                    )
                controls = {c["id"]: c for c in doc["controls"]}
                self.assertEqual(
                    controls["MASVS-AUTH-2"]["weaknesses_automated"], expected_automated,
                    f"MASVS-AUTH-2 automated count under code_engine={eng}",
                )


    def test_target_sdk_gated_rule_is_not_credited_as_automated(self):
        """A rule scan_code skipped as inapplicable is not evidence of coverage.

        PRIV-CLIPBOARD-SENSITIVE (min_target_sdk 33) never runs under scan_code
        on an app with targetSdkVersion 29, so the weakness it alone evidences
        (MASWE-0030) must not be credited in weaknesses_automated.  Raising the
        same app's targetSdkVersion to 35 makes the rule applicable and worth
        exactly one credit; the workdirs differ in nothing else.
        """
        def evaluate_with(target_sdk: int) -> tuple[dict, dict]:
            with tempfile.TemporaryDirectory() as td:
                app_dir = self._workdir(Path(td), complete=True)
                C.write_json(app_dir / "static.json", {
                    "package": "com.example.app",
                    "findings": [],
                    "coverage": {"code_engine": "jadx"},
                    "manifest": {"sdk": {"targetSdkVersion": target_sdk}},
                })
                doc = CE.evaluate_coverage(app_dir, [], package="com.example.app")
                return (
                    {c["id"]: c for c in doc["controls"]},
                    {w["id"]: w for w in doc["weaknesses"]},
                )

        controls29, ws29 = evaluate_with(29)
        controls35, ws35 = evaluate_with(35)
        # The status modelling is unchanged (pre-existing engine behaviour):
        # an inapplicable rule still reads tested_no_finding in jadx mode.
        self.assertEqual(ws29["MASWE-0030"]["status"], "tested_no_finding")
        self.assertEqual(ws29["MASWE-0030"]["evidence_rules"], ["PRIV-CLIPBOARD-SENSITIVE"])
        # Only the automated-coverage credit is withheld.
        self.assertEqual(
            controls35["MASVS-PLATFORM-1"]["weaknesses_automated"],
            controls29["MASVS-PLATFORM-1"]["weaknesses_automated"] + 1,
        )
        self.assertEqual(
            controls35["MASVS-STORAGE-2"]["weaknesses_automated"],
            controls29["MASVS-STORAGE-2"]["weaknesses_automated"] + 1,
        )

    def test_active_unmapped_mastg_test_reads_not_automated_placeholder_stays_not_tested(self):
        """An active test no rule maps to is a catalogue gap, not a run failure.

        The MASTG test gate must fail on run deficiencies and on the
        catalogue's own placeholders (surfaced loudly), but never on an active
        test the platform taxonomy simply has no rule for (iOS's
        MASTG-TEST-0273 is the live instance).
        """
        with tempfile.TemporaryDirectory() as td:
            app_dir = self._workdir(Path(td), complete=True)
            real_catalog = MT.load_catalog

            def fake_catalog(name):
                doc = real_catalog(name)
                if name == "mastg_v2_android.json":
                    doc = dict(doc)
                    doc["tests"] = list(doc.get("tests") or []) + [
                        {"id": "MASTG-TEST-XXXX", "title": "synthetic active unmapped",
                         "status": "active", "maswe": []},
                        {"id": "MASTG-TEST-YYYY", "title": "synthetic placeholder",
                         "status": "placeholder", "maswe": []},
                    ]
                return doc

            with mock.patch.object(MT, "load_catalog", side_effect=fake_catalog):
                doc = CE.evaluate_coverage(app_dir, [], package="com.example.app")
            ts = {t["id"]: t["status"] for t in doc["tests"]}
            self.assertEqual(ts["MASTG-TEST-XXXX"], "not_automated")
            self.assertEqual(ts["MASTG-TEST-YYYY"], "not_tested")
            failures = CE.check_coverage_gate(doc, gate="test")
            self.assertIn("MASTG-TEST-YYYY", failures)
            self.assertNotIn("MASTG-TEST-XXXX", failures)


class TestCoverageGate(unittest.TestCase):
    """--coverage-gate {stage,control,test} enforcement and CLI wiring."""
    def _complete_stages_workdir(self, root: Path) -> tuple[Path, C.Config]:
        work = root / "work"
        reports = root / "reports"
        work.mkdir()
        reports.mkdir()
        app_dir = work / "com.example.app"
        app_dir.mkdir()
        apk = root / "app.apk"
        apk.write_bytes(b"PK")
        (app_dir / "apk.path").write_text(str(apk))
        C.write_json(app_dir / "inventory.json", {"package": "com.example.app", "sha256": "abc"})
        C.write_json(app_dir / "static.json", {"package": "com.example.app", "findings": []})
        C.write_json(app_dir / "sca.json", {"package": "com.example.app", "findings": []})
        C.write_json(app_dir / "mobsf.json", {"package": "com.example.app", "findings": []})
        (app_dir / "dynamic" / "zap").mkdir(parents=True)
        C.write_json(app_dir / "dynamic" / "findings.json", {"package": "com.example.app", "findings": []})
        C.write_json(app_dir / "dynamic" / "zap" / "zap_passive.json", {"alerts": []})
        return apk, C.Config({"paths": {"work": str(work), "reports": str(reports)}})

    def test_coverage_gate_control_and_test_fail_with_exit_4(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk, cfg = self._complete_stages_workdir(root)
            # Stage gate passes when all six core stages ran
            self.assertEqual(R.run([apk], fail_on_coverage=True, coverage_gate="stage", cfg=cfg), 0)
            # The control gate still fails (exit 4), but only on real run
            # deficiencies: here the optional apkid plugin stage never ran, so
            # weaknesses with PACKER-* evidence read not_run.  Catalogue gaps
            # must not contribute — the all-gap control reads not_automated and
            # stays out of the failure list.
            self.assertEqual(R.run([apk], fail_on_coverage=True, coverage_gate="control", cfg=cfg), 4)
            cov_doc = C.read_json(root / "work" / "com.example.app" / "coverage.json")
            self.assertNotIn("MASVS-PRIVACY-4", CE.check_coverage_gate(cov_doc, gate="control"))
            # The test gate fails on placeholder catalogue tests (not_tested)
            self.assertEqual(R.run([apk], fail_on_coverage=True, coverage_gate="test", cfg=cfg), 4)

    def test_coverage_gate_stage_fails_with_exit_4_when_stale_artefact_has_error_marker(self):
        import os

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk, cfg = self._complete_stages_workdir(root)
            app_dir = root / "work" / "com.example.app"
            sca_art = app_dir / "sca.json"
            past = sca_art.stat().st_mtime - 5.0
            os.utime(sca_art, (past, past))
            C.record_stage_status(app_dir, "sca", "error", "dependency-check failed", cfg=cfg)
            self.assertEqual(R.run([apk], fail_on_coverage=True, coverage_gate="stage", cfg=cfg), 4)

    def test_stage_reason_is_redacted_and_escaped_in_coverage_table_and_summary(self):
        import os

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk, cfg = self._complete_stages_workdir(root)
            app_dir = root / "work" / "com.example.app"
            sca_art = app_dir / "sca.json"
            past = sca_art.stat().st_mtime - 5.0
            os.utime(sca_art, (past, past))
            secret_tok = "ghp_123456789012345678901234567890123456"
            C.record_stage_status(
                app_dir,
                "sca",
                "error",
                f"curl|failed\nwith token={secret_tok}",
                cfg=cfg,
            )
            status = COV.stage_status(app_dir)
            table = COV.coverage_table(status)
            self.assertNotIn(secret_tok, table)
            self.assertIn("curl\\|failed with", table)
            self.assertIn("[REDACTED]", table)

            # Also verify coverage_table redacts directly even if status dict carries unredacted text.
            raw_status = {
                **status,
                "sca": {
                    **status["sca"],
                    "reason": f"bearer|{secret_tok}\nline2",
                },
            }
            raw_table = COV.coverage_table(raw_status)
            self.assertNotIn(secret_tok, raw_table)
            self.assertIn("bearer\\|ghp_[REDACTED] line2", raw_table)

            self.assertEqual(R.run([apk], cfg=cfg), 0)
            summary_md = (root / "reports" / "SUMMARY.md").read_text(encoding="utf-8")
            self.assertNotIn(secret_tok, summary_md)
            self.assertIn("sca (error)", summary_md)
            self.assertIn("failed: sca (error:", summary_md)

    def test_all_coverage_gates_fail_when_stage_results_are_stale(self):
        # Staleness is a property of the artefacts, not of the gate's
        # granularity: every mode re-reads the same stage_status, so the
        # control and test gates must fail just like the stage gate instead of
        # passing on month-old results.
        import os

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk, cfg = self._complete_stages_workdir(root)
            app_dir = root / "work" / "com.example.app"
            for artefact in ("sca.json", "mobsf.json", "static.json",
                             "dynamic/findings.json", "dynamic/zap/zap_passive.json"):
                target = app_dir / artefact
                if target.exists():
                    old = target.stat().st_mtime - 40 * 86400
                    os.utime(target, (old, old))
            for gate in ("stage", "control", "test"):
                    with self.subTest(gate=gate):
                        self.assertEqual(
                            R.run([apk], fail_on_coverage=True, coverage_gate=gate, cfg=cfg),
                            4,
                            f"the {gate} gate must fail on stale stage results",
                        )
            # The summary must record *which* stages were stale, so the exit
            # code alone never hides the reason from someone reading the report.
            summary = (root / "reports" / "SUMMARY.md").read_text(encoding="utf-8")
            self.assertIn("stale (older than", summary)
            self.assertIn("sca", summary)

    def test_cli_parses_coverage_gate_for_report_and_all(self):
        with mock.patch("lib.report.run", return_value=0) as mock_run:
            with mock.patch.object(CLI, "targets", return_value=[Path("app.apk")]):
                rc = CLI.main(["report", "--fail-on-coverage", "--coverage-gate", "control"])
        self.assertEqual(rc, 0)
        self.assertEqual(mock_run.call_args.kwargs["coverage_gate"], "control")

        with mock.patch("lib.report.run", return_value=0) as mock_run:
            with mock.patch.object(CLI, "targets", return_value=[Path("app.apk")]):
                rc = CLI.main(["all", "--skip", "inventory", "--skip", "static",
                               "--skip", "apkid", "--skip", "sca", "--skip", "mobsf",
                               "--skip", "dynamic", "--fail-on-coverage", "--coverage-gate", "test"])
        self.assertEqual(rc, 0)
        self.assertEqual(mock_run.call_args.kwargs["coverage_gate"], "test")

    def test_optional_plugin_failures_surfaced_in_coverage_json_markdown_and_sarif(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk = root / "sample.apk"
            apk.write_bytes(b"PK")
            slug = "sample"
            wdir = root / "work" / slug
            rdir = root / "reports"
            wdir.mkdir(parents=True)
            rdir.mkdir(parents=True)
            cfg = C.Config({
                "paths": {"work": str(root / "work"), "reports": str(rdir)},
                "analyzers": {
                    "flowdroid": {"enabled": True},
                    "semgrep": {"enabled": True},
                },
            })
            C.write_json(wdir / "inventory.json", {"package": "com.example.plugins", "sha256": "abc"})
            C.write_json(wdir / "static.json", {"findings": [], "coverage": {"code_files": 1}})
            C.record_stage_status(wdir, "flowdroid", status="unavailable", reason="soot missing", cfg=cfg)
            C.record_stage_status(wdir, "apkid", status="ok", reason="scanned", cfg=cfg)

            plugins = COV.plugin_status_notes(wdir, cfg=cfg, platform="android")
            self.assertEqual(plugins["flowdroid"]["status"], "unavailable")
            self.assertEqual(plugins["semgrep"]["status"], "not_run")
            self.assertEqual(plugins["apkid"]["status"], "ok")
            self.assertNotIn("capa", plugins)

            res = R.render_app(apk, fmt="md", cfg=cfg)
            rendered_md = res.path.read_text(encoding="utf-8")
            self.assertIn("_Coverage note (plugin flowdroid): unavailable (soot missing)._", rendered_md)
            self.assertIn("_Coverage note (plugin semgrep): not_run", rendered_md)
            self.assertNotIn("plugin capa", rendered_md)

            compact_doc = R.build_json_report_doc(apk, cfg=cfg, compact_json=True)
            self.assertEqual(compact_doc["coverage"]["plugins"]["flowdroid"]["status"], "unavailable")
            std_doc = R.build_json_report_doc(apk, cfg=cfg, compact_json=False)
            self.assertEqual(std_doc["metadata"]["plugin_status"]["flowdroid"]["status"], "unavailable")
            sarif_res = R.render_app(apk, fmt="sarif", cfg=cfg)
            sarif_doc = json.loads(sarif_res.path.read_text(encoding="utf-8"))
            run_props = sarif_doc["runs"][0]["properties"]
            self.assertEqual(run_props["plugin_status"]["flowdroid"]["status"], "unavailable")
            self.assertEqual(run_props["plugin_status"]["semgrep"]["status"], "not_run")


class TestStagePlatforms(unittest.TestCase):
    """Per-stage platform applicability mirrors the pipeline registry."""

    def test_core_stage_platforms_match_the_pipeline_registry(self):
        # STAGE_PLATFORMS is the gate's data source; the pipeline registry is
        # the orchestrator's. Every assessable pipeline stage (one a coverage
        # table or profile can name) must appear in both with the same
        # platform set; the renderer stage has no coverage artefact and is
        # deliberately absent from both maps.
        for spec in PL.CORE_STAGES:
            assessable = spec.name in COV.known_stage_names()
            plats = COV.STAGE_PLATFORMS.get(spec.name)
            if assessable:
                self.assertIsNotNone(plats, f"stage {spec.name} missing from STAGE_PLATFORMS")
                self.assertEqual(set(plats), set(spec.platforms), f"stage {spec.name}")
            else:
                self.assertIsNone(plats, f"stage {spec.name} is not assessable")
        self.assertNotIn("report", COV.known_stage_names())

    def test_plugin_platforms_match_the_plugin_manifests(self):
        from lib.plugins import runner as plugin_runner

        manifests = plugin_runner.discover()
        for name, mf in sorted(manifests.items()):
            plats = COV.STAGE_PLATFORMS.get(name)
            self.assertIsNotNone(plats, f"plugin {name} missing from STAGE_PLATFORMS")
            declared = mf.get("platforms")
            expected = {str(p).strip().lower() for p in declared} \
                if isinstance(declared, list) and declared else {PL.ANDROID}
            self.assertEqual(set(plats), expected, f"plugin {name}")

    def test_unknown_stage_is_applicable_to_everything(self):
        # A stage outside the map cannot be filtered by platform; blocking it
        # here would silently drop it from every required set.
        self.assertTrue(COV.stage_applicable_to("sbom", "ios"))
        self.assertTrue(COV.stage_applicable_to("sbom", "android"))
        self.assertTrue(COV.stage_applicable_to("mystery_stage", "ios"))


class TestCoverageProfiles(unittest.TestCase):
    """Required-stage selection: profiles, intentional skips, not-applicable."""

    def _workdir(
        self,
        root: Path,
        *,
        ios: bool = False,
        complete_static: bool = True,
    ) -> tuple[Path, Path, C.Config]:
        work = root / "work"
        reports = root / "reports"
        work.mkdir()
        reports.mkdir()
        app_dir = work / "com.example.app"
        app_dir.mkdir()
        apk = root / ("app.ipa" if ios else "app.apk")
        apk.write_bytes(b"PK")
        (app_dir / "apk.path").write_text(str(apk))
        static_doc: dict = {"package": "com.example.app", "findings": []}
        if ios:
            static_doc["platform"] = "ios"
        if complete_static:
            C.write_json(app_dir / "inventory.json",
                         {"package": "com.example.app", "sha256": "abc"})
            C.write_json(app_dir / "static.json", static_doc)
            C.write_json(app_dir / "sbom.cdx.json", {"components": []})
        return apk, app_dir, C.Config({"paths": {"work": str(work), "reports": str(reports)}})

    def _gate(self, apk: Path, cfg: C.Config, **kwargs) -> int:
        with mock.patch("lib.report.render_app") as mock_render:
            mock_render.return_value = R.RenderResult(
                C.reports_dir(cfg=cfg) / "com.example.app-report.md", [])
            return R.run([apk], fail_on_coverage=True, cfg=cfg, **kwargs)

    def test_profile_resolution_builtin_config_override_and_errors(self):
        cfg_extra = C.Config({"coverage_profiles": {
            "android_static": {"required": ["inventory"]},
            "custom": {"required": ["inventory", "static"], "description": "mine"},
        }})
        # A config-defined profile wins over the built-in of the same name.
        p = COV.resolve_profile("android_static", cfg=cfg_extra)
        self.assertEqual(p["required"], ["inventory"])
        self.assertEqual(p["source"], "config")
        p = COV.resolve_profile("custom", cfg=cfg_extra)
        self.assertEqual(p["source"], "config")
        p = COV.resolve_profile("full_local", cfg=cfg_extra)
        self.assertEqual(p["source"], "builtin")
        self.assertIn("dynamic", p["required"])
        with self.assertRaises(ValueError):
            COV.resolve_profile("nope", cfg=cfg_extra)
        with self.assertRaises(ValueError):
            COV.resolve_profile("typo", cfg=C.Config({"coverage_profiles": {
                "typo": {"required": ["statik"]}}}))
        # Profiles off: None, never an empty required list.
        self.assertIsNone(COV.resolve_profile(None, cfg=cfg_extra))
        self.assertIsNone(COV.resolve_profile("", cfg=cfg_extra))
        self.assertEqual(COV.required_stages_for(None, "android"), [])

    def test_stage_names_normalize_to_the_lowercased_gate_keys(self):
        # A mixed-case config entry must not validate cleanly and then
        # mismatch the coverage document's lowercase stage keys (which would
        # fail the gate on a stage that actually ran).
        p = COV.resolve_profile("custom", cfg=C.Config({"coverage_profiles": {
            "custom": {"required": ["Inventory", "STATIC"]}}}))
        self.assertEqual(p["required"], ["inventory", "static"])
        self.assertEqual(
            COV.required_stages_for(p, "android"), ["inventory", "static"])
        p = COV.resolve_profile("custom2", cfg=C.Config({"coverage_profiles": {
            "custom2": {"required": ["inventory"], "optional": ["SCA"]}}}))
        self.assertEqual(p["optional"], ["sca"])

    def test_malformed_config_profile_entries_are_skipped_with_a_warning(self):
        cfg = C.Config({"coverage_profiles": {
            "bad_list": {"required": "inventory"},
            "empty_list": {"required": []},
            "9bad": {"required": ["inventory"]},
            "good": {"required": ["inventory"]},
        }})
        with mock.patch.object(C, "warn") as mock_warn:
            profiles = COV.config_profiles(cfg)
        self.assertEqual(set(profiles), {"good"})
        self.assertEqual(mock_warn.call_count, 3)
        # The runtime validator surfaces the same shape problems as warnings.
        warnings = C.validate_config({"coverage_profiles": {
            "bad_list": {"required": "inventory"},
            "good": {"required": ["inventory"], "description": "ok"},
        }})
        self.assertTrue(any("bad_list" in w for w in warnings))
        self.assertFalse(any("good" in w for w in warnings))

    def test_platform_not_applicable_stages_are_dropped_from_required(self):
        p = COV.resolve_profile("full_local")
        self.assertIn("sca", COV.required_stages_for(p, "android"))
        self.assertNotIn("sca", COV.required_stages_for(p, "ios"))
        # An Android-only dependency scan never gates an iOS target.
        p_ios = COV.resolve_profile("ios_static")
        self.assertEqual(
            COV.required_stages_for(p_ios, "ios"),
            COV.required_stages_for(p_ios, "android"),
        )

    def test_unknown_required_stage_fails_loudly_not_silently(self):
        with self.assertRaises(KeyError):
            COV.required_stage_outcomes(Path("/tmp"), ["statik"])

    def test_android_static_profile_gates_required_stages_and_skips_optional(self):
        with tempfile.TemporaryDirectory() as td:
            apk, app_dir, cfg = self._workdir(Path(td))
            # Only the required stages ran: gate passes.
            self.assertEqual(self._gate(apk, cfg, coverage_profile="android_static"), 0)
            # A missing required stage fails (exit 4) under the profile.
            (app_dir / "static.json").unlink()
            self.assertEqual(self._gate(apk, cfg, coverage_profile="android_static"), 4)
            # ...and the fixed six-stage gate would have failed the same run.
            self.assertEqual(self._gate(apk, cfg), 4)

    def test_intentional_optional_stage_failure_does_not_fail_the_profile(self):
        with tempfile.TemporaryDirectory() as td:
            apk, app_dir, cfg = self._workdir(Path(td))
            # The SCA stage is declared optional in the android_static profile:
            # a failed optional stage is disclosed, never fatal.
            C.write_json(app_dir / "sca.json", {"package": "com.example.app", "findings": []})
            C.record_stage_status(app_dir, "sca", "error", "dependency-check failed", cfg=cfg)
            self.assertEqual(self._gate(apk, cfg, coverage_profile="android_static"), 0)
            # Prove the old fixed gate would have failed on the same run.
            self.assertEqual(self._gate(apk, cfg), 4)

    def test_ios_profile_does_not_invent_android_or_runtime_requirements(self):
        with tempfile.TemporaryDirectory() as td:
            apk, app_dir, cfg = self._workdir(Path(td), ios=True)
            # An iOS static-only workdir (no sca/mobsf/dynamic/zap evidence):
            # the ios_static profile requires only inventory/static/sbom.
            self.assertEqual(self._gate(apk, cfg, coverage_profile="ios_static"), 0)
            # The fixed gate fails the same run — the false failure the
            # profile removes.
            self.assertEqual(self._gate(apk, cfg), 4)

    def test_full_local_profile_requires_runtime_and_proxy_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            apk, app_dir, cfg = self._workdir(Path(td))
            # Every static stage present, no runtime/proxy evidence: fail.
            C.write_json(app_dir / "sbom.cdx.json", {"components": []})
            self.assertEqual(self._gate(apk, cfg, coverage_profile="full_local"), 4)
            # With device runtime + passive proxy evidence: pass.
            (app_dir / "dynamic" / "zap").mkdir(parents=True)
            C.write_json(app_dir / "dynamic" / "findings.json",
                         {"package": "com.example.app", "findings": []})
            C.write_json(app_dir / "dynamic" / "zap" / "zap_passive.json", {"alerts": []})
            C.write_json(app_dir / "sca.json", {"package": "com.example.app", "findings": []})
            C.write_json(app_dir / "mobsf.json", {"package": "com.example.app", "findings": []})
            self.assertEqual(self._gate(apk, cfg, coverage_profile="full_local"), 0)

    def test_mitmproxy_profile_requires_the_plugin_observer_artefact(self):
        with tempfile.TemporaryDirectory() as td:
            apk, app_dir, cfg = self._workdir(Path(td))
            C.write_json(app_dir / "sbom.cdx.json", {"components": []})
            (app_dir / "dynamic").mkdir()
            C.write_json(app_dir / "dynamic" / "findings.json",
                         {"package": "com.example.app", "findings": []})
            # The ZAP proxy evidence does not satisfy a profile that requires
            # the mitmproxy observer.
            (app_dir / "dynamic" / "zap").mkdir()
            C.write_json(app_dir / "dynamic" / "zap" / "zap_passive.json", {"alerts": []})
            self.assertEqual(self._gate(apk, cfg, coverage_profile="mitmproxy_dynamic"), 4)
            C.write_json(app_dir / "findings.mitmproxy.json", {"findings": []})
            self.assertEqual(self._gate(apk, cfg, coverage_profile="mitmproxy_dynamic"), 0)

    def test_plugin_observer_marker_error_fails_the_profile(self):
        with tempfile.TemporaryDirectory() as td:
            apk, app_dir, cfg = self._workdir(Path(td))
            C.write_json(app_dir / "sbom.cdx.json", {"components": []})
            (app_dir / "dynamic").mkdir()
            C.write_json(app_dir / "dynamic" / "findings.json",
                         {"package": "com.example.app", "findings": []})
            C.write_json(app_dir / "findings.mitmproxy.json", {"findings": []})
            C.record_stage_status(app_dir, "mitmproxy", "unavailable", "mitmdump missing", cfg=cfg)
            self.assertEqual(self._gate(apk, cfg, coverage_profile="mitmproxy_dynamic"), 4)

    def test_plugin_marker_failure_states_are_recorded_with_their_reason(self):
        # Every non-success marker status the plugin host can record —
        # including denied_network, which no failure-status allowlist may
        # drop — overrides a missing artefact and keeps its reason, so the
        # gate message names what actually happened.
        with tempfile.TemporaryDirectory() as td:
            app_dir = Path(td) / "com.example.app"
            app_dir.mkdir()
            for status, reason in (
                ("denied_network", "network denied"),
                ("timeout", "budget exceeded"),
                ("not_run", "disabled by config"),
            ):
                C.record_stage_status(app_dir, "mitmproxy", status, reason, cfg=None)
                outcome = COV.required_stage_outcomes(app_dir, ["mitmproxy"])[ "mitmproxy"]
                self.assertFalse(outcome["ran"], status)
                self.assertEqual(outcome["status"], status, status)
                self.assertEqual(outcome["reason"], reason, status)
                (app_dir / "mitmproxy.status.json").unlink()
            # A success-shaped marker over a missing artefact still reads
            # not_run: a stage that cannot show its artefact vouches for none.
            C.record_stage_status(app_dir, "mitmproxy", "ran_no_findings", "ran", cfg=None)
            outcome = COV.required_stage_outcomes(app_dir, ["mitmproxy"])["mitmproxy"]
            self.assertFalse(outcome["ran"])
            self.assertEqual(outcome["status"], "not_run")
            # And a stale error marker over a fresh artefact does not mask it.
            C.write_json(app_dir / "findings.mitmproxy.json", {"findings": []})
            C.record_stage_status(app_dir, "mitmproxy", "error", "old failure", cfg=None)
            import os as _os
            older = (app_dir / "findings.mitmproxy.json").stat().st_mtime - 5.0
            marker = app_dir / "mitmproxy.status.json"
            _os.utime(marker, (older, older))
            outcome = COV.required_stage_outcomes(app_dir, ["mitmproxy"])["mitmproxy"]
            self.assertTrue(outcome["ran"])

    def test_sbom_marker_error_fails_the_android_static_profile(self):
        with tempfile.TemporaryDirectory() as td:
            apk, app_dir, cfg = self._workdir(Path(td))
            C.write_json(app_dir / "sbom.cdx.json", {"components": []})
            C.record_stage_status(app_dir, "sbom", "error", "export failed", cfg=cfg)
            self.assertEqual(self._gate(apk, cfg, coverage_profile="android_static"), 4)

    @staticmethod
    def _cdx_doc(sha: str | None) -> dict:
        doc: dict = {
            "metadata": {"component": {"name": "com.example.app", "type": "application"}},
            "components": [],
        }
        if sha is not None:
            doc["metadata"]["component"]["hashes"] = [{"alg": "SHA-256", "content": sha}]
        return doc

    def test_foreign_sbom_identity_fails_the_profile_gate(self):
        # A CycloneDX document built from another build's bytes names that
        # build's digest on its application component; it must not satisfy
        # a profile requiring the SBOM stage for this target.
        with tempfile.TemporaryDirectory() as td:
            apk, app_dir, cfg = self._workdir(Path(td))
            C.write_json(app_dir / "inventory.json", {
                "package": "com.example.app", "sha256": "a" * 64})
            C.write_json(app_dir / "sbom.cdx.json", self._cdx_doc("e" * 64))
            outcome = COV.required_stage_outcomes(app_dir, ["sbom"])["sbom"]
            self.assertFalse(outcome["ran"])
            self.assertEqual(outcome["status"], "error")
            self.assertEqual(self._gate(apk, cfg, coverage_profile="android_static"), 4)

    def test_matching_sbom_identity_earns_profile_credit(self):
        # Positive control: the document naming this target's own digest
        # still satisfies the gate.
        with tempfile.TemporaryDirectory() as td:
            apk, app_dir, cfg = self._workdir(Path(td))
            C.write_json(app_dir / "inventory.json", {
                "package": "com.example.app", "sha256": "a" * 64})
            C.write_json(app_dir / "sbom.cdx.json", self._cdx_doc("a" * 64))
            outcome = COV.required_stage_outcomes(app_dir, ["sbom"])["sbom"]
            self.assertTrue(outcome["ran"])
            self.assertEqual(self._gate(apk, cfg, coverage_profile="android_static"), 0)

    def test_legacy_sbom_without_identity_fails_only_on_identity_aware_dir(self):
        # A document recording no digest is unverifiable: on an
        # identity-aware work directory it earns no credit, while a legacy
        # directory (no recorded identity to compare against) keeps the
        # pre-identity behaviour.
        with tempfile.TemporaryDirectory() as td:
            _apk, app_dir, _cfg = self._workdir(Path(td))
            C.write_json(app_dir / "inventory.json", {
                "package": "com.example.app", "sha256": "a" * 64,
                "assessment": {"target": {
                    "sha256": "a" * 64, "package": "com.example.app"}}})
            C.write_json(app_dir / "sbom.cdx.json", self._cdx_doc(None))
            outcome = COV.required_stage_outcomes(app_dir, ["sbom"])["sbom"]
            self.assertFalse(outcome["ran"])
            self.assertEqual(outcome["status"], "error")
        with tempfile.TemporaryDirectory() as td:
            _apk, app_dir, _cfg = self._workdir(Path(td))
            C.write_json(app_dir / "inventory.json", {
                "package": "com.example.app", "sha256": "a" * 64})
            C.write_json(app_dir / "sbom.cdx.json", self._cdx_doc(None))
            outcome = COV.required_stage_outcomes(app_dir, ["sbom"])["sbom"]
            self.assertTrue(outcome["ran"])

    def test_non_dict_and_symlinked_sbom_markers_are_refused(self):
        # A truthy non-object marker ([1]) previously crashed the outcome
        # reader with AttributeError; a symlinked marker or artefact borrows
        # its verdict from outside the work dir.  All three refuse cleanly.
        with tempfile.TemporaryDirectory() as td:
            _apk, app_dir, _cfg = self._workdir(Path(td))
            C.write_json(app_dir / "inventory.json", {
                "package": "com.example.app", "sha256": "a" * 64})
            C.write_json(app_dir / "sbom.cdx.json", self._cdx_doc("a" * 64))
            (app_dir / "sbom.status.json").write_text("[1]", encoding="utf-8")
            outcome = COV.required_stage_outcomes(app_dir, ["sbom"])["sbom"]
            self.assertFalse(outcome["ran"])
            self.assertEqual(outcome["status"], "error")
            (app_dir / "sbom.status.json").unlink()
            (app_dir / "sbom.status.json").symlink_to(app_dir / "inventory.json")
            outcome = COV.required_stage_outcomes(app_dir, ["sbom"])["sbom"]
            self.assertFalse(outcome["ran"])
            self.assertEqual(outcome["status"], "error")
            (app_dir / "sbom.status.json").unlink()
            real = app_dir / "real-sbom.json"
            C.write_json(real, self._cdx_doc("a" * 64))
            (app_dir / "sbom.cdx.json").unlink()
            (app_dir / "sbom.cdx.json").symlink_to(real)
            outcome = COV.required_stage_outcomes(app_dir, ["sbom"])["sbom"]
            self.assertFalse(outcome["ran"])
            self.assertEqual(outcome["status"], "error")

    def test_required_stage_gap_is_disclosed_in_the_summary_notes(self):
        # A required stage the six-stage table does not track has no §1.1 row;
        # its gate-relevant gap must still reach the SUMMARY notes, not only
        # the gate's stderr message.
        with tempfile.TemporaryDirectory() as td:
            apk, app_dir, cfg = self._workdir(Path(td))
            (app_dir / "sbom.cdx.json").unlink()
            with mock.patch("lib.report.render_app") as mock_render:
                mock_render.return_value = R.RenderResult(
                    C.reports_dir(cfg=cfg) / "com.example.app-report.md", [])
                self.assertEqual(
                    R.run([apk], fail_on_coverage=True,
                          coverage_profile="android_static", cfg=cfg),
                    4,
                )
            summary = (C.reports_dir(cfg=cfg) / "SUMMARY.md").read_text(encoding="utf-8")
            self.assertIn("required by profile 'android_static'", summary)
            self.assertIn("sbom", summary)
            # And the rendered report of a profile run carries the same record.
            with tempfile.TemporaryDirectory() as td2:
                apk2, app_dir2, cfg2 = self._workdir(Path(td2))
                profile = COV.resolve_profile("android_static", cfg=cfg2)
                res = R.render_app(apk2, cfg=cfg2, fmt="markdown",
                                   coverage_profile=profile,
                                   required_stages=COV.required_stages_for(profile, "android"))
                del res
                cov_doc = json.loads((app_dir2 / "coverage.json").read_text(encoding="utf-8"))
                self.assertEqual(cov_doc["profile"]["name"], "android_static")
                self.assertEqual(
                    cov_doc["profile"]["required_for_target"],
                    ["inventory", "static", "sbom"])

    def test_stale_required_stage_fails_every_gate_mode_under_profile(self):
        import os

        with tempfile.TemporaryDirectory() as td:
            apk, app_dir, cfg = self._workdir(Path(td))
            C.write_json(app_dir / "sbom.cdx.json", {"components": []})
            old = (app_dir / "static.json").stat().st_mtime - 40 * 86400
            os.utime(app_dir / "static.json", (old, old))
            for gate in ("stage", "control", "test"):
                with self.subTest(gate=gate):
                    self.assertEqual(
                        self._gate(apk, cfg, coverage_profile="android_static",
                                   coverage_gate=gate),
                        4,
                        "a stale required stage must fail every gate mode",
                    )
            # A stale result of an intentionally skipped stage does not fail.
            with tempfile.TemporaryDirectory() as td2:
                apk2, app_dir2, cfg2 = self._workdir(Path(td2))
                C.write_json(app_dir2 / "sca.json", {"package": "com.example.app", "findings": []})
                old2 = (app_dir2 / "sca.json").stat().st_mtime - 40 * 86400
                os.utime(app_dir2 / "sca.json", (old2, old2))
                self.assertEqual(
                    self._gate(apk2, cfg2, coverage_profile="android_static"), 0)

    def test_stage_gate_required_stages_via_check_coverage_gate(self):
        with tempfile.TemporaryDirectory() as td:
            apk, app_dir, cfg = self._workdir(Path(td))
            doc = CE.evaluate_coverage(app_dir, [], package="com.example.app")
            # Fixed behaviour (required_stages=None): all six stages judged.
            self.assertIn("sca", CE.check_coverage_gate(doc, gate="stage"))
            self.assertIn("dynamic", CE.check_coverage_gate(doc, gate="stage"))
            # Profile mode: only the required stages are judged.
            failures = CE.check_coverage_gate(
                doc, gate="stage", required_stages=["inventory", "static"])
            self.assertEqual(failures, [])
            failures = CE.check_coverage_gate(
                doc, gate="stage", required_stages=["inventory", "static", "sbom"])
            self.assertIn("sbom", failures)
            self.assertNotIn("sca", failures)
            # When the non-core required stage has a fresh completed outcome,
            # check_coverage_gate accepts it instead of failing unconditionally.
            C.write_json(app_dir / "sbom.cdx.json", {"components": []})
            profile = COV.resolve_profile("android_static", cfg=cfg)
            doc_prof = CE.evaluate_coverage(
                app_dir, [], package="com.example.app",
                coverage_profile=profile, cfg=cfg,
            )
            self.assertEqual(
                CE.check_coverage_gate(
                    doc_prof,
                    gate="stage",
                    required_stages=["inventory", "static", "sbom"],
                ),
                [],
            )

    def test_osv_db_truncation_propagates_to_stage_status_coverage_and_gate(self):
        with tempfile.TemporaryDirectory() as td:
            _apk, app_dir, cfg = self._workdir(Path(td))
            C.write_json(app_dir / "sca.json", {
                "package": "com.example.app",
                "findings": [],
                "db_state": "1/1 dependencies carry package identifiers; "
                            "osv: queried (offline db; 0 finding(s)); "
                            "osv db truncated: cap reached",
                "osv_db_health": {"status": "truncated", "reasons": ["cap reached"]},
            })
            st = COV.stage_status(app_dir, cfg=cfg)
            self.assertEqual(st["sca"]["status"], "partial")
            self.assertEqual(st["sca"]["osv_db_health"]["status"], "truncated")
            doc = CE.evaluate_coverage(app_dir, [], package="com.example.app", cfg=cfg)
            self.assertEqual(doc["stages"]["sca"]["osv_db_health"]["status"], "truncated")
            self.assertIn("sca", CE.check_coverage_gate(doc, gate="stage"))

    def test_interrupted_partial_artefact_without_marker_downgrades_and_fails_gate(self):
        with tempfile.TemporaryDirectory() as td:
            _apk, app_dir, cfg = self._workdir(Path(td))
            # No *.status.json markers at all: only the self-declared partial
            # artefacts remain (e.g. direct invocation or lost/older marker).
            C.write_json(app_dir / "mobsf.json", {
                "package": "com.example.app",
                "findings": [],
                "interrupted": "stage deadline exceeded",
                "reason": "the MobSF scan never started",
            })
            C.write_json(app_dir / "sca.json", {
                "package": "com.example.app",
                "findings": [],
                "db_state": "stage deadline exceeded: dependency-check hit budget",
                "interrupted": "stage deadline exceeded",
            })
            st = COV.stage_status(app_dir, cfg=cfg)
            for stage in ("mobsf", "sca"):
                self.assertEqual(st[stage]["status"], "partial", stage)
                self.assertTrue(st[stage].get("interrupted"), stage)
                self.assertIn(stage, COV.missing_stages(st))
            doc = CE.evaluate_coverage(app_dir, [], package="com.example.app", cfg=cfg)
            stage_failures = CE.check_coverage_gate(doc, gate="stage")
            self.assertIn("mobsf", stage_failures)
            self.assertIn("sca", stage_failures)

    def test_denied_network_status_fails_effective_state_and_stage_gate(self):
        self.assertEqual(
            CE._effective_stage_state(
                "mitmproxy",
                {"mitmproxy": {"ran": True, "status": "ok"}},
                {"mitmproxy": {"status": "denied_network"}},
            ),
            "denied_network",
        )
        self.assertEqual(
            CE._effective_stage_state(
                "mitmproxy",
                {"mitmproxy": {"ran": True, "status": "denied_network"}},
                {},
            ),
            "denied_network",
        )
        doc = {
            "stages": {"inventory": {"ran": True, "stale": False}},
            "stage_outcomes": {
                "mitmproxy": {"ran": True, "stale": False, "status": "denied_network"},
            },
            "artefact_health": {"integrity_ok": True, "integrity_failures": []},
        }
        failures = CE.check_coverage_gate(
            doc, gate="stage", required_stages=["inventory", "mitmproxy"],
        )
        self.assertEqual(failures, ["mitmproxy"])

    def test_integrity_failure_scoped_to_required_stages_in_gate_and_report(self):
        with tempfile.TemporaryDirectory() as td:
            apk, app_dir, cfg = self._workdir(Path(td))
            C.write_json(app_dir / "sbom.cdx.json", {"components": []})
            # A corrupt *optional* stage artefact fails the run's integrity
            # contract (exit 1, unchanged) but not the profile's stage gate.
            C.write_json(app_dir / "sca.json", "not an object")
            self.assertEqual(self._gate(apk, cfg, coverage_profile="android_static"), 1)
            self.assertEqual(self._gate(apk, cfg), 4)
            # A corrupt *required* stage artefact fails the profile gate (4)
            # ahead of the integrity exit.
            C.write_json(app_dir / "sca.json", {"package": "com.example.app", "findings": []})
            C.write_json(app_dir / "static.json", "not an object")
            self.assertEqual(self._gate(apk, cfg, coverage_profile="android_static"), 4)

    def test_profile_metadata_reaches_coverage_json_and_report_context(self):
        with tempfile.TemporaryDirectory() as td:
            apk, app_dir, cfg = self._workdir(Path(td))
            profile = COV.resolve_profile("android_static", cfg=cfg)
            required = COV.required_stages_for(profile, "android")
            _, doc = CE.write_coverage(
                app_dir, [], package="com.example.app",
                coverage_profile=profile, cfg=cfg,
            )
            self.assertEqual(doc["profile"]["name"], "android_static")
            self.assertEqual(doc["profile"]["required"], required)
            self.assertNotIn("profile", CE.evaluate_coverage(app_dir, [], package="com.example.app"))
            # The report context carries the sanitized record too.
            res = R.render_app(apk, cfg=cfg, fmt="markdown",
                               coverage_profile=profile, required_stages=required)
            doc_json = R.build_json_report_doc(
                apk, cfg=cfg, compact_json=True,
                coverage_profile=profile, required_stages=required,
            )
            self.assertEqual(doc_json["coverage"]["profile"]["name"], "android_static")
            self.assertIn("required_for_target", doc_json["coverage"]["profile"])
            del res

    def test_cli_flags_reach_the_report_stage_and_unknown_profile_exits_two(self):
        with mock.patch("lib.report.run", return_value=0) as mock_run:
            with mock.patch.object(CLI, "targets", return_value=[Path("app.apk")]):
                rc = CLI.main(["report", "--fail-on-coverage",
                               "--coverage-profile", "android_static"])
        self.assertEqual(rc, 0)
        self.assertEqual(mock_run.call_args.kwargs["coverage_profile"], "android_static")

        with mock.patch("lib.report.run", return_value=0) as mock_run:
            with mock.patch.object(CLI, "targets", return_value=[Path("app.apk")]):
                rc = CLI.main(["all", "--skip", "inventory", "--skip", "static",
                               "--skip", "apkid", "--skip", "sca", "--skip", "sbom",
                               "--skip", "mobsf", "--skip", "dynamic",
                               "--fail-on-coverage", "--coverage-profile", "full_local"])
        self.assertEqual(rc, 0)
        self.assertEqual(mock_run.call_args.kwargs["coverage_profile"], "full_local")

        # A typo fails the CLI with exit 2 before any stage work.
        with mock.patch.object(CLI, "targets", return_value=[Path("app.apk")]):
            with self.assertRaises(SystemExit) as cm:
                CLI.main(["report", "--coverage-profile", "nope"])
            self.assertEqual(cm.exception.code, 2)

    def test_unhealthy_dynamic_artefact_omits_dynamic_coverage_in_every_format(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk, app_dir, cfg = self._workdir(root)
            (app_dir / "dynamic").mkdir(exist_ok=True)
            # Parseable JSON dict carrying coverage metrics but missing the
            # required list-valued ``findings`` key (fails artifact_health).
            C.write_json(app_dir / "dynamic" / "findings.json", {
                "package": "com.example.app",
                "exercise_coverage": {
                    "mode": "deep",
                    "counts": {"activities_exercised": 2},
                    "targets_discovered": {"activities": 4},
                },
            })
            md_res = R.render_app(apk, cfg=cfg, fmt="markdown")
            md = md_res.path.read_text(encoding="utf-8")
            self.assertIn("| dynamic | error (", md)
            self.assertNotIn("Dynamic Runtime & Exercise Coverage", md)

            cov = C.read_json(app_dir / "coverage.json")
            self.assertNotIn("dynamic", cov)

            full_res = R.render_app(apk, cfg=cfg, fmt="json")
            full_doc = json.loads(full_res.path.read_text(encoding="utf-8"))
            self.assertNotIn("dynamic_coverage", full_doc.get("metadata", {}))

            non_compact = R.build_json_report_doc(apk, cfg=cfg, compact_json=False)
            self.assertNotIn("dynamic_coverage", non_compact.get("metadata", {}))

            compact = R.build_json_report_doc(apk, cfg=cfg, compact_json=True)
            self.assertNotIn("dynamic", compact.get("coverage", {}))

            # A healthy dynamic/findings.json paired with a newer failure
            # marker must likewise omit dynamic coverage across every mode.
            C.write_json(app_dir / "dynamic" / "findings.json", {
                "package": "com.example.app",
                "findings": [],
                "exercise_coverage": {
                    "mode": "deep",
                    "counts": {"activities_exercised": 2},
                    "targets_discovered": {"activities": 4},
                },
            })
            C.record_stage_status(app_dir, "dynamic", "error", "frida crashed", cfg=cfg)
            self.assertNotIn(
                "dynamic_coverage",
                R.build_json_report_doc(apk, cfg=cfg, compact_json=False).get("metadata", {}),
            )
            self.assertNotIn(
                "dynamic",
                R.build_json_report_doc(apk, cfg=cfg, compact_json=True).get("coverage", {}),
            )
