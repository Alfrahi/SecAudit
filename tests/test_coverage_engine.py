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
from lib import report as R
from lib import rules_code as RC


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
