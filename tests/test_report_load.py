"""Unit tests for manual verification sidecar loading, merging, and ``verify`` CLI."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_ROOT = Path(__file__).resolve().parent.parent
_AUDIT = _ROOT / "audit"
if str(_AUDIT) not in sys.path:
    sys.path.insert(0, str(_AUDIT))

import audit as CLI  # noqa: E402
from lib import common as C  # noqa: E402
from lib import report_common as RC  # noqa: E402
from lib import report_load as RL  # noqa: E402


class TestVerificationSidecar(unittest.TestCase):
    """Tests for ``verification.json`` sidecar loading, application, and CLI."""

    def test_default_config_disables_verification_merge(self):
        self.assertFalse(C.default_config()["report"]["verification_enabled"])

    def test_load_sidecar_missing_malformed_and_invalid_entries(self):
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td)
            self.assertEqual(RL.load_verification_sidecar(wd), {})
            p = wd / RC.VERIFICATION_SIDECAR_NAME
            p.write_text("not-json", encoding="utf-8")
            self.assertEqual(RL.load_verification_sidecar(wd), {})
            p.write_text(json.dumps({
                "schema_version": "verification-v1",
                "entries": {
                    "abc123": {"state": "manually_validated", "exploitability": "proven", "by": "alice"},
                    "rt1": {"state": "runtime_corroborated"},
                    "rt2": {"state": "runtime_refuted"},
                    "bad1": {"state": "not_a_real_state"},
                    "bad2": "not-a-dict",
                    "": {"state": "manually_refuted"},
                },
            }), encoding="utf-8")
            loaded = RL.load_verification_sidecar(wd)
            self.assertEqual(list(loaded.keys()), ["abc123"])
            self.assertEqual(loaded["abc123"]["state"], "manually_validated")
            self.assertEqual(loaded["abc123"]["exploitability"], "proven")
            # Wrong schema_version is rejected with a warning.
            p.write_text(json.dumps({"schema_version": "verification-v99", "entries": {"a": {"state": "manually_validated"}}}), encoding="utf-8")
            with mock.patch.object(C, "warn") as warn_mock:
                self.assertEqual(RL.load_verification_sidecar(wd), {})
                warn_mock.assert_called()

    def test_apply_sidecar_by_finding_id_preserves_id_and_defaults_unverified(self):
        findings = [
            {"finding_id": "id1", "rule_id": "CRYPTO-ECB", "severity": "high"},
            {"finding_id": "id2", "rule_id": "NET-CLEARTEXT", "severity": "medium"},
        ]
        sidecar = {
            "id1": {
                "state": "manually_validated",
                "exploitability": "likely",
                "reason": "confirmed in lab",
                "by": "bob",
                "date": "2026-12-29T00:00:00Z",
            }
        }
        RL.apply_verification_sidecar(findings, sidecar)
        self.assertEqual(findings[0]["finding_id"], "id1")
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["verification_state"], "manually_validated")
        self.assertEqual(findings[0]["exploitability"], "likely")
        self.assertEqual(findings[0]["verification"]["by"], "bob")
        self.assertEqual(findings[1]["verification_state"], "unverified")

    def test_apply_sidecar_entity_rule_fallback(self):
        findings = [
            {"finding_id": "new_id", "rule_id": "STORE-PLAINTEXT", "entity": {"join_id": "ent:Prefs"}},
        ]
        sidecar = {
            "old_id": {
                "state": "manually_refuted",
                "entity": "ent:Prefs",
                "rule_id": "STORE-PLAINTEXT",
            }
        }
        RL.apply_verification_sidecar(findings, sidecar)
        self.assertEqual(findings[0]["verification_state"], "manually_refuted")
        # Ambiguous (entity, rule_id) collisions are skipped rather than guessing.
        ambig_findings = [
            {"finding_id": "new_id2", "rule_id": "CRYPTO-ECB", "entity": {"join_id": "ent:Crypto"}},
        ]
        ambig_sidecar = {
            "id_a": {"state": "manually_validated", "entity": "ent:Crypto", "rule_id": "CRYPTO-ECB"},
            "id_b": {"state": "manually_refuted", "entity": "ent:Crypto", "rule_id": "CRYPTO-ECB"},
        }
        RL.apply_verification_sidecar(ambig_findings, ambig_sidecar)
        self.assertEqual(ambig_findings[0]["verification_state"], "unverified")

    def test_verify_cli_persists_sidecar_and_global_position(self):
        p = CLI.build_parser()
        a1 = p.parse_args([
            "--strict", "verify", "--apk", "apks/demo.apk",
            "--finding-id", "deadbeef01234567", "--state", "verified",
            "--exploitability", "proven", "--reason", "reproduced", "--by", "qa",
        ])
        a2 = p.parse_args([
            "verify", "--apk", "apks/demo.apk",
            "--finding-id", "deadbeef01234567", "--state", "verified", "--strict",
        ])
        self.assertTrue(a1.strict)
        self.assertTrue(a2.strict)
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td) / "com.example.demo"
            with mock.patch.object(C, "workdir_for", return_value=wd):
                rc = CLI._run_verify(a1, cfg={})
            self.assertEqual(rc, 0)
            out_path = wd / RC.VERIFICATION_SIDECAR_NAME
            self.assertTrue(out_path.is_file())
            data = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(data["schema_version"], "verification-v1")
            entry = data["entries"]["deadbeef01234567"]
            self.assertEqual(entry["state"], "manually_validated")
            self.assertEqual(entry["exploitability"], "proven")
            self.assertEqual(entry["reason"], "reproduced")
            self.assertEqual(entry["by"], "qa")

    def test_verify_cli_rejects_empty_id_and_invalid_values(self):
        ns = mock.MagicMock(
            apk="apks/demo.apk", finding_id="   ", state="verified",
            exploitability=None, reason="", verified_by="", entity="", rule_id="",
        )
        self.assertEqual(CLI._run_verify(ns, cfg={}), 2)
        ns.finding_id = "abc123"
        ns.state = "invalid-state"
        self.assertEqual(CLI._run_verify(ns, cfg={}), 2)
        ns.state = "verified"
        ns.exploitability = "invalid-expl"
        self.assertEqual(CLI._run_verify(ns, cfg={}), 2)
        # Existing corrupt sidecar is never silently overwritten.
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td) / "com.example.demo"
            wd.mkdir(parents=True)
            sidecar_path = wd / RC.VERIFICATION_SIDECAR_NAME
            sidecar_path.write_text("{corrupt", encoding="utf-8")
            ns.exploitability = None
            with mock.patch.object(C, "workdir_for", return_value=wd):
                self.assertEqual(CLI._run_verify(ns, cfg={}), 2)
            self.assertEqual(sidecar_path.read_text(encoding="utf-8"), "{corrupt")


class TestZapSupersededCaptureGuard(unittest.TestCase):
    """Ensure superseded ZAP captures are quarantined while standalone exports load."""

    def _base_workdir(self, root: Path, *, zap_doc: dict, dyn_doc: dict | None = None,
                      zap_status: dict | None = None, dyn_status: dict | None = None) -> Path:
        wd = root / "work" / "com.example.demo"
        (wd / "dynamic" / "zap").mkdir(parents=True)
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

    def test_zap_superseded_by_newer_run_or_failing_marker_but_standalone_loads(self):
        import os

        # 1. Standalone export (no dynamic run) loads normally.
        with tempfile.TemporaryDirectory() as td:
            wd = self._base_workdir(Path(td), zap_doc=self._zap_doc(
                run_id="run-1", ended_at="2026-01-01T10:00:00+0000",
            ))
            with mock.patch.object(C, "work_dir", return_value=Path(td) / "work"):
                findings, diag = RL.load_findings_with_diagnostics("com.example.demo")
            self.assertEqual(len(findings), 1)
            self.assertEqual(diag["artefacts"]["dynamic/zap/zap_passive.json"]["status"], "ok")

        # 2. Newer dynamic/findings.json (no generated_at, mtime newer) with
        # different run_id supersedes older capture.
        with tempfile.TemporaryDirectory() as td:
            wd = self._base_workdir(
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
            with mock.patch.object(C, "work_dir", return_value=Path(td) / "work"):
                findings, diag = RL.load_findings_with_diagnostics("com.example.demo")
            self.assertEqual(findings, [])
            self.assertEqual(diag["artefacts"]["dynamic/zap/zap_passive.json"]["status"], "stale_target")

        # 3. Same run_id loads cleanly even when dynamic/findings.json is newer.
        with tempfile.TemporaryDirectory() as td:
            wd = self._base_workdir(
                Path(td),
                zap_doc=self._zap_doc(run_id="run-1", ended_at="2026-01-01T10:00:00+0000"),
                dyn_doc={
                    "package": "com.example.demo",
                    "findings": [],
                    "assessment": {
                        "target": {"package": "com.example.demo", "sha256": "a" * 64},
                        "run": {"run_id": "run-1", "started_at": "2026-01-01T10:00:00+0000"},
                    },
                },
            )
            os.utime(wd / "dynamic" / "zap" / "zap_passive.json", (1000, 1000))
            os.utime(wd / "dynamic" / "findings.json", (2000, 2000))
            with mock.patch.object(C, "work_dir", return_value=Path(td) / "work"):
                findings, diag = RL.load_findings_with_diagnostics("com.example.demo")
            self.assertEqual(len(findings), 1)
            self.assertEqual(diag["artefacts"]["dynamic/zap/zap_passive.json"]["status"], "ok")

        # 4. Newer failing zap.status.json or dynamic.status.json marker
        # supersedes older capture (including same-second tie broken by mtime).
        for marker_key, marker_name in (("zap_status", "zap.status.json"), ("dyn_status", "dynamic.status.json")):
            with self.subTest(marker=marker_name), tempfile.TemporaryDirectory() as td:
                wd = self._base_workdir(
                    Path(td),
                    zap_doc=self._zap_doc(run_id="run-1", ended_at="2026-01-01T10:00:00+0000"),
                    **{marker_key: {
                        "status": "error",
                        "reason": "run aborted",
                        "recorded_at": "2026-01-01T10:00:00+0000",
                    }},
                )
                os.utime(wd / "dynamic" / "zap" / "zap_passive.json", (1000, 1000))
                os.utime(wd / marker_name, (1005, 1005))
                with mock.patch.object(C, "work_dir", return_value=Path(td) / "work"):
                    findings, diag = RL.load_findings_with_diagnostics("com.example.demo")
                self.assertEqual(findings, [])
                self.assertEqual(diag["artefacts"]["dynamic/zap/zap_passive.json"]["status"], "stale_target")

        # 5. Foreign-target dynamic/findings.json must NOT quarantine a valid
        # current-target zap_passive.json.
        with tempfile.TemporaryDirectory() as td:
            wd = self._base_workdir(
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
            with mock.patch.object(C, "work_dir", return_value=Path(td) / "work"):
                findings, diag = RL.load_findings_with_diagnostics("com.example.demo")
            self.assertEqual(len(findings), 1)
            self.assertEqual(diag["artefacts"]["dynamic/zap/zap_passive.json"]["status"], "ok")
            self.assertEqual(diag["artefacts"]["dynamic/findings.json"]["status"], "stale_target")


    def test_failing_dynamic_marker_does_not_quarantine_completed_same_run_capture(self):
        import os

        # 1. A completed-export ZAP marker (ok) written by the same dynamic
        # invocation protects the capture from that invocation's later
        # dynamic-phase failure (partial persist, post-export error).
        with tempfile.TemporaryDirectory() as td:
            wd = self._base_workdir(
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
            with mock.patch.object(C, "work_dir", return_value=Path(td) / "work"):
                findings, diag = RL.load_findings_with_diagnostics("com.example.demo")
            self.assertEqual(len(findings), 1)
            self.assertEqual(diag["artefacts"]["dynamic/zap/zap_passive.json"]["status"], "ok")

        # 2. A truncated same-run capture (partial marker) is protected the
        # same way: its incompleteness is disclosed on the marker, and a
        # failing dynamic marker from the same invocation must not turn it
        # into "superseded" evidence.
        with tempfile.TemporaryDirectory() as td:
            wd = self._base_workdir(
                Path(td),
                zap_doc=self._zap_doc(run_id="run-1", ended_at="2026-01-01T10:00:00+0000"),
                zap_status={
                    "status": "partial",
                    "reason": "ZAP alerts export incomplete/truncated: pagination aborted",
                    "recorded_at": "2026-01-01T10:00:00+0000",
                },
                dyn_status={
                    "status": "error",
                    "reason": "dynamic results were only partially persisted",
                    "recorded_at": "2026-01-01T10:00:01+0000",
                },
            )
            os.utime(wd / "dynamic" / "zap" / "zap_passive.json", (1000, 1000))
            os.utime(wd / "dynamic.status.json", (2000, 2000))
            with mock.patch.object(C, "work_dir", return_value=Path(td) / "work"):
                findings, diag = RL.load_findings_with_diagnostics("com.example.demo")
            self.assertEqual(len(findings), 1)
            self.assertEqual(diag["artefacts"]["dynamic/zap/zap_passive.json"]["status"], "ok")

        # 3. Supersession is preserved for a genuinely newer failed attempt:
        # an error ZAP marker still quarantines the earlier capture.
        with tempfile.TemporaryDirectory() as td:
            wd = self._base_workdir(
                Path(td),
                zap_doc=self._zap_doc(run_id="run-1", ended_at="2026-01-01T10:00:00+0000"),
                zap_status={
                    "status": "error",
                    "reason": "passive proxy export failed; no ZAP artefact was written",
                    "recorded_at": "2026-01-01T10:05:00+0000",
                },
                dyn_status={
                    "status": "error",
                    "reason": "instrumentation failed",
                    "recorded_at": "2026-01-01T10:05:01+0000",
                },
            )
            os.utime(wd / "dynamic" / "zap" / "zap_passive.json", (1000, 1000))
            os.utime(wd / "zap.status.json", (2000, 2000))
            os.utime(wd / "dynamic.status.json", (2005, 2005))
            with mock.patch.object(C, "work_dir", return_value=Path(td) / "work"):
                findings, diag = RL.load_findings_with_diagnostics("com.example.demo")
            self.assertEqual(findings, [])
            self.assertEqual(diag["artefacts"]["dynamic/zap/zap_passive.json"]["status"], "stale_target")


if __name__ == "__main__":
    unittest.main()
