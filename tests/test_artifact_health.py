"""Artefact-health contract: strict stage-artefact reading, loader diagnostics,
and fail-closed report/coverage behavior for unusable evidence."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))

from lib import artifact_health as AH  # noqa: E402
from lib import common as C  # noqa: E402
from lib import coverage as COV  # noqa: E402
from lib import coverage_engine as CE  # noqa: E402
from lib import report as R  # noqa: E402


def _write(base: Path, rel: str, payload) -> Path:
    path = base / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(payload, (dict, list)):
        path.write_text(json.dumps(payload), encoding="utf-8")
    else:
        path.write_text(payload, encoding="utf-8")
    return path


def _valid_finding(rid: str = "CRYPTO-ECB", **overrides):
    finding = {
        "rule_id": rid,
        "title": f"Weak cipher {rid}",
        "severity": "high",
        "masvs": "MASVS-CRYPTO-1",
        "confidence": "likely",
        "evidence": "AES/ECB mode",
        "location": "Crypto.java:10",
        "source": "static",
    }
    finding.update(overrides)
    return finding


class TestStrictArtefactReader(unittest.TestCase):
    """read_artefact distinguishes every health status and never follows symlinks."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.base = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_ok_and_valid_empty_and_missing(self):
        health, data = AH.read_artefact(self.base, "static.json")
        self.assertEqual(health["status"], "missing")
        self.assertIsNone(data)

        _write(self.base, "static.json", {"package": "p", "findings": [_valid_finding()]})
        health, data = AH.read_artefact(self.base, "static.json")
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["declared"], 1)
        self.assertEqual(health["accepted"], None)
        self.assertEqual(data["package"], "p")

        _write(self.base, "static.json", {"package": "p", "findings": []})
        health, data = AH.read_artefact(self.base, "static.json")
        self.assertEqual(health["status"], "valid_empty")
        self.assertEqual(health["declared"], 0)

    def test_object_only_artefact_needs_no_list_key(self):
        _write(self.base, "inventory.json", {"package": "p"})
        health, data = AH.read_artefact(self.base, "inventory.json", list_key=None)
        self.assertEqual(health["status"], "ok")
        self.assertIsNone(health["declared"])
        self.assertEqual(data["package"], "p")

    def test_truncated_json_is_invalid_with_capped_reason(self):
        _write(self.base, "static.json", '{"findings": [{"rule_id": "A"')
        health, data = AH.read_artefact(self.base, "static.json")
        self.assertEqual(health["status"], "invalid")
        self.assertIn("invalid JSON", health["reason"])
        self.assertLessEqual(len(health["reason"]), AH.REASON_MAX_CHARS)
        self.assertIsNone(data)

    def test_wrong_root_object_is_invalid(self):
        _write(self.base, "static.json", "[1, 2, 3]")
        health, _ = AH.read_artefact(self.base, "static.json")
        self.assertEqual(health["status"], "invalid")
        self.assertIn("root is not a JSON object", health["reason"])

    def test_missing_or_non_list_findings_key_is_invalid(self):
        _write(self.base, "static.json", {"package": "p"})
        health, _ = AH.read_artefact(self.base, "static.json")
        self.assertEqual(health["status"], "invalid")
        _write(self.base, "static.json", {"findings": {"a": 1}})
        health, _ = AH.read_artefact(self.base, "static.json")
        self.assertEqual(health["status"], "invalid")
        self.assertIn("'findings'", health["reason"])

    def test_non_utf8_and_deep_nesting_are_invalid(self):
        (self.base / "static.json").write_bytes(b'{"findings": ["\xff\xfe"]}')
        health, _ = AH.read_artefact(self.base, "static.json")
        self.assertEqual(health["status"], "invalid")
        self.assertIn("UTF-8", health["reason"])

        deep = "[" * 60_000 + "]" * 60_000
        _write(self.base, "deep.json", deep)
        health, _ = AH.read_artefact(self.base, "deep.json", list_key=None)
        self.assertEqual(health["status"], "invalid")
        self.assertIn("nesting too deep", health["reason"])

    def test_oversized_artefact_is_rejected_before_parsing(self):
        big = {"findings": [_valid_finding() for _ in range(50)]}
        _write(self.base, "static.json", big)
        health, data = AH.read_artefact(self.base, "static.json", max_bytes=32)
        self.assertEqual(health["status"], "invalid")
        self.assertIn("byte", health["reason"])
        self.assertIsNone(data)

    def test_item_limit_is_enforced(self):
        _write(self.base, "static.json", {"findings": [_valid_finding() for _ in range(10)]})
        health, _ = AH.read_artefact(self.base, "static.json", max_items=5)
        self.assertEqual(health["status"], "invalid")
        self.assertIn("item limit", health["reason"])

    def test_symlinked_artefact_is_refused_without_following(self):
        outside_dir = Path(tempfile.mkdtemp())
        try:
            outside = outside_dir / "secret.json"
            outside.write_text('{"findings": [{"rule_id": "EXTERNAL"}]}', encoding="utf-8")
            (self.base / "static.json").symlink_to(outside)
            health, data = AH.read_artefact(self.base, "static.json")
            self.assertEqual(health["status"], "invalid")
            self.assertIn("symlinked", health["reason"])
            self.assertIsNone(data)

            # A symlinked intermediate directory must be refused the same way.
            real = outside_dir / "real_dynamic"
            real.mkdir()
            (real / "findings.json").write_text('{"findings": []}', encoding="utf-8")
            (self.base / "dynamic").symlink_to(real)
            health, data = AH.read_artefact(self.base, "dynamic/findings.json")
            self.assertEqual(health["status"], "invalid")
            self.assertIn("symlinked", health["reason"])
            self.assertIsNone(data)
        finally:
            shutil.rmtree(outside_dir, ignore_errors=True)

    def test_non_regular_file_is_unreadable(self):
        (self.base / "static.json").mkdir()
        health, _ = AH.read_artefact(self.base, "static.json")
        self.assertEqual(health["status"], "unreadable")

    def test_reason_is_redacted_and_capped(self):
        long_reason = "token " + "x" * 1000
        capped = AH.cap_reason(long_reason)
        self.assertLessEqual(len(capped), AH.REASON_MAX_CHARS)
        secret = "ghp_1234567890abcdef1234567890abcdef1234"
        redacted = AH.cap_reason(f"leak {secret} in evidence")
        self.assertNotIn(secret, redacted)
        self.assertIn("[REDACTED]", redacted)


class TestLoaderDiagnostics(unittest.TestCase):
    """load_findings_with_diagnostics records health and never reads malformed evidence as clean."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir()
        self.slug = "com.example.health"
        self.base = self.work / self.slug
        self.base.mkdir()
        (self.base / "apk.path").write_text(str(self.root / "app.apk"), encoding="utf-8")
        _write(self.base, "inventory.json", {"package": self.slug, "sha256": "abc"})
        self.cfg = C.Config({"paths": {"work": str(self.work), "reports": str(self.root / "reports")}})

    def tearDown(self):
        self.td.cleanup()

    def _load(self):
        # The loader is a pure read+diagnose; report drivers persist the
        # returned document (best-effort) — mirror that here where a test
        # asserts on the persisted artefact.
        findings, doc = R.load_findings_with_diagnostics(self.slug, cfg=self.cfg)
        AH.persist_health_document(self.base, doc)
        return findings, doc

    def test_valid_empty_artefact_stays_valid_and_healthy(self):
        _write(self.base, "static.json", {"package": self.slug, "findings": []})
        findings, doc = self._load()
        self.assertEqual(findings, [])
        rec = doc["artefacts"]["static.json"]
        self.assertEqual(rec["status"], "valid_empty")
        self.assertTrue(doc["integrity_ok"])
        self.assertEqual(doc["integrity_failures"], [])
        persisted = json.loads((self.base / "artefact_health.json").read_text(encoding="utf-8"))
        self.assertTrue(persisted["integrity_ok"])

    def test_load_findings_compat_wrapper_returns_just_the_list(self):
        _write(self.base, "static.json", {"package": self.slug, "findings": [_valid_finding()]})
        findings = R.load_findings(self.slug, cfg=self.cfg)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "CRYPTO-ECB")

    def test_load_findings_is_read_only(self):
        # The compatibility wrapper must not gain a persistence side effect.
        _write(self.base, "static.json", {"package": self.slug, "findings": [_valid_finding()]})
        R.load_findings(self.slug, cfg=self.cfg)
        self.assertFalse((self.base / "artefact_health.json").exists())

    def test_malformed_core_artefact_is_recorded_not_clean(self):
        for rel, payload in (
            ("static.json", '{"findings": [{"rule_id": '),
            ("sca.json", '{"findings": "nope"}'),
            ("mobsf.json", "[1, 2, 3]"),
            ("dynamic/findings.json", {"schema_version": "1.0"}),
            ("dynamic/zap/zap_passive.json", {"schema_version": "1.0", "alerts": None}),
        ):
            with self.subTest(rel=rel):
                for stale in self.base.glob("artefact_health.json"):
                    stale.unlink()
                _write(self.base, rel, payload)
                findings, doc = self._load()
                self.assertEqual(findings, [])
                rec = doc["artefacts"][rel]
                self.assertEqual(rec["status"], "invalid")
                self.assertFalse(doc["integrity_ok"])
                self.assertTrue(any(rel in f for f in doc["integrity_failures"]))
                # The persisted document carries the same verdict.
                persisted = json.loads(
                    (self.base / "artefact_health.json").read_text(encoding="utf-8")
                )
                self.assertFalse(persisted["integrity_ok"])
                self.assertIn(rel, persisted["integrity_failures"][0])
                # Remove the artefact again so the next subTest starts clean.
                (self.base / rel).unlink()

    def test_all_invalid_findings_fail_integrity_with_counts(self):
        _write(self.base, "static.json", {"package": self.slug, "findings": [
            {"title": "No rule id", "severity": "high", "confidence": "likely"},
            {"rule_id": "BROKEN", "title": "Bad sev", "severity": "bogus"},
            {"rule_id": "", "title": "Empty id", "severity": "high"},
        ]})
        findings, doc = self._load()
        self.assertEqual(findings, [])
        rec = doc["artefacts"]["static.json"]
        self.assertEqual(rec["status"], "rejected")
        self.assertEqual(rec["declared"], 3)
        self.assertEqual(rec["accepted"], 0)
        self.assertEqual(rec["rejected"], 3)
        self.assertTrue(rec["reason"])
        self.assertFalse(doc["integrity_ok"])
        self.assertEqual(doc["totals"]["rejected"], 3)
        persisted = json.loads((self.base / "artefact_health.json").read_text(encoding="utf-8"))
        self.assertFalse(persisted["integrity_ok"])

    def test_partly_invalid_findings_persist_accepted_and_rejected_counts(self):
        _write(self.base, "static.json", {"package": self.slug, "findings": [
            _valid_finding("CRYPTO-ECB"),
            {"rule_id": "BROKEN", "title": "Bad severity", "severity": "extreme"},
        ]})
        findings, doc = self._load()
        self.assertEqual(len(findings), 1)
        rec = doc["artefacts"]["static.json"]
        self.assertEqual(rec["status"], "partial")
        self.assertEqual(rec["accepted"], 1)
        self.assertEqual(rec["rejected"], 1)
        self.assertIn("1 of 2", rec["reason"])
        self.assertTrue(doc["integrity_ok"])
        persisted = json.loads((self.base / "artefact_health.json").read_text(encoding="utf-8"))
        self.assertEqual(persisted["artefacts"]["static.json"]["rejected"], 1)

    def test_plugin_artefact_wrong_shape_fails_integrity(self):
        _write(self.base, "findings.apkid.json", "not json at all")
        findings, doc = self._load()
        self.assertEqual(findings, [])
        rec = doc["artefacts"]["findings.apkid.json"]
        self.assertEqual(rec["status"], "invalid")
        self.assertTrue(rec["core"])
        self.assertFalse(doc["integrity_ok"])

    def test_plugin_findings_load_through_diagnostics(self):
        _write(self.base, "findings.rizin.json", {
            "engine": "rizin",
            "findings": [_valid_finding("RIZIN-TEST", source="rizin")],
        })
        findings, doc = self._load()
        self.assertEqual(len(findings), 1)
        rec = doc["artefacts"]["findings.rizin.json"]
        self.assertEqual(rec["status"], "ok")
        self.assertEqual(rec["accepted"], 1)

    def test_missing_core_artefact_is_coverage_fact_not_failure(self):
        findings, doc = self._load()
        self.assertEqual(findings, [])
        self.assertTrue(doc["integrity_ok"])
        self.assertEqual(doc["artefacts"]["static.json"]["status"], "missing")

    def test_malformed_inventory_is_metadata_only(self):
        _write(self.base, "inventory.json", "{corrupt")
        _write(self.base, "static.json", {"package": self.slug, "findings": [_valid_finding()]})
        findings, doc = self._load()
        self.assertEqual(len(findings), 1)
        self.assertEqual(doc["artefacts"]["inventory.json"]["status"], "invalid")
        # Metadata loss degrades the report, it is not a findings-evidence failure.
        self.assertFalse(doc["artefacts"]["inventory.json"]["core"])
        self.assertTrue(doc["integrity_ok"])

    def test_read_json_stays_permissive_for_optional_callers(self):
        path = _write(self.base, "optional.json", "{corrupt")
        self.assertIsNone(C.read_json(path))
        self.assertEqual(C.read_json(path, {"default": True}), {"default": True})

    def test_zap_capture_identity_mismatch_records_stale_target(self):
        _write(self.base, "dynamic/zap/zap_passive.json", {
            "schema_version": "1.0",
            "alerts": [{"alert": "Cookie No HttpOnly", "risk": "Low",
                        "url": "https://app.example.com/", "evidence": "cookie"}],
            "capture": {"target": {"package": "com.other.app"}},
        })
        findings, doc = self._load()
        zap_findings = [f for f in findings if str(f.get("rule_id", "")).startswith("ZAP-")]
        self.assertEqual(zap_findings, [])
        rec = doc["artefacts"]["dynamic/zap/zap_passive.json"]
        self.assertEqual(rec["status"], "stale_target")
        self.assertEqual(rec["dropped"], 1)
        # A different target's capture is an attribution drop, not corruption.
        self.assertTrue(doc["integrity_ok"])

    def test_zap_alerts_validate_and_count(self):
        _write(self.base, "dynamic/zap/zap_passive.json", {
            "schema_version": "1.0",
            "alerts": [
                {"alert": "Cookie No HttpOnly", "risk": "Low",
                 "url": "https://app.example.com/login", "evidence": "cookie"},
                {"risk": "High", "url": "https://app.example.com/x"},
            ],
        })
        findings, doc = self._load()
        zap_findings = [f for f in findings if str(f.get("rule_id", "")).startswith("ZAP-")]
        self.assertEqual(len(zap_findings), 1)
        rec = doc["artefacts"]["dynamic/zap/zap_passive.json"]
        self.assertEqual(rec["status"], "partial")
        self.assertEqual(rec["accepted"], 1)
        self.assertEqual(rec["rejected"], 1)


class TestCoverageHealth(unittest.TestCase):
    """Stage coverage and the coverage gate treat unusable artefacts as failures."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.slug = "com.example.health"
        self.base = self.work / self.slug
        self.base.mkdir(parents=True)

    def tearDown(self):
        self.td.cleanup()

    def test_stage_status_downgrades_malformed_artefact_to_error(self):
        _write(self.base, "static.json", '{"findings": [{"rule_id": ')
        status = COV.stage_status(self.base)
        entry = status["static"]
        self.assertFalse(entry["ran"])
        self.assertEqual(entry["status"], "error")
        self.assertIn("invalid JSON", entry["reason"])
        self.assertEqual(entry["findings"], 0)
        self.assertEqual(entry["health"]["status"], "invalid")
        self.assertIn("static", COV.missing_stages(status))
        self.assertIn("| static | error (", COV.coverage_table(status))

    def test_stage_status_keeps_healthy_and_empty_artefacts(self):
        _write(self.base, "static.json", {"package": "p", "findings": [_valid_finding()]})
        _write(self.base, "dynamic/zap/zap_passive.json", {"alerts": []})
        status = COV.stage_status(self.base)
        self.assertTrue(status["static"]["ran"])
        self.assertEqual(status["static"]["findings"], 1)
        self.assertTrue(status["zap"]["ran"])
        self.assertEqual(status["zap"]["findings"], 0)
        self.assertEqual(status["zap"]["health"]["status"], "valid_empty")

    def test_symlinked_stage_artefact_is_error_not_clean(self):
        outside_dir = Path(tempfile.mkdtemp())
        try:
            outside = outside_dir / "static.json"
            outside.write_text('{"findings": [{"rule_id": "X"}]}', encoding="utf-8")
            (self.base / "static.json").symlink_to(outside)
            status = COV.stage_status(self.base)
            self.assertFalse(status["static"]["ran"])
            self.assertEqual(status["static"]["status"], "error")
            self.assertIn("symlinked", status["static"]["reason"])
        finally:
            shutil.rmtree(outside_dir, ignore_errors=True)

    def test_evaluate_coverage_records_artefact_health(self):
        _write(self.base, "static.json", '{"findings": [')
        doc = CE.evaluate_coverage(self.base, [])
        health = doc["artefact_health"]
        self.assertFalse(health["integrity_ok"])
        self.assertTrue(any("static.json" in f for f in health["integrity_failures"]))
        failures = CE.check_coverage_gate(doc, gate="stage")
        self.assertTrue(any("static.json" in f for f in failures))

    def test_gate_fails_on_fully_rejected_findings_in_every_mode(self):
        _write(self.base, "inventory.json", {"package": self.slug})
        _write(self.base, "static.json", {"package": self.slug, "findings": [
            {"title": "No rule id", "severity": "high", "confidence": "likely"},
        ]})
        _write(self.base, "dynamic/findings.json", {"findings": []})
        cfg = C.Config({"paths": {"work": str(self.work), "reports": str(self.root / "reports")}})
        findings, load_doc = R.load_findings_with_diagnostics(self.slug, cfg=cfg)
        self.assertEqual(findings, [])
        # Mirror the report driver: persist the loader document, then the
        # coverage engine overlays the item-level verdict onto its fresh read.
        AH.persist_health_document(self.base, load_doc)
        doc = CE.evaluate_coverage(self.base, findings)
        # The loader recorded the all-invalid rejection; the overlay must lift
        # it into the coverage document so no gate mode can pass on it.
        health = doc["artefact_health"]
        self.assertFalse(health["integrity_ok"])
        self.assertEqual(health["artefacts"]["static.json"]["status"], "rejected")
        self.assertEqual(health["totals"]["rejected"], 1)
        for mode in ("stage", "control", "test"):
            with self.subTest(mode=mode):
                failures = CE.check_coverage_gate(doc, gate=mode)
                self.assertTrue(any("static.json" in f for f in failures), failures)

    def test_overlay_ignores_snapshot_older_than_artefact(self):
        import time as time_mod
        _write(self.base, "static.json", {"package": self.slug, "findings": [_valid_finding()]})
        stale = {
            "schema_version": AH.HEALTH_SCHEMA_VERSION,
            "artefacts": {
                "static.json": {
                    "artefact": "static.json", "status": "rejected",
                    "reason": "old rejection", "declared": 1,
                    "accepted": 0, "rejected": 1,
                },
            },
            "integrity_ok": False,
            "integrity_failures": ["static.json: rejected (old rejection)"],
        }
        C.write_json(self.base / "artefact_health.json", stale)
        # The artefact was rewritten after the snapshot: the overlay must not
        # resurrect the old rejection.
        future = time_mod.time() + 60
        os.utime(self.base / "static.json", (future, future))
        doc = AH.load_health_document(self.base)
        self.assertTrue(doc["integrity_ok"])
        self.assertEqual(doc["artefacts"]["static.json"]["status"], "ok")

    def test_overlay_applies_loader_item_statuses(self):
        _write(self.base, "static.json", {"package": self.slug, "findings": [_valid_finding()]})
        snap = {
            "schema_version": AH.HEALTH_SCHEMA_VERSION,
            "artefacts": {
                "static.json": {
                    "artefact": "static.json", "status": "partial",
                    "reason": "1 of 2 finding(s) failed validation", "declared": 2,
                    "accepted": 1, "rejected": 1,
                },
            },
            "integrity_ok": True,
            "integrity_failures": [],
        }
        C.write_json(self.base / "artefact_health.json", snap)
        doc = AH.load_health_document(self.base)
        rec = doc["artefacts"]["static.json"]
        self.assertEqual(rec["status"], "partial")
        self.assertEqual(rec["rejected"], 1)
        self.assertTrue(doc["integrity_ok"])

    def test_tampered_snapshot_is_sanitized_not_fatal(self):
        _write(self.base, "static.json", {"package": self.slug, "findings": [_valid_finding()]})
        _write(self.base, "dynamic/zap/zap_passive.json", {"alerts": []})
        snap = {
            "schema_version": AH.HEALTH_SCHEMA_VERSION,
            "artefacts": {
                "static.json": {
                    "artefact": "static.json", "status": "partial", "reason": "r",
                    "declared": 1, "accepted": "many", "rejected": "some",
                },
                "dynamic/zap/zap_passive.json": {
                    "artefact": "dynamic/zap/zap_passive.json", "status": "stale_target",
                    "reason": "other target", "dropped": 3,
                },
            },
            "integrity_ok": True,
            "integrity_failures": [],
        }
        C.write_json(self.base / "artefact_health.json", snap)
        doc = AH.load_health_document(self.base)
        rec = doc["artefacts"]["static.json"]
        # Non-numeric counts are dropped, not crashed on; the item-level
        # status still applies.
        self.assertEqual(rec["status"], "partial")
        self.assertIsNone(rec["accepted"])
        self.assertIsNone(rec["rejected"])
        self.assertEqual(doc["totals"]["accepted"], 0)
        self.assertEqual(doc["totals"]["rejected"], 0)
        # Well-formed counts from a valid item-level record still merge.
        zap_rec = doc["artefacts"]["dynamic/zap/zap_passive.json"]
        self.assertEqual(zap_rec["status"], "stale_target")
        self.assertEqual(zap_rec["dropped"], 3)

    def test_overlay_refuses_symlinked_and_oversized_snapshots(self):
        # The persisted snapshot is untrusted input to the overlay: a
        # symlinked or oversized snapshot earns no merged statuses, while
        # the fresh file-level read still stands on its own.  The regular
        # in-workdir snapshot keeps overlaying (positive control above).
        _write(self.base, "static.json", {"package": self.slug, "findings": [_valid_finding()]})
        snap = {
            "schema_version": AH.HEALTH_SCHEMA_VERSION,
            "artefacts": {
                "static.json": {
                    "artefact": "static.json", "status": "rejected",
                    "reason": "borrowed rejection", "declared": 1,
                    "accepted": 0, "rejected": 1,
                },
            },
            "integrity_ok": False,
            "integrity_failures": ["static.json: rejected (borrowed rejection)"],
        }
        real_snap = self.base / "elsewhere-health.json"
        C.write_json(real_snap, snap)
        (self.base / "artefact_health.json").symlink_to(real_snap)
        doc = AH.load_health_document(self.base)
        self.assertEqual(doc["artefacts"]["static.json"]["status"], "ok")
        self.assertTrue(doc["integrity_ok"])
        (self.base / "artefact_health.json").unlink()
        # Oversized: a sparse file past the strict reader's byte cap is
        # refused before parsing, never read whole into memory.
        big = self.base / "artefact_health.json"
        with open(big, "wb") as fh:
            fh.seek(AH.DEFAULT_MAX_BYTES + 1)
            fh.write(b"x")
        doc = AH.load_health_document(self.base)
        self.assertEqual(doc["artefacts"]["static.json"]["status"], "ok")
        self.assertTrue(doc["integrity_ok"])
        big.unlink()

    def test_overlay_ignores_traversal_artefact_names_in_snapshot(self):
        # Artefact names inside the snapshot are untrusted: a name climbing
        # out of the work dir must not be statted or merged as this run's
        # artefact evidence.
        _write(self.base, "static.json", {"package": self.slug, "findings": [_valid_finding()]})
        snap = {
            "schema_version": AH.HEALTH_SCHEMA_VERSION,
            "artefacts": {
                "../static.json": {
                    "artefact": "../static.json", "status": "rejected",
                    "reason": "escaped rejection", "declared": 1,
                    "accepted": 0, "rejected": 1,
                },
            },
            "integrity_ok": False,
            "integrity_failures": [],
        }
        C.write_json(self.base / "artefact_health.json", snap)
        doc = AH.load_health_document(self.base)
        self.assertEqual(doc["artefacts"]["static.json"]["status"], "ok")
        self.assertNotIn("../static.json", doc["artefacts"])

    def test_traversal_and_absolute_paths_are_refused(self):
        outside_dir = Path(tempfile.mkdtemp())
        try:
            outside = outside_dir / "outside.json"
            outside.write_text('{"findings": [{"rule_id": "EXTERNAL"}]}', encoding="utf-8")
            import os as os_mod
            rel = os_mod.path.relpath(outside, self.base)
            health, data = AH.read_artefact(self.base, rel)
            self.assertEqual(health["status"], "invalid")
            self.assertIn("escapes the work directory", health["reason"])
            self.assertIsNone(data)

            health, _ = AH.read_artefact(self.base, str(outside))
            self.assertEqual(health["status"], "invalid")
            self.assertIn("escapes the work directory", health["reason"])
            self.assertIsNone(data)
        finally:
            shutil.rmtree(outside_dir, ignore_errors=True)


class TestScanHealthDeclaration(unittest.TestCase):
    """The self-declared scan-health block is read defensively, nothing more."""

    def test_partial_block_yields_capped_redacted_reason(self):
        secret = "ghp_" + "z" * 36
        reason = AH.scan_health_reason({
            "scan_health": {"status": "partial", "reason": f"3 engine error(s): {secret}"},
        })
        self.assertIn("3 engine error(s)", reason)
        self.assertNotIn(secret, reason)
        self.assertIn("ghp_[REDACTED]", reason)

    def test_non_partial_shapes_carry_no_signal(self):
        # Anything that does not declare the partial status - a missing block,
        # a complete run, a wrongly-typed block, or a non-document - carries
        # no signal in either direction.
        for doc in (
            {},
            {"scan_health": {"status": "complete", "reason": ""}},
            {"scan_health": {"status": "incomplete", "reason": "oops"}},
            {"scan_health": "partial"},
            {"scan_health": None},
            None,
            "not a dict",
        ):
            self.assertEqual(AH.scan_health_reason(doc), "")

    def test_partial_status_is_case_normalized(self):
        self.assertEqual(
            AH.scan_health_reason({"scan_health": {"status": "Partial", "reason": "skips"}}),
            "skips",
        )

    def test_missing_reason_gets_a_generic_one_and_long_reasons_are_capped(self):
        self.assertEqual(
            AH.scan_health_reason({"scan_health": {"status": "partial"}}),
            "engine reported an incomplete scan",
        )
        long_reason = AH.scan_health_reason({
            "scan_health": {"status": "partial", "reason": "x" * 1000},
        })
        self.assertLessEqual(len(long_reason), AH.REASON_MAX_CHARS)
        self.assertTrue(long_reason.endswith("..."))


class TestReportIntegrity(unittest.TestCase):
    """Malformed core evidence fails the report/SARIF run instead of reading clean."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.reports = self.root / "reports"
        self.work.mkdir()
        self.reports.mkdir()
        self.slug = "com.example.health"
        self.base = self.work / self.slug
        self.base.mkdir()
        self.apk = self.root / "app.apk"
        self.apk.write_bytes(b"PK")
        (self.base / "apk.path").write_text(str(self.apk.resolve()), encoding="utf-8")
        _write(self.base, "inventory.json", {"package": self.slug, "sha256": "abc"})
        self.cfg = C.Config({"paths": {"work": str(self.work), "reports": str(self.reports)}})

    def tearDown(self):
        self.td.cleanup()

    def test_malformed_static_artefact_fails_report_integrity(self):
        _write(self.base, "static.json", '{"findings": [{"rule_id": ')
        rc = R.run([self.apk], cfg=self.cfg)
        self.assertEqual(rc, 1)

    def test_fully_rejected_findings_fail_report_integrity(self):
        _write(self.base, "static.json", {"package": self.slug, "findings": [
            {"title": "No rule id", "severity": "high", "confidence": "likely"},
        ]})
        rc = R.run([self.apk], cfg=self.cfg)
        self.assertEqual(rc, 1)

    def test_healthy_workdir_still_reports_success(self):
        _write(self.base, "static.json", {"package": self.slug, "findings": [_valid_finding()]})
        _write(self.base, "dynamic/findings.json", {"findings": []})
        rc = R.run([self.apk], cfg=self.cfg)
        self.assertEqual(rc, 0)

    def test_malformed_artefact_fails_coverage_gate(self):
        _write(self.base, "static.json", '{"findings": [')
        rc = R.run([self.apk], fail_on_coverage=True, cfg=self.cfg)
        self.assertEqual(rc, 4)

    def test_sarif_execution_unsuccessful_on_unusable_evidence(self):
        _write(self.base, "static.json", '{"findings": [')
        res = R.render_app(self.apk, cfg=self.cfg, fmt="sarif")
        doc = json.loads(res.path.read_text(encoding="utf-8"))
        self.assertFalse(doc["runs"][0]["invocations"][0]["executionSuccessful"])
        props = doc["runs"][0]["properties"]
        self.assertIn("artefact_health", props)
        self.assertFalse(props["artefact_health"]["integrity_ok"])
        self.assertTrue(any("static.json" in f for f in props["artefact_health"]["integrity_failures"]))

    def test_sarif_execution_successful_on_healthy_evidence(self):
        # Every core stage needs a healthy artefact for executionSuccessful:
        # missing stages read not_run in the coverage map (pre-existing rule).
        _write(self.base, "static.json", {"package": self.slug, "findings": []})
        _write(self.base, "sca.json", {"package": self.slug, "findings": []})
        _write(self.base, "mobsf.json", {"package": self.slug, "findings": []})
        _write(self.base, "dynamic/findings.json", {"findings": []})
        _write(self.base, "dynamic/zap/zap_passive.json", {"alerts": []})
        res = R.render_app(self.apk, cfg=self.cfg, fmt="sarif")
        doc = json.loads(res.path.read_text(encoding="utf-8"))
        self.assertTrue(doc["runs"][0]["invocations"][0]["executionSuccessful"])
        self.assertNotIn("artefact_health", doc["runs"][0]["properties"])

    def test_json_report_carries_health_only_on_failure(self):
        _write(self.base, "static.json", '{"findings": [')
        res = R.render_app(self.apk, cfg=self.cfg, fmt="json")
        doc = json.loads(res.path.read_text(encoding="utf-8"))
        self.assertIn("artefact_health", doc["metadata"])
        self.assertFalse(doc["metadata"]["artefact_health"]["integrity_ok"])

        _write(self.base, "static.json", {"package": self.slug, "findings": []})
        res = R.render_app(self.apk, cfg=self.cfg, fmt="json")
        doc = json.loads(res.path.read_text(encoding="utf-8"))
        self.assertNotIn("artefact_health", doc["metadata"])

    def test_markdown_report_names_the_integrity_failure(self):
        _write(self.base, "static.json", '{"findings": [')
        res = R.render_app(self.apk, cfg=self.cfg, fmt="markdown")
        text = res.path.read_text(encoding="utf-8")
        self.assertIn("artefact integrity", text)
        self.assertIn("static.json", text)

    def test_render_app_persists_the_health_document(self):
        _write(self.base, "static.json", {"package": self.slug, "findings": []})
        R.render_app(self.apk, cfg=self.cfg, fmt="markdown")
        persisted = json.loads((self.base / "artefact_health.json").read_text(encoding="utf-8"))
        self.assertEqual(persisted["artefacts"]["static.json"]["status"], "valid_empty")
        self.assertTrue(persisted["integrity_ok"])

    def test_integrity_gate_survives_health_persist_failure(self):
        # The run's integrity verdict comes from the loader's in-process
        # document, not from the persisted file: a read-only work directory
        # must not downgrade fully-rejected evidence to a clean exit.
        _write(self.base, "static.json", {"package": self.slug, "findings": [
            {"title": "No rule id", "severity": "high", "confidence": "likely"},
        ]})
        with mock.patch.object(AH, "persist_health_document"):
            rc = R.run([self.apk], cfg=self.cfg)
        self.assertEqual(rc, 1)

    def test_fully_rejected_findings_fail_stage_coverage_gate(self):
        _write(self.base, "static.json", {"package": self.slug, "findings": [
            {"title": "No rule id", "severity": "high", "confidence": "likely"},
        ]})
        rc = R.run([self.apk], fail_on_coverage=True, cfg=self.cfg)
        self.assertEqual(rc, 4)

    def test_control_gate_regenerates_healthless_coverage_document(self):
        # A coverage.json written before artefact health existed (same schema
        # version, no health block) must be regenerated before the control
        # gate, or fully-rejected evidence would pass unchallenged.
        _write(self.base, "static.json", {"package": self.slug, "findings": [
            {"title": "No rule id", "severity": "high", "confidence": "likely"},
        ]})
        stale_doc = {
            "schema_version": CE.SCHEMA_VERSION,
            "package": self.slug,
            "stages": {s: {"state": "ok", "ran": True, "stale": False, "reason": None}
                       for s in COV.STAGES},
            "summary": {}, "controls": [], "weaknesses": [], "tests": [],
        }
        C.write_json(self.base / "coverage.json", stale_doc)
        rc = R.run([self.apk], fail_on_coverage=True, coverage_gate="control", cfg=self.cfg)
        self.assertEqual(rc, 4)

    def test_interrupted_empty_artefact_reports_partial_not_valid_empty(self):
        _write(self.base, "mobsf.json", {
            "schema_version": "1.0",
            "findings": [],
            "interrupted": "stage deadline exceeded",
            "reason": "scan never started",
        })
        health, _data = AH.read_artefact(self.base, "mobsf.json")
        self.assertEqual(health["status"], AH.STATUS_PARTIAL)
        self.assertIn("stage deadline exceeded", health["reason"])
        self.assertIn("scan never started", health["reason"])
