"""Tests for SARIF enrichment, --compare diff, --explain-score, and evidence bundle export."""
from __future__ import annotations

import copy
import hashlib
import io
import json
import sys
import tempfile
import typing
import unittest
import zipfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_DIR = ROOT / "audit"
for p in (str(ROOT), str(AUDIT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import audit as CLI  # noqa: E402
from lib import common as C  # noqa: E402
from lib import report as R  # noqa: E402


class TestZapCaptureIdentityLoading(unittest.TestCase):
    """ZAP evidence is only readable for the target its capture belongs to."""

    def setUp(self):
        self._old_cfg = copy.deepcopy(dict(C.CONFIG))
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.reports = self.root / "reports"
        self.work.mkdir()
        self.reports.mkdir()

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._old_cfg)
        self.td.cleanup()

    def _cfg(self):
        return {"paths": {"work": str(self.work), "reports": str(self.reports)}}

    def _workdir(self, package, sha):
        base = self.work / package
        base.mkdir(parents=True)
        apk = self.root / "app.apk"
        apk.write_bytes(b"PK")
        (base / "apk.path").write_text(str(apk), encoding="utf-8")
        C.write_json(base / "inventory.json", {"package": package, "sha256": sha})
        C.write_json(base / "static.json", {"package": package, "findings": []})
        return base

    def _capture(self, package, sha=None):
        cap = {
            "capture_schema_version": 1,
            "capture_id": "a" * 32,
            "batch_id": "b" * 32,
            "target": {"package": package},
            "started_at": "2026-01-01T00:00:00+0000",
            "ended_at": "2026-01-01T00:01:00+0000",
            "isolation": {"mode": "clean_session", "pre_existing_alerts": 0},
            "export": {"ok": True, "reason": None},
            "counts": {"raw_alerts": 1, "attributed_alerts": 1,
                       "unattributed_alerts": 0},
        }
        if sha:
            cap["target"]["sha256"] = sha
        return cap

    def _write_zap(self, base, capture):
        zap_dir = base / "dynamic" / "zap"
        zap_dir.mkdir(parents=True, exist_ok=True)
        doc = {"schema_version": "2.0", "scanners": {}, "sites": [],
               "generated_at": "2026-01-01T00:00:00+0000",
               "alerts": [{"alert": "Cookie No HttpOnly", "risk": "Low",
                           "url": "https://app.example.com/login",
                           "evidence": "cookie"}]}
        if capture is not None:
            doc["capture"] = capture
        C.write_json(zap_dir / "zap_passive.json", doc)

    def _zap_findings(self, package):
        findings = R.load_findings(package, cfg=self._cfg())
        return [f for f in findings if str(f.get("rule_id") or "").startswith("ZAP-")]

    def test_matching_capture_identity_loads(self):
        base = self._workdir("com.example.app", "cafe" * 8)
        self._write_zap(base, self._capture("com.example.app", "cafe" * 8))
        zap = self._zap_findings("com.example.app")
        self.assertEqual(len(zap), 1)

    def test_foreign_capture_identity_is_rejected(self):
        base = self._workdir("com.example.app", "cafe" * 8)
        self._write_zap(base, self._capture("com.other.app", "cafe" * 8))
        with mock.patch.object(C, "warn") as m_warn:
            zap = self._zap_findings("com.example.app")
        self.assertEqual(zap, [], "alerts captured for another target are not this "
                                  "target's evidence")
        self.assertTrue(any("does not match this target" in str(c.args[0])
                            for c in m_warn.call_args_list))

    def test_same_package_but_rebuilt_apk_is_rejected(self):
        base = self._workdir("com.example.app", "beef" * 8)
        # Captured for the same package before the app was rebuilt.
        self._write_zap(base, self._capture("com.example.app", "cafe" * 8))
        with mock.patch.object(C, "warn") as m_warn:
            zap = self._zap_findings("com.example.app")
        self.assertEqual(zap, [])
        self.assertTrue(any("does not match this target" in str(c.args[0])
                            for c in m_warn.call_args_list))

    def test_artefact_without_capture_block_loads_unchanged(self):
        base = self._workdir("com.example.app", "cafe" * 8)
        self._write_zap(base, None)
        zap = self._zap_findings("com.example.app")
        self.assertEqual(len(zap), 1)

    def test_capture_without_target_identity_loads_with_warning(self):
        base = self._workdir("com.example.app", "cafe" * 8)
        self._write_zap(base, self._capture(None))
        with mock.patch.object(C, "warn") as m_warn:
            zap = self._zap_findings("com.example.app")
        self.assertEqual(len(zap), 1)
        self.assertTrue(any("identity" in str(c.args[0]).lower()
                            for c in m_warn.call_args_list))

    def test_methodology_prose_describes_the_capture_boundary(self):
        base = self._workdir("com.example.app", "cafe" * 8)
        cap = self._capture("com.example.app", "cafe" * 8)
        cap["isolation"] = {"mode": "quarantined", "pre_existing_alerts": 4}
        cap["attribution"] = {
            "join_sources": ["dynamic/events.json"],
            "evidence_hosts": 1,
            "unattributed_hosts": ["tracker.example.net", "ads.example.org"],
        }
        cap["counts"] = {"raw_alerts": 3, "attributed_alerts": 1,
                         "unattributed_alerts": 2}
        self._write_zap(base, cap)
        cfg = self._cfg()
        cfg["zap"] = {"scope": "observed"}
        text = R.render_app(self.root / "app.apk", cfg=cfg, fmt="markdown").path.read_text(encoding="utf-8")
        self.assertIn("Capture boundary:", text)
        self.assertIn("quarantined", text)
        self.assertIn("4 pre-existing daemon alert(s)", text)
        self.assertIn("kept out of the findings as unattributed device/background traffic", text)
        self.assertIn("tracker.example.net", text)

    def test_methodology_prose_without_capture_metadata_is_unchanged(self):
        base = self._workdir("com.example.app", "cafe" * 8)
        self._write_zap(base, None)
        cfg = self._cfg()
        text = R.render_app(self.root / "app.apk", cfg=cfg, fmt="markdown").path.read_text(encoding="utf-8")
        self.assertIn("Observation scope: **observed hosts**", text)
        self.assertNotIn("Capture boundary:", text)


class TestReportingDepth(unittest.TestCase):
    """SARIF enrichment, cross-run diff, score explanation, bundle, and CLI tests."""

    def setUp(self):
        self._old_cfg = copy.deepcopy(dict(C.CONFIG))
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.reports = self.root / "reports"
        self.apks = self.root / "apks"
        self.work.mkdir()
        self.reports.mkdir()
        self.apks.mkdir()

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._old_cfg)
        self.td.cleanup()

    def _cfg(self) -> dict:
        return {
            "paths": {
                "apks": str(self.apks),
                "work": str(self.work),
                "reports": str(self.reports),
            },
            "report": {"baseline_v2": False},
        }

    def test_sarif_enrichment_related_locations_codeflows_and_suppressions(self):
        findings = [
            {
                "rule_id": "CRYPTO-ECB",
                "title": "AES/ECB mode",
                "severity": "high",
                "confidence": "confirmed",
                "masvs": "MASVS-CRYPTO-1",
                "cwe": "CWE-327",
                "evidence": "Cipher.getInstance(\"AES/ECB/PKCS5Padding\")",
                "locations": [
                    {"file": "src/A.java", "line": 10},
                    {"file": "src/A.java", "line": 10},
                    {"file": "src/B.java", "line": 25},
                ],
                "code_flows": [
                    {"file": "src/Source.java", "line": 5},
                    {"file": "src/Sink.java", "line": 30},
                ],
            },
            {
                "rule_id": "LOG-SENSITIVE",
                "title": "Sensitive log",
                "severity": "medium",
                "confidence": "likely",
                "location": "src/C.java:42",
                "suppressed": True,
                "suppressed_reason": "Canonical accepted risk",
            },
        ]
        doc = json.loads(R.render_sarif(findings))
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["version"], C.package_version())
        self.assertTrue(run["taxonomies"])
        res0, res1 = run["results"]
        self.assertIn("relatedLocations", res0)
        self.assertEqual(len(res0["locations"]), 2)
        self.assertEqual(len(res0["relatedLocations"]), 1)
        self.assertEqual(res0["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uri"], "src/B.java")
        self.assertIn("codeFlows", res0)
        self.assertEqual(len(res0["codeFlows"][0]["threadFlows"][0]["locations"]), 2)
        self.assertIn("suppressions", res1)
        self.assertEqual(res1["suppressions"][0]["kind"], "external")
        self.assertEqual(res1["suppressions"][0]["justification"], "Canonical accepted risk")

    def test_compare_reports_real_schema_confidence_and_buckets(self):
        prev = {
            "schema_version": "2.0",
            "metadata": {"pkg": "com.example.app", "score": 80.0},
            "findings": [
                {"finding_id": "f1", "rule_id": "R1", "severity": "low", "confidence": "likely", "location": "A.java:1"},
                {"finding_id": "f2", "rule_id": "R2", "severity": "medium", "confidence": "confirmed", "location": "B.java:2"},
                {"finding_id": "f5", "rule_id": "R5", "severity": "medium", "confidence": "potential", "location": "E.java:5"},
            ],
            "suppressed": [
                {"finding_id": "f3", "rule_id": "R3", "severity": "high", "location": "C.java:3", "suppressed": True},
                {"finding_id": "f_stay_sup", "rule_id": "RS", "severity": "low", "location": "S.java:1", "suppressed": True},
            ],
            "leads": [
                {"finding_id": "f_lead", "rule_id": "RL", "severity": "high", "confidence": "potential", "location": "L.java:9"},
            ],
        }
        cur = {
            "schema_version": "2.0",
            "metadata": {"pkg": "com.example.app", "score": 54.6},
            "findings": [
                {"finding_id": "f1", "rule_id": "R1", "severity": "high", "confidence": "likely", "location": "A.java:1"},
                {"finding_id": "f3", "rule_id": "R3", "severity": "high", "confidence": "likely", "location": "C.java:3", "suppressed": False},
                {"finding_id": "f5", "rule_id": "R5", "severity": "medium", "confidence": "confirmed", "location": "E.java:5"},
                {"finding_id": "f_lead", "rule_id": "RL", "severity": "high", "confidence": "confirmed", "location": "L.java:9"},
                {"finding_id": "f4", "rule_id": "R4", "severity": "critical", "confidence": "confirmed", "location": "D.java:4"},
                {"rule_id": "UNLOC", "severity": "low", "evidence": "e1"},
                {"rule_id": "UNLOC", "severity": "low", "evidence": "e2"},
            ],
            "suppressed": [],
            "leads": [],
        }
        diff = R.compare_reports(cur, prev)
        self.assertEqual(diff["current_package"], "com.example.app")
        self.assertEqual(diff["score_delta"], -25)
        self.assertEqual(diff["summary"], {
            "new": 3,        # f4 + 2 distinct unlocated findings
            "fixed": 1,      # f2 fixed (f_stay_sup suppressed does NOT count as fixed)
            "regressed": 4,  # f1 sev up, f3 unsuppressed, f5 conf up, f_lead promoted
            "improved": 0,
            "unchanged": 0,
            "unmeasured": 0,
        })
        txt = R.format_compare_text(diff)
        self.assertIn("new=3, fixed=1, regressed=4", txt)
        self.assertIn("Score delta: -25", txt)

        # Non-finite NaN scores degrade to None rather than crashing round()
        nan_diff = R.compare_reports({"metadata": {"score": float("nan")}, "findings": []}, prev)
        self.assertIsNone(nan_diff["score_delta"])
        self.assertEqual(nan_diff["suppressed_delta"]["removed"], 2)

        # Non-dict inputs degrade cleanly instead of raising AttributeError
        empty_diff = R.compare_reports([], None)
        self.assertEqual(empty_diff["summary"], {"new": 0, "fixed": 0, "regressed": 0,
                                                 "improved": 0, "unchanged": 0, "unmeasured": 0})

    def test_explain_score_and_type_hints(self):
        hints = typing.get_type_hints(R.explain_score)
        self.assertIn("return", hints)
        findings = [
            {"rule_id": "C1", "severity": "critical", "confidence": "confirmed", "location": "A.java:1"},
            {"rule_id": "H1", "severity": "high", "confidence": "likely", "location": "B.java:2"},
            {"rule_id": "M1", "severity": "medium", "confidence": "potential", "location": "C.java:3"},
        ]
        score, rating = R._score(findings)
        exp = R.explain_score(findings)
        self.assertEqual(exp["score"], score)
        self.assertEqual(exp["rating"], rating)
        self.assertIn("critical", exp["severities"])
        self.assertIn("total_weight", exp["severities"]["critical"])
        txt = R.format_explain_score_text(exp)
        self.assertIn(f"Score: {score} ({rating})", txt)

        empty_exp = R.explain_score([])
        self.assertEqual(empty_exp["score"], 100)

        # Positive rules identified via POSITIVE_IDS (even without positive=True or
        # when carrying a synthetic non-info severity) are uniformly excluded from
        # both _score() and explain_score().
        pos_only = [{"rule_id": "MANIFEST-PINNING", "severity": "medium", "confidence": "confirmed", "location": "res/xml/net.xml"}]
        self.assertEqual(R._score(pos_only), (100, "no material findings"))
        self.assertEqual(R.explain_score(pos_only)["score"], 100)

    def test_export_evidence_bundle_allowlist_and_errors(self):
        wd = self.work / "com.example.app"
        wd.mkdir(parents=True)
        (wd / "inventory.json").write_text('{"package": "com.example.app"}', encoding="utf-8")
        (wd / "findings.all.json").write_text("[]", encoding="utf-8")
        (wd / "scratch_cache.json").write_text('{"ignored": true}', encoding="utf-8")
        (wd / "dynamic").mkdir()
        (wd / "dynamic" / "findings.json").write_text('{"findings": []}', encoding="utf-8")

        ext_a = self.root / "dir_a" / "rep.txt"
        ext_b = self.root / "dir_b" / "rep.txt"
        ext_a.parent.mkdir()
        ext_b.parent.mkdir()
        ext_a.write_text("report a", encoding="utf-8")
        ext_b.write_text("report b", encoding="utf-8")

        bundle_zip = self.root / "nested" / "sub" / "bundle.zip"
        out = R.export_evidence_bundle(wd, bundle_zip, extra_files=[ext_a, ext_b])
        self.assertTrue(out.is_file())
        with zipfile.ZipFile(out, "r") as zf:
            names = set(zf.namelist())
            self.assertIn("inventory.json", names)
            self.assertIn("findings.all.json", names)
            self.assertIn("dynamic/findings.json", names)
            self.assertIn("rep.txt", names)
            self.assertIn("rep_2.txt", names)
            self.assertNotIn("scratch_cache.json", names)
            manifest = json.loads(zf.read("bundle_manifest.json").decode("utf-8"))
            self.assertEqual(len(manifest["files"]), 5)
            for entry in manifest["files"]:
                self.assertEqual(hashlib.sha256(zf.read(entry["path"])).hexdigest(), entry["sha256"])

        with self.assertRaises(FileNotFoundError):
            R.export_evidence_bundle(self.work / "missing", self.root / "x.zip")
        empty_wd = self.work / "empty_wd"
        empty_wd.mkdir()
        with self.assertRaises(ValueError):
            R.export_evidence_bundle(empty_wd, self.root / "y.zip")
        with self.assertRaises(ValueError):
            R.export_evidence_bundle(wd, wd / "bad.json")

    def test_cli_report_and_all_flags_end_to_end(self):
        # Parser accepts --compare/--explain-score/--bundle for both report and all commands
        p = CLI.build_parser()
        for subcmd in ("report", "all"):
            parsed = p.parse_args([subcmd, "--compare", "prev.json", "--explain-score", "--bundle", "out.zip"])
            self.assertEqual(parsed.compare, "prev.json")
            self.assertTrue(parsed.explain_score)
            self.assertEqual(parsed.bundle, "out.zip")

        apk = self.apks / "app.apk"
        apk.write_bytes(b"PK\x03\x04")
        slug = "com.example.cli"
        wd = self.work / slug
        wd.mkdir(parents=True)
        (wd / "apk.path").write_text(str(apk), encoding="utf-8")
        C.write_json(wd / "inventory.json", {"package": slug, "sha256": "deadbeef"})
        C.write_json(wd / "static.json", {
            "findings": [
                {
                    "rule_id": "CRYPTO-ECB",
                    "title": "AES/ECB mode",
                    "severity": "high",
                    "confidence": "confirmed",
                    "masvs": "MASVS-CRYPTO-1",
                    "location": "A.java:10",
                    "evidence": "Cipher.getInstance(\"AES/ECB\")",
                }
            ]
        })

        # Write a previous report AT the exact output path reports/<slug>-report.json
        # to prove --compare snapshots it BEFORE report.run() overwrites it.
        prev_report = self.reports / f"{slug}-report.json"
        C.write_json(prev_report, {
            "schema_version": "2.0",
            "metadata": {"pkg": slug, "score": 100},
            "findings": [],
        })
        cfg_file = self.root / "cfg.json"
        C.write_json(cfg_file, self._cfg())
        bundle_out = self.root / "cli_bundle.zip"
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = CLI.main([
                "report",
                "--config", str(cfg_file),
                "--apk", str(apk),
                "--format", "json",
                "--explain-score",
                "--compare", str(prev_report),
                "--bundle", str(bundle_out),
            ])
        self.assertEqual(rc, 0)
        out_txt = buf.getvalue()
        self.assertIn(f"=== {slug} ===", out_txt)
        self.assertIn("Score:", out_txt)
        self.assertIn("new=1", out_txt)
        self.assertTrue(bundle_out.is_file())
        with zipfile.ZipFile(bundle_out, "r") as zf:
            self.assertIn(f"{slug}-report.json", zf.namelist())

        # Canonical baseline-suppressed v1 finding carries suppressed_reason into SARIF
        baseline_entries = [
            {"rule_id": "CRYPTO-ECB", "package": slug, "reason": "Accepted legacy cipher"}
        ]
        with mock.patch("lib.report_baseline.load_baseline", return_value=baseline_entries):
            sup_findings = R.apply_baseline([
                {
                    "rule_id": "CRYPTO-ECB",
                    "title": "AES/ECB mode",
                    "severity": "high",
                    "confidence": "confirmed",
                    "location": "A.java:10",
                }
            ], package=slug)
        v1_sup = R._ensure_canonical_v1(sup_findings[0])
        sarif_doc = json.loads(R.render_sarif([v1_sup]))
        sarif_res = sarif_doc["runs"][0]["results"]
        self.assertEqual(len(sarif_res), 1)
        self.assertEqual(sarif_res[0]["suppressions"][0]["justification"], "Accepted legacy cipher")

        # Package mismatch in --compare exits nonzero instead of reporting fake "fixed" findings
        wrong_pkg = self.root / "wrong_pkg.json"
        C.write_json(wrong_pkg, {
            "schema_version": "2.0",
            "metadata": {"pkg": "com.other.app", "score": 90},
            "findings": [],
        })
        with self.assertRaises(SystemExit) as ctx_pkg:
            CLI.main(["report", "--config", str(cfg_file), "--apk", str(apk), "--compare", str(wrong_pkg)])
        self.assertNotEqual(ctx_pkg.exception.code, 0)

        # --bundle rejects any .json destination even outside workdir
        with self.assertRaises(SystemExit):
            CLI.main(["report", "--config", str(cfg_file), "--apk", str(apk), "--bundle", str(self.root / "clobber.json")])

        # all --skip report --compare missing.json warns rather than dying on missing compare path
        parsed_skip = p.parse_args(["all", "--skip", "report", "--compare", str(self.root / "missing.json")])
        with mock.patch.object(C, "warn") as m_warn:
            CLI._validate_cli_args(parsed_skip)
        self.assertTrue(any("no effect" in str(c.args[0]) for c in m_warn.call_args_list))

    def test_refused_render_skips_compare_and_bundle(self):
        # A target whose report could not be rendered has nothing for
        # --compare/--bundle to read: both are skipped (with a warning)
        # instead of dressing a stale or partial artefact up as this run's
        # result, and the run keeps the render-failure exit 1.

        slug = "com.example.refused"
        wd = self.work / slug
        wd.mkdir(parents=True)
        apk = self.apks / "refused.apk"
        apk.write_bytes(b"PK\x03\x04")
        (wd / "apk.path").write_text(str(apk), encoding="utf-8")
        C.write_json(wd / "inventory.json", {"package": slug, "sha256": "deadbeef"})
        C.write_json(wd / "static.json", {
            "schema_version": "1.0",
            "package": slug,
            "findings": [{
                "rule_id": "CRYPTO-ECB", "title": "AES/ECB mode",
                "severity": "high", "confidence": "confirmed",
                "masvs": "MASVS-CRYPTO-1", "location": "A.java:10",
                "evidence": "Cipher.getInstance(\"AES/ECB\")", "source": "static",
            }],
        })
        cfg_file = self.root / "cfg.json"
        C.write_json(cfg_file, self._cfg())
        prev = self.root / "prev.json"
        C.write_json(prev, {
            "schema_version": "2.0",
            "metadata": {"pkg": slug, "score": 90},
            "findings": [],
        })
        bundle_out = self.root / "never.zip"
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf), \
                mock.patch("lib.report_render._validate_sarif",
                           return_value=["runs.0.properties.package: simulated invalid URI"]), \
                mock.patch.object(C, "warn") as m_warn:
            rc = CLI.main([
                "report",
                "--config", str(cfg_file),
                "--apk", str(apk),
                "--format", "sarif",
                "--compare", str(prev),
                "--bundle", str(bundle_out),
                "--fail-on-regression",
            ])
        self.assertEqual(rc, 1)
        self.assertFalse((self.reports / f"{slug}-compare.json").exists(),
                         "no diff artefact may be produced from a refused render")
        self.assertFalse(bundle_out.exists(), "no bundle may be produced from a refused render")
        self.assertTrue(any("skipping --compare/--bundle" in str(c.args[0])
                            for c in m_warn.call_args_list))
        self.assertFalse(any("--fail-on-regression" in str(c.args[0])
                             for c in m_warn.call_args_list))


if __name__ == "__main__":
    unittest.main()
