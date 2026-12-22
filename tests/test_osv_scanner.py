"""Optional OSV-Scanner adapter: output conformance, severity handling, and the
valid-empty vs malformed boundary of the engine's JSON contract."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C  # noqa: E402
from lib import osv_scanner as OS  # noqa: E402
from lib import sbom as SB  # noqa: E402


class _EngineHarness:
    """Drive ``scan_apk`` against a canned engine stdout, fully hermetic."""

    def __init__(self, root: Path, work: Path, *, banner: str = "osv-scanner version 2.7.1"):
        self.root = root
        self.work = work
        self.banner = banner
        self.apk = root / "app.apk"
        with zipfile.ZipFile(self.apk, "w") as z:
            z.writestr("AndroidManifest.xml", b"dummy")
        self.work.mkdir(parents=True, exist_ok=True)
        C.write_json(self.work / SB.CDX_FILENAME, {
            "bomFormat": "CycloneDX", "specVersion": "1.5", "components": [],
        })
        self.db_dir = root / "osvdb"
        self.db_dir.mkdir(exist_ok=True)
        (self.db_dir / "all.zip").write_bytes(b"PK\x05\x06" + b"\x00" * 18)
        self.cfg = {
            "analyzers": {"osv_scanner": {
                "enabled": True, "binary": "osv-scanner",
                "offline_db_dir": str(self.db_dir), "max_db_bytes": 1 << 30,
            }},
        }

    def run(self, stdout: str, *, returncode: int = 0) -> dict:
        crash = subprocess.CompletedProcess(
            args=["osv-scanner"], returncode=returncode, stdout=stdout, stderr="",
        )
        with mock.patch.object(OS, "osv_scanner_bin", return_value="/usr/bin/osv-scanner"), \
                mock.patch.object(OS, "engine_version", return_value=self.banner), \
                mock.patch.object(C, "run", return_value=crash):
            return OS.scan_apk(self.apk, cfg=self.cfg, workdir=self.work)


class TestOsvScannerOutputConformance(unittest.TestCase):
    """The documented engine contract: ``results`` is always present and always
    an array; a no-vulnerability run prints ``{"results": []}``."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.work = self.root / "work" / "com.example.app"
        self.harness = _EngineHarness(self.root, self.work)

    def tearDown(self):
        self._tmp.cleanup()

    def test_valid_empty_results_is_a_clean_zero_finding_run(self):
        doc = self.harness.run('{"results": []}')
        self.assertEqual(doc["findings"], [])
        self.assertTrue((self.work / OS.ARTEFACT_NAME).is_file())

    def test_missing_results_on_characterized_version_is_an_error(self):
        # Every released 1.x/2.x engine prints the (possibly empty) results
        # array unconditionally, so a completed scan cannot omit it: a JSON
        # object without the key is a tool failure, not a clean negative.
        with self.assertRaises(OS.OsvScannerStageError) as ctx:
            self.harness.run("{}")
        self.assertEqual(ctx.exception.outcome, "error")
        self.assertIn("results", str(ctx.exception))

    def test_missing_results_on_older_unrecognized_banner_is_disclosed_not_assumed(self):
        # A banner naming no usable version leaves the shape unjudged: the run
        # completes with zero findings but discloses the gap loudly.
        self.harness.banner = "osv-scanner (dev build)"
        with mock.patch.object(C, "warn") as mwarn:
            doc = self.harness.run("{}")
        self.assertEqual(doc["findings"], [])
        self.assertTrue(mwarn.called)
        self.assertIn("results", str(mwarn.call_args))

    def test_missing_results_with_empty_banner_is_disclosed_not_assumed(self):
        self.harness.banner = ""
        with mock.patch.object(C, "warn") as mwarn:
            doc = self.harness.run("{}")
        self.assertEqual(doc["findings"], [])
        self.assertTrue(mwarn.called)

    def test_non_array_results_is_an_error(self):
        for bad in ('{"results": {"packages": []}}', '{"results": null}', '{"results": "ok"}'):
            with self.assertRaises(OS.OsvScannerStageError) as ctx:
                self.harness.run(bad)
            self.assertEqual(ctx.exception.outcome, "error", bad)

    def test_vulnerability_results_parse_into_findings(self):
        payload = {
            "results": [{
                "source": {"path": "/sbom/sbom.cdx.json", "type": "sbom"},
                "packages": [{
                    "package": {"name": "com.google.guava:guava", "version": "28.0-android"},
                    "vulnerabilities": [{
                        "id": "GHSA-5mg8-w6cv-5jm7",
                        "aliases": ["CVE-2020-8908"],
                        "summary": "Insecure temporary directory use in Guava",
                        "database_specific": {"severity": "MODERATE"},
                    }],
                }],
            }],
        }
        doc = self.harness.run(json.dumps(payload))
        self.assertEqual(len(doc["findings"]), 1)
        f = doc["findings"][0]
        self.assertEqual(f["cve"], "CVE-2020-8908")
        self.assertEqual(f["severity"], "medium")
        self.assertEqual(f["source"], "osv_scanner")

    def test_malformed_inner_entries_are_skipped_with_a_disclosed_count(self):
        payload = {
            "results": [
                "junk-string-entry",
                {"packages": "not-a-list"},
                {"packages": [42, {"package": {"name": "x", "version": "1"}, "vulnerabilities": "nope"}]},
            ],
        }
        with mock.patch.object(C, "warn") as mwarn:
            doc = self.harness.run(json.dumps(payload))
        self.assertEqual(doc["findings"], [])
        self.assertTrue(mwarn.called)
        self.assertIn("malformed", str(mwarn.call_args))


class TestOsvScannerSeverityHandling(unittest.TestCase):
    """Severity extraction: CVSS 4.0 vectors, 3.x fallback, and malformed or
    non-finite scores that must never reach a report."""

    def _finding_for(self, vuln: dict) -> dict:
        payload = {
            "results": [{
                "source": {"path": "/sbom/sbom.cdx.json", "type": "sbom"},
                "packages": [{
                    "package": {"name": "libfoo", "version": "1.0"},
                    "vulnerabilities": [vuln],
                }],
            }],
        }
        findings = OS.parse_osv_scanner_output(payload)
        self.assertEqual(len(findings), 1)
        return findings[0]

    def test_cvss4_vector_scores_and_maps_severity(self):
        f = self._finding_for({
            "id": "GHSA-test-v4",
            "severity": [{"type": "CVSS_V4", "score":
                          "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}],
        })
        self.assertEqual(f["cvss"], 9.3)
        self.assertEqual(f["severity"], "critical")

    def test_cvss3_vector_still_works_beside_v4(self):
        f = self._finding_for({
            "id": "GHSA-test-v3",
            "severity": [{"type": "CVSS_V3", "score":
                          "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        })
        self.assertEqual(f["cvss"], 9.8)
        self.assertEqual(f["severity"], "critical")

    def test_malformed_cvss4_vector_falls_back_to_medium_with_no_crash(self):
        f = self._finding_for({
            "id": "GHSA-test-bad4",
            "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L"}],
        })
        self.assertIsNone(f["cvss"])
        self.assertEqual(f["severity"], "medium")

    def test_nonfinite_and_out_of_range_numeric_scores_are_rejected(self):
        for bad in ("nan", "inf", "-inf", "12.0", "-0.5", float("nan"), float("inf")):
            f = self._finding_for({
                "id": "GHSA-test-badscore",
                "severity": [{"type": "CVSS", "score": bad}],
            })
            self.assertIsNone(f["cvss"], repr(bad))
            self.assertEqual(f["severity"], "medium", repr(bad))

    def test_valid_zero_and_boundary_scores_are_kept(self):
        f = self._finding_for({
            "id": "GHSA-test-zero",
            "severity": [{"type": "CVSS", "score": 0.0}],
        })
        self.assertEqual(f["cvss"], 0.0)
        self.assertEqual(f["severity"], "low")


class TestEngineResultsContractProbe(unittest.TestCase):
    def test_characterized_versions(self):
        for banner in ("osv-scanner version 2.7.1", "2.7.1", "osv-scanner 1.0.0",
                       "osv-scanner version 10.0.0"):
            self.assertTrue(OS.engine_results_contract_known(banner), banner)

    def test_unrecognized_banners_are_not_characterized(self):
        for banner in ("", "osv-scanner (dev build)", "osv-scanner version 0.9.0",
                       "no version here"):
            self.assertFalse(OS.engine_results_contract_known(banner), banner)
