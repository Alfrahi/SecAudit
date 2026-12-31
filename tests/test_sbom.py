"""SBOM export tests: CycloneDX 1.5 / SPDX 2.3 schema validation, DEX
fingerprinting, dependency/CVE dedupe, and the export driver."""
from __future__ import annotations

import json
import stat
import struct
import sys
import tempfile
import time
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

from lib import common as C  # noqa: E402
from lib import native as N  # noqa: E402
from lib import osv as OSV  # noqa: E402
from lib import sbom as SB  # noqa: E402
from tests._exec_tmp import exec_tempdir  # noqa: E402

SHA1 = "a" * 40
SHA256 = "b" * 64


def _dep(**over) -> dict:
    base = {
        "fileName": "okhttp-4.12.0.jar",
        "group": "com.squareup.okhttp3",
        "artifact": "okhttp3",
        "version": "4.12.0",
        "sha1": SHA1,
        "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp3@4.12.0"],
        "source": "jar-extract",
    }
    base.update(over)
    return base


class TestCycloneDxSerialisation(unittest.TestCase):
    def test_document_validates_against_cyclonedx_15_schema(self):
        deps = [_dep(), _dep(fileName="gson.dex", group="com.google.code.gson",
                             artifact="gson", version="", sha1="",
                             identifiers=["pkg:maven/com.google.code.gson/gson"],
                             source="dex-fingerprint")]
        doc = SB.build_cyclonedx(deps, name="com.example.app", version="1.2.3",
                                 apk_sha256=SHA256,
                                 serial_number="urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79")
        self.assertEqual(SB.validate_cyclonedx(doc), [])
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["specVersion"], "1.5")
        self.assertEqual(len(doc["components"]), 2)
        self.assertEqual(doc["metadata"]["component"]["hashes"][0]["content"], SHA256)

    def test_empty_inventory_still_valid(self):
        doc = SB.build_cyclonedx([], name="com.example.app")
        self.assertEqual(SB.validate_cyclonedx(doc), [])
        self.assertNotIn("components", doc)

    def test_fingerprints_carry_no_hash_and_versionless_purl(self):
        doc = SB.build_cyclonedx([_dep(fileName="gson.dex", group="com.google.code.gson",
                                       artifact="gson", version="", sha1="",
                                       identifiers=[], source="dex-fingerprint")])
        component = doc["components"][0]
        self.assertNotIn("hashes", component)
        self.assertNotIn("version", component)
        self.assertEqual(component["purl"], "pkg:maven/com.google.code.gson/gson")
        self.assertEqual(component["properties"][0]["value"], "dex-fingerprint")

    def test_invalid_documents_report_schema_errors(self):
        bad = SB.build_cyclonedx([_dep()])
        bad["bomFormat"] = "NotCycloneDX"
        errors = SB.validate_cyclonedx(bad)
        self.assertTrue(errors)
        self.assertIn("bomFormat", " ".join(errors))

    def test_duplicate_bom_refs_are_disambiguated(self):
        doc = SB.build_cyclonedx([_dep(), _dep()])
        refs = [c["bom-ref"] for c in doc["components"]]
        self.assertEqual(len(set(refs)), 2)


class TestSpdxSerialisation(unittest.TestCase):
    def test_document_validates_against_spdx_23_schema(self):
        deps = [_dep()]
        doc = SB.build_spdx(deps, name="com.example.app", version="1.2.3",
                            apk_sha256=SHA256,
                            document_namespace="https://secaudit.local/sbom/t/1")
        self.assertEqual(SB.validate_spdx(doc), [])
        self.assertEqual(doc["spdxVersion"], "SPDX-2.3")
        self.assertEqual(len(doc["packages"]), 2)
        rel_types = {r["relationshipType"] for r in doc["relationships"]}
        self.assertEqual(rel_types, {"DESCRIBES", "CONTAINS"})

    def test_unknown_fields_use_noassertion_not_invention(self):
        doc = SB.build_spdx([_dep()], name="com.example.app")
        for package in doc["packages"]:
            self.assertEqual(package["licenseConcluded"], "NOASSERTION")
            self.assertEqual(package["downloadLocation"], "NOASSERTION")

    def test_created_is_utc_zulu(self):
        doc = SB.build_spdx([], name="com.example.app")
        self.assertRegex(doc["creationInfo"]["created"],
                         r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def test_purl_external_ref_and_sha1_checksum(self):
        doc = SB.build_spdx([_dep()], name="com.example.app")
        package = doc["packages"][1]
        self.assertEqual(package["externalRefs"][0]["referenceLocator"],
                         "pkg:maven/com.squareup.okhttp3/okhttp3@4.12.0")
        self.assertEqual(package["checksums"][0]["algorithm"], "SHA1")


class TestDedupe(unittest.TestCase):
    def test_dependency_dedupe_by_maven_coordinates(self):
        deps = [_dep(), _dep(), _dep(artifact="gson", group="com.google.code.gson",
                                     fileName="gson.jar")]
        kept = SB.dedupe_dependencies(deps)
        self.assertEqual(len(kept), 2)

    def test_dependency_dedupe_by_file_name_without_coordinates(self):
        deps = [{"fileName": "libnative.so"}, {"fileName": "libnative.so"},
                {"fileName": "other.so"}]
        self.assertEqual(len(SB.dedupe_dependencies(deps)), 2)

    def test_cve_dedupe_is_case_insensitive_and_scoped_to_component_version(self):
        findings = [
            {"cve": "CVE-2024-1234", "dependency": "lib.aar", "version": "1.0"},
            {"cve": "cve-2024-1234", "dependency": "lib.aar", "version": "1.0"},
            {"cve": "CVE-2024-1234", "dependency": "lib.aar", "version": "2.0"},
            {"cve": "CVE-2024-9999", "dependency": "lib.aar", "version": "1.0"},
        ]
        kept = SB.dedupe_cves(findings)
        self.assertEqual(len(kept), 3)
        self.assertEqual([f["cve"] for f in kept][1:], ["CVE-2024-1234", "CVE-2024-9999"])

    def test_cve_findings_without_advisory_id_are_kept(self):
        findings = [{"title": "no id"}, {"cve": "", "dependency": "x", "version": "1"}]
        self.assertEqual(len(SB.dedupe_cves(findings)), 2)

    def test_cve_dedupe_merges_worst_case_not_first_wins(self):
        low = {"cve": "CVE-2024-1234", "dependency": "lib.aar", "version": "1.0",
               "severity": "low", "confidence": "likely", "cvss": 0,
               "aliases": ["CVE-2024-1234"], "cwes": [89]}
        critical = {"cve": "CVE-2024-1234", "dependency": "lib.aar", "version": "1.0",
                    "severity": "critical", "confidence": "confirmed", "cvss": 9.8,
                    "aliases": ["GHSA-xxxx"], "cwes": [78], "references": ["https://nvd/1"]}
        kept = SB.dedupe_cves([low, critical])
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0]["severity"], "critical")
        self.assertEqual(kept[0]["confidence"], "confirmed")
        self.assertEqual(kept[0]["cvss"], 9.8)
        self.assertEqual(kept[0]["aliases"], ["CVE-2024-1234", "GHSA-xxxx"])
        self.assertEqual(kept[0]["references"], ["https://nvd/1"])

    def test_cve_dedupe_merges_unknown_version_into_versioned_report(self):
        versionless = {"cve": "GHSA-yyyy", "dependency": "lib.aar", "version": "",
                       "severity": "high"}
        versioned = {"cve": "GHSA-yyyy", "dependency": "lib.aar", "version": "2.1",
                     "severity": "high"}
        kept = SB.dedupe_cves([versionless, versioned])
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0]["version"], "2.1")

    def test_cve_dedupe_does_not_attach_versionless_advisory_when_two_versions_known(self):
        v1 = {"cve": "GHSA-zzzz", "dependency": "lib.aar", "version": "1.0",
              "severity": "high"}
        v2 = {"cve": "GHSA-zzzz", "dependency": "lib.aar", "version": "2.0",
              "severity": "low"}
        versionless = {"cve": "GHSA-zzzz", "dependency": "lib.aar", "version": "",
                       "severity": "critical"}
        kept = SB.dedupe_cves([v1, v2, versionless])
        # The unattributed advisory cannot be blamed on either version.
        self.assertEqual(len(kept), 3)
        self.assertEqual(kept[2]["severity"], "critical")

    def test_dependency_dedupe_merges_versionless_entry_with_versioned_one(self):
        jar = {"fileName": "okhttp.jar", "group": "com.squareup.okhttp3",
               "artifact": "okhttp3", "version": ""}
        marker = {"fileName": "okhttp3.dex", "group": "com.squareup.okhttp3",
                  "artifact": "okhttp3", "version": "4.12.0"}
        kept = SB.dedupe_dependencies([jar, marker])
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0]["version"], "4.12.0")

    def test_dependency_dedupe_keeps_distinct_versions_of_same_library(self):
        deps = [_dep(version="4.12.0"), _dep(version="3.14.9")]
        kept = SB.dedupe_dependencies(deps)
        self.assertEqual(len(kept), 2)
        self.assertEqual([d["version"] for d in kept], ["4.12.0", "3.14.9"])


class TestDexFingerprinting(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.apk = self.root / "app.apk"

    def tearDown(self):
        self.td.cleanup()

    def _write_apk(self, entries: dict[str, bytes]) -> Path:
        with zipfile.ZipFile(self.apk, "w") as z:
            for name, data in entries.items():
                z.writestr(name, data)
        return self.apk

    def test_markers_identify_libraries_and_versions(self):
        self._write_apk({
            "classes.dex": b"Lokhttp3/internal/PublicSuffixDatabase; okhttp/4.12.0",
            "classes2.dex": b"Lcom/google/gson/Gson;",
        })
        deps, coverage = SB.fingerprint_dex(self.apk)
        by_artifact = {d["artifact"]: d for d in deps}
        self.assertIn("okhttp3", by_artifact)
        self.assertIn("gson", by_artifact)
        self.assertEqual(by_artifact["okhttp3"]["version"], "4.12.0")
        self.assertEqual(by_artifact["gson"]["version"], "")
        self.assertFalse(coverage["truncated"])
        self.assertEqual(coverage["entries_scanned"], 2)

    def test_version_is_not_invented_when_absent(self):
        self._write_apk({"classes.dex": b"Lretrofit2/Retrofit;"})
        deps, _ = SB.fingerprint_dex(self.apk)
        self.assertEqual(len(deps), 1)
        self.assertEqual(deps[0]["version"], "")
        self.assertFalse(deps[0]["identifiers"][0].endswith("@"))

    def test_version_patterns_cover_short_and_prerelease_forms(self):
        for observed in (b"okhttp/4.12", b"okhttp/4.12.0", b"okhttp/5.0.0-RC1"):
            self._write_apk({"classes.dex": b"Lokhttp3/A; " + observed})
            deps, _ = SB.fingerprint_dex(self.apk)
            self.assertEqual(len(deps), 1)
            self.assertEqual(deps[0]["version"],
                             observed.decode().split("/", 1)[1])

    def test_no_dex_yields_no_findings_with_honest_coverage(self):
        self._write_apk({"AndroidManifest.xml": b"binary", "lib/arm64-v8a/x.so": b"\x7fELF"})
        deps, coverage = SB.fingerprint_dex(self.apk)
        self.assertEqual(deps, [])
        self.assertEqual(coverage["entries_scanned"], 0)
        self.assertFalse(coverage["truncated"])

    def test_entry_cap_reports_truncation(self):
        self._write_apk({
            "classes.dex": b"Lokhttp3/A;",
            "classes2.dex": b"Lcom/google/gson/Gson;",
        })
        deps, coverage = SB.fingerprint_dex(self.apk, max_entries=1)
        self.assertTrue(coverage["truncated"])
        self.assertEqual(len(deps), 1)

    def test_corrupt_zip_returns_empty_with_reason(self):
        self.apk.write_bytes(b"not a zip at all")
        deps, coverage = SB.fingerprint_dex(self.apk)
        self.assertEqual(deps, [])
        self.assertTrue(coverage["truncated"])
        self.assertIn("cannot read DEX", coverage["reason"])

    def test_completed_scan_reports_positive_coverage_reason(self):
        self._write_apk({"classes.dex": b"Lokhttp3/A;"})
        deps, coverage = SB.fingerprint_dex(self.apk)
        self.assertEqual(len(deps), 1)
        self.assertFalse(coverage["truncated"])
        self.assertIn("completed", coverage["reason"])

    def test_undecompressable_entry_is_skipped_and_partial_deps_survive(self):
        self._write_apk({"classes.dex": b"Lokhttp3/A; okhttp/4.12.0",
                         "classes2.dex": b"Lcom/google/gson/Gson;"})
        real_open = zipfile.ZipFile.open

        def exploding_open(self, name, *a, **kw):
            if name == "classes2.dex":
                raise NotImplementedError("compression method not supported")
            return real_open(self, name, *a, **kw)

        with mock.patch.object(zipfile.ZipFile, "open", exploding_open):
            deps, coverage = SB.fingerprint_dex(self.apk)
        self.assertEqual([d["artifact"] for d in deps], ["okhttp3"])
        self.assertTrue(coverage["truncated"])
        self.assertIn("classes2.dex", coverage["reason"])

    def test_entry_decompressing_past_cap_is_skipped(self):
        # Zip metadata is untrusted: the cap is enforced on the bytes actually
        # decompressed, never on a declared file_size.
        payload = b"\x00" * (200 * 1024)
        with zipfile.ZipFile(self.apk, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("classes.dex", payload)
        deps, coverage = SB.fingerprint_dex(self.apk, max_entry_bytes=64 * 1024)
        self.assertEqual(deps, [])
        self.assertTrue(coverage["truncated"])
        self.assertIn("entry cap", coverage["reason"])

    def test_config_overrides_scan_bounds(self):
        self._write_apk({"classes.dex": b"Lokhttp3/A;",
                         "classes2.dex": b"Lcom/google/gson/Gson;"})
        deps, coverage = SB.fingerprint_dex(self.apk, cfg={"sbom": {"dex_max_entries": 1}})
        self.assertEqual(len(deps), 1)
        self.assertTrue(coverage["truncated"])
        self.assertEqual(coverage["reason"], "stopped after 1 dex entries")

    def test_total_cap_stops_scan_across_entries(self):
        self._write_apk({"classes.dex": b"Lokhttp3/A;" * 64,
                         "classes2.dex": b"Lcom/google/gson/Gson;" * 64})
        deps, coverage = SB.fingerprint_dex(self.apk, max_entry_bytes=64 * 1024 * 1024,
                                            max_total_bytes=2048)
        self.assertTrue(coverage["truncated"])
        self.assertIn("total cap", coverage["reason"])


class TestSbomCli(unittest.TestCase):
    """CLI integration: the `sbom` subcommand honours config and the manifest."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.reports = self.root / "reports"
        self.work.mkdir(parents=True)
        self.reports.mkdir(parents=True)
        self.apk = self.root / "app.apk"
        with zipfile.ZipFile(self.apk, "w") as z:
            z.writestr("classes.dex", b"Lcom/google/gson/Gson;")
        self.cfg_file = self.root / "cfg.json"
        self.cfg_file.write_text(json.dumps({
            "paths": {
                "apks": str(self.root),
                "work": str(self.work),
                "reports": str(self.reports),
            },
        }), encoding="utf-8")

    def tearDown(self):
        self.td.cleanup()

    def _workdir(self) -> Path:
        return C.workdir_for(self.apk)

    def _run(self, extra: list[str]) -> int:
        import audit as CLI
        return CLI.main(["sbom", "--config", str(self.cfg_file),
                         "--apk", str(self.apk)] + extra)

    def test_sbom_command_writes_documents_and_manifest(self):
        rc = self._run([])
        self.assertEqual(rc, 0)
        base = self._workdir()
        self.assertTrue((base / SB.CDX_FILENAME).is_file())
        self.assertTrue((base / SB.SPDX_FILENAME).is_file())
        manifest = C.load_run_manifest(base)
        self.assertEqual(manifest["sbom"]["status"], "ok")
        self.assertIn(SB.CDX_FILENAME, manifest["sbom"]["artefact_hashes"])
        self.assertIn(SB.SPDX_FILENAME, manifest["sbom"]["artefact_hashes"])

    def test_run_manifest_only_lists_written_artefacts_when_spdx_disabled(self):
        self.cfg_file.write_text(json.dumps({
            "paths": {
                "apks": str(self.root),
                "work": str(self.work),
                "reports": str(self.reports),
            },
            "sbom": {"spdx": False},
        }), encoding="utf-8")
        rc = self._run([])
        self.assertEqual(rc, 0)
        base = self._workdir()
        self.assertFalse((base / SB.SPDX_FILENAME).exists())
        manifest = C.load_run_manifest(base)
        self.assertNotIn(SB.SPDX_FILENAME, manifest["sbom"]["artefact_hashes"])
        self.assertIn(SB.CDX_FILENAME, manifest["sbom"]["artefact_hashes"])

    def test_sbom_stage_records_budget(self):
        rc = self._run([])
        self.assertEqual(rc, 0)
        base = self._workdir()
        manifest = C.load_run_manifest(base)
        self.assertGreater(manifest["sbom"]["budget_sec"], 0)
        self.assertFalse(manifest["sbom"]["budget_exceeded"])

    def test_disabled_sbom_is_not_run_and_no_files_written(self):
        self.cfg_file.write_text(json.dumps({
            "paths": {
                "apks": str(self.root),
                "work": str(self.work),
                "reports": str(self.reports),
            },
            "sbom": {"enabled": False},
        }), encoding="utf-8")
        rc = self._run([])
        self.assertEqual(rc, 0)
        base = self._workdir()
        self.assertFalse((base / SB.CDX_FILENAME).exists())
        manifest = C.load_run_manifest(base)
        self.assertEqual(manifest["sbom"]["status"], "not_run")

    def test_clean_preserves_sbom_results(self):
        from lib import clean as CL
        self._run([])
        base = self._workdir()
        (base / "apktool").mkdir(exist_ok=True)
        (base / "apktool" / "AndroidManifest.xml").write_text("x", encoding="utf-8")
        CL.run([self.apk], yes=True, cfg={"paths": {"work": str(self.work),
                                                    "reports": str(self.reports)}})
        self.assertTrue((base / SB.CDX_FILENAME).is_file())
        self.assertTrue((base / SB.SPDX_FILENAME).is_file())
        self.assertFalse((base / "apktool").exists())


class TestExportSbom(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work" / "com.example.app"
        self.work.mkdir(parents=True)
        self.apk = self.root / "app.apk"
        with zipfile.ZipFile(self.apk, "w") as z:
            z.writestr("classes.dex", b"Lcom/google/gson/Gson; Lcom/facebook/react/NativeModule;")
        C.write_json(self.work / "inventory.json", {
            "package": "com.example.app", "sha256": SHA256,
            "badging": {"lines": {"package": ["package: name='com.example.app' versionName='1.0'"]}},
        })

    def tearDown(self):
        self.td.cleanup()

    def _write_sca(self, deps: list[dict], apk_sha256: str | None = SHA256):
        doc: dict = {"schema_version": "1.0", "findings": [], "dependencies": deps}
        if apk_sha256:
            doc["apk_sha256"] = apk_sha256
        C.write_json(self.work / "sca.json", doc)

    def test_export_writes_valid_schema_conforming_documents(self):
        self._write_sca([_dep()])
        info = SB.export_sbom(self.apk, cfg={}, workdir=self.work)
        self.assertEqual(info["components"], 3)  # 1 sca + 2 dex fingerprints
        self.assertTrue(info["sca_ran"])
        cdx = json.loads((self.work / SB.CDX_FILENAME).read_text())
        spdx = json.loads((self.work / SB.SPDX_FILENAME).read_text())
        self.assertEqual(SB.validate_cyclonedx(cdx), [])
        self.assertEqual(SB.validate_spdx(spdx), [])

    def test_dex_fingerprints_are_merged_when_sca_ran(self):
        self._write_sca([_dep(group="com.google.code.gson", artifact="gson",
                              fileName="gson.dex", version="")])
        info = SB.export_sbom(self.apk, cfg={}, workdir=self.work)
        # gson arrives from both paths and must be one component
        self.assertEqual(info["components"], 2)

    def test_stale_sca_inventory_is_not_attributed_to_this_apk(self):
        self._write_sca([_dep()], apk_sha256="c" * 64)
        info = SB.export_sbom(self.apk, cfg={}, workdir=self.work)
        self.assertFalse(info["sca_ran"])
        self.assertEqual(info["components"], 2)  # fingerprints only

    def test_sca_inventory_without_recorded_sha_is_excluded(self):
        self._write_sca([_dep()], apk_sha256=None)
        info = SB.export_sbom(self.apk, cfg={}, workdir=self.work)
        self.assertFalse(info["sca_ran"])
        self.assertEqual(info["components"], 2)

    def test_export_without_sca_still_fingerprints(self):
        info = SB.export_sbom(self.apk, cfg={}, workdir=self.work)
        self.assertFalse(info["sca_ran"])
        self.assertEqual(info["components"], 2)

    def test_fresh_sca_inventory_survives_missing_inventory_stage(self):
        # `all --skip inventory`: sca.json carries the APK hash it computed
        # itself, so the SBOM stage must derive the same hash from the APK
        # bytes instead of dropping a perfectly fresh inventory.
        (self.work / "inventory.json").unlink()
        self._write_sca([_dep()], apk_sha256=C.sha256_file(self.apk))
        info = SB.export_sbom(self.apk, cfg={}, workdir=self.work)
        self.assertTrue(info["sca_ran"])
        self.assertEqual(info["components"], 3)

    def test_sca_dex_fingerprints_are_reused_not_recomputed(self):
        self._write_sca([_dep(fileName="gson.dex", group="com.google.code.gson",
                              artifact="gson", version="",
                              identifiers=[], source="dex-fingerprint")])
        with mock.patch.object(SB, "fingerprint_dex",
                               side_effect=AssertionError("must not re-scan")):
            info = SB.export_sbom(self.apk, cfg={}, workdir=self.work)
        self.assertTrue(info["sca_ran"])
        self.assertEqual(info["components"], 1)  # the SCA-carried gson entry
        fp = info["fingerprinting"]
        self.assertFalse(fp["performed"])
        self.assertIn("reused", fp["reason"])
        self.assertEqual(fp["entries_scanned"], 0)
        self.assertEqual(fp["bytes_scanned"], 0)
        self.assertIn(fp, [{"performed": False, "entries_scanned": 0, "bytes_scanned": 0,
                            "truncated": False, "reason": fp["reason"]}])

    def test_fingerprinting_failure_degrades_to_sca_only_inventory(self):
        self._write_sca([_dep()])
        with mock.patch.object(SB, "fingerprint_dex",
                               side_effect=RuntimeError("boom")):
            info = SB.export_sbom(self.apk, cfg={}, workdir=self.work)
        self.assertEqual(info["components"], 1)
        self.assertTrue(info["fingerprinting"]["truncated"])
        self.assertIn("failed", info["fingerprinting"]["reason"])

    def test_fingerprint_coverage_shape_when_disabled(self):
        self._write_sca([_dep()])
        info = SB.export_sbom(self.apk, cfg={"sbom": {"include_dex_fingerprints": False}},
                              workdir=self.work)
        fp = info["fingerprinting"]
        self.assertEqual(fp["performed"], False)
        self.assertEqual(fp["entries_scanned"], 0)
        self.assertEqual(fp["bytes_scanned"], 0)
        self.assertFalse(fp["truncated"])
        self.assertIn("disabled", fp["reason"])

    def test_app_metadata_hash_falls_back_to_the_apk_bytes(self):
        (self.work / "inventory.json").unlink()
        info = SB.export_sbom(self.apk, cfg={}, workdir=self.work)
        doc = json.loads((self.work / SB.CDX_FILENAME).read_text())
        app_hash = doc["metadata"]["component"]["hashes"][0]["content"]
        self.assertEqual(app_hash, C.sha256_file(self.apk))
        self.assertGreater(info["components"], 0)

    def test_disabled_by_config_raises_stage_unavailable(self):
        with self.assertRaises(C.StageUnavailable):
            SB.export_sbom(self.apk, cfg={"sbom": {"enabled": False}}, workdir=self.work)
        self.assertFalse((self.work / SB.CDX_FILENAME).exists())

    def test_spdx_can_be_disabled(self):
        self._write_sca([])
        info = SB.export_sbom(self.apk, cfg={"sbom": {"spdx": False}}, workdir=self.work)
        self.assertEqual(info["spdx"], "")
        self.assertTrue((self.work / SB.CDX_FILENAME).exists())
        self.assertFalse((self.work / SB.SPDX_FILENAME).exists())

    def test_invalid_document_is_never_persisted(self):
        self._write_sca([_dep()])
        with mock.patch.object(SB, "validate_cyclonedx",
                               return_value=["components.0: bad component"]):
            with self.assertRaises(SB.SbomValidationError):
                SB.export_sbom(self.apk, cfg={}, workdir=self.work)
        self.assertFalse((self.work / SB.CDX_FILENAME).exists())
        self.assertFalse((self.work / SB.SPDX_FILENAME).exists())

    def test_secret_shaped_strings_are_redacted_on_write(self):
        self._write_sca([_dep(fileName="ghp_A" + "b" * 30 + ".jar")])
        with mock.patch.object(C, "package_version", return_value="9.9.9"):
            SB.export_sbom(self.apk, cfg={}, workdir=self.work)
        raw = (self.work / SB.CDX_FILENAME).read_text()
        self.assertNotIn("ghp_A" + "b" * 30, raw)
        self.assertIn("ghp_[REDACTED]", raw)

    def test_two_secret_shaped_names_stay_distinct_valid_refs_after_redaction(self):
        # Redaction collapses different tokens to the same mask; the built
        # document must still be valid (unique bom-refs) and complete.
        secret_a = "ghp_" + "a" * 36
        secret_b = "ghp_" + "c" * 36
        self._write_sca([_dep(fileName=f"{secret_a}.jar", artifact="liba"),
                         _dep(fileName=f"{secret_b}.jar", artifact="libb")])
        SB.export_sbom(self.apk, cfg={}, workdir=self.work)
        raw = (self.work / SB.CDX_FILENAME).read_text()
        self.assertNotIn(secret_a, raw)
        self.assertNotIn(secret_b, raw)
        doc = json.loads(raw)
        self.assertEqual(len(doc["components"]), 4)  # 2 sca + 2 fingerprints
        refs = [c["bom-ref"] for c in doc["components"]]
        self.assertEqual(len(set(refs)), len(refs))
        self.assertEqual(SB.validate_cyclonedx(doc), [])

    def test_reused_truncated_sca_fingerprints_propagate_truncation(self):
        doc = {
            "schema_version": "1.0",
            "findings": [],
            "dependencies": [_dep(fileName="gson.dex", group="com.google.code.gson",
                                  artifact="gson", version="", identifiers=[],
                                  source="dex-fingerprint")],
            "apk_sha256": SHA256,
            "dex_fingerprint_coverage": {
                "entries_scanned": 1,
                "bytes_scanned": 100,
                "truncated": True,
                "reason": "stopped after 1 dex entries",
            },
        }
        C.write_json(self.work / "sca.json", doc)
        info = SB.export_sbom(self.apk, cfg={}, workdir=self.work)
        self.assertTrue(info["fingerprinting"]["truncated"])
        self.assertIn("stopped after 1 dex entries", info["fingerprinting"]["reason"])

    def test_stale_spdx_is_removed_when_spdx_disabled(self):
        self._write_sca([])
        SB.export_sbom(self.apk, cfg={"sbom": {"spdx": True}}, workdir=self.work)
        self.assertTrue((self.work / SB.SPDX_FILENAME).is_file())
        SB.export_sbom(self.apk, cfg={"sbom": {"spdx": False}}, workdir=self.work)
        self.assertFalse((self.work / SB.SPDX_FILENAME).exists())

    def test_missing_apk_fails_under_strict_mode(self):
        import audit as CLI
        missing = self.root / "missing.apk"
        with mock.patch.object(C, "workdir_for", return_value=self.work):
            rc = CLI._run_sbom_stage(SB, missing, cfg=C.Config({}), strict=True)
        self.assertEqual(rc, 2)
        manifest = C.load_run_manifest(self.work)
        self.assertEqual(manifest["sbom"]["status"], "error")


class TestSbomEdgeCasesAndScaIntegration(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.reports = self.root / "reports"
        self.work.mkdir(parents=True)
        self.reports.mkdir(parents=True)
        self.apk = self.root / "app.apk"
        with zipfile.ZipFile(self.apk, "w") as z:
            z.writestr("classes.dex", b"Lokhttp3/A; okhttp/4.12.0")

    def tearDown(self):
        self.td.cleanup()

    def test_dedupe_dependencies_merges_identifiers_sha1_and_does_not_mutate_inputs(self):
        jar = {
            "fileName": "okhttp.jar",
            "group": "com.squareup.okhttp3",
            "artifact": "okhttp3",
            "version": "",
            "sha1": SHA1,
            "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp3"],
        }
        dex = {
            "fileName": "okhttp3-4.12.0.dex",
            "group": "com.squareup.okhttp3",
            "artifact": "okhttp3",
            "version": "4.12.0",
            "sha1": "",
            "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp3@4.12.0"],
            "source": "dex-fingerprint",
        }
        jar_snap = json.dumps(jar, sort_keys=True)
        dex_snap = json.dumps(dex, sort_keys=True)

        kept_jar_first = SB.dedupe_dependencies([jar, dex])
        self.assertEqual(len(kept_jar_first), 1)
        self.assertEqual(kept_jar_first[0]["version"], "4.12.0")
        self.assertIn("pkg:maven/com.squareup.okhttp3/okhttp3@4.12.0",
                      kept_jar_first[0]["identifiers"])
        self.assertNotIn("pkg:maven/com.squareup.okhttp3/okhttp3",
                         kept_jar_first[0]["identifiers"])
        doc = SB.build_cyclonedx(kept_jar_first)
        self.assertEqual(doc["components"][0]["purl"],
                         "pkg:maven/com.squareup.okhttp3/okhttp3@4.12.0")

        kept_dex_first = SB.dedupe_dependencies([dex, jar])
        self.assertEqual(len(kept_dex_first), 1)
        self.assertEqual(kept_dex_first[0]["sha1"], SHA1)
        self.assertEqual(kept_dex_first[0]["fileName"], "okhttp.jar")
        self.assertEqual(json.dumps(jar, sort_keys=True), jar_snap)
        self.assertEqual(json.dumps(dex, sort_keys=True), dex_snap)

    def test_purl_for_encodes_spaces_and_prefers_resolved_version(self):
        dep = {
            "fileName": "foo.jar",
            "group": "com.example",
            "artifact": "foo bar",
            "version": "1.0 beta",
            "identifiers": ["pkg:maven/com.example/foo%20bar"],
        }
        purl = SB._purl_for(dep)
        self.assertNotIn(" ", purl)
        self.assertEqual(purl, "pkg:maven/com.example/foo%20bar@1.0%20beta")
        spdx = SB.build_spdx([dep], name="com.example.app")
        self.assertEqual(SB.validate_spdx(spdx), [])
        self.assertNotIn(" ", spdx["packages"][1]["externalRefs"][0]["referenceLocator"])

    def test_dedupe_cves_matches_aliases_preserves_provenance_and_does_not_mutate(self):
        osv_finding = {
            "rule_id": "SCA-OSV",
            "title": "GHSA-5mg8-w23w-74h3 in guava.jar",
            "severity": "medium",
            "confidence": "confirmed",
            "dependency": "libs/guava.jar",
            "version": "28.0-android",
            "cve": "GHSA-5mg8-w23w-74h3",
            "osv_id": "GHSA-5mg8-w23w-74h3",
            "aliases": ["CVE-2020-8908", "GHSA-5mg8-w23w-74h3"],
            "source": "osv",
        }
        dc_finding = {
            "rule_id": "SCA-CVE",
            "title": "CVE-2020-8908 in guava.jar",
            "severity": "low",
            "confidence": "potential",
            "dependency": "guava.jar",
            "version": "28.0-android",
            "cve": "CVE-2020-8908",
            "aliases": ["CVE-2020-8908"],
            "source": "sca",
        }
        osv_snap = json.dumps(osv_finding, sort_keys=True)
        dc_snap = json.dumps(dc_finding, sort_keys=True)
        merged = SB.dedupe_cves([osv_finding, dc_finding])
        self.assertEqual(len(merged), 1)
        f = merged[0]
        self.assertEqual(f["rule_id"], "SCA-CVE")
        self.assertEqual(f["cve"], "CVE-2020-8908")
        self.assertIn("SCA-OSV", f["also_reported_as"])
        self.assertEqual(f["source"], "osv+sca")
        self.assertEqual(f["severity"], "medium")
        self.assertEqual(f["confidence"], "confirmed")
        self.assertEqual(json.dumps(osv_finding, sort_keys=True), osv_snap)
        self.assertEqual(json.dumps(dc_finding, sort_keys=True), dc_snap)

    def test_fingerprint_dex_redacts_untrusted_names_and_rejects_bool_bounds(self):
        secret = "ghp_" + "x" * 36
        with zipfile.ZipFile(self.apk, "w") as z:
            z.writestr(f"{secret}/classes.dex", b"Lokhttp3/A;")
            z.writestr(f"{secret}/classes2.dex", b"Lcom/google/gson/Gson;")
        real_open = zipfile.ZipFile.open

        def bad_open(self_zf, name, *a, **kw):
            raise NotImplementedError("unsupported")

        with mock.patch.object(zipfile.ZipFile, "open", bad_open):
            deps, cov = SB.fingerprint_dex(self.apk, cfg={"sbom": {"dex_max_entries": True}})
        self.assertEqual(deps, [])
        self.assertTrue(cov["truncated"])
        self.assertNotIn(secret, cov["reason"])
        self.assertIn("ghp_[REDACTED]", cov["reason"])
        self.assertIn("classes.dex", cov["reason"])
        self.assertIn("classes2.dex", cov["reason"])
        # Keep reference to real_open to confirm patch only scoped this call.
        self.assertTrue(callable(real_open))

    def test_sca_run_works_when_dex_fingerprinting_disabled_and_dedupes_cves(self):
        from lib import osv as OSV
        from lib import sca as SCA

        cfg = {
            "paths": {
                "apks": str(self.root),
                "work": str(self.work),
                "reports": str(self.reports),
            },
            "sca": {
                "include_dex_fingerprints": False,
                "osv": {"enabled": True},
            },
        }
        dc_report = self.root / "dc.json"
        dc_report.write_text(json.dumps({
            "dependencies": [{
                "fileName": "guava-28.0-android.jar",
                "version": "28.0-android",
                "identifiers": {"package": [{"id": "pkg:maven/com.google.guava/guava@28.0-android"}]},
                "vulnerabilities": [{
                    "name": "CVE-2020-8908",
                    "description": "temp dir",
                    "cvssv3": {"baseScore": 3.3},
                    "references": [],
                }],
            }],
        }), encoding="utf-8")
        osv_finding = {
            "rule_id": "SCA-OSV",
            "title": "CVE-2020-8908 in guava-28.0-android.jar",
            "severity": "medium",
            "masvs": "MASVS-CODE-3",
            "confidence": "confirmed",
            "evidence": "GHSA-5mg8-w23w-74h3: temp dir",
            "location": "guava-28.0-android.jar",
            "dependency": "guava-28.0-android.jar",
            "version": "28.0-android",
            "cve": "CVE-2020-8908",
            "osv_id": "GHSA-5mg8-w23w-74h3",
            "aliases": ["CVE-2020-8908", "GHSA-5mg8-w23w-74h3"],
            "source": "osv",
        }
        with mock.patch.object(SCA, "_run_dc", return_value=dc_report), \
             mock.patch.object(OSV, "query_batch", return_value=[osv_finding]):
            rc = SCA.run([self.apk], cfg=cfg)
        self.assertEqual(rc, 0)
        wd = C.workdir_for(self.apk, cfg=cfg)
        sca_doc = json.loads((wd / "sca.json").read_text(encoding="utf-8"))
        self.assertEqual(len(sca_doc["findings"]), 1)
        self.assertEqual(sca_doc["findings"][0]["rule_id"], "SCA-CVE")
        self.assertIn("SCA-OSV", sca_doc["findings"][0]["also_reported_as"])
        self.assertEqual(sca_doc["dependencies"], [])


class TestOsvScannerPlugin(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work" / "com.example.app"
        self.work.mkdir(parents=True)
        self.apk = self.root / "app.apk"
        with zipfile.ZipFile(self.apk, "w") as z:
            z.writestr("classes.dex", b"Lokhttp3/A; okhttp/4.12.0")
        self.db_dir = self.root / "osv-db"
        self.db_dir.mkdir()
        (self.db_dir / "maven.zip").write_bytes(b"offline-db-bytes")

    def tearDown(self):
        self.td.cleanup()

    def test_plugin_discovered_and_disabled_by_default(self):
        from lib.plugins import runner as PR

        manifests = PR.discover()
        self.assertIn("osv_scanner", manifests)
        m = manifests["osv_scanner"]
        self.assertEqual(m["network"], "denied")
        self.assertEqual(m["config_key"], "analyzers.osv_scanner.enabled")
        res = PR.run_plugin(m, apk=self.apk, cfg={}, workdir=self.work)
        self.assertEqual(res["status"], "not_run")

    def test_offline_db_measurement_gate_rejects_missing_empty_or_oversized_db(self):
        from lib import osv_scanner as OS
        from lib.plugins import runner as PR

        with self.assertRaises(C.StageUnavailable):
            OS.measure_offline_db("")
        with self.assertRaises(C.StageUnavailable):
            OS.measure_offline_db(self.root / "nope")
        empty_db = self.root / "empty-db"
        empty_db.mkdir()
        with self.assertRaises(C.StageUnavailable):
            OS.measure_offline_db(empty_db)
        with self.assertRaises(C.StageUnavailable):
            OS.measure_offline_db(self.db_dir, max_bytes=4)

        m = PR.discover()["osv_scanner"]
        for bad_db_cfg in (
            {"enabled": True, "offline_db_dir": ""},
            {"enabled": True, "offline_db_dir": str(empty_db)},
            {"enabled": True, "offline_db_dir": str(self.db_dir), "max_db_bytes": 4},
        ):
            res = PR.run_plugin(
                m,
                apk=self.apk,
                cfg={"analyzers": {"osv_scanner": bad_db_cfg}},
                workdir=self.work,
            )
            self.assertEqual(res["status"], "unavailable")
            self.assertEqual(res["returncode"], 0)

    def test_offline_db_digest_identity_is_bounded_and_honest(self):
        # The DB identity record folds each file's SHA-256 into a
        # deterministic tree digest, smallest-first, within the digest
        # budget; whatever the budget does not cover is counted, not hashed,
        # and the record discloses the truncation instead of claiming a
        # whole-DB fingerprint.
        from lib import osv_scanner as OS

        (self.db_dir / "small.zip").write_bytes(b"S" * 100)
        (self.db_dir / "large.zip").write_bytes(b"L" * 4096)
        # setUp already placed maven.zip (16 bytes): three files, all hashed.
        stats = OS.measure_offline_db(self.db_dir, max_bytes=1 << 20)
        digest = stats["digest"]
        self.assertRegex(digest["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(digest["files"], 3)
        self.assertEqual(digest["bytes"], 16 + 100 + 4096)
        self.assertFalse(stats["digest_truncated"])

        # The tree digest is stable across calls and orderings.
        again = OS.measure_offline_db(self.db_dir, max_bytes=1 << 20)
        self.assertEqual(again["digest"]["sha256"], digest["sha256"])

        # A budget too small for the large file hashes only the two smaller
        # ones (smallest first) and marks the record truncated.
        part = OS.measure_offline_db(self.db_dir, max_bytes=1 << 20, digest_max_bytes=512)
        self.assertEqual(part["digest"]["files"], 2)
        self.assertEqual(part["digest"]["bytes"], 16 + 100)
        self.assertTrue(part["digest_truncated"])

        # A budget that excludes every file records an honest "nothing
        # hashed" instead of a fake digest.
        none = OS.measure_offline_db(self.db_dir, max_bytes=1 << 20, digest_max_bytes=1)
        self.assertNotIn("digest", none)
        self.assertTrue(none["digest_truncated"])

        # digest_max_bytes=0 disables hashing entirely and says so.
        off = OS.measure_offline_db(self.db_dir, max_bytes=1 << 20, digest_max_bytes=0)
        self.assertTrue(off["digest_disabled"])
        self.assertNotIn("digest", off)

        # A single mutated byte in one DB file changes the tree digest.
        original = (self.db_dir / "small.zip").read_bytes()
        (self.db_dir / "small.zip").write_bytes(b"X" * 100)
        mutated = OS.measure_offline_db(self.db_dir, max_bytes=1 << 20)
        self.assertNotEqual(mutated["digest"]["sha256"], digest["sha256"])
        (self.db_dir / "small.zip").write_bytes(original)

    def test_missing_binary_after_db_gate_reports_unavailable_without_crashing(self):
        # A valid DB with no osv-scanner binary resolves the binary to None;
        # the container-identity capture (which strings off the resolved
        # reference) must never dereference that None.
        from lib import osv_scanner as OS

        with mock.patch.object(OS, "osv_scanner_bin", return_value=None):
            with self.assertRaises(OS.OsvScannerStageError) as ctx:
                OS.scan_apk(
                    self.apk,
                    cfg={"analyzers": {"osv_scanner": {
                        "enabled": True, "offline_db_dir": str(self.db_dir)}}},
                    workdir=self.work,
                )
        self.assertEqual(ctx.exception.outcome, "unavailable")

    def test_osv_scanner_runs_offline_writes_canonical_findings_and_redacts(self):
        import subprocess
        from lib import osv_scanner as OS
        from lib import report_load as RL

        secret = "ghp_" + "s" * 36
        payload = {
            "results": [{
                "packages": [{
                    "package": {"name": "okhttp3", "version": "4.12.0"},
                    "vulnerabilities": [{
                        "id": "GHSA-1111-2222-3333",
                        "aliases": ["CVE-2024-0001"],
                        "summary": f"leak {secret}",
                        "database_specific": {"severity": "HIGH"},
                    }],
                }],
            }],
        }
        proc_ok = subprocess.CompletedProcess(
            args=["osv-scanner"],
            returncode=1,
            stdout=json.dumps(payload),
            stderr="",
        )
        proc_version = subprocess.CompletedProcess(
            args=["osv-scanner"],
            returncode=0,
            stdout="osv-scanner 1.2.3\n",
            stderr="",
        )
        cfg = {
            "paths": {"work": str(self.root / "work"), "reports": str(self.root / "reports")},
            "analyzers": {
                "osv_scanner": {
                    "enabled": True,
                    "offline_db_dir": str(self.db_dir),
                    "max_db_bytes": 1024 * 1024,
                }
            },
        }
        with mock.patch.object(OS, "osv_scanner_bin", return_value="/usr/bin/osv-scanner"), \
             mock.patch.object(C, "run", side_effect=[proc_version, proc_ok]) as mrun:
            doc = OS.scan_apk(self.apk, cfg=cfg, workdir=self.work)

        for bad_bin in ("osv\x00x", "-offline", "../../usr/bin/env"):
            with self.assertRaises(OS.OsvScannerStageError):
                OS.osv_scanner_bin({"analyzers": {"osv_scanner": {"binary": bad_bin}}})

        # The bounded engine-version probe runs first and is charged against
        # the same budget; the scan subprocess follows.
        probe = mrun.call_args_list[0][0][0]
        self.assertEqual(probe, ["/usr/bin/osv-scanner", "--version"])
        cmd = mrun.call_args_list[-1][0][0]
        self.assertIn("--offline", cmd)
        self.assertIn("--local-db-path", cmd)
        self.assertIn("--sbom", cmd)
        self.assertNotIn("--download-offline-databases", cmd)
        self.assertEqual(doc["tool_versions"], {"osv-scanner": "osv-scanner 1.2.3"})
        self.assertEqual(len(doc["findings"]), 1)

        art_path = self.work / OS.ARTEFACT_NAME
        raw = art_path.read_text(encoding="utf-8")
        self.assertNotIn(secret, raw)
        self.assertIn("ghp_[REDACTED]", raw)
        self.assertEqual(json.loads(raw)["tool_versions"], {"osv-scanner": "osv-scanner 1.2.3"})

        # Verify report loading deduplicates against dependency-check SCA-CVE.
        C.write_json(self.work / "inventory.json", {"package": "com.example.app"})
        C.write_json(self.work / "sca.json", {
            "schema_version": "1.0",
            "findings": [{
                "rule_id": "SCA-CVE",
                "title": "CVE-2024-0001 in okhttp3",
                "severity": "low",
                "masvs": "MASVS-CODE-3",
                "confidence": "potential",
                "evidence": "CVE-2024-0001",
                "location": "okhttp3",
                "dependency": "okhttp3",
                "version": "4.12.0",
                "cve": "CVE-2024-0001",
                "aliases": ["CVE-2024-0001"],
                "source": "sca",
            }],
            "dependencies": [],
        })
        loaded = RL.load_findings("com.example.app", cfg=cfg)
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded[0]["canonical_rule_id"], "SCA-CVE")
        self.assertIn("SCA-OSV", loaded[0].get("also_reported_as", []))

    def test_run_plugin_distinguishes_crash_invalid_json_and_timeout_from_unavailable(self):
        from lib import sbom as SB
        from lib.plugins import runner as PR

        SB.export_sbom(self.apk, workdir=self.work)
        m = PR.discover()["osv_scanner"]

        with exec_tempdir() as bin_td:
            bin_dir = Path(bin_td)
            # Crash whose stderr mentions "empty" / "not found" must still map to "error".
            crash_bin = bin_dir / "crash-osv"
            crash_bin.write_text("#!/bin/sh\necho 'database index empty' >&2\nexit 2\n", encoding="utf-8")
            crash_bin.chmod(0o755)
            res_err = PR.run_plugin(
                m,
                apk=self.apk,
                cfg={
                    "paths": {"work": str(self.root / "work")},
                    "analyzers": {"osv_scanner": {
                        "enabled": True,
                        "binary": str(crash_bin),
                        "offline_db_dir": str(self.db_dir),
                        "max_db_bytes": 1024 * 1024,
                    }},
                },
                workdir=self.work,
            )
            self.assertEqual(res_err["status"], "error")
            self.assertEqual(res_err["returncode"], 1)

            # Invalid JSON stdout -> "error".
            bad_json_bin = bin_dir / "bad-osv"
            bad_json_bin.write_text("#!/bin/sh\nprintf '{not-json'\nexit 0\n", encoding="utf-8")
            bad_json_bin.chmod(0o755)
            res_bad = PR.run_plugin(
                m,
                apk=self.apk,
                cfg={
                    "paths": {"work": str(self.root / "work")},
                    "analyzers": {"osv_scanner": {
                        "enabled": True,
                        "binary": str(bad_json_bin),
                        "offline_db_dir": str(self.db_dir),
                        "max_db_bytes": 1024 * 1024,
                    }},
                },
                workdir=self.work,
            )
            self.assertEqual(res_bad["status"], "error")

            # Timeout -> "timeout".
            slow_bin = bin_dir / "slow-osv"
            slow_bin.write_text("#!/bin/sh\nsleep 5\n", encoding="utf-8")
            slow_bin.chmod(0o755)
            res_to = PR.run_plugin(
                m,
                apk=self.apk,
                cfg={
                    "paths": {"work": str(self.root / "work")},
                    "analyzers": {"osv_scanner": {
                        "enabled": True,
                        "binary": str(slow_bin),
                        "offline_db_dir": str(self.db_dir),
                        "max_db_bytes": 1024 * 1024,
                        "timeout_sec": 1,
                    }},
                },
                workdir=self.work,
            )
            self.assertEqual(res_to["status"], "timeout")
            self.assertEqual(res_to["returncode"], 124)


def _encode_uleb128(val: int) -> bytes:
    out = bytearray()
    v = int(val)
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _build_dex_with_buildconfigs(
    class_specs: list[tuple[str, list[tuple[str, str]]]],
    extra_strings: list[str] | None = None,
) -> bytes:
    """Build a valid DEX image containing static string fields (e.g. BuildConfig constants)."""
    str_type_desc = "Ljava/lang/String;"
    strings: list[str] = []
    seen_s: set[str] = set()

    def _add_s(s: str) -> int:
        if s not in seen_s:
            seen_s.add(s)
            strings.append(s)
        return strings.index(s)

    _add_s(str_type_desc)
    for desc, fields in class_specs:
        _add_s(desc)
        for fname, fval in fields:
            _add_s(fname)
            _add_s(fval)
    for ex in extra_strings or []:
        _add_s(ex)

    type_descs = [str_type_desc] + [desc for desc, _ in class_specs]
    n_str = len(strings)
    n_type = len(type_descs)

    field_entries: list[tuple[int, int, int]] = []
    class_field_ranges: list[tuple[int, list[tuple[int, int]]]] = []
    for c_i, (_desc, fields) in enumerate(class_specs):
        cls_type_idx = 1 + c_i
        start_idx = len(field_entries)
        f_list: list[tuple[int, int]] = []
        for fname, fval in fields:
            fidx = len(field_entries)
            field_entries.append((cls_type_idx, 0, _add_s(fname)))
            f_list.append((fidx, _add_s(fval)))
        class_field_ranges.append((start_idx, f_list))

    n_fld = len(field_entries)
    n_cls = len(class_specs)

    string_ids_off = 112
    type_ids_off = string_ids_off + n_str * 4
    field_ids_off = type_ids_off + n_type * 4
    class_defs_off = field_ids_off + n_fld * 8
    data_off = class_defs_off + n_cls * 32

    header_tables = bytearray(data_off)
    data_buf = bytearray()

    for i, s in enumerate(strings):
        off = data_off + len(data_buf)
        struct.pack_into("<I", header_tables, string_ids_off + i * 4, off)
        raw = s.encode("utf-8")
        data_buf.extend(_encode_uleb128(len(raw)))
        data_buf.extend(raw)
        data_buf.append(0)

    for i, td in enumerate(type_descs):
        struct.pack_into("<I", header_tables, type_ids_off + i * 4, _add_s(td))

    for i, (cidx, tidx, nidx) in enumerate(field_entries):
        struct.pack_into("<HHI", header_tables, field_ids_off + i * 8, cidx, tidx, nidx)

    for c_i, (_start_idx, f_list) in enumerate(class_field_ranges):
        cd_off = data_off + len(data_buf) if f_list else 0
        if f_list:
            data_buf.extend(_encode_uleb128(len(f_list)))
            data_buf.extend(b"\x00\x00\x00")
            prev = 0
            for fidx, _v_sidx in f_list:
                diff = fidx - prev
                prev = fidx
                data_buf.extend(_encode_uleb128(diff))
                data_buf.extend(_encode_uleb128(0x19))  # ACC_PUBLIC | ACC_STATIC | ACC_FINAL
        sv_off = data_off + len(data_buf) if f_list else 0
        if f_list:
            data_buf.extend(_encode_uleb128(len(f_list)))
            for _fidx, v_sidx in f_list:
                # value_type=0x17 (STRING), value_arg=1 -> 2-byte little endian string index
                data_buf.append((1 << 5) | 0x17)
                data_buf.extend(struct.pack("<H", v_sidx))

        struct.pack_into(
            "<8I",
            header_tables,
            class_defs_off + c_i * 32,
            1 + c_i,
            0x1,
            0xFFFFFFFF,
            0,
            0xFFFFFFFF,
            0,
            cd_off,
            sv_off,
        )

    blob = bytearray(header_tables + data_buf)
    blob[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", blob, 32, len(blob))
    struct.pack_into("<I", blob, 36, 112)
    struct.pack_into("<I", blob, 40, 0x12345678)
    struct.pack_into("<II", blob, 56, n_str, string_ids_off)
    struct.pack_into("<II", blob, 64, n_type, type_ids_off)
    struct.pack_into("<II", blob, 80, n_fld, field_ids_off)
    struct.pack_into("<II", blob, 96, n_cls, class_defs_off)
    return bytes(blob)


def _build_elf64_with_soname(soname: str, payload: bytes = b"") -> bytes:
    """Build a minimal valid 64-bit ELF shared object carrying DT_SONAME and optional banner bytes."""
    ehdr_size = 64
    phdr_size = 56
    phnum = 2
    dynstr_off = ehdr_size + phdr_size * phnum
    dynstr_bytes = b"\x00" + soname.encode("ascii") + b"\x00"
    pad = (8 - ((dynstr_off + len(dynstr_bytes)) % 8)) % 8
    dyn_off = dynstr_off + len(dynstr_bytes) + pad
    dyn_entries = [
        (5, dynstr_off),          # DT_STRTAB
        (10, len(dynstr_bytes)),  # DT_STRSZ
        (14, 1),                  # DT_SONAME -> offset 1 in dynstr
        (0, 0),                   # DT_NULL
    ]
    dyn_bytes = b"".join(struct.pack("<QQ", tag, val) for tag, val in dyn_entries)
    total_size = dyn_off + len(dyn_bytes) + len(payload)

    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        "<HHIQQQI6H",
        3,          # ET_DYN
        183,        # EM_AARCH64
        1,          # EV_CURRENT
        0,
        ehdr_size,  # e_phoff
        0,          # e_shoff
        0,
        ehdr_size,
        phdr_size,
        phnum,
        64,
        0,
        0,
    )
    ph_load = struct.pack(
        "<IIQQQQQQ",
        1,          # PT_LOAD
        4,          # PF_R
        0,
        0,
        0,
        total_size,
        total_size,
        0x1000,
    )
    ph_dyn = struct.pack(
        "<IIQQQQQQ",
        2,          # PT_DYNAMIC
        6,
        dyn_off,
        dyn_off,
        dyn_off,
        len(dyn_bytes),
        len(dyn_bytes),
        8,
    )
    return ehdr + ph_load + ph_dyn + dynstr_bytes + (b"\x00" * pad) + dyn_bytes + payload


class TestModernApkComponentDiscovery(unittest.TestCase):
    """Component & version discovery for R8/Play Store APKs without raw JARs."""

    def test_dex_signatures_cover_comprehensive_sdk_catalog_and_safe_purls(self):
        self.assertGreaterEqual(len(SB.DEX_SIGNATURES), 35)
        self.assertLessEqual(len(SB.DEX_SIGNATURES), 60)
        seen_markers = set()
        for sig in SB.DEX_SIGNATURES:
            marker = sig["marker"]
            self.assertNotIn(marker, seen_markers)
            seen_markers.add(marker)
            self.assertTrue(sig.get("group") and sig.get("artifact"), f"missing Maven coords on {sig}")
            dep = SB._marker_dependency(sig, "1.2.3")
            purl = SB._purl_for(dep)
            self.assertEqual(purl, f"pkg:maven/{sig['group']}/{sig['artifact']}@1.2.3")

    def test_meta_inf_version_parsing_and_sbom_export(self):
        with exec_tempdir() as td:
            root = Path(td)
            apk = root / "r8.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("AndroidManifest.xml", b"manifest")
                z.writestr("META-INF/androidx.core_core.version", "1.12.0\n")
                z.writestr("META-INF/com.squareup.okhttp3_okhttp.version", "4.9.0\n")
                z.writestr("META-INF/org.jetbrains.kotlinx_kotlinx-coroutines-android.version", "1.7.3\n")
                z.writestr(
                    "META-INF/maven/com.shaded/helper/pom.properties",
                    "groupId=com.shaded\nartifactId=helper\nversion=3.1.4\n",
                )
                # Unsafe / junk version files must be ignored safely.
                z.writestr("META-INF/.._evil.version", "1.0.0\n")
                z.writestr("META-INF/com.example_unspec.version", "unspecified\n")
                z.writestr("META-INF/bad\nline.version", "1.0.0\n")
                sinfo = zipfile.ZipInfo("META-INF/com.evil_sym.version")
                sinfo.create_system = 3
                sinfo.external_attr = (stat.S_IFLNK | 0o777) << 16
                z.writestr(sinfo, "/etc/passwd")

            deps = OSV.extract_apk_identities(apk, include_native=False)
            coords = {(d["group"], d["artifact"]): d["version"] for d in deps}
            self.assertEqual(coords[("androidx.core", "core")], "1.12.0")
            self.assertEqual(coords[("com.squareup.okhttp3", "okhttp")], "4.9.0")
            self.assertEqual(coords[("org.jetbrains.kotlinx", "kotlinx-coroutines-android")], "1.7.3")
            self.assertEqual(coords[("com.shaded", "helper")], "3.1.4")
            self.assertEqual(len(deps), 4)
            purls = {d["identifiers"][0] for d in deps}
            self.assertIn("pkg:maven/com.squareup.okhttp3/okhttp@4.9.0", purls)

            work = root / "work" / "r8"
            work.mkdir(parents=True)
            info = SB.export_sbom(apk, cfg={}, workdir=work)
            self.assertEqual(info["components"], 4)
            cdx = json.loads((work / SB.CDX_FILENAME).read_text(encoding="utf-8"))
            spdx = json.loads((work / SB.SPDX_FILENAME).read_text(encoding="utf-8"))
            self.assertEqual(SB.validate_cyclonedx(cdx), [])
            self.assertEqual(SB.validate_spdx(spdx), [])

    def test_dex_buildconfig_and_source_buildconfig_exclude_audited_app(self):
        with exec_tempdir() as td:
            root = Path(td)
            dex_bytes = _build_dex_with_buildconfigs(
                [
                    ("Lcom/example/myshop/BuildConfig;", [
                        ("APPLICATION_ID", "com.example.myshop"),
                        ("VERSION_NAME", "9.9.9"),
                    ]),
                    ("Lio/sentry/BuildConfig;", [
                        ("VERSION_NAME", "6.28.0"),
                    ]),
                    ("Lcom/vendor/customsdk/BuildConfig;", [
                        ("LIBRARY_PACKAGE_NAME", "com.vendor.customsdk"),
                        ("VERSION_NAME", "2.4.1"),
                    ]),
                ],
                extra_strings=["Lkotlin/jvm/internal/Intrinsics;", "kotlin/1.9.22"],
            )
            apk = root / "dex_bc.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("classes.dex", dex_bytes)

            fps, _cov = SB.fingerprint_dex(apk, app_package="com.example.myshop")
            by_coord = {(d["group"], d["artifact"]): d["version"] for d in fps}
            self.assertNotIn(("com.example.myshop", "myshop"), by_coord)
            self.assertEqual(by_coord[("io.sentry", "sentry-android")], "6.28.0")
            self.assertEqual(by_coord[("com.vendor.customsdk", "customsdk")], "2.4.1")
            self.assertEqual(by_coord[("org.jetbrains.kotlin", "kotlin-stdlib")], "1.9.22")

            src = root / "jadx" / "sources"
            (src / "com" / "example" / "myshop").mkdir(parents=True)
            (src / "com" / "example" / "myshop" / "BuildConfig.java").write_text(
                'package com.example.myshop;\n'
                'public final class BuildConfig {\n'
                '  public static final String APPLICATION_ID = "com.example.myshop";\n'
                '  public static final String VERSION_NAME = "9.9.9";\n'
                '}\n',
                encoding="utf-8",
            )
            (src / "com" / "squareup" / "picasso").mkdir(parents=True)
            (src / "com" / "squareup" / "picasso" / "BuildConfig.java").write_text(
                'package com.squareup.picasso;\n'
                'public final class BuildConfig {\n'
                '  public static final String VERSION_NAME = "2.71828";\n'
                '}\n',
                encoding="utf-8",
            )
            (src / "com" / "other" / "widget").mkdir(parents=True)
            (src / "com" / "other" / "widget" / "WidgetVersion.kt").write_text(
                'package com.other.widget\n'
                'object WidgetVersion {\n'
                '  const val LIBRARY_PACKAGE_NAME = "com.other.widget"\n'
                '  const val LIBRARY_VERSION = "1.4.2"\n'
                '}\n',
                encoding="utf-8",
            )
            src_deps = SB.extract_source_versions(src, app_package="com.example.myshop")
            src_coords = {(d["group"], d["artifact"]): d["version"] for d in src_deps}
            self.assertEqual(src_coords[("com.squareup.picasso", "picasso")], "2.71828")
            self.assertEqual(src_coords[("com.other.widget", "widget")], "1.4.2")
            self.assertNotIn(("com.example.myshop", "myshop"), src_coords)

    def test_native_elf_soname_and_embedded_version_banners(self):
        with exec_tempdir() as td:
            root = Path(td)
            # 1) DT_SONAME alone (ABI ".4" must not become version "4")
            curl_so = root / "libcurl.so"
            curl_so.write_bytes(_build_elf64_with_soname("libcurl.so.4"))
            elf_info = N.parse_elf(curl_so)
            self.assertIsNotNone(elf_info)
            self.assertEqual(elf_info.soname, "libcurl.so.4")
            ident_curl = OSV.extract_identity(curl_so)
            self.assertEqual(ident_curl["artifact"], "curl")
            self.assertIsNone(ident_curl["version"])
            self.assertEqual(ident_curl["identifiers"], ["pkg:generic/curl"])

            # 2) DT_SONAME + OpenSSL banner inside ELF
            ssl_so = root / "libcrypto.so"
            ssl_so.write_bytes(_build_elf64_with_soname("libcrypto.so.1.1", b"OpenSSL 1.1.1w  11 Sep 2023\x00"))
            ident_ssl = OSV.extract_identity(ssl_so)
            self.assertEqual(ident_ssl["artifact"], "openssl")
            self.assertEqual(ident_ssl["version"], "1.1.1w")
            self.assertEqual(ident_ssl["identifiers"], ["pkg:generic/openssl@1.1.1w"])

            # 3) BoringSSL banner suppresses fake OpenSSL 1.1.0 header compatibility string
            boring = OSV.extract_native_identities_from_bytes(
                b"\x00BoringSSL\x00OpenSSL 1.1.0\x00", file_name="libssl.so",
            )
            self.assertEqual([d["artifact"] for d in boring], ["boringssl"])

            # 4) Multi-library APK lib/<abi>/*.so scan (SQLite + libpng + expat + zlib + ffmpeg)
            apk = root / "native_libs.apk"
            native_payload = (
                b"\x00SQLite 3.42.0\x00"
                b"libpng version 1.6.39 - April 2023\x00"
                b"expat_2.5.0\x00"
                b"deflate 1.2.13 Copyright 1995-2022 Mark Adler\x00"
                b"FFmpeg version n5.1.2\x00"
            )
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("lib/arm64-v8a/libengine.so", native_payload)
                z.writestr("lib/armeabi-v7a/libengine.so", native_payload)

            native_deps = OSV.extract_apk_identities(apk, include_native=True)
            deduped = SB.dedupe_dependencies(native_deps)
            by_art = {d["artifact"]: d for d in deduped}
            self.assertEqual(by_art["sqlite"]["version"], "3.42.0")
            self.assertEqual(by_art["libpng"]["version"], "1.6.39")
            self.assertEqual(by_art["expat"]["version"], "2.5.0")
            self.assertEqual(by_art["zlib"]["version"], "1.2.13")
            self.assertEqual(by_art["ffmpeg"]["version"], "5.1.2")
            self.assertEqual(len(deduped), 5, "identical native versions across ABIs must collapse cleanly")

            cdx = SB.build_cyclonedx(deduped, name="com.example.native")
            spdx = SB.build_spdx(deduped, name="com.example.native")
            self.assertEqual(SB.validate_cyclonedx(cdx), [])
            self.assertEqual(SB.validate_spdx(spdx), [])

    def test_dedupe_across_meta_inf_dex_syft_and_osv_scanner_and_cve_sources(self):
        with exec_tempdir() as td:
            root = Path(td)
            apk = root / "combo.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("classes.dex", b"Lokhttp3/OkHttpClient; okhttp/4.9.0")
                z.writestr("META-INF/com.squareup.okhttp3_okhttp.version", "4.9.0\n")

            app_sha = C.sha256_file(apk)
            work = root / "work" / "combo"
            work.mkdir(parents=True)
            # Fresh Syft CDX matching app_sha adds coil without duplicating okhttp.
            syft_cdx = SB.build_cyclonedx(
                [
                    {
                        "fileName": "com.squareup.okhttp3:okhttp",
                        "group": "com.squareup.okhttp3",
                        "artifact": "okhttp",
                        "version": "4.9.0",
                        "sha1": "",
                        "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp@4.9.0"],
                        "source": "syft",
                    },
                    {
                        "fileName": "coil-2.5.0.jar",
                        "group": "io.coil-kt",
                        "artifact": "coil",
                        "version": "2.5.0",
                        "sha1": "",
                        "identifiers": ["pkg:maven/io.coil-kt/coil@2.5.0"],
                        "source": "syft",
                    },
                ],
                name="com.example.combo",
                apk_sha256=app_sha,
            )
            C.write_json(work / "sbom.syft.cdx.json", syft_cdx)

            # Merging jar SHA-1 + DEX okhttp3 + META-INF okhttp + native multiple versions
            raw_deps = [
                {
                    "fileName": "okhttp3-4.9.0.dex",
                    "group": "com.squareup.okhttp3",
                    "artifact": "okhttp3",
                    "version": "",
                    "sha1": "",
                    "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp3"],
                    "source": "dex-fingerprint",
                },
                {
                    "fileName": "META-INF/com.squareup.okhttp3_okhttp.version",
                    "group": "com.squareup.okhttp3",
                    "artifact": "okhttp",
                    "version": "4.9.0",
                    "sha1": "",
                    "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp@4.9.0"],
                    "source": "meta-inf-version",
                },
                {
                    "fileName": "okhttp.jar",
                    "group": "com.squareup.okhttp3",
                    "artifact": "okhttp",
                    "version": "",
                    "sha1": SHA1,
                    "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp"],
                },
                {
                    "fileName": "lib/arm64-v8a/libcrypto.so",
                    "group": None,
                    "artifact": "openssl",
                    "version": "1.1.1w",
                    "sha1": "1" * 40,
                    "identifiers": ["pkg:generic/openssl@1.1.1w"],
                    "source": "native-binary",
                },
                {
                    "fileName": "lib/arm64-v8a/libssl3.so",
                    "group": None,
                    "artifact": "openssl",
                    "version": "3.0.12",
                    "sha1": "2" * 40,
                    "identifiers": ["pkg:generic/openssl@3.0.12"],
                    "source": "native-binary",
                },
            ]
            merged = SB.dedupe_dependencies(raw_deps)
            self.assertEqual(len(merged), 3)
            ok = next(d for d in merged if d["group"] == "com.squareup.okhttp3")
            self.assertEqual(ok["artifact"], "okhttp")
            self.assertEqual(ok["version"], "4.9.0")
            self.assertEqual(ok["sha1"], SHA1)
            self.assertEqual(ok["identifiers"], ["pkg:maven/com.squareup.okhttp3/okhttp@4.9.0"])

            info = SB.export_sbom(apk, cfg={}, workdir=work)
            self.assertEqual(info["components"], 2)  # okhttp@4.9.0 + coil@2.5.0
            cdx = json.loads((work / SB.CDX_FILENAME).read_text(encoding="utf-8"))
            spdx = json.loads((work / SB.SPDX_FILENAME).read_text(encoding="utf-8"))
            self.assertEqual(SB.validate_cyclonedx(cdx), [])
            self.assertEqual(SB.validate_spdx(spdx), [])

            # Cross-engine CVE dedupe across META-INF, osv_scanner, and dc, without colliding different groups named "core".
            cves = SB.dedupe_cves([
                {
                    "rule_id": "SCA-OSV",
                    "cve": "CVE-2023-3635",
                    "osv_id": "GHSA-w33c-445m-f8w7",
                    "aliases": ["CVE-2023-3635", "GHSA-w33c-445m-f8w7"],
                    "dependency": "META-INF/com.squareup.okhttp3_okhttp.version",
                    "version": "4.9.0",
                    "severity": "high",
                    "source": "osv",
                },
                {
                    "rule_id": "SCA-OSV",
                    "cve": "CVE-2023-3635",
                    "osv_id": "GHSA-w33c-445m-f8w7",
                    "aliases": ["CVE-2023-3635"],
                    "dependency": "com.squareup.okhttp3:okhttp",
                    "version": "4.9.0",
                    "severity": "medium",
                    "source": "osv_scanner",
                },
                {
                    "rule_id": "SCA-CVE",
                    "cve": "CVE-2023-3635",
                    "dependency": "okhttp-4.9.0.jar",
                    "version": "4.9.0",
                    "severity": "high",
                    "source": "dependency-check",
                },
                {
                    "rule_id": "SCA-OSV",
                    "cve": "CVE-2024-9999",
                    "dependency": "META-INF/androidx.core_core.version",
                    "version": "1.12.0",
                    "severity": "medium",
                    "source": "osv",
                },
                {
                    "rule_id": "SCA-OSV",
                    "cve": "CVE-2024-9999",
                    "dependency": "META-INF/com.other_core.version",
                    "version": "1.12.0",
                    "severity": "medium",
                    "source": "osv",
                },
            ])
            self.assertEqual(len(cves), 3)
            self.assertEqual(cves[0]["rule_id"], "SCA-CVE")
            self.assertEqual(sorted(cves[0]["sources"]), ["dependency-check", "osv", "osv_scanner"])

    def test_load_syft_components_rejects_missing_or_mismatched_app_hash(self):
        with exec_tempdir() as td:
            work = Path(td) / "work"
            work.mkdir()
            syft_doc = SB.build_cyclonedx(
                [{
                    "fileName": "coil-2.5.0.jar",
                    "group": "io.coil-kt",
                    "artifact": "coil",
                    "version": "2.5.0",
                    "sha1": "",
                    "identifiers": ["pkg:maven/io.coil-kt/coil@2.5.0"],
                    "source": "syft",
                }],
                name="com.example.app",
                apk_sha256="",  # no SHA-256 recorded on metadata.component
            )
            C.write_json(work / "sbom.syft.cdx.json", syft_doc)
            self.assertEqual(SB._load_syft_components(work, apk_sha256="a" * 64), [])



def _write_minimal_ipa(dest: Path, extra_files: dict[str, bytes]) -> None:
    """Write a minimal synthetic ``.ipa`` carrying only the given payload files."""
    app_prefix = "Payload/TestApp.app/"
    with zipfile.ZipFile(dest, "w") as zf:
        zf.writestr(app_prefix + "Info.plist", (
            b"bplist00"  # not parsed by fingerprint_ipa (app plist is only located, not read)
        ))
        for rel, blob in extra_files.items():
            zf.writestr(app_prefix + rel.lstrip("/"), blob)


class TestPodfileLockGraph(unittest.TestCase):
    """Podfile.lock parsing: resolved pods, subspec dependency edges, nested-only pods."""

    def test_nested_subspecs_become_edges_not_components(self):
        lock = (
            b"PODS:\n"
            b"  - Alamofire (5.9.1):\n"
            b"    - Alamofire/Core (= 5.9.1)\n"
            b"  - Firebase/CoreOnly (10.18.0):\n"
            b"    - FirebaseAnalytics (~> 10.18.0)\n"
            b"  - FirebaseAnalytics (10.18.0):\n"
            b"    - FirebaseAnalytics/AdIdSupport (= 10.18.0)\n"
            b"    - GoogleAppMeasurement (= 10.18.0)\n"
            b"  - FMDB (2.7.5):\n"
            b"    - FMDB/standard (= 2.7.5):\n"
            b"      - SQLite.swift/common (= 0.13.3)\n"
            b'  - "KeychainAccess (4.2.2)"\n'
            b"\n"
            b"DEPENDENCIES:\n"
            b"  - Alamofire (~> 5.9)\n"
        )
        deps, issues = SB._parse_podfile_lock(lock, "Payload/TestApp.app/Podfile.lock")
        self.assertEqual(issues, [])
        by_name = {d["artifact"]: d for d in deps}
        # Resolved pods only: no nested subspec line became a component.
        self.assertEqual(
            sorted(by_name),
            ["Alamofire", "FMDB", "Firebase", "FirebaseAnalytics", "GoogleAppMeasurement",
             "KeychainAccess", "SQLite.swift"],
        )
        # A pod declared through a subspec path is inventoried as its root pod.
        self.assertEqual(by_name["Firebase"]["version"], "10.18.0")
        self.assertEqual(by_name["Firebase"]["identifiers"],
                         ["pkg:cocoapods/Firebase@10.18.0"])
        # Self-subspecs add no dependency edge.
        self.assertNotIn("depends_on", by_name["Alamofire"])
        self.assertNotIn("depends_on", by_name["KeychainAccess"])
        # Cross-pod subspec dependencies become edges on the parent component,
        # naming the root pod the edge resolves to.
        self.assertEqual(by_name["Firebase"].get("depends_on"), ["FirebaseAnalytics"])
        self.assertEqual(by_name["FirebaseAnalytics"].get("depends_on"),
                         ["GoogleAppMeasurement"])
        self.assertEqual(by_name["FMDB"].get("depends_on"), ["SQLite.swift"])
        # An internal subspec pin never becomes an edge to the pod itself.
        self.assertNotIn("Alamofire", by_name["Alamofire"].get("depends_on") or [])

    def test_component_only_in_nested_form_is_inventoried_once(self):
        lock = (
            b"PODS:\n"
            b"  - Wrapper (1.0.0):\n"
            b"    - OrphanPod (= 2.3.4)\n"
            b"    - RangePod (~> 3.2)\n"
        )
        deps, issues = SB._parse_podfile_lock(lock, "Podfile.lock")
        self.assertEqual(issues, [])
        by_name = {d["artifact"]: d for d in deps}
        self.assertEqual(len(deps), 3)
        # The nested-only pod is a real component with its exact pinned version.
        self.assertEqual(by_name["OrphanPod"]["version"], "2.3.4")
        self.assertEqual(by_name["OrphanPod"]["identifiers"],
                         ["pkg:cocoapods/OrphanPod@2.3.4"])
        self.assertEqual(by_name["Wrapper"].get("depends_on"), ["OrphanPod", "RangePod"])
        # A range constraint is not a version and is never recorded as one.
        self.assertEqual(by_name["RangePod"]["version"], "")
        self.assertEqual(by_name["RangePod"]["identifiers"], ["pkg:cocoapods/RangePod"])

    def test_duplicate_top_level_pods_dedupe(self):
        lock = (
            b"PODS:\n"
            b"  - Alamofire (5.9.1)\n"
            b"  - Alamofire (5.9.1):\n"
            b"    - Alamofire/Core (= 5.9.1)\n"
        )
        deps, issues = SB._parse_podfile_lock(lock, "Podfile.lock")
        self.assertEqual(issues, [])
        self.assertEqual(len(deps), 1)
        self.assertEqual(deps[0]["artifact"], "Alamofire")

    def test_unrecognized_lines_and_missing_section_are_reported(self):
        deps, issues = SB._parse_podfile_lock(
            b"PODS:\n"
            b"  - Broken (1.0\n"
            b"  - Fine (2.0)\n",
            "Podfile.lock")
        self.assertEqual([d["artifact"] for d in deps], ["Fine"])
        self.assertEqual(issues, ["1 unrecognized entry line(s) in PODS section"])

        deps2, issues2 = SB._parse_podfile_lock(b"DEPENDENCIES:\n  - A (~> 1)\n", "Podfile.lock")
        self.assertEqual(deps2, [])
        self.assertEqual(issues2, ["no PODS section found"])

    def test_bom_prefixed_lock_still_parses(self):
        deps, issues = SB._parse_podfile_lock(
            b"\xef\xbb\xbfPODS:\n  - Alamofire (5.9.1)\n", "Podfile.lock")
        self.assertEqual(issues, [])
        self.assertEqual([d["artifact"] for d in deps], ["Alamofire"])

    def test_case_variant_edges_resolve_to_one_relationship(self):
        lock = (
            b"PODS:\n"
            b"  - Wrapper (1.0.0):\n"
            b"    - TargetPod (= 2.0.0)\n"
            b"    - targetpod (= 2.0.0)\n"
            b"  - TargetPod (2.0.0)\n"
        )
        deps, issues = SB._parse_podfile_lock(lock, "Podfile.lock")
        self.assertEqual(issues, [])
        wrapper = [d for d in deps if d["artifact"] == "Wrapper"][0]
        self.assertEqual(wrapper.get("depends_on"), ["TargetPod", "targetpod"])

        spdx = SB.build_spdx(deps, name="app", apk_sha256=SHA256,
                             document_namespace="https://secaudit.local/sbom/app/x")
        rels = [(r["spdxElementId"], r["relatedSpdxElement"])
                for r in spdx["relationships"] if r["relationshipType"] == "DEPENDS_ON"]
        self.assertEqual(len(rels), len(set(rels)))
        self.assertEqual(SB.validate_spdx(spdx), [])

        cdx = SB.build_cyclonedx(deps, name="app", apk_sha256=SHA256,
                                 serial_number="urn:uuid:00000000-0000-0000-0000-000000000000")
        edges = [e["dependsOn"] for e in cdx.get("dependencies") or []]
        for depends_on in edges:
            self.assertEqual(len(depends_on), len(set(depends_on)))
        self.assertEqual(SB.validate_cyclonedx(cdx), [])

    def test_graph_reaches_cyclonedx_and_spdx_documents_and_validates(self):
        lock = (
            b"PODS:\n"
            b"  - FMDB (2.7.5):\n"
            b"    - FMDB/standard (= 2.7.5):\n"
            b"      - SQLite.swift/common (= 0.13.3)\n"
            b"  - SQLite.swift (0.13.3):\n"
        )
        deps, _issues = SB._parse_podfile_lock(lock, "Podfile.lock")
        cdx = SB.build_cyclonedx(deps, name="app", apk_sha256=SHA256,
                                 serial_number="urn:uuid:00000000-0000-0000-0000-000000000000")
        graph = {entry["ref"]: entry["dependsOn"] for entry in cdx.get("dependencies") or []}
        refs = {c["name"]: c["bom-ref"] for c in cdx["components"]}
        self.assertEqual(graph[refs["FMDB"]], [refs["SQLite.swift"]])
        self.assertNotIn(refs["SQLite.swift"], graph)
        self.assertEqual(SB.validate_cyclonedx(cdx), [])

        spdx = SB.build_spdx(deps, name="app", apk_sha256=SHA256,
                             document_namespace="https://secaudit.local/sbom/app/x")
        dep_edges = {
            r["spdxElementId"]: r["relatedSpdxElement"]
            for r in spdx["relationships"] if r["relationshipType"] == "DEPENDS_ON"
        }
        spdx_refs = {p["name"]: p["SPDXID"] for p in spdx["packages"]}
        self.assertEqual(dep_edges, {spdx_refs["FMDB"]: spdx_refs["SQLite.swift"]})
        self.assertEqual(SB.validate_spdx(spdx), [])


class TestPackageResolvedIdentity(unittest.TestCase):
    """SwiftPM pins: revisions are identities, never semantic versions."""

    def test_version_pin_keeps_semantic_version_and_purl(self):
        doc = {
            "pins": [{
                "identity": "swift-crypto",
                "location": "https://github.com/apple/swift-crypto.git",
                "state": {"version": "3.2.0", "revision": "b" * 40},
            }],
            "version": 2,
        }
        deps, issues = SB._parse_package_resolved(json.dumps(doc).encode(), "Package.resolved")
        self.assertEqual(issues, [])
        self.assertEqual(deps[0]["version"], "3.2.0")
        self.assertEqual(deps[0]["revision"], "b" * 40)
        self.assertEqual(deps[0]["identifiers"],
                         ["pkg:swift/github.com/apple/swift-crypto@3.2.0"])

    def test_revision_only_pin_is_versionless_and_keeps_full_revision(self):
        doc = {
            "pins": [{
                "identity": "branchy",
                "location": "https://github.com/example/branchy.git",
                "state": {"revision": "0123456789abcdef" * 2 + "0123"},
            }],
            "version": 2,
        }
        deps, issues = SB._parse_package_resolved(json.dumps(doc).encode(), "Package.resolved")
        self.assertEqual(issues, [])
        dep = deps[0]
        # The full commit hash is preserved; the component stays versionless.
        self.assertEqual(dep["version"], "")
        self.assertEqual(dep["revision"], "0123456789abcdef" * 2 + "0123")
        self.assertNotRegex(dep["version"], r"\d+\.\d+")
        self.assertEqual(dep["identifiers"], ["pkg:swift/github.com/example/branchy"])
        # No 12-character truncation survives anywhere in the entry.
        self.assertNotIn("0123456789ab", json.dumps(dep).replace(dep["revision"], ""))

        cdx = SB.build_cyclonedx(deps, name="app", apk_sha256=SHA256)
        comp = cdx["components"][0]
        self.assertNotIn("version", comp)
        props = {p["name"]: p["value"] for p in comp.get("properties") or []}
        self.assertEqual(props.get("secaudit:revision"), "0123456789abcdef" * 2 + "0123")
        self.assertEqual(SB.validate_cyclonedx(cdx), [])

        spdx = SB.build_spdx(deps, name="app", apk_sha256=SHA256,
                             document_namespace="https://secaudit.local/sbom/app/x")
        pkg = [p for p in spdx["packages"] if p["name"] == "branchy"][0]
        self.assertNotIn("versionInfo", pkg)
        self.assertIn("0123456789abcdef" * 2 + "0123", pkg.get("comment", ""))
        self.assertEqual(SB.validate_spdx(spdx), [])

    def test_legacy_object_pins_are_still_read(self):
        doc = {"object": {"pins": [{
            "package": "LegacyPkg",
            "repositoryURL": "https://example.com/LegacyPkg.git",
            "state": {"version": "1.2.3"},
        }]}, "version": 1}
        deps, issues = SB._parse_package_resolved(json.dumps(doc).encode(), "Package.resolved")
        self.assertEqual(issues, [])
        self.assertEqual(deps[0]["artifact"], "LegacyPkg")
        self.assertEqual(deps[0]["version"], "1.2.3")

    def test_malformed_input_reports_issues_instead_of_silence(self):
        cases = [
            (b"{not json", ["invalid JSON"]),
            (b'["a list"]', ["not a JSON object"]),
            (b'{"version": 2}', ["no pins array"]),
            (b'{"pins": [{"nope": 1}]}', ["1 pin(s) skipped (missing identity or wrong shape)"]),
            # Bundle-derived content is untrusted: a document nesting deeper
            # than the decoder tolerates is an unparseable manifest, never a
            # crash of the surrounding scan.
            (b"[" * 100000, ["invalid JSON"]),
        ]
        for blob, expected in cases:
            deps, issues = SB._parse_package_resolved(blob, "Package.resolved")
            self.assertEqual(deps, [])
            self.assertEqual(issues, expected)

    def test_malformed_manifests_qualify_ipa_fingerprint_coverage(self):
        with tempfile.TemporaryDirectory() as td:
            ipa = Path(td) / "Broken.ipa"
            _write_minimal_ipa(ipa, {
                "Podfile.lock": b"PODS:\n  - Broken (1.0\n",
                "Package.resolved": b"{not json",
                "Frameworks/Good.framework/Info.plist": (
                    b"<plist><dict>"
                    b"<key>CFBundleIdentifier</key><string>org.cocoapods.Good</string>"
                    b"<key>CFBundleName</key><string>Good</string>"
                    b"<key>CFBundleShortVersionString</key><string>1.0</string>"
                    b"</dict></plist>"
                ),
            })
            deps, cov = SB.fingerprint_ipa(ipa)
            # The readable framework is still inventoried; the broken manifests
            # are named and counted, and the scan is not reported complete.
            self.assertEqual([d["artifact"] for d in deps], ["Good"])
            self.assertEqual(cov["manifests_invalid"], 2)
            self.assertTrue(cov["truncated"])
            self.assertIn("Podfile.lock:", cov["reason"])
            self.assertIn("Package.resolved:", cov["reason"])

    def test_healthy_manifests_keep_complete_coverage(self):
        with tempfile.TemporaryDirectory() as td:
            ipa = Path(td) / "Healthy.ipa"
            _write_minimal_ipa(ipa, {
                "Podfile.lock": b"PODS:\n  - Alamofire (5.9.1)\n",
                "Package.resolved": json.dumps({"pins": [
                    {"identity": "swift-crypto",
                     "location": "https://github.com/apple/swift-crypto.git",
                     "state": {"version": "3.2.0"}}]}).encode(),
            })
            deps, cov = SB.fingerprint_ipa(ipa)
            self.assertFalse(cov["truncated"])
            self.assertEqual(cov["manifests_invalid"], 0)
            self.assertTrue(cov["reason"].startswith("completed:"))
            self.assertEqual({d["artifact"] for d in deps},
                             {"Alamofire", "swift-crypto"})

    def test_nested_framework_plists_are_discovered(self):
        def _fw_plist(bundle_id: str, name: str) -> bytes:
            return (
                b"<plist><dict>"
                b"<key>CFBundleIdentifier</key><string>" + bundle_id.encode() + b"</string>"
                b"<key>CFBundleName</key><string>" + name.encode() + b"</string>"
                b"<key>CFBundleShortVersionString</key><string>2.0</string>"
                b"</dict></plist>"
            )

        with tempfile.TemporaryDirectory() as td:
            ipa = Path(td) / "Nested.ipa"
            _write_minimal_ipa(ipa, {
                "PlugIns/Widget.appex/Frameworks/WidgetExt.framework/Info.plist":
                    _fw_plist("com.example.WidgetExt", "WidgetExt"),
                "Watch/WidgetWatch.app/Frameworks/WatchFw.framework/Info.plist":
                    _fw_plist("com.example.WatchFw", "WatchFw"),
            })
            deps, cov = SB.fingerprint_ipa(ipa)
            names = {d["artifact"] for d in deps}
            self.assertTrue(cov["reason"].startswith("completed:"))
            self.assertIn("WidgetExt", names)
            self.assertIn("WatchFw", names)

    def test_expansion_dag_framework_plist_is_skipped_not_expanded(self):
        import plistlib

        shared: object = ["v"]
        for _ in range(18):
            shared = [shared, shared]
        dag_plist = plistlib.dumps(
            {"CFBundleIdentifier": "com.example.Bad", "Payload": shared},
            fmt=plistlib.FMT_BINARY,
        )
        self.assertLess(len(dag_plist), 4096)
        with tempfile.TemporaryDirectory() as td:
            ipa = Path(td) / "Dag.ipa"
            _write_minimal_ipa(ipa, {
                "Frameworks/Good.framework/Info.plist": (
                    b"<plist><dict>"
                    b"<key>CFBundleIdentifier</key><string>com.example.Good</string>"
                    b"<key>CFBundleName</key><string>Good</string>"
                    b"</dict></plist>"
                ),
                "Frameworks/Bad.framework/Info.plist": dag_plist,
            })
            started = time.perf_counter()
            deps, cov = SB.fingerprint_ipa(ipa)
            self.assertLess(time.perf_counter() - started, 0.5)
            self.assertEqual([d["artifact"] for d in deps], ["Good"])
            self.assertFalse(cov["truncated"])


class TestStemWithoutVersion(unittest.TestCase):
    """CVE token stem version stripping stays linear on long stems."""

    def test_stem_without_version_is_linear_and_matches_valid_forms(self):
        self.assertEqual(SB._stem_without_version("okhttp-4.12.0"), "okhttp")
        self.assertEqual(SB._stem_without_version("my-lib-1.2.3"), "my-lib")
        self.assertEqual(SB._stem_without_version("foo-1-2.3"), "foo-1")
        self.assertEqual(SB.cve_component_tokens({"dependency": "okhttp3-4.12.0.jar"}), (None, "okhttp"))
        self.assertEqual(SB.cve_component_tokens({"dependency": "my-lib-1.2.3.jar"}), (None, "my-lib"))
        for stem, expected in (
            ("a" * 25030 + "-1.2", "a" * 25030),
            ("a-" + "1" * 25030, "a-" + "1" * 25030),
            ("a" + "-a" * 12515, "a" + "-a" * 12515),
        ):
            t0 = time.perf_counter()
            result = SB.cve_component_tokens({"dependency": stem + ".jar"})
            elapsed = time.perf_counter() - t0
            self.assertEqual(result, (None, expected))
            self.assertLess(elapsed, 0.050, f"stem scan took {elapsed:.3f}s for {len(stem)} chars")
