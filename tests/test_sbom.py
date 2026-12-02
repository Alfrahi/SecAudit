"""SBOM export tests: CycloneDX 1.5 / SPDX 2.3 schema validation, DEX
fingerprinting, dependency/CVE dedupe, and the export driver."""
from __future__ import annotations

import json
import sys
import tempfile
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
             mock.patch.object(C, "run", return_value=proc_ok) as mrun:
            doc = OS.scan_apk(self.apk, cfg=cfg, workdir=self.work)

        cmd = mrun.call_args[0][0]
        self.assertIn("--offline", cmd)
        self.assertIn("--local-db-path", cmd)
        self.assertIn("--sbom", cmd)
        self.assertNotIn("--download-offline-databases", cmd)
        self.assertEqual(len(doc["findings"]), 1)

        art_path = self.work / OS.ARTEFACT_NAME
        raw = art_path.read_text(encoding="utf-8")
        self.assertNotIn(secret, raw)
        self.assertIn("ghp_[REDACTED]", raw)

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