"""Conservative dependency reachability evidence for SCA advisories.

Offline fixture tests for the verdict model: direct and transitive
reference paths, dead code, reflection/dynamic-loading ambiguity, native
identity, version ambiguity, the merge/render surfaces, and the config
switch.  Every fixture is a synthetic work directory - no device, no
network, no external database.
"""

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
from lib import common as C
from lib import dependency_reachability as DR
from lib import schema as SC


APP_PKG = "com.app"

VULN_ENTRY_SRC = (
    "package com.app;\n"
    "import com.example.vulnlib.VulnApi;\n"
    "public class MainActivity { void onCreate() { new VulnApi().run(); } }\n"
)
VULN_WORKER_SRC = (
    "package com.app;\n"
    "import com.example.vulnlib.VulnApi;\n"
    "public class Worker { void go() { new VulnApi().run(); } }\n"
)
VULN_LIB_SRC = "package com.example.vulnlib;\npublic class VulnApi { public void run() {} }\n"
EMPTY_APP_SRC = f"package {APP_PKG};\npublic class MainActivity {{ void onCreate() {{ }} }}\n"

VULN_DEP = {
    "fileName": "vulnlib-1.0.jar",
    "group": "com.example",
    "artifact": "vulnlib",
    "version": "1.0",
    "sha1": "",
    "identifiers": ["pkg:maven/com.example/vulnlib@1.0"],
}


def vuln_finding(**overrides):
    finding = {
        "rule_id": "SCA-CVE",
        "title": "CVE-2020-0000 in vulnlib-1.0.jar",
        "severity": "high",
        "confidence": "confirmed",
        "evidence": "CVE-2020-0000: vulnerable",
        "location": "vulnlib-1.0.jar",
        "dependency": "vulnlib-1.0.jar",
        "version": "1.0",
        "cve": "CVE-2020-0000",
    }
    finding.update(overrides)
    return finding


class ReachabilityFixtureBase(unittest.TestCase):
    """Builds a synthetic work directory with jadx sources and a component graph."""

    def write_workdir(
        self,
        sources: dict[str, str],
        *,
        graph: bool = True,
        entrypoints: tuple[str, ...] = ("com.app.MainActivity",),
        smali_files: dict[str, str] | None = None,
    ) -> Path:
        base = Path(tempfile.mkdtemp(prefix="secaudit-reach-"))
        self.addCleanup(self._cleanup_dir, base)
        src = base / "jadx" / "sources"
        for rel, text in sources.items():
            p = src / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        if smali_files:
            for rel, text in smali_files.items():
                p = base / "apktool" / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8")
        if graph:
            (base / "static.json").write_text(json.dumps({
                "component_graph": {
                    "enabled": True,
                    "package": APP_PKG,
                    "components": [
                        {"id": cls, "tag": "activity", "enabled": True, "exported": True}
                        for cls in entrypoints
                    ],
                },
            }), encoding="utf-8")
        return base

    @staticmethod
    def _cleanup_dir(base: Path) -> None:
        import shutil

        shutil.rmtree(base, ignore_errors=True)

    def annotate(self, base: Path, findings, deps=None):
        return DR.annotate_findings(
            findings, deps if deps is not None else [dict(VULN_DEP)],
            base=base, cfg={}, app_package=APP_PKG,
        )


class TestReachabilityVerdicts(ReachabilityFixtureBase):
    """The verdict vocabulary and its evidence requirements."""

    def test_direct_call_from_entry_point_is_reachable_with_evidence(self):
        base = self.write_workdir({
            "com/app/MainActivity.java": VULN_ENTRY_SRC,
            "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
        })
        findings, coverage = self.annotate(base, [vuln_finding()])
        f = findings[0]
        self.assertEqual(f["reachability"], "reachable_from_app_entry")
        self.assertIn("MainActivity", f["reachability_annotation"])
        evidence = f["reachability_evidence"]
        self.assertTrue(evidence, "a reachable verdict must carry call/link evidence")
        self.assertEqual(evidence[0]["kind"], "entry_point")
        refs = [e for e in evidence if e["kind"] == "reference"]
        self.assertTrue(refs)
        self.assertTrue(all(e.get("from") and e.get("to") for e in refs))
        self.assertEqual(coverage["verdicts"]["reachable_from_app_entry"], 1)

    def test_direct_call_from_non_entry_app_code_is_referenced(self):
        base = self.write_workdir({
            "com/app/Worker.java": VULN_WORKER_SRC,
            "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
        })
        findings, _cov = self.annotate(base, [vuln_finding()])
        f = findings[0]
        self.assertEqual(f["reachability"], "referenced")
        refs = [e for e in f["reachability_evidence"] if e["kind"] == "reference"]
        self.assertEqual(refs[0]["from"], "com.app.Worker")
        self.assertEqual(refs[0]["to"], "com.example.vulnlib.VulnApi")
        self.assertEqual(refs[0]["file"], "com/app/Worker.java")

    def test_transitive_call_through_intermediate_is_referenced(self):
        base = self.write_workdir({
            "com/app/Worker.java": (
                "package com.app;\n"
                "import com.other.mid.Mid;\n"
                "public class Worker { void go() { new Mid().m(); } }\n"
            ),
            "com/other/mid/Mid.java": (
                "package com.other.mid;\n"
                "import com.example.vulnlib.VulnApi;\n"
                "public class Mid { void m() { new VulnApi().run(); } }\n"
            ),
            "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
        })
        findings, _cov = self.annotate(base, [vuln_finding()])
        f = findings[0]
        self.assertEqual(f["reachability"], "referenced")
        refs = [e for e in f["reachability_evidence"] if e["kind"] == "reference"]
        self.assertEqual(len(refs), 2, "the evidence path must span both hops")
        self.assertEqual(refs[0]["from"], "com.app.Worker")
        self.assertEqual(refs[-1]["to"], "com.example.vulnlib.VulnApi")

    def test_dead_sdk_code_is_not_referenced(self):
        base = self.write_workdir({
            "com/app/MainActivity.java": EMPTY_APP_SRC,
            "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
            "com/example/vulnlib/Unused.java": (
                "package com.example.vulnlib;\npublic class Unused { }\n"
            ),
        })
        findings, coverage = self.annotate(base, [vuln_finding()])
        f = findings[0]
        self.assertEqual(f["reachability"], "not_referenced")
        evidence = f["reachability_evidence"]
        self.assertEqual(evidence[0]["kind"], "negative_scan")
        self.assertFalse(evidence[0]["dynamic_loading_markers"])
        self.assertFalse(evidence[0]["truncated"])
        self.assertEqual(evidence[0]["component_classes"], 2)
        self.assertEqual(coverage["verdicts"]["not_referenced"], 1)

    def test_reflection_string_reference_degrades_to_unknown(self):
        base = self.write_workdir({
            "com/app/MainActivity.java": (
                "package com.app;\n"
                "public class MainActivity { void onCreate() { "
                'Class.forName("com.example.vulnlib.Plugin"); } }\n'
            ),
            "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
        })
        findings, _cov = self.annotate(base, [vuln_finding()])
        f = findings[0]
        self.assertNotIn("reachability", f, "a reflective name is not a proven reference")
        self.assertIn("dynamic class-loading", f["reachability_annotation"])

    def test_dynamic_loader_marker_degrades_negative_to_unknown(self):
        base = self.write_workdir({
            "com/app/MainActivity.java": (
                "package com.app;\n"
                "public class MainActivity { void onCreate() { "
                'new dalvik.system.DexClassLoader("/x", "/y", null, cl); } }\n'
            ),
            "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
        })
        findings, coverage = self.annotate(base, [vuln_finding()])
        f = findings[0]
        self.assertNotIn("reachability", f)
        self.assertIn("dynamic class-loading", f["reachability_annotation"])
        self.assertTrue(coverage["notes"])

    def test_library_only_reference_chain_degrades_to_unknown(self):
        # The vulnerable class is referenced, but only from another bundled
        # library that nothing in the app ever reaches: the lifecycle path is
        # ambiguous, so no claim is safe.
        base = self.write_workdir({
            "com/app/MainActivity.java": EMPTY_APP_SRC,
            "com/other/mid/Mid.java": (
                "package com.other.mid;\n"
                "import com.example.vulnlib.VulnApi;\n"
                "public class Mid { void m() { new VulnApi().run(); } }\n"
            ),
            "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
        })
        findings, _cov = self.annotate(base, [vuln_finding()])
        f = findings[0]
        self.assertNotIn("reachability", f)
        self.assertIn("referenced only from bundled libraries", f["reachability_annotation"])

    def test_native_identity_stays_unknown(self):
        base = self.write_workdir({"com/app/MainActivity.java": EMPTY_APP_SRC})
        dep = {
            "fileName": "lib/arm64-v8a/libssl.so",
            "artifact": "openssl",
            "version": "1.1.1w",
            "source": "native-binary",
            "identity": {"basis": "banner", "versioned": True, "confidence": "likely", "heuristic": True},
            "identifiers": ["pkg:generic/openssl@1.1.1w"],
            "soname": "libssl.so",
        }
        finding = vuln_finding(
            rule_id="SCA-OSV",
            dependency="lib/arm64-v8a/libssl.so",
            cve="CVE-2021-3711",
            title="CVE-2021-3711 in libssl.so",
            version="1.1.1w",
        )
        findings, _cov = self.annotate(base, [finding], deps=[dep])
        f = findings[0]
        self.assertNotIn("reachability", f)
        self.assertIn("native", f["reachability_annotation"])

    def test_missing_version_stays_unknown(self):
        base = self.write_workdir({
            "com/app/MainActivity.java": VULN_ENTRY_SRC,
            "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
        })
        dep = {**VULN_DEP, "version": ""}
        finding = vuln_finding(version="")
        findings, _cov = self.annotate(base, [finding], deps=[dep])
        f = findings[0]
        self.assertNotIn("reachability", f)
        self.assertIn("version unknown", f["reachability_annotation"])

    def test_smali_descriptors_back_the_verdict_without_jadx(self):
        base = self.write_workdir(
            {},
            smali_files={
                "smali/com/app/MainActivity.smali": (
                    ".class public Lcom/app/MainActivity;\n"
                    ".super Landroid/app/Activity;\n"
                    ".method public onCreate(Landroid/os/Bundle;)V\n"
                    "    invoke-virtual {}, Lcom/example/vulnlib/VulnApi;->run()V\n"
                    "    return-void\n"
                    ".end method\n"
                ),
                "smali/com/example/vulnlib/VulnApi.smali": (
                    ".class public Lcom/example/vulnlib/VulnApi;\n"
                    ".super Ljava/lang/Object;\n"
                    ".method public run()V\n"
                    "    return-void\n"
                    ".end method\n"
                ),
            },
        )
        findings, _cov = self.annotate(base, [vuln_finding()])
        f = findings[0]
        self.assertEqual(f["reachability"], "reachable_from_app_entry")
        refs = [e for e in f["reachability_evidence"] if e["kind"] == "reference"]
        self.assertEqual(refs[0]["file"], "smali/com/app/MainActivity.smali")


class TestConservativeGuards(ReachabilityFixtureBase):
    """Ambiguity dominates: every incomplete-input path degrades to unknown."""

    def test_missing_sources_degrade_to_unknown(self):
        base = self.write_workdir({})  # no jadx, no smali
        findings, coverage = self.annotate(base, [vuln_finding()])
        f = findings[0]
        self.assertNotIn("reachability", f)
        self.assertIn("sources unavailable", f["reachability_annotation"])
        self.assertEqual(coverage["code_index"]["files_scanned"], 0)

    def test_component_graph_absence_caps_the_verdict_at_referenced(self):
        base = self.write_workdir(
            {
                "com/app/MainActivity.java": VULN_ENTRY_SRC,
                "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
            },
            graph=False,
        )
        findings, coverage = self.annotate(base, [vuln_finding()])
        f = findings[0]
        self.assertEqual(f["reachability"], "referenced")
        self.assertIn("component graph unavailable", f["reachability_annotation"])
        self.assertFalse(coverage["sources"]["component_graph"])

    def test_obfuscated_stripped_package_degrades_to_unknown(self):
        # The archive is bundled but R8 renamed its classes away: absence of
        # the package in the decompiled tree is not absence of the code.
        base = self.write_workdir({
            "com/app/MainActivity.java": EMPTY_APP_SRC,
            "a/a/b.java": "package a.a;\npublic class b { }\n",
        })
        findings, _cov = self.annotate(base, [vuln_finding()])
        f = findings[0]
        self.assertNotIn("reachability", f)
        self.assertIn("no classes of", f["reachability_annotation"])

    def test_unmatched_component_record_stays_unannotated(self):
        base = self.write_workdir({"com/app/MainActivity.java": EMPTY_APP_SRC})
        other = {**VULN_DEP, "fileName": "unrelated-2.0.jar", "artifact": "unrelated"}
        findings, coverage = self.annotate(
            base, [vuln_finding(dependency="totally-unknown-lib-9.9.jar")], deps=[other])
        f = findings[0]
        self.assertNotIn("reachability", f)
        self.assertNotIn("reachability_annotation", f)
        self.assertEqual(coverage["verdicts"]["unknown"], 1)

    def test_disabled_config_switch_parsing(self):
        # The kill switch mirrors the stage's other boolean flags: a string
        # spelling must parse, and an unset key defaults to enabled.
        self.assertFalse(DR.enabled({"sca": {"reachability": {"enabled": False}}}))
        self.assertFalse(DR.enabled({"sca.reachability.enabled": False}))
        self.assertFalse(DR.enabled({"sca.reachability.enabled": "0"}))
        self.assertTrue(DR.enabled({"sca": {"reachability": {"enabled": True}}}))
        self.assertTrue(DR.enabled({"sca.reachability.enabled": "yes"}))
        self.assertTrue(DR.enabled({}))

    def test_expired_deadline_skips_the_scan_with_a_note(self):
        base = self.write_workdir({
            "com/app/MainActivity.java": VULN_ENTRY_SRC,
            "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
        })
        deadline = mock.Mock()
        deadline.expired.return_value = True
        findings, coverage = DR.annotate_findings(
            [vuln_finding()], [dict(VULN_DEP)],
            base=base, cfg={}, app_package=APP_PKG, deadline=deadline)
        f = findings[0]
        self.assertNotIn("reachability", f)
        self.assertIn("budget", coverage["notes"][0])

    def test_truncated_index_degrades_negative_verdicts(self):
        base = self.write_workdir({
            "com/app/MainActivity.java": EMPTY_APP_SRC,
            "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
        })
        # A cap hit after the fact: the verdict must not claim unreachability
        # on an index known to be partial.
        index, jadx_files, smali_files = DR._build_code_index(
            base / "jadx" / "sources", [], app_package=APP_PKG, extra_skip=None)
        DR._scan_references(index, jadx_files, smali_files)
        index.truncated = True
        with mock.patch.object(
                DR, "_build_code_index", return_value=(index, jadx_files, smali_files)):
            findings, coverage = self.annotate(base, [vuln_finding()])
        f = findings[0]
        self.assertNotIn("reachability", f)
        self.assertIn("truncated", f["reachability_annotation"])
        self.assertTrue(coverage["code_index"]["truncated"])

    def test_unattributable_smali_file_makes_the_index_partial(self):
        # A smali file whose .class directive cannot be read would hide
        # whatever it references: the index must record itself as partial
        # instead of backing a not_referenced verdict.
        base = self.write_workdir(
            {"com/app/MainActivity.java": EMPTY_APP_SRC},
            smali_files={
                # No .class directive in the head: the class is unattributable.
                "smali/com/example/vulnlib/Hidden.smali": (
                    "# comment only, no directive\n"
                    "invoke-virtual {}, Lcom/example/vulnlib/VulnApi;->run()V\n"
                ),
                "smali/com/example/vulnlib/VulnApi.smali": (
                    ".class public Lcom/example/vulnlib/VulnApi;\n"
                    ".super Ljava/lang/Object;\n"
                ),
            },
        )
        findings, coverage = self.annotate(base, [vuln_finding()])
        f = findings[0]
        self.assertNotIn("reachability", f)
        self.assertTrue(coverage["code_index"]["truncated"])

    def test_coverage_tally_counts_only_advisory_findings(self):
        base = self.write_workdir({
            "com/app/MainActivity.java": EMPTY_APP_SRC,
            "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
        })
        sca_finding = vuln_finding()
        # A future non-SCA finding in the list must not inflate the
        # unknown tally of the reachability coverage block.
        other = {"rule_id": "NET-CLEARTEXT", "title": "t", "severity": "low",
                 "confidence": "likely", "evidence": "x", "location": "l"}
        findings, coverage = self.annotate(base, [sca_finding, other])
        self.assertEqual(coverage["verdicts"]["not_referenced"], 1)
        self.assertEqual(coverage["verdicts"]["unknown"], 0)

    def test_stale_verdicts_are_cleared_before_fresh_annotation(self):
        # A finding arriving with a pre-existing (stale or hostile) verdict
        # must never keep it: the fresh analysis either supports a claim with
        # evidence or leaves no verdict at all.
        base = self.write_workdir({
            "com/app/MainActivity.java": VULN_ENTRY_SRC,
            "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
        })
        finding = vuln_finding(
            reachability="\U0001F600",
            reachability_evidence="not-a-list",
            reachability_annotation="(bogus)",
        )
        findings, _cov = self.annotate(base, [finding])
        f = findings[0]
        self.assertEqual(f["reachability"], "reachable_from_app_entry")
        self.assertIsInstance(f["reachability_evidence"], list)
        self.assertNotIn("bogus", f["reachability_annotation"])

        # The same input where the fresh verdict is unknown: no verdict and
        # no evidence may survive the re-annotation.
        base2 = self.write_workdir({"com/app/MainActivity.java": EMPTY_APP_SRC})
        finding2 = vuln_finding(
            reachability="referenced",
            reachability_evidence=[{"kind": "reference", "from": "a", "to": "b", "file": "f"}],
            reachability_annotation="(bogus)",
        )
        out2, _cov2 = self.annotate(base2, [finding2])
        f2 = out2[0]
        self.assertNotIn("reachability", f2)
        self.assertNotIn("reachability_evidence", f2)
        self.assertNotIn("bogus", f2.get("reachability_annotation") or "")

    def test_unresolved_finding_drops_every_reachability_field(self):
        base = self.write_workdir({"com/app/MainActivity.java": EMPTY_APP_SRC})
        other = {**VULN_DEP, "fileName": "unrelated-2.0.jar", "artifact": "unrelated"}
        finding = vuln_finding(
            dependency="totally-unknown-lib-9.9.jar",
            reachability="reachable_from_app_entry",
            reachability_annotation="(bogus)",
            reachability_evidence=[{"kind": "entry_point", "class": "x"}],
        )
        out, _cov = self.annotate(base, [finding], deps=[other])
        f = out[0]
        self.assertNotIn("reachability", f)
        self.assertNotIn("reachability_annotation", f)
        self.assertNotIn("reachability_evidence", f)

    def test_non_sca_findings_are_never_touched(self):
        # The static component graph's reachability vocabulary lives on
        # non-SCA findings; the dependency annotator has no authority there.
        base = self.write_workdir({
            "com/app/MainActivity.java": EMPTY_APP_SRC,
            "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
        })
        static_finding = {"rule_id": "IPC-EXPLICIT-INTENT", "title": "t", "severity": "medium",
                          "confidence": "likely", "evidence": "e", "location": "l",
                          "reachability": "any_app", "reachability_annotation": "(component graph)"}
        out, _cov = self.annotate(base, [static_finding])
        f = out[0]
        self.assertEqual(f["reachability"], "any_app")
        self.assertEqual(f["reachability_annotation"], "(component graph)")


class TestArchivePackageDiscovery(ReachabilityFixtureBase):
    """A group whose Java package differs resolves via the bundled archive."""

    def test_group_mismatch_resolves_through_archive_entries(self):
        import io
        import zipfile

        # The component's classes live under org.apache.otherlib while the
        # Maven group spells commons-otherlib: the group-as-package guess
        # confirms nothing, the archive's own class-entry paths do.
        jar_buf = io.BytesIO()
        with zipfile.ZipFile(jar_buf, "w") as jz:
            jz.writestr("org/apache/otherlib/Api.class", b"\xca\xfe\xba\xbe")
            jz.writestr("org/apache/otherlib/Util.class", b"\xca\xfe\xba\xbe")
            jz.writestr("META-INF/maven/commons-otherlib/otherlib/pom.properties",
                        "groupId=commons-otherlib\nartifactId=otherlib\nversion=1.0\n")
        dep = {
            "fileName": "otherlib-1.0.jar",
            "group": "commons-otherlib",
            "artifact": "otherlib",
            "version": "1.0",
            "identifiers": ["pkg:maven/commons-otherlib/otherlib@1.0"],
        }
        finding = vuln_finding(dependency="otherlib-1.0.jar", version="1.0",
                               cve="CVE-2021-0001", title="CVE-2021-0001 in otherlib")
        base = self.write_workdir({
            "com/app/MainActivity.java": EMPTY_APP_SRC,
            "org/apache/otherlib/Api.java": "package org.apache.otherlib;\npublic class Api { }\n",
            "org/apache/otherlib/Util.java": "package org.apache.otherlib;\npublic class Util { }\n",
        })
        (base / "jars").mkdir()
        (base / "jars" / "otherlib-1.0.jar").write_bytes(jar_buf.getvalue())

        findings, _cov = self.annotate(base, [finding], deps=[dep])
        f = findings[0]
        self.assertEqual(f["reachability"], "not_referenced")
        self.assertIn("org.apache.otherlib", f["reachability_annotation"])

    def test_symlinked_archive_is_never_followed(self):
        # The extraction step writes regular files only; a symlink planted at
        # the expected name must not be read out of the work directory.
        import io as _io
        import os as _os
        import zipfile as _zipfile

        dep = {**VULN_DEP, "group": "commons-vulnlib"}
        base = self.write_workdir({
            "com/app/MainActivity.java": EMPTY_APP_SRC,
            "org/apache/vulnlib/VulnApi.java": "package org.apache.vulnlib;\npublic class VulnApi { }\n",
        })
        jar_buf = _io.BytesIO()
        with _zipfile.ZipFile(jar_buf, "w") as jz:
            jz.writestr("org/apache/vulnlib/VulnApi.class", b"\xca\xfe\xba\xbe")
        outside = base / "outside"
        outside.mkdir()
        (outside / "real.jar").write_bytes(jar_buf.getvalue())
        (base / "jars").mkdir()
        _os.symlink(outside / "real.jar", base / "jars" / "vulnlib-1.0.jar")
        findings, _cov = self.annotate(base, [vuln_finding()], deps=[dep])
        # Without the archive the packages stay unconfirmed: unknown, never a
        # verdict derived from a file reached through the link.
        f = findings[0]
        self.assertNotIn("reachability", f)
        self.assertIn("no classes of", f["reachability_annotation"])

    def test_oversized_nested_classes_jar_reports_truncated(self):
        import io
        import zipfile

        nested = io.BytesIO()
        with zipfile.ZipFile(nested, "w") as jz:
            jz.writestr("org/apache/vulnlib/VulnApi.class", b"\xca\xfe\xba\xbe")
        aar_buf = io.BytesIO()
        with zipfile.ZipFile(aar_buf, "w") as az:
            az.writestr("classes.jar", nested.getvalue())
            az.writestr("AndroidManifest.xml", b"<manifest/>")
        dep = {
            "fileName": "vulnlib-1.0.aar",
            "group": "commons-vulnlib",
            "artifact": "vulnlib",
            "version": "1.0",
            "identifiers": ["pkg:maven/commons-vulnlib/vulnlib@1.0"],
        }
        finding = vuln_finding(dependency="vulnlib-1.0.aar", version="1.0",
                               cve="CVE-2021-0002", title="CVE-2021-0002 in vulnlib")

        def _workdir() -> Path:
            base = self.write_workdir({
                "com/app/MainActivity.java": EMPTY_APP_SRC,
                "org/apache/vulnlib/VulnApi.java": "package org.apache.vulnlib;\npublic class VulnApi { }\n",
            })
            (base / "jars").mkdir()
            (base / "jars" / "vulnlib-1.0.aar").write_bytes(aar_buf.getvalue())
            return base

        # Positive control: a nested classes.jar within the cap resolves the
        # archive's packages and the scan is not truncated.
        findings, coverage = self.annotate(_workdir(), [dict(finding)], deps=[dict(dep)])
        self.assertEqual(findings[0]["reachability"], "not_referenced")
        self.assertFalse(coverage["code_index"]["truncated"])

        # The same archive with its nested jar over the cap is never
        # inspected, so the scan must honestly report truncated instead of
        # presenting the empty package set as a complete result.
        with mock.patch.object(DR, "MAX_CLASSES_JAR_BYTES", 8):
            findings, coverage = self.annotate(_workdir(), [dict(finding)], deps=[dict(dep)])
        self.assertNotIn("reachability", findings[0])
        self.assertIn("no classes of", findings[0]["reachability_annotation"])
        self.assertTrue(coverage["code_index"]["truncated"])

    def test_corrupt_archive_degrades_to_unknown(self):
        # The group spelling matches no package, so the archive is the only
        # package source - and it is unreadable, which makes the index
        # honestly partial instead of quietly package-less.
        dep = {**VULN_DEP, "group": "commons-vulnlib"}
        base = self.write_workdir({
            "com/app/MainActivity.java": EMPTY_APP_SRC,
            "org/apache/vulnlib/VulnApi.java": "package org.apache.vulnlib;\npublic class VulnApi { }\n",
        })
        (base / "jars").mkdir()
        (base / "jars" / "vulnlib-1.0.jar").write_bytes(b"not a zip at all")
        findings, coverage = self.annotate(base, [vuln_finding()], deps=[dep])
        f = findings[0]
        self.assertNotIn("reachability", f)
        self.assertTrue(coverage["code_index"]["truncated"])


class TestMalformedInputs(unittest.TestCase):
    """Hostile inventory/finding shapes degrade instead of crashing the stage."""

    def setUp(self):
        base = Path(tempfile.mkdtemp(prefix="secaudit-reach-bad-"))
        self.addCleanup(self._cleanup_dir, base)
        self.base = base
        src = base / "jadx" / "sources" / "com" / "app"
        src.mkdir(parents=True)
        (src / "A.java").write_text("package com.app;\npublic class A { }\n", encoding="utf-8")
        (base / "static.json").write_text(json.dumps(
            {"component_graph": {"enabled": True, "components": []}}), encoding="utf-8")

    @staticmethod
    def _cleanup_dir(base: Path) -> None:
        import shutil

        shutil.rmtree(base, ignore_errors=True)

    def test_hostile_dependency_records_and_findings_do_not_crash(self):
        hostile_deps = [
            {"group": None, "artifact": 123, "version": ["x"], "fileName": {"a": 1}},
            {"group": "g\x00x", "artifact": "a\nb", "version": "1\x0b0", "fileName": "`tick`.jar"},
            {"identifiers": "not-a-list", "source": {"sneaky": True}},
            None, 42, "string-record",
        ]
        findings = [
            {"rule_id": "SCA-CVE", "title": "t", "severity": "high", "confidence": "confirmed",
             "evidence": "e", "location": "l", "dependency": None, "version": None},
            {"rule_id": None},
            "not-a-dict",
        ]
        out, coverage = DR.annotate_findings(
            findings, hostile_deps, base=self.base, cfg={}, app_package="com.app")
        self.assertEqual(coverage["verdicts"]["unknown"], 1)
        # Data-borne backticks must not reach annotation prose unbalanced.
        for f in out:
            if isinstance(f, dict):
                self.assertNotIn("`tick`", f.get("reachability_annotation") or "")

    def test_malformed_coverage_counts_degrade_to_zero_in_the_note(self):
        note = DR.reachability_note({
            "verdicts": {"referenced": "abc", "unknown": None, "not_referenced": True},
            "notes": [],
        })
        self.assertIn("0 advisory(ies)", note)
        self.assertEqual(DR.reachability_note({"verdicts": [], "notes": []}), "")


class TestMergeBehavior(unittest.TestCase):
    """Duplicate advisories carry reachability without ever strengthening a claim."""

    def test_dedupe_carries_missing_verdict_from_duplicate(self):
        from lib import sbom as SB

        kept = vuln_finding()
        dup = vuln_finding(rule_id="SCA-OSV", osv_id="GHSA-x", aliases=["GHSA-x", "CVE-2020-0000"])
        dup["reachability"] = "referenced"
        dup["reachability_annotation"] = "(referenced from application code)"
        dup["reachability_evidence"] = [{"kind": "reference", "from": "a.B", "to": "c.D", "file": "x.java"}]
        merged = SB.dedupe_cves([kept, dup])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].get("reachability"), "referenced")
        self.assertEqual(merged[0].get("reachability_annotation"), "(referenced from application code)")
        self.assertEqual(merged[0]["reachability_evidence"][0]["from"], "a.B")

    def test_disagreeing_verdicts_withdraw_to_unknown(self):
        from lib import sbom as SB

        kept = vuln_finding()
        kept["reachability"] = "referenced"
        dup = vuln_finding(rule_id="SCA-OSV", osv_id="GHSA-x", aliases=["GHSA-x", "CVE-2020-0000"])
        dup["reachability"] = "not_referenced"
        merged = SB.dedupe_cves([kept, dup])
        self.assertEqual(len(merged), 1)
        self.assertNotIn("reachability", merged[0])
        self.assertIn("disagree", merged[0].get("reachability_annotation") or "")

    def test_merged_verdict_round_trips_the_canonical_schema(self):
        from lib import sbom as SB

        kept = vuln_finding()
        dup = vuln_finding(rule_id="SCA-OSV", osv_id="GHSA-x", aliases=["GHSA-x", "CVE-2020-0000"])
        dup["reachability"] = "reachable_from_app_entry"
        dup["reachability_annotation"] = "(entry path)"
        dup["reachability_evidence"] = [{"kind": "entry_point", "class": "com.app.MainActivity"}]
        merged = SB.dedupe_cves([kept, dup])[0]
        canonical = SC.adapt_finding(merged, engine="sca").to_v1()
        self.assertEqual(canonical.get("reachability"), "reachable_from_app_entry")
        self.assertEqual(canonical["reachability_evidence"][0]["class"], "com.app.MainActivity")
        # Round-trip through the canonical Finding keeps the evidence.
        again = SC.Finding.from_dict(SC.adapt_finding(merged, engine="sca").to_dict()).to_v1()
        self.assertEqual(again["reachability_evidence"][0]["kind"], "entry_point")


class TestSchemaAndValidation(unittest.TestCase):
    """The evidence array is a declared finding-v1.1 field and validates."""

    def test_finding_with_evidence_validates_against_v1_1(self):
        finding = vuln_finding()
        finding["reachability"] = "reachable_from_app_entry"
        finding["reachability_annotation"] = "(referenced from manifest entry point `com.app.MainActivity`)"
        finding["reachability_evidence"] = [
            {"kind": "entry_point", "class": "com.app.MainActivity"},
            {"kind": "reference", "from": "com.app.MainActivity", "to": "com.example.vulnlib.VulnApi",
             "file": "com/app/MainActivity.java"},
        ]
        canonical = SC.adapt_finding(finding, engine="sca")
        SC.assert_valid_finding(canonical)  # must not raise

    def test_unknown_verdicts_omit_the_reachability_field(self):
        finding = vuln_finding()
        finding["reachability_annotation"] = "(component version unknown)"
        canonical = SC.adapt_finding(finding, engine="sca").to_v1()
        self.assertNotIn("reachability", canonical)
        self.assertEqual(canonical["reachability_annotation"], "(component version unknown)")


def _canonical_with_reachability(**overrides):
    finding = vuln_finding(**overrides)
    finding["reachability"] = "reachable_from_app_entry"
    finding["reachability_annotation"] = "(referenced from manifest entry point `com.app.MainActivity`)"
    finding["reachability_evidence"] = [
        {"kind": "entry_point", "class": "com.app.MainActivity"},
        {"kind": "reference", "from": "com.app.MainActivity",
         "to": "com.example.vulnlib.VulnApi", "file": "com/app/MainActivity.java"},
    ]
    return SC.adapt_finding(finding, engine="sca").to_v1()


class TestRendering(unittest.TestCase):
    """Verdict and evidence render in Markdown and SARIF."""

    def test_markdown_block_renders_reachability_and_evidence(self):
        from lib import report_render as RR

        block = RR._block(_canonical_with_reachability(), 1, cfg={})
        self.assertIn("**Reachability:** `reachable_from_app_entry`", block)
        self.assertIn("**Reachability Evidence:**", block)
        self.assertIn("com.app.MainActivity", block)
        self.assertIn("com.example.vulnlib.VulnApi", block)

    def test_markdown_block_renders_unknown_annotation_without_a_verdict(self):
        from lib import report_render as RR

        finding = vuln_finding()
        finding["reachability_annotation"] = "(component version unknown)"
        canonical = SC.adapt_finding(finding, engine="sca").to_v1()
        block = RR._block(canonical, 1, cfg={})
        self.assertIn("**Reachability:**", block)
        self.assertIn("component version unknown", block)
        self.assertNotIn("Reachability Evidence:", block)

    def test_sarif_properties_carry_the_evidence(self):
        from lib import report_render as RR

        sarif = RR.render_sarif([_canonical_with_reachability()], context={})
        doc = json.loads(sarif)
        props = doc["runs"][0]["results"][0]["properties"]
        self.assertEqual(props.get("reachability"), "reachable_from_app_entry")
        self.assertIn("entry point", props.get("reachabilityAnnotation", ""))
        ev = props.get("reachabilityEvidence")
        self.assertIsInstance(ev, list)
        self.assertEqual(ev[0]["kind"], "entry_point")

    def test_sarif_omits_evidence_for_unannotated_findings(self):
        from lib import report_render as RR

        sarif = RR.render_sarif([SC.adapt_finding(vuln_finding(), engine="sca").to_v1()], context={})
        doc = json.loads(sarif)
        props = doc["runs"][0]["results"][0]["properties"]
        self.assertNotIn("reachability", props)
        self.assertNotIn("reachabilityEvidence", props)


class TestCoverageNote(unittest.TestCase):
    """The §1.1 note qualifies what the annotation scan actually read."""

    def test_note_summarizes_verdicts_and_truncation(self):
        coverage = {
            "schema_version": DR.REACH_SCHEMA_VERSION,
            "enabled": True,
            "verdicts": {"referenced": 1, "reachable_from_app_entry": 1,
                         "not_referenced": 1, "unknown": 2},
            "notes": [],
            "code_index": {"files_scanned": 100, "classes": 90, "edges": 40, "truncated": True},
        }
        note = DR.reachability_note(coverage)
        self.assertIn("3 advisory(ies)", note)
        self.assertIn("2 unknown", note)
        self.assertIn("truncated", note)

    def test_note_reports_a_failed_scan(self):
        coverage = {
            "schema_version": DR.REACH_SCHEMA_VERSION,
            "enabled": True,
            "error": "boom",
            "verdicts": {v: 0 for v in DR.REACHABILITY_VALUES},
            "notes": [],
        }
        note = DR.reachability_note(coverage)
        self.assertIn("scan failed: boom", note)

    def test_absent_block_is_silent(self):
        self.assertEqual(DR.reachability_note(None), "")
        self.assertEqual(DR.reachability_note({}), "")

    def test_report_render_includes_the_note_when_sca_json_carries_it(self):
        from lib import report as R

        sca_data = {
            "schema_version": SC.SCHEMA_VERSION,
            "apk_sha256": "a" * 64,
            "findings": [],
            "dependencies": [],
            "db_state": "ok; osv: not run (offline/disabled)",
            "reachability": {
                "schema_version": DR.REACH_SCHEMA_VERSION,
                "enabled": True,
                "verdicts": {"referenced": 0, "reachable_from_app_entry": 0,
                             "not_referenced": 0, "unknown": 0},
                "notes": [],
                "code_index": {"files_scanned": 5, "classes": 5, "edges": 1,
                               "truncated": True},
            },
            "generated_at": C.now_iso(),
        }
        note = R._sca_reachability_note(sca_data)
        self.assertIn("truncated", note)
        # A sca.json without the block (an older artefact) stays silent.
        self.assertEqual(R._sca_reachability_note({"findings": []}), "")
        self.assertEqual(R._sca_reachability_note(None), "")


class TestScaStageIntegration(ReachabilityFixtureBase):
    """The stage annotates findings, records coverage, and never fails on it."""

    def test_annotate_adds_coverage_block_and_keeps_finding_fields(self):
        base = self.write_workdir({
            "com/app/MainActivity.java": VULN_ENTRY_SRC,
            "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
        })
        finding = vuln_finding()
        original_severity = finding["severity"]
        original_confidence = finding["confidence"]
        findings, coverage = self.annotate(base, [finding])
        f = findings[0]
        # The verdict never changes severity, confidence, or CVSS.
        self.assertEqual(f["severity"], original_severity)
        self.assertEqual(f["confidence"], original_confidence)
        self.assertEqual(f["cve"], "CVE-2020-0000")
        self.assertEqual(coverage["schema_version"], DR.REACH_SCHEMA_VERSION)
        self.assertIn("verdicts", coverage)
        self.assertIn("code_index", coverage)
        self.assertIn("sources", coverage)

    def test_reachability_survives_canonical_adaptation_into_sca_doc_shape(self):
        base = self.write_workdir({
            "com/app/MainActivity.java": VULN_ENTRY_SRC,
            "com/example/vulnlib/VulnApi.java": VULN_LIB_SRC,
        })
        findings, coverage = self.annotate(base, [vuln_finding()])
        redacted = C.redact_data(findings)
        adapted = SC.adapt_findings(redacted, engine="sca")
        f = adapted[0]
        self.assertEqual(f.get("reachability"), "reachable_from_app_entry")
        self.assertTrue(f.get("reachability_evidence"))
        self.assertEqual(
            SC.adapt_finding(f, engine="sca").to_v1().get("reachability"),
            "reachable_from_app_entry",
            "re-loading sca.json must be idempotent",
        )

    def test_heuristic_identity_finding_keeps_its_review_note(self):
        # A banner-identified native component matched by an advisory keeps
        # the vendor-fork/backport review note; the reachability model adds
        # evidence, never a vulnerability confirmation.
        base = self.write_workdir({"com/app/MainActivity.java": EMPTY_APP_SRC})
        dep = {
            "fileName": "libsqlite.so",
            "artifact": "sqlite",
            "version": "3.31.1",
            "source": "native-binary",
            "identity": {"basis": "banner", "versioned": True,
                         "confidence": "likely", "heuristic": True},
            "identifiers": ["pkg:generic/sqlite@3.31.1"],
            "soname": "libsqlite3.so",
        }
        finding = vuln_finding(
            rule_id="SCA-OSV",
            dependency="libsqlite.so",
            version="3.31.1",
            identity_basis="banner",
            identity_confidence="likely",
            note=("Component identified from the native banner (heuristic): "
                  "vendor forks and backported patches cannot be distinguished "
                  "from the reported upstream version; review the bundled "
                  "build before treating this advisory as confirmed"),
        )
        findings, _cov = self.annotate(base, [finding], deps=[dep])
        f = findings[0]
        self.assertNotIn("reachability", f)
        self.assertEqual(f.get("identity_confidence"), "likely")
        self.assertIn("backported patches", f.get("note") or "")


class TestScaStageEndToEnd(ReachabilityFixtureBase):
    """The sca stage wiring: report parse -> dedupe -> annotate -> sca.json."""

    def test_stage_run_annotates_findings_and_records_coverage(self):
        import io
        import zipfile

        from lib import sca as SCA

        jar_buf = io.BytesIO()
        with zipfile.ZipFile(jar_buf, "w") as jz:
            jz.writestr(
                "META-INF/maven/com.example/vulnlib/pom.properties",
                "groupId=com.example\nartifactId=vulnlib\nversion=1.0\n",
            )
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            apk = td_path / "app.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("assets/vulnlib-1.0.jar", jar_buf.getvalue())
            base = td_path / "work" / "app"
            src = base / "jadx" / "sources"
            (src / "com" / "app").mkdir(parents=True)
            (src / "com" / "example" / "vulnlib").mkdir(parents=True)
            (src / "com" / "app" / "MainActivity.java").write_text(VULN_ENTRY_SRC, encoding="utf-8")
            (src / "com" / "example" / "vulnlib" / "VulnApi.java").write_text(VULN_LIB_SRC, encoding="utf-8")
            (base / "static.json").write_text(json.dumps({
                "component_graph": {
                    "enabled": True,
                    "package": APP_PKG,
                    "components": [
                        {"id": "com.app.MainActivity", "tag": "activity",
                         "enabled": True, "exported": True},
                    ],
                },
            }), encoding="utf-8")
            (base / "inventory.json").write_text(json.dumps(
                {"package": APP_PKG, "sha256": "b" * 64}), encoding="utf-8")

            dc_report = {
                "dependencies": [{
                    "fileName": "app.apk: vulnlib-1.0.jar",
                    "filePath": "assets/vulnlib-1.0.jar",
                    "version": "1.0",
                    "vulnerabilities": [{
                        "name": "CVE-2020-0000",
                        "description": "vulnerable",
                        "cvssv3": {"baseScore": 7.5},
                    }],
                }],
            }
            report_path = base / "dc.json"
            report_path.write_text(json.dumps(dc_report), encoding="utf-8")

            with mock.patch("lib.sca._run_dc", return_value=report_path), \
                 mock.patch.object(C, "workdir_for", return_value=base):
                rc = SCA.run([apk], cfg={})
            self.assertEqual(rc, 0)
            doc = json.loads((base / "sca.json").read_text(encoding="utf-8"))
            self.assertIn("reachability", doc, "the stage must record the coverage block")
            self.assertEqual(doc["reachability"]["verdicts"]["reachable_from_app_entry"], 1)
            finding = doc["findings"][0]
            self.assertEqual(finding.get("reachability"), "reachable_from_app_entry")
            self.assertTrue(finding.get("reachability_evidence"))
            # The CVE finding itself is untouched apart from the annotation.
            self.assertEqual(finding.get("cve"), "CVE-2020-0000")
            self.assertEqual(finding.get("severity"), "high")

    def test_vendor_patch_evidence_prevents_auto_confirmed_vulnerable_verdict(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            deps = [
                {
                    "group": "org.example",
                    "artifact": "backported-lib",
                    "fileName": "backported-lib-1.2.3.jar",
                    "version": "1.2.3",
                },
                {
                    "group": "org.example",
                    "artifact": "unsupported-claim",
                    "fileName": "unsupported-claim-1.2.3.jar",
                    "version": "1.2.3",
                },
                {
                    "group": "org.example",
                    "artifact": "spoofed-apk-lib",
                    "fileName": "spoofed-apk-lib-1.2.3.jar",
                    "version": "1.2.3",
                    "patch_evidence": {
                        "status": "patched",
                        "vendor": "AttackerJar",
                        "evidence": "self-asserted patched claim",
                    },
                },
                {
                    "group": "org.example",
                    "artifact": "unpatched-lib",
                    "fileName": "unpatched-lib-1.2.3.jar",
                    "version": "1.2.3",
                },
                {
                    "artifact": "libssl",
                    "fileName": "libssl.so",
                    "version": "1.1.1k",
                    "identity": {"basis": "soname", "heuristic": True},
                },
            ]
            curated = {
                "org.example:backported-lib:1.2.3": {
                    "status": "backported",
                    "vendor": "DistroVendor",
                    "evidence": "CVE-2024-9999 backported in 1.2.3-vendor2",
                    "fixed_in": "1.2.3-vendor2",
                },
                "org.example:unsupported-claim:1.2.3": {
                    "status": "patched",
                    "vendor": "DistroVendor",
                    "evidence": "",
                },
                "org.example:unpatched-lib:1.2.3": {
                    "status": "unpatched",
                    "vendor": "DistroVendor",
                    "evidence": "confirmed affected in 1.2.3",
                    "fixed_in": "1.2.4",
                },
            }
            findings = [
                {
                    "rule_id": "SCA-OSV",
                    "cve": "CVE-2024-9999",
                    "confidence": "confirmed",
                    "dependency": "org.example:backported-lib",
                    "version": "1.2.3",
                },
                {
                    "rule_id": "SCA-OSV",
                    "cve": "CVE-2024-8888",
                    "confidence": "confirmed",
                    "dependency": "org.example:unsupported-claim",
                    "version": "1.2.3",
                },
                {
                    "rule_id": "SCA-OSV",
                    "cve": "CVE-2024-6666",
                    "confidence": "confirmed",
                    "dependency": "org.example:spoofed-apk-lib",
                    "version": "1.2.3",
                },
                {
                    "rule_id": "SCA-OSV",
                    "cve": "CVE-2024-5555",
                    "confidence": "confirmed",
                    "dependency": "org.example:unpatched-lib",
                    "version": "1.2.3",
                },
                {
                    "rule_id": "SCA-OSV",
                    "cve": "CVE-2024-7777",
                    "confidence": "likely",
                    "dependency": "libssl.so",
                    "version": "1.1.1k",
                },
            ]
            annotated, cov = DR.annotate_findings(
                findings,
                deps,
                base=base,
                patch_evidence_by_component=curated,
            )
            # CVE stays visible, confidence downgraded from confirmed to potential.
            self.assertEqual(len(annotated), 5)
            self.assertEqual(annotated[0]["patch_evidence"]["status"], "backported")
            self.assertEqual(annotated[0]["patch_evidence"]["fixed_in"], "1.2.3-vendor2")
            self.assertEqual(annotated[0]["confidence"], "potential")
            self.assertIn("backported", annotated[0]["note"])
            # Unsupported curated patched claim without evidence degrades to unknown.
            self.assertEqual(annotated[1]["patch_evidence"]["status"], "unknown")
            self.assertEqual(annotated[1]["confidence"], "confirmed")
            # Untrusted dep["patch_evidence"] without curated backing is ignored.
            self.assertEqual(annotated[2]["patch_evidence"]["status"], "unknown")
            self.assertEqual(annotated[2]["patch_evidence"]["basis"], "untrusted_metadata_ignored")
            self.assertEqual(annotated[2]["confidence"], "confirmed")
            # Curated unpatched preserves fixed_in symmetrically with patched/backported.
            self.assertEqual(annotated[3]["patch_evidence"]["status"], "unpatched")
            self.assertEqual(annotated[3]["patch_evidence"]["fixed_in"], "1.2.4")
            self.assertEqual(annotated[3]["confidence"], "confirmed")
            # Native banner/SONAME stays unknown with explicit basis.
            self.assertEqual(annotated[4]["patch_evidence"]["basis"], "native_banner_or_soname")
            self.assertEqual(annotated[4]["patch_evidence"]["status"], "unknown")
            self.assertEqual(cov["patch_evidence"], {"backported": 1, "unpatched": 1, "unknown": 3})


class TestVersionStrippedStem(unittest.TestCase):
    """Archive stem version stripping stays linear on long stems."""

    def test_version_stripped_stem_is_linear_and_matches_valid_forms(self):
        self.assertEqual(DR._version_stripped_stem("okhttp-4.12.0", "4.12.0"), "okhttp")
        self.assertEqual(DR._version_stripped_stem("okhttp-4.12.0", ""), "okhttp")
        self.assertEqual(DR._version_stripped_stem("foo-1-2.3", ""), "foo-1")
        self.assertEqual(DR._version_stripped_stem("lib-2.0.1.Final", ""), "lib")
        self.assertEqual(DR._version_stripped_stem("a-1.2!b-3.4", ""), "a-1.2!b")
        self.assertEqual(DR._version_stripped_stem("noversion", ""), "noversion")
        for stem, expected in (
            ("a" * 25030 + "-1.2", "a" * 25030),
            ("a-" + "1" * 25030, "a-" + "1" * 25030),
            ("a" + "-a" * 12515, "a" + "-a" * 12515),
            ("a-1.2" * 4000 + "!", "a-1.2" * 4000 + "!"),
        ):
            t0 = time.perf_counter()
            result = DR._version_stripped_stem(stem, "")
            elapsed = time.perf_counter() - t0
            self.assertEqual(result, expected)
            self.assertLess(elapsed, 0.050, f"stem scan took {elapsed:.3f}s for {len(stem)} chars")
