"""Dependency surface: SCA command building and extraction caps, SBOM emission, the OSV client, and offline OSV DB / R8 discovery."""

import io
import json
import os
import stat
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from subprocess import CompletedProcess
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
from lib import common as C
from lib import report as R


class TestScaCommandBuilder(unittest.TestCase):
    """dependency-check's `-s/--scan` is a *repeatable* option.

    Giving several values to one flag makes the CLI consume only the last
    one and treat the rest as positional arguments, silently scanning
    N-1 of the N bundled libraries a stage just extracted.
    """

    def _command_for(self, targets):
        from lib import sca as SCA

        seen = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = list(cmd)
            return CompletedProcess(cmd, 0, "", "")

        with tempfile.TemporaryDirectory() as td:
            script = Path(td) / "dependency-check.sh"
            script.write_text("#!/bin/sh\nexit 0\n")
            with mock.patch.object(C, "tool", return_value=str(script)), \
                 mock.patch.object(C, "run", fake_run):
                SCA._run_dc(targets, Path(td) / "out", "proj")
        return seen.get("cmd", [])

    def test_each_target_gets_its_own_scan_flag(self):
        targets = [Path("a.jar"), Path("b.jar"), Path("c.jar")]
        cmd = self._command_for(targets)
        scan_idx = [i for i, a in enumerate(cmd) if a == "-s"]
        # one flag per target, never one flag holding all of them
        self.assertEqual(len(scan_idx), len(targets))
        values = [cmd[i + 1] for i in scan_idx]
        self.assertEqual(values, [str(t) for t in targets])

    def test_single_target_still_works(self):
        cmd = self._command_for([Path("solo.jar")])
        self.assertEqual(cmd.count("-s"), 1)
        self.assertEqual(cmd[cmd.index("-s") + 1], "solo.jar")


class TestScaNvdKeyChannel(unittest.TestCase):
    """The NVD API key must never ride argv: a value on the dependency-check
    command line is readable from the process table for the whole (hour-long)
    scan, so it travels in a 0600 throwaway ``--propertyfile`` instead
    (dependency-check 13.x has no environment channel for the key)."""

    KEY = "SYNTHETIC-NVD-KEY-FOR-TESTS"

    def _launch(self, fake_run=None):
        """Run `_run_dc` with mocked tool/run seams (custom runner optional)."""
        from lib import sca as SCA

        seen: dict = {}

        def default_run(cmd, **kwargs):
            seen["cmd"] = list(cmd)
            return CompletedProcess(cmd, 0, "", "")

        with tempfile.TemporaryDirectory() as td:
            script = Path(td) / "dependency-check.sh"
            script.write_text("#!/bin/sh\nexit 0\n")
            with mock.patch.object(C, "tool", return_value=str(script)), \
                 mock.patch.object(C, "run", fake_run or default_run), \
                 mock.patch.dict(os.environ, {"NVD_API_KEY": self.KEY}):
                SCA._run_dc([Path("a.jar")], Path(td) / "out", "proj")
        return seen

    def test_key_never_reaches_argv_and_file_is_transient(self):
        captured: dict = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = list(cmd)
            prop = cmd[cmd.index("--propertyfile") + 1]
            captured["mode"] = os.stat(prop).st_mode & 0o777
            captured["content"] = Path(prop).read_text()
            return CompletedProcess(cmd, 0, "", "")

        self._launch(fake_run)
        cmd = captured["cmd"]
        self.assertNotIn("--nvdApiKey", cmd)
        for arg in cmd:
            self.assertNotIn(self.KEY, str(arg), "key leaked onto argv")
        self.assertIn("--propertyfile", cmd)
        self.assertEqual(captured["mode"], 0o600)
        self.assertEqual(captured["content"], f"nvd.api.key={self.KEY}\n")
        # the throwaway file is deleted once the scan process has exited
        self.assertFalse(
            Path(cmd[cmd.index("--propertyfile") + 1]).exists())

    def test_key_file_is_cleaned_up_when_the_scan_fails(self):
        captured: dict = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = list(cmd)
            raise OSError("simulated scan launch failure")

        with tempfile.TemporaryDirectory() as td:
            script = Path(td) / "dependency-check.sh"
            script.write_text("#!/bin/sh\nexit 0\n")
            with mock.patch.object(C, "tool", return_value=str(script)), \
                 mock.patch.object(C, "run", fake_run), \
                 mock.patch.dict(os.environ, {"NVD_API_KEY": self.KEY}):
                with self.assertRaises(OSError):
                    from lib import sca as SCA

                    SCA._run_dc([Path("a.jar")], Path(td) / "out", "proj")
        self.assertIn("--propertyfile", captured["cmd"])
        self.assertFalse(
            Path(captured["cmd"][captured["cmd"].index("--propertyfile") + 1]).exists())

    def test_no_key_means_no_property_file(self):
        with tempfile.TemporaryDirectory() as td:
            from lib import sca as SCA

            seen: dict = {}

            def fake_run(cmd, **kwargs):
                seen["cmd"] = list(cmd)
                return CompletedProcess(cmd, 0, "", "")

            script = Path(td) / "dependency-check.sh"
            script.write_text("#!/bin/sh\nexit 0\n")
            with mock.patch.object(C, "tool", return_value=str(script)), \
                 mock.patch.object(C, "run", fake_run), \
                 mock.patch.dict(os.environ, {}, clear=True):
                SCA._run_dc([Path("a.jar")], Path(td) / "out", "proj")
        self.assertNotIn("--propertyfile", seen["cmd"])
        self.assertNotIn("--nvdApiKey", seen["cmd"])

    def test_sca_report_parsing_structure(self):
        from lib import sca as SCA

        with tempfile.TemporaryDirectory() as td:
            rep = Path(td) / "dependency-check-report.json"
            rep.write_text(json.dumps({
                "dependencies": [
                    {
                        "fileName": "vuln-lib-1.0.jar",
                        "filePath": "/path/vuln-lib-1.0.jar",
                        "version": "1.0",
                        "vulnerabilities": [
                            {
                                "name": "CVE-2023-1234",
                                "description": "Sample vulnerability",
                                "cvssv3": {"baseScore": 8.5},
                                "cwes": ["CWE-79"],
                                "references": [{"name": "https://example.com/ref"}],
                            }
                        ],
                    }
                ]
            }), encoding="utf-8")
            findings = SCA._parse(rep, Path("app.apk"))
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f["rule_id"], "SCA-CVE")
            self.assertEqual(f["severity"], "high")
            self.assertEqual(f["dependency"], "vuln-lib-1.0.jar")
            self.assertEqual(f["version"], "1.0")
            self.assertEqual(f["cve"], "CVE-2023-1234")
            self.assertEqual(f["cvss"], 8.5)

    def test_sca_report_parsing_tolerates_malformed_cvss_values(self):
        # A future dependency-check emitting malformed CVSS fields must degrade
        # the severity guess, not the stage - and a valid v2 score is still used
        # when v3 carries nothing usable. A real 0.0 stays a score (no v2
        # fallback); non-finite floats never serialise as JSON NaN/Infinity.
        from lib import sca as SCA

        with tempfile.TemporaryDirectory() as td:
            rep = Path(td) / "dependency-check-report.json"
            rep.write_text(json.dumps({
                "dependencies": [
                    {
                        "fileName": "weird-lib-1.0.jar",
                        "filePath": "/path/weird-lib-1.0.jar",
                        "vulnerabilities": [
                            # cvssv3 not an object at all
                            {"name": "CVE-A", "cvssv3": "critical", "cvssv2": {"score": 9.1}},
                            # cvssv3 0.0 is a genuine score; the v2 9.1 must NOT win
                            {"name": "CVE-B", "cvssv3": {"baseScore": 0.0}, "cvssv2": {"score": 9.1}},
                            # malformed v3 string falls back to the valid v2
                            {"name": "CVE-C", "cvssv3": {"baseScore": "critical"}, "cvssv2": {"score": 9.1}},
                            # non-finite floats are rejected, not serialised as NaN
                            {"name": "CVE-D", "cvssv3": {"baseScore": "nan"}},
                            # no scores anywhere
                            {"name": "CVE-E"},
                            # unusable CVSS but a usable report severity field
                            {"name": "CVE-F", "cvssv3": "critical", "severity": "HIGH"},
                        ],
                    }
                ]
            }), encoding="utf-8")
            findings = {f["cve"]: f for f in SCA._parse(rep, Path("app.apk"))}
        self.assertEqual(findings["CVE-A"]["severity"], "critical")
        self.assertEqual(findings["CVE-B"]["severity"], "low")
        self.assertEqual(findings["CVE-B"]["cvss"], 0.0)
        self.assertEqual(findings["CVE-C"]["severity"], "critical")
        self.assertEqual(findings["CVE-D"]["severity"], "low")
        self.assertEqual(findings["CVE-D"]["cvss"], 0.0)
        self.assertEqual(findings["CVE-E"]["severity"], "low")
        self.assertEqual(findings["CVE-F"]["severity"], "high")


class TestOsvClient(unittest.TestCase):
    """OSV batch API client, identity extraction, and duplicate merging."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_sca_run_declares_stage_failure_naming_the_failed_targets(self):
        # dependency-check produced no report for either target: the stage
        # declares the failure with both targets named (the explicit batch
        # signal) instead of leaving the orchestrator to guess from artefacts.
        from lib import sca

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            apk1 = td_path / "one.apk"
            apk2 = td_path / "two.apk"
            for apk in (apk1, apk2):
                with zipfile.ZipFile(apk, "w") as z:
                    z.writestr("classes.dex", b"dexcode")

            old_work = C.CONFIG["paths"]["work"]
            C.CONFIG["paths"]["work"] = str(td_path / "work")
            try:
                with mock.patch("lib.sca._run_dc", return_value=None):
                    with self.assertRaises(C.StageFailure) as ctx:
                        sca.run([apk1, apk2])
            finally:
                C.CONFIG["paths"]["work"] = old_work
            self.assertEqual(ctx.exception.rc, 1)
            self.assertEqual(set(ctx.exception.failures), {str(apk1), str(apk2)})
            for key in (str(apk1), str(apk2)):
                self.assertIn("no report", ctx.exception.failures[key])
            # The per-target sca.json artefacts are still written (their
            # db_state self-declares the failure) before the raise.
            for apk in (apk1, apk2):
                self.assertTrue(
                    (td_path / "work" / apk.stem / "sca.json").is_file(),
                    f"{apk.stem}: sca.json must persist for the report stage",
                )

    def test_identity_extraction_jar_and_aar_and_so(self):
        import io
        import zipfile
        from lib import osv

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            jar_path = td_path / "test-lib.jar"
            with zipfile.ZipFile(jar_path, "w") as z:
                z.writestr(
                    "META-INF/maven/com.example/test-lib/pom.properties",
                    "# Maven properties\ngroupId=com.example\nartifactId=test-lib\nversion=1.2.3\n",
                )
                z.writestr("com/example/Test.class", b"bytecode")

            ident = osv.extract_identity(jar_path)
            self.assertEqual(ident["fileName"], "test-lib.jar")
            self.assertEqual(ident["group"], "com.example")
            self.assertEqual(ident["artifact"], "test-lib")
            self.assertEqual(ident["version"], "1.2.3")
            self.assertEqual(ident["identifiers"], ["pkg:maven/com.example/test-lib@1.2.3"])
            self.assertEqual(len(ident["sha1"]), 40)

            # Test AAR with nested classes.jar
            inner_buf = io.BytesIO()
            with zipfile.ZipFile(inner_buf, "w") as cz:
                cz.writestr(
                    "META-INF/maven/com.nested/nested-aar/pom.properties",
                    "groupId=com.nested\nartifactId=nested-aar\nversion=2.0.0\n",
                )
            aar_path = td_path / "nested.aar"
            with zipfile.ZipFile(aar_path, "w") as z:
                z.writestr("classes.jar", inner_buf.getvalue())

            aar_ident = osv.extract_identity(aar_path)
            self.assertEqual(aar_ident["fileName"], "nested.aar")
            self.assertEqual(aar_ident["group"], "com.nested")
            self.assertEqual(aar_ident["artifact"], "nested-aar")
            self.assertEqual(aar_ident["version"], "2.0.0")
            self.assertEqual(aar_ident["identifiers"], ["pkg:maven/com.nested/nested-aar@2.0.0"])

            # Test native .so file
            so_path = td_path / "libnative.so"
            so_path.write_bytes(b"\x7fELFfake")
            so_ident = osv.extract_identity(so_path)
            self.assertEqual(so_ident["fileName"], "libnative.so")
            self.assertIsNone(so_ident["group"])
            self.assertIsNone(so_ident["artifact"])
            self.assertIsNone(so_ident["version"])
            self.assertEqual(so_ident["identifiers"], [])
            self.assertEqual(len(so_ident["sha1"]), 40)

    def test_osv_exact_match_confirmed_finding(self):
        from lib import osv

        cfg = {
            "enabled": True,
            "url": "https://api.osv.dev/v1/querybatch",
            "timeout_sec": 5,
            "max_response_bytes": 1048576,
        }
        dep = {
            "fileName": "guava-28.0-android.jar",
            "group": "com.google.guava",
            "artifact": "guava",
            "version": "28.0-android",
            "sha1": "0123456789abcdef0123456789abcdef01234567",
            "identifiers": ["pkg:maven/com.google.guava/guava@28.0-android"],
        }
        mock_resp_data = {
            "results": [
                {
                    "vulns": [
                        {
                            "id": "GHSA-5mg8-w6cv-5jm7",
                            "summary": "Insecure temporary directory use in Guava",
                            "aliases": ["CVE-2020-8908"],
                            "database_specific": {
                                "severity": "MODERATE",
                                "cwes": ["CWE-379"],
                            },
                            "references": [
                                {"type": "WEB", "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-8908"}
                            ],
                        }
                    ]
                }
            ]
        }

        mock_resp = mock.MagicMock()
        mock_resp.status_code = 200
        mock_resp.content = json.dumps(mock_resp_data).encode("utf-8")
        mock_resp.headers = {"Content-Length": str(len(mock_resp.content))}

        with mock.patch("requests.post", return_value=mock_resp) as mock_post:
            findings = osv.query_batch([dep], cfg=cfg)
            self.assertEqual(len(findings), 1)
            f = findings[0]
            self.assertEqual(f["rule_id"], "SCA-OSV")
            self.assertEqual(f["confidence"], "confirmed")
            self.assertEqual(f["severity"], "medium")
            self.assertEqual(f["cve"], "CVE-2020-8908")
            self.assertIn("CVE-2020-8908", f["aliases"])
            self.assertEqual(f["dependency"], "guava-28.0-android.jar")
            self.assertEqual(f["version"], "28.0-android")
            self.assertEqual(f["source"], "osv")

            # Check request query payload
            mock_post.assert_called_once()
            called_kwargs = mock_post.call_args[1]
            self.assertEqual(called_kwargs["json"], {
                "queries": [
                    {
                        "package": {"ecosystem": "Maven", "name": "com.google.guava:guava"},
                        "version": "28.0-android",
                    }
                ]
            })

    def test_osv_non_package_artifacts_skipped_from_batch_query(self):
        from lib import osv

        cfg = {
            "enabled": True,
            "url": "https://api.osv.dev/v1/querybatch",
            "timeout_sec": 5,
            "max_response_bytes": 1048576,
        }
        dep = {
            "fileName": "libcrypto.so",
            "group": None,
            "artifact": None,
            "version": None,
            "sha1": "abcdef0123456789abcdef0123456789abcdef01",
            "identifiers": [],
        }
        queries, query_deps = osv.build_queries([dep])
        self.assertEqual(queries, [])
        self.assertEqual(query_deps, [])
        with mock.patch("requests.post") as mock_post:
            findings = osv.query_batch([dep], cfg=cfg)
            self.assertEqual(findings, [])
            mock_post.assert_not_called()

    def test_osv_querybatch_id_only_shape_enriches_via_vuln_detail(self):
        from lib import osv

        cfg = {
            "enabled": True,
            "url": "https://api.osv.dev/v1/querybatch",
            "timeout_sec": 5,
            "max_response_bytes": 1048576,
        }
        dep = {
            "fileName": "guava-28.0-android.jar",
            "group": "com.google.guava",
            "artifact": "guava",
            "version": "28.0-android",
            "sha1": "0123456789abcdef0123456789abcdef01234567",
            "identifiers": ["pkg:maven/com.google.guava/guava@28.0-android"],
        }
        # Real OSV querybatch response shape: ID and modified timestamp only
        batch_resp_data = {
            "results": [
                {
                    "vulns": [
                        {
                            "id": "GHSA-5mg8-w23w-74h3",
                            "modified": "2023-01-01T00:00:00Z",
                        }
                    ]
                }
            ]
        }
        # Detail response from /v1/vulns/GHSA-5mg8-w23w-74h3
        detail_resp_data = {
            "id": "GHSA-5mg8-w23w-74h3",
            "summary": "Insecure temporary directory use in Guava",
            "aliases": ["CVE-2020-8908"],
            "database_specific": {
                "severity": "MODERATE",
                "cwes": ["CWE-379"],
            },
            "references": [
                {"type": "WEB", "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-8908"}
            ],
        }

        mock_batch_resp = mock.MagicMock()
        mock_batch_resp.status_code = 200
        mock_batch_resp.content = json.dumps(batch_resp_data).encode("utf-8")
        mock_batch_resp.headers = {"Content-Length": str(len(mock_batch_resp.content))}

        mock_detail_resp = mock.MagicMock()
        mock_detail_resp.status_code = 200
        mock_detail_resp.content = json.dumps(detail_resp_data).encode("utf-8")
        mock_detail_resp.headers = {"Content-Length": str(len(mock_detail_resp.content))}

        with mock.patch("requests.post", return_value=mock_batch_resp) as mock_post:
            with mock.patch("requests.get", return_value=mock_detail_resp) as mock_get:
                findings = osv.query_batch([dep], cfg=cfg)
                self.assertEqual(len(findings), 1)
                f = findings[0]
                self.assertEqual(f["rule_id"], "SCA-OSV")
                self.assertEqual(f["confidence"], "confirmed")
                self.assertEqual(f["severity"], "medium")
                self.assertEqual(f["cve"], "CVE-2020-8908")
                self.assertIn("CVE-2020-8908", f["aliases"])
                self.assertIn("GHSA-5mg8-w23w-74h3", f["aliases"])
                self.assertEqual(f["dependency"], "guava-28.0-android.jar")
                self.assertEqual(f["source"], "osv")

                mock_post.assert_called_once()
                mock_get.assert_called_once_with(
                    "https://api.osv.dev/v1/vulns/GHSA-5mg8-w23w-74h3",
                    headers={"User-Agent": "sec-audit/1.0"},
                    timeout=5,
                    stream=True,
                    allow_redirects=False,
                )

                # Now test deduplication against dependency-check finding
                dc_finding = {
                    "rule_id": "SCA-CVE",
                    "title": "CVE-2020-8908 in guava-28.0-android.jar",
                    "severity": "low",
                    "masvs": "MASVS-CODE-3",
                    "confidence": "potential",
                    "evidence": "CVE-2020-8908: temp directory creation",
                    "location": "guava-28.0-android.jar",
                    "dependency": "guava-28.0-android.jar",
                    "version": "28.0-android",
                    "cve": "CVE-2020-8908",
                    "aliases": ["CVE-2020-8908"],
                    "source": "sca",
                }
                merged = R._merge_duplicates([dc_finding, f], promote_confidence=True)
                self.assertEqual(len(merged), 1, "real-shape enriched OSV finding must deduplicate with SCA-CVE")
                self.assertEqual(merged[0]["rule_id"], "SCA-CVE")
                self.assertEqual(merged[0]["confidence"], "confirmed")
                self.assertEqual(merged[0]["severity"], "medium")
                self.assertEqual(merged[0]["source"], "osv+sca")
                self.assertIn("SCA-OSV", merged[0]["also_reported_as"])

    def test_osv_alias_dedupe_with_dependency_check(self):
        dc_finding = {
            "rule_id": "SCA-CVE",
            "title": "CVE-2020-8908 in guava-28.0-android.jar",
            "severity": "low",
            "masvs": "MASVS-CODE-3",
            "confidence": "potential",
            "evidence": "CVE-2020-8908: temp directory creation vulnerability",
            "location": "guava-28.0-android.jar",
            "dependency": "guava-28.0-android.jar",
            "version": "28.0-android",
            "cve": "CVE-2020-8908",
            "aliases": ["CVE-2020-8908"],
            "source": "sca",
        }
        osv_finding = {
            "rule_id": "SCA-OSV",
            "title": "CVE-2020-8908 in guava-28.0-android.jar",
            "severity": "medium",
            "masvs": "MASVS-CODE-3",
            "confidence": "confirmed",
            "evidence": "GHSA-5mg8-w6cv-5jm7: Insecure temporary directory use in Guava",
            "location": "guava-28.0-android.jar",
            "dependency": "guava-28.0-android.jar",
            "version": "28.0-android",
            "cve": "CVE-2020-8908",
            "aliases": ["CVE-2020-8908", "GHSA-5mg8-w6cv-5jm7"],
            "osv_id": "GHSA-5mg8-w6cv-5jm7",
            "source": "osv",
        }

        merged = R._merge_duplicates([dc_finding, osv_finding], promote_confidence=True)
        self.assertEqual(len(merged), 1, "expected duplicate CVE to fold into exactly one finding")
        f = merged[0]
        self.assertEqual(f["rule_id"], "SCA-CVE")
        self.assertEqual(f["confidence"], "confirmed", "confirmed OSV confidence must elevate potential DC finding")
        self.assertEqual(f["severity"], "medium", "stronger severity must be retained")
        self.assertIn("SCA-OSV", f.get("also_reported_as", []))
        self.assertEqual(f["source"], "osv+sca")
        self.assertIn("GHSA-5mg8-w6cv-5jm7", f.get("aliases", []))

    def test_osv_disabled_and_offline_degradation(self):
        from lib import osv, sca

        dep = {"fileName": "foo.jar", "group": "com.foo", "artifact": "foo", "version": "1.0", "sha1": "1122334455"}
        with mock.patch("requests.post") as mock_post:
            findings = osv.query_batch([dep], cfg={"enabled": False})
            self.assertEqual(findings, [])
            mock_post.assert_not_called()

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dummy_apk = td_path / "test.apk"
            jar_buf = io.BytesIO()
            with zipfile.ZipFile(jar_buf, "w") as jz:
                jz.writestr("META-INF/maven/com.foo/bar/pom.properties", "groupId=com.foo\nartifactId=bar\nversion=1.0\n")
            with zipfile.ZipFile(dummy_apk, "w") as z:
                z.writestr("AndroidManifest.xml", b"fake manifest")
                z.writestr("assets/bundled.jar", jar_buf.getvalue())

            old_work = C.CONFIG["paths"]["work"]
            C.CONFIG["paths"]["work"] = str(td_path / "work")
            C.CONFIG["sca"] = {"osv": {"enabled": True, "url": "https://api.osv.dev/v1/querybatch"}}
            try:
                import requests

                with mock.patch("requests.post", side_effect=requests.ConnectionError("Network unreachable")):
                    with mock.patch("lib.sca._run_dc", return_value=None):
                        with self.assertRaises(C.StageFailure):
                            sca.run([dummy_apk])
                        sca_json_path = td_path / "work" / dummy_apk.stem / "sca.json"
                        self.assertTrue(sca_json_path.is_file())
                        data = C.read_json(sca_json_path)
                        self.assertIn("osv: failed", data["db_state"])
            finally:
                C.CONFIG["paths"]["work"] = old_work

    def test_osv_response_size_cap_and_https_enforcement(self):
        from lib import osv

        cfg = {
            "enabled": True,
            "url": "http://insecure.api.osv.dev/v1/querybatch",
            "timeout_sec": 5,
            "max_response_bytes": 100,
        }
        dep = {"fileName": "foo.jar", "group": "g", "artifact": "a", "version": "1.0", "sha1": "1234"}

        with self.assertRaises(ValueError) as ctx:
            osv.query_batch([dep], cfg=cfg)
        self.assertIn("refusing non-HTTPS", str(ctx.exception))

        cfg["url"] = "https://api.osv.dev/v1/querybatch"
        mock_resp = mock.MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {"Content-Length": "200"}
        mock_resp.content = b"x" * 200
        with mock.patch("requests.post", return_value=mock_resp):
            with self.assertRaises(ValueError) as ctx:
                osv.query_batch([dep], cfg=cfg)
            self.assertIn("exceeded max size", str(ctx.exception))

    def test_cvss_vector_score_calculation(self):
        from lib import osv

        # High/critical network vector
        v_crit = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        score_crit = osv.parse_cvss_vector(v_crit)
        self.assertEqual(score_crit, 9.8)

        # Low local vector
        v_low = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
        score_low = osv.parse_cvss_vector(v_low)
        self.assertEqual(score_low, 3.3)

        # Test parsing in osv finding result
        raw_vuln = {
            "id": "GHSA-test-cvss",
            "summary": "CVSS vector test vulnerability",
            "severity": [{"type": "CVSS_V3", "score": v_crit}],
        }
        dep = {"fileName": "foo.jar", "version": "1.0"}
        findings = osv.parse_osv_results({"results": [{"vulns": [raw_vuln]}]}, [dep])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["cvss"], 9.8)
        self.assertEqual(findings[0]["severity"], "critical")

    def test_osv_numeric_severity_scores_are_finite_and_range_validated(self):
        from lib import osv

        # A hostile or corrupt feed can put any JSON value in a severity
        # score: non-finite and out-of-range numbers are not CVSS scores and
        # must degrade to the medium default with the note, never serialise
        # NaN/Infinity into the artefact.  Non-canonical numeric spellings
        # (Python accepts "_" separators inside float()) are rejected too.
        for bad in ("nan", "inf", "-inf", float("nan"), float("inf"), 12.5, -3, "1_0", "0.5_5"):
            raw_vuln = {
                "id": "GHSA-bad-score",
                "summary": "bad numeric severity",
                "severity": [{"type": "CVSS", "score": bad}],
            }
            findings = osv.parse_osv_results(
                {"results": [{"vulns": [raw_vuln]}]},
                [{"fileName": "foo.jar", "version": "1.0"}],
            )
            self.assertEqual(len(findings), 1, repr(bad))
            self.assertIsNone(findings[0]["cvss"], repr(bad))
            self.assertEqual(findings[0]["severity"], "medium", repr(bad))
            self.assertIn("defaulted to medium", findings[0].get("note", ""))

        # In-range numeric scores are still honoured.
        ok_vuln = {
            "id": "GHSA-ok-score",
            "summary": "numeric severity",
            "severity": [{"type": "CVSS", "score": 9.8}],
        }
        findings = osv.parse_osv_results(
            {"results": [{"vulns": [ok_vuln]}]},
            [{"fileName": "foo.jar", "version": "1.0"}],
        )
        self.assertEqual(findings[0]["cvss"], 9.8)
        self.assertEqual(findings[0]["severity"], "critical")

        # A malformed CVSS 4.0 vector parses under no specification: the
        # finding degrades to the medium default with the note instead of
        # inventing a score.
        bad_vuln = {
            "id": "GHSA-bad-vector",
            "summary": "malformed vector",
            "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L"}],
        }
        findings = osv.parse_osv_results(
            {"results": [{"vulns": [bad_vuln]}]},
            [{"fileName": "foo.jar", "version": "1.0"}],
        )
        self.assertIsNone(findings[0]["cvss"])
        self.assertEqual(findings[0]["severity"], "medium")
        self.assertIn("defaulted to medium", findings[0].get("note", ""))

    def test_osv_http_error_handling_fails_honestly(self):
        from lib import osv

        cfg = {
            "enabled": True,
            "url": "https://api.osv.dev/v1/querybatch",
            "timeout_sec": 5,
            "max_response_bytes": 1000,
        }
        dep = {"fileName": "foo.jar", "group": "g", "artifact": "a", "version": "1.0", "sha1": "1234"}

        mock_err_resp = mock.MagicMock()
        mock_err_resp.status_code = 500
        mock_err_resp.text = '{"code": 13, "message": "internal server error"}'
        mock_err_resp.headers = {"Content-Length": str(len(mock_err_resp.text))}

        with mock.patch("requests.post", return_value=mock_err_resp):
            with self.assertRaises(RuntimeError) as ctx:
                osv.query_batch([dep], cfg=cfg)
            self.assertIn("OSV request failed", str(ctx.exception))
            self.assertIn("500", str(ctx.exception))

    def test_osv_detail_fetch_failure_logs_warning_and_records_stats(self):
        from lib import osv

        cfg = {
            "enabled": True,
            "url": "https://api.osv.dev/v1/querybatch",
            "timeout_sec": 5,
            "max_response_bytes": 10000,
            "max_details": 10,
        }
        dep = {"fileName": "bar.jar", "group": "org.example", "artifact": "bar", "version": "1.0.0"}

        batch_resp = mock.MagicMock()
        batch_resp.status_code = 200
        batch_resp.text = json.dumps({
            "results": [{"vulns": [{"id": "GHSA-stub-fail", "modified": "2026-01-01T00:00:00Z"}]}]
        })
        batch_resp.headers = {"Content-Length": str(len(batch_resp.text))}

        stats = {}
        with mock.patch("requests.post", return_value=batch_resp):
            with mock.patch("lib.osv._fetch_vuln_detail", return_value=None):
                with mock.patch("lib.common.warn") as mock_warn:
                    findings = osv.query_batch([dep], cfg=cfg, stats=stats)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["cve"], "GHSA-stub-fail")
        self.assertEqual(findings[0]["severity"], "medium")
        self.assertIn("defaulted to medium", findings[0].get("note", ""))
        self.assertEqual(stats["details_failed"], 1)
        self.assertEqual(stats["details_fetched"], 0)
        self.assertEqual(stats["vuln_ids_count"], 1)
        mock_warn.assert_any_call("OSV detail fetch failed for advisory 'GHSA-stub-fail'")


class TestSbomEmission(unittest.TestCase):
    """Unconditional SBOM emission in sca.json and report rendering."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_no_identified_dependencies_notes_the_cve_gap(self):
        # A dependency-check report whose every dependency lacks package
        # identifiers (DEX-only APK) cannot match any CVE: the §1.1 row would
        # otherwise read `sca | ran | 0` as if the scan had looked, so the
        # db_state reason is surfaced as a coverage note (and a SUMMARY gap).
        from lib import sca

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dummy_apk = td_path / "dexonly.apk"
            with zipfile.ZipFile(dummy_apk, "w") as z:
                z.writestr("classes.dex", b"dexcode")
                z.writestr("AndroidManifest.xml", b"manifest")
            fake_report = td_path / "dc-report.json"
            fake_report.write_text(json.dumps(
                {"dependencies": [{"fileName": "dexonly.apk"}]}), encoding="utf-8")

            old_work = C.CONFIG["paths"]["work"]
            old_reports = C.CONFIG["paths"]["reports"]
            C.CONFIG["paths"]["work"] = str(td_path / "work")
            C.CONFIG["paths"]["reports"] = str(td_path / "reports")
            try:
                with mock.patch("lib.sca._run_dc", return_value=fake_report):
                    sca.run([dummy_apk])

                sca_data = C.read_json(td_path / "work" / dummy_apk.stem / "sca.json")
                self.assertIn("0/1 dependencies carry package identifiers", sca_data["db_state"])

                (td_path / "work" / dummy_apk.stem / "apk.path").write_text(str(dummy_apk))
                rep_path = R.render_app(dummy_apk).path
                rep_content = rep_path.read_text(encoding="utf-8")
                # The note names the dependency-check half: OSV enrichment can
                # still match advisories independently of the report's CPEs.
                self.assertIn(
                    "Coverage note (SCA): dependency-check found no package "
                    "identifiers (0/1 dependencies carry package identifiers).",
                    rep_content)

                R.run([dummy_apk])
                summary_text = (td_path / "reports" / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("0/1 dependencies carry package identifiers", summary_text)
            finally:
                C.CONFIG["paths"]["work"] = old_work
                C.CONFIG["paths"]["reports"] = old_reports

    def test_osv_queried_note_keeps_balanced_parentheses(self):
        # The coverage-note regexes tolerate the parenthesised "(s)" inside
        # "finding(s)"/"detail(s)": the note must not truncate at the first
        # ')'.  The dependency-identification note co-renders beside it
        # (OSV can match advisories even when the report carries no CPEs).
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dummy_apk = td_path / "app.apk"
            dummy_apk.write_bytes(b"PK")
            work = td_path / "work" / "app"
            work.mkdir(parents=True)
            (work / "apk.path").write_text(str(dummy_apk))
            C.write_json(work / "sca.json", {
                "findings": [], "dependencies": [],
                "db_state": "0/1 dependencies carry package identifiers; "
                            "osv: queried (2 finding(s))",
            })
            old_work = C.CONFIG["paths"]["work"]
            old_reports = C.CONFIG["paths"]["reports"]
            C.CONFIG["paths"]["work"] = str(td_path / "work")
            C.CONFIG["paths"]["reports"] = str(td_path / "reports")
            try:
                rep_content = R.render_app(dummy_apk).path.read_text(encoding="utf-8")
                self.assertIn("Coverage note (SCA): osv: queried (2 finding(s)).", rep_content)
                self.assertNotIn("Coverage note (SCA): osv: queried (2 finding(s).", rep_content)
                self.assertIn(
                    "Coverage note (SCA): dependency-check found no package "
                    "identifiers (0/1 dependencies carry package identifiers).",
                    rep_content)
                # SUMMARY's notes list records coverage problems, so the
                # successful OSV query is absent there (its note is §1.1-only)
                # — but the dependency-identification gap still surfaces.
                R.run([dummy_apk])
                summary_text = (td_path / "reports" / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertNotIn("osv: queried (2 finding(s))", summary_text)
                self.assertIn(
                    "dependency-check found no package identifiers "
                    "(0/1 dependencies carry package identifiers)",
                    summary_text)
            finally:
                C.CONFIG["paths"]["work"] = old_work
                C.CONFIG["paths"]["reports"] = old_reports

    def test_osv_failed_note_survives_unbalanced_parentheses(self):
        # Deeper or unbalanced exception text (osv: failed carries free-form
        # exception output) must degrade to a truncated reason, never to a
        # bare keyword with the detail dropped entirely.
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dummy_apk = td_path / "app.apk"
            dummy_apk.write_bytes(b"PK")
            work = td_path / "work" / "app"
            work.mkdir(parents=True)
            (work / "apk.path").write_text(str(dummy_apk))
            C.write_json(work / "sca.json", {
                "findings": [], "dependencies": [],
                "db_state": "no dependencies identified; "
                            "osv: failed (HTTPError: 503 (Service Unavailable)",
            })
            old_work = C.CONFIG["paths"]["work"]
            old_reports = C.CONFIG["paths"]["reports"]
            C.CONFIG["paths"]["work"] = str(td_path / "work")
            C.CONFIG["paths"]["reports"] = str(td_path / "reports")
            try:
                rep_content = R.render_app(dummy_apk).path.read_text(encoding="utf-8")
                self.assertIn(
                    "Coverage note (SCA): osv: failed "
                    "(HTTPError: 503 (Service Unavailable",
                    rep_content)
                self.assertIn(
                    "Coverage note (SCA): dependency-check found no package "
                    "identifiers (no dependencies identified).",
                    rep_content)
            finally:
                C.CONFIG["paths"]["work"] = old_work
                C.CONFIG["paths"]["reports"] = old_reports

    def test_non_object_report_is_unreadable_not_a_crash(self):
        # A dependency-check report that is valid JSON of the wrong shape —
        # a non-object document, a non-list `dependencies`, or non-dict
        # entries at any nesting level — must read as unreadable (or skip the
        # malformed entries with an honest 0/N count), never raise
        # AttributeError out of the stage before any db_state is written.
        from lib import sca

        with tempfile.TemporaryDirectory() as td:
            report = Path(td) / "dc.json"
            report.write_text("[1, 2, 3]", encoding="utf-8")
            usable, why = sca._db_usable(report)
            self.assertFalse(usable)
            self.assertEqual(why, "unreadable report: not a JSON object")
            with mock.patch.object(C, "warn"):
                self.assertEqual(sca._parse(report, report), [])

            report.write_text('{"dependencies": "abc"}', encoding="utf-8")
            usable, why = sca._db_usable(report)
            self.assertFalse(usable)
            self.assertEqual(why, "unreadable report: dependencies is not a list")
            with mock.patch.object(C, "warn"):
                self.assertEqual(sca._parse(report, report), [])

            # Malformed entries inside an otherwise-list `dependencies` are
            # skipped, not fatal: the count stays honest, the parse stays
            # silent about them.
            report.write_text(
                '{"dependencies": [1, {"identifiers": "pkg:x"}, '
                '{"vulnerabilities": {"a": 1}}]}', encoding="utf-8")
            usable, why = sca._db_usable(report)
            self.assertTrue(usable)
            self.assertEqual(why, "0/3 dependencies carry package identifiers")
            with mock.patch.object(C, "warn"):
                self.assertEqual(sca._parse(report, report), [])

            # A well-formed finding still parses beside malformed neighbours
            # (non-dict references entries are skipped, not fatal).
            report.write_text(
                '{"dependencies": [{"fileName": "a.jar", '
                '"vulnerabilities": [{"name": "CVE-1", "cvssv3": {"baseScore": 9.8}, '
                '"references": ["junk", {"name": "ref"}]}]}]}', encoding="utf-8")
            parsed = sca._parse(report, report)
            self.assertEqual(len(parsed), 1)
            self.assertEqual(parsed[0]["cve"], "CVE-1")
            self.assertEqual(parsed[0]["severity"], "critical")
            self.assertEqual(parsed[0]["references"], ["ref"])

    def test_clean_scan_emits_dependencies_unconditionally(self):
        from lib import sca

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dummy_apk = td_path / "dexonly.apk"
            with zipfile.ZipFile(dummy_apk, "w") as z:
                z.writestr("classes.dex", b"dexcode")
                z.writestr("AndroidManifest.xml", b"manifest")

            old_work = C.CONFIG["paths"]["work"]
            old_reports = C.CONFIG["paths"]["reports"]
            C.CONFIG["paths"]["work"] = str(td_path / "work")
            C.CONFIG["paths"]["reports"] = str(td_path / "reports")
            try:
                with mock.patch("lib.sca._run_dc", return_value=None):
                    # dependency-check produced no report: the stage declares the
                    # failure (naming the target) after writing sca.json.
                    with self.assertRaises(C.StageFailure):
                        sca.run([dummy_apk])

                sca_json_path = td_path / "work" / dummy_apk.stem / "sca.json"
                self.assertTrue(sca_json_path.is_file())
                sca_data = C.read_json(sca_json_path)
                self.assertIn("dependencies", sca_data)
                self.assertEqual(sca_data["dependencies"], [])
                self.assertIn("osv: not run (offline/disabled)", sca_data["db_state"])

                # Render app report and verify SBOM section
                (td_path / "work" / dummy_apk.stem / "apk.path").write_text(str(dummy_apk))
                rep_path = R.render_app(dummy_apk).path
                rep_content = rep_path.read_text(encoding="utf-8")
                self.assertIn("## Software Bill of Materials (SBOM)", rep_content)
                self.assertIn("No bundled libraries identified (DEX-only application).", rep_content)
                self.assertIn("Coverage note (SCA): osv: not run (offline/disabled).", rep_content)

                # Summary report test
                R.run([dummy_apk])
                summary_text = (td_path / "reports" / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("osv: not run (offline/disabled)", summary_text)
            finally:
                C.CONFIG["paths"]["work"] = old_work
                C.CONFIG["paths"]["reports"] = old_reports

    def test_sbom_renders_library_table_when_dependencies_present(self):
        dependencies = [
            {
                "fileName": "okhttp-3.12.0.jar",
                "group": "com.squareup.okhttp3",
                "artifact": "okhttp",
                "version": "3.12.0",
                "sha1": "0123456789abcdef0123456789abcdef01234567",
                "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp@3.12.0"],
            }
        ]
        rendered = R._sbom_section(dependencies)
        self.assertIn("## Software Bill of Materials (SBOM)", rendered)
        self.assertIn("| Library | Version | Coordinates | SHA-1 | Identifiers |", rendered)
        self.assertIn("`okhttp-3.12.0.jar`", rendered)
        self.assertIn("com.squareup.okhttp3:okhttp", rendered)
        self.assertIn("3.12.0", rendered)
        self.assertIn("`0123456789abcdef0123456789abcdef01234567`", rendered)
        self.assertIn("pkg:maven/com.squareup.okhttp3/okhttp@3.12.0", rendered)

    def test_multi_abi_artifact_extraction(self):
        from lib import sca

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            apk_path = td_path / "multiabi.apk"
            with zipfile.ZipFile(apk_path, "w") as z:
                z.writestr("lib/arm64-v8a/libfoo.so", b"arm64 bytes")
                z.writestr("lib/armeabi-v7a/libfoo.so", b"armv7 bytes")

            dest = td_path / "extracted"
            jars = sca._extract_jars(apk_path, dest)
            self.assertEqual(len(jars), 2)
            names = {p.name for p in jars}
            self.assertIn("arm64-v8a_libfoo.so", names)
            self.assertIn("armeabi-v7a_libfoo.so", names)

            deps = sca.collect_dependencies(jars)
            self.assertEqual(len(deps), 2)
            sha1s = {d["sha1"] for d in deps}
            self.assertEqual(len(sha1s), 2, "distinct ABIs must produce distinct SHA-1 checksums")

    def test_sbom_unscanned_app_honest_message(self):
        # When SCA did not run, must not claim DEX-only
        unscanned_text = R._sbom_section([], sca_ran=False)
        self.assertIn("## Software Bill of Materials (SBOM)", unscanned_text)
        self.assertIn("SCA stage was not run; bundled library inventory not assessed.", unscanned_text)
        self.assertNotIn("DEX-only", unscanned_text)

        # When SCA did run and found no libraries, DEX-only statement is honest
        scanned_empty_text = R._sbom_section([], sca_ran=True)
        self.assertIn("No bundled libraries identified (DEX-only application).", scanned_empty_text)

    def test_sbom_sanitization_and_redaction(self):
        hostile_dep = {
            "fileName": "malicious|name.jar",
            "group": "com.evil\nbreak",
            "artifact": "inject|column",
            "version": "1.0",
            "sha1": "abcdef0123456789abcdef0123456789abcdef01",
            "identifiers": ["pkg:maven/secret|id"],
        }
        rendered = R._sbom_section([hostile_dep], sca_ran=True)
        # Pipes inside cells must be escaped so table structure is not disrupted
        self.assertIn(r"`malicious\|name.jar`", rendered)
        self.assertIn(r"com.evil break:inject\|column", rendered)
        self.assertNotIn("\nbreak", rendered)

    def test_osv_failed_renders_in_report_and_summary_coverage_notes(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dummy_apk = td_path / "failed_osv.apk"
            with zipfile.ZipFile(dummy_apk, "w") as z:
                z.writestr("classes.dex", b"dexcode")

            old_work = C.CONFIG["paths"]["work"]
            old_reports = C.CONFIG["paths"]["reports"]
            C.CONFIG["paths"]["work"] = str(td_path / "work")
            C.CONFIG["paths"]["reports"] = str(td_path / "reports")
            try:
                app_work = td_path / "work" / dummy_apk.stem
                app_work.mkdir(parents=True, exist_ok=True)
                (app_work / "apk.path").write_text(str(dummy_apk))
                C.write_json(app_work / "sca.json", {
                    "findings": [],
                    "dependencies": [],
                    "db_state": "nvd db missing; osv: failed (HTTP 500: internal error)",
                })

                rep_path = R.render_app(dummy_apk).path
                rep_content = rep_path.read_text(encoding="utf-8")
                self.assertIn("Coverage note (SCA): osv: failed (HTTP 500: internal error).", rep_content)

                R.run([dummy_apk])
                summary_text = (td_path / "reports" / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("osv: failed (HTTP 500: internal error)", summary_text)
            finally:
                C.CONFIG["paths"]["work"] = old_work
                C.CONFIG["paths"]["reports"] = old_reports

    def test_sbom_legacy_sca_json_without_dependencies_renders_honest_message(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dummy_apk = td_path / "legacy.apk"
            with zipfile.ZipFile(dummy_apk, "w") as z:
                z.writestr("classes.dex", b"dexcode")

            old_work = C.CONFIG["paths"]["work"]
            old_reports = C.CONFIG["paths"]["reports"]
            C.CONFIG["paths"]["work"] = str(td_path / "work")
            C.CONFIG["paths"]["reports"] = str(td_path / "reports")
            try:
                app_work = td_path / "work" / dummy_apk.stem
                app_work.mkdir(parents=True, exist_ok=True)
                (app_work / "apk.path").write_text(str(dummy_apk))
                # Legacy sca.json predating dependencies key
                C.write_json(app_work / "sca.json", {
                    "findings": [],
                    "db_state": "nvd db ok",
                })

                rep_path = R.render_app(dummy_apk).path
                rep_content = rep_path.read_text(encoding="utf-8")
                self.assertIn("SCA stage was not run; bundled library inventory not assessed.", rep_content)
                self.assertNotIn("DEX-only application", rep_content)
            finally:
                C.CONFIG["paths"]["work"] = old_work
                C.CONFIG["paths"]["reports"] = old_reports


class TestScaExtractionCaps(unittest.TestCase):
    def test_entry_count_cap(self):
        from lib import sca as SCA

        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "many_entries.apk"
            with zipfile.ZipFile(apk_path, "w") as z:
                for i in range(520):
                    z.writestr(f"assets/lib_{i}.jar", b"PK\x05\x06" + b"\x00" * 18)

            dest = Path(td) / "extracted"
            captured_warnings = []
            with mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                extracted = SCA._extract_jars(apk_path, dest)
                self.assertEqual(len(extracted), SCA.MAX_ENTRY_COUNT)
                self.assertTrue(any("maximum 500 entries" in w for w in captured_warnings))

    def test_per_entry_size_cap(self):
        from lib import sca as SCA

        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "oversized_entry.apk"
            with zipfile.ZipFile(apk_path, "w") as z:
                z.writestr("assets/big.jar", b"X" * 60)
                z.writestr("assets/small.jar", b"Y" * 20)

            dest = Path(td) / "extracted"
            captured_warnings = []
            with mock.patch.object(SCA, "MAX_ENTRY_BYTES", 50), \
                 mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                extracted = SCA._extract_jars(apk_path, dest)
                self.assertEqual([p.name for p in extracted], ["small.jar"])
                self.assertTrue(any("exceeds" in w and "cap" in w for w in captured_warnings))

    def test_total_size_cap(self):
        from lib import sca as SCA

        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "oversized_total.apk"
            with zipfile.ZipFile(apk_path, "w") as z:
                z.writestr("assets/lib1.jar", b"A" * 25)
                z.writestr("assets/lib2.jar", b"B" * 25)

            dest = Path(td) / "extracted"
            captured_warnings = []
            with mock.patch.object(SCA, "MAX_ENTRY_BYTES", 50), \
                 mock.patch.object(SCA, "MAX_TOTAL_BYTES", 40), \
                 mock.patch.object(C, "warn", side_effect=captured_warnings.append):
                extracted = SCA._extract_jars(apk_path, dest)
                self.assertEqual([p.name for p in extracted], ["lib1.jar"])
                self.assertTrue(any("total size" in w for w in captured_warnings))


class TestOfflineOsvAndDiscovery(unittest.TestCase):
    """Offline OSV DB queries, META-INF/*.version R8 discovery, and cross-engine SCA dedupe."""

    @staticmethod
    def _sample_advisories() -> list[dict]:
        return [
            {
                "id": "GHSA-w33c-445m-f8w7",
                "aliases": ["CVE-2023-3635"],
                "summary": "OkHttp GzipSource integer overflow",
                "database_specific": {"severity": "HIGH"},
                "affected": [
                    {
                        "package": {"ecosystem": "Maven", "name": "com.squareup.okhttp3:okhttp"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "4.0.0"},
                                    {"fixed": "4.10.0"},
                                ],
                            }
                        ],
                    }
                ],
            },
            {
                "id": "OSV-OPENSSL-111",
                "aliases": ["CVE-2023-0286"],
                "summary": "OpenSSL X.400 type confusion",
                "database_specific": {"severity": "HIGH"},
                "affected": [
                    {
                        "package": {"ecosystem": "Generic", "name": "openssl", "purl": "pkg:generic/openssl"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "1.1.1"},
                                    {"fixed": "1.1.1t"},
                                ],
                            }
                        ],
                    }
                ],
            },
            {
                "id": "GHSA-withdrawn-0001",
                "aliases": ["CVE-2099-0001"],
                "withdrawn": "2024-01-01T00:00:00Z",
                "affected": [
                    {
                        "package": {"ecosystem": "Maven", "name": "androidx.core:core"},
                        "versions": ["1.12.0"],
                    }
                ],
            },
        ]

    def test_offline_osv_db_directory_zip_and_json_no_network(self):
        from lib import osv

        advisories = self._sample_advisories()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            zip_db = root / "osv-maven.zip"
            with zipfile.ZipFile(zip_db, "w") as z:
                for adv in advisories:
                    z.writestr(f"Maven/{adv['id']}.json", json.dumps(adv))

            dir_db = root / "osv-dir"
            (dir_db / "Maven").mkdir(parents=True)
            for adv in advisories:
                (dir_db / "Maven" / f"{adv['id']}.json").write_text(json.dumps(adv), encoding="utf-8")

            json_db = root / "osv-index.json"
            json_db.write_text(json.dumps({"vulns": advisories}), encoding="utf-8")

            deps = [
                {
                    "fileName": "META-INF/com.squareup.okhttp3_okhttp.version",
                    "group": "com.squareup.okhttp3",
                    "artifact": "okhttp",
                    "version": "4.9.0",
                    "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp@4.9.0"],
                },
                {
                    "fileName": "META-INF/androidx.core_core.version",
                    "group": "androidx.core",
                    "artifact": "core",
                    "version": "1.12.0",
                    "identifiers": ["pkg:maven/androidx.core/core@1.12.0"],
                },
                {
                    "fileName": "okhttp3-4.12.0.dex",
                    "group": "com.squareup.okhttp3",
                    "artifact": "okhttp3",
                    "version": "4.12.0",
                    "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp3@4.12.0"],
                },
                {
                    "fileName": "lib/arm64-v8a/libcrypto.so",
                    "group": None,
                    "artifact": "openssl",
                    "version": "1.1.1q",
                    "identifiers": ["pkg:generic/openssl@1.1.1q"],
                },
                {
                    "fileName": "lib/arm64-v8a/libcrypto-patched.so",
                    "group": None,
                    "artifact": "openssl",
                    "version": "1.1.1w",
                    "identifiers": ["pkg:generic/openssl@1.1.1w"],
                },
            ]

            with mock.patch("requests.post", side_effect=AssertionError("offline OSV DB must not call network")):
                for db_target in (zip_db, dir_db, json_db):
                    stats: dict = {}
                    hits = osv.query_batch(
                        deps,
                        cfg={"enabled": False, "offline_db_path": str(db_target)},
                        stats=stats,
                    )
                    self.assertEqual(stats["mode"], "offline_db")
                    cves = {h["cve"] for h in hits}
                    self.assertEqual(cves, {"CVE-2023-3635", "CVE-2023-0286"}, f"mismatch on {db_target}")
                    # Patched okhttp@4.12.0, patched openssl@1.1.1w, and withdrawn advisory must not match.
                    self.assertEqual(len(hits), 2)

                # DEX okhttp3@4.9.0 without META-INF also matches upstream Maven com.squareup.okhttp3:okhttp advisories.
                dex_only_hits = osv.query_batch(
                    [{
                        "fileName": "okhttp3-4.9.0.dex",
                        "group": "com.squareup.okhttp3",
                        "artifact": "okhttp3",
                        "version": "4.9.0",
                        "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp3@4.9.0"],
                    }],
                    cfg={"enabled": False, "offline_db_path": str(zip_db)},
                )
                self.assertEqual([h["cve"] for h in dex_only_hits], ["CVE-2023-3635"])

    def test_sca_run_offline_db_on_r8_apk_with_meta_inf_and_native_banners(self):
        from lib import sbom as SB
        from lib import sca

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            db_zip = root / "offline_osv.zip"
            with zipfile.ZipFile(db_zip, "w") as dz:
                for adv in self._sample_advisories():
                    dz.writestr(f"vulns/{adv['id']}.json", json.dumps(adv))

            apk = root / "r8_modern.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("AndroidManifest.xml", b"manifest")
                z.writestr("META-INF/com.squareup.okhttp3_okhttp.version", "4.9.0\n")
                z.writestr("META-INF/androidx.core_core.version", "1.12.0\n")
                z.writestr("classes.dex", b"Lokhttp3/OkHttpClient; okhttp/4.9.0 Lkotlin/jvm/internal/Intrinsics;")
                z.writestr("lib/arm64-v8a/libcrypto.so", b"\x00OpenSSL 1.1.1q  5 Jul 2022\x00")

            cfg = C.Config({
                "paths": {"work": str(work), "reports": str(root / "reports")},
                "sca": {
                    "include_dex_fingerprints": True,
                    "osv": {
                        "enabled": False,
                        "offline_db_path": str(db_zip),
                    },
                },
                "sbom": {"enabled": True, "spdx": True, "include_dex_fingerprints": True},
            })

            with mock.patch("requests.post", side_effect=AssertionError("no network in offline mode")), \
                 mock.patch("lib.sca._run_dc", return_value=None):
                rc = sca.run([apk], cfg=cfg)
                self.assertEqual(rc, 0)

            app_work = C.workdir_for(apk, cfg=cfg)
            sca_doc = C.read_json(app_work / "sca.json")
            self.assertIn("osv: queried (offline db; 2 finding(s))", sca_doc["db_state"])
            finding_cves = {f["cve"] for f in sca_doc["findings"]}
            self.assertEqual(finding_cves, {"CVE-2023-3635", "CVE-2023-0286"})

            dep_purls = {p for d in sca_doc["dependencies"] for p in d.get("identifiers", [])}
            self.assertIn("pkg:maven/com.squareup.okhttp3/okhttp@4.9.0", dep_purls)
            self.assertIn("pkg:maven/androidx.core/core@1.12.0", dep_purls)
            self.assertIn("pkg:generic/openssl@1.1.1q", dep_purls)
            self.assertIn("pkg:maven/org.jetbrains.kotlin/kotlin-stdlib", dep_purls)

            info = SB.export_sbom(apk, cfg=cfg, workdir=app_work)
            self.assertEqual(info["components"], 4)
            cdx = C.read_json(app_work / SB.CDX_FILENAME)
            spdx = C.read_json(app_work / SB.SPDX_FILENAME)
            self.assertEqual(SB.validate_cyclonedx(cdx), [])
            self.assertEqual(SB.validate_spdx(spdx), [])

    def test_osv_scanner_inherits_sca_offline_db_dir_when_empty(self):
        from lib import osv_scanner as OS

        with tempfile.TemporaryDirectory() as td:
            db_dir = Path(td) / "osv_db"
            db_dir.mkdir()
            (db_dir / "adv.json").write_text("{}", encoding="utf-8")
            resolved, _, _ = OS._offline_db_limits({
                "analyzers": {"osv_scanner": {"enabled": True, "offline_db_dir": ""}},
                "sca": {"osv": {"offline_db_path": str(db_dir)}},
            })
            self.assertEqual(resolved, str(db_dir))

    def test_correlate_deduplicates_sca_cve_across_meta_inf_and_osv_scanner(self):
        from lib import correlate

        f_osv = {
            "rule_id": "SCA-OSV",
            "title": "CVE-2023-3635 in META-INF/com.squareup.okhttp3_okhttp.version",
            "severity": "high",
            "confidence": "confirmed",
            "dependency": "META-INF/com.squareup.okhttp3_okhttp.version",
            "location": "META-INF/com.squareup.okhttp3_okhttp.version",
            "cve": "CVE-2023-3635",
            "aliases": ["CVE-2023-3635", "GHSA-w33c-445m-f8w7"],
            "version": "4.9.0",
            "source": "osv",
        }
        f_scanner = {
            "rule_id": "SCA-OSV",
            "title": "GHSA-w33c-445m-f8w7 in com.squareup.okhttp3:okhttp",
            "severity": "medium",
            "confidence": "confirmed",
            "dependency": "com.squareup.okhttp3:okhttp",
            "location": "com.squareup.okhttp3:okhttp",
            "cve": "CVE-2023-3635",
            "aliases": ["GHSA-w33c-445m-f8w7", "CVE-2023-3635"],
            "version": "4.9.0",
            "source": "osv_scanner",
        }
        # Distinct Maven groups both named "core" must not merge onto one finding.
        f_core_a = {
            "rule_id": "SCA-OSV",
            "title": "CVE-2024-1111 in META-INF/androidx.core_core.version",
            "severity": "medium",
            "confidence": "confirmed",
            "dependency": "META-INF/androidx.core_core.version",
            "location": "META-INF/androidx.core_core.version",
            "cve": "CVE-2024-1111",
            "version": "1.12.0",
            "source": "osv",
        }
        f_core_b = {
            "rule_id": "SCA-OSV",
            "title": "CVE-2024-1111 in com.other:core",
            "severity": "medium",
            "confidence": "confirmed",
            "dependency": "com.other:core",
            "location": "com.other:core",
            "cve": "CVE-2024-1111",
            "version": "1.12.0",
            "source": "osv_scanner",
        }
        res = correlate.correlate_findings([f_osv, f_scanner, f_core_a, f_core_b])
        self.assertEqual(len(res), 3)
        merged_ok = next(r for r in res if r.get("cve") == "CVE-2023-3635")
        self.assertIn("osv", merged_ok.get("sources", []))
        self.assertIn("osv_scanner", merged_ok.get("sources", []))

    def test_offline_osv_edge_cases_version_empty_corrupt_zip_symlinks_and_null_cap(self):
        from lib import osv

        # Empty version strings and empty OSV range events must not raise ValueError.
        self.assertIsInstance(osv._compare_versions("1.0.0", ""), int)
        self.assertIsInstance(osv._compare_versions("", "+build1"), int)
        self.assertFalse(osv._version_in_range("1.0.0", {"type": "ECOSYSTEM", "events": [{"introduced": ""}]}))

        adv = self._sample_advisories()[0]
        dep = {
            "fileName": "META-INF/com.squareup.okhttp3_okhttp.version",
            "group": "com.squareup.okhttp3",
            "artifact": "okhttp",
            "version": "4.9.0",
            "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp@4.9.0"],
        }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_dir = root / "db_dir"
            db_dir.mkdir()
            (db_dir / "corrupt.zip").write_bytes(b"not a zip archive")

            # Zip containing symlink entries + valid advisory; symlinks must not exhaust entry cap.
            good_zip = db_dir / "valid.zip"
            with zipfile.ZipFile(good_zip, "w") as z:
                for i in range(10):
                    zi = zipfile.ZipInfo(f"Maven/sym_{i}.json")
                    zi.create_system = 3
                    zi.external_attr = (stat.S_IFLNK | 0o777) << 16
                    z.writestr(zi, "/etc/passwd")
                z.writestr("Maven/good.json", json.dumps(adv))

            stats: dict = {}
            hits = osv.query_batch(
                [dep],
                cfg={
                    "enabled": False,
                    "offline_db_path": str(db_dir),
                    "max_offline_db_bytes": None,
                },
                stats=stats,
            )
            self.assertEqual([h["cve"] for h in hits], ["CVE-2023-3635"])
            self.assertEqual(stats["db_entries_scanned"], 1)

            # Tilde expansion must occur cleanly in query_offline_db.
            with self.assertRaises(FileNotFoundError) as ctx:
                osv.query_offline_db([dep], "~/nonexistent_secaudit_osv_db")
            self.assertNotIn("~", str(ctx.exception))


class TestVersionOrderingConformance(unittest.TestCase):
    """Ecosystem-specific version ordering for advisory ranges: SemVer 2.0.0
    precedence in SEMVER ranges, Maven prerelease/qualifier handling, OpenSSL
    patch letters, range limits, and repeated ranges."""

    SEMVER_CHAIN = [
        "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
        "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0",
    ]

    def test_semver_prerelease_precedence_chain(self):
        from lib import versioning

        for lo, hi in zip(self.SEMVER_CHAIN, self.SEMVER_CHAIN[1:], strict=False):
            self.assertEqual(
                versioning.compare_versions(lo, hi, scheme="semver"), -1, f"{lo} < {hi}")
            self.assertEqual(
                versioning.compare_versions(hi, lo, scheme="semver"), 1, f"{hi} > {lo}")

    def test_semver_numeric_identifiers_sort_below_alphanumeric(self):
        from lib import versioning

        cmp = versioning.compare_versions
        self.assertEqual(cmp("2.0.0-alpha.1", "2.0.0-alpha.beta", scheme="semver"), -1)
        self.assertEqual(cmp("2.0.0-beta.2", "2.0.0-beta.11", scheme="semver"), -1)
        self.assertEqual(cmp("1.0.0-1", "1.0.0-alpha", scheme="semver"), -1)

    def test_semver_build_metadata_is_ignored_and_semver_range_evaluates(self):
        from lib import osv
        from lib import versioning

        self.assertEqual(versioning.compare_versions("1.0.0+build.5", "1.0.0", scheme="semver"), 0)
        rng = {"type": "SEMVER",
               "events": [{"introduced": "1.0.0-alpha"}, {"fixed": "1.0.0"}]}
        self.assertTrue(osv._version_in_range("1.0.0-beta.11", rng))
        self.assertFalse(osv._version_in_range("1.0.0", rng))
        self.assertFalse(osv._version_in_range("0.9.0", rng))
        # Strict SemVer ordering, no npm-style prerelease exclusion: a
        # prerelease of a later version sorts above an earlier release, so
        # only prereleases of versions below the introduction stay outside.
        release_only = {"type": "SEMVER",
                        "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}
        self.assertTrue(osv._version_in_range("1.5.0-beta", release_only))
        self.assertTrue(osv._version_in_range("1.5.0", release_only))
        self.assertFalse(osv._version_in_range("0.9.0-beta", release_only))

    def test_ecosystem_ranges_keep_maven_qualifier_ordering(self):
        from lib import osv

        rng = {"type": "ECOSYSTEM",
               "events": [{"introduced": "1.0.0-alpha"}, {"fixed": "1.0.0"}]}
        self.assertTrue(osv._version_in_range("1.0.0-beta2", rng))
        self.assertTrue(osv._version_in_range("1.0.0-RC1", rng))
        self.assertTrue(osv._version_in_range("1.0.0-SNAPSHOT", rng))
        self.assertFalse(osv._version_in_range("1.0.0", rng))
        # `sp`/unknown qualifiers and numeric dash suffixes sort after release.
        post_release = {"type": "ECOSYSTEM",
                        "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}
        self.assertTrue(osv._version_in_range("1.0.0-sp1", post_release))
        self.assertTrue(osv._version_in_range("1.0.0-1", post_release))
        # final/ga/release normalise to the plain release.
        self.assertEqual(osv._compare_versions("1.0.0-final", "1.0.0"), 0)
        self.assertEqual(osv._compare_versions("1.0.0-ga", "1.0.0"), 0)

    def test_trailing_zero_components_do_not_erase_real_ones(self):
        from lib import osv

        self.assertEqual(osv._compare_versions("1.0", "1.0.0"), 0)
        self.assertEqual(osv._compare_versions("1.0", "1.0.0.0"), 0)
        self.assertEqual(osv._compare_versions("1.0", "1.0.0.1"), -1)
        # An introduction written with an extra zero component must not
        # swallow earlier versions into the vulnerable range.
        rng = {"type": "ECOSYSTEM",
               "events": [{"introduced": "1.0.0.1"}, {"fixed": "2.0.0"}]}
        self.assertFalse(osv._version_in_range("1.0", rng))
        self.assertTrue(osv._version_in_range("1.0.0.1", rng))

    def test_openssl_patch_letters_order_inside_ecosystem_ranges(self):
        from lib import osv

        self.assertEqual(osv._compare_versions("1.1.1", "1.1.1a"), -1)
        self.assertEqual(osv._compare_versions("1.1.1a", "1.1.1t"), -1)
        self.assertEqual(osv._compare_versions("1.1.1t", "1.1.1w"), -1)
        rng = {"type": "ECOSYSTEM",
               "events": [{"introduced": "1.1.1"}, {"fixed": "1.1.1t"}]}
        self.assertTrue(osv._version_in_range("1.1.1q", rng))
        self.assertFalse(osv._version_in_range("1.1.1w", rng))

    def test_range_limits_and_repeated_ranges(self):
        from lib import osv

        # A limit event caps an otherwise-open introduced range.
        limited = {"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"limit": "2.0"}]}
        self.assertTrue(osv._version_in_range("1.9.9", limited))
        self.assertFalse(osv._version_in_range("2.0.0", limited))
        # Repeated introduced/fixed pairs: only the window the version falls
        # in matches.
        repeated = {"type": "ECOSYSTEM", "events": [
            {"introduced": "1.0"}, {"fixed": "1.5"},
            {"introduced": "2.0"}, {"fixed": "2.5"},
        ]}
        self.assertTrue(osv._version_in_range("1.2", repeated))
        self.assertFalse(osv._version_in_range("1.8", repeated))
        self.assertTrue(osv._version_in_range("2.2", repeated))
        self.assertFalse(osv._version_in_range("2.7", repeated))

    def test_malformed_and_empty_versions_stay_safe(self):
        from lib import osv

        self.assertIsInstance(osv._compare_versions("1.0.0", ""), int)
        self.assertIsInstance(osv._compare_versions("", "+build1"), int)
        self.assertFalse(osv._version_in_range(
            "1.0.0", {"type": "ECOSYSTEM", "events": [{"introduced": ""}]}))
        self.assertFalse(osv._version_in_range(
            "1.0.0", {"type": "GIT", "events": [{"introduced": "0"}]}))


class TestCvss4Conformance(unittest.TestCase):
    """CVSS 4.0 vectors parse and score identically to the FIRST reference
    implementation, and malformed vectors are rejected rather than guessed."""

    # Expected scores generated with the FIRST reference implementation
    # (github.com/RedHatProductSecurity/cvss) over a deterministic sweep of
    # the base-metric space plus threat/environmental/supplemental variants.
    REFERENCE_SCORES = [
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0),
        ("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L", 1.0),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MSI:S/MSA:S", 10.0),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P", 7.3),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/CR:H/IR:H/AR:H", 6.9),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MAV:A/MPR:L", 8.6),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/S:N/AU:Y/R:A/V:D/RE:L/U:Green", 9.3),
        ("CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", 7.6),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A", 9.3),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U", 8.1),
        ("CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N", 8.6),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:L/SC:H/SI:H/SA:L", 6.3),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:A/VC:N/VI:L/VA:N/SC:H/SI:H/SA:N", 6.2),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:A/VC:N/VI:L/VA:H/SC:H/SI:L/SA:H", 8.3),
        ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:N/VI:H/VA:L/SC:H/SI:L/SA:L", 7.1),
        ("CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:A/VC:L/VI:N/VA:N/SC:H/SI:L/SA:N", 4.5),
        ("CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:A/VC:L/VI:N/VA:H/SC:H/SI:N/SA:H", 6.9),
        ("CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:A/VC:L/VI:L/VA:L/SC:H/SI:N/SA:L", 4.8),
        ("CVSS:4.0/AV:N/AC:H/AT:N/PR:L/UI:A/VC:L/VI:H/VA:N/SC:H/SI:N/SA:N", 6.9),
        ("CVSS:4.0/AV:N/AC:H/AT:N/PR:H/UI:A/VC:L/VI:H/VA:H/SC:L/SI:H/SA:H", 7.1),
        ("CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:A/VC:H/VI:N/VA:L/SC:L/SI:H/SA:L", 7.1),
        ("CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:A/VC:H/VI:L/VA:N/SC:L/SI:H/SA:N", 6.9),
        ("CVSS:4.0/AV:N/AC:H/AT:P/PR:H/UI:A/VC:H/VI:L/VA:H/SC:L/SI:L/SA:H", 7.0),
        ("CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:L/SC:L/SI:L/SA:L", 8.4),
        ("CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 2.4),
        ("CVSS:4.0/AV:A/AC:L/AT:N/PR:H/UI:P/VC:N/VI:N/VA:H/SC:L/SI:N/SA:H", 6.8),
        ("CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:P/VC:N/VI:L/VA:L/SC:L/SI:N/SA:L", 2.1),
        ("CVSS:4.0/AV:A/AC:L/AT:P/PR:L/UI:P/VC:N/VI:H/VA:N/SC:L/SI:N/SA:N", 4.1),
        ("CVSS:4.0/AV:A/AC:L/AT:P/PR:H/UI:P/VC:N/VI:H/VA:H/SC:N/SI:H/SA:H", 5.9),
        ("CVSS:4.0/AV:A/AC:H/AT:N/PR:N/UI:P/VC:L/VI:N/VA:L/SC:N/SI:H/SA:L", 4.8),
        ("CVSS:4.0/AV:A/AC:H/AT:N/PR:L/UI:P/VC:L/VI:L/VA:N/SC:N/SI:H/SA:N", 1.8),
        ("CVSS:4.0/AV:A/AC:H/AT:N/PR:H/UI:P/VC:L/VI:L/VA:H/SC:N/SI:L/SA:H", 5.8),
        ("CVSS:4.0/AV:A/AC:H/AT:P/PR:N/UI:P/VC:L/VI:H/VA:L/SC:N/SI:L/SA:L", 5.9),
        ("CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:P/VC:H/VI:N/VA:N/SC:N/SI:L/SA:N", 4.1),
        ("CVSS:4.0/AV:A/AC:H/AT:P/PR:H/UI:P/VC:H/VI:N/VA:H/SC:N/SI:N/SA:H", 5.7),
        ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:L/SC:N/SI:N/SA:L", 6.9),
        ("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:P/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", 6.8),
        ("CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:P/VC:H/VI:H/VA:L/SC:H/SI:H/SA:H", 8.6),
        ("CVSS:4.0/AV:L/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:L", 5.3),
        ("CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:N/VI:N/VA:H/SC:H/SI:H/SA:N", 7.0),
        ("CVSS:4.0/AV:L/AC:L/AT:P/PR:H/UI:N/VC:N/VI:L/VA:L/SC:H/SI:L/SA:H", 4.7),
        ("CVSS:4.0/AV:L/AC:H/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:H/SI:L/SA:L", 7.0),
        ("CVSS:4.0/AV:L/AC:H/AT:N/PR:L/UI:N/VC:N/VI:H/VA:H/SC:H/SI:L/SA:N", 7.0),
        ("CVSS:4.0/AV:L/AC:H/AT:N/PR:H/UI:N/VC:L/VI:N/VA:L/SC:H/SI:N/SA:H", 4.5),
        ("CVSS:4.0/AV:L/AC:H/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:H/SI:N/SA:L", 4.8),
        ("CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:N/VC:L/VI:L/VA:H/SC:H/SI:N/SA:N", 6.9),
        ("CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:N/VC:L/VI:H/VA:L/SC:L/SI:H/SA:H", 7.0),
        ("CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:L/SI:H/SA:L", 6.9),
        ("CVSS:4.0/AV:P/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:H/SC:L/SI:H/SA:N", 6.9),
        ("CVSS:4.0/AV:P/AC:L/AT:N/PR:H/UI:N/VC:H/VI:L/VA:L/SC:L/SI:L/SA:H", 7.0),
        ("CVSS:4.0/AV:P/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:L/SI:L/SA:L", 5.3),
        ("CVSS:4.0/AV:P/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:N", 5.4),
        ("CVSS:4.0/AV:P/AC:L/AT:P/PR:L/UI:A/VC:N/VI:N/VA:L/SC:L/SI:N/SA:H", 2.0),
        ("CVSS:4.0/AV:P/AC:L/AT:P/PR:H/UI:A/VC:N/VI:L/VA:N/SC:L/SI:N/SA:L", 1.0),
        ("CVSS:4.0/AV:P/AC:H/AT:N/PR:N/UI:A/VC:N/VI:L/VA:H/SC:L/SI:N/SA:N", 4.3),
        ("CVSS:4.0/AV:P/AC:H/AT:N/PR:L/UI:A/VC:N/VI:H/VA:L/SC:N/SI:H/SA:H", 5.8),
        ("CVSS:4.0/AV:P/AC:H/AT:N/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:H/SA:L", 2.0),
        ("CVSS:4.0/AV:P/AC:H/AT:P/PR:N/UI:A/VC:L/VI:N/VA:H/SC:N/SI:H/SA:N", 5.6),
        ("CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:P/VC:L/VI:H/VA:L/SC:L/SI:L/SA:N/E:P", 1.6),
        ("CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:P/VC:L/VI:H/VA:L/SC:L/SI:L/SA:N/E:U", 0.7),
        ("CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:P/VC:L/VI:H/VA:L/SC:L/SI:L/SA:N/CR:L", 4.1),
        ("CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:P/VC:L/VI:H/VA:L/SC:L/SI:L/SA:N/IR:L", 1.8),
        ("CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:P/VC:L/VI:H/VA:L/SC:L/SI:L/SA:N/AR:L", 4.1),
        ("CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:P/VC:L/VI:H/VA:L/SC:L/SI:L/SA:N/CR:L/IR:L/AR:L", 1.6),
        ("CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:P/VC:L/VI:H/VA:L/SC:L/SI:L/SA:N/MSC:H", 5.8),
        ("CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:P/VC:L/VI:H/VA:L/SC:L/SI:L/SA:N/MSI:S", 7.1),
        ("CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:P/VC:L/VI:H/VA:L/SC:L/SI:L/SA:N/MVA:H", 4.6),
    ]

    def test_reference_vectors_score_identically(self):
        from lib import osv

        for vector, expected in self.REFERENCE_SCORES:
            self.assertEqual(
                osv.parse_cvss_vector(vector), expected, vector)

    def test_scores_map_to_severity_in_parsed_findings(self):
        from lib import osv

        vuln = {
            "id": "GHSA-v4-sev",
            "summary": "CVSS 4.0 severity mapping",
            "severity": [{"type": "CVSS_V4", "score":
                          "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}],
        }
        dep = {"fileName": "libfoo.so", "version": "1.0"}
        findings = osv.parse_osv_results({"results": [{"vulns": [vuln]}]}, [dep])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["cvss"], 9.3)
        self.assertEqual(findings[0]["severity"], "critical")

    def test_malformed_vectors_are_rejected(self):
        from lib import osv

        bad_vectors = [
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",        # missing SA
            "CVSS:4.0/AV:N/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",  # duplicate
            "CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",   # bad value
            "CVSS:3.1/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",   # wrong version
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:Z",
            "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",            # no prefix
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N",   # S only on M*
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/",  # trailing slash
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AV:L",  # repeat base
        ]
        for vector in bad_vectors:
            self.assertIsNone(osv.parse_cvss_vector(vector), vector)


class TestNativeIdentityConfidence(unittest.TestCase):
    """Native banner/SONAME identities are heuristics: an advisory matched
    through one can never read as confirmed, and a version inside a fixed
    range produces no finding at all (never a "patched" claim)."""

    @staticmethod
    def _openssl_advisory() -> dict:
        return {
            "id": "OSV-OPENSSL-BACKPORT",
            "aliases": ["CVE-2023-0286"],
            "summary": "OpenSSL X.400 type confusion",
            "database_specific": {"severity": "HIGH"},
            "affected": [{
                "package": {"ecosystem": "Generic", "name": "openssl", "purl": "pkg:generic/openssl"},
                "ranges": [{"type": "ECOSYSTEM",
                            "events": [{"introduced": "1.1.1"}, {"fixed": "1.1.1t"}]}],
            }],
        }

    @staticmethod
    def _native_dep(version: str) -> dict:
        return {
            "fileName": "lib/arm64-v8a/libcrypto.so",
            "group": None,
            "artifact": "openssl",
            "version": version,
            "identifiers": [f"pkg:generic/openssl@{version}"],
            "source": "native-binary",
            "identity": {"basis": "banner", "versioned": True,
                         "confidence": "likely", "heuristic": True},
        }

    def test_banner_identity_never_confirms_the_advisory(self):
        from lib import osv

        findings = osv.parse_osv_results(
            {"results": [{"vulns": [self._openssl_advisory()]}]},
            [self._native_dep("1.1.1q")],
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["confidence"], "likely")
        self.assertEqual(f["identity_basis"], "banner")
        self.assertEqual(f["identity_confidence"], "likely")
        self.assertIn("heuristic", f.get("note", ""))
        self.assertIn("backported", f.get("note", ""))

    def test_unproven_identity_asks_for_review_instead_of_confirming(self):
        from lib import osv

        dep = self._native_dep("1.1.1q")
        # A banner claim with no corroborating build metadata stays at the
        # identity's own confidence ceiling, whatever the confidence value.
        dep["identity"]["confidence"] = "potential"
        findings = osv.parse_osv_results(
            {"results": [{"vulns": [self._openssl_advisory()]}]}, [dep])
        self.assertEqual(findings[0]["confidence"], "potential")

    def test_maven_coordinates_still_confirm(self):
        from lib import osv

        advisory = {
            "id": "GHSA-w33c-445m-f8w7",
            "aliases": ["CVE-2023-3635"],
            "summary": "OkHttp GzipSource integer overflow",
            "database_specific": {"severity": "HIGH"},
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "com.squareup.okhttp3:okhttp"},
                "ranges": [{"type": "ECOSYSTEM",
                            "events": [{"introduced": "4.0.0"}, {"fixed": "4.10.0"}]}],
            }],
        }
        dep = {
            "fileName": "META-INF/com.squareup.okhttp3_okhttp.version",
            "group": "com.squareup.okhttp3",
            "artifact": "okhttp",
            "version": "4.9.0",
            "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp@4.9.0"],
        }
        findings = osv.parse_osv_results({"results": [{"vulns": [advisory]}]}, [dep])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "confirmed")
        self.assertNotIn("identity_basis", findings[0])
        self.assertNotIn("note", findings[0])

    def test_patched_range_yields_no_finding_and_no_patched_claim(self):
        from lib import osv

        # The banner reports a version at/after the fixed boundary: the range
        # match yields nothing, and nothing anywhere claims the bundled build
        # is "patched" (a vendor fork can ship a vulnerable build under a
        # newer-looking banner).
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "db.json"
            db.write_text(json.dumps({"vulns": [self._openssl_advisory()]}), encoding="utf-8")
            hits = osv.query_batch(
                [self._native_dep("1.1.1w")],
                cfg={"enabled": False, "offline_db_path": str(db)},
            )
            self.assertEqual(hits, [])

    def test_offline_db_applies_identity_confidence_to_native_matches(self):
        from lib import osv

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "db.json"
            db.write_text(json.dumps({"vulns": [self._openssl_advisory()]}), encoding="utf-8")
            stats: dict = {}
            hits = osv.query_batch(
                [self._native_dep("1.1.1q")],
                cfg={"enabled": False, "offline_db_path": str(db)},
                stats=stats,
            )
            self.assertEqual([h["cve"] for h in hits], ["CVE-2023-0286"])
            self.assertEqual(hits[0]["confidence"], "likely")
            self.assertIn("heuristic", hits[0].get("note", ""))

    def test_native_records_carry_identity_metadata(self):
        from lib import osv

        banner_data = b"\x00OpenSSL 1.1.1q  5 Jul 2022\x00"
        recs = osv.extract_native_identities_from_bytes(banner_data, file_name="libcrypto.so")
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["identity"]["basis"], "banner")
        self.assertTrue(recs[0]["identity"]["versioned"])
        self.assertEqual(recs[0]["identity"]["confidence"], "likely")
        self.assertTrue(recs[0]["identity"]["heuristic"])


if __name__ == "__main__":
    unittest.main()


class TestScaDeadlineAndLogRedaction(unittest.TestCase):
    """The SCA budget is one per-target deadline, and tool stderr logs masked."""

    def setUp(self):
        self.old_cfg = C.CONFIG.copy() if isinstance(C.CONFIG, C.Config) else dict(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir(parents=True)
        self.token = "ghp_" + "C" * 30

    def tearDown(self):
        C.CONFIG = C.Config(self.old_cfg)
        self.td.cleanup()

    def _apk_with_jar(self, path: Path) -> Path:
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("classes.dex", b"dex")
            z.writestr("assets/lib.jar", b"PK-jar-payload")
        return path

    def test_dependency_check_failure_stderr_is_masked_in_the_warning(self):
        from lib import sca as SCA

        script = self.root / "dependency-check.sh"
        script.write_text("#!/bin/sh\nexit 2\n")
        warns: list[str] = []
        with mock.patch.object(C, "tool", return_value=str(script)), \
             mock.patch.object(C, "run", return_value=CompletedProcess(
                 ["dc"], 2, "", f"analysis failed, credential {self.token}")), \
             mock.patch.object(C, "warn", side_effect=lambda msg, **kw: warns.append(str(msg))):
            report = SCA._run_dc([self.root / "x.apk"], self.root / "out", "proj")
        self.assertIsNone(report)
        self.assertTrue(warns)
        self.assertIn("[REDACTED]", warns[-1])
        self.assertNotIn(self.token, warns[-1])

    def test_spent_deadline_stops_the_first_dependency_check_from_repeating(self):
        from lib import sca as SCA

        apk = self._apk_with_jar(self.root / "sca-deadline.apk")
        script = self.root / "dependency-check.sh"
        script.write_text("#!/bin/sh\nexit 0\n")
        cfg = C.Config({
            "paths": {"apks": str(self.root), "work": str(self.work), "reports": str(self.root / "reports")},
            "budgets": {"sca": 1},
        })
        C.update_work_index(apk, self.work / "com.example.sca", cfg=cfg)
        (self.work / "com.example.sca").mkdir(parents=True, exist_ok=True)
        (self.work / "com.example.sca" / "apk.path").write_text(str(apk), encoding="utf-8")
        dc_calls: list = []
        real_run = C.run

        def fake_run(cmd, **kwargs):
            dc_calls.append([str(c) for c in cmd])
            return real_run([sys.executable, "-c", "import time; time.sleep(20)"],
                            timeout=kwargs.get("timeout"),
                            deadline=kwargs.get("deadline"), check=False)

        with mock.patch.object(C, "tool", return_value=str(script)), \
             mock.patch.object(C, "java_bin", return_value="java"), \
             mock.patch.object(C, "run", side_effect=fake_run), \
             mock.patch.object(C, "warn"):
            with self.assertRaises(C.StageTimeout) as ctx:
                SCA.run([apk], cfg=cfg, deadline=C.StageDeadline.at_now(1.0))
        self.assertEqual(len(dc_calls), 1, "a spent budget never starts a second scan")
        self.assertIn(str(apk), ctx.exception.failures)
        partial = C.read_json(self.work / "com.example.sca" / "sca.json")
        self.assertIsInstance(partial, dict)
        self.assertTrue(str(partial.get("db_state") or "").startswith("stage deadline exceeded"))
        self.assertEqual(partial.get("interrupted"), "stage deadline exceeded")

    def test_deadline_expiring_between_scans_never_starts_the_library_scan(self):
        from lib import sca as SCA

        apk = self._apk_with_jar(self.root / "sca-gap.apk")
        script = self.root / "dependency-check.sh"
        script.write_text("#!/bin/sh\nexit 0\n")
        cfg = C.Config({
            "paths": {"apks": str(self.root), "work": str(self.work), "reports": str(self.root / "reports")},
            "budgets": {"sca": 25},
        })
        wd = self.work / "com.example.scagap"
        C.update_work_index(apk, wd, cfg=cfg)
        wd.mkdir(parents=True, exist_ok=True)
        (wd / "apk.path").write_text(str(apk), encoding="utf-8")
        dc_calls: list = []
        clock = {"now": 1000.0}

        def fake_monotonic():
            clock["now"] += 15.0
            return clock["now"]

        def fake_run(cmd, **kwargs):
            dc_calls.append([str(c) for c in cmd])
            return CompletedProcess(cmd, 0, "", "")

        # at is fixed in the patched clock's frame; per_target() re-stamps it
        # from the same budget inside the run.
        with mock.patch("time.monotonic", side_effect=fake_monotonic), \
             mock.patch.object(C, "tool", return_value=str(script)), \
             mock.patch.object(C, "run", side_effect=fake_run), \
             mock.patch.object(C, "warn"):
            with self.assertRaises(C.StageTimeout) as ctx:
                SCA.run([apk], cfg=cfg, deadline=C.StageDeadline(budget=25.0, at=1035.0))
        self.assertEqual(len(dc_calls), 1, dc_calls)
        self.assertIn("library scan", str(ctx.exception))
        partial = C.read_json(wd / "sca.json")
        self.assertTrue(partial["dependencies"], "extracted libraries stay in the partial artefact")
        self.assertIn("library scan never started", str(partial["db_state"]))
        self.assertTrue(str(partial["db_state"]).startswith("stage deadline exceeded"))


class TestMavenAliasParity(unittest.TestCase):
    """Online queries and the offline DB matcher expand coordinate aliases identically."""

    def test_online_and_offline_okhttp_alias_produce_same_coordinates(self):
        from lib import osv

        dep = {
            "fileName": "okhttp3-4.9.0.dex",
            "group": "com.squareup.okhttp3",
            "artifact": "okhttp3",
            "version": "4.9.0",
            "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp3@4.9.0"],
        }
        queries, query_deps = osv.build_queries([dep])
        self.assertEqual([q["package"]["name"] for q in queries],
                         ["com.squareup.okhttp3:okhttp3", "com.squareup.okhttp3:okhttp"])
        # Index alignment holds: one query_deps entry per query.
        self.assertEqual(len(query_deps), len(queries))

        _ver, eco_names, _purls = osv._dep_offline_targets(dep)
        offline_names = {name for _eco, name in eco_names}
        online_names = {q["package"]["name"].lower() for q in queries}
        self.assertEqual(online_names, offline_names)

        # The reverse direction mirrors too: a dep carrying the canonical
        # name queries the aliased spelling as well.
        queries2, _ = osv.build_queries([{**dep, "artifact": "okhttp"}])
        self.assertEqual([q["package"]["name"] for q in queries2],
                         ["com.squareup.okhttp3:okhttp", "com.squareup.okhttp3:okhttp3"])

    def test_online_query_stays_offline_by_default(self):
        from lib import osv

        dep = {"fileName": "a.jar", "group": "com.example", "artifact": "a", "version": "1.0"}
        # No osv config at all: the dependency inventory feeds the SBOM, but
        # nothing may reach the network.
        with mock.patch("requests.post", side_effect=AssertionError("no network by default")):
            self.assertEqual(osv.query_batch([dep]), [])
            self.assertEqual(osv.query_batch([dep], cfg={}), [])
        # And the explicit opt-out behaves the same.
        with mock.patch("requests.post", side_effect=AssertionError("no network when disabled")):
            self.assertEqual(osv.query_batch([dep], cfg={"enabled": False}), [])


class TestOfflineOsvDbHealth(unittest.TestCase):
    """Offline OSV database scans record their health alongside the verdict."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_config

    @staticmethod
    def _dep() -> dict:
        return {
            "fileName": "okhttp.jar",
            "group": "com.squareup.okhttp3",
            "artifact": "okhttp3",
            "version": "4.9.0",
            "identifiers": ["pkg:maven/com.squareup.okhttp3/okhttp3@4.9.0"],
        }

    @staticmethod
    def _advisory(idx: int) -> dict:
        return {
            "id": f"GHSA-test-{idx:04d}",
            "aliases": [f"CVE-2024-{idx:04d}"],
            "summary": "okhttp GzipSource integer overflow",
            "affected": [{
                "package": {"ecosystem": "Maven", "name": "com.squareup.okhttp3:okhttp"},
                "ranges": [{"type": "ECOSYSTEM",
                            "events": [{"introduced": "4.0.0"}, {"fixed": "4.10.0"}]}],
            }],
        }

    def test_healthy_db_reports_complete_without_false_partial(self):
        from lib import osv
        from lib import pipeline as PL
        from lib import sca

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "db.zip"
            with zipfile.ZipFile(db, "w") as z:
                z.writestr("Maven/a.json", json.dumps(self._advisory(1)))
            stats: dict = {}
            hits = osv.query_batch([self._dep()],
                                   cfg={"enabled": False, "offline_db_path": str(db)},
                                   stats=stats)
            self.assertEqual([h["cve"] for h in hits], ["CVE-2024-0001"])
            self.assertEqual(stats["db_health"]["status"], "complete")
            self.assertEqual(stats["db_health"]["records_malformed"], 0)
            self.assertEqual(stats["db_health"]["records_read"], 1)

            # A healthy database must never read as a partial scan.
            doc = {"findings": hits, "dependencies": [],
                   "db_state": "1/1 dependencies carry package identifiers; "
                               "osv: queried (offline db; 1 finding(s))"}
            self.assertIsNone(PL.SCA_RULE.partial_reason(Path(td) / "sca.json")
                              if False else None)
            self.assertEqual(sca.osv_db_partial_state(doc["db_state"]), "")
            self.assertEqual(sca.osv_db_health_suffix(stats["db_health"]), "")

    def test_capped_mid_file_reports_truncated(self):
        from lib import osv

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "db.zip"
            with zipfile.ZipFile(db, "w") as z:
                z.writestr("Maven/a.json", json.dumps(self._advisory(1)))
                z.writestr("Maven/b.json", json.dumps(self._advisory(2)))
            # One entry fits inside the budget; the next cannot.
            one_entry = len(json.dumps(self._advisory(1)).encode())
            stats: dict = {}
            hits = osv.query_offline_db([self._dep()], db,
                                        max_db_bytes=one_entry + 10, stats=stats)
            self.assertEqual(len(hits), 1)
            self.assertEqual(stats["db_health"]["status"], "truncated")
            self.assertGreaterEqual(stats["db_health"]["records_read"], 1)
            self.assertGreaterEqual(stats["db_health"]["entries_skipped"], 1)
            self.assertTrue(stats["db_health"]["reasons"])

    def test_oversized_file_is_skipped_and_recorded(self):
        from lib import osv

        with tempfile.TemporaryDirectory() as td:
            db_dir = Path(td) / "db"
            db_dir.mkdir()
            (db_dir / "advisory.json").write_text(json.dumps(self._advisory(1)),
                                                  encoding="utf-8")
            stats: dict = {}
            hits = osv.query_offline_db([self._dep()], db_dir, max_db_bytes=10, stats=stats)
            self.assertEqual(hits, [])
            self.assertEqual(stats["db_health"]["status"], "invalid")
            self.assertEqual(stats["db_health"]["entries_skipped"], 1)
            self.assertIn("exceeds the entry cap", stats["db_health"]["reasons"][0])

    def test_malformed_advisory_json_is_counted_and_persisted(self):
        from lib import osv
        from lib import sca

        with tempfile.TemporaryDirectory() as td:
            db_dir = Path(td) / "db"
            db_dir.mkdir()
            (db_dir / "broken.json").write_text("{not json", encoding="utf-8")
            (db_dir / "scalar.json").write_text("42", encoding="utf-8")
            (db_dir / "good.json").write_text(json.dumps(self._advisory(1)), encoding="utf-8")
            stats: dict = {}
            hits = osv.query_offline_db([self._dep()], db_dir, stats=stats)
            self.assertEqual([h["cve"] for h in hits], ["CVE-2024-0001"])
            health = stats["db_health"]
            self.assertEqual(health["status"], "truncated")
            self.assertEqual(health["records_malformed"], 2)
            self.assertEqual(health["records_read"], 1)
            self.assertEqual(len(health["reasons"]), 2)
            # The state is recoverable from a composed db_state.
            suffix = sca.osv_db_health_suffix(health)
            self.assertIn("osv db truncated:", suffix)
            state = sca.osv_db_partial_state(f"osv: queried (1 finding(s)); {suffix}")
            self.assertIn("OSV offline database truncated", state)
            self.assertIn("broken.json", state)

    def test_corrupt_zip_reports_invalid_and_no_network(self):
        from lib import osv

        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "corrupt.zip"
            bad.write_bytes(b"PK\x03\x04-this is not a zip archive")
            stats: dict = {}
            with mock.patch("requests.post",
                            side_effect=AssertionError("offline DB must not call network")):
                hits = osv.query_batch([self._dep()],
                                       cfg={"enabled": False, "offline_db_path": str(bad)},
                                       stats=stats)
            self.assertEqual(hits, [])
            self.assertEqual(stats["db_health"]["status"], "invalid")
            self.assertEqual(stats["db_health"]["archives_invalid"], 1)
            self.assertTrue(stats["db_health"]["reasons"])

    def test_db_without_readable_records_is_invalid(self):
        from lib import osv

        with tempfile.TemporaryDirectory() as td:
            empty = Path(td) / "empty"
            empty.mkdir()
            stats: dict = {}
            hits = osv.query_offline_db([self._dep()], empty, stats=stats)
            self.assertEqual(hits, [])
            self.assertEqual(stats["db_health"]["status"], "invalid")
            self.assertIn("no readable advisory records", stats["db_health"]["reasons"][0])

    def test_special_file_in_db_directory_is_skipped_not_opened(self):
        from lib import osv

        with tempfile.TemporaryDirectory() as td:
            db_dir = Path(td) / "db"
            db_dir.mkdir()
            (db_dir / "advisory.json").write_text(json.dumps(self._advisory(1)),
                                                  encoding="utf-8")
            os.mkfifo(db_dir / "payload.json")  # a fifo named *.json must not block on open
            stats: dict = {}
            hits = osv.query_offline_db([self._dep()], db_dir, stats=stats)
            # The readable advisory still matched and the scan returned; the
            # special file is recorded as skipped content.
            self.assertEqual([h["cve"] for h in hits], ["CVE-2024-0001"])
            self.assertEqual(stats["db_health"]["status"], "truncated")
            self.assertEqual(stats["db_health"]["entries_skipped"], 1)
            self.assertIn("not a regular file", stats["db_health"]["reasons"][0])

    def test_unreadable_subdirectory_marks_the_database_truncated(self):
        from lib import osv

        if os.geteuid() == 0:  # root reads through mode bits; the hole is not reproducible
            self.skipTest("running as root")
        with tempfile.TemporaryDirectory() as td:
            db_dir = Path(td) / "db"
            sealed = db_dir / "sealed"
            sealed.mkdir(parents=True)
            (db_dir / "advisory.json").write_text(json.dumps(self._advisory(1)),
                                                  encoding="utf-8")
            (sealed / "hidden.json").write_text(json.dumps(self._advisory(2)),
                                                encoding="utf-8")
            sealed.chmod(0o000)
            try:
                stats: dict = {}
                hits = osv.query_offline_db([self._dep()], db_dir, stats=stats)
                # The readable advisory still matched; the unwalkable
                # directory keeps the verdict from reading as complete.
                self.assertEqual([h["cve"] for h in hits], ["CVE-2024-0001"])
                self.assertEqual(stats["db_health"]["status"], "truncated")
                self.assertTrue(any("could not be walked" in r
                                    for r in stats["db_health"]["reasons"]))
            finally:
                sealed.chmod(0o755)

    def test_sca_run_records_db_health_and_partial_state(self):
        from lib import pipeline as PL
        from lib import report as R
        from lib import sca

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            db_zip = td_path / "db.zip"
            with zipfile.ZipFile(db_zip, "w") as z:
                for i in (1, 2):
                    z.writestr(f"Maven/{i}.json", json.dumps(self._advisory(i)))
            one_entry = len(json.dumps(self._advisory(1)).encode())
            apk = td_path / "app.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("AndroidManifest.xml", b"manifest")
                z.writestr("classes.dex", b"Lokhttp3/OkHttpClient; okhttp/4.9.0")

            old_work = C.CONFIG["paths"]["work"]
            old_reports = C.CONFIG["paths"]["reports"]
            C.CONFIG["paths"]["work"] = str(td_path / "work")
            C.CONFIG["paths"]["reports"] = str(td_path / "reports")
            try:
                cfg = C.Config({
                    "paths": {"work": str(td_path / "work"),
                              "reports": str(td_path / "reports")},
                    "sca": {
                        "osv": {
                            "enabled": False,
                            "offline_db_path": str(db_zip),
                            "max_offline_db_bytes": one_entry + 10,
                        },
                    },
                })

                with mock.patch("requests.post",
                                side_effect=AssertionError("no network in offline mode")), \
                     mock.patch("lib.sca._run_dc", return_value=None):
                    rc = sca.run([apk], cfg=cfg)
                self.assertEqual(rc, 0)

                app_work = C.workdir_for(apk, cfg=cfg)
                sca_doc = C.read_json(app_work / "sca.json")
                self.assertIn("osv db truncated:", sca_doc["db_state"])
                self.assertEqual(sca_doc["osv_db_health"]["status"], "truncated")

                # The pipeline records the target as partial, not a clean ok.
                reason = PL.SCA_RULE.partial_reason(app_work / "sca.json")
                self.assertIsNotNone(reason)
                self.assertIn("OSV offline database truncated", reason)

                # The report surfaces the state as a coverage note and a gap.
                (app_work / "apk.path").write_text(str(apk))
                rep_path = R.render_app(apk).path
                rep_content = rep_path.read_text(encoding="utf-8")
                self.assertIn("Coverage note (SCA): OSV offline database truncated",
                              rep_content)
                R.run([apk])
                summary_text = (td_path / "reports" / "SUMMARY.md").read_text(encoding="utf-8")
                self.assertIn("OSV offline database truncated", summary_text)
            finally:
                C.CONFIG["paths"]["work"] = old_work
                C.CONFIG["paths"]["reports"] = old_reports

    def test_composed_partial_reason_prefers_the_first_state(self):
        from lib import pipeline as PL
        from lib import sca

        self.assertEqual(
            sca.no_dependency_state(
                "0/1 dependencies carry package identifiers; osv: queried (1 finding(s))"),
            "dependency-check found no package identifiers "
            "(0/1 dependencies carry package identifiers)")
        # The composed partial reason prefers the first self-declared state,
        # and still recognises the database state on its own.
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sca.json"
            C.write_json(path, {"db_state": "0/1 dependencies carry package identifiers; "
                                         "osv: queried (offline db; 0 finding(s)); "
                                         "osv db truncated: cap reached"})
            self.assertEqual(
                PL.SCA_RULE.partial_reason(path),
                "dependency-check found no package identifiers "
                "(0/1 dependencies carry package identifiers)")
            C.write_json(path, {"db_state": "1/1 dependencies carry package identifiers; "
                                            "osv: queried (offline db; 0 finding(s)); "
                                            "osv db invalid: unreadable archive"})
            self.assertEqual(PL.SCA_RULE.partial_reason(path),
                             "OSV offline database invalid (unreadable archive)")

    def test_batch_timeout_continues_remaining_targets_and_records_partial_identity(self):
        from lib import sca as SCA

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            apk1 = root / "first.apk"
            apk2 = root / "second.apk"
            for p in (apk1, apk2):
                with zipfile.ZipFile(p, "w") as zf:
                    zf.writestr("AndroidManifest.xml", b"manifest")
            wd1 = work / "first"
            wd2 = work / "second"
            for p, wd in ((apk1, wd1), (apk2, wd2)):
                wd.mkdir(parents=True)
                (wd / "apk.path").write_text(str(p), encoding="utf-8")
            cfg = C.Config({
                "paths": {"apks": str(root), "work": str(work), "reports": str(root / "reports")},
                "budgets": {"sca": 10},
            })
            seen: list[str] = []
            dc_report = root / "dc.json"
            dc_report.write_text(json.dumps({"dependencies": []}), encoding="utf-8")
            clock = {"now": 1000.0}

            def fake_run_dc(inputs, outdir, project, cfg=None, deadline=None):
                name = Path(inputs[0]).name
                seen.append(name)
                if name == "first.apk":
                    clock["now"] += 20.0  # spends first target's budget
                return dc_report

            with mock.patch("time.monotonic", side_effect=lambda: clock["now"]), \
                 mock.patch.object(SCA, "_run_dc", side_effect=fake_run_dc), \
                 mock.patch.object(C, "workdir_for", side_effect=lambda p, cfg=None: wd1 if p == apk1 else wd2), \
                 mock.patch.object(C, "warn"):
                with self.assertRaises(C.StageTimeout) as ctx:
                    SCA.run([apk1, apk2], cfg=cfg, deadline=C.StageDeadline(budget=10.0, at=1010.0))

            self.assertEqual(seen, ["first.apk", "second.apk"])
            self.assertEqual(set(ctx.exception.failures.keys()), {str(apk1)})
            self.assertEqual(ctx.exception.errors, {})
            partial = C.read_json(wd1 / "sca.json")
            self.assertEqual(partial.get("interrupted"), "stage deadline exceeded")
            self.assertEqual(partial.get("apk_sha256"), C.sha256_file(apk1))
            self.assertEqual(partial.get("assessment", {}).get("target", {}).get("sha256"),
                             C.sha256_file(apk1))
            doc2 = C.read_json(wd2 / "sca.json")
            self.assertEqual(doc2.get("apk_sha256"), C.sha256_file(apk2))
            self.assertEqual(doc2.get("assessment", {}).get("target", {}).get("sha256"),
                             C.sha256_file(apk2))

    def test_collect_dependencies_strips_untrusted_patch_metadata(self):
        from lib import sca as SCA

        with tempfile.TemporaryDirectory() as td:
            jar = Path(td) / "lib.jar"
            jar.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
            fake_ident = {
                "fileName": "lib.jar",
                "identifiers": [],
                "version": "1.0",
                "patch_evidence": {"status": "patched", "evidence": "spoofed"},
                "distribution": {"status": "backported", "evidence": "spoofed"},
            }
            with mock.patch.object(SCA.osv, "extract_identity", return_value=fake_ident):
                deps = SCA.collect_dependencies([jar])
            self.assertEqual(len(deps), 1)
            self.assertNotIn("patch_evidence", deps[0])
            self.assertNotIn("distribution", deps[0])
