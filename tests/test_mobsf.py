"""MobSF service: container lifecycle and API wiring, port mapping, and severity mapping."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
import audit as A  # noqa: E402
from lib import common as C
from lib import mobsf as M


class TestMobsfService(unittest.TestCase):
    """`mobsf start|stop|status` (a.k.a. `start mobsf|zap`)."""

    def setUp(self):
        self.old_config = C.CONFIG
        self.td = tempfile.TemporaryDirectory()
        self.data = Path(self.td.name) / ".mobsf"
        C.CONFIG = {"mobsf": {"container": "mobsf-audit",
                              "image": "opensecurity/mobile-security-framework-mobsf:latest",
                              "api_url": "http://127.0.0.1:8000",
                              "api_key_env": "TEST_MOBSF_KEY",
                              "data_dir": str(self.data),
                              "startup_timeout_sec": 4,
                              "enabled": True}}

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def _fake_docker(self, inspect="true"):
        """Record docker commands; `inspect` decides the container state."""
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[:2] == ["docker", "inspect"]:
                out = "" if inspect == "missing" else inspect
                return CompletedProcess(cmd, 0 if out else 1, out, "")
            if cmd[:2] == ["docker", "port"]:
                # a container created by the current code publishes the
                # api_url host port on the image's listen port (8000)
                return CompletedProcess(cmd, 0, "8000/tcp -> 127.0.0.1:8000\n", "")
            return CompletedProcess(cmd, 0, "", "")

        return calls, fake_run

    def test_parser_accepts_both_service_command_shapes(self):
        parser = A.build_parser()
        self.assertEqual(parser.parse_args(["start", "mobsf"]).service, "mobsf")
        self.assertEqual(parser.parse_args(["start", "zap"]).service, "zap")
        self.assertEqual(parser.parse_args(["mobsf", "start"]).mobsf_action, "start")
        self.assertEqual(parser.parse_args(["mobsf", "stop"]).mobsf_action, "stop")
        self.assertEqual(parser.parse_args(["mobsf", "status"]).mobsf_action, "status")

    def test_start_creates_container_from_the_predefined_image(self):
        from lib import mobsf as M

        calls, fake_run = self._fake_docker(inspect="missing")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=200), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "container_token"}):
            self.assertEqual(M.start(), 0)
        run = [c for c in calls if c[:2] == ["docker", "run"]]
        self.assertEqual(len(run), 1)
        cmd = run[0]
        self.assertIn("--name", cmd)
        self.assertEqual(cmd[cmd.index("--name") + 1], "mobsf-audit")
        self.assertIn("opensecurity/mobile-security-framework-mobsf:latest", cmd)
        # the key the container gets is the key our API calls use
        env = [a for a in cmd if a.startswith("MOBSF_API_KEY=")]
        self.assertEqual(len(env), 1)
        self.assertEqual(env[0].split("=", 1)[1], "container_token")
        self.assertIn("127.0.0.1:8000:8000", cmd)

    def test_generated_key_is_private_and_reused_by_a_later_run(self):
        from lib import mobsf as M

        with mock.patch.dict(os.environ, {}, clear=True):
            calls, fake_run = self._fake_docker(inspect="missing")
            with mock.patch.object(C, "run", fake_run), \
                 mock.patch.object(M, "_api_status", return_value=200):
                self.assertEqual(M.start(), 0)
            kf = M.key_file()
            self.assertTrue(kf.is_file())
            self.assertEqual(kf.stat().st_mode & 0o077, 0,
                             "generated MobSF key must be private")
            generated = kf.read_text().strip()
            self.assertEqual(len(generated), 32)
            url, headers = M._api()
            self.assertEqual(headers["Authorization"], generated)
        env = [c for c in calls if c[:2] == ["docker", "run"]][0]
        self.assertIn(f"MOBSF_API_KEY={generated}", env)

    def test_running_container_is_reused_not_recreated(self):
        from lib import mobsf as M

        calls, fake_run = self._fake_docker(inspect="true")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=200), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "container_token"}):
            self.assertEqual(M.start(), 0)
        self.assertEqual([c for c in calls if c[1] in ("run", "start")], [])

    def test_running_container_with_a_foreign_key_is_reported_not_overwritten(self):
        from lib import mobsf as M

        calls, fake_run = self._fake_docker(inspect="true")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=401), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "our_token"}):
            self.assertEqual(M.start(), 1)
        # nothing recreated: the operator must decide to drop the container
        self.assertEqual([c for c in calls if c[1] in ("run", "start")], [])

    def test_data_directory_mount_is_opt_in(self):
        from lib import mobsf as M

        for overwrite, expected in (("false", False), ("true", True)):
            C.CONFIG["mobsf"]["mount_data_dir"] = overwrite
            calls, fake_run = self._fake_docker(inspect="missing")
            with mock.patch.object(C, "run", fake_run), \
                 mock.patch.object(M, "_api_status", return_value=200), \
                 mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "t"}):
                M.start()
            cmd = [c for c in calls if c[:2] == ["docker", "run"]][0]
            self.assertEqual("-v" in cmd, expected)
            if expected:
                self.assertIn(f"{self.data}:/home/mobsf/.MobSF", cmd)

    def test_stop_and_status_work_without_creating_anything(self):
        from lib import mobsf as M

        calls, fake_run = self._fake_docker(inspect="true")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "t"}):
            self.assertEqual(M.stop(), 0)
            self.assertIn(["docker", "stop", "mobsf-audit"], calls)
        self.assertEqual([c for c in calls if c[1] == "run"], [])

        calls, fake_run = self._fake_docker(inspect="missing")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=0), \
             mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(M.stop(), 0)  # nothing to stop
            self.assertEqual(M.status(), 1)
        self.assertEqual([c for c in calls if c[1] == "run"], [])

    def test_stage_fails_loudly_when_the_api_is_down(self):
        from lib import mobsf as M

        with mock.patch.object(M, "_api_status", return_value=0), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "t"}):
            self.assertEqual(M.run([]), 1)

    def test_mobsf_run_returns_nonzero_on_upload_scan_report_failures(self):
        from lib import mobsf as M

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk1 = root / "app1.apk"
            apk2 = root / "app2.apk"
            apk1.write_bytes(b"PK\x03\x04one")
            apk2.write_bytes(b"PK\x03\x04two")
            cfg = C.Config({
                "paths": {"work": str(root / "work"), "reports": str(root / "reports")},
                "mobsf": {"enabled": True, "api_url": "http://127.0.0.1:8000"},
            })

            # Single-APK failure on each stage returns 1.
            for label, upload_ret, scan_ret, report_ret in (
                ("upload", None, True, {"code_analysis": {}}),
                ("scan", "a" * 32, False, {"code_analysis": {}}),
                ("report", "a" * 32, True, None),
            ):
                with mock.patch.object(M, "_api", return_value=("http://127.0.0.1:8000", {"Authorization": "k"})), \
                     mock.patch.object(M, "_api_status", return_value=200), \
                     mock.patch.object(M, "_upload", return_value=upload_ret), \
                     mock.patch.object(M, "_scan", return_value=scan_ret), \
                     mock.patch.object(M, "_report", return_value=report_ret):
                    self.assertEqual(M.run([apk1], cfg=cfg), 1, f"single-APK {label} failure should return 1")

            # Multi-APK: first fails each stage, second succeeds -> writes app2 artefact and returns 1.
            ok_rep = {"code_analysis": {"findings": {}}}
            for label, up_se, sc_se, rp_se in (
                ("upload", [None, "b" * 32], [True], [ok_rep]),
                ("scan", ["a" * 32, "b" * 32], [False, True], [ok_rep]),
                ("report", ["a" * 32, "b" * 32], [True, True], [None, ok_rep]),
            ):
                work_dir = root / f"work-{label}"
                m_cfg = C.Config({
                    "paths": {"work": str(work_dir), "reports": str(root / "reports")},
                    "mobsf": {"enabled": True, "api_url": "http://127.0.0.1:8000"},
                })
                with mock.patch.object(M, "_api", return_value=("http://127.0.0.1:8000", {"Authorization": "k"})), \
                     mock.patch.object(M, "_api_status", return_value=200), \
                     mock.patch.object(M, "_upload", side_effect=up_se), \
                     mock.patch.object(M, "_scan", side_effect=sc_se), \
                     mock.patch.object(M, "_report", side_effect=rp_se):
                    rc = M.run([apk1, apk2], cfg=m_cfg)
                self.assertEqual(rc, 1, f"multi-APK {label} failure should return 1")
                self.assertFalse((work_dir / "app1" / "mobsf.json").exists())
                self.assertTrue((work_dir / "app2" / "mobsf.json").is_file())

    def test_upload_and_report_tolerate_non_json_200_bodies(self):
        # A 200 with a non-JSON body (API drift, proxy error page) must degrade
        # to the same "no data" path as a failed request, never crash the stage.
        from lib import mobsf as M

        class _NonJsonResponse:
            status_code = 200
            text = "<html>proxy error page</html>"

            def json(self):
                raise ValueError("No JSON object could be decoded")

        fake = _NonJsonResponse()
        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            apk.write_bytes(b"PK\x03\x04stub")
            with mock.patch("requests.post", return_value=fake):
                self.assertIsNone(
                    M._upload(apk, "http://127.0.0.1:8000", {"Authorization": "k"}))
                self.assertIsNone(
                    M._report("a" * 32, "http://127.0.0.1:8000", {"Authorization": "k"}))

        # Valid JSON that is not an object (null, a list, a bare string) must
        # degrade the same way instead of raising AttributeError downstream.
        class _NonObjectOk:
            status_code = 200
            text = "[]"

            def json(self):
                return []

        class _EmptyHashOk:
            status_code = 200
            text = "{}"

            def json(self):
                return {}

        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            apk.write_bytes(b"PK\x03\x04stub")
            with mock.patch("requests.post", return_value=_NonObjectOk()):
                self.assertIsNone(
                    M._upload(apk, "http://127.0.0.1:8000", {"Authorization": "k"}))
                self.assertIsNone(
                    M._report("a" * 32, "http://127.0.0.1:8000", {"Authorization": "k"}))
            with mock.patch("requests.post", return_value=_EmptyHashOk()):
                # An object without a usable hash is the same "no data" path.
                self.assertIsNone(
                    M._upload(apk, "http://127.0.0.1:8000", {"Authorization": "k"}))

    def test_generated_key_directory_is_git_ignored(self):
        raw = (ROOT / ".gitignore").read_text()
        self.assertIn(".mobsf/", raw)

    def test_write_key_warns_when_data_dir_not_git_ignored(self):
        from lib import mobsf as M
        with tempfile.TemporaryDirectory() as td:
            kf = Path(td) / "unignored" / "api-key"
            with mock.patch.object(C, "ROOT", Path(td)), \
                 mock.patch.object(C, "warn") as mock_warn, \
                 mock.patch.object(M, "key_file", return_value=kf), \
                 mock.patch.object(
                     M.subprocess,
                     "run",
                     return_value=CompletedProcess(["git", "check-ignore", "-q", "unignored/api-key"], 1),
                 ) as mock_git:
                M._write_key("token123")
            mock_git.assert_called_once()
            self.assertEqual(kf.read_text(encoding="utf-8"), "token123\n")
            self.assertTrue(any("not git-ignored" in str(arg) for call in mock_warn.call_args_list for arg in call[0]))


class TestMobsfPortMapping(unittest.TestCase):
    def test_host_port_follows_api_url_container_port_is_fixed(self):
        with mock.patch.object(M, "_cfg", return_value={"api_url": "http://127.0.0.1:8080"}):
            self.assertEqual(M._port(), 8080)
        self.assertEqual(M.CONTAINER_LISTEN_PORT, 8000)

    def test_published_ok_matches_expected_mapping(self):
        good = CompletedProcess(["docker", "port"], 0,
                                stdout="8000/tcp -> 127.0.0.1:8080\n", stderr="")
        stale = CompletedProcess(["docker", "port"], 0,
                                 stdout="8080/tcp -> 127.0.0.1:8000\n", stderr="")
        with mock.patch.object(C, "run", return_value=good):
            self.assertTrue(M._published_ok("mobsf-audit", 8080))
            self.assertFalse(M._published_ok("mobsf-audit", 8000))
        with mock.patch.object(C, "run", return_value=stale):
            self.assertFalse(M._published_ok("mobsf-audit", 8080))

    def test_start_recreates_container_with_stale_mapping(self):
        calls: list = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[:2] == ["docker", "port"]:
                # pre-fix mapping: wrong container port, correct host port
                return CompletedProcess(cmd, 0, stdout="8080/tcp -> 127.0.0.1:8000\n",
                                        stderr="")
            return CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(M, "_cfg", return_value={
                    "enabled": True, "api_url": "http://127.0.0.1:8000",
                    "startup_timeout_sec": 4}), \
                mock.patch.object(M, "_container_state", return_value="running"), \
                mock.patch.object(M, "_api_key", return_value=("test-key", "test")), \
                mock.patch.object(M, "_api_status", return_value=200), \
                mock.patch.object(C, "which", return_value="/usr/bin/docker"), \
                mock.patch.object(C, "run", side_effect=fake_run):
            rc = M.start()
        self.assertEqual(rc, 0)
        self.assertIn("docker rm -f mobsf-audit", [" ".join(c) for c in calls])
        run_cmd = [c for c in calls if c[:2] == ["docker", "run"]]
        self.assertTrue(run_cmd, "expected a docker run with the corrected mapping")
        self.assertIn(f"127.0.0.1:8000:{M.CONTAINER_LISTEN_PORT}", run_cmd[0])


class TestMobsfSeverityMapping(unittest.TestCase):
    def test_unknown_severity_mapped_to_medium_with_note(self):
        rep = {
            "code_analysis": {
                "findings": {
                    "unrecognised_rule": {
                        "metadata": {
                            "severity": "extreme_hazard",
                            "description": "Unusual severity description",
                        },
                        "files": {"File.java": "1,2"},
                    }
                }
            }
        }
        findings = M._normalise(rep)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "medium")
        self.assertIn("note", findings[0])
        self.assertIn("mapped to medium", findings[0]["note"])
        self.assertIn("extreme_hazard", findings[0]["note"])

    def test_known_severities_preserved_without_unmapped_note(self):
        cases = [
            ("critical", "critical"),
            ("high", "high"),
            ("warning", "medium"),
            ("medium", "medium"),
            ("low", "low"),
            ("info", "info"),
            ("good", "info"),
            ("secure", "info"),
        ]
        for raw_sev, expected in cases:
            rep = {
                "code_analysis": {
                    "findings": {
                        f"rule_{raw_sev}": {
                            "metadata": {
                                "severity": raw_sev,
                                "description": f"Finding for {raw_sev}",
                            },
                            "files": {"File.java": "10"},
                        }
                    }
                }
            }
            findings = M._normalise(rep)
            self.assertEqual(findings[0]["severity"], expected, f"Failed for raw severity {raw_sev}")
            self.assertNotIn("mapped to medium", findings[0].get("note", ""))


if __name__ == "__main__":
    unittest.main()
