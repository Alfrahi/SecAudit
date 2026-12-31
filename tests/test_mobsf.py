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
                              "image_digest": "",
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
        seen: dict = {}

        def recording_run(cmd, **kwargs):
            if cmd[:2] == ["docker", "run"]:
                env_path = cmd[cmd.index("--env-file") + 1]
                seen["mode"] = os.stat(env_path).st_mode & 0o777
                seen["content"] = Path(env_path).read_text()
            return fake_run(cmd, **kwargs)

        with mock.patch.object(C, "run", recording_run), \
             mock.patch.object(M, "_api_status", return_value=200), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "container_token"}):
            self.assertEqual(M.start(), 0)
        run = [c for c in calls if c[:2] == ["docker", "run"]]
        self.assertEqual(len(run), 1)
        cmd = run[0]
        self.assertIn("--name", cmd)
        self.assertEqual(cmd[cmd.index("--name") + 1], "mobsf-audit")
        self.assertIn("opensecurity/mobile-security-framework-mobsf:latest", cmd)
        self.assertIn("127.0.0.1:8000:8000", cmd)
        # the key the container gets is the key our API calls use — it rides
        # a 0600 --env-file, never the docker run argv (the process table and
        # `docker inspect` would expose an `-e KEY=VALUE`)
        self.assertNotIn("-e", cmd)
        self.assertFalse(any(a.startswith("MOBSF_API_KEY=") for a in cmd),
                         "the container key must not appear on argv")
        self.assertIn("--env-file", cmd)
        self.assertEqual(seen["mode"], 0o600)
        self.assertEqual(seen["content"], "MOBSF_API_KEY=container_token\n")
        # the throwaway file is deleted once docker run returns
        self.assertFalse(Path(cmd[cmd.index("--env-file") + 1]).exists())

    def test_generated_key_is_private_and_reused_by_a_later_run(self):
        from lib import mobsf as M

        with mock.patch.dict(os.environ, {}, clear=True):
            calls, fake_run = self._fake_docker(inspect="missing")
            env_seen: dict = {}

            def recording_run(cmd, **kwargs):
                if cmd[:2] == ["docker", "run"]:
                    p = Path(cmd[cmd.index("--env-file") + 1])
                    env_seen["content"] = p.read_text()
                return fake_run(cmd, **kwargs)

            with mock.patch.object(C, "run", recording_run), \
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
            # the generated key reached the container through the env file
            self.assertEqual(env_seen["content"], f"MOBSF_API_KEY={generated}\n")

    def test_container_env_file_is_private_and_transient(self):
        """The env file is 0600 while docker runs and deleted afterwards —
        including when the docker run itself fails."""
        from lib import mobsf as M

        for rc in (0, 1):
            with self.subTest(returncode=rc):
                calls, fake_run = self._fake_docker(inspect="missing")
                seen: dict = {}

                def recording_run(cmd, **kwargs):
                    if cmd[:2] == ["docker", "run"]:
                        env_path = cmd[cmd.index("--env-file") + 1]
                        seen["path"] = env_path
                        seen["mode"] = os.stat(env_path).st_mode & 0o777
                        if rc:
                            return CompletedProcess(cmd, 1, "", "simulated docker failure")
                    return fake_run(cmd, **kwargs)

                with mock.patch.object(C, "run", recording_run), \
                     mock.patch.object(M, "_api_status", return_value=200), \
                     mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "container_token"}):
                    self.assertEqual(M.start(), 1 if rc else 0)
                self.assertEqual(seen["mode"], 0o600)
                self.assertFalse(Path(seen["path"]).exists())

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

    def test_mobsf_run_raises_stage_failure_on_upload_scan_report_failures(self):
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

            # Single-APK failure on each stage declares the failure with the
            # target named (the explicit StageFailure signal, rc 1).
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
                    with self.assertRaises(C.StageFailure) as ctx:
                        M.run([apk1], cfg=cfg)
                self.assertEqual(ctx.exception.rc, 1, f"single-APK {label} failure should carry rc 1")
                self.assertEqual(set(ctx.exception.failures), {str(apk1)})
                self.assertIn(label, ctx.exception.failures[str(apk1)])

            # Multi-APK: first fails each stage, second succeeds -> writes app2
            # artefact and declares the failure naming only the failed target.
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
                    with self.assertRaises(C.StageFailure) as ctx:
                        M.run([apk1, apk2], cfg=m_cfg)
                self.assertEqual(ctx.exception.rc, 1, f"multi-APK {label} failure should carry rc 1")
                self.assertEqual(set(ctx.exception.failures), {str(apk1)})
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
                     C,
                     "run_bounded",
                     return_value=C.BoundedResult(1, "", "", False, 0.01),
                 ) as mock_git:
                M._write_key("token123")
            mock_git.assert_called_once()
            self.assertEqual(kf.read_text(encoding="utf-8"), "token123\n")
            self.assertTrue(any("not git-ignored" in str(arg) for call in mock_warn.call_args_list for arg in call[0]))

    def test_write_key_warns_when_key_file_unwritable(self):
        from lib import mobsf as M
        with tempfile.TemporaryDirectory() as td:
            kf = Path(td) / ".mobsf" / "api-key"
            with mock.patch.object(C, "ROOT", Path(td)), \
                 mock.patch.object(C, "warn") as mock_warn, \
                 mock.patch.object(M, "key_file", return_value=kf), \
                 mock.patch.object(
                     C, "run_bounded",
                     return_value=C.BoundedResult(0, "", "", False, 0.01),
                 ), \
                 mock.patch("os.open", side_effect=PermissionError("read-only")):
                self.assertFalse(M._write_key("token123"))
            self.assertTrue(
                any("could not persist mobsf API key" in str(c[0][0]) and "PermissionError" in str(c[0][0])
                    for c in mock_warn.call_args_list),
                mock_warn.call_args_list,
            )

    def test_write_key_closes_fd_and_warns_on_fdopen_error(self):
        from lib import mobsf as M
        with tempfile.TemporaryDirectory() as td:
            kf = Path(td) / ".mobsf" / "api-key"
            with mock.patch.object(C, "ROOT", Path(td)), \
                 mock.patch.object(C, "warn") as mock_warn, \
                 mock.patch.object(M, "key_file", return_value=kf), \
                 mock.patch.object(
                     C, "run_bounded",
                     return_value=C.BoundedResult(0, "", "", False, 0.01),
                 ), \
                 mock.patch("os.open", return_value=42), \
                 mock.patch("os.fdopen", side_effect=OSError("bad fd")), \
                 mock.patch("os.close") as mock_close:
                self.assertFalse(M._write_key("token123"))
            mock_close.assert_called_once_with(42)
            self.assertTrue(
                any("could not persist mobsf API key" in str(c[0][0]) and "OSError" in str(c[0][0])
                    for c in mock_warn.call_args_list),
                mock_warn.call_args_list,
            )

    def test_write_key_warns_when_git_check_ignore_fails(self):
        from lib import mobsf as M
        with tempfile.TemporaryDirectory() as td:
            kf = Path(td) / ".mobsf" / "api-key"
            with mock.patch.object(C, "ROOT", Path(td)), \
                 mock.patch.object(C, "warn") as mock_warn, \
                 mock.patch.object(M, "key_file", return_value=kf), \
                 mock.patch.object(C, "run_bounded", side_effect=OSError("git missing")):
                self.assertTrue(M._write_key("token123"))
            self.assertEqual(kf.read_text(encoding="utf-8"), "token123\n")
            self.assertTrue(
                any("git-ignore status" in str(c[0][0]) and "OSError" in str(c[0][0])
                    for c in mock_warn.call_args_list),
                mock_warn.call_args_list,
            )

    def test_start_aborts_when_key_persistence_fails(self):
        from lib import mobsf as M
        with mock.patch.object(M, "_docker_required"), \
             mock.patch.object(M, "digest_problem", return_value=""), \
             mock.patch.object(M, "_api_key", return_value=("", "not configured")), \
             mock.patch.object(M, "_write_key", return_value=False), \
             mock.patch.object(M, "_container_state") as mock_state, \
             mock.patch.object(C, "err") as mock_err:
            rc = M.start()
        self.assertEqual(rc, 1)
        mock_state.assert_not_called()
        mock_err.assert_called_once()

    def test_api_status_returns_zero_on_request_error(self):
        import requests
        from lib import mobsf as M
        with mock.patch.object(M, "_api", return_value=("http://127.0.0.1:8000", {"Authorization": "k"})), \
             mock.patch("requests.get", side_effect=requests.ConnectionError("refused")):
            self.assertEqual(M._api_status(), 0)


class TestMobsfImagePin(unittest.TestCase):
    """`mobsf.image_digest` pins the engine; empty keeps behaviour unchanged."""

    def setUp(self):
        self.old_config = C.CONFIG
        self.td = tempfile.TemporaryDirectory()
        C.CONFIG = {"mobsf": {"container": "mobsf-audit",
                              "image": "opensecurity/mobile-security-framework-mobsf:latest",
                              "image_digest": "",
                              "api_url": "http://127.0.0.1:8000",
                              "api_key_env": "TEST_MOBSF_KEY",
                              "data_dir": str(Path(self.td.name) / ".mobsf"),
                              "startup_timeout_sec": 4,
                              "enabled": True}}

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def _fake_docker(self, inspect="missing"):
        """Record docker commands; `inspect` decides the container state."""
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[:2] == ["docker", "inspect"]:
                out = "" if inspect == "missing" else inspect
                return CompletedProcess(cmd, 0 if out else 1, out, "")
            if cmd[:2] == ["docker", "port"]:
                return CompletedProcess(cmd, 0, "8000/tcp -> 127.0.0.1:8000\n", "")
            return CompletedProcess(cmd, 0, "", "")

        return calls, fake_run

    def test_without_a_digest_the_reference_is_the_configured_image(self):
        from lib import mobsf as M

        # The zero-change pin: empty image_digest passes the tag through.
        self.assertEqual(M.image_ref(),
                         "opensecurity/mobile-security-framework-mobsf:latest")
        self.assertFalse(M.is_pinned())

    def test_a_bare_hex_digest_gets_the_algorithm_prefix(self):
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image_digest"] = "ab" * 32
        self.assertEqual(
            M.image_ref(),
            "opensecurity/mobile-security-framework-mobsf@sha256:" + "ab" * 32)
        self.assertTrue(M.is_pinned())

    def test_registry_host_ports_are_never_mistaken_for_a_tag(self):
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image"] = "localhost:5000/mobsf"
        C.CONFIG["mobsf"]["image_digest"] = "sha256:" + "cd" * 32
        # The colon in `host:port` belongs to the registry, not to a tag.
        self.assertEqual(M.image_ref(),
                         "localhost:5000/mobsf@sha256:" + "cd" * 32)

    def test_a_digest_already_embedded_in_the_image_wins(self):
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image"] = "reg.example/mobsf@sha256:" + "ee" * 32
        C.CONFIG["mobsf"]["image_digest"] = "sha256:" + "cd" * 32
        self.assertEqual(M.image_ref(), "reg.example/mobsf@sha256:" + "ee" * 32)

    def test_a_whitespace_digest_is_treated_as_unset(self):
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image_digest"] = "   "
        self.assertEqual(M._digest(C.CONFIG["mobsf"]), "")
        self.assertFalse(M.is_pinned())
        self.assertEqual(M.digest_problem(), "")
        self.assertEqual(M.image_ref(),
                         "opensecurity/mobile-security-framework-mobsf:latest")

    def test_an_unsupported_algorithm_is_named_by_digest_problem(self):
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image_digest"] = "invalid:abc123"
        self.assertEqual(M._digest(C.CONFIG["mobsf"]), "")
        self.assertFalse(M.is_pinned())
        self.assertIn("unsupported algorithm (invalid)", M.digest_problem())
        # an unusable digest is never built into a broken reference
        self.assertEqual(M.image_ref(),
                         "opensecurity/mobile-security-framework-mobsf:latest")

    def test_malformed_digests_never_count_as_pinned(self):
        from lib import mobsf as M

        for bad in ("v3.9", "sha256:", "sha256:" + "AB" * 32,
                    "sha256:" + "ab" * 31, "sha512:" + "ab" * 128):
            C.CONFIG["mobsf"]["image_digest"] = bad
            self.assertEqual(M._digest(C.CONFIG["mobsf"]), "", bad)
            self.assertFalse(M.is_pinned(), bad)
            self.assertTrue(M.digest_problem(), bad)

    def test_start_refuses_a_malformed_digest(self):
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image_digest"] = "v3.9"
        calls, fake_run = self._fake_docker(inspect="missing")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(C, "err") as err, \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "t"}):
            self.assertEqual(M.start(), 1)
        self.assertTrue(any("malformed" in str(c) for c in err.call_args_list))
        self.assertEqual([c for c in calls if c[1] == "run"], [],
                         "a broken pin must not start a container")

    def test_status_names_a_malformed_digest_instead_of_floating(self):
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image_digest"] = "v3.9"
        calls, fake_run = self._fake_docker(inspect="missing")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=0), \
             mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch.object(C, "info") as info, \
             mock.patch.object(C, "warn") as warn:
            M.status()
        warns = [str(c) for c in warn.call_args_list]
        self.assertTrue(any("malformed" in w for w in warns))
        self.assertFalse(any("floating (:latest moves" in w for w in warns))
        self.assertFalse(any("digest-pinned" in str(c) for c in info.call_args_list))

    def test_default_image_and_missing_config_are_digest_pinned(self):
        from lib import mobsf as M

        self.assertNotIn(":latest", M.DEFAULT_IMAGE)
        self.assertIn("@sha256:", M.DEFAULT_IMAGE)
        self.assertEqual(M.image_ref({"mobsf": {}}), M.DEFAULT_IMAGE)
        self.assertEqual(M.image_ref({}), M.DEFAULT_IMAGE)
        self.assertTrue(M.is_pinned({"mobsf": {}}))
        self.assertTrue(M.is_pinned({}))
        self.assertFalse(M.is_pinned({"mobsf": {"image": "", "image_digest": "invalid"}}))

    def test_missing_image_with_explicit_digest_uses_repo_plus_digest(self):
        from lib import mobsf as M

        digest = "sha256:" + "ab" * 32
        self.assertEqual(
            M.image_ref({"mobsf": {"image": "", "image_digest": digest}}),
            f"{M.DEFAULT_IMAGE_REPO}@{digest}",
        )
        self.assertTrue(
            M.is_pinned({"mobsf": {"image": "reg.example/mobsf@" + digest, "image_digest": ""}})
        )

    def _fake_docker_with_label(self, state="running", label=""):
        """Record docker commands; `label` decides the stamped reference."""
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[:2] == ["docker", "inspect"]:
                if any("Config.Labels" in str(a) for a in cmd):
                    return CompletedProcess(cmd, 0, label, "")
                out = {"running": "true", "stopped": "false"}.get(state, "")
                return CompletedProcess(cmd, 0 if out else 1, out, "")
            if cmd[:2] == ["docker", "port"]:
                return CompletedProcess(cmd, 0, "8000/tcp -> 127.0.0.1:8000\n", "")
            return CompletedProcess(cmd, 0, "", "")

        return calls, fake_run

    def test_a_pinned_running_container_matching_the_label_is_reused(self):
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image_digest"] = "sha256:" + "a1" * 32
        calls, fake_run = self._fake_docker_with_label(
            state="running", label=M.image_ref())
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=200), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "t"}):
            self.assertEqual(M.start(), 0)
        self.assertEqual([c for c in calls if c[1] in ("run", "start", "rm")], [])

    def test_setting_the_pin_recreates_an_unstamped_container(self):
        # The adoption path: a container from before the pin exists, the
        # operator sets a digest - start() recreates rather than keep serving
        # the old engine behind a pinned-looking reference.
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image_digest"] = "sha256:" + "a1" * 32
        calls, fake_run = self._fake_docker_with_label(state="running", label="")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=200), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "t"}):
            self.assertEqual(M.start(), 0)
        self.assertIn(["docker", "rm", "-f", "mobsf-audit"], calls)
        run = [c for c in calls if c[:2] == ["docker", "run"]][0]
        self.assertIn("--label", run)
        self.assertIn(f"secaudit.image_ref={M.image_ref()}", run)

    def test_changing_the_pin_recreates_the_container(self):
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image_digest"] = "sha256:" + "a1" * 32
        old_ref = "opensecurity/mobile-security-framework-mobsf@sha256:" + "ff" * 32
        calls, fake_run = self._fake_docker_with_label(state="running", label=old_ref)
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=200), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "t"}):
            self.assertEqual(M.start(), 0)
        self.assertIn(["docker", "rm", "-f", "mobsf-audit"], calls)
        run = [c for c in calls if c[:2] == ["docker", "run"]][0]
        self.assertIn(f"secaudit.image_ref={M.image_ref()}", run)

    def test_a_digestless_container_is_never_recreated_for_labels(self):
        # Zero behaviour change without a digest: the label is not even read.
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image_digest"] = ""
        calls, fake_run = self._fake_docker_with_label(
            state="running", label="whatever-stamp")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=200), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "t"}):
            self.assertEqual(M.start(), 0)
        self.assertEqual([c for c in calls if c[1] in ("run", "start", "rm")], [])
        self.assertEqual(
            [c for c in calls if any("Config.Labels" in str(a) for a in c)], [])

    def test_start_runs_the_digest_pinned_reference(self):
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image_digest"] = "sha256:" + "a1" * 32
        calls, fake_run = self._fake_docker(inspect="missing")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=200), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "container_token"}):
            self.assertEqual(M.start(), 0)
        cmd = [c for c in calls if c[:2] == ["docker", "run"]][0]
        # The digest is the pin: the floating tag is dropped, not combined.
        self.assertIn("opensecurity/mobile-security-framework-mobsf@sha256:" + "a1" * 32, cmd)
        self.assertNotIn("opensecurity/mobile-security-framework-mobsf:latest", cmd)
        self.assertIn(f"secaudit.image_ref={M.image_ref()}", cmd)

    def test_status_warns_while_the_image_is_floating(self):
        from lib import mobsf as M

        calls, fake_run = self._fake_docker(inspect="missing")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=0), \
             mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch.object(C, "info"), \
             mock.patch.object(C, "warn") as warn:
            M.status()
        self.assertTrue(any("floating" in str(c) for c in warn.call_args_list),
                        "status must say the image is floating without a digest")

    def test_status_reports_a_pinned_reference_without_warning(self):
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image_digest"] = "sha256:" + "a1" * 32
        calls, fake_run = self._fake_docker(inspect="missing")
        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(M, "_api_status", return_value=0), \
             mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch.object(C, "info") as info, \
             mock.patch.object(C, "warn") as warn:
            M.status()
        self.assertFalse(any("floating" in str(c) for c in warn.call_args_list))
        self.assertTrue(any("digest-pinned" in str(c) for c in info.call_args_list))

    def test_engine_facts_collect_reference_and_image_id(self):
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image_digest"] = "sha256:" + "a1" * 32
        ref = "opensecurity/mobile-security-framework-mobsf@sha256:" + "a1" * 32

        def fake_run(cmd, **kwargs):
            if cmd[:2] == ["docker", "inspect"]:
                return CompletedProcess(cmd, 0, "sha256:" + "b2" * 32 + "|" + ref, "")
            return CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(C, "warn") as warn, \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "t"}):
            facts = M.engine_facts()
        # Container truth (the reference it was created from) and its image
        # ID; MobSF exposes no version endpoint (verified 404 on /version and
        # /api/v1/version) and the image carries no version label, so the
        # image ID is the version anchor, not a scraped API fact.
        self.assertEqual(facts, {"mobsf_image": ref, "mobsf_image_id": "sha256:" + "b2" * 32})
        self.assertEqual(warn.call_args_list, [], "agreement is not announced")

    def test_engine_facts_record_container_truth_over_the_config(self):
        # The stale-container window: config pins a new digest but the scan
        # runs against a container from the old engine - the manifest must
        # name the engine that actually ran, and the disagreement is warned.
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image_digest"] = "sha256:" + "a1" * 32
        stale = "opensecurity/mobile-security-framework-mobsf:latest"

        def fake_run(cmd, **kwargs):
            if cmd[:2] == ["docker", "inspect"]:
                return CompletedProcess(cmd, 0, "sha256:" + "b2" * 32 + "|" + stale, "")
            return CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(C, "warn") as warn, \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "t"}):
            facts = M.engine_facts()
        self.assertEqual(facts["mobsf_image"], stale)
        self.assertTrue(any("created from" in str(c) for c in warn.call_args_list))

    def test_a_bare_container_image_name_is_not_flagged_as_drift(self):
        # docker resolves a bare name to :latest; the comparison must too.
        from lib import mobsf as M

        C.CONFIG["mobsf"]["image_digest"] = ""

        def fake_run(cmd, **kwargs):
            if cmd[:2] == ["docker", "inspect"]:
                return CompletedProcess(
                    cmd, 0,
                    "sha256:" + "b2" * 32 + "|opensecurity/mobile-security-framework-mobsf", "")
            return CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(C, "run", fake_run), \
             mock.patch.object(C, "warn") as warn, \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "t"}):
            facts = M.engine_facts()
        self.assertEqual(facts["mobsf_image"],
                         "opensecurity/mobile-security-framework-mobsf")
        self.assertEqual(warn.call_args_list, [])

    def test_engine_facts_omit_what_is_unavailable(self):
        from lib import mobsf as M

        def fake_run(cmd, **kwargs):
            return CompletedProcess(cmd, 1, "", "No such object")

        with mock.patch.object(C, "run", fake_run), \
             mock.patch.dict(os.environ, {"TEST_MOBSF_KEY": "t"}):
            facts = M.engine_facts()
        # Best effort: no container to ask falls back to the configured
        # reference (a scan would fail anyway, and ok markers only are
        # what carry the facts).
        self.assertEqual(facts, {
            "mobsf_image": "opensecurity/mobile-security-framework-mobsf:latest",
        })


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

    def test_mobsf_findings_are_emitted_through_a_single_finaliser(self):
        """Every MobSF finding must be finalised in one place.

        A "got it right" row (severity ``good``/``secure``) has to become a
        positive control wherever it comes from; scattering the check across
        construction sites meant a new analysis section silently rendered as
        an informational defect again.
        """
        import ast
        import inspect

        src = inspect.getsource(M._normalise)
        tree = ast.parse(src)
        fn = tree.body[0]
        appends = [
            n for n in ast.walk(fn)
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "append"
            and isinstance(n.func.value, ast.Name)
            and n.func.value.id == "out"
        ]
        # One call site per emitting block: the _emit finaliser, the dangerous
        # permission inventory and the component inventory (the last two are
        # deliberately never "good"/"secure" rows).
        append_line_owners = sorted(n.lineno for n in appends)
        self.assertGreaterEqual(len(appends), 3, ast.dump(tree))
        # _emit owns the single classifier; assert its name appears so a
        # re-implementation that drops it fails here.
        emit_names = [
            n for n in ast.walk(fn)
            if isinstance(n, ast.FunctionDef) and n.name == "_emit"
        ]
        self.assertEqual(len(emit_names), 1)
        # Every construction site that classifies MobSF's own severity routes
        # through _emit rather than appending directly.
        direct_appends = 0
        for node in ast.walk(fn):
            if not isinstance(node, ast.Call):
                continue
            if not (isinstance(node.func, ast.Attribute) and node.func.attr == "append"):
                continue
            if not (isinstance(node.func.value, ast.Name) and node.func.value.id == "out"):
                continue
            # appends inside nested functions (_emit) belong to the finaliser
            parent = next(
                (p for p in ast.walk(fn) if isinstance(p, ast.FunctionDef) and p is not fn
                 and node.lineno in range(p.lineno, (p.end_lineno or p.lineno) + 1)),
                None,
            )
            if parent is None:
                direct_appends += 1
        # Two inventory sections append directly (documented exception).
        self.assertEqual(direct_appends, 2)
        self.assertTrue(append_line_owners)

    def test_mobsf_positive_flag_covers_all_analysis_sections(self):
        """good/secure must yield a positive control from every section that
        reads MobSF's own severity (code/binary analysis, Mach-O, ATS)."""
        base = {"description": "control in place", "files": {"A.java": "11"}}
        code = M._normalise({"code_analysis": {"findings": {
            "r": {"metadata": dict(base, severity="good")}}}})
        binary = M._normalise({"binary_analysis": {"findings": {
            "r": {"metadata": dict(base, severity="secure")}}}})
        macho = M._normalise({"app_type": "ipa", "macho_analysis": {
            "pie": {"severity": "good", "description": "PIE enabled"}}})
        ats = M._normalise({"app_type": "ipa", "ats_analysis": [
            {"severity": "secure", "issue": "ATS configured",
             "description": "App Transport Security configured"}]})
        for name, fs in (("code", code), ("binary", binary), ("macho", macho), ("ats", ats)):
            self.assertTrue(fs, name)
            for f in fs:
                self.assertTrue(f.get("positive"), f"{name}: {f['rule_id']}")
        # And a defect must never acquire the flag from a sibling row.
        mixed = M._normalise({"code_analysis": {"findings": {
            "ok": {"metadata": dict(base, severity="good")},
            "bad": {"metadata": dict(base, severity="high")},
        }}})
        by_id = {f["rule_id"]: f for f in mixed}
        self.assertTrue(by_id["MOBSF-ok"].get("positive"))
        self.assertFalse(by_id["MOBSF-bad"].get("positive"))


if __name__ == "__main__":
    unittest.main()


class TestMobsfLogRedactionAndDeadline(unittest.TestCase):
    """MobSF response bodies and docker stderr log masked; budget enforced."""

    def setUp(self):
        self.old_config = C.CONFIG
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir(parents=True)
        self.token = "sk_live_" + "D" * 20 + "1111"

    def tearDown(self):
        C.CONFIG = C.Config(self.old_config) if isinstance(self.old_config, C.Config) else self.old_config
        self.td.cleanup()

    def _apk(self, name: str) -> Path:
        apk = self.root / name
        apk.write_bytes(b"PK\x03\x04stub")
        return apk

    def test_http_error_bodies_are_masked_in_warnings(self):
        body_text = f"unauthorized: credential {self.token}"

        class _Body:
            def __init__(self):
                self.status_code = 401
                self.text = body_text

            def json(self):
                raise ValueError("no json")

        body = _Body()
        warns: list[str] = []
        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            apk.write_bytes(b"PK\x03\x04stub")
            with mock.patch("requests.post", return_value=body), \
                 mock.patch.object(C, "warn", side_effect=lambda msg, **kw: warns.append(str(msg))):
                self.assertIsNone(M._upload(apk, "http://127.0.0.1:8000", {"Authorization": "k"}))
                self.assertFalse(M._scan("a" * 32, "http://127.0.0.1:8000", {"Authorization": "k"}))
                self.assertIsNone(M._report("a" * 32, "http://127.0.0.1:8000", {"Authorization": "k"}))
        self.assertEqual(len(warns), 3)
        for w in warns:
            self.assertIn("[REDACTED]", w)
            self.assertNotIn(self.token, w)

    def test_docker_failure_stderr_is_masked_in_warnings(self):
        stderr = f"docker: Error response from daemon, token {self.token}"
        warns: list[str] = []
        fail = CompletedProcess(["docker"], 1, "", stderr)
        with mock.patch.object(C, "run", return_value=fail), \
             mock.patch.object(C, "warn", side_effect=lambda msg, **kw: warns.append(str(msg))), \
             mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MOBSF_API_KEY_UNSET_X", None)
            M.start()
            M.stop()
        docker_warns = [w for w in warns if "docker" in w and "failed" in w]
        self.assertTrue(docker_warns)
        for w in docker_warns:
            self.assertIn("[REDACTED]", w)
            self.assertNotIn(self.token, w)

    def test_spent_deadline_stops_between_phases_and_persists_partial_artefact(self):
        import time as _time

        apk = self._apk("mobsf-deadline.apk")
        wd = self.work / "com.example.mobsfdl"
        wd.mkdir(parents=True)
        (wd / "apk.path").write_text(str(apk), encoding="utf-8")
        C.update_work_index(apk, wd, cfg=C.Config({"paths": {"work": str(self.work)}}))
        cfg = C.Config({
            "paths": {"work": str(self.work), "reports": str(self.root / "reports")},
            "mobsf": {"enabled": True},
            "budgets": {"mobsf": 1},
        })

        def slow_upload(apk_p, url, headers, deadline=None):
            _time.sleep(1.5)  # spends the whole 1s budget
            return "a" * 32

        with mock.patch.object(M, "_api", return_value=("http://127.0.0.1:8000", {"Authorization": "k"})), \
             mock.patch.object(M, "_api_status", return_value=200), \
             mock.patch.object(M, "_upload", side_effect=slow_upload), \
             mock.patch.object(C, "warn"), mock.patch.object(C, "err"):
            with self.assertRaises(C.StageTimeout) as ctx:
                M.run([apk], cfg=cfg, deadline=C.StageDeadline.at_now(1.0))
        self.assertIn(str(apk), ctx.exception.failures)
        self.assertIn("MobSF scan", str(ctx.exception.failures[str(apk)]))
        partial = C.read_json(wd / "mobsf.json")
        self.assertIsInstance(partial, dict)
        self.assertEqual(partial.get("interrupted"), "stage deadline exceeded")
        self.assertIn("scan never started", str(partial.get("reason")))
        self.assertEqual(partial.get("apk_sha256"), C.sha256_file(apk))
        self.assertEqual(partial.get("assessment", {}).get("target", {}).get("sha256"),
                         C.sha256_file(apk))

    def test_batch_timeout_continues_remaining_targets_with_fresh_budget(self):
        import time as _time

        apk1 = self._apk("first.apk")
        apk2 = self._apk("second.apk")
        wd1 = self.work / "com.example.first"
        wd2 = self.work / "com.example.second"
        for apk_p, wd in ((apk1, wd1), (apk2, wd2)):
            wd.mkdir(parents=True)
            (wd / "apk.path").write_text(str(apk_p), encoding="utf-8")
            C.update_work_index(apk_p, wd, cfg=C.Config({"paths": {"work": str(self.work)}}))
        cfg = C.Config({
            "paths": {"work": str(self.work), "reports": str(self.root / "reports")},
            "mobsf": {"enabled": True},
            "budgets": {"mobsf": 1},
        })
        seen: list[str] = []

        def fake_upload(apk_p, url, headers, deadline=None):
            seen.append(apk_p.name)
            if apk_p == apk1:
                _time.sleep(1.2)
            return "a" * 32 if apk_p == apk1 else "b" * 32

        with mock.patch.object(M, "_api", return_value=("http://127.0.0.1:8000", {"Authorization": "k"})), \
             mock.patch.object(M, "_api_status", return_value=200), \
             mock.patch.object(M, "_upload", side_effect=fake_upload), \
             mock.patch.object(M, "_scan", return_value=True), \
             mock.patch.object(M, "_report", return_value={"code_analysis": {}}), \
             mock.patch.object(C, "warn"), mock.patch.object(C, "err"):
            with self.assertRaises(C.StageTimeout) as ctx:
                M.run([apk1, apk2], cfg=cfg, deadline=C.StageDeadline.at_now(1.0))

        self.assertEqual(seen, ["first.apk", "second.apk"])
        self.assertEqual(set(ctx.exception.failures.keys()), {str(apk1)})
        self.assertEqual(ctx.exception.errors, {})
        doc2 = C.read_json(wd2 / "mobsf.json")
        self.assertEqual(doc2.get("hash"), "b" * 32)
        self.assertEqual(doc2.get("apk_sha256"), C.sha256_file(apk2))
        self.assertEqual(doc2.get("assessment", {}).get("target", {}).get("sha256"),
                         C.sha256_file(apk2))

    def test_write_deadline_partial_preserves_prior_same_target_findings(self):
        apk = self._apk("keep.apk")
        wd = self.work / "com.example.keep"
        wd.mkdir(parents=True)
        sha = C.sha256_file(apk)
        existing_finding = {"rule_id": "MOBSF-TEST", "title": "Prior", "severity": "medium"}
        C.write_json(wd / "mobsf.json", {
            "schema_version": "1.0",
            "apk_sha256": sha,
            "findings": [existing_finding],
            "assessment": {"target": {"package": "com.example.keep", "sha256": sha}},
        })
        cfg = C.Config({"paths": {"work": str(self.work), "reports": str(self.root / "reports")}})
        M._write_deadline_partial(wd, why="timeout mid-rescan", apk=apk, cfg=cfg)
        doc = C.read_json(wd / "mobsf.json")
        self.assertEqual(doc["findings"], [existing_finding])
        self.assertEqual(doc["interrupted"], "stage deadline exceeded")
        self.assertEqual(doc["reason"], "timeout mid-rescan")


class TestMobsfStubServerIntegration(unittest.TestCase):
    """The MobSF client against a real loopback HTTP server.

    The mock-based suites verify the client *calls* the right things; these
    drive the real request/response conversation against an in-process stub
    of the MobSF API (127.0.0.1, ephemeral port, no Docker or external
    network): auth header transport on every request, the multipart upload
    encoding, the scan/report form payloads, and the error-mapping paths
    (401 probe, non-JSON 200 bodies, server errors) as they behave over
    actual HTTP.
    """

    KEY_ENV = "TEST_MOBSF_KEY"
    KEY = "stub-integration-key"
    TOKEN = "sk_live_" + "D" * 20 + "1111"

    def setUp(self):
        from tests import stubs

        self.old_config = C.CONFIG
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir(parents=True)
        self.addCleanup(self.td.cleanup)
        self.addCleanup(setattr, C, "CONFIG", self.old_config)

        self.stub = stubs.MobsfStub()
        self.stub.start()
        self.addCleanup(self.stub.stop)

        # The module config is the injection surface the client reads for its
        # API URL and key environment; point it at the stub.
        C.CONFIG = {"mobsf": {"api_url": self.stub.url,
                              "api_key_env": self.KEY_ENV,
                              "data_dir": str(self.root / ".mobsf"),
                              "enabled": True}}
        key_env = mock.patch.dict(os.environ, {self.KEY_ENV: self.KEY})
        key_env.start()
        self.addCleanup(key_env.stop)

    def _apk(self, name: str = "app.apk") -> Path:
        """A synthetic APK with a resolved work-directory mapping."""
        apk = self.root / name
        apk.write_bytes(b"PK\x03\x04stub")
        wd = self.work / C.slugify(apk.stem)
        wd.mkdir(parents=True, exist_ok=True)
        (wd / "apk.path").write_text(str(apk), encoding="utf-8")
        C.update_work_index(apk, wd, cfg=C.Config({"paths": {"work": str(self.work)}}))
        return apk

    def _cfg(self) -> C.Config:
        return C.Config({
            "paths": {"work": str(self.work), "reports": str(self.root / "reports")},
            "mobsf": {"enabled": True},
        })

    def _capture_warns(self) -> list[str]:
        warns: list[str] = []
        patcher = mock.patch.object(
            C, "warn", side_effect=lambda msg, **kw: warns.append(str(msg)))
        patcher.start()
        self.addCleanup(patcher.stop)
        return warns

    def test_scan_round_trip_uploads_scans_and_fetches_the_report(self):
        upload_hash = "c0" * 16
        self.stub.upload_payload = {"hash": upload_hash}
        self.stub.report_payload = {
            "code_analysis": {"findings": {
                "insecure_logging": {
                    "metadata": {"severity": "high",
                                 "description": "Session token written to logcat.",
                                 "cwe": "200"},
                    "files": {"Logger.java": "12"},
                }}}}
        apk = self._apk()

        self.assertEqual(M.run([apk], cfg=self._cfg()), 0)

        # Server side: the whole conversation, in order, authenticated.
        self.assertEqual([r.path for r in self.stub.requests],
                         ["/api/v1/scans", "/api/v1/upload",
                          "/api/v1/scan", "/api/v1/report_json"])
        for req in self.stub.requests:
            self.assertEqual(req.headers.get("authorization"), self.KEY)
        self.assertEqual(self.stub.requests[0].query,
                         {"page": "1", "page_size": "1"})

        upload = self.stub.requests[1]
        self.assertTrue(
            upload.headers.get("content-type", "").startswith("multipart/form-data"),
            upload.headers)
        self.assertIn(b"PK\x03\x04stub", upload.body)
        self.assertIn(b'name="file"', upload.body)
        self.assertIn(b"app.apk", upload.body)

        scan = self.stub.requests[2]
        self.assertEqual(scan.form(),
                         {"scan_type": "apk", "hash": upload_hash, "file_name": ""})
        self.assertEqual(self.stub.requests[3].form(), {"hash": upload_hash})

        # Client side: the artefacts the round trip must persist.
        doc = C.read_json(self.work / "app" / "mobsf.json")
        self.assertEqual(doc["hash"], upload_hash)
        self.assertEqual(doc["apk_sha256"], C.sha256_file(apk))
        rule_ids = [f["rule_id"] for f in doc["findings"]]
        self.assertIn("MOBSF-insecure_logging", rule_ids)
        raw = C.read_json(self.work / "app" / "mobsf_raw.json")
        self.assertIn("code_analysis", raw)

    def test_api_401_maps_to_the_actionable_recreate_hint(self):
        self.stub.api_status = 401
        warns = self._capture_warns()
        apk = self._apk()
        self.assertEqual(M.run([apk], cfg=self._cfg()), 1)
        self.assertEqual(M._api_status(), 401)
        self.assertTrue(any("401" in w and "recreate the" in w for w in warns), warns)
        # The probe is all that reached the stub: no upload was attempted.
        self.assertEqual([r.path for r in self.stub.requests],
                         ["/api/v1/scans", "/api/v1/scans"])

    def test_non_json_200_upload_fails_with_a_non_json_warning(self):
        self.stub.upload_payload = b"<html>proxy error page</html>"
        warns = self._capture_warns()
        apk = self._apk()
        url, headers = M._api()
        self.assertEqual(url, self.stub.url)
        self.assertIsNone(M._upload(apk, url, headers))
        self.assertTrue(any("non-JSON 200 body" in w for w in warns), warns)

    def test_non_json_200_report_fails_the_stage_naming_the_target(self):
        self.stub.report_payload = b"<html>not the report</html>"
        warns = self._capture_warns()
        apk = self._apk()
        with self.assertRaises(C.StageFailure) as ctx:
            M.run([apk], cfg=self._cfg())
        self.assertEqual(ctx.exception.rc, 1)
        self.assertEqual(set(ctx.exception.failures), {str(apk)})
        self.assertIn("MobSF report returned no data", ctx.exception.failures[str(apk)])
        self.assertTrue(any("non-JSON 200 body" in w for w in warns), warns)
        # The round trip reached the report phase over real HTTP.
        self.assertEqual([r.path for r in self.stub.requests],
                         ["/api/v1/scans", "/api/v1/upload",
                          "/api/v1/scan", "/api/v1/report_json"])

    def test_upload_error_surfaces_the_servers_message_redacted(self):
        self.stub.upload_status = 403
        self.stub.upload_payload = f"forbidden: credential {self.TOKEN}"
        warns = self._capture_warns()
        apk = self._apk()
        url, headers = M._api()
        self.assertIsNone(M._upload(apk, url, headers))
        self.assertEqual(len(warns), 1)
        self.assertIn("403", warns[0])
        self.assertIn("[REDACTED]", warns[0])
        self.assertNotIn(self.TOKEN, warns[0])

    def test_scan_non_200_returns_false_and_names_the_status(self):
        self.stub.scan_status = 500
        warns = self._capture_warns()
        url, headers = M._api()
        self.assertFalse(M._scan("a" * 32, url, headers))
        self.assertTrue(any("MobSF scan failed: 500" in w for w in warns), warns)

    def test_write_key_refuses_symlink_target(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "outside-target"
            outside.write_text("do-not-overwrite\n", encoding="utf-8")
            key_path = root / ".mobsf" / "api-key"
            key_path.parent.mkdir()
            key_path.symlink_to(outside)
            with mock.patch.object(M, "key_file", return_value=key_path), \
                 mock.patch.object(C, "ROOT", root):
                self.assertFalse(M._write_key("new-key"))
            self.assertEqual(outside.read_text(encoding="utf-8"), "do-not-overwrite\n")
