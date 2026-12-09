"""ZAP proxy: start/stop/scope/API behaviour, command-line surface, pagination, and the clean/zap target selection."""

import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
import audit as A  # noqa: E402
from lib import common as C
from lib import report as R
from lib import zap as Z


class TestZapProxy(unittest.TestCase):
    def test_set_and_clear_proxy(self):
        # Mock device.adb
        from lib import device as D

        adb_calls = []

        def mock_adb(*args, **kwargs):
            adb_calls.append(args)
            from subprocess import CompletedProcess
            return CompletedProcess(args, 0, "", "")

        orig_adb = D.adb
        try:
            D.adb = mock_adb
            # Test setting proxy
            success = Z.set_proxy_on_device("emulator-5554", host="10.0.2.2", port=8090)
            self.assertTrue(success)
            self.assertEqual(len(adb_calls), 1)
            self.assertIn("settings", adb_calls[0])
            self.assertIn("put", adb_calls[0])
            self.assertIn("10.0.2.2:8090", adb_calls[0])

            # Test clearing proxy
            adb_calls.clear()
            cleared = Z.clear_proxy_on_device("emulator-5554")
            self.assertTrue(cleared)
            self.assertEqual(len(adb_calls), 1)
            self.assertIn("settings", adb_calls[0])
            self.assertIn("delete", adb_calls[0])
        finally:
            D.adb = orig_adb

    def test_port_resolution_defaults_and_overrides(self):
        loaded = C.load_config()
        self.assertEqual(Z.api_port(loaded), 8090)
        self.assertEqual(Z.proxy_port(loaded), 8090)
        self.assertEqual(Z.api_port({}), 8090)
        self.assertEqual(Z.proxy_port({}), 8090)

        # Overriding only zap.port keeps proxy_port aligned on the same port.
        self.assertEqual(Z.api_port({"zap": {"port": 9090}}), 9090)
        self.assertEqual(Z.proxy_port({"zap": {"port": 9090}}), 9090)

        with tempfile.TemporaryDirectory() as td:
            custom_path = Path(td) / "custom.json"
            custom_path.write_text('{"zap": {"port": 9090}}', encoding="utf-8")
            custom_loaded = C.load_config(custom_path)
            self.assertEqual(Z.api_port(custom_loaded), 9090)
            self.assertEqual(Z.proxy_port(custom_loaded), 9090)

            split_path = Path(td) / "split.json"
            split_path.write_text('{"zap": {"port": 9090, "proxy_port": 9091}}', encoding="utf-8")
            split_loaded = C.load_config(split_path)
            self.assertEqual(Z.api_port(split_loaded), 9090)
            self.assertEqual(Z.proxy_port(split_loaded), 9091)

        # Default port of set_proxy_on_device matches default Z.proxy_port(loaded).
        from lib import device as D
        from subprocess import CompletedProcess

        adb_calls = []
        with mock.patch.object(D, "adb", side_effect=lambda *a, **k: (adb_calls.append(a), CompletedProcess(a, 0, "", ""))[1]):
            self.assertTrue(Z.set_proxy_on_device("emulator-5554"))
        self.assertIn(f"10.0.2.2:{Z.proxy_port(loaded)}", adb_calls[0])

    def test_get_and_restore_proxy_on_device(self):
        from lib import device as D
        from subprocess import CompletedProcess

        with mock.patch.object(D, "adb", return_value=CompletedProcess([], 0, "null\n", "")):
            self.assertEqual(Z.get_proxy_on_device("emulator-5554"), "")
        with mock.patch.object(D, "adb", return_value=CompletedProcess([], 0, ":0\n", "")):
            self.assertEqual(Z.get_proxy_on_device("emulator-5554"), "")
        for malformed in ("10.0.2.2:8080;id\n", "10.0.2.2:99999\n", "10.0.2.2:0\n"):
            with mock.patch.object(D, "adb", return_value=CompletedProcess([], 0, malformed, "")):
                self.assertIsNone(Z.get_proxy_on_device("emulator-5554"), malformed)
        with mock.patch.object(D, "adb", return_value=CompletedProcess([], 1, "", "offline")):
            self.assertIsNone(Z.get_proxy_on_device("emulator-5554"))
        with mock.patch.object(D, "adb", return_value=CompletedProcess([], 0, "10.0.2.2:8888\n", "")):
            self.assertEqual(Z.get_proxy_on_device("emulator-5554"), "10.0.2.2:8888")
        with mock.patch.object(D, "adb", return_value=CompletedProcess([], 0, "[::1]:8090\n", "")):
            self.assertEqual(Z.get_proxy_on_device("emulator-5554"), "[::1]:8090")

        adb_calls = []
        with mock.patch.object(D, "adb", side_effect=lambda *a, **k: (adb_calls.append(a), CompletedProcess(a, 0, "", ""))[1]):
            self.assertTrue(Z.restore_proxy_on_device("emulator-5554", "10.0.2.2:8888"))
            self.assertTrue(Z.restore_proxy_on_device("emulator-5554", ""))
            self.assertTrue(Z.restore_proxy_on_device("emulator-5554", "host:99999"))
        self.assertIn("put", adb_calls[0])
        self.assertIn("10.0.2.2:8888", adb_calls[0])
        self.assertIn("delete", adb_calls[1])
        self.assertIn("delete", adb_calls[2])

    def test_zap_ipv6_url_address_compat_and_float_port(self):
        self.assertFalse(Z._addresses_compatible("127.0.0.1", "::1"))
        self.assertFalse(Z._addresses_compatible("127.0.0.1", "::"))
        self.assertFalse(Z._addresses_compatible("::1", "127.0.0.1"))
        for addr in ("127.0.0.1", "localhost", "0.0.0.0", "::"):
            self.assertTrue(Z._addresses_compatible(addr, "127.0.0.1"), addr)
        for addr in ("::1", "[::1]", "::"):
            self.assertTrue(Z._addresses_compatible(addr, "::1"), addr)

        v6_cfg = {"zap": {"host": "[::1]", "port": 8090}}
        self.assertEqual(Z.zap_host(v6_cfg), "::1")
        self.assertEqual(Z._probe_host("[::1]"), "::1")
        self.assertEqual(Z._url("/core/view/version/", cfg=v6_cfg), "http://[::1]:8090/JSON/core/view/version/")

        for bad_port in (9090.5, True):
            with mock.patch.object(C, "warn") as mock_warn:
                self.assertEqual(Z.api_port({"zap": {"port": bad_port}}), 8090)
                self.assertEqual(Z.proxy_port({"zap": {"port": 9090, "proxy_port": bad_port}}), 9090)
                self.assertEqual(mock_warn.call_count, 2)

    def test_ensure_proxy_listener_rejects_result_fail_and_retries_tcp(self):
        cfg = {"zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8085, "api_key_env": "TEST_ZAP_KEY"}}

        def fake_get_fail(url, params=None, timeout=None):
            resp = mock.MagicMock()
            resp.status_code = 200
            if url.endswith("/network/view/getLocalServers/"):
                resp.json.return_value = {"getLocalServers": []}
            elif url.endswith("/network/action/addLocalServer/"):
                resp.json.return_value = {"Result": "FAIL", "message": "port busy"}
            return resp

        with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "tok"}), \
             mock.patch("requests.get", side_effect=fake_get_fail), \
             mock.patch.object(C, "warn") as mock_warn:
            self.assertFalse(Z.ensure_proxy_listener(cfg))
            self.assertTrue(any("port busy" in str(a) for call in mock_warn.call_args_list for a in call[0]))

        def fake_get_present(url, params=None, timeout=None):
            resp = mock.MagicMock()
            resp.status_code = 200
            resp.json.return_value = {
                "getLocalServers": [{"address": "127.0.0.1", "port": 8085, "proxy": True, "api": False, "enabled": True}]
            }
            return resp

        with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "tok"}), \
             mock.patch("requests.get", side_effect=fake_get_present), \
             mock.patch.object(Z, "is_proxy_reachable", side_effect=[False, True]) as mock_reach, \
             mock.patch("time.sleep"):
            self.assertTrue(Z.ensure_proxy_listener(cfg, verify_tcp=True))
            self.assertEqual(mock_reach.call_count, 2)

    def test_is_proxy_reachable_probes_tcp(self):
        import socket

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        bound_port = srv.getsockname()[1]
        try:
            self.assertTrue(Z.is_proxy_reachable("127.0.0.1", bound_port, timeout=1.0))
        finally:
            srv.close()
        self.assertFalse(Z.is_proxy_reachable("127.0.0.1", bound_port, timeout=0.5))

    def test_export_degrades_gracefully_on_non_json_200_bodies(self):
        # A 200 with a non-JSON body (API drift, proxy error page) must not
        # crash the export: a non-JSON sites body aborts with False, per-page
        # alert bodies skip, and the scanners block degrades to {}.
        class _Resp:
            _NULL = object()

            def __init__(self, payload=None, status=200, raw="<html>gateway error</html>"):
                self.status_code = status
                self.text = raw
                self._payload = payload

            def json(self):
                if self._payload is _Resp._NULL:
                    return None  # a valid JSON `null` body
                if self._payload is None:
                    raise ValueError("No JSON object could be decoded")
                return self._payload

        cfg = C.Config({"zap": {"port": 8090, "proxy_port": 8090, "host": "127.0.0.1",
                                 "mode": "safe", "api_key_env": "TEST_ZAP_KEY"}})
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td) / "zap"
            with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "testkey123"}), \
                 mock.patch("requests.get", side_effect=[_Resp(), _Resp()]):
                self.assertFalse(Z.export(outdir, cfg=cfg))
            self.assertFalse(outdir.is_dir() and (outdir / "zap_passive.json").exists(),
                             "aborted export must not write a partial artefact")
            # Valid JSON that is not an object, or a null/non-list field, must
            # also abort/skip cleanly instead of raising AttributeError/TypeError.
            with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "testkey123"}), \
                 mock.patch("requests.get", side_effect=[_Resp(), _Resp([])]):
                self.assertFalse(Z.export(outdir, cfg=cfg))
            with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "testkey123"}), \
                 mock.patch("requests.get", side_effect=[_Resp(), _Resp({"sites": None})]):
                self.assertTrue(Z.export(outdir, cfg=cfg))
            doc_null = json.loads((outdir / "zap_passive.json").read_text(encoding="utf-8"))
            self.assertEqual(doc_null["sites"], [])
            self.assertEqual(doc_null["alerts"], [])
            with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "testkey123"}), \
                 mock.patch("requests.get",
                            side_effect=[_Resp(), _Resp({"sites": ["h"]}), _Resp({"alerts": None})]):
                self.assertTrue(Z.export(outdir, cfg=cfg))
            with mock.patch.dict(os.environ, {"TEST_ZAP_KEY": "testkey123"}), \
                 mock.patch("requests.get",
                            side_effect=[_Resp(_Resp._NULL), _Resp({"sites": ["h"]}),
                                         _Resp({"alerts": []})]):
                self.assertTrue(Z.export(outdir, cfg=cfg))
            doc = json.loads((outdir / "zap_passive.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["scanners"], {})
        self.assertEqual(doc["alerts"], [])


class TestZapScopeMethodology(unittest.TestCase):
    """The report declares the passive proxy's observed-host boundary."""

    def setUp(self):
        self.old_config = copy.deepcopy(dict(C.CONFIG))
        self.td = tempfile.TemporaryDirectory()
        self.p = Path(self.td.name)

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self.old_config)
        self.td.cleanup()

    def _render_markdown(self, zap_cfg=None):
        work = self.p / "work"
        reports = self.p / "reports"
        work.mkdir(exist_ok=True)
        reports.mkdir(exist_ok=True)
        app_dir = work / "com.example.scope"
        app_dir.mkdir(exist_ok=True)
        apk = self.p / "scope.apk"
        apk.write_bytes(b"PK")
        (app_dir / "apk.path").write_text(str(apk))
        C.write_json(app_dir / "inventory.json",
                     {"package": "com.example.scope", "sha256": "abc"})
        C.write_json(app_dir / "static.json",
                     {"package": "com.example.scope", "findings": []})
        cfg = C.Config({"paths": {"work": str(work), "reports": str(reports)},
                        "zap": zap_cfg or {}})
        return R.render_app(apk, cfg=cfg, fmt="markdown").path.read_text(encoding="utf-8")

    def test_scope_defaults_to_observed(self):
        self.assertEqual(Z.configured_scope(cfg={}), "observed")
        self.assertEqual(Z.configured_scope(cfg={"zap": {}}), "observed")

    def test_scope_value_is_normalized(self):
        self.assertEqual(Z.configured_scope(cfg={"zap": {"scope": " Observed "}}),
                         "observed")
        self.assertEqual(Z.configured_scope(cfg={"zap": "not-a-section"}),
                         "observed")

    def test_methodology_renders_observed_host_scope(self):
        text = self._render_markdown({"scope": "observed"})
        self.assertIn("Observation scope: **observed hosts**", text)
        self.assertIn("not a pre-declared target list", text)

    def test_unsupported_scope_falls_back_to_observed(self):
        self.assertEqual(
            Z.configured_scope(cfg={"zap": {"scope": "target-list"}}),
            "observed",
        )


class TestZapCommandLine(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG

    def tearDown(self):
        C.CONFIG = self.old_config

    def test_parser_accepts_start_and_export(self):
        parser = A.build_parser()
        self.assertEqual(parser.parse_args(["zap", "start"]).zap_action, "start")
        args = parser.parse_args(["zap", "export", "--out", "/tmp/zap"])
        self.assertEqual(args.zap_action, "export")
        self.assertEqual(args.out, "/tmp/zap")

    def test_cli_ignores_the_zap_dispatch_token(self):
        with mock.patch.object(Z, "start", return_value=7) as start:
            self.assertEqual(A.main(["zap", "start"]), 7)
            start.assert_called_once()

    def test_cli_export_uses_optional_directory(self):
        with mock.patch.object(Z, "export", return_value=True) as export:
            self.assertEqual(A.main(["zap", "export", "--out", "/tmp/out"]), 0)
            export.assert_called_once_with(Path("/tmp/out"), cfg=mock.ANY)

    def test_passive_mode_is_not_sent_to_zap(self):
        C.CONFIG = {"zap": {"mode": "passive"}}
        self.assertEqual(Z._configured_mode(), "safe")
        C.CONFIG = {"zap": {"mode": "attack"}}
        self.assertEqual(Z._configured_mode(), "safe")
        C.CONFIG = {"zap": {"mode": "safe"}}
        self.assertEqual(Z._configured_mode(), "safe")

    def test_config_passive_sends_a_valid_zap_mode(self):
        calls = []

        class Response:
            status_code = 200

            def json(self):
                return {}

        def fake_get(url, params=None, timeout=None):
            calls.append((url, params or {}))
            return Response()

        C.CONFIG = {"zap": {"host": "127.0.0.1", "port": 8090,
                            "api_key": "x", "mode": "passive"}}
        with mock.patch("requests.get", fake_get):
            Z.config_passive()
        mode_calls = [p for url, p in calls if url.endswith("/core/action/setMode/")]
        self.assertEqual(mode_calls[0]["mode"], "safe")

    def test_config_passive_disables_scan_only_in_scope(self):
        calls = []

        class Response:
            status_code = 200

            def json(self):
                return {}

        def fake_get(url, params=None, timeout=None):
            calls.append((url, params or {}))
            return Response()

        C.CONFIG = {"zap": {"host": "127.0.0.1", "port": 8090,
                            "api_key": "x", "mode": "safe"}}
        with mock.patch("requests.get", fake_get):
            Z.config_passive()
        scope_calls = [p for url, p in calls
                       if url.endswith("/pscan/action/setScanOnlyInScope/")]
        self.assertEqual(len(scope_calls), 1)
        self.assertEqual(scope_calls[0]["onlyInScope"], "false")

    def test_start_uses_env_api_key_when_configured(self):
        cmd_run = []

        def fake_popen(cmd, **kwargs):
            cmd_run.append(cmd)

            class P:
                pass

            return P()

        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        C.CONFIG = {"tools": {"zap_sh": "/bin/zap.sh"},
                    "zap": {"port": 8090, "api_key_env": "ZAP_TEST_KEY"}}
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(C, "ROOT", Path(td)), \
             mock.patch("subprocess.Popen", fake_popen), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=Exception("not running")), \
             mock.patch("time.sleep", return_value=None), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            Z.start()
            self.assertTrue(cmd_run)
            self.assertIn("-configfile", cmd_run[0])
            props = Z.config_file().read_text()
        self.assertIn("api.key=secret_zap_token", props)
        self.assertIn("api.disablekey=false", props)

    def test_start_without_key_generates_ephemeral_token_and_loopback_bind(self):
        cmd_run = []

        def fake_popen(cmd, **kwargs):
            cmd_run.append(cmd)

            class P:
                pass

            return P()

        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        C.CONFIG = {"tools": {"zap_sh": "/bin/zap.sh"},
                    "zap": {"port": 8090, "api_key_env": "ZAP_TEST_MISSING"}}
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(C, "ROOT", Path(td)), \
             mock.patch.object(Z, "_EPHEMERAL_KEY", ""), \
             mock.patch("subprocess.Popen", fake_popen), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=Exception("not running")), \
             mock.patch("time.sleep", return_value=None), \
             mock.patch.dict(os.environ, {}, clear=True):
            Z.start()
            self.assertTrue(cmd_run)
            cmd = cmd_run[0]
            self.assertIn("-configfile", cmd)
            props = Z.config_file().read_text()
        self.assertIn("127\\.0\\.0\\.1|::1|localhost", props)
        self.assertIn("api.addrs.addr.regex=true", props)
        self.assertIn("api.disablekey=false", props)
        key_lines = [ln for ln in props.splitlines() if ln.startswith("api.key=")]
        self.assertEqual(len(key_lines), 1)
        self.assertEqual(len(key_lines[0].split("=", 1)[1]), 32)

    def test_start_with_invalid_key_containing_newline_aborts(self):
        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        C.CONFIG = {"tools": {"zap_sh": "/bin/zap.sh"},
                    "zap": {"port": 8090, "api_key_env": "ZAP_TEST_BAD_KEY"}}
        with mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=Exception("not running")), \
             mock.patch.dict(os.environ, {"ZAP_TEST_BAD_KEY": "injected\napi.addrs.addr.name=.*"}):
            with self.assertRaises((SystemExit, C.StageUnavailable)):
                Z.start()

    def test_start_with_custom_proxy_port_configures_secondary_listener(self):
        cmd_run = []
        props_seen = []

        def fake_popen(cmd, **kwargs):
            cmd_run.append(cmd)
            props_seen.append(Z.config_file().read_text())
            return mock.MagicMock()

        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        class FakeResp:
            def __init__(self, status_code=200, text='{"version":"2.17.0"}', data=None):
                self.status_code = status_code
                self.text = text
                self._data = data if data is not None else {}

            def json(self):
                return self._data

        calls = {"ver": 0}

        def fake_get(url, params=None, timeout=None):
            if url.endswith("/core/view/version/"):
                calls["ver"] += 1
                if calls["ver"] == 1:
                    raise ConnectionError("not running")
                return FakeResp(200, '{"version":"2.17.0"}')
            if url.endswith("/network/view/getLocalServers/"):
                return FakeResp(200, data={"getLocalServers": [
                    {"address": "127.0.0.1", "port": 8085, "proxy": True, "api": False, "enabled": True}
                ]})
            return FakeResp(200, data={})

        reach_seq = iter([False, True])
        C.CONFIG = {
            "tools": {"zap_sh": "/bin/zap.sh"},
            "zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8085, "api_key_env": "ZAP_TEST_KEY"},
        }
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(C, "ROOT", Path(td)), \
             mock.patch("subprocess.Popen", fake_popen), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=fake_get), \
             mock.patch.object(Z, "is_proxy_reachable", side_effect=lambda *a, **k: next(reach_seq)), \
             mock.patch("time.sleep", return_value=None), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            rc = Z.start()
        self.assertEqual(rc, 0)
        self.assertEqual(len(cmd_run), 1)
        self.assertIn("-host", cmd_run[0])
        self.assertEqual(cmd_run[0][cmd_run[0].index("-port") + 1], "8090")
        props = props_seen[0]
        self.assertIn("network.localServers.servers.server(0).address=127.0.0.1", props)
        self.assertIn("network.localServers.servers.server(0).port=8085", props)
        self.assertIn("network.localServers.servers.server(0).proxy=true", props)
        self.assertIn("network.localServers.servers.server(0).api=false", props)
        self.assertIn("network.localServers.servers.server(0).enabled=true", props)

    def test_start_reusing_running_zap_adds_missing_proxy_listener(self):
        api_calls = []

        class FakeResp:
            def __init__(self, status_code=200, text='{"version":"2.17.0"}', data=None):
                self.status_code = status_code
                self.text = text
                self._data = data if data is not None else {}

            def json(self):
                return self._data

        def fake_get(url, params=None, timeout=None):
            api_calls.append((url, params or {}))
            if url.endswith("/core/view/version/"):
                return FakeResp(200, '{"version":"2.17.0"}')
            if url.endswith("/network/view/getLocalServers/"):
                return FakeResp(200, data={"getLocalServers": []})
            if url.endswith("/network/action/addLocalServer/"):
                return FakeResp(200, data={"Result": "OK"})
            return FakeResp(200, data={})

        C.CONFIG = {
            "tools": {"zap_sh": "/bin/zap.sh"},
            "zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8085, "api_key_env": "ZAP_TEST_KEY"},
        }
        with mock.patch("subprocess.Popen") as mock_popen, \
             mock.patch("requests.get", side_effect=fake_get), \
             mock.patch.object(Z, "is_proxy_reachable", return_value=True), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            rc = Z.start()
        self.assertEqual(rc, 0)
        mock_popen.assert_not_called()
        add_calls = [p for u, p in api_calls if u.endswith("/network/action/addLocalServer/")]
        self.assertEqual(len(add_calls), 1)
        self.assertEqual(add_calls[0]["address"], "127.0.0.1")
        self.assertEqual(add_calls[0]["port"], "8085")
        self.assertEqual(add_calls[0]["proxy"], "true")
        self.assertEqual(add_calls[0]["api"], "false")

    def test_start_fails_when_proxy_port_already_occupied(self):
        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        warnings = []
        C.CONFIG = {
            "tools": {"zap_sh": "/bin/zap.sh"},
            "zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8085, "api_key_env": "ZAP_TEST_KEY"},
        }
        with mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("subprocess.Popen") as mock_popen, \
             mock.patch("requests.get", side_effect=ConnectionError("not running")), \
             mock.patch.object(Z, "is_proxy_reachable", return_value=True), \
             mock.patch.object(C, "warn", side_effect=warnings.append), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            rc = Z.start()
        self.assertEqual(rc, 1)
        mock_popen.assert_not_called()
        self.assertTrue(any("already in use" in w for w in warnings), warnings)

    def test_start_with_unified_port_does_not_add_secondary_listener(self):
        cmd_run = []
        props_seen = []

        def fake_popen(cmd, **kwargs):
            cmd_run.append(cmd)
            props_seen.append(Z.config_file().read_text())
            return mock.MagicMock()

        class FakePath:
            def exists(self): return True
            def __str__(self): return "/bin/zap.sh"

        C.CONFIG = {"tools": {"zap_sh": "/bin/zap.sh"},
                    "zap": {"port": 9090, "api_key_env": "ZAP_TEST_KEY"}}
        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(C, "ROOT", Path(td)), \
             mock.patch("subprocess.Popen", fake_popen), \
             mock.patch.object(Z, "Path", return_value=FakePath()), \
             mock.patch("requests.get", side_effect=Exception("not running")), \
             mock.patch("time.sleep", return_value=None), \
             mock.patch.dict(os.environ, {"ZAP_TEST_KEY": "secret_zap_token"}):
            Z.start()
        self.assertEqual(cmd_run[0][cmd_run[0].index("-port") + 1], "9090")
        self.assertNotIn("network.localServers.servers.server(0)", props_seen[0])


class TestCleanAndZapTargets(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def test_zap_export_target_precedence(self):
        args = A.build_parser().parse_args(["zap", "export", "--out", "/tmp/zed"])
        self.assertEqual(A.zap_export_target(args), Path("/tmp/zed"))

    def test_zap_export_target_out_wins_over_apk(self):
        apk = self.root / "app.apk"
        args = A.build_parser().parse_args(["zap", "export", "--out", "/tmp/zed", "--apk", str(apk)])
        self.assertEqual(A.zap_export_target(args), Path("/tmp/zed"))

    def test_zap_export_target_auto_attribution_single(self):
        work = self.root / "work"
        (work / "com.app.one" / "dynamic").mkdir(parents=True)
        (work / "com.app.two").mkdir(parents=True)
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}):
            args = A.build_parser().parse_args(["zap", "export"])
            self.assertEqual(A.zap_export_target(args), work / "com.app.one" / "dynamic" / "zap")

    def test_zap_export_target_auto_attribution_ambiguous(self):
        work = self.root / "work"
        (work / "com.app.one" / "dynamic").mkdir(parents=True)
        (work / "com.app.two" / "dynamic").mkdir(parents=True)
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}):
            args = A.build_parser().parse_args(["zap", "export"])
            with self.assertRaises(SystemExit) as cm:
                A.zap_export_target(args)
            self.assertEqual(cm.exception.code, 2)

    def test_zap_export_target_auto_attribution_none(self):
        work = self.root / "work"
        (work / "com.app.one").mkdir(parents=True)
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}):
            args = A.build_parser().parse_args(["zap", "export"])
            with self.assertRaises(SystemExit) as cm:
                A.zap_export_target(args)
            self.assertEqual(cm.exception.code, 2)

    def test_zap_export_apk_uses_package_workdir(self):
        work = self.root / "work"
        pkg_dir = work / "com.example.app"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}):
            args = A.build_parser().parse_args(["zap", "export", "--apk", str(apk)])
            self.assertEqual(A.zap_export_target(args), pkg_dir / "dynamic" / "zap")

    def test_all_with_dynamic_accepts_duration_and_opts(self):
        # The README documents `all --with-dynamic [--duration 30] [--proxy]`;
        # the parser must accept everything the handler reads.
        args = A.build_parser().parse_args(
            ["all", "--with-dynamic", "--duration", "45", "--proxy", "--spoof",
             "--hide-root", "--unpin"])
        self.assertEqual(args.duration, 45)
        self.assertTrue(args.with_dynamic and args.proxy)
        self.assertTrue(args.spoof and args.hide_root and args.unpin)
        args = A.build_parser().parse_args(["all", "--skip", "dynamic", "--with-dynamic"])
        self.assertIn("dynamic", args.skip)

    def test_report_and_all_parsers_accept_confidence_and_potential_flags(self):
        """CLI parsers for report and all commands accept confidence threshold and potential flags."""
        args_rep = A.build_parser().parse_args([
            "report", "--fail-on", "high", "--fail-on-confidence", "confirmed", "--include-potential"
        ])
        self.assertEqual(args_rep.fail_on, "high")
        self.assertEqual(args_rep.fail_on_confidence, "confirmed")
        self.assertTrue(args_rep.include_potential)

        args_all = A.build_parser().parse_args([
            "all", "--fail-on", "medium", "--fail-on-confidence", "potential", "--include-potential"
        ])
        self.assertEqual(args_all.fail_on, "medium")
        self.assertEqual(args_all.fail_on_confidence, "potential")
        self.assertTrue(args_all.include_potential)

    def test_clean_reclaims_only_intermediates(self):
        from lib import clean as CL

        pkg = self.root / "work" / "com.example"
        (pkg / "apktool").mkdir(parents=True)
        (pkg / "apktool" / "AndroidManifest.xml").write_text("x" * 1000)
        (pkg / "jadx" / "sources").mkdir(parents=True)
        (pkg / "jadx" / "sources" / "A.java").write_text("y" * 500)
        (pkg / "dynamic" / "zap").mkdir(parents=True)
        (pkg / "dynamic" / "events.json").write_text("z" * 1000)
        (pkg / "dynamic" / "findings.json").write_text('{"findings": []}')
        (pkg / "dynamic" / "zap" / "zap_passive.json").write_text("{}")
        for sca_dir in ("dc-apk", "jars", "dc-jars"):
            d = pkg / sca_dir
            d.mkdir(parents=True)
            (d / "scratch.bin").write_text("s" * 200)
        (pkg / "mobsf").mkdir(parents=True)
        (pkg / "mobsf" / "out").mkdir()
        (pkg / "mobsf" / "out" / "f.txt").write_text("m" * 100)
        (pkg / "static.json").write_text("{}")
        (pkg / "apk.path").write_text("/nowhere/app.apk")
        self.assertGreater(CL.size_of(pkg), 0)
        freed = CL.clean_dir(pkg)
        self.assertGreater(freed, 0)
        # Every intermediate the SCA stage creates is reclaimed - the three
        # scratch dirs are re-created by the next `sca` run.
        for gone in ("apktool", "jadx", "mobsf", "dc-apk", "jars", "dc-jars"):
            self.assertFalse((pkg / gone).exists(), gone)
        # Dynamic/ZAP results are findings, not intermediates: they survive
        self.assertTrue((pkg / "dynamic" / "findings.json").exists())
        self.assertTrue((pkg / "dynamic" / "zap" / "zap_passive.json").exists())
        # ...while the scratch the findings were derived from does not
        self.assertFalse((pkg / "dynamic" / "events.json").exists())
        # Results and the workdir marker survive so `report` still works
        self.assertTrue((pkg / "static.json").exists())
        self.assertTrue((pkg / "apk.path").exists())

    def test_clean_requires_yes_when_not_interactive(self):
        from lib import clean as CL

        pkg = self.root / "work" / "com.example"
        (pkg / "jadx").mkdir(parents=True)
        (pkg / "jadx" / "A.java").write_text("z" * 64)
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(self.root / "work")}), \
             mock.patch.object(sys.__stdin__, "isatty", return_value=False):
            self.assertEqual(CL.run([], yes=False), 1)
            self.assertTrue((pkg / "jadx").exists())
            self.assertEqual(CL.run([], yes=True), 0)
            self.assertFalse((pkg / "jadx").exists())

    def test_clean_all_targets_every_workdir(self):
        from lib import clean as CL

        for name in ("com.a", "com.b"):
            (self.root / "work" / name / "apktool").mkdir(parents=True)
            (self.root / "work" / name / "apktool" / "f").write_text("q" * 32)
        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(self.root / "work")}):
            self.assertEqual(CL.run([], yes=True), 0)
            for name in ("com.a", "com.b"):
                self.assertFalse((self.root / "work" / name / "apktool").exists())


class TestZapPagination(unittest.TestCase):
    def test_paginated_export(self):
        from lib import zap as Z

        pages_requested = []

        class FakeResponse:
            def __init__(self, alerts, status_code=200):
                self._alerts = alerts
                self.status_code = status_code

            def json(self):
                return {"alerts": self._alerts, "sites": ["https://example.com"], "scanners": []}

        def fake_get(url, params=None, timeout=None):
            if "/core/view/sites/" in url:
                return FakeResponse([])
            if "/pscan/view/recordsToScan/" in url:
                return FakeResponse([])
            if "/core/view/alerts/" in url:
                start = int(params.get("start", 0))
                pages_requested.append(start)
                if start == 0:
                    return FakeResponse([{"alert": f"Alert-{i}"} for i in range(500)])
                elif start == 500:
                    return FakeResponse([{"alert": f"Alert-{i}"} for i in range(500, 1000)])
                elif start == 1000:
                    return FakeResponse([{"alert": f"Alert-{i}"} for i in range(1000, 1500)])
                elif start == 1500:
                    return FakeResponse([{"alert": f"Alert-{i}"} for i in range(1500, 1620)])
            return FakeResponse([])

        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td) / "zap_out"
            with mock.patch("requests.get", side_effect=fake_get):
                ok = Z.export(outdir)
                self.assertTrue(ok)
                self.assertEqual(pages_requested, [0, 500, 1000, 1500])
                data = C.read_json(outdir / "zap_passive.json")
                self.assertEqual(len(data.get("alerts", [])), 1620)


if __name__ == "__main__":
    unittest.main()
