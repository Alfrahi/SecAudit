"""Tests for Frida child gating, uninstrumented process coverage gaps, and modern TLS unpinning."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C  # noqa: E402
from lib import dynamic as D  # noqa: E402
from lib import schema as SC  # noqa: E402


def _make_apk(tmp: Path, name: str = "app.apk") -> Path:
    apk = tmp / name
    apk.write_bytes(b"PK\x03\x04dummy-apk")
    return apk


class TestDynamicMultiProcessCoverage(unittest.TestCase):
    def _base_cfg(self, tmp: Path, *, child_gating: bool) -> C.Config:
        cfg = C.as_config({
            "paths": {"work": str(tmp / "work"), "reports": str(tmp / "reports")},
            "frida": {"hooks": list(D.DEFAULT_HOOKS)},
            "dynamic": {
                "surface_unmatched_events": False,
                "uninstall_after": False,
                "enable_child_gating": child_gating,
            },
        })
        return cfg

    def test_child_gating_attaches_forked_children_when_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            apk = _make_apk(tmp)
            cfg = self._base_cfg(tmp, child_gating=True)
            pkg = "com.example.multi"
            wd = C.work_dir(cfg=cfg) / pkg
            wd.mkdir(parents=True)
            (wd / "apk.path").write_text(str(apk), encoding="utf-8")
            C.write_json(wd / "inventory.json", {"package": pkg, "main_activity": ".MainActivity"})

            state = {
                "child_gating_enabled": [],
                "attached": [],
                "resumed": [],
                "detached": [],
                "handlers": {},
            }

            class FakeChild:
                pid = 2002
                parent_pid = 1001
                identifier = "com.example.multi:child"
                origin = "fork"

            class FakeScript:
                def __init__(self, pid: int):
                    self.pid = pid
                    self.cb = None

                def on(self, ev: str, cb):
                    if ev == "message":
                        self.cb = cb

                def load(self):
                    if self.cb:
                        self.cb(
                            {
                                "payload": {
                                    "hook": "network",
                                    "ts": 1,
                                    "data": {"cleartext": True, "url": f"http://c{self.pid}.invalid/api"},
                                }
                            },
                            None,
                        )

            class FakeSession:
                def __init__(self, pid: int):
                    self.pid = pid

                def enable_child_gating(self):
                    state["child_gating_enabled"].append(self.pid)

                def create_script(self, _js: str):
                    return FakeScript(self.pid)

                def detach(self):
                    state["detached"].append(self.pid)

            class FakeDevice:
                def on(self, ev: str, cb):
                    state["handlers"][ev] = cb

                def off(self, ev: str, cb):
                    state["handlers"].pop(ev, None)

                def spawn(self, _pkg):
                    return 1001

                def attach(self, pid: int):
                    state["attached"].append(pid)
                    return FakeSession(pid)

                def resume(self, pid: int):
                    state["resumed"].append(pid)
                    if pid == 1001 and "child-added" in state["handlers"]:
                        state["handlers"]["child-added"](FakeChild())

            def fake_adb(*args, **_kwargs):
                if "ps" in args:
                    out = (
                        "UID PID PPID NAME\n"
                        "u0_a100 1001 500 com.example.multi\n"
                        "u0_a100 2002 1001 com.example.multi:child\n"
                    )
                    return CompletedProcess(list(args), 0, out, "")
                if "pidof" in args:
                    return CompletedProcess(list(args), 0, "1001\n", "")
                return CompletedProcess(list(args), 0, "", "")

            fake_dev = FakeDevice()
            fake_frida = mock.MagicMock()
            fake_frida.get_device.return_value = fake_dev

            with (
                mock.patch.dict(sys.modules, {"frida": fake_frida}),
                mock.patch.object(D.D, "select_device", return_value="emulator-5554"),
                mock.patch.object(D.D, "pkg_installed", return_value=True),
                mock.patch.object(D.D, "clear_data"),
                mock.patch.object(D.D, "adb", side_effect=fake_adb),
                mock.patch.object(D, "_launch_app"),
                mock.patch("lib.frida_setup.ensure_running", return_value=True),
                mock.patch("time.sleep"),
            ):
                rc = D.run([apk], pkg=pkg, duration=0, cfg=cfg)

            self.assertEqual(rc, 0)
            self.assertIn(1001, state["child_gating_enabled"])
            self.assertIn(2002, state["attached"])
            self.assertIn(2002, state["resumed"])
            self.assertEqual(state["handlers"], {})

            findings_doc = C.read_json(wd / "dynamic" / "findings.json")
            self.assertIsNotNone(findings_doc)
            proc_cov = findings_doc["process_coverage"]
            self.assertTrue(proc_cov["child_gating_enabled"])
            self.assertEqual(proc_cov["instrumented_pids"], [1001, 2002])
            self.assertEqual(proc_cov["uninstrumented_processes"], [])
            urls = {f.get("evidence") for f in findings_doc["findings"] if f.get("rule_id") == "DYN-NET-CLEARTEXT"}
            joined_urls = " ".join(str(u) for u in urls)
            self.assertIn("http://c1001.invalid/api", joined_urls)
            self.assertIn("http://c2002.invalid/api", joined_urls)
            self.assertFalse(
                any(
                    f.get("rule_id") == "DYN-COVERAGE-GAP" and "Uninstrumented" in str(f.get("title"))
                    for f in findings_doc["findings"]
                )
            )

    def test_zygote_remote_and_respawn_pids_emit_coverage_gap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            apk = _make_apk(tmp)
            cfg = self._base_cfg(tmp, child_gating=False)
            pkg = "com.example.zygote"
            wd = C.work_dir(cfg=cfg) / pkg
            wd.mkdir(parents=True)
            (wd / "apk.path").write_text(str(apk), encoding="utf-8")
            C.write_json(wd / "inventory.json", {"package": pkg, "main_activity": ".MainActivity"})

            class FakeScript:
                def on(self, _ev, _cb):
                    pass

                def load(self):
                    pass

            class FakeSession:
                def create_script(self, _js: str):
                    return FakeScript()

                def detach(self):
                    pass

            class FakeDevice:
                def spawn(self, _pkg):
                    return 3001

                def attach(self, _pid: int):
                    return FakeSession()

                def resume(self, _pid: int):
                    pass

            def fake_adb(*args, **_kwargs):
                if "ps" in args:
                    # Include isolated UID WebView renderer (u0_i9000) distinct from app UID u0_a101
                    out = (
                        "UID PID PPID NAME\n"
                        "u0_a101 3001 500 com.example.zygote\n"
                        "u0_a101 3055 500 com.example.zygote:remote\n"
                        "u0_i9000 3099 500 com.google.android.webview:sandboxed_process0\n"
                    )
                    return CompletedProcess(list(args), 0, out, "")
                if "pidof" in args:
                    return CompletedProcess(list(args), 0, "3001 3055\n", "")
                return CompletedProcess(list(args), 0, "", "")

            fake_frida = mock.MagicMock()
            fake_frida.get_device.return_value = FakeDevice()

            with (
                mock.patch.dict(sys.modules, {"frida": fake_frida}),
                mock.patch.object(D.D, "select_device", return_value="emulator-5554"),
                mock.patch.object(D.D, "pkg_installed", return_value=True),
                mock.patch.object(D.D, "clear_data"),
                mock.patch.object(D.D, "adb", side_effect=fake_adb),
                mock.patch.object(D, "_launch_app"),
                mock.patch("lib.frida_setup.ensure_running", return_value=True),
                mock.patch("time.sleep"),
            ):
                rc = D.run([apk], pkg=pkg, duration=0, cfg=cfg)

            self.assertEqual(rc, 0)
            findings_doc = C.read_json(wd / "dynamic" / "findings.json")
            proc_cov = findings_doc["process_coverage"]
            self.assertFalse(proc_cov["child_gating_enabled"])
            self.assertEqual(proc_cov["instrumented_pids"], [3001])
            uninst_pids = [p["pid"] for p in proc_cov["uninstrumented_processes"]]
            self.assertEqual(uninst_pids, [3055, 3099])

            gaps = [
                f for f in findings_doc["findings"]
                if f.get("rule_id") == "DYN-COVERAGE-GAP" and "Uninstrumented" in str(f.get("title"))
            ]
            self.assertEqual(len(gaps), 2)
            ev_joined = " ".join(str(g.get("evidence")) for g in gaps)
            self.assertIn("com.example.zygote:remote", ev_joined)
            self.assertIn("sandboxed_process0", ev_joined)

    def test_failed_attach_not_marked_instrumented_and_none_stdin_safe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            apk = _make_apk(tmp)
            cfg = self._base_cfg(tmp, child_gating=False)
            pkg = "com.example.attachfail"
            wd = C.work_dir(cfg=cfg) / pkg
            wd.mkdir(parents=True)
            (wd / "apk.path").write_text(str(apk), encoding="utf-8")
            C.write_json(wd / "inventory.json", {"package": pkg, "main_activity": ".MainActivity"})

            class FailingAttachDevice:
                def spawn(self, _pkg):
                    return 4001

                def attach(self, _pid: int):
                    raise RuntimeError("ptrace denied")

            def fake_adb(*args, **_kwargs):
                if "ps" in args:
                    return CompletedProcess(list(args), 0, "UID PID PPID NAME\nu0_a1 4001 500 com.example.attachfail\n", "")
                return CompletedProcess(list(args), 0, "", "")

            fake_frida = mock.MagicMock()
            fake_frida.get_device.return_value = FailingAttachDevice()

            with (
                mock.patch.dict(sys.modules, {"frida": fake_frida}),
                mock.patch.object(D.D, "select_device", return_value="emulator-5554"),
                mock.patch.object(D.D, "pkg_installed", return_value=True),
                mock.patch.object(D.D, "clear_data"),
                mock.patch.object(D.D, "adb", side_effect=fake_adb),
                mock.patch("lib.frida_setup.ensure_running", return_value=True),
                mock.patch.object(sys, "__stdin__", None),
            ):
                with self.assertRaises(C.StageFailure) as ctx:
                    D.run([apk], pkg=pkg, duration=None, cfg=cfg)

            self.assertEqual(ctx.exception.rc, 1)
            self.assertEqual(set(ctx.exception.failures), {str(apk)})
            findings_doc = C.read_json(wd / "dynamic" / "findings.json")
            self.assertEqual(findings_doc["process_coverage"]["instrumented_pids"], [])
            self.assertEqual([p["pid"] for p in findings_doc["process_coverage"]["uninstrumented_processes"]], [4001])

    def test_dynamic_stage_with_pkg_without_apk_dispatches(self) -> None:
        import audit as audit_cli  # noqa: E402
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            apks_dir = tmp / "apks"
            apks_dir.mkdir(parents=True)
            cfg_file = tmp / "cfg.json"
            C.write_json(cfg_file, {
                "paths": {"apks": str(apks_dir), "work": str(tmp / "work"), "reports": str(tmp / "reports")},
            })
            with mock.patch("lib.dynamic.run", return_value=0) as mock_run:
                rc = audit_cli.main(["dynamic", "--config", str(cfg_file), "--pkg", "com.example.pkgonly", "--duration", "1"])
            self.assertEqual(rc, 0)
            mock_run.assert_called_once()
            self.assertEqual(mock_run.call_args.kwargs.get("pkg"), "com.example.pkgonly")

            with mock.patch("lib.ios.run_ios_dynamic", return_value=0) as mock_ios_run:
                rc_ios = audit_cli.main([
                    "dynamic", "--config", str(cfg_file),
                    "--platform", "ios", "--pkg", "com.example.iospkg", "--duration", "1",
                ])
            self.assertEqual(rc_ios, 0)
            mock_ios_run.assert_called_once()
            self.assertEqual(mock_ios_run.call_args.kwargs.get("pkg"), "com.example.iospkg")

    def test_default_config_child_gating_is_optin_with_graceful_fallback(self) -> None:
        default_cfg = C.load_config()
        # Default OFF: on Android 15 emulators the child-added attach wedges
        # frida-server's dispatcher (isolated renderers AND app-uid forks),
        # freezing the target for the rest of the window.  Gating stays
        # opt-in for hosts where the pair is proven; the graceful fallback
        # below still covers hosts that opt in but lack the capability.
        self.assertFalse(default_cfg["dynamic"]["enable_child_gating"])

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            apk = _make_apk(tmp)
            cfg = self._base_cfg(tmp, child_gating=True)
            pkg = "com.example.cgfallback"
            wd = C.work_dir(cfg=cfg) / pkg
            wd.mkdir(parents=True)
            (wd / "apk.path").write_text(str(apk), encoding="utf-8")
            C.write_json(wd / "inventory.json", {"package": pkg, "main_activity": ".MainActivity"})

            state = {"handlers": {}, "off_calls": 0}

            class FakeScript:
                def on(self, _ev, _cb):
                    pass

                def load(self):
                    pass

            class UnsupportedCgSession:
                def enable_child_gating(self):
                    raise RuntimeError("NotSupportedError: child gating unsupported on target")

                def create_script(self, _js: str):
                    return FakeScript()

                def detach(self):
                    pass

            class FakeDevice:
                def on(self, ev: str, cb):
                    state["handlers"][ev] = cb

                def off(self, ev: str, _cb):
                    state["off_calls"] += 1
                    state["handlers"].pop(ev, None)

                def spawn(self, _pkg):
                    return 5001

                def attach(self, _pid: int):
                    return UnsupportedCgSession()

                def resume(self, _pid: int):
                    pass

            def fake_adb(*args, **_kwargs):
                if "ps" in args:
                    out = (
                        "UID PID PPID NAME\n"
                        "u0_a105 5001 500 com.example.cgfallback\n"
                        "u0_a105 5055 500 com.example.cgfallback:remote\n"
                    )
                    return CompletedProcess(list(args), 0, out, "")
                if "pidof" in args:
                    return CompletedProcess(list(args), 0, "5001 5055\n", "")
                return CompletedProcess(list(args), 0, "", "")

            fake_frida = mock.MagicMock()
            fake_frida.get_device.return_value = FakeDevice()

            with (
                mock.patch.dict(sys.modules, {"frida": fake_frida}),
                mock.patch.object(D.D, "select_device", return_value="emulator-5554"),
                mock.patch.object(D.D, "pkg_installed", return_value=True),
                mock.patch.object(D.D, "clear_data"),
                mock.patch.object(D.D, "adb", side_effect=fake_adb),
                mock.patch.object(D, "_launch_app"),
                mock.patch("lib.frida_setup.ensure_running", return_value=True),
                mock.patch("time.sleep"),
            ):
                rc = D.run([apk], pkg=pkg, duration=0, cfg=cfg)

            self.assertEqual(rc, 0)
            self.assertEqual(state["off_calls"], 1)
            self.assertEqual(state["handlers"], {})

            findings_doc = C.read_json(wd / "dynamic" / "findings.json")
            proc_cov = findings_doc["process_coverage"]
            self.assertTrue(proc_cov["child_gating_requested"])
            self.assertFalse(proc_cov["child_gating_enabled"])
            self.assertIn("unsupported", proc_cov.get("child_gating_fallback_reason", "").lower())
            self.assertEqual([p["pid"] for p in proc_cov["uninstrumented_processes"]], [5055])
            gaps = [
                f for f in findings_doc["findings"]
                if f.get("rule_id") == "DYN-COVERAGE-GAP" and "5055" in str(f.get("evidence"))
            ]
            self.assertEqual(len(gaps), 1)

    def test_child_attach_failure_resumes_child_and_preserves_coverage_gap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            apk = _make_apk(tmp)
            cfg = self._base_cfg(tmp, child_gating=True)
            pkg = "com.example.childattachfail"
            wd = C.work_dir(cfg=cfg) / pkg
            wd.mkdir(parents=True)
            (wd / "apk.path").write_text(str(apk), encoding="utf-8")
            C.write_json(wd / "inventory.json", {"package": pkg, "main_activity": ".MainActivity"})

            state = {"handlers": {}, "resumed": []}

            class FakeChild:
                pid = 6002
                parent_pid = 6001
                identifier = "com.example.childattachfail:webview"
                origin = "fork"

            class FakeScript:
                def on(self, _ev, _cb):
                    pass

                def load(self):
                    pass

            class FakeSession:
                def enable_child_gating(self):
                    pass

                def create_script(self, _js: str):
                    return FakeScript()

                def detach(self):
                    pass

            class FakeDevice:
                def on(self, ev: str, cb):
                    state["handlers"][ev] = cb

                def off(self, ev: str, _cb):
                    state["handlers"].pop(ev, None)

                def spawn(self, _pkg):
                    return 6001

                def attach(self, pid: int):
                    if pid == 6002:
                        raise RuntimeError("child attach denied")
                    return FakeSession()

                def resume(self, pid: int):
                    state["resumed"].append(pid)
                    if pid == 6001 and "child-added" in state["handlers"]:
                        state["handlers"]["child-added"](FakeChild())

            def fake_adb(*args, **_kwargs):
                if "ps" in args:
                    out = (
                        "UID PID PPID NAME\n"
                        "u0_a106 6001 500 com.example.childattachfail\n"
                        "u0_a106 6002 6001 com.example.childattachfail:webview\n"
                    )
                    return CompletedProcess(list(args), 0, out, "")
                if "pidof" in args:
                    return CompletedProcess(list(args), 0, "6001 6002\n", "")
                return CompletedProcess(list(args), 0, "", "")

            fake_frida = mock.MagicMock()
            fake_frida.get_device.return_value = FakeDevice()

            with (
                mock.patch.dict(sys.modules, {"frida": fake_frida}),
                mock.patch.object(D.D, "select_device", return_value="emulator-5554"),
                mock.patch.object(D.D, "pkg_installed", return_value=True),
                mock.patch.object(D.D, "clear_data"),
                mock.patch.object(D.D, "adb", side_effect=fake_adb),
                mock.patch.object(D, "_launch_app"),
                mock.patch("lib.frida_setup.ensure_running", return_value=True),
                mock.patch("time.sleep"),
            ):
                rc = D.run([apk], pkg=pkg, duration=0, cfg=cfg)

            self.assertEqual(rc, 0)
            # Failed child attach must still resume the suspended child so it does not deadlock
            self.assertIn(6002, state["resumed"])
            findings_doc = C.read_json(wd / "dynamic" / "findings.json")
            proc_cov = findings_doc["process_coverage"]
            self.assertEqual(proc_cov["instrumented_pids"], [6001])
            self.assertEqual([p["pid"] for p in proc_cov["uninstrumented_processes"]], [6002])
            self.assertTrue(
                any(
                    f.get("rule_id") == "DYN-COVERAGE-GAP" and "6002" in str(f.get("evidence"))
                    for f in findings_doc["findings"]
                )
            )

    def test_child_callback_releases_lock_before_resume_and_detaches_on_teardown_race(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            apk = _make_apk(tmp)
            cfg = self._base_cfg(tmp, child_gating=True)
            pkg = "com.example.lockrace"
            wd = C.work_dir(cfg=cfg) / pkg
            wd.mkdir(parents=True)
            (wd / "apk.path").write_text(str(apk), encoding="utf-8")
            C.write_json(wd / "inventory.json", {"package": pkg, "main_activity": ".MainActivity"})

            state = {"handlers": {}, "resumed": [], "detached": [], "sync_reentered": False}

            class UnrelatedChild:
                pid = 7003
                parent_pid = 9999
                identifier = "com.other.unrelated"
                origin = "fork"

            class LateChild:
                pid = 7004
                parent_pid = 7001
                identifier = "com.example.lockrace:late"
                origin = "fork"

            class FakeScript:
                def on(self, _ev, _cb):
                    pass

                def load(self):
                    pass

            class FakeSession:
                def __init__(self, pid: int):
                    self.pid = pid

                def enable_child_gating(self):
                    pass

                def create_script(self, _js: str):
                    return FakeScript()

                def detach(self):
                    state["detached"].append(self.pid)

            class FakeDevice:
                def on(self, ev: str, cb):
                    state["handlers"][ev] = cb

                def off(self, ev: str, cb):
                    # Simulate an already-in-flight child callback completing just
                    # as teardown begins (after off() was requested, before detach).
                    state["handlers"].pop(ev, None)
                    cb(LateChild())

                def spawn(self, _pkg):
                    return 7001

                def attach(self, pid: int):
                    return FakeSession(pid)

                def resume(self, pid: int):
                    state["resumed"].append(pid)
                    # If child_lock were still held across resume(7003), dispatching a
                    # synchronous child-added callback on the same thread would deadlock.
                    if pid == 7001 and "child-added" in state["handlers"]:
                        state["handlers"]["child-added"](UnrelatedChild())
                    elif pid == 7003 and not state["sync_reentered"] and "child-added" in state["handlers"]:
                        state["sync_reentered"] = True
                        state["handlers"]["child-added"](UnrelatedChild())

            def fake_adb(*args, **_kwargs):
                if "ps" in args:
                    return CompletedProcess(list(args), 0, "UID PID PPID NAME\nu0_a1 7001 500 com.example.lockrace\n", "")
                if "pidof" in args:
                    return CompletedProcess(list(args), 0, "7001\n", "")
                return CompletedProcess(list(args), 0, "", "")

            fake_frida = mock.MagicMock()
            fake_frida.get_device.return_value = FakeDevice()

            with (
                mock.patch.dict(sys.modules, {"frida": fake_frida}),
                mock.patch.object(D.D, "select_device", return_value="emulator-5554"),
                mock.patch.object(D.D, "pkg_installed", return_value=True),
                mock.patch.object(D.D, "clear_data"),
                mock.patch.object(D.D, "adb", side_effect=fake_adb),
                mock.patch.object(D, "_launch_app"),
                mock.patch("lib.frida_setup.ensure_running", return_value=True),
                mock.patch("time.sleep"),
            ):
                rc = D.run([apk], pkg=pkg, duration=0, cfg=cfg)

            self.assertEqual(rc, 0)
            self.assertTrue(state["sync_reentered"])
            self.assertIn(7003, state["resumed"])
            self.assertIn(7004, state["detached"])


class TestModernAndroidSslHooks(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node runtime required for JS hook harness")
    def test_04_ssl_covers_conscrypt_netsec_and_okhttp4_in_observe_and_unpin_modes(self) -> None:
        node = shutil.which("node")
        assert node is not None
        full_bundle, _ = D.load_scripts(["04_ssl"], opts={"unpin": True})
        for marker in ("checkTrustedRecursive", "NetworkSecurityTrustManager", "check$okhttp", "OkHostnameVerifier"):
            self.assertIn(marker, full_bundle)

        util_js = (ROOT / "audit" / "frida" / "_util.js").read_text(encoding="utf-8")
        ssl_js = (ROOT / "audit" / "frida" / "04_ssl.js").read_text(encoding="utf-8")

        runner = r"""
async function runWithUnpin(unpinFlag, utilSrc, sslSrc) {
  const emitted = [];
  global.send = (msg) => emitted.push(msg);
  globalThis.__SEC = { unpin: unpinFlag };
  global.__opts = () => (typeof globalThis.__SEC === 'object' && globalThis.__SEC) || {};
  function makeArrayListCls() {
    function ArrayList() { this._items = []; }
    ArrayList.prototype.add = function (x) { this._items.push(x); };
    ArrayList.prototype.size = function () { return this._items.length; };
    ArrayList.prototype.get = function (i) { return this._items[i]; };
    return { $new: () => new ArrayList() };
  }
  const classes = {
    'java.util.ArrayList': makeArrayListCls(),
    'java.lang.Thread': { currentThread: () => ({ getId: () => 7 }) },
    'javax.net.ssl.SSLContext': { init: { overloads: [{ argumentTypes: [], implementation: null, apply: () => null }] } },
    'javax.net.ssl.TrustManagerFactory': { init: { overloads: [{ implementation: null, apply: () => null }] } },
    'javax.net.ssl.HttpsURLConnection': {
      setDefaultHostnameVerifier: { implementation: null },
      setDefaultSSLSocketFactory: { implementation: null },
    },
    'com.android.org.conscrypt.TrustManagerImpl': {
      verifyChain: { overloads: [{ implementation: null, apply: (s, a) => a[0] }], overload: function () { return this.overloads[0]; } },
      checkTrustedRecursive: { overloads: [{ implementation: null, apply: () => makeArrayListCls().$new() }] },
    },
    'android.security.net.config.NetworkSecurityTrustManager': {
      checkPins: { overloads: [{ implementation: null, apply: () => undefined }] },
      checkServerTrusted: { overloads: [{ returnType: { className: 'java.util.List' }, implementation: null, apply: () => makeArrayListCls().$new() }] },
    },
    'android.security.net.config.RootTrustManager': {
      checkServerTrusted: { overloads: [{ returnType: { className: 'void' }, implementation: null, apply: () => undefined }] },
    },
    'okhttp3.CertificatePinner': {
      check: { overloads: [{ implementation: null, apply: () => undefined }] },
      'check$okhttp': { overloads: [{ implementation: null, apply: () => undefined }] },
    },
    'okhttp3.internal.tls.OkHostnameVerifier': {
      verify: { overloads: [{ implementation: null, apply: () => true }] },
    },
  };
  const fakeThisTM = { $className: 'android.security.net.config.NetworkSecurityTrustManager' };
  const fakeCert = { getSubjectDN: () => ({ getName: () => 'CN=api.test' }) };
  const fakePinnerThis = { findMatchingPins: () => ({ size: () => 2 }) };

  global.Java = {
    available: true,
    perform: (fn) => fn(),
    use: (cls) => {
      if (!classes[cls]) throw new Error('missing ' + cls);
      return classes[cls];
    },
    enumerateLoadedClasses: (cb) => { if (cb && cb.onComplete) cb.onComplete(); },
  };
  eval(utilSrc + '\n' + sslSrc + '\n__boot();');
  const deadline = Date.now() + 1000;
  while (!emitted.some((m) => m.hook === '_util' && m.data && m.data.event === 'installed')) {
    if (Date.now() > deadline) {
      throw new Error('Timed out waiting for __boot() installed heartbeat');
    }
    await new Promise((r) => setTimeout(r, 5));
  }

  classes['com.android.org.conscrypt.TrustManagerImpl'].checkTrustedRecursive.overloads[0].implementation.call(
    fakeThisTM, [fakeCert], null, null, 'api.conscrypt.invalid', false, null, null, null
  );
  classes['android.security.net.config.NetworkSecurityTrustManager'].checkPins.overloads[0].implementation.call(
    fakeThisTM, [fakeCert]
  );
  const retList = classes['android.security.net.config.NetworkSecurityTrustManager'].checkServerTrusted.overloads[0].implementation.call(
    fakeThisTM, [fakeCert], 'RSA', 'api.nsc.invalid'
  );
  if (!retList || typeof retList.size !== 'function') {
    throw new Error('Expected ArrayList return from List checkServerTrusted');
  }
  classes['okhttp3.CertificatePinner']['check$okhttp'].overloads[0].implementation.call(
    fakePinnerThis, 'api.okhttp4.invalid', () => []
  );
  classes['okhttp3.internal.tls.OkHostnameVerifier'].verify.overloads[0].implementation.call(
    {}, 'api.hv.invalid', { getPeerHost: () => 'api.hv.invalid' }
  );
  return emitted;
}
"""
        for label, flag in (("unpin", True), ("observe", False)):
            proc = subprocess.run(
                [node, "-e", runner + "\nrunWithUnpin(JSON.parse(process.argv[1]), process.argv[2], process.argv[3]).then((out) => console.log(JSON.stringify(out)));", json.dumps(flag), util_js, ssl_js],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"{label} harness failed: {proc.stderr}\n{proc.stdout}")
            raw_events = json.loads(proc.stdout)
            if label == "unpin":
                res = D._collect_keys(raw_events)
                findings = SC.adapt_findings(res["findings"], engine="dynamic")
                rules = {f["rule_id"] for f in findings}
                self.assertIn("DYN-SSL-UNPIN", rules)
                ev_str = " ".join(f["evidence"] for f in findings)
                self.assertIn("conscrypt_checkTrustedRecursive", ev_str)
                self.assertIn("network_security_config_checkPins", ev_str)
                self.assertIn("api.okhttp4.invalid", ev_str)
                self.assertIn("check$okhttp", ev_str)
                self.assertIn("api.hv.invalid", ev_str)
            else:
                res = D._collect_keys(raw_events)
                findings = SC.adapt_findings(res["findings"], engine="dynamic")
                rules = {f["rule_id"] for f in findings}
                self.assertIn("DYN-SSL-OBS", rules)
                self.assertIn("DYN-SSL-PINNING-ACTIVE", rules)
                ev_str = " ".join(f["evidence"] for f in findings)
                self.assertIn("NetworkSecurityTrustManager", ev_str)
                self.assertIn("api.okhttp4.invalid", ev_str)

    @unittest.skipUnless(shutil.which("node"), "node runtime required for JS hook harness")
    def test_04_ssl_native_boringssl_flutter_cronet_and_r8_pinner(self) -> None:
        node = shutil.which("node")
        assert node is not None
        util_js = (ROOT / "audit" / "frida" / "_util.js").read_text(encoding="utf-8")
        ssl_js = (ROOT / "audit" / "frida" / "04_ssl.js").read_text(encoding="utf-8")

        runner = r"""
function runNativeAndR8Scenario(unpinFlag, utilSrc, sslSrc) {
  const emitted = [];
  global.send = (msg) => emitted.push(msg);
  globalThis.__SEC = { unpin: unpinFlag };
  global.__opts = () => (typeof globalThis.__SEC === 'object' && globalThis.__SEC) || {};
  global.setTimeout = (fn) => fn();

  function makePtr(val) {
    return {
      _val: val,
      isNull() { return this._val === 0; },
      toInt32() { return this._val | 0; },
      add(off) { return makePtr(this._val + off); },
      toString() { return '0x' + Number(this._val).toString(16); }
    };
  }
  global.ptr = (v) => makePtr(v);

  const attached = {};
  global.Interceptor = {
    attach(addr, cbs) {
      attached[String(addr)] = cbs;
    }
  };
  global.Process = {
    arch: 'arm64',
    getCurrentThreadId: () => 99,
    _observer: null,
    attachModuleObserver(obs) { this._observer = obs; },
    enumerateModules() { return [libSslMod]; },
    findModuleByName(name) {
      const m = { 'libssl.so': libSslMod, 'libflutter.so': libFlutterMod, 'libcronet.120.so': libCronetStrippedMod };
      return m[name] || null;
    }
  };
  global.Module = {
    findExportByName(modName, sym) {
      const mods = { 'libssl.so': libSslMod, 'libflutter.so': libFlutterMod, 'libcronet.120.so': libCronetStrippedMod };
      const m = mods[modName];
      return m ? m.findExportByName(sym) : null;
    }
  };
  global.Memory = {
    scanSync(base, size, pat) {
      if (String(base) === '0x20000' && pat.indexOf('ff 83 01 d1') === 0) {
        return [{ address: makePtr(0x21234) }];
      }
      if (String(base) === '0x40000' && pat.indexOf('ff 83 01 d1') === 0) {
        return [{ address: makePtr(0x41000) }, { address: makePtr(0x42000) }];
      }
      return [];
    }
  };

  const libSslExports = {
    SSL_CTX_set_verify: makePtr(0x10010),
    SSL_CTX_set_custom_verify: makePtr(0x10020)
  };
  const libSslMod = {
    name: 'libssl.so',
    base: makePtr(0x10000),
    size: 0x5000,
    findExportByName: (s) => libSslExports[s] || null,
    enumerateRanges: () => [{ base: makePtr(0x10000), size: 0x5000 }]
  };
  const libFlutterMod = {
    name: 'libflutter.so',
    base: makePtr(0x20000),
    size: 0x8000,
    findExportByName: () => null,
    enumerateRanges: () => [{ base: makePtr(0x20000), size: 0x8000 }]
  };
  const libCronetStrippedMod = {
    name: 'libcronet.120.so',
    base: makePtr(0x30000),
    size: 0x6000,
    findExportByName: () => null,
    enumerateRanges: () => [{ base: makePtr(0x30000), size: 0x6000 }]
  };
  const libCronetAmbiguousMod = {
    name: 'libcronet.ambig.so',
    base: makePtr(0x40000),
    size: 0x6000,
    findExportByName: () => null,
    enumerateRanges: () => [{ base: makePtr(0x40000), size: 0x6000 }]
  };

  function makeOv(argTypes, retType, fn) {
    return {
      argumentTypes: argTypes.map((c) => ({ className: c })),
      returnType: { className: retType },
      implementation: null,
      apply(self, args) { return fn.apply(self, args); }
    };
  }

  const builderSetPinnerOv = makeOv(['okhttp3.CertificatePinner'], 'okhttp3.OkHttpClient$Builder', function () { return this; });
  const subPinnerCheckOv = makeOv(['java.lang.String', 'java.util.List'], 'void', () => { throw new Error('Pin mismatch'); });
  const r8CheckOv = makeOv(['java.lang.String', 'kotlin.jvm.functions.Function0'], 'void', () => { throw new Error('Pin mismatch'); });
  const r8OtherA = makeOv(['java.security.cert.Certificate'], 'java.lang.String', () => 'sha256/abc');
  const cronetAddPinsOv = makeOv(['java.lang.String', 'java.util.Set', 'boolean', 'java.util.Date'], 'org.chromium.net.CronetEngine$Builder', function () { return this; });

  const certPinnerBaseClass = {
    isAssignableFrom: (clsObj) => !!(clsObj && clsObj._isPinnerSub)
  };
  const classes = {
    'java.lang.Thread': { currentThread: () => ({ getId: () => 5, getStackTrace: () => [] }) },
    'okhttp3.CertificatePinner': {
      class: certPinnerBaseClass,
      check: { overloads: [makeOv(['java.lang.String', 'java.util.List'], 'void', () => undefined)] }
    },
    'okhttp3.OkHttpClient$Builder': {
      certificatePinner: { overloads: [builderSetPinnerOv] }
    },
    'com.example.SubPinner': {
      $super: 'okhttp3.CertificatePinner',
      class: { _isPinnerSub: true },
      a: { overloads: [subPinnerCheckOv] }
    },
    'o.k': {
      a: { overloads: [r8CheckOv, r8OtherA] }
    },
    'org.chromium.net.CronetEngine$Builder': {
      addPublicKeyPins: { overloads: [cronetAddPinsOv] }
    }
  };

  global.Java = {
    available: true,
    perform: (fn) => fn(),
    use(name) {
      if (!classes[name]) throw new Error('missing ' + name);
      return classes[name];
    },
    enumerateLoadedClasses(cbs) {
      ['okhttp3.CertificatePinner', 'com.example.SubPinner', 'o.k', 'java.lang.String'].forEach((c) => cbs.onMatch(c));
      cbs.onComplete();
    }
  };

  eval(utilSrc + '\n' + sslSrc + '\n__boot();');

  // Simulate late-loaded native modules via Module observer
  global.Process._observer.onAdded(libFlutterMod);
  global.Process._observer.onAdded(libCronetStrippedMod);
  global.Process._observer.onAdded(libCronetAmbiguousMod);

  // Exercise libssl SSL_CTX_set_verify + SSL_CTX_set_custom_verify
  const setVerifyArgs = [makePtr(1), makePtr(1), makePtr(0x11111)];
  attached['0x10010'].onEnter.call({}, setVerifyArgs);
  const customVerifyArgs = [makePtr(1), makePtr(1), makePtr(0x11122)];
  attached['0x10020'].onEnter.call({}, customVerifyArgs);
  const customVerifyZeroArgs = [makePtr(2), makePtr(0), makePtr(0x11122)];
  attached['0x10020'].onEnter.call({}, customVerifyZeroArgs);

  let stdRet = makePtr(0);
  if (attached['0x11111']) {
    attached['0x11111'].onLeave.call({}, { replace(v) { stdRet = v; }, toInt32() { return stdRet.toInt32(); } });
  }
  let customRet = makePtr(1);
  if (attached['0x11122']) {
    attached['0x11122'].onLeave.call({}, { replace(v) { customRet = v; }, toInt32() { return customRet.toInt32(); } });
  }
  let flutterRet = makePtr(0);
  if (attached['0x21234']) {
    attached['0x21234'].onLeave.call({}, { replace(v) { flutterRet = v; }, toInt32() { return flutterRet.toInt32(); } });
  }

  // Exercise OkHttpClient$Builder -> R8 subclass and discovered o.k + Cronet Java
  builderSetPinnerOv.implementation.call({}, { $className: 'com.example.SubPinner' });
  let subPinnerThrew = false;
  try {
    subPinnerCheckOv.implementation.call({ $className: 'com.example.SubPinner', findMatchingPins: () => ({ size: () => 1 }) }, 'api.subpinner.invalid', []);
  } catch (e) {
    subPinnerThrew = true;
  }
  let r8Threw = false;
  try {
    r8CheckOv.implementation.call({ $className: 'o.k', findMatchingPins: () => ({ size: () => 2 }) }, 'api.r8pinner.invalid', () => []);
  } catch (e) {
    r8Threw = true;
  }
  const r8OtherUntouched = r8OtherA.implementation === null;
  const r8OtherRet = r8OtherA.implementation ? r8OtherA.implementation.call({}, {}) : r8OtherA.apply({}, [{}]);
  cronetAddPinsOv.implementation.call({}, 'api.cronet.invalid', { size: () => 1 }, true, {});

  return {
    emitted,
    stdModeArg: setVerifyArgs[1].toInt32(),
    stdRet: stdRet.toInt32(),
    customRet: customRet.toInt32(),
    flutterHooked: Boolean(attached['0x21234']),
    flutterRet: flutterRet.toInt32(),
    ambigHooked: Boolean(attached['0x41000']),
    subPinnerThrew,
    r8Threw,
    r8OtherUntouched,
    r8OtherRet
  };
}
"""
        for label, flag in (("unpin", True), ("observe", False)):
            proc = subprocess.run(
                [node, "-e", runner + "\nconsole.log(JSON.stringify(runNativeAndR8Scenario(JSON.parse(process.argv[1]), process.argv[2], process.argv[3])));", json.dumps(flag), util_js, ssl_js],
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, f"{label} harness failed: {proc.stderr}\n{proc.stdout}")
            out = json.loads(proc.stdout)
            events = out["emitted"]
            res = D._collect_keys(events)
            rules = {f["rule_id"] for f in res["findings"]}

            self.assertFalse(out["ambigHooked"])
            self.assertTrue(out["r8OtherUntouched"])
            self.assertEqual(out["r8OtherRet"], "sha256/abc")
            if label == "unpin":
                self.assertFalse(out["subPinnerThrew"])
                self.assertFalse(out["r8Threw"])
                self.assertEqual(out["stdModeArg"], 0)
                self.assertEqual(out["stdRet"], 1)
                self.assertEqual(out["customRet"], 0)
                self.assertTrue(out["flutterHooked"])
                self.assertEqual(out["flutterRet"], 1)
                self.assertIn("DYN-SSL-UNPIN", rules)
                self.assertIn("DYN-COVERAGE-GAP", rules)
                ev_str = " ".join(f["evidence"] for f in res["findings"])
                self.assertIn("libssl.so", ev_str)
                self.assertIn("libflutter.so", ev_str)
                self.assertIn("api.subpinner.invalid", ev_str)
                self.assertIn("api.r8pinner.invalid", ev_str)
                self.assertIn("libcronet.120.so", ev_str)
                self.assertIn("libcronet.ambig.so", ev_str)
                unpin_auths = {e["data"].get("auth") for e in events if e.get("hook") == "ssl" and e["data"].get("event") == "unpin_accept"}
                self.assertIn("cronet_java_pins", unpin_auths)
                cronet_ev = [e for e in events if e.get("hook") == "ssl" and e["data"].get("auth") == "cronet_java_pins"]
                cronet_res = D._collect_keys(cronet_ev)
                self.assertEqual(cronet_res["findings"][0]["rule_id"], "DYN-SSL-UNPIN")
            else:
                self.assertTrue(out["subPinnerThrew"])
                self.assertTrue(out["r8Threw"])
                self.assertEqual(out["stdModeArg"], 1)
                self.assertEqual(out["stdRet"], 0)
                self.assertEqual(out["customRet"], 1)
                self.assertFalse(out["flutterHooked"])
                self.assertIn("DYN-SSL-OBS", rules)
                self.assertIn("DYN-SSL-PINNING-ACTIVE", rules)
                self.assertIn("DYN-COVERAGE-GAP", rules)
                gap_ev = " ".join(f["evidence"] for f in res["findings"] if f["rule_id"] == "DYN-COVERAGE-GAP")
                self.assertIn("stripped_symbols_unpin_disabled", gap_ev)
                custom_zero_ev = [
                    e["data"] for e in events
                    if e.get("hook") == "ssl"
                    and e["data"].get("event") == "native_ssl_set_verify"
                    and e["data"].get("symbol") == "SSL_CTX_set_custom_verify"
                    and e["data"].get("mode") == 0
                ]
                self.assertEqual(len(custom_zero_ev), 1)
                self.assertTrue(custom_zero_ev[0].get("has_callback"))
                self.assertFalse(custom_zero_ev[0].get("verify_peer"))


if __name__ == "__main__":
    unittest.main()
