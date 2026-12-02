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
                rc = D.run([apk], pkg=pkg, duration=None, cfg=cfg)

            self.assertEqual(rc, 1)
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


if __name__ == "__main__":
    unittest.main()
