"""Frida runtime driver: session robustness, persistence, finding translation, frida-server download hygiene and digest provenance."""

import ast
import hashlib
import json
import os
import re
import shlex
import sys
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
import audit as A  # noqa: E402
from lib import common as C
from lib import device as DEV
from lib import dynamic as D
from lib import frida_setup as FS
from lib import inventory as INV
from lib import zap as Z


# --- adb-shell quoting lint -------------------------------------------------
#
# adb joins everything after "shell" into one line that the device shell
# (mksh/toybox) interprets, so every APK-derived value must be wrapped with
# shlex.quote() before it is interpolated into an adb shell command.  The
# per-site tests below pin today's behaviour; this lint keeps it true
# tomorrow by walking every adb call (and list-assembled adb argv) under
# audit/ and rejecting shell-position arguments that are neither string
# literals, shlex.quote() calls, starred argv, explicitly allowlisted
# fixed/device-derived names, nor expressions naming a package/component/
# URI-like value.

_ADB_SHELL_UNTRUSTED_RE = re.compile(
    r"\b(package|pkg|activity|component|comp|act|action|uri|data_uri|deeplink|mime)\b"
)

# Variables that sit in a shell position without shlex.quote() today.  Keys
# are paths relative to audit/.  Each is fixed or device-derived data, never
# APK-derived; the recorded reason is the reviewed contract.  A new variable
# in a shell position must be quoted or added here with its own reason.
_ADB_SHELL_NAME_ALLOWLIST = {
    ("lib/device.py", "run_root", "cmd"):
        "fixed literal command strings from in-tree callers only",
    ("lib/device.py", "_device_abis", "prop"):
        "iterates a fixed tuple of trusted property names",
    ("lib/zap.py", "restore_proxy_on_device", "prev_proxy"):
        "device-derived proxy value read back and restored verbatim",
    ("lib/mitmproxy_plugin.py", "_restore_device_http_proxy", "prev_proxy"):
        "device-derived proxy value read back and restored verbatim",
    ("lib/frida_setup.py", "ensure_running", "cmd"):
        "frida-server start command built from fixed literals",
}


def _adb_shell_quote_violations(rel_source_pairs):
    """Return one message per unquoted shell-position argument.

    ``rel_source_pairs`` yields ``(relative_path, source_text)``.  A violation
    is a positional argument after a literal ``"shell"`` in an ``adb()`` call
    (or in a list/tuple assembled for one) that is none of: a string literal,
    a ``shlex.quote(...)`` call, starred argv, an allowlisted variable name,
    or an expression whose source names no package/component/URI-like value.
    """
    violations: list[str] = []

    def check_seq(rel, fn, lineno, elems):
        for j, elem in enumerate(elems):
            if not (isinstance(elem, ast.Constant) and elem.value == "shell"):
                continue
            for arg in elems[j + 1:]:
                if isinstance(arg, ast.Constant):
                    continue
                src = ast.unparse(arg)
                if isinstance(arg, ast.Call) and "quote" in src:
                    continue
                if isinstance(arg, ast.Starred):
                    continue
                if isinstance(arg, ast.Name):
                    if (rel, fn, arg.id) not in _ADB_SHELL_NAME_ALLOWLIST:
                        violations.append(
                            f"{rel}:{lineno} [{fn}] variable {arg.id!r} in shell "
                            "position is not quoted and not allowlisted")
                elif _ADB_SHELL_UNTRUSTED_RE.search(src):
                    violations.append(
                        f"{rel}:{lineno} [{fn}] unquoted shell argument {src!r} "
                        "names a package/component/URI-like value")

    for rel, source in rel_source_pairs:
        tree = ast.parse(source)
        fn_of: dict = {}
        stack: list[str] = []

        def visit(node):
            fn_of[node] = stack[-1] if stack else "<module>"
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                stack.append(node.name)
            for child in ast.iter_child_nodes(node):
                visit(child)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                stack.pop()

        visit(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, (ast.Name, ast.Attribute)) \
                    and getattr(node.func, "id", getattr(node.func, "attr", None)) == "adb":
                check_seq(rel, fn_of[node], node.lineno, node.args)
            elif isinstance(node, (ast.List, ast.Tuple)) \
                    and any(isinstance(e, ast.Constant) and e.value == "shell"
                            for e in node.elts):
                check_seq(rel, fn_of[node], node.lineno, node.elts)
    return violations


class TestDynamicRobustness(unittest.TestCase):
    """Failure-path behaviour of the dynamic stage with a mocked device/proxy.

    No device, tool or network is touched: every collaborator (frida, adb,
    frida-server, the ZAP proxy) is replaced.
    """

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()
        self.td = tempfile.TemporaryDirectory()
        self.p = Path(self.td.name)
        self.apk = self.p / "test.apk"
        self.apk.write_bytes(b"")
        (self.p / "work").mkdir()
        self.cfg = {
            "paths": {"work": str(self.p / "work")},
            "dynamic": {"uninstall_after": True},
            "device": {},
        }

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def _run_mocks(self, calls, crash=False, interrupt=False, crash_first_only=False):
        from types import SimpleNamespace

        def fake_adb(*args, **kwargs):
            if "pidof" in args:
                return CompletedProcess(list(args), 0, "4242\n", "")
            return CompletedProcess(list(args), 0, "", "")

        def fake_uninstall(serial, pkg):
            calls["uninstalled"].append(pkg)
            return True

        class FakeScript:
            def __init__(self):
                self.cb = None

            def on(self, event, cb):
                if event == "message":
                    self.cb = cb

            def load(self):
                calls["loads"] = calls.get("loads", 0) + 1
                if self.cb:
                    self.cb({"payload": {"hook": "storage", "ts": 1,
                                         "data": {"event": "put", "key_type": "token"}}}, None)
                if crash and (not crash_first_only or calls["loads"] == 1):
                    raise RuntimeError("frida agent crashed")
                if interrupt and (not crash_first_only or calls["loads"] == 1):
                    raise KeyboardInterrupt("operator interrupt")

            def detach(self):
                pass

        class FakeSession:
            def create_script(self, js):
                return FakeScript()

            def detach(self):
                pass

        class FakeDevice:
            def spawn(self, pkg):
                return 4242

            def attach(self, pid):
                return FakeSession()

            def resume(self, pid):
                pass

        fake_frida = SimpleNamespace(get_device=lambda serial, timeout=10: FakeDevice())
        return (
            mock.patch.object(DEV, "select_device", return_value="emulator-5554"),
            mock.patch.object(FS, "ensure_running", return_value=True),
            mock.patch.object(DEV, "pkg_installed", return_value=True),
            mock.patch.object(DEV, "install", return_value=True),
            mock.patch.object(DEV, "clear_data"),
            mock.patch.object(DEV, "adb", side_effect=fake_adb),
            mock.patch.object(DEV, "uninstall", side_effect=fake_uninstall),
            mock.patch.object(INV, "package_of", return_value="com.example.testapp"),
            mock.patch.object(Z, "start", return_value=0),
            mock.patch.object(Z, "config_passive"),
            mock.patch.object(Z, "is_proxy_reachable", return_value=True),
            mock.patch.object(Z, "set_proxy_on_device", return_value=True),
            mock.patch.object(Z, "begin_capture",
                              side_effect=lambda *a, **k: Z.manual_capture(
                                  target=k.get("target"))),
            mock.patch.object(Z, "export_capture", return_value=True),
            mock.patch.object(Z, "clear_proxy_on_device",
                              side_effect=lambda *a, **k: calls.__setitem__("cleared", calls["cleared"] + 1)),
            mock.patch("time.sleep"),
            mock.patch.dict(sys.modules, {"frida": fake_frida}),
        )

    def _enter(self, calls, **kwargs):
        """Enter the full mock set for dynamic.run and return the ExitStack.

        Extra patches applied afterwards (mock.patch.object(...) in the call
        site's with statement) override the base mocks, because the with
        statement applies its items left to right.
        """
        import contextlib
        stack = contextlib.ExitStack()
        try:
            for p_ in self._run_mocks(calls, **kwargs):
                stack.enter_context(p_)
        except BaseException:
            stack.close()
            raise
        return stack

    def test_child_added_attach_hang_does_not_wedge_the_stage(self):
        # Regression: on Android 15 the child-added callback attaches to the
        # Zygote-forked sandboxed process, and frida's one-device dispatcher means
        # an attach that never answers blocks *every* later call - including the
        # detach that must run before results are persisted.  Measured live: the
        # stage hung forever in session.detach() (frida/_invoke -> Event.wait) and
        # only an external signal produced findings.json.  The watchdog must now
        # abandon the wedged call and still persist the run's evidence.
        import threading as _th
        from types import SimpleNamespace

        child_pid = 5555
        calls = {"uninstalled": [], "cleared": 0, "child_added": None}
        registered = _th.Event()

        class FakeScript:
            def on(self, event, cb):
                pass

            def load(self):
                calls["loads"] = calls.get("loads", 0) + 1

            def detach(self):
                pass

        class FakeSession:
            def create_script(self, js):
                return FakeScript()

            def detach(self):
                pass

            def enable_child_gating(self):
                return True

        class WedgedChildDevice:
            def spawn(self, pkg):
                return 4242

            def attach(self, pid):
                if int(pid) == child_pid:
                    # Blocks far longer than the watchdog timeout; the watchdog
                    # must abandon this thread, and the abandoned daemon thread is
                    # then left to finish (or never) on its own.
                    _th.Event().wait(30)
                    raise RuntimeError("unreachable")
                return FakeSession()

            def resume(self, pid):
                pass

            def on(self, event, cb):
                if event == "child-added":
                    calls["child_added"] = cb
                    registered.set()

            def off(self, event, cb):
                pass

        fake_frida = SimpleNamespace(get_device=lambda serial, timeout=10: WedgedChildDevice())

        def fake_adb(*args, **kwargs):
            if "pidof" in args:
                return CompletedProcess(list(args), 0, "4242\n", "")
            return CompletedProcess(list(args), 0, "", "")

        def fake_uninstall(serial, pkg):
            calls["uninstalled"].append(pkg)
            return True

        import contextlib

        stack = contextlib.ExitStack()
        try:
            stack.enter_context(mock.patch.object(DEV, "select_device", return_value="emulator-5554"))
            stack.enter_context(mock.patch.object(FS, "ensure_running", return_value=True))
            stack.enter_context(mock.patch.object(DEV, "pkg_installed", return_value=True))
            stack.enter_context(mock.patch.object(DEV, "install", return_value=True))
            stack.enter_context(mock.patch.object(DEV, "clear_data"))
            stack.enter_context(mock.patch.object(DEV, "adb", side_effect=fake_adb))
            stack.enter_context(mock.patch.object(DEV, "uninstall", side_effect=fake_uninstall))
            stack.enter_context(mock.patch.object(INV, "package_of", return_value="com.example.testapp"))
            stack.enter_context(mock.patch.dict(sys.modules, {"frida": fake_frida}))
            # This test exercises the child-gating path itself, which is
            # opt-in since the default flipped to false (Android-15 wedge).
            self.cfg.setdefault("dynamic", {})["enable_child_gating"] = True
            # Shrink the watchdog so the test stays fast; the wedged worker still
            # outlives it by two orders of magnitude.
            stack.enter_context(mock.patch("lib.dynamic.run._CHILD_ATTACH_TIMEOUT_SEC", 0.4))
            stack.enter_context(mock.patch("lib.dynamic.run._DETACH_TIMEOUT_SEC", 0.4))
            stack.enter_context(mock.patch("lib.dynamic.run._SPAWN_TIMEOUT_SEC", 5.0))

            def _fire_child_added():
                registered.wait(5)
                cb = calls["child_added"]
                if cb is None:
                    return
                cb(SimpleNamespace(pid=child_pid, identifier="com.example.testapp:sandboxed",
                                   origin="unknown", parent_pid=4242))

            helper = _th.Thread(target=_fire_child_added, daemon=True)
            helper.start()
            try:
                rc = D.run([self.apk], duration=1, via_proxy=False, cfg=self.cfg)
            finally:
                helper.join(5)
        finally:
            stack.close()

        # A wedged child attach must not fail the stage: the target still ran.
        self.assertEqual(rc, 0)

        outdir = self.p / "work" / "test" / "dynamic"
        self.assertTrue((outdir / "events.json").is_file(),
                        "a wedged child attach must not cost the run its events")
        self.assertTrue((outdir / "findings.json").is_file())
        self.assertTrue((outdir / "observations.json").is_file())
        events = C.read_json(outdir / "events.json") or []
        self.assertTrue(
            any((e.get("data") or {}).get("event") == "installer_error"
                and str(child_pid) in str((e.get("data") or {}).get("cls", ""))
                for e in events),
            "the abandoned child attach must be recorded as a coverage gap",
        )
        # this run is proxy-free, so no device proxy residue is expected
        self.assertEqual(calls["cleared"], 0)
        self.assertEqual(calls["uninstalled"], ["com.example.testapp"])

    def test_sandboxed_renderer_children_are_resumed_never_attached(self):
        # A WebView sandboxed renderer forks with identifier=None and
        # parent_pid = the instrumented app (verified live on Android 15:
        # CHILD-ADDED pid=13599 identifier=None path=None origin='fork'
        # parent_pid=13578), so the ppid heuristic cannot exclude it and the
        # attach wedges frida-server's dispatcher - the app then freezes at
        # WebView creation and the whole observation window is lost.  The
        # handler must resolve the child's identity and resume renderers
        # uninstrumented instead.
        import threading as _th
        import contextlib
        from types import SimpleNamespace

        renderer_pid = 13599
        calls = {"uninstalled": [], "cleared": 0, "child_added": None,
                 "attached": [], "resumed": []}
        registered = _th.Event()

        class FakeScript:
            def on(self, event, cb):
                pass

            def load(self):
                pass

            def detach(self):
                pass

        class FakeSession:
            def create_script(self, js):
                return FakeScript()

            def detach(self):
                pass

            def enable_child_gating(self):
                return True

        class Device:
            def spawn(self, pkg):
                return 4242

            def attach(self, pid):
                calls["attached"].append(int(pid))
                return FakeSession()

            def resume(self, pid):
                calls["resumed"].append(int(pid))

            def on(self, event, cb):
                if event == "child-added":
                    calls["child_added"] = cb
                    registered.set()

            def off(self, event, cb):
                pass

        fake_frida = SimpleNamespace(get_device=lambda serial, timeout=10: Device())

        def fake_adb(*args, **kwargs):
            a = list(args)
            if "pidof" in a:
                return CompletedProcess(a, 0, "4242\n", "")
            if "-p" in a and str(renderer_pid) in a:
                return CompletedProcess(
                    a, 0,
                    "99002 com.google.android.webview:sandboxed_process0:"
                    "org.chromium.content.app.SandboxedProcessService0:0\n", "")
            return CompletedProcess(a, 0, "", "")

        stack = contextlib.ExitStack()
        try:
            stack.enter_context(mock.patch.object(DEV, "select_device", return_value="emulator-5554"))
            stack.enter_context(mock.patch.object(FS, "ensure_running", return_value=True))
            stack.enter_context(mock.patch.object(DEV, "pkg_installed", return_value=True))
            stack.enter_context(mock.patch.object(DEV, "install", return_value=True))
            stack.enter_context(mock.patch.object(DEV, "clear_data"))
            stack.enter_context(mock.patch.object(DEV, "adb", side_effect=fake_adb))
            stack.enter_context(mock.patch.object(DEV, "uninstall",
                                                  side_effect=lambda s, p: calls["uninstalled"].append(p) or True))
            stack.enter_context(mock.patch.object(INV, "package_of", return_value="com.example.testapp"))
            stack.enter_context(mock.patch.dict(sys.modules, {"frida": fake_frida}))
            # Gating path under test — opt-in since the default flipped.
            self.cfg.setdefault("dynamic", {})["enable_child_gating"] = True
            stack.enter_context(mock.patch("lib.dynamic.run._DETACH_TIMEOUT_SEC", 2.0))
            stack.enter_context(mock.patch("lib.dynamic.run._SPAWN_TIMEOUT_SEC", 5.0))

            def _fire_child_added():
                registered.wait(5)
                cb = calls["child_added"]
                if cb is None:
                    return
                cb(SimpleNamespace(pid=renderer_pid, identifier=None,
                                   origin="fork", parent_pid=4242))

            helper = _th.Thread(target=_fire_child_added, daemon=True)
            helper.start()
            try:
                rc = D.run([self.apk], duration=1, via_proxy=False, cfg=self.cfg)
            finally:
                helper.join(5)
        finally:
            stack.close()

        self.assertEqual(rc, 0)
        # The renderer was never attached - the wedge never started - and it
        # was resumed so the app's WebView creation completes.
        self.assertNotIn(renderer_pid, calls["attached"])
        self.assertIn(renderer_pid, calls["resumed"])
        outdir = self.p / "work" / "test" / "dynamic"
        findings = (C.read_json(outdir / "findings.json") or {})
        cov = findings.get("process_coverage") or {}
        obs = {int(r["pid"]): r for r in cov.get("observed_processes", [])}
        self.assertIn(renderer_pid, obs, "renderer must be recorded as observed")
        self.assertEqual(obs[renderer_pid].get("uid"), "99002")
        self.assertIn("sandboxed_process0", str(obs[renderer_pid].get("name")))
        uninst = {int(r["pid"]) for r in cov.get("uninstrumented_processes", [])}
        self.assertIn(renderer_pid, uninst, "renderer must be a recorded coverage gap")

    def test_sandboxed_renderer_classification_rules(self):
        # Pure classifier: name-based first, isolated-uid fallback, and no
        # guess-based classification of unresolvable children.
        self.assertTrue(D._is_sandboxed_renderer(
            ("99002", "com.google.android.webview:sandboxed_process0:x")))
        self.assertTrue(D._is_sandboxed_renderer(
            ("10211", "com.example.testapp:sandboxed_process0")))
        self.assertTrue(D._is_sandboxed_renderer(
            ("99002", "")), "isolated uid alone is sufficient")
        self.assertFalse(D._is_sandboxed_renderer(
            ("10211", "com.example.testapp")), "app-uid companion stays attachable")
        self.assertFalse(D._is_sandboxed_renderer(
            ("10211", "com.example.testapp:remote")))
        self.assertFalse(D._is_sandboxed_renderer(
            None, ""), "unresolvable identity is never classified on a guess")
        self.assertFalse(D._is_sandboxed_renderer(None, "com.example.testapp:remote"))
        self.assertFalse(D._is_sandboxed_renderer(
            ("notanumber", "com.example.testapp")), "non-numeric uid degrades to False")

    def test_crash_path_persists_events_and_cleans_up(self):
        # A per-target instrumentation failure keeps its evidence, its cleanup
        # and its log line, and declares the stage failed by raising
        # StageFailure naming the target (the explicit batch signal).  The
        # attached-but-never-instrumented main pid is preserved as an
        # uninstrumented-process coverage gap, not counted as covered.
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls, crash=True):
            with self.assertRaises(C.StageFailure) as ctx:
                D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
        self.assertEqual(ctx.exception.rc, 1)
        self.assertEqual(set(ctx.exception.failures), {str(self.apk)})
        self.assertIn("instrumentation failed", ctx.exception.failures[str(self.apk)])
        outdir = self.p / "work" / "test" / "dynamic"
        events = C.read_json(outdir / "events.json")
        self.assertEqual(len(events), 2)
        gap = [e for e in events if (e.get("data") or {}).get("event") == "uninstrumented_child_process"]
        self.assertEqual(len(gap), 1)
        self.assertEqual(gap[0]["data"]["pid"], 4242)
        self.assertTrue((outdir / "findings.json").is_file())
        self.assertTrue((outdir / "observations.json").is_file())
        self.assertEqual(calls["cleared"], 1)
        self.assertEqual(calls["uninstalled"], ["com.example.testapp"])

    def test_failure_does_not_skip_remaining_targets(self):
        # One uncooperative APK must not discard the rest of the batch, and the
        # proxy is cleared exactly once for the whole run. The declared failure
        # names exactly the target that crashed - the surviving target is not
        # implicated.
        second = self.p / "test2.apk"
        second.write_bytes(b"")
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls, crash=True, crash_first_only=True):
            with self.assertRaises(C.StageFailure) as ctx:
                D.run([self.apk, second], duration=0, via_proxy=True, cfg=self.cfg)
        self.assertEqual(ctx.exception.rc, 1)
        self.assertEqual(set(ctx.exception.failures), {str(self.apk)})
        for stem in ("test", "test2"):
            outdir = self.p / "work" / stem / "dynamic"
            self.assertTrue((outdir / "events.json").is_file(),
                            f"{stem} did not persist its dynamic evidence")
        self.assertEqual(calls["uninstalled"],
                         ["com.example.testapp", "com.example.testapp"])
        self.assertEqual(calls["cleared"], 1)

    def test_interrupt_stops_the_stage_after_saving(self):
        # A Ctrl-C outside the guarded sections stops the whole stage, but never
        # without the evidence and the cleanup.  The agent never loaded, so the
        # attached pid is recorded as an uninstrumented coverage gap alongside
        # the event the script callback delivered before the interrupt.
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls, interrupt=True):
            with self.assertRaises(KeyboardInterrupt):
                D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
        outdir = self.p / "work" / "test" / "dynamic"
        events = C.read_json(outdir / "events.json")
        self.assertEqual(len(events), 2)
        gap = [e for e in events if (e.get("data") or {}).get("event") == "uninstrumented_child_process"]
        self.assertEqual(len(gap), 1)
        self.assertEqual(gap[0]["data"]["pid"], 4242)
        self.assertEqual(calls["cleared"], 1)
        self.assertEqual(calls["uninstalled"], ["com.example.testapp"])

    def test_happy_path_writes_artifacts_and_cleans_up(self):
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls):
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
        self.assertEqual(rc, 0)
        outdir = self.p / "work" / "test" / "dynamic"
        self.assertTrue((outdir / "events.json").is_file())
        self.assertEqual(calls["cleared"], 1)
        self.assertEqual(calls["uninstalled"], ["com.example.testapp"])

    def test_uninstall_after_can_be_disabled(self):
        cfg = dict(self.cfg, dynamic={"uninstall_after": False})
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls):
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=cfg)
        self.assertEqual(rc, 0)
        self.assertEqual(calls["uninstalled"], [])
        # the proxy is still cleared: that cleanup is not optional
        self.assertEqual(calls["cleared"], 1)

    def test_script_load_failure_does_not_mark_main_pid_instrumented(self):
        # The agent crashed at load: the frida session attached, but the main
        # pid was never instrumented.  It must stay out of instrumented_pids
        # (surfacing as an uninstrumented-process gap) and the persisted
        # runtime record must say the agent never loaded.
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls, crash=True):
            with self.assertRaises(C.StageFailure):
                D.run([self.apk], duration=0, cfg=self.cfg)
        doc = C.read_json(self.p / "work" / "test" / "dynamic" / "findings.json")
        pc = doc["process_coverage"]
        self.assertEqual(pc["instrumented_pids"], [])
        self.assertIn(4242, [p["pid"] for p in pc["observed_processes"]])
        self.assertIn(4242, [p["pid"] for p in pc["uninstrumented_processes"]])
        rt = doc["runtime"]
        self.assertTrue(rt["attached"])
        self.assertFalse(rt["agent_loaded"])
        self.assertIsNone(rt["hooks_installed"])

    def test_runtime_states_persisted_on_success(self):
        # The full lifecycle record on a clean mocked run: attached, agent
        # loaded, spawn resumed, session detached, and the hook states derived
        # from the retained events (the fake emits a storage event but no
        # bootstrap heartbeat, so installation is honestly "unknown").
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls):
            rc = D.run([self.apk], duration=0, cfg=self.cfg)
        self.assertEqual(rc, 0)
        rt = C.read_json(self.p / "work" / "test" / "dynamic" / "findings.json")["runtime"]
        self.assertTrue(rt["attached"])
        self.assertEqual(rt["mode"], "spawn")
        self.assertTrue(rt["agent_loaded"])
        self.assertTrue(rt["resumed"])
        self.assertTrue(rt["detached"])
        self.assertIsNone(rt["hooks_installed"])
        self.assertTrue(rt["hooks_fired"])
        self.assertNotIn("proxy", rt)

    def test_proxy_export_success_state_is_persisted(self):
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls):
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
        self.assertEqual(rc, 0)
        proxy = C.read_json(self.p / "work" / "test" / "dynamic" / "findings.json")["runtime"]["proxy"]
        self.assertTrue(proxy["requested"])
        self.assertEqual(proxy["engine"], "zap")
        self.assertTrue(proxy["applied"])
        self.assertTrue(proxy["exported"])
        self.assertNotIn("error", proxy)

    def test_proxy_export_failure_is_an_error_not_no_traffic(self):
        # export_capture returning False must persist an explicit proxy error;
        # the stage still succeeds (a failed export is recorded, not fatal).
        import contextlib

        calls = {"uninstalled": [], "cleared": 0}
        with contextlib.ExitStack() as stack:
            for p_ in self._run_mocks(calls):
                stack.enter_context(p_)
            stack.enter_context(mock.patch.object(Z, "export_capture", return_value=False))
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
        self.assertEqual(rc, 0)
        proxy = C.read_json(self.p / "work" / "test" / "dynamic" / "findings.json")["runtime"]["proxy"]
        self.assertTrue(proxy["requested"])
        self.assertTrue(proxy["applied"])
        self.assertFalse(proxy["exported"])
        self.assertTrue(proxy.get("error"))

    def test_proxy_unavailable_state_is_persisted(self):
        # A requested proxy that never came up must stay visible as
        # requested-but-not-applied with the reason, never as a clean
        # proxy-less run.
        import contextlib

        calls = {"uninstalled": [], "cleared": 0}
        with contextlib.ExitStack() as stack:
            for p_ in self._run_mocks(calls):
                stack.enter_context(p_)
            stack.enter_context(mock.patch.object(
                Z, "start", side_effect=C.StageUnavailable("no zap.sh")))
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
        self.assertEqual(rc, 0)
        proxy = C.read_json(self.p / "work" / "test" / "dynamic" / "findings.json")["runtime"]["proxy"]
        self.assertTrue(proxy["requested"])
        self.assertFalse(proxy["applied"])
        self.assertFalse(proxy["exported"])
        self.assertIn("unavailable", proxy.get("error", ""))

    def test_runtime_states_surface_in_dynamic_coverage(self):
        from lib import coverage as COV

        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls):
            D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
        status = COV.stage_status(self.p / "work" / "test")
        rt = status["dynamic"]["dynamic_coverage"]["runtime"]
        self.assertTrue(rt["attached"])
        self.assertTrue(rt["agent_loaded"])
        self.assertTrue(rt["hooks_fired"])
        self.assertTrue(rt["proxy"]["exported"])

    def test_install_failure_still_clears_proxy(self):
        # A target skipped before instrumentation must not leave the emulator
        # pointing at the audit proxy.
        import contextlib
        calls = {"uninstalled": [], "cleared": 0}
        with contextlib.ExitStack() as stack:
            for p_ in self._run_mocks(calls):
                stack.enter_context(p_)
            # applied after the base patches so the install fails
            stack.enter_context(mock.patch.object(DEV, "pkg_installed", return_value=False))
            stack.enter_context(mock.patch.object(DEV, "install", return_value=False))
            with self.assertRaises(C.StageFailure) as ctx:
                D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
        self.assertEqual(set(ctx.exception.failures), {str(self.apk)})
        self.assertIn("install failed", ctx.exception.failures[str(self.apk)])
        self.assertEqual(calls["cleared"], 1)
        self.assertEqual(calls["uninstalled"], [])

    def test_install_failure_raises_stage_failure_and_records_error_in_manifest(self):
        # Single-target install failure raises StageFailure naming the target and
        # records error in run_manifest.json; multi-target install failure still
        # runs remaining targets and skips uninstall for the target that never
        # installed.
        import contextlib
        second = self.p / "test2.apk"
        second.write_bytes(b"")
        calls = {"uninstalled": [], "cleared": 0}
        with contextlib.ExitStack() as stack:
            for p_ in self._run_mocks(calls):
                stack.enter_context(p_)
            stack.enter_context(mock.patch.object(DEV, "pkg_installed", return_value=False))
            stack.enter_context(mock.patch.object(DEV, "install", side_effect=[False, True]))
            with self.assertRaises(C.StageFailure) as ctx:
                D.run([self.apk, second], duration=0, via_proxy=False, cfg=self.cfg)
        self.assertEqual(set(ctx.exception.failures), {str(self.apk)})
        self.assertFalse((self.p / "work" / "test" / "dynamic" / "findings.json").exists())
        self.assertTrue((self.p / "work" / "test2" / "dynamic" / "findings.json").is_file())
        self.assertEqual(calls["uninstalled"], ["com.example.testapp"])

        # Via CLI._run_dynamic_stage, install failure records status='error' in run_manifest.json.
        with contextlib.ExitStack() as stack:
            for p_ in self._run_mocks({"uninstalled": [], "cleared": 0}):
                stack.enter_context(p_)
            stack.enter_context(mock.patch.object(DEV, "pkg_installed", return_value=False))
            stack.enter_context(mock.patch.object(DEV, "install", return_value=False))
            rc_stage, _ = A._run_dynamic_stage(
                D,
                [self.apk],
                pkg=None,
                duration=0,
                opts=None,
                via_proxy=False,
                cfg=C.as_config(self.cfg),
                strict=False,
            )
        self.assertEqual(rc_stage, 1)
        manifest = C.load_run_manifest(self.p / "work" / "test")
        self.assertEqual(manifest["dynamic"]["status"], "error")

    def test_no_proxy_leaves_no_residue(self):
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls):
            rc = D.run([self.apk], duration=0, via_proxy=False, cfg=self.cfg)
        self.assertEqual(rc, 0)
        self.assertEqual(calls["cleared"], 0)
        self.assertEqual(calls["uninstalled"], ["com.example.testapp"])

    def test_proxy_defaults_to_unified_zap_port_8090(self):
        # Default config unifies ZAP API and passive proxy on port 8090.
        calls = {"uninstalled": [], "cleared": 0}
        for cfg in (self.cfg, C.load_config()):
            local_cfg = dict(cfg)
            local_cfg["paths"] = {"work": str(self.p / "work")}
            with self._enter(calls):
                rc = D.run([self.apk], duration=0, via_proxy=True, cfg=local_cfg)
                self.assertEqual(rc, 0)
                self.assertTrue(Z.set_proxy_on_device.called)
                args, kwargs = Z.set_proxy_on_device.call_args
                self.assertEqual(kwargs.get("port", args[-1] if len(args) > 1 else None), 8090)

    def test_proxy_uses_proxy_port_not_api_port(self):
        # When zap.proxy_port is explicitly overridden separately from zap.port,
        # dynamic --proxy must target zap.proxy_port, not the API port.
        calls = {"uninstalled": [], "cleared": 0}
        cfg = dict(self.cfg, zap={"port": 8090, "proxy_port": 8085})
        with self._enter(calls):
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=cfg)
            self.assertEqual(rc, 0)
            self.assertTrue(Z.set_proxy_on_device.called)
            args, kwargs = Z.set_proxy_on_device.call_args
            self.assertEqual(kwargs.get("port", args[-1] if len(args) > 1 else None), 8085)

    def test_zap_start_and_dynamic_proxy_target_same_port_across_configs(self):
        # Under default config, zap.port-only override, and explicit zap.proxy_port
        # override, zap.start() and dynamic --proxy must target the exact same proxy port.
        cases = [
            ("default", C.load_config(), 8090, 8090),
            ("port_only_override", {"paths": {"work": str(self.p / "work")}, "zap": {"port": 9090}}, 9090, 9090),
            ("split_proxy_override", {"paths": {"work": str(self.p / "work")}, "zap": {"port": 9090, "proxy_port": 9091}}, 9090, 9091),
        ]
        for name, base_cfg, expected_api, expected_proxy in cases:
            with self.subTest(case=name):
                cfg = dict(base_cfg)
                cfg["paths"] = {"work": str(self.p / "work")}
                cfg["tools"] = {"zap_sh": "/bin/zap.sh"}
                cmd_run = []
                props_written = {}

                class FakePath:
                    def exists(self):
                        return True

                    def __str__(self):
                        return "/bin/zap.sh"

                class FakeResp:
                    def __init__(self, status_code=200, text='{"version":"2.17.0"}', data=None):
                        self.status_code = status_code
                        self.text = text
                        self._data = data if data is not None else {}

                    def json(self):
                        return self._data

                get_calls = {"version": 0}

                def fake_get(url, params=None, headers=None, timeout=None):
                    if url.endswith("/core/view/version/"):
                        get_calls["version"] += 1
                        if get_calls["version"] == 1:
                            raise ConnectionError("not yet running")
                        return FakeResp(200, '{"version":"2.17.0"}')
                    if url.endswith("/network/view/getLocalServers/"):
                        servers = (
                            [{"address": "127.0.0.1", "port": expected_proxy, "proxy": True, "api": False, "enabled": True}]
                            if expected_proxy != expected_api else []
                        )
                        return FakeResp(200, data={"getLocalServers": servers})
                    return FakeResp(200, data={})

                def fake_popen(cmd, **kwargs):
                    cmd_run.append(cmd)
                    props_written["text"] = Z.config_file().read_text()
                    return mock.MagicMock()

                reach_calls = {"n": 0}

                def fake_reach(host=None, port=None, **kwargs):
                    reach_calls["n"] += 1
                    # First probe happens before Popen when expected_proxy != expected_api.
                    if expected_proxy != expected_api and reach_calls["n"] == 1:
                        return False
                    return True

                calls = {"uninstalled": [], "cleared": 0}
                with tempfile.TemporaryDirectory() as ztd, \
                     mock.patch.object(C, "ROOT", Path(ztd)), \
                     mock.patch.object(Z, "Path", return_value=FakePath()), \
                     mock.patch("subprocess.Popen", side_effect=fake_popen), \
                     mock.patch("requests.get", side_effect=fake_get), \
                     mock.patch.object(Z, "is_proxy_reachable", side_effect=fake_reach), \
                     mock.patch("time.sleep", return_value=None):
                    rc_start = Z.start(cfg=cfg)
                    self.assertEqual(rc_start, 0)

                self.assertEqual(len(cmd_run), 1)
                port_idx = cmd_run[0].index("-port") + 1
                self.assertEqual(int(cmd_run[0][port_idx]), expected_api)
                if expected_proxy != expected_api:
                    self.assertIn(f"network.localServers.servers.server(0).port={expected_proxy}", props_written["text"])
                else:
                    self.assertNotIn("network.localServers.servers.server(0)", props_written["text"])

                with self._enter(calls):
                    rc_dyn = D.run([self.apk], duration=0, via_proxy=True, cfg=cfg)
                    self.assertEqual(rc_dyn, 0)
                    args, kwargs = Z.set_proxy_on_device.call_args
                    self.assertEqual(kwargs.get("port", args[-1] if len(args) > 1 else None), expected_proxy)

    def test_unreachable_proxy_warns_and_skips_device_proxy(self):
        calls = {"uninstalled": [], "cleared": 0}
        warnings = []
        with self._enter(calls), \
                mock.patch.object(Z, "is_proxy_reachable", return_value=False), \
                mock.patch.object(C, "warn", side_effect=warnings.append):
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
            self.assertEqual(rc, 0)
            self.assertFalse(Z.set_proxy_on_device.called)
            self.assertFalse(Z.export_capture.called)
        self.assertEqual(calls["cleared"], 0)
        self.assertTrue(any("not reachable" in w for w in warnings), warnings)

    def test_frida_get_device_failure_still_restores_or_clears_proxy(self):
        # If frida.get_device fails after set_proxy_on_device, finally still restores/clears.
        calls = {"uninstalled": [], "cleared": 0}
        broken_frida = mock.MagicMock()
        broken_frida.get_device.side_effect = RuntimeError("frida device disappeared")

        with self._enter(calls), \
                mock.patch.dict(sys.modules, {"frida": broken_frida}):
            with self.assertRaises(RuntimeError):
                D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
            self.assertTrue(Z.set_proxy_on_device.called)
        self.assertEqual(calls["cleared"], 1)

        # When a prior device http_proxy existed, restore it instead of clearing.
        adb_puts = []

        def fake_adb_existing(*args, **kwargs):
            if "get" in args and "http_proxy" in args:
                return CompletedProcess(list(args), 0, "10.0.2.2:8888\n", "")
            if "put" in args and "http_proxy" in args:
                adb_puts.append(args)
            return CompletedProcess(list(args), 0, "", "")

        calls2 = {"uninstalled": [], "cleared": 0}
        with self._enter(calls2), \
                mock.patch.object(DEV, "adb", side_effect=fake_adb_existing), \
                mock.patch.dict(sys.modules, {"frida": broken_frida}):
            with self.assertRaises(RuntimeError):
                D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
            self.assertTrue(Z.set_proxy_on_device.called)
        self.assertEqual(calls2["cleared"], 0)
        self.assertTrue(any("10.0.2.2:8888" in a for a in adb_puts), adb_puts)

    def test_empty_apks_does_not_touch_device_proxy(self):
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls):
            rc = D.run([], duration=0, via_proxy=True, cfg=self.cfg)
            self.assertEqual(rc, 1)
            self.assertFalse(Z.set_proxy_on_device.called)
        self.assertEqual(calls["cleared"], 0)

    def test_unreadable_prior_proxy_skips_modifying_device_proxy(self):
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls), \
                mock.patch.object(Z, "get_proxy_on_device", return_value=None), \
                mock.patch.object(Z, "restore_proxy_on_device") as mock_restore, \
                mock.patch.object(C, "warn") as mock_warn:
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
            self.assertEqual(rc, 0)
            self.assertFalse(Z.set_proxy_on_device.called)
            mock_restore.assert_not_called()
            self.assertTrue(any("could not read existing device http_proxy" in str(a) for call in mock_warn.call_args_list for a in call[0]))
        self.assertEqual(calls["cleared"], 0)

    def test_failed_set_proxy_restores_prior_proxy_and_skips_proxy(self):
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls), \
                mock.patch.object(Z, "get_proxy_on_device", return_value="10.0.2.2:8888"), \
                mock.patch.object(Z, "set_proxy_on_device", return_value=False), \
                mock.patch.object(Z, "restore_proxy_on_device", return_value=True) as mock_restore:
            rc = D.run([self.apk], duration=0, via_proxy=True, cfg=self.cfg)
            self.assertEqual(rc, 0)
            mock_restore.assert_called_once_with("emulator-5554", "10.0.2.2:8888")
        self.assertEqual(calls["cleared"], 0)

    def test_unpersistable_events_fail_the_stage(self):
        # If nothing can be persisted, the stage must declare the failure
        # (StageFailure naming the target) so the manifest records it as an
        # error rather than a clean run.
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls), \
                mock.patch.object(D, "_persist", side_effect=OSError("disk full")):
            with self.assertRaises(C.StageFailure) as ctx:
                D.run([self.apk], duration=0, via_proxy=False, cfg=self.cfg)
        self.assertEqual(set(ctx.exception.failures), {str(self.apk)})
        self.assertIn("persisted", ctx.exception.failures[str(self.apk)])

    def test_partially_persisted_results_fail_the_stage(self):
        # A summary marked partial (findings or observations could not be
        # written) must not be reported as a clean run either.
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls), \
                mock.patch.object(D, "_persist",
                                  return_value={"findings": [], "counts": {},
                                                "skipped_events": 0,
                                                "partial": True}):
            with self.assertRaises(C.StageFailure) as ctx:
                D.run([self.apk], duration=0, via_proxy=False, cfg=self.cfg)
        self.assertEqual(set(ctx.exception.failures), {str(self.apk)})
        self.assertIn("partially persisted", ctx.exception.failures[str(self.apk)])

    def test_skipped_events_do_not_fail_the_stage(self):
        # Graceful skipping of malformed events is not a persistence failure:
        # the run completed, so the stage stays green.
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls), \
                mock.patch.object(D, "_persist",
                                  return_value={"findings": [], "counts": {},
                                                "skipped_events": 1}):
            rc = D.run([self.apk], duration=0, via_proxy=False, cfg=self.cfg)
        self.assertEqual(rc, 0)

    def test_observation_window_is_not_silently_capped(self):
        # A requested duration above the former cap is honoured in full and
        # announced, never truncated without a word.
        calls = {"uninstalled": [], "cleared": 0}
        slept = []
        warns = []
        with self._enter(calls), \
                mock.patch("time.sleep", side_effect=lambda s: slept.append(s)), \
                mock.patch.object(C, "warn", side_effect=lambda msg="": warns.append(msg)):
            D.run([self.apk], duration=2000, via_proxy=False, cfg=self.cfg)
        self.assertIn(2000, slept)
        self.assertNotIn(1800, slept)
        self.assertTrue(any("observation window is 2000s" in w for w in warns))

    def test_default_clears_data_and_no_clear_preserves_session_and_install(self):
        # Default behaviour still calls pm clear and uninstall_after=True;
        # --no-clear (no_clear=True) or dynamic.clear_data=False skips both
        # pm clear and uninstall so logged-in sessions survive across runs.
        calls_default = {"uninstalled": [], "cleared": 0}
        with self._enter(calls_default) as stack:
            m_clear = stack.enter_context(mock.patch.object(DEV, "clear_data"))
            rc = D.run([self.apk], duration=0, via_proxy=False, cfg=self.cfg)
        self.assertEqual(rc, 0)
        m_clear.assert_called_once_with("emulator-5554", "com.example.testapp")
        self.assertEqual(calls_default["uninstalled"], ["com.example.testapp"])

        calls_noclear = {"uninstalled": [], "cleared": 0}
        with self._enter(calls_noclear) as stack:
            m_clear = stack.enter_context(mock.patch.object(DEV, "clear_data"))
            rc = D.run([self.apk], duration=0, via_proxy=False, cfg=self.cfg, no_clear=True)
        self.assertEqual(rc, 0)
        m_clear.assert_not_called()
        self.assertEqual(calls_noclear["uninstalled"], [])
        fdoc = C.read_json(self.p / "work" / "test" / "dynamic" / "findings.json")
        self.assertFalse(fdoc["exercise_coverage"]["clear_data"])

        calls_cfg = {"uninstalled": [], "cleared": 0}
        cfg_keep = dict(self.cfg, dynamic={"uninstall_after": True, "clear_data": False})
        with self._enter(calls_cfg) as stack:
            m_clear = stack.enter_context(mock.patch.object(DEV, "clear_data"))
            rc = D.run([self.apk], duration=0, via_proxy=False, cfg=cfg_keep)
        self.assertEqual(rc, 0)
        m_clear.assert_not_called()
        self.assertEqual(calls_cfg["uninstalled"], [])

    def test_cli_dynamic_and_all_accept_no_clear_and_exercise_flags(self):
        parser = A.build_parser()
        for cmd_prefix in (["dynamic"], ["all", "--with-dynamic"]):
            args_bare = parser.parse_args([*cmd_prefix, "--no-clear", "--exercise"])
            self.assertTrue(args_bare.no_clear)
            self.assertEqual(args_bare.exercise, "full")

            for mode in ("none", "components", "ui", "full"):
                args_mode = parser.parse_args([*cmd_prefix, "--exercise", mode])
                self.assertEqual(args_mode.exercise, mode)

        cfg_file = self.p / "cli_cfg.json"
        C.write_json(cfg_file, {"paths": {"apks": str(self.p), "work": str(self.p / "work"), "reports": str(self.p / "reports")}})
        with mock.patch("lib.dynamic.run", return_value=0) as m_dyn:
            rc = A.main([
                "dynamic", "--config", str(cfg_file), "--apk", str(self.apk),
                "--duration", "5", "--no-clear", "--exercise", "components",
            ])
        self.assertEqual(rc, 0)
        m_dyn.assert_called_once()
        self.assertTrue(m_dyn.call_args.kwargs.get("no_clear"))
        self.assertEqual(m_dyn.call_args.kwargs.get("exercise"), "components")

    def test_dynamic_config_validation_for_clear_data_and_exercise(self):
        cfg = C.load_config()
        # Default OFF: on Android 15 emulators the child-added attach wedges
        # frida-server's dispatcher (isolated renderers AND app-uid forks),
        # freezing the target for the rest of the window; enable only where
        # the host+image pair is proven.
        self.assertFalse(cfg["dynamic"]["enable_child_gating"])
        self.assertTrue(cfg["dynamic"]["clear_data"])
        self.assertEqual(cfg["dynamic"]["exercise"], "none")
        self.assertEqual(C.validate_config(cfg), [])

        for mode in ("none", "components", "ui", "full"):
            self.assertEqual(C.validate_config({"dynamic": {"exercise": mode, "clear_data": False}}), [])

        with mock.patch.object(C, "warn"):
            warns = C.validate_config({
                "dynamic": {
                    "exercise": "aggressive",
                    "exercise_max_components": 0,
                    "exercise_ui_steps": -1,
                    "exercise_monkey_events": -5,
                }
            })
            upper_warns = C.validate_config({
                "dynamic": {
                    "exercise_max_components": 999,
                    "exercise_ui_steps": 500,
                    "exercise_monkey_events": 1000000,
                }
            })
        self.assertTrue(any("invalid dynamic.exercise" in w for w in warns), warns)
        self.assertTrue(any("dynamic.exercise_max_components" in w for w in warns), warns)
        self.assertTrue(any("dynamic.exercise_ui_steps" in w for w in warns), warns)
        self.assertTrue(any("dynamic.exercise_monkey_events" in w for w in warns), warns)
        self.assertTrue(any("exercise_max_components must be at most 200" in w for w in upper_warns), upper_warns)
        self.assertTrue(any("exercise_ui_steps must be at most 100" in w for w in upper_warns), upper_warns)
        self.assertTrue(any("exercise_monkey_events must be at most 500" in w for w in upper_warns), upper_warns)
        self.assertEqual(
            D._positive_bound(999, D.DEFAULT_EXERCISE_MAX_COMPONENTS, minimum=1, maximum=D.MAX_EXERCISE_COMPONENTS),
            D.MAX_EXERCISE_COMPONENTS,
        )
        self.assertEqual(
            D._positive_bound(1000000, D.DEFAULT_EXERCISE_MONKEY_EVENTS, minimum=0, maximum=D.MAX_EXERCISE_MONKEY_EVENTS),
            D.MAX_EXERCISE_MONKEY_EVENTS,
        )

    def test_exerciser_components_launches_activities_deeplinks_and_broadcasts_safely(self):
        pkg = "com.example.testapp"
        wd = self.p / "work" / pkg
        wd.mkdir(parents=True)
        (wd / "apk.path").write_text(str(self.apk), encoding="utf-8")
        C.write_json(wd / "inventory.json", {
            "package": pkg,
            "badging": {"lines": {"launchable-activity": ["name='.MainActivity'"], "targetSdkVersion": ["33"]}},
        })
        C.write_json(wd / "static.json", {
            "package": pkg,
            "manifest": {
                "sdk": {"targetSdkVersion": "33"},
                "permissions_declared": [
                    {"name": f"{pkg}.SIG_PERM", "protectionLevel": "signature"},
                ],
                "components": [
                    {
                        "tag": "activity",
                        "name": ".MainActivity",
                        "exported": True,
                        "exported_attr": "true",
                        "has_filters": True,
                        "intent_filters": [{
                            "actions": ["android.intent.action.MAIN"],
                            "categories": ["android.intent.category.LAUNCHER"],
                            "data_entries": [],
                            "has_data": False,
                        }],
                    },
                    {
                        "tag": "activity",
                        "name": ".ProfileActivity",
                        "exported": True,
                        "exported_attr": "true",
                        "has_filters": False,
                        "intent_filters": [],
                    },
                    {
                        "tag": "activity",
                        "name": ".DisabledActivity",
                        "exported": True,
                        "exported_attr": "true",
                        "enabled": False,
                        "enabled_attr": "false",
                        "intent_filters": [],
                    },
                    {
                        "tag": "activity",
                        "name": ".InternalActivity",
                        "exported": False,
                        "exported_attr": "false",
                        "intent_filters": [],
                    },
                    {
                        "tag": "activity",
                        "name": ".ImplicitSdk33Activity",
                        "exported": True,
                        "exported_attr": None,
                        "has_filters": True,
                        "intent_filters": [{"actions": ["com.example.OPEN"], "categories": [], "data_entries": []}],
                    },
                    {
                        "tag": "activity",
                        "name": ".PermDeniedActivity",
                        "exported": True,
                        "exported_attr": "true",
                        "intent_filters": [],
                    },
                    {
                        "tag": "activity",
                        "name": ".Evil;rm -rf /",
                        "exported": True,
                        "exported_attr": "true",
                        "intent_filters": [],
                    },
                    {
                        "tag": "activity",
                        "name": ".DeepLinkActivity",
                        "exported": True,
                        "exported_attr": "true",
                        "has_filters": True,
                        "intent_filters": [
                            {
                                "actions": ["android.intent.action.VIEW"],
                                "categories": ["android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"],
                                "data_entries": [
                                    {"scheme": "myapp", "host": "open"},
                                    {"pathPrefix": "/item"},
                                    {"scheme": "javascript", "host": "bad"},
                                ],
                                "has_data": True,
                            },
                            {
                                "actions": ["android.intent.action.VIEW"],
                                "categories": ["android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"],
                                "data_entries": [
                                    {"scheme": "https", "host": "app.example.com", "pathPrefix": "/cb"},
                                ],
                                "has_data": True,
                            },
                        ],
                    },
                    {
                        "tag": "receiver",
                        "name": ".SyncReceiver",
                        "exported": True,
                        "exported_attr": "true",
                        "has_filters": True,
                        "intent_filters": [
                            {
                                "actions": [
                                    "com.example.ACTION_SYNC",
                                    "android.intent.action.BOOT_COMPLETED",
                                ],
                                "categories": [],
                                "data_entries": [],
                            }
                        ],
                    },
                    {
                        "tag": "receiver",
                        "name": ".SigProtectedReceiver",
                        "exported": True,
                        "exported_attr": "true",
                        "permission": f"{pkg}.SIG_PERM",
                        "intent_filters": [{"actions": ["com.example.SIG_ACT"], "data_entries": []}],
                    },
                ],
            },
        })

        adb_calls = []

        def fake_adb(*args, **kwargs):
            adb_calls.append(args)
            if "pidof" in args:
                return CompletedProcess(list(args), 0, "4242\n", "")
            if "dumpsys" in args:
                return CompletedProcess(list(args), 0, f"mResumedActivity: ActivityRecord{{1 u0 {pkg}/.MainActivity t1}}\n", "")
            if "am" in args and "start" in args and any("PermDeniedActivity" in str(a) for a in args):
                return CompletedProcess(list(args), 0, "", "java.lang.SecurityException: Permission Denial")
            return CompletedProcess(list(args), 0, "", "")

        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls) as stack:
            stack.enter_context(mock.patch.object(DEV, "adb", side_effect=fake_adb))
            rc = D.run([self.apk], pkg=pkg, duration=0, via_proxy=False, cfg=self.cfg, exercise="components")

        self.assertEqual(rc, 0)
        # Evil shell-injection component must never reach adb
        self.assertFalse(any("Evil" in " ".join(map(str, c)) for c in adb_calls))
        # Protected system broadcast must never be broadcast
        self.assertFalse(any("BOOT_COMPLETED" in " ".join(map(str, c)) for c in adb_calls))
        # Disallowed javascript scheme must never be launched
        self.assertFalse(any("javascript://" in " ".join(map(str, c)) for c in adb_calls))

        joined_cmds = [" ".join(map(str, c)) for c in adb_calls]
        self.assertTrue(any(f"am start -n {pkg}/{pkg}.ProfileActivity" in c for c in joined_cmds))
        self.assertTrue(any("am start -a android.intent.action.VIEW -d myapp://open/item" in c and f"-n {pkg}/{pkg}.DeepLinkActivity" in c for c in joined_cmds))
        self.assertTrue(any("am start -a android.intent.action.VIEW -d https://app.example.com/cb" in c and f"-n {pkg}/{pkg}.DeepLinkActivity" in c for c in joined_cmds))
        self.assertTrue(any(f"am broadcast -a com.example.ACTION_SYNC -n {pkg}/{pkg}.SyncReceiver" in c for c in joined_cmds))

        fdoc = C.read_json(wd / "dynamic" / "findings.json")
        ex_cov = fdoc["exercise_coverage"]
        self.assertEqual(ex_cov["mode"], "components")
        self.assertEqual(ex_cov["source"], "static.json")
        cnt = ex_cov["counts"]
        self.assertEqual(cnt["activities_exercised"], 2)  # ProfileActivity + DeepLinkActivity
        self.assertEqual(cnt["deeplinks_exercised"], 2)   # myapp://open/item + https://app.example.com/cb
        self.assertEqual(cnt["broadcasts_exercised"], 1)  # com.example.ACTION_SYNC
        skip_reasons = {(s["target"], s["reason"]) for s in ex_cov["skipped"]}
        self.assertIn((f"{pkg}.MainActivity", "main_launcher_already_running"), skip_reasons)
        self.assertIn((f"{pkg}.DisabledActivity", "disabled"), skip_reasons)
        self.assertIn((f"{pkg}.InternalActivity", "not_exported"), skip_reasons)
        self.assertIn((f"{pkg}.ImplicitSdk33Activity", "implicit_export_blocked_sdk31"), skip_reasons)
        self.assertIn((f"{pkg}.PermDeniedActivity", "permission_denied"), skip_reasons)
        self.assertIn((f"{pkg}.SigProtectedReceiver", "permission_signature_protected"), skip_reasons)
        self.assertIn((f"{pkg}.SyncReceiver:android.intent.action.BOOT_COMPLETED", "protected_system_action"), skip_reasons)

    def test_exerciser_ui_uiautomator_and_monkey_confined_to_package(self):
        pkg = "com.example.testapp"
        wd = self.p / "work" / pkg
        wd.mkdir(parents=True)
        (wd / "apk.path").write_text(str(self.apk), encoding="utf-8")
        C.write_json(wd / "inventory.json", {
            "package": pkg,
            "badging": {"lines": {"launchable-activity": ["name='.MainActivity'"]}},
        })
        secret_pw = "SuperSecretPassword123!"
        ui_xml = f"""<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node package="com.android.systemui" resource-id="com.android.systemui:id/clock" text="12:00" clickable="true" enabled="true" bounds="[0,0][150,60]" />
  <node package="com.android.settings" resource-id="com.android.settings:id/wifi" text="Wi-Fi" clickable="true" enabled="true" bounds="[10,100][200,180]" />
  <node package="{pkg}" resource-id="{pkg}:id/btn_logout" text="Log out" clickable="true" enabled="true" bounds="[10,200][300,260]" />
  <node package="{pkg}" resource-id="{pkg}:id/et_pass" class="android.widget.EditText" password="true" text="{secret_pw}" clickable="true" enabled="true" bounds="[10,300][300,360]" />
  <node package="{pkg}" resource-id="{pkg}:id/btn_profile" class="android.widget.Button" text="Profile" clickable="true" enabled="true" bounds="[100,400][300,500]" />
</hierarchy>"""

        adb_calls = []
        state = {"tapped_profile": False, "chrome_once": False}

        def fake_adb(*args, **kwargs):
            adb_calls.append(args)
            if "pidof" in args:
                return CompletedProcess(list(args), 0, "4242\n", "")
            if "dumpsys" in args:
                # Right after tapping Profile, simulate an external redirect to Chrome
                if state["tapped_profile"] and not state["chrome_once"]:
                    state["chrome_once"] = True
                    return CompletedProcess(list(args), 0, "topResumedActivity=ActivityRecord{1 u0 com.android.chrome/.Main t2}\n", "")
                return CompletedProcess(list(args), 0, f"topResumedActivity=ActivityRecord{{1 u0 {pkg}/.MainActivity t1}}\n", "")
            if "uiautomator" in args and "dump" in args:
                return CompletedProcess(list(args), 0, "UI hierchary dumped", "")
            if "cat" in args:
                return CompletedProcess(list(args), 0, ui_xml, "")
            if "input" in args and "tap" in args:
                if args[-2:] == ("200", "450"):
                    state["tapped_profile"] = True
                return CompletedProcess(list(args), 0, "", "")
            if "monkey" in args:
                return CompletedProcess(list(args), 0, "Events injected: 10", "")
            return CompletedProcess(list(args), 0, "", "")

        cfg = dict(self.cfg, dynamic={
            "uninstall_after": False,
            "exercise": "ui",
            "exercise_ui_steps": 4,
            "exercise_monkey_events": 10,
        })
        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls) as stack:
            stack.enter_context(mock.patch.object(DEV, "adb", side_effect=fake_adb))
            rc = D.run([self.apk], pkg=pkg, duration=0, via_proxy=False, cfg=cfg)

        self.assertEqual(rc, 0)
        tap_cmds = [c for c in adb_calls if "input" in c and "tap" in c]
        # Only password field (masked label) and Profile button belong to pkg and are safe
        self.assertTrue(any(c[-2:] == ("200", "450") for c in tap_cmds))
        # SystemUI (75, 30), Settings (105, 140), and Logout (155, 230) must NEVER be tapped
        for forbidden_xy in (("75", "30"), ("105", "140"), ("155", "230")):
            self.assertFalse(any(c[-2:] == forbidden_xy for c in tap_cmds), f"tapped forbidden {forbidden_xy}")

        # Monkey must be strictly constrained to pkg with syskeys=0 and motion=0
        monkey_cmds = [c for c in adb_calls if "monkey" in c and "--pct-syskeys" in c]
        self.assertEqual(len(monkey_cmds), 1)
        m_str = " ".join(monkey_cmds[0])
        self.assertIn(f"-p {pkg}", m_str)
        self.assertIn("--pct-touch 100", m_str)
        self.assertIn("--pct-appswitch 0", m_str)
        self.assertIn("--pct-syskeys 0", m_str)
        self.assertIn("--pct-motion 0", m_str)
        self.assertIn("--pct-anyevent 0", m_str)
        self.assertIn("--pct-majornav 0", m_str)

        # Temp UI dump must be cleaned up on device
        self.assertTrue(any("rm" in c and D._UIDUMP_DEVICE_PATH in c for c in adb_calls))

        fdoc = C.read_json(wd / "dynamic" / "findings.json")
        self.assertNotIn(secret_pw, json.dumps(fdoc))
        ex_cov = fdoc["exercise_coverage"]
        self.assertEqual(ex_cov["mode"], "ui")
        self.assertGreaterEqual(ex_cov["counts"]["ui_taps"], 1)
        self.assertEqual(ex_cov["counts"]["monkey_events"], 10)
        self.assertGreaterEqual(ex_cov["counts"]["off_package_recoveries"], 1)

    def test_exerciser_respects_component_cap_and_duration_budget(self):
        pkg = "com.example.capped"
        wd = self.p / "work" / pkg
        wd.mkdir(parents=True)
        (wd / "apk.path").write_text(str(self.apk), encoding="utf-8")
        C.write_json(wd / "inventory.json", {"package": pkg})
        C.write_json(wd / "static.json", {
            "package": pkg,
            "manifest": {
                "components": [
                    {"tag": "activity", "name": f".Act{i}", "exported": True, "exported_attr": "true", "intent_filters": []}
                    for i in range(5)
                ],
            },
        })
        plan = D._build_exercise_plan(wd, {"package": pkg}, pkg, max_components=2)
        self.assertEqual(len(plan["activities"]), 2)
        self.assertEqual(sum(1 for s in plan["pre_skipped"] if s["reason"] == "cap_reached"), 3)

        # Also check wall-clock deadline stops execution cleanly
        with mock.patch.object(D.D, "adb") as m_adb, \
             mock.patch("time.monotonic", return_value=1000.0):
            cov = D._exercise_target(
                "emulator-5554", wd, {"package": pkg}, pkg, None,
                mode="components", clear_data=True, cfg=C.as_config(self.cfg),
                deadline=999.0, step_delay=0.0,
            )
        m_adb.assert_not_called()
        self.assertTrue(any(s["reason"] == "duration_budget_reached" for s in cov["skipped"]))

    def test_exerciser_round_robin_cap_deeplink_fallback_and_interactive_deadline(self):
        pkg = "com.example.rr"
        wd = self.p / "work" / pkg
        wd.mkdir(parents=True)
        (wd / "apk.path").write_text(str(self.apk), encoding="utf-8")
        C.write_json(wd / "inventory.json", {"package": pkg})
        # 5 exported activities, 2 deeplinks, 2 broadcasts -> cap=4 must allocate round-robin
        C.write_json(wd / "static.json", {
            "package": pkg,
            "manifest": {
                "components": [
                    {"tag": "activity", "name": f".Act{i}", "exported": True, "exported_attr": "true", "intent_filters": []}
                    for i in range(5)
                ] + [
                    {
                        "tag": "activity",
                        "name": ".DlAct",
                        "exported": True,
                        "exported_attr": "true",
                        "intent_filters": [
                            {"actions": ["android.intent.action.VIEW"], "data_entries": [{"scheme": "myapp", "host": "a", "pathPattern": "/v[0-9]+/item.*"}]},
                            {"actions": ["android.intent.action.VIEW"], "data_entries": [{"scheme": "myapp", "host": "b", "path": "/second"}]},
                        ],
                    },
                    {
                        "tag": "receiver",
                        "name": ".RcOne",
                        "exported": True,
                        "exported_attr": "true",
                        "intent_filters": [{"actions": ["com.example.ONE", "com.example.TWO"], "data_entries": []}],
                    },
                ],
            },
        })
        plan = D._build_exercise_plan(wd, {"package": pkg}, pkg, max_components=4)
        self.assertEqual(len(plan["activities"]), 2)
        self.assertEqual(len(plan["deeplinks"]), 1)
        self.assertEqual(len(plan["broadcasts"]), 1)
        self.assertEqual(plan["deeplinks"][0]["uri"], "myapp://a/v1/itemtest")

        # Fallback manifest["deeplinks"] must filter out non-exported / signature-protected entries
        wd_fb = self.p / "work" / "com.example.fb"
        wd_fb.mkdir(parents=True)
        C.write_json(wd_fb / "static.json", {
            "package": "com.example.fb",
            "manifest": {
                "sdk": {"targetSdkVersion": "33"},
                "permissions_declared": [{"name": "com.example.fb.SIG", "protectionLevel": "signature"}],
                "components": [
                    {"tag": "activity", "name": ".PrivAct", "exported": False, "exported_attr": "false", "intent_filters": []},
                    {"tag": "activity", "name": ".SigAct", "exported": True, "exported_attr": "true", "permission": "com.example.fb.SIG", "intent_filters": []},
                    {"tag": "activity", "name": ".OpenAct", "exported": True, "exported_attr": "true", "intent_filters": []},
                ],
                "deeplinks": [
                    {"component": ".PrivAct", "type": "activity", "scheme": "myapp", "host": "priv"},
                    {"component": ".SigAct", "type": "activity", "scheme": "myapp", "host": "sig"},
                    {"component": ".OpenAct", "type": "activity", "scheme": "myapp", "host": "open"},
                ],
            },
        })
        plan_fb = D._build_exercise_plan(wd_fb, {"package": "com.example.fb"}, "com.example.fb")
        self.assertEqual([d["uri"] for d in plan_fb["deeplinks"]], ["myapp://open"])

        # Interactive TTY mode (duration=None) must pass a bounded deadline to _exercise_target
        class FakeTty:
            def isatty(self):
                return True

        seen_deadlines = []

        def fake_ex(*args, **kwargs):
            seen_deadlines.append(kwargs.get("deadline"))
            return D._empty_exercise_coverage(wd_fb, {}, pkg, mode="components", clear_data=True)

        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls) as stack:
            stack.enter_context(mock.patch.object(sys, "__stdin__", FakeTty()))
            stack.enter_context(mock.patch("builtins.input", return_value=""))
            stack.enter_context(mock.patch.object(D, "_exercise_target", side_effect=fake_ex))
            rc = D.run([self.apk], pkg="com.example.fb", duration=None, via_proxy=False, cfg=self.cfg, exercise="components")
        self.assertEqual(rc, 0)
        self.assertEqual(len(seen_deadlines), 1)
        self.assertIsNotNone(seen_deadlines[0])

    def test_run_quotes_untrusted_package_on_device_shell(self):
        """The package resolved from the APK manifest is untrusted data: the
        force-stop pre-spawn and every pidof poll must pass it to adb as one
        shlex.quote()-wrapped token, so device-shell metacharacters in a
        crafted manifest can never split the command or append another one."""
        hostile = "com.ex;id"
        quoted = shlex.quote(hostile)
        adb_calls: list[list[str]] = []

        def fake_adb(*args, **kwargs):
            adb_calls.append(list(args))
            if "pidof" in args:
                return CompletedProcess(list(args), 0, "4242\n", "")
            return CompletedProcess(list(args), 0, "", "")

        calls = {"uninstalled": [], "cleared": 0}
        with self._enter(calls) as stack:
            stack.enter_context(mock.patch.object(DEV, "adb", side_effect=fake_adb))
            stack.enter_context(mock.patch.object(INV, "package_of", return_value=hostile))
            rc = D.run([self.apk], duration=0, via_proxy=False, cfg=self.cfg)
        self.assertEqual(rc, 0)
        force_stops = [c for c in adb_calls if "force-stop" in c]
        self.assertEqual(len(force_stops), 1)
        self.assertEqual(force_stops[0][force_stops[0].index("force-stop") + 1], quoted)
        pidofs = [c for c in adb_calls if "pidof" in c]
        self.assertTrue(pidofs)
        for c in pidofs:
            self.assertEqual(c[c.index("pidof") + 1], quoted)


class TestDynamicZapCaptureIsolation(unittest.TestCase):
    """Per-target ZAP capture windows in one multi-target dynamic run.

    Two sequential targets share one daemon: each target's artefact must hold
    only its own window's alerts, carry its own capture identity under a
    common batch id, and a failed export must be recorded as an error marker
    that the coverage model refuses to credit.  The daemon is an in-memory
    fake; no device, tool, or network is touched.
    """

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()
        self.td = tempfile.TemporaryDirectory()
        self.p = Path(self.td.name)
        (self.p / "work").mkdir()
        self.cfg = {
            "paths": {"work": str(self.p / "work")},
            "dynamic": {"uninstall_after": True},
            "device": {},
        }
        self.apks = {}
        for pkg in ("com.alpha.app", "com.beta.app"):
            apk = self.p / f"{pkg}.apk"
            apk.write_bytes(b"")
            base = self.p / "work" / pkg
            base.mkdir()
            (base / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            C.write_json(base / "inventory.json", {"package": pkg, "sha256": "d" * 64})
            # The target's own endpoint evidence the export-time host-join
            # needs: without it nothing the proxy saw would be attributable.
            C.write_json(base / "static.json", {
                "package": pkg,
                "findings": [{"rule_id": "R", "severity": "low",
                              "evidence": f"https://{pkg}.example/v1",
                              "location": f"https://{pkg}.example/v1"}],
            })
            self.apks[pkg] = apk

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def _enter(self, calls, daemon):
        """Base dynamic-run mocks plus a requests-routed fake ZAP daemon.

        The real capture lifecycle (begin/end) runs against the fake daemon;
        a per-window alert is injected right after each window opens so the
        daemon looks like it observed each target's traffic.
        """

        def fake_adb(*args, **kwargs):
            if "pidof" in args:
                return CompletedProcess(list(args), 0, "4242\n", "")
            return CompletedProcess(list(args), 0, "", "")

        class FakeScript:
            def on(self, event, cb):
                pass

            def load(self):
                calls["loads"] = calls.get("loads", 0) + 1

            def detach(self):
                pass

        class FakeSession:
            def create_script(self, js):
                return FakeScript()

            def detach(self):
                pass

        class FakeDevice:
            def spawn(self, pkg):
                return 4242

            def attach(self, pid):
                return FakeSession()

            def resume(self, pid):
                pass

        fake_frida = SimpleNamespace(get_device=lambda serial, timeout=10: FakeDevice())
        real_begin = Z.begin_capture

        def begin_and_generate(*args, **kwargs):
            cap = real_begin(*args, **kwargs)
            pkg = (kwargs.get("target") or {}).get("package") or ""
            daemon.add_alert({
                "alert": f"{pkg} passive alert", "risk": "Medium",
                "url": f"https://{pkg}.example/x", "hostname": f"{pkg}.example",
            })
            return cap

        def fake_get(url, params=None, headers=None, timeout=None):
            return daemon.requests_get(url, params=params, timeout=timeout)

        return (
            mock.patch.object(DEV, "select_device", return_value="emulator-5554"),
            mock.patch.object(FS, "ensure_running", return_value=True),
            mock.patch.object(DEV, "pkg_installed", return_value=True),
            mock.patch.object(DEV, "install", return_value=True),
            mock.patch.object(DEV, "clear_data"),
            mock.patch.object(DEV, "adb", side_effect=fake_adb),
            mock.patch.object(DEV, "uninstall", return_value=True),
            mock.patch.object(Z, "start", return_value=0),
            mock.patch.object(Z, "config_passive"),
            mock.patch.object(Z, "is_proxy_reachable", return_value=True),
            mock.patch.object(Z, "set_proxy_on_device", return_value=True),
            mock.patch.object(Z, "begin_capture", side_effect=begin_and_generate),
            mock.patch.object(Z, "export_capture", wraps=Z.export_capture),
            mock.patch("requests.get", side_effect=fake_get),
            mock.patch("time.sleep"),
            mock.patch.dict(sys.modules, {"frida": fake_frida}),
        )

    def _zap_doc(self, pkg):
        return C.read_json(self.p / "work" / pkg / "dynamic" / "zap" / "zap_passive.json")

    def test_sequential_targets_get_isolated_windows_and_shared_batch(self):
        import contextlib

        from tests.test_zap import _FakeZapDaemon

        calls = {"loads": 0}
        with contextlib.ExitStack() as stack:
            for p_ in self._enter(calls, _FakeZapDaemon()):
                stack.enter_context(p_)
            rc = D.run(list(self.apks.values()), duration=0, via_proxy=True,
                       cfg=self.cfg)
            self.assertEqual(rc, 0)
        doc_a = self._zap_doc("com.alpha.app")
        doc_b = self._zap_doc("com.beta.app")
        self.assertEqual([a["alert"] for a in doc_a["alerts"]],
                         ["com.alpha.app passive alert"],
                         "target A's artefact must not contain target B's alerts")
        self.assertEqual([a["alert"] for a in doc_b["alerts"]],
                         ["com.beta.app passive alert"],
                         "target B's window must not inherit target A's alerts")
        cap_a, cap_b = doc_a["capture"], doc_b["capture"]
        self.assertEqual(cap_a["isolation"]["mode"], "clean_session")
        self.assertEqual(cap_b["isolation"]["mode"], "quarantined")
        self.assertEqual(cap_b["isolation"]["pre_existing_alerts"], 1)
        self.assertNotEqual(cap_a["capture_id"], cap_b["capture_id"])
        self.assertEqual(cap_a["batch_id"], cap_b["batch_id"])
        self.assertTrue(cap_a["batch_id"])
        self.assertEqual(cap_a["target"]["package"], "com.alpha.app")
        self.assertEqual(cap_b["target"]["package"], "com.beta.app")
        self.assertTrue(cap_a["proxy"]["applied"])
        self.assertTrue(cap_a["export"]["ok"])
        for pkg in ("com.alpha.app", "com.beta.app"):
            marker = C.read_json(self.p / "work" / pkg / "zap.status.json")
            self.assertEqual(marker.get("status"), "ok")
            self.assertIn("dynamic/zap/zap_passive.json", marker.get("artefacts") or [])

    def test_failed_export_records_error_and_is_not_coverage(self):
        import contextlib

        from lib import coverage as COV
        from lib import coverage_engine as CE
        from tests.test_zap import _FakeZapDaemon

        calls = {"loads": 0}
        with contextlib.ExitStack() as stack:
            for p_ in self._enter(calls, _FakeZapDaemon()):
                stack.enter_context(p_)
            # The daemon answered begin_capture; the export itself fails.
            stack.enter_context(
                mock.patch.object(Z, "export_capture", return_value=False))
            rc = D.run([self.apks["com.alpha.app"]], duration=0, via_proxy=True,
                       cfg=self.cfg)
            self.assertEqual(rc, 0, "a failed proxy export does not fail the target, "
                                    "but must be recorded")
        marker = C.read_json(self.p / "work" / "com.alpha.app" / "zap.status.json")
        self.assertEqual(marker.get("status"), "error")
        self.assertTrue(marker.get("reason"))
        self.assertFalse((self.p / "work" / "com.alpha.app" / "dynamic" / "zap"
                          / "zap_passive.json").exists())
        # Coverage must not credit the ZAP stage: the marker overrides the
        # missing artefact into an explicit error, which the coverage gate and
        # the report's stage table read as "not completed".
        status = COV.stage_status(self.p / "work" / "com.alpha.app")
        self.assertFalse(status["zap"]["ran"])
        self.assertEqual(status["zap"]["status"], "error")
        self.assertEqual(
            CE._effective_stage_state("zap", status,
                                      C.load_run_manifest(self.p / "work" / "com.alpha.app")),
            "error",
        )


    def test_truncated_export_records_partial_zap_status(self):
        import contextlib

        from lib import coverage as COV
        from tests.test_zap import _FakeZapDaemon

        calls = {"loads": 0}
        truncated_meta = {
            "alerts_truncated": True,
            "pages_fetched": 2,
            "incomplete_sites": [
                {"site": "https://com.alpha.app.example", "reason": "pagination aborted"},
            ],
        }
        with contextlib.ExitStack() as stack:
            for p_ in self._enter(calls, _FakeZapDaemon()):
                stack.enter_context(p_)
            # The daemon answered and the artefact was written, but the alert
            # pagination was cut short: the export "succeeds" with an
            # incomplete capture.
            stack.enter_context(mock.patch.object(
                Z, "_fetch_passive_session_with_meta",
                return_value=(True, "", {}, ["https://com.alpha.app.example"],
                              [], truncated_meta),
            ))
            rc = D.run([self.apks["com.alpha.app"]], duration=0, via_proxy=True,
                       cfg=self.cfg)
            self.assertEqual(rc, 0)
        marker = C.read_json(self.p / "work" / "com.alpha.app" / "zap.status.json")
        self.assertEqual(marker.get("status"), "partial",
                         "a truncated capture must never record a clean ok marker")
        self.assertIn("incomplete/truncated", str(marker.get("reason")))
        self.assertTrue(self._zap_doc("com.alpha.app")["alerts_truncated"])
        # Coverage keeps the stage credit (partial keeps ran=True) but
        # discloses the incompleteness through the marker's reason.
        status = COV.stage_status(self.p / "work" / "com.alpha.app")
        self.assertTrue(status["zap"]["ran"])
        self.assertEqual(status["zap"]["status"], "partial")
        self.assertIn("incomplete/truncated", str(status["zap"]["reason"]))

    def test_non_dict_inventory_json_does_not_crash_the_run(self):
        # A hand-edited or corrupted inventory holding a JSON list instead
        # of an object must degrade to "no inventory" (package resolved
        # from elsewhere), never crash the driver with AttributeError.
        import contextlib

        from tests.test_zap import _FakeZapDaemon

        base = self.p / "work" / "com.alpha.app"
        (base / "inventory.json").write_text("[1]", encoding="utf-8")
        calls = {"loads": 0}
        with contextlib.ExitStack() as stack:
            for p_ in self._enter(calls, _FakeZapDaemon()):
                stack.enter_context(p_)
            rc = D.run([self.apks["com.alpha.app"]], duration=0, via_proxy=True,
                       cfg=self.cfg)
        self.assertEqual(rc, 0)


class TestHookRuntimeStates(unittest.TestCase):
    """The event-derived hook-install/fire states shared by both drivers."""

    def test_positive_heartbeat_and_fired_hook(self):
        states = D.hook_runtime_states([
            {"hook": "_util", "data": {"event": "bootstrap", "installers": 16}},
            {"hook": "_util", "data": {"event": "installed", "count": 16}},
            {"hook": "storage", "data": {"event": "put"}},
        ])
        self.assertTrue(states["hooks_installed"])
        self.assertTrue(states["hooks_fired"])
        self.assertEqual(states["hook_unavailable"], 0)

    def test_zero_installers_is_not_installed(self):
        states = D.hook_runtime_states([
            {"hook": "_util", "data": {"event": "installed", "count": 0}},
        ])
        self.assertIs(states["hooks_installed"], False)
        self.assertIsNone(states["hooks_fired"])

    def test_java_never_available_is_not_installed(self):
        states = D.hook_runtime_states([
            {"hook": "_util", "data": {"event": "java_never_available"}},
        ])
        self.assertIs(states["hooks_installed"], False)

    def test_objc_unavailable_is_not_installed(self):
        states = D.hook_runtime_states([
            {"hook": "_util", "data": {"event": "objc_unavailable"}},
        ])
        self.assertIs(states["hooks_installed"], False)

    def test_no_bootstrap_evidence_is_unknown(self):
        # Without a heartbeat the state is None (unknown), never a guess.
        states = D.hook_runtime_states([
            {"hook": "crypto", "data": {"event": "Cipher.getInstance"}},
        ])
        self.assertIsNone(states["hooks_installed"])
        self.assertTrue(states["hooks_fired"])

    def test_unavailable_and_error_counts(self):
        states = D.hook_runtime_states([
            {"hook": "_util", "data": {"event": "hook_unavailable", "cls": "x"}},
            {"hook": "_util", "data": {"event": "installer_error", "msg": "e"}},
            {"hook": "_util", "data": {"event": "hook_unavailable", "cls": "y"}},
        ])
        self.assertEqual(states["hook_unavailable"], 2)
        self.assertEqual(states["hook_errors"], 1)

    def test_empty_session_is_all_unknown(self):
        states = D.hook_runtime_states([])
        self.assertIsNone(states["hooks_installed"])
        self.assertIsNone(states["hooks_fired"])


class TestDynamicPersist(unittest.TestCase):
    def test_persist_writes_every_result_file(self):
        """report.load_findings() reads all three files, so _persist must write
        them (and return the summary) even when there is nothing to report."""
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)
            summary = D._persist(outdir, [])
            for name in ("events.json", "findings.json", "observations.json"):
                self.assertTrue((outdir / name).exists(), name)
            self.assertIn("findings", summary)
            self.assertIn("counts", summary)

    def test_persist_keeps_writing_on_malformed_event(self):
        # A malformed event is skipped but findings.json is still written, and
        # the run is not marked partial: skipping a bad event is graceful, not
        # a persistence failure.
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)
            events = [{"hook": "crypto", "data": {"event": "Cipher.getInstance",
                                                  "transformation": None}}]
            summary = D._persist(outdir, events)
            self.assertTrue((outdir / "findings.json").is_file())
            self.assertTrue((outdir / "observations.json").is_file())
            self.assertEqual(summary.get("skipped_events"), 1)
            self.assertFalse(summary.get("partial"))
            persisted = C.read_json(outdir / "findings.json")
            self.assertNotIn("partial", persisted)
            self.assertEqual(persisted.get("skipped_events"), 1)

    def test_persist_writes_findings_when_persistence_fails(self):
        # Even when _collect_keys raises, findings.json is still written and
        # the summary is marked partial.
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)
            with mock.patch.object(D, "_collect_keys", side_effect=RuntimeError("boom")):
                summary = D._persist(outdir, [])
            self.assertTrue((outdir / "findings.json").is_file())
            self.assertTrue((outdir / "observations.json").is_file())
            self.assertTrue(summary.get("partial"))

    def test_findings_file_carries_partial_flag_when_observations_fail(self):
        # The on-disk findings.json must agree with the returned summary: an
        # observations write failure marks the run partial on disk too.
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)
            with mock.patch.object(D, "collect_observations",
                                   side_effect=RuntimeError("boom")):
                summary = D._persist(outdir, [{"hook": "storage", "data": {"event": "put"}}])
            self.assertTrue(summary.get("partial"))
            persisted = C.read_json(outdir / "findings.json")
            self.assertTrue(persisted.get("partial"))

    def test_findings_file_records_event_loss_when_derivation_fails(self):
        # If findings cannot be derived at all, the summary must not pretend
        # the events were represented: the loss is recorded under its own key
        # (skipped_events means "the classifier could not represent an event",
        # and a persistence failure must never read as one).
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)
            events = [{"hook": "storage", "data": {"event": "put"}}]
            with mock.patch.object(D, "_collect_keys", side_effect=RuntimeError("boom")):
                summary = D._persist(outdir, events)
            self.assertEqual(summary.get("unrepresented_events"), 1)
            self.assertEqual(summary.get("skipped_events"), 0)
            persisted = C.read_json(outdir / "findings.json")
            self.assertTrue(persisted.get("partial"))
            self.assertEqual(persisted.get("unrepresented_events"), 1)
            self.assertEqual(persisted.get("skipped_events"), 0)

    def test_persist_carries_the_filter_engagement_counters(self):
        # filtered/filtered_events must survive the persistence round-trip so
        # the coverage renderer can surface tag-filter volume, and a reported
        # finding must not be double-counted as a drop.
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)
            events = [
                {"hook": "logs", "ts": 1, "data": {"event": "Log.d", "level": "DEBUG",
                                                   "tag": "chatty_io", "len": 24,
                                                   "contains_sensitive": True}},
                {"hook": "logs", "ts": 2, "data": {"event": "Log.d", "level": "DEBUG",
                                                   "tag": "chatty_io", "len": 24,
                                                   "contains_sensitive": False}},
            ]
            D._persist(outdir, events)
            persisted = C.read_json(outdir / "findings.json")
            self.assertEqual(persisted.get("filtered_events"), 2)
            self.assertEqual(persisted.get("filtered"), {"logs": 2})
            self.assertEqual(persisted.get("skipped_events"), 0)
            self.assertNotIn("_payload_key", json.dumps(persisted))

    def test_recovered_write_does_not_claim_events_unrepresented(self):
        # A write failure after a successful derivation must not claim the
        # events unrepresented: the retry below still persists the real
        # findings, so the claim would overstate the loss.
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)
            events = [{"hook": "storage", "data": {"event": "put"}}]
            real_write = C.write_json
            calls = {"n": 0}

            def flaky_write(*args, **kwargs):
                calls["n"] += 1
                if calls["n"] == 2:  # events.json persisted; findings write fails once
                    raise RuntimeError("disk hiccup")
                return real_write(*args, **kwargs)

            with mock.patch.object(C, "write_json", side_effect=flaky_write):
                summary = D._persist(outdir, events)
            self.assertTrue(summary.get("partial"))
            self.assertNotIn("unrepresented_events", summary)
            persisted = C.read_json(outdir / "findings.json")
            self.assertTrue(persisted.get("partial"))
            self.assertNotIn("unrepresented_events", persisted)
            self.assertTrue(persisted.get("findings"))

    def test_persist_records_a_truncated_event_collection(self):
        # A capped session is not a complete one: the events that were dropped
        # are recorded on disk so the report can say the sample was truncated.
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)
            counters = {"dropped": 4, "_kept": 6, "by_hook": {"logs": 3, "ipc": 1}}
            D._persist(outdir, [{"hook": "storage", "data": {"event": "put"}}],
                       event_counters=counters)
            persisted = C.read_json(outdir / "findings.json")
            self.assertEqual(persisted.get("event_truncation"), {
                "dropped_events": 4, "retained_events": 6,
                "dropped_by_hook": {"ipc": 1, "logs": 3},
            })
            self.assertNotIn("partial", persisted)  # the run itself completed
            self.assertEqual(persisted.get("skipped_events"), 0)

    def test_persist_without_drops_omits_truncation_entirely(self):
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)
            summary = D._persist(outdir, [{"hook": "storage", "data": {"event": "put"}}],
                                 event_counters={})
            persisted = C.read_json(outdir / "findings.json")
            self.assertNotIn("event_truncation", persisted)
            self.assertEqual(summary.get("event_truncation"), None)


class TestDynamicEventSubjectIdentity(unittest.TestCase):
    """Occurrence collapsing keys on the call site *and* the payload subject.

    Storage/log payloads name their subject (a preference key, a log tag) -
    a name, never a value - and the hooks already send it, so three distinct
    sensitive keys written from one call site are three exposures, while the
    same key written repeatedly from that call site is one finding with an
    occurrence count.
    """

    def _sens(self, events):
        res = D._collect_keys(events)
        return res, [f for f in res["findings"] if f["rule_id"] == "DYN-STORE-SENSITIVE"]

    @staticmethod
    def _pref(key, **extra):
        data = {"event": "SharedPreferences.putString",
                "cls": "android.app.SharedPreferencesImpl$EditorImpl",
                "method": "putString", "sensitive": True, "key": key,
                "caller_cls": "com.app.Login", "caller_method": "saveSession"}
        data.update(extra)
        return {"hook": "storage", "ts": 1, "data": data}

    def test_distinct_keys_at_one_call_site_stay_distinct_findings(self):
        # auth_token / session_cookie / card_number are three different
        # secrets: they must not collapse into one occurrences=3 finding
        # whose subjects survive only as capped "; also:" alts.
        _res, sens = self._sens([
            self._pref("auth_token"),
            self._pref("session_cookie"),
            self._pref("card_number"),
        ])
        self.assertEqual(len(sens), 3)
        self.assertEqual({f["evidence"] for f in sens}, {
            "SharedPreferences.putString key=auth_token",
            "SharedPreferences.putString key=session_cookie",
            "SharedPreferences.putString key=card_number",
        })
        self.assertTrue(all(f.get("occurrences") == 1 for f in sens))

    def test_same_key_repeated_still_rolls_up(self):
        # True repetition of the same subject at the same call site keeps
        # the roll-up: one finding, occurrences=3.
        _res, sens = self._sens([self._pref("auth_token")] * 3)
        self.assertEqual(len(sens), 1)
        self.assertEqual(sens[0]["occurrences"], 3)

    def test_same_key_at_two_call_sites_stays_two_findings(self):
        _res, sens = self._sens([
            self._pref("auth_token", caller_cls="com.app.Login", caller_method="saveSession"),
            self._pref("auth_token", caller_cls="com.app.Export", caller_method="dump"),
        ])
        self.assertEqual(len(sens), 2)

    def test_discriminator_is_a_name_and_never_leaks_into_the_payload(self):
        # The key names the finding already reports; the private collapse key
        # must not survive into the persisted record.
        _res, sens = self._sens([self._pref("auth_token")])
        serialized = json.dumps(sens)
        self.assertNotIn("_payload_key", serialized)
        self.assertNotIn("_base", serialized)

    def test_payloads_without_a_named_subject_keep_the_old_roll_up(self):
        # External-storage writes carry a path, not a subject name: four
        # distinct paths at one call site still collapse to one finding.
        events = [{"hook": "storage", "ts": 1, "data": {
            "event": "FileOutputStream", "cls": "java.io.FileOutputStream",
            "method": "$init", "path": p, "in_external": True,
        }} for p in ("/sdcard/a.bin", "/storage/emulated/0/b.txt",
                     "/sdcard/c.json", "/storage/self/primary/d.log")]
        res = D._collect_keys(events)
        ext = [f for f in res["findings"] if f["rule_id"] == "DYN-STORE-EXTERNAL"]
        self.assertEqual(len(ext), 1)
        self.assertEqual(ext[0]["occurrences"], 4)

    def test_distinct_sensitive_log_tags_at_one_call_site_stay_distinct(self):
        events = [{"hook": "logs", "ts": 1, "data": {
            "event": "Log.d", "level": "DEBUG", "tag": tag, "len": 12,
            "contains_sensitive": True,
        }} for tag in ("SysCrypto", "NetSession", "DbKey")]
        res = D._collect_keys(events)
        logs = [f for f in res["findings"] if f["rule_id"] == "DYN-LOG-SENSITIVE"]
        self.assertEqual(len(logs), 3)
        self.assertEqual({f["evidence"] for f in logs}, {
            "tag=SysCrypto len=12", "tag=NetSession len=12", "tag=DbKey len=12",
        })

    def test_long_keys_sharing_a_prefix_stay_distinct(self):
        # The identity is a digest of the full normalized name: two distinct
        # keys that agree on a long prefix must not merge into one finding
        # whose second subject is invisible in the capped evidence roll-up.
        long_a = "k" * 64 + "_alpha"
        long_b = "k" * 64 + "_bravo"
        _res, sens = self._sens([self._pref(long_a), self._pref(long_b)])
        self.assertEqual(len(sens), 2)
        self.assertTrue(any(long_a in f["evidence"] for f in sens))
        self.assertTrue(any(long_b in f["evidence"] for f in sens))

    def test_info_observations_keep_the_call_site_roll_up(self):
        # The subject only separates defect findings: thirty ordinary
        # preference writes at one call site are one info observation (with
        # the distinct keys visible in the evidence roll-up), not thirty
        # findings diluting the report.
        events = [{"hook": "storage", "ts": 1, "data": {
            "event": "SharedPreferences.putString",
            "cls": "android.app.SharedPreferencesImpl$EditorImpl",
            "method": "putString", "sensitive": False, "key": f"pref_{i:02d}",
        }} for i in range(30)]
        res = D._collect_keys(events)
        obs = [f for f in res["findings"] if f["rule_id"] == "DYN-storage"]
        self.assertEqual(len(obs), 1)
        self.assertEqual(obs[0]["occurrences"], 30)
        self.assertTrue(all(f["severity"] == "info" for f in obs))

    def test_mixed_severity_same_rule_splits_defect_from_observation(self):
        # An info observation and a defect of one rule at one call site land
        # in two groups: the defect is reported undiluted (the info record
        # keys without the subject), instead of upgrading one merged group.
        events = [{"hook": "sqlite", "ts": 1, "data": {
            "event": "sqlite_query", "cls": "com.app.Db", "method": "query",
            "table": "t1", "sql_op": "query", "has_raw_sql": True,
            **({"sensitive_hint": True} if hint else {}),
        }} for hint in (False, True, True)]
        res = D._collect_keys(events)
        rb = [f for f in res["findings"] if f["rule_id"] == "DYN-STORE-READBACK"]
        self.assertEqual(len(rb), 2)
        by_sev = {f["severity"]: f for f in rb}
        self.assertEqual(by_sev["info"]["occurrences"], 1)
        self.assertEqual(by_sev["medium"]["occurrences"], 2)

    def test_crypto_key_is_an_algorithm_not_a_subject(self):
        # The crypto hook's `key` field is the key algorithm, not a
        # stored-secret subject: two key types used outside Keystore at one
        # call site are one defect with both algorithms in the evidence
        # roll-up, not two high findings.
        events = [{"hook": "crypto", "ts": 1, "data": {
            "event": "Cipher.init", "mode": "ENCRYPT", "key": alg, "keylen": 16,
            "fromKeystore": False, "has_params": False,
        }} for alg in ("AES", "DES")]
        res = D._collect_keys(events)
        ks = [f for f in res["findings"] if f["rule_id"] == "DYN-CRYPTO-KEYSTORE"]
        self.assertEqual(len(ks), 1)
        self.assertEqual(ks[0]["occurrences"], 2)
        self.assertIn("key algorithm=AES", ks[0]["evidence"])
        self.assertIn("key algorithm=DES", ks[0]["evidence"])

    def test_non_string_subjects_are_not_identities(self):
        # Only strings qualify as subjects (hooks send names or null): two
        # scalar-keyed events at one call site share the subjectless bucket
        # instead of manufacturing identities from scalars.
        events = [{"hook": "storage", "ts": 1, "data": {
            "event": "SharedPreferences.putString", "key": k, "sensitive": True,
        }} for k in (0, 1)]
        _res, sens = self._sens(events)
        self.assertEqual(len(sens), 1)
        self.assertEqual(sens[0]["occurrences"], 2)

    def test_subject_cardinality_is_capped_per_call_site(self):
        # Subject names are app-controlled: thirty distinct sensitive keys at
        # one call site produce twenty named findings plus one folded finding
        # that says how many subjects were omitted - report size stays
        # bounded whatever an app emits.  Selected by its evidence marker,
        # not by list position.
        events = [self._pref(f"token_{i:03d}") for i in range(30)]
        _res, sens = self._sens(events)
        self.assertEqual(len(sens), 21)
        self.assertEqual(sum(f["occurrences"] for f in sens), 30)
        overflow = [f for f in sens if "distinct subject(s) omitted" in f["evidence"]]
        self.assertEqual(len(overflow), 1)
        self.assertEqual(overflow[0]["occurrences"], 10)
        self.assertIn("token_020", overflow[0]["evidence"])
        self.assertIn("+9 more distinct subject(s) omitted", overflow[0]["evidence"])
        self.assertNotIn("_payload_key", json.dumps(sens))

    def _readback(self, table, hint):
        return {"hook": "sqlite", "ts": 1, "data": {
            "event": "sqlite_query", "cls": "com.app.Db", "method": "query",
            "table": table, "sql_op": "query", "has_raw_sql": True,
            **({"sensitive_hint": True} if hint else {}),
        }}

    def test_cap_never_folds_an_info_observation_into_a_defect(self):
        # The severity-polymorphic read-back rule at one call site: an info
        # observation created after the defect subjects must neither vanish
        # into the folded defect finding nor inflate its occurrence count.
        events = [self._readback(f"t{i:03d}", True) for i in range(25)]
        events.append(self._readback("benign", False))
        res = D._collect_keys(events)
        rb = [f for f in res["findings"] if f["rule_id"] == "DYN-STORE-READBACK"]
        medium = [f for f in rb if f["severity"] == "medium"]
        info = [f for f in rb if f["severity"] == "info"]
        self.assertEqual(sum(f["occurrences"] for f in medium), 25)
        self.assertEqual(len(info), 1)
        self.assertEqual(info[0]["occurrences"], 1)
        self.assertIn("table=benign", info[0]["evidence"])

    def test_cap_budget_is_not_spent_on_info_observations(self):
        # An info observation created before the defect subjects must not
        # consume one of the twenty named slots: all twenty defect subjects
        # stay named.
        events = [self._readback("benign", False)]
        events += [self._readback(f"t{i:03d}", True) for i in range(25)]
        res = D._collect_keys(events)
        rb = [f for f in res["findings"] if f["rule_id"] == "DYN-STORE-READBACK"]
        named_medium = [f for f in rb if f["severity"] == "medium"
                        and "distinct subject(s) omitted" not in f["evidence"]]
        self.assertEqual(len(named_medium), 20)
        folded = [f for f in rb if "distinct subject(s) omitted" in f["evidence"]]
        self.assertEqual(len(folded), 1)
        self.assertEqual(folded[0]["occurrences"], 5)
        self.assertEqual(sum(f["occurrences"] for f in rb if f["severity"] == "medium"), 25)

    def test_folded_representative_is_the_strongest_group(self):
        # The fold's representative is selected by strength, not position:
        # title and evidence must agree with the severity the folded finding
        # claims, even when the strongest group is last in the excess.
        records = []
        for i in range(22):
            records.append({
                "rule_id": "X-RULE", "title": f"title {i}",
                "severity": "high" if i == 21 else "low",
                "confidence": "likely", "masvs": "MASVS-TEST",
                "evidence": f"ev {i}", "location": "runtime", "snippet": "",
                "source": "dynamic", "method": "m", "cls": "C",
                "caller_cls": "A", "caller_method": "f",
                "_payload_key": f"digest-{i:02d}",
            })
        out = D._collapse_repeats(records)
        self.assertEqual(len(out), 21)
        folded = [f for f in out if f["occurrences"] == 2]
        self.assertEqual(len(folded), 1)
        self.assertEqual(folded[0]["severity"], "high")
        self.assertEqual(folded[0]["title"], "title 21")
        self.assertIn("ev 21", folded[0]["evidence"])
        self.assertIn("+1 more distinct subject(s) omitted", folded[0]["evidence"])

    def test_folded_evidence_keeps_the_representative_own_roll_up(self):
        # The representative subject repeated at the call site merges before
        # the fold: its occurrence count ("K call(s) total") and any
        # distinct-observation roll-up must survive into the folded evidence,
        # so evidence and the reported occurrence count agree.
        records = []
        for i in range(22):
            records.append({
                "rule_id": "X-RULE", "title": f"title {i}",
                "severity": "high" if i == 21 else "low",
                "confidence": "likely", "masvs": "MASVS-TEST",
                "evidence": f"ev {i}", "location": "runtime", "snippet": "",
                "source": "dynamic", "method": "m", "cls": "C",
                "caller_cls": "A", "caller_method": "f",
                "_payload_key": f"digest-{i:02d}",
            })
        records.append(dict(records[21]))  # the representative repeats once
        out = D._collapse_repeats(records)
        self.assertEqual(sum(f["occurrences"] for f in out), 23)
        folded = [f for f in out if "distinct subject(s) omitted" in f["evidence"]]
        self.assertEqual(len(folded), 1)
        self.assertEqual(folded[0]["occurrences"], 3)
        self.assertIn("ev 21; 2 call(s) total", folded[0]["evidence"])
        self.assertIn("+1 more distinct subject(s) omitted", folded[0]["evidence"])


class TestDynamicNoisyTagFiltering(unittest.TestCase):
    """The log tag filter must never silently drop a sensitive event."""

    @staticmethod
    def _log(tag, **extra):
        data = {"event": "Log.d", "level": "DEBUG", "tag": tag, "len": 24,
                "contains_sensitive": True}
        data.update(extra)
        return {"hook": "logs", "ts": 1, "data": data}

    def _run(self, events):
        res = D._collect_keys(events)
        return res, [f for f in res["findings"] if f["rule_id"] == "DYN-LOG-SENSITIVE"]

    def test_sensitive_event_under_a_noisy_tag_is_reported_and_counted(self):
        # chatty_io / artGallery / systemMetrics / libconfig all match a
        # chatter prefix; a sensitive payload under them used to be dropped
        # before the sensitivity check ran.
        for tag in ("chatty_io", "artGallery", "systemMetrics", "libconfig"):
            with self.subTest(tag=tag):
                res, logs = self._run([self._log(tag)])
                self.assertEqual(len(logs), 1)
                self.assertEqual(logs[0]["evidence"], f"tag={tag} len=24 noisy_tag=true")
                # the hit came from a framework-chatter tag, so the
                # app-attribution is uncertain: a heuristic lead, not a likely
                # defect (a potential finding cannot trip the default gate)
                self.assertEqual(logs[0]["confidence"], "potential")
                # the filter's engagement counter records the rescued payload;
                # the dropped total must not claim a reported finding
                self.assertEqual(res.get("filtered", {}).get("logs"), 1)
                self.assertEqual(res.get("filtered_events"), 1)
                # a reported finding is not a drop: the skipped map stays empty
                self.assertEqual(res.get("skipped"), {})
                self.assertEqual(res.get("skipped_events"), 0)

    def test_sensitive_event_under_a_normal_tag_is_reported_without_a_skip(self):
        res, logs = self._run([self._log("AppCrypto")])
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["confidence"], "likely")
        self.assertEqual(res.get("skipped", {}).get("logs"), None)
        self.assertEqual(res.get("skipped_events"), 0)
        self.assertEqual(res.get("filtered"), {})
        self.assertEqual(res.get("filtered_events"), 0)

    def test_non_sensitive_noisy_tag_is_filtered_and_counted(self):
        res, logs = self._run([self._log("chatty_io", contains_sensitive=False)])
        self.assertEqual(logs, [])
        self.assertEqual(res.get("counts", {}).get("logs"), 1)
        # by-design filter drops live solely in the engagement counter: the
        # degraded-run signal must stay reserved for events the classifier
        # could not represent
        self.assertEqual(res.get("skipped"), {})
        self.assertEqual(res.get("skipped_events"), 0)
        self.assertEqual(res.get("filtered", {}).get("logs"), 1)
        self.assertEqual(res.get("filtered_events"), 1)

    def test_non_sensitive_normal_tag_is_dropped_without_a_skip_count(self):
        # Benign app chatter is still not a finding, and it is not what the
        # filter counts: only the tag filter and real skips are counted.
        res, logs = self._run([self._log("AppState", contains_sensitive=False)])
        self.assertEqual(logs, [])
        self.assertEqual(res.get("skipped_events"), 0)


class TestDynamicFindings(unittest.TestCase):
    def test_confidence_is_not_hardcoded_confirmed(self):
        events = [
            {"hook": "crypto", "data": {"event": "Cipher.init",
                                        "fromKeystore": False, "key": "AES"}},
            {"hook": "network", "data": {"event": "URL",
                                         "url": "http://example.test",
                                         "cleartext": True}},
        ]
        by_rule = {f["rule_id"]: f for f in D._collect_keys(events)["findings"]}
        self.assertEqual(by_rule["DYN-CRYPTO-KEYSTORE"]["confidence"], "potential")
        self.assertEqual(by_rule["DYN-NET-CLEARTEXT"]["confidence"], "confirmed")

    def test_rejected_baseline_trust_check_is_not_high(self):
        events = [{"hook": "ssl", "data": {
            "event": "checkServerTrusted", "outcome": "rejected",
            "trust_manager": "com.android.org.conscrypt.TrustManagerImpl",
            "chain_len": 1, "subject": "CN=test",
        }}]
        finding = D._collect_keys(events)["findings"][0]
        self.assertEqual(finding["severity"], "info")
        self.assertNotEqual(finding["title"], "Server certificate accepted")

    def test_webview_ssl_proceed_is_critical(self):
        events = [{"hook": "ssl", "data": {"event": "SslErrorHandler.proceed"}}]
        finding = D._collect_keys(events)["findings"][0]
        self.assertEqual(finding["severity"], "critical")
        self.assertEqual(finding["rule_id"], "DYN-WEB-SSL")

    def test_unpin_event_from_emulator_hook_is_high(self):
        events = [{"hook": "emulator", "data": {
            "event": "unpin_accept", "chain_len": 2, "auth": None,
        }}]
        findings = D._collect_keys(events)["findings"]
        unpin = [f for f in findings if f["rule_id"] == "DYN-SSL-UNPIN"]
        self.assertEqual(len(unpin), 1)
        self.assertEqual(unpin[0]["severity"], "high")
        self.assertEqual(unpin[0]["confidence"], "confirmed")

    def test_unpin_event_from_ssl_channel_is_high(self):
        # unpin_accept with no verdict is a permissive bypass: high.
        events = [{"hook": "ssl", "data": {"event": "unpin_accept"}}]
        finding = D._collect_keys(events)["findings"][0]
        self.assertEqual(finding["rule_id"], "DYN-SSL-UNPIN")
        self.assertEqual(finding["severity"], "high")

    def test_unpin_hostname_without_permissive_verdict_is_observation(self):
        # A hostname-verifier hook that is not demonstrably permissive is an
        # info observation, not a high severity bypass.
        events = [{"hook": "ssl", "data": {"event": "unpin_hostname"}}]
        finding = D._collect_keys(events)["findings"][0]
        self.assertEqual(finding["rule_id"], "DYN-SSL-OBS")
        self.assertEqual(finding["severity"], "info")

    def test_unpin_hostname_with_permissive_verdict_is_high(self):
        events = [{"hook": "ssl", "data": {"event": "unpin_hostname",
                                           "verdict": True, "outcome": "accepted"}}]
        finding = D._collect_keys(events)["findings"][0]
        self.assertEqual(finding["rule_id"], "DYN-SSL-UNPIN")
        self.assertEqual(finding["severity"], "high")

    def test_unpin_hostname_from_emulator_channel_is_observation(self):
        # The emulator channel's unpin_hostname carries no verdict, so it is
        # an info observation rather than a high bypass.
        events = [{"hook": "emulator", "data": {"event": "unpin_hostname"}}]
        finding = D._collect_keys(events)["findings"][0]
        self.assertEqual(finding["rule_id"], "DYN-SSL-OBS")
        self.assertEqual(finding["severity"], "info")

    def test_malformed_event_is_skipped_without_discarding_the_run(self):
        # transformation=None has no .find, so the crypto branch raises;
        # the event is skipped but the run still returns a summary.
        events = [{"hook": "crypto", "data": {"event": "Cipher.getInstance",
                                              "transformation": None}}]
        summary = D._collect_keys(events)
        self.assertIn("findings", summary)
        self.assertIn("counts", summary)
        self.assertEqual(summary["counts"].get("crypto"), 1)
        self.assertEqual(summary.get("skipped", {}).get("crypto"), 1)
        self.assertEqual(summary["skipped_events"], 1)

    def test_unknown_hook_events_are_counted_as_skipped(self):
        # An unrecognised hook name must not vanish without a trace: it is
        # recorded as a skipped event so the coverage note exposes the gap.
        events = [{"hook": "brand_new_hook", "data": {"event": "something"}}]
        summary = D._collect_keys(events)
        self.assertEqual(summary["findings"], [])
        self.assertEqual(summary["counts"].get("brand_new_hook"), 1)
        self.assertEqual(summary.get("skipped", {}).get("brand_new_hook"), 1)
        self.assertEqual(summary["skipped_events"], 1)

    def test_good_events_survive_alongside_a_malformed_one(self):
        # One malformed event must not take neighbouring good events with it.
        events = [
            {"hook": "crypto", "data": {"event": "Cipher.getInstance",
                                        "transformation": None}},
            {"hook": "crypto", "data": {"event": "Cipher.getInstance",
                                        "transformation": "AES/ECB/PKCS5Padding"}},
        ]
        summary = D._collect_keys(events)
        ecb = [f for f in summary["findings"] if f["rule_id"] == "DYN-CRYPTO-ECB"]
        self.assertEqual(len(ecb), 1)
        self.assertEqual(summary["counts"].get("crypto"), 2)
        self.assertEqual(summary["skipped_events"], 1)

    def test_options_are_injected_before_hook_scripts(self):
        script, _ = D.load_scripts(["09_emulator"], {"spoof": True})
        self.assertIn('globalThis.__SEC = {"spoof": true};', script)
        self.assertLess(script.index("globalThis.__SEC"), script.index("function __opts"))


class TestFridaDownloadHygiene(unittest.TestCase):
    def test_release_url_is_https_only(self):
        self.assertTrue(FS.RELEASE.startswith("https://"))
        self.assertTrue(FS.RELEASE_API.startswith("https://"))

    def test_no_system_remount_in_frida_setup(self):
        source = Path(FS.__file__).read_text()
        self.assertNotIn("mount -o rw,remount", source)

    def test_frida_abi_normalisation(self):
        self.assertEqual(FS._normalise_abi("arm64-v8a"), "arm64")
        self.assertEqual(FS._normalise_abi("armeabi-v7a"), "arm")
        self.assertEqual(FS._normalise_abi("armeabi"), "arm")
        self.assertEqual(FS._normalise_abi("x86_64"), "x86_64")
        self.assertEqual(FS._normalise_abi("x86"), "x86")
        self.assertIn("android-arm64.xz",
                      FS._asset_name("17.26.2", "arm64-v8a"))
        self.assertIn("android-arm.xz",
                      FS._asset_name("17.26.2", "armeabi-v7a"))

    def test_frida_cache_verifies_sidecar_digest(self):
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            binary = cache / "frida-server-17.26.2-android-arm64"
            binary.write_bytes(b"verified frida-server")
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            Path(str(binary) + ".sha256").write_text(digest + "\n")

            abi = CompletedProcess(["adb"], 0, "arm64-v8a\n", "")
            with mock.patch.object(FS, "CACHE", cache), \
                 mock.patch.object(C, "run", return_value=abi):
                self.assertEqual(FS.server_path("emulator-5554", "17.26.2"),
                                 binary)

            # A tampered cache entry must not be trusted.
            binary.write_bytes(b"tampered frida-server")
            with mock.patch.object(FS, "CACHE", cache), \
                 mock.patch.object(C, "run", return_value=abi), \
                 mock.patch.object(FS, "_expected_sha256", return_value=None):
                self.assertIsNone(FS.server_path("emulator-5554", "17.26.2"))
            self.assertFalse(binary.exists())

    def test_frida_cache_accepts_legacy_sidecar_name(self):
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            binary = cache / "frida-server-1.2.3-android-x86_64"
            binary.write_bytes(b"cached frida-server")
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            # Documented spelling: Path.with_suffix(".sha256").
            binary.with_suffix(".sha256").write_text(digest + "\n")

            abi = CompletedProcess(["adb"], 0, "x86_64\n", "")
            with mock.patch.object(FS, "CACHE", cache), \
                 mock.patch.object(C, "run", return_value=abi):
                self.assertEqual(FS.server_path("emulator-5554", "1.2.3"),
                                 binary)

    def test_frida_offline_only_refuses_download_when_uncached(self):
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            abi = CompletedProcess(["adb"], 0, "x86_64\n", "")
            with mock.patch.object(FS, "CACHE", cache), \
                 mock.patch.object(C, "run", return_value=abi), \
                 mock.patch.object(FS, "_expected_sha256") as m_sha:
                self.assertIsNone(FS.server_path("emulator-5554", "17.26.2", offline_only=True))
            m_sha.assert_not_called()

        # Already-running frida-server short-circuits ensure_running even in offline_only mode
        running = CompletedProcess(["adb"], 0, "1234\n", "")
        with mock.patch.object(C, "run", return_value=running), \
             mock.patch.object(FS, "server_path") as m_srv:
            self.assertTrue(FS.ensure_running("emulator-5554", offline_only=True))
        m_srv.assert_not_called()

        # Non-zero pidof returncode with noisy stdout must not be treated as running
        offline = CompletedProcess(["adb"], 1, "error: device offline\n", "")
        with mock.patch.object(C, "run", return_value=offline):
            self.assertFalse(FS.is_running("emulator-5554"))

    def test_env_file_is_private(self):
        env = ROOT / ".env"
        if env.exists():
            self.assertEqual(env.stat().st_mode & 0o077, 0,
                             ".env must not be group/world readable")


class TestFridaDigestProvenance(unittest.TestCase):
    def setUp(self):
        self.old_config = C.CONFIG
        self.old_env = os.environ.get("SECAUDIT_FRIDA_SHA256")

    def tearDown(self):
        C.CONFIG = self.old_config
        if self.old_env is not None:
            os.environ["SECAUDIT_FRIDA_SHA256"] = self.old_env
        else:
            os.environ.pop("SECAUDIT_FRIDA_SHA256", None)

    def test_configured_digest_bypasses_network(self):
        from lib import frida_setup as FS

        pinned_digest = "a" * 64
        C.CONFIG = {"frida": {"checksums": {"frida-server-17.0.0-android-x86_64.xz": pinned_digest}}}

        with mock.patch.object(FS, "_published_sha256") as mock_pub:
            digest = FS._expected_sha256("frida-server-17.0.0-android-x86_64.xz", "17.0.0")
            self.assertEqual(digest, pinned_digest)
            mock_pub.assert_not_called()

    def test_network_sourced_digest_emits_warning(self):
        from lib import frida_setup as FS

        C.CONFIG = {"frida": {"checksums": {}}}
        os.environ.pop("SECAUDIT_FRIDA_SHA256", None)
        published_digest = "b" * 64

        captured_warnings = []
        with mock.patch.object(FS, "_published_sha256", return_value=published_digest), \
             mock.patch.object(C, "warn", side_effect=captured_warnings.append):
            digest = FS._expected_sha256("frida-server-17.0.0-android-x86_64.xz", "17.0.0")
            self.assertEqual(digest, published_digest)
            self.assertTrue(any("fetched over the network" in w for w in captured_warnings))

    def test_download_text_bounds_response_size(self):
        from lib import frida_setup as FS

        large_payload = b"X" * 100000

        class FakeResponse:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
            def read(self, max_bytes=None):
                if max_bytes is not None:
                    return large_payload[:max_bytes]
                return large_payload

        with mock.patch.object(FS, "_https_open", return_value=FakeResponse()):
            res = FS._download_text("https://api.github.com/test", max_bytes=65536)
            self.assertEqual(len(res), 65536)

    def test_device_install_combines_stdout_and_stderr_on_failure(self):
        from lib import device as DV

        proc = mock.MagicMock(
            returncode=1,
            stdout="Performing Streamed Install\n",
            stderr="adb: failed to install app.apk: Failure [INSTALL_FAILED_MISSING_SPLIT: Missing split]\n",
        )
        warnings: list[str] = []
        with mock.patch.object(DV, "adb", return_value=proc), \
             mock.patch.object(C, "warn", side_effect=warnings.append):
            ok = DV.install("emulator-5554", Path("/tmp/app.apk"))
        self.assertFalse(ok)
        self.assertTrue(any("INSTALL_FAILED_MISSING_SPLIT" in w for w in warnings))


class TestDeviceShellQuoting(unittest.TestCase):
    """APK-derived package/component values reach adb shell commands quoted.

    adb joins everything after "shell" into one line and the device shell
    (mksh/toybox) interprets it, so every value taken from the untrusted APK
    manifest must be wrapped with shlex.quote() before it is interpolated.
    Each construction site is driven with hostile package names and the argv
    reaching the adb seam (DEV.adb) is asserted to carry exactly one quoted
    token.  adb install/uninstall are host-side protocol commands (no device
    shell) and run_root() only ever receives fixed literals, so neither is
    exercised here.
    """

    HOSTILE = ("com.ex;id", "com.$(id)x", "com.ex`id`x", "com.ex and id",
               "com.ex&&id", "com.ex|id", "com.ex'id")

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    @staticmethod
    def _recording_adb(calls, pidof_stdout="4242\n"):
        def fake_adb(*args, **kwargs):
            calls.append(list(args))
            if "pidof" in args:
                return CompletedProcess(list(args), 0, pidof_stdout, "")
            return CompletedProcess(list(args), 0, "", "")
        return fake_adb

    def test_pm_path_and_pm_clear_quote_hostile_packages(self):
        for hostile in self.HOSTILE:
            with self.subTest(pkg=hostile):
                calls: list[list[str]] = []
                with mock.patch.object(DEV, "adb",
                                       side_effect=self._recording_adb(calls)):
                    DEV.pkg_installed("emulator-5554", hostile)
                    DEV.clear_data("emulator-5554", hostile)
                paths = [c for c in calls if "path" in c]
                clears = [c for c in calls if "clear" in c]
                self.assertEqual(len(paths), 1)
                self.assertEqual(len(clears), 1)
                self.assertEqual(paths[0][paths[0].index("path") + 1],
                                 shlex.quote(hostile))
                self.assertEqual(clears[0][clears[0].index("clear") + 1],
                                 shlex.quote(hostile))

    def test_launch_app_quotes_package_and_component(self):
        for hostile in self.HOSTILE:
            with self.subTest(pkg=hostile):
                calls: list[list[str]] = []
                with mock.patch.object(DEV, "adb",
                                       side_effect=self._recording_adb(calls)):
                    D._launch_app("emulator-5554", hostile, "com.ex.Act")
                starts = [c for c in calls if "am" in c and "start" in c]
                self.assertEqual(len(starts), 1)
                self.assertEqual(starts[0][starts[0].index("-n") + 1],
                                 shlex.quote(f"{hostile}/com.ex.Act"))
                calls.clear()
                with mock.patch.object(DEV, "adb",
                                       side_effect=self._recording_adb(calls)):
                    D._launch_app("emulator-5554", hostile, None)
                monkeys = [c for c in calls if "monkey" in c]
                self.assertEqual(len(monkeys), 1)
                self.assertEqual(monkeys[0][monkeys[0].index("-p") + 1],
                                 shlex.quote(hostile))

    def test_process_discovery_quotes_hostile_package(self):
        for hostile in self.HOSTILE:
            with self.subTest(pkg=hostile):
                calls: list[list[str]] = []
                with mock.patch.object(DEV, "adb",
                                       side_effect=self._recording_adb(calls)):
                    D._discover_target_processes("emulator-5554", hostile)
                pidofs = [c for c in calls if "pidof" in c]
                self.assertEqual(len(pidofs), 1)
                self.assertEqual(pidofs[0][pidofs[0].index("pidof") + 1],
                                 shlex.quote(hostile))

    def test_attach_pid_poll_quotes_hostile_package(self):
        for hostile in self.HOSTILE:
            with self.subTest(pkg=hostile):
                calls: list[list[str]] = []
                dev = SimpleNamespace(
                    attach=lambda target: SimpleNamespace(pid=4242))
                with mock.patch.object(DEV, "adb",
                                       side_effect=self._recording_adb(calls)):
                    D._attach_android_target(SimpleNamespace(), dev,
                                             "emulator-5554", hostile, None,
                                             self.tmp)
                pidofs = [c for c in calls if "pidof" in c]
                self.assertTrue(pidofs)
                for c in pidofs:
                    self.assertEqual(c[c.index("pidof") + 1],
                                     shlex.quote(hostile))


class TestAdbShellSiteLint(unittest.TestCase):
    """Mechanical guard for the adb-shell quoting discipline.

    Where TestDeviceShellQuoting pins each existing construction site, this
    lint walks every adb call (and list-assembled adb argv) under audit/ so a
    future shell-position argument that forgets shlex.quote() fails here
    instead of shipping.
    """

    def test_tree_adb_shell_args_are_quoted_or_reviewed(self):
        audit_dir = ROOT / "audit"
        pairs = [(str(p.relative_to(audit_dir)), p.read_text(encoding="utf-8"))
                 for p in sorted(audit_dir.rglob("*.py"))]
        self.assertTrue(pairs, "expected to scan the audit/ tree")
        self.assertEqual(
            _adb_shell_quote_violations(pairs),
            [],
            "unquoted shell-position arguments found in adb calls; wrap "
            "APK-derived values with shlex.quote() or extend the reviewed "
            "allowlist with a reason",
        )

    def test_lint_flags_unquoted_untrusted_shell_args(self):
        cases = [
            # (relative path, source, expected violation count)
            ("lib/synthetic.py",
             "def f(s, pkg):\n"
             "    adb('-s', s, 'shell', 'pm', 'clear', pkg)\n", 1),
            ("lib/synthetic.py",
             "def f(s, package):\n"
             "    adb('-s', s, 'shell', 'am', 'force-stop', package)\n", 1),
            ("lib/synthetic.py",
             "def f(s, package, activity):\n"
             "    adb('-s', s, 'shell', 'am', 'start', '-n', f'{package}/{activity}')\n",
             1),
            ("lib/synthetic.py",
             "def f(s, pkg):\n"
             "    argv = ['-s', s, 'shell', 'monkey', '-p', pkg]\n"
             "    adb(*argv)\n", 1),
            # Quoted, literal, starred and trusted-shape forms stay silent:
            ("lib/synthetic.py",
             "def f(s, pkg):\n"
             "    adb('-s', s, 'shell', 'pm', 'clear', shlex.quote(pkg))\n", 0),
            ("lib/synthetic.py",
             "def f(s):\n"
             "    adb('-s', s, 'shell', 'pm', 'path', 'com.example.app')\n", 0),
            ("lib/synthetic.py",
             "def f(s, extra):\n"
             "    argv = ['-s', s, 'shell', 'pm', 'path', shlex.quote(extra)]\n"
             "    adb(*argv)\n", 0),
            ("lib/synthetic.py",
             "def f(s, host, port):\n"
             "    adb('-s', s, 'shell', 'settings', 'put', 'global', "
             "'http_proxy', f'{host}:{port}')\n", 0),
            # The allowlist is path-scoped: the same variable name under a
            # synthetic path is still a violation...
            ("lib/synthetic.py",
             "def f(s, cmd):\n"
             "    adb('-s', s, 'shell', cmd)\n", 1),
            # ...while the documented exceptions pass under their real paths:
            ("lib/device.py",
             "def run_root(serial, cmd, timeout=120):\n"
             "    return adb('-s', serial, 'shell', 'su', '-c', cmd)\n", 0),
        ]
        for idx, (rel, source, expected) in enumerate(cases):
            with self.subTest(case=idx):
                got = _adb_shell_quote_violations([(rel, source)])
                self.assertEqual(len(got), expected,
                                 f"case {idx}: {got}" if got else f"case {idx}")




class TestFridaServerPushLogRedaction(unittest.TestCase):
    """adb push failures warn with the tool output masked."""

    def test_push_failure_stderr_is_masked_in_the_warning(self):
        from subprocess import CompletedProcess
        from unittest import mock

        from lib import device as FRIDA_DEVICE

        token = "ghp_" + "E" * 30
        stderr = f"adb: failed to copy, credential {token}"
        warns: list[str] = []
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / "frida-server"
            bin_path.write_bytes(b"bin")
            with mock.patch.object(FS, "is_running", return_value=False), \
                 mock.patch.object(FS, "server_path", return_value=str(bin_path)), \
                 mock.patch.object(FRIDA_DEVICE, "adb", return_value=CompletedProcess(["adb"], 1, "", stderr)), \
                 mock.patch.object(C, "warn", side_effect=lambda msg, **kw: warns.append(str(msg))):
                ok = FS.ensure_running("emulator-5554", version="17.0.0", offline_only=True, timeout=60)
        self.assertFalse(ok)
        self.assertTrue(warns)
        push_warns = [w for w in warns if "push" in w]
        self.assertTrue(push_warns)
        self.assertIn("[REDACTED]", push_warns[0])
        self.assertNotIn(token, push_warns[0])


class TestDeviceFailureMessageRedaction(unittest.TestCase):
    """adb failure messages are built from masked tool output.

    The wrapper masks captured output by default; these belt-and-braces pins
    keep the device layer's exception/warning constructions masked even when
    a caller opts out of the boundary masking.
    """

    TOKEN = "ghp_" + "F" * 30

    def test_adb_check_failure_exception_is_masked(self):
        proc = CompletedProcess(["adb"], 1, "",
                                f"adb: error: credential {self.TOKEN}")
        with mock.patch.object(DEV.C, "run", return_value=proc):
            with self.assertRaises(C.StageUnavailable) as ctx:
                DEV.adb("devices", check=True)
        self.assertIn("[REDACTED]", str(ctx.exception))
        self.assertNotIn(self.TOKEN, str(ctx.exception))

    def test_emulator_probe_failure_exception_is_masked(self):
        proc = CompletedProcess(["adb"], 1, "",
                                f"adb devices failed: credential {self.TOKEN}")
        with mock.patch.object(DEV, "adb", return_value=proc):
            with self.assertRaises(C.StageUnavailable) as ctx:
                DEV._raw_emulator_serial(set())
        self.assertIn("[REDACTED]", str(ctx.exception))
        self.assertNotIn(self.TOKEN, str(ctx.exception))

    def test_uninstall_failure_warning_is_masked(self):
        proc = CompletedProcess(["adb"], 1, "",
                                f"Failure not installed for: {self.TOKEN}")
        warns: list[str] = []
        with mock.patch.object(DEV, "adb", return_value=proc), \
             mock.patch.object(C, "warn", side_effect=warns.append):
            ok = DEV.uninstall("emulator-5554", "com.example.app")
        self.assertFalse(ok)
        self.assertTrue(warns)
        self.assertIn("[REDACTED]", warns[0])
        self.assertNotIn(self.TOKEN, warns[0])

    def test_install_failure_warning_is_masked(self):
        proc = CompletedProcess(
            ["adb"], 1, "Performing Streamed Install\n",
            f"adb: failed to install: token {self.TOKEN}\n")
        warns: list[str] = []
        with mock.patch.object(DEV, "adb", return_value=proc), \
             mock.patch.object(C, "warn", side_effect=warns.append):
            ok = DEV.install("emulator-5554", Path("/tmp/app.apk"))
        self.assertFalse(ok)
        self.assertTrue(warns)
        self.assertIn("[REDACTED]", warns[0])
        self.assertNotIn(self.TOKEN, warns[0])
        # The actionable, non-secret part of the tool output survives.
        self.assertIn("Performing Streamed Install", warns[0])


class TestCustomHookConfinement(unittest.TestCase):
    """Operator-supplied hooks are confined, hashed, and device-side only.

    A custom hook is JS text concatenated into the Frida agent bundle delivered
    to the device.  The host never executes it, and the resolver must refuse
    anything that could turn a hook path into a file-exfiltration or
    script-substitution vector: traversal out of the configured roots, symlink
    escape, non-JS payloads, oversized scripts, and undeclared roots.
    """

    MARKER = "/*CUSTOM-HOOK-PAYLOAD*/"

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.hook_dir = self.root / "hooks"
        self.hook_dir.mkdir()
        self.hook = self.hook_dir / "my_hook.js"
        self.hook.write_text(self.MARKER + "\n", encoding="utf-8")
        self.cfg = {"frida": {"custom_hook_dirs": [str(self.hook_dir)]}}

    def tearDown(self):
        self.td.cleanup()

    def _resolve(self, paths, cfg=None):
        return D.resolve_custom_hooks(paths, cfg=cfg if cfg is not None else self.cfg)

    def test_rejects_traversal_out_of_the_configured_roots(self):
        outside = self.root / "payload.js"
        outside.write_text(self.MARKER, encoding="utf-8")
        with self.assertRaises(C.StageUnavailable) as ctx:
            self._resolve([str(self.hook_dir / ".." / "payload.js")])
        self.assertIn("outside every configured", str(ctx.exception))
        with self.assertRaises(C.StageUnavailable):
            self._resolve([str(outside)])
        with self.assertRaises(C.StageUnavailable):
            self._resolve(["/etc/passwd.js"])

    def test_rejects_symlinked_hook_paths(self):
        outside = self.root / "outside.js"
        outside.write_text(self.MARKER, encoding="utf-8")
        link = self.hook_dir / "link.js"
        link.symlink_to(outside)
        with self.assertRaises(C.StageUnavailable) as ctx:
            self._resolve([str(link)])
        self.assertIn("symlink", str(ctx.exception))

    def test_rejects_missing_non_js_oversized_and_unreadable_hooks(self):
        with self.assertRaises(C.StageUnavailable):
            self._resolve([str(self.hook_dir / "nope.js")])
        not_js = self.hook_dir / "hook.txt"
        not_js.write_text(self.MARKER, encoding="utf-8")
        with self.assertRaises(C.StageUnavailable) as ctx:
            self._resolve([str(not_js)])
        self.assertIn(".js suffix", str(ctx.exception))
        big = self.hook_dir / "big.js"
        big.write_text("x" * 300, encoding="utf-8")
        cfg = {"frida": {"custom_hook_dirs": [str(self.hook_dir)],
                         "max_custom_hook_bytes": 32}}
        with self.assertRaises(C.StageUnavailable) as ctx_big:
            self._resolve([str(big)], cfg=cfg)
        self.assertIn("max_custom_hook_bytes", str(ctx_big.exception))
        bad = self.hook_dir / "bad.js"
        bad.write_bytes(b"\xff\xfe\x00bad")
        with self.assertRaises(C.StageUnavailable) as ctx_bad:
            self._resolve([str(bad)])
        self.assertIn("UTF-8", str(ctx_bad.exception))

    def test_rejects_empty_scripts_so_provenance_never_claims_a_noop(self):
        # A 0-byte (or whitespace-only) script would be recorded in the run
        # manifest's provenance while delivering nothing to the device: the
        # resolver refuses it instead.
        for name, body in (("empty.js", ""), ("blank.js", "   \n\t\n")):
            p = self.hook_dir / name
            p.write_text(body, encoding="utf-8")
            with self.assertRaises(C.StageUnavailable) as ctx:
                self._resolve([str(p)])
            self.assertIn("empty", str(ctx.exception))

    def test_rejects_requests_without_declared_roots_or_over_count(self):
        with self.assertRaises(C.StageUnavailable) as ctx:
            self._resolve([str(self.hook)],
                          cfg={"frida": {"custom_hook_dirs": []}})
        self.assertIn("no trusted", str(ctx.exception))
        cfg = {"frida": {"custom_hook_dirs": [str(self.hook_dir)], "max_custom_hooks": 1}}
        second = self.hook_dir / "second.js"
        second.write_text("// second\n", encoding="utf-8")
        with self.assertRaises(C.StageUnavailable) as ctx_count:
            self._resolve([str(self.hook), str(second)], cfg=cfg)
        self.assertIn("max_custom_hooks", str(ctx_count.exception))

    def test_resolved_records_carry_hash_and_content_from_one_read(self):
        records = self._resolve([str(self.hook)])
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["name"], "my_hook.js")
        self.assertEqual(Path(rec["path"]).name, "my_hook.js")
        self.assertEqual(rec["content"], self.hook.read_text(encoding="utf-8"))
        self.assertEqual(rec["sha256"],
                         hashlib.sha256(self.hook.read_bytes()).hexdigest())
        self.assertEqual(rec["bytes"], self.hook.stat().st_size)
        provenance = D.custom_hook_provenance(records)
        self.assertEqual(provenance[0]["sha256"], rec["sha256"])
        self.assertNotIn("content", provenance[0])
        self.assertIsNone(D.custom_hook_provenance([]))
        self.assertEqual(self._resolve([]), [])
        self.assertIsNone(D.custom_hook_provenance(None))

    def test_script_growth_after_the_exists_check_is_bounded(self):
        # The size cap is enforced by the read itself (at most max+1 bytes are
        # taken), so a file rewritten past the cap after the exists check can
        # never be pulled into memory whole.
        grew = self.hook_dir / "grew.js"
        grew.write_text("// small\n", encoding="utf-8")
        cfg = {"frida": {"custom_hook_dirs": [str(self.hook_dir)],
                         "max_custom_hook_bytes": 8}}
        orig_open = Path.open
        state = {"grown": False}

        def _grow_then_open(path_self, *args, **kwargs):
            if not state["grown"] and path_self == grew:
                state["grown"] = True
                with orig_open(grew, "w", encoding="utf-8") as fh:
                    fh.write("// " + "x" * 64 + "\n")
            return orig_open(path_self, *args, **kwargs)

        with mock.patch.object(Path, "open", _grow_then_open):
            with self.assertRaises(C.StageUnavailable) as ctx:
                self._resolve([str(grew)], cfg=cfg)
        self.assertIn("max_custom_hook_bytes", str(ctx.exception))

    def test_file_rewritten_after_resolution_cannot_change_the_delivered_script(self):
        # The content is pinned at resolve time, so the recorded SHA-256 always
        # describes the bytes that reach the device.
        records = self._resolve([str(self.hook)])
        original_hash = records[0]["sha256"]
        self.hook.write_text("/*REWRITTEN-AFTER-RESOLVE*/\n", encoding="utf-8")
        js, loaded = D.load_scripts(["01_crypto"], {}, custom=records)
        self.assertIn(self.MARKER, js)
        self.assertNotIn("REWRITTEN-AFTER-RESOLVE", js)
        self.assertEqual(records[0]["sha256"], original_hash)
        self.assertIn("custom:my_hook.js", loaded)

    def test_custom_hooks_are_only_ever_data_on_the_host(self):
        # Content that would abort any JS engine must assemble without any
        # host-side evaluation: the resolver and loader read and concatenate
        # text, nothing more.
        crash = self.hook_dir / "crash.js"
        crash.write_text("throw new Error('host-must-never-run-this');\n", encoding="utf-8")
        records = self._resolve([str(crash)])
        js, loaded = D.load_scripts([], {}, custom=records)
        self.assertIn("host-must-never-run-this", js)
        self.assertEqual(loaded[-1], "custom:crash.js")
        # The hook module's source never spawns a process or evaluates JS.
        source = (ROOT / "audit" / "lib" / "dynamic" / "common.py").read_text()
        for forbidden in ("subprocess", "eval(", "exec(", "os.system"):
            self.assertNotIn(forbidden, source)

    def test_duplicate_and_builtin_requests_load_once(self):
        records = self._resolve([str(self.hook), str(self.hook)])
        self.assertEqual(len(records), 1)
        builtin = D.resolve_custom_hooks(
            [str(ROOT / "audit" / "frida" / "01_crypto.js")],
            cfg={"frida": {"custom_hook_dirs": ["audit/frida"]}},
        )
        js, loaded = D.load_scripts(["01_crypto"], {}, custom=builtin)
        self.assertEqual([n for n in loaded if str(n).startswith("custom:")], [])
        # A bare string is one path, not an iterable of characters.
        as_string = self._resolve(str(self.hook))
        self.assertEqual([r["name"] for r in as_string], ["my_hook.js"])

    def test_bootstrap_util_cannot_be_reloaded_as_a_custom_hook(self):
        # _util.js re-initializes its top-level installer registry on
        # evaluation: loading it again as a "custom" hook (after the built-ins
        # registered) would wipe their registrations and make the session read
        # as unmeasured.  The loaders must treat it as built-in payload.
        util = D.resolve_custom_hooks(
            [str(ROOT / "audit" / "frida" / "_util.js")],
            cfg={"frida": {"custom_hook_dirs": ["audit/frida"]}},
        )
        js, loaded = D.load_scripts(["01_crypto"], {}, custom=util)
        self.assertEqual([n for n in loaded if str(n).startswith("custom:")], [])
        # The util still appears exactly once in the assembled bundle.
        self.assertEqual(js.count("__INSTALLERS = []"), 1)

    def test_load_scripts_order_keeps_util_opts_bridge_builtin_custom_boot(self):
        records = self._resolve([str(self.hook)])
        js, loaded = D.load_scripts(["01_crypto", "02_storage"], {"spoof": True},
                                    custom=records)
        parts = js.split("\n;\n")
        opts_part = next(i for i, p in enumerate(parts) if p.startswith("globalThis.__SEC"))
        bridge_part = next(i for i, p in enumerate(parts)
                           if "defineProperty(globalThis, 'Java'" in p)
        crypto_part = next(i for i, p in enumerate(parts)
                           if "01_crypto.js - cipher/hash" in p)
        storage_part = next(i for i, p in enumerate(parts) if "02_storage" in p)
        custom_part = next(i for i, p in enumerate(parts) if self.MARKER in p)
        boot_part = next(i for i, p in enumerate(parts)
                         if "bootstrap (must run last)" in p)
        self.assertEqual(
            [0, opts_part, bridge_part, crypto_part, storage_part, custom_part, boot_part],
            sorted([0, opts_part, bridge_part, crypto_part, storage_part, custom_part, boot_part]),
        )
        self.assertEqual(boot_part, len(parts) - 1, "the bootstrap must stay last")
        self.assertEqual(
            loaded, ["java-bridge", "01_crypto", "02_storage", "custom:my_hook.js"])

    def test_runtime_state_stamps_provenance_into_findings(self):
        # The driver's persisted runtime record carries the provenance, which
        # is what the consolidated run manifest entry is built from.
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td) / "dynamic"
            records = self._resolve([str(self.hook)])
            runtime_state = {"attach_requested": True}
            prov = D.custom_hook_provenance(records)
            if prov is not None:
                runtime_state["custom_hooks"] = prov
            D._persist(outdir, [], runtime_state=runtime_state)
            doc = C.read_json(outdir / "findings.json")
            stamped = doc["runtime"]["custom_hooks"]
            self.assertEqual(stamped[0]["sha256"],
                             hashlib.sha256(self.hook.read_bytes()).hexdigest())
            self.assertNotIn("content", stamped[0])

    def test_cli_accepts_repeatable_hook_flag_and_validates_empties(self):
        p = A.build_parser()
        for subcmd in ("dynamic", "all"):
            parsed = p.parse_args([subcmd, "--hook", "a.js", "--hook", "b.js"])
            self.assertEqual(parsed.hook, ["a.js", "b.js"])
            parsed_none = p.parse_args([subcmd])
            self.assertIsNone(parsed_none.hook)
        # Empty values parse (the flag is a plain append) and are refused by
        # the CLI validator before any stage runs.  The --apk must exist so
        # the refusal is provably the hook check, not the earlier APK check;
        # die() prints the reason to stderr and exits 2.
        with tempfile.TemporaryDirectory() as td:
            real_apk = Path(td) / "real.apk"
            real_apk.write_bytes(b"PK\x03\x04")
            for subcmd in ("dynamic", "all"):
                parsed = p.parse_args([subcmd, "--apk", str(real_apk), "--hook", "   "])
                with mock.patch.object(C, "err") as m_err:
                    with self.assertRaises(SystemExit) as ctx:
                        A._validate_cli_args(parsed)
                self.assertEqual(ctx.exception.code, 2)
                self.assertIn("--hook", " ".join(str(c.args[0]) for c in m_err.call_args_list))


if __name__ == "__main__":
    unittest.main()
