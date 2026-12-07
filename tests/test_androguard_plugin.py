"""Unit and integration tests for the optional Androguard plugin."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
AUDIT = ROOT / "audit"
if str(AUDIT) not in sys.path:
    sys.path.insert(0, str(AUDIT))

import audit as CLI  # noqa: E402
from lib import androguard_plugin as AG  # noqa: E402
from lib import common as C  # noqa: E402
from lib import masvs_taxonomy as MT  # noqa: E402
from lib import report_load as RL  # noqa: E402
from lib import report_render as RR  # noqa: E402
from lib import schema as SC  # noqa: E402
from lib.plugins import runner as PR  # noqa: E402


class TestAndroguardPlugin(unittest.TestCase):
    """Verify isolation, subprocess safety, findings, and CLI integration."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.work = self.root / "work"
        self.reports = self.root / "reports"
        self.work.mkdir()
        self.reports.mkdir()
        self.apk = self.root / "sample.apk"
        self.apk.write_bytes(b"PK\x03\x04fake-apk-bytes")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _cfg(self, extra: dict | None = None) -> dict:
        base = {
            "paths": {
                "work": str(self.work),
                "reports": str(self.reports),
                "apks": str(self.root / "apks"),
            },
            "plugins": {"allow_network": False, "inherit_env": False},
            "analyzers": {
                "apkid": {"enabled": False},
                "osv_scanner": {"enabled": False},
                "semgrep": {"enabled": False},
                "androguard": {"enabled": True, "timeout_sec": 30},
            },
        }
        if extra:
            for k, v in extra.items():
                if isinstance(v, dict) and isinstance(base.get(k), dict):
                    base[k].update(v)
                else:
                    base[k] = v
        return base

    def test_manifest_discovered_disabled_by_default_and_host_never_imports_androguard(self):
        manifests = PR.discover()
        self.assertIn("androguard", manifests)
        m = manifests["androguard"]
        self.assertEqual(m["name"], "androguard")
        self.assertEqual(m["network"], "denied")
        self.assertTrue(m["offline"])
        self.assertEqual(m["config_key"], "analyzers.androguard.enabled")
        self.assertEqual(m["artefact"], "findings.androguard.json")
        self.assertIn("Apache-2.0", m["license"])

        entry = PR._resolve_entry(str(m["entry"]))
        self.assertTrue(entry.is_file())

        default_cfg = C.load_config()
        self.assertEqual(C.validate_config(default_cfg), [])
        self.assertFalse(AG.is_enabled(default_cfg))
        self.assertFalse(AG.is_enabled({"analyzers": {"androguard": {"enabled": "false"}}}))
        self.assertTrue(AG.is_enabled({"analyzers": {"androguard": {"enabled": "true"}}}))

        # Verify SecAudit host / lib modules (outside plugins/androguard/_inspect.py)
        # never import the third-party androguard library directly.
        checked_paths = [AUDIT / "audit.py"] + sorted((AUDIT / "lib").rglob("*.py"))
        for py_path in checked_paths:
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotEqual(alias.name.split(".")[0], "androguard", str(py_path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotEqual(node.module.split(".")[0], "androguard", str(py_path))

    def test_resolve_python_bin_safety_and_no_cwd_probe(self):
        self.assertTrue(AG.resolve_python_bin({}))
        for bad in ("-m", "--version", "python\x00bin", "python\nwhoami"):
            with self.assertRaises(C.StageUnavailable):
                AG.resolve_python_bin({"analyzers": {"androguard": {"python_bin": bad}}})

        # Bare command name must never probe current working directory
        cwd_fake = self.root / "custompython"
        cwd_fake.write_text("#!/bin/sh\n", encoding="utf-8")
        cwd_fake.chmod(0o755)
        old_cwd = os.getcwd()
        try:
            os.chdir(self.root)
            with mock.patch("shutil.which", return_value=None):
                with self.assertRaises(C.StageUnavailable):
                    AG.resolve_python_bin({"analyzers": {"androguard": {"python_bin": "custompython"}}})
            with mock.patch("shutil.which", return_value="/usr/bin/custompython"):
                self.assertEqual(
                    AG.resolve_python_bin({"analyzers": {"androguard": {"python_bin": "custompython"}}}),
                    "/usr/bin/custompython",
                )
        finally:
            os.chdir(old_cwd)

        # Relative path escaping C.ROOT is rejected
        with self.assertRaises(C.StageUnavailable):
            AG.resolve_python_bin({"analyzers": {"androguard": {"python_bin": "../../etc/passwd"}}})

        # Relative path under mocked C.ROOT resolves cleanly when executable
        fake_root = self.root / "repo"
        bin_file = fake_root / "tools" / "androguard-py"
        bin_file.parent.mkdir(parents=True)
        bin_file.write_text("#!/bin/sh\n", encoding="utf-8")
        with mock.patch.object(C, "ROOT", fake_root), \
             mock.patch("os.access", return_value=True):
            resolved = AG.resolve_python_bin({"analyzers": {"androguard": {"python_bin": "tools/androguard-py"}}})
        self.assertEqual(resolved, str(bin_file.resolve()))

    def test_subprocess_env_isolation_honors_inherit_env_even_when_flag_already_set(self):
        with mock.patch.dict(
            os.environ,
            {
                "SECAUDIT_PLUGIN_ISOLATED": "1",
                "MOBSF_API_KEY": "super-secret-mobsf-key",
                "AWS_SECRET_ACCESS_KEY": "super-secret-aws-key",
                "PYTHONPATH": "/tmp/host-python-path",
                "PATH": "/usr/bin:/bin",
            },
            clear=True,
        ):
            isolated = AG._subprocess_env(self._cfg({"plugins": {"inherit_env": False}}))
            self.assertEqual(isolated["SECAUDIT_PLUGIN_ISOLATED"], "1")
            self.assertIn("PATH", isolated)
            self.assertNotIn("MOBSF_API_KEY", isolated)
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", isolated)
            self.assertNotIn("PYTHONPATH", isolated)

            inherited = AG._subprocess_env(self._cfg({"plugins": {"inherit_env": True}}))
            self.assertEqual(inherited["MOBSF_API_KEY"], "super-secret-mobsf-key")
            self.assertEqual(inherited["PYTHONPATH"], "/tmp/host-python-path")

    def test_run_inspector_kills_process_group_on_timeout_and_guards_posix(self):
        fake_proc = mock.MagicMock()
        fake_proc.pid = 54321
        fake_proc.communicate.side_effect = subprocess.TimeoutExpired(cmd=["python"], timeout=5)
        fake_proc.wait.return_value = -9

        with mock.patch("subprocess.Popen", return_value=fake_proc) as mpopen, \
             mock.patch("os.getpgid", return_value=54321), \
             mock.patch("os.killpg") as mkill:
            with self.assertRaises(AG.AndroguardStageError) as ctx:
                AG._run_inspector(self.apk, sys.executable, 5, 1024 * 1024, cfg=self._cfg())

        self.assertEqual(ctx.exception.outcome, "timeout")
        self.assertIn("timed out", str(ctx.exception))
        self.assertTrue(mpopen.call_args.kwargs.get("start_new_session"))
        self.assertEqual(mpopen.call_args.kwargs.get("errors"), "replace")
        mkill.assert_called_once()

        # Non-POSIX fallback calls proc.kill() without raising AttributeError
        fake_nonposix = mock.MagicMock()
        with mock.patch("os.name", "nt"):
            AG._kill_tree(fake_nonposix)
        fake_nonposix.kill.assert_called_once()

    def test_run_inspector_rejects_oversize_and_maps_unavailable(self):
        # Oversized JSON summary is rejected without OOM
        def _big_popen(cmd, **_kw):
            out_arg = Path(cmd[cmd.index("--output") + 1])
            out_arg.write_text('{"status":"ok",' + '"x":"' + ("a" * 2000) + '"}', encoding="utf-8")
            proc = mock.MagicMock()
            proc.returncode = 0
            proc.communicate.return_value = ("", "")
            return proc

        with mock.patch("subprocess.Popen", side_effect=_big_popen):
            with self.assertRaises(C.StageUnavailable) as ctx:
                AG._run_inspector(self.apk, sys.executable, 10, 256)
        self.assertIn("exceeded 256 bytes", str(ctx.exception))

        # Unavailable response raises StageUnavailable cleanly
        def _unavail_popen(cmd, **_kw):
            out_arg = Path(cmd[cmd.index("--output") + 1])
            out_arg.write_text('{"status":"unavailable","reason":"androguard package missing"}', encoding="utf-8")
            proc = mock.MagicMock()
            proc.returncode = 0
            proc.communicate.return_value = ("", "")
            return proc

        with mock.patch("subprocess.Popen", side_effect=_unavail_popen):
            with self.assertRaises(C.StageUnavailable) as ctx:
                AG._run_inspector(self.apk, sys.executable, 10, 1024 * 1024)
        self.assertIn("missing", str(ctx.exception))

    def test_runner_maps_outcomes_validates_config_and_workdir_and_caps_timeout(self):
        import importlib.util

        m = PR.discover()["androguard"]
        wd = self.work / "com.example.missing"
        wd.mkdir(parents=True)
        # A configured interpreter that does not exist must be unavailable even
        # when an optional analyzer venv happens to provide androguard here; a
        # corrupt fixture APK with a working interpreter is an *error* case.
        missing_py = self.root / "missing-android-python"
        res = PR.run_plugin(
            m,
            apk=self.apk,
            workdir=wd,
            cfg=self._cfg({"analyzers": {"androguard": {"enabled": True, "python_bin": str(missing_py)}}}),
        )
        self.assertEqual(res["status"], "unavailable")
        self.assertFalse((wd / AG.ARTEFACT_NAME).exists())

        spec = importlib.util.spec_from_file_location(
            "androguard_plugin_runner", ROOT / "audit" / "plugins" / "androguard" / "runner.py"
        )
        runner_mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(runner_mod)

        # Config errors exit 1 (error)
        for bad_cfg in ("", str(self.root / "does_not_exist.json")):
            with mock.patch.dict(os.environ, {"SECAUDIT_PLUGIN_CONFIG": bad_cfg}):
                with self.assertRaises(SystemExit) as cm:
                    runner_mod._load_plugin_config()
                self.assertEqual(cm.exception.code, 1)
        bad_json = self.root / "bad_cfg.json"
        bad_json.write_text("{not-json", encoding="utf-8")
        with mock.patch.dict(os.environ, {"SECAUDIT_PLUGIN_CONFIG": str(bad_json)}):
            with self.assertRaises(SystemExit) as cm2:
                runner_mod._load_plugin_config()
            self.assertEqual(cm2.exception.code, 1)

        # --workdir outside configured work root exits 1 cleanly
        outside_wd = self.root / "outside_work"
        with mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            rc_escape = runner_mod.main(["--apk", str(self.apk), "--workdir", str(outside_wd)])
        self.assertEqual(rc_escape, 1)

        # Structured outcome classification ignores misleading text substrings like "not found"
        with mock.patch.object(
            AG,
            "scan_apk",
            side_effect=AG.AndroguardStageError("APK failed: manifest entry not found", outcome="error"),
        ), mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 1)

        with mock.patch.object(
            AG,
            "scan_apk",
            side_effect=AG.AndroguardStageError("androguard package missing", outcome="unavailable"),
        ), mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 0)

        # Timeout exits 124 and runner applies inner timeout headroom (< 180s manifest timeout)
        seen_caps: list[int | None] = []

        def _cap_check(*_a, **kw):
            seen_caps.append(kw.get("_timeout_cap"))
            raise AG.AndroguardStageError("androguard timed out after 5s", outcome="timeout")

        with mock.patch.object(AG, "scan_apk", side_effect=_cap_check), \
             mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            rc_timeout = runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)])
        self.assertEqual(rc_timeout, 124)
        self.assertTrue(seen_caps and seen_caps[0] is not None and seen_caps[0] < int(m["timeout_sec"]))

    def test_findings_from_summary_filters_thirdparty_redacts_and_validates(self):
        summary = {
            "status": "ok",
            "androguard_version": "4.1.2",
            "package": "com.example.app",
            "dex_count": 2,
            "dex_parsed": 2,
            "dex_files": ["classes.dex", "classes2.dex"],
            "embedded_dex": ["assets/hidden.dex"],
            "dex_errors": [],
            "has_arsc": True,
            "arsc_valid": False,
            "arsc_error": "corrupt chunk near ghp_1234567890abcdef1234567890abcdef1234",
            "signing": {
                "v1": True,
                "v2": False,
                "v3": False,
                "cert_count": 1,
                "cert_algorithms": ["md5withrsa", "sha256withrsa"],
            },
            "stats": {"classes": 42, "methods": 180, "raw_xrefs": 6, "xrefs_truncated": False},
            "xrefs": [
                {
                    "kind": "dynamic_dex_load",
                    "caller_class": "Lcom/example/app/PluginLoader;",
                    "caller_method": "loadExt",
                    "caller_descriptor": "(Ljava/lang/String;)V",
                    "target": "Ldalvik/system/DexClassLoader;-><init>()V",
                },
                {
                    "kind": "runtime_exec",
                    "caller_class": "Lcom/example/app/ShellHelper;",
                    "caller_method": "runCmd",
                    "caller_descriptor": "(Ljava/lang/String;)V",
                    "target": "Ljava/lang/Runtime;->exec()Ljava/lang/Process;",
                },
                {
                    "kind": "dynamic_native_load",
                    "caller_class": "Lcom/example/app/NativeBridge;",
                    "caller_method": "init",
                    "caller_descriptor": "()V",
                    "target": "Ljava/lang/System;->load(Ljava/lang/String;)V",
                },
                {
                    "kind": "webview_js_eval",
                    "caller_class": "Lcom/example/app/BrowserActivity;",
                    "caller_method": "setup",
                    "caller_descriptor": "()V",
                    "target": "Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V",
                },
                # Should be filtered as third-party SDK
                {
                    "kind": "dynamic_dex_load",
                    "caller_class": "Lcom/google/android/gms/AdsLoader;",
                    "caller_method": "load",
                    "caller_descriptor": "()V",
                    "target": "Ldalvik/system/DexClassLoader;-><init>()V",
                },
                # Should be filtered as platform package
                {
                    "kind": "runtime_exec",
                    "caller_class": "Landroid/support/v4/Helper;",
                    "caller_method": "run",
                    "caller_descriptor": "()V",
                    "target": "Ljava/lang/Runtime;->exec()Ljava/lang/Process;",
                },
            ],
        }

        wd = self.work / "com.example.app"
        wd.mkdir(parents=True)
        C.write_json(wd / "inventory.json", {"package": "com.example.app", "sha256": "deadbeef" * 8})

        doc = AG.scan_apk(self.apk, cfg=self._cfg(), workdir=wd, runner=lambda *a: summary)
        artefact = wd / AG.ARTEFACT_NAME
        self.assertTrue(artefact.is_file())
        raw_text = artefact.read_text(encoding="utf-8")
        self.assertNotIn("1234567890abcdef1234567890abcdef1234", raw_text)
        self.assertIn("ghp_[REDACTED]", raw_text)

        self.assertEqual(doc["skipped_thirdparty"], 1)
        self.assertEqual(doc["skipped_platform"], 1)
        rule_ids = {f["rule_id"] for f in doc["findings"]}
        self.assertEqual(
            rule_ids,
            {
                "ANDROGUARD-EMBEDDED-DEX",
                "ANDROGUARD-ARSC-ANOMALY",
                "ANDROGUARD-WEAK-CERT-SIGNATURE",
                "ANDROGUARD-DYNAMIC-DEX-LOAD",
                "ANDROGUARD-RUNTIME-EXEC",
                "ANDROGUARD-DYNAMIC-NATIVE-LOAD",
                "ANDROGUARD-WEBVIEW-JS-EVAL",
            },
        )
        for f in doc["findings"]:
            self.assertIn(f["confidence"], ("confirmed", "likely", "potential"))
            for mid in f["taxonomy"]["masvs"]:
                self.assertTrue(MT.is_valid_masvs(mid), f"Invalid MASVS id: {mid}")
            SC.validate_finding(SC.from_plugin(f, engine="androguard", artefact=AG.ARTEFACT_NAME))

        # Verify xref findings keep method entity and runtime_join_key metadata
        dex_load = next(f for f in doc["findings"] if f["rule_id"] == "ANDROGUARD-DYNAMIC-DEX-LOAD")
        self.assertEqual(dex_load["entity"]["type"], "method")
        self.assertIn("PluginLoader;->loadExt", dex_load["entity"]["id"])
        self.assertEqual(dex_load["runtime_join_key"]["class_name"], "com.example.app.PluginLoader")
        self.assertEqual(dex_load["runtime_join_key"]["method"], "loadExt")
        self.assertEqual(dex_load["runtime_join_key"]["smali_class"], "Lcom/example/app/PluginLoader;")

        # Auto-loaded cleanly by report_load and provenance rendered cleanly
        loaded = RL.load_findings(wd, cfg=C.Config(self._cfg()))
        self.assertEqual({f["rule_id"] for f in loaded}, rule_ids)
        self.assertIn("androguard", RR._PROVENANCE_ICONS)
        self.assertIn("androguard", RR._SOURCE_DISPLAY_ORDER)
        badge = RR._format_source({"source": "androguard", "sources": ["androguard"]})
        self.assertIn("androguard", badge)

    def test_precision_cert_filtering_truncation_and_error_sanitization(self):
        # Cert algo accuracy: hmac-md5 / sha256 / sha384 ignored; weak hashes flagged accurately
        self.assertIsNone(AG._weak_cert_severity("hmac-md5"))
        self.assertIsNone(AG._weak_cert_severity("sha256WithRSAEncryption"))
        self.assertEqual(AG._weak_cert_severity("md5withrsa"), "medium")
        self.assertEqual(AG._weak_cert_severity("sha1_rsa"), "low")
        self.assertEqual(AG._weak_cert_severity("sha224WithRSA"), "low")

        # v2-only weak cert points to APK Signing Block rather than META-INF/CERT
        # App sharing com.google.* prefix preserved via app_package; empty caller filtered;
        # multiple sinks in one caller merged into locations; severity-sorted truncation keeps high.
        many_xrefs = [
            {
                "kind": "webview_js_eval",
                "caller_class": f"Lcom/google/myproduct/ui/Act{i};",
                "caller_method": "initWeb",
                "caller_descriptor": "()V",
                "target": "Landroid/webkit/WebView;->addJavascriptInterface()V",
            }
            for i in range(6)
        ]
        many_xrefs.extend([
            # Malformed empty caller descriptor must not bypass skip_thirdparty
            {
                "kind": "runtime_exec",
                "caller_class": "",
                "caller_method": "exec",
                "caller_descriptor": "()V",
                "target": "Ljava/lang/Runtime;->exec()V",
            },
            # Merged locations for same caller calling two runtime_exec sinks
            {
                "kind": "runtime_exec",
                "caller_class": "Lcom/google/myproduct/MainExec;",
                "caller_method": "go",
                "caller_descriptor": "()V",
                "target": "Ljava/lang/Runtime;->exec()V",
            },
            {
                "kind": "runtime_exec",
                "caller_class": "Lcom/google/myproduct/MainExec;",
                "caller_method": "go",
                "caller_descriptor": "()V",
                "target": "Ljava/lang/ProcessBuilder;->start()V",
            },
            # Actual external SDK prefix not under app package should still be filtered
            {
                "kind": "runtime_exec",
                "caller_class": "Lokhttp3/internal/Helper;",
                "caller_method": "run",
                "caller_descriptor": "()V",
                "target": "Ljava/lang/Runtime;->exec()V",
            },
        ])
        summary = {
            "package": "com.google.myproduct",
            "embedded_dex": ["assets/late.dex"],
            "signing": {"v1": False, "v2": True, "v3": False, "cert_algorithms": ["sha1_rsa"]},
            "xrefs": many_xrefs,
        }
        raw, meta = AG.findings_from_summary(summary, "sample.apk", skip_thirdparty=True, limit=4)
        self.assertTrue(meta["truncated"])
        self.assertEqual(meta["skipped_thirdparty"], 1)
        self.assertEqual(meta["skipped_platform"], 1)
        rule_ids = [r["rule_id"] for r in raw]
        # Both high findings survive truncation; low/medium findings are capped + disclosure added
        self.assertIn("ANDROGUARD-EMBEDDED-DEX", rule_ids)
        self.assertIn("ANDROGUARD-RUNTIME-EXEC", rule_ids)
        self.assertIn("ANDROGUARD-FINDINGS-TRUNCATED", rule_ids)

        # Full pass without truncation verifies v2 location & merged locations
        raw_all, _ = AG.findings_from_summary(summary, "sample.apk", skip_thirdparty=True, limit=50)
        cert_f = next(r for r in raw_all if r["rule_id"] == "ANDROGUARD-WEAK-CERT-SIGNATURE")
        self.assertEqual(cert_f["location"], "APK Signing Block")
        exec_f = next(r for r in raw_all if r["rule_id"] == "ANDROGUARD-RUNTIME-EXEC")
        self.assertEqual(len(exec_f["locations"]), 2)

    def test_clean_apk_summary_produces_ran_no_findings_end_to_end_subprocess(self):
        # Create a synthetic stub `androguard` package in a temp dir and invoke the
        # real isolated runner -> _inspect.py child pipeline end-to-end.
        fake_pkg = self.root / "fake_site"
        for sub in ("androguard/core/analysis",):
            (fake_pkg / sub).mkdir(parents=True, exist_ok=True)
        (fake_pkg / "androguard" / "__init__.py").write_text('__version__ = "4.9.0-stub"\n', encoding="utf-8")
        (fake_pkg / "androguard" / "core" / "__init__.py").write_text("", encoding="utf-8")
        (fake_pkg / "androguard" / "core" / "analysis" / "__init__.py").write_text("", encoding="utf-8")
        (fake_pkg / "androguard" / "core" / "apk.py").write_text(
            "class APK:\n"
            "    def __init__(self, path): self.path = path\n"
            "    def get_package(self): return 'com.example.clean'\n"
            "    def get_files(self): return ['classes.dex', 'AndroidManifest.xml', 'resources.arsc']\n"
            "    def get_android_resources(self): return object()\n"
            "    def is_signed_v1(self): return False\n"
            "    def is_signed_v2(self): return True\n"
            "    def is_signed_v3(self): return True\n"
            "    def get_certificates(self): return []\n"
            "    def get_certificates_v2(self): return [type('C', (), {'hash_algo': 'sha256', 'subject': 'CN=Clean'})()]\n"
            "    def get_dex_names(self): return ['classes.dex']\n"
            "    def get_all_dex(self): return [b'dex\\n035\\x00']\n",
            encoding="utf-8",
        )
        (fake_pkg / "androguard" / "core" / "dex.py").write_text(
            "class DEX:\n    def __init__(self, data): self.data = data\n",
            encoding="utf-8",
        )
        (fake_pkg / "androguard" / "core" / "analysis" / "analysis.py").write_text(
            "class _Target:\n"
            "    def __init__(self, c, m, d, callers):\n"
            "        self.class_name, self.name, self.descriptor = c, m, d\n"
            "        self._callers = callers\n"
            "    def get_xref_from(self): return self._callers\n"
            "class _Caller:\n"
            "    def __init__(self, c, m, d): self.class_name, self.name, self.descriptor = c, m, d\n"
            "class Analysis:\n"
            "    def add(self, d): pass\n"
            "    def create_xref(self): pass\n"
            "    def get_classes(self): return [object()]\n"
            "    def get_methods(self): return [object(), object()]\n"
            "    def find_methods(self, classname='', methodname=''):\n"
            "        if 'DexClassLoader' in classname:\n"
            "            return [_Target('Ldalvik/system/DexClassLoader;', '<init>', '()V', [])]\n"
            "        return []\n",
            encoding="utf-8",
        )

        wd = self.work / "com.example.clean"
        wd.mkdir(parents=True)
        cfg_file = self.root / "plugin_cfg.json"

        # Without inherit_env=True, host PYTHONPATH must be stripped even when SECAUDIT_PLUGIN_ISOLATED=1
        cfg_file.write_text(json.dumps(self._cfg({"plugins": {"inherit_env": False}})), encoding="utf-8")
        env = {
            k: os.environ[k]
            for k in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")
            if k in os.environ
        }
        env["PYTHONPATH"] = str(fake_pkg)
        env["SECAUDIT_PLUGIN_CONFIG"] = str(cfg_file)
        env["SECAUDIT_PLUGIN_ISOLATED"] = "1"

        proc_iso = subprocess.run(
            [
                sys.executable,
                str(ROOT / "audit" / "plugins" / "androguard" / "runner.py"),
                "--apk",
                str(self.apk),
                "--workdir",
                str(wd),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if not (wd / AG.ARTEFACT_NAME).exists():
            self.assertEqual(proc_iso.returncode, 0, msg=proc_iso.stderr)

        # With explicit plugins.inherit_env=True, PYTHONPATH is forwarded to the stub inspector
        cfg_file.write_text(json.dumps(self._cfg({"plugins": {"inherit_env": True}})), encoding="utf-8")

        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "audit" / "plugins" / "androguard" / "runner.py"),
                "--apk",
                str(self.apk),
                "--workdir",
                str(wd),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        art = wd / AG.ARTEFACT_NAME
        self.assertTrue(art.is_file())
        written = json.loads(art.read_text(encoding="utf-8"))
        self.assertEqual(written["engine"], "androguard")
        self.assertEqual(written["androguard_version"], "4.9.0-stub")
        self.assertEqual(written["findings"], [])
        self.assertTrue(written["metadata"]["signing"]["v2"])

    def test_inspect_module_sanitizes_host_paths_and_supports_dex_wrappers(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "androguard_inspect_mod", ROOT / "audit" / "plugins" / "androguard" / "_inspect.py"
        )
        ins = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(ins)

        class _BadApk:
            def __init__(self, path):
                raise ValueError(f"cannot open {path}")

        class _DexObj:
            def __init__(self, buf):
                self._buf = buf

            def get_buff(self):
                return self._buf

        class _GoodApk:
            def __init__(self, _path):
                pass

            def get_package(self):
                return "com.example.x"

            def get_files(self):
                return ["classes.dex", "CLASSES2.DEX"]

            def get_android_resources(self):
                return object()

            def is_signed_v1(self):
                return True

            def is_signed_v2(self):
                return False

            def is_signed_v3(self):
                return False

            def get_certificates(self):
                return [
                    type("C1", (), {"hash_algo": "sha256", "subject": "CN=One"})(),
                    type("C2", (), {"hash_algo": "sha256", "subject": "CN=Two"})(),
                ]

            def get_dex_names(self):
                return ["classes.dex"]

            def get_all_dex(self):
                return [_DexObj(b"dex\n035\x00")]

        class _Caller:
            class_name = "Lcom/example/x/Mod;"
            name = "go"
            descriptor = "()V"

        class _Target:
            class_name = "Ljava/lang/Runtime;"
            name = "exec"
            descriptor = "()V"

            def get_xref_from(self):
                return [(None, _Caller())]  # 2-tuple variant

        class _Analysis:
            def add(self, _d):
                pass

            def create_xref(self):
                pass

            def get_classes(self):
                return []

            def get_methods(self):
                return []

            def find_methods(self, classname="", methodname=""):
                return [_Target()] if "Runtime" in classname else []

        with mock.patch.object(ins, "_import_androguard", return_value=(_BadApk, lambda b: b, _Analysis, "4.0")):
            res_err = ins.inspect_apk(self.apk)
        self.assertEqual(res_err["status"], "error")
        self.assertNotIn(str(self.root), res_err["reason"])
        self.assertIn(self.apk.name, res_err["reason"])

        with mock.patch.object(ins, "_import_androguard", return_value=(_GoodApk, lambda b: b, _Analysis, "3.4.0")):
            res_ok = ins.inspect_apk(self.apk)
        self.assertEqual(res_ok["status"], "ok")
        self.assertEqual(res_ok["embedded_dex"], ["CLASSES2.DEX"])
        self.assertEqual(len(res_ok["signing"]["cert_entries"]), 2)
        self.assertEqual(len(res_ok["xrefs"]), 1)
        self.assertEqual(res_ok["xrefs"][0]["offset"], 0)

    def test_cli_plugins_list_and_skip_choices_include_androguard(self):
        # Force the unavailable path with a missing interpreter so the result is
        # independent of whether this checkout has .venv-analyzers installed.
        cfg = self._cfg({"analyzers": {"androguard": {
            "enabled": False,
            "python_bin": str(self.root / "missing-android-python"),
        }}})
        cfg_file = self.root / "cfg.json"
        cfg_file.write_text(json.dumps(cfg), encoding="utf-8")

        with mock.patch("builtins.print") as mprint:
            rc = CLI.main(["plugins", "--list", "--config", str(cfg_file)])
        self.assertEqual(rc, 0)
        listed = "\n".join(str(c.args[0]) for c in mprint.call_args_list if c.args)
        self.assertIn("androguard", listed)

        # Explicit --name androguard runs even when enabled=false and records unavailable
        rc2 = CLI.main(["plugins", "--name", "androguard", "--apk", str(self.apk), "--config", str(cfg_file)])
        self.assertEqual(rc2, 0)
        wd = C.workdir_for(self.apk, cfg=C.load_config(str(cfg_file)))
        manifest = C.load_run_manifest(wd)
        self.assertEqual(manifest["androguard"]["status"], "unavailable")

        # `all --skip androguard` skips androguard cleanly even when enabled in config
        cfg_enabled = self._cfg({"analyzers": {"androguard": {"enabled": True}}})
        cfg_file.write_text(json.dumps(cfg_enabled), encoding="utf-8")
        with mock.patch("audit._run_apkid_stage", return_value=None), \
             mock.patch("audit._run_osv_scanner_stage", return_value=None), \
             mock.patch("audit._run_optional_plugin_stage", return_value=None) as m_opt:
            rc3 = CLI.main([
                "all", "--apk", str(self.apk), "--config", str(cfg_file),
                "--skip", "inventory", "--skip", "static", "--skip", "sca",
                "--skip", "sbom", "--skip", "mobsf", "--skip", "report",
                "--skip", "androguard",
            ])
        self.assertEqual(rc3, 0)
        m_opt.assert_not_called()

        with mock.patch("audit._run_apkid_stage", return_value=None), \
             mock.patch("audit._run_osv_scanner_stage", return_value=None), \
             mock.patch("audit._run_optional_plugin_stage", return_value=None) as m_opt2:
            rc4 = CLI.main([
                "all", "--apk", str(self.apk), "--config", str(cfg_file),
                "--skip", "inventory", "--skip", "static", "--skip", "sca",
                "--skip", "sbom", "--skip", "mobsf", "--skip", "report",
            ])
        self.assertEqual(rc4, 0)
        called_names = [call.kwargs["manifest"]["name"] for call in m_opt2.call_args_list]
        self.assertIn("androguard", called_names)

    def test_resolve_python_bin_falls_back_to_venv_androguard(self):
        fake_root = self.root / "repo"
        ag_py = fake_root / ".venv-androguard" / "bin" / "python"
        ag_py.parent.mkdir(parents=True)
        ag_py.write_text("#!/bin/sh\n", encoding="utf-8")
        ag_py.chmod(0o755)
        ok_proc = mock.MagicMock(returncode=0)
        with mock.patch.object(C, "ROOT", fake_root), \
             mock.patch.object(AG.os, "access", return_value=True), \
             mock.patch.object(AG.importlib.util, "find_spec", return_value=None), \
             mock.patch.object(AG.subprocess, "run", return_value=ok_proc):
            resolved = AG.resolve_python_bin({"analyzers": {"androguard": {"enabled": True}}})
        self.assertEqual(resolved, str(ag_py))


if __name__ == "__main__":
    unittest.main()
