"""Tests for the optional Semgrep local-rules subprocess analyzer plugin."""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
import os
import stat
import subprocess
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

from lib import artifact_health as AH  # noqa: E402
from lib import assessment_context as AC  # noqa: E402
from lib import common as C  # noqa: E402
from lib import coverage as COV  # noqa: E402
from lib import coverage_engine as CE  # noqa: E402
from lib import masvs_taxonomy as MT  # noqa: E402
from lib import report_load as RL  # noqa: E402
from lib import report_render as RR  # noqa: E402
from lib import schema as SC  # noqa: E402
from lib import semgrep_plugin as SG  # noqa: E402
from lib.plugins import runner as PR  # noqa: E402
from tests._exec_tmp import exec_tempdir  # noqa: E402


class TestSemgrepPlugin(unittest.TestCase):
    """Contract, isolation, local-rules enforcement, redaction, and schema tests."""

    def setUp(self):
        self._old_cfg = copy.deepcopy(dict(C.CONFIG))
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work" / "com.example.app"
        self.work.mkdir(parents=True)
        (self.work / "jadx" / "sources" / "com" / "example").mkdir(parents=True)
        (self.work / "jadx" / "sources" / "com" / "example" / "Main.java").write_text(
            "class Main {}\n", encoding="utf-8"
        )
        self.apk = self.root / "app.apk"
        with zipfile.ZipFile(self.apk, "w") as z:
            z.writestr("AndroidManifest.xml", b"dummy")
        self.rules_dir = self.root / "local_rules"
        self.rules_dir.mkdir()
        (self.rules_dir / "custom.yaml").write_text("rules: []\n", encoding="utf-8")

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._old_cfg)
        self.td.cleanup()

    def test_manifest_discovered_disabled_by_default_and_no_lgpl_import(self):
        manifests = PR.discover()
        self.assertIn("semgrep", manifests)
        m = manifests["semgrep"]
        self.assertEqual(m["network"], "denied")
        self.assertTrue(m["offline"])
        self.assertEqual(m["config_key"], "analyzers.semgrep.enabled")
        self.assertEqual(m["artefact"], "findings.semgrep.json")
        self.assertIn("LGPL", m["license"])
        self.assertIn("local", m["attribution"].lower())

        # Disabled by default (both boolean false and string "false") -> not_run
        res = PR.run_plugin(m, apk=self.apk, cfg={}, workdir=self.work)
        self.assertEqual(res["status"], "not_run")
        res_str = PR.run_plugin(
            m,
            apk=self.apk,
            cfg={"analyzers": {"semgrep": {"enabled": "false"}}},
            workdir=self.work,
        )
        self.assertEqual(res_str["status"], "not_run")

        # Never import semgrep Python package into SecAudit
        for py_path in (
            ROOT / "audit" / "lib" / "semgrep_plugin.py",
            ROOT / "audit" / "plugins" / "semgrep" / "runner.py",
        ):
            tree = ast.parse(py_path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotEqual(alias.name.split(".")[0], "semgrep", str(py_path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotEqual(node.module.split(".")[0], "semgrep", str(py_path))

        # Bundled local rules directory exists and contains expected rules
        default_rules = ROOT / "audit" / "plugins" / "semgrep" / "rules" / "android-security.yaml"
        self.assertTrue(default_rules.is_file())
        rule_text = default_rules.read_text(encoding="utf-8")
        self.assertIn("SEMGREP-WEBVIEW-JS-BRIDGE", rule_text)
        self.assertIn("SEMGREP-EMPTY-TRUST-MANAGER", rule_text)
        self.assertIn("throws ...", rule_text)
        self.assertIn("MASVS-PLATFORM-2", rule_text)

    def test_remote_escaping_and_non_yaml_rules_configs_are_rejected(self):
        # The outside-boundary case is derived from the checkout itself (a
        # sibling of the repository root), never from the ambient tempdir: an
        # operator may point TMPDIR inside the repository, which would place a
        # tempfile-based root within the boundary and void the case.
        outside_rules = str(C.ROOT.parent / "semgrep-rules-outside" / "custom.yaml")
        for bad_cfg in (
            "auto",
            "p/android",
            "r/java.lang.security",
            "https://semgrep.dev/c/p/android",
            "http://example.com/rules.yaml",
            "../../outside.yaml",
            outside_rules,
        ):
            with self.assertRaises(C.StageUnavailable):
                SG.resolve_rules_dir({"analyzers": {"semgrep": {"rules_dir": bad_cfg}}})

        # Single file validation within boundary: .yaml passes, .txt fails
        txt_file = self.rules_dir / "not_yaml.txt"
        txt_file.write_text("hello", encoding="utf-8")
        with self.assertRaises(C.StageUnavailable):
            SG.resolve_rules_dir(
                {"analyzers": {"semgrep": {"rules_dir": "local_rules/not_yaml.txt"}}},
                _rules_root=self.root,
            )
        resolved_single = SG.resolve_rules_dir(
            {"analyzers": {"semgrep": {"rules_dir": "local_rules/custom.yaml"}}},
            _rules_root=self.root,
        )
        self.assertEqual(resolved_single, (self.rules_dir / "custom.yaml").resolve())

        # Empty directory without YAML rules fails
        empty_dir = self.root / "empty_rules"
        empty_dir.mkdir()
        with self.assertRaises(C.StageUnavailable):
            SG.resolve_rules_dir(
                {"analyzers": {"semgrep": {"rules_dir": "empty_rules"}}},
                _rules_root=self.root,
            )

        # Through isolated runner subprocess: remote/escaping config -> error (exit 1)
        m = PR.discover()["semgrep"]
        for bad_sub in ("p/android", "../../etc/passwd"):
            res = PR.run_plugin(
                m,
                apk=self.apk,
                cfg={"analyzers": {"semgrep": {"enabled": True, "rules_dir": bad_sub}}},
                workdir=self.work,
            )
            self.assertEqual(res["status"], "error")

    def test_semgrep_bin_never_probes_cwd_for_bare_command(self):
        cwd_fake = self.work / "semgrep"
        cwd_fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        cwd_fake.chmod(cwd_fake.stat().st_mode | stat.S_IXUSR)
        prev_cwd = os.getcwd()
        try:
            os.chdir(self.work)
            with mock.patch.object(SG.shutil, "which", return_value=None), \
                 mock.patch.object(SG.os, "access", return_value=True):
                resolved = SG.semgrep_bin({"analyzers": {"semgrep": {"binary": "semgrep"}}})
            self.assertNotEqual(resolved, str(cwd_fake.resolve()))
        finally:
            os.chdir(prev_cwd)

        # Repo-relative binary with path separator resolves against C.ROOT
        fake_root = self.root / "repo_root"
        repo_bin = fake_root / "tools" / "semgrep"
        repo_bin.parent.mkdir(parents=True)
        repo_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        repo_bin.chmod(repo_bin.stat().st_mode | stat.S_IXUSR)
        with mock.patch.object(C, "ROOT", fake_root), \
             mock.patch.object(SG.os, "access", return_value=True):
            self.assertEqual(
                SG.semgrep_bin({"analyzers": {"semgrep": {"binary": "tools/semgrep"}}}),
                str(repo_bin.resolve()),
            )

    def test_run_semgrep_maps_timeout_to_124(self):
        # Process-group kill-on-timeout is enforced by the shared bounded
        # executor (see test_core_common); here the timeout mapping into the
        # CompletedProcess contract the stage consumes is what is under test.
        res_in = C.BoundedResult(
            returncode=-9, stdout="", stderr="worker stderr", timed_out=True,
            duration_sec=5.0,
        )
        with mock.patch.object(C, "run_bounded", return_value=res_in):
            res = SG._run_semgrep(["semgrep", "scan"], timeout=5)
        self.assertEqual(res.returncode, 124)
        self.assertIn("timeout after 5s", res.stderr)
        self.assertIn("worker stderr", res.stderr)

    def test_run_semgrep_passes_credential_stripped_child_env(self):
        res_in = C.BoundedResult(
            returncode=0, stdout="", stderr="", timed_out=False,
            duration_sec=1.0,
        )
        seen: dict = {}

        def _spy(cmd, **kwargs):
            seen.update(kwargs)
            return res_in

        with mock.patch.dict(
            os.environ,
            {
                "MOBSF_API_KEY": "synthetic-mobsf",
                "DATABASE_URL": "synthetic-database-url",
                "AWS_SECRET_KEY_PROD": "synthetic-aws-secret",
                "HOST_ONLY": "1",
            },
        ), mock.patch.object(C, "run_bounded", side_effect=_spy):
            res = SG._run_semgrep(
                ["semgrep", "scan"], timeout=5,
                cfg={"plugins": {"inherit_env": True}},
            )
        self.assertEqual(res.returncode, 0)
        env = seen.get("env") or {}
        self.assertEqual(env.get("SECAUDIT_PLUGIN_ISOLATED"), "1")
        self.assertEqual(env.get("HOST_ONLY"), "1")
        for name in ("MOBSF_API_KEY", "DATABASE_URL", "AWS_SECRET_KEY_PROD"):
            self.assertNotIn(name, env)

    def test_run_semgrep_does_not_misreport_stdout_overflow_as_timeout(self):
        # A truncated stdout must NOT be reported as a timeout: a chatty
        # engine writing progress to stdout while a valid --output file is
        # written is a successful run (the stage consumes the file).  The
        # retained stdout carries the truncation note, so the file-missing
        # fallback path still refuses the oversize payload instead of parsing
        # half of it into a clean zero-finding result.
        res_in = C.BoundedResult(
            returncode=0, stdout="x", stderr="", timed_out=False,
            duration_sec=1.0, stdout_truncated=True,
        )
        with mock.patch.object(C, "run_bounded", return_value=res_in):
            res = SG._run_semgrep(["semgrep", "scan"], timeout=5)
        self.assertEqual(res.returncode, 0)
        self.assertNotIn("timeout after 5s", res.stderr)

    def test_honest_degradation_unavailable_timeout_error_oversize_and_ran_no_findings(self):
        m = PR.discover()["semgrep"]

        # 1. Missing binary -> unavailable (uses default local rules inside C.ROOT)
        res_unavail = PR.run_plugin(
            m,
            apk=self.apk,
            cfg={"analyzers": {"semgrep": {
                "enabled": True,
                "binary": str(self.root / "missing-semgrep"),
            }}},
            workdir=self.work,
        )
        self.assertEqual(res_unavail["status"], "unavailable")

        # 2. Missing decompiled/decoded sources -> unavailable
        empty_work = self.root / "empty_work"
        empty_work.mkdir()
        with mock.patch.object(SG, "semgrep_bin", return_value="/usr/bin/semgrep"):
            with self.assertRaises(C.StageUnavailable) as cm:
                SG.scan_apk(
                    self.apk,
                    cfg={"analyzers": {"semgrep": {"enabled": True, "rules_dir": "local_rules"}}},
                    workdir=empty_work,
                    _rules_root=self.root,
                )
        self.assertIn("no decoded or decompiled", str(cm.exception).lower())

        # 3. Output byte cap (default 16 MiB, configurable via max_output_bytes)
        self.assertEqual(SG.DEFAULT_MAX_OUTPUT_BYTES, 16 * 1024 * 1024)
        oversize_payload = json.dumps({
            "version": "1.186.0",
            "results": [{"check_id": "X", "path": "a.java", "extra": {"message": "A" * 2048}}],
        })

        def _write_oversize_output(cmd, *, timeout, max_output_bytes=None, cfg=None):
            out_idx = cmd.index("--output") + 1
            Path(cmd[out_idx]).write_text(oversize_payload, encoding="utf-8")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with mock.patch.object(SG, "semgrep_bin", return_value="/fake/semgrep"), \
             mock.patch.object(SG, "_run_semgrep", side_effect=_write_oversize_output):
            with self.assertRaises(C.StageUnavailable) as cm_cap:
                SG.scan_apk(
                    self.apk,
                    cfg={"analyzers": {"semgrep": {
                        "enabled": True,
                        "rules_dir": "local_rules",
                        "max_output_bytes": 1024,
                    }}},
                    workdir=self.work,
                    _rules_root=self.root,
                )
        self.assertIn("exceeded 1024 bytes", str(cm_cap.exception))

        # 4. Runner exit mapping: disabled/unavailable -> 0, timeout -> 124, error -> 1
        spec = importlib.util.spec_from_file_location(
            "semgrep_plugin_runner", ROOT / "audit" / "plugins" / "semgrep" / "runner.py"
        )
        runner_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner_mod)

        disabled_cfg = self.root / "disabled_cfg.json"
        disabled_cfg.write_text(json.dumps({"analyzers": {"semgrep": {"enabled": False}}}), encoding="utf-8")
        with mock.patch.dict(os.environ, {"SECAUDIT_PLUGIN_CONFIG": str(disabled_cfg)}):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(self.work)]), 0)
            self.assertFalse((self.work / SG.ARTEFACT_NAME).exists())

        cfg_file = self.root / "cfg.json"
        cfg_file.write_text(json.dumps({
            "analyzers": {"semgrep": {
                "enabled": True,
                "binary": "/fake/semgrep",
                "timeout_sec": 10,
            }}
        }), encoding="utf-8")

        with mock.patch.dict(os.environ, {"SECAUDIT_PLUGIN_CONFIG": str(cfg_file)}), \
             mock.patch.object(SG, "semgrep_bin", return_value="/fake/semgrep"):
            to_proc = subprocess.CompletedProcess(args=["semgrep"], returncode=124, stdout="", stderr="timeout after 10s")
            with mock.patch.object(SG, "_run_semgrep", return_value=to_proc):
                self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(self.work)]), 124)

            err_proc = subprocess.CompletedProcess(args=["semgrep"], returncode=2, stdout="", stderr="parse failure")
            with mock.patch.object(SG, "_run_semgrep", return_value=err_proc):
                self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(self.work)]), 1)

            bad_json = subprocess.CompletedProcess(args=["semgrep"], returncode=0, stdout="{bad", stderr="")
            with mock.patch.object(SG, "_run_semgrep", return_value=bad_json):
                self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(self.work)]), 1)

            empty_ok = subprocess.CompletedProcess(
                args=["semgrep"],
                returncode=0,
                stdout=json.dumps({"version": "1.186.0", "results": [], "errors": []}),
                stderr="",
            )
            with mock.patch.object(SG, "_run_semgrep", return_value=empty_ok):
                self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(self.work)]), 0)
            doc = json.loads((self.work / SG.ARTEFACT_NAME).read_text(encoding="utf-8"))
            self.assertEqual(doc["findings"], [])

    def test_scan_targets_avoid_java_smali_duplication_and_cover_apktool_fallback(self):
        # Case A: jadx/sources + apktool/AndroidManifest.xml + apktool/res + apktool/smali
        # Must include jadx/sources, AndroidManifest.xml, and res, while omitting smali to avoid duplicates.
        (self.work / "apktool" / "res" / "values").mkdir(parents=True)
        (self.work / "apktool" / "smali" / "com" / "example").mkdir(parents=True)
        (self.work / "apktool" / "AndroidManifest.xml").write_text("<manifest/>", encoding="utf-8")
        targets_with_jadx = SG._apk_scan_targets(self.work)
        self.assertEqual(
            targets_with_jadx,
            [
                self.work / "jadx" / "sources",
                self.work / "apktool" / "AndroidManifest.xml",
                self.work / "apktool" / "res",
            ],
        )

        # Case B: jadx absent -> covers AndroidManifest.xml, res, and smali*
        apktool_only_work = self.root / "apktool_only"
        (apktool_only_work / "apktool" / "res" / "values").mkdir(parents=True)
        (apktool_only_work / "apktool" / "smali" / "com" / "example").mkdir(parents=True)
        (apktool_only_work / "apktool" / "AndroidManifest.xml").write_text(
            '<manifest><application android:allowBackup="true"/></manifest>',
            encoding="utf-8",
        )
        (apktool_only_work / "apktool" / "res" / "values" / "strings.xml").write_text("<resources/>", encoding="utf-8")

        payload = {
            "version": "1.186.0",
            "results": [
                {
                    "check_id": "SEMGREP-XML-ALLOW-BACKUP",
                    "path": str(apktool_only_work / "apktool" / "AndroidManifest.xml"),
                    "start": {"line": 1},
                    "extra": {
                        "severity": "INFO",
                        "message": 'XML configuration sets android:allowBackup="true".',
                        "lines": '<application android:allowBackup="true"/>',
                        "metadata": {
                            "masvs": "MASVS-STORAGE-2",
                            "cwe": "CWE-921",
                            "confidence": "confirmed",
                            "secaudit_severity": "medium",
                        },
                    },
                },
                {
                    "check_id": "SEMGREP-SMALI-RULE",
                    "path": str(apktool_only_work / "apktool" / "smali" / "com" / "google" / "Sdk.smali"),
                    "start": {"line": 8},
                    "extra": {
                        "severity": "WARNING",
                        "message": "Third-party SDK smali match",
                        "lines": ".method foo()V",
                        "metadata": {"masvs": "MASVS-CODE-4", "confidence": "potential"},
                    },
                },
                {
                    "check_id": "SEMGREP-XML-RES-SECRET",
                    "path": str(apktool_only_work / "apktool" / "res" / "values" / "strings.xml"),
                    "start": {"line": 1},
                    "extra": {
                        "severity": "WARNING",
                        "message": "Resource finding",
                        "lines": "<resources/>",
                        "metadata": {"masvs": "MASVS-STORAGE-1", "confidence": "likely"},
                    },
                },
            ],
            "errors": [],
        }
        proc_ok = subprocess.CompletedProcess(
            args=["semgrep"], returncode=0, stdout=json.dumps(payload), stderr=""
        )
        cfg = {"analyzers": {"semgrep": {"enabled": True, "rules_dir": "local_rules"}}}
        with mock.patch.object(SG, "semgrep_bin", return_value="/usr/bin/semgrep"), \
             mock.patch.object(SG, "_run_semgrep", return_value=proc_ok) as mrun:
            doc = SG.scan_apk(self.apk, cfg=cfg, workdir=apktool_only_work, _rules_root=self.root)

        cmd = mrun.call_args[0][0]
        self.assertIn(str((apktool_only_work / "apktool" / "AndroidManifest.xml").resolve()), cmd)
        self.assertIn(str((apktool_only_work / "apktool" / "res").resolve()), cmd)
        self.assertIn(str((apktool_only_work / "apktool" / "smali").resolve()), cmd)
        self.assertEqual(doc["skipped_thirdparty"], 1)
        locs = [f["location"] for f in doc["findings"]]
        self.assertEqual(locs, ["apktool/AndroidManifest.xml:1", "apktool/res/values/strings.xml:1"])

    def test_scan_filters_with_classify_path_counts_platform_redacts_and_validates(self):
        C.write_json(self.work / "inventory.json", {"package": "com.example.app"})
        secret_tok = "ghp_" + "x" * 36
        multi_secret = 'putString("auth_token", "my secret multi word value")'
        payload = {
            "version": "1.186.0",
            "results": [
                {
                    "check_id": "audit.plugins.semgrep.rules.SEMGREP-WEBVIEW-JS-BRIDGE",
                    "path": str(self.work / "jadx" / "sources" / "com" / "example" / "Main.java"),
                    "start": {"line": 42},
                    "extra": {
                        "severity": "WARNING",
                        "message": f"WebView JS bridge exposed token {secret_tok}",
                        "lines": f"prefs.edit().{multi_secret};",
                        "metadata": {
                            "masvs": "MASVS-PLATFORM-2",
                            "cwe": "CWE-749",
                            "confidence": "likely",
                            "secaudit_severity": "high",
                        },
                    },
                },
                {
                    "check_id": "SEMGREP-INSECURE-RANDOM",
                    "path": str(self.work / "jadx" / "sources" / "com" / "custom" / "sdk" / "Util.java"),
                    "start": {"line": 12},
                    "extra": {
                        "severity": "WARNING",
                        "message": "Dot-configured third-party SDK Random",
                        "lines": "new java.util.Random();",
                        "metadata": {
                            "masvs": "MASVS-CRYPTO-1",
                            "cwe": "CWE-338",
                            "confidence": "potential",
                        },
                    },
                },
                {
                    "check_id": "SEMGREP-INSECURE-RANDOM",
                    "path": str(self.work / "jadx" / "sources" / "androidx" / "core" / "Helper.java"),
                    "start": {"line": 5},
                    "extra": {
                        "severity": "WARNING",
                        "message": "Platform code ignored",
                        "lines": "new java.util.Random();",
                        "metadata": {"masvs": "MASVS-CRYPTO-1", "confidence": "potential"},
                    },
                },
            ],
            "errors": [],
        }

        def _write_output(cmd, *, timeout, max_output_bytes=None, cfg=None):
            out_idx = cmd.index("--output") + 1
            Path(cmd[out_idx]).write_text(json.dumps(payload), encoding="utf-8")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        cfg = {
            "paths": {"work": str(self.root / "work"), "reports": str(self.root / "reports")},
            "scan": {"skip_thirdparty_paths": ["com.custom.sdk"]},
            "analyzers": {"semgrep": {"enabled": True, "rules_dir": "local_rules"}},
        }
        with mock.patch.object(SG, "semgrep_bin", return_value="/usr/bin/semgrep"), \
             mock.patch.object(SG, "_run_semgrep", side_effect=_write_output) as mrun:
            doc = SG.scan_apk(self.apk, cfg=cfg, workdir=self.work, _rules_root=self.root)

        cmd = mrun.call_args[0][0]
        self.assertIn("--metrics=off", cmd)
        self.assertIn("--config", cmd)
        self.assertIn("--output", cmd)
        self.assertNotIn("auto", cmd)
        self.assertTrue(doc["local_rules_only"])
        self.assertEqual(doc["skipped_thirdparty"], 1)
        self.assertEqual(doc["skipped_platform"], 1)
        self.assertEqual(len(doc["findings"]), 1)

        f = doc["findings"][0]
        self.assertEqual(f["rule_id"], "SEMGREP-WEBVIEW-JS-BRIDGE")
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["confidence"], "likely")
        self.assertTrue(MT.is_valid_masvs(f["masvs"]))
        self.assertEqual(f["location"], "jadx/sources/com/example/Main.java:42")
        SC.validate_finding(SC.from_plugin(f, engine="semgrep", artefact=SG.ARTEFACT_NAME))

        raw_written = (self.work / SG.ARTEFACT_NAME).read_text(encoding="utf-8")
        self.assertNotIn(secret_tok, raw_written)
        self.assertNotIn("my secret multi word value", raw_written)
        self.assertIn("ghp_[REDACTED]", raw_written)

        # Include SDK findings and verify sdk_package matches static classify_path + provenance badge
        cfg_sdk = {
            **cfg,
            "scan": {**cfg["scan"], "include_sdk_scan": True},
        }
        with mock.patch.object(SG, "semgrep_bin", return_value="/usr/bin/semgrep"), \
             mock.patch.object(SG, "_run_semgrep", side_effect=_write_output):
            doc_sdk = SG.scan_apk(self.apk, cfg=cfg_sdk, workdir=self.work, _rules_root=self.root)
        self.assertEqual(len(doc_sdk["findings"]), 2)
        self.assertEqual(doc_sdk["skipped_platform"], 1)
        sdk_f = [x for x in doc_sdk["findings"] if x["origin"] == "sdk"][0]
        self.assertEqual(sdk_f["sdk_package"], "com.custom.sdk")

        loaded = RL.load_findings("com.example.app", cfg=cfg_sdk)
        self.assertEqual(len(loaded), 2)
        self.assertNotIn(secret_tok, json.dumps(loaded))

        # Provenance icon and display order include semgrep
        self.assertIn("semgrep", RR._PROVENANCE_ICONS)
        self.assertIn("semgrep", RR._SOURCE_DISPLAY_ORDER)
        badge = RR._format_source({"source": "static+semgrep", "sources": ["semgrep", "static"]})
        self.assertIn("semgrep", badge)
        self.assertIn("static", badge)

    def test_cli_plugins_list_explicit_name_override_skip_and_all_skip_flags(self):
        import audit as CLI

        cfg_file = self.root / "cli_cfg.json"
        work_dir = self.root / "cli_work"
        reports_dir = self.root / "cli_reports"
        cfg_dict = {
            "paths": {"apks": str(self.root), "work": str(work_dir), "reports": str(reports_dir)},
            "analyzers": {
                "apkid": {"enabled": True, "bin": str(self.root / "missing-apkid")},
                "osv_scanner": {"enabled": True, "binary": str(self.root / "missing-osv")},
                "semgrep": {"enabled": False, "binary": str(self.root / "missing-semgrep")},
            },
        }
        cfg_file.write_text(json.dumps(cfg_dict), encoding="utf-8")

        self.assertEqual(CLI.main(["plugins", "--list", "--config", str(cfg_file)]), 0)
        with self.assertRaises(SystemExit):
            CLI.main(["plugins", "--list", "--name", "semgrep", "--config", str(cfg_file)])
        with self.assertRaises(SystemExit):
            CLI.main(["plugins", "--list", "--skip", "semgrep", "--config", str(cfg_file)])

        # Explicit --name semgrep runs even though analyzers.semgrep.enabled=False
        rc_strict = CLI.main([
            "plugins", "--config", str(cfg_file), "--apk", str(self.apk),
            "--name", "semgrep", "--strict",
        ])
        self.assertEqual(rc_strict, 2)
        wd = C.workdir_for(self.apk, cfg=cfg_dict)
        manifest = C.load_run_manifest(wd)
        self.assertEqual(manifest["semgrep"]["status"], "unavailable")

        # `plugins --skip osv_scanner` skips osv_scanner without running it
        cfg_multi = {
            "paths": {"apks": str(self.root), "work": str(work_dir), "reports": str(reports_dir)},
            "analyzers": {
                "osv_scanner": {"enabled": True},
                "semgrep": {"enabled": True},
            },
        }
        cfg_file.write_text(json.dumps(cfg_multi), encoding="utf-8")
        with mock.patch("audit._run_optional_plugin_stage", return_value=None) as m_plug:
            rc_p_skip = CLI.main([
                "plugins", "--config", str(cfg_file), "--apk", str(self.apk),
                "--skip", "osv_scanner",
            ])
        self.assertEqual(rc_p_skip, 0)
        self.assertEqual(m_plug.call_count, 1)
        self.assertEqual(m_plug.call_args[1]["manifest"]["name"], "semgrep")

        # Empty enabled plugins (when osv_scanner and semgrep both disabled) exits 0 cleanly
        cfg_disabled = {
            "paths": {"apks": str(self.root), "work": str(work_dir), "reports": str(reports_dir)},
            "analyzers": {"semgrep": {"enabled": False}, "osv_scanner": {"enabled": False}},
        }
        cfg_file.write_text(json.dumps(cfg_disabled), encoding="utf-8")
        self.assertEqual(CLI.main(["plugins", "--config", str(cfg_file), "--apk", str(self.apk)]), 0)

        # `all --skip plugins` skips optional plugins (semgrep + osv_scanner) while running apkid
        cfg_all = {
            "paths": {"apks": str(self.root), "work": str(work_dir), "reports": str(reports_dir)},
            "analyzers": {
                "apkid": {"enabled": True},
                "osv_scanner": {"enabled": True},
                "semgrep": {"enabled": True},
            },
        }
        cfg_file.write_text(json.dumps(cfg_all), encoding="utf-8")
        with mock.patch("audit._run_apkid_stage", return_value=None) as m_apkid, \
             mock.patch("audit._run_osv_scanner_stage", return_value=None) as m_osv, \
             mock.patch("audit._run_optional_plugin_stage", return_value=None) as m_opt:
            rc_skip_plugs = CLI.main([
                "all", "--config", str(cfg_file), "--apk", str(self.apk),
                "--skip", "inventory", "--skip", "static", "--skip", "sca",
                "--skip", "sbom", "--skip", "mobsf", "--skip", "report",
                "--skip", "plugins",
            ])
        self.assertEqual(rc_skip_plugs, 0)
        m_apkid.assert_called_once()
        m_osv.assert_not_called()
        m_opt.assert_not_called()

        # Individual --skip semgrep skips semgrep only while running osv_scanner
        with mock.patch("audit._run_apkid_stage", return_value=None), \
             mock.patch("audit._run_osv_scanner_stage", return_value=None) as m_osv2, \
             mock.patch("audit._run_optional_plugin_stage", return_value=None) as m_opt2:
            rc_skip_sg = CLI.main([
                "all", "--config", str(cfg_file), "--apk", str(self.apk),
                "--skip", "inventory", "--skip", "static", "--skip", "sca",
                "--skip", "sbom", "--skip", "mobsf", "--skip", "report",
                "--skip", "semgrep",
            ])
        self.assertEqual(rc_skip_sg, 0)
        m_osv2.assert_called_once()
        m_opt2.assert_not_called()

    def test_run_plugin_stderr_with_unavailable_keywords_still_reports_error(self):
        m = PR.discover()["semgrep"]
        (self.work / "apktool").mkdir(parents=True, exist_ok=True)
        (self.work / "apktool" / "AndroidManifest.xml").write_text("<manifest/>", encoding="utf-8")

        with exec_tempdir() as bin_td:
            bin_dir = Path(bin_td)
            # Subprocess exit 2 whose stderr happens to say "rule file not found" must map to "error".
            crash_bin = bin_dir / "crash-semgrep"
            crash_bin.write_text("#!/bin/sh\necho 'rule file not found' >&2\nexit 2\n", encoding="utf-8")
            crash_bin.chmod(0o755)
            res_err = PR.run_plugin(
                m,
                apk=self.apk,
                cfg={
                    "paths": {"work": str(self.root / "work")},
                    "analyzers": {"semgrep": {"enabled": True, "binary": str(crash_bin)}},
                },
                workdir=self.work,
            )
            self.assertEqual(res_err["status"], "error")
            self.assertEqual(res_err["returncode"], 1)

            # Invalid JSON written to --output -> "error".
            bad_json_bin = bin_dir / "badjson-semgrep"
            bad_json_bin.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "args = sys.argv[1:]\n"
                "out = args[args.index('--output') + 1]\n"
                "open(out, 'w').write('{not-json')\n",
                encoding="utf-8",
            )
            bad_json_bin.chmod(0o755)
            res_bad = PR.run_plugin(
                m,
                apk=self.apk,
                cfg={
                    "paths": {"work": str(self.root / "work")},
                    "analyzers": {"semgrep": {"enabled": True, "binary": str(bad_json_bin)}},
                },
                workdir=self.work,
            )
            self.assertEqual(res_bad["status"], "error")
            self.assertEqual(res_bad["returncode"], 1)

    def test_expanded_semgrep_rules_and_canonical_correlation_dedup(self):
        """android-security.yaml covers expanded Java/Kotlin rule set and deduplicates against static in correlate."""
        from lib import correlate as CORR

        rule_text = (ROOT / "audit" / "plugins" / "semgrep" / "rules" / "android-security.yaml").read_text(encoding="utf-8")
        expected_ids = (
            "SEMGREP-WEBVIEW-JS-BRIDGE",
            "SEMGREP-WEBVIEW-EVALUATE-JS",
            "SEMGREP-SQL-RAWQUERY",
            "SEMGREP-SQL-CONTENT-PROVIDER",
            "SEMGREP-EMPTY-TRUST-MANAGER",
            "SEMGREP-WORLD-MODE",
            "SEMGREP-INSECURE-RANDOM",
            "SEMGREP-XML-ALLOW-BACKUP",
            "SEMGREP-PENDING-INTENT-MUTABLE",
            "SEMGREP-PENDING-INTENT-UNSAFE-IMPLICIT",
            "SEMGREP-INTENT-REDIRECT",
            "SEMGREP-ZIP-SLIP",
            "SEMGREP-CRYPTO-ECB",
            "SEMGREP-WEAK-CIPHER",
            "SEMGREP-STATIC-IV",
        )
        for rid in expected_ids:
            self.assertIn(f"- id: {rid}", rule_text)
            self.assertIn(rid.lower(), SC.CANONICAL_ALIASES)

        # On-disk source context + same-scan dedup in parse_semgrep_output
        java_dir = self.work / "jadx" / "sources" / "com" / "example" / "app"
        java_dir.mkdir(parents=True)
        main_java = java_dir / "BridgeAct.java"
        main_java.write_text(
            "package com.example.app;\n"
            "import android.webkit.WebView;\n"
            "public class BridgeAct {\n"
            "    void setup(WebView wv) {\n"
            "        wv.addJavascriptInterface(this, \"api\");\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        payload = {
            "version": "1.186.0",
            "results": [
                {
                    "check_id": "SEMGREP-WEBVIEW-JS-BRIDGE",
                    "path": str(main_java),
                    "start": {"line": 5},
                    "extra": {
                        "message": "Bridge exposed",
                        "severity": "WARNING",
                        "lines": 'wv.addJavascriptInterface(this, "api");',
                        "metadata": {
                            "canonical_rule_id": "WEB-JS-BRIDGE",
                            "masvs": "MASVS-PLATFORM-2",
                            "cwe": "CWE-749",
                            "confidence": "likely",
                            "secaudit_severity": "high",
                        },
                    },
                },
                # Duplicate pattern hit at same canonical rule & file:line collapses cleanly
                {
                    "check_id": "SEMGREP-WEBVIEW-JS-BRIDGE",
                    "path": str(main_java),
                    "start": {"line": 5},
                    "extra": {
                        "message": "Bridge exposed",
                        "severity": "WARNING",
                        "lines": 'wv.addJavascriptInterface(this, "api");',
                        "metadata": {
                            "canonical_rule_id": "WEB-JS-BRIDGE",
                            "masvs": "MASVS-PLATFORM-2",
                            "cwe": "CWE-749",
                            "confidence": "likely",
                            "secaudit_severity": "high",
                        },
                    },
                },
            ],
            "errors": [],
        }
        sg_findings, _ = SG.parse_semgrep_output(payload, workdir=self.work, app_package="com.example.app")
        self.assertEqual(len(sg_findings), 1)
        self.assertEqual(sg_findings[0]["cls"], "com.example.app.BridgeAct")
        self.assertEqual(sg_findings[0]["method"], "setup")
        self.assertEqual(sg_findings[0]["canonical_rule_id"], "WEB-JS-BRIDGE")

        # Cross-engine deduplication with static finding preserves provenance without confidence boost
        static_finding = {
            "rule_id": "WEB-JS-BRIDGE",
            "title": "JavaScript bridge exposed",
            "severity": "high",
            "masvs": "MASVS-PLATFORM-2",
            "confidence": "potential",
            "evidence": "static evidence",
            "location": "com/example/app/BridgeAct.java:5",
            "locations": [{"file": "com/example/app/BridgeAct.java", "line": 5, "cls": "com.example.app.BridgeAct", "method": "setup"}],
            "cls": "com.example.app.BridgeAct",
            "method": "setup",
            "source": "static",
        }
        sg_dict = SC.from_plugin(sg_findings[0], engine="semgrep", artefact=SG.ARTEFACT_NAME).to_v1()
        correlated = CORR.correlate_findings([static_finding, sg_dict], cfg={"report": {"correlation": True}})
        self.assertEqual(len(correlated), 1)
        merged = correlated[0]
        self.assertEqual(merged["rule_id"], "WEB-JS-BRIDGE")
        self.assertEqual(set(merged["sources"]), {"semgrep", "static"})
        self.assertIn("SEMGREP-WEBVIEW-JS-BRIDGE", merged.get("also_reported_as", []))
        self.assertEqual(merged["confidence"], "potential")

        # SEMGREP-PENDING-INTENT-MUTABLE excludes FLAG_IMMUTABLE across all 5 PendingIntent.get* creators
        for clause in (
            "PendingIntent.$METHOD($CTX, $RC, $INTENT, $FLAGS, ...)",
            "PendingIntent.$METHOD($CTX, $RC, $INTENT, PendingIntent.FLAG_IMMUTABLE, ...)",
            "PendingIntent.$METHOD($CTX, $RC, $INTENT, $FLAGS | PendingIntent.FLAG_IMMUTABLE, ...)",
            "PendingIntent.$METHOD($CTX, $RC, $INTENT, $FLAGS or PendingIntent.FLAG_IMMUTABLE, ...)",
        ):
            self.assertIn(clause, rule_text)

        # Anchor precedence & full 3-engine dedup when MobSF + Semgrep arrive BEFORE static
        mobsf_finding = {
            "rule_id": "mobsf-android_webview_js_bridge",
            "canonical_rule_id": "WEB-JS-BRIDGE",
            "title": "MobSF Bridge",
            "severity": "medium",
            "masvs": "MASVS-PLATFORM-2",
            "confidence": "likely",
            "evidence": "mobsf evidence",
            "location": "com/example/app/BridgeAct.java:5",
            "cls": "com.example.app.BridgeAct",
            "method": "setup",
            "source": "mobsf",
        }
        triple = CORR.correlate_findings(
            [mobsf_finding, sg_dict, static_finding],
            cfg={"report": {"correlation": True}},
        )
        self.assertEqual(len(triple), 1)
        self.assertEqual(triple[0]["title"], "JavaScript bridge exposed")
        self.assertEqual(triple[0]["confidence"], "potential")
        self.assertEqual(set(triple[0]["sources"]), {"mobsf", "semgrep", "static"})

        # Also verify canonical alias lookup across native MobSF + Semgrep + static rules (CRYPTO-ECB)
        mobsf_ecb = {
            "rule_id": "mobsf-android_aes_ecb",
            "title": "MobSF AES ECB",
            "severity": "medium",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "mobsf ecb",
            "location": "com/example/app/BridgeAct.java:9",
            "cls": "com.example.app.BridgeAct",
            "method": "encrypt",
            "source": "mobsf",
        }
        sg_ecb = {
            "rule_id": "SEMGREP-CRYPTO-ECB",
            "title": "Semgrep ECB",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "likely",
            "evidence": "semgrep ecb",
            "location": "com/example/app/BridgeAct.java:9",
            "cls": "com.example.app.BridgeAct",
            "method": "encrypt",
            "source": "semgrep",
        }
        static_ecb = {
            "rule_id": "CRYPTO-ECB",
            "title": "Static ECB",
            "severity": "high",
            "masvs": "MASVS-CRYPTO-1",
            "confidence": "confirmed",
            "evidence": "Cipher.getInstance(\"AES/ECB/PKCS5Padding\")",
            "location": "com/example/app/BridgeAct.java:9",
            "cls": "com.example.app.BridgeAct",
            "method": "encrypt",
            "source": "static",
        }
        ecb_triple = CORR.correlate_findings([mobsf_ecb, sg_ecb, static_ecb], cfg={"report": {"correlation": True}})
        self.assertEqual(len(ecb_triple), 1)
        self.assertEqual(ecb_triple[0]["rule_id"], "CRYPTO-ECB")
        self.assertEqual(ecb_triple[0]["title"], "Static ECB")
        self.assertEqual(set(ecb_triple[0]["sources"]), {"mobsf", "semgrep", "static"})

        # Exact key collision with auxiliary finding arriving first still yields static anchor
        sg_exact = dict(sg_dict)
        sg_exact.update({
            "rule_id": "WEB-JS-BRIDGE",
            "evidence": static_finding["evidence"],
            "location": static_finding["location"],
            "title": "Semgrep Should Not Anchor",
            "confidence": "confirmed",
        })
        exact_order = CORR.correlate_findings([sg_exact, static_finding], cfg={"report": {"correlation": True}})
        self.assertEqual(len(exact_order), 1)
        self.assertEqual(exact_order[0]["title"], "JavaScript bridge exposed")
        self.assertEqual(exact_order[0]["confidence"], "potential")
        self.assertEqual(set(exact_order[0]["sources"]), {"semgrep", "static"})

    def test_parse_semgrep_output_groups_same_file_findings(self):
        java_dir = self.work / "jadx" / "sources" / "com" / "example" / "app"
        java_dir.mkdir(parents=True, exist_ok=True)
        f_path = java_dir / "BridgeMulti.java"
        f_path.write_text("package com.example.app;\npublic class BridgeMulti {\n  void a(){}\n  void b(){}\n}\n", encoding="utf-8")
        payload = {
            "version": "1.106.0",
            "results": [
                {
                    "check_id": "SEMGREP-WEBVIEW-JS-BRIDGE",
                    "path": str(f_path),
                    "start": {"line": 3},
                    "extra": {"message": "Bridge", "severity": "WARNING", "lines": "void a(){}",
                              "metadata": {"canonical_rule_id": "WEB-JS-BRIDGE", "masvs": "MASVS-PLATFORM-2", "confidence": "likely", "secaudit_severity": "high"}},
                },
                {
                    "check_id": "SEMGREP-WEBVIEW-JS-BRIDGE",
                    "path": str(f_path),
                    "start": {"line": 4},
                    "extra": {"message": "Bridge", "severity": "WARNING", "lines": "void b(){}",
                              "metadata": {"canonical_rule_id": "WEB-JS-BRIDGE", "masvs": "MASVS-PLATFORM-2", "confidence": "likely", "secaudit_severity": "high"}},
                },
            ],
            "errors": [],
        }
        grouped, _ = SG.parse_semgrep_output(payload, workdir=self.work, app_package="com.example.app")
        self.assertEqual(len(grouped), 1)
        self.assertEqual(grouped[0]["occurrences"], 2)
        self.assertEqual(len(grouped[0]["locations"]), 2)


class TestSemgrepEngineErrorsAndSdkGate(unittest.TestCase):
    """Engine-error/skipped-path persistence, partial health, and target-SDK gating."""

    def setUp(self):
        self._old_cfg = copy.deepcopy(dict(C.CONFIG))
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work" / "com.example.app"
        self.work.mkdir(parents=True)
        (self.work / "jadx" / "sources" / "com" / "example").mkdir(parents=True)
        (self.work / "jadx" / "sources" / "com" / "example" / "Main.java").write_text(
            "class Main {}\n", encoding="utf-8"
        )
        self.apk = self.root / "app.apk"
        with zipfile.ZipFile(self.apk, "w") as z:
            z.writestr("AndroidManifest.xml", b"dummy")
        self.rules_dir = self.root / "local_rules"
        self.rules_dir.mkdir()
        (self.rules_dir / "custom.yaml").write_text("rules: []\n", encoding="utf-8")
        self.cfg = {
            "paths": {"work": str(self.root / "work"), "reports": str(self.root / "reports")},
            "analyzers": {"semgrep": {"enabled": True, "rules_dir": "local_rules"}},
        }

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._old_cfg)
        self.td.cleanup()

    def _run_scan(self, payload, *, cfg=None, workdir=None):
        def _write_output(cmd, *, timeout, max_output_bytes=None, cfg=None):
            out_idx = cmd.index("--output") + 1
            Path(cmd[out_idx]).write_text(json.dumps(payload), encoding="utf-8")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with mock.patch.object(SG, "semgrep_bin", return_value="/fake/semgrep"), \
             mock.patch.object(SG, "_run_semgrep", side_effect=_write_output):
            return SG.scan_apk(
                self.apk,
                cfg=cfg or self.cfg,
                workdir=workdir or self.work,
                _rules_root=self.root,
            )

    def _fake_semgrep_bin(self, payload) -> Path:
        fake = self.root / "fake-semgrep"
        fake.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "args = sys.argv[1:]\n"
            "out = args[args.index('--output') + 1]\n"
            f"open(out, 'w').write(json.dumps({payload!r}))\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        return fake

    def _anchor_identity(self):
        """Record the identity the inventory and static stages write, so the
        subprocess run's decoded-tree provenance check passes."""
        sha = AC.hash_input_file(self.apk)
        self.work.joinpath("apk.path").write_text(str(self.apk.resolve()), encoding="utf-8")
        C.write_json(self.work / "inventory.json", {
            "package": "com.example.app",
            "sha256": sha,
            "assessment": AC.assessment_block(base=None, target=AC.target_for(self.work, apk=self.apk)),
        })
        C.write_json(self.work / "static.json", {
            "package": "com.example.app",
            "hash": sha,
            "findings": [],
        })

    def test_engine_errors_and_skipped_paths_are_persisted_and_declare_partial(self):
        secret = "ghp_" + "y" * 36
        payload = {
            "version": "1.186.0",
            "results": [
                {
                    "check_id": "SEMGREP-CRYPTO-ECB",
                    "path": str(self.work / "jadx" / "sources" / "com" / "example" / "Main.java"),
                    "start": {"line": 1},
                    "extra": {
                        "severity": "ERROR",
                        "message": f"Cipher.getInstance hit {secret}",
                        "lines": 'Cipher.getInstance("AES")',
                        "metadata": {
                            "canonical_rule_id": "CRYPTO-ECB",
                            "masvs": "MASVS-CRYPTO-1",
                            "cwe": "CWE-327",
                            "confidence": "likely",
                            "secaudit_severity": "high",
                        },
                    },
                },
            ],
            "errors": [
                {
                    "type": "RuleParseError",
                    "level": "ERROR",
                    "message": "rule parse failure: " + "e" * 500,
                    "path": str(self.work / "jadx" / "sources" / "com" / "example" / "Broken.java"),
                },
                {
                    "type": "SemgrepCoreError",
                    "level": "WARN",
                    "message": "partial parse: \x07 secret " + secret,
                },
            ],
            "paths": {
                "scanned": [str(self.work / "jadx" / "sources")],
                "skipped": [
                    {
                        "path": str(self.work / "jadx" / "sources" / "com" / "example" / "Big.kt"),
                        "reason": "exceeded file size limit",
                    },
                    {
                        "path": str(self.work / "apktool" / "res" / "raw" / "blob.bin"),
                        "reason": "binary target not analyzed",
                    },
                ],
            },
        }
        doc = self._run_scan(payload)

        # Engine errors are counted in full and persisted capped/redacted.
        self.assertEqual(doc["errors_count"], 2)
        self.assertEqual(len(doc["errors"]), 2)
        self.assertFalse(doc["errors_truncated"])
        first = doc["errors"][0]
        self.assertEqual(first["type"], "RuleParseError")
        self.assertEqual(first["level"], "ERROR")
        self.assertEqual(first["path"], "jadx/sources/com/example/Broken.java")
        self.assertTrue(first["message"].startswith("rule parse failure"))
        self.assertLessEqual(len(first["message"]), 303)
        self.assertTrue(first["message"].endswith("..."))

        second = doc["errors"][1]
        self.assertNotIn("\x07", second["message"])
        self.assertNotIn(secret, json.dumps(doc))
        self.assertIn("ghp_[REDACTED]", second["message"])

        # Skipped targets are counted and sampled with relativized paths.
        self.assertEqual(doc["paths_skipped"], 2)
        self.assertFalse(doc["paths_skipped_truncated"])
        self.assertEqual(
            [s["path"] for s in doc["paths_skipped_samples"]],
            ["jadx/sources/com/example/Big.kt", "apktool/res/raw/blob.bin"],
        )
        self.assertEqual(doc["paths_skipped_samples"][0]["reason"], "exceeded file size limit")

        # The scan self-declares its incompleteness; the findings survive.
        self.assertEqual(doc["scan_health"]["status"], "partial")
        self.assertIn("2 engine error(s) reported", doc["scan_health"]["reason"])
        self.assertIn("2 target path(s) skipped", doc["scan_health"]["reason"])
        self.assertEqual(len(doc["findings"]), 1)
        self.assertEqual(doc["findings"][0]["canonical_rule_id"], "CRYPTO-ECB")

        # The persisted artefact carries the same facts and no secret.
        raw = (self.work / SG.ARTEFACT_NAME).read_text(encoding="utf-8")
        self.assertNotIn(secret, raw)
        self.assertIn('"scan_health"', raw)

        # With no stage marker at all (a direct plugin run), the plugin notes
        # still upgrade the clean derivation from the artefact's own
        # self-declared health.
        notes = COV.plugin_status_notes(self.work, cfg=self.cfg, platform="android")
        self.assertEqual(notes["semgrep"]["status"], "partial")
        self.assertIn("engine error", notes["semgrep"]["reason"])

        # A clean run of the same adapter still reads complete (control).
        clean = self._run_scan({"version": "1.186.0", "results": [], "errors": []})
        self.assertEqual(clean["scan_health"], {"status": "complete", "reason": ""})

    def test_error_and_skip_caps_and_truncation_flags(self):
        errors = [
            {"type": f"T{i}", "level": "ERROR", "message": f"engine error {i}"}
            for i in range(25)
        ]
        skipped = [
            {"path": f"/outside/scan/file{i}.java", "reason": "skipped by engine"}
            for i in range(25)
        ]
        payload = {
            "version": "1.186.0",
            "results": [],
            "errors": errors,
            "paths": {"skipped": skipped},
        }
        doc = self._run_scan(payload)

        # Counts are the engine's true totals; only the persisted samples are capped.
        self.assertEqual(doc["errors_count"], 25)
        self.assertEqual(len(doc["errors"]), SG.MAX_PERSISTED_ERRORS)
        self.assertTrue(doc["errors_truncated"])
        self.assertEqual(doc["errors"][0]["message"], "engine error 0")
        self.assertNotIn("engine error 24", json.dumps(doc["errors"]))

        self.assertEqual(doc["paths_skipped"], 25)
        self.assertEqual(len(doc["paths_skipped_samples"]), SG.MAX_PERSISTED_SKIPPED_PATHS)
        self.assertTrue(doc["paths_skipped_truncated"])
        # An absolute path outside the workdir degrades to its file name.
        self.assertEqual(doc["paths_skipped_samples"][0]["path"], "file0.java")

        self.assertEqual(doc["scan_health"]["status"], "partial")
        self.assertIn("(first 20 recorded)", doc["scan_health"]["reason"])
        self.assertEqual(doc["findings"], [])

    def test_errors_with_zero_findings_do_not_read_clean_end_to_end(self):
        import audit as CLI

        payload = {
            "version": "1.186.0",
            "results": [],
            "errors": [{"type": "RuleParseError", "level": "ERROR", "message": "bad rule"}],
        }
        fake_bin = self._fake_semgrep_bin(payload)
        self._anchor_identity()
        cfg = {
            "paths": {"work": str(self.root / "work"), "reports": str(self.root / "reports")},
            "analyzers": {"semgrep": {"enabled": True, "binary": str(fake_bin)}},
        }
        cfg_file = self.root / "cfg.json"
        cfg_file.write_text(json.dumps(cfg), encoding="utf-8")

        # The plugin host classifies the run honestly: zero findings, but the
        # artefact self-declares an incomplete engine scan.
        m = PR.discover()["semgrep"]
        res = PR.run_plugin(m, apk=self.apk, cfg=cfg, workdir=self.work)
        self.assertEqual(res["status"], "ran_no_findings")
        self.assertEqual(res["findings"], 0)
        self.assertIn("1 engine error(s) reported", str(res.get("partial_reason")))

        # The optional-plugin stage records the existing partial status
        # instead of a clean ok, with the reason on the record.
        rc = CLI.main(["plugins", "--name", "semgrep", "--config", str(cfg_file),
                       "--apk", str(self.apk)])
        self.assertEqual(rc, 0)
        entry = C.load_run_manifest(self.work)["semgrep"]
        self.assertEqual(entry["status"], "partial")
        self.assertIn("1 engine error(s) reported", entry["reason"])
        self.assertEqual(entry["artefacts"], ["findings.semgrep.json"])

        # The report surfaces the partial outcome as a coverage note.
        notes = COV.plugin_status_notes(self.work, cfg=C.Config(cfg), platform="android")
        self.assertEqual(notes["semgrep"]["status"], "partial")
        self.assertIn("engine error", notes["semgrep"]["reason"])

        # The coverage engine claims partial execution for the artefact too.
        state, _note = CE._plugin_artefact_state(
            self.work, SG.ARTEFACT_NAME,
            AC.current_target(self.work, cfg=cfg),
            cfg=cfg,
        )
        self.assertEqual(state, "partial")

    def test_valid_zero_findings_still_read_clean(self):
        payload = {"version": "1.186.0", "results": [], "errors": []}
        doc = self._run_scan(payload)
        self.assertEqual(doc["findings"], [])
        self.assertEqual(doc["errors_count"], 0)
        self.assertEqual(doc["paths_skipped"], 0)
        self.assertEqual(doc["scan_health"], {"status": "complete", "reason": ""})

        fake_bin = self._fake_semgrep_bin(payload)
        self._anchor_identity()
        cfg = {
            "paths": {"work": str(self.root / "work"), "reports": str(self.root / "reports")},
            "analyzers": {"semgrep": {"enabled": True, "binary": str(fake_bin)}},
        }
        m = PR.discover()["semgrep"]
        res = PR.run_plugin(m, apk=self.apk, cfg=cfg, workdir=self.work)
        self.assertEqual(res["status"], "ran_no_findings")
        self.assertNotIn("partial_reason", res)

        import audit as CLI

        cfg_file = self.root / "cfg_clean.json"
        cfg_file.write_text(json.dumps(cfg), encoding="utf-8")
        self.assertEqual(
            CLI.main(["plugins", "--name", "semgrep", "--config", str(cfg_file),
                      "--apk", str(self.apk)]),
            0,
        )
        entry = C.load_run_manifest(self.work)["semgrep"]
        self.assertEqual(entry["status"], "ok")

    def test_unsafe_implicit_rule_respects_target_sdk_gate(self):
        unsafe = {
            "check_id": "SEMGREP-PENDING-INTENT-UNSAFE-IMPLICIT",
            "path": str(self.work / "jadx" / "sources" / "com" / "example" / "Main.java"),
            "start": {"line": 1},
            "extra": {
                "severity": "ERROR",
                "message": "PendingIntent uses FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT",
                "lines": "PendingIntent.FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT",
                # Semgrep copies rule metadata verbatim into every result,
                # so the YAML's min_target_sdk reaches the adapter here.
                "metadata": {
                    "canonical_rule_id": "IPC-PENDING-UNSAFE-IMPLICIT",
                    "masvs": "MASVS-PLATFORM-3",
                    "cwe": "CWE-1022",
                    "confidence": "likely",
                    "secaudit_severity": "high",
                    "min_target_sdk": 34,
                },
            },
        }
        ecb = {
            "check_id": "SEMGREP-CRYPTO-ECB",
            "path": str(self.work / "jadx" / "sources" / "com" / "example" / "Main.java"),
            "start": {"line": 2},
            "extra": {
                "severity": "ERROR",
                "message": "Cipher configured with ECB mode",
                "lines": 'Cipher.getInstance("AES")',
                "metadata": {
                    "canonical_rule_id": "CRYPTO-ECB",
                    "masvs": "MASVS-CRYPTO-1",
                    "cwe": "CWE-327",
                    "confidence": "likely",
                    "secaudit_severity": "high",
                },
            },
        }
        payload = {"version": "1.186.0", "results": [unsafe, ecb], "errors": []}

        # targetSdk 33: the flag only overrides Android 14+ (SDK 34+)
        # protections, so the canonical high finding is inapplicable while
        # unrelated local rules still fire.
        C.write_json(self.work / "static.json", {
            "manifest": {"sdk": {"targetSdkVersion": "33"}},
        })
        doc33 = self._run_scan(payload)
        rids33 = {f["rule_id"] for f in doc33["findings"]}
        self.assertNotIn("SEMGREP-PENDING-INTENT-UNSAFE-IMPLICIT", rids33)
        self.assertIn("SEMGREP-CRYPTO-ECB", rids33)
        self.assertEqual(doc33["skipped_target_sdk"], 1)
        self.assertEqual(doc33["target_sdk"], 33)
        self.assertEqual(doc33["scan_health"]["status"], "complete")

        # targetSdk 34: the gate opens and the canonical high finding fires.
        C.write_json(self.work / "static.json", {
            "manifest": {"sdk": {"targetSdkVersion": 34}},
        })
        doc34 = self._run_scan(payload)
        rids34 = {f["rule_id"] for f in doc34["findings"]}
        self.assertIn("SEMGREP-PENDING-INTENT-UNSAFE-IMPLICIT", rids34)
        self.assertIn("SEMGREP-CRYPTO-ECB", rids34)
        self.assertEqual(doc34["skipped_target_sdk"], 0)
        self.assertEqual(doc34["target_sdk"], 34)

        # Unknown SDK (no static result, no badging): the gate never applies,
        # exactly like the core scanner's min_target_sdk semantics.
        (self.work / "static.json").unlink()
        doc_unknown = self._run_scan(payload)
        self.assertEqual(doc_unknown["target_sdk"], 0)
        self.assertIn(
            "SEMGREP-PENDING-INTENT-UNSAFE-IMPLICIT",
            {f["rule_id"] for f in doc_unknown["findings"]},
        )
        self.assertEqual(doc_unknown["skipped_target_sdk"], 0)

        # A structurally malformed static result must not crash the scan: the
        # SDK degrades through the inventory fallback (or to unknown), and an
        # unknown SDK never gates.
        C.write_json(self.work / "static.json", {
            "manifest": {"sdk": "not-a-dict"},
        })
        doc_malformed = self._run_scan(payload)
        self.assertEqual(doc_malformed["target_sdk"], 0)
        self.assertIn(
            "SEMGREP-PENDING-INTENT-UNSAFE-IMPLICIT",
            {f["rule_id"] for f in doc_malformed["findings"]},
        )
        self.assertEqual(doc_malformed["skipped_target_sdk"], 0)

        # An unparseable SDK value degrades to unknown like the core gate's
        # ValueError branch, still without crashing.
        C.write_json(self.work / "static.json", {
            "manifest": {"sdk": {"targetSdkVersion": "not-a-number"}},
        })
        doc_unparseable = self._run_scan(payload)
        self.assertEqual(doc_unparseable["target_sdk"], 0)
        self.assertIn(
            "SEMGREP-PENDING-INTENT-UNSAFE-IMPLICIT",
            {f["rule_id"] for f in doc_unparseable["findings"]},
        )

        # Inventory badging is the fallback when no static result exists.
        (self.work / "static.json").unlink()
        C.write_json(self.work / "inventory.json", {
            "badging": {"firsts": {"targetSdkVersion": "29"}},
        })
        doc29 = self._run_scan(payload)
        self.assertEqual(doc29["target_sdk"], 29)
        self.assertNotIn(
            "SEMGREP-PENDING-INTENT-UNSAFE-IMPLICIT",
            {f["rule_id"] for f in doc29["findings"]},
        )
        self.assertEqual(doc29["skipped_target_sdk"], 1)

    def test_legacy_artefact_without_error_fields_reads_clean_and_claims_nothing(self):
        # The previous writer persisted no engine-error fields at all: an
        # engine run that reported errors alongside zero findings was
        # indistinguishable from a clean empty scan.  Replaying that exact
        # document shape through the current plugin host proves both the old
        # gap (a clean ran_no_findings with no partial signal) and that such
        # artefacts remain readable today without inventing a partial claim.
        old_doc = {
            "schema_version": SC.SCHEMA_VERSION,
            "engine": "semgrep",
            "apk": "app.apk",
            "offline": True,
            "local_rules_only": True,
            "semgrep_version": "1.186.0",
            "skipped_thirdparty": 0,
            "skipped_platform": 0,
            "counts": {},
            "findings": [],
        }
        self.assertEqual(AH.scan_health_reason(old_doc), "")

        proot = self.root / "plugins" / "legacy"
        proot.mkdir(parents=True)
        (proot / "runner.py").write_text(
            "import argparse, json\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--apk'); p.add_argument('--workdir')\n"
            "a = p.parse_args()\n"
            f"open(a.workdir + '/findings.legacy.json', 'w').write(json.dumps({old_doc!r}))\n",
            encoding="utf-8",
        )
        manifest = {
            "name": "legacy", "entry": "plugins/legacy/runner.py",
            "artefact": "findings.legacy.json", "stage": "legacy",
            "config_key": "analyzers.legacy.enabled", "network": "denied",
        }
        res = PR.run_plugin(
            manifest, apk=self.apk,
            cfg={"analyzers": {"legacy": {"enabled": True}}},
            workdir=self.work, plugins_root=self.root,
        )
        self.assertEqual(res["status"], "ran_no_findings")
        self.assertNotIn("partial_reason", res)

        # And the loader still accepts the old artefact shape unchanged.
        C.write_json(self.work / SG.ARTEFACT_NAME, old_doc)
        loaded = RL.load_findings("com.example.app", cfg=self.cfg)
        self.assertEqual(loaded, [])

    def test_unsafe_implicit_yaml_rule_declares_target_sdk_gate(self):
        rule_text = (
            ROOT / "audit" / "plugins" / "semgrep" / "rules" / "android-security.yaml"
        ).read_text(encoding="utf-8")
        start = rule_text.index("- id: SEMGREP-PENDING-INTENT-UNSAFE-IMPLICIT")
        end = rule_text.index("- id:", start + 10)
        block = rule_text[start:end]
        self.assertIn("canonical_rule_id: IPC-PENDING-UNSAFE-IMPLICIT", block)
        self.assertIn("min_target_sdk: 34", block)


if __name__ == "__main__":
    unittest.main()
