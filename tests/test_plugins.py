"""Plugin host tests: discovery, manifest validation, process isolation,
timeouts, and the honest failure-contract vocabulary."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_DIR = ROOT / "audit"
for p in (str(ROOT), str(AUDIT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from lib.plugins import runner as PR  # noqa: E402
from lib.plugins.runner import PluginManifestError  # noqa: E402
from tests._exec_tmp import exec_tempdir  # noqa: E402


class TestPluginHost(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir(parents=True)
        self.apk = self.root / "app.apk"
        self.apk.write_bytes(b"PK\x03\x04dummy")

    def tearDown(self):
        self.td.cleanup()

    def _make_plugin(self, name: str, artefact: str, body: str,
                     *, network: str = "denied", timeout_sec=None) -> dict:
        proot = self.root / "plugins" / name
        proot.mkdir(parents=True, exist_ok=True)
        (proot / "runner.py").write_text(
            "import argparse, json, sys, time\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--apk'); p.add_argument('--workdir'); p.add_argument('--plugin')\n"
            "a = p.parse_args()\n"
            f"{body}\n",
            encoding="utf-8",
        )
        manifest = {
            "name": name,
            "entry": "plugins/%s/runner.py" % name,
            "artefact": artefact,
            "stage": name,
            "config_key": "analyzers.%s.enabled" % name,
            "network": network,
        }
        if timeout_sec is not None:
            manifest["timeout_sec"] = timeout_sec
        # validate + resolve against the temp plugins root
        PR.validate_manifest(manifest, source=name, plugins_root=self.root)
        return manifest

    def _artefact_path(self, artefact: str) -> Path:
        return self.work / artefact

    def test_discover_finds_bundled_apkid(self):
        manifests = PR.discover()
        self.assertIn("apkid", manifests)
        self.assertEqual(manifests["apkid"]["artefact"], "findings.apkid.json")

    def test_manifest_entry_must_stay_within_plugins_root(self):
        with self.assertRaises(PluginManifestError):
            PR.validate_manifest(
                {"name": "x", "entry": "apkid/../../evil.py", "artefact": "f.json"},
                source="x", plugins_root=self.root,
            )
        with self.assertRaises(PluginManifestError):
            PR.validate_manifest(
                {"name": "x", "entry": "p/runner.py", "artefact": "../escape.json"},
                source="x", plugins_root=self.root,
            )

    def test_disabled_plugin_reports_not_run(self):
        m = self._make_plugin(
            "off", "findings.off.json",
            "open(f'{a.workdir}/findings.off.json','w').write('{\"findings\": []}')",
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"off": {"enabled": False}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "not_run")

    def test_network_required_is_denied_under_local_posture(self):
        m = self._make_plugin(
            "netplug", "findings.netplug.json",
            "open(f'{a.workdir}/findings.netplug.json','w').write('{\"findings\": []}')",
            network="required",
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"netplug": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "denied_network")

    def test_ok_reports_findings_and_writes_artefact(self):
        m = self._make_plugin(
            "okplug", "findings.okplug.json",
            "open(f'{a.workdir}/findings.okplug.json','w').write("
            "json.dumps({'engine':'okplug','findings':[{'rule_id':'X'}]}))",
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"okplug": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["findings"], 1)
        self.assertTrue(self._artefact_path("findings.okplug.json").is_file())

    def test_valid_artefact_without_findings_reports_ran_no_findings(self):
        m = self._make_plugin(
            "nofind", "findings.nofind.json",
            "open(f'{a.workdir}/findings.nofind.json','w').write(json.dumps({'findings': []}))",
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"nofind": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "ran_no_findings")
        self.assertEqual(res["findings"], 0)

    def test_nonzero_exit_reports_error(self):
        m = self._make_plugin(
            "crash", "findings.crash.json",
            "sys.stderr.write('boom'); sys.exit(3)",
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"crash": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "error")
        self.assertEqual(res["returncode"], 3)

    def test_no_artefact_reports_unavailable(self):
        m = self._make_plugin("noart", "findings.noart.json", "pass")  # exit 0, no artefact
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"noart": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "unavailable")

    def test_corrupt_artefact_reports_error(self):
        # Tool ran and wrote output, but it is not a canonical findings document.
        m = self._make_plugin(
            "noart", "findings.noart.json",
            "open(f'{a.workdir}/findings.noart.json','w').write('not json at all')",
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"noart": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "error")

    def test_missing_entry_reports_unavailable(self):
        m = {"name": "ghost", "entry": "plugins/ghost/runner.py",
             "artefact": "findings.ghost.json", "stage": "ghost",
             "config_key": "analyzers.ghost.enabled", "network": "denied"}
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"ghost": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "unavailable")

    def test_timeout_reports_timeout(self):
        m = self._make_plugin(
            "slow", "findings.slow.json", "time.sleep(30)", timeout_sec=1,
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"slow": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "timeout")

    def test_plugin_timeout_prefers_manifest_then_stage_budget(self):
        m = {"name": "apkid", "timeout_sec": 7, "stage": "apkid"}
        self.assertEqual(PR.plugin_timeout(m, cfg={}), 7.0)
        m2 = {"name": "apkid", "stage": "apkid"}
        # stage budget for apkid is 60 in audit/config.json defaults
        self.assertEqual(PR.plugin_timeout(m2, cfg={}), 60.0)

    def test_contract_statuses_are_fixed(self):
        self.assertEqual(
            PR.CONTRACT_STATUSES,
            frozenset({"ok", "ran_no_findings", "not_run", "unavailable",
                       "error", "timeout", "denied_network"}),
        )


class TestPluginHostHardening(unittest.TestCase):
    def setUp(self):
        from lib import common as C
        self._old_cfg = C.CONFIG.copy() if isinstance(C.CONFIG, C.Config) else dict(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir(parents=True)
        self.apk = self.root / "app.apk"
        self.apk.write_bytes(b"PK\x03\x04dummy")

    def tearDown(self):
        from lib import common as C
        C.CONFIG = C.Config(self._old_cfg)
        self.td.cleanup()

    def _make_plugin(self, name, artefact, body, *, network="denied", timeout_sec=None):
        proot = self.root / "plugins" / name
        proot.mkdir(parents=True, exist_ok=True)
        (proot / "runner.py").write_text(
            "import argparse, json, sys, time\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--apk'); p.add_argument('--workdir'); p.add_argument('--plugin')\n"
            "a = p.parse_args()\n"
            f"{body}\n",
            encoding="utf-8",
        )
        manifest = {
            "name": name, "entry": "plugins/%s/runner.py" % name, "artefact": artefact,
            "stage": name, "config_key": "analyzers.%s.enabled" % name, "network": network,
        }
        if timeout_sec is not None:
            manifest["timeout_sec"] = timeout_sec
        PR.validate_manifest(manifest, source=name, plugins_root=self.root)
        return manifest

    def test_stale_artefact_is_not_reported_as_ok(self):
        art = "findings.stale.json"
        m = self._make_plugin("stale", art, "pass")  # exits 0, writes nothing
        (self.work / art).write_text(
            json.dumps({"engine": "stale", "findings": [{"rule_id": "OLD"}]}), encoding="utf-8"
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"stale": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "unavailable")
        # the stale artefact must not survive into reporting
        self.assertFalse((self.work / art).exists())

    def test_unvalidated_manifest_missing_entry_returns_unavailable(self):
        m = {"name": "noentry", "artefact": "f.json",
             "config_key": "analyzers.noentry.enabled"}
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"noentry": {"enabled": True}}},
                            workdir=self.work)
        self.assertEqual(res["status"], "unavailable")

    def test_artefact_path_traversal_is_rejected(self):
        m = {"name": "trav", "entry": "plugins/trav/runner.py",
             "artefact": "../secret.json", "config_key": "analyzers.trav.enabled"}
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"trav": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "unavailable")

    def test_allow_network_config_permits_required_plugin(self):
        m = self._make_plugin(
            "netok", "findings.netok.json",
            "open(f'{a.workdir}/findings.netok.json','w').write("
            "json.dumps({'findings':[{'rule_id':'X'}]}))",
            network="required",
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"netok": {"enabled": True}},
                                 "plugins": {"allow_network": True}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "ok")

    def test_non_canonical_findings_report_error_not_ok(self):
        m = self._make_plugin(
            "badf", "findings.badf.json",
            "open(f'{a.workdir}/findings.badf.json','w').write("
            "json.dumps({'findings':[{'not_a_rule_id': 1}]}))",
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"badf": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "error")

    def test_discover_skips_malformed_manifest(self):
        root = self.root / "plugbad"
        (root / "broken").mkdir(parents=True)
        (root / "broken" / "runner.py").write_text("pass", encoding="utf-8")
        (root / "broken" / "plugin.json").write_text('{"name": "broken"}', encoding="utf-8")
        found = PR.discover(plugins_root=root)
        self.assertNotIn("broken", found)

    def test_discover_warns_on_duplicate_names(self):
        root = self.root / "dup"
        for d in ("a", "b"):
            (root / d).mkdir(parents=True)
            (root / d / "runner.py").write_text("pass", encoding="utf-8")
            (root / d / "plugin.json").write_text(json.dumps({
                "name": "same", "entry": f"{d}/runner.py", "artefact": "f.json",
                "config_key": "analyzers.same.enabled",
            }), encoding="utf-8")
        found = PR.discover(plugins_root=root)
        self.assertEqual(list(found), ["same"])

    def test_discovered_apkid_entry_resolves_to_existing_file(self):
        # Discovery must validate the same repo-relative path execution uses.
        manifest = PR.discover()["apkid"]
        self.assertTrue(PR._resolve_entry(manifest["entry"]).is_file())

    def test_run_plugins_end_to_end(self):
        plugins_root = self.root / "plugins"
        proot = plugins_root / "e2e"
        proot.mkdir(parents=True)
        (proot / "runner.py").write_text(
            "import argparse, json\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--apk'); p.add_argument('--workdir'); p.add_argument('--plugin')\n"
            "a = p.parse_args()\n"
            "open(f'{a.workdir}/findings.e2e.json','w').write("
            "json.dumps({'findings':[{'rule_id':'X'}]}))\n",
            encoding="utf-8",
        )
        (proot / "plugin.json").write_text(json.dumps({
            "name": "e2e", "entry": "e2e/runner.py", "artefact": "findings.e2e.json",
            "stage": "e2e", "config_key": "analyzers.e2e.enabled", "network": "denied",
        }), encoding="utf-8")
        out = PR.run_plugins([self.apk],
                             cfg={"analyzers": {"e2e": {"enabled": True}}},
                             plugins_root=plugins_root, work_root=self.root / "work")
        key = str(self.apk.resolve())
        self.assertIn(key, out)
        self.assertEqual(out[key]["e2e"]["status"], "ok")
        # nothing leaked into the repo work/ tree
        self.assertFalse((Path(ROOT) / "work" / "app" / "findings.e2e.json").exists())

    def test_failed_run_leaves_no_artefact(self):
        # A child that writes an artefact and then exits non-zero must not leave
        # a report-loadable artefact behind.
        m = self._make_plugin(
            "leak", "findings.leak.json",
            "open(f'{a.workdir}/findings.leak.json','w').write("
            "json.dumps({'findings':[{'rule_id':'X'}]})); sys.exit(3)",
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"leak": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "error")
        self.assertFalse((self.work / "findings.leak.json").exists())

    def test_timeout_leaves_no_artefact(self):
        m = self._make_plugin(
            "leaks", "findings.leaks.json",
            "open(f'{a.workdir}/findings.leaks.json','w').write("
            "json.dumps({'findings':[{'rule_id':'X'}]})); time.sleep(30)",
            timeout_sec=1,
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"leaks": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "timeout")
        self.assertFalse((self.work / "findings.leaks.json").exists())

    def test_launch_oserror_reports_unavailable(self):
        import subprocess as _sp
        m = self._make_plugin(
            "boom", "findings.boom.json",
            "open(f'{a.workdir}/findings.boom.json','w').write(json.dumps({'findings': []}))",
        )
        with mock.patch.object(_sp, "Popen", side_effect=OSError("fd exhaustion")):
            res = PR.run_plugin(m, apk=self.apk,
                                cfg={"analyzers": {"boom": {"enabled": True}}},
                                workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "unavailable")

    def test_inherit_env_config_passes_full_env_to_child(self):
        marker = "SECAUDIT_PLUGIN_INHERIT_PROBE"
        os.environ[marker] = "leak-me"
        try:
            m = self._make_plugin(
                "inh", "findings.inh.json",
                "import os, json; open(f'{a.workdir}/findings.inh.json','w').write("
                "json.dumps({'findings': [], 'probe': os.environ.get('%s', 'absent')}))" % marker,
            )
            res = PR.run_plugin(m, apk=self.apk,
                                cfg={"analyzers": {"inh": {"enabled": True}},
                                     "plugins": {"inherit_env": True}},
                                workdir=self.work, plugins_root=self.root)
            self.assertEqual(res["status"], "ran_no_findings")
            doc = json.loads((self.work / "findings.inh.json").read_text(encoding="utf-8"))
            self.assertEqual(doc["probe"], "leak-me")
        finally:
            os.environ.pop(marker, None)

    def test_missing_apk_reports_unavailable(self):
        m = self._make_plugin(
            "noapk", "findings.noapk.json",
            "open(f'{a.workdir}/findings.noapk.json','w').write(json.dumps({'findings': []}))",
        )
        res = PR.run_plugin(m, apk=self.root / "does-not-exist.apk",
                            cfg={"analyzers": {"noapk": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "unavailable")

    def test_child_receives_minimal_env_without_host_secrets(self):
        marker = "SECAUDIT_PLUGIN_SECRET_PROBE"
        os.environ[marker] = "leak-me"
        try:
            m = self._make_plugin(
                "envp", "findings.envp.json",
                "import os, json; open(f'{a.workdir}/findings.envp.json','w').write("
                "json.dumps({'findings': [], 'probe': os.environ.get('%s', 'absent')}))" % marker,
            )
            res = PR.run_plugin(m, apk=self.apk,
                                cfg={"analyzers": {"envp": {"enabled": True}}},
                                workdir=self.work, plugins_root=self.root)
            self.assertEqual(res["status"], "ran_no_findings")
            doc = json.loads((self.work / "findings.envp.json").read_text(encoding="utf-8"))
            self.assertEqual(doc["probe"], "absent")
        finally:
            os.environ.pop(marker, None)

    def test_relative_apk_and_workdir_succeed_with_cwd_isolation(self):
        rel_dir = self.root / "rel_case"
        (rel_dir / "apks").mkdir(parents=True)
        rel_apk = rel_dir / "apks" / "sample.apk"
        rel_apk.write_bytes(b"PK\x03\x04dummy")
        m = self._make_plugin(
            "relp", "findings.relp.json",
            "from pathlib import Path\n"
            "assert Path(a.apk).is_file(), f'missing {a.apk}'\n"
            "open(Path(a.workdir) / 'findings.relp.json', 'w').write("
            "json.dumps({'findings': [{'rule_id': 'REL-1'}]}))",
        )
        prev_cwd = os.getcwd()
        try:
            os.chdir(rel_dir)
            res = PR.run_plugin(
                m,
                apk=Path("apks/sample.apk"),
                cfg={"analyzers": {"relp": {"enabled": True}}},
                workdir=Path("work/sample"),
                plugins_root=self.root,
            )
        finally:
            os.chdir(prev_cwd)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["findings"], 1)
        self.assertTrue((rel_dir / "work" / "sample" / "findings.relp.json").is_file())

    def test_isolated_plugin_child_does_not_reload_dotenv(self):
        from lib import common as C

        env_dir = self.root / "fake_root"
        env_dir.mkdir(parents=True)
        (env_dir / ".env").write_text("MOBSF_API_KEY=supersecret_dotenv_value\n", encoding="utf-8")
        old_val = os.environ.pop("MOBSF_API_KEY", None)
        try:
            with mock.patch.object(C, "ROOT", env_dir), \
                 mock.patch.dict(os.environ, {"SECAUDIT_PLUGIN_ISOLATED": "1"}):
                C.load_env()
                self.assertNotIn("MOBSF_API_KEY", os.environ)
                # Explicit path must also be blocked under SECAUDIT_PLUGIN_ISOLATED=1
                C.load_env(env_dir / ".env")
                self.assertNotIn("MOBSF_API_KEY", os.environ)
        finally:
            if old_val is not None:
                os.environ["MOBSF_API_KEY"] = old_val
            else:
                os.environ.pop("MOBSF_API_KEY", None)

    def test_apkid_runner_receives_caller_cfg_and_distinguishes_error_vs_unavailable(self):
        import importlib.util
        import subprocess
        from lib import apkid as APKID
        from lib import common as C

        manifest = PR.discover()["apkid"]
        # 1. Real subprocess run with missing binary -> unavailable (exit 0, no artefact)
        res_unavail = PR.run_plugin(
            manifest,
            apk=self.apk,
            cfg={"analyzers": {"apkid": {"enabled": True, "bin": str(self.root / "no-such-apkid")}}},
            workdir=self.work,
        )
        self.assertEqual(res_unavail["status"], "unavailable")
        self.assertIn("not found", res_unavail["reason"].lower())

        # 2. SECAUDIT_PLUGIN_CONFIG forwarding in real isolated child subprocess
        cfg_probe = self._make_plugin(
            "cfgprobe", "findings.cfgprobe.json",
            "import os\n"
            "cfg_data = json.loads(open(os.environ['SECAUDIT_PLUGIN_CONFIG']).read())\n"
            "assert cfg_data['analyzers']['cfgprobe']['marker'] == 'forwarded'\n"
            "assert '_secrets' not in cfg_data\n"
            "open(f'{a.workdir}/findings.cfgprobe.json', 'w').write(json.dumps({'findings': []}))",
        )
        res_cfg = PR.run_plugin(
            cfg_probe,
            apk=self.apk,
            cfg={"analyzers": {"cfgprobe": {"enabled": True, "marker": "forwarded"}}, "_secrets": "drop"},
            workdir=self.work,
            plugins_root=self.root,
        )
        self.assertEqual(res_cfg["status"], "ran_no_findings")

        # 3. Direct apkid runner entrypoint: binary crash -> exit 1 (error), valid output -> exit 0 + artefact
        spec = importlib.util.spec_from_file_location(
            "apkid_plugin_runner", ROOT / "audit" / "plugins" / "apkid" / "runner.py"
        )
        apkid_runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(apkid_runner)

        cfg_path = self.root / "plugin_cfg.json"
        cfg_path.write_text(
            json.dumps({"analyzers": {"apkid": {"enabled": True, "bin": "/fake/apkid"}}}),
            encoding="utf-8",
        )
        fail_proc = subprocess.CompletedProcess(args=["apkid"], returncode=2, stdout="", stderr="boom")
        with mock.patch.dict(os.environ, {"SECAUDIT_PLUGIN_CONFIG": str(cfg_path)}), \
             mock.patch.object(APKID, "apkid_bin", return_value="/fake/apkid"), \
             mock.patch.object(C, "run", return_value=fail_proc):
            rc_err = apkid_runner.main(["--apk", str(self.apk), "--workdir", str(self.work)])
        self.assertEqual(rc_err, 1)

        ok_proc = subprocess.CompletedProcess(
            args=["apkid"],
            returncode=0,
            stdout=json.dumps({
                "apkid_version": "2.1.5",
                "files": [{"filename": "classes.dex", "matches": {"obfuscator": ["R8"]}}],
            }),
            stderr="",
        )
        with mock.patch.dict(os.environ, {"SECAUDIT_PLUGIN_CONFIG": str(cfg_path)}), \
             mock.patch.object(APKID, "apkid_bin", return_value="/fake/apkid"), \
             mock.patch.object(C, "run", return_value=ok_proc):
            rc_ok = apkid_runner.main(["--apk", str(self.apk), "--workdir", str(self.work)])
        self.assertEqual(rc_ok, 0)
        self.assertTrue((self.work / "findings.apkid.json").is_file())

        # 4. Missing or corrupt SECAUDIT_PLUGIN_CONFIG fails loudly instead of falling back
        with mock.patch.dict(os.environ, {"SECAUDIT_PLUGIN_CONFIG": str(self.root / "missing_cfg.json")}):
            with self.assertRaises(SystemExit) as cm_missing:
                apkid_runner.main(["--apk", str(self.apk), "--workdir", str(self.work)])
            self.assertNotEqual(cm_missing.exception.code, 0)
        bad_cfg = self.root / "bad_cfg.json"
        bad_cfg.write_text("{not-json", encoding="utf-8")
        with mock.patch.dict(os.environ, {"SECAUDIT_PLUGIN_CONFIG": str(bad_cfg)}):
            with self.assertRaises(SystemExit) as cm_bad:
                apkid_runner.main(["--apk", str(self.apk), "--workdir", str(self.work)])
            self.assertNotEqual(cm_bad.exception.code, 0)

        # 5. Internal apkid timeout (rc 124 / TimeoutExpired) -> exit 124 -> host maps to timeout
        timeout_proc = subprocess.CompletedProcess(args=["apkid"], returncode=124, stdout="", stderr="timeout")
        with mock.patch.dict(os.environ, {"SECAUDIT_PLUGIN_CONFIG": str(cfg_path)}), \
             mock.patch.object(APKID, "apkid_bin", return_value="/fake/apkid"), \
             mock.patch.object(C, "run", return_value=timeout_proc):
            rc_to = apkid_runner.main(["--apk", str(self.apk), "--workdir", str(self.work)])
        self.assertEqual(rc_to, 124)

    def test_runner_edge_branches_and_filters(self):
        from lib import common as C

        # Missing config_key -> not_run
        m_nokey = {
            "name": "nokey",
            "entry": "plugins/nokey/runner.py",
            "artefact": "f.json",
            "network": "denied",
        }
        self._make_plugin("nokey", "f.json", "pass")
        res_nk = PR.run_plugin(m_nokey, apk=self.apk, cfg={}, workdir=self.work, plugins_root=self.root)
        self.assertEqual(res_nk["status"], "not_run")

        # network: optional allowed under default local posture
        m_opt = self._make_plugin(
            "optnet", "findings.optnet.json",
            "open(f'{a.workdir}/findings.optnet.json','w').write(json.dumps({'findings': []}))",
            network="optional",
        )
        res_opt = PR.run_plugin(
            m_opt, apk=self.apk, cfg={"analyzers": {"optnet": {"enabled": True}}},
            workdir=self.work, plugins_root=self.root,
        )
        self.assertEqual(res_opt["status"], "ran_no_findings")

        # plugin_timeout tiers: analyzers.<name>.timeout_sec and default fallback warning
        self.assertEqual(
            PR.plugin_timeout({"name": "custom", "stage": "custom_stage"},
                              cfg={"analyzers": {"custom": {"timeout_sec": 42}}}),
            42.0,
        )
        with mock.patch.object(C, "warn") as m_warn:
            self.assertEqual(PR.plugin_timeout({"name": "custom", "stage": "unbudgeted"}, cfg={}), 300.0)
        m_warn.assert_called_once()

        # workdir mkdir OSError -> unavailable
        file_as_workdir = self.root / "not_a_dir"
        file_as_workdir.write_text("file", encoding="utf-8")
        res_wd = PR.run_plugin(
            m_opt, apk=self.apk, cfg={"analyzers": {"optnet": {"enabled": True}}},
            workdir=file_as_workdir, plugins_root=self.root,
        )
        self.assertEqual(res_wd["status"], "unavailable")

        # stale artefact unlink OSError -> unavailable
        with mock.patch.object(Path, "unlink", side_effect=PermissionError("ro")):
            res_ul = PR.run_plugin(
                m_opt, apk=self.apk, cfg={"analyzers": {"optnet": {"enabled": True}}},
                workdir=self.work, plugins_root=self.root,
            )
        self.assertEqual(res_ul["status"], "unavailable")

        # run_plugins(names=[...]) filters discovered plugins
        proot = self.root / "filt"
        for pname in ("one", "two"):
            pdir = proot / pname
            pdir.mkdir(parents=True)
            (pdir / "runner.py").write_text(
                f"import argparse, json\np = argparse.ArgumentParser()\n"
                f"p.add_argument('--apk'); p.add_argument('--workdir'); a = p.parse_args()\n"
                f"open(f'{{a.workdir}}/findings.{pname}.json', 'w').write(json.dumps({{'findings': []}}))\n",
                encoding="utf-8",
            )
            (pdir / "plugin.json").write_text(json.dumps({
                "name": pname, "entry": f"{pname}/runner.py", "artefact": f"findings.{pname}.json",
                "config_key": f"analyzers.{pname}.enabled", "network": "denied",
            }), encoding="utf-8")
        filtered = PR.run_plugins(
            [self.apk],
            cfg={"analyzers": {"one": {"enabled": True}, "two": {"enabled": True}}},
            names=["two"],
            plugins_root=proot,
            work_root=self.root / "work_filt",
        )
        self.assertEqual(list(filtered[str(self.apk.resolve())].keys()), ["two"])

    def test_cli_apkid_stage_uses_plugin_host_and_records_run_manifest(self):
        import audit as CLI
        from lib import common as C

        cfg_file = self.root / "cfg.json"
        work_dir = self.root / "cli_work"
        reports_dir = self.root / "cli_reports"
        cfg_file.write_text(json.dumps({
            "paths": {"apks": str(self.root), "work": str(work_dir), "reports": str(reports_dir)},
            "analyzers": {"apkid": {"enabled": True}},
            "budgets": {"apkid": 19},
        }), encoding="utf-8")

        def fake_run_plugin(manifest, *, apk, cfg=None, workdir=None, plugins_root=None):
            wd_path = Path(workdir)
            wd_path.mkdir(parents=True, exist_ok=True)
            C.write_json(wd_path / manifest["artefact"], {
                "engine": "apkid",
                "apkid_version": "2.1.5",
                "counts": {"medium": 1},
                "findings": [{"rule_id": "PACKER-PROTECTED"}],
            })
            return {
                "plugin": "apkid",
                "stage": "apkid",
                "status": "ok",
                "reason": "",
                "artefact": manifest["artefact"],
                "findings": 1,
                "returncode": 0,
                "duration_sec": 0.05,
            }

        with mock.patch.object(PR, "run_plugin", side_effect=fake_run_plugin) as m_rp:
            rc = CLI.main(["apkid", "--config", str(cfg_file), "--apk", str(self.apk)])
        self.assertEqual(rc, 0)
        m_rp.assert_called_once()
        wd = C.workdir_for(self.apk, cfg=C.CONFIG)
        manifest = C.load_run_manifest(wd)
        self.assertEqual(manifest["apkid"]["status"], "ok")
        self.assertEqual(manifest["apkid"]["budget_sec"], 19.0)
        self.assertEqual(manifest["apkid"]["tool_versions"], {"apkid": "2.1.5"})
        self.assertIn("findings.apkid.json", manifest["apkid"]["artefact_hashes"])

        # Disabled via config -> real plugin host returns not_run and persists it
        cfg_file.write_text(json.dumps({
            "paths": {"apks": str(self.root), "work": str(work_dir), "reports": str(reports_dir)},
            "analyzers": {"apkid": {"enabled": False}},
        }), encoding="utf-8")
        rc_off = CLI.main(["apkid", "--config", str(cfg_file), "--apk", str(self.apk)])
        self.assertEqual(rc_off, 0)
        self.assertEqual(C.load_run_manifest(wd)["apkid"]["status"], "not_run")

        # Strict mode with missing binary -> real plugin host exits 2 and persists unavailable
        cfg_file.write_text(json.dumps({
            "paths": {"apks": str(self.root), "work": str(work_dir), "reports": str(reports_dir)},
            "analyzers": {"apkid": {"enabled": True, "bin": str(self.root / "missing-apkid")}},
        }), encoding="utf-8")
        rc_strict = CLI.main(["apkid", "--config", str(cfg_file), "--apk", str(self.apk), "--strict"])
        self.assertEqual(rc_strict, 2)
        self.assertEqual(C.load_run_manifest(wd)["apkid"]["status"], "unavailable")

    def test_discover_rejects_duplicate_artefact_across_plugins(self):
        root = self.root / "dup_art"
        for pname in ("alpha", "beta"):
            (root / pname).mkdir(parents=True)
            (root / pname / "runner.py").write_text("pass", encoding="utf-8")
            (root / pname / "plugin.json").write_text(json.dumps({
                "name": pname,
                "entry": f"{pname}/runner.py",
                "artefact": "findings.shared.json",
                "config_key": f"analyzers.{pname}.enabled",
            }), encoding="utf-8")
        found = PR.discover(plugins_root=root)
        self.assertEqual(list(found), ["alpha"])

    def test_internal_plugin_timeout_maps_to_timeout_not_error(self):
        m = self._make_plugin(
            "to124", "findings.to124.json",
            "sys.stderr.write('apkid: apkid timed out after 5s\\n'); sys.exit(124)",
        )
        res = PR.run_plugin(
            m, apk=self.apk, cfg={"analyzers": {"to124": {"enabled": True}}},
            workdir=self.work, plugins_root=self.root,
        )
        self.assertEqual(res["status"], "timeout")
        self.assertIn("timed out", res["reason"].lower())

    def test_relative_apkid_bin_resolves_against_repo_root_under_plugin_cwd(self):
        from lib import apkid as APKID
        from lib import common as C

        fake_root = self.root / "repo"
        bin_path = fake_root / "tools" / "fake-apkid"
        bin_path.parent.mkdir(parents=True)
        bin_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        prev_cwd = os.getcwd()
        try:
            os.chdir(self.work)
            with mock.patch.object(C, "ROOT", fake_root):
                resolved = APKID.apkid_bin({"analyzers": {"apkid": {"bin": "tools/fake-apkid"}}})
        finally:
            os.chdir(prev_cwd)
        self.assertEqual(resolved, str(bin_path.resolve()))

    def test_is_enabled_handles_string_booleans_safely(self):
        m = {"name": "plug", "config_key": "analyzers.plug.enabled"}
        for falsy in (False, None, "", "false", "FALSE", "0", "no", "off", "disabled"):
            self.assertFalse(
                PR.is_enabled(m, {"analyzers": {"plug": {"enabled": falsy}}}),
                f"Expected is_enabled False for {falsy!r}",
            )
        for truthy in (True, "true", "TRUE", "1", "yes", "on"):
            self.assertTrue(
                PR.is_enabled(m, {"analyzers": {"plug": {"enabled": truthy}}}),
                f"Expected is_enabled True for {truthy!r}",
            )

    def test_run_plugin_apkid_crash_corrupt_json_and_timeout(self):
        m = PR.discover()["apkid"]
        work_dir = self.work / "apkid_sub"
        work_dir.mkdir(parents=True, exist_ok=True)

        with exec_tempdir() as bin_td:
            bin_dir = Path(bin_td)
            crash_bin = bin_dir / "crash-apkid"
            crash_bin.write_text("#!/bin/sh\necho 'apkid failed' >&2\nexit 2\n", encoding="utf-8")
            crash_bin.chmod(0o755)
            res_err = PR.run_plugin(
                m,
                apk=self.apk,
                cfg={
                    "paths": {"work": str(self.work.parent)},
                    "analyzers": {"apkid": {"enabled": True, "bin": str(crash_bin)}},
                },
                workdir=work_dir,
            )
            self.assertEqual(res_err["status"], "error")
            self.assertEqual(res_err["returncode"], 1)

            bad_json_bin = bin_dir / "badjson-apkid"
            bad_json_bin.write_text("#!/bin/sh\nprintf '{not-json'\nexit 0\n", encoding="utf-8")
            bad_json_bin.chmod(0o755)
            res_bad = PR.run_plugin(
                m,
                apk=self.apk,
                cfg={
                    "paths": {"work": str(self.work.parent)},
                    "analyzers": {"apkid": {"enabled": True, "bin": str(bad_json_bin)}},
                },
                workdir=work_dir,
            )
            self.assertEqual(res_bad["status"], "error")

            timeout_bin = bin_dir / "timeout-apkid"
            timeout_bin.write_text("#!/bin/sh\nexit 124\n", encoding="utf-8")
            timeout_bin.chmod(0o755)
            res_to = PR.run_plugin(
                m,
                apk=self.apk,
                cfg={
                    "paths": {"work": str(self.work.parent)},
                    "analyzers": {"apkid": {"enabled": True, "bin": str(timeout_bin)}},
                },
                workdir=work_dir,
            )
            self.assertEqual(res_to["status"], "timeout")
            self.assertEqual(res_to["returncode"], 124)

    def test_plugin_exit_code_outcome_and_missing_binary_fallback(self):
        from lib import common as C

        class _WithOutcome(C.StageUnavailable):
            def __init__(self, msg: str, outcome: str):
                super().__init__(msg)
                self.outcome = outcome

        self.assertEqual(C.plugin_exit_code(_WithOutcome("missing", "unavailable")), 0)
        self.assertEqual(C.plugin_exit_code(_WithOutcome("disabled", "not_run")), 0)
        self.assertEqual(C.plugin_exit_code(_WithOutcome("slow", "timeout")), 124)
        self.assertEqual(C.plugin_exit_code(_WithOutcome("rule file not found", "error")), 1)
        # Plain StageUnavailable without outcome attribute falls back cleanly.
        self.assertEqual(C.plugin_exit_code(C.StageUnavailable("apkid CLI not found on PATH")), 0)
        self.assertEqual(C.plugin_exit_code(C.StageUnavailable("subprocess timed out after 30s")), 124)
        self.assertEqual(C.plugin_exit_code(C.StageUnavailable("unexpected crash")), 1)


if __name__ == "__main__":
    unittest.main()
