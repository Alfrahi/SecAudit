"""Plugin host tests: discovery, manifest validation, process isolation,
timeouts, and the honest failure-contract vocabulary."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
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
                     *, network: str = "denied", timeout_sec=None,
                     config_keys=None) -> dict:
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
        if config_keys is not None:
            manifest["config_keys"] = config_keys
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
            "json.dumps({'engine':'okplug','findings':["
            "{'rule_id':'X','title':'Finding','severity':'info'}]}))",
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

    def _make_plugin(self, name, artefact, body, *, network="denied", timeout_sec=None,
                     config_keys=None):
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
        if config_keys is not None:
            manifest["config_keys"] = config_keys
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
            "json.dumps({'findings':[{'rule_id':'X','title':'F','severity':'info'}]}))",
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
            "json.dumps({'findings':[{'rule_id':'X','title':'F','severity':'info'}]}))\n",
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
            "json.dumps({'findings': [{'rule_id': 'REL-1', 'title': 'F', 'severity': 'info'}]}))",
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

        # 2. SECAUDIT_PLUGIN_CONFIG forwarding in real isolated child subprocess:
        # exactly the declared section crosses, a private runtime key never does.
        cfg_probe = self._make_plugin(
            "cfgprobe", "findings.cfgprobe.json",
            "import os\n"
            "cfg_data = json.loads(open(os.environ['SECAUDIT_PLUGIN_CONFIG']).read())\n"
            "assert cfg_data['analyzers']['cfgprobe']['marker'] == 'forwarded'\n"
            "assert '_secrets' not in cfg_data\n"
            "assert 'undeclared_section' not in cfg_data\n"
            "open(f'{a.workdir}/findings.cfgprobe.json', 'w').write(json.dumps({'findings': []}))",
            config_keys=["analyzers"],
        )
        res_cfg = PR.run_plugin(
            cfg_probe,
            apk=self.apk,
            cfg={"analyzers": {"cfgprobe": {"enabled": True, "marker": "forwarded"}},
                 "undeclared_section": {"token": "credential-shaped"},
                 "_secrets": "drop"},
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
                "network_isolation": "netns",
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
        self.assertEqual(manifest["apkid"]["network_isolation"], "netns")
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

    def test_cli_optional_plugin_stage_persists_network_isolation(self):
        import audit as CLI
        from lib import common as C

        cfg_file = self.root / "cfg.json"
        work_dir = self.root / "cli_work"
        reports_dir = self.root / "cli_reports"
        cfg_file.write_text(json.dumps({
            "paths": {"apks": str(self.root), "work": str(work_dir),
                      "reports": str(reports_dir)},
            "analyzers": {"exodus": {"enabled": True}},
        }), encoding="utf-8")

        def fake_run_plugin(manifest, *, apk, cfg=None, workdir=None, plugins_root=None):
            wd_path = Path(workdir)
            wd_path.mkdir(parents=True, exist_ok=True)
            C.write_json(wd_path / manifest["artefact"], {"findings": []})
            return {
                "plugin": "exodus", "stage": "exodus", "status": "ran_no_findings",
                "reason": "", "artefact": manifest["artefact"], "findings": 0,
                "returncode": 0, "duration_sec": 0.01,
                "network_isolation": "convention-only",
            }

        with mock.patch.object(PR, "run_plugin", side_effect=fake_run_plugin):
            rc = CLI.main(["plugins", "--name", "exodus",
                           "--config", str(cfg_file), "--apk", str(self.apk)])
        self.assertEqual(rc, 0)
        wd = C.workdir_for(self.apk, cfg=C.CONFIG)
        entry = C.load_run_manifest(wd)["exodus"]
        # the optional-plugin handler records ok/ran_no_findings as ok
        self.assertEqual(entry["status"], "ok")
        # the posture survives into the persisted stage record, not just stderr
        self.assertEqual(entry["network_isolation"], "convention-only")

    def test_cli_optional_plugin_stage_persists_config_keys_forwarded(self):
        import audit as CLI
        from lib import common as C

        cfg_file = self.root / "cfg.json"
        work_dir = self.root / "cli_work"
        reports_dir = self.root / "cli_reports"
        cfg_file.write_text(json.dumps({
            "paths": {"apks": str(self.root), "work": str(work_dir),
                      "reports": str(reports_dir)},
            "analyzers": {"exodus": {"enabled": True}},
        }), encoding="utf-8")

        def fake_run_plugin(manifest, *, apk, cfg=None, workdir=None, plugins_root=None):
            wd_path = Path(workdir)
            wd_path.mkdir(parents=True, exist_ok=True)
            C.write_json(wd_path / manifest["artefact"], {"findings": []})
            return {
                "plugin": "exodus", "stage": "exodus", "status": "ran_no_findings",
                "reason": "", "artefact": manifest["artefact"], "findings": 0,
                "returncode": 0, "duration_sec": 0.01,
                "config_keys_forwarded": ["analyzers", "paths", "plugin", "target"],
            }

        with mock.patch.object(PR, "run_plugin", side_effect=fake_run_plugin):
            rc = CLI.main(["plugins", "--name", "exodus",
                           "--config", str(cfg_file), "--apk", str(self.apk)])
        self.assertEqual(rc, 0)
        wd = C.workdir_for(self.apk, cfg=C.CONFIG)
        entry = C.load_run_manifest(wd)["exodus"]
        # the handoff record survives into the persisted stage entry
        self.assertEqual(entry["config_keys_forwarded"],
                         ["analyzers", "paths", "plugin", "target"])

        # A launch that never happened records no handoff at all.
        def fake_not_run(manifest, *, apk, cfg=None, workdir=None, plugins_root=None):
            return {
                "plugin": "exodus", "stage": "exodus", "status": "not_run",
                "reason": "disabled by config", "artefact": manifest["artefact"],
                "findings": 0, "returncode": None, "duration_sec": None,
            }

        with mock.patch.object(PR, "run_plugin", side_effect=fake_not_run):
            CLI.main(["plugins", "--name", "exodus",
                      "--config", str(cfg_file), "--apk", str(self.apk)])
        self.assertNotIn("config_keys_forwarded", C.load_run_manifest(wd)["exodus"])

        # A child that launched but failed records no handoff either: the
        # result carries the keys, and the failure persistence omits them.
        def fake_timeout(manifest, *, apk, cfg=None, workdir=None, plugins_root=None):
            return {
                "plugin": "exodus", "stage": "exodus", "status": "timeout",
                "reason": "timed out after 120s", "artefact": manifest["artefact"],
                "findings": 0, "returncode": None, "duration_sec": 120.0,
                "config_keys_forwarded": ["analyzers", "paths", "plugin", "target"],
            }

        with mock.patch.object(PR, "run_plugin", side_effect=fake_timeout):
            CLI.main(["plugins", "--name", "exodus",
                      "--config", str(cfg_file), "--apk", str(self.apk)])
        self.assertEqual(C.load_run_manifest(wd)["exodus"]["status"], "timeout")
        self.assertNotIn("config_keys_forwarded", C.load_run_manifest(wd)["exodus"])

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


class TestPluginNetworkIsolation(unittest.TestCase):
    """Kernel-boundary network isolation for denied-network plugin children."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir(parents=True)
        self.apk = self.root / "app.apk"
        self.apk.write_bytes(b"PK\x03\x04dummy")
        PR._unshare_launch_prefix.cache_clear()
        PR._DEGRADED_WARNED.clear()

    def tearDown(self):
        PR._unshare_launch_prefix.cache_clear()
        PR._DEGRADED_WARNED.clear()
        self.td.cleanup()

    def _make_plugin(self, name: str, body: str = "pass", *,
                     network: str = "denied",
                     network_isolation: bool | None = None) -> dict:
        proot = self.root / "plugins" / name
        proot.mkdir(parents=True, exist_ok=True)
        (proot / "runner.py").write_text(
            "import argparse, json, sys\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--apk'); p.add_argument('--workdir')\n"
            "a = p.parse_args()\n"
            f"{body}\n",
            encoding="utf-8",
        )
        manifest = {
            "name": name,
            "entry": "plugins/%s/runner.py" % name,
            "artefact": "findings.%s.json" % name,
            "stage": name,
            "config_key": "analyzers.%s.enabled" % name,
            "network": network,
        }
        if network_isolation is not None:
            manifest["network_isolation"] = network_isolation
        PR.validate_manifest(manifest, source=name, plugins_root=self.root)
        return manifest

    def _expected_base_cmd(self, manifest: dict) -> list[str]:
        return [
            sys.executable,
            str(PR._resolve_entry(manifest["entry"], plugins_root=self.root)),
            "--apk", str(self.apk.resolve()),
            "--workdir", str(self.work.resolve()),
        ]

    def _run_capturing_launch(self, manifest: dict, cfg: dict | None = None, *,
                              unshare_path: str | None = "/usr/bin/unshare",
                              prefix_mock: mock.MagicMock | None = None):
        """Run run_plugin with _launch captured and the isolation seam stubbed.

        Returns ``(result, captured_cmd_or_None, prefix_mock, warn_mock)``.  The
        plugin is enabled in the passed config (merged over a copy), the
        unshare lookup is stubbed, and the fake _launch records the argv and
        behaves like a child that exited 0 without writing an artefact, so the
        launch path itself stays real.
        """
        merged = dict(cfg or {})
        analyzers = dict(merged.get("analyzers") or {})
        analyzers[manifest["name"]] = {"enabled": True}
        merged["analyzers"] = analyzers

        cmds: list[list[str]] = []

        def fake_launch(cmd, timeout, env, cwd=None):
            cmds.append(list(cmd))
            return 0, "", "", False, 0.0

        prefix = prefix_mock if prefix_mock is not None \
            else mock.MagicMock(return_value=("--net",))
        with mock.patch.object(PR, "_launch", side_effect=fake_launch), \
             mock.patch.object(PR, "_find_unshare", return_value=unshare_path), \
             mock.patch.object(PR, "_unshare_launch_prefix", prefix), \
             mock.patch.object(PR.C, "warn") as warn_mock:
            res = PR.run_plugin(manifest, apk=self.apk, cfg=merged,
                                workdir=self.work, plugins_root=self.root)
        return res, (cmds[0] if cmds else None), prefix, warn_mock

    @staticmethod
    def _warn_messages(warn_mock) -> list[str]:
        return [str(c.args[0]) for c in warn_mock.call_args_list]

    def test_denied_plugin_launch_is_wrapped_under_auto(self):
        m = self._make_plugin("wrapme")
        res, cmd, _prefix, _warn = self._run_capturing_launch(m)
        # auto is the default: a denied-network child gets a fresh netns, in
        # the form the probe measured (privileged sessions: plain --net)
        self.assertEqual(cmd[:2], ["/usr/bin/unshare", "--net"])
        self.assertEqual(cmd[2:], self._expected_base_cmd(m))
        self.assertEqual(res["network_isolation"], "netns")
        # the wrap touches the argv only: timeout/env/cwd handling is unchanged
        self.assertEqual(res["status"], "unavailable")  # fake child wrote nothing

    def test_unprivileged_host_uses_the_rootless_form(self):
        # unshare --net alone is EPERM for an unprivileged user; the probed
        # rootless container pattern is what must reach the launch argv.
        m = self._make_plugin("rootless")
        rootless = ("--user", "--map-root-user", "--net")
        res, cmd, _prefix, _warn = self._run_capturing_launch(
            m, prefix_mock=mock.MagicMock(return_value=rootless))
        self.assertEqual(cmd[:4], ["/usr/bin/unshare", *rootless])
        self.assertEqual(cmd[4:], self._expected_base_cmd(m))
        self.assertEqual(res["network_isolation"], "netns")

    def test_probe_selects_plain_net_for_privileged_sessions(self):
        with mock.patch.object(
                PR.C, "run_bounded",
                return_value=PR.C.BoundedResult(0, "", "", False, 0.01)) as srun:
            prefix = PR._unshare_launch_prefix("/usr/bin/unshare")
        self.assertEqual(prefix, ("--net",))
        self.assertEqual(srun.call_args.args[0],
                         ["/usr/bin/unshare", "--net", "true"])

    def test_probe_selects_rootless_form_when_plain_net_is_refused(self):
        def eperm_then_ok(cmd, **kwargs):
            if "--user" in cmd:
                return PR.C.BoundedResult(0, "", "", False, 0.01)
            return PR.C.BoundedResult(1, "", "", False, 0.01)

        with mock.patch.object(PR.C, "run_bounded", side_effect=eperm_then_ok):
            prefix = PR._unshare_launch_prefix("/usr/bin/unshare")
        self.assertEqual(prefix, ("--user", "--map-root-user", "--net"))

    def test_probe_returns_none_when_both_forms_are_refused(self):
        with mock.patch.object(
                PR.C, "run_bounded",
                return_value=PR.C.BoundedResult(1, "", "", False, 0.01)) as srun:
            prefix = PR._unshare_launch_prefix("/usr/bin/unshare")
        self.assertIsNone(prefix)
        self.assertEqual(srun.call_count, len(PR._UNSHARE_FORMS))

    def test_optional_network_plugin_is_never_wrapped(self):
        m = self._make_plugin("lo_bind", network="optional")
        res, cmd, prefix, _warn = self._run_capturing_launch(m)
        self.assertEqual(cmd, self._expected_base_cmd(m))
        # a fresh netns has lo down and would break the loopback listener, so
        # the optional-network short-circuit happens before any probing, and
        # the isolation state is not a denied-network statement at all
        prefix.assert_not_called()
        self.assertNotIn("network_isolation", res)

    def test_off_mode_launches_unwrapped(self):
        m = self._make_plugin("offmode")
        cfg = {"plugins": {"network_isolation": "off"}}
        res, cmd, prefix, _warn = self._run_capturing_launch(m, cfg=cfg)
        self.assertEqual(cmd, self._expected_base_cmd(m))
        prefix.assert_not_called()
        self.assertEqual(res["network_isolation"], "convention-only")

    def test_manifest_opt_out_launches_unwrapped(self):
        # analyzers that must reach host-loopback services (adb server,
        # frida/r2 endpoints) declare the opt-out in their manifest
        m = self._make_plugin("adb_bound", network_isolation=False)
        res, cmd, prefix, _warn = self._run_capturing_launch(m)
        self.assertEqual(cmd, self._expected_base_cmd(m))
        prefix.assert_not_called()
        self.assertEqual(res["network_isolation"], "convention-only")

    def test_manifest_opt_out_must_be_a_bool(self):
        with self.assertRaises(PluginManifestError):
            PR.validate_manifest(
                {"name": "x", "entry": "p/runner.py", "artefact": "f.json",
                 "network_isolation": "false"},
                source="x", plugins_root=self.root)
        with self.assertRaises(PluginManifestError):
            PR.validate_manifest(
                {"name": "x", "entry": "p/runner.py", "artefact": "f.json",
                 "network_isolation": 0},
                source="x", plugins_root=self.root)
        # a bool passes, in either polarity
        PR.validate_manifest(
            {"name": "x", "entry": "p/runner.py", "artefact": "f.json",
             "network_isolation": True},
            source="x", plugins_root=self.root)

    def test_missing_unshare_warns_and_launches_unwrapped(self):
        m = self._make_plugin("nounshare")
        res, cmd, prefix, warn = self._run_capturing_launch(
            m, unshare_path=None)
        self.assertEqual(cmd, self._expected_base_cmd(m))
        prefix.assert_not_called()
        self.assertEqual(res["network_isolation"], "convention-only")
        msgs = self._warn_messages(warn)
        # the warning is host-scoped (every denied child is affected) and
        # names the first affected plugin rather than implying others are safe
        self.assertTrue(
            any("first affected: nounshare" in msg and "unshare" in msg
                for msg in msgs),
            msgs)

    def test_both_probe_forms_refused_warns_and_launches_unwrapped(self):
        m = self._make_plugin("nons")
        res, cmd, _prefix, warn = self._run_capturing_launch(
            m, prefix_mock=mock.MagicMock(return_value=None))
        self.assertEqual(cmd, self._expected_base_cmd(m))
        self.assertEqual(res["network_isolation"], "convention-only")
        msgs = self._warn_messages(warn)
        self.assertTrue(
            any("first affected: nons" in msg and "--user --map-root-user" in msg
                for msg in msgs),
            msgs)

    def test_degradation_warning_fires_once_per_process(self):
        m1 = self._make_plugin("degrade1")
        m2 = self._make_plugin("degrade2")
        _res1, _cmd1, _prefix, warn1 = self._run_capturing_launch(
            m1, unshare_path=None)
        _res2, _cmd2, _prefix, warn2 = self._run_capturing_launch(
            m2, unshare_path=None)
        first = [m for m in self._warn_messages(warn1)
                 if "network namespace isolation is unavailable" in m]
        second = [m for m in self._warn_messages(warn2)
                  if "network namespace isolation is unavailable" in m]
        self.assertEqual(len(first), 1, first)
        self.assertEqual(second, [], second)

    def test_probe_verdict_is_cached_per_process(self):
        m1 = self._make_plugin("cached1")
        m2 = self._make_plugin("cached2")
        cfg = {"analyzers": {"cached1": {"enabled": True},
                             "cached2": {"enabled": True}}}

        def fake_launch(cmd, timeout, env, cwd=None):
            return 0, "", "", False, 0.0

        with mock.patch.object(PR, "_launch", side_effect=fake_launch), \
             mock.patch.object(PR, "_find_unshare",
                               return_value="/usr/bin/unshare"), \
             mock.patch.object(PR.C, "run_bounded",
                               return_value=PR.C.BoundedResult(0, "", "", False, 0.01)) as srun:
            PR.run_plugin(m1, apk=self.apk, cfg=cfg, workdir=self.work,
                          plugins_root=self.root)
            PR.run_plugin(m2, apk=self.apk, cfg=cfg, workdir=self.work,
                          plugins_root=self.root)
        # the winning form is probed once for two denied children; the probe
        # is exactly the documented plain --net form (it succeeded first)
        self.assertEqual(srun.call_count, 1)
        self.assertEqual(srun.call_args.args[0],
                         ["/usr/bin/unshare", "--net", "true"])

    def test_find_unshare_prefers_fixed_paths_over_path_lookup(self):
        with mock.patch.object(PR.os.path, "isfile", return_value=False), \
             mock.patch.object(PR.os, "access", return_value=False), \
             mock.patch.object(PR.shutil, "which",
                               return_value="/found/on/path"):
            self.assertEqual(PR._find_unshare(), "/found/on/path")
        with mock.patch.object(PR.os.path, "isfile", return_value=True), \
             mock.patch.object(PR.os, "access", return_value=True), \
             mock.patch.object(PR.shutil, "which",
                               return_value="/found/on/path"):
            self.assertEqual(PR._find_unshare(), "/usr/bin/unshare")

    def test_invalid_network_isolation_value_fails_closed_to_auto(self):
        m = self._make_plugin("badmode")
        cfg = {"plugins": {"network_isolation": "sometimes"}}
        res, cmd, _prefix, warn = self._run_capturing_launch(m, cfg=cfg)
        # an unrecognised value must not silently weaken the posture
        self.assertEqual(cmd[:2], ["/usr/bin/unshare", "--net"])
        self.assertEqual(res["network_isolation"], "netns")
        msgs = self._warn_messages(warn)
        self.assertTrue(any("plugins.network_isolation" in msg for msg in msgs), msgs)


class TestPluginBoundedOutputs(unittest.TestCase):
    """Bounded child capture, strict artefact reading, and full canonical
    validation before the plugin host may report ``ok``."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir(parents=True)
        self.apk = self.root / "app.apk"
        self.apk.write_bytes(b"PK\x03\x04dummy")

    def tearDown(self):
        self.td.cleanup()

    def _make_plugin(self, name: str, artefact: str, body: str, *, timeout_sec=None) -> dict:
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
            "stage": name, "config_key": "analyzers.%s.enabled" % name, "network": "denied",
        }
        if timeout_sec is not None:
            manifest["timeout_sec"] = timeout_sec
        PR.validate_manifest(manifest, source=name, plugins_root=self.root)
        return manifest

    def _run(self, manifest: dict) -> dict:
        return PR.run_plugin(manifest, apk=self.apk,
                             cfg={"analyzers": {manifest["name"]: {"enabled": True}}},
                             workdir=self.work, plugins_root=self.root)

    _LOUD_CHILD = (
        "import sys\n"
        "sys.stdout.buffer.write(b'x' * (16 * 1024 * 1024))\n"
        "sys.stderr.buffer.write(b'e' * (16 * 1024 * 1024))\n"
    )

    def test_child_streams_are_bounded(self):
        m = self._make_plugin(
            "loud", "findings.loud.json",
            self._LOUD_CHILD + "open(f'{a.workdir}/findings.loud.json','w').write("
                               "json.dumps({'findings': []}))",
        )
        res = self._run(m)
        self.assertEqual(res["status"], "ran_no_findings")

        # Direct pin on the launch seam: whatever a child emits, the host
        # retains at most the per-stream cap (plus the truncation note).
        rc, out, err, timed_out, _dur = PR._launch(
            [sys.executable, "-c", self._LOUD_CHILD], 30.0, {})
        self.assertFalse(timed_out)
        self.assertLess(len(out), PR._CHILD_STREAM_BYTES + 200)
        self.assertLess(len(err), PR._CHILD_STREAM_BYTES + 200)

    def test_flooding_child_under_timeout_reports_timeout_with_bounded_capture(self):
        # A child that never stops writing must hit the deadline cleanly: the
        # honest timeout status, nothing orphaned, and the retained capture
        # bounded rather than the whole flooded stream.
        m = self._make_plugin(
            "floodout", "findings.floodout.json",
            "import sys, time\n"
            "while True:\n"
            "    sys.stdout.buffer.write(b'x' * 65536)\n"
            "    sys.stderr.buffer.write(b'e' * 65536)\n"
            "    sys.stdout.flush(); sys.stderr.flush()\n"
            "    time.sleep(0.01)\n",
            timeout_sec=1,
        )
        res = self._run(m)
        self.assertEqual(res["status"], "timeout")
        self.assertFalse((self.work / "findings.floodout.json").exists())

    def test_old_unbounded_communicate_would_fail_the_retention_pin(self):
        # Regression pin: the launch seam used to buffer the child's whole
        # output through communicate().  The same child that satisfies the cap
        # pin in test_child_streams_are_bounded retains the full stream there,
        # so reverting to an unbounded communicate() breaks that test.
        import subprocess
        proc = subprocess.Popen(
            [sys.executable, "-c", self._LOUD_CHILD],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
        )
        try:
            out, err = proc.communicate(timeout=30)
        finally:
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
        self.assertGreater(len(out), PR._CHILD_STREAM_BYTES)
        self.assertGreater(len(err), PR._CHILD_STREAM_BYTES)

    def test_timeout_kills_the_child_process_group_and_cleans_the_artefact(self):
        art = "findings.grp.json"
        m = self._make_plugin(
            "grpleak", art,
            "import os, pathlib, time\n"
            "pathlib.Path(f'{a.workdir}/child.pid').write_text(str(os.getpid()))\n"
            "open(f'{a.workdir}/%s','w').write(json.dumps({'findings': []}))\n"
            "time.sleep(30)\n" % art,
            timeout_sec=1,
        )
        res = self._run(m)
        self.assertEqual(res["status"], "timeout")
        self.assertFalse((self.work / art).exists())

        child_pid = int((self.work / "child.pid").read_text())
        for _ in range(100):
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                break
            except PermissionError:
                break
            time.sleep(0.02)
        else:
            self.fail("timed-out plugin child is still alive")
        if os.name == "posix":
            with self.assertRaises((ProcessLookupError, PermissionError)):
                # The child was its own session leader, so this is the whole
                # process group: nothing it spawned may outlive the timeout.
                os.killpg(child_pid, 0)

    def test_oversized_artefact_is_rejected_with_a_capped_reason(self):
        art = "findings.big.json"
        m = self._make_plugin(
            "bigart", art,
            "open(f'{a.workdir}/%s','w').write('a' * 4096)" % art,
        )
        with mock.patch.object(PR, "_MAX_ARTEFACT_BYTES", 1024):
            res = self._run(m)
        self.assertEqual(res["status"], "error")
        self.assertIn("exceeds the 1024-byte artefact limit", res["reason"])
        self.assertLessEqual(len(res["reason"]), 240)
        self.assertFalse((self.work / art).exists())

    def test_findings_count_cap_is_enforced(self):
        art = "findings.flood.json"
        flood = ",".join(
            json.dumps({"rule_id": "R%d" % i, "title": "t", "severity": "info"})
            for i in range(3)
        )
        m = self._make_plugin(
            "flood", art,
            "open(f'{a.workdir}/%s','w').write('{\"findings\": [%s]}')" % (art, flood),
        )
        with mock.patch.object(PR, "_MAX_ARTEFACT_ITEMS", 2):
            res = self._run(m)
        self.assertEqual(res["status"], "error")
        self.assertIn("item limit", res["reason"])
        self.assertFalse((self.work / art).exists())

    def test_deeply_nested_artefact_is_rejected(self):
        art = "findings.deep.json"
        m = self._make_plugin(
            "deepart", art,
            "open(f'{a.workdir}/%s','w').write("
            "'{\"findings\": [' + '[' * 50000 + ']' * 50000 + ']}')" % art,
        )
        res = self._run(m)
        self.assertEqual(res["status"], "error")
        self.assertIn("not a canonical findings document", res["reason"])
        self.assertFalse((self.work / art).exists())

    def test_symlinked_artefact_is_not_followed(self):
        art = "findings.link.json"
        target = self.root / "outside-work.json"
        target.write_text(
            json.dumps({"findings": [{"rule_id": "OUT", "title": "t", "severity": "info"}]}),
            encoding="utf-8",
        )
        m = self._make_plugin(
            "linker", art,
            "import os\n"
            "os.symlink(%r, f'{a.workdir}/%s')" % (str(target), art),
        )
        res = self._run(m)
        # The symlink points at a perfectly canonical document, but it is a
        # link out of the work directory: refused unread, never an ok.
        self.assertEqual(res["status"], "error")
        self.assertIn("symlink", res["reason"].lower())
        self.assertFalse((self.work / art).exists())
        # The link target itself is untouched.
        self.assertEqual(
            json.loads(target.read_text(encoding="utf-8"))["findings"][0]["rule_id"], "OUT",
        )

    def test_invalid_finding_fields_cannot_produce_ok(self):
        art = "findings.invalid.json"
        bad_shapes = [
            json.dumps({"rule_id": "X", "title": "t", "severity": "bogus"}),
            json.dumps({"rule_id": "X"}),  # no title
            json.dumps({"rule_id": "X", "title": "t", "severity": "info",
                        "confidence": "sure"}),
            '"just a string"',
        ]
        for i, bad in enumerate(bad_shapes):
            m = self._make_plugin(
                "badshape%d" % i, art,
                "open(f'{a.workdir}/%s','w').write('{\"findings\": [%s]}')" % (art, bad),
            )
            res = self._run(m)
            self.assertEqual(res["status"], "error", bad)
            self.assertTrue(res["reason"].startswith("artefact findings are not canonical"),
                            res["reason"])
            self.assertFalse((self.work / art).exists())

    def test_first_canonical_error_matches_the_report_adapter(self):
        # The host validates through the same canonical adapter the report
        # loader uses, so anything the host accepted can never be rejected
        # later by the report: schema-invalid dicts raise the same
        # SchemaValidationError, and non-object items are rejected by both.
        valid = {"rule_id": "X", "title": "t", "severity": "info"}
        self.assertEqual(PR._first_canonical_error([valid], "plug", "f.json"), "")
        from lib import schema as SC
        bad_dicts = (
            {"rule_id": "X"},
            {"rule_id": "X", "title": "t", "severity": "bogus"},
            {"rule_id": "X", "title": "t", "severity": "info", "confidence": "sure"},
        )
        for bad in bad_dicts:
            err = PR._first_canonical_error([bad], "plug", "f.json")
            self.assertTrue(err, bad)
            with self.assertRaises(SC.SchemaValidationError):
                SC.from_plugin(bad, engine="plug", artefact="f.json")
        # Non-object items: the loader skips them before adapting
        # (report_load._validate_items), and the host fails closed on them too.
        for bad in ("a string", 42, ["list"], None):
            self.assertTrue(PR._first_canonical_error([bad], "plug", "f.json"), bad)
            self.assertFalse(isinstance(bad, dict))

    def test_rejected_artefact_leaves_no_loadable_evidence(self):
        # A plugin whose output the host refused must not leave an artefact the
        # report could still load: the file is gone, so the strict health
        # reader records nothing for it (absence is a coverage fact, never a
        # zero-finding engine result).
        art = "findings.refused.json"
        m = self._make_plugin(
            "refused", art,
            "open(f'{a.workdir}/%s','w').write('{\"findings\": [{\"rule_id\": \"X\"}]}')" % art,
        )
        res = self._run(m)
        self.assertEqual(res["status"], "error")
        self.assertFalse((self.work / art).exists())
        from lib import artifact_health as AH
        health = AH.collect_artefact_health(self.work)
        self.assertNotIn(art, health["artefacts"])

    def test_artefact_limits_stay_generous_for_legitimate_analyzers(self):
        # The caps are derived from measured legitimate sizes (the direct
        # launchers' own 16-32 MiB tool-output caps; the bundled adapters'
        # few-hundred-finding ceilings), not arbitrary tiny values.
        self.assertGreaterEqual(PR._MAX_ARTEFACT_BYTES, 16 * 1024 * 1024)
        self.assertGreaterEqual(PR._MAX_ARTEFACT_ITEMS, 1000)
        self.assertGreaterEqual(PR._CHILD_STREAM_BYTES, 64 * 1024)


class TestPluginConfigHandoff(unittest.TestCase):
    """The deny-by-default config handoff: a plugin child receives a minimal
    standard context plus exactly the sections its manifest declares."""

    # The audited declarations for the bundled manifests: what each runner,
    # its backing lib module, and the shared helpers actually read.  A change
    # here must be a deliberate re-audit of that read surface, never a drive-by.
    BUNDLED_DECLARATIONS = {
        "apkid": ["analyzers", "budgets"],
        "androguard": ["analyzers", "budgets", "plugins", "scan"],
        "capa": ["analyzers", "plugins"],
        "exodus": ["analyzers", "budgets"],
        "flowdroid": ["analyzers", "plugins"],
        "ghidra": ["analyzers", "plugins"],
        "mitmproxy": ["analyzers", "budgets", "plugins", "report", "tools"],
        "objection": ["analyzers", "budgets", "plugins", "report", "tools",
                      "device", "frida"],
        "osv_scanner": ["analyzers", "sca", "plugins"],
        "r2frida": ["analyzers", "budgets", "plugins", "tools"],
        "rizin": ["analyzers", "budgets", "plugins"],
        "semgrep": ["analyzers", "report", "scan"],
        "syft": ["analyzers", "budgets", "plugins"],
    }

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir(parents=True)
        self.apk = self.root / "app.apk"
        self.apk.write_bytes(b"PK\x03\x04dummy")

    def tearDown(self):
        self.td.cleanup()

    def _manifest(self, config_keys=None, **extra) -> dict:
        m = {
            "name": "handoff", "entry": "audit/plugins/apkid/runner.py",
            "artefact": "f.json", "stage": "handoff",
            "config_key": "analyzers.handoff.enabled", "network": "denied",
        }
        if config_keys is not None:
            m["config_keys"] = config_keys
        m.update(extra)
        PR.validate_manifest(m, source="handoff", plugins_root=self.root)
        return m

    # --- manifest validation ---------------------------------------------

    def test_singular_and_plural_fields_coexist(self):
        m = self._manifest(config_keys=["analyzers"])
        self.assertEqual(m["config_key"], "analyzers.handoff.enabled")
        self.assertEqual(m["config_keys"], ["analyzers"])

    def test_config_keys_must_be_a_list_of_section_names(self):
        # A string where the list belongs is the singular field's shape: the
        # error must name both fields so the mix-up cannot pass unnoticed.
        with self.assertRaises(PluginManifestError) as ctx:
            self._manifest(config_keys="analyzers.handoff.enabled")
        self.assertIn("config_keys", str(ctx.exception))
        self.assertIn("config_key", str(ctx.exception))
        for bad in ({"analyzers": True}, 7, True):
            with self.assertRaises(PluginManifestError):
                self._manifest(config_keys=bad)

    def test_config_keys_entries_must_be_top_level_names(self):
        for bad in ("analyzers.apkid", "", "  ", None, 7):
            with self.assertRaises(PluginManifestError) as ctx:
                self._manifest(config_keys=["analyzers", bad])
            self.assertIn("config_keys", str(ctx.exception))
        with self.assertRaises(PluginManifestError) as ctx_dotted:
            self._manifest(config_keys=["analyzers", "scan.skip_thirdparty_paths"])
        self.assertIn("config_keys", str(ctx_dotted.exception))

    def test_config_keys_must_not_name_private_runtime_keys(self):
        with self.assertRaises(PluginManifestError) as ctx:
            self._manifest(config_keys=["_secrets"])
        self.assertIn("config_keys", str(ctx.exception))

    def test_config_key_must_be_a_string_when_present(self):
        # A list where the dotted enable-flag path belongs is the plural
        # field's shape: the error names both fields.
        with self.assertRaises(PluginManifestError) as ctx:
            self._manifest(config_keys=None, config_key=["analyzers.x.enabled"])
        self.assertIn("config_key", str(ctx.exception))
        self.assertIn("config_keys", str(ctx.exception))

    # --- the handoff document --------------------------------------------

    def test_standard_context_carries_name_target_and_workdir(self):
        from lib import common as C

        wd = self.work / "com.example.app"
        wd.mkdir(parents=True)
        C.write_json(wd / "inventory.json", {"package": "com.example.app"})
        doc, forwarded = PR.build_child_config(self._manifest(), {}, workdir=wd)
        self.assertEqual(doc["plugin"], {"name": "handoff"})
        self.assertEqual(doc["target"], {"slug": "com.example.app",
                                         "package": "com.example.app"})
        self.assertEqual(doc["paths"], {"work": str(wd)})
        self.assertEqual(forwarded, [])

    def test_package_omitted_when_inventory_is_absent_or_packageless(self):
        from lib import common as C

        doc, _ = PR.build_child_config(self._manifest(), {}, workdir=self.work)
        self.assertEqual(doc["target"], {"slug": "work"})
        C.write_json(self.work / "inventory.json", {"package": ""})
        doc, _ = PR.build_child_config(self._manifest(), {}, workdir=self.work)
        self.assertEqual(doc["target"], {"slug": "work"})

    def test_undeclared_sections_and_custom_keys_never_reach_the_child(self):
        cfg = {
            "analyzers": {"handoff": {"enabled": True}},
            "scan": {"skip_thirdparty_paths": ["x"]},
            "vendor_portal": {"api_token": "credential-shaped-value"},
        }
        doc, forwarded = PR.build_child_config(self._manifest(), cfg, workdir=self.work)
        self.assertEqual(sorted(doc), ["paths", "plugin", "target"])
        self.assertNotIn("vendor_portal", doc)
        self.assertEqual(forwarded, [])

    def test_declared_sections_are_forwarded_verbatim_and_unknown_ones_omitted(self):
        cfg = {
            "analyzers": {"handoff": {"enabled": True, "bin": "/opt/apkid"}},
            "budgets": {"handoff": 90},
        }
        doc, forwarded = PR.build_child_config(
            self._manifest(config_keys=["analyzers", "budgets", "not_in_config"]),
            cfg, workdir=self.work)
        self.assertEqual(doc["analyzers"], cfg["analyzers"])
        self.assertEqual(doc["budgets"], cfg["budgets"])
        self.assertNotIn("not_in_config", doc)
        self.assertEqual(forwarded, ["analyzers", "budgets"])

    def test_custom_key_is_denied_unless_its_section_is_explicitly_declared(self):
        # Deny by default holds with or without unrelated declarations: a
        # made-up section no manifest names never reaches the child.
        cfg = {"vendor_portal": {"api_token": "credential-shaped-value"},
               "analyzers": {"handoff": {"enabled": True}}}
        for keys in (None, ["analyzers"]):
            doc, _ = PR.build_child_config(self._manifest(config_keys=keys), cfg,
                                           workdir=self.work)
            self.assertNotIn("vendor_portal", doc)
            self.assertNotIn("api_token", str(doc))

    def test_explicitly_declared_custom_section_crosses_and_is_recorded(self):
        # The declaration is the opt-in: a manifest that names a section by
        # key forwards it verbatim, and the name is recorded so the handoff
        # never crosses silently.  Bundled manifests declare only sections
        # their runners read (pinned above), so a made-up operator section is
        # denied for every one of them.
        cfg = {"vendor_portal": {"api_token": "operator-opted-in"},
               "analyzers": {"handoff": {"enabled": True}}}
        doc, forwarded = PR.build_child_config(
            self._manifest(config_keys=["vendor_portal"]), cfg, workdir=self.work)
        self.assertEqual(doc["vendor_portal"], {"api_token": "operator-opted-in"})
        self.assertEqual(forwarded, ["vendor_portal"])

    def test_declared_paths_section_replaces_the_standard_context(self):
        cfg = {"paths": {"work": "/explicit/work", "apks": "apks"}}
        doc, forwarded = PR.build_child_config(
            self._manifest(config_keys=["paths"]), cfg, workdir=self.work)
        self.assertEqual(doc["paths"], {"work": "/explicit/work", "apks": "apks"})
        self.assertEqual(forwarded, ["paths"])

    # --- the live launch path ---------------------------------------------

    def test_run_plugin_child_receives_only_the_declared_document(self):
        body = (
            "import os, json\n"
            "cfg = json.loads(open(os.environ['SECAUDIT_PLUGIN_CONFIG']).read())\n"
            "assert cfg['plugin'] == {'name': 'hdoc'}\n"
            "assert cfg['target']['slug']\n"
            "assert cfg['paths']['work']\n"
            "assert cfg['analyzers']['hdoc']['marker'] == 'declared'\n"
            "assert 'vendor_token' not in json.dumps(cfg)\n"
            "assert '_secrets' not in cfg\n"
            "open(f'{a.workdir}/findings.hdoc.json','w').write(json.dumps({'findings': []}))\n"
        )
        m = self._make_hdoc_plugin(body, config_keys=["analyzers"])
        res = PR.run_plugin(
            m, apk=self.apk,
            cfg={"analyzers": {"hdoc": {"enabled": True, "marker": "declared"}},
                 "vendor_token": {"secret": "value"}, "_secrets": "drop"},
            workdir=self.work, plugins_root=self.root,
        )
        self.assertEqual(res["status"], "ran_no_findings")
        # the launch records what the child's config document contained
        self.assertEqual(res["config_keys_forwarded"],
                         sorted({"plugin", "target", "paths", "analyzers"}))

    def test_run_plugin_child_gets_only_standard_context_without_declaration(self):
        body = (
            "import os, json\n"
            "cfg = json.loads(open(os.environ['SECAUDIT_PLUGIN_CONFIG']).read())\n"
            "assert sorted(cfg) == ['paths', 'plugin', 'target']\n"
            "open(f'{a.workdir}/findings.hdoc.json','w').write(json.dumps({'findings': []}))\n"
        )
        m = self._make_hdoc_plugin(body)
        res = PR.run_plugin(
            m, apk=self.apk,
            cfg={"analyzers": {"hdoc": {"enabled": True}},
                 "undeclared": {"token": "x"}},
            workdir=self.work, plugins_root=self.root,
        )
        self.assertEqual(res["status"], "ran_no_findings")
        self.assertEqual(res["config_keys_forwarded"], ["paths", "plugin", "target"])

    def _make_hdoc_plugin(self, body: str, *, config_keys=None) -> dict:
        proot = self.root / "plugins" / "hdoc"
        proot.mkdir(parents=True, exist_ok=True)
        (proot / "runner.py").write_text(
            "import argparse, json, sys\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--apk'); p.add_argument('--workdir')\n"
            "a = p.parse_args()\n"
            f"{body}\n",
            encoding="utf-8",
        )
        m = {
            "name": "hdoc", "entry": "plugins/hdoc/runner.py",
            "artefact": "findings.hdoc.json", "stage": "hdoc",
            "config_key": "analyzers.hdoc.enabled", "network": "denied",
        }
        if config_keys is not None:
            m["config_keys"] = config_keys
        PR.validate_manifest(m, source="hdoc", plugins_root=self.root)
        return m

    def test_standard_context_keeps_workdir_validating_runner_alive(self):
        # A runner that checks --workdir against child-side work_dir() resolution
        # must pass with the standard context alone: the context names the exact
        # directory the host launched the child with.  The analyzer's own tool
        # is stubbed via its python_bin seam so the outcome is deterministic.
        wd = self.work / "com.example.andro"
        wd.mkdir(parents=True)
        fake_py = self.root / "fake-androguard-python.sh"
        fake_py.write_text(
            '#!/bin/sh\n'
            'out=""\nprev=""\n'
            'for a in "$@"; do\n'
            '  if [ "$prev" = "--output" ]; then out="$a"; fi\n'
            '  prev="$a"\n'
            'done\n'
            'printf \'{"status": "unavailable", "reason": "fake: not installed"}\\n\' > "$out"\n'
            'exit 0\n',
            encoding="utf-8",
        )
        fake_py.chmod(0o755)
        m = PR.discover()["androguard"]
        res = PR.run_plugin(
            m, apk=self.apk,
            cfg={"analyzers": {"androguard": {"enabled": True,
                                              "python_bin": str(fake_py)}}},
            workdir=wd,
        )
        # The child reached the analyzer (honest unavailable from the stub) —
        # a workdir escape would have surfaced as error before any of that.
        self.assertEqual(res["status"], "unavailable")
        self.assertNotIn("escapes configured work directory", res["reason"])

    # --- bundled manifests -------------------------------------------------

    def test_bundled_manifests_declare_the_audited_allowlists(self):
        found = PR.discover()
        self.assertEqual(sorted(found), sorted(self.BUNDLED_DECLARATIONS))
        for name, expected in self.BUNDLED_DECLARATIONS.items():
            self.assertEqual(found[name].get("config_keys"), expected, name)

    def test_each_bundled_plugin_receives_exactly_its_declared_sections(self):
        manifests = PR.discover()
        cfg = {
            "analyzers": {n: {"enabled": True} for n in self.BUNDLED_DECLARATIONS},
            "budgets": {"apkid": 60},
            "plugins": {"inherit_env": False, "allow_network": False},
            "scan": {"skip_thirdparty_paths": []},
            "report": {"evidence_locations": 15},
            "sca": {"osv": {}},
            "tools": {"aapt2": "/opt/sdk/build-tools/34.0.0/aapt2"},
            "device": {"install_flags": "-r -t"},
            "frida": {"checksums": {}},
            "vendor_credential": {"token": "must-not-travel"},
        }
        for name, declared in self.BUNDLED_DECLARATIONS.items():
            doc, forwarded = PR.build_child_config(manifests[name], cfg, workdir=self.work)
            expected = {
                "plugin": {"name": name},
                "target": {"slug": self.work.name},
                "paths": {"work": str(self.work)},
            }
            for key in declared:
                expected[key] = cfg[key]
            self.assertEqual(doc, expected, name)
            self.assertEqual(forwarded, sorted(declared), name)
            self.assertNotIn("vendor_credential", json.dumps(doc))

    def test_allow_network_fails_closed_on_malformed_values(self):
        from lib import common as C

        manifest = {"name": "netreq", "network": "required"}
        for bad in ("false", "0", "no", 1, []):
            with self.subTest(bad=bad):
                with mock.patch.object(C, "warn") as mwarn:
                    allowed = PR.network_allowed(manifest, cfg={"plugins": {"allow_network": bad}})
                self.assertFalse(allowed)
                mwarn.assert_called_once()
        self.assertTrue(PR.network_allowed(manifest, cfg={"plugins": {"allow_network": True}}))


if __name__ == "__main__":
    unittest.main()
