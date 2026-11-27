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
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir(parents=True)
        self.apk = self.root / "app.apk"
        self.apk.write_bytes(b"PK\x03\x04dummy")

    def tearDown(self):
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


if __name__ == "__main__":
    unittest.main()
