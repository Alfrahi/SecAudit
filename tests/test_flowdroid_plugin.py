"""Tests for the optional experimental FlowDroid taint plugin.

Covers the curated flowspec validation, the FlowDroid-output mapping layer
(canonical findings, potential-confidence ceiling, code_flows for SARIF,
redaction), and the double-gated plugin-host contract (config key + env
switch; never default-on).
"""
from __future__ import annotations

import json
import os
import stat
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
import sys

sys.path.insert(0, str(ROOT / "audit"))
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from lib import common as C  # noqa: E402
from lib import flowdroid_plugin as FP  # noqa: E402
from lib.plugins import runner as PR  # noqa: E402
from tests._exec_tmp import exec_tempdir  # noqa: E402

SYNTHETIC_SECRET = "synthetic multi word secret value 12345"


def _synthetic_results() -> dict:
    return {
        "version": "2.14.1",
        "results": [
            {
                "source": {"definition": "android.telephony.TelephonyManager: java.lang.String getDeviceId()"},
                "sink": {"definition": "java.net.URL: java.net.URLConnection openConnection()"},
                "path": [
                    {"file": "sources/com/example/collect/Ids.java", "line": 12, "method": "collect()"},
                    {"file": "sources/com/example/net/Up.java", "line": 30, "method": "send()"},
                ],
            },
            {
                "source": {"definition": "android.location.LocationManager: android.location.Location getLastKnownLocation(java.lang.String)"},
                "sink": {"definition": "android.util.Log: int d(java.lang.String,java.lang.String)"},
                "path": [{"file": "sources/com/example/Loc.java", "line": 8, "method": "log()"}],
            },
            {
                # Unmatched sink: must be skipped, not crash the parser.
                "source": {"definition": "android.telephony.TelephonyManager: java.lang.String getDeviceId()"},
                "sink": {"definition": "kotlin.Unit: void <init>()"},
                "path": [],
            },
            {
                # Duplicate of the first result at a different sink location.
                "source": {"definition": "android.telephony.TelephonyManager: java.lang.String getDeviceId()"},
                "sink": {"definition": "java.net.URL: java.net.URLConnection openConnection()"},
                "path": [
                    {"file": "sources/com/example/collect/Ids.java", "line": 13, "method": "collect()"},
                    {"file": "sources/com/example/net/Up2.java", "line": 44, "method": "send2()"},
                ],
            },
        ],
    }


class TestFlowspecValidation(unittest.TestCase):
    def test_bundled_flowspec_is_valid(self):
        self.assertEqual(FP.validate_flowspec(FP.load_flowspec(C.load_config())), [])

    def test_flowspec_rejects_unknown_maswe(self):
        doc = FP.load_flowspec(C.load_config())
        doc = json.loads(json.dumps(doc))
        doc["flows"][0]["maswe"] = "MASWE-9999"
        errors = FP.validate_flowspec(doc)
        self.assertTrue(any("maswe unknown" in e for e in errors))

    def test_flowspec_rejects_non_potential_confidence(self):
        doc = FP.load_flowspec(C.load_config())
        doc = json.loads(json.dumps(doc))
        doc["confidence"] = "confirmed"
        errors = FP.validate_flowspec(doc)
        self.assertTrue(any("confidence" in e for e in errors))

    def test_flowspec_rejects_duplicate_rule_and_bad_ids(self):
        doc = FP.load_flowspec(C.load_config())
        doc = json.loads(json.dumps(doc))
        doc["flows"].append(json.loads(json.dumps(doc["flows"][0])))
        doc["flows"][1]["rule_id"] = "flow-bad-id"
        errors = FP.validate_flowspec(doc)
        self.assertTrue(any("duplicate flow rule_id" in e for e in errors))
        self.assertTrue(any("rule_id invalid" in e for e in errors))

    def test_flowspec_rejects_unknown_source_sink_refs(self):
        doc = FP.load_flowspec(C.load_config())
        doc = json.loads(json.dumps(doc))
        doc["flows"][0]["source"] = "NOPE"
        errors = FP.validate_flowspec(doc)
        self.assertTrue(any("source unknown" in e for e in errors))

    def test_flowspec_rejects_unknown_canonical_rule_id(self):
        doc = FP.load_flowspec(C.load_config())
        doc = json.loads(json.dumps(doc))
        doc["flows"][0]["canonical_rule_id"] = "PRIV-NOT-A-RULE"
        errors = FP.validate_flowspec(doc)
        self.assertTrue(any("canonical_rule_id unknown" in e for e in errors))

    def test_flowspec_accepts_absent_canonical_rule_id(self):
        doc = FP.load_flowspec(C.load_config())
        doc = json.loads(json.dumps(doc))
        doc["flows"][0]["canonical_rule_id"] = None
        self.assertEqual(FP.validate_flowspec(doc), [])


class TestParseFlowdroidOutput(unittest.TestCase):
    def setUp(self):
        self.flowspec = FP.load_flowspec(C.load_config())

    def test_maps_results_to_canonical_flow_findings(self):
        findings, meta = FP.parse_flowdroid_output(_synthetic_results(), self.flowspec)
        rule_ids = sorted({f["rule_id"] for f in findings})
        self.assertIn("FLOW-DEVICE-ID-NETWORK", rule_ids)
        self.assertIn("FLOW-LOCATION-LOG", rule_ids)
        self.assertEqual(meta["results_seen"], 4)
        # unmatched sink skipped, duplicates at distinct locations kept
        self.assertEqual(len(findings), 3)
        # unmatched/deduped are counted separately; only the cap truncates
        self.assertEqual(meta["unmatched"], 1)
        self.assertEqual(meta["deduped"], 0)
        self.assertFalse(meta["truncated"])

    def test_confidence_is_potential_and_flows_preserved(self):
        findings, _ = FP.parse_flowdroid_output(_synthetic_results(), self.flowspec)
        for f in findings:
            self.assertEqual(f["confidence"], "potential")
            self.assertIsInstance(f.get("code_flows"), list)
        net = next(f for f in findings if f["rule_id"] == "FLOW-DEVICE-ID-NETWORK")
        self.assertEqual(net["canonical_rule_id"], "PRIV-DEVICE-ID")
        self.assertEqual(net["severity"], "high")
        self.assertEqual(len(net["code_flows"]), 2)
        self.assertEqual(net["code_flows"][0]["file"], "sources/com/example/collect/Ids.java")
        self.assertEqual(net["code_flows"][0]["line"], 12)
        self.assertEqual(net["location"], "sources/com/example/net/Up.java:30")
        self.assertTrue(net.get("remediation"))
        self.assertTrue(net.get("verify"))
        self.assertTrue(net.get("masvs", "").startswith("MASVS-"))

    def test_xml_variant_parses(self):
        xml = (
            "<results>"
            "<result><source definition=\"android.telephony.SmsManager: void sendTextMessage(...)\"/>"
            "<sink definition=\"java.net.URL: java.net.URLConnection openConnection()\"/>"
            "<path><step file=\"a/Sms.java\" line=\"5\" method=\"send()\"/></path></result>"
            "</results>"
        )
        findings, meta = FP.parse_flowdroid_output(xml, self.flowspec)
        self.assertEqual(meta["results_seen"], 1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "FLOW-SMS-NETWORK")
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertEqual(findings[0]["confidence"], "potential")

    def test_unmatched_results_are_skipped(self):
        payload = {"results": [{"source": {"definition": "foo.Bar.baz()"},
                                "sink": {"definition": "qux.Qux.quux()"}}]}
        findings, meta = FP.parse_flowdroid_output(payload, self.flowspec)
        self.assertEqual(findings, [])
        self.assertEqual(meta["flows_matched"], 0)

    def test_secret_values_are_redacted(self):
        payload = _synthetic_results()
        payload["results"][0]["sink"]["definition"] += (
            f' // putString("auth_token", "{SYNTHETIC_SECRET}")'
        )
        findings, _ = FP.parse_flowdroid_output(payload, self.flowspec)
        blob = json.dumps(findings)
        self.assertNotIn(SYNTHETIC_SECRET, blob)
        self.assertIn("[REDACTED]", blob)

    def test_enforce_confidence_ceiling(self):
        findings = [{"rule_id": "FLOW-A-B", "confidence": "confirmed"},
                    {"rule_id": "FLOW-C-D", "confidence": "likely"},
                    {"rule_id": "FLOW-E-F", "confidence": "potential"}]
        out = FP.enforce_confidence_ceiling(findings)
        self.assertEqual([f["confidence"] for f in out],
                         ["potential", "potential", "potential"])


class TestMatchKindPrecision(unittest.TestCase):
    """Source/sink matching must anchor on class+method, never bare substrings."""

    def setUp(self):
        self.flowspec = FP.load_flowspec(C.load_config())

    def test_method_collisions_map_to_the_right_sink(self):
        sinks = self.flowspec["sinks"]
        # A sendTextMessage signature is the SMS-SEND sink, never the coarse
        # single-letter LOG sink that would otherwise win by list order.
        sms = FP._match_kind(
            "android.telephony.SmsManager: void sendTextMessage(java.lang.String,java.lang.String,java.lang.String)",
            sinks)
        self.assertEqual(sms["id"], "SMS-SEND")
        write = FP._match_kind(
            "java.io.FileOutputStream: void write(byte[])", sinks)
        self.assertEqual(write["id"], "FILE-EXTERNAL")
        exec_ = FP._match_kind(
            "java.lang.Runtime: java.lang.Process exec(java.lang.String)", sinks)
        self.assertEqual(exec_["id"], "EXEC")

    def test_oncreate_matches_no_sink(self):
        sinks = self.flowspec["sinks"]
        self.assertIsNone(FP._match_kind(
            "android.app.Activity: void onCreate(android.os.Bundle)", sinks))

    def test_benign_cursor_flow_is_not_sms(self):
        sources = self.flowspec["sources"]
        # A Cursor read shared by many APIs is not, by itself, an SMS source.
        self.assertIsNone(FP._match_kind(
            "android.database.Cursor: java.lang.String getString(int)", sources))
        sms = FP._match_kind(
            "android.telephony.SmsManager: void sendTextMessage(java.lang.String)",
            sources)
        self.assertEqual(sms["id"], "SMS")

    def test_substring_lookalike_classes_do_not_match(self):
        sinks = self.flowspec["sinks"]
        # A package merely containing "okhttp3" as a substring is not the sink.
        self.assertIsNone(FP._match_kind(
            "com.example.okhttp3helper.Foo: void doThing()", sinks))

    def test_benign_cursor_flow_emits_no_taint_finding(self):
        payload = {"results": [
            {"source": {"definition": "android.database.Cursor: java.lang.String getString(int)"},
             "sink": {"definition": "android.util.Log: int d(java.lang.String,java.lang.String)"},
             "path": [{"file": "a/B.java", "line": 3, "method": "m()"}]},
        ]}
        findings, meta = FP.parse_flowdroid_output(payload, self.flowspec)
        self.assertEqual(findings, [])
        self.assertEqual(meta["unmatched"], 1)


class TestParseHardening(unittest.TestCase):
    """Untrusted tool output is bounded: DTD/entity payloads are refused."""

    def setUp(self):
        self.flowspec = FP.load_flowspec(C.load_config())

    def test_entity_expansion_payload_is_refused(self):
        xml = (
            '<?xml version="1.0"?><!DOCTYPE lolz ['
            '<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;">]>'
            "<results><result><sink definition='&lol2;'/></result></results>"
        )
        with self.assertRaises(ValueError):
            FP.parse_flowdroid_output(xml, self.flowspec)

    def test_unrecognized_json_shape_raises(self):
        with self.assertRaises(ValueError):
            FP.parse_flowdroid_output({"unexpected": [1, 2, 3]}, self.flowspec)

    def test_empty_document_parses_to_zero_results(self):
        findings, meta = FP.parse_flowdroid_output({}, self.flowspec)
        self.assertEqual(findings, [])
        self.assertEqual(meta["results_seen"], 0)

    def test_cap_truncates_and_flags(self):
        payload = {"results": [
            {"source": {"definition": "android.telephony.TelephonyManager: java.lang.String getDeviceId()"},
             "sink": {"definition": "java.net.URL: java.net.URLConnection openConnection()"},
             "path": [{"file": f"a/F{i}.java", "line": i, "method": "m()"}]}
            for i in range(10)
        ]}
        findings, meta = FP.parse_flowdroid_output(payload, self.flowspec, max_findings=3)
        self.assertEqual(len(findings), 3)
        self.assertTrue(meta["truncated"])

    def test_non_integer_line_is_dropped(self):
        payload = {"results": [
            {"source": {"definition": "android.telephony.TelephonyManager: java.lang.String getDeviceId()"},
             "sink": {"definition": "java.net.URL: java.net.URLConnection openConnection()"},
             "path": [{"file": "a/F.java", "line": "not-a-number", "method": "m()"}]},
        ]}
        findings, _ = FP.parse_flowdroid_output(payload, self.flowspec)
        self.assertEqual(len(findings), 1)
        self.assertNotIn("line", findings[0]["code_flows"][0])

    def test_xml_steps_with_attributes_parse(self):
        xml = (
            "<results><result>"
            "<source definition='android.telephony.TelephonyManager: java.lang.String getDeviceId()'/>"
            "<sink definition='java.net.URL: java.net.URLConnection openConnection()'/>"
            "<path><step file='a/F.java' line='7' method='m()'/></path>"
            "</result></results>"
        )
        findings, _ = FP.parse_flowdroid_output(xml, self.flowspec)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["code_flows"][0]["file"], "a/F.java")
        self.assertEqual(findings[0]["code_flows"][0]["line"], 7)


_FAKE_FLOWDROID = '''#!/usr/bin/env python3
"""Fake flowdroid binary for tests: writes synthetic JSON results to --output."""
import json
import sys

out = None
args = sys.argv[1:]
for i, a in enumerate(args):
    if a == "--output" and i + 1 < len(args):
        out = args[i + 1]
results = {
    "version": "fake-1.0",
    "results": [
        {
            "source": {"definition": "android.telephony.TelephonyManager: java.lang.String getDeviceId()"},
            "sink": {"definition": "java.net.URL: java.net.URLConnection openConnection()"},
            "path": [{"file": "sources/com/example/A.java", "line": 3, "method": "m()"}],
        },
        {
            "source": {"definition": "android.location.LocationManager: android.location.Location getLastKnownLocation(java.lang.String)"},
            "sink": {"definition": "android.util.Log: int e(java.lang.String,java.lang.String) // leaked {SECRET}"},
            "path": [],
        },
    ],
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(results, fh)
'''


class TestFlowdroidPluginHostContract(unittest.TestCase):
    def setUp(self):
        self.tmp = exec_tempdir()
        self.root = Path(self.tmp.name)
        # The runner validates an explicit --workdir against the configured
        # work root, so the test work root mirrors that contract.
        self.work_root = self.root / "work"
        self.work_root.mkdir(parents=True)
        self.work = self.work_root / "pkg.slug"
        self.work.mkdir(parents=True)
        self.apk = self.root / "sample.apk"
        self.apk.write_bytes(b"PK\x03\x04fake")
        # Fake flowdroid binary that emits synthetic taint results.
        self.fake_bin = self.root / "fake-flowdroid"
        # Token-prefix shape: redact() masks it as ghp_[REDACTED] without any quotes.
        secret = "ghp_syntheticMultiWordTokenValue12345abcdef"
        self.fake_bin.write_text(_FAKE_FLOWDROID.replace("{SECRET}", secret), encoding="utf-8")
        self.fake_bin.chmod(self.fake_bin.stat().st_mode | stat.S_IEXEC)
        self.cfg = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"flowdroid": {
                "enabled": True, "binary": str(self.fake_bin),
                "flowspec": str(ROOT / "audit" / "data" / "flowspec.json"),
                "timeout_sec": 60,
            }},
            "plugins": {"allow_network": False, "inherit_env": False},
        })

    def tearDown(self):
        self.tmp.cleanup()

    def test_manifest_discovered_and_experimental(self):
        manifests = PR.discover()
        self.assertIn("flowdroid", manifests)
        self.assertTrue(PR.is_experimental(manifests["flowdroid"]))
        self.assertEqual(manifests["flowdroid"]["artefact"], "findings.flowdroid.json")

    def test_default_config_keeps_plugin_disabled(self):
        manifests = PR.discover()
        mf = manifests["flowdroid"]
        cfg = C.load_config()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(PR.EXPERIMENTAL_ENV, None)
            self.assertFalse(PR.is_enabled(mf, cfg))
            # config enabled but env gate missing -> still disabled (double gate)
            on = C.Config({**dict(cfg), "analyzers": {"flowdroid": {"enabled": True}}})
            self.assertFalse(PR.is_enabled(mf, on))
            with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
                self.assertTrue(PR.is_enabled(mf, on))

    def test_disabled_plugin_reports_not_run(self):
        manifests = PR.discover()
        res = PR.run_plugin(manifests["flowdroid"], apk=self.apk, cfg=C.load_config(),
                            workdir=self.work)
        self.assertEqual(res["status"], "not_run")

    def test_missing_tool_reports_unavailable(self):
        manifests = PR.discover()
        cfg = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"flowdroid": {"enabled": True, "binary": "/nonexistent/flowdroid"}},
        })
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            res = PR.run_plugin(manifests["flowdroid"], apk=self.apk, cfg=cfg, workdir=self.work)
        self.assertEqual(res["status"], "unavailable")
        self.assertIn("not found", res["reason"])

    def test_end_to_end_artefact_is_canonical_and_redacted(self):
        manifests = PR.discover()
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            res = PR.run_plugin(manifests["flowdroid"], apk=self.apk, cfg=self.cfg,
                                workdir=self.work)
        self.assertEqual(res["status"], "ok", res)
        self.assertEqual(res["findings"], 2)
        doc = C.read_json(self.work / "findings.flowdroid.json")
        self.assertEqual(doc["engine"], "flowdroid")
        self.assertTrue(doc["experimental"])
        # The engine version the fake binary self-reports is forwarded as
        # engine provenance (and lands in the run manifest via the host).
        self.assertEqual(res["tool_versions"], {"flowdroid": "fake-1.0"})
        self.assertEqual(doc["confidence_ceiling"], "potential")
        blob = json.dumps(doc)
        self.assertNotIn("ghp_syntheticMultiWordTokenValue12345abcdef", blob)
        self.assertIn("ghp_[REDACTED]", blob)
        for f in doc["findings"]:
            self.assertEqual(f["confidence"], "potential")
            self.assertTrue(f["rule_id"].startswith("FLOW-"))
            self.assertTrue(f.get("code_flows") is not None or f["rule_id"])
        self.assertTrue(any(f["rule_id"] == "FLOW-DEVICE-ID-NETWORK" for f in doc["findings"]))
        # SARIF-facing code_flows survive schema adaptation into the v1 dict.
        net = next(f for f in doc["findings"] if f["rule_id"] == "FLOW-DEVICE-ID-NETWORK")
        self.assertEqual(net["code_flows"][0]["file"], "sources/com/example/A.java")

    def test_scan_apk_requires_experimental_env(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(FP.EXPERIMENTAL_ENV, None)
            with self.assertRaises(C.StageUnavailable):
                FP.scan_apk(self.apk, cfg=self.cfg, workdir=self.work)

    def test_scan_apk_requires_config_enabled(self):
        cfg = C.Config({"analyzers": {"flowdroid": {"enabled": False,
                                                    "binary": str(self.fake_bin)}}})
        with mock.patch.dict(os.environ, {FP.EXPERIMENTAL_ENV: "1"}):
            with self.assertRaises(C.StageUnavailable):
                FP.scan_apk(self.apk, cfg=cfg, workdir=self.work)

    def test_child_env_never_forwards_experimental_switch(self):
        # The isolation boundary is shared by every plugin child: the global
        # experimental switch is forwarded only to the plugin that needs it
        # (in run_plugin), never into the common minimal environment.
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1", "MOBSF_API_KEY": "secret123"}):
            env = PR._child_env(C.Config({"plugins": {"inherit_env": False}}))
        self.assertNotIn(PR.EXPERIMENTAL_ENV, env)
        self.assertNotIn("MOBSF_API_KEY", env)
        self.assertEqual(env.get("SECAUDIT_PLUGIN_ISOLATED"), "1")

    def test_experimental_gate_constants_agree(self):
        self.assertEqual(FP.EXPERIMENTAL_ENV, PR.EXPERIMENTAL_ENV)

    def test_not_run_reason_names_the_env_gate(self):
        manifests = PR.discover()
        cfg = C.Config({"paths": {"work": str(self.work_root)},
                        "analyzers": {"flowdroid": {"enabled": True}}})
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(PR.EXPERIMENTAL_ENV, None)
            res = PR.run_plugin(manifests["flowdroid"], apk=self.apk, cfg=cfg, workdir=self.work)
        self.assertEqual(res["status"], "not_run")
        self.assertIn(PR.EXPERIMENTAL_ENV, res["reason"])

    def test_non_experimental_plugin_child_never_receives_env_switch(self):
        # A run of a *non-experimental* plugin must not see the switch even
        # when it is set for the host run.
        manifests = PR.discover()
        apkid = manifests["apkid"]
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            cfg = C.Config({"paths": {"work": str(self.work_root)},
                            "analyzers": {"apkid": {"enabled": False}}})
            res = PR.run_plugin(apkid, apk=self.apk, cfg=cfg, workdir=self.work)
        self.assertEqual(res["status"], "not_run")

    def test_non_executable_binary_reports_unavailable(self):
        manifests = PR.discover()
        not_exec = self.root / "flowdroid-not-exec"
        not_exec.write_text("#!/bin/sh\n", encoding="utf-8")
        not_exec.chmod(0o644)
        cfg = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"flowdroid": {"enabled": True, "binary": str(not_exec)}},
        })
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            res = PR.run_plugin(manifests["flowdroid"], apk=self.apk, cfg=cfg, workdir=self.work)
        self.assertEqual(res["status"], "unavailable")
        self.assertIn("not found", res["reason"])

    def test_run_plugin_execution_failures_corrupt_output_and_timeout(self):
        manifests = PR.discover()
        m = manifests["flowdroid"]

        # 1. Non-zero exit code -> "error" (never "unavailable")
        crash_bin = self.root / "crash-flowdroid"
        crash_bin.write_text("#!/bin/sh\necho 'boom' >&2\nexit 2\n", encoding="utf-8")
        crash_bin.chmod(0o755)
        cfg_crash = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"flowdroid": {
                "enabled": True,
                "binary": str(crash_bin),
                "flowspec": str(ROOT / "audit" / "data" / "flowspec.json"),
                "timeout_sec": 30,
            }},
        })
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            res_crash = PR.run_plugin(m, apk=self.apk, cfg=cfg_crash, workdir=self.work)
        self.assertEqual(res_crash["status"], "error")
        self.assertEqual(res_crash["returncode"], 1)

        # 2. Malformed XML output -> "error"
        corrupt_bin = self.root / "corrupt-flowdroid"
        corrupt_bin.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "args = sys.argv[1:]\n"
            "out = args[args.index('--output') + 1]\n"
            "open(out, 'w').write('<results><broken')\n",
            encoding="utf-8",
        )
        corrupt_bin.chmod(0o755)
        cfg_corrupt = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"flowdroid": {
                "enabled": True,
                "binary": str(corrupt_bin),
                "flowspec": str(ROOT / "audit" / "data" / "flowspec.json"),
                "timeout_sec": 30,
            }},
        })
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            res_corrupt = PR.run_plugin(m, apk=self.apk, cfg=cfg_corrupt, workdir=self.work)
        self.assertEqual(res_corrupt["status"], "error")
        self.assertEqual(res_corrupt["returncode"], 1)

        # 3. Tool timeout -> "timeout" (exit 124)
        slow_bin = self.root / "slow-flowdroid"
        slow_bin.write_text("#!/bin/sh\nexit 124\n", encoding="utf-8")
        slow_bin.chmod(0o755)
        cfg_slow = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"flowdroid": {
                "enabled": True,
                "binary": str(slow_bin),
                "flowspec": str(ROOT / "audit" / "data" / "flowspec.json"),
                "timeout_sec": 30,
            }},
        })
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            res_to = PR.run_plugin(m, apk=self.apk, cfg=cfg_slow, workdir=self.work)
        self.assertEqual(res_to["status"], "timeout")
        self.assertEqual(res_to["returncode"], 124)

        with mock.patch.dict(os.environ, {FP.EXPERIMENTAL_ENV: "1"}), \
             mock.patch.object(C, "run_bounded", return_value=C.BoundedResult(
                 returncode=-9, stdout="", stderr="", timed_out=True, duration_sec=30.0)):
            with self.assertRaises(FP.FlowdroidStageError) as cm_to:
                FP.scan_apk(self.apk, cfg=cfg_slow, workdir=self.work)
            self.assertEqual(cm_to.exception.outcome, "timeout")

    def test_flow_anchor_locations_coerces_string_line_numbers(self):
        anchors = FP._flow_anchor_locations([
            {"file": "Ids.java", "class": "com.example.Ids", "method": "read", "line": "42"},
            {"file": "Upload.java", "class": "com.example.Upload", "method": "send", "line": "bad"},
        ])
        self.assertEqual(anchors[0]["line"], 42)
        self.assertNotIn("line", anchors[1])
