"""Tests for extended Frida runtime hooks and APKiD subprocess triage integration."""
from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "audit"))

from lib import apkid as APKID  # noqa: E402
from lib import clean as CL  # noqa: E402
from lib import common as C  # noqa: E402
from lib import coverage_engine as CE  # noqa: E402
from lib import dynamic as D  # noqa: E402
from lib import masvs_taxonomy as MT  # noqa: E402
from lib import report as R  # noqa: E402
from lib import rules_code as RC  # noqa: E402
from lib import schema as SC  # noqa: E402


NEW_HOOK_FILES = (
    "12_sqlite.js",
    "13_provider_file.js",
    "14_ui_capture.js",
    "15_native_load.js",
    "16_analytics.js",
)

NEW_DYN_RULES = (
    "DYN-STORE-READBACK",
    "DYN-STORE-SQLI",
    "DYN-IPC-PROVIDER-WRITE",
    "DYN-STORE-FILE-MODE",
    "DYN-PLAT-NOTIFICATION",
    "DYN-PRIV-CLIPBOARD-WRITE",
    "DYN-PLAT-SCREEN-CAPTURE",
    "DYN-NATIVE-LOAD",
    "DYN-PRIV-ANALYTICS",
)


class TestExtendedFridaHooks(unittest.TestCase):
    """Contract and simulated JS runtime behaviour for hooks 12 through 16."""

    def test_new_hooks_registered_and_valid_syntax(self):
        cfg = C.load_config()
        hooks_cfg = cfg.get("frida.hooks", [])
        for fname in NEW_HOOK_FILES:
            stem = fname[:-3]
            path = ROOT / "audit" / "frida" / fname
            self.assertTrue(path.is_file(), f"missing Frida hook {fname}")
            src = path.read_text(encoding="utf-8")
            self.assertIn("__register(", src, fname)
            self.assertIn("__install(", src, fname)
            self.assertIn("__send(", src, fname)
            self.assertNotIn("= Java.use(", src, fname)
            self.assertIn(stem, hooks_cfg, stem)
            self.assertIn(stem, C.DEFAULT_FRIDA_HOOKS, stem)
            self.assertIn(stem, D.DEFAULT_HOOKS, stem)

            node = shutil.which("node")
            if node:
                proc = subprocess.run([node, "--check", str(path)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, f"node --check failed for {fname}: {proc.stderr}")

        bundle, loaded = D.load_scripts(hooks_cfg, opts={"spoof": True})
        for stem in [f[:-3] for f in NEW_HOOK_FILES]:
            self.assertIn(stem, loaded)
        for marker in ("sqlite_query", "provider_write", "clipboard_write", "native_library_load", "sdk_detected"):
            self.assertIn(marker, bundle)
        self.assertLess(bundle.index("globalThis.__SEC"), bundle.index("__boot();"))

    @unittest.skipUnless(shutil.which("node"), "node runtime required for JS harness verification")
    def test_new_hooks_execute_and_preserve_secrets_in_node(self):
        node = shutil.which("node")
        assert node is not None
        harness = r"""
const fs = require('fs');
const path = require('path');

const emitted = [];
global.send = (msg) => emitted.push(msg);

function makeOverload(fn) {
  return {
    overloads: [{
      implementation: null,
      apply(self, args) { return fn.apply(self, args); }
    }]
  };
}

const mockCursor = { getCount() { return 2; }, getString() { throw new Error('secret getter must never run'); } };
const mockCv = {
  keySet() { return { toArray() { return ['username', 'password_hash']; } }; },
  get() { throw new Error('ContentValues.get must never run'); },
};
const mockClip = {
  getItemCount() { return 1; },
  getDescription() {
    return {
      getLabel() { return { toString() { return 'api_token_copy'; } }; },
      getExtras() { return { getBoolean() { return false; } }; },
    };
  },
  getItemAt() { throw new Error('Clipboard text getter must never run'); },
};
const mockNotif = {
  visibility: { value: 1 },
  flags: 16,
  extras: {
    keySet() { return { toArray() { return ['android.title', 'auth_token']; } }; },
    get() { throw new Error('Notification extras value must never run'); },
  },
};

const classRegistry = {
  'android.database.sqlite.SQLiteDatabase': {
    query: makeOverload(() => mockCursor),
    queryWithFactory: makeOverload(() => mockCursor),
    rawQuery: makeOverload(() => mockCursor),
    rawQueryWithFactory: makeOverload(() => mockCursor),
    execSQL: makeOverload(() => undefined),
  },
  'android.content.ContentResolver': {
    insert: makeOverload(() => 'content://com.example.app/items/1'),
    update: makeOverload(() => 1),
    delete: makeOverload(() => 1),
    bulkInsert: makeOverload(() => 1),
    openOutputStream: makeOverload(() => ({})),
    openFileDescriptor: makeOverload(() => ({})),
  },
  'android.content.ContextWrapper': {
    openFileOutput: makeOverload(() => ({})),
  },
  'android.app.NotificationManager': {
    notify: makeOverload(() => undefined),
  },
  'android.content.ClipboardManager': {
    setPrimaryClip: makeOverload(() => undefined),
  },
  'android.view.Window': {
    setFlags: makeOverload(() => undefined),
    addFlags: makeOverload(() => undefined),
  },
  'android.media.projection.MediaProjectionManager': {
    createScreenCaptureIntent: makeOverload(() => ({})),
    getMediaProjection: makeOverload(() => ({})),
  },
  'java.lang.System': {
    loadLibrary: makeOverload(() => undefined),
    load: makeOverload(() => undefined),
  },
  'java.lang.Runtime': {
    loadLibrary: makeOverload(() => undefined),
    loadLibrary0: makeOverload(() => undefined),
    load: makeOverload(() => undefined),
    load0: makeOverload(() => undefined),
  },
  'com.google.firebase.analytics.FirebaseAnalytics': {
    getInstance: makeOverload(() => ({})),
    logEvent: makeOverload(() => undefined),
  },
  // Simulated retry/unavailable required class
};

global.setTimeout = (fn) => fn();
global.Java = {
  available: true,
  perform(fn) { fn(); },
  use(name) {
    if (!Object.prototype.hasOwnProperty.call(classRegistry, name)) {
      throw new Error('ClassNotFound: ' + name);
    }
    return classRegistry[name];
  },
};
globalThis.__SEC = {};

const fridaDir = process.argv[2];
const files = ['_util.js', '12_sqlite.js', '13_provider_file.js', '14_ui_capture.js', '15_native_load.js', '16_analytics.js'];
for (const f of files) {
  eval(fs.readFileSync(path.join(fridaDir, f), 'utf8'));
}
// Also register one unavailable required probe to confirm retry reporting works
__register(() => { __install('com.missing.RequiredClass', 2, () => {}); });
__boot();

function invoke(clsName, method, ...args) {
  const cls = classRegistry[clsName];
  return cls[method].overloads[0].implementation.apply({}, args);
}

invoke('android.database.sqlite.SQLiteDatabase', 'rawQuery',
  "SELECT * FROM accounts WHERE secret = 'super-secret-value-9999'", null);
invoke('android.database.sqlite.SQLiteDatabase', 'rawQuery',
  'SELECT * FROM config WHERE enabled = 1', null);
invoke('android.database.sqlite.SQLiteDatabase', 'rawQuery',
  'SELECT * FROM items WHERE id = ?', ['42']);
invoke('android.content.ContentResolver', 'insert',
  { toString() { return 'content://com.example.app/secrets?token=ghp_SecretTokenValueForClipboard'; } },
  mockCv);
invoke('android.content.ContextWrapper', 'openFileOutput', 'session_prefs.dat', 1);
invoke('android.app.NotificationManager', 'notify', 7, mockNotif);
invoke('android.content.ClipboardManager', 'setPrimaryClip', mockClip);
invoke('android.view.Window', 'setFlags', 0x2000, 0x2000);
invoke('android.media.projection.MediaProjectionManager', 'createScreenCaptureIntent');
invoke('java.lang.System', 'load', '/data/local/tmp/libpatch.so');
invoke('java.lang.System', 'load', '/data/user/0/com.example/files/libplugin.so');
invoke('java.lang.System', 'load', '/data/app/~~hash==/com.example/lib/arm64/libreadonly.so');
invoke('java.lang.System', 'loadLibrary', 'native-crypto');
invoke('com.google.firebase.analytics.FirebaseAnalytics', 'logEvent', 'login', {});

process.stdout.write(JSON.stringify(emitted));
"""
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
            tf.write(harness)
            script_path = Path(tf.name)
        try:
            proc = subprocess.run(
                [node, str(script_path), str(ROOT / "audit" / "frida")],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            events = json.loads(proc.stdout)
        finally:
            script_path.unlink(missing_ok=True)

        serialized = json.dumps(events)
        self.assertNotIn("super-secret-value-9999", serialized)
        self.assertNotIn("ghp_SecretTokenValueForClipboard", serialized)

        hooks_seen = {e["hook"] for e in events}
        for ch in ("sqlite", "provider_file", "ui_capture", "native_load", "analytics", "_util"):
            self.assertIn(ch, hooks_seen, ch)

        unavail = [e["data"]["cls"] for e in events if e["hook"] == "_util" and e["data"].get("event") == "hook_unavailable"]
        self.assertIn("com.missing.RequiredClass", unavail)
        # Optional probes (Room, DisplayManager, absent analytics SDKs) must not spam hook_unavailable
        self.assertNotIn("androidx.room.RoomDatabase", unavail)
        self.assertNotIn("com.appsflyer.AppsFlyerLib", unavail)

        sqlite_events = [e["data"] for e in events if e["hook"] == "sqlite"]
        self.assertEqual(sum(1 for d in sqlite_events if d.get("inline_literal")), 1)
        load_events = [e["data"] for e in events if e["hook"] == "native_load" and e["data"].get("op") == "load"]
        self.assertTrue(any(d.get("lib_path") == "/data/user/0/com.example/files/libplugin.so" and d.get("writable_path") is True for d in load_events))
        self.assertTrue(any(d.get("lib_path", "").startswith("/data/app/") and d.get("writable_path") is False for d in load_events))

        # Feed events directly through _collect_keys to verify end-to-end event -> finding mapping
        res = D._collect_keys(events)
        rids = {f["rule_id"] for f in res["findings"]}
        for expected_rid in NEW_DYN_RULES:
            self.assertIn(expected_rid, rids, f"missing dynamic rule {expected_rid}")


class TestExtendedDynamicCollection(unittest.TestCase):
    """Positive/negative mapping, metadata backfill, observations, and redaction for new DYN-* rules."""

    def test_positive_and_negative_rule_classifications(self):
        events = [
            # SQLite: inline rawQuery -> DYN-STORE-SQLI (high), parameterized -> DYN-STORE-READBACK (info)
            {"hook": "sqlite", "data": {
                "event": "sqlite_query", "cls": "android.database.sqlite.SQLiteDatabase",
                "method": "rawQuery", "op": "rawQuery", "sql_op": "SELECT",
                "table": "users", "has_raw_sql": True, "args_count": 0,
                "inline_literal": True, "sensitive_hint": True,
            }},
            {"hook": "sqlite", "data": {
                "event": "room_query", "cls": "androidx.room.RoomDatabase",
                "method": "query", "op": "query", "sql_op": "SELECT",
                "table": "catalog", "has_raw_sql": False, "args_count": 1,
                "inline_literal": False, "sensitive_hint": False, "row_count": 4,
            }},
            # ContentResolver write + openFileOutput
            {"hook": "provider_file", "data": {
                "event": "provider_write", "cls": "android.content.ContentResolver",
                "method": "insert", "uri": "content://com.example/creds", "scheme": "content",
                "key_count": 2, "sensitive_keys": True,
            }},
            {"hook": "provider_file", "data": {
                "event": "open_file_output", "cls": "android.content.ContextWrapper",
                "method": "openFileOutput", "name": "world.dat", "mode": 1,
                "world_readable": True, "world_writable": False, "sensitive_hint": False,
            }},
            # Negative: private non-sensitive openFileOutput emits no finding
            {"hook": "provider_file", "data": {
                "event": "open_file_output", "cls": "android.content.ContextWrapper",
                "method": "openFileOutput", "name": "cache.dat", "mode": 0,
                "world_readable": False, "world_writable": False, "sensitive_hint": False,
            }},
            # UI capture: public sensitive notification vs normal notification; clipboard write without EXTRA_IS_SENSITIVE; MediaProjection
            {"hook": "ui_capture", "data": {
                "event": "notification_post", "cls": "android.app.NotificationManager",
                "method": "notify", "id": 1, "visibility": 1, "flags": 0, "sensitive_hint": True,
            }},
            {"hook": "ui_capture", "data": {
                "event": "clipboard_write", "cls": "android.content.ClipboardManager",
                "method": "setPrimaryClip", "items": 1, "label_len": 12,
                "sensitive": True, "is_sensitive_flag": False,
            }},
            {"hook": "ui_capture", "data": {
                "event": "screen_capture_api", "cls": "android.media.projection.MediaProjectionManager",
                "method": "createScreenCaptureIntent",
            }},
            # Native load: writable path (high) vs loadLibrary (info)
            {"hook": "native_load", "data": {
                "event": "native_library_load", "cls": "java.lang.System",
                "method": "load", "op": "load", "writable_path": True,
                "lib_path": "/data/local/tmp/libhook.so",
            }},
            {"hook": "native_load", "data": {
                "event": "native_library_load", "cls": "java.lang.System",
                "method": "loadLibrary", "op": "loadLibrary", "writable_path": False,
                "lib_name": "app-core",
            }},
            # Analytics SDK
            {"hook": "analytics", "data": {
                "event": "sdk_detected", "sdk": "Adjust",
                "cls": "com.adjust.sdk.Adjust", "method": "Adjust.onCreate",
            }},
        ]

        res = D._collect_keys(events)
        by_rule_method = {(f["rule_id"], f.get("method")): f for f in res["findings"]}

        self.assertEqual(by_rule_method[("DYN-STORE-SQLI", "rawQuery")]["severity"], "high")
        self.assertEqual(by_rule_method[("DYN-STORE-READBACK", "query")]["severity"], "info")
        self.assertEqual(by_rule_method[("DYN-IPC-PROVIDER-WRITE", "insert")]["severity"], "medium")
        self.assertEqual(by_rule_method[("DYN-STORE-FILE-MODE", "openFileOutput")]["severity"], "high")
        self.assertEqual(by_rule_method[("DYN-STORE-FILE-MODE", "openFileOutput")]["occurrences"], 1)
        self.assertEqual(by_rule_method[("DYN-PLAT-NOTIFICATION", "notify")]["severity"], "medium")
        self.assertEqual(by_rule_method[("DYN-PRIV-CLIPBOARD-WRITE", "setPrimaryClip")]["severity"], "medium")
        self.assertEqual(by_rule_method[("DYN-PLAT-SCREEN-CAPTURE", "createScreenCaptureIntent")]["severity"], "medium")
        self.assertEqual(by_rule_method[("DYN-NATIVE-LOAD", "load")]["severity"], "high")
        self.assertEqual(by_rule_method[("DYN-NATIVE-LOAD", "loadLibrary")]["severity"], "info")
        self.assertEqual(by_rule_method[("DYN-PRIV-ANALYTICS", "Adjust.onCreate")]["severity"], "info")

        obs = D.collect_observations(events)
        obs_rules = {(o["rule_id"], o["observation"]) for o in obs}
        self.assertIn(("STORE-SQLI", "corroborated"), obs_rules)
        self.assertIn(("STORE-MODE", "corroborated"), obs_rules)
        self.assertIn(("IPC-CLIPBOARD-LEAK", "corroborated"), obs_rules)
        self.assertIn(("PLAT-NOTIFICATION-VISIBILITY", "corroborated"), obs_rules)

    def test_persist_redacts_secrets_and_backfills_rule_meta(self):
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "dynamic"
            out_dir.mkdir(parents=True)
            events = [
                {"hook": "provider_file", "data": {
                    "event": "provider_write", "cls": "android.content.ContentResolver",
                    "method": "insert", "uri": "content://com.example/AKIAIOSFODNN7EXAMPLE",
                    "scheme": "content", "key_count": 1, "sensitive_keys": True,
                }},
                {"hook": "native_load", "data": {
                    "event": "native_library_load", "cls": "java.lang.System",
                    "method": "load", "op": "load", "writable_path": True,
                    "lib_path": "/data/local/tmp/ghp_abcdefghijklmnopqrstuvwxyz0123456789",
                }},
            ]
            summary = D._persist(out_dir, events)
            persisted_text = (out_dir / "findings.json").read_text(encoding="utf-8")
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", persisted_text)
            self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz0123456789", persisted_text)
            self.assertIn("[REDACTED]", persisted_text)
            self.assertEqual(len(summary["findings"]), 2)
            for item in summary["findings"]:
                backfilled = R._backfill_metadata(dict(item))
                self.assertTrue(backfilled.get("remediation"), item["rule_id"])
                self.assertTrue(backfilled.get("verify"), item["rule_id"])


class TestApkidPluginAndTriage(unittest.TestCase):
    """Subprocess-only APKiD plugin contract, license hygiene, triage rules, and report integration."""

    def test_plugin_manifest_and_no_gpl_import(self):
        manifest_path = ROOT / "audit" / "plugins" / "apkid" / "plugin.json"
        self.assertTrue(manifest_path.is_file())
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "apkid")
        self.assertIn("GPL-3.0", manifest["license"])
        self.assertTrue(manifest["offline"])
        self.assertEqual(manifest["network"], "denied")
        self.assertEqual(manifest["config_key"], "analyzers.apkid.enabled")
        self.assertEqual(manifest["artefact"], "findings.apkid.json")

        for py_path in (
            ROOT / "audit" / "lib" / "apkid.py",
            ROOT / "audit" / "plugins" / "apkid" / "runner.py",
        ):
            tree = ast.parse(py_path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn("apkid", alias.name.lower(), str(py_path))
                elif isinstance(node, ast.ImportFrom):
                    mod = (node.module or "").lower()
                    self.assertNotEqual(mod, "apkid", str(py_path))
                    self.assertFalse(mod.startswith("apkid."), str(py_path))

    def test_config_disabled_skips_subprocess(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk = p / "sample.apk"
            apk.write_bytes(b"PK\x03\x04")
            wd = p / "work" / "sample"
            cfg = {"analyzers": {"apkid": {"enabled": False}}}
            with mock.patch.object(C, "run") as mock_run:
                res = APKID.scan_apk(apk, cfg=cfg, workdir=wd)
            mock_run.assert_not_called()
            self.assertEqual(res["status"], "not_run")
            manifest = C.load_run_manifest(wd)
            self.assertEqual(manifest["apkid"]["status"], "not_run")

    def test_missing_binary_and_error_states_degrade_gracefully(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk = p / "sample.apk"
            apk.write_bytes(b"PK\x03\x04")
            wd = p / "work" / "sample"

            with mock.patch.object(APKID, "apkid_bin", return_value=None):
                with self.assertRaises(C.StageUnavailable):
                    APKID.scan_apk(apk, workdir=wd)
            self.assertEqual(C.load_run_manifest(wd)["apkid"]["status"], "unavailable")

            # Real C.run() behavior catches TimeoutExpired and returns returncode=124.
            rc124 = subprocess.CompletedProcess(args=["apkid"], returncode=124, stdout="", stderr="timeout after 5s")
            with mock.patch.object(APKID, "apkid_bin", return_value="/usr/bin/apkid"), \
                 mock.patch.object(C, "run", return_value=rc124):
                with self.assertRaises(C.StageUnavailable):
                    APKID.scan_apk(apk, cfg={"analyzers": {"apkid": {"enabled": True, "timeout_sec": 5}}}, workdir=wd)
            self.assertEqual(C.load_run_manifest(wd)["apkid"]["status"], "timeout")

            # Direct TimeoutExpired mock and malformed/boolean timeout_sec values degrade cleanly.
            with mock.patch.object(APKID, "apkid_bin", return_value="/usr/bin/apkid"), \
                 mock.patch.object(C, "run", side_effect=subprocess.TimeoutExpired(cmd="apkid", timeout=60)) as mrun:
                with self.assertRaises(C.StageUnavailable):
                    APKID.scan_apk(apk, cfg={"analyzers": {"apkid": {"enabled": True, "timeout_sec": "invalid"}}}, workdir=wd)
            self.assertEqual(mrun.call_args.kwargs["timeout"], 60)
            self.assertEqual(C.load_run_manifest(wd)["apkid"]["status"], "timeout")

            with mock.patch.object(APKID, "apkid_bin", return_value="/usr/bin/apkid"), \
                 mock.patch.object(C, "run", return_value=rc124) as mrun_bool:
                with self.assertRaises(C.StageUnavailable):
                    APKID.scan_apk(apk, cfg={"analyzers": {"apkid": {"enabled": True, "timeout_sec": True}}}, workdir=wd)
            self.assertEqual(mrun_bool.call_args.kwargs["timeout"], 60)

            # Leading-dash APK filename must resolve to an absolute path rather than CLI option.
            dash_apk = p / "-weird.apk"
            dash_apk.write_bytes(b"PK\x03\x04")
            ok_empty = subprocess.CompletedProcess(args=["apkid"], returncode=0, stdout='{"files":[]}', stderr="")
            prev_cwd = os.getcwd()
            try:
                os.chdir(p)
                with mock.patch.object(APKID, "apkid_bin", return_value="/usr/bin/apkid"), \
                     mock.patch.object(C, "run", return_value=ok_empty) as mrun_dash:
                    APKID.scan_apk(Path("-weird.apk"), workdir=wd)
            finally:
                os.chdir(prev_cwd)
            self.assertEqual(mrun_dash.call_args[0][0], ["/usr/bin/apkid", "-j", str(dash_apk.resolve())])

            bad_res = subprocess.CompletedProcess(args=["apkid"], returncode=0, stdout="{not-json", stderr="")
            with mock.patch.object(APKID, "apkid_bin", return_value="/usr/bin/apkid"), \
                 mock.patch.object(C, "run", return_value=bad_res):
                with self.assertRaises(C.StageUnavailable):
                    APKID.scan_apk(apk, workdir=wd)
            self.assertEqual(C.load_run_manifest(wd)["apkid"]["status"], "error")

    def test_positive_and_negative_apkid_scan_and_redaction(self):
        positive_json = json.dumps({
            "apkid_version": "2.1.5",
            "files": [
                {
                    "filename": "/tmp/sample.apk!classes.dex",
                    "matches": {
                        "packer": ["Bangcle", "leak AKIAIOSFODNN7EXAMPLE"],
                        "obfuscator": ["DexGuard"],
                        "anti_debug": ["Debug.isDebuggerConnected() check"],
                        "tracker": ["AppsFlyer"],
                        "compiler": ["r8"],
                    },
                },
                {
                    "filename": "classes2.dex",
                    "matches": {
                        "packer": ["Bangcle"],
                        "compiler": ["r8"],
                    },
                },
            ],
        })
        negative_json = json.dumps({
            "apkid_version": "2.1.5",
            "files": [
                {"filename": "classes.dex", "matches": {"compiler": ["d8"]}},
            ],
        })

        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            apk = p / "target.apk"
            apk.write_bytes(b"PK\x03\x04")
            wd_pos = p / "work" / "pos"
            wd_neg = p / "work" / "neg"

            ok_pos = subprocess.CompletedProcess(args=["apkid"], returncode=0, stdout=positive_json, stderr="")
            with mock.patch.object(APKID, "apkid_bin", return_value="/usr/bin/apkid"), \
                 mock.patch.object(C, "run", return_value=ok_pos) as mrun:
                res = APKID.scan_apk(apk, workdir=wd_pos)

            self.assertEqual(mrun.call_args[0][0], ["/usr/bin/apkid", "-j", str(apk)])
            self.assertEqual(res["compilers"], ["r8"])
            self.assertIn("GPL-3.0", res["license_note"])

            rids = {f["rule_id"] for f in res["findings"]}
            self.assertEqual(
                rids,
                {"PACKER-PROTECTED", "PACKER-OBFUSCATOR", "PACKER-ANTI-ANALYSIS", "TRACKER-SDK"},
            )
            persisted = (wd_pos / "findings.apkid.json").read_text(encoding="utf-8")
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", persisted)
            self.assertIn("[REDACTED]", persisted)
            bangcle = next(f for f in res["findings"] if f["rule_id"] == "PACKER-PROTECTED" and "Bangcle" in f["snippet"])
            self.assertEqual(bangcle["severity"], "medium")
            self.assertEqual(bangcle["confidence"], "confirmed")
            self.assertEqual(bangcle["masvs"], "MASVS-RESILIENCE-3")

            ok_neg = subprocess.CompletedProcess(args=["apkid"], returncode=0, stdout=negative_json, stderr="")
            with mock.patch.object(APKID, "apkid_bin", return_value="/usr/bin/apkid"), \
                 mock.patch.object(C, "run", return_value=ok_neg):
                neg_res = APKID.scan_apk(apk, workdir=wd_neg)
            self.assertEqual(neg_res["findings"], [])
            self.assertEqual(neg_res["counts"], {})
            self.assertEqual(C.load_run_manifest(wd_neg)["apkid"]["status"], "ok")

    def test_report_loads_apkid_plugin_findings_and_clean_preserves(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            work = p / "work"
            reports = p / "reports"
            wd = work / "com.example.apkid"
            wd.mkdir(parents=True)
            reports.mkdir()
            apk = p / "app.apk"
            apk.write_bytes(b"PK\x03\x04")
            (wd / "apk.path").write_text(str(apk), encoding="utf-8")
            C.write_json(wd / "inventory.json", {"package": "com.example.apkid", "version_name": "1.0", "sha256": "abc"})
            C.write_json(wd / "static.json", {"package": "com.example.apkid", "findings": []})
            (wd / "apktool").mkdir()
            (wd / "apktool" / "temp.txt").write_text("scratch", encoding="utf-8")

            apkid_stdout = json.dumps({
                "apkid_version": "2.1.5",
                "files": [{"filename": "classes.dex", "matches": {"packer": ["SecNeo"], "tracker": ["Mixpanel"]}}],
            })
            ok = subprocess.CompletedProcess(args=["apkid"], returncode=0, stdout=apkid_stdout, stderr="")
            with mock.patch.object(APKID, "apkid_bin", return_value="/usr/bin/apkid"), \
                 mock.patch.object(C, "run", return_value=ok):
                APKID.scan_apk(apk, workdir=wd)

            CL.clean_dir(wd)
            self.assertTrue((wd / "findings.apkid.json").is_file())
            self.assertFalse((wd / "apktool").exists())

            with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work), "SECAUDIT_REPORTS_DIR": str(reports)}):
                cfg = C.load_config()
                cfg["paths"] = {"apks": str(p), "work": str(work), "reports": str(reports)}
                loaded = R.load_findings("com.example.apkid", cfg=cfg)
                res = R.render_app(apk, cfg=cfg)

            rids = {f["rule_id"] for f in loaded}
            self.assertEqual(rids, {"PACKER-PROTECTED", "TRACKER-SDK"})
            cov = CE.evaluate_coverage(wd, loaded, package="com.example.apkid")
            rules_by_id = cov["controls"]
            res3 = next(c for c in rules_by_id if c["id"] == "MASVS-RESILIENCE-3")
            self.assertEqual(res3["findings"], 1)
            report_text = res.path.read_text(encoding="utf-8")
            self.assertIn("PACKER-PROTECTED", report_text)
            self.assertIn("GPL-3.0-or-later / Commercial dual-license", report_text)

    def test_all_new_rules_have_metadata_and_taxonomy(self):
        tax = MT.rule_taxonomy()
        expected = set(NEW_DYN_RULES) | {r["id"] for r in APKID.APKID_RULES}
        for rid in sorted(expected):
            self.assertIn(rid, RC.RULE_META, f"missing RULE_META for {rid}")
            self.assertTrue(RC.RULE_META[rid].get("remediation"), rid)
            self.assertTrue(RC.RULE_META[rid].get("verify"), rid)
            self.assertIn(rid, tax, f"missing taxonomy entry for {rid}")
            self.assertTrue(MT.is_valid_masvs(tax[rid]["masvs"]), rid)


@unittest.skipUnless(shutil.which("node"), "node runtime required for JS harness verification")
class TestFridaHookContractsAndRuntime(unittest.TestCase):
    """Node-harness and classifier verification for Frida hook runtime behavior."""

    def _run_node(self, script: str) -> list[dict] | dict:
        node = shutil.which("node")
        assert node is not None
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
            tf.write(script)
            script_path = Path(tf.name)
        try:
            proc = subprocess.run(
                [node, str(script_path), str(ROOT / "audit" / "frida")],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return json.loads(proc.stdout)
        finally:
            script_path.unlink(missing_ok=True)

    def test_runtime_exec_array_and_envp_overloads(self):
        harness = r"""
const fs = require('fs');
const path = require('path');

const emitted = [];
global.send = (msg) => emitted.push(msg);

function makeExecMethod(overloadsMap) {
  return {
    overload(...sig) {
      const key = sig.join(',');
      if (!overloadsMap[key]) throw new Error('Missing overload: ' + key);
      return overloadsMap[key];
    }
  };
}

function makeOverloadEntry(fn) {
  return {
    implementation: null,
    apply(self, args) { return fn.apply(self, args); }
  };
}

const execOverloads = {
  'java.lang.String': makeOverloadEntry((cmd) => {
    return execOverloads['java.lang.String,[Ljava.lang.String;,java.io.File'].implementation.call({}, cmd, null, null);
  }),
  'java.lang.String,[Ljava.lang.String;': makeOverloadEntry(() => ({})),
  'java.lang.String,[Ljava.lang.String;,java.io.File': makeOverloadEntry((cmd, envp, dir) => {
    return execOverloads['[Ljava.lang.String;,[Ljava.lang.String;,java.io.File'].implementation.call({}, [cmd], envp, dir);
  }),
  '[Ljava.lang.String;': makeOverloadEntry(() => ({})),
  '[Ljava.lang.String;,[Ljava.lang.String;': makeOverloadEntry(() => ({})),
  '[Ljava.lang.String;,[Ljava.lang.String;,java.io.File': makeOverloadEntry(() => ({})),
};

const classRegistry = {
  'java.lang.Thread': {
    currentThread: () => ({ getId: () => 11, getStackTrace: () => [] })
  },
  'java.lang.ProcessBuilder': {
    start: { implementation: null }
  },
  'java.lang.Runtime': {
    exec: makeExecMethod(execOverloads)
  }
};

global.setTimeout = (fn) => fn();
global.Java = {
  available: true,
  perform(fn) { fn(); },
  use(name) {
    if (!Object.prototype.hasOwnProperty.call(classRegistry, name)) {
      throw new Error('ClassNotFound: ' + name);
    }
    return classRegistry[name];
  }
};
globalThis.__SEC = {};

const fridaDir = process.argv[2];
eval(fs.readFileSync(path.join(fridaDir, '_util.js'), 'utf8'));
eval(fs.readFileSync(path.join(fridaDir, '05_root.js'), 'utf8'));
__boot();

function callExec(sig, ...args) {
  return execOverloads[sig].implementation.apply({}, args);
}

// Single outer String call delegating across 3 overloads must emit 1 event
callExec('java.lang.String', 'su');
callExec('[Ljava.lang.String;', ['su', '-c', 'id']);
callExec('[Ljava.lang.String;,[Ljava.lang.String;,java.io.File',
  ['sh', '-c', 'whoami'], ['SECRET_TOKEN=ghp_EnvSecretNeverEmit123456'], {});
callExec('java.lang.String,[Ljava.lang.String;',
  'id', ['API_KEY=supersecret-env-value-9999']);

process.stdout.write(JSON.stringify(emitted));
"""
        events = self._run_node(harness)
        assert isinstance(events, list)
        serialized = json.dumps(events)
        self.assertNotIn("ghp_EnvSecretNeverEmit123456", serialized)
        self.assertNotIn("supersecret-env-value-9999", serialized)

        root_events = [e for e in events if e.get("hook") == "root"]
        self.assertEqual(len(root_events), 4)
        self.assertEqual(
            [e["data"]["event"] for e in root_events],
            ["Runtime.exec", "Runtime.exec[]", "Runtime.exec[]", "Runtime.exec"],
        )

        res = D._collect_keys(events)
        exec_findings = [f for f in res["findings"] if f["rule_id"] == "DYN-EXEC"]
        self.assertEqual(len(exec_findings), 1)
        self.assertEqual(exec_findings[0]["severity"], "high")
        self.assertEqual(exec_findings[0]["masvs"], "MASVS-PLATFORM-1")
        self.assertEqual(exec_findings[0]["occurrences"], 4)

        ctx = D._infer_dynamic_context("root", root_events[1]["data"], "DYN-EXEC")
        self.assertEqual(ctx.get("hook_class"), "java.lang.Runtime")
        self.assertEqual(ctx.get("hook_method"), "exec")

        # Verify missing Runtime.exec overload emits installer_error rather than failing silently
        missing_ov_harness = r"""
const fs = require('fs');
const path = require('path');
const emitted = [];
global.send = (msg) => emitted.push(msg);
const classRegistry = {
  'java.lang.Thread': { currentThread: () => ({ getId: () => 11, getStackTrace: () => [] }) },
  'java.lang.ProcessBuilder': { start: { implementation: null } },
  'java.lang.Runtime': {
    exec: {
      overload(...sig) {
        if (sig.join(',') !== 'java.lang.String') throw new Error('missing ' + sig.join(','));
        return { implementation: null, apply() { return {}; } };
      }
    }
  }
};
global.setTimeout = (fn) => fn();
global.Java = { available: true, perform(fn) { fn(); }, use(n) { return classRegistry[n]; } };
globalThis.__SEC = {};
const fridaDir = process.argv[2];
eval(fs.readFileSync(path.join(fridaDir, '_util.js'), 'utf8'));
eval(fs.readFileSync(path.join(fridaDir, '05_root.js'), 'utf8'));
__boot();
process.stdout.write(JSON.stringify(emitted));
"""
        missing_events = self._run_node(missing_ov_harness)
        assert isinstance(missing_events, list)
        inst_errs = [e for e in missing_events if e.get("hook") == "_util" and e["data"].get("event") == "installer_error"]
        self.assertTrue(any(e["data"].get("method") == "exec" for e in inst_errs))

    def test_unpin_mode_and_observe_only_tls_hooks(self):
        harness = r"""
const fs = require('fs');
const path = require('path');

function runScenario(opts, scenarioCfg) {
  const cfg = scenarioCfg || {};
  const emitted = [];
  global.send = (msg) => emitted.push(msg);

  let defaultVerifier = null;
  let instanceVerifier = null;
  let proceedCalled = 0;

  function makeSingleOverload(fn) {
    const ov = {
      implementation: null,
      apply(self, args) { return fn.apply(self, args); }
    };
    const methodObj = {
      overloads: [ov],
      overload() { return ov; },
      apply(self, args) { return fn.apply(self, args); }
    };
    Object.defineProperty(methodObj, 'implementation', {
      get() { return ov.implementation; },
      set(v) { ov.implementation = v; }
    });
    return methodObj;
  }

  const verifyChainOv = {
    implementation: null,
    apply() { throw new Error('CertificateException: pin mismatch'); }
  };
  const tmVoidOv = {
    returnType: { className: 'void' },
    implementation: null,
    apply() {}
  };
  const tmListOv = {
    returnType: { className: 'java.util.List' },
    implementation: null,
    apply() { return null; }
  };

  const classRegistry = {
    'java.lang.Thread': { currentThread: () => ({ getId: () => 7, getStackTrace: () => [] }) },
    'java.util.ArrayList': {
      $new() {
        const items = [];
        return { add(x) { items.push(x); }, _items: items };
      }
    },
    'javax.net.ssl.X509TrustManager': {
      checkServerTrusted: makeSingleOverload(() => undefined)
    },
    'javax.net.ssl.HostnameVerifier': {
      verify: makeSingleOverload(() => false)
    },
    'javax.net.ssl.HttpsURLConnection': {
      setDefaultSSLSocketFactory: makeSingleOverload(() => undefined),
      setDefaultHostnameVerifier: {
        overloads: [{
          implementation: null,
          apply(self, args) { defaultVerifier = args[0]; }
        }]
      },
      setHostnameVerifier: {
        overloads: [{
          implementation: null,
          apply(self, args) { instanceVerifier = args[0]; }
        }]
      }
    },
    'android.webkit.SslErrorHandler': {
      proceed: makeSingleOverload(() => { proceedCalled += 1; }),
      cancel: makeSingleOverload(() => undefined)
    },
    'android.webkit.WebViewClient': {
      onReceivedSslError: makeSingleOverload(() => undefined)
    },
    'com.android.org.conscrypt.TrustManagerImpl': {
      checkServerTrusted: {
        overloads: [tmVoidOv, tmListOv]
      },
      verifyChain: {
        overloads: [verifyChainOv],
        overload() { return verifyChainOv; }
      }
    },
    'okhttp3.CertificatePinner': {
      check: makeSingleOverload(() => undefined)
    }
  };
  if (cfg.deferArrayList) {
    delete classRegistry['java.util.ArrayList'];
  }

  global.setTimeout = (fn) => fn();
  global.Java = {
    available: true,
    perform(fn) { fn(); },
    use(name) {
      if (!Object.prototype.hasOwnProperty.call(classRegistry, name)) {
        throw new Error('ClassNotFound: ' + name);
      }
      return classRegistry[name];
    },
    registerClass: cfg.noRegisterClass ? undefined : function (spec) {
      const verifyImpl = spec.methods.verify[0].implementation;
      return {
        $new() {
          return {
            _isAcceptAll: true,
            verify(host, session) {
              return verifyImpl.call(this, host, session);
            }
          };
        }
      };
    }
  };

  globalThis.__SEC = opts;
  global.__INSTALLERS = [];
  global._acceptAllHV = null;
  global._hookedTrustManagers = {};
  const fridaDir = process.argv[2];
  eval(fs.readFileSync(path.join(fridaDir, '_util.js'), 'utf8'));
  global.__opts = () => globalThis.__SEC;
  eval(fs.readFileSync(path.join(fridaDir, '04_ssl.js'), 'utf8'));
  eval(fs.readFileSync(path.join(fridaDir, '09_emulator.js'), 'utf8'));
  __boot();

  if (cfg.deferArrayList) {
    classRegistry['java.util.ArrayList'] = {
      $new() {
        const items = [];
        return { add(x) { items.push(x); }, _items: items };
      }
    };
  }

  // Exercise TrustManager with null chain and Conscrypt void/List overloads
  classRegistry['javax.net.ssl.X509TrustManager']
    .checkServerTrusted.overloads[0].implementation.call({}, null, 'RSA');
  let tmListRet = null;
  if (tmListOv.implementation) {
    tmListRet = tmListOv.implementation.call({}, ['c0', 'c1'], 'RSA', 'api.example.com');
  }

  // Exercise HttpsURLConnection.setDefaultHostnameVerifier(null) and non-null verifiers
  const customVerifier = { _isCustom: true, verify() { return false; } };
  const setDefImpl = classRegistry['javax.net.ssl.HttpsURLConnection']
    .setDefaultHostnameVerifier.overloads[0].implementation;
  if (setDefImpl) {
    setDefImpl.call({}, null);
  }
  const nullPassedThrough = (defaultVerifier === null);
  if (setDefImpl) {
    setDefImpl.call({}, customVerifier);
  } else {
    classRegistry['javax.net.ssl.HttpsURLConnection']
      .setDefaultHostnameVerifier.overloads[0].apply({}, [customVerifier]);
  }
  const connSelf = { getURL() { return { getHost() { return 'pinned.example.com'; } }; } };
  const setInstImpl = classRegistry['javax.net.ssl.HttpsURLConnection']
    .setHostnameVerifier.overloads[0].implementation;
  if (setInstImpl) {
    setInstImpl.call(connSelf, customVerifier);
  } else {
    classRegistry['javax.net.ssl.HttpsURLConnection']
      .setHostnameVerifier.overloads[0].apply(connSelf, [customVerifier]);
  }

  const installedVerifyResult = defaultVerifier ? defaultVerifier.verify('api.example.com', null) : null;
  const interfaceVerifyResult = classRegistry['javax.net.ssl.HostnameVerifier']
    .verify.overloads[0].implementation.call({}, 'mismatch.example.com', null);

  let conscryptResult = null;
  let conscryptThrew = false;
  try {
    conscryptResult = verifyChainOv.implementation.call({}, ['cert0', 'cert1'], 'RSA', 'api.example.com');
  } catch (e) {
    conscryptThrew = true;
  }

  const wvcObj = {
    onReceivedSslError(v, h, e) {
      return classRegistry['android.webkit.WebViewClient'].onReceivedSslError.apply(this, [v, h, e]);
    }
  };
  const handlerObj = {
    proceed() {
      return classRegistry['android.webkit.SslErrorHandler'].proceed.implementation.call(this);
    },
    getClass() { return { getName() { return 'android.webkit.SslErrorHandler'; } }; }
  };
  wvcObj.onReceivedSslError = () => undefined;
  classRegistry['android.webkit.SslErrorHandler'].proceed.implementation && (handlerObj.proceed = () => classRegistry['android.webkit.SslErrorHandler'].proceed.implementation.call({ proceed() { proceedCalled += 1; } }));
  classRegistry['android.webkit.WebViewClient']
    .onReceivedSslError.implementation.call(wvcObj, {}, handlerObj, { toString() { return 'SSL_UNTRUSTED'; } });

  return {
    emitted,
    nullPassedThrough,
    tmListLen: tmListRet && tmListRet._items ? tmListRet._items.length : 0,
    defaultIsAcceptAll: !!(defaultVerifier && defaultVerifier._isAcceptAll),
    instanceIsAcceptAll: !!(instanceVerifier && instanceVerifier._isAcceptAll),
    installedVerifyResult,
    interfaceVerifyResult,
    conscryptThrew,
    conscryptLen: conscryptResult && conscryptResult._items ? conscryptResult._items.length : 0,
    proceedCalled
  };
}

const unpinOut = runScenario({ unpin: true }, { deferArrayList: true });
const obsOut = runScenario({});
const unhookedHvOut = runScenario({ unpin: true }, { noRegisterClass: true });
process.stdout.write(JSON.stringify({ unpin: unpinOut, observe: obsOut, unhookedHv: unhookedHvOut }));
"""
        result = self._run_node(harness)
        assert isinstance(result, dict)

        unpin = result["unpin"]
        self.assertTrue(unpin["nullPassedThrough"])
        self.assertEqual(unpin["tmListLen"], 2)
        self.assertTrue(unpin["defaultIsAcceptAll"])
        self.assertTrue(unpin["instanceIsAcceptAll"])
        self.assertTrue(unpin["installedVerifyResult"])
        self.assertTrue(unpin["interfaceVerifyResult"])
        self.assertFalse(unpin["conscryptThrew"])
        self.assertEqual(unpin["conscryptLen"], 2)
        self.assertEqual(unpin["proceedCalled"], 1)

        unpin_collected = D._collect_keys(unpin["emitted"])
        unpin_rules = [f["rule_id"] for f in unpin_collected["findings"]]
        self.assertIn("DYN-SSL-UNPIN", unpin_rules)
        self.assertNotIn("DYN-SSL-OBS", unpin_rules)
        self.assertNotIn("DYN-WEB-SSL", unpin_rules)
        for f in unpin_collected["findings"]:
            if f["rule_id"] == "DYN-SSL-UNPIN":
                self.assertEqual(f["severity"], "high")

        obs = result["observe"]
        self.assertFalse(obs["defaultIsAcceptAll"])
        self.assertFalse(obs["instanceIsAcceptAll"])
        self.assertFalse(obs["interfaceVerifyResult"])
        self.assertTrue(obs["conscryptThrew"])
        self.assertEqual(obs["proceedCalled"], 0)

        obs_collected = D._collect_keys(obs["emitted"])
        obs_rules = {f["rule_id"] for f in obs_collected["findings"]}
        self.assertNotIn("DYN-SSL-UNPIN", obs_rules)
        self.assertIn("DYN-SSL-OBS", obs_rules)
        emu_modes = [e["data"].get("mode") for e in obs["emitted"] if e.get("hook") == "emulator" and e["data"].get("event") == "mode"]
        self.assertEqual(emu_modes, ["observe-only"])

        unhooked = result["unhookedHv"]
        setter_hv_events = [
            e["data"] for e in unhooked["emitted"]
            if e.get("hook") == "ssl"
            and e["data"].get("event") == "unpin_hostname"
            and e["data"].get("host") != "mismatch.example.com"
        ]
        self.assertEqual(len(setter_hv_events), 2)
        self.assertTrue(all(d.get("verdict") is False and d.get("outcome") == "unchanged" for d in setter_hv_events))
        hv_only = D._collect_keys([{"hook": "ssl", "data": d} for d in setter_hv_events])
        self.assertEqual([f["rule_id"] for f in hv_only["findings"]], ["DYN-SSL-OBS"])

    def test_virtual_display_flags_multiarg_and_config(self):
        harness = r"""
const fs = require('fs');
const path = require('path');

const emitted = [];
global.send = (msg) => emitted.push(msg);

function makeOverload(fn) {
  return {
    overloads: [{
      implementation: null,
      apply(self, args) { return fn.apply(self, args); }
    }]
  };
}

const classRegistry = {
  'java.lang.Thread': { currentThread: () => ({ getStackTrace: () => [] }) },
  'android.app.NotificationManager': { notify: makeOverload(() => undefined) },
  'android.content.ClipboardManager': { setPrimaryClip: makeOverload(() => undefined) },
  'android.view.Window': { setFlags: makeOverload(() => undefined), addFlags: makeOverload(() => undefined) },
  'android.media.projection.MediaProjectionManager': {
    createScreenCaptureIntent: makeOverload(() => ({})),
    getMediaProjection: makeOverload(() => ({}))
  },
  'android.hardware.display.DisplayManager': {
    createVirtualDisplay: makeOverload(() => ({}))
  }
};

global.setTimeout = (fn) => fn();
global.Java = {
  available: true,
  perform(fn) { fn(); },
  use(name) {
    if (!Object.prototype.hasOwnProperty.call(classRegistry, name)) {
      throw new Error('ClassNotFound: ' + name);
    }
    return classRegistry[name];
  }
};
globalThis.__SEC = {};

const fridaDir = process.argv[2];
eval(fs.readFileSync(path.join(fridaDir, '_util.js'), 'utf8'));
eval(fs.readFileSync(path.join(fridaDir, '14_ui_capture.js'), 'utf8'));
__boot();

const impl = classRegistry['android.hardware.display.DisplayManager'].createVirtualDisplay.overloads[0].implementation;
impl.call({}, 'rec', 720, 1280, 320, { _isSurface: true }, 0x10);
impl.call({}, { getFlags() { return 0x20; } });
impl.call({}, { getFlags() { return 0x40; } }, {});

process.stdout.write(JSON.stringify(emitted));
"""
        events = self._run_node(harness)
        assert isinstance(events, list)
        vd_events = [e["data"] for e in events if e.get("hook") == "ui_capture" and e["data"].get("event") == "virtual_display"]
        self.assertEqual([d["flags"] for d in vd_events], [0x10, 0x20, 0x40])

        res = D._collect_keys(events)
        rules = {f["rule_id"] for f in res["findings"]}
        self.assertIn("DYN-PLAT-SCREEN-CAPTURE", rules)

    def test_native_load_deduplicates_internal_runtime_delegation(self):
        harness = r"""
const fs = require('fs');
const path = require('path');

const emitted = [];
global.send = (msg) => emitted.push(msg);

function makeOverload(fn) {
  return {
    overloads: [{
      implementation: null,
      apply(self, args) { return fn.apply(self, args); }
    }]
  };
}

const classRegistry = {
  'java.lang.Thread': {
    currentThread() { return { getId() { return 42; }, getStackTrace: () => [] }; }
  },
  'java.lang.System': {
    loadLibrary: makeOverload((name) => {
      return classRegistry['java.lang.Runtime'].loadLibrary.overloads[0].implementation.call({}, name);
    }),
    load: makeOverload((p) => {
      return classRegistry['java.lang.Runtime'].load.overloads[0].implementation.call({}, p);
    })
  },
  'java.lang.Runtime': {
    loadLibrary: makeOverload((name) => {
      return classRegistry['java.lang.Runtime'].loadLibrary0.overloads[0].implementation.call({}, {}, name);
    }),
    loadLibrary0: makeOverload(() => undefined),
    load: makeOverload((p) => {
      return classRegistry['java.lang.Runtime'].load0.overloads[0].implementation.call({}, {}, p);
    }),
    load0: makeOverload(() => undefined)
  }
};

global.setTimeout = (fn) => fn();
global.Java = {
  available: true,
  perform(fn) { fn(); },
  use(name) {
    if (!Object.prototype.hasOwnProperty.call(classRegistry, name)) {
      throw new Error('ClassNotFound: ' + name);
    }
    return classRegistry[name];
  }
};
globalThis.__SEC = {};

const fridaDir = process.argv[2];
eval(fs.readFileSync(path.join(fridaDir, '_util.js'), 'utf8'));
eval(fs.readFileSync(path.join(fridaDir, '15_native_load.js'), 'utf8'));
__boot();

classRegistry['java.lang.System'].loadLibrary.overloads[0].implementation.call({}, 'native-crypto');
classRegistry['java.lang.System'].load.overloads[0].implementation.call({}, '/data/local/tmp/libpatch.so');
classRegistry['java.lang.Runtime'].loadLibrary.overloads[0].implementation.call({}, 'direct-runtime');

process.stdout.write(JSON.stringify(emitted));
"""
        events = self._run_node(harness)
        assert isinstance(events, list)
        native_events = [e for e in events if e.get("hook") == "native_load"]
        self.assertEqual(len(native_events), 3)
        self.assertEqual(
            [(e["data"]["cls"], e["data"]["method"]) for e in native_events],
            [
                ("java.lang.System", "loadLibrary"),
                ("java.lang.System", "load"),
                ("java.lang.Runtime", "loadLibrary"),
            ],
        )

        # Single System.loadLibrary call yields exactly 1 finding with 1 occurrence
        single_res = D._collect_keys([native_events[0]])
        self.assertEqual(len(single_res["findings"]), 1)
        self.assertEqual(single_res["findings"][0]["rule_id"], "DYN-NATIVE-LOAD")
        self.assertEqual(single_res["findings"][0]["occurrences"], 1)

        # Raw delegation pair in _collect_keys also produces a single finding
        delegated_raw = [
            {"hook": "native_load", "data": {
                "event": "native_library_load", "cls": "java.lang.System",
                "method": "loadLibrary", "op": "loadLibrary", "writable_path": False,
                "lib_name": "native-crypto",
            }},
            {"hook": "native_load", "data": {
                "event": "native_library_load", "cls": "java.lang.Runtime",
                "method": "loadLibrary0", "op": "loadLibrary", "writable_path": False,
                "lib_name": "native-crypto",
            }},
        ]
        deduped = D._collect_keys(delegated_raw)
        self.assertEqual(len(deduped["findings"]), 1)
        self.assertEqual(deduped["findings"][0]["occurrences"], 1)

        # Direct Runtime.loadLibrary0 event without preceding wrapper is still classified
        direct_internal = [delegated_raw[1]]
        direct_res = D._collect_keys(direct_internal)
        self.assertEqual(len(direct_res["findings"]), 1)
        self.assertEqual(direct_res["findings"][0]["rule_id"], "DYN-NATIVE-LOAD")

    def test_ipc_pending_intent_mutability_and_perf_enumeration(self):
        harness = r"""
const fs = require('fs');
const path = require('path');

const emitted = [];
global.send = (msg) => emitted.push(msg);

let performDepth = 0;
let enumInsidePerform = false;

function makeOverload(fn) {
  return {
    overloads: [{
      implementation: null,
      apply(self, args) { return fn.apply(self, args); }
    }],
    overload() {
      return this.overloads[0];
    }
  };
}

const pendingOverloads = {
  'android.content.Context,int,android.content.Intent,int': {
    implementation: null,
    apply(self, args) { return {}; }
  },
  'android.content.Context,int,android.content.Intent,int,android.os.Bundle': {
    implementation: null,
    apply(self, args) { return {}; }
  }
};

const classRegistry = {
  'java.lang.Thread': { currentThread: () => ({ getStackTrace: () => [] }) },
  'android.content.ContentResolver': { query: makeOverload(() => null) },
  'android.app.PendingIntent': {
    getActivity: {
      overload(...sig) {
        return pendingOverloads[sig.join(',')];
      }
    }
  },
  'com.example.app.TargetActivity': { onCreate: makeOverload(() => undefined) }
};

global.setTimeout = (fn) => fn();
global.Java = {
  available: true,
  perform(fn) {
    performDepth += 1;
    try { return fn(); } finally { performDepth -= 1; }
  },
  enumerateLoadedClasses(cbs) {
    enumInsidePerform = performDepth > 0;
    cbs.onMatch('com.example.app.TargetActivity');
    cbs.onComplete();
  },
  use(name) {
    if (!Object.prototype.hasOwnProperty.call(classRegistry, name)) {
      throw new Error('ClassNotFound: ' + name);
    }
    return classRegistry[name];
  }
};
globalThis.__SEC = {};

const fridaDir = process.argv[2];
eval(fs.readFileSync(path.join(fridaDir, '_util.js'), 'utf8'));
eval(fs.readFileSync(path.join(fridaDir, '07_ipc.js'), 'utf8'));
__boot();

const getAct = pendingOverloads['android.content.Context,int,android.content.Intent,int'].implementation;
const mkIntent = (cls) => ({ getComponent() { return { getClassName() { return cls; } }; } });
getAct.call({}, {}, 1, mkIntent('com.example.app.ImplicitZero'), 0);
getAct.call({}, {}, 2, mkIntent('com.example.app.UpdateCurrent'), 0x08000000);
getAct.call({}, {}, 3, mkIntent('com.example.app.ExplicitMutable'), 0x02000000);
getAct.call({}, {}, 4, mkIntent('com.example.app.Immutable'), 0x04000000);

process.stdout.write(JSON.stringify({ enumInsidePerform, emitted }));
"""
        result = self._run_node(harness)
        assert isinstance(result, dict)
        self.assertTrue(result["enumInsidePerform"])

        events = result["emitted"]
        pending = [e["data"] for e in events if e.get("hook") == "ipc" and e["data"].get("event") == "PendingIntent.getActivity"]
        self.assertEqual(len(pending), 4)

        by_target = {d["target"].rsplit(".", 1)[-1]: d for d in pending}
        self.assertTrue(by_target["ImplicitZero"]["mutable"])
        self.assertFalse(by_target["ImplicitZero"]["explicit_mutable"])
        self.assertTrue(by_target["ImplicitZero"]["implicit_mutable"])
        self.assertFalse(by_target["ImplicitZero"]["immutable"])

        self.assertTrue(by_target["UpdateCurrent"]["mutable"])
        self.assertTrue(by_target["UpdateCurrent"]["implicit_mutable"])
        self.assertFalse(by_target["UpdateCurrent"]["immutable"])

        self.assertTrue(by_target["ExplicitMutable"]["mutable"])
        self.assertTrue(by_target["ExplicitMutable"]["explicit_mutable"])
        self.assertFalse(by_target["ExplicitMutable"]["implicit_mutable"])
        self.assertFalse(by_target["ExplicitMutable"]["immutable"])

        self.assertFalse(by_target["Immutable"]["mutable"])
        self.assertFalse(by_target["Immutable"]["explicit_mutable"])
        self.assertFalse(by_target["Immutable"]["implicit_mutable"])
        self.assertTrue(by_target["Immutable"]["immutable"])

        res = D._collect_keys(events, cfg={"dynamic": {"surface_unmatched_events": True}})
        rids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("DYN-IPC-PENDING", rids)
        self.assertIn("DYN-IPC-COMPONENTS", rids)
