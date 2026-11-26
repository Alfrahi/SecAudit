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
