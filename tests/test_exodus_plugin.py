"""Tests for the optional data-only Exodus tracker signature plugin."""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
import os
import stat
import struct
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

import audit as CLI  # noqa: E402
from lib import common as C  # noqa: E402
from lib import coverage_engine as CE  # noqa: E402
from lib import exodus_plugin as EX  # noqa: E402
from lib import report_load as RL  # noqa: E402
from lib import report_render as RR  # noqa: E402
from lib import schema as SC  # noqa: E402
from lib.plugins import runner as PR  # noqa: E402


def _encode_uleb128(val: int) -> bytes:
    out = bytearray()
    v = int(val)
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _build_minimal_dex(
    descriptors: list[str],
    *,
    trailing_ascii: list[str] | None = None,
) -> bytes:
    """Build a valid minimal binary DEX image containing the given class descriptors."""
    strings = list(dict.fromkeys(descriptors))
    str_to_idx = {s: i for i, s in enumerate(strings)}

    n_str = len(strings)
    n_cls = len(descriptors)
    string_ids_off = 112
    type_ids_off = string_ids_off + n_str * 4
    class_defs_off = type_ids_off + n_cls * 4
    data_off = class_defs_off + n_cls * 32

    header_and_tables = bytearray(data_off)
    str_data = bytearray()
    for i, s in enumerate(strings):
        off = data_off + len(str_data)
        struct.pack_into("<I", header_and_tables, string_ids_off + i * 4, off)
        raw = s.encode("utf-8")
        str_data.extend(_encode_uleb128(len(raw)))
        str_data.extend(raw)
        str_data.append(0)

    for i, desc in enumerate(descriptors):
        struct.pack_into("<I", header_and_tables, type_ids_off + i * 4, str_to_idx[desc])
        struct.pack_into("<I", header_and_tables, class_defs_off + i * 32, i)

    if trailing_ascii:
        for txt in trailing_ascii:
            str_data.extend(txt.encode("utf-8"))
            str_data.append(0)

    blob = bytearray(header_and_tables + str_data)
    blob[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", blob, 32, len(blob))
    struct.pack_into("<I", blob, 36, 112)
    struct.pack_into("<I", blob, 40, 0x12345678)
    struct.pack_into("<II", blob, 56, n_str, string_ids_off)
    struct.pack_into("<II", blob, 64, n_cls, type_ids_off)
    struct.pack_into("<II", blob, 96, n_cls, class_defs_off)
    struct.pack_into("<II", blob, 104, len(str_data), data_off)
    return bytes(blob)


def _make_apk(path: Path, entries: dict[str, bytes]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as z:
        for name, payload in entries.items():
            z.writestr(name, payload)
    return path


class TestExodusPlugin(unittest.TestCase):
    """Contract, data-only license compliance, DEX parsing, and CLI tests for Exodus."""

    def setUp(self):
        self._old_cfg = copy.deepcopy(dict(C.CONFIG))
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.reports = self.root / "reports"
        self.work.mkdir()
        self.reports.mkdir()
        self.apk = _make_apk(
            self.root / "sample.apk",
            {
                "AndroidManifest.xml": b"\x03\x00\x08\x00",
                "classes.dex": _build_minimal_dex([
                    "Lcom/appsflyer/AppsFlyerLib;",
                    "Lcom/appsflyer/internal/AFa1bSDK;",
                    "Lcom/google/firebase/analytics/FirebaseAnalytics;",
                    "Lcom/example/app/MainActivity;",
                ]),
            },
        )

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._old_cfg)
        self.td.cleanup()

    def _cfg(self, extra: dict | None = None) -> dict:
        base = {
            "paths": {"work": str(self.work), "reports": str(self.reports)},
            "plugins": {"allow_network": False, "inherit_env": False},
            "analyzers": {
                "apkid": {"enabled": False},
                "osv_scanner": {"enabled": False},
                "semgrep": {"enabled": False},
                "androguard": {"enabled": False},
                "rizin": {"enabled": False},
                "exodus": {"enabled": True, "timeout_sec": 30},
            },
        }
        if extra:
            C._deep_merge(base, extra)
        return base

    def test_manifest_discovered_disabled_by_default_and_no_agpl_code_imports(self):
        manifests = PR.discover()
        self.assertIn("exodus", manifests)
        m = manifests["exodus"]
        self.assertEqual(m["name"], "exodus")
        self.assertEqual(m["network"], "denied")
        self.assertTrue(m["offline"])
        self.assertEqual(m["config_key"], "analyzers.exodus.enabled")
        self.assertEqual(m["artefact"], "findings.exodus.json")
        self.assertIn("data-only", m["license"].lower())
        self.assertIn("agpl", m["attribution"].lower())

        # Disabled by default -> not_run
        res = PR.run_plugin(m, apk=self.apk, cfg={}, workdir=self.work / "com.example.off")
        self.assertEqual(res["status"], "not_run")
        self.assertFalse(EX.is_enabled({"analyzers": {"exodus": {"enabled": "false"}}}))
        self.assertFalse(EX.is_enabled({"analyzers": {"exodus": {"enabled": "2"}}}))
        self.assertTrue(EX.is_enabled({"analyzers": {"exodus": {"enabled": "true"}}}))

        # Never import AGPL-3.0 exodus Python libraries anywhere under audit/
        for py_path in sorted((ROOT / "audit").rglob("*.py")):
            tree = ast.parse(py_path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0].lower()
                        self.assertNotIn(top, ("exodus", "exodus_core", "exodus_analyze"), str(py_path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0].lower()
                    self.assertNotIn(top, ("exodus", "exodus_core", "exodus_analyze"), str(py_path))

    def test_trackers_db_resolution_validation_and_redos_guards(self):
        # Default bundled dataset loads cleanly without skipped patterns
        default_path = EX.resolve_trackers_file({})
        self.assertTrue(default_path.is_file())
        bundled_db = EX.load_trackers_db(default_path)
        self.assertGreaterEqual(len(bundled_db.entries), 45)
        self.assertEqual(bundled_db.skipped_patterns, 0)

        # Remote URLs, control chars, traversal, wrong extension, directory -> error outcome
        bad_dir = self.root / "dbdir.json"
        bad_dir.mkdir()
        bad_txt = self.root / "not_json.txt"
        bad_txt.write_text("{}", encoding="utf-8")
        for bad_val in (
            "https://reports.exodus-privacy.eu.org/api/trackers",
            "http://example.com/trackers.json",
            "file:///etc/passwd.json",
            "trackers\x00.json",
            "trackers\n.json",
            "../../outside.json",
            str(bad_dir),
            str(bad_txt),
        ):
            with self.assertRaises(EX.ExodusStageError) as ctx:
                EX.resolve_trackers_file({"analyzers": {"exodus": {"trackers_file": bad_val}}})
            self.assertEqual(ctx.exception.outcome, "error", bad_val)

        # Relative file inside repo root works cleanly; missing file -> unavailable
        fake_root = self.root / "repo"
        fake_root.mkdir()
        rel_db = fake_root / "custom" / "trackers.json"
        rel_db.parent.mkdir(parents=True)
        rel_db.write_text(json.dumps({"trackers": {"1": {"name": "Custom", "code_signature": "com.custom.sdk"}}}), encoding="utf-8")
        self.assertEqual(
            EX.resolve_trackers_file(
                {"analyzers": {"exodus": {"trackers_file": "custom/trackers.json"}}},
                _repo_root=fake_root,
            ),
            rel_db.resolve(),
        )
        with self.assertRaises(EX.ExodusStageError) as missing_ctx:
            EX.resolve_trackers_file(
                {"analyzers": {"exodus": {"trackers_file": "custom/absent.json"}}},
                _repo_root=fake_root,
            )
        self.assertEqual(missing_ctx.exception.outcome, "unavailable")

        # ReDoS, empty pipe branches, single-segment wildcards, and overbroad roots are filtered safely
        evil_db_path = self.root / "evil_trackers.json"
        evil_db_path.write_text(
            json.dumps({
                "trackers": {
                    "redos": {
                        "id": "901",
                        "name": "Evil Regex",
                        "categories": ["Analytics"],
                        "code_signature": (
                            "(a+)+|(a|a)+b|(a|aa)+b|a*a*a*a*b||ads|com.google|"
                            "com\\.valid\\.(ads|core)\\.[A-Za-z0-9_]+"
                        ),
                    },
                    "netonly": {
                        "id": "902",
                        "name": "Bad Tracker Net",
                        "categories": ["Profiling"],
                        "code_signature": "com.nettracker.sdk",
                        "network_signature": "telemetry\\.badtracker\\.test",
                    },
                }
            }),
            encoding="utf-8",
        )
        evil_db = EX.load_trackers_db(evil_db_path)
        # (a+)+, (a|a)+b, (a|aa)+b, a*a*a*a*b, ads, com.google rejected cleanly
        self.assertEqual(evil_db.skipped_patterns, 6)
        self.assertEqual(EX._match_class_against_db("aaaaaaaaaaaaaaaaaaaaaaaaaa!", evil_db), [])
        self.assertEqual(EX._match_class_against_db("com.example.App", evil_db), [])
        self.assertEqual(EX._match_class_against_db("com.example.adshelper.App", evil_db), [])
        self.assertEqual(EX._match_class_against_db("com.google.gson.Gson", evil_db), [])
        matched = EX._match_class_against_db("com.valid.ads.BannerView", evil_db)
        self.assertEqual([tid for tid, _ in matched], ["901"])

        # Empty effective DB after pattern rejection emits a warning
        all_bad_db = self.root / "all_bad.json"
        all_bad_db.write_text(
            json.dumps({"trackers": {"1": {"name": "Broken", "code_signature": "(a|aa)+b"}}}),
            encoding="utf-8",
        )
        with mock.patch("lib.common.warn") as mwarn:
            empty_db = EX.load_trackers_db(all_bad_db)
        self.assertEqual(len(empty_db.entries), 0)
        self.assertTrue(any("rejected" in str(c.args[0]) for c in mwarn.call_args_list if c.args))

        # Size limit and malformed JSON rejected as error
        with self.assertRaises(EX.ExodusStageError) as size_ctx:
            EX.load_trackers_db(evil_db_path, max_bytes=10)
        self.assertEqual(size_ctx.exception.outcome, "error")

        bad_json_path = self.root / "bad.json"
        bad_json_path.write_text("{broken", encoding="utf-8")
        with self.assertRaises(EX.ExodusStageError) as bad_ctx:
            EX.load_trackers_db(bad_json_path)
        self.assertEqual(bad_ctx.exception.outcome, "error")

    def test_dex_parsing_precision_multidex_and_network_opt_in(self):
        multidex_apk = _make_apk(
            self.root / "multidex.apk",
            {
                "classes.dex": _build_minimal_dex(
                    [
                        "Lcom/appsflyer/AppsFlyerLib;",
                        "Lcom/appsflyer/internal/AFb1cSDK;",
                        "Lcom/appsflyer2/DecoyClass;",
                        "Lcom/facebook/react/ReactRootView;",
                        "Lcom/unity3d/player/UnityPlayer;",
                        "Lcom/google/gson/Gson;",
                        "Lcom/example/app/MainActivity;",
                    ],
                    trailing_ascii=[
                        "https://schemas.android.com/apk/res/android",
                        "https://app.linkedin.com/feed",
                        "https://notadjust.com/ping",
                        "https://adjust.com.evil.example/track",
                        "https://collect.telemetry.mixpanel.com/track",
                        "https://piwik.analytics.example/hit",
                    ],
                ),
                "classes2.dex": _build_minimal_dex([
                    "Lio/sentry/Sentry;",
                    "Lcom/adjust/sdk/Adjust;",
                ]),
            },
        )
        wd = self.work / "com.example.multidex"
        wd.mkdir()

        # Default config: match_network_signatures=False -> URL-only Mixpanel not reported
        doc = EX.scan_apk(multidex_apk, cfg=self._cfg(), workdir=wd)
        self.assertEqual(doc["engine"], "exodus")
        self.assertTrue(doc["offline"])
        self.assertIn("no AGPL-3.0", doc["license_note"])
        # The signature database's identity rides the artefact: bare file
        # name, whole-file SHA-256 and byte size of the exact JSON the
        # matches came from, plus the catalogue version as the forwarded
        # engine-provenance record.  No custom trackers_file is configured
        # here, so the scan matched against the bundled catalogue.
        db_file = ROOT / "audit" / "plugins" / "exodus" / "trackers.json"
        import hashlib as _hashlib
        self.assertEqual(doc["trackers_db"]["file"], db_file.name)
        self.assertEqual(doc["trackers_db"]["sha256"], _hashlib.sha256(db_file.read_bytes()).hexdigest())
        self.assertEqual(doc["trackers_db"]["bytes"], db_file.stat().st_size)
        self.assertGreater(doc["trackers_db"]["entries"], 0)
        self.assertEqual(doc["tool_versions"],
                         {"exodus_trackers": doc["trackers_catalogue_version"]})
        names = {f["extra"]["tracker_name"] for f in doc["findings"]}
        self.assertEqual(names, {"AppsFlyer", "Sentry", "Adjust"})

        af = next(f for f in doc["findings"] if f["extra"]["tracker_name"] == "AppsFlyer")
        self.assertEqual(af["rule_id"], "EXODUS-TRACKER")
        self.assertEqual(af["severity"], "info")
        self.assertEqual(af["confidence"], "confirmed")
        self.assertEqual(af["origin"], "app")
        self.assertEqual(af["occurrences"], 2)
        self.assertEqual(af["entity"]["type"], "library")
        self.assertEqual(af["taxonomy"]["masvs"], ["MASVS-PRIVACY-2"])
        self.assertEqual(af["taxonomy"]["cwe"], ["CWE-359"])
        SC.validate_finding(SC.from_plugin(af, engine="exodus", artefact=EX.ARTEFACT_NAME))

        # Enabling match_network_signatures matches at DNS label/suffix boundaries only
        doc_net = EX.scan_apk(
            multidex_apk,
            cfg=self._cfg({"analyzers": {"exodus": {"match_network_signatures": True}}}),
            workdir=wd,
        )
        net_names = {f["extra"]["tracker_name"] for f in doc_net["findings"]}
        self.assertEqual(net_names, {"AppsFlyer", "Sentry", "Adjust", "Mixpanel", "Matomo"})
        self.assertNotIn("Branch", net_names)  # app.linkedin.com must NOT match app.link
        mp = next(f for f in doc_net["findings"] if f["extra"]["tracker_name"] == "Mixpanel")
        self.assertEqual(mp["confidence"], "likely")

        # Stale artefact cleanup on subsequent scan failure
        corrupt_recheck = self.root / "broken_recheck.apk"
        corrupt_recheck.write_bytes(b"corrupt")
        self.assertTrue((wd / EX.ARTEFACT_NAME).is_file())
        with self.assertRaises(EX.ExodusStageError):
            EX.scan_apk(corrupt_recheck, cfg=self._cfg(), workdir=wd)
        self.assertFalse((wd / EX.ARTEFACT_NAME).exists())

    def test_zip_safety_bounds_and_malformed_dex_degradation(self):
        corrupt_apk = self.root / "corrupt.apk"
        corrupt_apk.write_bytes(b"not a zip archive")
        with self.assertRaises(EX.ExodusStageError) as corrupt_ctx:
            EX.scan_apk(corrupt_apk, cfg=self._cfg(), workdir=self.work / "com.example.corrupt")
        self.assertEqual(corrupt_ctx.exception.outcome, "error")

        # Craft DEX with out-of-bounds class_defs offset
        bad_oob_dex = bytearray(b"dex\n035\x00" + b"\x00" * 120)
        struct.pack_into("<II", bad_oob_dex, 56, 1, 112)
        struct.pack_into("<II", bad_oob_dex, 64, 1, 116)
        struct.pack_into("<II", bad_oob_dex, 96, 5, 120)  # needs 5*32 bytes past EOF

        import warnings

        tricky_apk = self.root / "tricky.apk"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(tricky_apk, "w") as z:
                z.writestr("classes.dex", _build_minimal_dex(["Lio/sentry/Sentry;"]))
                # Duplicate ZIP entry name
                z.writestr("classes.dex", _build_minimal_dex(["Lcom/adjust/sdk/Adjust;"]))
                # Traversal attempt
                z.writestr("../classes9.dex", _build_minimal_dex(["Lcom/appsflyer/AppsFlyerLib;"]))
                # Symlink DEX entry
                sym = zipfile.ZipInfo("classes2.dex")
                sym.create_system = 3
                sym.external_attr = (stat.S_IFLNK | 0o777) << 16
                z.writestr(sym, b"/etc/passwd")
                # Invalid magic & OOB DEX entries
                z.writestr("classes3.dex", b"notdex")
                z.writestr("classes4.dex", bytes(bad_oob_dex))
                # Oversized entry padded above max_dex_entry_bytes=320
                z.writestr(
                    "classes5.dex",
                    _build_minimal_dex(
                        ["Lcom/mixpanel/android/mpmetrics/MixpanelAPI;"],
                        trailing_ascii=["X" * 300],
                    ),
                )

        wd = self.work / "com.example.tricky"
        wd.mkdir()
        doc = EX.scan_apk(
            tricky_apk,
            cfg=self._cfg({"analyzers": {"exodus": {"max_dex_entry_bytes": 320}}}),
            workdir=wd,
        )
        names = {f["extra"]["tracker_name"] for f in doc["findings"]}
        # Only valid non-oversized classes.dex runs -> Sentry found; duplicate & traversal & symlink & big ignored
        self.assertEqual(names, {"Sentry"})
        self.assertEqual(doc["metadata"]["duplicate_zip_members"], 1)
        self.assertTrue(doc["metadata"]["dex_truncated"])
        self.assertTrue(any("classes3.dex" in e for e in doc["metadata"]["dex_errors"]))
        self.assertTrue(any("classes4.dex" in e for e in doc["metadata"]["dex_errors"]))
        self.assertTrue(any("classes5.dex" in e for e in doc["metadata"]["dex_errors"]))

    def test_workdir_fallback_manifest_xxe_and_truncation_redaction(self):
        stub_apk = _make_apk(self.root / "stub.apk", {"classes.dex": _build_minimal_dex([])})
        wd = self.work / "com.example.wd"
        apkt = wd / "apktool"
        (apkt / "smali" / "com" / "adjust" / "sdk").mkdir(parents=True)
        (apkt / "smali" / "com" / "adjust" / "sdk" / "Adjust.smali").write_text(".class public Lcom/adjust/sdk/Adjust;\n", encoding="utf-8")
        (wd / "jadx" / "sources" / "com" / "mixpanel" / "android").mkdir(parents=True)
        (wd / "jadx" / "sources" / "com" / "mixpanel" / "android" / "MixpanelAPI.java").write_text("class MixpanelAPI {}\n", encoding="utf-8")
        (apkt / "AndroidManifest.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest package="com.example.wd" xmlns:android="http://schemas.android.com/apk/res/android">\n'
            '  <application>\n'
            '    <receiver android:name="com.onesignal.GcmBroadcastReceiver"/>\n'
            '  </application>\n'
            '</manifest>\n',
            encoding="utf-8",
        )

        # Auto fallback finds manifest + smali + jadx classes when DEX has 0 classes
        doc = EX.scan_apk(stub_apk, cfg=self._cfg(), workdir=wd)
        names = {f["extra"]["tracker_name"] for f in doc["findings"]}
        self.assertEqual(names, {"Adjust", "Mixpanel", "OneSignal"})

        # max_findings=2 truncates cleanly with EXODUS-FINDINGS-TRUNCATED
        doc_cap = EX.scan_apk(
            stub_apk,
            cfg=self._cfg({"analyzers": {"exodus": {"max_findings": 2}}}),
            workdir=wd,
        )
        rids = [f["rule_id"] for f in doc_cap["findings"]]
        self.assertEqual(len(rids), 2)
        self.assertEqual(rids, ["EXODUS-TRACKER", "EXODUS-FINDINGS-TRUNCATED"])

        # scan_workdir_sources="never" skips smali/jadx trees while still reading safe manifest
        doc_never = EX.scan_apk(
            stub_apk,
            cfg=self._cfg({"analyzers": {"exodus": {"scan_workdir_sources": "never"}}}),
            workdir=wd,
        )
        self.assertEqual({f["extra"]["tracker_name"] for f in doc_never["findings"]}, {"OneSignal"})

        # limit=0 returns 0 findings (honoring cap <= 0) and records truncated=True
        bundled_db = EX.load_trackers_db(EX.resolve_trackers_file({}))
        zero_findings, zero_meta = EX.match_trackers(
            bundled_db,
            apk_name="stub.apk",
            dex_classes_by_member={"classes.dex": ["com.appsflyer.AppsFlyerLib"]},
            limit=0,
        )
        self.assertEqual(zero_findings, [])
        self.assertTrue(zero_meta["truncated"])
        self.assertEqual(zero_meta["total_matched_trackers"], 1)

        # Exceeded deadline inside match_trackers raises timeout cleanly
        with self.assertRaises(EX.ExodusStageError) as to_ctx:
            EX.match_trackers(
                bundled_db,
                apk_name="stub.apk",
                dex_classes_by_member={"classes.dex": ["com.appsflyer.AppsFlyerLib"]},
                deadline=0.0,
            )
        self.assertEqual(to_ctx.exception.outcome, "timeout")

        # Exceeded deadline during apktool/res XML walk raises timeout cleanly
        res_xml_dir = apkt / "res" / "values"
        res_xml_dir.mkdir(parents=True)
        (res_xml_dir / "strings.xml").write_text("<resources/>", encoding="utf-8")
        with self.assertRaises(EX.ExodusStageError) as res_to_ctx:
            EX._collect_workdir_surfaces(
                wd,
                mode="never",
                dex_classes_count=1,
                max_files=100,
                extract_urls=True,
                deadline=0.0,
            )
        self.assertEqual(res_to_ctx.exception.outcome, "timeout")

        # inventory.json as a directory (OSError) does not leak uncaught OSError
        inv_dir = wd / "inventory.json"
        if not inv_dir.exists():
            inv_dir.mkdir()
        doc_inv_err = EX.scan_apk(stub_apk, cfg=self._cfg(), workdir=wd)
        self.assertEqual(doc_inv_err["engine"], "exodus")

        # DTD/ENTITY (including parameter entities) in AndroidManifest.xml is blocked atomically
        (apkt / "AndroidManifest.xml").write_text(
            '<!DOCTYPE manifest [<!ENTITY % p "secret"><!ENTITY xxe "secret">]><manifest package="com.example.wd"><application/></manifest>',
            encoding="utf-8",
        )
        doc_xxe = EX.scan_apk(stub_apk, cfg=self._cfg(), workdir=wd)
        self.assertTrue(any("DTD" in e or "entity" in e.lower() for e in doc_xxe["metadata"]["workdir_errors"]))

        # Redaction checks: secrets inside matched tracker metadata never survive C.redact_data
        secret_db = self.root / "secret_db.json"
        secret_db.write_text(
            json.dumps({
                "trackers": {
                    "leak": {
                        "id": "777",
                        "name": "Tracker ghp_abcdefghijklmnopqrstuvwxyz1234567890",
                        "categories": ["Analytics"],
                        "code_signature": "com.example.app",
                    }
                }
            }),
            encoding="utf-8",
        )
        doc_red = EX.scan_apk(
            self.apk,
            cfg=self._cfg({"analyzers": {"exodus": {"trackers_file": str(secret_db)}}}),
            workdir=wd,
        )
        dumped = json.dumps(doc_red)
        self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz1234567890", dumped)
        self.assertIn("[REDACTED]", dumped)

    def test_report_load_render_and_coverage_integration(self):
        wd = self.work / "com.example.app"
        wd.mkdir()
        (wd / "apk.path").write_text(str(self.apk), encoding="utf-8")
        C.write_json(wd / "inventory.json", {"package": "com.example.app", "sha256": "deadbeef"})
        EX.scan_apk(self.apk, cfg=self._cfg(), workdir=wd)

        loaded = RL.load_findings("com.example.app", cfg=C.Config(self._cfg()))
        exodus_loaded = [f for f in loaded if f["rule_id"] == "EXODUS-TRACKER"]
        self.assertEqual(len(exodus_loaded), 2)
        self.assertIn("exodus", RR._PROVENANCE_ICONS)
        self.assertIn("exodus", RR._SOURCE_DISPLAY_ORDER)
        badge = RR._format_source({"source": "exodus", "sources": ["static", "exodus"]})
        self.assertIn("exodus", badge)

        self.assertEqual(CE.rule_stage("EXODUS-TRACKER"), "exodus")
        cov = CE.evaluate_coverage(wd, loaded, package="com.example.app")
        self.assertIn("controls", cov)

    def test_runner_subprocess_isolation_exit_codes_and_cli_integration(self):
        m = PR.discover()["exodus"]
        wd = self.work / "com.example.sub"
        wd.mkdir()

        spec = importlib.util.spec_from_file_location(
            "exodus_plugin_runner", ROOT / "audit" / "plugins" / "exodus" / "runner.py"
        )
        runner_mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(runner_mod)

        # Direct runner contract exit codes
        for bad_cfg in ("", str(self.root / "absent_cfg.json")):
            with mock.patch.dict(os.environ, {"SECAUDIT_PLUGIN_CONFIG": bad_cfg}):
                with self.assertRaises(SystemExit) as cm:
                    runner_mod._load_plugin_config()
                self.assertEqual(cm.exception.code, 1)

        with mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(self.root / "escape")]), 1)

        with mock.patch.object(EX, "scan_apk", side_effect=EX.ExodusStageError("missing db", outcome="unavailable")), \
             mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 0)

        with mock.patch.object(EX, "scan_apk", side_effect=EX.ExodusStageError("bad apk", outcome="error")), \
             mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 1)

        seen_caps: list[int | None] = []

        def _probe_timeout(*_a, **kw):
            seen_caps.append(kw.get("_timeout_cap"))
            raise EX.ExodusStageError("timed out", outcome="timeout")

        with mock.patch.object(EX, "scan_apk", side_effect=_probe_timeout), \
             mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 124)
        self.assertTrue(seen_caps and seen_caps[0] is not None and seen_caps[0] < int(m["timeout_sec"]))

        # End-to-end real subprocess plugin host execution (ok + ran_no_findings)
        res_ok = PR.run_plugin(m, apk=self.apk, cfg=self._cfg(), workdir=wd)
        self.assertEqual(res_ok["status"], "ok")
        self.assertEqual(res_ok["findings"], 2)
        self.assertTrue((wd / "findings.exodus.json").is_file())

        clean_apk = _make_apk(
            self.root / "clean.apk",
            {"classes.dex": _build_minimal_dex(["Lcom/example/clean/SafeApp;"])},
        )
        wd_clean = self.work / "com.example.clean"
        wd_clean.mkdir()
        res_clean = PR.run_plugin(m, apk=clean_apk, cfg=self._cfg(), workdir=wd_clean)
        self.assertEqual(res_clean["status"], "ran_no_findings")
        self.assertEqual(res_clean["findings"], 0)

        # CLI: `plugins --list`, explicit `plugins --name exodus`, and `all --skip exodus`
        cfg_file = self.root / "cli_cfg.json"
        cfg_file.write_text(json.dumps(self._cfg({"analyzers": {"exodus": {"enabled": False}}})), encoding="utf-8")
        with mock.patch("builtins.print") as mprint:
            self.assertEqual(CLI.main(["plugins", "--list", "--config", str(cfg_file)]), 0)
        listed = "\n".join(str(c.args[0]) for c in mprint.call_args_list if c.args)
        self.assertIn("exodus", listed)

        # Explicit --name exodus overrides enabled=false without mutating global C.CONFIG
        self.assertEqual(
            CLI.main(["plugins", "--name", "exodus", "--apk", str(self.apk), "--config", str(cfg_file)]),
            0,
        )
        self.assertFalse(C.CONFIG["analyzers"]["exodus"]["enabled"])
        wd_cli = C.workdir_for(self.apk, cfg=C.load_config(str(cfg_file)))
        self.assertEqual(C.load_run_manifest(wd_cli)["exodus"]["status"], "ok")

        # `all --skip exodus` omits exodus from run_manifest even when enabled=true
        cfg_file.write_text(json.dumps(self._cfg({"analyzers": {"exodus": {"enabled": True}}})), encoding="utf-8")
        skip_others = [
            "--skip", "inventory", "--skip", "static", "--skip", "apkid",
            "--skip", "osv_scanner", "--skip", "semgrep", "--skip", "androguard",
            "--skip", "rizin", "--skip", "sca", "--skip", "sbom", "--skip", "mobsf",
            "--skip", "dynamic", "--skip", "report",
        ]
        skip_apk = _make_apk(
            self.root / "skip_test.apk",
            {"classes.dex": _build_minimal_dex(["Lcom/appsflyer/AppsFlyerLib;"])},
        )
        self.assertEqual(
            CLI.main(["all", "--apk", str(skip_apk), "--config", str(cfg_file), *skip_others, "--skip", "exodus"]),
            0,
        )
        wd_skip = C.workdir_for(skip_apk, cfg=C.load_config(str(cfg_file)))
        self.assertNotIn("exodus", C.load_run_manifest(wd_skip))

        # `all` without `--skip exodus` runs exodus cleanly
        self.assertEqual(
            CLI.main(["all", "--apk", str(skip_apk), "--config", str(cfg_file), *skip_others]),
            0,
        )
        self.assertEqual(C.load_run_manifest(wd_skip)["exodus"]["status"], "ok")


if __name__ == "__main__":
    unittest.main()
