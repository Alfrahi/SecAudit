"""Static analysis coverage honesty markers tests (caps, skips, and fallbacks)."""
from __future__ import annotations

import json
import os
import re
import subprocess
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

from lib import common as C
from lib import native as NAT
from lib import report as R
from lib import rules_code as RC
from lib import static as S
from lib import static_scan_code as SCN
from lib import static_scan_native as SN


class TestCoverageMarkers(unittest.TestCase):
    """Verify static.json coverage markers and §6 Limitations surfacing."""

    def setUp(self):
        self.old_config = C.CONFIG.copy() if isinstance(C.CONFIG, C.Config) else dict(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work_dir = self.root / "work"
        self.reports_dir = self.root / "reports"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self._env_patch = mock.patch.dict(os.environ, {
            "SECAUDIT_WORK_DIR": str(self.work_dir),
            "SECAUDIT_REPORTS_DIR": str(self.reports_dir),
        })
        self._env_patch.start()

    def tearDown(self):
        self._env_patch.stop()
        C.CONFIG = C.Config(self.old_config)
        self.td.cleanup()

    def test_oversized_resource_tree_and_binary_skips_record_coverage_markers(self):
        ap = self.root / "apktool"
        assets = ap / "assets"
        assets.mkdir(parents=True)
        (assets / "01_nul_blob.txt").write_bytes(b"abc\x00def")
        (assets / "02_oversized_single.txt").write_text("x" * 200, encoding="utf-8")
        (assets / "03_part1.txt").write_text("hello=world\n" + "a" * 60, encoding="utf-8")
        (assets / "04_part2.txt").write_text("other=value\n" + "b" * 60, encoding="utf-8")

        cfg = C.Config({
            "scan": {
                "secrets": {
                    "min_entropy": 3.5,
                    "min_length": 16,
                    "resource_file_max_bytes": 120,
                    "resource_total_max_bytes": 100,
                }
            }
        })
        cov: dict = {"notes": []}
        S.scan_resources(ap, cfg=cfg, coverage=cov)

        res_cov = cov["resource_scan"]
        self.assertEqual(res_cov["binary_skipped"], 1)
        self.assertEqual(res_cov["file_size_skipped"], 1)
        self.assertTrue(res_cov["total_cap_reached"])
        self.assertTrue(any("binary or NUL-byte" in n for n in cov["notes"]))
        self.assertTrue(any("oversized" in n for n in cov["notes"]))
        self.assertTrue(any("total cap" in n for n in cov["notes"]))

        # Render report and confirm §6 Limitations surfaces the notes
        slug = "com.example.rescap"
        app_dir = self.work_dir / slug
        app_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        apk.write_bytes(b"PK\x03\x04dummy")
        (app_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
        C.write_json(app_dir / "inventory.json", {"package": slug, "sha256": "deadbeef"})
        C.write_json(app_dir / "static.json", {"findings": [], "coverage": cov})

        res = R.render_app(apk, cfg=cfg, fmt="markdown")
        md = res.path.read_text(encoding="utf-8")
        self.assertIn("Static coverage limitation:", md)
        self.assertIn("total cap", md)
        self.assertIn("binary or NUL-byte", md)

    def test_native_size_cap_records_coverage_marker(self):
        lib_dir = self.root / "apktool" / "lib" / "arm64-v8a"
        lib_dir.mkdir(parents=True)
        big_so = lib_dir / "libhuge.so"
        big_so.write_bytes(b"\x7fELF")

        real_stat = Path.stat

        def fake_stat(path_obj: Path, *args, **kwargs):
            st = real_stat(path_obj, *args, **kwargs)
            if path_obj.name == "libhuge.so":
                fake = mock.MagicMock(wraps=st)
                fake.st_size = S._NATIVE_MAX_BYTES + 1024
                fake.st_mode = st.st_mode
                return fake
            return st

        cov: dict = {"notes": []}
        with mock.patch.object(Path, "stat", autospec=True, side_effect=fake_stat):
            S.scan_native(self.root / "apktool" / "lib", coverage=cov)

        self.assertEqual(cov["native_scan"]["libraries_total"], 1)
        self.assertEqual(cov["native_scan"]["libraries_scanned"], 0)
        self.assertEqual(cov["native_scan"]["libraries_skipped_cap"], 1)
        self.assertEqual(cov["native_scan"]["skipped_libraries"], ["lib/arm64-v8a/libhuge.so"])
        self.assertTrue(any("libhuge.so" in n for n in cov["notes"]))

    def test_native_read_cap_is_defined_once_by_the_elf_parser(self):
        # The scanner must not carry its own byte cap: one source keeps the
        # pre-launch size check and parse_elf()'s bound identical.
        self.assertEqual(S._NATIVE_MAX_BYTES, NAT.NATIVE_MAX_BYTES)
        self.assertEqual(NAT.DEFAULT_MAX_BYTES, NAT.NATIVE_MAX_BYTES)

    def test_no_native_libraries_states_zero_coverage(self):
        # An APK without bundled native libraries must record that the native
        # scan ran and found nothing, not silently omit the coverage block.
        cov: dict = {"notes": []}
        self.assertEqual(S.scan_native(self.root / "missing-libs", coverage=cov), [])
        self.assertEqual(cov["native_scan"]["libraries_total"], 0)
        self.assertEqual(cov["native_scan"]["libraries_scanned"], 0)
        self.assertTrue(cov["native_scan"]["no_library_dir"])
        self.assertEqual(cov["native_scan"]["max_bytes"], NAT.NATIVE_MAX_BYTES)

        empty_lib = self.root / "apktool" / "lib"
        empty_lib.mkdir(parents=True)
        cov2: dict = {"notes": []}
        self.assertEqual(S.scan_native(empty_lib, coverage=cov2), [])
        self.assertEqual(cov2["native_scan"]["libraries_total"], 0)
        self.assertTrue(cov2["native_scan"]["no_libraries"])
        self.assertEqual(cov2["notes"], [])

    def test_no_native_libraries_honors_disabled_elf_config(self):
        # native.enabled=false must be reflected in the zero-library coverage
        # block too: an absent lib/ tree cannot claim ELF analysis was enabled.
        disabled = C.Config({"native": {"enabled": False}})
        for lib_dir, marker in (
            (self.root / "missing-libs", "no_library_dir"),
            (self.root / "apktool" / "lib", "no_libraries"),
        ):
            if marker == "no_libraries":
                lib_dir.mkdir(parents=True)
            cov: dict = {"notes": []}
            self.assertEqual(S.scan_native(lib_dir, cfg=disabled, coverage=cov), [])
            self.assertTrue(cov["native_scan"][marker])
            self.assertFalse(cov["native_scan"]["elf_enabled"])

    def test_failed_decode_marks_native_library_count_unknown(self):
        # When apktool decode failed, the absence of a lib/ tree proves nothing
        # about the APK's bundled libraries: say so instead of reporting zero.
        lib_dir = self.root / "apktool" / "lib"
        lib_dir.mkdir(parents=True)
        cov: dict = {"notes": [], "decode": "failed"}
        self.assertEqual(S.scan_native(lib_dir, coverage=cov), [])
        self.assertTrue(cov["native_scan"]["libraries_unknown"])
        self.assertTrue(cov["native_scan"]["no_libraries"])
        self.assertTrue(any("decode failed" in n for n in cov["notes"]))

    def test_unreadable_library_never_contributes_elf_findings(self):
        # The bytes are read before ELF analysis, so a library that cannot be
        # read is neither counted as scanned nor able to produce findings whose
        # coverage claims a failed read.
        lib_dir = self.root / "apktool" / "lib" / "arm64-v8a"
        lib_dir.mkdir(parents=True)
        (lib_dir / "libunreadable.so").write_bytes(b"\x7fELF\x02\x01\x01\x00readable")
        cov: dict = {"notes": []}
        real_read = Path.read_bytes

        def fake_read(path_obj: Path, *args, **kwargs):
            if path_obj.name == "libunreadable.so":
                raise OSError("permission denied")
            return real_read(path_obj, *args, **kwargs)

        with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=fake_read):
            findings = S.scan_native(self.root / "apktool" / "lib", coverage=cov)
        self.assertEqual(findings, [])
        self.assertEqual(cov["native_scan"]["read_error_libraries"], ["lib/arm64-v8a/libunreadable.so"])
        self.assertEqual(cov["native_scan"]["libraries_scanned"], 0)
        self.assertEqual(cov["native_scan"]["elf_parsed"], 0)

    def test_native_scan_records_coverage_through_facade_call(self):
        # The production call site passes the coverage sink explicitly, so the
        # native statement is recorded even without the ambient contextvar.
        cov: dict = {"notes": []}
        self.assertEqual(S.scan_native(self.root / "missing-libs", coverage=cov), [])
        self.assertIn("native_scan", cov)

    def test_stat_failure_records_full_in_tree_path(self):
        # A stat() failure must name the library exactly like every other error
        # list: the in-tree path, not an ABI-ambiguous bare name.
        lib_dir = self.root / "apktool" / "lib" / "arm64-v8a"
        lib_dir.mkdir(parents=True)
        (lib_dir / "libstatfail.so").write_bytes(b"\x7fELF")
        cov: dict = {"notes": []}
        real_stat = Path.stat

        def fake_stat(path_obj: Path, *args, **kwargs):
            # Only the scanner's own size check (no follow_symlinks kwarg)
            # fails; rglob's is_file() probe must still succeed so the
            # library is discovered in the first place.
            if path_obj.name == "libstatfail.so" and "follow_symlinks" not in kwargs:
                raise OSError("stat failed")
            return real_stat(path_obj, *args, **kwargs)

        with mock.patch.object(Path, "stat", autospec=True, side_effect=fake_stat):
            self.assertEqual(S.scan_native(self.root / "apktool" / "lib", coverage=cov), [])

        self.assertEqual(cov["native_scan"]["read_error_libraries"], ["lib/arm64-v8a/libstatfail.so"])
        self.assertEqual(cov["native_scan"]["libraries_scanned"], 0)
        self.assertEqual(cov["native_scan"]["elf_parsed"], 0)

    def test_native_parse_error_does_not_abort_scan(self):
        # A single malformed .so (e.g. truncated ELF -> struct.error) must be
        # recorded and skipped, never crash scan_native and drop the other
        # libraries' findings.
        import struct

        lib_dir = self.root / "apktool" / "lib" / "arm64-v8a"
        lib_dir.mkdir(parents=True)
        (lib_dir / "libbad.so").write_bytes(b"\x7fELFbad")
        (lib_dir / "libgood.so").write_bytes(b"\x7fELFgood")

        def fake_parse(path, *args, **kwargs):
            if path.name == "libbad.so":
                raise struct.error("truncated ELF header")
            return None

        cov: dict = {"notes": []}
        with mock.patch.object(S.NAT, "parse_elf", side_effect=fake_parse):
            S.scan_native(self.root / "apktool" / "lib", coverage=cov)

        self.assertEqual(cov["native_scan"]["libraries_total"], 2)
        # A parse failure is recorded but does not abort literal scanning: the
        # malformed library is still counted as scanned.
        self.assertEqual(cov["native_scan"]["libraries_read_errors"], 0)
        self.assertEqual(cov["native_scan"]["libraries_parse_errors"], 1)
        self.assertEqual(cov["native_scan"]["parse_error_libraries"], ["lib/arm64-v8a/libbad.so"])
        self.assertEqual(cov["native_scan"]["libraries_scanned"], 2)
        self.assertEqual(cov["native_scan"]["elf_non_elf"], 1)
        self.assertEqual(cov["native_scan"]["non_elf_libraries"], ["lib/arm64-v8a/libgood.so"])
        self.assertTrue(
            any("could not parse" in n and "lib/arm64-v8a/libbad.so" in n for n in cov["notes"])
        )

    def test_non_elf_so_records_elf_non_elf_and_failed_decode_marks_libraries_unknown(self):
        lib_dir = self.root / "apktool" / "lib" / "armeabi-v7a"
        lib_dir.mkdir(parents=True)
        (lib_dir / "libstub.so").write_bytes(b"NOT_AN_ELF_STUB")

        cov: dict = {"decode": "failed", "notes": []}
        S.scan_native(self.root / "apktool" / "lib", coverage=cov)

        self.assertEqual(cov["native_scan"]["libraries_total"], 1)
        self.assertEqual(cov["native_scan"]["libraries_scanned"], 1)
        self.assertEqual(cov["native_scan"]["elf_parsed"], 0)
        self.assertEqual(cov["native_scan"]["elf_non_elf"], 1)
        self.assertEqual(cov["native_scan"]["non_elf_libraries"], ["lib/armeabi-v7a/libstub.so"])
        self.assertTrue(cov["native_scan"]["libraries_unknown"])
        self.assertTrue(any("non-ELF" in n for n in cov["notes"]))
        self.assertTrue(any("apktool decode failed" in n for n in cov["notes"]))

    def test_partial_decompile_records_coverage_marker(self):
        jadx_bin = self.root / "jadx"
        jadx_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        jadx_out = self.root / "jadx_out"

        def fake_run(cmd, **kwargs):
            src_dir = jadx_out / "sources" / "com" / "example"
            src_dir.mkdir(parents=True, exist_ok=True)
            (src_dir / "Broken.java").write_text(
                "package com.example;\n/*  JADX ERROR: Method load error */\nclass Broken {}\n",
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(cmd, 1, "", "")

        cov: dict = {"notes": []}
        with mock.patch.object(C, "tool", return_value=str(jadx_bin)), \
             mock.patch.object(C, "run", side_effect=fake_run):
            res = S.decompile(self.root / "app.apk", jadx_out, coverage=cov)

        self.assertIsNotNone(res)
        self.assertEqual(cov["decompile"], "partial")
        self.assertEqual(cov["decompile_error_files"], 1)
        self.assertTrue(any("partial decompilation" in n for n in cov["notes"]))

    def test_smali_fallback_records_coverage_marker_and_report_limitation(self):
        apk = self.root / "obfuscated.apk"
        apk.write_bytes(b"PK\x03\x04dummy")
        slug = "com.example.obf"
        app_dir = self.work_dir / slug
        ap_dir = app_dir / "apktool"
        smali_dir = ap_dir / "smali" / "com" / "example"
        smali_dir.mkdir(parents=True)
        (ap_dir / "AndroidManifest.xml").write_text(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.obf">'
            '<application/></manifest>',
            encoding="utf-8",
        )
        (smali_dir / "Main.smali").write_text(".class public Lcom/example/obf/Main;\n", encoding="utf-8")
        (app_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
        C.write_json(app_dir / "inventory.json", {"package": slug, "sha256": "abc", "cert": {"ok": True}})

        def fake_decode(apk_p, outdir, **_kw):
            return ap_dir

        def fake_decompile(apk_p, outdir, **_kw):
            return None

        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile):
            out = S.analyse_apk(apk)

        cov = out["coverage"]
        self.assertEqual(cov["decompile"], "failed")
        self.assertEqual(cov["code_engine"], "smali")
        self.assertEqual(cov["fallback"], "smali")
        self.assertTrue(any("smali" in n for n in cov["notes"]))

        saved = json.loads((app_dir / "static.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["coverage"]["fallback"], "smali")

        rep = R.render_app(apk, fmt="markdown")
        md = rep.path.read_text(encoding="utf-8")
        self.assertIn("Static coverage limitation: jadx produced no Java sources; fell back to smali scan.", md)

    def test_decode_retry_success_updates_decode_coverage_marker(self):
        apk = self.root / "retry.apk"
        apk.write_bytes(b"PK\x03\x04dummy")
        calls = {"n": 0}

        def fake_decode(apk_p, outdir, **_kw):
            calls["n"] += 1
            if calls["n"] == 1:
                return None
            outdir.mkdir(parents=True, exist_ok=True)
            (outdir / "AndroidManifest.xml").write_text(
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.retry">'
                '<application/></manifest>',
                encoding="utf-8",
            )
            return outdir

        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", return_value=None):
            # Pre-seed inventory cert so inventory() is skipped, but package is missing
            (self.work_dir / "retry").mkdir(parents=True, exist_ok=True)
            C.write_json(self.work_dir / "retry" / "inventory.json", {"cert": {"ok": True}, "sha256": "abc"})
            out = S.analyse_apk(apk)

        self.assertEqual(calls["n"], 2)
        self.assertEqual(out["coverage"]["decode"], "ok")

    def test_smali_fallback_and_no_decompile_manifest_no_pinning(self):
        """MANIFEST-NO-PINNING evaluates scanned smali when jadx is absent and stays quiet when no code surface ran."""
        manifest_xml = (
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.pin">'
            '<application/></manifest>'
        )

        # 1. Source-less smali fallback without CertificatePinner -> MANIFEST-NO-PINNING fires.
        apk_unpinned = self.root / "smali_unpinned.apk"
        apk_unpinned.write_bytes(b"PK\x03\x04a")
        wd1 = self.work_dir / "com.example.pin.none"
        ap1 = wd1 / "apktool"
        smali1 = ap1 / "smali" / "com" / "example" / "pin"
        smali1.mkdir(parents=True)
        (ap1 / "AndroidManifest.xml").write_text(manifest_xml, encoding="utf-8")
        (smali1 / "Net.smali").write_text(".class public Lcom/example/pin/Net;\n", encoding="utf-8")
        (wd1 / "apk.path").write_text(str(apk_unpinned.resolve()), encoding="utf-8")
        C.write_json(wd1 / "inventory.json", {"package": "com.example.pin", "sha256": "aaa", "cert": {"schemes": ["v2"]}})
        with mock.patch.object(S, "decode", return_value=ap1), \
             mock.patch.object(S, "decompile", return_value=None):
            out1 = S.analyse_apk(apk_unpinned)
        self.assertIn("MANIFEST-NO-PINNING", {f["rule_id"] for f in out1["findings"]})

        # 2. Source-less smali fallback with app CertificatePinner -> suppressed (positive NET-CERT-PINNING emitted).
        apk_pinned = self.root / "smali_pinned.apk"
        apk_pinned.write_bytes(b"PK\x03\x04b")
        wd2 = self.work_dir / "com.example.pin.ok"
        ap2 = wd2 / "apktool"
        smali2 = ap2 / "smali" / "com" / "example" / "pin"
        smali2.mkdir(parents=True)
        (ap2 / "AndroidManifest.xml").write_text(manifest_xml, encoding="utf-8")
        (smali2 / "PinNet.smali").write_text(
            ".class public Lcom/example/pin/PinNet;\n"
            'const-string v1, "api.example.com"\n'
            'const-string v2, "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="\n'
            "invoke-virtual {v0, v1, v2}, Lokhttp3/CertificatePinner$Builder;->add(Ljava/lang/String;Ljava/lang/String;)Lokhttp3/CertificatePinner$Builder;\n"
            "invoke-virtual {v0}, Lokhttp3/CertificatePinner$Builder;->build()Lokhttp3/CertificatePinner;\n",
            encoding="utf-8",
        )
        (wd2 / "apk.path").write_text(str(apk_pinned.resolve()), encoding="utf-8")
        C.write_json(wd2 / "inventory.json", {"package": "com.example.pin", "sha256": "bbb", "cert": {"schemes": ["v2"]}})
        with mock.patch.object(S, "decode", return_value=ap2), \
             mock.patch.object(S, "decompile", return_value=None):
            out2 = S.analyse_apk(apk_pinned)
        rids2 = {f["rule_id"] for f in out2["findings"]}
        self.assertNotIn("MANIFEST-NO-PINNING", rids2)
        self.assertIn("NET-CERT-PINNING", rids2)

        # 3. static --no-decompile with neither Java sources nor smali trees -> MANIFEST-NO-PINNING never fires.
        apk_nodec = self.root / "nodec.apk"
        apk_nodec.write_bytes(b"PK\x03\x04c")
        wd3 = self.work_dir / "com.example.pin.nodec"
        ap3 = wd3 / "apktool"
        ap3.mkdir(parents=True)
        (ap3 / "AndroidManifest.xml").write_text(manifest_xml, encoding="utf-8")
        (wd3 / "jadx" / "sources").mkdir(parents=True)  # Empty stub dir, zero Java files.
        (wd3 / "apk.path").write_text(str(apk_nodec.resolve()), encoding="utf-8")
        C.write_json(wd3 / "inventory.json", {"package": "com.example.pin", "sha256": "ccc", "cert": {"schemes": ["v2"]}})
        with mock.patch.object(S, "decode", return_value=ap3):
            out3 = S.analyse_apk(apk_nodec, skip_decompile=True)
        self.assertNotIn("MANIFEST-NO-PINNING", {f["rule_id"] for f in out3["findings"]})

    def test_storage_rules_deprecated_sp_and_encrypted_datastore(self):
        """PLAT-ENCRYPTED-SP is deprecated (not positive); Tink/Keystore DataStore earns positive credit; STORE-PLAINTEXT covers all DataStore primitive keys and unencrypted Proto DataStore."""
        self.assertNotIn("PLAT-ENCRYPTED-SP", RC.POSITIVE)
        self.assertNotIn("PLAT-ENCRYPTED-SP", R.POSITIVE_IDS)
        self.assertIn("STORE-ENCRYPTED-DATASTORE", RC.POSITIVE)
        self.assertIn("STORE-ENCRYPTED-DATASTORE", R.POSITIVE_IDS)

        pkg_dir = self.root / "storage_src" / "com" / "demo" / "store"
        pkg_dir.mkdir(parents=True)
        (pkg_dir / "LegacyPrefs.java").write_text(
            "package com.demo.store;\n"
            "import androidx.security.crypto.EncryptedSharedPreferences;\n"
            "class LegacyPrefs { void f(android.content.Context c) throws Exception { EncryptedSharedPreferences.create(\"s\", \"k\", c, null, null); } }\n",
            encoding="utf-8",
        )
        (pkg_dir / "EncryptedSerializer.kt").write_text(
            "package com.demo.store\n"
            "import com.google.crypto.tink.Aead\n"
            "class EncryptedUserSerializer(private val aead: Aead) : Serializer<String> {}\n",
            encoding="utf-8",
        )
        (pkg_dir / "EncryptedStoreProvider.kt").write_text(
            "package com.demo.store\n"
            "class EncryptedStoreProvider {\n"
            "    fun create(s: EncryptedUserSerializer) = DataStoreFactory.create(serializer = s, produceFile = { null })\n"
            "}\n",
            encoding="utf-8",
        )
        (pkg_dir / "PlainDataStore.kt").write_text(
            "package com.demo.store\n"
            "class PlainDataStore {\n"
            "    val pinKey = intPreferencesKey(\"user_pin\")\n"
            "    val expiresKey = longPreferencesKey(\"session_token\")\n"
            "    val biometricKey = booleanPreferencesKey(\"biometric_token\")\n"
            "    val balanceKey = floatPreferencesKey(\"account_balance\")\n"
            "    val limitKey = doublePreferencesKey(\"card_limit\")\n"
            "    val countNoise = intPreferencesKey(\"pin_retry_count\")\n"
            "    val tsNoise = longPreferencesKey(\"token_expires_ts\")\n"
            "    val spinnerNoise = intPreferencesKey(\"spinner_index\")\n"
            "    val proto = DataStoreFactory.create(serializer = PlainProtoSerializer, produceFile = { null })\n"
            "}\n",
            encoding="utf-8",
        )

        findings = S.scan_code(self.root / "storage_src", app_package="com.demo.store")
        by_id = {f.rule_id: f for f in findings}

        self.assertIn("PLAT-ENCRYPTED-SP", by_id)
        sp_f = by_id["PLAT-ENCRYPTED-SP"]
        self.assertEqual(sp_f.severity, "info")
        self.assertFalse(sp_f.extra.get("positive"))
        self.assertIn("deprecated", (sp_f.title + sp_f.description + sp_f.remediation).lower())

        self.assertIn("STORE-ENCRYPTED-DATASTORE", by_id)
        ds_pos = by_id["STORE-ENCRYPTED-DATASTORE"]
        self.assertEqual(ds_pos.severity, "info")
        self.assertTrue(ds_pos.extra.get("positive"))

        self.assertIn("STORE-PLAINTEXT", by_id)
        pt = by_id["STORE-PLAINTEXT"]
        pt_files_lines = {(loc["file"], loc.get("snippet", "")) for loc in pt.extra["locations"]}
        # Multi-file EncryptedUserSerializer protects EncryptedStoreProvider (must NOT appear as plaintext)
        self.assertFalse(any("EncryptedStoreProvider.kt" in fl for fl, _ in pt_files_lines))
        # PlainDataStore should trigger for the 5 sensitive primitive keys + unencrypted DataStoreFactory.create (6 occurrences)
        plain_hits = [s for fl, s in pt_files_lines if "PlainDataStore.kt" in fl]
        self.assertEqual(len(plain_hits), 6)
        joined = "\n".join(plain_hits)
        self.assertNotIn("pin_retry_count", joined)
        self.assertNotIn("token_expires_ts", joined)
        self.assertNotIn("spinner_index", joined)

    def test_unrelated_crypto_does_not_encrypt_datastore_by_association(self):
        """A Tink/Keystore reference in one class of a file must not encrypt a
        plaintext DataStore declared in another class of the same file, and a
        plaintext serializer in a Tink-importing file stays plaintext; a
        serializer whose own declaration uses Tink still earns the credit."""
        pkg_dir = self.root / "assoc_src" / "com" / "demo" / "assoc"
        pkg_dir.mkdir(parents=True)
        (pkg_dir / "MixedStore.kt").write_text(
            "package com.demo.assoc\n"
            "import com.google.crypto.tink.Aead\n"
            "class CryptoHelper {\n"
            "    lateinit var aead: Aead\n"
            "}\n"
            "\n"
            "class PlainPrefsSerializer : Serializer<String> {\n"
            "    override suspend fun readFrom(input: InputStream): String = input.readBytes().decodeToString()\n"
            "    override suspend fun writeTo(t: String, output: OutputStream) { output.write(t.toByteArray()) }\n"
            "}\n"
            "\n"
            "class PlainStore {\n"
            "    val ds = DataStoreFactory.create(serializer = PlainPrefsSerializer, produceFile = { null })\n"
            "}\n",
            encoding="utf-8",
        )
        findings = S.scan_code(pkg_dir, app_package="com.demo.assoc")
        plaintext = [f for f in findings if f.rule_id == "STORE-PLAINTEXT"]
        store_files = [f.location for f in plaintext if "MixedStore.kt" in f.location]
        self.assertTrue(store_files, "plaintext DataStore hidden by an unrelated Tink reference")
        self.assertNotIn("STORE-ENCRYPTED-DATASTORE", {f.rule_id for f in findings})

        # The same DataStore with a serializer that itself references Tink
        # (import attached to its declaration) is the secure negative.
        (pkg_dir / "SecureStore.kt").write_text(
            "package com.demo.assoc\n"
            "import com.google.crypto.tink.Aead\n"
            "class SecurePrefsSerializer(private val aead: Aead) : Serializer<String> {\n"
            "    override suspend fun readFrom(input: InputStream): String = String(aead.decrypt(input.readBytes()))\n"
            "    override suspend fun writeTo(t: String, output: OutputStream) { output.write(aead.encrypt(t.toByteArray())) }\n"
            "}\n"
            "\n"
            "class SecureStore {\n"
            "    val ds = DataStoreFactory.create(serializer = SecurePrefsSerializer, produceFile = { null })\n"
            "}\n",
            encoding="utf-8",
        )
        findings = S.scan_code(pkg_dir, app_package="com.demo.assoc")
        secure_store = [f for f in findings if f.rule_id == "STORE-ENCRYPTED-DATASTORE"]
        self.assertTrue(secure_store, "Tink-backed serializer must earn the encrypted DataStore credit")
        plaintext_secure = [f for f in findings if f.rule_id == "STORE-PLAINTEXT"
                            and "SecureStore.kt" in f.location]
        self.assertFalse(plaintext_secure, "secure DataStore must not be reported as plaintext")

    def test_backup_rules_modulation_never_raises_the_not_declared_context(self):
        """The backup-rules annotation appends its verdict to every
        android:allowBackup finding, but only the explicit true (medium) may
        drop to low when the rules harden the transports; the informational
        not-declared context stays informational."""
        manifest_xml = (
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.bk">'
            '<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>'
            "<application{attrs}/></manifest>"
        )
        rules_xml = (
            "<data-extraction-rules>"
            '<cloud-backup><include domain="database" path="app.db"/></cloud-backup>'
            '<device-transfer><include domain="sharedpref" path="."/></device-transfer>'
            "</data-extraction-rules>"
        )
        variants = {}
        for name, attrs in (
            ("omitted", ' android:dataExtractionRules="@xml/extract_rules"'),
            ("explicit", ' android:allowBackup="true" android:dataExtractionRules="@xml/extract_rules"'),
        ):
            apk = self.root / f"bk_{name}.apk"
            apk.write_bytes(b"PK\x03\x04bk")
            wd = self.work_dir / f"com.example.bk.{name}"
            ap = wd / "apktool"
            (ap / "res" / "xml").mkdir(parents=True)
            (ap / "AndroidManifest.xml").write_text(
                manifest_xml.format(attrs=attrs)
                .replace('package="com.example.bk"', f'package="com.example.bk.{name}"'),
                encoding="utf-8",
            )
            (ap / "res" / "xml" / "extract_rules.xml").write_text(rules_xml, encoding="utf-8")
            (wd / "jadx" / "sources").mkdir(parents=True)
            (wd / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            C.write_json(wd / "inventory.json", {
                "package": f"com.example.bk.{name}", "sha256": f"hash-{name}",
                "cert": {"schemes": ["v2"]}, "badging": {},
            })
            variants[name] = apk

        out_omitted = S.analyse_apk(variants["omitted"], skip_decompile=True)
        omitted = [f for f in out_omitted["findings"] if f["rule_id"] == "MANIFEST-ALLOWBACKUP"]
        self.assertEqual(len(omitted), 1)
        self.assertEqual(omitted[0]["severity"], "info")
        self.assertEqual(omitted[0]["confidence"], "potential")
        self.assertTrue(omitted[0]["backup_exclusions_configured"])
        self.assertIn("backup restricted to an <include> allowlist", omitted[0]["evidence"])

        out_explicit = S.analyse_apk(variants["explicit"], skip_decompile=True)
        explicit = [f for f in out_explicit["findings"] if f["rule_id"] == "MANIFEST-ALLOWBACKUP"]
        self.assertEqual(len(explicit), 1)
        self.assertEqual(explicit[0]["severity"], "low")
        self.assertEqual(explicit[0]["confidence"], "confirmed")
        self.assertTrue(explicit[0]["backup_exclusions_configured"])

    def test_modern_ipc_target_sdk_gating(self):
        """IPC-PENDING-UNSAFE-IMPLICIT (34+) and IPC-UNTYPED-PARCELABLE (33+) respect min_target_sdk and safe overloads."""
        src_dir = self.root / "ipc_modern" / "com" / "demo" / "ipc"
        src_dir.mkdir(parents=True)
        (src_dir / "ModernIpc.java").write_text(
            "package com.demo.ipc;\n"
            "import android.app.PendingIntent;\n"
            "import android.content.Intent;\n"
            "import android.os.Build;\n"
            "class ModernIpc {\n"
            "    void unsafePi(android.content.Context ctx, Intent i) {\n"
            "        PendingIntent.getBroadcast(ctx, 1, i, PendingIntent.FLAG_MUTABLE | PendingIntent.FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT);\n"
            "    }\n"
            "    void legacyParcelable(Intent i) {\n"
            "        Intent next = i.getParcelableExtra(\"target\");\n"
            "    }\n"
            "    void wrongSdk32Guard(Intent i) {\n"
            "        if (Build.VERSION.SDK_INT >= 32) {\n"
            "            Intent fake = i.getParcelableExtra(\"k32\", Intent.class);\n"
            "        } else {\n"
            "            Intent unguarded32 = i.getParcelableExtra(\"k32\");\n"
            "        }\n"
            "    }\n"
            "    void safeTypedAndGuarded(Intent i) {\n"
            "        Intent typed = i.getParcelableExtra(\"target\", Intent.class);\n"
            "        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {\n"
            "            Intent ok = i.getParcelableExtra(\"compat\", Intent.class);\n"
            "        } else {\n"
            "            Intent legacyOk = i.getParcelableExtra(\"compat\");\n"
            "        }\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        (src_dir / "KotlinIpc.kt").write_text(
            "package com.demo.ipc\n"
            "import android.content.Intent\n"
            "import android.os.Build\n"
            "class KotlinIpc {\n"
            "    fun safeKt(i: Intent): Intent? {\n"
            "        return if (Build.VERSION.SDK_INT >= 33) {\n"
            "            i.getParcelableExtra<Intent>(\"kt_compat\", Intent::class.java)\n"
            "        } else {\n"
            "            i.getParcelableExtra<Intent>(\"kt_compat\")\n"
            "        }\n"
            "    }\n"
            "    fun unsafeKt(i: Intent): Intent? = i.getParcelableExtra<Intent>(\"kt_single\")\n"
            "}\n",
            encoding="utf-8",
        )
        root_tree = self.root / "ipc_modern"
        ids_32 = {f.rule_id for f in S.scan_code(root_tree, target_sdk=32, app_package="com.demo.ipc")}
        self.assertNotIn("IPC-UNTYPED-PARCELABLE", ids_32)
        self.assertNotIn("IPC-PENDING-UNSAFE-IMPLICIT", ids_32)

        ids_33 = {f.rule_id for f in S.scan_code(root_tree, target_sdk=33, app_package="com.demo.ipc")}
        self.assertIn("IPC-UNTYPED-PARCELABLE", ids_33)
        self.assertNotIn("IPC-PENDING-UNSAFE-IMPLICIT", ids_33)

        f34 = {f.rule_id: f for f in S.scan_code(root_tree, target_sdk=34, app_package="com.demo.ipc")}
        self.assertIn("IPC-UNTYPED-PARCELABLE", f34)
        self.assertIn("IPC-PENDING-UNSAFE-IMPLICIT", f34)
        # Fires for legacyParcelable, wrongSdk32Guard (>=32 does not suppress), and Kotlin unsafeKt (1-arg).
        self.assertEqual(f34["IPC-UNTYPED-PARCELABLE"].extra.get("occurrences"), 3)
        snips = "\n".join(loc.get("snippet", "") for loc in f34["IPC-UNTYPED-PARCELABLE"].extra["locations"])
        self.assertIn("k32", snips)
        self.assertIn("kt_single", snips)
        self.assertNotIn("kt_compat", snips)

    def test_web_content_access_reports_multiple_untrusted_sites_per_file(self):
        """WEB-CONTENT-ACCESS captures every untrusted load site when a file hosts multiple WebViews."""
        src_dir = self.root / "multi_wv" / "com" / "demo" / "wv"
        src_dir.mkdir(parents=True)
        (src_dir / "MultiWebViews.java").write_text(
            "package com.demo.wv;\n"
            "import android.webkit.WebView;\n"
            "class MultiWebViews {\n"
            "    void loadFirst(WebView wv1) {\n"
            "        wv1.loadUrl(\"https://first.example/a\");\n"
            "    }\n"
            "    void loadSecond(WebView wv2) {\n"
            "        wv2.loadUrl(\"https://second.example/b\");\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        findings = {f.rule_id: f for f in S.scan_code(self.root / "multi_wv", app_package="com.demo.wv")}
        self.assertIn("WEB-CONTENT-ACCESS", findings)
        ca = findings["WEB-CONTENT-ACCESS"]
        self.assertEqual(ca.extra.get("occurrences"), 2)
        self.assertEqual(len(ca.extra.get("locations") or []), 2)


class TestScanLoopDeadlineCancellation(unittest.TestCase):
    """Long scan loops check the stage deadline between units, not per run."""

    def setUp(self):
        self.old_config = C.CONFIG.copy() if isinstance(C.CONFIG, C.Config) else dict(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)

    def tearDown(self):
        C.CONFIG = C.Config(self.old_config)
        self.td.cleanup()

    def test_scan_code_deadline_stops_between_files_and_keeps_partial_findings(self):
        src = self.root / "src" / "com" / "example"
        src.mkdir(parents=True)
        for i in range(1, 6):
            finding = (
                'import javax.crypto.Cipher;\n'
                'class F { void c() throws Exception { Cipher.getInstance("AES/ECB/PKCS5Padding"); } }\n'
                if i in (1, 5) else "class F {}\n"
            )
            (src / f"F{i}.java").write_text(f"package com.example;\n{finding}", encoding="utf-8")
        clock = {"now": 1000.0}

        def fake_monotonic():
            clock["now"] += 1.0
            return clock["now"]

        # The read loop spends one check per file; the rule pass spends two
        # (heartbeat + expiry) per file.  A 12-second budget crosses its
        # deadline part-way through the rule pass, after file 3.
        dl = C.StageDeadline(budget=12.0, at=1012.0)
        cov: dict = {}
        with mock.patch("time.monotonic", side_effect=fake_monotonic):
            findings = S.scan_code(self.root / "src", cfg=C.Config({}), coverage=cov, deadline=dl)

        self.assertTrue(str(cov.get("interrupted") or "").startswith(
            "stage deadline exceeded while scanning decompiled sources"))
        self.assertTrue(any("stopped early" in str(n) for n in cov.get("notes", []))
                        if cov.get("notes") else True)
        located = {ln.get("file", "") for f in findings for ln in (f.extra.get("locations") or [])}
        self.assertTrue(any("F1.java" in p for p in located), located)
        self.assertFalse(any("F5.java" in p for p in located),
                         "a file after the deadline must not be scanned")

    def test_scan_native_deadline_stops_between_libraries_and_records_the_cut(self):
        lib_dir = self.root / "lib" / "arm64-v8a"
        lib_dir.mkdir(parents=True)
        for i in range(4):
            (lib_dir / f"libf{i}.so").write_bytes(b"\x7fELF" + b"\x00" * 64 + b"payload-string-marker")
        clock = {"now": 1000.0}

        def fake_monotonic():
            clock["now"] += 1.0
            return clock["now"]

        dl = C.StageDeadline(budget=3.0, at=1003.0)
        cov: dict = {}
        with mock.patch("time.monotonic", side_effect=fake_monotonic):
            S.scan_native(lib_dir.parent, cfg=C.Config({}), coverage=cov, deadline=dl)

        native = cov["native_scan"]
        self.assertEqual(native["libraries_total"], 4)
        self.assertLess(native["libraries_scanned"], 4)
        self.assertEqual(
            native["libraries_unscanned_deadline"],
            4 - native["libraries_scanned"] - native["libraries_skipped_cap"]
            - native["libraries_read_errors"],
        )
        self.assertTrue(str(cov.get("interrupted") or "").startswith(
            "stage deadline exceeded while scanning native libraries"))


class TestNativeStringOccurrencePrecision(unittest.TestCase):
    """Multiple rule matches inside one native string keep distinct evidence."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.lib_dir = Path(self.td.name) / "lib" / "arm64-v8a"
        self.lib_dir.mkdir(parents=True)

    def tearDown(self):
        self.td.cleanup()

    def test_multiple_matches_in_one_string_preserve_occurrences(self):
        # One printable string run carrying two distinct cleartext endpoints
        # counts two occurrences, each with its own evidence fragment.  A
        # fragment repeated verbatim within the same run counts once (it adds
        # no distinct evidence) and, as the run's only distinct match, keeps
        # rendering the full string.
        payload = (
            b"\x7fELF"
            b"http://one.example.org/a and http://two.example.org/b\x00"
            b"http://dup.example.org/x plus http://dup.example.org/x\x00"
        )
        (self.lib_dir / "libmulti.so").write_bytes(payload)
        findings = S.scan_native(self.lib_dir)
        matched = [f for f in findings if f.rule_id == "NATIVE-CLEARTEXT"]
        self.assertEqual(len(matched), 1)
        f = matched[0]
        self.assertEqual(f.extra["occurrences"], 3)
        locs = f.extra["locations"]
        self.assertEqual(len(locs), 3)
        snippets = {ln["snippet"] for ln in locs}
        self.assertEqual(
            snippets,
            {
                "http://one.example.org",
                "http://two.example.org",
                "http://dup.example.org/x plus http://dup.example.org/x",
            },
        )

    def test_single_match_keeps_full_string_snippet(self):
        # A string that matches exactly once keeps rendering the whole string
        # as its evidence, unchanged from the pre-occurrence behavior.
        (self.lib_dir / "libsingle.so").write_bytes(
            b"\x7fELF\x00http://solo.example.org/only-path\x00"
        )
        findings = S.scan_native(self.lib_dir)
        matched = [f for f in findings if f.rule_id == "NATIVE-CLEARTEXT"]
        self.assertEqual(len(matched), 1)
        f = matched[0]
        self.assertEqual(f.extra["occurrences"], 1)
        self.assertEqual(f.extra["locations"][0]["snippet"], "http://solo.example.org/only-path")
        self.assertEqual(f.snippet, "http://solo.example.org/only-path")

    def test_oversized_match_run_counts_every_occurrence_with_bounded_evidence(self):
        # A single printable run carrying more distinct matches than the
        # per-string evidence bound records the first fragments individually
        # and the remainder as one aggregate entry, while occurrences stays
        # the exact match count.
        run = b" ".join(f"http://h{i}.example.org".encode("ascii") for i in range(70))
        (self.lib_dir / "libflood.so").write_bytes(b"\x7fELF\x00" + run + b"\x00")
        cfg = C.Config({"report": {"evidence_locations": 200}})
        findings = S.scan_native(self.lib_dir, cfg=cfg)
        matched = [f for f in findings if f.rule_id == "NATIVE-CLEARTEXT"]
        self.assertEqual(len(matched), 1)
        f = matched[0]
        self.assertEqual(f.extra["occurrences"], 70)
        # 64 fragment entries + 1 aggregate entry for the remaining 6.
        self.assertEqual(len(f.extra["locations"]), SN._MAX_MATCH_ENTRIES_PER_STRING + 1)
        self.assertIn("70 literal(s)", f.evidence)
        self.assertFalse(f.extra["locations_truncated"])
        # The aggregate entry renders the shared run string, not a fragment.
        self.assertTrue(
            f.extra["locations"][-1]["snippet"].startswith("http://h0.example.org"),
            f.extra["locations"][-1],
        )


class TestToolOutputLogRedaction(unittest.TestCase):
    """Tool stderr/stdout reaches warnings masked, and parsers keep raw bytes."""

    def setUp(self):
        self.old_config = C.CONFIG.copy() if isinstance(C.CONFIG, C.Config) else dict(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.token = "ghp_" + "A" * 30

    def tearDown(self):
        C.CONFIG = C.Config(self.old_config)
        self.td.cleanup()

    def test_apktool_failure_stderr_is_masked_in_the_warning(self):
        fake_jar = self.root / "apktool.jar"
        fake_jar.write_bytes(b"jar")
        stderr = f"brut: ExceptionHmm leaked {self.token} at line 1"
        warns: list[str] = []
        with mock.patch.object(C, "tool", return_value=str(fake_jar)), \
             mock.patch.object(C, "java_bin", return_value="java"), \
             mock.patch.object(C, "run", return_value=subprocess.CompletedProcess(["java"], 1, "", stderr)), \
             mock.patch.object(C, "warn", side_effect=lambda msg, **kw: warns.append(str(msg))):
            rc = S.decode(self.root / "x.apk", self.root / "out", cfg=C.Config({}))
        self.assertIsNone(rc)
        self.assertTrue(warns)
        self.assertIn("[REDACTED]", warns[0])
        self.assertNotIn(self.token, warns[0])

    def test_jadx_failure_stderr_is_masked_but_the_returned_process_stays_raw(self):
        fake_jadx = self.root / "jadx"
        fake_jadx.write_bytes(b"bin")
        stderr = f"ERROR: cannot load dex, token {self.token}"
        warns: list[str] = []
        raw = subprocess.CompletedProcess(["jadx"], 1, "", stderr)
        with mock.patch.object(C, "tool", return_value=str(fake_jadx)), \
             mock.patch.object(C, "run", return_value=raw), \
             mock.patch.object(C, "warn", side_effect=lambda msg, **kw: warns.append(str(msg))):
            rc = S.decompile(self.root / "x.apk", self.root / "out", cfg=C.Config({}))
        self.assertIsNone(rc)
        self.assertTrue(warns)
        self.assertIn("[REDACTED]", warns[0])
        self.assertNotIn(self.token, warns[0])
        # The process object the mock handed back is untouched: parser-facing
        # consumers of exec.run output keep the raw bytes.
        self.assertEqual(raw.stderr, stderr)

    def test_jadx_error_markers_still_drive_partial_coverage(self):
        # Raw output remains usable: the decompilation-error detection reads
        # the tool output (which in a real run may embed secrets) and the
        # partial-coverage marker still lands.
        fake_jadx = self.root / "jadx2"
        fake_jadx.write_bytes(b"bin")
        outdir = self.root / "jout"
        srcdir = outdir / "sources" / "com" / "example"
        srcdir.mkdir(parents=True)
        (srcdir / "Broken.java").write_text(
            "package com.example;\n/* JADX ERROR: Method load error */\nclass Broken {}\n",
            encoding="utf-8")
        cov: dict = {}
        with mock.patch.object(C, "tool", return_value=str(fake_jadx)), \
             mock.patch.object(C, "run", return_value=subprocess.CompletedProcess(
                 ["jadx"], 0, "", "finished with errors")):
            rc = S.decompile(self.root / "x.apk", outdir, cfg=C.Config({}), coverage=cov)
        self.assertIsNotNone(rc)
        self.assertEqual(cov["decompile"], "partial")
        self.assertGreaterEqual(cov["decompile_error_files"], 1)


class TestStaticAstHelpers(unittest.TestCase):
    """Iterative structural parsing bounds, line mapping, and assignment extraction."""

    def test_balanced_delimiters_ignore_comments_strings_and_text_blocks(self):
        from lib import static_ast as SAST

        src = (
            "void f() {\n"
            '    String s = "} } }";\n'
            "    char c = '}';\n"
            '    String tb = """\n'
            "        }}} {{{\n"
            '    """;\n'
            "    // }\n"
            "    /* } } */\n"
            "}\n"
            "void g() {}\n"
        )
        open_pos = src.index("{")
        span = SAST.extract_balanced_brace(src, open_pos)
        self.assertIsNotNone(span)
        assert span is not None
        self.assertFalse(span.truncated)
        self.assertFalse(span.depth_exceeded)
        self.assertEqual(SAST.line_number_at(src, span.close_pos), 9)
        self.assertIn("void g()", src[span.close_pos + 1:])

        deep = "{" * 12 + "}" * 12
        d_span = SAST.extract_balanced_brace(deep, 0, max_depth=8)
        self.assertIsNotNone(d_span)
        assert d_span is not None
        self.assertTrue(d_span.depth_exceeded)
        self.assertEqual(d_span.close_pos, -1)

        long_block = "{" + "x" * 200 + "}"
        t_span = SAST.extract_balanced_brace(long_block, 0, max_scan=50)
        self.assertIsNotNone(t_span)
        assert t_span is not None
        self.assertTrue(t_span.truncated)
        self.assertEqual(t_span.close_pos, -1)

    def test_extract_method_body_and_enclosing_method(self):
        from lib import static_ast as SAST

        java = (
            "class A {\n"
            "    public void check(List<Map<String, Object>> items, String a) throws IOException {\n"
            "        if (items != null) {\n"
            "            int x = 1;\n"
            "        }\n"
            "    }\n"
            "    void abs();\n"
            "}\n"
        )
        m_span = SAST.extract_method_body(java, java.index("check("))
        self.assertIsNotNone(m_span)
        assert m_span is not None
        self.assertEqual((m_span.start_line, m_span.end_line), (2, 6))
        params = SAST.extract_param_list(java, m_span.params_start - 1)
        self.assertEqual(params, ["List<Map<String, Object>> items", "String a"])
        self.assertIsNone(SAST.extract_method_body(java, java.index("abs(")))

        enc = SAST.extract_enclosing_method(java, java.index("int x = 1"))
        self.assertIsNotNone(enc)
        assert enc is not None
        self.assertEqual(enc.name, "check")

        kt = "override fun verify(host: String, session: SSLSession): Boolean = true\n"
        kt_span = SAST.extract_method_body(kt, kt.index("verify("), allow_expression_body=True)
        self.assertIsNotNone(kt_span)
        assert kt_span is not None
        self.assertTrue(kt_span.is_expression_body)
        self.assertEqual(kt[kt_span.body_start:kt_span.body_end], "true")

    def test_extract_assignments_multiline_kotlin_and_nested_skip(self):
        from lib import static_ast as SAST

        code = (
            "class A {\n"
            "    void f(boolean cond) {\n"
            "        byte[] iv = {\n"
            "            1, 2, 3,\n"
            "            4, 5, 6\n"
            "        };\n"
            "        if (cond == true) {\n"
            "            val first = getVal()\n"
            "            val second = first.trim()\n"
            "        } else other = fallback\n"
            "        new Runnable() {\n"
            "            public void run() {\n"
            "                int innerOnly = 9;\n"
            "            }\n"
            "        };\n"
            "    }\n"
            "}\n"
        )
        m_span = SAST.extract_method_body(code, code.index("f("))
        assert m_span is not None
        assigns = SAST.extract_assignments(
            code, m_span.body_start, m_span.body_end, skip_nested_types=True,
        )
        by_target = {a.target: a for a in assigns}
        self.assertIn("iv", by_target)
        self.assertTrue(by_target["iv"].is_declaration)
        self.assertIn("first", by_target)
        self.assertIn("second", by_target)
        self.assertIn("other", by_target)
        self.assertEqual(by_target["other"].depth, 1)
        self.assertEqual(by_target["other"].scope_end, by_target["other"].end)
        self.assertEqual(by_target["other"].lhs_text, "other")
        self.assertFalse(by_target["other"].is_declaration)
        self.assertNotIn("innerOnly", by_target)
        self.assertEqual(by_target["iv"].line, 3)

    def test_extract_assignments_preserves_string_literals_c_arrays_and_rejects_ternary(self):
        from lib import static_ast as SAST

        code = (
            'String b = "hello " + a;\n'
            'String c = a + " suffix";\n'
            'String d = "only";\n'
            "final byte iv[] = {1, 2, 3};\n"
            "a == b ? c : d = 1;\n"
            "label: x = 2;\n"
            "p = q = new byte[]{1, 2, 3};\n"
            "String m1 = x1, m2 = x2;\n"
        )
        assigns = SAST.extract_assignments(code)
        by_target = {a.target: a for a in assigns}
        self.assertEqual(by_target["b"].expr, '"hello " + a')
        self.assertEqual(by_target["c"].expr, 'a + " suffix"')
        self.assertEqual(by_target["d"].expr, '"only"')
        self.assertIn("iv", by_target)
        self.assertTrue(by_target["iv"].is_declaration)
        self.assertIn("p", by_target)
        self.assertIn("q", by_target)
        self.assertEqual(by_target["q"].expr, "new byte[]{1, 2, 3}")
        self.assertIn("m1", by_target)
        self.assertIn("m2", by_target)
        self.assertNotIn("x", by_target)
        self.assertNotIn("d = 1", [a.expr for a in assigns])

        kt_call = "fun f() {\n    checkServerTrusted(c, a)\n    if (x) { log() }\n}\n"
        self.assertIsNone(SAST.extract_method_body(kt_call, kt_call.index("checkServerTrusted(")))

        multiline_sig = (
            "class A {\n"
            "    public void myMethod(\n"
            "        String a,\n"
            "        String b\n"
            "    ) {\n"
            "        int z = 1;\n"
            "    }\n"
            "}\n"
        )
        enc = SAST.extract_enclosing_method(multiline_sig, multiline_sig.index("int z = 1"))
        assert enc is not None
        self.assertEqual(enc.start_line, 2)

        # Comparison operators, unrelated next-line statements, and postfix ops.
        self.assertIsNone(SAST.extract_method_body("verify(h, s) == true", 0, allow_expression_body=True))
        self.assertIsNone(SAST.extract_method_body("verify(h, s) != true", 0, allow_expression_body=True))
        self.assertIsNone(SAST.extract_method_body("verify(h, s)\n    x = true", 0, allow_expression_body=True))
        self.assertIsNone(
            SAST.extract_method_body(
                "checkServerTrusted(c, a)\nsynchronized(lock) { log(); }",
                0,
                allow_expression_body=True,
            )
        )
        kt_bang = "override fun verify(h: String, s: SSLSession): Boolean = true!!\nfun other() = false\n"
        kt_b_span = SAST.extract_method_body(kt_bang, kt_bang.index("verify("), allow_expression_body=True)
        assert kt_b_span is not None
        self.assertEqual(kt_bang[kt_b_span.body_start:kt_b_span.body_end], "true!!")

        post = SAST.extract_assignments("var a = x++\nvar b = a\n")
        self.assertEqual([(a.target, a.expr) for a in post], [("a", "x++"), ("b", "a")])

        # Unclosed overflow region reaches EOF cleanly.
        unclosed = "class X { " + "if (true) { " * 10
        sidx = SAST.build_scope_index(unclosed, max_depth=4)
        self.assertTrue(sidx.overflow_regions)

        # Long comment/whitespace gap before continuation operator.
        long_gap = (
            "override fun verify(h: String, s: SSLSession): Boolean = true\n"
            + (" " * 70)
            + "// " + ("comment " * 10) + "\n"
            + "    == checkHost(h)\n"
        )
        _, blanked_gap = SAST.prepare_views(long_gap)
        g_span = SAST.extract_method_body(long_gap, long_gap.index("verify("), allow_expression_body=True)
        assert g_span is not None
        self.assertIn("checkHost(h)", blanked_gap[g_span.body_start:g_span.body_end])

        # Skipped bodies do not flush their trailing statement on closing `}`.
        for snippet in (
            "val fn = { x = 1 }",
            "val fn = {\n    val x = 1\n}",
            "class Inner { val x = 1 }",
        ):
            self.assertNotIn("x", [a.target for a in SAST.extract_assignments(snippet, skip_nested_types=True)])

        # Nested anonymous class inside array initializer stays balanced.
        arr_anon = "Object[] a = { new Runnable() { public void run() { int q = 1; } } };\n"
        self.assertEqual([a.target for a in SAST.extract_assignments(arr_anon, skip_nested_types=True)], ["a"])
        self.assertEqual([a.target for a in SAST.extract_assignments(arr_anon, skip_nested_types=False)], ["a"])

        # Multi-declarator C-style arrays, Kotlin raw text blocks, and use-site decls.
        c_multi = SAST.extract_assignments("byte a[] = {1,2,3}, b[] = {4,5,6};")
        self.assertEqual([a.target for a in c_multi], ["a", "b"])
        tb = SAST.extract_assignments('val a = """\nhello\n"""\nval b = tainted\n')
        self.assertEqual([(a.target, a.expr) for a in tb], [("a", '"""\nhello\n"""'), ("b", "tainted")])
        use_site_lhs = SAST._parse_assignment_lhs("@param:NonNull val x: String")
        self.assertEqual(use_site_lhs, ("x", True))

        # Escaped triple-quotes inside text block do not terminate early.
        esc_tb = 'String tb = """\n    \\"""\n    String b = a;\n""";\nString c = a;\n'
        self.assertEqual([a.target for a in SAST.extract_assignments(esc_tb)], ["tb", "c"])

        # Indexed trailing lambda is skipped under skip_nested_types=True and not treated as array init.
        idx_lam = "void f() { h[0] { val iv = 1 } }"
        self.assertEqual(SAST.extract_assignments(idx_lam, skip_nested_types=True), [])

        # Case label with ternary `:` and nested annotation / function return types.
        self.assertEqual(
            [a.target for a in SAST.extract_assignments("switch (k) { case true ? 1 : 2: byte[] a = {1,2}; }")],
            ["a"],
        )
        kt_ann_fn = "fun f(x: String): @Ann(a = B(1)) String = x\n"
        self.assertIsNotNone(SAST.extract_method_body(kt_ann_fn, kt_ann_fn.index("f("), allow_expression_body=True))
        kt_fn_ret = "fun f(x: String): (Int) -> String = { x }\n"
        self.assertIsNotNone(SAST.extract_method_body(kt_fn_ret, kt_fn_ret.index("f("), allow_expression_body=True))
        self.assertEqual(SAST._parse_assignment_lhs("@Ann(inner = Inner(1)) byte[] iv"), ("iv", True))
        self.assertEqual(SAST._parse_assignment_lhs("@Ann(inner = Inner(1)) val iv"), ("iv", True))

        # Call-arg lambdas inside switch/when do not leak when skip_nested_types=True.
        sw_arg = "void f(int k) { switch (k) { case 1: run(() -> { int leaked = 1; }); break; } }"
        self.assertEqual(SAST.extract_assignments(sw_arg, skip_nested_types=True), [])

        # Generic multi-declarator and wildcard/inner-class array initializers.
        gen_multi = SAST.extract_assignments("Map<String, Integer> m2 = wrap(x), m3 = wrap(y);")
        self.assertEqual([(a.target, a.expr) for a in gen_multi], [("m2", "wrap(x)"), ("m3", "wrap(y)")])
        self.assertTrue(SAST._ends_with_new_array("new Map.Entry<?, ?>[]"))
        self.assertTrue(SAST._ends_with_new_array("new Outer$Inner[]"))
        self.assertFalse(SAST._ends_with_new_array("handlers[0]"))

        # Indexed trailing lambda with body statement is skipped; Kotlin advanced return types parse.
        self.assertEqual(
            SAST.extract_assignments("void f() { handlers[0] { return false } }", skip_nested_types=True),
            [],
        )
        for sig in (
            "fun f(): suspend () -> Unit = { }\n",
            "fun f(): ((Int) -> Unit)? = null\n",
            "fun f(): String.() -> Unit = { }\n",
            "fun f(): () -> () -> Unit = { { } }\n",
        ):
            self.assertIsNotNone(SAST.extract_method_body(sig, sig.index("f("), allow_expression_body=True), sig)

        # Braceless conditional chained assignment scopes both targets to the statement end.
        braceless_chain = SAST.extract_assignments("if (flag) a = b = rnd;\nint after = 1;\n")
        by_t = {a.target: a for a in braceless_chain}
        self.assertEqual((by_t["a"].depth, by_t["b"].depth), (1, 1))
        self.assertEqual(by_t["a"].scope_end, by_t["b"].scope_end)
        self.assertGreater(by_t["a"].scope_end, 0)

        # Multiline braceless headers, nested headers, do, and multi-decl bare head preserve scope.
        ml_br = SAST.extract_assignments("if (flag)\n    iv = rnd;\nelse\n    iv = rnd2;\n")
        self.assertTrue(all(a.depth == 1 and a.scope_end == a.end for a in ml_br))
        nested_br = SAST.extract_assignments("if (a) if (b) iv = rnd;\ndo iv = rnd2; while (flag);\n")
        self.assertEqual([a.depth for a in nested_br], [2, 1])
        comma_decl = SAST.extract_assignments("byte[] tmp, iv = {1, 2, 3};\n")
        self.assertEqual(len(comma_decl), 1)
        self.assertTrue(comma_decl[0].is_declaration)
        self.assertIn("byte[]", comma_decl[0].lhs_text)

        # Advanced Kotlin annotated/nullable suspend return types, generic $, @, *, and return new array.
        for sig in (
            "fun verify(h: String, s: SSLSession): @A () -> Unit = { true }\n",
            "fun verify(h: String, s: SSLSession): (suspend () -> Unit)? = { true }\n",
        ):
            self.assertIsNotNone(SAST.extract_method_body(sig, sig.index("verify("), allow_expression_body=True), sig)
        self.assertTrue(SAST._is_kt_return_type(": (Int) -> (suspend () -> Unit)?"))
        for arr_hdr in (
            "return new byte[]",
            "yield new byte[]",
            "else new byte[]",
            "throw new RuntimeException[]",
            "return new @Nullable byte[]",
        ):
            self.assertTrue(SAST._ends_with_new_array(arr_hdr), arr_hdr)
        gen_dollar = SAST.extract_assignments("Map<Outer$Inner, String> a = m1, b = m2;\n")
        self.assertEqual([(a.target, a.expr) for a in gen_dollar], [("a", "m1"), ("b", "m2")])
        gen_star = SAST.extract_assignments("Map<*, String> a = m1, b = m2;\n")
        self.assertEqual([(a.target, a.expr) for a in gen_star], [("a", "m1"), ("b", "m2")])
        gen_ann = SAST.extract_assignments("Map<String, @Ann(from = 0, to = 10) Integer> m1, m2 = make();\n")
        self.assertEqual([(a.target, a.expr) for a in gen_ann], [("m2", "make()")])
        self.assertTrue(SAST._is_kt_return_type(": suspend\n() -> Unit"))
        self.assertTrue(SAST._is_kt_return_type(": Map<String, (Int) -> Unit>.(String) -> Unit"))
        self.assertFalse(SAST._is_kt_return_type(": a b c"))

    def test_extract_assignments_flushes_for_header_init_and_update(self):
        """``for (Type v = init; cond; v = upd)`` headers yield their assignments.

        The initialization and update sections are flushed when the header's
        closing paren is reached, restoring recall the old fixed-window regex
        had (e.g. ``CRYPTO-STATICIV`` against a for-header IV declaration).
        """
        from lib import static_ast as SAST

        for_header = (
            "class T {\n"
            "    byte[] go() {\n"
            "        for (byte[] iv = {0,1,2,3,4,5,6,7}; iv != null; iv = grow(iv)) {\n"
            "            new javax.crypto.spec.IvParameterSpec(iv);\n"
            "        }\n"
            "        return null;\n"
            "    }\n"
            "}\n"
        )
        assigns = SAST.extract_assignments(for_header)
        self.assertEqual(
            [(a.target, a.expr, a.is_declaration) for a in assigns],
            [("iv", "{0,1,2,3,4,5,6,7}", True), ("iv", "grow(iv)", False)],
        )

        # Multi-declaration init keeps the declarator inheritance; enhanced-for
        # and empty headers record nothing (no assignment operator present).
        multi = SAST.extract_assignments(
            "class T { void f() { for (int i = 0, j = list.size(); i < j; i++) { use(i); } } }"
        )
        self.assertEqual(
            [(a.target, a.is_declaration) for a in multi], [("i", True), ("j", True)]
        )
        self.assertEqual(
            SAST.extract_assignments("class T { void f() { for (String s : list) { use(s); } } }"), []
        )
        self.assertEqual(SAST.extract_assignments("class T { void f() { for (;;) { break; } } }"), [])

        # Only ``for`` headers are unwound: while/if headers, call arguments
        # and identifiers ending in ``for`` are not, and a braceless body
        # statement is still recorded exactly once.
        self.assertEqual(
            [a.target for a in SAST.extract_assignments("class T { void f() { while (go()) { int k = 1; } } }")],
            ["k"],
        )
        self.assertEqual(
            [a.target for a in SAST.extract_assignments("class T { void f() { perform(x); int k = 1; } }")],
            ["k"],
        )
        braceless = SAST.extract_assignments("class T { void f() { for (int i = 0; i < n; i++) x = arr[i]; } }")
        self.assertEqual([(a.target, a.is_declaration) for a in braceless], [("i", True), ("x", False)])

        # A header inside an anonymous-class body is recorded when nested
        # bodies are scanned and suppressed under skip_nested_types.
        nested = (
            "class T { void f() {\n"
            "  Runnable r = new Runnable() {\n"
            "    public void run() { for (int i = 0; i < 2; i++) { step(i); } }\n"
            "  };\n"
            "} }\n"
        )
        self.assertEqual([a.target for a in SAST.extract_assignments(nested)], ["r", "i"])
        self.assertEqual(SAST.extract_assignments(nested, skip_nested_types=True), [])

        # Adversarial header shapes must never mint truncated/garbage
        # assignments: nested call arguments and nested for-loops flush their
        # own sections, and a braced body inside a header (anon class / lambda)
        # degrades to no header flush at worst — every recorded expression
        # keeps balanced delimiters.
        nested_calls = SAST.extract_assignments(
            "class T { void f() { for (X v = f(a, b); v != null; v = g(v)) { use(v); } } }"
        )
        self.assertEqual([(a.target, a.expr) for a in nested_calls], [("v", "f(a, b)"), ("v", "g(v)")])
        nested_for = SAST.extract_assignments(
            "class T { void f() {"
            " for (int i = 0; i < n; i++) { for (int j = 0; j < m; j++) { use(i, j); } } } }"
        )
        self.assertEqual([(a.target, a.expr) for a in nested_for], [("i", "0"), ("j", "0")])
        for hostile in (
            "class T { void f() {"
            " for (X y = new Runnable() { int q = 1; }; cond; upd) { step(); } } }",
            "class T { void f() {"
            " for (Runnable r = () -> { foo(); }; c; u) { step(); } } }",
        ):
            for a in SAST.extract_assignments(hostile):
                for open_ch, close_ch in (("{", "}"), ("(", ")")):
                    self.assertEqual(
                        a.expr.count(open_ch), a.expr.count(close_ch),
                        f"unbalanced {open_ch}{close_ch} in {a.expr!r}",
                    )

        # for-header declarations must be scoped to their loop body (braced,
        # braceless, and else/try continuations), never leaking past the loop.
        for_braced = "void f() { for (byte[] iv = {1,2,3}; ok(); i++) { use(iv); } use(iv); }"
        fb_assigns = SAST.extract_assignments(for_braced)
        self.assertEqual(len(fb_assigns), 1)
        self.assertEqual(fb_assigns[0].scope_end, for_braced.index("} use(iv)"))

        for_braceless = "void f() { for (byte[] iv = {1,2,3}; ok(); i++) use(iv); use(iv); }"
        fbl_assigns = SAST.extract_assignments(for_braceless)
        self.assertEqual(len(fbl_assigns), 1)
        self.assertEqual(fbl_assigns[0].scope_end, for_braceless.index("; use(iv)"))

        for_if_else = (
            "void f() { for (byte[] iv = {1,2,3}; ok(); i++) "
            "if (c) { a(); } else { b(); } use(iv); }"
        )
        fie_assigns = SAST.extract_assignments(for_if_else)
        self.assertEqual(len(fie_assigns), 1)
        self.assertEqual(fie_assigns[0].scope_end, for_if_else.index("} use(iv)"))

        for_arg_anon = (
            "void f() { for (byte[] iv = {1,2,3}; ok(); i++) "
            "foo(new Runnable() { public void run() {} }, iv); use(iv); }"
        )
        faa_assigns = SAST.extract_assignments(for_arg_anon)
        self.assertEqual(len(faa_assigns), 1)
        self.assertEqual(faa_assigns[0].scope_end, for_arg_anon.index("; use(iv)"))

        # Nested Kotlin generic arrow return type must not drop angle depth on `->`.
        kt_gen_arrow = "fun verify(h: String, s: SSLSession): Map<String, (Int) -> @Ann(a = 1) Boolean> = true\n"
        self.assertIsNotNone(
            SAST.extract_method_body(kt_gen_arrow, kt_gen_arrow.index("verify("), allow_expression_body=True)
        )


class TestSourceFileReadCap(unittest.TestCase):
    """Per-file byte cap on decompiled source reads (jadx and smali paths).

    A machine-generated file above ``scan.max_source_file_bytes`` is skipped
    and recorded in the stage coverage block instead of being read whole, so
    one huge file cannot consume the stage budget and starve the remaining
    scan.  A skipped file is a named gap, never a silent
    "scanned, nothing found".
    """

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def _cfg(self, cap: int) -> C.Config:
        return C.Config({"scan": {"max_source_file_bytes": cap}})

    def test_oversized_source_is_skipped_and_recorded(self):
        src = self.root / "src" / "com" / "example"
        src.mkdir(parents=True)
        (src / "Big.java").write_text(
            "package com.example;\n" + "// pad\n" * 400, encoding="utf-8")
        (src / "Small.java").write_text(
            'package com.example;\n'
            'import javax.crypto.Cipher;\n'
            'class S { void c() throws Exception { Cipher.getInstance("AES/ECB/PKCS5Padding"); } }\n',
            encoding="utf-8")
        cov: dict = {}
        findings = S.scan_code(self.root / "src", cfg=self._cfg(200), coverage=cov)

        self.assertEqual(cov["source_files_skipped_cap"], 1)
        self.assertEqual(cov["source_max_file_bytes"], 200)
        self.assertEqual(cov["skipped_oversized_files"], ["com/example/Big.java"])
        self.assertTrue(any("Big.java" in n for n in cov.get("notes", [])))
        # The scan continues past the skip: the small file still produces its
        # finding, so the skip never reads as "scanned, nothing found".
        self.assertIn("CRYPTO-ECB", {f.rule_id for f in findings})

    def test_file_exactly_at_the_cap_is_scanned(self):
        src = self.root / "src" / "com" / "example"
        src.mkdir(parents=True)
        body = "class S {}\n"
        (src / "Exact.java").write_text(body, encoding="utf-8")
        cap = len(body.encode("utf-8"))
        cov: dict = {}
        S.scan_code(self.root / "src", cfg=self._cfg(cap), coverage=cov)
        self.assertEqual(cov["source_files_skipped_cap"], 0)
        self.assertNotIn("skipped_oversized_files", cov)

    def test_zero_skip_run_still_states_the_cap(self):
        src = self.root / "src" / "com" / "example"
        src.mkdir(parents=True)
        (src / "Tiny.java").write_text("class T {}\n", encoding="utf-8")
        cov: dict = {}
        S.scan_code(self.root / "src", cfg=self._cfg(1000), coverage=cov)
        self.assertEqual(cov["source_files_skipped_cap"], 0)
        self.assertEqual(cov["source_max_file_bytes"], 1000)

    def test_oversized_smali_class_is_skipped_and_recorded(self):
        ap = self.root / "apktool"
        smali_dir = ap / "smali" / "com" / "example"
        smali_dir.mkdir(parents=True)
        (smali_dir / "Big.smali").write_text(
            ".class public Lcom/example/Big;\n" + "nop\n" * 400, encoding="utf-8")
        (smali_dir / "Small.smali").write_text(
            '.class public Lcom/example/Small;\n'
            '.super Ljava/lang/Object;\n'
            'const-string v0, "AES/ECB/PKCS5Padding"\n',
            encoding="utf-8")
        cov: dict = {}
        S.scan_smali(ap, app_package="com.example", cfg=self._cfg(200), coverage=cov)

        self.assertEqual(cov["source_files_skipped_cap"], 1)
        self.assertEqual(cov["skipped_oversized_files"], ["smali/com/example/Big.smali"])
        self.assertTrue(any("Big.smali" in n for n in cov.get("notes", [])))

    def test_invalid_configured_cap_falls_back_to_the_default(self):
        # Type strictness mirrors common.validate_config: only a real integer
        # at least 1 is honoured (a bool would coerce to a 1-byte cap and skip
        # every source file; a float would silently truncate).
        for bad in ("not-a-number", None, 0, -5, True, 5000.7, "4096"):
            with self.subTest(value=bad):
                with mock.patch.object(C, "warn") as warn:
                    cap = SCN._max_source_file_bytes(
                        C.Config({"scan": {"max_source_file_bytes": bad}}))
                self.assertEqual(cap, SCN._SOURCE_FILE_BYTES_DEFAULT)
                self.assertEqual(warn.call_count, 1)

    def test_partial_smali_skip_facts_fold_into_the_stage_block(self):
        dst: dict = {"source_files_skipped_cap": 2,
                     "source_max_file_bytes": 100,
                     "skipped_oversized_files": ["com/example/A.java"],
                     "notes": ["code scan skipped 2 oversized source file(s)"]}
        src: dict = {"source_files_skipped_cap": 1,
                     "source_max_file_bytes": 100,
                     "skipped_oversized_files": ["smali/com/example/Big.smali"],
                     "notes": ["smali scan skipped 1 oversized source file(s) "
                               "(> 100 bytes cap): smali/com/example/Big.smali"]}
        S._merge_partial_smali_coverage(dst, src)
        self.assertEqual(dst["source_files_skipped_cap"], 3)
        self.assertEqual(dst["skipped_oversized_files"],
                         ["com/example/A.java", "smali/com/example/Big.smali"])
        self.assertTrue(any("Big.smali" in n for n in dst["notes"]))

    def test_partial_smali_merge_is_additive_and_noop_without_skips(self):
        dst: dict = {"notes": []}
        S._merge_partial_smali_coverage(dst, {"source_files_skipped_cap": 0})
        self.assertEqual(dst, {"notes": []})

    def test_deadline_behavior_is_unchanged_alongside_the_cap(self):
        src = self.root / "src" / "com" / "example"
        src.mkdir(parents=True)
        (src / "Big.java").write_text("package com.example;\n" + "// pad\n" * 400,
                                      encoding="utf-8")
        (src / "F1.java").write_text(
            'package com.example;\n'
            'import javax.crypto.Cipher;\n'
            'class F { void c() throws Exception { Cipher.getInstance("AES/ECB/PKCS5Padding"); } }\n',
            encoding="utf-8")
        (src / "F2.java").write_text("package com.example;\nclass F {}\n", encoding="utf-8")
        clock = {"now": 1000.0}

        def fake_monotonic():
            clock["now"] += 1.0
            return clock["now"]

        dl = C.StageDeadline(budget=3.0, at=1003.0)
        cov: dict = {}
        with mock.patch("time.monotonic", side_effect=fake_monotonic):
            S.scan_code(self.root / "src", cfg=self._cfg(200), coverage=cov, deadline=dl)
        # Both honesty markers coexist: the oversized skip was recorded, and
        # the deadline cut is still stated for the files never read.
        self.assertEqual(cov["source_files_skipped_cap"], 1)
        self.assertTrue(str(cov.get("interrupted") or "").startswith(
            "stage deadline exceeded"))


class TestApkSizeGate(unittest.TestCase):
    """Archive-level APK size cap at the static stage entry.

    The gate runs before any decode/decompile and before workdir resolution:
    below ``scan.max_apk_bytes`` nothing changes, above it the stage warns and
    continues unless ``scan.max_apk_bytes_strict`` refuses it — a refusal the
    pipeline contract records ``not_run``, never ``error``.
    """

    def setUp(self):
        self.old_config = C.CONFIG.copy() if isinstance(C.CONFIG, C.Config) else dict(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir(parents=True)
        self._env = mock.patch.dict(os.environ, {
            "SECAUDIT_WORK_DIR": str(self.work),
            "SECAUDIT_REPORTS_DIR": str(self.root / "reports"),
        })
        self._env.start()

    def tearDown(self):
        self._env.stop()
        C.CONFIG = C.Config(self.old_config)
        self.td.cleanup()

    def _apk(self, name: str, size: int) -> Path:
        p = self.root / name
        p.write_bytes(b"PK\x03\x04" + b"0" * size)
        return p

    def test_below_the_cap_is_a_no_op(self):
        from lib.static_decode import apk_size_gate

        self.assertIsNone(
            apk_size_gate(self._apk("ok.apk", 200),
                          C.Config({"scan": {"max_apk_bytes": 1000}})))

    def test_above_the_cap_warns_and_returns_the_message(self):
        from lib.static_decode import apk_size_gate

        apk = self._apk("big.apk", 300)
        warns: list[str] = []
        with mock.patch.object(C, "warn", side_effect=lambda msg, **kw: warns.append(str(msg))):
            msg = apk_size_gate(apk, C.Config({"scan": {"max_apk_bytes": 100}}))
        self.assertIn("exceeds scan.max_apk_bytes 100", msg)
        # The returned message is the plain fact (inventory records it
        # verbatim); the strict-mode hint is log-line guidance only.
        self.assertNotIn("decoding anyway", msg)
        self.assertTrue(any("exceeds scan.max_apk_bytes" in w for w in warns))
        self.assertTrue(any("decoding anyway" in w for w in warns))

    def test_strict_refusal_raises_stage_unavailable(self):
        from lib.static_decode import apk_size_gate

        with self.assertRaises(C.StageUnavailable) as ctx:
            apk_size_gate(self._apk("huge.apk", 300),
                          C.Config({"scan": {"max_apk_bytes": 100,
                                             "max_apk_bytes_strict": True}}))
        self.assertIn("scan.max_apk_bytes_strict", str(ctx.exception))

    def test_invalid_cap_value_falls_back_to_the_default(self):
        from lib.static_decode import apk_size_gate, max_apk_bytes

        self.assertEqual(
            max_apk_bytes(C.Config({"scan": {"max_apk_bytes": "big"}})),
            104857600)
        # The malformed value degrades to the 100 MiB default instead of
        # crashing the gate: a small archive stays a no-op.
        self.assertIsNone(
            apk_size_gate(self._apk("ok2.apk", 300),
                          C.Config({"scan": {"max_apk_bytes": "big"}})))

    def test_analyse_apk_strict_refusal_happens_before_decode(self):
        apk = self._apk("huge.apk", 300)
        cfg = C.Config({"scan": {"max_apk_bytes": 100, "max_apk_bytes_strict": True}})
        with mock.patch.object(S, "decode", side_effect=AssertionError("decode must not run")) as dec, \
             mock.patch.object(S, "decompile", side_effect=AssertionError("decompile must not run")):
            with self.assertRaises(C.StageUnavailable):
                S.analyse_apk(apk, cfg=cfg)
        dec.assert_not_called()

    def test_analyse_apk_below_the_cap_reaches_decode(self):
        from lib import inventory as INVMOD

        apk = self._apk("ok.apk", 200)
        cfg = C.Config({"scan": {"max_apk_bytes": 1000}})
        with mock.patch.object(S, "decode", return_value=None) as dec, \
             mock.patch.object(S, "decompile", return_value=None), \
             mock.patch.object(INVMOD, "aapt_bin", return_value=None), \
             mock.patch.object(INVMOD, "_cert_info", return_value={}):
            res = S.analyse_apk(apk, cfg=cfg)
        self.assertTrue(dec.called)
        self.assertIsInstance(res, dict)
        self.assertIn("findings", res)

    def test_pipeline_records_not_run_for_an_oversized_strict_target(self):
        from lib import pipeline as PL

        apk = self._apk("huge.apk", 300)
        cfg = C.Config({
            "paths": {"work": str(self.work), "reports": str(self.root / "reports")},
            "scan": {"max_apk_bytes": 100, "max_apk_bytes_strict": True},
        })
        with mock.patch.object(S, "decode", side_effect=AssertionError("decode must not run")):
            rc = PL.run_stage(
                PL.stage_spec("static"),
                workdir=lambda: C.workdir_for(apk, cfg=cfg),
                cfg=cfg,
                strict=False,
                run=lambda deadline=None: S.analyse_apk(apk, cfg=cfg, deadline=deadline),
            )
        self.assertIsNone(rc)
        entry = C.load_run_manifest(C.workdir_for(apk, cfg=cfg))["static"]
        self.assertEqual(entry["status"], "not_run")
        self.assertIn("scan.max_apk_bytes", entry["reason"])


class TestIncrementalStaticAnalysis(unittest.TestCase):
    """Cross-run incremental skipping in ``static.analyse_apk()``."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.work = self.root / "work"
        self.work.mkdir(parents=True, exist_ok=True)
        self.apks = self.root / "apks"
        self.apks.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        self._td.cleanup()

    def _apk(self, name: str, data: bytes) -> Path:
        p = self.apks / name
        p.write_bytes(data)
        return p

    def _cfg(self, *, enabled: bool = True, incremental: bool = True) -> C.Config:
        return C.Config({
            "paths": {"work": str(self.work), "reports": str(self.root / "reports")},
            "cache": {
                "enabled": enabled,
                "incremental_enabled": incremental,
                "max_entries": 20,
                "max_bytes": 100_000_000,
            },
        })

    def _seed_static(self, apk: Path, cfg: C.Config, *, pkg: str = "com.example.inc") -> Path:
        sha = C.sha256_file(apk)
        wd = C.workdir_for(apk, cfg=cfg)
        wd.mkdir(parents=True, exist_ok=True)
        inv = {"package": pkg, "sha256": sha}
        C.write_json(wd / "inventory.json", inv)
        tools = C.resolve_tool_versions(cfg=cfg, tools=("apktool", "jadx"))
        key = C.compute_cache_key(
            apk_sha256=sha,
            tool_versions=tools,
            analyzer_version=S.static_analyzer_version(),
        )
        scan_digest = S._scan_config_digest(cfg, include_sdk_scan=bool(cfg.get("scan.include_sdk_scan", False)))
        inv_digest = S._inv_cache_digest(inv)
        C.write_json(wd / "static.json", {
            "package": pkg,
            "hash": sha,
            "findings": [{"rule_id": "CRYPTO-ECB", "severity": "high"}],
            "coverage": {},
            "cache": {
                "enabled": True,
                "hit": False,
                "key": key,
                "scan_config_digest": scan_digest,
                "inv_digest": inv_digest,
            },
        })
        return wd

    def test_incremental_hit_skips_decode_decompile_and_scan(self):
        apk = self._apk("app.apk", b"apk-v1")
        cfg = self._cfg(enabled=True, incremental=True)
        wd = self._seed_static(apk, cfg)
        with (
            mock.patch.object(S, "_lookup_and_restore_cache", side_effect=AssertionError("cache lookup must not run")),
            mock.patch.object(S, "decode", side_effect=AssertionError("decode must not run")),
            mock.patch.object(S, "decompile", side_effect=AssertionError("decompile must not run")),
            mock.patch.object(S, "scan_code", side_effect=AssertionError("scan_code must not run")),
        ):
            res = S.analyse_apk(apk, cfg=cfg)
        self.assertTrue(res["cache"]["incremental_hit"])
        self.assertEqual(res["cache"]["reason"], "incremental_hit")
        self.assertEqual(len(res["findings"]), 1)
        manifest = C.load_run_manifest(wd)
        self.assertEqual(manifest["static"]["status"], "ok")

    def test_incremental_disabled_or_no_cache_runs_analysis(self):
        apk = self._apk("app.apk", b"apk-v1")
        for cfg in (self._cfg(enabled=True, incremental=False), self._cfg(enabled=False, incremental=True)):
            self._seed_static(apk, cfg)
            with (
                mock.patch.object(S, "decode", return_value=self.work / "dec") as dec,
                mock.patch.object(S, "decompile", return_value=self.work / "jadx"),
                mock.patch.object(S, "scan_code", return_value=[]),
            ):
                res = S.analyse_apk(apk, cfg=cfg)
            self.assertTrue(dec.called)
            self.assertFalse(res["cache"].get("incremental_hit", False))

    def test_incremental_miss_when_apk_hash_changes(self):
        apk = self._apk("app.apk", b"apk-v1")
        cfg = self._cfg(enabled=True, incremental=True)
        self._seed_static(apk, cfg)
        apk.write_bytes(b"apk-v2-changed")
        with (
            mock.patch.object(S, "decode", return_value=self.work / "dec") as dec,
            mock.patch.object(S, "decompile", return_value=self.work / "jadx"),
            mock.patch.object(S, "scan_code", return_value=[]),
        ):
            res = S.analyse_apk(apk, cfg=cfg)
        self.assertTrue(dec.called)
        self.assertFalse(res["cache"].get("incremental_hit", False))


class TestBuilderAssignmentScan(unittest.TestCase):
    """Variable-split builder detection stays linear on long opening runs."""

    def test_builder_assignment_scan_is_linear_and_matches_valid_forms(self):
        cfg_re = re.compile(r"addMigrations\s*\(")
        configured = (
            "RoomDatabase.Builder builder = new RoomDatabase.Builder(ctx);\n"
            "builder.addMigrations(m);\nbuilder.build();\n"
        )
        self.assertFalse(SCN._builder_lacks_config(configured, configured.index("new"), cfg_re))
        unconfigured = (
            "RoomDatabase.Builder builder = new RoomDatabase.Builder(ctx);\n"
            "builder.build();\n"
        )
        self.assertTrue(SCN._builder_lacks_config(unconfigured, unconfigured.index("new"), cfg_re))
        self.assertEqual(
            SCN._builder_var_assignment("val builder: com.example.Builder = new "), "builder"
        )
        self.assertEqual(SCN._builder_var_assignment("this.builder = new com.example."), "builder")
        self.assertEqual(SCN._builder_var_assignment("val builder:\nString = new "), "builder")
        for prefix in ("b = " + "a." * 170 + "!", "b = " + "a" * 4000 + "!"):
            text = prefix + "Builder()"
            t0 = time.perf_counter()
            result = SCN._builder_lacks_config(text, len(prefix), cfg_re)
            elapsed = time.perf_counter() - t0
            self.assertFalse(result)
            self.assertLess(elapsed, 0.050, f"builder scan took {elapsed:.3f}s for {len(prefix)} chars")
