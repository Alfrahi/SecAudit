"""Static analysis coverage honesty markers tests (caps, skips, and fallbacks)."""
from __future__ import annotations

import json
import os
import subprocess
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

from lib import common as C
from lib import native as NAT
from lib import report as R
from lib import rules_code as RC
from lib import static as S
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
