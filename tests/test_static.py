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
from lib import report as R
from lib import static as S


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
        self.assertEqual(cov["native_scan"]["skipped_libraries"], ["libhuge.so"])
        self.assertTrue(any("libhuge.so" in n for n in cov["notes"]))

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
        self.assertTrue(
            any("could not parse" in n and "lib/arm64-v8a/libbad.so" in n for n in cov["notes"])
        )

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

        def fake_decode(apk_p, outdir):
            return ap_dir

        def fake_decompile(apk_p, outdir):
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
        slug = "com.example.retry"
        app_dir = self.work_dir / slug
        ap_dir = app_dir / "apktool"
        calls = {"n": 0}

        def fake_decode(apk_p, outdir):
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
