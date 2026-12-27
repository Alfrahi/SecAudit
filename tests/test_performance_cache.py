"""Tests for work/index.json O(1) resolution, static artefact caching, LRU eviction, and stage budgets."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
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

import audit as CLI
from lib import apkid as APKID
from lib import clean as CL
from lib import common as C
from lib import inventory as INV
from lib import sca as SCA
from lib import static as S


def _make_fake_apk(path: Path, payload: bytes = b"dex-v1") -> Path:
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("classes.dex", payload)
    return path


def _write_fake_apktool_tree(apktool_dir: Path, pkg: str = "com.example.cached") -> None:
    smali_dir = apktool_dir / "smali" / "com" / "example"
    smali_dir.mkdir(parents=True, exist_ok=True)
    (apktool_dir / "AndroidManifest.xml").write_text(
        f'<?xml version="1.0" encoding="utf-8"?>\n'
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{pkg}">\n'
        f'  <application android:debuggable="true" />\n'
        f'</manifest>\n',
        encoding="utf-8",
    )
    (smali_dir / "Sample.smali").write_text(
        '.class public Lcom/example/Sample;\n'
        '.method public run()V\n'
        '    const-string v0, "AES/ECB/PKCS5Padding"\n'
        '    return-void\n'
        '.end method\n',
        encoding="utf-8",
    )


def _write_fake_jadx_tree(jadx_dir: Path, *, url: str = "http://example.invalid/api") -> None:
    src_dir = jadx_dir / "sources" / "com" / "example"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "Sample.java").write_text(
        'package com.example;\n'
        'import javax.crypto.Cipher;\n'
        'public class Sample {\n'
        '    void call() throws Exception {\n'
        '        Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
        f'        String u = "{url}";\n'
        '    }\n'
        '}\n',
        encoding="utf-8",
    )


class TestWorkIndexResolution(unittest.TestCase):
    """Verify O(1) workdir resolution via work/index.json and safe fallback."""

    def setUp(self):
        self.old_cfg = C.CONFIG.copy() if isinstance(C.CONFIG, C.Config) else dict(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir(parents=True)
        self.cfg = C.Config({
            "paths": {
                "work": str(self.work),
                "reports": str(self.root / "reports"),
            }
        })

    def tearDown(self):
        C.CONFIG = C.Config(self.old_cfg)
        self.td.cleanup()

    def test_workdir_for_uses_index_in_o1_without_scanning_worktree(self):
        for i in range(40):
            d = self.work / f"com.noise.app{i:02d}"
            d.mkdir()
            (d / "apk.path").write_text(f"/unrelated/app{i}.apk", encoding="utf-8")

        apk = _make_fake_apk(self.root / "target.apk")
        target_dir = self.work / "com.example.indexed"
        target_dir.mkdir()
        (target_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
        C.update_work_index(apk, target_dir, cfg=self.cfg)

        with mock.patch.object(Path, "iterdir", side_effect=AssertionError("workdir_for must use index without iterdir")):
            resolved = C.workdir_for(apk, cfg=self.cfg)

        self.assertEqual(resolved, target_dir)

    def test_symlink_and_relative_paths_hit_same_index_entry(self):
        apk = _make_fake_apk(self.root / "real.apk")
        link = self.root / "alias.apk"
        link.symlink_to(apk)
        app_dir = self.work / "com.example.real"
        app_dir.mkdir()
        (app_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
        C.update_work_index(apk, app_dir, cfg=self.cfg)

        rel = Path(os.path.relpath(apk, Path.cwd()))
        with mock.patch.object(Path, "iterdir", side_effect=AssertionError("must not rescan")):
            self.assertEqual(C.workdir_for(link, cfg=self.cfg), app_dir)
            self.assertEqual(C.workdir_for(rel, cfg=self.cfg), app_dir)

    def test_workdir_for_falls_back_gracefully_on_corrupt_or_missing_or_stale_index(self):
        apk = _make_fake_apk(self.root / "fallback.apk")
        app_dir = self.work / "com.example.fallback"
        app_dir.mkdir()
        (app_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")

        # 1. Missing index falls back cleanly and backfills index
        resolved = C.workdir_for(apk, cfg=self.cfg)
        self.assertEqual(resolved, app_dir)
        self.assertEqual(C.load_work_index(self.work).get(str(apk.resolve())), "com.example.fallback")

        # 2. Corrupt JSON index falls back cleanly
        (self.work / "index.json").write_text("{corrupt-json", encoding="utf-8")
        self.assertEqual(C.workdir_for(apk, cfg=self.cfg), app_dir)

        # 3. Traversal/dot slug or missing target dir falls back cleanly
        C.write_json(self.work / "index.json", {
            "version": 1,
            "entries": {str(apk.resolve()): "../escape"},
        })
        self.assertEqual(C.workdir_for(apk, cfg=self.cfg), app_dir)

        # 4. Deleted indexed directory falls back cleanly
        C.write_json(self.work / "index.json", {
            "version": 1,
            "entries": {str(apk.resolve()): "com.example.deleted"},
        })
        self.assertEqual(C.workdir_for(apk, cfg=self.cfg), app_dir)

        # 5. Stale index entry whose apk.path now belongs to another APK is rejected
        other_dir = self.work / "com.example.stolen"
        other_dir.mkdir()
        (other_dir / "apk.path").write_text("/some/other.apk", encoding="utf-8")
        C.write_json(self.work / "index.json", {
            "version": 1,
            "entries": {str(apk.resolve()): "com.example.stolen"},
        })
        self.assertEqual(C.workdir_for(apk, cfg=self.cfg), app_dir)

    def test_inventory_with_package_updates_work_index(self):
        apk = _make_fake_apk(self.root / "pkg-app.apk")
        fake_badging = {"lines": {"package": ["name='com.example.discovered'"]}, "firsts": {"package": "name='com.example.discovered'"}}
        with mock.patch.object(INV, "aapt_bin", return_value="aapt"), \
             mock.patch.object(C, "run", return_value=subprocess.CompletedProcess(["aapt"], 0, "package: name='com.example.discovered'\n", "")), \
             mock.patch.object(INV, "_parse_badging", return_value=fake_badging), \
             mock.patch.object(INV, "_cert_info", return_value={"signer_dn": ["CN=Test"], "schemes": ["v2"], "v1_only": False}):
            INV.inventory(apk, cfg=self.cfg)

        idx = C.load_work_index(self.work)
        self.assertEqual(idx.get(str(apk.resolve())), "com.example.discovered")
        with mock.patch.object(Path, "iterdir", side_effect=AssertionError("must resolve via index")):
            self.assertEqual(C.workdir_for(apk, cfg=self.cfg), self.work / "com.example.discovered")

    def test_workdir_for_backfills_index_from_inventory_fallback_resolution(self):
        # Step-2 fallback: the stem dir's inventory names the package, the
        # package dir agrees with that package, and no apk.path marker exists
        # yet (the index is absent).  The resolution must be written back into
        # work/index.json so the next lookup - once a stage has created the
        # marker - is O(1) instead of rescanning work/.
        apk = _make_fake_apk(self.root / "relocate.apk")
        stem_dir = self.work / "relocate"
        stem_dir.mkdir()
        C.write_json(stem_dir / "inventory.json", {"package": "com.example.relocated"})
        pkg_dir = self.work / "com.example.relocated"
        pkg_dir.mkdir()
        C.write_json(pkg_dir / "inventory.json", {"package": "com.example.relocated"})

        self.assertEqual(C.workdir_for(apk, cfg=self.cfg), pkg_dir)
        self.assertEqual(
            C.load_work_index(self.work).get(str(apk.resolve())),
            "com.example.relocated",
        )

        # A stage then creates the verified marker; the follow-up lookup must
        # hit the index without scanning the work tree.
        (pkg_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
        with mock.patch.object(Path, "iterdir", side_effect=AssertionError("must resolve via index")):
            self.assertEqual(C.workdir_for(apk, cfg=self.cfg), pkg_dir)

    def test_workdir_for_backfill_requires_verified_ownership(self):
        # A package dir that does not corroborate the stem inventory's claim
        # (different package, no marker) is still resolved, but never written
        # into the shared index as this APK's mapping.
        apk = _make_fake_apk(self.root / "unclaimed.apk")
        stem_dir = self.work / "unclaimed"
        stem_dir.mkdir()
        C.write_json(stem_dir / "inventory.json", {"package": "com.example.claimed"})
        pkg_dir = self.work / "com.example.claimed"
        pkg_dir.mkdir()
        C.write_json(pkg_dir / "inventory.json", {"package": "com.example.other"})

        self.assertEqual(C.workdir_for(apk, cfg=self.cfg), pkg_dir)
        self.assertNotIn(str(apk.resolve()), C.load_work_index(self.work))

    def test_workdir_for_backfills_index_from_full_scan_fallback(self):
        # Step-3 fallback: a directory whose own inventory names a package
        # that slugifies to this APK's stem.  The resolution is indexed so
        # subsequent calls skip the full-work/ scan.
        apk = _make_fake_apk(self.root / "scanmeet.apk")
        app_dir = self.work / "scanmeet"
        app_dir.mkdir()
        C.write_json(app_dir / "inventory.json", {"package": "com.example.scanmeet"})

        self.assertEqual(C.workdir_for(apk, cfg=self.cfg), app_dir)
        self.assertEqual(
            C.load_work_index(self.work).get(str(apk.resolve())),
            "scanmeet",
        )

        (app_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
        with mock.patch.object(Path, "iterdir", side_effect=AssertionError("must resolve via index")):
            self.assertEqual(C.workdir_for(apk, cfg=self.cfg), app_dir)

    def test_workdir_for_update_index_false_skips_fallback_backfill(self):
        apk = _make_fake_apk(self.root / "noindex.apk")
        app_dir = self.work / "noindex"
        app_dir.mkdir()
        C.write_json(app_dir / "inventory.json", {"package": "com.example.noindex"})

        self.assertEqual(C.workdir_for(apk, cfg=self.cfg, update_index=False), app_dir)
        self.assertEqual(C.load_work_index(self.work), {})

    def test_workdir_for_walks_the_work_tree_once_per_fallback(self):
        # Every fallback step shares a single cached directory listing: one
        # iterdir call per workdir_for call, regardless of how far the
        # fallback has to walk.
        apk = _make_fake_apk(self.root / "singlewalk.apk")
        app_dir = self.work / "singlewalk"
        app_dir.mkdir()
        C.write_json(app_dir / "inventory.json", {"package": "com.example.singlewalk"})

        orig_iterdir = Path.iterdir
        calls = {"n": 0}

        def counting_iterdir(path_self):
            if path_self == self.work:
                calls["n"] += 1
            return orig_iterdir(path_self)

        with mock.patch.object(Path, "iterdir", counting_iterdir):
            self.assertEqual(C.workdir_for(apk, cfg=self.cfg), app_dir)
        self.assertEqual(calls["n"], 1)


class TestStaticArtefactCache(unittest.TestCase):
    """Verify content-addressed cache hits, invalidation, LRU eviction, and clean integration."""

    def setUp(self):
        self.old_cfg = C.CONFIG.copy() if isinstance(C.CONFIG, C.Config) else dict(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.reports = self.root / "reports"
        self.work.mkdir(parents=True)
        self.reports.mkdir(parents=True)
        self.cfg = C.Config({
            "paths": {
                "work": str(self.work),
                "reports": str(self.reports),
            },
            "cache": {
                "enabled": True,
                "max_entries": 20,
                "max_bytes": 100 * 1024 * 1024,
            },
        })

    def tearDown(self):
        C.CONFIG = C.Config(self.old_cfg)
        self.td.cleanup()

    def test_cache_key_changes_with_apk_hash_tool_version_and_analyzer_version(self):
        base_kw = dict(
            apk_sha256="a" * 64,
            tool_versions={"apktool": "3.0.3", "jadx": "1.5.6"},
            analyzer_version="static/1.1+0.1.0+deadbeef",
        )
        k0 = C.compute_cache_key(**base_kw)
        k_apk = C.compute_cache_key(**{**base_kw, "apk_sha256": "b" * 64})
        k_apktool = C.compute_cache_key(**{**base_kw, "tool_versions": {"apktool": "3.0.4", "jadx": "1.5.6"}})
        k_jadx = C.compute_cache_key(**{**base_kw, "tool_versions": {"apktool": "3.0.3", "jadx": "1.5.7"}})
        k_analyzer = C.compute_cache_key(**{**base_kw, "analyzer_version": "static/2.0+0.1.0+deadbeef"})

        self.assertEqual(len({k0, k_apk, k_apktool, k_jadx, k_analyzer}), 5)
        self.assertEqual(k0, C.compute_cache_key(**base_kw))

    def test_warm_run_reuses_cache_skips_decode_decompile_and_invalidates_on_tool_or_analyzer_change(self):
        apk = _make_fake_apk(self.root / "sample.apk", b"payload-v1")
        calls = {"decode": 0, "decompile": 0}

        def fake_decode(_apk, outdir, **_kw):
            calls["decode"] += 1
            _write_fake_apktool_tree(outdir, pkg="com.example.cached")
            return outdir

        def fake_decompile(_apk, outdir, **_kw):
            calls["decompile"] += 1
            _write_fake_jadx_tree(outdir)
            return outdir

        inv_stub = {
            "package": "com.example.cached",
            "sha256": C.sha256_file(apk),
            "cert": {"v1_only": False, "schemes": ["v2"]},
            "badging": {},
        }

        tool_v1 = {"apktool": "3.0.3", "jadx": "1.5.6"}
        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile), \
             mock.patch.object(INV, "inventory", return_value=inv_stub), \
             mock.patch.object(C, "resolve_tool_versions", return_value=tool_v1):
            r1 = S.analyse_apk(apk, cfg=self.cfg)
            self.assertFalse(r1["cache"]["hit"])
            self.assertEqual(r1["cache"]["reason"], "cold_miss")
            self.assertEqual(calls, {"decode": 1, "decompile": 1})

            # Warm run 1: identical workdir -> skips decode & decompile and returns identical findings
            logs: list[str] = []
            with mock.patch.object(C, "log", side_effect=lambda msg, **kw: logs.append(str(msg))):
                r2 = S.analyse_apk(apk, cfg=self.cfg)
            self.assertTrue(r2["cache"]["hit"])
            self.assertTrue(r2["cache"]["reused_decode"])
            self.assertTrue(r2["cache"]["reused_decompile"])
            self.assertTrue(r2["cache"]["reused_findings"])
            self.assertEqual(calls, {"decode": 1, "decompile": 1})
            self.assertEqual(r1["findings"], r2["findings"])
            self.assertTrue(any("static cache hit" in line for line in logs))
            # A warm hit must still carry the current native coverage statement
            # (a cached artefact written before it existed is a cache miss, not
            # a silent omission).
            self.assertTrue(r2["coverage"]["native_scan"]["no_library_dir"])
            self.assertEqual(r2["coverage"]["native_scan"]["libraries_total"], 0)

            # Warm run 2: copied APK bytes in removed app dir -> restores apktool & jadx from .cache
            app_dir = C.workdir_for(apk, cfg=self.cfg)
            shutil.rmtree(app_dir)
            apk_copy = self.root / "sample-copy.apk"
            shutil.copyfile(apk, apk_copy)
            r2_copy = S.analyse_apk(apk_copy, cfg=self.cfg)
            self.assertTrue(r2_copy["cache"]["hit"])
            self.assertEqual(calls, {"decode": 1, "decompile": 1})
            self.assertEqual(r1["findings"], r2_copy["findings"])
            self.assertTrue((app_dir / "apktool" / "AndroidManifest.xml").is_file())
            self.assertTrue((app_dir / "jadx" / "sources" / "com" / "example" / "Sample.java").is_file())

        # Tool version upgrade invalidates cache -> fresh decode + decompile run
        tool_v2 = {"apktool": "3.0.4", "jadx": "1.5.6"}
        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile), \
             mock.patch.object(INV, "inventory", return_value=inv_stub), \
             mock.patch.object(C, "resolve_tool_versions", return_value=tool_v2):
            r3 = S.analyse_apk(apk, cfg=self.cfg)
            self.assertFalse(r3["cache"]["hit"])
            self.assertNotEqual(r3["cache"]["key"], r1["cache"]["key"])
            self.assertEqual(calls, {"decode": 2, "decompile": 2})

        # Analyzer version change invalidates cache too
        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile), \
             mock.patch.object(INV, "inventory", return_value=inv_stub), \
             mock.patch.object(C, "resolve_tool_versions", return_value=tool_v2), \
             mock.patch.object(S, "static_analyzer_version", return_value="static/9.9+test"):
            r4 = S.analyse_apk(apk, cfg=self.cfg)
            self.assertFalse(r4["cache"]["hit"])
            self.assertNotEqual(r4["cache"]["key"], r3["cache"]["key"])
            self.assertEqual(calls, {"decode": 3, "decompile": 3})

    def test_scan_config_change_reuses_trees_without_decode_or_decompile(self):
        apk = _make_fake_apk(self.root / "cfgchange.apk", b"cfg-payload")
        calls = {"decode": 0, "decompile": 0}

        def fake_decode(_apk, outdir, **_kw):
            calls["decode"] += 1
            _write_fake_apktool_tree(outdir, pkg="com.example.cfgchange")
            return outdir

        def fake_decompile(_apk, outdir, **_kw):
            calls["decompile"] += 1
            _write_fake_jadx_tree(outdir)
            return outdir

        inv_stub = {
            "package": "com.example.cfgchange",
            "sha256": C.sha256_file(apk),
            "cert": {"v1_only": False, "schemes": ["v2"]},
            "badging": {},
        }
        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile), \
             mock.patch.object(INV, "inventory", return_value=inv_stub):
            r1 = S.analyse_apk(apk, cfg=self.cfg)
            self.assertFalse(r1["cache"]["hit"])

            # Flip include_sdk_sources=True -> cache key hits, trees reused, rules re-scanned
            r2 = S.analyse_apk(apk, include_sdk_sources=True, cfg=self.cfg)
            self.assertTrue(r2["cache"]["hit"])
            self.assertTrue(r2["cache"]["reused_decode"])
            self.assertTrue(r2["cache"]["reused_decompile"])
            self.assertFalse(r2["cache"]["reused_findings"])
            self.assertEqual(r2["cache"]["reason"], "cache_hit_artefacts_rescan")
            self.assertEqual(calls, {"decode": 1, "decompile": 1})

    def test_source_file_cap_change_invalidates_the_scan_config_digest(self):
        # The per-file source read cap decides which files are read at all, so
        # a cap change must re-derive findings and the coverage block instead
        # of serving a cached artefact derived under another cap.
        base = S._scan_config_digest(C.Config({"scan": {}}), include_sdk_scan=False)
        changed = S._scan_config_digest(
            C.Config({"scan": {"max_source_file_bytes": 4096}}), include_sdk_scan=False)
        self.assertNotEqual(base, changed)

    def test_malformed_cap_hashes_the_effective_default(self):
        # The digest resolves the cap through the same validation the scan
        # applies: a malformed entry must not crash the digest, and it must
        # hash the defaulted cap the scan actually uses.
        malformed = S._scan_config_digest(
            C.Config({"scan": {"max_source_file_bytes": "not-a-number"}}),
            include_sdk_scan=False)
        default = S._scan_config_digest(C.Config({"scan": {}}), include_sdk_scan=False)
        self.assertEqual(malformed, default)

    def test_corrupt_cache_artefact_fails_hash_verification_and_rebuilds(self):
        apk = _make_fake_apk(self.root / "corrupt.apk", b"corrupt-check")
        calls = {"decode": 0, "decompile": 0}

        def fake_decode(_apk, outdir, **_kw):
            calls["decode"] += 1
            _write_fake_apktool_tree(outdir, pkg="com.example.corrupt")
            return outdir

        def fake_decompile(_apk, outdir, **_kw):
            calls["decompile"] += 1
            _write_fake_jadx_tree(outdir)
            return outdir

        inv_stub = {
            "package": "com.example.corrupt",
            "sha256": C.sha256_file(apk),
            "cert": {"v1_only": False, "schemes": ["v2"]},
            "badging": {},
        }
        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile), \
             mock.patch.object(INV, "inventory", return_value=inv_stub):
            r1 = S.analyse_apk(apk, cfg=self.cfg)
            key = r1["cache"]["key"]
            cached_static = self.work / ".cache" / key / "static.json"
            cached_static.write_text('{"findings": []}', encoding="utf-8")

            warns: list[str] = []
            with mock.patch.object(C, "warn", side_effect=lambda msg, **kw: warns.append(str(msg))):
                r2 = S.analyse_apk(apk, cfg=self.cfg)
            self.assertFalse(r2["cache"]["hit"])
            self.assertEqual(calls, {"decode": 2, "decompile": 2})
            self.assertTrue(any("integrity check failed" in w for w in warns))

    def test_smali_fallback_cache_hit_preserves_smali_findings(self):
        apk = _make_fake_apk(self.root / "obf.apk", b"obf-payload")
        calls = {"decode": 0, "decompile": 0}

        def fake_decode(_apk, outdir, **_kw):
            calls["decode"] += 1
            _write_fake_apktool_tree(outdir, pkg="com.example.obf")
            return outdir

        def fake_decompile(_apk, outdir, **_kw):
            calls["decompile"] += 1
            return None

        inv_stub = {
            "package": "com.example.obf",
            "sha256": C.sha256_file(apk),
            "cert": {"v1_only": False, "schemes": ["v2"]},
            "badging": {},
        }
        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile), \
             mock.patch.object(INV, "inventory", return_value=inv_stub):
            r1 = S.analyse_apk(apk, cfg=self.cfg)
            r2 = S.analyse_apk(apk, cfg=self.cfg)
            self.assertEqual(calls, {"decode": 1, "decompile": 1})
            self.assertTrue(r2["cache"]["hit"])
            self.assertEqual(r2["coverage"]["fallback"], "smali")
            self.assertEqual(r1["findings"], r2["findings"])

    def test_skip_decompile_does_not_poison_full_cache(self):
        apk = _make_fake_apk(self.root / "nodec.apk", b"nodec-payload")
        calls = {"decode": 0, "decompile": 0}

        def fake_decode(_apk, outdir, **_kw):
            calls["decode"] += 1
            _write_fake_apktool_tree(outdir, pkg="com.example.nodec")
            return outdir

        def fake_decompile(_apk, outdir, **_kw):
            calls["decompile"] += 1
            _write_fake_jadx_tree(outdir)
            return outdir

        inv_stub = {
            "package": "com.example.nodec",
            "sha256": C.sha256_file(apk),
            "cert": {"v1_only": False, "schemes": ["v2"]},
            "badging": {},
        }
        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile), \
             mock.patch.object(INV, "inventory", return_value=inv_stub):
            r1 = S.analyse_apk(apk, skip_decompile=True, cfg=self.cfg)
            self.assertEqual(r1["cache"]["reason"], "skip_decompile")
            r2 = S.analyse_apk(apk, skip_decompile=False, cfg=self.cfg)
            self.assertFalse(r2["cache"]["hit"])
            self.assertEqual(calls["decompile"], 1)

    def test_lru_cache_eviction_by_entries_and_bytes_and_clean(self):
        lru_cfg = C.Config({
            "paths": {"work": str(self.work), "reports": str(self.reports)},
            "cache": {"enabled": True, "max_entries": 2, "max_bytes": 100 * 1024 * 1024},
        })
        apks = [_make_fake_apk(self.root / f"app{i}.apk", f"p{i}".encode()) for i in range(3)]
        pkgs = [f"com.example.lru{i}" for i in range(3)]

        def fake_decode(apk_p, outdir, **_kw):
            idx = int(apk_p.stem[-1])
            _write_fake_apktool_tree(outdir, pkg=pkgs[idx])
            return outdir

        def fake_decompile(_apk, outdir, **_kw):
            _write_fake_jadx_tree(outdir)
            return outdir

        def fake_inv(apk_p, **kw):
            idx = int(Path(apk_p).stem[-1])
            return {"package": pkgs[idx], "sha256": C.sha256_file(Path(apk_p)), "cert": {"v2": True}, "badging": {}}

        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile), \
             mock.patch.object(INV, "inventory", side_effect=fake_inv):
            r0 = S.analyse_apk(apks[0], cfg=lru_cfg)
            r1 = S.analyse_apk(apks[1], cfg=lru_cfg)
            # Touch entry 0 so entry 1 becomes least recently used before adding entry 2
            r0_warm = S.analyse_apk(apks[0], cfg=lru_cfg)
            self.assertTrue(r0_warm["cache"]["hit"])

            r2 = S.analyse_apk(apks[2], cfg=lru_cfg)
            cache_subdirs = sorted(p.name for p in (self.work / ".cache").iterdir() if p.is_dir())
            self.assertEqual(len(cache_subdirs), 2)
            self.assertIn(r0["cache"]["key"], cache_subdirs)
            self.assertIn(r2["cache"]["key"], cache_subdirs)
            self.assertNotIn(r1["cache"]["key"], cache_subdirs)

        # Clean scoped to single APK evicts only that APK's cache entry
        CL.run([apks[0]], yes=True, cfg=lru_cfg)
        cache_subdirs_after_single = sorted(p.name for p in (self.work / ".cache").iterdir() if p.is_dir())
        self.assertEqual(cache_subdirs_after_single, [r2["cache"]["key"]])

        # Unscoped clean reclaims remaining .cache entries
        self.assertEqual(CL.run([], yes=True, cfg=lru_cfg), 0)
        self.assertFalse((self.work / ".cache").exists())

        # Byte-cap eviction test
        byte_root = self.root / "byte_cache"
        byte_root.mkdir()
        for idx in range(3):
            e = byte_root / f"e{idx}"
            e.mkdir()
            (e / "blob.bin").write_bytes(b"x" * 100)
            C._atomic_write_json(e / "meta.json", {"last_accessed_ns": idx + 1, "size_bytes": 100})
        byte_cfg = C.Config({"cache": {"enabled": True, "max_entries": 10, "max_bytes": 150}})
        evicted = C.evict_cache_lru(byte_root, cfg=byte_cfg)
        self.assertEqual(evicted, ["e0", "e1"])
        self.assertEqual([p.name for p in byte_root.iterdir() if p.is_dir()], ["e2"])

    def test_tool_version_fast_detects_vendored_and_custom_tool_changes(self):
        # Vendored tools resolve exact versions matching tool_versions.json without subprocess calls
        expected_manifest = C.read_json(AUDIT_DIR / "tool_versions.json") or {}
        vendored = C.resolve_tool_versions(cfg=C.load_config())
        self.assertEqual(vendored["apktool"], expected_manifest["apktool"])
        self.assertEqual(vendored["jadx"], expected_manifest["jadx"])

        # Replacing a custom tool script updates its detected version fingerprint cleanly
        custom_bin = self.root / "fake_apktool.jar"
        with zipfile.ZipFile(custom_bin, "w") as z:
            z.writestr("apktool.properties", "application.version=9.0.1\n")
        c_v1 = C.Config({"tools": {"apktool": str(custom_bin)}})
        v1 = C.resolve_tool_versions(cfg=c_v1)["apktool"]
        self.assertEqual(v1, "9.0.1")

        with zipfile.ZipFile(custom_bin, "w") as z:
            z.writestr("apktool.properties", "application.version=9.0.2\n")
        v2 = C.resolve_tool_versions(cfg=c_v1)["apktool"]
        self.assertEqual(v2, "9.0.2")

        # Non-zip custom script hashes file bytes deterministically
        custom_script = self.root / "fake_jadx"
        custom_script.write_text("#!/bin/sh\necho 1\n", encoding="utf-8")
        c_j = C.Config({"tools": {"jadx": str(custom_script)}})
        jv1 = C.resolve_tool_versions(cfg=c_j)["jadx"]
        custom_script.write_text("#!/bin/sh\necho 2\n", encoding="utf-8")
        jv2 = C.resolve_tool_versions(cfg=c_j)["jadx"]
        self.assertNotEqual(jv1, jv2)
        self.assertTrue(jv1.startswith("sha256:"))

    def test_cache_disabled_via_config_and_no_cache_flag(self):
        apk = _make_fake_apk(self.root / "nocache.apk", b"no-cache-payload")
        calls = {"decode": 0, "decompile": 0}

        def fake_decode(_apk, outdir, **_kw):
            calls["decode"] += 1
            _write_fake_apktool_tree(outdir, pkg="com.example.nocache")
            return outdir

        def fake_decompile(_apk, outdir, **_kw):
            calls["decompile"] += 1
            _write_fake_jadx_tree(outdir)
            return outdir

        inv_stub = {
            "package": "com.example.nocache",
            "sha256": C.sha256_file(apk),
            "cert": {"v1_only": False, "schemes": ["v2"]},
            "badging": {},
        }
        disabled_cfg = C.Config({
            "paths": {"work": str(self.work), "reports": str(self.reports)},
            "cache": {"enabled": False},
        })
        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile), \
             mock.patch.object(INV, "inventory", return_value=inv_stub):
            r1 = S.analyse_apk(apk, cfg=disabled_cfg)
            r2 = S.analyse_apk(apk, cfg=disabled_cfg)
        self.assertFalse(r1["cache"]["enabled"])
        self.assertEqual(r1["cache"]["reason"], "disabled")
        self.assertFalse(r2["cache"]["hit"])
        self.assertEqual(calls["decompile"], 2)
        self.assertFalse((self.work / ".cache").exists())

        args = CLI.build_parser().parse_args(["static", "--no-cache"])
        self.assertTrue(args.no_cache)
        args_all = CLI.build_parser().parse_args(["all", "--no-cache"])
        self.assertTrue(args_all.no_cache)


class TestStageBudgetsAndRunManifest(unittest.TestCase):
    """Verify config validation, stage runtime budgets, timeouts, and run manifest records."""

    def setUp(self):
        self.old_cfg = C.CONFIG.copy() if isinstance(C.CONFIG, C.Config) else dict(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.reports = self.root / "reports"
        self.work.mkdir(parents=True)
        self.reports.mkdir(parents=True)
        self.cfg = C.Config({
            "paths": {
                "work": str(self.work),
                "reports": str(self.reports),
            },
            "budgets": {
                "inventory": 90,
                "static": 300,
                "apkid": 45,
                "sca": 600,
                "mobsf": 500,
                "dynamic": 400,
                "report": 120,
            },
        })

    def tearDown(self):
        C.CONFIG = C.Config(self.old_cfg)
        self.td.cleanup()

    def test_config_validation_for_cache_and_budgets(self):
        self.assertEqual(C.validate_config(C.load_config()), [])
        self.assertEqual(C.validate_config({
            "cache": {"enabled": True, "max_entries": 10, "max_bytes": 1024},
            "budgets": {"static": 600, "inventory": 60.5},
        }), [])

        with mock.patch.object(C, "warn"):
            warnings = C.validate_config({
                "cache": {"enabled": "yes", "max_entries": -1, "max_bytes": -5},
                "budgets": {"static": 0, "inventory": True, "unknown_stage": 10},
            })
        self.assertTrue(any("cache.enabled" in w for w in warnings))
        self.assertTrue(any("cache.max_entries" in w for w in warnings))
        self.assertTrue(any("cache.max_bytes" in w for w in warnings))
        self.assertTrue(any("budgets.static must be positive" in w for w in warnings))
        self.assertTrue(any("budgets.inventory" in w for w in warnings))
        self.assertTrue(any("unknown key in 'budgets': 'unknown_stage'" in w for w in warnings))

    def test_stage_timeouts_honor_configured_budgets(self):
        apk = _make_fake_apk(self.root / "budgeted.apk")
        fake_tool = self.root / "tool.jar"
        fake_tool.write_bytes(b"jar")
        timeouts: list[int | None] = []

        def fake_run(cmd, **kwargs):
            timeouts.append(kwargs.get("timeout"))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        old_cfg = C.CONFIG
        C.CONFIG = C.Config({"budgets": {"static": 90, "sca": 150, "inventory": 42}})
        try:
            with mock.patch.object(C, "tool", return_value=str(fake_tool)), \
                 mock.patch.object(C, "java_bin", return_value="java"), \
                 mock.patch.object(C, "run", side_effect=fake_run):
                S.decode(apk, self.root / "ap")
                S.decompile(apk, self.root / "jd")
                SCA._run_dc([apk], self.root / "dc", "proj", cfg=C.CONFIG)
                with mock.patch.object(INV, "aapt_bin", return_value=str(fake_tool)):
                    INV.package_of(apk, cfg=C.CONFIG)
        finally:
            C.CONFIG = old_cfg

        self.assertEqual(timeouts, [30, 60, 150, 42])

    def test_cli_pipeline_records_stage_budgets_timings_and_budget_exceeded_warning(self):
        apk = _make_fake_apk(self.root / "cli.apk", b"cli-bytes")
        cfg_file = self.root / "cfg.json"
        cfg_file.write_text(json.dumps({
            "paths": {
                "apks": str(self.root),
                "work": str(self.work),
                "reports": str(self.reports),
            },
            "budgets": {
                "static": 0.0001,
            },
        }), encoding="utf-8")

        def slow_static(target_apk, **kwargs):
            import time
            time.sleep(0.01)
            wd = self.work / "com.example.cli"
            (wd / "apktool").mkdir(parents=True, exist_ok=True)
            (wd / "apk.path").write_text(str(Path(target_apk).resolve()), encoding="utf-8")
            C.update_work_index(target_apk, wd, cfg=kwargs.get("cfg"))
            doc = {
                "schema_version": "1.0",
                "package": "com.example.cli",
                "hash": C.sha256_file(Path(target_apk)),
                "findings": [],
                "counts": {},
                "cache": {"hit": False, "key": "k1", "tool_versions": {"apktool": "3.0.3", "jadx": "1.5.6"}},
            }
            C.write_json(wd / "static.json", doc)
            C.write_json(wd / "inventory.json", {"package": "com.example.cli", "sha256": doc["hash"]})
            return doc

        warns: list[str] = []
        with mock.patch("lib.static.analyse_apk", side_effect=slow_static), \
             mock.patch.object(C, "warn", side_effect=lambda msg, **kw: warns.append(str(msg))):
            rc = CLI.main(["static", "--config", str(cfg_file), "--apk", str(apk), "--no-cache"])

        self.assertEqual(rc, 0)
        wd = self.work / "com.example.cli"
        manifest = C.load_run_manifest(wd)
        self.assertEqual(manifest["static"]["status"], "ok")
        self.assertEqual(manifest["static"]["budget_sec"], 0.0001)
        self.assertTrue(manifest["static"]["budget_exceeded"])
        self.assertGreater(manifest["static"]["duration_sec"], 0.0)
        self.assertIn("static.json", manifest["static"]["artefact_hashes"])
        self.assertTrue(any("static exceeded runtime budget" in w for w in warns))

        consolidated = C.load_consolidated_run_manifest(wd)
        self.assertEqual(consolidated["package_slug"], "com.example.cli")
        self.assertEqual(consolidated["budgets"]["static"], 0.0001)
        self.assertIn("static", consolidated["stages"])
        self.assertGreater(consolidated.get("total_duration_sec", 0.0), 0.0)

    def test_all_pipeline_writes_run_manifest_with_budgets(self):
        apk = _make_fake_apk(self.root / "all.apk", b"all-bytes")
        sha = C.sha256_file(apk)
        cfg_file = self.root / "all-cfg.json"
        cfg_file.write_text(json.dumps({
            "paths": {
                "apks": str(self.root),
                "work": str(self.work),
                "reports": str(self.reports),
            },
            "mobsf": {"enabled": False},
            "budgets": {"inventory": 33, "static": 444, "sca": 555, "mobsf": 666, "report": 77},
        }), encoding="utf-8")

        def fake_inv(target_apk, **kwargs):
            wd = self.work / "com.example.all"
            wd.mkdir(parents=True, exist_ok=True)
            doc = {"package": "com.example.all", "sha256": sha}
            C.write_json(wd / "inventory.json", doc)
            (wd / "apk.path").write_text(str(Path(target_apk).resolve()), encoding="utf-8")
            C.update_work_index(target_apk, wd, cfg=kwargs.get("cfg"))
            return doc

        def fake_static(target_apk, **kwargs):
            wd = self.work / "com.example.all"
            doc = {
                "schema_version": "1.0",
                "package": "com.example.all",
                "hash": sha,
                "findings": [],
                "counts": {},
                "cache": {"hit": False, "key": "k_all", "tool_versions": {"apktool": "3.0.3", "jadx": "1.5.6"}},
            }
            C.write_json(wd / "static.json", doc)
            return doc

        def fake_sca(apks, **kwargs):
            wd = self.work / "com.example.all"
            C.write_json(wd / "sca.json", {"findings": [], "dependencies": []})
            return 0

        def fake_report(apks, **kwargs):
            wd = self.work / "com.example.all"
            C.write_json(wd / "findings.all.json", [])
            C.write_json(wd / "coverage.json", {"schema_version": "1.0"})
            return 0

        with mock.patch("lib.inventory.inventory", side_effect=fake_inv), \
             mock.patch("lib.static.analyse_apk", side_effect=fake_static), \
             mock.patch("lib.sca.run", side_effect=fake_sca), \
             mock.patch("lib.mobsf.run", return_value=0), \
             mock.patch("lib.report.run", side_effect=fake_report):
            rc = CLI.main(["all", "--config", str(cfg_file), "--apk", str(apk), "--skip", "apkid"])

        self.assertEqual(rc, 0)
        wd = self.work / "com.example.all"
        manifest = C.load_run_manifest(wd)
        self.assertEqual(manifest["inventory"]["status"], "ok")
        self.assertEqual(manifest["inventory"]["budget_sec"], 33.0)
        self.assertEqual(manifest["static"]["budget_sec"], 444.0)
        self.assertEqual(manifest["sca"]["budget_sec"], 555.0)
        self.assertEqual(manifest["mobsf"]["status"], "not_run")
        self.assertEqual(manifest["report"]["budget_sec"], 77.0)
        self.assertIn("inventory.json", manifest["inventory"]["artefact_hashes"])
        self.assertIn("static.json", manifest["static"]["artefact_hashes"])
        self.assertIn("sca.json", manifest["sca"]["artefact_hashes"])
        self.assertIn("findings.all.json", manifest["report"]["artefact_hashes"])

        consolidated = C.load_consolidated_run_manifest(wd)
        self.assertEqual(set(consolidated["stages"]), {"inventory", "static", "sca", "sbom", "mobsf", "report"})
        self.assertFalse(consolidated["stages"]["static"]["budget_exceeded"])


class TestCacheIntegrityAndBudgetGuards(unittest.TestCase):
    """Regression coverage for index markers, cache tree integrity, budgets, and single-record CLI flow."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.work = self.root / "work"
        self.reports = self.root / "reports"
        self.cfg = C.Config({
            "paths": {
                "apks": str(self.root / "apks"),
                "work": str(self.work),
                "reports": str(self.reports),
            },
            "cache": {
                "enabled": True,
                "max_entries": 10,
                "max_bytes": 10 * 1024 * 1024,
            },
        })

    def tearDown(self):
        self.tmp.cleanup()

    def test_workdir_for_ignores_indexed_dir_missing_marker_and_clean_skips_index_mutation(self):
        apk = _make_fake_apk(self.root / "cleanme.apk", b"clean-bytes")
        pkg_dir = self.work / "com.example.cleanme"
        pkg_dir.mkdir(parents=True)
        C.write_json(pkg_dir / "inventory.json", {"package": "com.example.cleanme"})
        # Write index entry without creating apk.path marker inside pkg_dir
        C.update_work_index(apk, pkg_dir, cfg=self.cfg)
        resolved = C.workdir_for(apk, cfg=self.cfg)
        self.assertEqual(resolved, self.work / "cleanme")

        # Now add marker, remove index file, and confirm clean --apk does not re-populate index.json
        (pkg_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
        (pkg_dir / "apktool").mkdir()
        (pkg_dir / "apktool" / "dummy.txt").write_text("x", encoding="utf-8")
        (self.work / "index.json").unlink()
        rc = CL.run([apk], yes=True, cfg=self.cfg)
        self.assertEqual(rc, 0)
        self.assertFalse((pkg_dir / "apktool").exists())
        self.assertFalse((self.work / "index.json").exists())

    def test_cache_integrity_detects_tampered_or_extra_tree_files(self):
        apk = _make_fake_apk(self.root / "tamper.apk", b"tamper-payload")
        calls = {"decode": 0, "decompile": 0}

        def fake_decode(_apk, outdir, **_kw):
            calls["decode"] += 1
            _write_fake_apktool_tree(outdir, pkg="com.example.tamper")
            return outdir

        def fake_decompile(_apk, outdir, **_kw):
            calls["decompile"] += 1
            _write_fake_jadx_tree(outdir)
            return outdir

        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile):
            res1 = S.analyse_apk(apk, cfg=self.cfg)
            self.assertFalse(res1["cache"]["hit"])
            key = res1["cache"]["key"]
            entry_dir = C.cache_dir(cfg=self.cfg) / key
            self.assertTrue((entry_dir / "tree.sha256").is_file())

            # Tampering a cached Java source forces invalidation and clean rebuild
            sample_java = entry_dir / "jadx" / "sources" / "com" / "example" / "Sample.java"
            sample_java.write_text("// tampered\n", encoding="utf-8")
            res2 = S.analyse_apk(apk, cfg=self.cfg)
            self.assertFalse(res2["cache"]["hit"])
            self.assertEqual(calls, {"decode": 2, "decompile": 2})

            # Injecting an unmanifested file inside cached apktool tree also invalidates
            extra = entry_dir / "apktool" / "res" / "injected.xml"
            extra.parent.mkdir(parents=True, exist_ok=True)
            extra.write_text("<evil/>", encoding="utf-8")
            res3 = S.analyse_apk(apk, cfg=self.cfg)
            self.assertFalse(res3["cache"]["hit"])
            self.assertEqual(calls, {"decode": 3, "decompile": 3})

    def test_analyse_apk_propagates_caller_cfg_budgets_to_decode_and_decompile(self):
        apk = _make_fake_apk(self.root / "cfgprop.apk", b"cfg-payload")
        fake_tool = self.root / "tool.jar"
        fake_tool.write_bytes(b"jar")
        observed: list[tuple[str, int | None]] = []

        def fake_run(cmd, **kwargs):
            label = str(kwargs.get("progress_label") or "")
            observed.append((label, kwargs.get("timeout")))
            if "-o" in cmd:
                outdir = Path(cmd[cmd.index("-o") + 1])
                _write_fake_apktool_tree(outdir, pkg="com.example.cfgprop")
            elif "-d" in cmd:
                outdir = Path(cmd[cmd.index("-d") + 1])
                _write_fake_jadx_tree(outdir)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        caller_cfg = C.Config({
            "paths": {
                "apks": str(self.root / "apks"),
                "work": str(self.work),
                "reports": str(self.reports),
            },
            "cache": {"enabled": False},
            "budgets": {"static": 90},
        })
        old_global = C.CONFIG
        C.CONFIG = C.Config({"budgets": {"static": 1800}})
        try:
            with mock.patch.object(C, "tool", return_value=str(fake_tool)), \
                 mock.patch.object(C, "java_bin", return_value="java"), \
                 mock.patch.object(C, "run", side_effect=fake_run):
                S.analyse_apk(apk, cfg=caller_cfg)
        finally:
            C.CONFIG = old_global

        decoded_calls = [
            item for item in observed if item[0] in ("apktool decode", "jadx decompile")
        ]
        self.assertEqual(decoded_calls, [("apktool decode", 30), ("jadx decompile", 60)])

    def test_oversized_single_cache_entry_exceeding_max_bytes_is_skipped(self):
        small_apk = _make_fake_apk(self.root / "small.apk", b"small")
        big_apk = _make_fake_apk(self.root / "big.apk", b"big")
        tight_cfg = C.Config({
            "paths": {
                "apks": str(self.root / "apks"),
                "work": str(self.work),
                "reports": str(self.reports),
            },
            "cache": {"enabled": True, "max_entries": 5, "max_bytes": 24000},
        })

        def fake_decode(target_apk, outdir, **_kw):
            _write_fake_apktool_tree(outdir, pkg=f"com.example.{Path(target_apk).stem}")
            return outdir

        def fake_decompile(target_apk, outdir, **_kw):
            _write_fake_jadx_tree(outdir)
            if Path(target_apk).stem == "big":
                (outdir / "sources" / "com" / "example" / "Huge.java").write_text(
                    "class Huge { String s = \"" + ("A" * 16000) + "\"; }\n",
                    encoding="utf-8",
                )
            return outdir

        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile):
            res_small = S.analyse_apk(small_apk, cfg=tight_cfg)
            res_big = S.analyse_apk(big_apk, cfg=tight_cfg)

        cache_root = C.cache_dir(cfg=tight_cfg)
        self.assertTrue((cache_root / res_small["cache"]["key"]).is_dir())
        self.assertFalse((cache_root / res_big["cache"]["key"]).exists())

    def test_inventory_enforces_cumulative_stage_budget_across_subprocesses(self):
        """The inventory budget is one absolute deadline, not a per-child timeout.

        ``exec.run()`` now owns the deadline arithmetic (a child is waited on
        for ``min(timeout, deadline - now)``), so the stage hands each child
        the *same* monotonic stamp.  What this test pins is that the stamp
        really is the stage budget: an absolute ``now + 10``, and the same
        stamp for every child so the total is bounded no matter how many tools
        the stage spawns.
        """
        apk = _make_fake_apk(self.root / "inv.apk", b"inv-bytes")
        clock = {"now": 100.0}
        deadlines: list[float | None] = []

        def fake_monotonic():
            return clock["now"]

        def fake_run(cmd, **kwargs):
            deadlines.append(kwargs.get("deadline"))
            if "badging" in cmd:
                clock["now"] += 7.0
                return subprocess.CompletedProcess(
                    cmd, 0, "package: name='com.example.inv' versionCode='1'\n", ""
                )
            return subprocess.CompletedProcess(
                cmd,
                0,
                "Verified using v2 scheme (APK Signature Scheme v2): true\n"
                "Signer #1 certificate DN: CN=Test\n",
                "",
            )

        inv_cfg = C.Config({
            "paths": {
                "apks": str(self.root / "apks"),
                "work": str(self.work),
                "reports": str(self.reports),
            },
            "budgets": {"inventory": 10},
        })
        with mock.patch.object(INV.time, "monotonic", side_effect=fake_monotonic), \
             mock.patch.object(INV, "aapt_bin", return_value="/bin/aapt"), \
             mock.patch.object(INV, "apksigner_bin", return_value="/bin/apksigner"), \
             mock.patch.object(C, "run", side_effect=fake_run):
            res = INV.inventory(apk, cfg=inv_cfg)

        self.assertEqual(res["package"], "com.example.inv")
        self.assertEqual(len(deadlines), 2, deadlines)
        # Every child shares one absolute deadline: now + the stage budget.
        self.assertEqual(deadlines[0], 110.0, deadlines)
        self.assertEqual(deadlines[1], 110.0, deadlines)
        self.assertEqual(deadlines[0], deadlines[1])

    def test_inventory_deadline_caps_a_child_that_would_outlive_the_budget(self):
        """Enforcement lives in exec.run(); this runs a real child under it.

        With 7s of the 10s budget consumed by the first tool, the next child
        gets a deadline only ~3s away and is reaped by it rather than by its
        own request - so the stage cannot overrun its budget no matter how
        many tools it launches.
        """
        apk = _make_fake_apk(self.root / "inv2.apk", b"inv-bytes")
        clock = {"now": 100.0}
        deadlines: list[object] = []
        seen: dict[str, object] = {}
        real_run = C.run

        def fake_monotonic():
            return clock["now"]

        inv_cfg = C.Config({
            "paths": {
                "apks": str(self.root / "apks"),
                "work": str(self.work),
                "reports": str(self.reports),
            },
            "budgets": {"inventory": 10},
        })

        def fake_run(cmd, **kwargs):
            deadlines.append(kwargs.get("deadline"))
            if "badging" in cmd:
                clock["now"] += 7.0
                return subprocess.CompletedProcess(
                    cmd, 0, "package: name='com.example.inv2' versionCode='1'\n", ""
                )
            if seen.get("launched"):
                # The point is made by one real reaped child; the remaining
                # tools return instantly so the test stays fast.
                return subprocess.CompletedProcess(cmd, 1, "", "simulated tool failure")
            seen["launched"] = True
            # A real child, launched against the stage deadline exactly the
            # way the stage passes it.
            # ``C.run`` is patched here, so go through a direct reference to
            # the real implementation instead of recursing into the mock.
            return real_run([sys.executable, "-c", "import time; time.sleep(30)"],
                            deadline=kwargs.get("deadline"), check=False)

        with mock.patch.object(INV.time, "monotonic", side_effect=fake_monotonic), \
             mock.patch.object(INV, "aapt_bin", return_value="/bin/aapt"), \
             mock.patch.object(INV, "apksigner_bin", return_value="/bin/apksigner"), \
             mock.patch.object(INV, "keytool_bin", return_value="/bin/keytool"), \
             mock.patch.object(C, "run", side_effect=fake_run):
            res = INV.inventory(apk, cfg=inv_cfg)

        self.assertEqual(res["package"], "com.example.inv2")
        # badging, apksigner, and the keytool fallback share one deadline.
        # keytool_bin is mocked too: on a JDK-less runner the fallback would
        # not launch, and this assertion would depend on the ambient JDK.
        self.assertGreaterEqual(len(deadlines), 3, deadlines)
        self.assertEqual(deadlines[0], 110.0, deadlines)
        self.assertTrue(all(d == 110.0 for d in deadlines), deadlines)
        # apksigner saw a nonzero exit under its remaining budget, so the
        # cert block records the failure instead of pretending it verified;
        # a failed run is a verification state, not a missing-tools error.
        self.assertEqual(res["cert"].get("verification"), "verification_failed", res["cert"])
        self.assertEqual(res["cert"].get("schemes"), [], res["cert"])
        self.assertNotIn("neither apksigner nor keytool found", str(res["cert"].get("error")))

    def test_cli_static_records_stage_status_once(self):
        apk = _make_fake_apk(self.root / "once.apk", b"once-bytes")
        cfg_file = self.root / "once-cfg.json"
        cfg_file.write_text(json.dumps({
            "paths": {
                "apks": str(self.root / "apks"),
                "work": str(self.work),
                "reports": str(self.reports),
            },
            "budgets": {"static": 600},
        }), encoding="utf-8")

        def fake_decode(_apk, outdir, **_kw):
            _write_fake_apktool_tree(outdir, pkg="com.example.once")
            return outdir

        def fake_decompile(_apk, outdir, **_kw):
            _write_fake_jadx_tree(outdir)
            return outdir

        orig_record = C.record_stage_status
        recorded_stages: list[str] = []

        def spy_record(workdir, stage, *args, **kwargs):
            recorded_stages.append(stage)
            return orig_record(workdir, stage, *args, **kwargs)

        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile), \
             mock.patch.object(C, "record_stage_status", side_effect=spy_record):
            rc = CLI.main(["static", "--config", str(cfg_file), "--apk", str(apk)])

        self.assertEqual(rc, 0)
        self.assertEqual(recorded_stages, ["static"])
        manifest = C.load_run_manifest(self.work / "com.example.once")
        self.assertEqual(manifest["static"]["status"], "ok")
        self.assertEqual(manifest["static"]["budget_sec"], 600.0)

    def test_same_path_apk_replacement_wipes_stale_trees_and_uses_new_package_dir(self):
        apk = _make_fake_apk(self.root / "replaceable.apk", b"apk-v1-bytes")

        def fake_decode_v1(_apk, outdir, **_kw):
            _write_fake_apktool_tree(outdir, pkg="com.example.v1")
            return outdir

        def fake_decompile_v1(_apk, outdir, **_kw):
            _write_fake_jadx_tree(outdir)
            (outdir / "sources" / "com" / "example" / "OldOnly.java").write_text(
                "package com.example;\nclass OldOnly {}\n",
                encoding="utf-8",
            )
            return outdir

        with mock.patch.object(S, "decode", side_effect=fake_decode_v1), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile_v1):
            res1 = S.analyse_apk(apk, cfg=self.cfg)
        self.assertEqual(res1["package"], "com.example.v1")
        v1_dir = self.work / "com.example.v1"
        self.assertTrue((v1_dir / "jadx" / "sources" / "com" / "example" / "OldOnly.java").is_file())

        # Replace the APK at the same path with a new package and verify old dir is not reused
        _make_fake_apk(apk, b"apk-v2-different-pkg-bytes")

        def fake_decode_v2(_apk, outdir, **_kw):
            _write_fake_apktool_tree(outdir, pkg="com.example.v2")
            return outdir

        def fake_decompile_v2(_apk, outdir, **_kw):
            _write_fake_jadx_tree(outdir, url="http://v2.invalid/api")
            return outdir

        with mock.patch.object(S, "decode", side_effect=fake_decode_v2), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile_v2):
            res2 = S.analyse_apk(apk, cfg=self.cfg)

        self.assertEqual(res2["package"], "com.example.v2")
        self.assertEqual(C.workdir_for(apk, cfg=self.cfg), self.work / "com.example.v2")
        self.assertFalse((v1_dir / "apk.path").exists())

        # Replace again at the same path keeping package com.example.v2 (no OldOnly.java)
        _make_fake_apk(apk, b"apk-v3-same-pkg-bytes")
        (self.work / "com.example.v2" / "jadx" / "sources" / "com" / "example" / "StaleInV2.java").write_text(
            "class StaleInV2 {}\n",
            encoding="utf-8",
        )
        with mock.patch.object(S, "decode", side_effect=fake_decode_v2), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile_v2):
            res3 = S.analyse_apk(apk, cfg=self.cfg)

        self.assertEqual(res3["package"], "com.example.v2")
        self.assertFalse(
            (self.work / "com.example.v2" / "jadx" / "sources" / "com" / "example" / "StaleInV2.java").exists()
        )

    def test_clear_stage_status_does_not_resurrect_last_cleared_stage(self):
        wd = self.work / "com.example.clearlast"
        C.record_stage_status(wd, "static", "ok", artefacts=[], cfg=self.cfg)
        self.assertIn("static", C.load_run_manifest(wd))
        C.clear_stage_status(wd, "static")
        self.assertEqual(C.load_run_manifest(wd), {})
        consolidated = C.load_consolidated_run_manifest(wd, cfg=self.cfg)
        self.assertEqual(consolidated["stages"], {})

    def test_cache_eviction_between_lookup_and_restore_falls_back_to_cold_decode(self):
        apk = _make_fake_apk(self.root / "race.apk", b"race-bytes")
        calls = {"decode": 0, "decompile": 0}

        def fake_decode(_apk, outdir, **_kw):
            calls["decode"] += 1
            _write_fake_apktool_tree(outdir, pkg="com.example.race")
            return outdir

        def fake_decompile(_apk, outdir, **_kw):
            calls["decompile"] += 1
            _write_fake_jadx_tree(outdir)
            return outdir

        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile):
            res1 = S.analyse_apk(apk, cfg=self.cfg)
        self.assertFalse(res1["cache"]["hit"])

        # Clear cache between lookup and tree restoration by simulating concurrent eviction inside inventory
        def evict_during_inv(target_apk, cfg=None):
            C.clear_cache(cfg=self.cfg)
            return {
                "package": "com.example.race",
                "sha256": C.sha256_file(apk),
                "cert": {"sha256_cert": "00" * 32},
            }

        with mock.patch("lib.inventory.inventory", side_effect=evict_during_inv), \
             mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile):
            # Remove local trees and inventory.json so INV.inventory runs between lookup and restore
            shutil.rmtree(self.work / "com.example.race" / "apktool", ignore_errors=True)
            shutil.rmtree(self.work / "com.example.race" / "jadx", ignore_errors=True)
            (self.work / "com.example.race" / "inventory.json").unlink(missing_ok=True)
            res2 = S.analyse_apk(apk, cfg=self.cfg)

        self.assertEqual(calls, {"decode": 2, "decompile": 2})
        self.assertFalse(res2["cache"]["hit"])
        self.assertTrue((self.work / "com.example.race" / "static.json").is_file())

    def test_cli_stage_wrappers_record_error_on_failures_and_exclude_lock_wait_time(self):
        import threading
        import time

        apk = _make_fake_apk(self.root / "wrappers.apk", b"wrapper-bytes")
        wd = self.work / "com.example.wrappers"
        wd.mkdir(parents=True, exist_ok=True)
        (wd / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
        C.write_json(wd / "inventory.json", {"package": "com.example.wrappers", "sha256": C.sha256_file(apk)})
        C.update_work_index(apk, wd, cfg=self.cfg)

        # 1. SCA returning rc=1 even with sca.json written must record "error"
        cfg_sca = C.Config({
            "paths": {"apks": str(self.root), "work": str(self.work), "reports": str(self.reports)},
            "budgets": {"sca": 60, "mobsf": 0.03, "dynamic": 60},
            "mobsf": {"enabled": True},
        })
        stale_mobsf = wd / "mobsf.json"
        C.write_json(stale_mobsf, {"findings": [], "generated_at": "2020-01-01T00:00:00+0000"})
        stale_dyn = wd / "dynamic" / "findings.json"
        stale_dyn.parent.mkdir(parents=True, exist_ok=True)
        C.write_json(stale_dyn, [{"rule_id": "OLD"}])

        def fake_sca_fail(apks, cfg=None, deadline=None):
            C.write_json(wd / "sca.json", {"findings": [], "db_state": "no report"})
            return 1

        mock_sca_mod = type("ScaMod", (), {"run": staticmethod(fake_sca_fail)})()
        mock_mobsf_skip = type("MobsfMod", (), {"run": staticmethod(lambda apks, cfg=None, deadline=None: 0)})()
        mock_dyn_skip = type("DynMod", (), {"run": staticmethod(lambda *a, **kw: 0)})()

        CLI._run_sca_stage(mock_sca_mod, [apk], cfg=cfg_sca, strict=False)
        CLI._run_mobsf_stage(mock_mobsf_skip, [apk], cfg=cfg_sca, strict=False)
        CLI._run_dynamic_stage(
            mock_dyn_skip, [apk], pkg=None, duration=None, opts=None, via_proxy=False, cfg=cfg_sca, strict=False
        )
        manifest = C.load_run_manifest(wd)
        self.assertEqual(manifest["sca"]["status"], "error")
        self.assertEqual(manifest["mobsf"]["status"], "error")
        self.assertEqual(manifest["dynamic"]["status"], "error")

        # 2. Contended service lock wait time must not count toward stage duration/budget
        svc_lock = threading.Lock()
        holder_acquired = threading.Event()

        def hold_lock():
            svc_lock.acquire()
            holder_acquired.set()
            time.sleep(0.05)
            svc_lock.release()

        def fast_mobsf(apks, cfg=None, deadline=None):
            C.write_json(wd / "mobsf.json", {"findings": [], "generated_at": C.now_iso()})
            return 0

        t = threading.Thread(target=hold_lock)
        t.start()
        holder_acquired.wait(timeout=1.0)
        try:
            mock_mobsf_ok = type("MobsfModOk", (), {"run": staticmethod(fast_mobsf)})()
            CLI._run_mobsf_stage(mock_mobsf_ok, [apk], cfg=cfg_sca, strict=False, lock=svc_lock)
        finally:
            t.join(timeout=2.0)

        mobsf_entry = C.load_run_manifest(wd)["mobsf"]
        self.assertEqual(mobsf_entry["status"], "ok")
        self.assertFalse(mobsf_entry["budget_exceeded"])

    def test_cache_rejects_symlinked_source_trees_and_path_traversal_artefact_hashes(self):
        apk = _make_fake_apk(self.root / "sym.apk", b"sym-bytes")
        secret_file = self.root / "host_secret.txt"
        secret_file.write_text("SECRET_DO_NOT_COPY", encoding="utf-8")

        def fake_decode(_apk, outdir, **_kw):
            _write_fake_apktool_tree(outdir, pkg="com.example.sym")
            sym_path = outdir / "res" / "leak.txt"
            sym_path.parent.mkdir(parents=True, exist_ok=True)
            sym_path.symlink_to(secret_file)
            return outdir

        def fake_decompile(_apk, outdir, **_kw):
            _write_fake_jadx_tree(outdir)
            return outdir

        with mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile):
            res_sym = S.analyse_apk(apk, cfg=self.cfg)
        cache_root = C.cache_dir(cfg=self.cfg)
        self.assertFalse((cache_root / res_sym["cache"]["key"]).exists())

        # Now store a clean cache entry, then inject a parent traversal key into meta.json artefact_hashes
        apk2 = _make_fake_apk(self.root / "trav.apk", b"trav-bytes")

        def clean_decode(_apk, outdir, **_kw):
            _write_fake_apktool_tree(outdir, pkg="com.example.trav")
            return outdir

        with mock.patch.object(S, "decode", side_effect=clean_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile):
            res_clean = S.analyse_apk(apk2, cfg=self.cfg)
        entry_dir = cache_root / res_clean["cache"]["key"]
        meta = C.read_json(entry_dir / "meta.json")
        meta["artefact_hashes"]["../host_secret.txt"] = C.sha256_file(secret_file)
        C._atomic_write_json(entry_dir / "meta.json", meta)

        res_after = S.analyse_apk(apk2, cfg=self.cfg)
        self.assertFalse(res_after["cache"]["hit"])

    def test_budgets_apkid_controls_apkid_subprocess_timeout_on_loaded_config(self):
        apk = _make_fake_apk(self.root / "apkid_b.apk", b"apkid-bytes")
        seen_timeouts: list[int | None] = []

        def fake_run(cmd, **kwargs):
            seen_timeouts.append(kwargs.get("timeout"))
            return subprocess.CompletedProcess(cmd, 0, '{"files": []}', "")

        loaded = C.load_config()
        cfg = C.Config({
            **loaded,
            "paths": {"apks": str(self.root), "work": str(self.work), "reports": str(self.reports)},
            "budgets": {**(loaded.get("budgets") or {}), "apkid": 17},
        })
        with mock.patch.object(APKID, "apkid_bin", return_value="/bin/apkid"), \
             mock.patch.object(C, "run", side_effect=fake_run):
            APKID.scan_apk(apk, cfg=cfg, workdir=self.work / "com.example.apkidb")

        self.assertEqual(seen_timeouts, [17])
        apkid_manifest = C.load_run_manifest(self.work / "com.example.apkidb")["apkid"]
        self.assertEqual(apkid_manifest["status"], "ok")
        self.assertEqual(apkid_manifest["budget_sec"], 17.0)

    def test_explicit_cfg_forwarded_to_java_env_apksigner_keytool_and_dependency_check(self):
        apk = _make_fake_apk(self.root / "fwd.apk", b"fwd-bytes")
        custom_jdk = self.root / "custom-jdk"
        (custom_jdk / "bin").mkdir(parents=True)
        java_exe = custom_jdk / "bin" / "java"
        java_exe.write_text("#!/bin/sh\n", encoding="utf-8")
        keytool_exe = custom_jdk / "bin" / "keytool"
        keytool_exe.write_text("#!/bin/sh\n", encoding="utf-8")
        dc_script = self.root / "custom-dc.sh"
        dc_script.write_text("#!/bin/sh\n", encoding="utf-8")
        apksigner_exe = self.root / "custom-apksigner"
        apksigner_exe.write_text("#!/bin/sh\n", encoding="utf-8")

        custom_cfg = C.Config({
            "paths": {"apks": str(self.root), "work": str(self.work), "reports": str(self.reports)},
            "tools": {
                "java_jdk21": str(java_exe),
                "dependency_check": str(dc_script),
                "apksigner": str(apksigner_exe),
            },
            "budgets": {"sca": 77, "inventory": 25},
        })

        env_out = C.java_env(cfg=custom_cfg)
        self.assertEqual(env_out.get("JAVA_HOME"), str(custom_jdk))
        self.assertEqual(INV.apksigner_bin(cfg=custom_cfg), str(apksigner_exe.resolve()))
        self.assertEqual(INV.keytool_bin(cfg=custom_cfg), str(keytool_exe))

        seen_dc: list[tuple[list[str], dict | None]] = []

        def fake_dc_run(cmd, **kwargs):
            seen_dc.append((list(cmd), kwargs.get("env")))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(C, "run", side_effect=fake_dc_run):
            SCA._run_dc([apk], self.root / "dc-out", "proj", cfg=custom_cfg)

        self.assertEqual(len(seen_dc), 1)
        self.assertEqual(seen_dc[0][0][0], str(dc_script))
        self.assertEqual((seen_dc[0][1] or {}).get("JAVA_HOME"), str(custom_jdk))

    def test_multi_apk_batch_declared_failure_only_marks_failed_apks_as_error(self):
        apk_ok = _make_fake_apk(self.root / "batch_ok.apk", b"ok-bytes")
        apk_fail = _make_fake_apk(self.root / "batch_fail.apk", b"fail-bytes")
        wd_ok = self.work / "com.example.batchok"
        wd_fail = self.work / "com.example.batchfail"
        for apk, wd, pkg in (
            (apk_ok, wd_ok, "com.example.batchok"),
            (apk_fail, wd_fail, "com.example.batchfail"),
        ):
            wd.mkdir(parents=True, exist_ok=True)
            (wd / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            C.write_json(wd / "inventory.json", {"package": pkg, "sha256": C.sha256_file(apk)})
            C.update_work_index(apk, wd, cfg=self.cfg)

        # Pre-seed a stale dynamic artefact only for apk_fail
        (wd_fail / "dynamic").mkdir(parents=True, exist_ok=True)
        C.write_json(wd_fail / "dynamic" / "findings.json", [{"rule_id": "STALE"}])

        batch_cfg = C.Config({
            "paths": {"apks": str(self.root), "work": str(self.work), "reports": str(self.reports)},
            "mobsf": {"enabled": True},
        })

        def batch_sca(apks, cfg=None, deadline=None):
            C.write_json(wd_ok / "sca.json", {"findings": [], "db_state": "ok; osv: not run"})
            C.write_json(wd_fail / "sca.json", {"findings": [], "db_state": "no report; osv: not run"})
            raise C.StageFailure("SCA failed for 1 target(s)",
                                 failures={str(apk_fail): "dependency-check produced no report"}, rc=1)

        def batch_mobsf(apks, cfg=None, deadline=None):
            C.write_json(wd_ok / "mobsf.json", {"findings": [], "generated_at": C.now_iso()})
            raise C.StageFailure("MobSF scan failed for 1 target(s)",
                                 failures={str(apk_fail): "MobSF upload failed"}, rc=1)

        def batch_dyn(apks, **kwargs):
            (wd_ok / "dynamic").mkdir(parents=True, exist_ok=True)
            C.write_json(wd_ok / "dynamic" / "findings.json", [])
            raise C.StageFailure("dynamic analysis failed for 1 target(s)",
                                 failures={str(apk_fail): "instrumentation failed"}, rc=1)

        CLI._run_sca_stage(type("ScaMod", (), {"run": staticmethod(batch_sca)})(), [apk_ok, apk_fail], cfg=batch_cfg, strict=False)
        CLI._run_mobsf_stage(type("MobsfMod", (), {"run": staticmethod(batch_mobsf)})(), [apk_ok, apk_fail], cfg=batch_cfg, strict=False)
        CLI._run_dynamic_stage(
            type("DynMod", (), {"run": staticmethod(batch_dyn)})(),
            [apk_ok, apk_fail], pkg=None, duration=None, opts=None, via_proxy=False, cfg=batch_cfg, strict=False,
        )

        m_ok = C.load_run_manifest(wd_ok)
        m_fail = C.load_run_manifest(wd_fail)
        for st in ("sca", "mobsf", "dynamic"):
            self.assertEqual(m_ok[st]["status"], "ok")
            self.assertEqual(m_fail[st]["status"], "error")

    def test_workdir_for_tolerates_vanished_marker_during_fallback_scan(self):
        apk = _make_fake_apk(self.root / "vanish.apk", b"vanish-bytes")
        racing_dir = self.work / "com.example.racing"
        target_dir = self.work / "com.example.target"
        racing_dir.mkdir(parents=True)
        target_dir.mkdir(parents=True)
        racing_marker = racing_dir / "apk.path"
        racing_marker.write_text("/some/other.apk", encoding="utf-8")
        (target_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")

        orig_read_text = Path.read_text

        def flaky_read_text(path_self, *args, **kwargs):
            if path_self == racing_marker:
                raise FileNotFoundError(path_self)
            return orig_read_text(path_self, *args, **kwargs)

        with mock.patch.object(Path, "read_text", flaky_read_text):
            resolved = C.workdir_for(apk, cfg=self.cfg)
        self.assertEqual(resolved, target_dir)


if __name__ == "__main__":
    unittest.main()


class TestStageDeadlineEnforcement(unittest.TestCase):
    """The per-target stage budget is enforced, and its expiry is explicit."""

    def setUp(self):
        self.old_cfg = C.CONFIG.copy() if isinstance(C.CONFIG, C.Config) else dict(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.reports = self.root / "reports"
        self.work.mkdir(parents=True)
        self.reports.mkdir(parents=True)

    def tearDown(self):
        C.CONFIG = C.Config(self.old_cfg)
        self.td.cleanup()

    def _apk(self, name: str) -> Path:
        return _make_fake_apk(self.root / name, name.encode())

    def _inv_stub(self, apk: Path, pkg: str) -> dict:
        return {
            "package": pkg,
            "sha256": C.sha256_file(apk),
            "cert": {"v1_only": False, "schemes": ["v2"]},
            "badging": {},
        }

    def test_static_deadline_stops_jadx_after_decode_consumed_the_budget(self):
        # One shared per-target deadline: the decode child is reaped when the
        # budget is spent, and jadx never starts.  The stage records
        # ``timeout`` — under the old warning-only behavior this same run
        # would have soldiered on to a fresh 60s jadx window and recorded a
        # clean ``ok`` with only an over-budget warning.
        apk = self._apk("shared-deadline.apk")
        cfg_file = self.root / "shared-dl-cfg.json"
        cfg_file.write_text(json.dumps({
            "paths": {"apks": str(self.root), "work": str(self.work), "reports": str(self.reports)},
            "budgets": {"static": 1, "inventory": 60},
        }), encoding="utf-8")
        fake_tool = self.root / "tool.jar"
        fake_tool.write_bytes(b"jar")
        launched: list[list[str]] = []
        real_run = C.run

        def fake_run(cmd, **kwargs):
            launched.append([str(c) for c in cmd])
            # A real child, waited on with exactly the timeout/deadline the
            # stage handed over, so the reap exercises the process-group path.
            return real_run([sys.executable, "-c", "import time; time.sleep(20)"],
                            timeout=kwargs.get("timeout"),
                            deadline=kwargs.get("deadline"), check=False)

        with mock.patch("lib.inventory.inventory", return_value=self._inv_stub(apk, "com.example.shared")), \
             mock.patch.object(C, "tool", return_value=str(fake_tool)), \
             mock.patch.object(C, "java_bin", return_value="java"), \
             mock.patch.object(C, "run", side_effect=fake_run), \
             mock.patch.object(C, "warn"):
            rc = CLI.main(["static", "--config", str(cfg_file), "--apk", str(apk), "--no-cache"])

        self.assertEqual(rc, 0)
        wd = C.workdir_for(apk, cfg=C.load_config(str(cfg_file)))
        marker = C.load_run_manifest(wd)["static"]
        self.assertEqual(marker["status"], "timeout", marker)
        self.assertTrue(marker["budget_exceeded"])
        self.assertIn("deadline", str(marker.get("reason") or ""))
        # jadx was never launched: every launched command is the decode shape.
        self.assertTrue(launched)
        for cmd in launched:
            self.assertNotIn("--deobf", cmd)
            self.assertNotIn("-d", cmd[1:], cmd)

    def test_static_deadline_persists_partial_artefact_marked_interrupted(self):
        # A deadline spent during the scan phases keeps the findings collected
        # so far in a partial static.json whose coverage self-declares the
        # interruption, and the cache never stores the partial results.
        apk = self._apk("partial-keep.apk")
        cfg = C.Config({
            "paths": {"apks": str(self.root), "work": str(self.work), "reports": str(self.reports)},
            "cache": {"enabled": True, "max_entries": 5, "max_bytes": 1024 * 1024},
        })
        clock = {"now": 1000.0}

        def fake_monotonic():
            clock["now"] += 0.1
            return clock["now"]

        def fake_decode(_apk, outdir, **_kw):
            clock["now"] = 1008.0  # most of the 10s budget is spent
            _write_fake_apktool_tree(outdir, pkg="com.example.partial")
            # A real asset surface: the resource scan has units to iterate so
            # the spent deadline is observed between them.
            assets = outdir / "assets"
            assets.mkdir(parents=True, exist_ok=True)
            for i in range(30):
                (assets / f"f{i:02d}.txt").write_text(f"asset {i}\n", encoding="utf-8")
            return outdir

        def fake_decompile(_apk, outdir, **_kw):
            clock["now"] = 1009.0
            _write_fake_jadx_tree(outdir)
            src = outdir / "sources" / "com" / "example"
            (src / "Third.java").write_text(
                'package com.example;\n'
                'import javax.crypto.Cipher;\n'
                'public class Third {\n'
                '    void call() throws Exception { Cipher.getInstance("AES/ECB/PKCS5Padding"); }\n'
                '}\n', encoding="utf-8")
            return outdir

        dl = C.StageDeadline(budget=10.0, at=1010.0)
        with mock.patch("time.monotonic", side_effect=fake_monotonic), \
             mock.patch.object(S, "decode", side_effect=fake_decode), \
             mock.patch.object(S, "decompile", side_effect=fake_decompile), \
             mock.patch.object(INV, "inventory", return_value=self._inv_stub(apk, "com.example.partial")):
            with self.assertRaises(C.StageTimeout) as ctx:
                S.analyse_apk(apk, cfg=cfg, deadline=dl)
        self.assertIn("deadline", str(ctx.exception))

        wd = C.workdir_for(apk, cfg=cfg)
        doc = C.read_json(wd / "static.json")
        self.assertIsInstance(doc, dict)
        cov = doc["coverage"]
        self.assertTrue(str(cov.get("interrupted") or "").startswith("stage deadline exceeded"))
        self.assertTrue(any("stopped early" in n for n in cov.get("notes", [])))
        self.assertTrue(cov["resource_scan"]["interrupted_deadline"])
        # Findings collected before the deadline are kept in the partial artefact.
        self.assertTrue(doc["findings"], "code findings from completed files survive")
        # The interrupted run is never cached as a complete one.
        cache_root = C.cache_dir(cfg=cfg)
        self.assertFalse(any(cache_root.glob("*/static.json")) if cache_root.exists() else False)

    def test_expired_static_deadline_raises_before_any_child(self):
        apk = self._apk("pre-spent.apk")
        dl = C.StageDeadline(budget=10.0, at=1.0)  # long spent
        launched: list = []

        def fake_run(cmd, **kwargs):
            launched.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(C, "run", side_effect=fake_run), \
             mock.patch.object(C, "tool", return_value=str(self.root / "nope.jar")):
            with self.assertRaises(C.StageTimeout):
                S.analyse_apk(apk, cfg=C.Config({
                    "paths": {"apks": str(self.root), "work": str(self.work),
                              "reports": str(self.reports)},
                }), deadline=dl)
        self.assertEqual(launched, [], "no child may start on a spent deadline")

    def test_decode_child_keeps_its_per_tool_timeout_alongside_the_deadline(self):
        # The per-tool partition stays as the secondary guard: the child is
        # waited on for min(per-tool cap, deadline - now), and both values are
        # handed to exec.run together.
        apk = self._apk("guard.apk")
        fake_tool = self.root / "guard.jar"
        fake_tool.write_bytes(b"jar")
        seen: list[tuple[object, object]] = []

        def fake_run(cmd, **kwargs):
            seen.append((kwargs.get("timeout"), kwargs.get("deadline")))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        dl = C.StageDeadline(budget=90.0, at=424242.0)
        with mock.patch.object(C, "tool", return_value=str(fake_tool)), \
             mock.patch.object(C, "java_bin", return_value="java"), \
             mock.patch.object(C, "run", side_effect=fake_run):
            S.decode(apk, self.root / "gd", cfg=C.Config({"budgets": {"static": 90}}), deadline=dl)
            S.decompile(apk, self.root / "gj", cfg=C.Config({"budgets": {"static": 90}}), deadline=dl)
        self.assertEqual(seen, [(30, 424242.0), (60, 424242.0)])
