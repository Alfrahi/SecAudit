"""Tests for first-class .aab support, Frida-Gadget repacking, live mitmproxy proxy-engine, Android --attach, and plugin readiness."""
from __future__ import annotations

import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "audit"))

import audit as AUD  # noqa: E402
from lib import aab as AAB  # noqa: E402
from lib import androguard_plugin as AG  # noqa: E402
from lib import apkid as APKID  # noqa: E402
from lib import common as C  # noqa: E402
from lib import dynamic as D  # noqa: E402
from lib import frida_setup as FS  # noqa: E402
from lib import gadget as GAD  # noqa: E402
from lib import inventory as INV  # noqa: E402
from lib import mitmproxy_plugin as MP  # noqa: E402
from lib import preflight as PF  # noqa: E402
from lib import semgrep_plugin as SEM  # noqa: E402
from lib import static as S  # noqa: E402
from lib import zap as Z  # noqa: E402


def _encode_varint(value: int) -> bytes:
    out = bytearray()
    v = int(value)
    while True:
        byte = v & 0x7F
        v >>= 7
        if v:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def _pb_field_bytes(field_no: int, payload: bytes) -> bytes:
    return _encode_varint((field_no << 3) | 2) + _encode_varint(len(payload)) + payload


def _build_proto_manifest(package_name: str) -> bytes:
    """Construct a minimal aapt.pb.XmlNode manifest with package=<package_name>."""
    attr_pkg = _pb_field_bytes(2, b"package") + _pb_field_bytes(3, package_name.encode("utf-8"))
    elem = (
        _pb_field_bytes(3, b"manifest")
        + _pb_field_bytes(4, attr_pkg)
    )
    return _pb_field_bytes(1, elem)


def _write_synthetic_aab(
    dest: Path,
    *,
    package_name: str = "com.example.aabdemo",
    extra_entries: dict[str, bytes] | None = None,
    symlink_entry: str | None = None,
) -> None:
    manifest_pb = _build_proto_manifest(package_name)
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("BundleConfig.pb", b"\x08\x01")
        zf.writestr("base/manifest/AndroidManifest.xml", manifest_pb)
        zf.writestr("base/dex/classes.dex", b"dex\n035\x00" + b"\x00" * 24)
        zf.writestr("base/assets/config.txt", b"env=prod\n")
        zf.writestr("base/root/res/raw/keep.txt", b"root-ok")
        zf.writestr("META-INF/com/android/build/gradle/app-metadata.properties", b"appMetadataVersion=1.1")
        if extra_entries:
            for k, v in extra_entries.items():
                zf.writestr(k, v)
        if symlink_entry:
            zi = zipfile.ZipInfo(symlink_entry)
            zi.create_system = 3
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, b"/etc/passwd")


def _cfg_for(tmp_dir: Path) -> C.Config:
    base = dict(C.load_config())
    base["paths"] = {
        "work": str(tmp_dir / "work"),
        "reports": str(tmp_dir / "reports"),
    }
    base["cache"] = {"enabled": False}
    return C.Config(base)


class TestAabIngestionAndRouting(unittest.TestCase):
    def test_proto_manifest_parser_and_zip_guards(self) -> None:
        raw = _build_proto_manifest("com.example.proto.bundle")
        self.assertEqual(AAB.detect_manifest_format(raw), "protobuf")
        self.assertEqual(AAB.extract_package_from_proto_manifest(raw), "com.example.proto.bundle")

        # Full AAPT2 wire layout: namespace_declaration (1), namespace_uri (2),
        # name (3), attributes (4, namespaced + un-namespaced), nested child XmlNode (5).
        ns_decl = _pb_field_bytes(1, b"android") + _pb_field_bytes(2, b"http://schemas.android.com/apk/res/android")
        attr_namespaced_pkg = (
            _pb_field_bytes(1, b"http://schemas.android.com/apk/res/android")
            + _pb_field_bytes(2, b"package")
            + _pb_field_bytes(3, b"com.wrong.namespaced")
        )
        attr_real_pkg = (
            _pb_field_bytes(1, b"")
            + _pb_field_bytes(2, b"package")
            + _pb_field_bytes(3, b"com.example.realaapt2")
        )
        child_app = _pb_field_bytes(1, _pb_field_bytes(3, b"application"))
        full_elem = (
            ns_decl and _pb_field_bytes(1, ns_decl)
        ) + _pb_field_bytes(2, b"") + _pb_field_bytes(3, b"manifest") + _pb_field_bytes(4, attr_namespaced_pkg) + _pb_field_bytes(4, attr_real_pkg) + _pb_field_bytes(5, child_app)
        full_proto = _pb_field_bytes(1, full_elem)
        self.assertEqual(AAB.extract_package_from_proto_manifest(full_proto), "com.example.realaapt2")

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = _cfg_for(tmp)
            slip_aab = tmp / "slip.aab"
            _write_synthetic_aab(slip_aab, extra_entries={"base/assets/../../evil.txt": b"bad"})
            meta_slip = AAB.extract_aab(slip_aab, tmp / "w1", cfg=cfg)
            self.assertFalse((tmp / "evil.txt").exists())
            with zipfile.ZipFile(meta_slip["apk_path"], "r") as zf:
                self.assertFalse(any("evil.txt" in n or ".." in n for n in zf.namelist()))

            sym_aab = tmp / "sym.aab"
            _write_synthetic_aab(sym_aab, symlink_entry="base/assets/link.txt")
            meta_sym = AAB.extract_aab(sym_aab, tmp / "w2", cfg=cfg)
            with zipfile.ZipFile(meta_sym["apk_path"], "r") as zf:
                self.assertNotIn("assets/link.txt", zf.namelist())

            bad_info = zipfile.ZipInfo("big.bin")
            bad_info.file_size = AAB.AAB_MAX_ENTRY_BYTES + 1
            bomb_aab = tmp / "bomb.aab"
            _write_synthetic_aab(bomb_aab)
            with zipfile.ZipFile(bomb_aab, "r") as zf:
                with self.assertRaises(ValueError):
                    AAB._read_bounded_zip_entry(zf, bad_info, AAB.AAB_MAX_ENTRY_BYTES)

    def test_safe_zip_member_rejects_nul_bytes(self) -> None:
        self.assertFalse(AAB._safe_zip_member("a\x00b"))
        self.assertFalse(AAB._safe_zip_member("\x00"))
        self.assertFalse(AAB._safe_zip_member("base/\x00/evil"))
        self.assertTrue(AAB._safe_zip_member("base/dex/classes.dex"))
        self.assertTrue(AAB._safe_zip_member("META-INF/MANIFEST.MF"))

    def test_migrate_aab_extract_refuses_out_of_root_and_symlinked_extract(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = _cfg_for(tmp)
            work_root = Path(cfg["paths"]["work"])
            with mock.patch.dict(os.environ):
                os.environ.pop("SECAUDIT_WORK_DIR", None)

                external_extract = tmp / "external" / "aab_extract"
                external_extract.mkdir(parents=True)
                (external_extract / "base-static.apk").write_bytes(b"external-apk")
                (external_extract / "sentinel.txt").write_text("keep", encoding="utf-8")
                target_dir = work_root / "com.example.target"
                meta = {
                    "apk_path": str(external_extract / "base-static.apk"),
                    "extract_dir": str(external_extract),
                    "aab_sha256": "external-sha",
                    "mode": "pure_python_base",
                }
                migrated_apk, migrated_meta = AAB.migrate_aab_extract(meta, target_dir, cfg=cfg)
                self.assertTrue(external_extract.is_dir())
                self.assertEqual(
                    (external_extract / "sentinel.txt").read_text(encoding="utf-8"), "keep")
                self.assertEqual((external_extract / "base-static.apk").read_bytes(), b"external-apk")
                self.assertEqual(migrated_apk, target_dir / "aab_extract" / "base-static.apk")
                self.assertFalse(migrated_apk.exists())
                self.assertEqual(migrated_meta["extract_dir"], target_dir / "aab_extract")
                self.assertFalse((target_dir / "aab_extract" / "aab_meta.json").exists())

                victim_extract = tmp / "victim" / "aab_extract"
                victim_extract.mkdir(parents=True)
                (victim_extract / "base-static.apk").write_bytes(b"victim-apk")
                (victim_extract / "sentinel.txt").write_text("keep", encoding="utf-8")
                link_extract = work_root / "linkslug" / "aab_extract"
                link_extract.parent.mkdir(parents=True)
                link_extract.symlink_to(victim_extract, target_is_directory=True)
                link_target = work_root / "com.example.linktarget"
                link_meta = {
                    "apk_path": str(link_extract / "base-static.apk"),
                    "extract_dir": str(link_extract),
                    "aab_sha256": "victim-sha",
                    "mode": "pure_python_base",
                }
                AAB.migrate_aab_extract(link_meta, link_target, cfg=cfg)
                self.assertTrue(link_extract.is_symlink())
                self.assertEqual(
                    (victim_extract / "sentinel.txt").read_text(encoding="utf-8"), "keep")
                self.assertFalse((link_target / "aab_extract" / "sentinel.txt").exists())

    def test_migrate_aab_extract_moves_in_root_extract_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = _cfg_for(tmp)
            work_root = Path(cfg["paths"]["work"])
            with mock.patch.dict(os.environ):
                os.environ.pop("SECAUDIT_WORK_DIR", None)
                old_extract = work_root / "com.example.old" / "aab_extract"
                old_extract.mkdir(parents=True)
                (old_extract / "base-static.apk").write_bytes(b"in-root-apk")
                C.write_json(old_extract / "aab_meta.json", {"aab_sha256": "in-root-sha"})
                target_dir = work_root / "com.example.new"
                meta = {
                    "apk_path": str(old_extract / "base-static.apk"),
                    "extract_dir": str(old_extract),
                    "aab_sha256": "in-root-sha",
                    "mode": "pure_python_base",
                }
                migrated_apk, migrated_meta = AAB.migrate_aab_extract(meta, target_dir, cfg=cfg)
                self.assertEqual(migrated_apk, target_dir / "aab_extract" / "base-static.apk")
                self.assertEqual(migrated_apk.read_bytes(), b"in-root-apk")
                self.assertFalse(old_extract.exists())
                self.assertEqual(migrated_meta["extract_dir"], target_dir / "aab_extract")
                written = C.read_json(target_dir / "aab_extract" / "aab_meta.json")
                self.assertEqual(written["aab_sha256"], "in-root-sha")
                self.assertEqual(written["extract_dir"],
                                 str((target_dir / "aab_extract").resolve()))

    def test_pure_python_aab_extract_inventory_and_static_package_migration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = _cfg_for(tmp)
            aab_path = tmp / "demo-release.aab"
            pkg = "com.example.aabclean"
            _write_synthetic_aab(aab_path, package_name=pkg)

            with mock.patch.object(AAB, "find_bundletool", return_value=None):
                inv = INV.inventory(aab_path, cfg=cfg)
                self.assertEqual(inv["package"], pkg)
                wd = C.workdir_for(aab_path, cfg=cfg)
                self.assertEqual(wd.name, C.slugify(pkg))
                self.assertEqual((wd / "apk.path").read_text(encoding="utf-8").strip(), str(aab_path.resolve()))
                meta = AAB.resolve_aab_meta(aab_path, cfg=cfg)
                self.assertIsNotNone(meta)
                self.assertEqual(meta["mode"], "pure_python_base")
                self.assertTrue(meta["split_dynamic_limited"])
                self.assertTrue((wd / "aab_extract" / "base-static.apk").is_file())
                self.assertTrue((wd / "aab_extract" / "aab_meta.json").is_file())
                self.assertTrue(Path(meta["apk_path"]).is_file())

                # Signing provenance is explicit and separated: the certificate
                # evidence describes the extracted/generated scan APK
                # (cert_source preserved), and the original bundle's signing is
                # recorded as not established rather than inherited.
                self.assertEqual(inv["cert_source"], "extracted_apk")
                provenance = inv.get("signing_provenance") or {}
                self.assertEqual(provenance.get("artifact"), "derived_apk")
                self.assertEqual(provenance.get("derivation"), "pure_python_base")
                self.assertEqual(provenance.get("original_aab_signing"), "not_established")
                self.assertIn("scan APK", provenance.get("note", ""))

                # Verify static analysis recognizes .aab, unpacks assets when apktool skips proto manifest,
                # and keeps apk.path pointed at the canonical .aab file.
                with (
                    mock.patch.object(S, "decode", return_value=None),
                    mock.patch.object(S, "decompile", return_value=None),
                ):
                    res = S.analyse_apk(aab_path, skip_decompile=True, cfg=cfg)
                self.assertEqual(res["package"], pkg)
                self.assertTrue((wd / "apktool" / "assets" / "config.txt").is_file())
                self.assertTrue((wd / "apktool" / "res" / "raw" / "keep.txt").is_file())
                self.assertEqual((wd / "apk.path").read_text(encoding="utf-8").strip(), str(aab_path.resolve()))

                eff = AUD._effective_apk_target(aab_path, cfg=cfg)
                self.assertEqual(eff, Path(meta["apk_path"]))

    def test_bundletool_universal_mode_mocked_and_dynamic_refuses_split_without_universal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = _cfg_for(tmp)
            aab_path = tmp / "bt-demo.aab"
            pkg = "com.example.bundletool"
            _write_synthetic_aab(aab_path, package_name=pkg)
            bt_bin = tmp / "bundletool.jar"
            bt_bin.write_text("stub", encoding="utf-8")

            def _fake_run(cmd, **_kw):
                out_idx = cmd.index("--output") if "--output" in cmd else -1
                if out_idx < 0:
                    for arg in cmd:
                        if str(arg).startswith("--output="):
                            out_path = Path(str(arg).split("=", 1)[1])
                            break
                    else:
                        raise AssertionError(f"missing --output in {cmd}")
                else:
                    out_path = Path(cmd[out_idx + 1])
                with zipfile.ZipFile(out_path, "w") as apks_zf:
                    apks_zf.writestr("universal.apk", b"PK\x03\x04universal-apk-payload")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with (
                mock.patch.object(AAB, "find_bundletool", return_value=str(bt_bin)),
                mock.patch.object(C, "run", side_effect=_fake_run),
            ):
                meta = AAB.extract_aab(aab_path, tmp / "wd_bt", cfg=cfg)
            self.assertEqual(meta["mode"], "bundletool_universal")
            self.assertFalse(meta["split_dynamic_limited"])
            self.assertTrue(Path(meta["apk_path"]).is_file())

            # Without bundletool, dynamic run raises StageUnavailable for split AAB.
            # Device discovery is mocked so the refusal is hermetic: neither
            # adb nor the emulator binary needs to exist.
            with mock.patch.object(AAB, "find_bundletool", return_value=None), \
                    mock.patch("lib.device.list_devices", return_value=[]), \
                    mock.patch("lib.device.emulator_avds", return_value=[]):
                with self.assertRaises(C.StageUnavailable):
                    D.run([aab_path], cfg=cfg)


class TestGadgetRepackagingAndCli(unittest.TestCase):
    def test_gadget_validation_patch_manifest_smali_idempotency_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = _cfg_for(tmp)
            apk = tmp / "app-target.apk"
            apk.write_bytes(b"PK\x03\x04dummy-apk")
            gadget_so = tmp / "libfrida-gadget.so"
            gadget_so.write_bytes(b"\x7fELFdummy-gadget")

            # Validation rejects non-loopback host, bad arch, bad port, bad on_load.
            with self.assertRaises(ValueError):
                GAD.patch_apk_with_gadget_info(apk, gadget_so, listen_host="0.0.0.0", cfg=cfg)
            with self.assertRaises(ValueError):
                GAD.patch_apk_with_gadget_info(apk, gadget_so, arch="mips64", cfg=cfg)
            with self.assertRaises(ValueError):
                GAD.patch_apk_with_gadget_info(apk, gadget_so, port=70000, cfg=cfg)
            with self.assertRaises(ValueError):
                GAD.patch_apk_with_gadget_info(apk, gadget_so, on_load="sleep", cfg=cfg)

            # Create tool stubs so zipalign/apksigner resolution succeeds.
            zipalign_bin = tmp / "zipalign"
            apksigner_bin = tmp / "apksigner"
            apktool_bin = tmp / "apktool"
            for tool_f in (zipalign_bin, apksigner_bin, apktool_bin):
                tool_f.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                tool_f.chmod(0o755)
            cfg["tools"] = {
                **dict(cfg.get("tools") or {}),
                "apktool": str(apktool_bin),
                "zipalign": str(zipalign_bin),
                "apksigner": str(apksigner_bin),
            }

            launcher_smali = (
                ".class public Lcom/example/demo/MainActivity;\n"
                ".super Landroid/app/Activity;\n\n"
                ".method public constructor <init>()V\n"
                "    .locals 0\n"
                "    invoke-direct {p0}, Landroid/app/Activity;-><init>()V\n"
                "    return-void\n"
                ".end method\n"
            )

            def _fake_run(cmd, **_kw):
                cmd_s = " ".join(str(x) for x in cmd)
                if "apktool" in cmd_s and " d " in f" {cmd_s} ":
                    out_dir = Path(cmd[cmd.index("-o") + 1])
                    (out_dir / "smali" / "com" / "example" / "demo").mkdir(parents=True, exist_ok=True)
                    (out_dir / "AndroidManifest.xml").write_text(
                        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.demo">\n'
                        '  <application android:label="Demo">\n'
                        '    <activity android:name=".MainActivity" android:exported="true">\n'
                        '      <intent-filter>\n'
                        '        <action android:name="android.intent.action.MAIN"/>\n'
                        '        <category android:name="android.intent.category.LAUNCHER"/>\n'
                        '      </intent-filter>\n'
                        '    </activity>\n'
                        '  </application>\n'
                        '</manifest>\n',
                        encoding="utf-8",
                    )
                    (out_dir / "smali" / "com" / "example" / "demo" / "MainActivity.smali").write_text(
                        launcher_smali, encoding="utf-8"
                    )
                elif "apktool" in cmd_s and " b " in f" {cmd_s} ":
                    built = Path(cmd[cmd.index("-o") + 1])
                    built.write_bytes(b"PK\x03\x04built")
                elif "keytool" in cmd_s and "-keystore" in cmd:
                    ks_out = Path(cmd[cmd.index("-keystore") + 1])
                    ks_out.write_bytes(b"dummy-keystore")
                elif "zipalign" in cmd_s:
                    aligned = Path(cmd[-1])
                    aligned.write_bytes(b"PK\x03\x04aligned")
                elif "apksigner" in cmd_s:
                    # Handle signing command cleanly without system keystore
                    for i, tok in enumerate(cmd):
                        if tok == "--ks" and i + 1 < len(cmd):
                            Path(cmd[i + 1]).write_bytes(b"dummy-keystore")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with (
                mock.patch.object(C, "run", side_effect=_fake_run),
                mock.patch.object(C, "which", side_effect=lambda name: str(tmp / name) if name in ("zipalign", "apksigner") else shutil.which(name)),
            ):
                # Test smali helper idempotency directly before full pipeline run.
                sm_file = tmp / "Idem.smali"
                sm_file.write_text(launcher_smali, encoding="utf-8")
                self.assertTrue(GAD._inject_smali_load_library(sm_file))
                first_txt = sm_file.read_text(encoding="utf-8")
                self.assertIn("System;->loadLibrary", first_txt)
                self.assertFalse(GAD._inject_smali_load_library(sm_file))
                self.assertEqual(sm_file.read_text(encoding="utf-8"), first_txt)

                info = GAD.patch_apk_with_gadget_info(
                    apk,
                    gadget_so,
                    arch="arm64-v8a",
                    listen_host="127.0.0.1",
                    port=27099,
                    on_load="resume",
                    inject_smali=True,
                    cfg=cfg,
                )

                self.assertEqual(info["package"], "com.example.demo")
                self.assertTrue(info["manifest_patched"])
                self.assertTrue(bool(info["injected_smali"]))
                self.assertIn("MainActivity.smali", info["injected_smali"])
                self.assertTrue(info["aligned"])
                self.assertTrue(info["signed"])
                self.assertEqual(info["port"], 27099)

                wd = C.workdir_for(apk, cfg=cfg)
                unpacked = wd / "gadget" / "unpacked"
                cfg_so = unpacked / "lib" / "arm64-v8a" / "libfrida-gadget.config.so"
                self.assertTrue((unpacked / "lib" / "arm64-v8a" / "libfrida-gadget.so").is_file())
                self.assertTrue(cfg_so.is_file())
                cfg_doc = json.loads(cfg_so.read_text(encoding="utf-8"))
                self.assertEqual(cfg_doc["interaction"]["address"], "127.0.0.1")
                self.assertEqual(cfg_doc["interaction"]["port"], 27099)
                self.assertEqual(cfg_doc["interaction"]["on_load"], "resume")
                man_txt = (unpacked / "AndroidManifest.xml").read_text(encoding="utf-8")
                self.assertIn("android.permission.INTERNET", man_txt)
                self.assertIn("extractNativeLibs", man_txt)
                self.assertTrue((wd / "gadget" / "gadget.json").is_file())

                # CLI entry point forwards options cleanly.
                with mock.patch.object(GAD, "patch_apk_with_gadget_info", return_value=info) as pg_mock:
                    with (
                        mock.patch.object(C, "load_config", return_value=cfg),
                        mock.patch("sys.stdout", io.StringIO()),
                    ):
                        rc = AUD.main([
                            "patch-gadget",
                            "--apk", str(apk),
                            "--gadget-so", str(gadget_so),
                            "--arch", "arm64-v8a",
                            "--port", "27099",
                            "--no-inject-smali",
                        ])
                self.assertEqual(rc, 0)
                pg_mock.assert_called_once()
                self.assertFalse(pg_mock.call_args.kwargs["inject_smali"])


class TestDynamicAttachMitmproxyAndPreflight(unittest.TestCase):
    def test_android_attach_gadget_mode_skips_frida_server_and_cleans_forward(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = _cfg_for(tmp)
            apk = tmp / "gadget-app.apk"
            apk.write_bytes(b"PK\x03\x04apk")
            pkg = "com.example.gadgetattach"
            wd = Path(cfg["paths"]["work"]) / C.slugify(pkg)
            (wd / "gadget").mkdir(parents=True, exist_ok=True)
            (wd / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            C.write_json(wd / "inventory.json", {"package": pkg, "activity": ".MainActivity"})
            C.write_json(wd / "gadget" / "gadget.json", {"port": 27088})

            fake_session = mock.MagicMock()
            fake_session.pid = 4321
            fake_script = mock.MagicMock()
            fake_session.create_script.return_value = fake_script
            fake_usb_dev = mock.MagicMock()
            fake_usb_dev.id = "emulator-5554"
            # USB attach fails so loopback adb forward path is exercised cleanly.
            fake_usb_dev.attach.side_effect = RuntimeError("no frida-server on usb")
            fake_remote_dev = mock.MagicMock()
            fake_remote_dev.attach.return_value = fake_session
            fake_mgr = mock.MagicMock()
            fake_mgr.add_remote_device.return_value = fake_remote_dev

            fake_frida = mock.MagicMock()
            fake_frida.get_device.return_value = fake_usb_dev
            fake_frida.get_device_manager.return_value = fake_mgr

            adb_calls: list[tuple[str, ...]] = []

            def _fake_adb(*args, **_kw):
                adb_calls.append(tuple(str(a) for a in args))
                joined = " ".join(str(a) for a in args)
                if "pidof" in joined:
                    return subprocess.CompletedProcess(["adb", *args], 0, "4321\n", "")
                return subprocess.CompletedProcess(["adb", *args], 0, "", "")

            with (
                mock.patch.dict(sys.modules, {"frida": fake_frida}),
                mock.patch.object(D.D, "select_device", return_value="emulator-5554"),
                mock.patch.object(D.D, "pkg_installed", return_value=True),
                mock.patch.object(D.D, "adb", side_effect=_fake_adb),
                mock.patch.object(FS, "ensure_running", side_effect=AssertionError("must not call frida_setup.ensure_running with --attach")),
                mock.patch.object(D, "load_scripts", return_value=("/* stub */", ["ssl"])),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                rc = D.run([apk], duration=0, cfg=cfg, attach=True)

            self.assertEqual(rc, 0)
            self.assertTrue(any("forward" in c and "tcp:27088" in c for c in adb_calls))
            self.assertTrue(any("--remove" in c and "tcp:27088" in c for c in adb_calls))
            fake_remote_dev.attach.assert_called_once_with("Gadget")

    def test_live_mitmproxy_engine_concurrent_capture_and_finally_abort_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = _cfg_for(tmp)
            apk = tmp / "proxy-app.apk"
            apk.write_bytes(b"PK\x03\x04apk")
            pkg = "com.example.mitmproxy"
            wd = Path(cfg["paths"]["work"]) / C.slugify(pkg)
            wd.mkdir(parents=True, exist_ok=True)
            (wd / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            C.write_json(wd / "inventory.json", {"package": pkg, "activity": ".MainActivity"})

            fake_session = mock.MagicMock()
            fake_session.pid = 777
            fake_script = mock.MagicMock()
            fake_session.create_script.return_value = fake_script
            fake_dev = mock.MagicMock()
            fake_dev.id = "emulator-5554"
            fake_dev.spawn.return_value = 777
            fake_dev.attach.return_value = fake_session
            fake_frida = mock.MagicMock()
            fake_frida.get_device.return_value = fake_dev

            fake_handle = {"pid": 9999}
            mitm_finish_result = {
                "status": "ok",
                "findings": [
                    {
                        "rule_id": "MITM-CLEARTEXT-TRAFFIC",
                        "title": "Cleartext HTTP",
                        "severity": "medium",
                        "confidence": "confirmed",
                        "masvs": "MASVS-NETWORK-1",
                        "evidence": "http://api.live-test.invalid/login",
                        "location": "http://api.live-test.invalid/login",
                        "engine": "mitmproxy",
                        "extra": {"host": "api.live-test.invalid"},
                    }
                ],
                "requests_observed": 1,
            }

            adb_ok_calls: list[tuple[str, ...]] = []

            def _fake_adb_ok(*args, **_kw):
                adb_ok_calls.append(tuple(str(a) for a in args))
                joined = " ".join(str(a) for a in args)
                if "get global http_proxy" in joined:
                    return subprocess.CompletedProcess(["adb", *args], 0, "null\n", "")
                if "pidof" in joined:
                    return subprocess.CompletedProcess(["adb", *args], 0, "777\n", "")
                return subprocess.CompletedProcess(["adb", *args], 0, "", "")

            with (
                mock.patch.dict(sys.modules, {"frida": fake_frida}),
                mock.patch.object(D.D, "select_device", return_value="emulator-5554"),
                mock.patch.object(D.D, "pkg_installed", return_value=True),
                mock.patch.object(D.D, "clear_data", return_value=None),
                mock.patch.object(D.D, "adb", side_effect=_fake_adb_ok),
                mock.patch.object(FS, "ensure_running", return_value=True),
                mock.patch.object(D, "load_scripts", return_value=("/* stub */", ["ssl"])),
                mock.patch.object(Z, "set_proxy_on_device") as z_set_proxy,
                mock.patch.object(MP, "start_live_proxy", return_value=fake_handle) as sp_mock,
                mock.patch.object(MP, "finish_live_proxy", return_value=mitm_finish_result) as fp_mock,
                mock.patch.object(MP, "abort_live_proxy") as ab_mock,
                mock.patch("sys.stdout", io.StringIO()),
            ):
                rc = D.run([apk], duration=0, via_proxy=True, proxy_engine="mitmproxy", cfg=cfg)

            self.assertEqual(rc, 0)
            z_set_proxy.assert_not_called()
            sp_mock.assert_called_once()
            self.assertEqual(sp_mock.call_args.kwargs["serial"], "emulator-5554")
            self.assertEqual(sp_mock.call_args.kwargs["package"], pkg)
            fp_mock.assert_called_once()
            self.assertEqual(fp_mock.call_args.args[0], fake_handle)
            self.assertEqual(fp_mock.call_args.kwargs["package"], pkg)
            ab_mock.assert_not_called()
            manifest = C.read_json(wd / "run_manifest.json") or {}
            self.assertEqual(manifest.get("stages", {}).get("mitmproxy", {}).get("status"), "ok")

            # Verify abort_live_proxy cleanup runs when Frida attach fails mid-capture.
            fake_dev.attach.side_effect = RuntimeError("frida crash")

            def _fake_adb_err(*args, **_kw):
                return subprocess.CompletedProcess(["adb", *args], 0, "", "")

            with (
                mock.patch.dict(sys.modules, {"frida": fake_frida}),
                mock.patch.object(D.D, "select_device", return_value="emulator-5554"),
                mock.patch.object(D.D, "pkg_installed", return_value=True),
                mock.patch.object(D.D, "clear_data", return_value=None),
                mock.patch.object(D.D, "adb", side_effect=_fake_adb_err),
                mock.patch.object(FS, "ensure_running", return_value=True),
                mock.patch.object(D, "load_scripts", return_value=("/* stub */", ["ssl"])),
                mock.patch.object(MP, "start_live_proxy", return_value=fake_handle),
                mock.patch.object(MP, "abort_live_proxy") as ab_mock2,
                mock.patch("sys.stdout", io.StringIO()),
            ):
                with self.assertRaises(C.StageFailure) as err_ctx:
                    D.run([apk], duration=0, via_proxy=True, proxy_engine="mitmproxy", cfg=cfg)
            self.assertNotEqual(err_ctx.exception.rc, 0)
            ab_mock2.assert_called_once_with(fake_handle)

            # CLI forwarding via `dynamic` and `all --with-dynamic --proxy --proxy-engine mitmproxy --attach`.
            with (
                mock.patch.object(C, "load_config", return_value=cfg),
                mock.patch.object(AUD, "_run_dynamic_stage", return_value=(0, None)) as rds_mock,
                mock.patch("sys.stdout", io.StringIO()),
            ):
                rc_cli = AUD.main([
                    "dynamic", "--apk", str(apk), "--proxy", "--proxy-engine", "mitmproxy", "--attach", "--duration", "5",
                ])
            self.assertEqual(rc_cli, 0)
            self.assertEqual(rds_mock.call_args.kwargs["proxy_engine"], "mitmproxy")
            self.assertTrue(rds_mock.call_args.kwargs["attach"])

    def test_preflight_plugin_readiness_summary_resolves_r2_exodus_androguard_and_venv_analyzers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ghidra_home = tmp / "ghidra"
            (ghidra_home / "support").mkdir(parents=True)
            headless = ghidra_home / "support" / "analyzeHeadless"
            headless.write_text("#!/bin/sh\n", encoding="utf-8")
            headless.chmod(0o755)
            flow_jar = tmp / "flowdroid.jar"
            flow_jar.write_text("jar", encoding="utf-8")
            venv_analyzers = tmp / ".venv-analyzers" / "bin"
            venv_analyzers.mkdir(parents=True)
            (venv_analyzers / "semgrep").write_text("#!/bin/sh\n", encoding="utf-8")
            (venv_analyzers / "semgrep").chmod(0o755)

            cfg = _cfg_for(tmp)
            cfg["tools"] = {**dict(cfg.get("tools") or {}), "ghidra": str(ghidra_home)}
            cfg["analyzers"] = {
                **dict(cfg.get("analyzers") or {}),
                "flowdroid": {**dict((cfg.get("analyzers") or {}).get("flowdroid") or {}), "jar": str(flow_jar)},
                "ghidra": {**dict((cfg.get("analyzers") or {}).get("ghidra") or {}), "ghidra_home": str(ghidra_home)},
            }

            def _fake_which(name: str):
                if name == "r2":
                    return "/usr/bin/r2"
                if name == "java":
                    return "/usr/bin/java"
                return None

            with (
                mock.patch.object(C, "ROOT", tmp),
                mock.patch("shutil.which", side_effect=_fake_which),
                mock.patch("os.access", return_value=True),
            ):
                rows = {row["name"]: row for row in PF.plugin_readiness_summary(cfg)}

            self.assertEqual(len(rows), 13)
            self.assertEqual(rows["r2frida"]["cli_status"], "installed")
            self.assertEqual(rows["r2frida"]["cli_path"], "/usr/bin/r2")
            self.assertEqual(rows["exodus"]["cli_status"], "built-in")
            self.assertEqual(rows["flowdroid"]["cli_status"], "installed")
            self.assertEqual(rows["ghidra"]["cli_status"], "installed")
            self.assertEqual(rows["semgrep"]["cli_status"], "installed")
            self.assertIn(".venv-analyzers", rows["semgrep"]["cli_path"])
            self.assertIn(rows["androguard"]["cli_status"], ("installed", "missing"))

    def test_venv_analyzers_resolution_consistent_across_plugins_and_preflight(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            vbin = tmp / ".venv-analyzers" / "bin"
            vbin.mkdir(parents=True)
            for tool_name in ("apkid", "semgrep", "mitmdump", "python"):
                p = vbin / tool_name
                p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                p.chmod(0o755)
            cfg = _cfg_for(tmp)
            cfg["analyzers"]["semgrep"]["binary"] = "semgrep"
            cfg["analyzers"]["mitmproxy"]["binary"] = "mitmdump"

            with (
                mock.patch.object(C, "ROOT", tmp),
                mock.patch("shutil.which", return_value=None),
                mock.patch.object(C, "which", return_value=None),
                mock.patch("os.access", return_value=True),
                mock.patch.object(SEM.Path, "resolve", autospec=True, side_effect=lambda self: Path(str(self))),
                mock.patch("importlib.util.find_spec", return_value=None),
                mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["python"], 0, "", "")),
            ):
                # Isolate sys.executable dir so only .venv-analyzers/bin can match.
                fake_py = tmp / "isolated-venv" / "bin" / "python"
                fake_py.parent.mkdir(parents=True)
                fake_py.write_text("", encoding="utf-8")
                with (
                    mock.patch.object(APKID.sys, "executable", str(fake_py)),
                    mock.patch.object(SEM.sys, "executable", str(fake_py)),
                    mock.patch.object(MP.sys, "executable", str(fake_py)),
                    mock.patch.object(AG.sys, "executable", str(fake_py)),
                ):
                    self.assertEqual(Path(APKID.apkid_bin(cfg)).parent, vbin)
                    self.assertEqual(Path(SEM.semgrep_bin(cfg)).parent, vbin)
                    self.assertEqual(Path(MP.mitmdump_bin(cfg)).parent, vbin)
                    self.assertEqual(Path(AG.resolve_python_bin(cfg)).parent, vbin)

    def test_standalone_aab_stages_route_workdirs_migrate_stale_and_gate_mobsf(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = _cfg_for(tmp)
            pkg = "com.example.standaloneaab"
            aab_v1 = tmp / "bundle-app.aab"
            _write_synthetic_aab(aab_v1, package_name=pkg, extra_entries={"base/assets/v1.txt": b"v1"})
            slug_dir = Path(cfg["paths"]["work"]) / C.slugify(pkg)

            # Verify protobuf parser ignores nameless XmlElement blocks and caps varint loops.
            nameless = _pb_field_bytes(1, _pb_field_bytes(4, _pb_field_bytes(2, b"package") + _pb_field_bytes(3, b"com.bad.nameless")))
            self.assertIsNone(AAB.extract_package_from_proto_manifest(nameless))
            with self.assertRaises(ValueError):
                AAB._read_varint(b"\x80" * 12, 0)

            # bundletool OSError falls back cleanly to pure-Python base extraction.
            with (
                mock.patch.object(AAB, "find_bundletool", return_value="/missing/bundletool.jar"),
                mock.patch.object(C, "run", side_effect=FileNotFoundError("no java")),
            ):
                eff_apk, meta_v1 = AAB.resolve_aab_if_needed(aab_v1, cfg=cfg)
            self.assertEqual(meta_v1["mode"], "pure_python_base")
            self.assertTrue(eff_apk.is_file())
            self.assertFalse((eff_apk.parent / "bundle.apks").exists())

            # Rebuild v2 at another workdir and verify migrate_aab_extract replaces stale cache with differing aab_sha256.
            aab_v2 = tmp / "bundle-app.aab"
            _write_synthetic_aab(aab_v2, package_name=pkg, extra_entries={"base/assets/v2.txt": b"v2"})
            new_sha = C.sha256_file(aab_v2)
            stale_wd = tmp / "stale_wd"
            meta_v2 = AAB.extract_aab(aab_v2, stale_wd, cfg=cfg)
            migrated_apk, migrated_meta = AAB.migrate_aab_extract(meta_v2, slug_dir, cfg=cfg)
            self.assertEqual(migrated_meta["aab_sha256"], new_sha)
            with zipfile.ZipFile(migrated_apk, "r") as zf:
                self.assertIn("assets/v2.txt", zf.namelist())
                self.assertNotIn("assets/v1.txt", zf.namelist())

            # Standalone SBOM, apkid, and plugin stage write status & manifests into work/<pkg>/, never work/<stem>/.
            fresh_dir = tmp / "fresh"
            fresh_dir.mkdir()
            fresh_cfg = _cfg_for(fresh_dir)
            fresh_aab = fresh_dir / "rel-bundle.aab"
            _write_synthetic_aab(fresh_aab, package_name=pkg)
            fake_runner = mock.MagicMock()
            fake_runner.discover.return_value = {
                "apkid": {"name": "apkid", "stage": "apkid", "artefact": "findings.apkid.json"},
                "exodus": {"name": "exodus", "stage": "exodus", "artefact": "findings.exodus.json"},
            }
            fake_runner.run_plugin.return_value = {"status": "ran_no_findings", "findings": 0}
            fake_sbom = mock.MagicMock()
            fake_sbom.export_sbom.return_value = {"cdx": str(Path(fresh_cfg["paths"]["work"]) / pkg / "sbom.cdx.json"), "components": 0}
            fake_mobsf = mock.MagicMock()
            fresh_cfg["mobsf"]["enabled"] = True

            with mock.patch.object(AAB, "find_bundletool", return_value=None):
                AUD._run_apkid_stage(fake_runner, fresh_aab, cfg=fresh_cfg, strict=False)
                AUD._run_optional_plugin_stage(fake_runner, fresh_aab, cfg=fresh_cfg, strict=False, manifest={"name": "exodus", "stage": "exodus"})
                AUD._run_sbom_stage(fake_sbom, fresh_aab, cfg=fresh_cfg, strict=False)
                rc_m, strict_m = AUD._run_mobsf_stage(fake_mobsf, [fresh_aab], cfg=fresh_cfg, strict=True)

            pkg_wd = Path(fresh_cfg["paths"]["work"]) / C.slugify(pkg)
            stem_wd = Path(fresh_cfg["paths"]["work"]) / C.slugify(fresh_aab.stem)
            self.assertFalse((stem_wd / "run_manifest.json").exists())
            manifest = C.read_json(pkg_wd / "run_manifest.json") or {}
            self.assertEqual(manifest.get("stages", {}).get("apkid", {}).get("status"), "ok")
            self.assertEqual(manifest.get("stages", {}).get("exodus", {}).get("status"), "ok")
            self.assertEqual(manifest.get("stages", {}).get("sbom", {}).get("status"), "ok")
            self.assertEqual(manifest.get("stages", {}).get("mobsf", {}).get("status"), "not_run")
            self.assertEqual((rc_m, strict_m), (0, 2))
            fake_mobsf.run.assert_not_called()

            # Standalone sca writes canonical .aab sha256 when inventory has not run yet.
            from lib import sca as SCA
            with (
                mock.patch.object(SCA, "_run_dc", return_value=None),
                mock.patch.object(SCA, "_db_usable", return_value=(False, "mocked offline")),
                mock.patch.object(SCA, "collect_dependencies", return_value=[]),
            ):
                eff_fresh, _ = AAB.resolve_aab_if_needed(fresh_aab, cfg=fresh_cfg)
                # dependency-check produced no report: the stage still writes
                # sca.json, then declares the failure naming the target.
                with self.assertRaises(C.StageFailure):
                    SCA.run([eff_fresh], cfg=fresh_cfg)
            sca_doc = C.read_json(pkg_wd / "sca.json") or {}
            self.assertEqual(sca_doc.get("apk_sha256"), C.sha256_file(fresh_aab))

    def test_standalone_aab_sbom_syft_sha_match_and_static_deferred_apk_path_wipe(self) -> None:
        from lib import sbom as SB
        from lib import sca as SCA
        from lib import syft_plugin as SY

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = _cfg_for(tmp)
            cfg["analyzers"]["syft"] = {"enabled": True, "binary": "syft"}
            pkg = "com.example.aabsha"
            aab_path = tmp / "v1" / "bundle.aab"
            aab_path.parent.mkdir(parents=True)
            _write_synthetic_aab(aab_path, package_name=pkg)
            expected_aab_sha = C.sha256_file(aab_path)

            with mock.patch.object(AAB, "find_bundletool", return_value=None):
                eff_apk, _meta = AAB.resolve_aab_if_needed(aab_path, cfg=cfg)
            pkg_wd = Path(cfg["paths"]["work"]) / C.slugify(pkg)
            # Ensure inventory.json does not exist yet (standalone order).
            self.assertFalse((pkg_wd / "inventory.json").exists())

            dep_item = {
                "name": "OkHttp",
                "ecosystem": "Maven",
                "group": "com.squareup.okhttp3",
                "artifact": "okhttp",
                "version": "4.12.0",
                "purl": "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0",
                "source": "sca",
                "cves": [],
            }
            with (
                mock.patch.object(SCA, "_run_dc", return_value=None),
                mock.patch.object(SCA, "_db_usable", return_value=(False, "mocked offline")),
                mock.patch.object(SCA, "collect_dependencies", return_value=[dep_item]),
            ):
                # The stage writes sca.json first, then declares the failure
                # (StageFailure naming the target) because dependency-check
                # produced no report.
                with self.assertRaises(C.StageFailure):
                    SCA.run([eff_apk], cfg=cfg)

            syft_payload = json.dumps({
                "artifacts": [
                    {
                        "name": "com.google.code.gson:gson",
                        "version": "2.10.1",
                        "type": "java-archive",
                        "purl": "pkg:maven/com.google.code.gson/gson@2.10.1",
                        "metadata": {"pomProperties": {"groupId": "com.google.code.gson", "artifactId": "gson"}},
                    }
                ],
                "source": {"type": "file", "target": eff_apk.name},
                "descriptor": {"name": "syft", "version": "1.20.0"},
            })
            with mock.patch.object(SY, "syft_bin", return_value="/usr/bin/syft"):
                SY.scan_apk(eff_apk, cfg=cfg, workdir=pkg_wd, runner=lambda *_a: syft_payload)

            syft_cdx = C.read_json(pkg_wd / "sbom.syft.cdx.json") or {}
            syft_hashes = ((syft_cdx.get("metadata") or {}).get("component") or {}).get("hashes") or []
            self.assertTrue(
                any(h.get("alg") == "SHA-256" and h.get("content") == expected_aab_sha for h in syft_hashes)
            )

            with mock.patch.object(C, "warn") as warn_mock:
                sbom_info = SB.export_sbom(eff_apk, cfg=cfg, workdir=pkg_wd)
            cdx_doc = C.read_json(Path(sbom_info["cdx"])) or {}
            root_hashes = ((cdx_doc.get("metadata") or {}).get("component") or {}).get("hashes") or []
            self.assertTrue(
                any(h.get("alg") == "SHA-256" and h.get("content") == expected_aab_sha for h in root_hashes)
            )
            comp_purls = {c.get("purl") for c in (cdx_doc.get("components") or [])}
            self.assertIn("pkg:maven/com.squareup.okhttp3/okhttp@4.12.0", comp_purls)
            self.assertIn("pkg:maven/com.google.code.gson/gson@2.10.1", comp_purls)
            self.assertFalse(
                any("not tied to this APK" in str(c.args[0]) for c in warn_mock.call_args_list)
            )

            # Moving identical .aab bytes to a new path after a crashed/partial run must still wipe
            # stale apktool/jadx trees via deferred write_marker=False.
            old_path = "/old/crashed/run/bundle.aab"
            (pkg_wd / "apk.path").write_text(old_path, encoding="utf-8")
            C.update_work_index(old_path, pkg_wd, cfg=cfg)
            stale_jadx = pkg_wd / "jadx" / "sources" / "Stale.java"
            stale_jadx.parent.mkdir(parents=True, exist_ok=True)
            stale_jadx.write_text("class Stale {}", encoding="utf-8")
            (pkg_wd / "inventory.json").unlink(missing_ok=True)
            (pkg_wd / "static.json").unlink(missing_ok=True)

            moved_aab = tmp / "v2" / "bundle.aab"
            moved_aab.parent.mkdir(parents=True)
            shutil.copy2(aab_path, moved_aab)

            def _fake_decode(_target: Path, out_dir: Path, **_kw) -> Path:
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / "AndroidManifest.xml").write_text(
                    f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{pkg}"><application/></manifest>',
                    encoding="utf-8",
                )
                return out_dir

            with (
                mock.patch.object(AAB, "find_bundletool", return_value=None),
                mock.patch.object(S, "decode", side_effect=_fake_decode),
                mock.patch.object(INV, "inventory", return_value={"package": pkg, "sha256": expected_aab_sha, "cert": {"v1_only": False}, "badging": {"firsts": {}}, "size": 100}),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                S.analyse_apk(moved_aab, skip_decompile=True, cfg=cfg)

            self.assertFalse(stale_jadx.exists())
            self.assertEqual((pkg_wd / "apk.path").read_text(encoding="utf-8"), str(moved_aab.resolve()))
            idx = C.load_work_index(Path(cfg["paths"]["work"]), cfg=cfg)
            self.assertNotIn(old_path, idx)
            self.assertEqual(idx.get(str(moved_aab.resolve())), C.slugify(pkg))

    def test_attach_wait_mode_zero_pid_cleanup_and_mitmproxy_abort_never_persists(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = _cfg_for(tmp)
            apk = tmp / "wait-gadget.apk"
            apk.write_bytes(b"PK\x03\x04apk")
            pkg = "com.example.waitgadget"
            wd = Path(cfg["paths"]["work"]) / C.slugify(pkg)
            (wd / "gadget").mkdir(parents=True, exist_ok=True)
            (wd / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
            C.write_json(wd / "inventory.json", {"package": pkg, "activity": ".MainActivity"})
            gadget_apk = wd / "gadget" / "wait-gadget-signed.apk"
            gadget_apk.write_bytes(b"PK\x03\x04signed")
            C.write_json(wd / "gadget" / "gadget.json", {"port": 27055, "patched_apk": str(gadget_apk)})

            # workdir_for resolves gadget APKs and symlinked work roots cleanly back to package slug dir.
            self.assertEqual(C.workdir_for(gadget_apk, cfg=cfg).resolve(), wd.resolve())
            sym_work = tmp / "sym-work"
            sym_work.symlink_to(Path(cfg["paths"]["work"]))
            sym_cfg = _cfg_for(tmp)
            sym_cfg["paths"]["work"] = str(sym_work)
            self.assertEqual(C.workdir_for(sym_work / C.slugify(pkg) / "gadget" / "wait-gadget-signed.apk", cfg=sym_cfg).resolve(), wd.resolve())

            # sess.pid == 0 (Gadget wait mode) must invoke attach_dev.resume(0), skip pm clear/uninstall,
            # clean up remote device, and abort live mitmproxy without finish_live_proxy if script.load fails.
            fake_session = mock.MagicMock()
            fake_session.pid = 0
            fake_script = mock.MagicMock()
            fake_session.create_script.return_value = fake_script
            fake_usb_dev = mock.MagicMock()
            fake_usb_dev.attach.side_effect = RuntimeError("no usb server")
            fake_remote_dev = mock.MagicMock()
            fake_remote_dev.attach.return_value = fake_session
            fake_mgr = mock.MagicMock()
            fake_mgr.enumerate_devices.return_value = []
            fake_mgr.add_remote_device.return_value = fake_remote_dev
            fake_frida = mock.MagicMock()
            fake_frida.get_device.return_value = fake_usb_dev
            fake_frida.get_device_manager.return_value = fake_mgr

            def _adb(*args, **_kw):
                if "pidof" in " ".join(str(a) for a in args):
                    return subprocess.CompletedProcess(["adb"], 0, "5555\n", "")
                return subprocess.CompletedProcess(["adb"], 0, "", "")

            with (
                mock.patch.dict(sys.modules, {"frida": fake_frida}),
                mock.patch.object(D.D, "select_device", return_value="emulator-5554"),
                mock.patch.object(D.D, "pkg_installed", return_value=True),
                mock.patch.object(D.D, "clear_data", side_effect=AssertionError("attach must not clear_data")) as _cd,
                mock.patch.object(D.D, "uninstall", side_effect=AssertionError("attach must not uninstall")) as _un,
                mock.patch.object(D.D, "adb", side_effect=_adb),
                mock.patch.object(FS, "ensure_running", side_effect=AssertionError("must not install frida-server")),
                mock.patch.object(D, "load_scripts", return_value=("/* stub */", ["ssl"])),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                rc = D.run([apk], duration=0, cfg=cfg, attach=True)
            self.assertEqual(rc, 0)
            fake_remote_dev.resume.assert_called_once_with(0)
            fake_mgr.remove_remote_device.assert_called_once_with("127.0.0.1:27055")

            # Crash during script.load with realistic mitmproxy handle must abort, never persist.
            fake_script.load.side_effect = RuntimeError("script load failed")
            real_shaped_handle = MP._LiveProxyHandle({"pid": 1234, "proc": mock.MagicMock(), "out_path": str(tmp / "x.jsonl")})
            with (
                mock.patch.dict(sys.modules, {"frida": fake_frida}),
                mock.patch.object(D.D, "select_device", return_value="emulator-5554"),
                mock.patch.object(D.D, "pkg_installed", return_value=True),
                mock.patch.object(D.D, "adb", side_effect=_adb),
                mock.patch.object(FS, "ensure_running", return_value=True),
                mock.patch.object(D, "load_scripts", return_value=("/* stub */", ["ssl"])),
                mock.patch.object(MP, "start_live_proxy", return_value=real_shaped_handle),
                mock.patch.object(MP, "finish_live_proxy", side_effect=AssertionError("crashed run must not persist mitmproxy")),
                mock.patch.object(MP, "abort_live_proxy") as ab_mock,
                mock.patch("sys.stdout", io.StringIO()),
            ):
                with self.assertRaises(C.StageFailure) as fail_ctx:
                    D.run([apk], duration=0, via_proxy=True, proxy_engine="mitmproxy", cfg=cfg, attach=True)
            self.assertEqual(fail_ctx.exception.rc, 1)
            self.assertEqual(set(fail_ctx.exception.failures), {str(apk)})
            ab_mock.assert_called_once_with(real_shaped_handle)
            manifest = C.read_json(wd / "run_manifest.json") or {}
            self.assertEqual(manifest.get("stages", {}).get("mitmproxy", {}).get("status"), "error")

            # KeyboardInterrupt during start_live_proxy cleanly closes ExitStack & _stop_live_session.
            with (
                mock.patch.object(MP, "mitmdump_bin", return_value="/usr/bin/mitmdump"),
                mock.patch.object(MP, "mitmdump_version", return_value="11.1.2"),
                mock.patch.object(D.D, "is_emulator", return_value=True),
                mock.patch.object(MP, "_get_device_http_proxy", return_value=""),
                mock.patch.object(MP, "_wait_for_listener", side_effect=KeyboardInterrupt()),
                mock.patch.object(MP, "_stop_live_session") as stop_mock,
                mock.patch("subprocess.Popen") as popen_mock,
            ):
                popen_mock.return_value = mock.MagicMock(stdout=io.BytesIO(b""), stderr=io.BytesIO(b""), poll=mock.MagicMock(return_value=None))
                with self.assertRaises(KeyboardInterrupt):
                    MP.start_live_proxy(wd, serial="emulator-5554", package=pkg, cfg=cfg)
            stop_mock.assert_called_once()

            # patch-gadget --host CLI flag, stale unpacked/ cleanup, wrapper apktool, and passfile signing.
            gso = tmp / "g.so"
            gso.write_bytes(b"\x7fELF")
            wrap_apktool = tmp / "apktool-wrapper"
            wrap_apktool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            wrap_apktool.chmod(0o755)
            stale_dir = wd / "gadget" / "unpacked" / "lib" / "armeabi-v7a"
            stale_dir.mkdir(parents=True, exist_ok=True)
            stale_so = stale_dir / "libfrida-gadget.so"
            stale_so.write_bytes(b"stale-abi")
            cfg["tools"] = {**dict(cfg.get("tools") or {}), "apktool": str(wrap_apktool), "apksigner": "/usr/bin/apksigner"}
            recorded_cmds: list[list[str]] = []

            def _fake_gadget_run(cmd, **_kw):
                recorded_cmds.append([str(c) for c in cmd])
                cmd_s = " ".join(str(c) for c in cmd)
                if " d " in f" {cmd_s} ":
                    out_d = Path(cmd[cmd.index("-o") + 1])
                    out_d.mkdir(parents=True, exist_ok=True)
                    (out_d / "AndroidManifest.xml").write_text(
                        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{pkg}"><application><activity android:name=".MainActivity"/></application></manifest>',
                        encoding="utf-8",
                    )
                elif " b " in f" {cmd_s} ":
                    Path(cmd[cmd.index("-o") + 1]).write_bytes(b"PK\x03\x04rebuilt")
                elif "keytool" in cmd_s:
                    Path(cmd[cmd.index("-keystore") + 1]).write_bytes(b"ephemeral-ks")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with (
                mock.patch.object(C, "run", side_effect=_fake_gadget_run),
                mock.patch.object(GAD.INV, "apksigner_bin", return_value=str(wrap_apktool)),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                GAD.patch_apk_with_gadget_info(apk, gso, arch="arm64-v8a", listen_host="127.0.0.2", inject_smali=False, cfg=cfg)
            self.assertFalse(stale_so.exists())
            self.assertTrue((wd / "gadget" / "unpacked" / "lib" / "arm64-v8a" / "libfrida-gadget.so").is_file())
            self.assertEqual(recorded_cmds[0][0], str(wrap_apktool))
            for cmd in recorded_cmds:
                joined = " ".join(cmd)
                self.assertNotIn("pass:android", joined)
                self.assertNotIn("-storepass android", joined)

            with (
                mock.patch.object(C, "load_config", return_value=cfg),
                mock.patch.object(GAD, "patch_apk_with_gadget_info",
                                  side_effect=PermissionError("rofs: password=hunter2secret")) as pg_err,
                mock.patch("sys.stderr", io.StringIO()) as err_out,
            ):
                rc_os = AUD.main(["patch-gadget", "--apk", str(apk), "--gadget-so", str(gso), "--host", "127.0.0.1"])
            self.assertEqual(rc_os, 1)
            self.assertEqual(pg_err.call_args.kwargs["listen_host"], "127.0.0.1")
            # The failure message passes the redaction sink: tool stderr can
            # embed APK-derived (here: credential-shaped) strings.
            self.assertNotIn("hunter2secret", err_out.getvalue())
            self.assertIn("password=[REDACTED]", err_out.getvalue())

    def test_preflight_venv_scoping_cold_attach_patched_apk_mitmproxy_error_and_gadget_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = _cfg_for(tmp)

            # 1. preflight only checks .venv-analyzers/bin for venv-managed Python analyzers;
            # androguard bare configured python_bin works identically in both preflight and plugin.
            vbin = tmp / ".venv-analyzers" / "bin"
            vbin.mkdir(parents=True)
            for exe_name in ("apkid", "semgrep", "mitmdump", "androguard-py", "rizin", "syft", "capa"):
                exe = vbin / exe_name
                exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                exe.chmod(0o755)
            cfg["analyzers"]["androguard"]["python_bin"] = "androguard-py"
            fake_py = tmp / "isolated-venv" / "bin" / "python"
            fake_py.parent.mkdir(parents=True)
            fake_py.write_text("", encoding="utf-8")

            with (
                mock.patch.object(C, "ROOT", tmp),
                mock.patch("shutil.which", return_value=None),
                mock.patch("os.access", return_value=True),
                mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["androguard-py"], 0, "", "")),
                mock.patch.object(C, "run_bounded", return_value=C.BoundedResult(0, "", "", False, 0.01)),
                mock.patch.object(AG.sys, "executable", str(fake_py)),
            ):
                self.assertEqual(Path(AG.resolve_python_bin(cfg)).name, "androguard-py")
                rows = {r["name"]: r for r in PF.plugin_readiness_summary(cfg)}
            self.assertEqual(rows["apkid"]["cli_status"], "installed")
            self.assertEqual(rows["semgrep"]["cli_status"], "installed")
            self.assertEqual(rows["mitmproxy"]["cli_status"], "installed")
            self.assertEqual(rows["androguard"]["cli_status"], "installed")
            self.assertEqual(rows["rizin"]["cli_status"], "missing")
            self.assertEqual(rows["syft"]["cli_status"], "missing")
            self.assertEqual(rows["capa"]["cli_status"], "missing")

            with (
                mock.patch.object(C, "ROOT", tmp),
                mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/docker" if name == "docker" else None),
                mock.patch.object(C, "run_bounded", return_value=C.BoundedResult(0, "sha256:abc\n", "", False, 0.01)),
                mock.patch("os.access", return_value=True),
            ):
                c_rows = {r["name"]: r for r in PF.plugin_readiness_summary(cfg)}
            self.assertEqual(c_rows["rizin"]["cli_status"], "installed")
            self.assertIn("docker:secaudit-analyzers:latest", c_rows["rizin"]["cli_path"])
            self.assertEqual(c_rows["syft"]["cli_status"], "installed")
            self.assertEqual(c_rows["osv_scanner"]["cli_status"], "installed")
            self.assertEqual(c_rows["capa"]["cli_status"], "missing")

            # 2. Cold --attach installs patched_apk, finish_live_proxy gets orig_apk (.aab) & records error on failure,
            # and non-127.0.0.1 listen_host emits a warning during attach.
            pkg = "com.example.coldattach"
            aab = tmp / "cold.aab"
            _write_synthetic_aab(aab, package_name=pkg)
            wd = Path(cfg["paths"]["work"]) / C.slugify(pkg)
            (wd / "gadget").mkdir(parents=True, exist_ok=True)
            (wd / "aab_extract").mkdir(parents=True, exist_ok=True)
            eff_apk = wd / "aab_extract" / "universal.apk"
            eff_apk.write_bytes(b"PK\x03\x04univ")
            patched_apk = wd / "gadget" / "cold-gadget-signed.apk"
            patched_apk.write_bytes(b"PK\x03\x04patched")
            (wd / "apk.path").write_text(str(aab.resolve()), encoding="utf-8")
            C.write_json(wd / "inventory.json", {"package": pkg, "activity": ".MainActivity"})
            C.write_json(wd / "gadget" / "gadget.json", {
                "listen_host": "127.0.0.2",
                "port": 27077,
                "patched_apk": str(patched_apk),
            })

            fake_session = mock.MagicMock()
            fake_session.pid = 888
            fake_session.create_script.return_value = mock.MagicMock()
            fake_usb_dev = mock.MagicMock()
            fake_usb_dev.attach.side_effect = RuntimeError("no server")
            fake_remote_dev = mock.MagicMock()
            fake_remote_dev.attach.return_value = fake_session
            fake_mgr = mock.MagicMock(enumerate_devices=mock.MagicMock(return_value=[]))
            fake_mgr.add_remote_device.return_value = fake_remote_dev
            fake_frida = mock.MagicMock()
            fake_frida.get_device.return_value = fake_usb_dev
            fake_frida.get_device_manager.return_value = fake_mgr

            def _adb(*args, **_kw):
                if "pidof" in " ".join(str(a) for a in args):
                    return subprocess.CompletedProcess(["adb"], 0, "888\n", "")
                return subprocess.CompletedProcess(["adb"], 0, "", "")

            fake_handle = MP._LiveProxyHandle({"pid": 4321, "proc": mock.MagicMock(), "out_path": str(tmp / "m.jsonl")})
            warnings_seen: list[str] = []
            with (
                mock.patch.dict(sys.modules, {"frida": fake_frida}),
                mock.patch.object(AAB, "resolve_aab_if_needed", return_value=(eff_apk, {"package": pkg, "split_dynamic_limited": False})),
                mock.patch.object(D.D, "select_device", return_value="emulator-5554"),
                mock.patch.object(D.D, "pkg_installed", return_value=False),
                mock.patch.object(D.D, "install", return_value=True) as install_mock,
                mock.patch.object(D.D, "adb", side_effect=_adb),
                mock.patch.object(D, "load_scripts", return_value=("/* stub */", ["ssl"])),
                mock.patch.object(MP, "start_live_proxy", return_value=fake_handle),
                mock.patch.object(MP, "finish_live_proxy", side_effect=RuntimeError("mitm write failure")) as fp_mock,
                mock.patch.object(MP, "abort_live_proxy") as ab_mock,
                mock.patch.object(C, "warn", side_effect=lambda msg: warnings_seen.append(str(msg))),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                rc_cold = D.run([aab], duration=0, via_proxy=True, proxy_engine="mitmproxy", cfg=cfg, attach=True)

            self.assertEqual(rc_cold, 0)
            self.assertEqual(Path(install_mock.call_args.args[1]), patched_apk)
            self.assertEqual(Path(fp_mock.call_args.kwargs["apk_path"]), aab)
            ab_mock.assert_called_once_with(fake_handle)
            manifest = C.read_json(wd / "run_manifest.json") or {}
            self.assertEqual(manifest.get("stages", {}).get("mitmproxy", {}).get("status"), "error")
            self.assertTrue(any("127.0.0.2" in w and "127.0.0.1" in w for w in warnings_seen))

            # 3. Missing keytool -> StageUnavailable; .aab/.ipa -> StageUnavailable & strict exit 2; --host != 127.0.0.1 warns.
            gso = tmp / "g.so"
            gso.write_bytes(b"\x7fELF")
            apk_plain = tmp / "plain.apk"
            apk_plain.write_bytes(b"PK\x03\x04plain")

            with self.assertRaises(C.StageUnavailable):
                GAD.patch_apk_with_gadget_info(aab, gso, cfg=cfg)
            with (
                mock.patch.object(C, "load_config", return_value=cfg),
                mock.patch("sys.stderr", io.StringIO()),
            ):
                rc_strict = AUD.main(["--strict", "patch-gadget", "--apk", str(aab), "--gadget-so", str(gso)])
                rc_norm = AUD.main(["patch-gadget", "--apk", str(aab), "--gadget-so", str(gso)])
            self.assertEqual(rc_strict, 2)
            self.assertEqual(rc_norm, 1)

            def _fake_decode_build(cmd, **_kw):
                cmd_s = " ".join(str(c) for c in cmd)
                if " d " in f" {cmd_s} ":
                    out_d = Path(cmd[cmd.index("-o") + 1])
                    out_d.mkdir(parents=True, exist_ok=True)
                    (out_d / "AndroidManifest.xml").write_text(
                        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{pkg}"><application/></manifest>',
                        encoding="utf-8",
                    )
                elif " b " in f" {cmd_s} ":
                    Path(cmd[cmd.index("-o") + 1]).write_bytes(b"PK\x03\x04built")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            patch_warns: list[str] = []
            wrap_apktool = tmp / "wrap-apktool"
            wrap_apktool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            wrap_apktool.chmod(0o755)
            cfg["tools"] = {**dict(cfg.get("tools") or {}), "apktool": str(wrap_apktool)}
            with (
                mock.patch.object(C, "run", side_effect=_fake_decode_build),
                mock.patch.object(C, "warn", side_effect=lambda msg: patch_warns.append(str(msg))),
                mock.patch.object(GAD.INV, "apksigner_bin", return_value=str(wrap_apktool)),
                mock.patch.object(GAD.INV, "keytool_bin", return_value=None),
            ):
                with self.assertRaises(C.StageUnavailable):
                    GAD.patch_apk_with_gadget_info(apk_plain, gso, listen_host="127.0.0.2", inject_smali=False, cfg=cfg)
            self.assertTrue(any("127.0.0.2" in w and "127.0.0.1" in w for w in patch_warns))


if __name__ == "__main__":
    unittest.main()
