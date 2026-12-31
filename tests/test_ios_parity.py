"""Unit & integration tests for opt-in iOS parity (.ipa, Info.plist, Mach-O, Entitlements, Frida)."""
from __future__ import annotations

import hashlib
import json
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C  # noqa: E402
from lib import dynamic as D  # noqa: E402
from lib import ios as IOS  # noqa: E402
from lib.plist_safe import safe_plist_loads  # noqa: E402
from lib import report as R  # noqa: E402
from lib import schema as SC  # noqa: E402


def _nlist64_records(entries: list[tuple[str, int]]) -> tuple[bytes, bytes]:
    """Build an nlist_64 symbol table + string table for ``(name, n_type)`` pairs.

    Records carry a real ``n_strx`` offset into the string table so the parser
    exercises true nlist semantics instead of zeroed placeholder entries.
    ``n_type`` defaults to external-undefined (0x01) when only names are given.
    """
    strtab = bytearray(b"\x00")
    recs = bytearray()
    for name, n_type in entries:
        strx = len(strtab)
        strtab.extend(name.encode("ascii") + b"\x00")
        recs.extend(struct.pack("<IBBHQ", strx, n_type, 1, 0, 0))
    return bytes(recs), bytes(strtab)


def _bplist(objects: list[bytes], top: int) -> bytes:
    """Assemble a minimal ``bplist00`` from pre-encoded object bodies.

    One-byte object references and the smallest offset width that fits
    the table are used, which is enough for the small hand-crafted
    graphs in the plist-bound tests (cyclic / shared / deep shapes that
    ``plistlib.dumps`` cannot emit from ordinary Python values).
    """
    offsets: list[int] = []
    pos = 8
    for body in objects:
        offsets.append(pos)
        pos += len(body)
    offset_size = 1
    while offset_size < 8 and any(off >= 256 ** offset_size for off in offsets):
        offset_size += 1
    ref_size = 1 if len(objects) <= 255 else 2
    offset_table = b"".join(off.to_bytes(offset_size, "big") for off in offsets)
    trailer = (
        b"\x00" * 6
        + bytes([offset_size, ref_size])
        + struct.pack(">QQQ", len(objects), top, pos)
    )
    return b"bplist00" + b"".join(objects) + offset_table + trailer


def _cyclic_bplist() -> bytes:
    """A one-object binary plist whose only array contains itself."""
    return _bplist([b"\xa1\x00"], 0)


def _dag_bplist(levels: int) -> bytes:
    """Binary plist shared-DAG: each level references the previous twice."""
    objects = [b"\x51x"]
    for idx in range(1, levels + 1):
        objects.append(b"\xa2" + bytes([idx - 1, idx - 1]))
    return _bplist(objects, len(objects) - 1)


def _uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _build_export_trie(specs: list[tuple[bytes, list[tuple[bytes, int]]]]) -> bytes:
    """Assemble a dyld export trie from ``(terminal_payload, children)`` specs.

    ``children`` holds ``(edge_label, target_spec_index)`` pairs; offsets
    are resolved to a fixpoint because ULEB128 widths depend on them.
    """
    offsets = [0] * len(specs)
    blobs: list[bytes] = []
    for _ in range(12):
        blobs = []
        for payload, children in specs:
            blob = _uleb128(len(payload)) + payload
            if children:
                blob += bytes([len(children)])
                for edge, target in children:
                    blob += edge + b"\x00" + _uleb128(offsets[target])
            blobs.append(blob)
        new_offsets: list[int] = []
        pos = 0
        for blob in blobs:
            new_offsets.append(pos)
            pos += len(blob)
        if new_offsets == offsets:
            break
        offsets = new_offsets
    return b"".join(blobs)


def _build_macho64(
    *,
    cputype: int = 0x0100000C,
    pie: bool = True,
    cryptid: int | None = 0,
    symbols: tuple[str, ...] = (),
    entitlements: dict | None = None,
) -> bytes:
    """Build a valid minimal little-endian 64-bit Mach-O binary for testing."""
    flags = 0x200000 if pie else 0x0
    load_cmds: list[bytes] = []
    tail_blobs = bytearray()

    hdr_size = 32
    # Reserve space for commands to compute offsets after building cmd list
    cmds_meta: list[tuple[str, bytes]] = []
    if cryptid is not None:
        cmd_enc = struct.pack("<IIIII", 0x2C, 24, 0x4000, 0x1000, cryptid) + b"\x00" * 4
        cmds_meta.append(("enc", cmd_enc))
    if symbols:
        nlist_table, strtab = _nlist64_records([(s, 0x01) for s in symbols])
        cmds_meta.append(("sym", (nlist_table, strtab)))
    if entitlements is not None:
        ent_xml = plistlib.dumps(entitlements, fmt=plistlib.FMT_XML)
        ent_blob = struct.pack(">II", 0xFADE7171, 8 + len(ent_xml)) + ent_xml
        # CS_SuperBlob: magic(4), length(4), count(4), index(slot=5, off=20)
        cs_off = 12 + 8
        total_cs_len = cs_off + len(ent_blob)
        superblob = (
            struct.pack(">III", 0xFADE0CC0, total_cs_len, 1)
            + struct.pack(">II", 5, cs_off)
            + ent_blob
        )
        cmds_meta.append(("cs", superblob))

    sizeofcmds = sum(
        24 if kind == "enc" else (24 if kind == "sym" else 16)
        for kind, _ in cmds_meta
    )
    payload_start = hdr_size + sizeofcmds
    cursor = payload_start

    for kind, blob in cmds_meta:
        if kind == "enc":
            load_cmds.append(blob)
        elif kind == "sym":
            nlist_table, strtab = blob
            symoff = cursor
            tail_blobs.extend(nlist_table)
            cursor += len(nlist_table)
            stroff = cursor
            strsize = len(strtab)
            tail_blobs.extend(strtab)
            cursor += strsize
            load_cmds.append(struct.pack("<IIIIII", 0x2, 24, symoff, len(symbols), stroff, strsize))
        elif kind == "cs":
            dataoff = cursor
            datasize = len(blob)
            tail_blobs.extend(blob)
            cursor += datasize
            load_cmds.append(struct.pack("<IIII", 0x1D, 16, dataoff, datasize))

    header = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,
        cputype,
        0,
        2,  # MH_EXECUTE
        len(load_cmds),
        sizeofcmds,
        flags,
        0,
    )
    return header + b"".join(load_cmds) + bytes(tail_blobs)


def _wrap_fat(slices: list[tuple[int, bytes]]) -> bytes:
    """Wrap Mach-O slices in a big-endian Universal/FAT header aligned to 4096-byte pages."""
    nfat = len(slices)
    hdr_total = 8 + nfat * 20
    offset = (hdr_total + 4095) & ~4095
    entries = []
    body = bytearray(b"\x00" * (offset - hdr_total))
    for cputype, blob in slices:
        entries.append(struct.pack(">IIIII", cputype, 0, offset, len(blob), 12))
        body.extend(blob)
        pad = (-len(blob)) % 4096
        if pad:
            body.extend(b"\x00" * pad)
        offset += len(blob) + pad
    return struct.pack(">II", 0xCAFEBABE, nfat) + b"".join(entries) + bytes(body)


def _write_synthetic_ipa(
    dest: Path,
    *,
    plist_obj: dict,
    plist_fmt=plistlib.FMT_BINARY,
    macho_blob: bytes | None = None,
    mobileprovision_ents: dict | None = None,
    jsbundle: bytes | None = None,
    bad_member: str | None = None,
    extra_files: dict[str, bytes] | None = None,
) -> None:
    app_prefix = "Payload/TestApp.app/"
    with zipfile.ZipFile(dest, "w") as zf:
        zf.writestr(app_prefix + "Info.plist", plistlib.dumps(plist_obj, fmt=plist_fmt))
        if macho_blob is not None:
            exe = plist_obj.get("CFBundleExecutable", "TestApp")
            zf.writestr(app_prefix + exe, macho_blob)
        if mobileprovision_ents is not None:
            ent_xml = plistlib.dumps({"Entitlements": mobileprovision_ents}, fmt=plistlib.FMT_XML)
            prov = (
                b"\x30\x82"
                + struct.pack(">H", len(ent_xml))
                + ent_xml
            )
            zf.writestr(app_prefix + "embedded.mobileprovision", prov)
        if jsbundle is not None:
            zf.writestr(app_prefix + "main.jsbundle", jsbundle)
        if extra_files:
            for rel, blob in extra_files.items():
                zf.writestr(app_prefix + rel.lstrip("/"), blob)
        if bad_member is not None:
            zf.writestr(bad_member, b"evil")


class TestIosStaticAndMacho(unittest.TestCase):
    def test_ipa_zip_slip_and_symlink_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            slip_ipa = tmp / "slip.ipa"
            _write_synthetic_ipa(
                slip_ipa,
                plist_obj={"CFBundleIdentifier": "com.example.slip"},
                bad_member="../outside.txt",
            )
            with self.assertRaises(ValueError):
                IOS.inspect_ipa(slip_ipa)

            sym_ipa = tmp / "symlink.ipa"
            with zipfile.ZipFile(sym_ipa, "w") as zf:
                zf.writestr(
                    "Payload/App.app/Info.plist",
                    plistlib.dumps({"CFBundleIdentifier": "com.example.sym"}),
                )
                zi = zipfile.ZipInfo("Payload/App.app/badlink")
                zi.create_system = 3
                zi.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(zi, "/etc/passwd")
            with self.assertRaises(ValueError):
                IOS.inspect_ipa(sym_ipa)

            bad_exe_ipa = tmp / "bad_exe.ipa"
            _write_synthetic_ipa(
                bad_exe_ipa,
                plist_obj={"CFBundleIdentifier": "com.example.badexe", "CFBundleExecutable": "../../evil"},
            )
            with self.assertRaises(ValueError):
                IOS.inspect_ipa(bad_exe_ipa)

    def test_macho_64_and_fat_hardening_entitlements_and_imports(self) -> None:
        arm64_bin = _build_macho64(
            cputype=0x0100000C,
            pie=False,
            cryptid=1,
            symbols=("_objc_msgSend", "_strcpy", "_system", "_CC_MD5", "_dlopen"),
            entitlements={"get-task-allow": True, "keychain-access-groups": ["TEAM.com.example.*"]},
        )
        x64_bin = _build_macho64(
            cputype=0x01000007,
            pie=True,
            cryptid=0,
            symbols=("_objc_release", "___stack_chk_guard"),
        )
        fat = _wrap_fat([(0x01000007, x64_bin), (0x0100000C, arm64_bin)])
        info = IOS.parse_macho(fat)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info.arch, "arm64")
        self.assertFalse(info.has_pie)
        self.assertEqual(info.cryptid, 1)
        self.assertFalse(info.has_canary)
        self.assertFalse(info.has_arc)
        self.assertTrue(info.entitlements.get("get-task-allow"))

        findings = IOS.evaluate_macho(info, rel_path="Payload/TestApp.app/TestApp")
        ids = {f["rule_id"] for f in findings}
        self.assertEqual(
            ids,
            {
                "IOS-MACHO-NO-PIE",
                "IOS-MACHO-NO-CANARY",
                "IOS-MACHO-NO-ARC",
                "IOS-MACHO-ENCRYPTED",
                "IOS-MACHO-BANNED-STRING-IMPORT",
                "IOS-MACHO-COMMAND-EXEC-IMPORT",
                "IOS-MACHO-WEAK-CRYPTO-IMPORT",
                "IOS-MACHO-DYNAMIC-LOADER-IMPORT",
            },
        )
        ent_findings = IOS.entitlement_findings(info.entitlements, location="LC_CODE_SIGNATURE")
        ent_ids = {f["rule_id"] for f in ent_findings}
        self.assertEqual(ent_ids, {"IOS-ENT-DEBUGGABLE", "IOS-ENT-KEYCHAIN-GROUPS"})

    def test_optional_rizin_ipsw_helpers_graceful_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_p = Path(td) / "App"
            bin_p.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 64)
            with mock.patch("lib.common.which", return_value=None):
                rz = IOS.run_rizin_macho(bin_p)
                ip = IOS.run_ipsw_info(bin_p)
            self.assertFalse(rz["available"])
            self.assertEqual(rz["status"], "unavailable")
            self.assertFalse(ip["available"])
            self.assertEqual(ip["status"], "unavailable")

            with (
                mock.patch("lib.common.which", side_effect=lambda name: "/usr/bin/docker" if name == "docker" else None),
                mock.patch.object(C, "run_bounded", return_value=C.BoundedResult(0, "sha256:abc\n", "", False, 0.01)),
                mock.patch.object(C, "run", return_value=subprocess.CompletedProcess(["docker"], 124, "", "timeout")) as mrun,
                mock.patch.object(C, "docker_rm_force") as mrm,
            ):
                rz_to = IOS.run_rizin_macho(bin_p)
            self.assertEqual(rz_to["status"], "error")
            self.assertIn(f"{bin_p}:/in/target.bin:ro", mrun.call_args[0][0])
            mrm.assert_called_once()

    def test_end_to_end_ipa_static_report_compact_json_and_cli_routing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apks_dir = root / "apks"
            work_dir = root / "work"
            reports_dir = root / "reports"
            apks_dir.mkdir(parents=True)
            cfg_file = root / "cfg.json"
            C.write_json(cfg_file, {
                "paths": {"apks": str(apks_dir), "work": str(work_dir), "reports": str(reports_dir)},
            })

            macho = _build_macho64(
                pie=True,
                cryptid=0,
                symbols=("_objc_release", "___stack_chk_guard", "_strcpy"),
            )
            plist_obj = {
                "CFBundleIdentifier": "com.example.iosapp",
                "CFBundleShortVersionString": "3.1.0",
                "CFBundleVersion": "310",
                "CFBundleExecutable": "ExampleIOS",
                "MinimumOSVersion": "15.0",
                "NSAppTransportSecurity": {
                    "NSAllowsArbitraryLoads": True,
                    "NSExceptionDomains": {
                        "legacy.example.invalid": {"NSExceptionAllowsInsecureHTTPLoads": True},
                    },
                },
                "CFBundleURLTypes": [{"CFBundleURLSchemes": ["examplepay"]}],
                "LSApplicationQueriesSchemes": ["weixin", "whatsapp"],
                "UIFileSharingEnabled": True,
            }
            ent_obj = {
                "get-task-allow": True,
                "keychain-access-groups": ["ABC123.com.example.iosapp"],
                "com.apple.developer.associated-domains": ["applinks:app.example.invalid"],
            }
            ipa_path = apks_dir / "ExampleIOS.ipa"
            _write_synthetic_ipa(
                ipa_path,
                plist_obj=plist_obj,
                plist_fmt=plistlib.FMT_BINARY,
                macho_blob=macho,
                mobileprovision_ents=ent_obj,
                jsbundle=b'const API = "http://rn-ios.invalid/v1";\n',
            )

            # Explicit --platform android filters *.apk only -> exit 1 when only .ipa exists
            proc_android_only = subprocess.run(
                [str(ROOT / "sec-audit"), "inventory", "--platform", "android", "--config", str(cfg_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_android_only.returncode, 1)

            # Default --platform auto discovers *.ipa in apks/ and routes it to iOS inventory
            proc_auto = subprocess.run(
                [str(ROOT / "sec-audit"), "inventory", "--config", str(cfg_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_auto.returncode, 0, proc_auto.stderr + proc_auto.stdout)
            auto_inv = C.read_json(work_dir / "com.example.iosapp" / "inventory.json") or {}
            self.assertEqual(auto_inv.get("platform"), "ios")

            # Opt-in iOS pipeline end-to-end via CLI
            proc_all = subprocess.run(
                [
                    str(ROOT / "sec-audit"),
                    "all",
                    "--platform", "ios",
                    "--config", str(cfg_file),
                    "--format", "json",
                    "--compact-json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_all.returncode, 0, proc_all.stderr + proc_all.stdout)

            rep_file = reports_dir / "com.example.iosapp-report.json"
            self.assertTrue(rep_file.is_file())
            doc = json.loads(rep_file.read_text(encoding="utf-8"))
            self.assertTrue(doc["compact"])
            self.assertEqual(doc["metadata"]["platform"], "ios")
            self.assertEqual(doc["metadata"]["pkg"], "com.example.iosapp")

            all_rules = {
                f["rule_id"]
                for bucket in ("findings", "leads", "positives")
                for f in (doc.get(bucket) or [])
            }
            self.assertIn("IOS-PLIST-ATS-ARBITRARY-LOADS", all_rules)
            self.assertIn("IOS-PLIST-FILE-SHARING", all_rules)
            self.assertIn("IOS-PLIST-URL-SCHEMES", all_rules)
            self.assertIn("IOS-PLIST-QUERY-SCHEMES", all_rules)
            self.assertIn("IOS-ENT-DEBUGGABLE", all_rules)
            self.assertIn("IOS-ENT-KEYCHAIN-GROUPS", all_rules)
            self.assertIn("IOS-ENT-ASSOCIATED-DOMAINS", all_rules)
            self.assertIn("IOS-MACHO-BANNED-STRING-IMPORT", all_rules)
            self.assertIn("XPLAT-RN-CLEARTEXT", all_rules)

    def test_malformed_ipa_records_error_instead_of_crashing_and_tty_wait_works(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apks_dir = root / "apks"
            work_dir = root / "work"
            reports_dir = root / "reports"
            apks_dir.mkdir(parents=True)
            cfg_file = root / "cfg.json"
            C.write_json(cfg_file, {
                "paths": {"apks": str(apks_dir), "work": str(work_dir), "reports": str(reports_dir)},
            })
            bad_ipa = apks_dir / "corrupt.ipa"
            bad_ipa.write_bytes(b"NOT-A-VALID-ZIP")

            proc = subprocess.run(
                [str(ROOT / "sec-audit"), "static", "--config", str(cfg_file), "--apk", str(bad_ipa)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            manifest = C.load_run_manifest(work_dir / "corrupt")
            self.assertEqual(manifest.get("static", {}).get("status"), "error")

            # Strict mode converts malformed IPA stage error into exit 2 cleanly
            proc_strict = subprocess.run(
                [str(ROOT / "sec-audit"), "static", "--strict", "--config", str(cfg_file), "--apk", str(bad_ipa)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_strict.returncode, 2)

        # Verify TTY prompt & None stdin handling in run_ios_dynamic
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = C.as_config({"paths": {"work": str(tmp / "work"), "reports": str(tmp / "reports")}})
            fake_dev = mock.MagicMock()
            fake_dev.spawn.return_value = 99
            fake_frida = mock.MagicMock()
            fake_frida.get_usb_device.return_value = fake_dev
            fake_stdin = mock.MagicMock()
            fake_stdin.isatty.return_value = True

            with (
                mock.patch.dict(sys.modules, {"frida": fake_frida}),
                mock.patch.object(sys, "__stdin__", fake_stdin),
                mock.patch("builtins.input", return_value="") as mock_input,
            ):
                rc_tty = IOS.run_ios_dynamic([], pkg="com.example.ttypkg", duration=None, cfg=cfg)
            self.assertEqual(rc_tty, 0)
            mock_input.assert_called_once()

            with (
                mock.patch.dict(sys.modules, {"frida": fake_frida}),
                mock.patch.object(sys, "__stdin__", None),
                mock.patch("time.sleep") as mock_sleep,
            ):
                rc_none = IOS.run_ios_dynamic([], pkg="com.example.nonepkg", duration=None, cfg=cfg)
            self.assertEqual(rc_none, 0)
            mock_sleep.assert_called_once_with(60)


class TestSafePlistAndExportTrieBounds(unittest.TestCase):
    """Untrusted binary plists and export tries stay bounded when decoded."""

    def test_safe_plist_loads_rejects_cyclic_bplist(self) -> None:
        from lib.ios import ipa as IPA
        from lib.ios import macho as MACHO

        blob = _cyclic_bplist()
        started = time.perf_counter()
        with self.assertRaises(ValueError):
            safe_plist_loads(blob)
        self.assertLess(time.perf_counter() - started, 0.1)
        # Callers degrade to their documented empty result, not a traceback.
        self.assertEqual(IPA._safe_decode_plist(blob), {})
        ent_blob = struct.pack(">II", 0xFADE7171, 8 + len(blob)) + blob
        cs = (
            struct.pack(">III", 0xFADE0CC0, 20 + len(ent_blob), 1)
            + struct.pack(">II", 5, 20)
            + ent_blob
        )
        self.assertEqual(MACHO._parse_entitlements_codesig(cs, 0, len(cs)), {})

    def test_safe_plist_loads_rejects_exponential_dag_bplist(self) -> None:
        blob = _dag_bplist(25)
        self.assertLess(len(blob), 1024)
        started = time.perf_counter()
        with self.assertRaises(ValueError):
            safe_plist_loads(blob)
        self.assertLess(time.perf_counter() - started, 0.1)

    def test_safe_plist_loads_accepts_legitimate_and_shared_plists(self) -> None:
        from lib.ios import ipa as IPA

        valid = {
            "CFBundleIdentifier": "com.example.ok",
            "Nested": {"List": [1, 2, {"deep": "x"}], "Flag": True, "Data": b"\x01\x02"},
        }
        for fmt in (plistlib.FMT_BINARY, plistlib.FMT_XML):
            self.assertEqual(safe_plist_loads(plistlib.dumps(valid, fmt=fmt)), valid)
        # A shared subtree under the node budget is sharing, not a cycle.
        shared = ["v"]
        shared_blob = plistlib.dumps([shared, shared], fmt=plistlib.FMT_BINARY)
        self.assertEqual(safe_plist_loads(shared_blob), [["v"], ["v"]])
        deep: object = "x"
        for _ in range(20):
            deep = [deep]
        deep_blob = plistlib.dumps(deep, fmt=plistlib.FMT_BINARY)
        self.assertIsInstance(safe_plist_loads(deep_blob), list)
        valid_blob = plistlib.dumps(valid, fmt=plistlib.FMT_BINARY)
        with self.assertRaises(ValueError):
            safe_plist_loads(valid_blob, max_nodes=3)
        with self.assertRaises(ValueError):
            safe_plist_loads(valid_blob, max_depth=2)
        with self.assertRaises(ValueError):
            safe_plist_loads(valid_blob, max_nodes=0)
        with self.assertRaises(ValueError):
            safe_plist_loads(b"not a plist")
        prov = b"prefix" + plistlib.dumps(
            {"Entitlements": {"a": True}}, fmt=plistlib.FMT_XML) + b"suffix"
        self.assertEqual(IPA._extract_mobileprovision_plist(prov), {"Entitlements": {"a": True}})
        inner = "x"
        for _ in range(40):
            inner = f"<array>{inner}</array>"
        deep_prov = (
            b"prefix<plist version=\"1.0\">"
            + inner.encode()
            + b"</plist>suffix"
        )
        self.assertEqual(IPA._extract_mobileprovision_plist(deep_prov), {})

    def test_dyld_export_trie_shared_dag_prefix_amplification_bounded(self) -> None:
        legit = _build_export_trie([
            (b"", [(b"a", 1), (b"b", 2)]),
            (b"\x01\x00", []),
            (b"", [(b"c", 3)]),
            (b"\x01\x00", []),
        ])
        self.assertEqual(IOS.macho._parse_dyld_export_trie(legit), {"a", "bc"})

        specs: list[tuple[bytes, list[tuple[bytes, int]]]] = []
        root_children = [
            ((bytes([97 + i]) if i < 26 else bytes([97 + i % 26, 48 + i // 26])), 1)
            for i in range(200)
        ]
        specs.append((b"", root_children))
        for idx in range(1, 21):
            target = 21 if idx == 20 else idx + 1
            specs.append((b"", [(bytes([96 + idx]) * 256, target)]))
        specs.append((b"\x01\x00", []))
        dag_trie = _build_export_trie(specs)
        self.assertLess(len(dag_trie), 8192)
        started = time.perf_counter()
        exports = IOS.macho._parse_dyld_export_trie(dag_trie)
        self.assertLess(time.perf_counter() - started, 0.2)
        self.assertLess(len(exports), 200)
        self.assertLessEqual(
            sum(len(name) for name in exports), IOS.macho._MAX_EXPORT_BYTES)

    def test_dyld_export_trie_empty_edge_branching_stays_bounded(self) -> None:
        # Every edge label is empty, so prefixes never grow and the byte
        # budget alone would never stop the walk; the ancestor-chain
        # step budget must bound it instead (path child first, so the
        # traversal descends before visiting the shared-leaf siblings).
        specs: list[tuple[bytes, list[tuple[bytes, int]]]] = []
        leaf = 256
        for level in range(256):
            children: list[tuple[bytes, int]] = []
            if level + 1 < 256:
                children.append((b"", level + 1))
            children.extend([(b"", leaf)] * 254)
            specs.append((b"", children))
        specs.append((b"\x01\x00", []))
        trie = _build_export_trie(specs)
        started = time.perf_counter()
        exports = IOS.macho._parse_dyld_export_trie(trie)
        self.assertLess(time.perf_counter() - started, 0.5)
        self.assertEqual(exports, set())


class TestIosFridaHooks(unittest.TestCase):
    def test_pkg_only_ios_declared_failure_lands_on_the_manifest_entry(self) -> None:
        # A --pkg-only run has no target path: the iOS driver keys its declared
        # failures by bundle id, so the batch wrapper must translate them onto
        # the pkg entry's effective workdir path.  Without the translation the
        # declared reason degrades to the generic stage-failure text.
        import audit as CLI
        from lib import dynamic as ANDR

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            pkg = "com.example.ttypkg"
            cfg = C.as_config({"paths": {"work": str(tmp / "work"), "reports": str(tmp / "reports")}})
            reason = "com.example.ttypkg (iOS): instrumentation failed: agent crashed"

            def _fake_ios_dyn(ipas, pkg=None, duration=None, opts=None, cfg=None, **kwargs):
                raise C.StageFailure("iOS dynamic analysis failed for 1 target(s)",
                                     failures={pkg: reason}, rc=1)

            with mock.patch("lib.ios.run_ios_dynamic", side_effect=_fake_ios_dyn):
                rc_stage, _ = CLI._run_dynamic_stage(
                    ANDR, [], pkg=pkg, duration=0, opts=None, via_proxy=False,
                    cfg=cfg, strict=False, platform="ios",
                )
            self.assertEqual(rc_stage, 1)
            entry = C.load_run_manifest(tmp / "work" / C.slugify(pkg))["dynamic"]
            self.assertEqual(entry["status"], "error")
            self.assertEqual(entry["reason"], reason)

    def test_ios_run_declares_stage_failure_naming_only_the_failed_target(self) -> None:
        # Two .ipa targets, the first one's agent fails to load: the driver
        # raises StageFailure naming exactly the failed target (the explicit
        # batch signal), and both targets keep their persisted evidence.
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = C.as_config({"paths": {"work": str(tmp / "work"), "reports": str(tmp / "reports")}})
            ipa_a = tmp / "crashy.ipa"
            ipa_b = tmp / "healthy.ipa"
            for ipa in (ipa_a, ipa_b):
                ipa.write_bytes(b"PK\x03\x04ipa")

            loads = {"n": 0}

            class Script:
                def on(self, event, cb):
                    pass

                def load(self):
                    loads["n"] += 1
                    if loads["n"] == 1:
                        raise RuntimeError("agent crashed")

                def detach(self):
                    pass

            dev = mock.MagicMock()
            dev.type = "usb"
            dev.spawn.return_value = 111
            dev.attach.return_value = mock.MagicMock()
            dev.attach.return_value.create_script.return_value = Script()
            fake_frida = mock.MagicMock()
            fake_frida.get_usb_device.return_value = dev
            with mock.patch.dict(sys.modules, {"frida": fake_frida}), \
                 mock.patch("time.sleep"):
                with self.assertRaises(C.StageFailure) as ctx:
                    IOS.run_ios_dynamic([ipa_a, ipa_b], duration=0, cfg=cfg)
            self.assertEqual(ctx.exception.rc, 1)
            self.assertEqual(set(ctx.exception.failures), {str(ipa_a)})
            self.assertIn("instrumentation failed", ctx.exception.failures[str(ipa_a)])
            # Both targets persisted their (per-target) evidence before the raise.
            for stem in ("crashy", "healthy"):
                self.assertTrue(
                    (tmp / "work" / stem / "dynamic" / "findings.json").is_file(),
                    f"{stem} did not persist its dynamic evidence",
                )

    def test_ios_hook_scripts_syntax_and_bundle_order(self) -> None:
        hook_dir = ROOT / "audit" / "frida" / "ios"
        js_files = sorted(hook_dir.glob("*.js"))
        self.assertEqual(
            {p.stem for p in js_files if not p.name.startswith("_")},
            set(IOS.IOS_DEFAULT_HOOKS),
        )
        node = shutil.which("node")
        if node:
            for p in js_files:
                res = subprocess.run([node, "--check", str(p)], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f"node --check failed on {p.name}: {res.stderr}")

        bundle, loaded = IOS.load_ios_scripts(opts={"unpin": True}, include_objc_bridge=False)
        for name in IOS.IOS_DEFAULT_HOOKS:
            self.assertIn(name, loaded)
        self.assertLess(bundle.index("globalThis.__SEC"), bundle.index("__boot();"))

    @unittest.skipUnless(shutil.which("node"), "node runtime required for iOS Frida harness")
    def test_ios_hooks_mock_execution_feeds_dynamic_collect_and_report(self) -> None:
        node = shutil.which("node")
        assert node is not None
        bundle, _ = IOS.load_ios_scripts(opts={"unpin": True}, include_objc_bridge=False)

        mock_runner = r"""
const emitted = [];
const writtenPtrs = {};
const readableU32 = { 9001: 4 };
global.send = (msg) => emitted.push(msg);
global.ptr = (v) => ({
  _v: v,
  isNull: () => v === 0,
  toInt32: () => Number(v),
});
global.Memory = {
  writePointer: (p, val) => { writtenPtrs[p._v] = val._v; },
  writeU32: () => {},
  readU32: (p) => (p && readableU32[p._v] !== undefined ? readableU32[p._v] : null),
};

const attaches = [];
global.Interceptor = { attach: (addr, cb) => attaches.push({ addr, cb }) };
global.Module = { findExportByName: (_mod, sym) => ({ sym }) };

function makeNSString(s) {
  return { toString: () => s };
}
function makeObjCObject(ptrObj) {
  return ptrObj;
}
global.ObjC = {
  available: true,
  Object: function (p) { return makeObjCObject(p); },
  classes: {
    NSURLSession: { '- dataTaskWithRequest:completionHandler:': { implementation: { sym: 'NSURLSession.dataTask' } } },
    NSMutableURLRequest: { '- setURL:': { implementation: { sym: 'NSMutableURLRequest.setURL' } } },
    LAContext: { '- evaluatePolicy:localizedReason:reply:': { implementation: { sym: 'LAContext.eval' } } },
    WKWebView: { '- loadRequest:': { implementation: { sym: 'WKWebView.loadRequest' } } },
    WKUserContentController: { '- addScriptMessageHandler:name:': { implementation: { sym: 'WKUserCC.addHandler' } } },
    UIWebView: { '- loadRequest:': { implementation: { sym: 'UIWebView.loadRequest' } } },
    UIPasteboard: { '- setString:': { implementation: { sym: 'UIPasteboard.setString' } } },
  },
};

eval(process.argv[1]);

for (const a of attaches) {
  const sym = a.addr && a.addr.sym;
  if (sym === 'SecItemAdd') {
    const ctx = {};
    a.cb.onEnter.call(ctx, [{ objectForKey_: (k) => (k === 'pdmn' ? makeNSString('dk') : (k === 'class' ? makeNSString('genp') : null)) }]);
    a.cb.onLeave.call(ctx, ptr(0));
  } else if (sym === 'SecItemUpdate') {
    const ctx = {};
    a.cb.onEnter.call(ctx, [
      { objectForKey_: (k) => (k === 'class' ? makeNSString('genp') : null) },
      { objectForKey_: (k) => (k === 'pdmn' ? makeNSString('dku') : null) },
    ]);
    a.cb.onLeave.call(ctx, ptr(0));
  } else if (sym === 'NSURLSession.dataTask') {
    a.cb.onEnter([ptr(0), ptr(0), { URL: () => ({ absoluteString: () => 'http://api.ios-clear.invalid/v1?secret=SuperHiddenTokenValue' }) }]);
  } else if (sym === 'SecTrustEvaluateWithError') {
    const ctx = {};
    writtenPtrs[7001] = 123;
    a.cb.onEnter.call(ctx, [ptr(1), ptr(7001)]);
    const fakeRet = { toInt32: () => 0, replace: () => {} };
    a.cb.onLeave.call(ctx, fakeRet);
    if (writtenPtrs[7001] !== 0) {
      throw new Error('Expected SecTrustEvaluateWithError --unpin to clear non-null errPtr');
    }
  } else if (sym === 'SecTrustEvaluate') {
    const ctx = {};
    globalThis.__SEC.unpin = false;
    a.cb.onEnter.call(ctx, [ptr(1), ptr(9001)]);
    a.cb.onLeave.call(ctx, ptr(0));
    globalThis.__SEC.unpin = true;
  } else if (sym === 'LAContext.eval') {
    a.cb.onEnter([ptr(0), ptr(0), ptr(1), makeNSString('Authenticate')]);
  } else if (sym === 'WKWebView.loadRequest') {
    a.cb.onEnter([ptr(0), ptr(0), { URL: () => ({ absoluteString: () => 'https://app.invalid/home' }) }]);
  } else if (sym === 'WKUserCC.addHandler') {
    a.cb.onEnter([ptr(0), ptr(0), ptr(0), makeNSString('nativeBridge')]);
  } else if (sym === 'UIWebView.loadRequest') {
    a.cb.onEnter([ptr(0), ptr(0), { URL: () => ({ absoluteString: () => 'http://legacy.invalid/' }) }]);
  } else if (sym === 'UIPasteboard.setString') {
    a.cb.onEnter([ptr(0), ptr(0), makeNSString('Bearer SuperSecretPasteboardToken12345')]);
  } else if (sym === 'NSLog') {
    a.cb.onEnter([makeNSString('user auth_token=SuperSecretLogValue12345')]);
  }
}
console.log(JSON.stringify(emitted));
"""
        proc = subprocess.run(
            [node, "-e", mock_runner, bundle],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        # Ensure zero secret value ever leaks through the iOS Frida hooks!
        self.assertNotIn("SuperSecretPasteboardToken12345", proc.stdout)
        self.assertNotIn("SuperSecretLogValue12345", proc.stdout)
        self.assertNotIn("SuperHiddenTokenValue", proc.stdout)

        raw_events = json.loads(proc.stdout)
        collected = D._collect_keys(raw_events)
        adapted = SC.adapt_findings(collected["findings"], engine="dynamic")
        rule_ids = {f["rule_id"] for f in adapted}
        self.assertEqual(
            rule_ids,
            {
                "DYN-IOS-KEYCHAIN",
                "DYN-IOS-NET-OBS",
                "DYN-IOS-NET-CLEARTEXT",
                "DYN-IOS-SSL-OBS",
                "DYN-IOS-SSL-UNPIN",
                "DYN-IOS-AUTH-BIOMETRIC",
                "DYN-IOS-WEBVIEW",
                "DYN-IOS-PRIV-CLIPBOARD",
                "DYN-IOS-LOG-SENSITIVE",
            },
        )
        # The constructed-but-never-resumed NSURLSession task is intent only:
        # the cleartext defect must come from the UIWebView cleartext
        # navigation, not from request construction.
        self.assertNotIn("http://api.ios-clear.invalid", json.dumps(
            [f["evidence"] for f in adapted if f["rule_id"] == "DYN-IOS-NET-CLEARTEXT"]))
        webview_clear = next(
            f for f in adapted if f["rule_id"] == "DYN-IOS-NET-CLEARTEXT")
        self.assertIn("legacy.invalid", webview_clear["evidence"])
        constructed_task = next(
            e for e in raw_events
            if e.get("hook") == "ios_network" and e["data"].get("event") == "NSURLSession.dataTaskWithRequest"
        )
        self.assertEqual(constructed_task["data"].get("phase"), "constructed")
        self.assertTrue(constructed_task["data"].get("cleartext"))
        sec_obs = next(f for f in adapted if f["rule_id"] == "DYN-IOS-SSL-OBS")
        self.assertIn("trusted=True", sec_obs["evidence"])
        kc = next(f for f in adapted if f["rule_id"] == "DYN-IOS-KEYCHAIN")
        self.assertEqual(kc["severity"], "medium")
        self.assertIn("kSecAttrAccessibleAlways", kc["evidence"])
        self.assertIn("kSecAttrAccessibleAlwaysThisDeviceOnly", kc["evidence"])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = C.as_config({"paths": {"work": str(root / "work"), "reports": str(root / "reports")}})
            wd = root / "work" / "com.example.iosdyn"
            (wd / "dynamic").mkdir(parents=True)
            ipa = root / "App.ipa"
            ipa.write_bytes(b"PK\x03\x04")
            (wd / "apk.path").write_text(str(ipa), encoding="utf-8")
            C.write_json(wd / "inventory.json", {"platform": "ios", "package": "com.example.iosdyn", "sha256": "aa" * 32})
            D._persist(wd / "dynamic", raw_events, cfg=cfg)
            res = R.render_app(ipa, cfg=cfg, fmt="json", compact_json=True)
            rep_doc = json.loads(res.path.read_text(encoding="utf-8"))
            self.assertEqual(rep_doc["metadata"]["platform"], "ios")
            self.assertGreaterEqual(len(rep_doc["findings"]), 5)

    def test_ios_keychain_pdmn_fourcc_symbolic_defaults_and_acl_classification(self) -> None:
        # Both real iOS four-character 'pdmn' values and symbolic constants map cleanly.
        pdmn_cases = [
            ("dk", "kSecAttrAccessibleAlways", "medium"),
            ("dku", "kSecAttrAccessibleAlwaysThisDeviceOnly", "medium"),
            ("ck", "kSecAttrAccessibleAfterFirstUnlock", "low"),
            ("cku", "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", "low"),
            ("ak", "kSecAttrAccessibleWhenUnlocked", "info"),
            ("aku", "kSecAttrAccessibleWhenUnlockedThisDeviceOnly", "info"),
            ("akpu", "kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly", "info"),
            ("kSecAttrAccessibleAlways", "kSecAttrAccessibleAlways", "medium"),
            ("kSecAttrAccessibleAlwaysThisDeviceOnly", "kSecAttrAccessibleAlwaysThisDeviceOnly", "medium"),
            ("kSecAttrAccessibleAfterFirstUnlock", "kSecAttrAccessibleAfterFirstUnlock", "low"),
            ("kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", "low"),
            ("kSecAttrAccessibleWhenUnlocked", "kSecAttrAccessibleWhenUnlocked", "info"),
            ("kSecAttrAccessibleWhenUnlockedThisDeviceOnly", "kSecAttrAccessibleWhenUnlockedThisDeviceOnly", "info"),
            ("kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly", "kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly", "info"),
        ]
        for raw_pdmn, expected_sym, expected_sev in pdmn_cases:
            with self.subTest(pdmn=raw_pdmn):
                res = IOS.classify_ios_event("ios_keychain", {
                    "event": "SecItemAdd",
                    "sec_class": "genp",
                    "accessible": raw_pdmn,
                    "access_control": False,
                })
                assert res is not None
                sev, title, conf, masvs, rule_id, evidence = res
                self.assertEqual(sev, expected_sev)
                self.assertEqual(conf, "confirmed")
                self.assertEqual(masvs, "MASVS-STORAGE-1")
                self.assertEqual(rule_id, "DYN-IOS-KEYCHAIN")
                self.assertIn(expected_sym, title)
                self.assertIn(f"accessible={expected_sym}", evidence)

        # Missing kSecAttrAccessible on SecItemAdd vs query/update.
        add_missing = IOS.classify_ios_event("ios_keychain", {
            "event": "SecItemAdd",
            "sec_class": "genp",
            "access_control": False,
        })
        assert add_missing is not None
        self.assertEqual(add_missing[0], "info")
        self.assertEqual(add_missing[4], "DYN-IOS-KEYCHAIN")
        self.assertIn("kSecAttrAccessibleWhenUnlocked", add_missing[1])
        self.assertIn("omitted", add_missing[5])

        query_missing = IOS.classify_ios_event("ios_keychain", {
            "event": "SecItemCopyMatching",
            "sec_class": "genp",
            "access_control": False,
        })
        assert query_missing is not None
        self.assertEqual(query_missing[0], "info")
        self.assertEqual(query_missing[4], "DYN-IOS-KEYCHAIN")
        self.assertIn("not specified", query_missing[1])
        self.assertIn("accessible=unspecified", query_missing[5])

        # ACL with biometric flags -> confirmed DYN-IOS-AUTH-BIOMETRIC-BOUND (when strong/omitted).
        for flag_name, mask, exp_title_sub in (
            ("biometryCurrentSet", 0x8, "biometric ACL gate"),
            ("biometryAny", 0x2, "biometric ACL gate"),
            ("userPresence", 0x1, "user-presence (biometry or passcode) ACL gate"),
        ):
            with self.subTest(bio_flag=flag_name):
                res = IOS.classify_ios_event("ios_keychain", {
                    "event": "SecItemAdd",
                    "sec_class": "genp",
                    "accessible": "akpu",
                    "access_control": True,
                    "access_control_flags": mask,
                    "access_control_flag_names": [flag_name],
                })
                assert res is not None
                sev, title, conf, masvs, rule_id, evidence = res
                self.assertEqual(sev, "info")
                self.assertEqual(conf, "confirmed")
                self.assertEqual(masvs, "MASVS-AUTH-2")
                self.assertEqual(rule_id, "DYN-IOS-AUTH-BIOMETRIC-BOUND")
                self.assertIn(exp_title_sub, title)
                self.assertIn(flag_name, evidence)
                self.assertIn("kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly", evidence)

        # Weak accessibility (Always / AfterFirstUnlock) co-occurring with biometric ACL must keep
        # BOTH the weak-accessibility defect (DYN-IOS-KEYCHAIN) and the biometric gate note.
        for weak_acc, exp_sev, exp_sym in (
            ("dk", "medium", "kSecAttrAccessibleAlways"),
            ("cku", "low", "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly"),
        ):
            with self.subTest(weak_bio_combo=weak_acc):
                payload = {
                    "event": "SecItemAdd",
                    "sec_class": "genp",
                    "accessible": weak_acc,
                    "access_control": True,
                    "access_control_flags": 0x8,
                    "access_control_flag_names": ["biometryCurrentSet"],
                }
                pair = IOS.classify_ios_events("ios_keychain", payload)
                self.assertEqual(len(pair), 2)
                self.assertEqual(pair[0][4], "DYN-IOS-KEYCHAIN")
                self.assertEqual(pair[0][0], exp_sev)
                self.assertIn(exp_sym, pair[0][5])
                self.assertEqual(pair[1][4], "DYN-IOS-AUTH-BIOMETRIC-BOUND")
                self.assertEqual(pair[1][2], "confirmed")
                # Single-tuple helper prioritizes the defect rather than masking it with info.
                single = IOS.classify_ios_event("ios_keychain", payload)
                self.assertEqual(single, pair[0])

                collected = D._collect_keys([{"hook": "ios_keychain", "ts": 1, "data": payload}])
                adapted = SC.adapt_findings(collected["findings"], engine="dynamic")
                self.assertEqual({f["rule_id"] for f in adapted}, {"DYN-IOS-KEYCHAIN", "DYN-IOS-AUTH-BIOMETRIC-BOUND"})
                kc_f = next(f for f in adapted if f["rule_id"] == "DYN-IOS-KEYCHAIN")
                self.assertEqual(kc_f["severity"], exp_sev)

        # Generic ACL without biometry info, combinator-only, unrecognized, or non-biometric flags
        # must NOT claim biometric binding.
        non_bio_cases = [
            ("generic_unknown", {"access_control": True}, "info", "uninspected"),
            ("zero_flags", {"access_control": True, "access_control_flags": 0, "access_control_flag_names": []}, "info", "none"),
            ("combinator_only_mask", {"access_control": True, "access_control_flags": 0x4000, "access_control_flag_names": ["or"]}, "info", "none"),
            ("unrecognized_constraints", {"access_control": True, "access_control_unrecognized": True}, "info", "unrecognized"),
            ("passcode_plus_unrecognized", {"access_control": True, "access_control_flag_names": ["devicePasscode"], "access_control_unrecognized": True}, "info", "devicePasscode,+unrecognized"),
            ("device_passcode_only", {"access_control": True, "access_control_flags": 0x10, "access_control_flag_names": ["devicePasscode"]}, "info", "devicePasscode"),
            ("app_password_only", {"access_control": True, "access_control_flags": 0x80000000, "access_control_flag_names": ["applicationPassword"]}, "info", "applicationPassword"),
            ("weak_cku_with_passcode", {"accessible": "cku", "access_control": True, "access_control_flags": 0x10, "access_control_flag_names": ["devicePasscode"]}, "low", "devicePasscode"),
            ("weak_dk_with_generic_acl", {"accessible": "dk", "access_control": True}, "medium", "uninspected"),
        ]
        for label, extra_fields, expected_sev, expected_acl_marker in non_bio_cases:
            with self.subTest(acl_case=label):
                payload = {"event": "SecItemAdd", "sec_class": "genp", **extra_fields}
                res = IOS.classify_ios_event("ios_keychain", payload)
                assert res is not None
                sev, title, conf, masvs, rule_id, evidence = res
                self.assertEqual(rule_id, "DYN-IOS-KEYCHAIN")
                self.assertEqual(masvs, "MASVS-STORAGE-1")
                self.assertEqual(sev, expected_sev)
                self.assertEqual(conf, "confirmed")
                self.assertIn(expected_acl_marker, title + " " + evidence)

    @unittest.skipUnless(shutil.which("node"), "node runtime required for iOS Frida harness")
    def test_ios_keychain_hook_node_fourcc_acl_and_no_secret_leak(self) -> None:
        node = shutil.which("node")
        assert node is not None
        bundle, _ = IOS.load_ios_scripts(opts={}, include_objc_bridge=False)

        mock_runner = r"""
const emitted = [];
global.send = (msg) => emitted.push(msg);
global.ptr = (v) => ({
  _v: v,
  isNull: () => v === 0,
  toInt32: () => Number(v),
});
const attaches = [];
global.Interceptor = { attach: (addr, cb) => attaches.push({ addr, cb }) };
global.Module = { findExportByName: (_mod, sym) => ({ sym }) };

function makeNSString(s) {
  return { toString: () => s };
}
function makeDict(entries) {
  return {
    objectForKey_: (k) => (Object.prototype.hasOwnProperty.call(entries, k) ? entries[k] : null),
  };
}
global.ObjC = {
  available: true,
  Object: function (p) { return p; },
  classes: {},
};

eval(process.argv[1]);

const bySym = {};
for (const a of attaches) {
  if (a.addr && a.addr.sym) bySym[a.addr.sym] = a.cb;
}

if (!bySym.SecAccessControlCreateWithFlags) {
  throw new Error('Expected SecAccessControlCreateWithFlags hook to attach');
}

function makeAcl(prot, flags, retPtrId) {
  const ctx = {};
  bySym.SecAccessControlCreateWithFlags.onEnter.call(ctx, [
    ptr(0),
    prot ? makeNSString(prot) : ptr(0),
    ptr(flags),
    ptr(0),
  ]);
  const ret = ptr(retPtrId);
  bySym.SecAccessControlCreateWithFlags.onLeave.call(ctx, ret);
  return ret;
}

function callSecItemAdd(dictEntries) {
  const ctx = {};
  bySym.SecItemAdd.onEnter.call(ctx, [makeDict(dictEntries)]);
  bySym.SecItemAdd.onLeave.call(ctx, ptr(0));
}

// 1. All seven real iOS fourcc 'pdmn' constants + kSecValueData present (must never be read/emitted)
for (const pdmn of ['dk', 'dku', 'ck', 'cku', 'ak', 'aku', 'akpu']) {
  callSecItemAdd({
    class: makeNSString('genp'),
    pdmn: makeNSString(pdmn),
    v_Data: makeNSString('SuperSecretKeychainBlob98765'),
  });
}

// 2. Omitted 'pdmn' on SecItemAdd vs SecItemCopyMatching
callSecItemAdd({ class: makeNSString('genp'), v_Data: makeNSString('SuperSecretKeychainBlob98765') });
{
  const ctx = {};
  bySym.SecItemCopyMatching.onEnter.call(ctx, [makeDict({ class: makeNSString('genp') })]);
  bySym.SecItemCopyMatching.onLeave.call(ctx, ptr(0));
}

// 3. SecAccessControlCreateWithFlags with biometric vs non-biometric, combinator & high-bit flags
const aclBioCurrent = makeAcl('akpu', 0x4008, 5001); // biometryCurrentSet | or (combinator omitted)
const aclUserPres = makeAcl('aku', 0x1, 5002);
const aclPasscode = makeAcl('akpu', 0x10, 5003);
const aclZero = makeAcl('cku', 0, 5004);
const aclAppPwd = makeAcl('aku', 0x80000000, 5005);

callSecItemAdd({ class: makeNSString('genp'), accc: aclBioCurrent, v_Data: makeNSString('SuperSecretKeychainBlob98765') });
callSecItemAdd({ class: makeNSString('genp'), accc: aclUserPres });
callSecItemAdd({ class: makeNSString('genp'), accc: aclPasscode });
callSecItemAdd({ class: makeNSString('genp'), accc: aclZero });
callSecItemAdd({ class: makeNSString('genp'), accc: aclAppPwd });

// 4. Generic pre-existing 'accc' without SecAccessControlCreateWithFlags or NativeFunction
callSecItemAdd({ class: makeNSString('genp'), accc: ptr(5099) });

// 5. SecItemUpdate where query has biometric accc and attributesToUpdate has uninspected accc:
// stale ACL metadata from query must be cleared instead of leaking onto updated item.
{
  const ctx = {};
  bySym.SecItemUpdate.onEnter.call(ctx, [
    makeDict({ class: makeNSString('genp'), accc: aclBioCurrent }),
    makeDict({ accc: ptr(5098) }),
  ]);
  bySym.SecItemUpdate.onLeave.call(ctx, ptr(0));
}

console.log(JSON.stringify(emitted));
"""
        proc = subprocess.run(
            [node, "-e", mock_runner, bundle],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertNotIn("SuperSecretKeychainBlob98765", proc.stdout)

        kc_events = [e for e in json.loads(proc.stdout) if e.get("hook") == "ios_keychain"]
        self.assertEqual(len(kc_events), 16)

        expected_pdmn_sevs = [
            ("dk", "kSecAttrAccessibleAlways", "medium"),
            ("dku", "kSecAttrAccessibleAlwaysThisDeviceOnly", "medium"),
            ("ck", "kSecAttrAccessibleAfterFirstUnlock", "low"),
            ("cku", "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", "low"),
            ("ak", "kSecAttrAccessibleWhenUnlocked", "info"),
            ("aku", "kSecAttrAccessibleWhenUnlockedThisDeviceOnly", "info"),
            ("akpu", "kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly", "info"),
        ]
        for ev, (raw_c, norm_c, exp_sev) in zip(kc_events[:7], expected_pdmn_sevs, strict=True):
            d = ev["data"]
            self.assertEqual(d["accessible_raw"], raw_c)
            self.assertEqual(d["accessible"], norm_c)
            cls_res = IOS.classify_ios_event("ios_keychain", d)
            assert cls_res is not None
            self.assertEqual(cls_res[0], exp_sev)
            self.assertEqual(cls_res[4], "DYN-IOS-KEYCHAIN")

        # Omitted pdmn on SecItemAdd vs SecItemCopyMatching
        add_omitted = IOS.classify_ios_event("ios_keychain", kc_events[7]["data"])
        assert add_omitted is not None
        self.assertEqual(add_omitted[4], "DYN-IOS-KEYCHAIN")
        self.assertIn("kSecAttrAccessibleWhenUnlocked", add_omitted[1])

        copy_omitted = IOS.classify_ios_event("ios_keychain", kc_events[8]["data"])
        assert copy_omitted is not None
        self.assertEqual(copy_omitted[4], "DYN-IOS-KEYCHAIN")
        self.assertIn("not specified", copy_omitted[1])

        # ACL cases (indices 9..15)
        self.assertEqual(kc_events[9]["data"]["access_control_flag_names"], ["biometryCurrentSet"])
        bio_cur = IOS.classify_ios_event("ios_keychain", kc_events[9]["data"])
        assert bio_cur is not None
        self.assertEqual(bio_cur[4], "DYN-IOS-AUTH-BIOMETRIC-BOUND")
        self.assertEqual(bio_cur[2], "confirmed")
        self.assertIn("biometryCurrentSet", bio_cur[5])
        self.assertIn("kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly", bio_cur[5])

        bio_pres = IOS.classify_ios_event("ios_keychain", kc_events[10]["data"])
        assert bio_pres is not None
        self.assertEqual(bio_pres[4], "DYN-IOS-AUTH-BIOMETRIC-BOUND")
        self.assertEqual(bio_pres[2], "confirmed")
        self.assertIn("userPresence", bio_pres[5])

        passcode_only = IOS.classify_ios_event("ios_keychain", kc_events[11]["data"])
        assert passcode_only is not None
        self.assertEqual(passcode_only[4], "DYN-IOS-KEYCHAIN")
        self.assertEqual(passcode_only[0], "info")
        self.assertIn("devicePasscode", passcode_only[5])

        zero_flags = IOS.classify_ios_event("ios_keychain", kc_events[12]["data"])
        assert zero_flags is not None
        self.assertEqual(zero_flags[4], "DYN-IOS-KEYCHAIN")
        self.assertEqual(zero_flags[0], "low")
        self.assertIn("kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", zero_flags[5])
        self.assertIn("acl_flags=none", zero_flags[5])

        app_pwd = IOS.classify_ios_event("ios_keychain", kc_events[13]["data"])
        assert app_pwd is not None
        self.assertEqual(app_pwd[4], "DYN-IOS-KEYCHAIN")
        self.assertEqual(app_pwd[0], "info")
        self.assertIn("applicationPassword", app_pwd[5])

        generic_acl = IOS.classify_ios_event("ios_keychain", kc_events[14]["data"])
        assert generic_acl is not None
        self.assertEqual(generic_acl[4], "DYN-IOS-KEYCHAIN")
        self.assertEqual(generic_acl[0], "info")
        self.assertIn("acl_flags=uninspected", generic_acl[5])

        update_uninspected = kc_events[15]["data"]
        self.assertTrue(update_uninspected["access_control"])
        self.assertNotIn("access_control_flags", update_uninspected)
        self.assertNotIn("access_control_flag_names", update_uninspected)
        self.assertNotIn("access_control_source", update_uninspected)

        # Verify end-to-end _collect_keys + schema adaptation separates biometric vs non-biometric ACLs
        non_bio_adapted = SC.adapt_findings(
            D._collect_keys([kc_events[11], kc_events[14]])["findings"],
            engine="dynamic",
        )
        self.assertEqual({f["rule_id"] for f in non_bio_adapted}, {"DYN-IOS-KEYCHAIN"})

        bio_adapted = SC.adapt_findings(
            D._collect_keys([kc_events[9]])["findings"],
            engine="dynamic",
        )
        self.assertEqual({f["rule_id"] for f in bio_adapted}, {"DYN-IOS-AUTH-BIOMETRIC-BOUND"})
        self.assertEqual(bio_adapted[0]["confidence"], "confirmed")

        mixed_bio_unrec = IOS.classify_ios_event("ios_keychain", {
            "event": "SecItemAdd",
            "sec_class": "genp",
            "accessible": ".kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly",
            "access_control": True,
            "access_control_flag_names": ["biometryCurrentSet"],
            "access_control_unrecognized": True,
        })
        assert mixed_bio_unrec is not None
        self.assertEqual(mixed_bio_unrec[4], "DYN-IOS-AUTH-BIOMETRIC-BOUND")
        self.assertIn("biometryCurrentSet,+unrecognized", mixed_bio_unrec[5])

        # Verify SecAccessControlGetConstraints / SecAccessControlGetProtection fallback:
        # 1) early export miss retries past 5 calls instead of disabling permanently,
        # 2) deeply nested compound constraints (depth 5 -> pbioc) are traversed without truncation,
        # 3) fallback result is cached in _aclCache (NativeFunction called once per ACL ptr),
        # 4) unrecognized constraints are marked access_control_unrecognized even alongside known flags,
        # 5) throwing SecAccessControlCreateWithFlags lookup does not abort SecItemAdd hooks,
        # 6) throwing Interceptor.attach on SecItemCopyMatching emits _util installer_error (DYN-HOOK-ERROR).
        fallback_runner = r"""
const emitted = [];
global.send = (msg) => emitted.push(msg);
global.ptr = (v) => ({ _v: v, isNull: () => v === 0, toInt32: () => Number(v) });
const attaches = [];
global.Interceptor = {
  attach: (addr, cb) => {
    if (addr && addr.sym === 'SecItemCopyMatching') {
      throw new Error('simulated attach failure on SecItemCopyMatching');
    }
    attaches.push({ addr, cb });
  },
};

let allowConstraintsExport = false;
let constraintCalls = 0;
global.Module = {
  findExportByName: (_mod, sym) => {
    if (sym === 'SecAccessControlCreateWithFlags') {
      throw new Error('simulated early missing symbol');
    }
    if ((sym === 'SecAccessControlGetConstraints' || sym === 'SecAccessControlGetProtection') && !allowConstraintsExport) {
      return null;
    }
    return { sym };
  },
};

function makeObjCDict(map) {
  const keys = Object.keys(map);
  return {
    allKeys: () => ({ count: () => keys.length, objectAtIndex_: (i) => ({ toString: () => keys[i] }) }),
    objectForKey_: (k) => {
      const ks = k && k.toString ? k.toString() : k;
      return Object.prototype.hasOwnProperty.call(map, ks) ? map[ks] : null;
    },
  };
}
function makeObjCArray(items) {
  return { count: () => items.length, objectAtIndex_: (i) => items[i] };
}

// Depth 5 nested compound ACL: od(0) -> cor(1) -> array(2) -> dict(3) -> cbio(4) -> pbioc(5)
const deepNestedConstraints = makeObjCDict({
  od: makeObjCDict({
    cor: makeObjCArray([
      makeObjCDict({ cup: { enabled: true } }),
      makeObjCDict({ cbio: makeObjCDict({ pbioc: { secretBytesShouldNotBeRead: 'DO_NOT_EMIT' } }) }),
    ]),
  }),
});
const unrecognizedConstraints = makeObjCDict({
  od: makeObjCDict({
    cnewfuture: { enabled: true },
  }),
});
const mixedConstraints = makeObjCDict({
  od: makeObjCDict({
    cbio: { enabled: true },
    cnewfuture: { enabled: true },
  }),
});
const fakeProtection = { toString: () => '.kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly' };

global.NativeFunction = function (addr) {
  if (addr.sym === 'SecAccessControlGetConstraints') {
    return (aclPtr) => {
      constraintCalls += 1;
      if (aclPtr && aclPtr._v === 5101) return unrecognizedConstraints;
      if (aclPtr && aclPtr._v === 5102) return mixedConstraints;
      return deepNestedConstraints;
    };
  }
  if (addr.sym === 'SecAccessControlGetProtection') return () => fakeProtection;
  return () => ptr(0);
};
global.ObjC = { available: true, Object: function (p) { return p; }, classes: {} };

eval(process.argv[1]);
const addCb = attaches.find((a) => a.addr.sym === 'SecItemAdd').cb;

// Calls 0..5 (6 misses): before exports resolve -> uninspected (must still retry past 5!)
for (let i = 0; i < 6; i += 1) {
  const ctx = {};
  addCb.onEnter.call(ctx, [makeObjCDict({ class: { toString: () => 'genp' }, accc: ptr(5100) })]);
  addCb.onLeave.call(ctx, ptr(0));
}

// Enable exports and call twice with ptr(5100) -> second call must hit _aclCache
allowConstraintsExport = true;
for (let i = 0; i < 2; i += 1) {
  const ctx = {};
  addCb.onEnter.call(ctx, [makeObjCDict({ class: { toString: () => 'genp' }, accc: ptr(5100) })]);
  addCb.onLeave.call(ctx, ptr(0));
}

// Call with unrecognized constraints ptr(5101)
{
  const ctx = {};
  addCb.onEnter.call(ctx, [makeObjCDict({ class: { toString: () => 'genp' }, accc: ptr(5101) })]);
  addCb.onLeave.call(ctx, ptr(0));
}

// Call with mixed known + unrecognized constraints ptr(5102)
{
  const ctx = {};
  addCb.onEnter.call(ctx, [makeObjCDict({ class: { toString: () => 'genp' }, accc: ptr(5102) })]);
  addCb.onLeave.call(ctx, ptr(0));
}

console.log(JSON.stringify({ emitted, constraintCalls }));
"""
        fb_proc = subprocess.run(
            [node, "-e", fallback_runner, bundle],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(fb_proc.returncode, 0, fb_proc.stderr + fb_proc.stdout)
        self.assertNotIn("DO_NOT_EMIT", fb_proc.stdout)
        fb_payload = json.loads(fb_proc.stdout)
        fb_all = fb_payload["emitted"]
        fb_events = [e for e in fb_all if e.get("hook") == "ios_keychain"]
        self.assertEqual(len(fb_events), 10)
        # ptr(5100) inspected once + ptr(5101) once + ptr(5102) once = 3 total calls
        self.assertEqual(fb_payload["constraintCalls"], 3)

        # Attach failure on SecItemCopyMatching must surface DYN-HOOK-ERROR rather than silent swallow
        err_collected = D._collect_keys(fb_all)
        err_rules = {f["rule_id"] for f in err_collected["findings"]}
        self.assertIn("DYN-HOOK-ERROR", err_rules)
        hook_err = next(f for f in err_collected["findings"] if f["rule_id"] == "DYN-HOOK-ERROR")
        self.assertIn("SecItemCopyMatching", hook_err["evidence"])

        # Events 0..5: pre-export misses -> uninspected
        for idx in range(6):
            fb_pre = IOS.classify_ios_event("ios_keychain", fb_events[idx]["data"])
            assert fb_pre is not None
            self.assertEqual(fb_pre[4], "DYN-IOS-KEYCHAIN")
            self.assertIn("acl_flags=uninspected", fb_pre[5])

        # Events 6 & 7: nested pbioc reached at depth 5 -> biometryCurrentSet & leading-dot pdmn normalized
        for idx in (6, 7):
            fb_deep = IOS.classify_ios_event("ios_keychain", fb_events[idx]["data"])
            assert fb_deep is not None
            self.assertEqual(fb_deep[4], "DYN-IOS-AUTH-BIOMETRIC-BOUND")
            self.assertEqual(fb_deep[2], "confirmed")
            self.assertIn("biometryCurrentSet", fb_deep[5])
            self.assertIn("kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly", fb_deep[5])

        # Event 8: unrecognized constraint keys -> acl_flags=unrecognized (not 'none')
        fb_unrec = IOS.classify_ios_event("ios_keychain", fb_events[8]["data"])
        assert fb_unrec is not None
        self.assertEqual(fb_unrec[4], "DYN-IOS-KEYCHAIN")
        self.assertIn("acl_flags=unrecognized", fb_unrec[5])

        # Event 9: mixed known + unrecognized constraint keys -> both preserved
        fb_mixed = IOS.classify_ios_event("ios_keychain", fb_events[9]["data"])
        assert fb_mixed is not None
        self.assertEqual(fb_mixed[4], "DYN-IOS-AUTH-BIOMETRIC-BOUND")
        self.assertIn("biometryAny,+unrecognized", fb_mixed[5])


class TestIosRuntimeLifecycle(unittest.TestCase):
    """iOS driver lifecycle honesty: agent-load states, guaranteed teardown,
    bootstrap-failure coverage gaps, and explicit (never silent) proxy option
    handling."""

    def _cfg(self, tmp: Path):
        return C.as_config({"paths": {"work": str(tmp / "work"), "reports": str(tmp / "reports")}})

    @staticmethod
    def _ipa(tmp: Path, name: str) -> Path:
        ipa = tmp / name
        ipa.write_bytes(b"PK\x03\x04ipa")
        return ipa

    def test_ios_bootstrap_failures_become_coverage_gaps(self) -> None:
        # ObjC bridge gone, native TLS hooks not installed, and an absent
        # Security export each name a surface whose hooks never ran: they must
        # surface as coverage gaps, not vanish (the roll-up keeps every
        # distinct evidence visible).
        events = [
            {"hook": "_util", "ts": 1, "data": {"event": "objc_unavailable"}},
            {"hook": "_util", "ts": 2, "data": {"event": "native_ssl_hook_unavailable", "module": "TargetApp"}},
            {"hook": "_util", "ts": 3, "data": {"event": "sec_export_missing", "module": "Security", "symbol": "SecItemAdd"}},
            {"hook": "ios_ssl", "ts": 4, "data": {"event": "native_ssl_hook_unavailable", "module": "TargetApp"}},
        ]
        summary = D._collect_keys(events)
        gaps = [f for f in summary["findings"] if f["rule_id"] == "DYN-COVERAGE-GAP"]
        self.assertEqual(len(gaps), 1)
        self.assertGreaterEqual(gaps[0]["occurrences"], 4)
        evidence_all = gaps[0]["evidence"]
        self.assertIn("Objective-C runtime unavailable", evidence_all)
        self.assertIn("SecItemAdd", evidence_all)
        self.assertIn("native TLS hooks unavailable", evidence_all)

    def test_ios_load_failure_detaches_and_resumes_the_spawn(self) -> None:
        # A crashed agent load leaves the spawn suspended: the driver must
        # resume it and detach the session, and the persisted runtime record
        # must say attached-but-never-loaded.
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = self._cfg(tmp)
            ipa = self._ipa(tmp, "crashy.ipa")

            class Script:
                def on(self, event, cb):
                    pass

                def load(self):
                    raise RuntimeError("agent crashed")

            session = mock.MagicMock()
            session.create_script.return_value = Script()
            dev = mock.MagicMock()
            dev.type = "usb"
            dev.spawn.return_value = 111
            dev.attach.return_value = session
            fake_frida = mock.MagicMock()
            fake_frida.get_usb_device.return_value = dev
            with mock.patch.dict(sys.modules, {"frida": fake_frida}), \
                 mock.patch("time.sleep"):
                with self.assertRaises(C.StageFailure) as ctx:
                    IOS.run_ios_dynamic([ipa], duration=0, cfg=cfg)
            self.assertEqual(set(ctx.exception.failures), {str(ipa)})
            dev.resume.assert_called_once_with(111)
            session.detach.assert_called_once()
            doc = C.read_json(tmp / "work" / "crashy" / "dynamic" / "findings.json")
            rt = doc["runtime"]
            self.assertTrue(rt["attached"])
            self.assertFalse(rt["agent_loaded"])
            self.assertIsNone(rt["hooks_installed"])
            # The Android-only coverage dicts stay absent on iOS.
            self.assertNotIn("process_coverage", doc)
            self.assertNotIn("exercise_coverage", doc)

    def test_ios_late_failure_after_load_still_detaches_and_persists(self) -> None:
        # A failure after a successful script load (here: the observation
        # window raising) must still detach the session, resume nothing twice,
        # and keep the persisted evidence with an honest runtime record.
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = self._cfg(tmp)
            ipa = self._ipa(tmp, "late.ipa")

            class Script:
                def on(self, event, cb):
                    pass

                def load(self):
                    return None

            session = mock.MagicMock()
            session.create_script.return_value = Script()
            dev = mock.MagicMock()
            dev.type = "usb"
            dev.spawn.return_value = 222
            dev.attach.return_value = session
            fake_frida = mock.MagicMock()
            fake_frida.get_usb_device.return_value = dev
            with mock.patch.dict(sys.modules, {"frida": fake_frida}), \
                 mock.patch("time.sleep", side_effect=RuntimeError("window blew up")):
                with self.assertRaises(C.StageFailure) as ctx:
                    IOS.run_ios_dynamic([ipa], duration=1, cfg=cfg)
            self.assertEqual(set(ctx.exception.failures), {str(ipa)})
            self.assertIn("instrumentation failed", ctx.exception.failures[str(ipa)])
            session.detach.assert_called_once()
            dev.resume.assert_called_once_with(222)
            doc = C.read_json(tmp / "work" / "late" / "dynamic" / "findings.json")
            rt = doc["runtime"]
            self.assertTrue(rt["attached"])
            self.assertTrue(rt["agent_loaded"])
            self.assertTrue(rt["detached"])
            self.assertTrue(rt["resumed"])

    def test_ios_success_records_hook_states(self) -> None:
        # A clean mocked run records the full lifecycle, including the hook
        # states derived from the agent's own bootstrap heartbeats.
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = self._cfg(tmp)
            ipa = self._ipa(tmp, "healthy.ipa")

            class Script:
                def __init__(self):
                    self.cb = None

                def on(self, event, cb):
                    if event == "message":
                        self.cb = cb

                def load(self):
                    self.cb({"payload": {"hook": "_util", "ts": 1,
                                         "data": {"event": "bootstrap", "installers": 6}}}, None)
                    self.cb({"payload": {"hook": "_util", "ts": 2,
                                         "data": {"event": "installed", "count": 6}}}, None)
                    self.cb({"payload": {"hook": "ios_keychain", "ts": 3,
                                         "data": {"event": "SecItemAdd", "sec_class": "genp",
                                                  "accessible": "ak"}}}, None)

            session = mock.MagicMock()
            session.create_script.return_value = Script()
            dev = mock.MagicMock()
            dev.type = "usb"
            dev.spawn.return_value = 333
            dev.attach.return_value = session
            fake_frida = mock.MagicMock()
            fake_frida.get_usb_device.return_value = dev
            with mock.patch.dict(sys.modules, {"frida": fake_frida}), \
                 mock.patch("time.sleep"):
                rc = IOS.run_ios_dynamic([ipa], duration=0, cfg=cfg)
            self.assertEqual(rc, 0)
            doc = C.read_json(tmp / "work" / "healthy" / "dynamic" / "findings.json")
            rt = doc["runtime"]
            self.assertTrue(rt["attached"])
            self.assertEqual(rt["mode"], "spawn")
            self.assertTrue(rt["agent_loaded"])
            self.assertTrue(rt["hooks_installed"])
            self.assertTrue(rt["hooks_fired"])
            self.assertTrue(rt["resumed"])
            self.assertTrue(rt["detached"])
            self.assertNotIn("proxy", rt)

    def test_non_dict_inventory_json_does_not_crash_the_ios_run(self) -> None:
        # A corrupted inventory holding a JSON list instead of an object
        # must degrade to "no inventory" (bundle id resolved from the .ipa
        # or its stem), never crash the driver with AttributeError.
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = self._cfg(tmp)
            ipa = self._ipa(tmp, "healthy.ipa")
            wd = tmp / "work" / "healthy"
            wd.mkdir(parents=True)
            (wd / "inventory.json").write_text("[1]", encoding="utf-8")

            class Script:
                def on(self, event, cb):
                    pass

                def load(self):
                    pass

                def detach(self):
                    pass

            session = mock.MagicMock()
            session.create_script.return_value = Script()
            dev = mock.MagicMock()
            dev.type = "usb"
            dev.spawn.return_value = 444
            dev.attach.return_value = session
            fake_frida = mock.MagicMock()
            fake_frida.get_usb_device.return_value = dev
            with mock.patch.dict(sys.modules, {"frida": fake_frida}), \
                 mock.patch("time.sleep"):
                rc = IOS.run_ios_dynamic([ipa], duration=0, cfg=cfg)
            self.assertEqual(rc, 0)
            self.assertTrue((wd / "dynamic" / "findings.json").is_file())

    def test_ios_proxy_request_is_warned_and_recorded_not_silently_dropped(self) -> None:
        # There is no iOS passive-proxy implementation yet: the request must
        # produce a visible warning and a requested-but-not-applied runtime
        # record, never a silent discard.
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = self._cfg(tmp)
            ipa = self._ipa(tmp, "gadget.ipa")
            session = mock.MagicMock()
            dev = mock.MagicMock()
            dev.type = "usb"
            dev.spawn.return_value = 444
            dev.attach.return_value = session
            fake_frida = mock.MagicMock()
            fake_frida.get_usb_device.return_value = dev
            with mock.patch.dict(sys.modules, {"frida": fake_frida}), \
                 mock.patch("time.sleep"), \
                 mock.patch.object(C, "warn") as m_warn:
                rc = IOS.run_ios_dynamic([ipa], duration=0, cfg=cfg,
                                         via_proxy=True, proxy_engine="mitmproxy")
            self.assertEqual(rc, 0)
            warned = " ".join(str(call.args[0]) for call in m_warn.call_args_list)
            self.assertIn("no passive proxy implementation", warned)
            proxy = C.read_json(tmp / "work" / "gadget" / "dynamic" / "findings.json")["runtime"]["proxy"]
            self.assertTrue(proxy["requested"])
            self.assertEqual(proxy["engine"], "mitmproxy")
            self.assertFalse(proxy["applied"])
            self.assertFalse(proxy["exported"])
            self.assertTrue(proxy.get("error"))


class TestIosRuntimeLifecycleSemantics(unittest.TestCase):
    """Runtime evidence must claim only what the observed lifecycle proves:

    failed Keychain mutations never become stored-state or positive-control
    evidence, queries stay attempts, network events distinguish constructed
    intent / send attempt / wire outcome, WebView cleartext raises the direct
    defect, and biometric policy + reply outcome are modeled before any
    weakness claim.
    """

    # ------------------------------------------------------------------ #
    # Keychain: mutation success gate and query attempt semantics
    # ------------------------------------------------------------------ #

    def test_keychain_failed_mutation_is_attempt_not_stored_state(self) -> None:
        cases = [
            (-25299, "errSecDuplicateItem"),
            (-25300, "errSecItemNotFound"),
            (-25293, "errSecAuthFailed"),
            (-34018, "errSecMissingEntitlement"),
            (-9999, None),  # unnamed OSStatus renders its raw number
        ]
        for status, name in cases:
            with self.subTest(status=status):
                res = IOS.classify_ios_event("ios_keychain", {
                    "event": "SecItemAdd",
                    "sec_class": "genp",
                    "accessible": "dk",
                    "access_control": False,
                    "status": status,
                })
                assert res is not None
                sev, title, conf, masvs, rule_id, evidence = res
                self.assertEqual(sev, "info")
                self.assertEqual(conf, "confirmed")
                self.assertEqual(masvs, "MASVS-STORAGE-1")
                self.assertEqual(rule_id, "DYN-IOS-KEYCHAIN")
                self.assertIn("failed", title)
                self.assertIn("no stored state proven", title)
                self.assertIn(f"status={status}", evidence)
                self.assertIn("attempted_accessible=kSecAttrAccessibleAlways", evidence)
                # The failed add must not assert the weak accessibility itself.
                self.assertNotRegex(evidence, r"(?<!attempted_)accessible=")
                if name:
                    self.assertIn(name, title)
                else:
                    # Unnamed OSStatus renders as the bare number.
                    self.assertIn("status=-9999", title)
                    self.assertNotIn("status=-9999 (", title)

    def test_keychain_failed_mutation_with_acl_and_no_positive_control(self) -> None:
        payload = {
            "event": "SecItemAdd",
            "sec_class": "genp",
            "accessible": "akpu",
            "access_control": True,
            "access_control_flags": 0x8,
            "access_control_flag_names": ["biometryCurrentSet"],
            "status": -25299,
        }
        items = IOS.classify_ios_events("ios_keychain", payload)
        self.assertEqual(len(items), 1)
        sev, title, conf, masvs, rule_id, evidence = items[0]
        self.assertEqual(rule_id, "DYN-IOS-KEYCHAIN")
        self.assertEqual(sev, "info")
        self.assertIn("failed", title)
        self.assertIn("attempted_acl_flags=biometryCurrentSet", evidence)
        # A failed add can never mint the biometric-ACL positive control.
        obs_pairs = {(o["rule_id"], o["observation"]) for o in D.collect_observations(
            [{"hook": "ios_keychain", "ts": 1, "data": payload}])}
        self.assertNotIn(("DYN-IOS-AUTH-BIOMETRIC-BOUND", "corroborated"), obs_pairs)
        self.assertNotIn(("DYN-IOS-AUTH-BIOMETRIC", "refuted_by_observation"), obs_pairs)
        self.assertNotIn(("DYN-IOS-KEYCHAIN", "corroborated"), obs_pairs)
        self.assertNotIn(("DYN-IOS-KEYCHAIN", "refuted_by_observation"), obs_pairs)

    def test_keychain_failed_update_same_gate(self) -> None:
        res = IOS.classify_ios_event("ios_keychain", {
            "event": "SecItemUpdate",
            "sec_class": "genp",
            "accessible": "dku",
            "access_control": False,
            "status": -25300,
        })
        assert res is not None
        sev, title, conf, masvs, rule_id, evidence = res
        self.assertEqual(rule_id, "DYN-IOS-KEYCHAIN")
        self.assertEqual(sev, "info")
        self.assertIn("SecItemUpdate failed", title)
        self.assertIn("errSecItemNotFound", title)
        self.assertIn("attempted_accessible=kSecAttrAccessibleAlwaysThisDeviceOnly", evidence)

    def test_keychain_query_is_attempt_not_stored_state_proof(self) -> None:
        # Even a successful query with a weak pdmn filter stays an attempt:
        # it must not mint the medium/low weak-storage defect or the ACL
        # positive control.
        payload = {
            "event": "SecItemCopyMatching",
            "sec_class": "genp",
            "accessible": "dk",
            "access_control": False,
            "status": 0,
        }
        res = IOS.classify_ios_event("ios_keychain", payload)
        assert res is not None
        sev, title, conf, masvs, rule_id, evidence = res
        self.assertEqual(rule_id, "DYN-IOS-KEYCHAIN")
        self.assertEqual(sev, "info")
        self.assertEqual(conf, "confirmed")
        self.assertIn("query", title)
        self.assertIn("phase=query", evidence)
        self.assertIn("accessible=kSecAttrAccessibleAlways", evidence)
        obs_pairs = {(o["rule_id"], o["observation"]) for o in D.collect_observations(
            [{"hook": "ios_keychain", "ts": 1, "data": payload}])}
        self.assertEqual(obs_pairs, set())

        # A failed query (item not found) is a diagnostic, not a claim.
        miss = IOS.classify_ios_event("ios_keychain", {
            "event": "SecItemCopyMatching", "sec_class": "genp",
            "accessible": "dk", "status": -25300,
        })
        assert miss is not None
        self.assertEqual(miss[0], "info")
        self.assertIn("failed", miss[1])
        self.assertIn("errSecItemNotFound", miss[1])

        # A query carrying biometric ACL metadata never mints the positive control.
        query_acl = IOS.classify_ios_event("ios_keychain", {
            "event": "SecItemCopyMatching", "sec_class": "genp",
            "access_control": True,
            "access_control_flags": 0x8,
            "access_control_flag_names": ["biometryCurrentSet"],
            "status": 0,
        })
        assert query_acl is not None
        self.assertEqual(query_acl[0], "info")
        self.assertEqual(query_acl[4], "DYN-IOS-KEYCHAIN")
        self.assertIn("query", query_acl[1])
        acl_obs = D.collect_observations([
            {"hook": "ios_keychain", "ts": 1, "data": {
                "event": "SecItemCopyMatching", "sec_class": "genp",
                "access_control": True, "access_control_flags": 0x8,
                "access_control_flag_names": ["biometryCurrentSet"], "status": 0}},
        ])
        self.assertEqual(acl_obs, [])

    def test_keychain_success_and_legacy_events_keep_claim_semantics(self) -> None:
        # Successful mutation: unchanged claim semantics.
        ok_add = IOS.classify_ios_event("ios_keychain", {
            "event": "SecItemAdd", "sec_class": "genp",
            "accessible": "dk", "status": 0,
        })
        assert ok_add is not None
        self.assertEqual(ok_add[0], "medium")
        self.assertNotIn("failed", ok_add[1])
        # Legacy payloads without a status keep the pre-lifecycle semantics.
        legacy = IOS.classify_ios_event("ios_keychain", {
            "event": "SecItemAdd", "sec_class": "genp", "accessible": "dk",
        })
        assert legacy is not None
        self.assertEqual(legacy[0], "medium")
        legacy_obs = D.collect_observations([
            {"hook": "ios_keychain", "ts": 1, "data": {
                "event": "SecItemAdd", "sec_class": "genp", "accessible": "dk"}},
        ])
        self.assertIn(("DYN-IOS-KEYCHAIN", "corroborated"),
                      {(o["rule_id"], o["observation"]) for o in legacy_obs})

    def test_keychain_unreadable_outcome_proves_nothing(self) -> None:
        # The hook marks an unreadable OSStatus with ok=false (no status):
        # success is unproven, so no weak-storage claim or positive control.
        payload = {
            "event": "SecItemAdd", "sec_class": "genp",
            "accessible": "dk", "ok": False,
        }
        res = IOS.classify_ios_event("ios_keychain", payload)
        assert res is not None
        sev, title, conf, masvs, rule_id, evidence = res
        self.assertEqual(rule_id, "DYN-IOS-KEYCHAIN")
        self.assertEqual(sev, "info")
        self.assertIn("outcome unreadable", title)
        self.assertIn("no stored state proven", title)
        self.assertIn("status=unreadable", evidence)
        self.assertNotRegex(evidence, r"(?<!attempted_)accessible=")
        obs = {(o["rule_id"], o["observation"]) for o in D.collect_observations(
            [{"hook": "ios_keychain", "ts": 1, "data": payload}])}
        self.assertEqual(obs, set())
        # ok=true without a status reads as the success it asserts.
        ok_only = IOS.classify_ios_event("ios_keychain", {
            "event": "SecItemAdd", "sec_class": "genp",
            "accessible": "dk", "ok": True,
        })
        assert ok_only is not None
        self.assertEqual(ok_only[0], "medium")

    # ------------------------------------------------------------------ #
    # Network: constructed / attempt / outcome phases
    # ------------------------------------------------------------------ #

    def test_network_constructed_is_informational_intent(self) -> None:
        constructed = IOS.classify_ios_event("ios_network", {
            "event": "NSURLSession.dataTaskWithRequest", "phase": "constructed",
            "url": "http://api.clear.invalid/v1", "host": "api.clear.invalid",
            "host_class": "standard", "cleartext": True,
        })
        assert constructed is not None
        sev, title, conf, masvs, rule_id, evidence = constructed
        self.assertEqual(rule_id, "DYN-IOS-NET-OBS")
        self.assertEqual(sev, "info")
        self.assertEqual(conf, "confirmed")
        self.assertIn("constructed", title)
        self.assertIn("not sent", title)
        self.assertIn("phase=constructed", evidence)
        # Port-80 endpoint construction is likewise not HTTP transmission proof.
        port80 = IOS.classify_ios_event("ios_network", {
            "event": "nw_endpoint_create_host", "phase": "constructed",
            "url": "", "host": "endpoint.invalid", "port": "80",
            "host_class": "standard", "cleartext": True,
        })
        assert port80 is not None
        self.assertEqual(port80[4], "DYN-IOS-NET-OBS")
        self.assertEqual(port80[0], "info")
        # Construction corroborates only the observation row, never the defect.
        obs_pairs = {(o["rule_id"], o["observation"]) for o in D.collect_observations([
            {"hook": "ios_network", "ts": 1, "data": {
                "event": "NSURLSession.dataTaskWithRequest", "phase": "constructed",
                "url": "http://api.clear.invalid/v1", "cleartext": True}},
        ])}
        self.assertEqual(obs_pairs, {("DYN-IOS-NET-OBS", "corroborated")})

    def test_network_attempt_and_failed_outcome_remain_visible(self) -> None:
        # Resumed cleartext send: high confirmed even without any completion.
        attempt = IOS.classify_ios_event("ios_network", {
            "event": "NSURLSession.task.resume", "phase": "attempt",
            "url": "http://api.clear.invalid/v1", "host": "api.clear.invalid",
            "host_class": "standard", "cleartext": True,
        })
        assert attempt is not None
        self.assertEqual(attempt[0], "high")
        self.assertEqual(attempt[2], "confirmed")
        self.assertEqual(attempt[4], "DYN-IOS-NET-CLEARTEXT")
        self.assertIn("phase=attempt", attempt[5])
        # Error completion never retracts the attempt: DNS/ATS/proxy failure
        # still proves the app tried to send in cleartext.
        failed = IOS.classify_ios_event("ios_network", {
            "event": "NSURLSession.dataTaskWithRequest.complete", "phase": "outcome",
            "url": "http://api.clear.invalid/v1", "host": "api.clear.invalid",
            "host_class": "standard", "cleartext": True,
            "error": True, "error_code": -1009, "status_code": None,
        })
        assert failed is not None
        self.assertEqual(failed[0], "high")
        self.assertEqual(failed[4], "DYN-IOS-NET-CLEARTEXT")
        self.assertIn("phase=outcome", failed[5])
        self.assertIn("error", failed[5])
        # Completed cleartext exchange: same defect, outcome evidence.
        done = IOS.classify_ios_event("ios_network", {
            "event": "NSURLSession.dataTaskWithRequest.complete", "phase": "outcome",
            "url": "http://api.clear.invalid/v1", "host_class": "standard",
            "cleartext": True, "error": False, "status_code": 200,
        })
        assert done is not None
        self.assertEqual(done[0], "high")
        self.assertEqual(done[4], "DYN-IOS-NET-CLEARTEXT")
        self.assertIn("status=200", done[5])
        obs_pairs = {(o["rule_id"], o["observation"]) for o in D.collect_observations([
            {"hook": "ios_network", "ts": 1, "data": {
                "event": "NSURLSession.task.resume", "phase": "attempt",
                "url": "http://api.clear.invalid/v1", "cleartext": True}},
            {"hook": "ios_network", "ts": 2, "data": {
                "event": "NSURLSession.dataTaskWithRequest.complete", "phase": "outcome",
                "url": "http://api.clear.invalid/v1", "cleartext": True, "error": True}},
        ])}
        self.assertIn(("DYN-IOS-NET-CLEARTEXT", "corroborated"), obs_pairs)
        self.assertIn(("IOS-PLIST-ATS-ARBITRARY-LOADS", "corroborated"), obs_pairs)

    def test_network_https_and_allowlisted_stay_informational(self) -> None:
        https_done = IOS.classify_ios_event("ios_network", {
            "event": "NSURLSession.dataTaskWithRequest.complete", "phase": "outcome",
            "url": "https://api.ok.invalid/v1", "host_class": "standard",
            "cleartext": False, "error": False, "status_code": 200,
        })
        assert https_done is not None
        self.assertEqual(https_done[0], "info")
        self.assertEqual(https_done[4], "DYN-IOS-NET-OBS")
        self.assertIn("completed", https_done[1])
        https_err = IOS.classify_ios_event("ios_network", {
            "event": "NSURLSession.dataTaskWithRequest.complete", "phase": "outcome",
            "url": "https://api.ok.invalid/v1", "host_class": "standard",
            "cleartext": False, "error": True, "error_code": -1009,
        })
        assert https_err is not None
        self.assertEqual(https_err[0], "info")
        self.assertEqual(https_err[4], "DYN-IOS-NET-OBS")
        self.assertIn("failed (error)", https_err[1])
        loopback = IOS.classify_ios_event("ios_network", {
            "event": "NSURLSession.task.resume", "phase": "attempt",
            "url": "http://127.0.0.1:8080/health", "host": "127.0.0.1",
            "host_class": "allowlisted", "cleartext": True,
        })
        assert loopback is not None
        self.assertEqual(loopback[0], "info")
        self.assertEqual(loopback[4], "DYN-IOS-NET-OBS")
        self.assertIn("allowlisted", loopback[1])
        loopback_obs = {(o["rule_id"], o["observation"]) for o in D.collect_observations([
            {"hook": "ios_network", "ts": 1, "data": {
                "event": "NSURLSession.task.resume", "phase": "attempt",
                "url": "http://127.0.0.1:8080/health", "host": "127.0.0.1",
                "host_class": "allowlisted", "cleartext": True}},
        ])}
        self.assertNotIn(("DYN-IOS-NET-CLEARTEXT", "corroborated"), loopback_obs)
        self.assertNotIn(("IOS-PLIST-ATS-ARBITRARY-LOADS", "corroborated"), loopback_obs)

    def test_network_legacy_payloads_fall_back_by_event_name(self) -> None:
        # Pre-lifecycle payloads: event names that are themselves send
        # operations read as attempts; every other event keeps the
        # least-claim construction phase.
        legacy_sync = IOS.classify_ios_event("ios_network", {
            "event": "NSURLConnection.sendSynchronousRequest",
            "url": "http://legacy.clear.invalid/x", "cleartext": True,
            "host_class": "standard",
        })
        assert legacy_sync is not None
        self.assertEqual(legacy_sync[4], "DYN-IOS-NET-CLEARTEXT")
        self.assertEqual(legacy_sync[0], "high")
        legacy_init = IOS.classify_ios_event("ios_network", {
            "event": "NSURLConnection.initWithRequest",
            "url": "http://legacy.clear.invalid/x", "cleartext": True,
            "host_class": "standard",
        })
        assert legacy_init is not None
        self.assertEqual(legacy_init[4], "DYN-IOS-NET-CLEARTEXT")
        legacy_task = IOS.classify_ios_event("ios_network", {
            "event": "NSURLSession.dataTask",
            "url": "http://legacy.clear.invalid/x", "cleartext": True,
            "host_class": "standard",
        })
        assert legacy_task is not None
        self.assertEqual(legacy_task[4], "DYN-IOS-NET-OBS")
        self.assertEqual(legacy_task[0], "info")

    # ------------------------------------------------------------------ #
    # WebView: direct cleartext defect, allowlisted loopback stays a control
    # ------------------------------------------------------------------ #

    def test_webview_cleartext_navigation_emits_direct_defect(self) -> None:
        for cls_name, expected_webview_sev in (("WKWebView", "info"), ("UIWebView", "medium")):
            with self.subTest(cls=cls_name):
                items = IOS.classify_ios_events("ios_webview", {
                    "cls": cls_name, "event": "loadRequest",
                    "url": "http://trackers.clear.invalid/pixel",
                    "host": "trackers.clear.invalid", "host_class": "standard",
                    "cleartext": True,
                })
                self.assertEqual(len(items), 2)
                net, webview = items
                self.assertEqual(net[0], "high")
                self.assertEqual(net[2], "confirmed")
                self.assertEqual(net[3], "MASVS-NETWORK-1")
                self.assertEqual(net[4], "DYN-IOS-NET-CLEARTEXT")
                self.assertIn(cls_name, net[1])
                self.assertIn("cleartext navigation", net[5])
                self.assertEqual(webview[4], "DYN-IOS-WEBVIEW")
                self.assertEqual(webview[0], expected_webview_sev)
                # Single-tuple callers see the defect first, never just the note.
                single = IOS.classify_ios_event("ios_webview", {
                    "cls": cls_name, "event": "loadRequest",
                    "url": "http://trackers.clear.invalid/pixel",
                    "host_class": "standard", "cleartext": True,
                })
                self.assertEqual(single, net)
        obs = D.collect_observations([
            {"hook": "ios_webview", "ts": 1, "data": {
                "cls": "WKWebView", "event": "loadRequest",
                "url": "http://trackers.clear.invalid/pixel",
                "host_class": "standard", "cleartext": True}},
        ])
        pairs = {(o["rule_id"], o["observation"]) for o in obs}
        self.assertIn(("DYN-IOS-NET-CLEARTEXT", "corroborated"), pairs)
        self.assertIn(("DYN-IOS-WEBVIEW", "corroborated"), pairs)

    def test_webview_https_and_allowlisted_stay_non_defect(self) -> None:
        https = IOS.classify_ios_event("ios_webview", {
            "cls": "WKWebView", "event": "loadRequest",
            "url": "https://app.ok.invalid/home",
            "host": "app.ok.invalid", "host_class": "standard", "cleartext": False,
        })
        assert https is not None
        self.assertEqual(https[4], "DYN-IOS-WEBVIEW")
        self.assertEqual(https[0], "info")
        loopback = IOS.classify_ios_event("ios_webview", {
            "cls": "WKWebView", "event": "loadRequest",
            "url": "http://127.0.0.1:3000/dev",
            "host": "127.0.0.1", "host_class": "allowlisted", "cleartext": True,
        })
        assert loopback is not None
        self.assertEqual(loopback[4], "DYN-IOS-WEBVIEW")
        self.assertEqual(loopback[0], "info")
        loopback_obs = {(o["rule_id"], o["observation"]) for o in D.collect_observations([
            {"hook": "ios_webview", "ts": 1, "data": {
                "cls": "WKWebView", "event": "loadRequest",
                "url": "http://127.0.0.1:3000/dev",
                "host_class": "allowlisted", "cleartext": True}},
        ])}
        self.assertNotIn(("DYN-IOS-NET-CLEARTEXT", "corroborated"), loopback_obs)
        self.assertIn(("DYN-IOS-WEBVIEW", "corroborated"), loopback_obs)

    # ------------------------------------------------------------------ #
    # Biometrics: policy identity and reply outcome
    # ------------------------------------------------------------------ #

    def test_auth_invocation_alone_is_not_successful_authentication(self) -> None:
        invocation = IOS.classify_ios_event("ios_auth", {
            "event": "LAContext.evaluatePolicy", "policy": 1,
            "policy_name": "LAPolicyDeviceOwnerAuthenticationWithBiometrics",
            "reason_len": 11,
        })
        assert invocation is not None
        sev, title, conf, masvs, rule_id, evidence = invocation
        self.assertEqual(rule_id, "DYN-IOS-AUTH-BIOMETRIC")
        self.assertEqual(sev, "medium")
        self.assertEqual(conf, "likely")
        self.assertIn("invoked", title)
        self.assertIn("outcome unknown", title)
        self.assertIn("LAPolicyDeviceOwnerAuthenticationWithBiometrics", evidence)
        self.assertNotIn("succeeded", title)
        # The hook-provided policy name wins; a legacy payload derives it from
        # the raw value; an explicit null stays empty rather than "None".
        derived = IOS.classify_ios_event("ios_auth", {
            "event": "LAContext.evaluatePolicy", "policy": "2",
        })
        assert derived is not None
        self.assertIn("LAPolicyDeviceOwnerAuthentication", derived[5])
        unnamed = IOS.classify_ios_event("ios_auth", {
            "event": "LAContext.evaluatePolicy", "policy": 7,
        })
        assert unnamed is not None
        self.assertIn("policy=7", unnamed[5])
        null_policy = IOS.classify_ios_event("ios_auth", {
            "event": "LAContext.evaluatePolicy", "policy": None,
        })
        assert null_policy is not None
        self.assertIn("policy=)", null_policy[5])
        self.assertNotIn("policy=None", null_policy[5])

    def test_auth_reply_success_failure_cancel_and_fallback_distinguishable(self) -> None:
        cases = [
            # (payload, expected sev, expected conf, title fragment, evidence fragment)
            ({"success": True, "outcome": "success"},
             "medium", "confirmed", "succeeded", "reply=success"),
            ({"success": False, "outcome": "user_cancel", "error_code": 2},
             "info", "confirmed", "user_cancel", "outcome=user_cancel"),
            ({"success": False, "outcome": "user_fallback", "error_code": 3},
             "info", "confirmed", "user_fallback", "outcome=user_fallback"),
            ({"success": False, "outcome": "passcode_not_set", "error_code": 5},
             "info", "confirmed", "passcode_not_set", "error_code=5"),
            ({"success": False, "outcome": "failed", "error_code": 1},
             "info", "confirmed", "did not succeed", "outcome=failed"),
            # Outcome derived from the bare LAError code when the hook
            # could not name it.
            ({"success": False, "error_code": 2},
             "info", "confirmed", "user_cancel", "outcome=user_cancel"),
            ({"success": False, "error_code": 7},
             "info", "confirmed", "biometry_not_enrolled", "outcome=biometry_not_enrolled"),
            ({"success": False},
             "info", "confirmed", "unknown_error", "outcome=unknown_error"),
        ]
        for extra, exp_sev, exp_conf, title_frag, ev_frag in cases:
            with self.subTest(outcome=extra.get("outcome", extra.get("error_code"))):
                payload = {
                    "event": "LAContext.evaluatePolicy.reply",
                    "policy": 2,
                    "policy_name": "LAPolicyDeviceOwnerAuthentication",
                    **extra,
                }
                res = IOS.classify_ios_event("ios_auth", payload)
                assert res is not None
                sev, title, conf, masvs, rule_id, evidence = res
                self.assertEqual(rule_id, "DYN-IOS-AUTH-BIOMETRIC")
                self.assertEqual(sev, exp_sev)
                self.assertEqual(conf, exp_conf)
                self.assertEqual(masvs, "MASVS-AUTH-2")
                self.assertIn(title_frag, title)
                self.assertIn(ev_frag, evidence)
                self.assertIn("LAPolicyDeviceOwnerAuthentication", evidence)
        # Replies corroborate the biometric-usage control with the outcome named.
        obs = D.collect_observations([
            {"hook": "ios_auth", "ts": 1, "data": {
                "event": "LAContext.evaluatePolicy.reply", "policy": 2,
                "policy_name": "LAPolicyDeviceOwnerAuthentication",
                "success": False, "outcome": "user_cancel", "error_code": 2}},
        ])
        self.assertIn(("DYN-IOS-AUTH-BIOMETRIC", "corroborated"),
                      {(o["rule_id"], o["observation"]) for o in obs})
        self.assertTrue(all("user_cancel" in o["evidence"] for o in obs))

    # ------------------------------------------------------------------ #
    # TLS: challenge cancellation stays a real observation without a
    # pinning or untrusted-certificate claim
    # ------------------------------------------------------------------ #

    def test_ssl_challenge_cancellation_worded_as_observed_rejection(self) -> None:
        res = IOS.classify_ios_event("ios_ssl", {
            "event": "URLSession.challenge", "disposition": "cancel",
            "host": "pinned.example.invalid", "cls": "CustomPinningDelegate",
        })
        assert res is not None
        sev, title, conf, masvs, rule_id, evidence = res
        self.assertEqual(rule_id, "DYN-IOS-SSL-PINNING-ACTIVE")
        self.assertEqual(sev, "info")
        self.assertEqual(conf, "confirmed")
        # The rejection is what was observed; pinning and untrusted-chain
        # claims require a controlled scenario.
        self.assertIn("cancelled", title)
        self.assertNotIn("pinning", title.lower())
        self.assertNotIn("untrusted", title.lower())
        self.assertIn("disposition=cancel", evidence)
        self.assertNotIn("untrusted", evidence.lower())
        obs = D.collect_observations([
            {"hook": "ios_ssl", "ts": 1, "data": {
                "event": "URLSession.challenge", "disposition": "cancel",
                "host": "pinned.example.invalid"}},
        ])
        self.assertIn(("DYN-IOS-SSL-PINNING-ACTIVE", "corroborated"),
                      {(o["rule_id"], o["observation"]) for o in obs})
        self.assertTrue(all("untrusted cert" not in o["evidence"] for o in obs))
        # Ordinary trust rejection (SecTrust rejection, no custom cancel)
        # remains the plain observation, never a pinning claim.
        rejected = IOS.classify_ios_event("ios_ssl", {
            "event": "SecTrustEvaluateWithError", "trusted": False, "outcome": "rejected",
        })
        assert rejected is not None
        self.assertEqual(rejected[4], "DYN-IOS-SSL-OBS")
        rejected_obs = D.collect_observations([
            {"hook": "ios_ssl", "ts": 1, "data": {
                "event": "SecTrustEvaluateWithError", "trusted": False, "outcome": "rejected"}},
        ])
        self.assertNotIn(("DYN-IOS-SSL-PINNING-ACTIVE", "corroborated"),
                         {(o["rule_id"], o["observation"]) for o in rejected_obs})

    # ------------------------------------------------------------------ #
    # Node harness: the hooks must carry the lifecycle evidence itself
    # ------------------------------------------------------------------ #

    @unittest.skipUnless(shutil.which("node"), "node runtime required for iOS Frida harness")
    def test_keychain_hook_carries_mutation_outcome(self) -> None:
        node = shutil.which("node")
        assert node is not None
        bundle, _ = IOS.load_ios_scripts(hooks=["01_keychain"], opts={}, include_objc_bridge=False)

        mock_runner = r"""
const emitted = [];
global.send = (msg) => emitted.push(msg);
global.ptr = (v) => ({ _v: v, isNull: () => v === 0, toInt32: () => Number(v) });
const attaches = [];
global.Interceptor = { attach: (addr, cb) => attaches.push({ addr, cb }) };
global.Module = { findExportByName: (_mod, sym) => ({ sym }) };

function makeNSString(s) { return { toString: () => s }; }
function makeDict(entries) {
  return {
    objectForKey_: (k) => (Object.prototype.hasOwnProperty.call(entries, k) ? entries[k] : null),
  };
}
global.ObjC = { available: true, Object: function (p) { return p; }, classes: {} };

eval(process.argv[1]);

const bySym = {};
for (const a of attaches) {
  if (a.addr && a.addr.sym) bySym[a.addr.sym] = a.cb;
}

function call(sym, dictEntries, status) {
  const ctx = {};
  bySym[sym].onEnter.call(ctx, [makeDict(dictEntries)]);
  bySym[sym].onLeave.call(ctx, ptr(status));
}

// Duplicate add fails after a prior success: outcome must say so.
call('SecItemAdd', { class: makeNSString('genp'), pdmn: makeNSString('dk') }, 0);
call('SecItemAdd', { class: makeNSString('genp'), pdmn: makeNSString('dk') }, -25299);
// Update of a missing item fails.
call('SecItemUpdate', { class: makeNSString('genp') }, -25300);
// Query miss and query hit.
call('SecItemCopyMatching', { class: makeNSString('genp'), pdmn: makeNSString('ak') }, -25300);
call('SecItemCopyMatching', { class: makeNSString('genp'), pdmn: makeNSString('ak') }, 0);

console.log(JSON.stringify(emitted));
"""
        proc = subprocess.run(
            [node, "-e", mock_runner, bundle],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        kc_events = [e for e in json.loads(proc.stdout) if e.get("hook") == "ios_keychain"]
        self.assertEqual(len(kc_events), 5)
        by_status = [(e["data"]["event"], e["data"]["status"], e["data"]["ok"]) for e in kc_events]
        self.assertEqual(by_status, [
            ("SecItemAdd", 0, True),
            ("SecItemAdd", -25299, False),
            ("SecItemUpdate", -25300, False),
            ("SecItemCopyMatching", -25300, False),
            ("SecItemCopyMatching", 0, True),
        ])

        # Successful add keeps the claim; the duplicate failure downgrades to
        # an attempt with the same requested attributes.
        ok_add = IOS.classify_ios_event("ios_keychain", kc_events[0]["data"])
        assert ok_add is not None
        self.assertEqual(ok_add[0], "medium")
        dup_add = IOS.classify_ios_event("ios_keychain", kc_events[1]["data"])
        assert dup_add is not None
        self.assertEqual(dup_add[0], "info")
        self.assertIn("failed", dup_add[1])
        self.assertIn("errSecDuplicateItem", dup_add[1])
        self.assertIn("attempted_accessible=kSecAttrAccessibleAlways", dup_add[5])
        self.assertNotRegex(dup_add[5], r"(?<!attempted_)accessible=")
        upd = IOS.classify_ios_event("ios_keychain", kc_events[2]["data"])
        assert upd is not None
        self.assertEqual(upd[0], "info")
        self.assertIn("SecItemUpdate failed", upd[1])
        miss = IOS.classify_ios_event("ios_keychain", kc_events[3]["data"])
        assert miss is not None
        self.assertEqual(miss[0], "info")
        self.assertIn("SecItemCopyMatching failed", miss[1])
        self.assertIn("errSecItemNotFound", miss[1])
        hit = IOS.classify_ios_event("ios_keychain", kc_events[4]["data"])
        assert hit is not None
        self.assertEqual(hit[0], "info")
        self.assertIn("query", hit[1])
        self.assertNotIn("failed", hit[1])

        # End to end: the failed duplicate never inflates the scored defects.
        collected = D._collect_keys(kc_events)
        kc_findings = [f for f in collected["findings"] if f["rule_id"] == "DYN-IOS-KEYCHAIN"]
        self.assertTrue(any(f["severity"] == "medium" for f in kc_findings))
        self.assertTrue(any("failed" in f["title"] for f in kc_findings))

    @unittest.skipUnless(shutil.which("node"), "node runtime required for iOS Frida harness")
    def test_network_hook_resume_completion_and_sync_outcome(self) -> None:
        node = shutil.which("node")
        assert node is not None
        bundle, _ = IOS.load_ios_scripts(hooks=["02_network_ios"], opts={}, include_objc_bridge=False)

        mock_runner = r"""
const emitted = [];
global.send = (msg) => emitted.push(msg);
global.ptr = (v) => ({ _v: v, isNull: () => v === 0, toInt32: () => Number(v) });
const attaches = [];
global.Interceptor = { attach: (addr, cb) => attaches.push({ addr, cb }) };
global.Module = { findExportByName: (_mod, sym) => ({ sym }) };

// Mock ObjC.Block: keeps the wrapped implementation settable per pointer.
function makeBlock(orig) {
  const b = { __impl: orig, isNull: () => false, toString: () => '0xmockblock' };
  Object.defineProperty(b, 'implementation', {
    get() { return b.__impl; },
    set(fn) { b.__impl = fn; },
  });
  return b;
}
global.ObjC = {
  available: true,
  Object: function (p) { return p; },
  Block: function (p) { return p; },
  classes: {
    NSURLSession: {
      '- dataTaskWithRequest:completionHandler:': { implementation: { sym: 'NSURLSession.dataTask' } },
      '- dataTaskWithRequest:': { implementation: { sym: 'NSURLSession.dataTaskNoHandler' } },
    },
    NSURLSessionTask: { '- resume': { implementation: { sym: 'NSURLSession.task.resume' } } },
    NSURLConnection: {
      '+ sendSynchronousRequest:returningResponse:error:': { implementation: { sym: 'NSURLConnection.sync' } },
    },
  },
};

eval(process.argv[1]);

const bySym = {};
for (const a of attaches) {
  if (a.addr && a.addr.sym) bySym[a.addr.sym] = a.cb;
}

const makeReq = (url) => ({ URL: () => ({ absoluteString: () => url }) });

// 1. Constructed task with a completion handler: block wrapped, no outcome yet.
const handler = makeBlock((data, response, error) => 'orig-result');
{
  const ctx = {};
  bySym['NSURLSession.dataTask'].onEnter.call(ctx, [ptr(0), ptr(0), makeReq('http://api.clear.invalid/v1'), handler]);
}
// Constructed task WITHOUT a handler must not crash.
{
  const ctx = {};
  bySym['NSURLSession.dataTaskNoHandler'].onEnter.call(ctx, [ptr(0), ptr(0), makeReq('http://api.clear.invalid/v2')]);
}

// 2. Task resume: the attempt phase.
const task = { currentRequest: () => makeReq('http://api.clear.invalid/v1') };
bySym['NSURLSession.task.resume'].onEnter([task]);

// 3. Completion handler fires with an HTTP 200 response and no error.
const resp200 = { statusCode: () => 200, URL: () => ({ absoluteString: () => 'http://api.clear.invalid/v1?secret=SuperHiddenTokenValue' }) };
const out1 = handler.__impl(ptr(0), resp200, { isNull: () => true });

// 4. Synchronous send: attempt on entry, error outcome on return.
const syncErrOut = { isNull: () => false, readPointer: () => ({ isNull: () => false, code: () => -1009 }) };
{
  const ctx = {};
  bySym['NSURLConnection.sync'].onEnter.call(ctx, [ptr(0), ptr(0), makeReq('http://sync.clear.invalid/x'), { isNull: () => true }, syncErrOut]);
  bySym['NSURLConnection.sync'].onLeave.call(ctx, { toInt32: () => 0 });
}

console.log(JSON.stringify({ emitted, out1 }));
"""
        proc = subprocess.run(
            [node, "-e", mock_runner, bundle],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertNotIn("SuperHiddenTokenValue", proc.stdout)
        res = json.loads(proc.stdout)
        # The wrapped completion handler must still return the original result.
        self.assertEqual(res["out1"], "orig-result")
        net = [e["data"] for e in res["emitted"] if e.get("hook") == "ios_network"]
        phases = [(e["event"], e["phase"]) for e in net]
        self.assertEqual(phases, [
            ("NSURLSession.dataTaskWithRequest", "constructed"),
            ("NSURLSession.dataTaskWithRequest", "constructed"),
            ("NSURLSession.task.resume", "attempt"),
            ("NSURLSession.dataTaskWithRequest.complete", "outcome"),
            ("NSURLConnection.sendSynchronousRequest", "attempt"),
            ("NSURLConnection.sendSynchronousRequest.complete", "outcome"),
        ])
        # Outcomes carry wire facts without payload bytes.
        done = net[3]
        self.assertEqual(done["status_code"], 200)
        self.assertFalse(done["error"])
        self.assertTrue(done["cleartext"])
        sync_done = net[5]
        self.assertTrue(sync_done["error"])
        self.assertEqual(sync_done["error_code"], -1009)

        # Classifier: construction informational, attempt + outcomes defects.
        constructed = IOS.classify_ios_event("ios_network", net[0])
        assert constructed is not None
        self.assertEqual((constructed[0], constructed[4]), ("info", "DYN-IOS-NET-OBS"))
        attempt = IOS.classify_ios_event("ios_network", net[2])
        assert attempt is not None
        self.assertEqual((attempt[0], attempt[4]), ("high", "DYN-IOS-NET-CLEARTEXT"))
        ok_outcome = IOS.classify_ios_event("ios_network", net[3])
        assert ok_outcome is not None
        self.assertEqual((ok_outcome[0], ok_outcome[4]), ("high", "DYN-IOS-NET-CLEARTEXT"))
        self.assertIn("status=200", ok_outcome[5])
        err_outcome = IOS.classify_ios_event("ios_network", net[5])
        assert err_outcome is not None
        self.assertEqual((err_outcome[0], err_outcome[4]), ("high", "DYN-IOS-NET-CLEARTEXT"))
        self.assertIn("error", err_outcome[5])

    @unittest.skipUnless(shutil.which("node"), "node runtime required for iOS Frida harness")
    def test_auth_hook_policy_name_and_reply_outcomes(self) -> None:
        node = shutil.which("node")
        assert node is not None
        bundle, _ = IOS.load_ios_scripts(hooks=["04_auth_ios"], opts={}, include_objc_bridge=False)

        mock_runner = r"""
const emitted = [];
global.send = (msg) => emitted.push(msg);
global.ptr = (v) => ({ _v: v, isNull: () => v === 0, toInt32: () => Number(v) });
const attaches = [];
global.Interceptor = { attach: (addr, cb) => attaches.push({ addr, cb }) };
global.Module = { findExportByName: (_mod, sym) => ({ sym }) };

function makeNSString(s) { return { toString: () => s }; }
let nextBlockAddr = 0x1000;
function makeBlock(orig) {
  const addr = '0x' + (nextBlockAddr += 0x10).toString(16);
  const b = { __impl: orig, isNull: () => false, toString: () => addr };
  Object.defineProperty(b, 'implementation', {
    get() { return b.__impl; },
    set(fn) { b.__impl = fn; },
  });
  return b;
}
global.ObjC = {
  available: true,
  Object: function (p) { return p; },
  Block: function (p) { return p; },
  classes: {
    LAContext: { '- evaluatePolicy:localizedReason:reply:': { implementation: { sym: 'LAContext.eval' } } },
  },
};

eval(process.argv[1]);

const evalCb = attaches.find((a) => a.addr.sym === 'LAContext.eval').cb;

// 1. Success reply.
const okReply = makeBlock((ok, err) => 'orig-ok');
evalCb.onEnter([ptr(0), ptr(0), ptr(1), makeNSString('Unlock the vault'), okReply]);
okReply.__impl(1, { isNull: () => true });

// 2. User-cancelled reply with an LAError code.
const cancelReply = makeBlock((ok, err) => 'orig-cancel');
evalCb.onEnter([ptr(0), ptr(0), ptr(2), makeNSString('Confirm payment'), cancelReply]);
cancelReply.__impl(0, { isNull: () => false, code: () => 2 });

// 3. Passcode-fallback choice.
const fallbackReply = makeBlock((ok, err) => 'orig-fallback');
evalCb.onEnter([ptr(0), ptr(0), ptr(1), makeNSString('Sign in'), fallbackReply]);
fallbackReply.__impl(0, { isNull: () => false, code: () => 3 });

console.log(JSON.stringify(emitted));
"""
        proc = subprocess.run(
            [node, "-e", mock_runner, bundle],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        # The localized reason text must never leave the process.
        self.assertNotIn("Unlock the vault", proc.stdout)
        self.assertNotIn("Confirm payment", proc.stdout)
        auth = [e["data"] for e in json.loads(proc.stdout) if e.get("hook") == "ios_auth"]
        self.assertEqual(len(auth), 6)
        # Invocations carry the named policy and only the reason length.
        self.assertEqual(auth[0]["event"], "LAContext.evaluatePolicy")
        self.assertEqual(auth[0]["policy_name"], "LAPolicyDeviceOwnerAuthenticationWithBiometrics")
        self.assertEqual(auth[0]["reason_len"], len("Unlock the vault"))
        self.assertNotIn("reason", auth[0])
        self.assertEqual(auth[2]["policy_name"], "LAPolicyDeviceOwnerAuthentication")
        # Replies carry the outcome without any secret-bearing fields.
        self.assertEqual(
            [(e["event"], e["success"], e["outcome"]) for e in auth[1::2]],
            [("LAContext.evaluatePolicy.reply", True, "success"),
             ("LAContext.evaluatePolicy.reply", False, "user_cancel"),
             ("LAContext.evaluatePolicy.reply", False, "user_fallback")],
        )

        inv = IOS.classify_ios_event("ios_auth", auth[0])
        assert inv is not None
        self.assertEqual((inv[0], inv[2]), ("medium", "likely"))
        self.assertIn("invoked", inv[1])
        succ = IOS.classify_ios_event("ios_auth", auth[1])
        assert succ is not None
        self.assertEqual((succ[0], succ[2]), ("medium", "confirmed"))
        self.assertIn("succeeded", succ[1])
        cancel = IOS.classify_ios_event("ios_auth", auth[3])
        assert cancel is not None
        self.assertEqual(cancel[0], "info")
        self.assertIn("user_cancel", cancel[1])
        fb = IOS.classify_ios_event("ios_auth", auth[5])
        assert fb is not None
        self.assertEqual(fb[0], "info")
        self.assertIn("user_fallback", fb[1])

    @unittest.skipUnless(shutil.which("node"), "node runtime required for iOS Frida harness")
    def test_auth_hook_wraps_reused_reply_block_once(self) -> None:
        node = shutil.which("node")
        assert node is not None
        bundle, _ = IOS.load_ios_scripts(hooks=["04_auth_ios"], opts={}, include_objc_bridge=False)

        mock_runner = r"""
const emitted = [];
global.send = (msg) => emitted.push(msg);
global.ptr = (v) => ({ _v: v, isNull: () => v === 0, toInt32: () => Number(v) });
const attaches = [];
global.Interceptor = { attach: (addr, cb) => attaches.push({ addr, cb }) };
global.Module = { findExportByName: (_mod, sym) => ({ sym }) };
function makeNSString(s) { return { toString: () => s }; }
// Reused pointer: distinct JS Block wrappers per construction, shared impl store.
const sharedImpl = { fn: () => 'orig' };
global.ObjC = {
  available: true,
  Object: function (p) { return p; },
  Block: function (p) {
    return {
      get implementation() { return sharedImpl.fn; },
      set implementation(fn) { sharedImpl.fn = fn; },
    };
  },
  classes: {
    LAContext: { '- evaluatePolicy:localizedReason:reply:': { implementation: { sym: 'LAContext.eval' } } },
  },
};
eval(process.argv[1]);
const evalCb = attaches.find((a) => a.addr.sym === 'LAContext.eval').cb;
const replyPtr = { isNull: () => false, toString: () => '0xreused-reply' };
// Two evaluatePolicy calls handing over the SAME reply block pointer.
evalCb.onEnter([ptr(0), ptr(0), ptr(1), makeNSString('a'), replyPtr]);
evalCb.onEnter([ptr(0), ptr(0), ptr(1), makeNSString('b'), replyPtr]);
// One app reply invocation must emit exactly one reply event.
sharedImpl.fn(0, { isNull: () => true });
console.log(JSON.stringify(emitted));
"""
        proc = subprocess.run(
            [node, "-e", mock_runner, bundle],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        replies = [e for e in json.loads(proc.stdout)
                   if e.get("hook") == "ios_auth" and e["data"].get("event") == "LAContext.evaluatePolicy.reply"]
        self.assertEqual(len(replies), 1, replies)

    @unittest.skipUnless(shutil.which("node"), "node runtime required for iOS Frida harness")
    def test_webview_hook_carries_cleartext_metadata(self) -> None:
        node = shutil.which("node")
        assert node is not None
        bundle, _ = IOS.load_ios_scripts(hooks=["05_webview_ios"], opts={}, include_objc_bridge=False)

        mock_runner = r"""
const emitted = [];
global.send = (msg) => emitted.push(msg);
global.ptr = (v) => ({ _v: v, isNull: () => v === 0, toInt32: () => Number(v) });
const attaches = [];
global.Interceptor = { attach: (addr, cb) => attaches.push({ addr, cb }) };
global.Module = { findExportByName: (_mod, sym) => ({ sym }) };
function makeNSString(s) { return { toString: () => s }; }
global.ObjC = {
  available: true,
  Object: function (p) { return p; },
  classes: {
    WKWebView: { '- loadRequest:': { implementation: { sym: 'WKWebView.loadRequest' } } },
    UIWebView: { '- loadRequest:': { implementation: { sym: 'UIWebView.loadRequest' } } },
    WKUserContentController: { '- addScriptMessageHandler:name:': { implementation: { sym: 'WKUserCC.addHandler' } } },
  },
};
eval(process.argv[1]);
const bySym = {};
for (const a of attaches) {
  if (a.addr && a.addr.sym) bySym[a.addr.sym] = a.cb;
}
const makeReq = (url) => ({ URL: () => ({ absoluteString: () => url }) });
bySym['WKWebView.loadRequest'].onEnter([ptr(0), ptr(0), makeReq('http://trackers.clear.invalid/pixel?secret=SuperHiddenTokenValue')]);
bySym['WKWebView.loadRequest'].onEnter([ptr(0), ptr(0), makeReq('https://app.ok.invalid/home')]);
bySym['WKWebView.loadRequest'].onEnter([ptr(0), ptr(0), makeReq('http://127.0.0.1:3000/dev')]);
bySym['UIWebView.loadRequest'].onEnter([ptr(0), ptr(0), makeReq('http://legacy.clear.invalid/')]);
bySym['WKUserCC.addHandler'].onEnter([ptr(0), ptr(0), ptr(0), makeNSString('nativeBridge')]);
console.log(JSON.stringify(emitted));
"""
        proc = subprocess.run(
            [node, "-e", mock_runner, bundle],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertNotIn("SuperHiddenTokenValue", proc.stdout)
        wv = [e["data"] for e in json.loads(proc.stdout) if e.get("hook") == "ios_webview"]
        self.assertEqual(len(wv), 5)
        self.assertEqual(wv[0]["cleartext"], True)
        self.assertEqual(wv[0]["host_class"], "standard")
        self.assertEqual(wv[0]["host"], "trackers.clear.invalid")
        self.assertEqual(wv[0]["url"], "http://trackers.clear.invalid/pixel")
        self.assertEqual(wv[1]["cleartext"], False)
        self.assertEqual(wv[2]["host_class"], "allowlisted")
        self.assertEqual(wv[3]["cls"], "UIWebView")
        # End to end: the cleartext navigation raises the direct defect; the
        # https and loopback loads stay informational observations.
        collected = D._collect_keys([
            {"hook": "ios_webview", "ts": i, "data": d} for i, d in enumerate(wv)
        ])
        ids = {f["rule_id"] for f in collected["findings"]}
        self.assertIn("DYN-IOS-NET-CLEARTEXT", ids)
        self.assertIn("DYN-IOS-WEBVIEW", ids)
        clear = [f for f in collected["findings"] if f["rule_id"] == "DYN-IOS-NET-CLEARTEXT"]
        self.assertTrue(all("127.0.0.1" not in f["evidence"] for f in clear))
        clear_text = " ".join(f["evidence"] for f in clear)
        self.assertIn("trackers.clear.invalid", clear_text)
        self.assertIn("legacy.clear.invalid", clear_text)


class TestIosPipelineParityExtensions(unittest.TestCase):
    """Tests for iOS target auto-discovery, xplat extraction, SBOM, MobSF, Gadget attach, observations, SARIF, and MASTG iOS coverage."""

    def test_cli_targets_platform_auto_android_and_ios(self) -> None:
        import audit as CLI

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apks_dir = root / "apks"
            apks_dir.mkdir()
            (apks_dir / "app_a.apk").write_bytes(b"PK")
            (apks_dir / "app_b.ipa").write_bytes(b"PK")
            (apks_dir / "notes.txt").write_text("ignore", encoding="utf-8")

            old_cfg = dict(C.CONFIG)
            try:
                C.CONFIG = {"paths": {"apks": str(apks_dir)}}
                parser = CLI.build_parser()
                t_auto = CLI.targets(parser.parse_args(["inventory"]))
                t_and = CLI.targets(parser.parse_args(["inventory", "--platform", "android"]))
                t_ios = CLI.targets(parser.parse_args(["inventory", "--platform", "ios"]))
                self.assertEqual([p.name for p in t_auto], ["app_a.apk", "app_b.ipa"])
                self.assertEqual([p.name for p in t_and], ["app_a.apk"])
                self.assertEqual([p.name for p in t_ios], ["app_b.ipa"])
            finally:
                C.CONFIG.clear()
                C.CONFIG.update(old_cfg)

    def test_ios_crossplatform_flutter_and_unity_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = C.as_config({"paths": {"work": str(root / "work"), "reports": str(root / "reports")}})
            macho = _build_macho64(pie=True, cryptid=0, symbols=("_objc_release",))

            # Flutter IPA with Frameworks/App.framework/App + Flutter.framework/Flutter
            flutter_ipa = root / "FlutterApp.ipa"
            _write_synthetic_ipa(
                flutter_ipa,
                plist_obj={
                    "CFBundleIdentifier": "com.example.iosflutter",
                    "CFBundleExecutable": "Runner",
                    "CFBundleShortVersionString": "1.2.3",
                },
                macho_blob=macho,
                extra_files={
                    "Frameworks/Flutter.framework/Flutter": b"\x00boringssl\x00ssl_crypto_x509_session_verify_cert_chain\x00",
                    "Frameworks/App.framework/App": b"\x00http://flutter-api.invalid/v1\x00dart_snapshot\x00",
                },
            )
            parsed_fl = IOS.inspect_ipa(flutter_ipa)
            self.assertEqual(parsed_fl["framework"]["name"], "flutter")
            self.assertIn("Frameworks/App.framework/App", parsed_fl["bundle_assets"])
            res_fl = IOS.analyse_ipa(flutter_ipa, cfg=cfg)
            fl_rules = {f["rule_id"]: f for f in res_fl["findings"]}
            self.assertIn("XPLAT-FLUTTER-METADATA", fl_rules)
            self.assertIn("XPLAT-FLUTTER-CLEARTEXT", fl_rules)
            self.assertEqual(fl_rules["XPLAT-FLUTTER-CLEARTEXT"]["location"], "Frameworks/App.framework/App")

            # Unity IPA with Data/Managed/Metadata/global-metadata.dat
            unity_ipa = root / "UnityApp.ipa"
            il2cpp_meta = struct.pack("<II", 0xFAB11BAF, 29) + b"\x00http://unity-cleartext.invalid/track\x00"
            _write_synthetic_ipa(
                unity_ipa,
                plist_obj={
                    "CFBundleIdentifier": "com.example.iosunity",
                    "CFBundleExecutable": "UnityApp",
                },
                macho_blob=macho,
                extra_files={
                    "Data/Managed/Metadata/global-metadata.dat": il2cpp_meta,
                    "Frameworks/UnityFramework.framework/UnityFramework": b"\x00libil2cpp\x00",
                },
            )
            parsed_un = IOS.inspect_ipa(unity_ipa)
            self.assertEqual(parsed_un["framework"]["name"], "unity")
            self.assertIn("Data/Managed/Metadata/global-metadata.dat", parsed_un["bundle_assets"])
            res_un = IOS.analyse_ipa(unity_ipa, cfg=cfg)
            un_rules = {f["rule_id"]: f for f in res_un["findings"]}
            self.assertIn("XPLAT-UNITY-IL2CPP", un_rules)
            self.assertIn("XPLAT-UNITY-CLEARTEXT", un_rules)
            self.assertEqual(un_rules["XPLAT-UNITY-IL2CPP"]["location"], "Data/Managed/Metadata/global-metadata.dat")

    def test_ios_sbom_frameworks_cocoapods_and_spm(self) -> None:
        from lib import sbom as SB

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = C.as_config({"paths": {"work": str(root / "work"), "reports": str(root / "reports")}})
            ipa_path = root / "DepsApp.ipa"
            fw_alamo_plist = plistlib.dumps({
                "CFBundleIdentifier": "org.cocoapods.Alamofire",
                "CFBundleName": "Alamofire",
                "CFBundleExecutable": "Alamofire",
                "CFBundleShortVersionString": "5.9.1",
            })
            fw_acme_plist = plistlib.dumps({
                "CFBundleIdentifier": "com.acme.AcmeSDK",
                "CFBundleName": "AcmeSDK",
                "CFBundleExecutable": "AcmeSDK",
                "CFBundleShortVersionString": "2.4.0",
            })
            podfile_lock = (
                b"PODS:\n"
                b"  - Alamofire (5.9.1):\n"
                b"    - Alamofire/Core\n"
                b'  - "KeychainAccess (4.2.2)"\n'
                b"  - 'SwiftyJSON (5.0.2)':\n"
                b"DEPENDENCIES:\n"
                b"  - Alamofire (~> 5.9)\n"
            )
            pkg_resolved = json.dumps({
                "pins": [
                    {
                        "identity": "swift-crypto",
                        "location": "https://github.com/apple/swift-crypto.git",
                        "state": {"version": "3.2.0"},
                    }
                ],
                "version": 2,
            }).encode("utf-8")

            _write_synthetic_ipa(
                ipa_path,
                plist_obj={
                    "CFBundleIdentifier": "com.example.iosdeps",
                    "CFBundleShortVersionString": "4.5.6",
                    "CFBundleExecutable": "DepsApp",
                },
                macho_blob=_build_macho64(),
                extra_files={
                    "Frameworks/Alamofire.framework/Info.plist": fw_alamo_plist,
                    "Frameworks/Alamofire.framework/Alamofire": b"AF-BIN-DATA",
                    "Frameworks/AcmeSDK.framework/Info.plist": fw_acme_plist,
                    "Podfile.lock": podfile_lock,
                    "Package.resolved": pkg_resolved,
                },
            )
            IOS.inventory_ipa(ipa_path, cfg=cfg)
            res = SB.export_sbom(ipa_path, cfg=cfg)
            self.assertGreaterEqual(res["components"], 4)
            cdx = json.loads(Path(res["cdx"]).read_text(encoding="utf-8"))
            spdx = json.loads(Path(res["spdx"]).read_text(encoding="utf-8"))
            self.assertEqual(SB.validate_cyclonedx(cdx), [])
            self.assertEqual(SB.validate_spdx(spdx), [])
            self.assertEqual(cdx["metadata"]["component"]["version"], "4.5.6")
            comps = {c["name"]: c for c in cdx["components"]}
            self.assertIn("Alamofire", comps)
            self.assertEqual(comps["Alamofire"]["version"], "5.9.1")
            self.assertTrue(comps["Alamofire"]["purl"].startswith("pkg:cocoapods/Alamofire@5.9.1"))
            self.assertTrue(comps["Alamofire"].get("hashes"), "Framework binary SHA-1 should merge with Podfile.lock")
            self.assertIn("KeychainAccess", comps)
            self.assertIn("SwiftyJSON", comps)
            self.assertIn("swift-crypto", comps)
            self.assertEqual(comps["swift-crypto"]["purl"], "pkg:swift/github.com/apple/swift-crypto@3.2.0")
            self.assertIn("AcmeSDK", comps)
            self.assertTrue(comps["AcmeSDK"]["purl"].startswith("pkg:generic/com.acme.AcmeSDK@2.4.0"))

            # Verify strict max_total_bytes cap never overshoots budget across metadata reads
            capped_deps, capped_cov = SB.fingerprint_ipa(ipa_path, cfg=cfg, max_total_bytes=64)
            self.assertTrue(capped_cov["truncated"])
            self.assertLessEqual(capped_cov["bytes_scanned"], 64)

    def test_mobsf_ipa_upload_scan_and_all_routing(self) -> None:
        import audit as CLI
        from lib import mobsf as M

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apks_dir = root / "apks"
            work_dir = root / "work"
            reports_dir = root / "reports"
            apks_dir.mkdir(parents=True)
            ipa_path = apks_dir / "MobSFApp.ipa"
            _write_synthetic_ipa(
                ipa_path,
                plist_obj={
                    "CFBundleIdentifier": "com.example.mobsfios",
                    "CFBundleExecutable": "MobSFApp",
                    "CFBundleShortVersionString": "1.0.0",
                },
                macho_blob=_build_macho64(pie=False, cryptid=0),
                extra_files={
                    "Frameworks/Kingfisher.framework/Info.plist": plistlib.dumps({
                        "CFBundleIdentifier": "org.cocoapods.Kingfisher",
                        "CFBundleName": "Kingfisher",
                        "CFBundleShortVersionString": "7.10.0",
                    }),
                },
            )
            cfg_file = root / "cfg.json"
            C.write_json(cfg_file, {
                "paths": {"apks": str(apks_dir), "work": str(work_dir), "reports": str(reports_dir)},
                "mobsf": {"enabled": True, "api_url": "http://127.0.0.1:8000"},
                "sbom": {"enabled": True, "spdx": True},
            })

            fake_mobsf_report = {
                "app_type": "ipa",
                "file_name": "MobSFApp.ipa",
                "macho_analysis": {
                    "pie": {"severity": "high", "description": "PIE disabled in Mach-O", "cwe": "CWE-119"},
                    "nx": {"severity": None, "description": "NX bit status null"},
                },
                "ats_analysis": [
                    {"issue": "NSAllowsArbitraryLoads", "severity": "high", "description": "Allows HTTP loads"},
                    {"issue": "ATS Note", "severity": None, "description": "Informational ATS note"},
                ],
                "code_analysis": {
                    "findings": {
                        "ios_insecure_random": {
                            "files": {"ViewController.m": "42"},
                            "metadata": {"severity": "warning", "masvs": "MASVS-CRYPTO-1", "cwe": "CWE-330", "description": "rand()"},
                        }
                    }
                },
            }

            post_calls: list[tuple[str, dict]] = []

            def _fake_post(url: str, **kwargs):
                resp = mock.MagicMock()
                resp.status_code = 200
                if url.endswith("/api/v1/upload"):
                    file_tuple = kwargs["files"]["file"]
                    post_calls.append(("upload", {"name": file_tuple[0], "mime": file_tuple[2]}))
                    resp.json.return_value = {"hash": "f" * 32}
                elif url.endswith("/api/v1/scan"):
                    post_calls.append(("scan", dict(kwargs.get("data") or {})))
                    resp.json.return_value = {"status": "ok"}
                elif url.endswith("/api/v1/report_json"):
                    resp.json.return_value = fake_mobsf_report
                return resp

            with mock.patch("requests.post", side_effect=_fake_post), \
                 mock.patch.object(M, "_api", return_value=("http://127.0.0.1:8000", {"Authorization": "testkey"})), \
                 mock.patch.object(M, "_api_status", return_value=200):
                rc = CLI.main(["all", "--config", str(cfg_file), "--format", "json"])

            self.assertEqual(rc, 0)
            self.assertTrue(any(k == "upload" and d["mime"] == "application/octet-stream" for k, d in post_calls))
            self.assertTrue(any(k == "scan" and d.get("scan_type") == "ipa" for k, d in post_calls))
            wd = work_dir / "com.example.mobsfios"
            self.assertTrue((wd / "sbom.cdx.json").is_file())
            self.assertTrue((wd / "sbom.spdx.json").is_file())
            self.assertTrue((wd / "mobsf.json").is_file())
            manifest = C.load_run_manifest(wd)
            self.assertEqual(manifest.get("sbom", {}).get("status"), "ok")
            self.assertEqual(manifest.get("mobsf", {}).get("status"), "ok")
            mobsf_doc = C.read_json(wd / "mobsf.json")
            mobsf_by_id = {f["rule_id"]: f for f in mobsf_doc["findings"]}
            self.assertIn("MOBSF-MACHO-PIE", mobsf_by_id)
            self.assertIn("MOBSF-IOS-ATS", mobsf_by_id)
            self.assertEqual(mobsf_by_id["MOBSF-MACHO-NX"]["severity"], "info")
            self.assertEqual(mobsf_by_id["MOBSF-MACHO-NX"]["masvs"], "MASVS-CODE-4")
            self.assertIn(
                "info",
                [f["severity"] for f in mobsf_doc["findings"] if f["rule_id"] == "MOBSF-IOS-ATS"],
            )

    def test_ios_dynamic_attach_gadget_and_collect_observations_arbitration(self) -> None:
        import audit as CLI
        from lib import report_arbitrate as ARB

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = C.as_config({"paths": {"work": str(root / "work"), "reports": str(root / "reports")}})
            fake_proc_gadget = mock.MagicMock()
            fake_proc_gadget.pid = 4321
            fake_proc_gadget.name = "Gadget"
            fake_proc_gadget.parameters = {}
            fake_dev = mock.MagicMock()
            fake_dev.type = "usb"
            fake_dev.enumerate_processes.return_value = [fake_proc_gadget]
            fake_dev.spawn.side_effect = RuntimeError("spawn not supported on jailed Frida-Gadget")

            # Test --attach flag parsing via CLI
            parser = CLI.build_parser()
            dyn_args = parser.parse_args(["dynamic", "--platform", "ios", "--attach", "--pkg", "com.example.gadget", "--duration", "0"])
            self.assertTrue(dyn_args.attach)

            fake_frida = mock.MagicMock()
            fake_frida.get_usb_device.return_value = fake_dev
            with mock.patch.dict(sys.modules, {"frida": fake_frida}), \
                 mock.patch("time.sleep"):
                rc = IOS.run_ios_dynamic([], pkg="com.example.gadget", duration=0, cfg=cfg, attach=True)
            self.assertEqual(rc, 0)
            fake_dev.spawn.assert_not_called()
            fake_dev.attach.assert_called_with(4321)
            fake_dev.resume.assert_not_called()

            # Spawn failure automatically falls back to attach without resume()
            fake_dev.attach.reset_mock()
            with mock.patch.dict(sys.modules, {"frida": fake_frida}), \
                 mock.patch("time.sleep"):
                rc_fb = IOS.run_ios_dynamic([], pkg="com.example.gadget", duration=0, cfg=cfg, attach=False)
            self.assertEqual(rc_fb, 0)
            fake_dev.spawn.assert_called_once()
            fake_dev.attach.assert_called_with(4321)
            fake_dev.resume.assert_not_called()

        # Verify ios_* events produce observations.json entries that feed arbitration
        ios_events = [
            # A resumed cleartext send is the attempt that corroborates the
            # cleartext/ATS controls; a merely constructed task would not.
            {"hook": "ios_network", "ts": 10, "data": {"event": "NSURLSession.task.resume", "phase": "attempt", "url": "http://api.example.invalid/login", "cleartext": True}},
            {"hook": "ios_keychain", "ts": 20, "data": {"event": "SecItemAdd", "sec_class": "genp", "accessible": "akpu", "access_control": True, "access_control_flag_names": ["biometryCurrentSet"], "access_control_flags": 0x8}},
            {"hook": "ios_auth", "ts": 30, "data": {"event": "LAContext.evaluatePolicy", "cls": "LAContext", "policy": "1"}},
            {"hook": "ios_ssl", "ts": 40, "data": {"event": "URLSession.challenge", "disposition": "cancel", "host": "pin.example.invalid"}},
            {"hook": "ios_webview", "ts": 50, "data": {"event": "loadRequest", "cls": "UIWebView", "url": "https://legacy.invalid"}},
            {"hook": "ios_privacy", "ts": 60, "data": {"event": "UIPasteboard.setString", "len": 12, "sensitive": True}},
        ]
        obs = D.collect_observations(ios_events)
        obs_pairs = {(o["rule_id"], o["observation"]) for o in obs}
        self.assertIn(("DYN-IOS-NET-CLEARTEXT", "corroborated"), obs_pairs)
        self.assertIn(("IOS-PLIST-ATS-ARBITRARY-LOADS", "corroborated"), obs_pairs)
        self.assertIn(("DYN-IOS-AUTH-BIOMETRIC-BOUND", "corroborated"), obs_pairs)
        self.assertIn(("DYN-IOS-AUTH-BIOMETRIC", "refuted_by_observation"), obs_pairs)
        self.assertIn(("DYN-IOS-SSL-PINNING-ACTIVE", "corroborated"), obs_pairs)
        self.assertNotIn(("DYN-IOS-SSL-OBS", "refuted_by_observation"), obs_pairs)
        self.assertIn(("DYN-IOS-WEBVIEW", "corroborated"), obs_pairs)
        self.assertIn(("DYN-IOS-PRIV-CLIPBOARD", "corroborated"), obs_pairs)
        # Construction alone corroborates only the observation row, never the
        # cleartext/ATS defect.
        constructed_only = D.collect_observations([
            {"hook": "ios_network", "ts": 11, "data": {
                "event": "NSURLSession.dataTaskWithRequest", "phase": "constructed",
                "url": "http://api.example.invalid/login", "cleartext": True}},
        ])
        constructed_pairs = {(o["rule_id"], o["observation"]) for o in constructed_only}
        self.assertEqual(constructed_pairs, {("DYN-IOS-NET-OBS", "corroborated")})

        sample_findings = [
            {"rule_id": "IOS-PLIST-ATS-ARBITRARY-LOADS", "severity": "high", "confidence": "likely", "masvs": "MASVS-NETWORK-1", "location": "Info.plist"},
            {"rule_id": "DYN-IOS-AUTH-BIOMETRIC", "severity": "medium", "confidence": "likely", "masvs": "MASVS-AUTH-2", "location": "runtime"},
        ]
        ARB.apply_arbitration(sample_findings, obs)
        # The plist observation carries no entity anchors, so it cannot be
        # attributed to the file-scoped ATS finding: no silent promotion —
        # the finding is flagged for manual review instead.
        self.assertEqual(sample_findings[0]["confidence"], "likely")
        self.assertNotIn("arbitration", sample_findings[0])
        self.assertTrue(sample_findings[0]["needs_review"])
        # The biometric finding has no entity context ("runtime"), so the
        # rule-wide conflicting observations still arbitrate it.
        self.assertEqual(sample_findings[1]["correlation"]["state"], "conflicting")
        self.assertTrue(sample_findings[1]["needs_review"])
        self.assertEqual(sample_findings[1]["confidence"], "likely")

        # Verify Simulator / local device fallback when get_usb_device() raises
        # AND spawn->attach failure or script.load() failure always resumes suspended spawn_pid
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = C.as_config({"paths": {"work": str(root / "work"), "reports": str(root / "reports")}})
            fake_proc_gadget = mock.MagicMock()
            fake_proc_gadget.pid = 4321
            fake_proc_gadget.name = "Gadget"
            fake_proc_gadget.parameters = {}

            sim_proc = mock.MagicMock()
            sim_proc.pid = 777
            sim_proc.name = "SimApp"
            sim_proc.parameters = {"identifier": "com.example.sim"}
            sim_dev = mock.MagicMock()
            sim_dev.type = "local"
            sim_dev.enumerate_processes.return_value = [sim_proc]
            fake_mgr = mock.MagicMock()
            fake_mgr.enumerate_devices.return_value = [sim_dev]
            fake_frida_sim = mock.MagicMock()
            fake_frida_sim.get_usb_device.side_effect = RuntimeError("no usb device")
            fake_frida_sim.get_device_manager.return_value = fake_mgr
            with mock.patch.dict(sys.modules, {"frida": fake_frida_sim}), \
                 mock.patch("time.sleep"):
                rc_sim = IOS.run_ios_dynamic([], pkg="com.example.sim", duration=0, cfg=cfg, attach=True)
            self.assertEqual(rc_sim, 0)
            sim_dev.attach.assert_called_once_with(777)

            # Attach failure after dev.spawn succeeds must resume spawned PID before falling back
            spawn_then_fail_dev = mock.MagicMock()
            spawn_then_fail_dev.type = "usb"
            spawn_then_fail_dev.spawn.return_value = 999
            spawn_then_fail_dev.enumerate_processes.return_value = [fake_proc_gadget]
            fallback_sess = mock.MagicMock()
            spawn_then_fail_dev.attach.side_effect = [RuntimeError("attach failed"), fallback_sess]
            fake_frida_af = mock.MagicMock()
            fake_frida_af.get_usb_device.return_value = spawn_then_fail_dev
            with mock.patch.dict(sys.modules, {"frida": fake_frida_af}), \
                 mock.patch("time.sleep"):
                rc_af = IOS.run_ios_dynamic([], pkg="com.example.spawncleanup", duration=0, cfg=cfg, attach=False)
            self.assertEqual(rc_af, 0)
            spawn_then_fail_dev.resume.assert_called_once_with(999)
            spawn_then_fail_dev.attach.assert_any_call(4321)

            # script.load failure after dev.spawn+attach must still resume suspended spawned PID
            load_fail_dev = mock.MagicMock()
            load_fail_dev.type = "usb"
            load_fail_dev.spawn.return_value = 888
            bad_sess = mock.MagicMock()
            bad_script = mock.MagicMock()
            bad_script.load.side_effect = RuntimeError("script error")
            bad_sess.create_script.return_value = bad_script
            load_fail_dev.attach.return_value = bad_sess
            fake_frida_lf = mock.MagicMock()
            fake_frida_lf.get_usb_device.return_value = load_fail_dev
            with mock.patch.dict(sys.modules, {"frida": fake_frida_lf}):
                with self.assertRaises(C.StageFailure) as lf_ctx:
                    IOS.run_ios_dynamic([], pkg="com.example.loadfail", duration=0, cfg=cfg, attach=False)
            # The declared failure names the pkg-only target by bundle id.
            self.assertEqual(set(lf_ctx.exception.failures), {"com.example.loadfail"})
            self.assertIn("instrumentation failed", lf_ctx.exception.failures["com.example.loadfail"])
            self.assertEqual(lf_ctx.exception.rc, 1)
            load_fail_dev.resume.assert_called_once_with(888)

            # ios_privacy unknown/status event must not emit DYN-IOS-LOG-SENSITIVE
            status_obs = D.collect_observations([
                {"hook": "ios_privacy", "ts": 1, "data": {"event": "hook_unavailable", "cls": "UIPasteboard"}},
            ])
            self.assertEqual(status_obs, [])

            # CLI `dynamic --pkg ...` under `--platform auto` detects existing iOS workdir
            ios_wd = root / "work" / "com.example.autopkg"
            ios_wd.mkdir(parents=True, exist_ok=True)
            C.write_json(ios_wd / "inventory.json", {"platform": "ios", "package": "com.example.autopkg"})
            cfg_auto_file = root / "cfg_auto.json"
            C.write_json(cfg_auto_file, {"paths": {"apks": str(root / "empty_apks"), "work": str(root / "work"), "reports": str(root / "reports")}})
            (root / "empty_apks").mkdir(exist_ok=True)
            old_cfg_auto = dict(C.CONFIG)
            try:
                with mock.patch("lib.ios.run_ios_dynamic", return_value=0) as mock_ios_dyn:
                    rc_auto_pkg = CLI.main(["dynamic", "--pkg", "com.example.autopkg", "--duration", "1", "--config", str(cfg_auto_file)])
                self.assertEqual(rc_auto_pkg, 0)
                mock_ios_dyn.assert_called_once()

                # --attach on Android target forwards attach=True to dynamic.run (running process / Frida-Gadget)
                android_apk = root / "empty_apks" / "sample.apk"
                android_apk.write_bytes(b"PK")
                with mock.patch("lib.dynamic.run", return_value=0) as mock_and_dyn, \
                     mock.patch.object(C, "warn") as mock_warn:
                    rc_and_att = CLI.main(["dynamic", "--apk", str(android_apk), "--platform", "android", "--attach", "--duration", "1", "--config", str(cfg_auto_file)])
                self.assertEqual(rc_and_att, 0)
                mock_and_dyn.assert_called_once()
                self.assertTrue(mock_and_dyn.call_args.kwargs.get("attach"))
                self.assertFalse(any("--attach is iOS-only" in str(a) for call in mock_warn.call_args_list for a in call[0]))
            finally:
                C.CONFIG.clear()
                C.CONFIG.update(old_cfg_auto)

    def test_ios_report_methodology_sarif_tags_uris_and_coverage_catalog(self) -> None:
        from lib import coverage_engine as CE
        from lib import report_render as RR

        jsonschema = __import__("jsonschema")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = C.as_config({"paths": {"work": str(root / "work"), "reports": str(root / "reports")}})
            ipa_path = root / "ReportApp.ipa"
            _write_synthetic_ipa(
                ipa_path,
                plist_obj={
                    "CFBundleIdentifier": "com.example.iosrep",
                    "CFBundleShortVersionString": "7.8.9",
                    "CFBundleExecutable": "ReportApp",
                    "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
                },
                macho_blob=_build_macho64(pie=False, cryptid=0),
                extra_files={"Frameworks/App.framework/App": b"\x00http://clear.invalid\x00"},
            )
            IOS.inventory_ipa(ipa_path, cfg=cfg)
            IOS.analyse_ipa(ipa_path, cfg=cfg)

            res_md = R.render_app(ipa_path, cfg=cfg, fmt="markdown")
            md_text = res_md.path.read_text(encoding="utf-8")
            self.assertIn("**IPA:**", md_text)
            self.assertIn("(7.8.9)", md_text)
            self.assertIn("Mach-O", md_text)
            self.assertNotIn("apktool decode + jadx decompile", md_text)
            self.assertNotIn("local emulator", md_text)
            self.assertNotIn("DEX-only application", md_text)

            res_html = R.render_app(ipa_path, cfg=cfg, fmt="html")
            html_text = res_html.path.read_text(encoding="utf-8")
            self.assertIn("Mach-O", html_text)
            self.assertNotIn("apktool decode + jadx decompile", html_text)

            res_sarif = R.render_app(ipa_path, cfg=cfg, fmt="sarif")
            sarif_doc = json.loads(res_sarif.path.read_text(encoding="utf-8"))
            schema = json.loads((ROOT / "audit" / "schemas" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
            jsonschema.validate(instance=sarif_doc, schema=schema)
            driver = sarif_doc["runs"][0]["tool"]["driver"]
            self.assertNotIn("0Dev/SecAudit", json.dumps(sarif_doc))
            for rule in driver["rules"]:
                self.assertIn("ios", rule["properties"]["tags"])
                self.assertNotIn("android", rule["properties"]["tags"])
            # Rule with unknown MASVS/CWE without repo URL omits stale #rules fallback safely
            unmapped_sarif = json.loads(RR.render_sarif([{
                "rule_id": "IOS-CUSTOM-CHECK",
                "title": "Custom iOS check",
                "severity": "low",
                "masvs": "",
                "cwe": "",
                "confidence": "likely",
                "evidence": "e",
                "location": "Info.plist",
            }]))
            jsonschema.validate(instance=unmapped_sarif, schema=schema)
            custom_rule = unmapped_sarif["runs"][0]["tool"]["driver"]["rules"][0]
            self.assertNotIn("helpUri", custom_rule)
            self.assertIn("ios", custom_rule["properties"]["tags"])

            # Verify coverage_engine selected mastg_v2_ios.json for this iOS target
            cov_doc = C.read_json(root / "work" / "com.example.iosrep" / "coverage.json")
            self.assertEqual(cov_doc.get("platform"), "ios")
            self.assertEqual(cov_doc["summary"]["tests_total"], 24)
            test_ids = {t["id"] for t in cov_doc["tests"]}
            self.assertIn("MASTG-TEST-0228", test_ids)
            self.assertNotIn("MASTG-TEST-0200", test_ids)
            direct_cov = CE.evaluate_coverage(root / "work" / "com.example.iosrep", res_md.findings, package="com.example.iosrep")
            self.assertEqual(direct_cov["summary"]["tests_total"], 24)

            # Even without inventory.json (--skip inventory), render_app/SARIF resolve iOS via .ipa + static.json
            (root / "work" / "com.example.iosrep" / "inventory.json").unlink()
            res_no_inv_md = R.render_app(ipa_path, cfg=cfg, fmt="markdown")
            self.assertIn("**IPA:**", res_no_inv_md.path.read_text(encoding="utf-8"))
            res_no_inv_sarif = json.loads(R.render_app(ipa_path, cfg=cfg, fmt="sarif").path.read_text(encoding="utf-8"))
            for rule in res_no_inv_sarif["runs"][0]["tool"]["driver"]["rules"]:
                self.assertIn("ios", rule["properties"]["tags"])
                self.assertNotIn("android", rule["properties"]["tags"])
            compact_no_inv = R.build_json_report_doc(ipa_path, cfg=cfg, compact_json=True)
            self.assertEqual(compact_no_inv["metadata"]["platform"], "ios")


def _encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        byte = val & 0x7F
        val >>= 7
        if val != 0:
            byte |= 0x80
        out.append(byte)
        if val == 0:
            break
    return bytes(out)


def _build_test_export_trie(symbols: tuple[str, ...]) -> bytes:
    """Build a valid two-level dyld export trie encoding exact symbol names."""
    edges: list[tuple[bytes, int]] = []
    leaves = bytearray()
    # Reserve space for root header: terminal_size(1)=0, child_count(1), edges...
    # First compute edge bytes assuming 1-2 byte offsets via fixed-point iteration
    root_len = 2
    for _ in range(4):
        leaves.clear()
        edges = []
        for sym in symbols:
            leaf_off = root_len + len(leaves)
            edges.append((sym.encode("ascii") + b"\x00", leaf_off))
            leaves.extend(b"\x02\x00\x00\x00")  # term_size=2 (flags=0, addr=0), child_count=0
        new_root_len = 2 + sum(len(lbl) + len(_encode_uleb128(off)) for lbl, off in edges)
        if new_root_len == root_len:
            break
        root_len = new_root_len
    root = bytearray([0, len(symbols)])
    for lbl, off in edges:
        root.extend(lbl)
        root.extend(_encode_uleb128(off))
    return bytes(root) + bytes(leaves)


def _build_macho64_extended(
    *,
    cputype: int = 0x0100000C,
    filetype: int = 2,
    pie: bool = True,
    cryptid: int | None = 0,
    symtab_syms: tuple[str | tuple[str, int], ...] = (),
    export_trie: bytes | None = None,
    bind_syms: tuple[str, ...] = (),
    weak_bind_syms: tuple[str, ...] = (),
    lazy_bind_syms: tuple[str, ...] = (),
    chained_fixup_syms: tuple[str, ...] = (),
    cstrings: tuple[str, ...] = (),
    objc_methnames: tuple[str, ...] = (),
    objc_classes: tuple[str, ...] = (),
    include_objc_classlist: bool = False,
    entitlements: dict | None = None,
) -> bytes:
    """Build a synthetic 64-bit little-endian Mach-O covering dyld tries, fixups, and ObjC sections.

    ``symtab_syms`` entries are either plain names (emitted as external-undefined
    imports, ``n_type=0x01``) or ``(name, n_type)`` pairs for exercising defined
    (``0x0E`` local / ``0x0F`` external) and debug-stab (``0x64``) records.
    """
    flags = 0x200000 if pie else 0x0
    cmds: list[bytes] = []
    tail = bytearray()

    text_sects: list[tuple[bytes, bytes, bytes]] = []
    if cstrings:
        text_sects.append((b"__cstring", b"__TEXT", b"\x00".join(s.encode("utf-8") for s in cstrings) + b"\x00"))
    if objc_methnames:
        text_sects.append((b"__objc_methnames", b"__TEXT", b"\x00".join(s.encode("utf-8") for s in objc_methnames) + b"\x00"))
    if objc_classes:
        text_sects.append((b"__objc_classname", b"__TEXT", b"\x00".join(s.encode("utf-8") for s in objc_classes) + b"\x00"))
    data_sects: list[tuple[bytes, bytes, bytes]] = []
    if include_objc_classlist:
        data_sects.append((b"__objc_classlist", b"__DATA", b"\x00" * 8))

    # Pre-calculate load command table size accurately
    sizeofcmds = 0
    if cryptid is not None:
        sizeofcmds += 24
    if symtab_syms:
        sizeofcmds += 24
    if export_trie is not None:
        sizeofcmds += 16
    if bind_syms or weak_bind_syms or lazy_bind_syms:
        sizeofcmds += 48
    if chained_fixup_syms:
        sizeofcmds += 16
    if entitlements is not None:
        sizeofcmds += 16
    if text_sects:
        sizeofcmds += 72 + 80 * len(text_sects)
    if data_sects:
        sizeofcmds += 72 + 80 * len(data_sects)

    hdr_sz = 32
    cursor = hdr_sz + sizeofcmds

    if cryptid is not None:
        cmds.append(struct.pack("<IIIII", 0x2C, 24, 0x4000, 0x1000, cryptid) + b"\x00" * 4)

    if symtab_syms:
        entries = [(s, 0x01) if isinstance(s, str) else (s[0], s[1]) for s in symtab_syms]
        nlist_table, strtab = _nlist64_records(entries)
        symoff = cursor
        tail.extend(nlist_table)
        cursor += len(nlist_table)
        stroff = cursor
        tail.extend(strtab)
        cursor += len(strtab)
        cmds.append(struct.pack("<IIIIII", 0x2, 24, symoff, len(entries), stroff, len(strtab)))

    if entitlements is not None:
        ent_xml = plistlib.dumps(entitlements, fmt=plistlib.FMT_XML)
        ent_blob = struct.pack(">II", 0xFADE7171, 8 + len(ent_xml)) + ent_xml
        cs_off = 12 + 8
        superblob = (
            struct.pack(">III", 0xFADE0CC0, cs_off + len(ent_blob), 1)
            + struct.pack(">II", 5, cs_off)
            + ent_blob
        )
        cmds.append(struct.pack("<IIII", 0x1D, 16, cursor, len(superblob)))
        tail.extend(superblob)
        cursor += len(superblob)

    if export_trie is not None:
        cmds.append(struct.pack("<IIII", 0x80000033, 16, cursor, len(export_trie)))
        tail.extend(export_trie)
        cursor += len(export_trie)

    if bind_syms or weak_bind_syms or lazy_bind_syms:
        def _bind_blob(syms: tuple[str, ...]) -> bytes:
            if not syms:
                return b""
            return b"".join(b"\x40" + s.encode("ascii") + b"\x00\x90" for s in syms) + b"\x00"

        b_blob = _bind_blob(bind_syms)
        w_blob = _bind_blob(weak_bind_syms)
        l_blob = _bind_blob(lazy_bind_syms)
        b_off = cursor if b_blob else 0
        if b_blob:
            tail.extend(b_blob)
            cursor += len(b_blob)
        w_off = cursor if w_blob else 0
        if w_blob:
            tail.extend(w_blob)
            cursor += len(w_blob)
        l_off = cursor if l_blob else 0
        if l_blob:
            tail.extend(l_blob)
            cursor += len(l_blob)
        # LC_DYLD_INFO_ONLY: rebase(0,0), bind, weak, lazy, export(0,0)
        cmds.append(struct.pack("<II10I", 0x80000022, 48, 0, 0, b_off, len(b_blob), w_off, len(w_blob), l_off, len(l_blob), 0, 0))

    if chained_fixup_syms:
        str_pool = bytearray()
        imp_entries = bytearray()
        for sym in chained_fixup_syms:
            off = len(str_pool)
            str_pool.extend(sym.encode("ascii") + b"\x00")
            imp_entries.extend(struct.pack("<I", (off & 0x7FFFFF) << 9))
        imp_off = 28
        sym_off = imp_off + len(imp_entries)
        cf_hdr = struct.pack("<7I", 0, 28, imp_off, sym_off, len(chained_fixup_syms), 1, 0)
        cf_blob = cf_hdr + bytes(imp_entries) + bytes(str_pool)
        cmds.append(struct.pack("<IIII", 0x80000034, 16, cursor, len(cf_blob)))
        tail.extend(cf_blob)
        cursor += len(cf_blob)

    for seg_name, sects in ((b"__TEXT", text_sects), (b"__DATA", data_sects)):
        if not sects:
            continue
        seg_cmdsize = 72 + 80 * len(sects)
        seg_cmd = bytearray(
            struct.pack("<II16sQQQQIIII", 0x19, seg_cmdsize, seg_name, 0, 0, 0, 0, 7, 5, len(sects), 0)
        )
        for sname, sseg, sblob in sects:
            soff = cursor
            tail.extend(sblob)
            cursor += len(sblob)
            seg_cmd.extend(
                struct.pack("<16s16sQQIIIIIIII", sname, sseg, 0, len(sblob), soff, 0, 0, 0, 0, 0, 0, 0)
            )
        cmds.append(bytes(seg_cmd))

    header = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,
        cputype,
        0,
        filetype,
        len(cmds),
        sizeofcmds,
        flags,
        0,
    )
    return header + b"".join(cmds) + bytes(tail)


class TestIosExpandedParity(unittest.TestCase):
    def test_ipa_subbundles_appex_frameworks_and_privacy_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = C.as_config({"paths": {"work": str(root / "work"), "reports": str(root / "reports")}})
            kb_plist = {
                "CFBundleIdentifier": "com.example.app.keyboard",
                "CFBundleExecutable": "CustomKb",
                "NSExtension": {
                    "NSExtensionPointIdentifier": "com.apple.keyboard-service",
                    "NSExtensionAttributes": {"RequestsOpenAccess": True},
                },
                "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
            }
            kb_ents = {
                "Entitlements": {
                    "com.apple.security.application-groups": ["group.com.example.shared"],
                    "com.apple.developer.icloud-services": ["CloudKit"],
                    "aps-environment": "development",
                    "com.apple.private.security.no-sandbox": True,
                }
            }
            kb_prov = b"\x30\x82\x00\x10" + plistlib.dumps(kb_ents, fmt=plistlib.FMT_XML)
            fw_plist = {
                "CFBundleIdentifier": "com.example.weaksdk",
                "CFBundleExecutable": "WeakSDK",
                "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
            }
            # Embedded framework dylib (filetype=6) intentionally without MH_PIE must NOT fire NO-PIE
            fw_bin = _build_macho64_extended(
                filetype=6,
                pie=False,
                cryptid=0,
                symtab_syms=("_objc_release", "___stack_chk_guard", "_strcpy"),
            )
            sdk_privacy = {
                "NSPrivacyTracking": True,
                "NSPrivacyTrackingDomains": ["http://track.sdk.invalid"],
                "NSPrivacyAccessedAPITypes": [
                    {
                        "NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults",
                        "NSPrivacyAccessedAPITypeReasons": ["CA92.1"],
                    }
                ],
            }
            main_plist = {
                "CFBundleIdentifier": "com.example.subbundles",
                "CFBundleExecutable": "MainApp",
                "NSAppTransportSecurity": {
                    "NSAllowsArbitraryLoadsForMedia": True,
                    "NSExceptionDomains": {
                        "tls10.example.invalid": {
                            "NSExceptionMinimumTLSVersion": "TLSv1.0",
                            "NSExceptionRequiresForwardSecrecy": False,
                        }
                    },
                },
                "CFBundleURLTypes": [{"CFBundleURLSchemes": ["exampleoauth", "ap"]}],
                "LSApplicationQueriesSchemes": [f"scheme{i}" for i in range(51)] + ["cydia"],
                "CFBundleDocumentTypes": [{"CFBundleTypeName": "CustomDoc", "LSItemContentTypes": ["public.data"]}],
                "NSLocationAlwaysUsageDescription": "Background location needed",
            }
            ipa_path = root / "SubBundles.ipa"
            _write_synthetic_ipa(
                ipa_path,
                plist_obj=main_plist,
                macho_blob=_build_macho64(pie=True, cryptid=0, symbols=("_objc_release", "___stack_chk_guard")),
                extra_files={
                    "PlugIns/CustomKb.appex/Info.plist": plistlib.dumps(kb_plist),
                    "PlugIns/CustomKb.appex/CustomKb": _build_macho64(pie=True, cryptid=0),
                    "PlugIns/CustomKb.appex/embedded.mobileprovision": kb_prov,
                    "Frameworks/WeakSDK.framework/Info.plist": plistlib.dumps(fw_plist),
                    "Frameworks/WeakSDK.framework/WeakSDK": fw_bin,
                    "Frameworks/WeakSDK.framework/PrivacyInfo.xcprivacy": plistlib.dumps(sdk_privacy),
                },
            )

            inspected = IOS.inspect_ipa(ipa_path)
            self.assertEqual(len(inspected["app_extensions"]), 1)
            self.assertEqual(len(inspected["frameworks"]), 1)
            self.assertEqual(len(inspected["privacy_manifests"]), 1)
            self.assertFalse(inspected["has_main_privacy_manifest"])

            res = IOS.analyse_ipa(ipa_path, cfg=cfg)
            findings = res["findings"]
            by_rule = {f["rule_id"]: f for f in findings}
            all_ids = set(by_rule)
            for expected in (
                "IOS-PLIST-ATS-WEAK-TLS",
                "IOS-PLIST-DOCUMENT-TYPES",
                "IOS-PLIST-BACKGROUND-SNAPSHOT",
                "IOS-PLIST-APP-EXTENSION",
                "IOS-PLIST-KEYBOARD-OPEN-ACCESS",
                "IOS-PLIST-PRIVACY-PERMISSIONS",
                "IOS-PRIVACY-MANIFEST-TRACKING",
                "IOS-PRIVACY-MANIFEST-API",
                "IOS-PRIVACY-MANIFEST-MISSING",
                "IOS-ENT-APP-GROUPS",
                "IOS-ENT-ICLOUD",
                "IOS-ENT-DEV-APS",
                "IOS-ENT-PRIVILEGED-SANDBOX",
                "IOS-MACHO-BANNED-STRING-IMPORT",
            ):
                self.assertIn(expected, all_ids, f"Missing expected rule {expected}")

            # Verify dylib did not trigger NO-PIE, while nuanced severities & confidences held
            fw_nopie = [f for f in findings if f["rule_id"] == "IOS-MACHO-NO-PIE" and "WeakSDK" in f["location"]]
            self.assertEqual(fw_nopie, [])
            self.assertEqual(by_rule["IOS-PLIST-BACKGROUND-SNAPSHOT"]["confidence"], "potential")
            self.assertEqual(by_rule["IOS-PLIST-URL-SCHEMES"]["severity"], "medium")
            self.assertEqual(by_rule["IOS-PLIST-QUERY-SCHEMES"]["severity"], "medium")
            self.assertEqual(by_rule["IOS-PRIVACY-MANIFEST-TRACKING"]["severity"], "medium")

            # Verify unsafe CFBundleExecutable in PlugIns/*.appex is rejected
            bad_appex = root / "BadAppex.ipa"
            _write_synthetic_ipa(
                bad_appex,
                plist_obj={"CFBundleIdentifier": "com.example.badappex"},
                extra_files={"PlugIns/Evil.appex/Info.plist": plistlib.dumps({"CFBundleExecutable": "../../evil"})},
            )
            with self.assertRaises(ValueError):
                IOS.inspect_ipa(bad_appex)

    def test_ipa_xamarin_cordova_capacitor_and_plugins_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = C.as_config({"paths": {"work": str(root / "work"), "reports": str(root / "reports")}})

            cap_ipa = root / "Cap.ipa"
            _write_synthetic_ipa(
                cap_ipa,
                plist_obj={"CFBundleIdentifier": "com.example.cap", "CFBundleExecutable": "CapApp"},
                extra_files={
                    "capacitor.config.json": json.dumps({
                        "appId": "com.example.cap",
                        "server": {"url": "http://cap-server.invalid"},
                        "packageClassList": ["CameraPlugin", "FilesystemPlugin"],
                    }).encode("utf-8"),
                    "public/index.html": b"<script>fetch('http://cap-web.invalid/api');</script>",
                    "Frameworks/CapacitorCamera.framework/CapacitorCamera": _build_macho64_extended(filetype=6, cryptid=0),
                },
            )
            cap_insp = IOS.inspect_ipa(cap_ipa)
            self.assertEqual(cap_insp["framework"]["name"], "capacitor")
            self.assertIn("CameraPlugin", cap_insp["capacitor_plugins"])
            self.assertIn("CapacitorCamera.framework", cap_insp["capacitor_plugins"])
            cap_res = IOS.analyse_ipa(cap_ipa, cfg=cfg)
            cap_ids = {f["rule_id"] for f in cap_res["findings"]}
            self.assertIn("IOS-XPLAT-CAPACITOR-PLUGINS", cap_ids)
            self.assertIn("XPLAT-CAPACITOR-CONFIG", cap_ids)
            self.assertIn("XPLAT-CAPACITOR-CLEARTEXT", cap_ids)

            cord_ipa = root / "Cordova.ipa"
            _write_synthetic_ipa(
                cord_ipa,
                plist_obj={"CFBundleIdentifier": "com.example.cordova"},
                extra_files={
                    "config.xml": b'<widget id="com.example.cordova"><content src="http://cordova.invalid/index.html" /><access origin="*" /></widget>',
                    "www/cordova_plugins.js": b'module.exports = [{ "id": "cordova-plugin-inappbrowser" }];',
                    "www/app.js": b'const u = "http://cordova-js.invalid/v1";',
                },
            )
            cord_insp = IOS.inspect_ipa(cord_ipa)
            self.assertEqual(cord_insp["framework"]["name"], "cordova")
            self.assertIn("cordova-plugin-inappbrowser", cord_insp["capacitor_plugins"])
            cord_res = IOS.analyse_ipa(cord_ipa, cfg=cfg)
            self.assertIn("XPLAT-CORDOVA-CLEARTEXT", {f["rule_id"] for f in cord_res["findings"]})

            xam_bcl_extras = {
                f"Assemblies/System.Bcl{i:02d}.dll": b"MZ\x00\x00"
                for i in range(55)
            }
            xam_bcl_extras["Assemblies/UserApp.dll"] = b"MZ\x00\x00http://xam-ios.invalid/endpoint\x00"
            xam_bcl_extras["Assemblies/assemblies.blob"] = b"XABA\x00\x00\x00\x00"
            xam_ipa = root / "Xamarin.ipa"
            _write_synthetic_ipa(
                xam_ipa,
                plist_obj={"CFBundleIdentifier": "com.example.xam"},
                extra_files=xam_bcl_extras,
            )
            xam_insp = IOS.inspect_ipa(xam_ipa)
            self.assertEqual(xam_insp["framework"]["name"], "xamarin")
            self.assertIn("Assemblies/assemblies.blob", xam_insp["bundle_assets"])
            self.assertIn("Assemblies/UserApp.dll", xam_insp["bundle_assets"])
            xam_res = IOS.analyse_ipa(xam_ipa, cfg=cfg)
            self.assertIn("XPLAT-XAMARIN-CLEARTEXT", {f["rule_id"] for f in xam_res["findings"]})

    def test_macho_dyld_trie_fixups_cstrings_objc_and_redaction(self) -> None:
        # 1. Export-trie-only binary must NOT false-positive NO-CANARY / NO-ARC.
        # An exported symbol is something the binary *provides*, so exported
        # _system/_dlopen/_CC_MD5 must never satisfy the unsafe-import rules
        # (those match undefined imports only).
        trie = _build_test_export_trie(("_ExportedSym", "_system", "_dlopen", "_CC_MD5"))
        trie_bin = _build_macho64_extended(pie=True, cryptid=0, export_trie=trie)
        trie_info = IOS.parse_macho(trie_bin)
        self.assertIsNotNone(trie_info)
        assert trie_info is not None
        self.assertTrue(trie_info.exports_resolved)
        self.assertFalse(trie_info.imports_resolved)
        self.assertIsNone(trie_info.has_canary)
        self.assertIsNone(trie_info.has_arc)
        self.assertIn("_ExportedSym", trie_info.exports)
        trie_ids = {f["rule_id"] for f in IOS.evaluate_macho(trie_info)}
        self.assertNotIn("IOS-MACHO-NO-CANARY", trie_ids)
        self.assertNotIn("IOS-MACHO-NO-ARC", trie_ids)
        self.assertNotIn("IOS-MACHO-COMMAND-EXEC-IMPORT", trie_ids)
        self.assertNotIn("IOS-MACHO-DYNAMIC-LOADER-IMPORT", trie_ids)
        self.assertNotIn("IOS-MACHO-WEAK-CRYPTO-IMPORT", trie_ids)

        # 2. Chained fixups + bind opcodes + __cstring + ObjC sections (unencrypted)
        raw_ghp = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
        raw_kv = "api_key=MachoSuperSecretValue123456"
        rich_bin = _build_macho64_extended(
            pie=True,
            cryptid=0,
            bind_syms=("_objc_release", "___stack_chk_guard", "_CCCrypt"),
            chained_fixup_syms=("_ptrace", "_SecTrustEvaluateWithError"),
            cstrings=(
                "http://api.macho-clear.invalid/v1",
                "ws://socket.macho-clear.invalid/feed",
                "http://www.apple.com/DTDs/PropertyList-1.0.dtd",
                raw_ghp,
                raw_kv,
                "SELECT * FROM tokens WHERE id = '%@'",
                "kCCOptionECBMode",
                "PT_DENY_ATTACH",
            ),
            objc_methnames=(
                "allowsAnyHTTPSCertificateForHost:",
                "URLSession:didReceiveChallenge:completionHandler:",
                "generalPasteboard",
                "standardUserDefaults",
                "documentPicker:didPickDocumentsAtURLs:",
                "application:shouldAllowExtensionPointIdentifier:",
                "stringByEvaluatingJavaScriptFromString:",
            ),
            objc_classes=("UIWebView", "UIPasteboard", "NSUserDefaults", "UIDocumentPickerViewController", "UIInputViewController"),
            include_objc_classlist=True,
        )
        rich_info = IOS.parse_macho(rich_bin)
        self.assertIsNotNone(rich_info)
        assert rich_info is not None
        self.assertTrue(rich_info.imports_resolved)
        self.assertTrue(rich_info.is_objc)
        rich_findings = IOS.evaluate_macho(rich_info, rel_path="Payload/App.app/App")
        by_id = {f["rule_id"]: f for f in rich_findings}
        for rule_id in (
            "IOS-MACHO-CLEARTEXT",
            "IOS-MACHO-SECRET",
            "IOS-MACHO-SQL-INJECTION",
            "IOS-MACHO-CRYPTO-ECB",
            "IOS-MACHO-CRYPTO-CCRYPT",
            "IOS-MACHO-UIWEBVIEW",
            "IOS-MACHO-ALLOW-ANY-HTTPS",
            "IOS-MACHO-TLS-VALIDATION",
            "IOS-MACHO-PASTEBOARD",
            "IOS-MACHO-NSUSERDEFAULTS",
            "IOS-MACHO-DOCUMENT-PICKER",
            "IOS-MACHO-CUSTOM-KEYBOARD",
            "IOS-MACHO-ANTIDEBUG",
        ):
            self.assertIn(rule_id, by_id, f"Missing expected Mach-O rule {rule_id}")

        # Verify Apple DTD excluded, ECB paired confidence=likely, strong antidebug positive=True
        clear_urls = " ".join(by_id["IOS-MACHO-CLEARTEXT"]["extra"]["urls"])
        self.assertIn("api.macho-clear.invalid", clear_urls)
        self.assertNotIn("apple.com", clear_urls)
        self.assertEqual(by_id["IOS-MACHO-CRYPTO-ECB"]["confidence"], "likely")
        self.assertTrue(by_id["IOS-MACHO-ANTIDEBUG"]["extra"]["positive"])
        self.assertEqual(by_id["IOS-MACHO-ANTIDEBUG"]["confidence"], "likely")

        # Crucial redaction guarantee: raw secrets NEVER leave MachoInfo or evaluate_macho!
        dumped = json.dumps({"info": [s for s in rich_info.string_findings], "findings": rich_findings})
        self.assertNotIn("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", dumped)
        self.assertNotIn("MachoSuperSecretValue123456", dumped)

        # 3. FairPlay cryptid=1 skips literal scanning, and bare _sysctl is NOT marked positive
        enc_bin = _build_macho64_extended(
            cryptid=1,
            symtab_syms=("_sysctl",),
            cstrings=("http://should-not-scan.invalid",),
            objc_classes=("UIWebView",),
        )
        enc_info = IOS.parse_macho(enc_bin)
        assert enc_info is not None
        enc_by_id = {f["rule_id"]: f for f in IOS.evaluate_macho(enc_info)}
        self.assertNotIn("IOS-MACHO-CLEARTEXT", enc_by_id)
        self.assertNotIn("IOS-MACHO-UIWEBVIEW", enc_by_id)
        self.assertFalse(enc_by_id["IOS-MACHO-ANTIDEBUG"]["extra"]["positive"])
        self.assertEqual(enc_by_id["IOS-MACHO-ANTIDEBUG"]["confidence"], "potential")

        # 5. Presence-only __objc_classlist must NOT consume section_budget
        clslist_seg = bytearray(
            struct.pack("<II16sQQQQIIII", 0x19, 72 + 80, b"__DATA", 0, 0, 0, 0, 7, 5, 1, 0)
            + struct.pack("<16s16sQQIIIIIIII", b"__objc_classlist", b"__DATA", 0, 64, 152, 0, 0, 0, 0, 0, 0, 0)
        )
        clslist_blob = b"\x00" * 152 + b"A" * 64
        budget_tracker = [100]
        found_sects = IOS.macho._parse_segment_sections(
            bytes(clslist_blob), 0x19, 0, len(clslist_seg), "<",
            {(b"__DATA", b"__objc_classlist"): None}, budget_tracker,
        )
        # Parse using clslist_seg + trailing payload
        found_sects = IOS.macho._parse_segment_sections(
            bytes(clslist_seg) + b"A" * 128, 0x19, 0, len(clslist_seg), "<",
            {(b"__DATA", b"__objc_classlist"): None}, budget_tracker,
        )
        self.assertIn((b"__DATA", b"__objc_classlist"), found_sects)
        self.assertEqual(budget_tracker[0], 100)

        # 4. Self-referential cyclic export trie terminates safely
        cyclic_trie = b"\x00\x01a\x00\x00"  # edge "a" points back to offset 0
        self.assertEqual(IOS.macho._parse_dyld_export_trie(cyclic_trie), set())

    def test_ios_optional_tools_config_and_cli_flag(self) -> None:
        self.assertEqual(C.validate_config({"ios": {"enable_optional_tools": True}}), [])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apks_dir = root / "apks"
            work_dir = root / "work"
            apks_dir.mkdir(parents=True)
            cfg_file = root / "cfg.json"
            C.write_json(cfg_file, {
                "paths": {"apks": str(apks_dir), "work": str(work_dir), "reports": str(root / "reports")},
                "ios": {"enable_optional_tools": False},
            })
            ipa_path = apks_dir / "OptApp.ipa"
            _write_synthetic_ipa(
                ipa_path,
                plist_obj={"CFBundleIdentifier": "com.example.opt", "CFBundleExecutable": "OptApp"},
                macho_blob=_build_macho64(pie=True, cryptid=0),
            )
            proc = subprocess.run(
                [str(ROOT / "sec-audit"), "static", "--platform", "ios", "--ios-optional-tools", "--config", str(cfg_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            static_doc = C.read_json(work_dir / "com.example.opt" / "static.json") or {}
            self.assertIn("optional_tools", static_doc)
            self.assertIn("ipsw", static_doc["optional_tools"])
            self.assertIn("rizin", static_doc["optional_tools"])

    @unittest.skipUnless(shutil.which("node"), "node runtime required for iOS Frida harness")
    def test_ios_extended_ssl_and_network_hooks_node_mock(self) -> None:
        node = shutil.which("node")
        assert node is not None
        bundle, _ = IOS.load_ios_scripts(opts={"unpin": False}, include_objc_bridge=False)

        mock_runner = r"""
const emitted = [];
global.send = (msg) => emitted.push(msg);
global.ptr = (v) => ({
  _v: v,
  isNull: () => v === 0,
  toInt32: () => Number(v),
  toString: () => '0x' + Number(v).toString(16),
});
global.NativeCallback = function (fn) { return { _cb: fn, isNull: () => false, toString: () => '0xdeadbeef' }; };
global.Process = {
  arch: 'arm64',
  findModuleByName: (name) => (name === 'Flutter' ? { name: 'Flutter', base: ptr(0x1000), size: 4096 } : null),
};
global.Memory = {
  writePointer: () => {},
  writeU32: () => {},
  readU32: () => 4,
  readUtf8String: (p) => (p && p.s ? p.s : ''),
};

const attaches = [];
global.Interceptor = { attach: (addr, cb) => attaches.push({ addr, cb }) };
global.Module = { findExportByName: (_mod, sym) => ({ sym }) };

const blockInvocations = [];
global.ObjC = {
  available: true,
  Object: function (p) { return p; },
  Block: function (b) { return b; },
  classes: {
    NSURLSession: {
      '- dataTaskWithRequest:completionHandler:': { implementation: { sym: 'NSURLSession.dataTask' } },
      '- webSocketTaskWithURL:': { implementation: { sym: 'NSURLSession.wsUrl' } },
    },
    NSURLSessionTask: {
      '- resume': { implementation: { sym: 'NSURLSession.task.resume' } },
    },
    NSURLConnection: {
      '+ sendSynchronousRequest:returningResponse:error:': { implementation: { sym: 'NSURLConnection.sync' } },
    },
    NSURLCredential: {
      credentialForTrust_: (t) => ({ credFor: t }),
    },
    CustomPinningDelegate: {
      $ownMethods: ['- URLSession:didReceiveChallenge:completionHandler:'],
      '- URLSession:didReceiveChallenge:completionHandler:': {
        implementation: { sym: 'CustomDelegate.challenge' },
      },
    },
  },
};

eval(process.argv[1]);

const findAttach = (sym) => attaches.find((a) => a.addr && a.addr.sym === sym);

// 1. Custom URLSession pinning delegate cancels untrusted cert (non-unpin -> PINNING-ACTIVE)
const chAttach = findAttach('CustomDelegate.challenge');
const challengeObj = {
  protectionSpace: () => ({
    host: () => 'pinned.example.invalid',
    authenticationMethod: () => 'NSURLAuthenticationMethodServerTrust',
    serverTrust: () => ({ trust: 1 }),
  }),
};
const blk1 = {
  isNull: () => false,
  implementation: (disp, cred) => blockInvocations.push({ disp, cred }),
};
chAttach.cb.onEnter([ptr(0), ptr(0), ptr(0), challengeObj, blk1]);
blk1.implementation(2, null); // NSURLSessionAuthChallengeCancelAuthenticationChallenge

// Now enable --unpin and confirm disposition flips to 0 (useCredential)
globalThis.__SEC.unpin = true;
const blk2 = {
  isNull: () => false,
  implementation: (disp, cred) => blockInvocations.push({ disp, cred }),
};
chAttach.cb.onEnter([ptr(0), ptr(0), ptr(0), challengeObj, blk2]);
blk2.implementation(2, null);
globalThis.__SEC.unpin = false;

// 2. Network.framework peer_auth_disabled & weak TLS 1.0 & verify_block
findAttach('sec_protocol_options_set_peer_authentication_required').cb.onEnter([ptr(0), ptr(0)]);
findAttach('sec_protocol_options_set_min_tls_protocol_version').cb.onEnter([ptr(0), ptr(0x0301)]);
const vBlk = { isNull: () => false, implementation: () => {} };
findAttach('sec_protocol_options_set_verify_block').cb.onEnter([ptr(0), vBlk, ptr(0)]);

// Null verify block under --unpin must NOT claim bypassed/unpin!
globalThis.__SEC.unpin = true;
const beforeNullUnpinCount = emitted.filter((e) => e.hook === 'ios_ssl' && e.data && String(e.data.event).indexOf('unpin') !== -1).length;
findAttach('sec_protocol_options_set_verify_block').cb.onEnter([ptr(0), ptr(0), ptr(0)]);
const afterNullUnpinCount = emitted.filter((e) => e.hook === 'ios_ssl' && e.data && String(e.data.event).indexOf('unpin') !== -1).length;
if (afterNullUnpinCount !== beforeNullUnpinCount) {
  throw new Error('Null verify_block under --unpin must not emit unpin/bypassed event');
}

// Reused ObjC.Block pointer (distinct JS wrapper per call) must wrap implementation only once!
const sharedBlockStore = {};
const sharedOrigComplete = (ok) => blockInvocations.push({ verifyComplete: ok });
const origBlockCtor = global.ObjC.Block;
global.ObjC.Block = function (p) {
  if (p && p._sharedId) {
    const id = p._sharedId;
    return {
      get implementation() { return sharedBlockStore[id]; },
      set implementation(fn) { sharedBlockStore[id] = fn; },
    };
  }
  return origBlockCtor(p);
};
sharedBlockStore.reused = () => {};
const reusedPtr = { _v: 0xbeef01, _sharedId: 'reused', isNull: () => false, toString: () => '0xbeef01' };
findAttach('sec_protocol_options_set_verify_block').cb.onEnter([ptr(0), reusedPtr, ptr(0)]);
findAttach('sec_protocol_options_set_verify_block').cb.onEnter([ptr(0), reusedPtr, ptr(0)]);
sharedBlockStore.reused(ptr(0), ptr(0), { isNull: () => false, implementation: sharedOrigComplete });
global.ObjC.Block = origBlockCtor;
globalThis.__SEC.unpin = false;

// 3. BoringSSL / Flutter SSL_CTX_set_verify(0) (non-unpin -> BoringSSL trust_disabled) + custom verify unpin
findAttach('SSL_CTX_set_verify').cb.onEnter([ptr(1), ptr(0), ptr(0)]);
globalThis.__SEC.unpin = true;
const argsCV = [ptr(1), ptr(1), { isNull: () => false }];
findAttach('SSL_CTX_set_custom_verify').cb.onEnter(argsCV);
let replacedChain = null;
findAttach('ssl_crypto_x509_session_verify_cert_chain').cb.onLeave({
  toInt32: () => 0,
  replace: (v) => { replacedChain = v._v; },
});
if (replacedChain !== 1) throw new Error('Expected BoringSSL unpin to force 1');

// Stripped BoringSSL symbol fallback via boringMod.enumerateSymbols()
const strippedEmitted = [];
{
  const savedSend = global.send;
  const savedProc = global.Process;
  const savedMod = global.Module;
  const savedInterceptor = global.Interceptor;
  const strippedAttaches = [];
  global.send = (m) => strippedEmitted.push(m);
  global.Interceptor = { attach: (addr, cb) => strippedAttaches.push({ addr, cb }) };
  global.Module = { findExportByName: () => null };
  global.Process = {
    arch: 'arm64',
    findModuleByName: (name) => (name === 'Flutter' ? {
      name: 'Flutter',
      enumerateSymbols: () => [{ name: '_ssl_crypto_x509_session_verify_cert_chain', address: { sym: 'stripped.verify_chain' } }],
    } : null),
  };
  eval(process.argv[2] || '');
  const strippedHook = strippedAttaches.find((a) => a.addr && a.addr.sym === 'stripped.verify_chain');
  if (!strippedHook) throw new Error('Expected stripped BoringSSL symbol fallback via mod.enumerateSymbols()');
  global.send = savedSend;
  global.Process = savedProc;
  global.Module = savedMod;
  global.Interceptor = savedInterceptor;
}

// 4. WebSocket & nw_endpoint_create_url (remote cleartext vs allowlisted 127.0.0.1)
findAttach('NSURLSession.wsUrl').cb.onEnter([ptr(0), ptr(0), { absoluteString: () => 'ws://stream.clear.invalid/live' }]);
findAttach('nw_endpoint_create_url').cb.onEnter([{ s: 'http://127.0.0.1:8080/health', isNull: () => false }]);
findAttach('nw_endpoint_create_url').cb.onEnter([{ s: 'http://remote.nw-clear.invalid/v1', isNull: () => false }]);
// Resuming the constructed task is what turns intent into a send attempt.
const wsTask = {
  currentRequest: () => ({ URL: () => ({ absoluteString: () => 'ws://stream.clear.invalid/live' }) }),
};
findAttach('NSURLSession.task.resume').cb.onEnter([wsTask]);

console.log(JSON.stringify({ emitted, blockInvocations, verifyUnpinEvents: emitted.filter((e) => e.hook === 'ios_ssl' && e.data && e.data.event === 'Network.verify_block.unpin').length }));
"""
        ssl_only_bundle, _ = IOS.load_ios_scripts(hooks=["03_ssl_ios"], opts={"unpin": True}, include_objc_bridge=False)
        proc = subprocess.run([node, "-e", mock_runner, bundle, ssl_only_bundle], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        res_js = json.loads(proc.stdout)
        self.assertEqual(res_js["blockInvocations"][0]["disp"], 2)
        self.assertEqual(res_js["blockInvocations"][1]["disp"], 0)
        # Reused verify_block called once must produce exactly 1 unpin event (no double wrap)
        self.assertEqual(res_js["verifyUnpinEvents"], 1)

        collected = D._collect_keys(res_js["emitted"])
        rule_ids = {f["rule_id"] for f in collected["findings"]}
        self.assertIn("DYN-IOS-SSL-PINNING-ACTIVE", rule_ids)
        self.assertIn("DYN-IOS-SSL-UNPIN", rule_ids)
        self.assertIn("DYN-IOS-SSL-TRUST-DISABLED", rule_ids)
        boring_evs = [
            e for e in res_js["emitted"]
            if e.get("hook") == "ios_ssl" and str((e.get("data") or {}).get("event") or "").startswith("BoringSSL.SSL_CTX_set_verify")
        ]
        boring_collected = D._collect_keys(boring_evs)["findings"]
        boring_disabled = [f for f in boring_collected if f["rule_id"] == "DYN-IOS-SSL-TRUST-DISABLED" and "BoringSSL" in f["title"]]
        self.assertTrue(boring_disabled, "Expected BoringSSL SSL_CTX_set_verify(0) to carry BoringSSL title")
        net_disabled = [f for f in collected["findings"] if f["rule_id"] == "DYN-IOS-SSL-TRUST-DISABLED" and "Network.framework" in f["title"]]
        self.assertTrue(net_disabled)
        self.assertIn("DYN-IOS-SSL-WEAK-TLS", rule_ids)
        self.assertIn("DYN-IOS-NET-CLEARTEXT", rule_ids)
        # Null verify_block recorded without unpin/bypassed claim
        null_blk_evs = [e["data"] for e in res_js["emitted"] if e.get("hook") == "ios_ssl" and e.get("data", {}).get("outcome") == "null_block"]
        self.assertEqual(len(null_blk_evs), 1)
        # Allowlisted 127.0.0.1 must emit DYN-IOS-NET-OBS, NOT DYN-IOS-NET-CLEARTEXT
        clear_evs = [f["evidence"] for f in collected["findings"] if f["rule_id"] == "DYN-IOS-NET-CLEARTEXT"]
        self.assertTrue(all("127.0.0.1" not in ev for ev in clear_evs))
        # The cleartext defect comes from the resumed attempt only; both the
        # constructed ws:// task and the constructed endpoints stay informational.
        self.assertTrue(all("phase=attempt" in ev for ev in clear_evs), clear_evs)
        obs_evs = [f["evidence"] for f in collected["findings"] if f["rule_id"] == "DYN-IOS-NET-OBS"]
        self.assertTrue(any("127.0.0.1" in ev for ev in obs_evs))
        net_events = [e["data"] for e in res_js["emitted"] if e.get("hook") == "ios_network"]
        self.assertTrue(all("phase" in e for e in net_events), net_events)
        constructed = [e for e in net_events if e["phase"] == "constructed"]
        attempts = [e for e in net_events if e["phase"] == "attempt"]
        self.assertEqual(
            sorted(e["event"] for e in constructed),
            ["NSURLSession.webSocketTaskWithURL", "nw_endpoint_create_url", "nw_endpoint_create_url"],
        )
        self.assertEqual([e["event"] for e in attempts], ["NSURLSession.task.resume"])
        self.assertTrue(attempts[0]["cleartext"])
        # Construction events carry the cleartext flag but never the defect.
        self.assertTrue(any(e["cleartext"] and "127.0.0.1" in e["url"] for e in constructed))

        # Verify dynamic.collect_observations maps the new SSL events accurately
        obs = D.collect_observations(res_js["emitted"])
        obs_ids = {o["rule_id"] for o in obs}
        self.assertIn("DYN-IOS-SSL-PINNING-ACTIVE", obs_ids)
        self.assertIn("DYN-IOS-SSL-TRUST-DISABLED", obs_ids)
        self.assertIn("DYN-IOS-SSL-WEAK-TLS", obs_ids)
        self.assertNotIn(("DYN-IOS-SSL-OBS", "refuted_by_observation"), {(o["rule_id"], o["observation"]) for o in obs})

        # Verify every IOS_REDACT_RULES id is registered in IOS_RULE_META
        self.assertTrue(set(IOS.IOS_REDACT_RULES).issubset(set(IOS.IOS_RULE_META)))

    def test_network_unknown_phase_falls_back_to_least_claim(self) -> None:
        # An unrecognized phase must read as construction, never as a send.
        weird = IOS.classify_ios_event("ios_network", {
            "event": "NSURLSession.dataTaskWithRequest", "phase": "banana",
            "url": "http://api.clear.invalid/v1", "host_class": "standard",
            "cleartext": True,
        })
        assert weird is not None
        self.assertEqual(weird[4], "DYN-IOS-NET-OBS")
        self.assertEqual(weird[0], "info")
        weird_obs = D.collect_observations([
            {"hook": "ios_network", "ts": 1, "data": {
                "event": "NSURLSession.dataTaskWithRequest", "phase": "banana",
                "url": "http://api.clear.invalid/v1", "cleartext": True}},
        ])
        self.assertEqual({(o["rule_id"], o["observation"]) for o in weird_obs},
                         {("DYN-IOS-NET-OBS", "corroborated")})

    def test_swift_arc_symbols_framework_unencrypted_and_fairplay_partial_coverage(self) -> None:
        from lib import coverage_engine as CE

        swift_fw = _build_macho64_extended(
            cputype=0x0100000C,
            filetype=6,  # MH_DYLIB
            pie=True,
            cryptid=0,
            symtab_syms=("_objc_msgSend", "_swift_retain", "_swift_release", "___stack_chk_guard"),
        )
        fw_info = IOS.parse_macho(swift_fw)
        self.assertIsNotNone(fw_info)
        assert fw_info is not None
        self.assertTrue(fw_info.has_arc)
        fw_findings = IOS.evaluate_macho(fw_info, rel_path="Frameworks/Foo.framework/Foo", bundle_role="framework")
        fw_ids = {f["rule_id"] for f in fw_findings}
        self.assertNotIn("IOS-MACHO-NO-ARC", fw_ids)
        self.assertNotIn("IOS-MACHO-UNENCRYPTED", fw_ids)

        app_findings = IOS.evaluate_macho(fw_info, rel_path="Payload/App.app/App", bundle_role="app")
        self.assertIn("IOS-MACHO-UNENCRYPTED", {f["rule_id"] for f in app_findings})

        with tempfile.TemporaryDirectory() as td:
            wd = Path(td)
            enc_app = _build_macho64(cputype=0x0100000C, pie=True, cryptid=1, symbols=("_objc_release",))
            ipa_p = wd / "Enc.ipa"
            import zipfile
            with zipfile.ZipFile(ipa_p, "w") as zf:
                zf.writestr("Payload/Enc.app/Info.plist", plist_bytes := (
                    b'<?xml version="1.0" encoding="UTF-8"?>'
                    b'<plist version="1.0"><dict>'
                    b'<key>CFBundleIdentifier</key><string>com.example.enc</string>'
                    b'<key>CFBundleExecutable</key><string>Enc</string>'
                    b'</dict></plist>'
                ))
                _ = plist_bytes
                zf.writestr("Payload/Enc.app/Enc", enc_app)
            cfg = C.Config({"paths": {"work": str(wd / "work")}})
            res = IOS.analyse_ipa(ipa_p, cfg=cfg)
            self.assertTrue(res["coverage"].get("string_rules_skipped_encrypted"))
            work = C.workdir_for(ipa_p, cfg=cfg)
            cov_doc = CE.evaluate_coverage(work, res["findings"], platform="ios")
            cleartext_tests = [
                t for t in cov_doc["tests"]
                if "IOS-MACHO-CLEARTEXT" in (t.get("evidence_rules") or [])
            ]
            self.assertTrue(cleartext_tests)
            self.assertTrue(all(t["status"] == "partial" for t in cleartext_tests))


def _patch_symtab_fields(
    blob: bytes,
    *,
    symoff: int | None = None,
    nsyms: int | None = None,
    stroff: int | None = None,
    strsize: int | None = None,
) -> bytes:
    """Rewrite LC_SYMTAB fields in a synthetic Mach-O to exercise malformed tables."""
    data = bytearray(blob)
    ncmds = struct.unpack_from("<I", data, 16)[0]  # mach_header_64 ncmds field
    pos = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmd == 0x2:
            if symoff is not None:
                struct.pack_into("<I", data, pos + 8, symoff)
            if nsyms is not None:
                struct.pack_into("<I", data, pos + 12, nsyms)
            if stroff is not None:
                struct.pack_into("<I", data, pos + 16, stroff)
            if strsize is not None:
                struct.pack_into("<I", data, pos + 20, strsize)
            return bytes(data)
        pos += cmdsize
    raise AssertionError("fixture has no LC_SYMTAB command")


class TestIosSymbolSemanticsAndEntitlementProvenance(unittest.TestCase):
    """Focused parser semantics: nlist symbol kinds, dyld import sources, and
    code-signature vs provisioning entitlement provenance."""

    def test_macho_nlist_kinds_distinguish_imports_from_defined_and_debug(self) -> None:
        # n_type 0x01 = external undefined (import), 0x0F = external defined
        # (export), 0x0E = local defined, 0x64 = debug stab.
        bin_blob = _build_macho64_extended(
            pie=True,
            cryptid=0,
            symtab_syms=(
                ("_system", 0x01),       # genuine undefined import
                ("_ExportedFn", 0x0F),   # defined external: not an import
                ("_LocalFn", 0x0E),      # local defined: not an import
                ("/src/app.m", 0x64),    # debug stab: never a symbol reference
                ("_strcpy", 0x0E),       # unsafe-named local must not read as import
                ("_dlopen", 0x0F),       # unsafe-named export must not read as import
            ),
        )
        info = IOS.parse_macho(bin_blob)
        self.assertIsNotNone(info)
        assert info is not None
        # Import semantics resolved (so absence claims are honest), even though
        # the resolved undefined set holds a single symbol.
        self.assertTrue(info.imports_resolved)
        self.assertTrue(info.symbols_resolved)
        self.assertFalse(info.has_canary)
        self.assertFalse(info.has_arc)
        ids = {f["rule_id"] for f in IOS.evaluate_macho(info)}
        self.assertIn("IOS-MACHO-COMMAND-EXEC-IMPORT", ids)
        self.assertNotIn("IOS-MACHO-BANNED-STRING-IMPORT", ids)
        self.assertNotIn("IOS-MACHO-DYNAMIC-LOADER-IMPORT", ids)

    def test_macho_unreadable_string_table_blocks_import_absence_claims(self) -> None:
        # nsyms > 0 with an out-of-range string table: the import set cannot be
        # named, so imports are unresolved and canary/ARC absence stays None.
        bin_blob = _build_macho64_extended(pie=True, cryptid=0, symtab_syms=("_system",))
        broken = _patch_symtab_fields(bin_blob, stroff=0, strsize=8)
        info = IOS.parse_macho(broken)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertFalse(info.imports_resolved)
        self.assertIsNone(info.has_canary)
        self.assertIsNone(info.has_arc)
        ids = {f["rule_id"] for f in IOS.evaluate_macho(info)}
        self.assertNotIn("IOS-MACHO-NO-CANARY", ids)
        self.assertNotIn("IOS-MACHO-NO-ARC", ids)
        self.assertNotIn("IOS-MACHO-COMMAND-EXEC-IMPORT", ids)

    def test_macho_empty_symbol_table_resolves_to_zero_imports(self) -> None:
        # An empty symbol table genuinely resolves: zero imports, so the
        # canary absence claim is valid and must fire.
        bin_blob = _build_macho64_extended(pie=True, cryptid=0, symtab_syms=("_system",))
        empty = _patch_symtab_fields(bin_blob, nsyms=0)
        info = IOS.parse_macho(empty)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertTrue(info.imports_resolved)
        self.assertFalse(info.has_canary)
        ids = {f["rule_id"] for f in IOS.evaluate_macho(info)}
        self.assertIn("IOS-MACHO-NO-CANARY", ids)

    def test_macho_dyld_bind_weak_lazy_and_chained_fixup_imports_preserved(self) -> None:
        # Without any symbol table, imports must come from the dyld structures:
        # regular bind, weak bind, lazy bind, and chained fixups.
        bin_blob = _build_macho64_extended(
            pie=True,
            cryptid=0,
            bind_syms=("_CCCrypt",),
            weak_bind_syms=("_popen", "_dlopen"),
            lazy_bind_syms=("_strcpy",),
            chained_fixup_syms=("_CC_MD5",),
        )
        info = IOS.parse_macho(bin_blob)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertTrue(info.imports_resolved)
        self.assertFalse(info.has_canary)
        ids = {f["rule_id"] for f in IOS.evaluate_macho(info)}
        self.assertIn("IOS-MACHO-CRYPTO-CCRYPT", ids)
        self.assertIn("IOS-MACHO-COMMAND-EXEC-IMPORT", ids)      # _popen (weak bind)
        self.assertIn("IOS-MACHO-BANNED-STRING-IMPORT", ids)     # _strcpy (lazy bind)
        self.assertIn("IOS-MACHO-WEAK-CRYPTO-IMPORT", ids)       # _CC_MD5 (chained fixups)
        self.assertIn("IOS-MACHO-DYNAMIC-LOADER-IMPORT", ids)    # _dlopen (weak bind)

    def test_signed_entitlements_evaluated_independently_of_provisioning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = C.as_config({"paths": {"work": str(root / "work"), "reports": str(root / "reports")}})

            # Signature-only: signed entitlements evaluated without any profile
            ipa_sig = root / "SigOnly.ipa"
            _write_synthetic_ipa(
                ipa_sig,
                plist_obj={"CFBundleIdentifier": "com.example.sigonly", "CFBundleExecutable": "SigOnly"},
                macho_blob=_build_macho64(pie=True, cryptid=0, entitlements={"get-task-allow": True}),
            )
            res_sig = IOS.analyse_ipa(ipa_sig, cfg=cfg)
            sig_rules = {f["rule_id"]: f for f in res_sig["findings"]}
            self.assertIn("IOS-ENT-DEBUGGABLE", sig_rules)
            self.assertTrue(sig_rules["IOS-ENT-DEBUGGABLE"]["location"].endswith("#LC_CODE_SIGNATURE"))
            self.assertNotIn("IOS-ENT-PROFILE-MISMATCH", sig_rules)
            self.assertEqual(res_sig["macho"]["entitlement_keys"], ["get-task-allow"])

            # Profile-only: provisioning evaluated alone, no mismatch
            ipa_prov = root / "ProvOnly.ipa"
            _write_synthetic_ipa(
                ipa_prov,
                plist_obj={"CFBundleIdentifier": "com.example.provonly", "CFBundleExecutable": "ProvOnly"},
                macho_blob=_build_macho64(pie=True, cryptid=0),
                mobileprovision_ents={"get-task-allow": True},
            )
            res_prov = IOS.analyse_ipa(ipa_prov, cfg=cfg)
            prov_rules = {f["rule_id"]: f for f in res_prov["findings"]}
            self.assertIn("IOS-ENT-DEBUGGABLE", prov_rules)
            self.assertTrue(prov_rules["IOS-ENT-DEBUGGABLE"]["location"].endswith("embedded.mobileprovision"))
            self.assertNotIn("IOS-ENT-PROFILE-MISMATCH", prov_rules)

            # Agreeing sources: both evaluated, no mismatch raised
            ipa_agree = root / "Agree.ipa"
            shared = {"com.apple.security.application-groups": ["group.com.example.shared"]}
            _write_synthetic_ipa(
                ipa_agree,
                plist_obj={"CFBundleIdentifier": "com.example.agree", "CFBundleExecutable": "Agree"},
                macho_blob=_build_macho64(pie=True, cryptid=0, entitlements=shared),
                mobileprovision_ents=shared,
            )
            res_agree = IOS.analyse_ipa(ipa_agree, cfg=cfg)
            agree_rules = {f["rule_id"]: f for f in res_agree["findings"]}
            self.assertIn("IOS-ENT-APP-GROUPS", agree_rules)
            self.assertNotIn("IOS-ENT-PROFILE-MISMATCH", agree_rules)

            # Conflicting sources: signed entitlements evaluated independently,
            # provisioning kept as secondary evidence, and the mismatch explicit
            ipa_conf = root / "Conflict.ipa"
            _write_synthetic_ipa(
                ipa_conf,
                plist_obj={"CFBundleIdentifier": "com.example.conflict", "CFBundleExecutable": "Conflict"},
                macho_blob=_build_macho64(pie=True, cryptid=0, entitlements={"get-task-allow": True}),
                mobileprovision_ents={"keychain-access-groups": ["TEAM.com.example.conflict"]},
            )
            res_conf = IOS.analyse_ipa(ipa_conf, cfg=cfg)
            conf_rules = {f["rule_id"]: f for f in res_conf["findings"]}
            self.assertIn("IOS-ENT-DEBUGGABLE", conf_rules)
            self.assertTrue(conf_rules["IOS-ENT-DEBUGGABLE"]["location"].endswith("#LC_CODE_SIGNATURE"))
            self.assertIn("IOS-ENT-KEYCHAIN-GROUPS", conf_rules)
            self.assertTrue(conf_rules["IOS-ENT-KEYCHAIN-GROUPS"]["location"].endswith("embedded.mobileprovision"))
            mm = conf_rules["IOS-ENT-PROFILE-MISMATCH"]
            self.assertEqual(mm["confidence"], "confirmed")
            self.assertEqual(mm["extra"]["extra_in_signature"], ["get-task-allow"])
            self.assertEqual(mm["extra"]["missing_from_signature"], ["keychain-access-groups"])

            # Shared key carrying a different value is reported as a divergence
            ipa_val = root / "ValueDiff.ipa"
            _write_synthetic_ipa(
                ipa_val,
                plist_obj={"CFBundleIdentifier": "com.example.valdiff", "CFBundleExecutable": "ValueDiff"},
                macho_blob=_build_macho64(
                    pie=True, cryptid=0, entitlements={"aps-environment": "development"}
                ),
                mobileprovision_ents={"aps-environment": "production"},
            )
            res_val = IOS.analyse_ipa(ipa_val, cfg=cfg)
            val_rules = {f["rule_id"]: f for f in res_val["findings"]}
            mm_val = val_rules["IOS-ENT-PROFILE-MISMATCH"]
            self.assertEqual(
                [c["key"] for c in mm_val["extra"]["changed_values"]],
                ["aps-environment"],
            )
            self.assertEqual(mm_val["extra"]["changed_values"][0]["provisioning"], '"production"')
            self.assertEqual(mm_val["extra"]["changed_values"][0]["signature"], '"development"')

    def test_extension_entitlement_conflict_reported(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = C.as_config({"paths": {"work": str(root / "work"), "reports": str(root / "reports")}})
            ext_plist = {
                "CFBundleIdentifier": "com.example.shareext",
                "CFBundleExecutable": "NoteExt",
                "NSExtension": {"NSExtensionPointIdentifier": "com.apple.share-services"},
            }
            ipa_path = root / "ExtConflict.ipa"
            _write_synthetic_ipa(
                ipa_path,
                plist_obj={"CFBundleIdentifier": "com.example.extconf", "CFBundleExecutable": "MainApp"},
                macho_blob=_build_macho64(pie=True, cryptid=0),
                extra_files={
                    "PlugIns/NoteExt.appex/Info.plist": plistlib.dumps(ext_plist),
                    "PlugIns/NoteExt.appex/NoteExt": _build_macho64_extended(
                        pie=True, cryptid=0, entitlements={"get-task-allow": True}
                    ),
                    "PlugIns/NoteExt.appex/embedded.mobileprovision": (
                        b"\x30\x82\x00\x10"
                        + plistlib.dumps(
                            {"Entitlements": {"keychain-access-groups": ["TEAM.com.example.shareext"]}},
                            fmt=plistlib.FMT_XML,
                        )
                    ),
                },
            )
            res = IOS.analyse_ipa(ipa_path, cfg=cfg)
            ext_rules = {
                f["rule_id"]: f for f in res["findings"]
                if "NoteExt" in str(f.get("location") or "")
            }
            self.assertIn("IOS-ENT-DEBUGGABLE", ext_rules)
            self.assertTrue(ext_rules["IOS-ENT-DEBUGGABLE"]["location"].endswith("#LC_CODE_SIGNATURE"))
            self.assertIn("IOS-ENT-KEYCHAIN-GROUPS", ext_rules)
            mm = ext_rules["IOS-ENT-PROFILE-MISMATCH"]
            self.assertEqual(mm["location"], "Payload/TestApp.app/PlugIns/NoteExt.appex/NoteExt")
            self.assertEqual(mm["extra"]["extra_in_signature"], ["get-task-allow"])
            self.assertEqual(mm["extra"]["missing_from_signature"], ["keychain-access-groups"])

    def test_main_binary_parse_skip_and_encrypted_state_recorded_in_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = C.as_config({"paths": {"work": str(root / "work"), "reports": str(root / "reports")}})

            # Malformed main binary: read succeeds, parse fails -> explicit error
            ipa_bad = root / "BadMacho.ipa"
            _write_synthetic_ipa(
                ipa_bad,
                plist_obj={"CFBundleIdentifier": "com.example.badmacho", "CFBundleExecutable": "BadMacho"},
                macho_blob=b"NOT-A-MACHO-IMAGE-PAYLOAD",
            )
            res_bad = IOS.analyse_ipa(ipa_bad, cfg=cfg)
            main_bad = res_bad["coverage"]["main_binary"]
            self.assertEqual(main_bad["status"], "error")
            self.assertIn("unrecognized Mach-O", main_bad["reason"])
            self.assertFalse(main_bad["encrypted"])
            self.assertEqual(res_bad["macho"]["parse_status"], "error")
            self.assertTrue(
                any("coverage gap" in n for n in res_bad["coverage"]["notes"]),
                "parse failure must leave a coverage note",
            )

            # Missing main binary: recorded skip with its reason
            ipa_missing = root / "NoBinary.ipa"
            _write_synthetic_ipa(
                ipa_missing,
                plist_obj={"CFBundleIdentifier": "com.example.nobin"},
            )
            res_missing = IOS.analyse_ipa(ipa_missing, cfg=cfg)
            main_missing = res_missing["coverage"]["main_binary"]
            self.assertEqual(main_missing["status"], "skipped")
            self.assertIn("CFBundleExecutable", main_missing["reason"])

            # Main binary over the bounded reader cap: recorded skip, no crash
            ipa_cap = root / "Capped.ipa"
            _write_synthetic_ipa(
                ipa_cap,
                plist_obj={"CFBundleIdentifier": "com.example.capped", "CFBundleExecutable": "Capped"},
                macho_blob=_build_macho64(pie=True, cryptid=0),
            )
            parsed_cap = IOS.inspect_ipa(ipa_cap, max_binary_bytes=16)
            self.assertEqual(parsed_cap["macho_status"], "skipped")
            self.assertIn("exceeds cap", parsed_cap["macho_skip_reason"])
            self.assertEqual(parsed_cap["macho_bytes"], b"")

            # FairPlay-encrypted main binary keeps explicit encrypted state
            ipa_enc = root / "Encrypted2.ipa"
            _write_synthetic_ipa(
                ipa_enc,
                plist_obj={"CFBundleIdentifier": "com.example.enc2", "CFBundleExecutable": "Encrypted"},
                macho_blob=_build_macho64(pie=True, cryptid=1, symbols=("_objc_release",)),
            )
            res_enc = IOS.analyse_ipa(ipa_enc, cfg=cfg)
            main_enc = res_enc["coverage"]["main_binary"]
            self.assertEqual(main_enc["status"], "parsed")
            self.assertTrue(main_enc["encrypted"])
            self.assertTrue(res_enc["coverage"]["string_rules_skipped_encrypted"])

    def test_extension_and_framework_binary_parse_failure_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = C.as_config({"paths": {"work": str(root / "work"), "reports": str(root / "reports")}})
            ipa_path = root / "BadSubBins.ipa"
            _write_synthetic_ipa(
                ipa_path,
                plist_obj={"CFBundleIdentifier": "com.example.badsubbins", "CFBundleExecutable": "MainApp"},
                macho_blob=_build_macho64(pie=True, cryptid=0),
                extra_files={
                    "PlugIns/Broken.appex/Info.plist": plistlib.dumps(
                        {"CFBundleIdentifier": "com.example.broken"}
                    ),
                    "PlugIns/Broken.appex/Broken": b"GARBAGE-NOT-A-MACHO",
                    "Frameworks/BrokenFW.framework/Info.plist": plistlib.dumps(
                        {"CFBundleIdentifier": "com.example.brokenfw"}
                    ),
                    "Frameworks/BrokenFW.framework/BrokenFW": b"GARBAGE-NOT-A-MACHO",
                },
            )
            res = IOS.analyse_ipa(ipa_path, cfg=cfg)
            ext_sum = res["sub_bundles"]["app_extensions"][0]
            fw_sum = res["sub_bundles"]["frameworks"][0]
            self.assertEqual(ext_sum["parse_status"], "error")
            self.assertIn("unrecognized Mach-O", ext_sum["parse_reason"])
            self.assertEqual(fw_sum["parse_status"], "error")
            self.assertIn("unrecognized Mach-O", fw_sum["parse_reason"])

    def test_macho_32bit_nlist_records_distinguish_imports_from_defined(self) -> None:
        # The 12-byte nlist (32-bit) record path: external-undefined reads as a
        # true import, local-defined does not.
        def _macho32(n_type: int) -> bytes:
            strtab = b"\x00_system\x00"
            nlist = struct.pack("<IBBII", 1, n_type, 1, 0, 0)
            enc = struct.pack("<IIIII", 0x21, 20, 0x4000, 0x1000, 0)
            symoff = 28 + 20 + 24
            symcmd = struct.pack("<IIIIII", 0x2, 24, symoff, 1, symoff + len(nlist), len(strtab))
            return (
                struct.pack("<IIIIIII", 0xFEEDFACE, 12, 0, 2, 2, 44, 0x200000)
                + enc + symcmd + nlist + strtab
            )

        info = IOS.parse_macho(_macho32(0x01))
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info.arch, "arm")
        self.assertFalse(info.is_64bit)
        self.assertTrue(info.imports_resolved)
        self.assertIn("system", info.unsafe_imports.get("IOS-MACHO-COMMAND-EXEC-IMPORT", []))

        local_info = IOS.parse_macho(_macho32(0x0E))
        self.assertIsNotNone(local_info)
        assert local_info is not None
        self.assertTrue(local_info.imports_resolved)
        self.assertNotIn("IOS-MACHO-COMMAND-EXEC-IMPORT", local_info.unsafe_imports)

    def test_macho_parser_cap_covers_ipa_binary_cap(self) -> None:
        # The parser cap must never sit below the archive reader cap, or a
        # main binary accepted for analysis could be silently refused.
        self.assertGreaterEqual(IOS.macho.MACHO_MAX_BYTES, IOS.ipa.IPA_MAX_BINARY_BYTES)


class TestIosDynamicEventCaps(unittest.TestCase):
    """The iOS driver is bound by the same collection caps as Android's.

    The iOS session attaches its message handler through
    ``DYN_COMMON._events_to``; without caps a chatty iOS app grows the in-memory
    list and events.json without limit - exactly the guard the Android driver
    got.  These tests are behavioural: a chatty session is simulated through the
    driver's *own registered handler* (the fake agent emits events from
    ``script.load()``), and the persisted artefacts must show the truncation.
    """

    def _run_chatty_session(self, cfg, n_events: int):
        """Run the iOS driver with a fake agent that emits ``n_events`` events.

        Returns ``(rc, findings_doc)`` for the driver's own persist.
        """
        def _make_script(*_args, **_kwargs):
            script = mock.MagicMock()
            holder: dict[str, object] = {}

            def _on(channel, handler):
                holder["handler"] = handler

            def _load():
                # The agent emits through the driver's own registered handler,
                # so what is tested is exactly the wiring the driver built.
                emit = holder.get("handler")
                for i in range(n_events):
                    emit({"type": "send", "payload": {
                        "hook": "ios_network", "ts": i,
                        "data": {"event": "NSURLSession.dataTask",
                                 "url": f"http://api.example.invalid/item{i}",
                                 "cleartext": True}}}, None)

            script.on.side_effect = _on
            script.load.side_effect = _load
            return script

        fake_proc = mock.MagicMock()
        fake_proc.pid = 4321
        fake_proc.name = "Gadget"
        fake_proc.parameters = {}
        fake_dev = mock.MagicMock()
        fake_dev.type = "usb"
        fake_dev.enumerate_processes.return_value = [fake_proc]
        fake_dev.attach.return_value.create_script.side_effect = _make_script
        fake_frida = mock.MagicMock()
        fake_frida.get_usb_device.return_value = fake_dev
        with mock.patch.dict(sys.modules, {"frida": fake_frida}), \
             mock.patch("time.sleep"):
            rc = IOS.run_ios_dynamic([], pkg="com.example.ioscap", duration=0,
                                     cfg=cfg, attach=True)
        work = C.work_dir(cfg=cfg) / "com.example.ioscap"
        return rc, C.read_json(work / "dynamic" / "findings.json")

    def test_ios_driver_bounds_its_event_collection(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = C.Config({"paths": {"work": str(root / "work"),
                                      "reports": str(root / "reports")},
                            "dynamic": {"max_events": 5, "max_events_per_hook": 3}})
            rc, findings = self._run_chatty_session(cfg, n_events=20)
            self.assertEqual(rc, 0, rc)
            # The per-hook cap (3) binds before the total cap (5).
            self.assertEqual(findings.get("event_truncation"), {
                "dropped_events": 17,
                "retained_events": 3,
                "dropped_by_hook": {"ios_network": 17},
            })
            events = C.read_json(root / "work" / "com.example.ioscap"
                                 / "dynamic" / "events.json")
            self.assertEqual(len(events), 3, "events.json is bounded too")

    def test_ios_session_under_the_caps_stays_unmarked(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = C.Config({"paths": {"work": str(root / "work"),
                                      "reports": str(root / "reports")}})
            rc, findings = self._run_chatty_session(cfg, n_events=12)
            self.assertEqual(rc, 0, rc)
            self.assertNotIn("event_truncation", findings,
                             "a session inside the caps is not a truncated one")


class TestIosCustomHooks(unittest.TestCase):
    """iOS custom hooks share the confined, hashed, device-only policy.

    The resolver lives in the shared dynamic leaf (the iOS driver may not
    import the Android driver), the scripts are appended after every built-in
    iOS hook and before the bootstrap, and their provenance rides the same
    persisted runtime record the Android driver uses.
    """

    MARKER = "/*IOS-CUSTOM-HOOK-PAYLOAD*/"

    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.hook_dir = self.root / "ios-hooks"
        self.hook_dir.mkdir()
        self.hook = self.hook_dir / "my_ios_hook.js"
        self.hook.write_text(self.MARKER + "\n", encoding="utf-8")
        self.cfg = {"frida": {"custom_hook_dirs": [str(self.hook_dir)]}}

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_confinement_policy_is_shared_with_android(self):
        with self.assertRaises(C.StageUnavailable):
            D.resolve_custom_hooks([str(self.hook_dir / ".." / "x.js")], cfg=self.cfg)
        with self.assertRaises(C.StageUnavailable):
            D.resolve_custom_hooks([str(self.hook_dir / "missing.js")], cfg=self.cfg)
        records = D.resolve_custom_hooks([str(self.hook)], cfg=self.cfg)
        self.assertEqual(records[0]["sha256"],
                         hashlib.sha256(self.hook.read_bytes()).hexdigest())
        self.assertEqual(records[0]["content"], self.hook.read_text(encoding="utf-8"))

    def test_custom_hooks_append_after_builtins_before_bootstrap(self):
        records = D.resolve_custom_hooks([str(self.hook)], cfg=self.cfg)
        bundle, loaded = IOS.load_ios_scripts(opts={}, include_objc_bridge=False,
                                              custom=records)
        self.assertIn("custom:my_ios_hook.js", loaded)
        util_pos = bundle.find("function __send")
        if util_pos < 0:
            util_pos = 0
        opts_pos = bundle.find("globalThis.__SEC")
        keychain_pos = bundle.find("01_keychain")
        custom_pos = bundle.find(self.MARKER)
        boot_pos = bundle.rfind("// --- bootstrap (must run last) ---")
        self.assertLess(util_pos, opts_pos, "the util bootstrap stays first")
        self.assertLess(opts_pos, keychain_pos, "options stay before the hooks")
        self.assertLess(keychain_pos, custom_pos, "custom hooks follow the built-ins")
        self.assertLess(custom_pos, boot_pos, "the bootstrap stays last")

    def test_builtin_ios_hook_is_not_loaded_twice(self):
        builtin = D.resolve_custom_hooks(
            [str(ROOT / "audit" / "frida" / "ios" / "01_keychain.js")],
            cfg={"frida": {"custom_hook_dirs": ["audit/frida/ios"]}},
        )
        _bundle, loaded = IOS.load_ios_scripts(opts={}, include_objc_bridge=False,
                                               custom=builtin)
        self.assertEqual([n for n in loaded if str(n).startswith("custom:")], [])

    def test_bootstrap_util_cannot_be_reloaded_as_a_custom_hook(self):
        # _util_ios.js re-initializes its top-level state on evaluation, so a
        # second copy as a "custom" hook must be skipped like a built-in.
        util = D.resolve_custom_hooks(
            [str(ROOT / "audit" / "frida" / "ios" / "_util_ios.js")],
            cfg={"frida": {"custom_hook_dirs": ["audit/frida/ios"]}},
        )
        bundle, loaded = IOS.load_ios_scripts(opts={}, include_objc_bridge=False,
                                              custom=util)
        self.assertEqual([n for n in loaded if str(n).startswith("custom:")], [])
        self.assertEqual(bundle.count("__IOS_INSTALLERS = []"), 1)

    def test_provenance_matches_the_android_runtime_record_shape(self):
        records = D.resolve_custom_hooks([str(self.hook)], cfg=self.cfg)
        prov = D.custom_hook_provenance(records)
        self.assertEqual(set(prov[0]), {"name", "path", "sha256", "bytes"})
        self.assertNotIn("content", prov[0])

    def test_driver_run_stamps_provenance_and_rejects_unsafe_paths(self):
        # A mocked session: an unsafe --hook must fail the stage before any
        # device work, and a valid one must stamp the persisted runtime record.
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = C.Config({"paths": {"work": str(tmp / "work"),
                                      "reports": str(tmp / "reports")},
                            "frida": {"custom_hook_dirs": [str(self.hook_dir)]}})
            ipa = tmp / "app.ipa"
            ipa.write_bytes(b"PK\x03\x04ipa")

            dev = mock.MagicMock()
            dev.type = "usb"
            dev.spawn.return_value = 111
            dev.attach.return_value = mock.MagicMock()
            dev.attach.return_value.create_script.return_value = mock.MagicMock()
            fake_frida = mock.MagicMock()
            fake_frida.get_usb_device.return_value = dev

            with mock.patch.dict(sys.modules, {"frida": fake_frida}), \
                    mock.patch("time.sleep"):
                with self.assertRaises(C.StageUnavailable):
                    IOS.run_ios_dynamic([ipa], duration=0, cfg=cfg,
                                        custom_hooks=[str(self.hook_dir / "nope.js")])
                dev.spawn.assert_not_called()

                good = self.hook_dir / "ok.js"
                good.write_text("// ok\n", encoding="utf-8")
                rc = IOS.run_ios_dynamic([ipa], duration=0, cfg=cfg,
                                         custom_hooks=[str(good)])
                self.assertEqual(rc, 0)
            doc = C.read_json(tmp / "work" / "app" / "dynamic" / "findings.json")
            stamped = doc["runtime"]["custom_hooks"]
            self.assertEqual(stamped[0]["name"], "ok.js")
            self.assertEqual(stamped[0]["sha256"],
                             hashlib.sha256(good.read_bytes()).hexdigest())

    def test_macho_empty_symtab_with_failed_dyld_stays_unresolved_and_common_symbols_excluded(self) -> None:
        import struct

        from lib.dynamic import common as DC
        from lib.ios import rules_ios as RI

        # 1. Empty LC_SYMTAB combined with an unsupported LC_DYLD_CHAINED_FIXUPS
        # payload must leave imports_resolved False so NO-CANARY/NO-ARC do not fire.
        blob = _build_macho64_extended(
            pie=True, cryptid=0, symtab_syms=("_system",),
            chained_fixup_syms=("_CC_MD5",),
        )
        empty = _patch_symtab_fields(blob, nsyms=0)
        # Flip chained fixups imports_format (header field index 5) to an unsupported value.
        ncmds = struct.unpack_from("<I", empty, 16)[0]
        cur = 32
        patched = bytearray(empty)
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", patched, cur)
            if cmd == 0x80000034:  # LC_DYLD_CHAINED_FIXUPS
                dataoff, _datasize = struct.unpack_from("<II", patched, cur + 8)
                struct.pack_into("<I", patched, dataoff + 20, 99)
                break
            cur += cmdsize
        info_bad = IOS.parse_macho(bytes(patched))
        assert info_bad is not None
        self.assertFalse(info_bad.imports_resolved)
        self.assertIsNone(info_bad.has_canary)
        self.assertIsNone(info_bad.has_arc)

        # 2. N_UNDF with non-zero n_value is a common symbol (tentative definition),
        # not an undefined import.
        common_blob = _build_macho64_extended(pie=True, cryptid=0, symtab_syms=("_system",))
        ncmds = struct.unpack_from("<I", common_blob, 16)[0]
        cur = 32
        common_mut = bytearray(common_blob)
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", common_mut, cur)
            if cmd == 0x2:  # LC_SYMTAB
                symoff, nsyms = struct.unpack_from("<II", common_mut, cur + 8)
                assert nsyms >= 1
                # nlist_64: n_strx(4), n_type(1), n_sect(1), n_desc(2), n_value(8)
                struct.pack_into("<Q", common_mut, symoff + 8, 16)
                break
            cur += cmdsize
        info_common = IOS.parse_macho(bytes(common_mut))
        assert info_common is not None
        self.assertNotIn("IOS-MACHO-COMMAND-EXEC-IMPORT", info_common.unsafe_imports)

        # 3. Challenge cancellation is not credited as a positive pinning control.
        self.assertNotIn("DYN-IOS-SSL-PINNING-ACTIVE", RI.IOS_POSITIVE_IDS)

        # 4. hook_runtime_states counts native_ssl_hook_unavailable and sec_export_missing.
        state = DC.hook_runtime_states([
            {"hook": "_util", "data": {"event": "sec_export_missing"}},
            {"hook": "_util", "data": {"event": "native_ssl_hook_unavailable"}},
            {"hook": "ios_ssl", "data": {"event": "native_ssl_hook_unavailable"}},
        ])
        self.assertEqual(state["hook_unavailable"], 3)
        self.assertIsNone(state["hooks_fired"])

    def test_macho_malformed_dyld_bind_stream_leaves_imports_unresolved(self) -> None:
        import struct

        from lib.ios import macho as MC

        # Direct opcode-stream completeness checks.
        self.assertEqual(MC._parse_dyld_bind_symbols_checked(b"\x90")[1], False)  # no DONE
        self.assertEqual(MC._parse_dyld_bind_symbols_checked(b"\x40_system")[1], False)  # no NUL
        self.assertEqual(MC._parse_dyld_bind_symbols_checked(b"\xE0\x00")[1], False)  # unknown opcode
        self.assertEqual(MC._parse_dyld_bind_symbols_checked(b"\x20\x80")[1], False)  # truncated ULEB128
        syms_ok, ok = MC._parse_dyld_bind_symbols_checked(b"\x40_system\x00\x90\x00")
        self.assertTrue(ok)
        self.assertEqual(syms_ok, {"_system"})

        # End-to-end: empty LC_SYMTAB + truncated LC_DYLD_INFO bind stream
        # yielding zero symbols must stay imports_resolved=False.
        base_blob = _build_macho64_extended(
            pie=True, cryptid=0, symtab_syms=("_system",), bind_syms=("_CCCrypt",),
        )
        empty = bytearray(_patch_symtab_fields(base_blob, nsyms=0))
        ncmds = struct.unpack_from("<I", empty, 16)[0]
        cur = 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", empty, cur)
            if cmd in (0x22, 0x80000022):  # LC_DYLD_INFO / LC_DYLD_INFO_ONLY
                b_off, b_sz = struct.unpack_from("<II", empty, cur + 16)
                # Overwrite bind stream with a truncated unknown/unterminated byte.
                empty[b_off : b_off + b_sz] = b"\x20\x80" + b"\x80" * max(0, b_sz - 2)
                break
            cur += cmdsize
        info = IOS.parse_macho(bytes(empty))
        assert info is not None
        self.assertFalse(info.imports_resolved)
        self.assertIsNone(info.has_canary)
        self.assertIsNone(info.has_arc)

    def test_ios_dynamic_watchdogs_bound_blocking_frida_calls(self) -> None:
        import threading
        import time
        import types

        from lib.ios import dynamic_ios as DI

        for hang_at in (
            "spawn",
            "attach",
            "attach_fallback_resume",
            "enumerate",
            "create_script",
            "load",
            "resume",
            "detach",
        ):
            with self.subTest(hang_at=hang_at), tempfile.TemporaryDirectory() as td:
                gate = threading.Event()
                try:
                    class _FakeScript:
                        def on(self, _ev, _cb):
                            pass

                        def load(self):
                            if hang_at == "load":
                                gate.wait(timeout=5.0)

                    class _FakeSession:
                        def create_script(self, _js):
                            if hang_at == "create_script":
                                gate.wait(timeout=5.0)
                            return _FakeScript()

                        def detach(self):
                            if hang_at == "detach":
                                gate.wait(timeout=5.0)

                    class _FakeDev:
                        def enumerate_processes(self):
                            if hang_at == "enumerate":
                                gate.wait(timeout=5.0)
                            return [types.SimpleNamespace(pid=101, name="com.example.ioshang")]

                        def spawn(self, _args):
                            if hang_at == "spawn":
                                gate.wait(timeout=5.0)
                            return 4242

                        def attach(self, _pid):
                            if hang_at == "attach":
                                gate.wait(timeout=5.0)
                            if hang_at == "attach_fallback_resume":
                                raise RuntimeError("transient attach failure")
                            return _FakeSession()

                        def resume(self, _pid):
                            if hang_at in ("resume", "attach_fallback_resume"):
                                gate.wait(timeout=5.0)

                    fake_frida = types.SimpleNamespace(
                        get_usb_device=lambda timeout=10: _FakeDev(),
                    )
                    cfg = {"paths": {"work": str(Path(td) / "work")}}
                    t0 = time.monotonic()
                    with mock.patch.dict(sys.modules, {"frida": fake_frida}), \
                         mock.patch.object(DI, "_SPAWN_TIMEOUT_SEC", 0.05), \
                         mock.patch.object(DI, "_ATTACH_TIMEOUT_SEC", 0.05), \
                         mock.patch.object(DI, "_LOAD_TIMEOUT_SEC", 0.05), \
                         mock.patch.object(DI, "_RESUME_TIMEOUT_SEC", 0.05), \
                         mock.patch.object(DI, "_DETACH_TIMEOUT_SEC", 0.05):
                        with self.assertRaises(C.StageFailure) as ctx:
                            DI.run_ios_dynamic(
                                [], pkg="com.example.ioshang", duration=0, cfg=cfg,
                                attach=(hang_at == "enumerate"),
                            )
                    elapsed = time.monotonic() - t0
                    self.assertLess(elapsed, 2.0, f"hang_at={hang_at} took {elapsed:.2f}s")
                    self.assertIn("did not return", str(ctx.exception.failures["com.example.ioshang"]))
                    findings_path = Path(td) / "work" / "com.example.ioshang" / "dynamic" / "findings.json"
                    self.assertTrue(findings_path.is_file(), f"missing findings.json for {hang_at}")
                    doc = C.read_json(findings_path)
                    rt = doc.get("runtime") or {}
                    self.assertTrue(rt.get("timed_out"))
                    if hang_at == "detach":
                        self.assertFalse(rt.get("detached"))
                    if hang_at in ("resume", "attach_fallback_resume"):
                        self.assertFalse(rt.get("resumed"))
                finally:
                    gate.set()

    @unittest.skipUnless(shutil.which("node"), "node runtime required for iOS Frida harness")
    def test_ios_ssl_boringssl_ambiguity_passive_and_block_reuse(self) -> None:
        node = shutil.which("node")
        assert node is not None
        bundle_unpin, _ = IOS.load_ios_scripts(opts={"unpin": True}, include_objc_bridge=False)
        bundle_passive, _ = IOS.load_ios_scripts(opts={"unpin": False}, include_objc_bridge=False)

        runner = r"""
const vm = require('vm');
function runCase(bundle, matches) {
  const emitted = [];
  const attaches = [];
  const ctx = {
    console,
    setTimeout: () => 0,
    clearTimeout: () => {},
    send: (msg) => emitted.push(msg),
    __opts: () => ({}),
    ptr: (v) => ({
      _v: v,
      isNull: () => v === 0,
      toInt32: () => Number(v),
      toString: () => '0x' + Number(v).toString(16),
    }),
    Process: {
      arch: 'arm64',
      findModuleByName: (name) => (name === 'Flutter' ? { name: 'Flutter', base: { _v: 0x1000 }, size: 4096, enumerateSymbols: () => [] } : null),
      enumerateModules: () => [],
    },
    Module: {
      findExportByName: () => null,
      enumerateSymbols: () => [],
    },
    Memory: {
      scanSync: () => matches.map((a) => ({ address: { _v: a, toString: () => '0x' + a.toString(16) } })),
      writePointer: () => {},
      writeU32: () => {},
      readU32: () => 4,
      readUtf8String: () => '',
    },
    Interceptor: { attach: (addr, cb) => attaches.push({ addr, cb }) },
    ObjC: {
      available: true,
      Object: function (p) { return p; },
      Block: function (b) { return b; },
      classes: {
        NSURLCredential: { credentialForTrust_: (t) => ({ credFor: t }) },
        ConnDelegate: {
          $ownMethods: ['- connection:willSendRequestForAuthenticationChallenge:'],
          '- connection:willSendRequestForAuthenticationChallenge:': { implementation: { sym: 'conn.challenge' } },
        },
        NSURLSession: {
          '- dataTaskWithRequest:completionHandler:': { implementation: { sym: 'sess.dataTask' } },
        },
        LAContext: {
          '- evaluatePolicy:localizedReason:reply:': { implementation: { sym: 'la.eval' } },
        },
      },
    },
  };
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(bundle, ctx);
  return { emitted, attaches };
}

// 1. Ambiguous arm64 BoringSSL matches with unpin=true attach 0 hooks.
const ambig = runCase(process.argv[1], [0x2000, 0x3000]);
const ambigEv = ambig.emitted.find((e) => e.hook === '_util' && e.data.module === 'Flutter');

// 2. Single arm64 match with unpin=false attaches 0 hooks and never emits native_ssl_hooked.
const passive = runCase(process.argv[2], [0x2000]);
const passiveEv = passive.emitted.find((e) => e.hook === '_util' && e.data.module === 'Flutter');

// 2b. Single arm64 match with unpin=true attaches exactly 1 hook and emits native_ssl_hooked.
const single = runCase(process.argv[1], [0x2000]);
const singleEv = single.emitted.find((e) => e.hook === '_util' && e.data.module === 'Flutter');

// 3. NSURLConnection.challenge ignores non-ServerTrust auth methods.
const connAttach = ambig.attaches.find((a) => a.addr && a.addr.sym === 'conn.challenge');
const senderCalled = [];
connAttach.cb.onEnter([
  null, null, null,
  {
    protectionSpace: () => ({
      host: () => 'auth.example',
      authenticationMethod: () => 'NSURLAuthenticationMethodHTTPBasic',
      serverTrust: () => ({ st: 1 }),
    }),
    sender: () => ({ useCredential_forAuthenticationChallenge_: () => senderCalled.push(1) }),
  },
]);

// 4. Reused block pointer with a different origImpl is wrapped again (network + auth).
const dataAttach = ambig.attaches.find((a) => a.addr && a.addr.sym === 'sess.dataTask');
const blkNet1 = { isNull: () => false, toString: () => '0xabc', implementation: function firstNet() { return 1; } };
const blkNet2 = { isNull: () => false, toString: () => '0xabc', implementation: function secondNet() { return 2; } };
dataAttach.cb.onEnter([null, null, { URL: () => ({ absoluteString: () => 'https://example.com' }) }, blkNet1]);
dataAttach.cb.onEnter([null, null, { URL: () => ({ absoluteString: () => 'https://example.com' }) }, blkNet2]);

const laAttach = ambig.attaches.find((a) => a.addr && a.addr.sym === 'la.eval');
const blkLa1 = { isNull: () => false, toString: () => '0xdef', implementation: function firstReply() { return 1; } };
const blkLa2 = { isNull: () => false, toString: () => '0xdef', implementation: function secondReply() { return 2; } };
laAttach.cb.onEnter([null, null, { toInt32: () => 1 }, { toString: () => 'reason' }, blkLa1]);
laAttach.cb.onEnter([null, null, { toInt32: () => 1 }, { toString: () => 'reason' }, blkLa2]);

// 5. Real-Frida ObjC.Block invoke-pointer semantics (getter always returns native stub,
// handle.add(16).readPointer().strip() exposes the installed invoke address, and repeat
// live hits skip calling the expensive implementation getter altogether).
const blockStore = { '0xface': { invoke: '0x1111', wraps: 0, getterCalls: 0, offsets: [] } };
function makeFridaBlock(p) {
  const st = blockStore[String(p)];
  return {
    handle: {
      add: (off) => {
        st.offsets.push(off);
        return {
          readPointer: () => ({
            isNull: () => false,
            strip: () => ({ toString: () => st.invoke }),
            toString: () => st.invoke + '_pac',
          }),
        };
      },
    },
    get implementation() {
      st.getterCalls += 1;
      return function () { return 'native'; };
    },
    set implementation(_fn) {
      st.wraps += 1;
      st.invoke = '0x999' + st.wraps;
    },
  };
}
const fridaCtx = {
  console, setTimeout: () => 0, clearTimeout: () => {},
  send: () => {}, __opts: () => ({ unpin: false }),
  ptr: (v) => ({ _v: v, isNull: () => v === 0, toInt32: () => Number(v), toString: () => '0x' + Number(v).toString(16) }),
  Process: { arch: 'arm64', pointerSize: 8, findModuleByName: () => null, enumerateModules: () => [] },
  Module: { findExportByName: () => null, enumerateSymbols: () => [] },
  Interceptor: { attach: (addr, cb) => fridaAttaches.push({ addr, cb }) },
  ObjC: {
    available: true,
    Object: function (p) { return p; },
    Block: makeFridaBlock,
    classes: {
      NSURLSession: { '- dataTaskWithRequest:completionHandler:': { implementation: { sym: 'f.dataTask' } } },
      LAContext: { '- evaluatePolicy:localizedReason:reply:': { implementation: { sym: 'f.la' } } },
    },
  },
};
const fridaAttaches = [];
fridaCtx.globalThis = fridaCtx;
vm.createContext(fridaCtx);
vm.runInContext(process.argv[2], fridaCtx);
const fData = fridaAttaches.find((a) => a.addr && a.addr.sym === 'f.dataTask');
const facePtr = { isNull: () => false, toString: () => '0xface' };
fData.cb.onEnter([null, null, { URL: () => ({ absoluteString: () => 'https://example.com' }) }, facePtr]);
// Same live block: invoke pointer matches installed wrapper -> must NOT double-wrap.
fData.cb.onEnter([null, null, { URL: () => ({ absoluteString: () => 'https://example.com' }) }, facePtr]);
const wrapsWhileLive = blockStore['0xface'].wraps;
const getterCallsWhileLive = blockStore['0xface'].getterCalls;
// Reallocated block at same pointer with a new invoke pointer -> MUST wrap again.
blockStore['0xface'].invoke = '0x2222';
fData.cb.onEnter([null, null, { URL: () => ({ absoluteString: () => 'https://example.com' }) }, facePtr]);
const wrapsAfterReuse = blockStore['0xface'].wraps;

// 6. Memory.scanSync throwing yields pattern_scan_error without misleading match_count.
const scanErrEmitted = [];
const scanErrCtx = {
  console, setTimeout: () => 0, clearTimeout: () => {},
  send: (msg) => scanErrEmitted.push(msg),
  __opts: () => ({}),
  ptr: (v) => ({ _v: v, isNull: () => v === 0, toInt32: () => Number(v), toString: () => '0x' + Number(v).toString(16) }),
  Process: {
    arch: 'arm64',
    findModuleByName: (name) => (name === 'Flutter' ? { name: 'Flutter', base: { _v: 0x1000 }, size: 4096, enumerateSymbols: () => [] } : null),
    enumerateModules: () => [],
  },
  Module: { findExportByName: () => null, enumerateSymbols: () => [] },
  Memory: { scanSync: () => { throw new Error('guard page'); } },
  Interceptor: { attach: () => {} },
  ObjC: { available: true, Object: function (p) { return p; }, Block: function (b) { return b; }, classes: {} },
};
scanErrCtx.globalThis = scanErrCtx;
vm.createContext(scanErrCtx);
vm.runInContext(process.argv[1], scanErrCtx);
const scanErrEv = scanErrEmitted.find((e) => e.hook === '_util' && e.data.module === 'Flutter');

console.log(JSON.stringify({
  ambigEv: ambigEv && ambigEv.data,
  ambigPatternAttaches: ambig.attaches.filter((a) => a.addr && (a.addr._v === 0x2000 || a.addr._v === 0x3000)).length,
  passiveEv: passiveEv && passiveEv.data,
  passivePatternAttaches: passive.attaches.filter((a) => a.addr && a.addr._v === 0x2000).length,
  singleEv: singleEv && singleEv.data,
  singlePatternAttaches: single.attaches.filter((a) => a.addr && a.addr._v === 0x2000).length,
  connBypassed: senderCalled.length,
  connEvents: ambig.emitted.filter((e) => e.data && String(e.data.event || '').indexOf('NSURLConnection.challenge') === 0).length,
  netWrappedBoth: !!(blkNet1.__secAuditWrapped && blkNet2.__secAuditWrapped),
  laWrappedBoth: !!(blkLa1.__secAuditWrapped && blkLa2.__secAuditWrapped),
  wrapsWhileLive,
  getterCallsWhileLive,
  wrapsAfterReuse,
  scanOffsets: blockStore['0xface'].offsets,
  scanErrEv: scanErrEv && scanErrEv.data,
}));
"""
        res = subprocess.run([node, "-e", runner, bundle_unpin, bundle_passive], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"node failed:\n{res.stdout}\n{res.stderr}")
        out = json.loads(res.stdout)
        self.assertEqual(out["ambigEv"]["event"], "native_ssl_hook_unavailable")
        self.assertEqual(out["ambigEv"]["reason"], "ambiguous_pattern_match")
        self.assertEqual(out["ambigEv"]["match_count"], 2)
        self.assertEqual(out["ambigPatternAttaches"], 0)
        self.assertEqual(out["passiveEv"]["event"], "native_ssl_hook_unavailable")
        self.assertEqual(out["passiveEv"]["reason"], "stripped_symbols_unpin_disabled")
        self.assertNotIn("match_count", out["passiveEv"])
        self.assertEqual(out["passivePatternAttaches"], 0)
        self.assertEqual(out["singleEv"]["event"], "native_ssl_hooked")
        self.assertEqual(out["singlePatternAttaches"], 1)
        self.assertEqual(out["connBypassed"], 0)
        self.assertEqual(out["connEvents"], 0)
        self.assertTrue(out["netWrappedBoth"])
        self.assertTrue(out["laWrappedBoth"])
        self.assertEqual(out["wrapsWhileLive"], 1)
        self.assertEqual(out["getterCallsWhileLive"], 1)
        self.assertEqual(out["wrapsAfterReuse"], 2)
        self.assertTrue(all(o == 16 for o in out["scanOffsets"]))
        self.assertEqual(out["scanErrEv"]["event"], "native_ssl_hook_unavailable")
        self.assertEqual(out["scanErrEv"]["reason"], "pattern_scan_error")
        self.assertNotIn("match_count", out["scanErrEv"])
