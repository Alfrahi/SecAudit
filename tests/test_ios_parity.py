"""Unit & integration tests for opt-in iOS parity (.ipa, Info.plist, Mach-O, Entitlements, Frida)."""
from __future__ import annotations

import json
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C  # noqa: E402
from lib import dynamic as D  # noqa: E402
from lib import ios as IOS  # noqa: E402
from lib import report as R  # noqa: E402
from lib import schema as SC  # noqa: E402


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
        strtab = b"\x00" + b"\x00".join(s.encode("ascii") for s in symbols) + b"\x00"
        cmds_meta.append(("sym", strtab))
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
            symoff = cursor
            nlist_table = b"\x00" * (16 * len(symbols))
            tail_blobs.extend(nlist_table)
            cursor += len(nlist_table)
            stroff = cursor
            strsize = len(blob)
            tail_blobs.extend(blob)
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

            # Android default behavior: zero APKs in apks/ returns exit 1 even when .ipa sits in apks/
            proc_android_default = subprocess.run(
                [str(ROOT / "sec-audit"), "inventory", "--config", str(cfg_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_android_default.returncode, 1)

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


class TestIosFridaHooks(unittest.TestCase):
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
                "DYN-IOS-NET-CLEARTEXT",
                "DYN-IOS-SSL-OBS",
                "DYN-IOS-SSL-UNPIN",
                "DYN-IOS-AUTH-BIOMETRIC",
                "DYN-IOS-WEBVIEW",
                "DYN-IOS-PRIV-CLIPBOARD",
                "DYN-IOS-LOG-SENSITIVE",
            },
        )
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
        for ev, (raw_c, norm_c, exp_sev) in zip(kc_events[:7], expected_pdmn_sevs):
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


if __name__ == "__main__":
    unittest.main()
