"""Unit tests for bounded offline cross-platform static extractors & coverage accounting."""
from __future__ import annotations

import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C  # noqa: E402
from lib import coverage_engine as CE  # noqa: E402
from lib import masvs_taxonomy as MT  # noqa: E402
from lib import report as R  # noqa: E402
from lib import rules_code as RC  # noqa: E402
from lib import schema as SC  # noqa: E402
from lib import static as S  # noqa: E402
from lib import static_crossplatform as SX  # noqa: E402


def _make_hermes_blob(strings: list[str], *, version: int = 96) -> bytes:
    header = bytearray(b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f" + struct.pack("<I", version) + b"\x00" * 52)
    payload = b"\x00".join(s.encode("ascii") for s in strings) + b"\x00"
    total_len = len(header) + len(payload)
    struct.pack_into("<I", header, 32, total_len)
    return bytes(header) + payload


def _make_il2cpp_metadata(strings: list[str], *, version: int = 29) -> bytes:
    # Realistic 264-byte global-metadata header prefix before string literal pool
    header = b"\xaf\x1b\xb1\xfa" + struct.pack("<i", version) + b"\x00" * 256
    payload = b"\x00".join(s.encode("ascii") for s in strings) + b"\x00"
    return header + payload


class TestCrossPlatformExtractors(unittest.TestCase):
    def test_plain_java_apk_is_noop_and_keeps_coverage_absent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ap = Path(tmp) / "apktool"
            (ap / "res" / "values").mkdir(parents=True)
            (ap / "res" / "values" / "strings.xml").write_text("<resources/>", encoding="utf-8")
            cov: dict = {"notes": []}
            fw = S.detect_framework(ap)
            self.assertFalse(fw["opaque"])
            findings = S.scan_crossplatform(ap, framework=fw, coverage=cov)
            self.assertEqual(findings, [])
            self.assertNotIn("crossplatform_scan", cov)
            self.assertEqual(cov["notes"], [])

    def test_react_native_js_bundle_cleartext_asyncstorage_and_secret_redaction(self) -> None:
        fake_stripe = "sk_live_" + "51H9xYzAbCdEfGhIjKlMnOpQrStUvWx"
        fake_pass = "Sup3rS3cretP@sswordValue99"
        with tempfile.TemporaryDirectory() as tmp:
            ap = Path(tmp) / "apktool"
            (ap / "assets").mkdir(parents=True)
            bundle = ap / "assets" / "index.android.bundle"
            bundle.write_text(
                "\n".join([
                    'const API_BASE = "http://api.insecure-mobile.test/v1";',
                    f'const STRIPE_SECRET = "{fake_stripe}";',
                    f'const billingPassword = "{fake_pass}";',
                    'await AsyncStorage.setItem("user_auth_token", tok);',
                    'const localOnly = "http://localhost:8081/status";',
                ]),
                encoding="utf-8",
            )
            cov: dict = {"notes": []}
            fw = S.detect_framework(ap)
            self.assertEqual(fw["name"], "react-native")
            findings = S.scan_crossplatform(ap, framework=fw, coverage=cov)
            by_id = {f.rule_id: f for f in findings}

            self.assertIn("XPLAT-RN-CLEARTEXT", by_id)
            self.assertIn("http://api.insecure-mobile.test/v1", by_id["XPLAT-RN-CLEARTEXT"].evidence)
            self.assertNotIn("localhost:8081", by_id["XPLAT-RN-CLEARTEXT"].evidence)

            self.assertIn("XPLAT-RN-ASYNCSTORAGE", by_id)
            self.assertEqual(by_id["XPLAT-RN-ASYNCSTORAGE"].severity, "medium")

            secret_findings = [f for f in findings if f.rule_id == "XPLAT-RN-SECRET"]
            self.assertGreaterEqual(len(secret_findings), 2)
            joined = json.dumps([f.as_dict() for f in secret_findings])
            self.assertNotIn(fake_stripe, joined)
            self.assertNotIn(fake_pass, joined)

            xp = cov["crossplatform_scan"]
            self.assertEqual(xp["framework"], "react-native")
            self.assertGreater(xp["text_scanned_bytes"], 0)
            self.assertEqual(xp["opaque_bytes"], 0)
            self.assertEqual(xp["skipped_cap_bytes"], 0)

            for f in findings:
                adapted = SC.adapt_finding(f.as_dict())
                self.assertEqual(adapted.rule_id, f.rule_id)

    def test_hermes_bytecode_header_and_string_table(self) -> None:
        fake_gh = "ghp_" + "AbCdEf1234567890GhIjKlMnOpQrStUvWx12"
        with tempfile.TemporaryDirectory() as tmp:
            ap = Path(tmp) / "apktool"
            (ap / "assets").mkdir(parents=True)
            bundle = ap / "assets" / "index.android.bundle"
            bundle.write_bytes(
                _make_hermes_blob(
                    [
                        "http://hermes-api.invalid/graphql",
                        fake_gh,
                        'AsyncStorage.setItem("session_jwt", x)',
                    ],
                    version=96,
                )
            )
            cov: dict = {"notes": []}
            fw = S.detect_framework(ap)
            findings = S.scan_crossplatform(ap, framework=fw, coverage=cov)
            ids = {f.rule_id for f in findings}
            self.assertIn("XPLAT-RN-HERMES", ids)
            self.assertIn("XPLAT-RN-CLEARTEXT", ids)
            self.assertIn("XPLAT-RN-SECRET", ids)
            self.assertIn("XPLAT-RN-ASYNCSTORAGE", ids)

            hermes_f = next(f for f in findings if f.rule_id == "XPLAT-RN-HERMES")
            self.assertEqual(hermes_f.extra["hermes_version"], 96)
            self.assertEqual(hermes_f.severity, "info")

            cleartext_f = next(f for f in findings if f.rule_id == "XPLAT-RN-CLEARTEXT")
            self.assertEqual(cleartext_f.confidence, "potential")

            sec_json = json.dumps([f.as_dict() for f in findings])
            self.assertNotIn(fake_gh, sec_json)

            xp = cov["crossplatform_scan"]
            self.assertGreater(xp["binary_strings_scanned_bytes"], 0)
            self.assertGreater(xp["opaque_bytes"], 0)

    def test_flutter_snapshot_and_boringssl_metadata(self) -> None:
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        with tempfile.TemporaryDirectory() as tmp:
            ap = Path(tmp) / "apktool"
            (ap / "lib" / "arm64-v8a").mkdir(parents=True)
            (ap / "lib" / "arm64-v8a" / "libflutter.so").write_bytes(
                b"\x7fELF\x02\x01\x01\x00" + b"BoringSSL\x00flutter/engine\x00"
            )
            (ap / "lib" / "arm64-v8a" / "libapp.so").write_bytes(
                b"\x7fELF\x02\x01\x01\x00"
                + b"\x00http://api.flutter-app.invalid/payments\x00"
                + f"\x00{fake_aws}\x00".encode("ascii")
            )
            cov: dict = {"notes": []}
            fw = S.detect_framework(ap)
            self.assertEqual(fw["name"], "flutter")
            findings = S.scan_crossplatform(ap, framework=fw, coverage=cov)
            ids = {f.rule_id for f in findings}
            self.assertIn("XPLAT-FLUTTER-METADATA", ids)
            self.assertIn("XPLAT-FLUTTER-CLEARTEXT", ids)
            self.assertIn("XPLAT-FLUTTER-SECRET", ids)

            meta_f = next(f for f in findings if f.rule_id == "XPLAT-FLUTTER-METADATA")
            self.assertIn("BoringSSL", meta_f.evidence)
            cleartext_f = next(f for f in findings if f.rule_id == "XPLAT-FLUTTER-CLEARTEXT")
            self.assertEqual(cleartext_f.confidence, "potential")

            dumped = json.dumps([f.as_dict() for f in findings])
            self.assertNotIn(fake_aws, dumped)

    def test_unity_il2cpp_and_xamarin_extractors_and_byte_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ap = Path(tmp) / "apktool"
            meta_path = ap / "assets" / "bin" / "Data" / "Managed" / "Metadata" / "global-metadata.dat"
            meta_path.parent.mkdir(parents=True)
            meta_path.write_bytes(
                _make_il2cpp_metadata(["http://telemetry.game-backend.invalid/ingest"], version=29)
                + b"A" * 10000
            )
            (ap / "lib" / "arm64-v8a").mkdir(parents=True)
            (ap / "lib" / "arm64-v8a" / "libil2cpp.so").write_bytes(b"\x7fELF" + b"\x00" * 5000)

            cfg = C.as_config({"scan": {"crossplatform": {"max_file_bytes": 4096, "max_total_bytes": 6000}}})
            cov: dict = {"notes": []}
            fw = S.detect_framework(ap)
            self.assertEqual(fw["name"], "unity")
            findings = S.scan_crossplatform(ap, framework=fw, cfg=cfg, coverage=cov)
            ids = {f.rule_id for f in findings}
            self.assertIn("XPLAT-UNITY-IL2CPP", ids)
            self.assertIn("XPLAT-UNITY-CLEARTEXT", ids)
            xp = cov["crossplatform_scan"]
            meta_sz = meta_path.stat().st_size
            lib_sz = 5004
            expected_skipped = (meta_sz - 4096) + (lib_sz - (6000 - 4096))
            self.assertEqual(xp["binary_strings_scanned_bytes"], 6000)
            self.assertEqual(xp["skipped_cap_bytes"], expected_skipped)
            self.assertEqual(xp["total_bytes"], meta_sz + lib_sz)

        with tempfile.TemporaryDirectory() as tmp:
            ap = Path(tmp) / "apktool"
            (ap / "assemblies").mkdir(parents=True)
            (ap / "assemblies" / "assemblies.blob").write_bytes(b"XABA\x01\x00\x00\x00" + b"\x00" * 32)
            # 260 BCL assemblies + small cap: must NOT starve ZUserApp.dll or exhaust budget
            for i in range(260):
                (ap / "assemblies" / f"System.Mod{i:03d}.dll").write_bytes(b"MZ" + b"\x00" * 1024)
            (ap / "assemblies" / "ZUserApp.dll").write_bytes(
                b"MZ\x90\x00\x00http://xamarin-api.invalid/v2\x00http://1.2.3.4/ip-api\x00"
            )
            cfg_x = C.as_config({"scan": {"crossplatform": {"max_file_bytes": 4096, "max_total_bytes": 4096}}})
            cov_x: dict = {"notes": []}
            fw_x = S.detect_framework(ap)
            findings_x = S.scan_crossplatform(ap, framework=fw_x, cfg=cfg_x, coverage=cov_x)
            ids_x = {f.rule_id for f in findings_x}
            self.assertIn("XPLAT-XAMARIN-ASSEMBLIES", ids_x)
            self.assertIn("XPLAT-XAMARIN-CLEARTEXT", ids_x)
            clear_x = next(f for f in findings_x if f.rule_id == "XPLAT-XAMARIN-CLEARTEXT")
            self.assertIn("http://xamarin-api.invalid/v2", clear_x.evidence)
            self.assertIn("http://1.2.3.4/ip-api", clear_x.evidence)

    def test_crossplatform_coverage_surfaces_in_coverage_engine_and_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = C.as_config({
                "paths": {"work": str(root / "work"), "reports": str(root / "reports")},
                "report": {"stale_after_days": 30},
            })
            pkg = "com.example.xplat"
            wd = root / "work" / pkg
            wd.mkdir(parents=True)
            xplat_cov = {
                "framework": "react_native",
                "artifacts_found": 1,
                "artifacts_scanned": 1,
                "total_bytes": 1024,
                "text_scanned_bytes": 256,
                "binary_strings_scanned_bytes": 768,
                "opaque_bytes": 1024,
                "skipped_cap_bytes": 0,
                "decompressed_bytes": 0,
                "decompression_truncated": False,
                "extraction_depth": {
                    "max": "api-usage",
                    "by_kind": {"rn_bundle": "api-usage"},
                    "control_data_flow": "not_performed",
                    "vocabulary": ["fingerprint", "strings/config", "api-usage", "control/data-flow"],
                },
            }
            C.write_json(wd / "inventory.json", {
                "package": pkg,
                "sha256": "deadbeef" * 8,
                "framework": {"name": "react_native", "language": "JavaScript", "opaque": True, "evidence": ["assets/index.android.bundle"]},
            })
            C.write_json(wd / "static.json", {
                "package": pkg,
                "framework": {"name": "react_native", "language": "JavaScript", "opaque": True, "evidence": ["assets/index.android.bundle"]},
                "coverage": {
                    "code_engine": "jadx",
                    "crossplatform_scan": xplat_cov,
                    "notes": ["cross-platform assets (react_native): 1/1 artifact(s), text=256B, binary_strings=768B, opaque=1024B, cap_skipped=0B"],
                },
                "findings": [],
            })

            cov_doc = CE.evaluate_coverage(wd, [], package=pkg)
            self.assertIn("crossplatform", cov_doc)
            self.assertEqual(cov_doc["crossplatform"]["opaque_bytes"], 1024)
            self.assertEqual(cov_doc["crossplatform"]["extraction_depth"]["max"], "api-usage")

            apk = root / "dummy.apk"
            apk.write_bytes(b"PK\x03\x04")
            (wd / "apk.path").write_text(str(apk), encoding="utf-8")
            res = R.render_app(apk, cfg=cfg, fmt="markdown")
            md = res.path.read_text(encoding="utf-8")
            self.assertIn("Coverage note (cross-platform static)", md)
            self.assertIn("opaque=1024B", md)
            # Published extraction depth and the unclaimed ceiling are visible
            self.assertIn("extraction_depth=api-usage (control/data-flow: not_performed)", md)
            self.assertIn("depth=api-usage", md)
            self.assertIn("Static coverage limitation: cross-platform assets (react_native)", md)


def _compress_lz4_literals_only(raw: bytes) -> bytes:
    """Encode ``raw`` as a valid literal-only raw LZ4 block."""
    n = len(raw)
    if n < 15:
        return bytes([n << 4]) + raw
    out = bytearray([0xF0])
    rem = n - 15
    while rem >= 255:
        out.append(255)
        rem -= 255
    out.append(rem)
    out.extend(raw)
    return bytes(out)


def _make_xalz(raw: bytes, *, desc_idx: int = 1, payload: bytes | None = None) -> bytes:
    comp = payload if payload is not None else _compress_lz4_literals_only(raw)
    return b"XALZ" + struct.pack("<II", desc_idx, len(raw)) + comp


def _encode_compressed_uint(val: int) -> bytes:
    if val <= 0x7F:
        return bytes([val])
    if val <= 0x3FFF:
        return struct.pack(">H", val | 0x8000)
    return struct.pack(">I", val | 0xC0000000)


def _make_dotnet_pe_with_us(
    user_strings: list[str],
    *,
    module_name: str = "",
    ascii_extras: tuple[str, ...] = (),
) -> bytes:
    """Build a minimal MZ+BSJB .NET PE binary with optional #~ Module name and #US heap."""
    us_buf = bytearray(b"\x00")
    for s in user_strings:
        encoded = s.encode("utf-16-le") + b"\x00"
        us_buf.extend(_encode_compressed_uint(len(encoded)))
        us_buf.extend(encoded)

    str_heap = bytearray(b"\x00")
    mod_idx = 0
    if module_name:
        mod_idx = len(str_heap)
        str_heap.extend(module_name.encode("utf-8") + b"\x00")

    streams: list[tuple[str, bytes]] = []
    if module_name:
        # Minimal #~ tables header: only Module table (bit 0) valid, 1 row.
        tbl_hdr = bytearray(24)
        tbl_hdr[6] = 0x00  # 2-byte heap indices
        struct.pack_into("<Q", tbl_hdr, 8, 1)  # Valid bit 0 = Module
        tbl_hdr.extend(struct.pack("<I", 1))  # 1 Module row
        # Module row: Generation(2), Name(2), Mvid(2), EncId(2), EncBaseId(2)
        tbl_hdr.extend(struct.pack("<HHHHH", 0, mod_idx, 0, 0, 0))
        streams.append(("#~", bytes(tbl_hdr)))
        streams.append(("#Strings", bytes(str_heap)))
    streams.append(("#US", bytes(us_buf)))

    ver_str = b"v4.0.30319\x00\x00"  # 12 bytes, 4-byte aligned
    bsjb_prefix = b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(ver_str)) + ver_str + struct.pack("<HH", 0, len(streams))
    hdr_entries_size = 0
    for name, _ in streams:
        name_len = len(name.encode("ascii")) + 1
        hdr_entries_size += 8 + ((name_len + 3) & ~3)

    data_cursor = len(bsjb_prefix) + hdr_entries_size
    stream_headers = bytearray()
    stream_payloads = bytearray()
    for name, sdata in streams:
        stream_headers.extend(struct.pack("<II", data_cursor, len(sdata)))
        raw_name = name.encode("ascii") + b"\x00"
        pad = (-len(raw_name)) & 3
        stream_headers.extend(raw_name + b"\x00" * pad)
        stream_payloads.extend(sdata)
        data_cursor += len(sdata)

    bsjb = bsjb_prefix + bytes(stream_headers) + bytes(stream_payloads)
    tail = b"\x00" + b"\x00".join(s.encode("ascii") for s in ascii_extras) + b"\x00" if ascii_extras else b""
    return b"MZ" + b"\x00" * 62 + bsjb + tail


def _make_xaba_blob(
    entries: list[bytes],
    *,
    store_id: int = 0x12345678,
    global_count: int = 0,
) -> bytes:
    """Build a synthetic Xamarin/MAUI XABA blob header + entry table + payloads."""
    header = b"XABA" + struct.pack("<4I", 1, len(entries), global_count, store_id)
    table_size = len(entries) * 24
    offset = len(header) + table_size
    table = bytearray()
    body = bytearray()
    for data in entries:
        table.extend(struct.pack("<6I", offset, len(data), 0, 0, 0, 0))
        body.extend(data)
        offset += len(data)
    return header + bytes(table) + bytes(body)


class TestCordovaAndCapacitorExtraction(unittest.TestCase):
    """Tests for Cordova & Capacitor config and web-asset static analyzers."""

    def test_cordova_config_and_www_assets_findings_and_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            xml_dir = root / "res" / "xml"
            www_dir = root / "assets" / "www"
            (www_dir / "js").mkdir(parents=True)
            (www_dir / "node_modules" / "evil-dep").mkdir(parents=True)
            xml_dir.mkdir(parents=True)

            (xml_dir / "config.xml").write_text(
                """<?xml version='1.0' encoding='utf-8'?>
<widget id="com.example.cordova" version="1.0.0" xmlns="http://www.w3.org/ns/widgets">
  <name>DemoCordova</name>
  <content src="http://staging.cordova-demo.test:8080/index.html" />
  <access origin="*" />
  <access origin="http://legacy.cordova-demo.test" />
  <allow-navigation href="http://*/*" />
  <allow-intent href="sms:*" />
  <preference name="AndroidInsecureFileModeEnabled" value="true" />
  <preference name="cleartextTrafficPermitted" value="true" />
  <feature name="Cleartext">
    <param name="android-package" value="com.example.CordovaHttpCleartextPlugin" />
  </feature>
</widget>
""",
                encoding="utf-8",
            )
            (www_dir / "js" / "app.js").write_text(
                'const endpoint = "http://api.cordova-demo.test/v2/auth";\n'
                'const api_key = "CordovaTopSecretValue_99";\n'
                'const slackTok = "xoxb-1234567890abcd";\n'
                'localStorage.setItem("auth_token", userJwt);\n',
                encoding="utf-8",
            )
            # Noise directories/files that must be skipped cleanly
            (www_dir / "node_modules" / "evil-dep" / "index.js").write_text(
                'const u = "http://ignored-node-modules.test/v1";\n'
                'const api_secret = "ShouldBeSkippedNodeModSecret1";\n',
                encoding="utf-8",
            )
            (www_dir / "js" / "jquery.min.js").write_text(
                'const u = "http://ignored-vendor-jquery.test/v1";\n',
                encoding="utf-8",
            )
            (www_dir / "js" / "app.js.map").write_text(
                '{"sourcesContent":["http://ignored-sourcemap.test/v1"]}',
                encoding="utf-8",
            )

            cov: dict = {}
            fw = {"name": "cordova", "language": "JavaScript", "opaque": True, "evidence": ["assets/www/cordova.js"]}
            findings = SX.scan_crossplatform(root, framework=fw, coverage=cov)
            by_id: dict[str, list] = {}
            for f in findings:
                by_id.setdefault(f.rule_id, []).append(f)

            self.assertIn("XPLAT-CORDOVA-CONFIG", by_id)
            cfg_f = by_id["XPLAT-CORDOVA-CONFIG"][0]
            cfg_ev = cfg_f.evidence
            cfg_issues = " ".join(cfg_f.extra.get("issues", []))
            self.assertIn("access origin='*'", cfg_ev)
            self.assertIn("allow-navigation", cfg_ev)
            self.assertIn("AndroidInsecureFileModeEnabled", cfg_ev)
            self.assertIn("cleartext", cfg_issues.lower())

            self.assertIn("XPLAT-CORDOVA-CLEARTEXT", by_id)
            clear_ev = " ".join(f.evidence for f in by_id["XPLAT-CORDOVA-CLEARTEXT"])
            self.assertIn("http://api.cordova-demo.test/v2/auth", clear_ev)
            self.assertNotIn("ignored-node-modules.test", clear_ev)
            self.assertNotIn("ignored-vendor-jquery.test", clear_ev)
            self.assertNotIn("ignored-sourcemap.test", clear_ev)

            self.assertIn("XPLAT-CORDOVA-SECRET", by_id)
            for sf in by_id["XPLAT-CORDOVA-SECRET"]:
                self.assertNotIn("CordovaTopSecretValue_99", sf.evidence)
                self.assertNotIn("xoxb-1234567890abcd", sf.evidence)
                self.assertNotIn("ShouldBeSkippedNodeModSecret1", sf.evidence)

            self.assertIn("XPLAT-CORDOVA-STORAGE", by_id)
            self.assertIn("auth_token", by_id["XPLAT-CORDOVA-STORAGE"][0].evidence)
            self.assertIn("crossplatform_scan", cov)
            self.assertGreater(cov["crossplatform_scan"]["scanned_bytes"], 0)

    def test_cordova_clean_config_and_unrelated_xml_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            # Non-Cordova Android PreferenceScreen in res/xml/config.xml must NOT fire
            (xml_dir / "config.xml").write_text(
                '<PreferenceScreen xmlns:android="http://schemas.android.com/apk/res/android">'
                '<SwitchPreference android:key="enable" android:title="On" />'
                "</PreferenceScreen>",
                encoding="utf-8",
            )
            self.assertFalse(SX._is_cordova_config_xml(xml_dir / "config.xml", root))
            findings = SX.scan_crossplatform(root, framework={"name": "native", "opaque": False})
            self.assertEqual([f for f in findings if f.rule_id == "XPLAT-CORDOVA-CONFIG"], [])

            # Clean Cordova <widget> with HTTPS and localhost only
            (xml_dir / "config.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<widget id="com.example.clean" xmlns="http://www.w3.org/ns/widgets">\n'
                '  <content src="index.html" />\n'
                '  <access origin="https://api.clean-cordova.example" />\n'
                '  <allow-navigation href="http://localhost/*" />\n'
                '  <preference name="AndroidInsecureFileModeEnabled" value="false" />\n'
                "</widget>\n",
                encoding="utf-8",
            )
            fw = {"name": "cordova", "language": "JavaScript", "opaque": True, "evidence": ["res/xml/config.xml"]}
            findings_clean = SX.scan_crossplatform(root, framework=fw)
            self.assertEqual([f for f in findings_clean if f.rule_id == "XPLAT-CORDOVA-CONFIG"], [])

    def test_capacitor_config_and_public_assets_findings_and_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pub_dir = root / "assets" / "public"
            (pub_dir / "assets").mkdir(parents=True)
            (pub_dir / "node_modules" / "x").mkdir(parents=True)

            (root / "assets" / "capacitor.config.json").write_text(
                json.dumps({
                    "appId": "com.example.cap",
                    "server": {
                        "url": "http://192.168.10.25:8100",
                        "cleartext": True,
                        "androidScheme": "http",
                        "allowNavigation": ["*", "http://dev.cap-demo.test"],
                    },
                    "android": {
                        "allowMixedContent": True,
                        "webContentsDebuggingEnabled": True,
                    },
                }),
                encoding="utf-8",
            )
            (pub_dir / "main.js").write_text(
                'const url = "http://api.cap-demo.test/graphql";\n'
                'const client_secret = "CapRawSecretToken_8812";\n'
                'Preferences.set({ key: "refresh_token", value: rt });\n'
                'Preferences.set({ key: "ui_theme", value: "dark" });\n',
                encoding="utf-8",
            )
            (pub_dir / "node_modules" / "x" / "mod.js").write_text(
                'const bad = "http://ignored-cap-nodemod.test/api";',
                encoding="utf-8",
            )
            (pub_dir / "assets" / "bundle.js.map").write_text(
                'const bad = "http://ignored-cap-map.test/api";',
                encoding="utf-8",
            )

            cov: dict = {}
            fw = {"name": "capacitor", "language": "JavaScript", "opaque": True, "evidence": ["assets/capacitor.config.json"]}
            findings = SX.scan_crossplatform(root, framework=fw, coverage=cov)
            ids = {f.rule_id for f in findings}
            self.assertIn("XPLAT-CAPACITOR-CONFIG", ids)
            self.assertIn("XPLAT-CAPACITOR-CLEARTEXT", ids)
            self.assertIn("XPLAT-CAPACITOR-SECRET", ids)
            self.assertIn("XPLAT-CAPACITOR-STORAGE", ids)

            cap_cfg = [f for f in findings if f.rule_id == "XPLAT-CAPACITOR-CONFIG"]
            cfg_ev = " ".join(f.evidence for f in cap_cfg)
            cfg_issues = " ".join(i for f in cap_cfg for i in f.extra.get("issues", []))
            self.assertIn("cleartext=true", cfg_ev)
            self.assertIn('server.androidScheme="http"', cfg_ev)
            self.assertIn("allowMixedContent=true", cfg_issues)
            self.assertIn("webContentsDebuggingEnabled=true", cfg_issues)

            for f in findings:
                if f.rule_id == "XPLAT-CAPACITOR-SECRET":
                    self.assertNotIn("CapRawSecretToken_8812", f.evidence)
            storage_ev = " ".join(f.evidence for f in findings if f.rule_id == "XPLAT-CAPACITOR-STORAGE")
            self.assertIn("refresh_token", storage_ev)
            self.assertNotIn("ui_theme", storage_ev)

            # Clean Capacitor config emits no XPLAT-CAPACITOR-CONFIG
            (root / "assets" / "capacitor.config.json").write_text(
                json.dumps({
                    "appId": "com.example.cap.clean",
                    "server": {
                        "androidScheme": "https",
                        "cleartext": False,
                        "allowNavigation": ["api.example.com"],
                    },
                    "android": {"allowMixedContent": False, "webContentsDebuggingEnabled": False},
                }),
                encoding="utf-8",
            )
            (pub_dir / "main.js").write_text('console.log("ok");\n', encoding="utf-8")
            clean_findings = SX.scan_crossplatform(root, framework=fw)
            self.assertEqual([f for f in clean_findings if f.rule_id == "XPLAT-CAPACITOR-CONFIG"], [])


class TestXamarinXabaXalzAndUtf16Extraction(unittest.TestCase):
    """Tests for Xamarin/MAUI XABA unpacking, bounded LZ4 XALZ decoding, and UTF-16LE/#US extraction."""

    def test_lz4_block_matches_rle_and_long_literals_roundtrip(self):
        # 1) Long literal (>280 bytes so 255 length-extension loop triggers)
        long_raw = bytes((i % 251) + 1 for i in range(320))
        self.assertEqual(SX.lz4_decompress_block(_compress_lz4_literals_only(long_raw)), long_raw)

        # 2) Literals + back-reference match (4 literals "ABCD" + match offset=4 len=6 -> "ABCDABCDAB")
        # token = (4 << 4) | 2  -> 4 literals, match_len = 2 + 4 = 6
        with_match = bytes([0x42]) + b"ABCD" + struct.pack("<H", 4)
        self.assertEqual(SX.lz4_decompress_block(with_match), b"ABCDABCDAB")

        # 3) Overlapping RLE-style match (1 literal "Z" + match offset=1 len=5 -> "ZZZZZZ")
        rle_block = bytes([0x11]) + b"Z" + struct.pack("<H", 1)
        self.assertEqual(SX.lz4_decompress_block(rle_block), b"ZZZZZZ")

    def test_lz4_and_xalz_bomb_and_corruption_guards(self):
        # Decompression bomb via declared uncompressed size > max_out
        hdr_bomb = b"XALZ" + struct.pack("<II", 0, 1024 * 1024) + bytes([0x10]) + b"A"
        with self.assertRaises(ValueError):
            SX.decompress_xalz(hdr_bomb, max_out=4096)

        # Decompression bomb via repeated match exceeding max_out despite small input
        # token=(1<<4)|15, literal='A', offset=1, match extra=200 => wants 220 bytes
        bomb_block = bytes([0x1F]) + b"A" + struct.pack("<H", 1) + bytes([200])
        with self.assertRaises(ValueError):
            SX.lz4_decompress_block(bomb_block, max_out=64)

        # Invalid match offset (0 or > output size)
        with self.assertRaises(ValueError):
            SX.lz4_decompress_block(bytes([0x10]) + b"A" + struct.pack("<H", 0))
        with self.assertRaises(ValueError):
            SX.lz4_decompress_block(bytes([0x10]) + b"A" + struct.pack("<H", 99))

        # Truncated literal & wrong magic
        with self.assertRaises(ValueError):
            SX.lz4_decompress_block(bytes([0x50]) + b"AB")
        with self.assertRaises(ValueError):
            SX.decompress_xalz(b"BAD!" + b"\x00" * 16)

    def test_xaba_xalz_unpacking_us_heap_utf16le_and_bcl_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            asm_dir = root / "assemblies"
            asm_dir.mkdir(parents=True)

            # Entry 0: BCL assembly mapped in manifest -> must be skipped
            bcl_pe = _make_dotnet_pe_with_us(
                ["http://ignored-bcl-mono.example.test/v1"],
                module_name="Mono.Android.dll",
            )
            # Entry 1: User assembly in manifest, XALZ-compressed with #US UTF-16LE URL + secret
            user_pe_1 = _make_dotnet_pe_with_us(
                [
                    "http://maui-backend.example.test/api/orders",
                    'api_secret="MauiSecretToken_7766"',
                ],
                ascii_extras=("normalUserConfig",),
            )
            # Entry 2: No manifest entry, resolves Module name via BSJB #~ -> AppCore.dll + raw UTF-16LE URL
            raw_utf16_extra = b"http://raw-utf16.example.test/v2".decode("ascii").encode("utf-16-le") + b"\x00\x00"
            user_pe_2 = _make_dotnet_pe_with_us(
                ["SafeUserPrompt"],
                module_name="AppCore.dll",
            ) + raw_utf16_extra

            store_id = 0x11223344
            blob_bytes = _make_xaba_blob(
                [
                    _make_xalz(bcl_pe, desc_idx=0),
                    _make_xalz(user_pe_1, desc_idx=1),
                    _make_xalz(user_pe_2, desc_idx=2),
                ],
                store_id=store_id,
            )
            (asm_dir / "assemblies.blob").write_bytes(blob_bytes)
            (asm_dir / "assemblies.manifest").write_text(
                "Hash 32 Hash 64 Blob ID Blob idx Name\n"
                f"0x1111 0x2222 0x{store_id:08x} 0 Mono.Android\n"
                f"0x3333 0x4444 0x{store_id:08x} 1 MyMauiCustomerApp.dll\n",
                encoding="utf-8",
            )

            # Also include a standalone XALZ-compressed DLL file
            standalone_pe = _make_dotnet_pe_with_us(["http://standalone-xalz.example.test/health"])
            (asm_dir / "StandaloneXalz.dll").write_bytes(_make_xalz(standalone_pe, desc_idx=9))

            fw = {"name": "xamarin", "language": "C#", "opaque": True, "evidence": ["assemblies/assemblies.blob"]}
            cov: dict = {}
            findings = SX.scan_crossplatform(root, framework=fw, coverage=cov)

            by_id: dict[str, list] = {}
            for f in findings:
                by_id.setdefault(f.rule_id, []).append(f)

            self.assertIn("XPLAT-XAMARIN-ASSEMBLIES", by_id)
            blob_note = " ".join(f.evidence for f in by_id["XPLAT-XAMARIN-ASSEMBLIES"])
            self.assertIn("XALZ decompressed", blob_note)
            self.assertIn("1 BCL skipped", blob_note)

            self.assertIn("XPLAT-XAMARIN-CLEARTEXT", by_id)
            clear_ev = " ".join(f.evidence for f in by_id["XPLAT-XAMARIN-CLEARTEXT"])
            self.assertIn("http://maui-backend.example.test/api/orders", clear_ev)
            self.assertIn("http://raw-utf16.example.test/v2", clear_ev)
            self.assertIn("http://standalone-xalz.example.test/health", clear_ev)
            self.assertNotIn("ignored-bcl-mono.example.test", clear_ev)

            self.assertIn("XPLAT-XAMARIN-SECRET", by_id)
            for sf in by_id["XPLAT-XAMARIN-SECRET"]:
                self.assertNotIn("MauiSecretToken_7766", sf.evidence)

            # Corrupt standalone XALZ file falls back cleanly without raising
            (asm_dir / "CorruptXalz.dll").write_bytes(b"XALZ" + struct.pack("<II", 1, 50) + b"\xFF\xFF")
            fallback_findings = SX.scan_crossplatform(root, framework=fw)
            self.assertTrue(any(f.rule_id == "XPLAT-XAMARIN-ASSEMBLIES" for f in fallback_findings))


class TestChunkedBoundedStreamingAndParity(unittest.TestCase):
    """Tests for chunked streaming >16MB cap removal, safety guards, and rule parity."""

    def test_default_caps_raised_and_chunked_streaming_across_boundaries(self):
        self.assertEqual(SX.XPLAT_MAX_FILE_BYTES, 64 * 1024 * 1024)
        self.assertEqual(SX.XPLAT_MAX_TOTAL_BYTES, 128 * 1024 * 1024)
        self.assertEqual(SX.XPLAT_CHUNK_BYTES, 1024 * 1024)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            assets = root / "assets"
            lib_dir = root / "lib" / "arm64-v8a"
            assets.mkdir(parents=True)
            lib_dir.mkdir(parents=True)

            # Build a JS bundle exceeding multiple chunks (chunk_bytes=512) and cap (max_file_bytes=4096)
            # Place a cleartext URL right across byte offset 512 (boundary of chunk 0 & chunk 1),
            # and a second tail URL beyond the 4096-byte per-file scan budget.
            pad_a = "var _a = '" + ("x" * 490) + "';\n"
            boundary_line = 'const boundaryUrl = "http://chunk-boundary.example.test/v1";\n'
            pad_b = "// " + ("y" * 4200) + "\n"
            beyond_cap = 'const beyond = "http://beyond-cap.example.test/v9";\n'
            (assets / "index.android.bundle").write_text(pad_a + boundary_line + pad_b + beyond_cap, encoding="utf-8")

            # Also build a binary Hermes/Flutter file exceeding chunk_bytes=512 with straddling string
            bin_prefix = b"\x00" * 500
            bin_url = b"http://bin-chunk.example.test/v2\x00"
            bin_tail = b"\x00" * 5000
            (lib_dir / "libapp.so").write_bytes(bin_prefix + bin_url + bin_tail)

            cfg = {
                "scan": {
                    "crossplatform": {
                        "max_file_bytes": 4096,
                        "max_total_bytes": 16384,
                        "chunk_bytes": 512,
                    }
                }
            }
            cov: dict = {}
            fw = {"name": "react_native", "language": "JavaScript", "opaque": True, "evidence": ["assets/index.android.bundle"]}
            findings = SX.scan_crossplatform(root, framework=fw, cfg=cfg, coverage=cov)
            clear_ev = " ".join(f.evidence for f in findings if f.rule_id == "XPLAT-RN-CLEARTEXT")
            self.assertIn("http://chunk-boundary.example.test/v1", clear_ev)
            self.assertNotIn("beyond-cap.example.test", clear_ev)

            xcov = cov["crossplatform_scan"]
            self.assertEqual(xcov["chunk_bytes"], 512)
            self.assertEqual(xcov["max_file_bytes"], 4096)
            self.assertEqual(xcov["max_total_bytes"], 16384)
            # Partial chunks were scanned instead of skipping the whole file as 0 bytes
            self.assertEqual(xcov["scanned_bytes"], xcov["text_scanned_bytes"] + xcov["binary_strings_scanned_bytes"])
            self.assertGreater(xcov["text_scanned_bytes"], 0)
            self.assertGreater(xcov["skipped_cap_bytes"], 0)

            # Binary chunk test via flutter fw
            cov_fl: dict = {}
            fw_fl = {"name": "flutter", "language": "Dart", "opaque": True, "evidence": ["lib/arm64-v8a/libapp.so"]}
            fl_findings = SX.scan_crossplatform(root, framework=fw_fl, cfg=cfg, coverage=cov_fl)
            fl_clear = " ".join(f.evidence for f in fl_findings if f.rule_id == "XPLAT-FLUTTER-CLEARTEXT")
            self.assertIn("http://bin-chunk.example.test/v2", fl_clear)
            self.assertGreater(cov_fl["crossplatform_scan"]["binary_strings_scanned_bytes"], 0)

    def test_xplat_symlinks_rejected_safely(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            secret_outside = base / "outside_secret.js"
            secret_outside.write_text('const api_key = "OutsideSecretValue9999";\n', encoding="utf-8")
            outside_dir = base / "outside_dir"
            outside_dir.mkdir()
            (outside_dir / "nested.js").write_text(
                'const api_secret = "OutsideDirSecretVal99";\n'
                'const u = "http://outside-dir-symlink.example.test/v1";\n',
                encoding="utf-8",
            )
            outside_asm_dir = base / "outside_asm"
            outside_asm_dir.mkdir()
            (outside_asm_dir / "Leak.dll").write_bytes(b"MZ\x00http://outside-asm-symlink.example.test/api\x00")

            root = base / "apk"
            www = root / "assets" / "www"
            pub = root / "assets" / "public"
            asm = root / "assemblies"
            www.mkdir(parents=True)
            pub.mkdir(parents=True)
            try:
                os.symlink(secret_outside, www / "leak.js")
                os.symlink(outside_dir, www / "linked_dir")
                os.symlink(outside_dir, pub / "linked_pub_dir")
                os.symlink(outside_asm_dir, asm)
            except OSError:
                self.skipTest("symlinks not supported in test environment")

            fw_c = {"name": "cordova", "language": "JavaScript", "opaque": True, "evidence": ["assets/www/"]}
            findings_c = SX.scan_crossplatform(root, framework=fw_c)
            self.assertEqual([f for f in findings_c if f.rule_id in ("XPLAT-CORDOVA-SECRET", "XPLAT-CORDOVA-CLEARTEXT")], [])

            fw_p = {"name": "capacitor", "language": "JavaScript", "opaque": True, "evidence": ["assets/public/"]}
            findings_p = SX.scan_crossplatform(root, framework=fw_p)
            self.assertEqual([f for f in findings_p if f.rule_id in ("XPLAT-CAPACITOR-SECRET", "XPLAT-CAPACITOR-CLEARTEXT")], [])

            fw_x = {"name": "xamarin", "language": "C#", "opaque": True, "evidence": ["assemblies/"]}
            findings_x = SX.scan_crossplatform(root, framework=fw_x)
            self.assertEqual([f for f in findings_x if f.rule_id == "XPLAT-XAMARIN-CLEARTEXT"], [])

    def test_single_line_minified_js_overlap_catches_boundary_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            assets = root / "assets"
            assets.mkdir(parents=True)
            # Chunk size = 65536 triggers single-line overlap when len(buf) > 65536 without newlines.
            # Position the URL right across 65536 - 512 (the old disjoint cut offset!).
            prefix = "var _a='" + ("a" * (65536 - 524)) + "';"
            boundary_url = 'var u="http://singleline-overlap.example.test/api";'
            tail = "var _b='" + ("b" * 1024) + "';"
            payload = prefix + boundary_url + tail
            self.assertNotIn("\n", payload)
            (assets / "index.android.bundle").write_text(payload, encoding="utf-8")

            cfg = {"scan": {"crossplatform": {"chunk_bytes": 65536, "max_file_bytes": 262144, "max_total_bytes": 262144}}}
            fw = {"name": "react_native", "language": "JavaScript", "opaque": True, "evidence": ["assets/index.android.bundle"]}
            findings = SX.scan_crossplatform(root, framework=fw, cfg=cfg)
            urls = " ".join(f.evidence for f in findings if f.rule_id == "XPLAT-RN-CLEARTEXT")
            self.assertIn("http://singleline-overlap.example.test/api", urls)

    def test_cordova_xml_rejects_doctype_and_entity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            cfg_xml = xml_dir / "config.xml"
            cfg_xml.write_text(
                '<?xml version="1.0"?>\n'
                '<!DOCTYPE widget [<!ENTITY lol "lol">]>\n'
                '<widget id="com.example.xxe"><access origin="*" />&lol;</widget>\n',
                encoding="utf-8",
            )
            self.assertFalse(SX._is_cordova_config_xml(cfg_xml, root))
            findings = SX.scan_crossplatform(root, framework={"name": "cordova", "opaque": True})
            self.assertEqual([f for f in findings if f.rule_id == "XPLAT-CORDOVA-CONFIG"], [])

    def test_incidental_bsjb_before_dotnet_us_does_not_suppress_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            asm_dir = root / "assemblies"
            asm_dir.mkdir(parents=True)
            real_pe = _make_dotnet_pe_with_us(["http://after-incidental-bsjb.example.test/v1"])
            # Prepend garbage containing an incidental BSJB 4-byte sequence followed by padding > 1KB
            blob = b"MZ" + b"\x00" * 32 + b"BSJB\xff\xff\xff\xff\x00\x00" + b"\x00" * 1200 + real_pe
            (asm_dir / "MultiBsjb.dll").write_bytes(blob)

            fw = {"name": "xamarin", "language": "C#", "opaque": True, "evidence": ["assemblies/MultiBsjb.dll"]}
            findings = SX.scan_crossplatform(root, framework=fw)
            clear_ev = " ".join(f.evidence for f in findings if f.rule_id == "XPLAT-XAMARIN-CLEARTEXT")
            self.assertIn("http://after-incidental-bsjb.example.test/v1", clear_ev)

    def test_corrupt_xalz_skips_compressed_garbage_strings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            asm_dir = root / "assemblies"
            asm_dir.mkdir(parents=True)
            # Crafted XALZ header with invalid LZ4 payload carrying an ASCII URL inside corrupted tail:
            # decompression must reject and NOT scan raw payload bytes as valid PE strings.
            fake_tail = b"\xff\xff" + b"http://compressed-noise.example.test/ignored" + b"\x00"
            (asm_dir / "Broken.dll").write_bytes(b"XALZ" + struct.pack("<II", 1, 500) + fake_tail)

            fw = {"name": "xamarin", "language": "C#", "opaque": True, "evidence": ["assemblies/Broken.dll"]}
            findings = SX.scan_crossplatform(root, framework=fw)
            x_meta = [f for f in findings if f.rule_id == "XPLAT-XAMARIN-ASSEMBLIES"]
            self.assertTrue(x_meta and x_meta[0].extra.get("xalz_decompression_error") is True)
            self.assertEqual([f for f in findings if f.rule_id == "XPLAT-XAMARIN-CLEARTEXT"], [])

    def test_max_decompressed_bytes_config_capped_and_validated(self):
        cfg_huge = C.as_config({"scan": {"crossplatform": {"max_decompressed_bytes": 10**12}}})
        _mf, _mt, _ck, max_decomp, max_total_decomp = SX._xplat_caps(cfg_huge)
        self.assertEqual(max_decomp, SX.XPLAT_MAX_DECOMPRESSED_BYTES)
        self.assertEqual(max_total_decomp, SX.XPLAT_MAX_TOTAL_DECOMPRESSED_BYTES)

        # A tighter aggregate than the per-entry cap is honoured, not floored
        cfg_small = C.as_config({
            "scan": {
                "crossplatform": {
                    "max_decompressed_bytes": 4096,
                    "max_total_decompressed_bytes": 512,
                }
            }
        })
        _mf2, _mt2, _ck2, max_decomp2, max_total_decomp2 = SX._xplat_caps(cfg_small)
        self.assertEqual(max_decomp2, 4096)
        self.assertEqual(max_total_decomp2, 512)

        warns = C.validate_config({
            "scan": {
                "crossplatform": {
                    "max_decompressed_bytes": -5,
                    "max_total_decompressed_bytes": -5,
                    "chunk_bytes": True,
                }
            }
        })
        self.assertTrue(any("scan.crossplatform.max_decompressed_bytes" in w for w in warns))
        self.assertTrue(any("scan.crossplatform.max_total_decompressed_bytes" in w for w in warns))
        self.assertTrue(any("scan.crossplatform.chunk_bytes" in w for w in warns))

    def test_vendor_filter_preserves_app_files_with_framework_prefixes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            js_dir = root / "assets" / "www" / "js"
            js_dir.mkdir(parents=True)
            (js_dir / "react-app.js").write_text('const u = "http://react-app-own.example.test/v1";\n', encoding="utf-8")
            (js_dir / "angular-auth.js").write_text('const u = "http://angular-auth-own.example.test/v1";\n', encoding="utf-8")
            (js_dir / "app.min.js").write_text('const u = "http://minified-own-app.example.test/v1";\n', encoding="utf-8")
            (js_dir / "cordova.js").write_text('const u = "http://cordova-shim-skip.example.test/v1";\n', encoding="utf-8")
            (js_dir / "vendor.a1b2c3d4.js").write_text('const u = "http://vendor-hash-skip.example.test/v1";\n', encoding="utf-8")

            fw = {"name": "cordova", "language": "JavaScript", "opaque": True, "evidence": ["assets/www/"]}
            findings = SX.scan_crossplatform(root, framework=fw)
            clear_ev = " ".join(f.evidence for f in findings if f.rule_id == "XPLAT-CORDOVA-CLEARTEXT")
            self.assertIn("http://react-app-own.example.test/v1", clear_ev)
            self.assertIn("http://angular-auth-own.example.test/v1", clear_ev)
            self.assertIn("http://minified-own-app.example.test/v1", clear_ev)
            self.assertNotIn("cordova-shim-skip.example.test", clear_ev)
            self.assertNotIn("vendor-hash-skip.example.test", clear_ev)

    def test_loopback_urls_ignored_in_cleartext_scanner(self):
        for loopback in (
            "http://localhost:8080/api",
            "http://127.0.0.1:8080/api",
            "http://127.0.0.2/local",
            "http://[::1]:8080/v1",
        ):
            self.assertFalse(SX._valid_cleartext_url(loopback), loopback)
        self.assertTrue(SX._valid_cleartext_url("http://api.nonloopback.test/v1"))

    def test_xplat_rule_metadata_redaction_and_taxonomy_parity(self):
        tax = MT.rule_taxonomy()
        for rid, meta in SX.CROSSPLATFORM_RULE_META.items():
            self.assertIn(rid, RC.RULE_META, f"Missing RC.RULE_META entry for {rid}")
            self.assertTrue(RC.RULE_META[rid].get("remediation"), f"Missing remediation for {rid}")
            self.assertTrue(RC.RULE_META[rid].get("verify"), f"Missing verify for {rid}")
            self.assertTrue(RC.RULE_META[rid].get("impact"), f"Missing impact for {rid}")
            if rid.endswith("-SECRET"):
                self.assertIn(rid, RC.REDACT_RULES, f"Secret rule {rid} missing from RC.REDACT_RULES")
            self.assertIn(rid, tax, f"Missing rule_taxonomy.json entry for {rid}")
            self.assertEqual(tax[rid]["masvs"], meta["masvs"])
            if meta.get("cwe"):
                self.assertIn(meta["cwe"], tax[rid]["cwe"])

    def test_binary_byte_accounting_partitions_total_bytes_and_protects_web_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ap = Path(tmp) / "apktool"
            (ap / "assets").mkdir(parents=True)
            # 1 MiB synthetic Hermes bundle with 256 KB of printable strings and 768 KB binary opcodes
            hdr = bytearray(b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f" + struct.pack("<I", 96) + b"\x00" * 52)
            str_blob = (b"A" * 255 + b"\x00") * 1024  # 256 KB
            pad_len = (1024 * 1024) - len(hdr) - len(str_blob)
            payload = bytes(hdr) + str_blob + (b"\x00" * pad_len)
            (ap / "assets" / "index.android.bundle").write_bytes(payload)

            cov: dict = {"notes": []}
            fw = {"name": "react_native", "language": "JavaScript", "opaque": True}
            SX.scan_crossplatform(ap, framework=fw, coverage=cov)
            xp = cov["crossplatform_scan"]
            self.assertEqual(xp["total_bytes"], 1024 * 1024)
            self.assertEqual(
                xp["extracted_bytes"] + xp["opaque_bytes"] + xp["skipped_cap_bytes"],
                xp["total_bytes"],
            )
            self.assertEqual(xp["skipped_cap_bytes"], 0)
            self.assertGreater(xp["opaque_bytes"], 700 * 1024)

        with tempfile.TemporaryDirectory() as tmp:
            # Verify large Flutter .so cannot starve Cordova web assets under tight total budget
            ap = Path(tmp) / "apktool"
            (ap / "lib" / "arm64-v8a").mkdir(parents=True)
            (ap / "assets" / "www").mkdir(parents=True)
            (ap / "res" / "xml").mkdir(parents=True)
            # Widget-rooted config.xml corroborates the www/ tree as Cordova
            (ap / "res" / "xml" / "config.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n<widget id="com.example.budget" />',
                encoding="utf-8",
            )
            (ap / "lib" / "arm64-v8a" / "libflutter.so").write_bytes(b"\x7fELF" + b"\x00" * 16380)
            (ap / "assets" / "www" / "app.js").write_text('const u = "http://cordova-saved.example.test/api";\n', encoding="utf-8")
            cfg = {"scan": {"crossplatform": {"max_file_bytes": 16384, "max_total_bytes": 4096, "chunk_bytes": 512}}}
            cov2: dict = {}
            findings = SX.scan_crossplatform(ap, framework={"name": "flutter", "opaque": True}, cfg=cfg, coverage=cov2)
            self.assertTrue(any("http://cordova-saved.example.test/api" in f.evidence for f in findings))
            xp2 = cov2["crossplatform_scan"]
            self.assertEqual(
                xp2["extracted_bytes"] + xp2["opaque_bytes"] + xp2["skipped_cap_bytes"],
                xp2["total_bytes"],
            )

    def test_hermes_extended_header_and_il2cpp_string_table_parsing(self):
        hermes_hdr = bytearray(64)
        hermes_hdr[0:8] = SX._HERMES_MAGIC
        struct.pack_into("<I", hermes_hdr, 8, 95)
        struct.pack_into("<I", hermes_hdr, 32, 4096)
        struct.pack_into("<6I", hermes_hdr, 40, 12, 3, 4, 88, 2, 1024)
        h_meta = SX.inspect_hermes_header(bytes(hermes_hdr))
        self.assertIsNotNone(h_meta)
        assert h_meta is not None
        self.assertEqual(h_meta["version"], 95)
        self.assertEqual(h_meta["function_count"], 12)
        self.assertEqual(h_meta["string_count"], 88)
        self.assertEqual(h_meta["string_storage_size"], 1024)

        with tempfile.TemporaryDirectory() as td:
            ap = Path(td) / "apktool"
            meta_dir = ap / "assets" / "bin" / "Data" / "Managed" / "Metadata"
            meta_dir.mkdir(parents=True)
            str_blob = b"http://unity-table.example.test/api\x00other_string\x00"
            il_hdr = bytearray(64)
            il_hdr[0:4] = SX._IL2CPP_METADATA_MAGIC
            struct.pack_into("<i", il_hdr, 4, 29)
            struct.pack_into("<6I", il_hdr, 8, 32, 0, 64, len(str_blob), 64, len(str_blob))
            meta_p = meta_dir / "global-metadata.dat"
            meta_p.write_bytes(bytes(il_hdr) + str_blob)
            il_info = SX.inspect_il2cpp_metadata(meta_p.read_bytes())
            self.assertIsNotNone(il_info)
            assert il_info is not None
            self.assertEqual(il_info["string_literal_data_offset"], 64)
            self.assertEqual(il_info["string_table_size"], len(str_blob))
            findings = SX.scan_crossplatform(ap, framework={"name": "unity", "opaque": True})
            self.assertTrue(any(f.rule_id == "XPLAT-UNITY-CLEARTEXT" for f in findings))

    def test_web_budget_released_after_web_config_scans(self):
        # assets/ comes before assets/bin/... alphabetically; scanning Cordova web assets
        # must release reserved_web_budget so the subsequent Hermes binary gets remaining bytes.
        with tempfile.TemporaryDirectory() as td:
            ap = Path(td) / "apktool"
            (ap / "assets" / "www").mkdir(parents=True)
            (ap / "assets" / "bin").mkdir(parents=True)
            (ap / "assets" / "www" / "app.js").write_text("console.log('ok');\n" * 40, encoding="utf-8")
            hdr = bytearray(64)
            hdr[0:8] = SX._HERMES_MAGIC
            struct.pack_into("<I", hdr, 8, 95)
            bundle = bytes(hdr) + b"http://hermes-after-web.example.test/api\x00" + (b"\x00" * 1024)
            # Bundle under assets/ -> alphabetically sorted after assets/www/app.js -> wait: "app.js" vs "z_bundle"
            (ap / "assets" / "z.android.bundle").write_bytes(bundle)
            # Wait: rn_bundle detection matches index.android.bundle; place under assets/www2/index.android.bundle
            # (or test unity global-metadata.dat under assets/bin/Data/Managed/Metadata/ vs assets/config)
            (ap / "assets" / "www2").mkdir()
            (ap / "assets" / "www2" / "index.android.bundle").write_bytes(bundle)
            (ap / "assets" / "capacitor.config.json").write_text('{"appId":"com.example"}', encoding="utf-8")
            cfg = {"scan": {"crossplatform": {"max_file_bytes": 4096, "max_total_bytes": 2400, "chunk_bytes": 512}}}
            cov: dict = {}
            findings = SX.scan_crossplatform(ap, framework={"name": "capacitor", "opaque": True}, cfg=cfg, coverage=cov)
            self.assertTrue(any("http://hermes-after-web.example.test/api" in f.evidence for f in findings))
            xp = cov["crossplatform_scan"]
            self.assertEqual(xp["extracted_bytes"] + xp["opaque_bytes"] + xp["skipped_cap_bytes"], xp["total_bytes"])

    def test_il2cpp_string_table_merges_with_initial_chunk_and_respects_budget(self):
        with tempfile.TemporaryDirectory() as td:
            ap = Path(td) / "apktool"
            meta_dir = ap / "assets" / "bin" / "Data" / "Managed" / "Metadata"
            meta_dir.mkdir(parents=True)
            chunk1_str = b"http://chunk1-unity.example.test/v1\x00stripe_a=sk_live_" + b"000011112222333344445555\x00"
            pad = b"\x00" * 512
            table_str = b"http://table-unity.example.test/v2\x00aws_b=AKIAIOSFODNN7EXAMPLE\x00"
            table_off = 64 + len(chunk1_str) + len(pad)
            il_hdr = bytearray(64)
            il_hdr[0:4] = SX._IL2CPP_METADATA_MAGIC
            struct.pack_into("<i", il_hdr, 4, 29)
            struct.pack_into("<6I", il_hdr, 8, 32, 0, table_off, len(table_str), table_off, len(table_str))
            meta_p = meta_dir / "global-metadata.dat"
            meta_p.write_bytes(bytes(il_hdr) + chunk1_str + pad + table_str)

            cfg = {"scan": {"crossplatform": {"max_file_bytes": 256, "max_total_bytes": 4096, "chunk_bytes": 128}}}
            cov: dict = {}
            findings = SX.scan_crossplatform(ap, framework={"name": "unity", "opaque": True}, cfg=cfg, coverage=cov)
            clr = [f for f in findings if f.rule_id == "XPLAT-UNITY-CLEARTEXT"]
            self.assertEqual(len(clr), 1)
            urls = clr[0].extra.get("urls") or []
            self.assertIn("http://chunk1-unity.example.test/v1", urls)
            self.assertIn("http://table-unity.example.test/v2", urls)
            secrets_f = [f for f in findings if f.rule_id == "XPLAT-UNITY-SECRET"]
            self.assertGreaterEqual(len(secrets_f), 2)
            xp = cov["crossplatform_scan"]
            self.assertEqual(xp["extracted_bytes"] + xp["opaque_bytes"] + xp["skipped_cap_bytes"], xp["total_bytes"])


class TestAttributionPriorityAndBudgets(unittest.TestCase):
    """Corroboration gating, app-first artifact ordering, and aggregate decompression caps."""

    def test_generic_artifacts_not_misattributed_without_corroboration(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "assets").mkdir(parents=True)
            # Game-data .bundle: no Hermes magic, no RN fingerprint
            (root / "assets" / "gamedata.bundle").write_text(
                'const u = "http://generic-bundle.example.test/v1";\n', encoding="utf-8"
            )
            # Unrelated assets/www tree: no Cordova config or shim
            (root / "assets" / "www").mkdir()
            (root / "assets" / "www" / "app.js").write_text(
                'const u = "http://generic-www.example.test/v1";\n'
                'localStorage.setItem("auth_token", t);\n',
                encoding="utf-8",
            )
            # Unrelated assets/public tree: no capacitor.config.json
            (root / "assets" / "public").mkdir()
            (root / "assets" / "public" / "app.js").write_text(
                'const u = "http://generic-public.example.test/v1";\n', encoding="utf-8"
            )
            # Loose PE DLL without CLI metadata, blob-named file without XABA/XALZ magic
            (root / "loose.dll").write_bytes(b"MZ\x90\x00\x00http://generic-dll.example.test/api\x00")
            (root / "assemblies.blob").write_bytes(b"\x00" * 64 + b"http://generic-blob.example.test/api\x00")

            cov: dict = {}
            findings = SX.scan_crossplatform(
                root, framework={"name": "native", "opaque": False}, coverage=cov
            )
            self.assertEqual(
                [f for f in findings if f.rule_id.startswith("XPLAT-")], [],
                f"uncorroborated artifacts must not produce framework findings: {findings}",
            )
            self.assertNotIn("crossplatform_scan", cov)

    def test_corroborated_artifacts_still_scanned(self):
        # (a) fingerprint corroboration: framework name covers generic bundle names
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "assets").mkdir(parents=True)
            (root / "assets" / "gamedata.bundle").write_text(
                'const u = "http://fingerprint-corroborated.example.test/v1";\n', encoding="utf-8"
            )
            findings = SX.scan_crossplatform(
                root, framework={"name": "react-native", "opaque": True}
            )
            self.assertTrue(
                any(f.rule_id == "XPLAT-RN-CLEARTEXT" for f in findings), findings
            )

        # (b) format corroboration: Hermes magic collects an unknown bundle name
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "assets").mkdir(parents=True)
            (root / "assets" / "custom.chunk.bundle").write_bytes(
                _make_hermes_blob(["http://hermes-unknown-name.example.test/v1"])
            )
            findings = SX.scan_crossplatform(root, framework={"name": "native", "opaque": False})
            ids = {f.rule_id for f in findings}
            self.assertIn("XPLAT-RN-HERMES", ids)
            self.assertIn("XPLAT-RN-CLEARTEXT", ids)

        # (c) config corroboration: valid capacitor.config.json collects assets/public
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "assets" / "public").mkdir(parents=True)
            (root / "assets" / "capacitor.config.json").write_text('{"appId": "com.ok"}', encoding="utf-8")
            (root / "assets" / "public" / "app.js").write_text(
                'const u = "http://cap-corroborated.example.test/v1";\n', encoding="utf-8"
            )
            findings = SX.scan_crossplatform(root, framework={"name": "native", "opaque": False})
            self.assertTrue(
                any(f.rule_id == "XPLAT-CAPACITOR-CLEARTEXT" for f in findings), findings
            )

        # (d) shim corroboration: cordova_plugins.js collects assets/www
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "assets" / "www").mkdir(parents=True)
            (root / "assets" / "www" / "cordova_plugins.js").write_text("{}\n", encoding="utf-8")
            (root / "assets" / "www" / "app.js").write_text(
                'const u = "http://cordova-shim-corroborated.example.test/v1";\n', encoding="utf-8"
            )
            findings = SX.scan_crossplatform(root, framework={"name": "native", "opaque": False})
            self.assertTrue(
                any(f.rule_id == "XPLAT-CORDOVA-CLEARTEXT" for f in findings), findings
            )

    def test_flutter_app_snapshot_scanned_before_engine(self):
        with tempfile.TemporaryDirectory() as tmp:
            ap = Path(tmp) / "apktool"
            (ap / "lib" / "arm64-v8a").mkdir(parents=True)
            (ap / "lib" / "arm64-v8a" / "libflutter.so").write_bytes(b"\x7fELF" + b"\x00" * 4092)
            (ap / "lib" / "arm64-v8a" / "libapp.so").write_bytes(
                b"\x7fELF\x02\x01\x01\x00"
                + b"\x00http://app-first.example.test/v1\x00"
                + b"\x00" * 100
            )
            # Budget sized so an engine-first order would starve the app snapshot
            cfg = {"scan": {"crossplatform": {"max_file_bytes": 4096, "max_total_bytes": 4096, "chunk_bytes": 512}}}
            cov: dict = {}
            findings = SX.scan_crossplatform(
                ap, framework={"name": "flutter", "opaque": True}, cfg=cfg, coverage=cov
            )
            clear = " ".join(f.evidence for f in findings if f.rule_id == "XPLAT-FLUTTER-CLEARTEXT")
            self.assertIn("http://app-first.example.test/v1", clear)
            # The engine bytes that no longer fit are explicitly recorded, not silently dropped
            fl = cov["crossplatform_scan"]["by_kind"]["flutter_so"]
            self.assertEqual(fl["artifacts_scanned"], 2)
            self.assertGreater(fl["skipped_cap_bytes"], 0)

    def test_aggregate_xalz_decompression_cap_truncates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            asm = root / "assemblies"
            asm.mkdir(parents=True)
            # Three XALZ entries, each declaring ~1 MiB of expanded output
            entries: list[bytes] = []
            for i in range(3):
                pe = _make_dotnet_pe_with_us([f"http://xalz-cap-{i}.example.test/api"])
                pe = pe + b"\x00" * (1024 * 1024 - len(pe))
                entries.append(_make_xalz(pe, desc_idx=i))
            (asm / "assemblies.blob").write_bytes(_make_xaba_blob(entries, store_id=0x55667788))

            # A standalone XALZ assembly whose expansion no longer fits the
            # budget left after the store is truncated with an explicit record
            standalone_pe = _make_dotnet_pe_with_us(["http://xalz-cap-standalone.example.test/api"])
            standalone_pe = standalone_pe + b"\x00" * (1024 * 1024 - len(standalone_pe))
            (asm / "Late.dll").write_bytes(_make_xalz(standalone_pe, desc_idx=9))

            budget = 1024 * 1024 + 4096
            cfg = C.as_config({"scan": {"crossplatform": {
                "max_file_bytes": 4 * 1024 * 1024,
                "max_total_bytes": 16 * 1024 * 1024,
                "max_total_decompressed_bytes": budget,
            }}})
            cov: dict = {}
            findings = SX.scan_crossplatform(
                root, framework={"name": "xamarin", "opaque": True}, cfg=cfg, coverage=cov
            )
            info = next(
                f for f in findings
                if f.rule_id == "XPLAT-XAMARIN-ASSEMBLIES" and "unpacked" in f.evidence
            )
            blob_meta = info.extra["blob"]
            self.assertEqual(blob_meta["xalz_truncated"], 2)
            self.assertEqual(blob_meta["xalz_decompressed"], 1)
            self.assertTrue(info.extra.get("decompression_truncated"))
            self.assertIn("aggregate", info.evidence)
            clear_ev = " ".join(f.evidence for f in findings if f.rule_id == "XPLAT-XAMARIN-CLEARTEXT")
            self.assertIn("http://xalz-cap-0.example.test/api", clear_ev)
            self.assertNotIn("xalz-cap-1.example.test", clear_ev)
            self.assertNotIn("xalz-cap-2.example.test", clear_ev)
            self.assertNotIn("xalz-cap-standalone.example.test", clear_ev)

            # The standalone assembly records its budget truncation explicitly
            late = next(
                f for f in findings
                if f.rule_id == "XPLAT-XAMARIN-ASSEMBLIES" and f.location == "assemblies/Late.dll"
            )
            self.assertTrue(late.extra.get("xalz_truncated_by_budget"))
            self.assertIn("not decompressed", late.evidence)

            xp = cov["crossplatform_scan"]
            self.assertGreater(xp["decompressed_bytes"], 0)
            self.assertLessEqual(xp["decompressed_bytes"], budget)
            self.assertTrue(xp["decompression_truncated"])
            # Truncation is recorded in the coverage notes next to the scan block
            self.assertTrue(any("truncated" in n for n in cov.get("notes", [])))

    def test_storage_reads_are_distinguished_from_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "res" / "xml").mkdir(parents=True)
            (root / "assets" / "www").mkdir(parents=True)
            (root / "res" / "xml" / "config.xml").write_text(
                '<?xml version="1.0"?><widget id="com.example.rw" />', encoding="utf-8"
            )
            www_js = root / "assets" / "www" / "app.js"
            fw = {"name": "cordova", "opaque": True}

            # Read-only sensitive key: informational, never a medium storage claim
            www_js.write_text(
                'const t = localStorage.getItem("auth_session_token");\n'
                'const theme = localStorage.getItem("ui_theme");\n',
                encoding="utf-8",
            )
            findings = SX.scan_crossplatform(root, framework=fw)
            st = [f for f in findings if f.rule_id == "XPLAT-CORDOVA-STORAGE"]
            self.assertEqual(len(st), 1)
            self.assertEqual(st[0].severity, "info")
            self.assertEqual(st[0].extra.get("storage_operation"), "read")
            self.assertIn("auth_session_token", st[0].extra.get("read_keys") or [])

            # A write of the same key escalates to medium and folds the read in
            www_js.write_text(
                'const t = localStorage.getItem("auth_session_token");\n'
                'localStorage.setItem("auth_session_token", t);\n',
                encoding="utf-8",
            )
            findings_w = SX.scan_crossplatform(root, framework=fw)
            st_w = [f for f in findings_w if f.rule_id == "XPLAT-CORDOVA-STORAGE"]
            self.assertEqual(len(st_w), 1)
            self.assertEqual(st_w[0].severity, "medium")
            self.assertEqual(st_w[0].extra.get("storage_operation"), "write")
            self.assertIn("auth_session_token", st_w[0].extra.get("sensitive_keys") or [])

        # RN AsyncStorage read-only sensitive key stays informational
        with tempfile.TemporaryDirectory() as tmp:
            ap = Path(tmp) / "apktool"
            (ap / "assets").mkdir(parents=True)
            (ap / "assets" / "index.android.bundle").write_text(
                'await AsyncStorage.getItem("session_jwt");\n', encoding="utf-8"
            )
            findings = SX.scan_crossplatform(
                ap, framework={"name": "react-native", "opaque": True}
            )
            st = [f for f in findings if f.rule_id == "XPLAT-RN-ASYNCSTORAGE"]
            self.assertEqual(len(st), 1)
            self.assertEqual(st[0].severity, "info")
            self.assertEqual(st[0].extra.get("storage_operation"), "read (no write observed)")

            (ap / "assets" / "index.android.bundle").write_text(
                'await AsyncStorage.setItem("session_jwt", tok);\n', encoding="utf-8"
            )
            findings_w = SX.scan_crossplatform(
                ap, framework={"name": "react-native", "opaque": True}
            )
            st_w = [f for f in findings_w if f.rule_id == "XPLAT-RN-ASYNCSTORAGE"]
            self.assertEqual(len(st_w), 1)
            self.assertEqual(st_w[0].severity, "medium")

    def test_bounded_sensitive_key_matching(self):
        # Unambiguous substrings keep firing
        for key in ("auth_token", "user_pin", "pin_code", "access_token", "jwt_session"):
            self.assertIsNotNone(SX._SENSITIVE_STORAGE_KEY_RE.search(key), key)
        # Broad auth/pin substrings no longer match whole words they only resemble
        for key in ("author", "author_id", "pinch_zoom", "spinner_mode"):
            self.assertIsNone(SX._SENSITIVE_STORAGE_KEY_RE.search(key), key)
        # The KV secret regexes follow the same bounding
        self.assertIsNone(SX._JS_KV_SECRET_RE.search('author_id = "1234567890"'))
        self.assertIsNone(SX._BINARY_KV_SECRET_RE.search("author_id=1234567890"))
        self.assertIsNotNone(SX._JS_KV_SECRET_RE.search('const userAuth = "Sup3rS3cretValue99"'))
        self.assertIsNotNone(SX._JS_KV_SECRET_RE.search('const authToken = "Sup3rS3cretValue99"'))

    def test_js_comments_do_not_create_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "res" / "xml").mkdir(parents=True)
            (root / "assets" / "www").mkdir(parents=True)
            (root / "res" / "xml" / "config.xml").write_text(
                '<?xml version="1.0"?><widget id="com.example.comments" />', encoding="utf-8"
            )
            (root / "assets" / "www" / "app.js").write_text(
                '// const dead = "http://line-commented.example.test/v1";\n'
                '/* const block = "http://block-commented.example.test/v1";\n'
                '   const cont = "http://block-continued.example.test/v1"; */\n'
                '// localStorage.setItem("auth_token", x);\n'
                'const live = "http://live-endpoint.example.test/v1"; // inline http://inline-commented.example.test/v2\n',
                encoding="utf-8",
            )
            findings = SX.scan_crossplatform(root, framework={"name": "cordova", "opaque": True})
            clear_ev = " ".join(f.evidence for f in findings if f.rule_id == "XPLAT-CORDOVA-CLEARTEXT")
            self.assertIn("http://live-endpoint.example.test/v1", clear_ev)
            for dead in ("line-commented", "block-commented", "block-continued", "inline-commented"):
                self.assertNotIn(dead, clear_ev)
            # The commented-out storage write must not fire; live code below still would
            self.assertEqual([f for f in findings if f.rule_id == "XPLAT-CORDOVA-STORAGE"], [])
            # A URL inside a string literal survives (the :// sequence is not a comment)
            (root / "assets" / "www" / "app.js").write_text(
                'const u = "http://string-safe.example.test/v1";\n', encoding="utf-8"
            )
            findings2 = SX.scan_crossplatform(root, framework={"name": "cordova", "opaque": True})
            clear_ev2 = " ".join(f.evidence for f in findings2 if f.rule_id == "XPLAT-CORDOVA-CLEARTEXT")
            self.assertIn("http://string-safe.example.test/v1", clear_ev2)

    def test_uppercase_scheme_ws_and_intranet_endpoints(self):
        # Validation-level behaviour
        self.assertTrue(SX._valid_cleartext_url("HTTP://API.Upper-Case.test/v1"))
        self.assertTrue(SX._valid_cleartext_url("ws://socket.intranet-host.test/realtime"))
        self.assertTrue(SX._valid_cleartext_url("http://intranet/api/v1"))
        self.assertTrue(SX._valid_cleartext_url("http://intranet-gw:8080"))
        self.assertFalse(SX._valid_cleartext_url("wss://secure.example.test/realtime"))
        self.assertFalse(SX._valid_cleartext_url("http://intranet"))
        self.assertFalse(SX._valid_cleartext_url("http://foo/"))
        self.assertFalse(SX._valid_cleartext_url("http://8080/health"))

        # End-to-end: uppercase and ws endpoints are reported, wss is not
        with tempfile.TemporaryDirectory() as tmp:
            ap = Path(tmp) / "apktool"
            (ap / "assets").mkdir(parents=True)
            (ap / "assets" / "index.android.bundle").write_text(
                'const A = "HTTP://API.Upper-Case.test/v1";\n'
                'const W = "ws://socket.intranet-host.test/realtime";\n'
                'const I = "http://intranet-gw/health";\n'
                'const S = "wss://secure.example.test/realtime";\n',
                encoding="utf-8",
            )
            findings = SX.scan_crossplatform(
                ap, framework={"name": "react-native", "opaque": True}
            )
            clear_ev = " ".join(f.evidence for f in findings if f.rule_id == "XPLAT-RN-CLEARTEXT")
            self.assertIn("HTTP://API.Upper-Case.test/v1", clear_ev)
            self.assertIn("ws://socket.intranet-host.test/realtime", clear_ev)
            self.assertIn("http://intranet-gw/health", clear_ev)
            self.assertNotIn("wss://", clear_ev)

    def test_secure_framework_cases_do_not_alert(self):
        with tempfile.TemporaryDirectory() as tmp:
            ap = Path(tmp) / "apktool"
            (ap / "assets").mkdir(parents=True)
            (ap / "assets" / "index.android.bundle").write_text(
                'const API = "https://api.secure-app.test/v1";\n'
                'await AsyncStorage.setItem("ui_theme", "dark");\n'
                "// build info: release pipeline strips debug flags\n",
                encoding="utf-8",
            )
            findings = SX.scan_crossplatform(
                ap, framework={"name": "react-native", "opaque": True}
            )
            alerted = [f for f in findings if f.severity in ("medium", "high", "critical")]
            self.assertEqual(alerted, [], f"secure bundle must not alert: {alerted}")
            # Non-sensitive storage usage stays visible as information only
            self.assertTrue(any(
                f.rule_id == "XPLAT-RN-ASYNCSTORAGE" and f.severity == "info" for f in findings
            ))

    def test_dotnet_semantic_depth_is_per_kind_and_truncated_dll_skips_parse(self):
        from types import SimpleNamespace
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            ap = Path(tmp) / "apktool"
            asm_dir = ap / "assemblies"
            asm_dir.mkdir(parents=True)
            # One loose DLL larger than max_file_bytes (truncated) and one tiny XABA blob.
            (asm_dir / "App.Core.dll").write_bytes(b"MZ" + b"\x00" * 512 + b"BSJB" + b"\x00" * 512)
            # Minimal non-matching XABA-like stub blob so both kinds exist.
            (asm_dir / "assemblies.blob").write_bytes(b"XABA" + b"\x00" * 64)
            cov: dict = {}
            cfg = {"scan": {"crossplatform": {
                "enabled": True,
                "max_file_bytes": 128,
                "max_total_bytes": 4096,
                "semantic_recovery": True,
            }}}
            with mock.patch.object(SX, "_read_bounded", return_value=(b"MZ\x00\x00", 128, True)), \
                 mock.patch.object(SX.XDI, "extract_dotnet_semantics") as mock_il:
                mock_il.return_value = SimpleNamespace(
                    state="ok",
                    reason="",
                    signals=[],
                    to_coverage=lambda: {"state": "ok", "truncated": False},
                )
                SX.scan_crossplatform(
                    ap,
                    framework={"name": "xamarin", "opaque": True},
                    coverage=cov,
                    cfg=cfg,
                )
            # Truncated loose DLL must never be parsed as complete IL.
            mock_il.assert_not_called()
            sr = cov["crossplatform_scan"]["semantic_recovery"]
            self.assertGreaterEqual(sr["states"].get("truncated", 0), 1)
            self.assertNotEqual(
                cov["crossplatform_scan"]["extraction_depth"]["by_kind"].get("xamarin_dll"),
                "il-methods",
            )
            self.assertNotEqual(
                cov["crossplatform_scan"]["extraction_depth"]["by_kind"].get("xamarin_blob"),
                "il-methods",
            )

            # When IL recovery succeeds only on xamarin_dll, xamarin_blob must
            # not be upgraded to il-methods.
            cov2: dict = {}
            cfg2 = {"scan": {"crossplatform": {
                "enabled": True,
                "max_file_bytes": 4096,
                "max_total_bytes": 8192,
                "semantic_recovery": True,
            }}}
            with mock.patch.object(SX.XDI, "extract_dotnet_semantics") as mock_il2, \
                 mock.patch.object(SX, "_dotnet_semantic_findings", return_value=[]):
                mock_il2.return_value = SimpleNamespace(
                    state="ok",
                    reason="",
                    to_coverage=lambda: {"state": "ok", "truncated": False},
                )
                SX.scan_crossplatform(
                    ap,
                    framework={"name": "xamarin", "opaque": True},
                    coverage=cov2,
                    cfg=cfg2,
                )
            depths = cov2["crossplatform_scan"]["extraction_depth"]["by_kind"]
            self.assertEqual(depths.get("xamarin_dll"), "il-methods")
            self.assertNotEqual(depths.get("xamarin_blob"), "il-methods")


if __name__ == "__main__":
    unittest.main()
