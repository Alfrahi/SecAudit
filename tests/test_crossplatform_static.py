"""Unit tests for bounded offline cross-platform static extractors & coverage accounting."""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C  # noqa: E402
from lib import coverage_engine as CE  # noqa: E402
from lib import report as R  # noqa: E402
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

            apk = root / "dummy.apk"
            apk.write_bytes(b"PK\x03\x04")
            (wd / "apk.path").write_text(str(apk), encoding="utf-8")
            res = R.render_app(apk, cfg=cfg, fmt="markdown")
            md = res.path.read_text(encoding="utf-8")
            self.assertIn("Coverage note (cross-platform static)", md)
            self.assertIn("opaque=1024B", md)
            self.assertIn("Static coverage limitation: cross-platform assets (react_native)", md)


if __name__ == "__main__":
    unittest.main()
