"""Inventory and AndroidManifest analysis: signer certificate, parsing, permissions and network config, exported-component partitions, pinning, badging, and runtime fingerprint detection."""

import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "audit"))
from lib import common as C
from lib import inventory as INV
from lib import report as R
from lib import rules_code as RC
from lib import rules_manifest as RM
from lib import static as S


class TestStaticPinningAndSecureFlag(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.src_dir = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_has_code_pinning_directory_search(self):
        # Verify that passing a DIRECTORY does not raise IsADirectoryError and
        # detects an installed pin pair (a type import alone is not pinning).
        sub_dir = self.src_dir / "com" / "example"
        sub_dir.mkdir(parents=True)
        java_file = sub_dir / "NetworkClient.java"
        java_file.write_text(
            'import okhttp3.CertificatePinner;\n'
            'public class NetworkClient {\n'
            '    CertificatePinner pinner() {\n'
            '        return new CertificatePinner.Builder()\n'
            '            .add("api.example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")\n'
            '            .build();\n'
            '    }\n'
            '}')

        self.assertTrue(S._has_code_pinning(self.src_dir))

    def test_has_code_pinning_absent(self):
        sub_dir = self.src_dir / "com" / "example"
        sub_dir.mkdir(parents=True)
        java_file = sub_dir / "NetworkClient.java"
        java_file.write_text("public class NetworkClient { void connect() {} }")

        self.assertFalse(S._has_code_pinning(self.src_dir))

    def test_has_flag_secure_directory_search(self):
        sub_dir = self.src_dir / "com" / "example"
        sub_dir.mkdir(parents=True)
        java_file = sub_dir / "SecureActivity.java"
        java_file.write_text("getWindow().setFlags(FLAG_SECURE, FLAG_SECURE);")

        self.assertTrue(S._has_flag_secure(self.src_dir))

    def test_has_flag_secure_absent(self):
        sub_dir = self.src_dir / "com" / "example"
        sub_dir.mkdir(parents=True)
        java_file = sub_dir / "NormalActivity.java"
        java_file.write_text("public class NormalActivity {}")

        self.assertFalse(S._has_flag_secure(self.src_dir))


class TestInventoryWorkDirOwnership(unittest.TestCase):
    """The badging fallback must borrow a decoded manifest only from work
    directories that belong to the APK being inventoried.

    Regression: with ``aapt`` unavailable (or a manifest it cannot read), the
    fallback walked *every* work directory and took the first
    ``apktool/AndroidManifest.xml`` it found.  With two targets under one
    ``work/`` the second target inherited the first target's package name, and
    inventory.json / apk.path were then written over the first target's work
    directory (measured live: scanning ``test.aab`` after ``sec-fixture-vuln``
    reported ``package=com.secaudit.fixture`` and rewrote its marker).
    """

    MANIFEST = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android"\n'
        '    package="{pkg}" android:versionCode="1" android:versionName="1.0">\n'
        '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>\n'
        '</manifest>\n'
    )

    def _mk_apk(self, td: Path, name: str, sha: str) -> Path:
        p = Path(td) / name
        p.write_bytes(b"PK\x03\x04" + bytes.fromhex(sha) * 4)
        return p

    def test_owns_decoded_manifest_requires_marker_or_matching_hash(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            marker_dir = root / "marker"
            marker_dir.mkdir()
            (marker_dir / "apk.path").write_text("/apks/target.apk")
            hash_dir = root / "hash"
            hash_dir.mkdir()
            (hash_dir / "inventory.json").write_text(json.dumps({"sha256": "abc"}))
            other_dir = root / "other"
            other_dir.mkdir()
            (other_dir / "apk.path").write_text("/apks/someone-else.apk")
            stale_hash_dir = root / "stale"
            stale_hash_dir.mkdir()
            (stale_hash_dir / "inventory.json").write_text(json.dumps({"sha256": "zzz"}))

            self.assertTrue(INV._owns_decoded_manifest(marker_dir, "/apks/target.apk", "abc"))
            self.assertTrue(INV._owns_decoded_manifest(hash_dir, "/apks/target.apk", "abc"))
            self.assertFalse(INV._owns_decoded_manifest(other_dir, "/apks/target.apk", "abc"))
            self.assertFalse(INV._owns_decoded_manifest(stale_hash_dir, "/apks/target.apk", "abc"))
            self.assertFalse(INV._owns_decoded_manifest(root, "/apks/target.apk", "abc"))

    def test_badging_fallback_does_not_borrow_a_sibling_apps_package(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            (work / "com.other.app" / "apktool").mkdir(parents=True)
            (work / "com.other.app" / "apktool" / "AndroidManifest.xml").write_text(
                self.MANIFEST.format(pkg="com.other.app"))
            (work / "com.other.app" / "inventory.json").write_text(json.dumps({"sha256": "deadbeef"}))
            (work / "com.other.app" / "apk.path").write_text("/apks/other.apk")
            apk = self._mk_apk(root, "target.apk", "ab")
            (work / "target" / "apktool").mkdir(parents=True)
            (work / "target" / "apktool" / "AndroidManifest.xml").write_text(
                self.MANIFEST.format(pkg="com.owned.by.target"))
            cfg = C.Config({"paths": {"work": str(work)}})
            with mock.patch("lib.inventory.aapt_bin", return_value=None):
                data = INV.inventory(apk, cfg=cfg)
            # The package comes from this APK's own stem directory ...
            self.assertEqual(data.get("package"), "com.owned.by.target")
            outdir = work / "com.owned.by.target"
            self.assertTrue((outdir / "inventory.json").is_file())
            self.assertEqual((outdir / "apk.path").read_text().strip(), str(apk.resolve()))
            # ... and the other app's work directory is untouched.
            self.assertEqual(
                json.loads((work / "com.other.app" / "inventory.json").read_text())["sha256"],
                "deadbeef")
            self.assertEqual((work / "com.other.app" / "apk.path").read_text(),
                             "/apks/other.apk")


def _build_zip_with_signing_block(*, with_block: bool) -> bytes:
    """Build a minimal ZIP whose layout a real APK signing block would fit.

    Layout: one local file entry, an optional APK Signing Block (framed by
    matching uint64 size fields, a v2 signature pair and the 16-byte magic),
    the Central Directory, and an End Of Central Directory record whose
    offsets/sizes describe the preceding bytes exactly.
    """
    name = b"a.txt"
    data = b"hello"
    local = (
        b"PK\x03\x04"
        + struct.pack("<HHHHHIIIHH", 20, 0, 0, 0, 0, 0, len(data), 0, len(name), 0)
        + name + data
    )
    cd_entry = (
        b"PK\x01\x02"
        + struct.pack(
            "<HHHHHHIIIHHHHHII",
            20, 20, 0, 0, 0, 0, 0, len(data), 0, len(name), 0, 0, 0, 0, 0, 0,
        )
        + name
    )
    block = b""
    if with_block:
        pair_payload = b"\x00" * 32
        pair = struct.pack("<QI", 4 + len(pair_payload), 0x7109871A) + pair_payload
        block_size = len(pair) + 24
        block = (
            struct.pack("<Q", block_size) + pair
            + struct.pack("<Q", block_size) + b"APK Sig Block 42"
        )
    cd_offset = len(local) + len(block)
    eocd = b"PK\x05\x06" + struct.pack(
        "<HHHHIIH", 0, 0, 1, 1, len(cd_entry), cd_offset, 0
    )
    return local + block + cd_entry + eocd


class TestInventoryCert(unittest.TestCase):
    """Signer-cert extraction; every tool invocation is mocked so the fast
    suite never shells out to apksigner/keytool."""

    def test_fixture_apk_is_tracked(self):
        # Cheap, tool-free guard: the fixture is tracked in git, so finding it
        # missing means a broken checkout, not a reason to pass vacuously.
        apk_path = ROOT / "apks" / "sec-fixture-vuln.apk"
        self.assertTrue(apk_path.is_file(), f"tracked fixture APK missing: {apk_path}")

    def test_cert_info_keytool_structural_signing_block(self):
        """keytool fallback: DN parsing plus v2+ detection from a structurally
        valid APK signing block sitting before the Central Directory."""
        fake_keytool = CompletedProcess(
            args=["keytool", "-printcert", "-jarfile", "synthetic.apk"],
            returncode=0,
            stdout="Owner: CN=SecAudit Fixture, OU=SecAudit\nValid from: 2026\nSHA256: AB:CD\n",
            stderr="",
        )
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "synthetic.apk"
            apk_path.write_bytes(_build_zip_with_signing_block(with_block=True))
            with mock.patch("lib.inventory.apksigner_bin", return_value=None), \
                 mock.patch("lib.inventory.keytool_bin", return_value="/bin/keytool"), \
                 mock.patch.object(C, "run", return_value=fake_keytool):
                info = INV._cert_info(apk_path)
        self.assertEqual(info.get("source"), "keytool")
        self.assertIn("CN=SecAudit Fixture", "".join(info.get("signer_dn", [])))
        self.assertIn("v2+ (APK Sig Block)", info.get("schemes", []))
        self.assertFalse(info.get("v1_only"))

    def test_cert_info_keytool_magic_bytes_outside_signing_block_are_not_modern(self):
        """A b'APK Sig Block 42' string that is not a structurally valid signing
        block (wrong position, broken frame, no v2 pair) must not produce a
        modern-signing claim: the fallback stays at v1-only evidence."""
        fake_keytool = CompletedProcess(
            args=["keytool", "-printcert", "-jarfile", "synthetic.apk"],
            returncode=0,
            stdout="Owner: CN=Legacy\nValid from: 2026\nSHA256: AB:CD\n",
            stderr="",
        )
        cases = [
            # Magic bytes inside file content, not framed as a signing block.
            b"PK\x03\x04" + b"\x00" * 16 + b"APK Sig Block 42" + b"\x00" * 16,
            # A frame whose size fields disagree.
            struct.pack("<Q", 999) + struct.pack("<QI", 36, 0x7109871A) + b"\x00" * 32
            + struct.pack("<Q", 24) + b"APK Sig Block 42",
            # A framed block without any v2 signature pair.
            struct.pack("<Q", 24) + struct.pack("<QI", 4, 0xDEADBEEF)
            + struct.pack("<Q", 24) + b"APK Sig Block 42",
        ]
        for idx, payload in enumerate(cases):
            with self.subTest(case=idx):
                with tempfile.TemporaryDirectory() as td:
                    apk_path = Path(td) / "synthetic.apk"
                    apk_path.write_bytes(payload)
                    with mock.patch("lib.inventory.apksigner_bin", return_value=None), \
                         mock.patch("lib.inventory.keytool_bin", return_value="/bin/keytool"), \
                         mock.patch.object(C, "run", return_value=fake_keytool):
                        info = INV._cert_info(apk_path)
                self.assertEqual(info.get("schemes"), ["v1 (JAR)"])
                self.assertTrue(info.get("v1_only"))
                self.assertNotIn("verification", info)  # keytool identity path: no failure state

    def test_cert_info_falls_back_to_keytool_when_apksigner_fails(self):
        """A non-zero apksigner run records the verification state and a
        best-effort keytool identity, and never claims a signing scheme."""
        failed_apksigner = CompletedProcess(
            args=["apksigner"], returncode=1, stdout="",
            stderr="DOES NOT VERIFY\nERROR: META-INF/MANIFEST.MF entry is malformed")
        fake_keytool = CompletedProcess(
            args=["keytool"], returncode=0, stdout="Owner: CN=Fallback\n", stderr="")
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "fallback.apk"
            apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
            with mock.patch("lib.inventory.apksigner_bin", return_value="/bin/apksigner"), \
                 mock.patch("lib.inventory.keytool_bin", return_value="/bin/keytool"), \
                 mock.patch.object(C, "run", side_effect=[failed_apksigner, fake_keytool]) as run_mock:
                info = INV._cert_info(apk_path)
        # Assert on what ran (apksigner first, keytool last) rather than an
        # exact call count, so an added no-op call cannot break the contract.
        commands = [call.args[0] for call in run_mock.call_args_list]
        self.assertGreaterEqual(len(commands), 2)
        self.assertIn("verify", commands[0])
        self.assertIn("-printcert", commands[-1])
        self.assertIn("CN=Fallback", "".join(info.get("signer_dn", [])))
        self.assertEqual(info.get("verification"), "invalid_signature")
        self.assertEqual(info.get("schemes"), [])
        self.assertFalse(info.get("v1_only"))
        # No scheme finding may be derived from a failed verification.
        self.assertIsNone(S._signing_scheme_finding({"cert": info}))

    def test_cert_info_verification_states_are_distinguished(self):
        """Tool-level failure, a rejected signature, an unsigned artifact, and
        missing tooling are distinct states; dual tool failure is not reported
        as missing tools."""
        cases = [
            # Tool could not complete verification (no rejection markers).
            ("verification_failed", CompletedProcess(
                args=["apksigner"], returncode=1, stdout="", stderr="kaboom: internal error")),
            # Tool ran and judged the signatures invalid.
            ("invalid_signature", CompletedProcess(
                args=["apksigner"], returncode=1, stdout="", stderr="DOES NOT VERIFY\nERROR: bad digest")),
            # Artifact carries no signing data at all.
            ("unsigned", CompletedProcess(
                args=["apksigner"], returncode=1, stdout="",
                stderr="DOES NOT VERIFY\nERROR: Missing META-INF/MANIFEST.MF")),
        ]
        for expected_state, failed_apksigner in cases:
            with self.subTest(state=expected_state):
                # Both tools present, both fail: not a missing-tools state.
                failing_keytool = CompletedProcess(
                    args=["keytool"], returncode=1, stdout="", stderr="no certificates")
                with tempfile.TemporaryDirectory() as td:
                    apk_path = Path(td) / "failed.apk"
                    apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
                    with mock.patch("lib.inventory.apksigner_bin", return_value="/bin/apksigner"), \
                         mock.patch("lib.inventory.keytool_bin", return_value="/bin/keytool"), \
                         mock.patch.object(C, "run", side_effect=[failed_apksigner, failing_keytool]):
                        info = INV._cert_info(apk_path)
                self.assertEqual(info.get("verification"), expected_state)
                self.assertEqual(info.get("schemes"), [])
                self.assertNotIn("neither apksigner nor keytool found", str(info.get("error")))
                self.assertIsNone(S._signing_scheme_finding({"cert": info}))

    def test_cert_info_errors_when_no_signing_tools(self):
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "synthetic.apk"
            apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
            with mock.patch("lib.inventory.apksigner_bin", return_value=None), \
                 mock.patch("lib.inventory.keytool_bin", return_value=None):
                info = INV._cert_info(apk_path)
        self.assertEqual(info.get("error"), "neither apksigner nor keytool found")
        self.assertEqual(info.get("verification"), "tool_unavailable")
        self.assertIsNone(S._signing_scheme_finding({"cert": info}))

    def test_cert_info_parses_apksigner_output(self):
        """apksigner output is parsed without an SDK: every signer, all
        schemes and exactly one 64-hex digest per signer."""
        digest1 = "ab" * 32
        digest2 = "cd" * 32
        fake_apksigner = CompletedProcess(
            args=["apksigner", "verify", "--verbose", "--print-certs", "synthetic.apk"],
            returncode=0,
            stdout=(
                "Signer #1 certificate DN: CN=First Signer, OU=SecAudit\n"
                "Signer #2 certificate DN: CN=Second Signer, OU=SecAudit\n"
                f"Signer #1 certificate SHA-256 digest: {digest1}\n"
                f"Signer #2 certificate SHA-256 digest: {digest2}\n"
                "Verified using v1: true\n"
                "Verified using v2: true\n"
                "Verified using v3: true\n"
            ),
            stderr="",
        )
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "synthetic.apk"
            apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
            with mock.patch("lib.inventory.apksigner_bin", return_value="/bin/apksigner"), \
                 mock.patch.object(C, "run", return_value=fake_apksigner):
                info = INV._cert_info(apk_path)
        self.assertEqual(info.get("source"), "apksigner")
        signers = info.get("signer_dn", [])
        self.assertEqual(signers, ["CN=First Signer, OU=SecAudit", "CN=Second Signer, OU=SecAudit"])
        schemes = " ".join(info.get("schemes", [])).lower()
        for scheme in ("v1", "v2", "v3"):
            self.assertIn(scheme, schemes)
        self.assertFalse(info.get("v1_only"))
        self.assertEqual(info.get("sha256_cert"), digest1)

    def test_cert_info_truncated_digest_is_not_recorded(self):
        """A digest that is not exactly 64 hex characters - shorter or longer -
        is malformed tool output and must not be recorded."""
        for bad_digest in ("0123456789abcdef", "ab" * 33):
            fake_apksigner = CompletedProcess(
                args=["apksigner"],
                returncode=0,
                stdout=(
                    "Signer #1 certificate DN: CN=Malformed\n"
                    f"Signer #1 certificate SHA-256 digest: {bad_digest}\n"
                    "Verified using v1: true\n"
                ),
                stderr="",
            )
            with tempfile.TemporaryDirectory() as td:
                apk_path = Path(td) / "malformed.apk"
                apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
                with mock.patch("lib.inventory.apksigner_bin", return_value="/bin/apksigner"), \
                     mock.patch.object(C, "run", return_value=fake_apksigner):
                    info = INV._cert_info(apk_path)
            self.assertEqual(info.get("source"), "apksigner")
            self.assertEqual(info.get("sha256_cert"), "", bad_digest)

    def test_cert_info_apksigner_digest_is_normalized_to_lowercase(self):
        """Both backends record the digest in the same canonical form, so an
        uppercase-emitting apksigner cannot diverge from the keytool path."""
        fake_apksigner = CompletedProcess(
            args=["apksigner"],
            returncode=0,
            stdout=(
                "Signer #1 certificate DN: CN=Upper\n"
                "Signer #1 certificate SHA-256 digest: " + "AB" * 32 + "\n"
                "Verified using v1: true\n"
            ),
            stderr="",
        )
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "upper.apk"
            apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
            with mock.patch("lib.inventory.apksigner_bin", return_value="/bin/apksigner"), \
                 mock.patch.object(C, "run", return_value=fake_apksigner):
                info = INV._cert_info(apk_path)
        self.assertEqual(info.get("source"), "apksigner")
        self.assertEqual(info.get("sha256_cert"), "ab" * 32)

    def test_cert_info_keytool_digest_is_normalized_and_validated(self):
        """keytool digests are colon-separated hex; the separators are
        stripped and the result must be exactly 64 hex characters."""
        groups = ":".join("AB" for _ in range(32))
        fake_keytool = CompletedProcess(
            args=["keytool"], returncode=0,
            stdout=f"Owner: CN=Keytool\nSHA256: {groups}\n", stderr="")
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "keytool.apk"
            apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
            with mock.patch("lib.inventory.apksigner_bin", return_value=None), \
                 mock.patch("lib.inventory.keytool_bin", return_value="/bin/keytool"), \
                 mock.patch.object(C, "run", return_value=fake_keytool):
                info = INV._cert_info(apk_path)
        self.assertEqual(info.get("source"), "keytool")
        self.assertEqual(info.get("sha256_cert"), "ab" * 32)

    def test_cert_info_keytool_short_digest_is_not_recorded(self):
        fake_keytool = CompletedProcess(
            args=["keytool"], returncode=0,
            stdout="Owner: CN=Keytool\nSHA256: AB:CD\n", stderr="")
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "keytool.apk"
            apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
            with mock.patch("lib.inventory.apksigner_bin", return_value=None), \
                 mock.patch("lib.inventory.keytool_bin", return_value="/bin/keytool"), \
                 mock.patch.object(C, "run", return_value=fake_keytool):
                info = INV._cert_info(apk_path)
        self.assertEqual(info.get("source"), "keytool")
        self.assertEqual(info.get("sha256_cert"), "")

    def test_structural_signing_block_on_tracked_fixtures(self):
        """The structural signing-block check accepts the real v2-signed
        fixture and rejects the v1-only one, with no tooling involved."""
        v2_apk = ROOT / "apks" / "sec-fixture-vuln.apk"
        v1_apk = ROOT / "apks" / "sec-fixture-v1only.apk"
        self.assertTrue(v2_apk.is_file() and v1_apk.is_file())
        self.assertTrue(INV._has_structural_apk_signing_block(v2_apk))
        self.assertFalse(INV._has_structural_apk_signing_block(v1_apk))

    def test_cert_info_v1_only_when_no_signing_block(self):
        """keytool fallback without a structurally valid signing block reports
        v1-only; the apksigner path never inspects raw bytes, so this must go
        through keytool."""
        fake_keytool = CompletedProcess(
            args=["keytool"], returncode=0,
            stdout="Owner: CN=Legacy\nValid from: 2026\nSHA256: AB:CD\n", stderr="")
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "legacy.apk"
            apk_path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
            with mock.patch("lib.inventory.apksigner_bin", return_value=None), \
                 mock.patch("lib.inventory.keytool_bin", return_value="/bin/keytool"), \
                 mock.patch.object(C, "run", return_value=fake_keytool):
                info = INV._cert_info(apk_path)
        self.assertEqual(info.get("source"), "keytool")
        self.assertTrue(info.get("v1_only"))
        self.assertEqual(info.get("schemes"), ["v1 (JAR)"])

    def test_keytool_fallback_magic_straddling_read_windows_is_not_modern(self):
        """A signing-block magic string split across read windows proves
        nothing on its own; only a structurally valid block before the Central
        Directory may claim a modern scheme."""
        magic = b"APK Sig Block 42"
        offset = 65536 - 8
        payload = b"X" * offset + magic + b"Y" * 1000

        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "straddle.apk"
            apk_path.write_bytes(payload)

            fake_keytool = CompletedProcess(
                args=["keytool"],
                returncode=0,
                stdout="Owner: CN=Test\nValid from: 2026\nSHA256: AA:BB:CC\n",
                stderr="",
            )

            with mock.patch("lib.inventory.apksigner_bin", return_value=None), \
                 mock.patch("lib.inventory.keytool_bin", return_value="/bin/keytool"), \
                 mock.patch.object(C, "run", return_value=fake_keytool):
                info = INV._cert_info(apk_path)
                self.assertTrue(info.get("v1_only"))
                self.assertEqual(info.get("schemes"), ["v1 (JAR)"])


class TestBadgingScalarParsing(unittest.TestCase):
    def test_sdk_version_scalars_are_unquoted(self):
        """aapt emits quoted scalals (targetSdkVersion:'34'); static.py int()s
        them, so the quotes must be stripped while name='...' lines stay
        verbatim for the regex consumers."""
        parsed = INV._parse_badging(
            "package: name='com.example' versionCode='7'\n"
            "targetSdkVersion:'34'\n"
            "sdkVersion:'21'\n"
            "uses-permission: name='android.permission.INTERNET'\n"
        )
        self.assertEqual(parsed["lines"]["targetSdkVersion"], ["34"])
        self.assertEqual(parsed["lines"]["sdkVersion"], ["21"])
        self.assertEqual(int(parsed["lines"]["targetSdkVersion"][0]), 34)
        self.assertIn("name='com.example'", parsed["lines"]["package"][0])
        self.assertEqual(parsed["lines"]["uses-permission"],
                         ["name='android.permission.INTERNET'"])

    def test_package_line_versions_populate_normalized_fields(self):
        """Normal aapt output carries the app versions only on the package:
        line, so the normalized versionName/versionCode entries are derived
        from it and the firsts map records the real values."""
        parsed = INV._parse_badging(
            "package: name='com.example.app' versionCode='70412' versionName='7.4.12' "
            "platformBuildVersionName='14' compileSdkVersion='34'\n"
            "sdkVersion:'24'\n"
            "targetSdkVersion:'34'\n"
            "application-label:'Example App'\n"
        )
        self.assertEqual(parsed["lines"]["versionCode"], ["70412"])
        self.assertEqual(parsed["lines"]["versionName"], ["7.4.12"])
        self.assertEqual(parsed["firsts"]["versionCode"], "70412")
        self.assertEqual(parsed["firsts"]["versionName"], "7.4.12")
        # The verbatim package line keeps every attribute for regex consumers.
        self.assertIn("versionName='7.4.12'", parsed["lines"]["package"][0])
        # Other key='value' attributes on the line are not mistaken for
        # version scalars.
        self.assertNotIn("platformBuildVersionName", parsed["lines"])
        # A package line without versions leaves the normalized fields unset.
        parsed_noversion = INV._parse_badging("package: name='com.example.bare'\n")
        self.assertIsNone(parsed_noversion["firsts"]["versionName"])
        self.assertIsNone(parsed_noversion["firsts"]["versionCode"])


class TestManifestParsing(unittest.TestCase):
    def test_parse_manifest(self):
        manifest_path = ROOT / "audit" / "fixtures" / "AndroidManifest.xml"
        if manifest_path.exists():
            data = S.parse_manifest(manifest_path)
            self.assertFalse(data.get("unparsed"))
            self.assertEqual(data.get("flags", {}).get("debuggable"), "true")
            self.assertEqual(data.get("flags", {}).get("allowBackup"), "true")
            self.assertEqual(data.get("flags", {}).get("usesCleartextTraffic"), "true")


class TestManifestPermissionsAndNetcfg(unittest.TestCase):
    def test_custom_permission_is_extracted_and_flagged(self):
        manifest = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
          package="com.example.test">
  <permission android:name="com.example.NORMAL"
              android:protectionLevel="normal" />
  <permission android:name="com.example.SIGNATURE"
              android:protectionLevel="signature" />
  <uses-permission android:name="android.permission.INTERNET" />
  <uses-permission-sdk-23 android:name="android.permission.CAMERA" />
</manifest>"""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "AndroidManifest.xml"
            path.write_text(manifest)
            data = S.parse_manifest(path)
        self.assertEqual([p["name"] for p in data["permissions_declared"]],
                         ["com.example.NORMAL", "com.example.SIGNATURE"])
        self.assertEqual(data["uses_permissions"],
                         ["android.permission.INTERNET", "android.permission.CAMERA"])
        findings = S.manifest_findings(data, [], None)
        custom = [f for f in findings if f.rule_id == "MANIFEST-CUSTOM-PERM"]
        self.assertEqual(len(custom), 1)
        self.assertIn("com.example.NORMAL", custom[0].evidence)
        self.assertNotIn("com.example.SIGNATURE", custom[0].evidence)

    def test_nested_trust_anchors_are_detected(self):
        issues = S._netcfg_findings(ROOT / "audit" / "fixtures" / "res")
        self.assertTrue(any(i["issue"] == "trusts user-installed CAs" for i in issues))
        self.assertTrue(any("base-config cleartext" in i["issue"] for i in issues))

    def test_nested_domain_config_cleartext_and_pinsets(self):
        # domain-config elements nest: a child inherits its parent's cleartext
        # permission, and pin-sets may live in nested configs and directly
        # under base-config.  Recursive trust-anchor scanning must keep
        # working unchanged.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            (xml_dir / "network_security_config.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                "<network-security-config>\n"
                '  <base-config>\n'
                "    <pin-set expiration=\"2028-01-01\">\n"
                '      <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>\n'
                '      <pin digest="SHA-256">BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=</pin>\n'
                "    </pin-set>\n"
                "  </base-config>\n"
                '  <domain-config cleartextTrafficPermitted="true">\n'
                "    <domain>parent.example.com</domain>\n"
                "    <domain-config>\n"
                "      <domain>nested.example.com</domain>\n"
                "      <pin-set expiration=\"2028-01-01\">\n"
                '        <pin digest="SHA-1">CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=</pin>\n'
                "      </pin-set>\n"
                "    </domain-config>\n"
                "  </domain-config>\n"
                "</network-security-config>"
            )
            issues = S._netcfg_findings(root)
            self.assertTrue(any(i["issue"] == "base-config cleartextTrafficPermitted=true" for i in issues) is False)
            self.assertTrue(any(
                i["issue"] == "domain-config cleartextTrafficPermitted=true"
                and i.get("host") == "parent.example.com"
                for i in issues
            ))
            self.assertTrue(any(
                i["issue"] == "domain-config inherits cleartextTrafficPermitted=true"
                and i.get("host") == "nested.example.com"
                for i in issues
            ), "a nested domain-config inherits its parent's cleartext permission")
            # Base-config pin-set (positive) and nested weak pin-set both surface.
            self.assertEqual(sum(1 for i in issues if i["issue"] == "pin-set present"), 2)
            self.assertTrue(any(i.get("tag") == "pin_strength" and "SHA-1" in i["issue"] for i in issues))

            mf = {
                "package_attr": "com.example",
                "custom_perms": [],
                "flags": {"networkSecurityConfig": "@xml/network_security_config"},
                "sdk": {"targetSdkVersion": "34"},
                "components": [],
            }
            findings = S.manifest_findings(mf, issues, None)
            self.assertTrue(any(f.rule_id == "MANIFEST-NETSEC-CFG" for f in findings))
            self.assertTrue(any(
                f.rule_id == "MANIFEST-PINNING" and f.extra.get("positive") for f in findings
            ))

    def test_netsec_debug_overrides_follow_debuggability_not_signing(self):
        # debug-overrides sections are honoured only while the app is
        # debuggable: a non-debuggable v1-only (or unknown-signing) build must
        # not raise active debug severity.  An unreadable flags container is
        # unknown, never silently non-debuggable.
        self.assertIsNone(S.debuggable_state({"flags": "not-a-dict"}))
        self.assertIsNone(S.debuggable_state(None))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            (xml_dir / "network_security_config.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                "<network-security-config>\n"
                "  <debug-overrides>\n"
                "    <trust-anchors>\n"
                '      <certificates src="user" />\n'
                "    </trust-anchors>\n"
                "  </debug-overrides>\n"
                "</network-security-config>"
            )
            net_issues = S._netcfg_findings(root)
            v1_inv = {"cert": {"schemes": ["v1 (JAR)"], "v1_only": True}}
            unknown_inv = {"cert": {"schemes": []}}

            for inv, label in ((v1_inv, "v1-only"), (unknown_inv, "unknown signing")):
                with self.subTest(signing=label):
                    data = {
                        "flags": {},
                        "sdk": {"targetSdkVersion": "35"},
                        "components": [],
                        "custom_perms": [],
                        "uses_permissions": [],
                    }
                    findings = S.manifest_findings(data, net_issues, None, inv=inv)
                    netsec = [f for f in findings if f.rule_id == "MANIFEST-NETSEC-CFG"]
                    self.assertEqual(len(netsec), 1)
                    self.assertEqual(
                        netsec[0].severity, "info",
                        "debug-only sections are inert without android:debuggable",
                    )
                    self.assertIn("debug_only_issues", netsec[0].extra)

            data_debug = {
                "flags": {"debuggable": "true"},
                "sdk": {"targetSdkVersion": "35"},
                "components": [],
                "custom_perms": [],
                "uses_permissions": [],
            }
            findings = S.manifest_findings(data_debug, net_issues, None, inv=v1_inv)
            netsec = [f for f in findings if f.rule_id == "MANIFEST-NETSEC-CFG"]
            self.assertEqual(netsec[0].severity, "high")

    def test_cleartext_attribute_contradicted_by_netsec_is_context(self):
        # On API 24+ the network security config overrides the manifest
        # attribute; when the config explicitly disables cleartext the
        # attribute is recorded as configuration context, not a confirmed
        # cleartext defect.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            (xml_dir / "network_security_config.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                "<network-security-config>\n"
                '  <base-config cleartextTrafficPermitted="false"/>\n'
                "</network-security-config>"
            )
            net_issues = S._netcfg_findings(root)
            self.assertTrue(any(n.get("tag") == "cleartext_disabled" for n in net_issues))
            mf = {
                "flags": {
                    "usesCleartextTraffic": "true",
                    "networkSecurityConfig": "@xml/network_security_config",
                },
                "sdk": {"targetSdkVersion": "34"},
                "components": [],
                "custom_perms": [],
            }
            findings = S.manifest_findings(mf, net_issues, None)
            cleartext = [f for f in findings if f.rule_id == "MANIFEST-CLEARTEXT"]
            self.assertEqual(len(cleartext), 1)
            self.assertEqual(cleartext[0].confidence, "potential")
            self.assertEqual(cleartext[0].severity, "info")
            self.assertIn("contradicted", cleartext[0].evidence)
            # The explicit config prohibition itself is never scored as a
            # network weakness.
            self.assertFalse(any(f.rule_id == "MANIFEST-NETSEC-CFG" for f in findings))

    def test_legacy_cleartext_default_is_contextual_lead(self):
        # Before API 28 cleartext is permitted by default; without any
        # configuring attribute or netsec the effective default is surfaced as
        # a potential lead (configuration context, never proven traffic).
        def _findings(target: str) -> list:
            mf = {
                "flags": {},
                "sdk": {"targetSdkVersion": target},
                "components": [],
                "custom_perms": [],
            }
            return S.manifest_findings(mf, [], None)

        legacy = [f for f in _findings("27") if f.rule_id == "MANIFEST-CLEARTEXT"]
        self.assertEqual(len(legacy), 1)
        self.assertEqual(legacy[0].confidence, "potential")
        self.assertEqual(legacy[0].severity, "info")
        self.assertIn("platform default permits cleartext", legacy[0].evidence)
        self.assertFalse(any(f.rule_id == "MANIFEST-CLEARTEXT" for f in _findings("28")))

    def test_fileprovider_paths_require_provider_reference(self):
        # Confirmed broad-grant exposure requires a provider whose meta-data
        # references the resource; an orphan <paths> XML is an informational
        # lead only.
        orphan_xml = '<paths><root-path name="all" path="/"/></paths>'
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            (xml_dir / "file_paths.xml").write_text(orphan_xml)

            orphan_mf = {"flags": {}, "components": [], "custom_perms": []}
            orphan = S._paths_finding(root, orphan_mf)
            self.assertIsNotNone(orphan)
            self.assertEqual(orphan.confidence, "potential")
            self.assertEqual(orphan.severity, "info")
            self.assertIn("no provider references", orphan.evidence)
            self.assertFalse(orphan.extra.get("provider_referenced"))

            referenced_mf = {
                "flags": {},
                "custom_perms": [],
                "components": [{
                    "tag": "provider",
                    "name": ".Fp",
                    "exported": True,
                    "metadata": [{"name": "android.support.FILE_PROVIDER_PATHS",
                                  "value": "@xml/file_paths"}],
                }],
            }
            referenced = S._paths_finding(root, referenced_mf)
            self.assertIsNotNone(referenced)
            self.assertEqual(referenced.confidence, "confirmed")
            self.assertTrue(referenced.extra.get("provider_referenced"))
            self.assertIn("declared by .Fp", referenced.evidence)
            self.assertEqual(referenced.severity, "high")

    def test_rule_metadata_reaches_finding_objects(self):
        finding = S._mk("MANIFEST-CLEARTEXT", "confirmed", "evidence")
        data = finding.as_dict()
        self.assertEqual(data["cwe"], "CWE-319")
        self.assertTrue(data["description"])
        self.assertTrue(data["impact"])
        self.assertTrue(data["remediation"])
        self.assertTrue(data["verify"])


class TestManifestExportedPartition(unittest.TestCase):
    """Verify component intent-filter partitioning and launcher activity exemptions."""

    def test_parse_manifest_captures_intent_filters(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "AndroidManifest.xml"
            path.write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">\n'
                '    <application>\n'
                '        <activity android:name=".MainActivity" android:exported="true">\n'
                '            <intent-filter>\n'
                '                <action android:name="android.intent.action.MAIN" />\n'
                '                <category android:name="android.intent.category.LAUNCHER" />\n'
                '            </intent-filter>\n'
                '            <intent-filter>\n'
                '                <action android:name="android.intent.action.VIEW" />\n'
                '                <category android:name="android.intent.category.DEFAULT" />\n'
                '                <category android:name="android.intent.category.BROWSABLE" />\n'
                '                <data android:scheme="secureaudit" android:host="login" />\n'
                '            </intent-filter>\n'
                '        </activity>\n'
                '    </application>\n'
                '</manifest>\n',
                encoding="utf-8",
            )
            data = S.parse_manifest(path)
        comp = data["components"][0]
        self.assertEqual(len(comp["intent_filters"]), 2)
        filter_launcher = comp["intent_filters"][0]
        self.assertEqual(filter_launcher["actions"], ["android.intent.action.MAIN"])
        self.assertEqual(filter_launcher["categories"], ["android.intent.category.LAUNCHER"])
        self.assertEqual(filter_launcher["schemes"], [])
        self.assertFalse(filter_launcher["has_data"])
        filter_deeplink = comp["intent_filters"][1]
        self.assertEqual(filter_deeplink["actions"], ["android.intent.action.VIEW"])
        self.assertIn("android.intent.category.BROWSABLE", filter_deeplink["categories"])
        self.assertEqual(filter_deeplink["schemes"], [("secureaudit", "login")])
        self.assertTrue(filter_deeplink["has_data"])

    def test_launcher_only_activity_is_exempt(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "activity",
                "name": "com.example.MainActivity",
                "exported": True,
                "intent_filters": [{
                    "actions": ["android.intent.action.MAIN"],
                    "categories": ["android.intent.category.LAUNCHER"],
                    "schemes": [],
                    "has_data": False,
                }],
            }],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))
        comp_findings = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-COMPONENTS"]
        self.assertEqual(len(comp_findings), 1)
        self.assertIn("launcher-exempt", comp_findings[0].evidence)
        self.assertIn("com.example.MainActivity", comp_findings[0].extra.get("launcher_exempt", []))

    def test_launcher_with_deeplink_exempts_launcher_registration_and_reports_deeplink(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "activity",
                "name": "com.example.MainActivity",
                "exported": True,
                "intent_filters": [
                    {
                        "actions": ["android.intent.action.MAIN"],
                        "categories": ["android.intent.category.LAUNCHER"],
                        "schemes": [],
                        "has_data": False,
                    },
                    {
                        "actions": ["android.intent.action.VIEW"],
                        "categories": ["android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"],
                        "schemes": [("secureaudit", "login")],
                        "has_data": True,
                    },
                ],
            }],
            "deeplinks": [{
                "component": "com.example.MainActivity",
                "type": "activity",
                "scheme": "secureaudit",
                "host": "login",
            }],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))
        deeplink_findings = [f for f in findings if f.rule_id == "MANIFEST-DEEPLINK"]
        self.assertEqual(len(deeplink_findings), 1)
        self.assertIn("secureaudit://login", deeplink_findings[0].evidence)
        comp_findings = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-COMPONENTS"]
        self.assertEqual(len(comp_findings), 1)
        self.assertIn("com.example.MainActivity", comp_findings[0].extra.get("launcher_exempt", []))

    def test_plain_exported_component_with_non_launcher_filter_fires_unguarded(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "receiver",
                "name": "com.example.BootReceiver",
                "exported": True,
                "intent_filters": [{
                    "actions": ["android.intent.action.BOOT_COMPLETED"],
                    "categories": [],
                    "schemes": [],
                    "has_data": False,
                }],
            }],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        no_perm = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-NO-PERM"]
        self.assertEqual(len(no_perm), 1)
        self.assertIn("com.example.BootReceiver", no_perm[0].evidence)

    def test_activity_alias_launcher_is_exempt(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "activity-alias",
                "name": "com.example.AliasMainActivity",
                "exported": True,
                "intent_filters": [{
                    "actions": ["android.intent.action.MAIN"],
                    "categories": ["android.intent.category.LAUNCHER"],
                    "schemes": [],
                    "has_data": False,
                }],
            }],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))
        comp_findings = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-COMPONENTS"]
        self.assertEqual(len(comp_findings), 1)
        self.assertIn("com.example.AliasMainActivity", comp_findings[0].extra.get("launcher_exempt", []))

    def test_main_action_without_launcher_category_is_not_exempt(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "activity",
                "name": "com.example.InternalActivity",
                "exported": True,
                "intent_filters": [{
                    "actions": ["android.intent.action.MAIN"],
                    "categories": ["android.intent.category.DEFAULT"],
                    "schemes": [],
                    "has_data": False,
                }],
            }],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        no_perm = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-NO-PERM"]
        self.assertEqual(len(no_perm), 1)
        self.assertIn("com.example.InternalActivity", no_perm[0].evidence)
        comp_findings = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-COMPONENTS"]
        self.assertEqual(len(comp_findings), 1)
        self.assertNotIn("com.example.InternalActivity", comp_findings[0].extra.get("launcher_exempt", []))

    def test_exported_component_without_intent_filters_is_not_exempt(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "activity",
                "name": "com.example.SecretActivity",
                "exported": True,
                "intent_filters": [],
            }],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        no_perm = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-NO-PERM"]
        self.assertEqual(len(no_perm), 1)
        self.assertIn("com.example.SecretActivity", no_perm[0].evidence)

    def test_launcher_with_permitted_companion_categories_is_exempt(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "activity",
                "name": "com.example.MainActivity",
                "exported": True,
                "intent_filters": [{
                    "actions": ["android.intent.action.MAIN"],
                    "categories": [
                        "android.intent.category.LAUNCHER",
                        "android.intent.category.DEFAULT",
                        "android.intent.category.LOCAL_INTERCEPTOR",
                        "android.intent.category.MULTIWINDOW_LAUNCHER",
                        "android.intent.category.MONKEY",
                        "android.intent.category.INFO",
                    ],
                    "schemes": [],
                    "has_data": False,
                }],
            }],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))
        comp_findings = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-COMPONENTS"]
        self.assertEqual(len(comp_findings), 1)
        self.assertIn("com.example.MainActivity", comp_findings[0].extra.get("launcher_exempt", []))

    def test_specialized_platform_launchers_are_exempt(self):
        for launcher_category in (
            "android.intent.category.LEANBACK_LAUNCHER",
            "android.intent.category.CAR_LAUNCHER",
        ):
            with self.subTest(category=launcher_category):
                data = {
                    "flags": {},
                    "components": [{
                        "tag": "activity",
                        "name": f"com.example.{launcher_category.split('.')[-1]}Activity",
                        "exported": True,
                        "intent_filters": [{
                            "actions": ["android.intent.action.MAIN"],
                            "categories": [launcher_category],
                            "schemes": [],
                            "has_data": False,
                        }],
                    }],
                    "deeplinks": [],
                    "custom_perms": [],
                }
                findings = S.manifest_findings(data, [], None)
                self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))

    def test_launcher_filter_with_data_is_not_exempt(self):
        # Intent filter declaring data specification or scheme cannot be a pure launcher filter
        data = {
            "flags": {},
            "components": [{
                "tag": "activity",
                "name": "com.example.DataMainActivity",
                "exported": True,
                "intent_filters": [{
                    "actions": ["android.intent.action.MAIN"],
                    "categories": ["android.intent.category.LAUNCHER"],
                    "schemes": [("custom", "host")],
                    "has_data": True,
                }],
            }],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        no_perm = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-NO-PERM"]
        self.assertEqual(len(no_perm), 1)
        self.assertIn("com.example.DataMainActivity", no_perm[0].evidence)

    def test_service_or_receiver_with_launcher_filter_is_not_exempt(self):
        # Only activities and activity-aliases can be legitimate application entry points
        data = {
            "flags": {},
            "components": [
                {
                    "tag": "service",
                    "name": "com.example.LauncherService",
                    "exported": True,
                    "intent_filters": [{
                        "actions": ["android.intent.action.MAIN"],
                        "categories": ["android.intent.category.LAUNCHER"],
                        "schemes": [],
                        "has_data": False,
                    }],
                },
                {
                    "tag": "receiver",
                    "name": "com.example.LauncherReceiver",
                    "exported": True,
                    "intent_filters": [{
                        "actions": ["android.intent.action.MAIN"],
                        "categories": ["android.intent.category.LAUNCHER"],
                        "schemes": [],
                        "has_data": False,
                    }],
                },
            ],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        no_perm_names = [f.evidence for f in findings if f.rule_id == "MANIFEST-EXPORTED-NO-PERM"]
        self.assertTrue(any("com.example.LauncherService" in ev for ev in no_perm_names))
        self.assertTrue(any("com.example.LauncherReceiver" in ev for ev in no_perm_names))

    def test_platform_normal_guard_stays_visible_as_weak_guard(self):
        # A normal protectionLevel platform permission is granted to every
        # requesting app, so it must not silence the exported-component
        # evidence the way a signature guard does.
        data = {
            "flags": {},
            "components": [
                {
                    "tag": "service",
                    "name": "com.example.SyncService",
                    "exported": True,
                    "permission": "android.permission.INTERNET",
                },
                {
                    "tag": "activity",
                    "name": "com.example.CameraActivity",
                    "exported": True,
                    "permission": "android.permission.CAMERA",
                },
            ],
            "deeplinks": [],
            "custom_perms": [],
            "uses_permissions": ["android.permission.INTERNET", "android.permission.CAMERA"],
        }
        findings = S.manifest_findings(data, [], None)
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))
        weak = [f for f in findings if f.rule_id == "MANIFEST-WEAK-PERM-GUARD"]
        self.assertEqual(len(weak), 1)
        self.assertEqual(weak[0].severity, "high")  # service surface
        self.assertIn("com.example.SyncService", weak[0].evidence)
        self.assertIn("android.permission.INTERNET", weak[0].evidence)
        self.assertNotIn("com.example.CameraActivity", weak[0].evidence)

    def test_inherited_platform_normal_guard_reports_inheritance(self):
        data = {
            "flags": {"permission": "android.permission.INTERNET"},
            "components": [{
                "tag": "service",
                "name": "com.example.InheritedService",
                "exported": True,
            }],
            "deeplinks": [],
            "custom_perms": [],
            "uses_permissions": ["android.permission.INTERNET"],
        }
        findings = S.manifest_findings(data, [], None)
        weak = [f for f in findings if f.rule_id == "MANIFEST-WEAK-PERM-GUARD"]
        self.assertEqual(len(weak), 1)
        self.assertIn("inherited via <application android:permission>", weak[0].evidence)

    def test_signature_guarded_component_stays_clean(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "service",
                "name": "com.example.SigService",
                "exported": True,
                "permission": "com.example.SIG_PERM",
            }],
            "deeplinks": [],
            "custom_perms": [{"name": "com.example.SIG_PERM", "protectionLevel": "signature"}],
        }
        findings = S.manifest_findings(data, [], None)
        self.assertFalse(any(f.rule_id == "MANIFEST-WEAK-PERM-GUARD" for f in findings))
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))

    def test_custom_normal_guard_links_to_component_without_duplicating_declaration(self):
        # An app-declared normal-level permission is granted to every
        # requesting app, so the component it guards is weakly gated: the
        # linkage is reported for the component while the declaration keeps
        # its single, unchanged custom-permission finding.
        data = {
            "flags": {},
            "components": [{
                "tag": "service",
                "name": "com.example.SyncService",
                "exported": True,
                "permission": "com.example.NORMAL_GUARD",
            }],
            "deeplinks": [],
            "custom_perms": [{"name": "com.example.NORMAL_GUARD", "protectionLevel": "normal"}],
        }
        findings = S.manifest_findings(data, [], None)
        custom = [f for f in findings if f.rule_id == "MANIFEST-CUSTOM-PERM"]
        self.assertEqual(len(custom), 1)
        self.assertIn("com.example.NORMAL_GUARD", custom[0].evidence)
        self.assertNotIn("SyncService", custom[0].evidence)
        weak = [f for f in findings if f.rule_id == "MANIFEST-WEAK-PERM-GUARD"]
        self.assertEqual(len(weak), 1)
        self.assertIn("com.example.SyncService", weak[0].evidence)
        self.assertIn("com.example.NORMAL_GUARD", weak[0].evidence)
        self.assertEqual(weak[0].extra.get("component"), "com.example.SyncService")
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))

    def test_custom_signature_guard_stays_strong(self):
        data = {
            "flags": {},
            "components": [{
                "tag": "service",
                "name": "com.example.SigService",
                "exported": True,
                "permission": "com.example.SIG_GUARD",
            }],
            "deeplinks": [],
            "custom_perms": [{"name": "com.example.SIG_GUARD", "protectionLevel": "signature"}],
        }
        findings = S.manifest_findings(data, [], None)
        self.assertFalse(any(f.rule_id == "MANIFEST-WEAK-PERM-GUARD" for f in findings))
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))

    def test_launcher_activity_with_secondary_non_launcher_filter_is_reported(self):
        # A MAIN/LAUNCHER filter exempts only the launcher entry: a separate
        # secondary filter with neither a launcher role nor scheme data (so no
        # deeplink coverage) leaves the component invocable by other apps.
        data = {
            "flags": {},
            "components": [{
                "tag": "activity",
                "name": "com.example.MainActivity",
                "exported": True,
                "intent_filters": [
                    {
                        "actions": ["android.intent.action.MAIN"],
                        "categories": ["android.intent.category.LAUNCHER"],
                        "schemes": [],
                        "has_data": False,
                    },
                    {
                        "actions": ["android.intent.action.SEND"],
                        "categories": ["android.intent.category.DEFAULT"],
                        "schemes": [],
                        "has_data": False,
                    },
                ],
            }],
            "deeplinks": [],
            "custom_perms": [],
        }
        findings = S.manifest_findings(data, [], None)
        no_perm = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-NO-PERM"]
        self.assertEqual(len(no_perm), 1)
        self.assertIn("com.example.MainActivity", no_perm[0].evidence)
        self.assertIn("secondary intent-filter", no_perm[0].evidence)
        # The component is no longer presented as launcher-exempt in the
        # exported inventory, since the exemption no longer covers it.
        comp_findings = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-COMPONENTS"]
        self.assertEqual(len(comp_findings), 1)
        self.assertNotIn("com.example.MainActivity", comp_findings[0].extra.get("launcher_exempt", []))

    def test_legacy_provider_export_default_models_target_sdk(self):
        # <provider> without android:exported defaults to exported only while
        # minSdkVersion or targetSdkVersion is <= 16; from 17 on (and when the
        # SDK cannot be determined) the default is not exported.  Exercised
        # through parse_manifest so the modeled default matches real decode
        # output.
        def _manifest(min_sdk: str | None, target_sdk: str | None) -> str:
            sdk_attr = ""
            if min_sdk or target_sdk:
                parts = []
                if min_sdk:
                    parts.append(f'android:minSdkVersion="{min_sdk}"')
                if target_sdk:
                    parts.append(f'android:targetSdkVersion="{target_sdk}"')
                sdk_attr = "<uses-sdk " + " ".join(parts) + "/>"
            return (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">\n'
                f"  {sdk_attr}\n"
                "  <application>\n"
                '    <provider android:name=".LegacyProvider" android:authorities="com.example.legacy"/>\n'
                "  </application>\n"
                "</manifest>\n"
            )

        for min_sdk, target_sdk, expect_exported in (
            ("24", "16", True),   # legacy target keeps the exported default
            ("16", "17", False),  # the platform parser keys on targetSdk, not minSdk
            ("24", "30", False),
            (None, None, False),  # unknown SDK never invents reachability
            (None, "16", True),   # target alone decides
            ("24", "-5", False),  # an implausible SDK value is unknown, not ancient
            ("24", "abc", False),
        ):
            with self.subTest(min_sdk=min_sdk, target_sdk=target_sdk):
                with tempfile.TemporaryDirectory() as td:
                    path = Path(td) / "AndroidManifest.xml"
                    path.write_text(_manifest(min_sdk, target_sdk), encoding="utf-8")
                    mf = S.parse_manifest(path)
                provider = mf["components"][0]
                self.assertEqual(provider["exported"], expect_exported)
                self.assertIsNone(provider["exported_attr"])
                findings = S.manifest_findings(mf, [], None)
                no_perm = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-NO-PERM"]
                self.assertEqual(bool(no_perm), expect_exported)
                exported = [f for f in findings if f.rule_id == "MANIFEST-EXPORTED-COMPONENTS"]
                self.assertEqual(bool(exported), expect_exported)


class TestFrameworkDetection(unittest.TestCase):
    """Framework fingerprinting must be evidence-based and never scored."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.tree = self.root / "apktool"

    def tearDown(self):
        self.td.cleanup()

    def _marker(self, rel):
        path = self.tree / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")

    def test_flutter_is_detected_from_assets_and_library(self):
        self._marker("assets/flutter_assets")
        self._marker("lib/arm64-v8a/libflutter.so")
        self._marker("AndroidManifest.xml")
        fw = S.detect_framework(self.tree)
        self.assertEqual(fw["name"], "flutter")
        self.assertEqual(fw["language"], "Dart")
        self.assertTrue(fw["opaque"])
        self.assertIn("assets/flutter_assets", fw["evidence"])
        self.assertIn("lib/arm64-v8a/libflutter.so", fw["evidence"])
        finding = S._framework_finding(fw)
        self.assertEqual(finding.rule_id, "MANIFEST-FRAMEWORK")
        self.assertEqual(finding.severity, "info")
        self.assertEqual(finding.confidence, "confirmed")

    def test_react_native_bundle_is_detected(self):
        self._marker("assets/index.android.bundle")
        fw = S.detect_framework(self.tree)
        self.assertEqual(fw["name"], "react-native")
        self.assertEqual(fw["language"], "JavaScript")
        self.assertTrue(fw["opaque"])

    def test_capacitor_config_is_detected(self):
        self._marker("assets/capacitor.config.json")
        fw = S.detect_framework(self.tree)
        self.assertEqual(fw["name"], "capacitor")
        self.assertTrue(fw["opaque"])

    def test_native_library_alone_is_not_opaque(self):
        # A JNI library is covered by the native rule surface, so the app is
        # not reported as an opaque runtime.
        self._marker("lib/arm64-v8a/libfoo.so")
        fw = S.detect_framework(self.tree)
        self.assertEqual(fw["name"], "native")
        self.assertFalse(fw["opaque"])
        self.assertEqual(fw["native_libraries"], 1)
        self.assertIsNone(S._framework_finding(fw))

    def test_plain_java_app_has_no_framework(self):
        self._marker("AndroidManifest.xml")
        self._marker("smali/com/example/MainActivity.smali")
        fw = S.detect_framework(self.tree)
        self.assertEqual(fw["name"], "java")
        self.assertFalse(fw["opaque"])
        self.assertIsNone(S._framework_finding(fw))

    def test_missing_tree_is_unknown(self):
        fw = S.detect_framework(self.root / "nope")
        self.assertEqual(fw["name"], "unknown")
        self.assertFalse(fw["opaque"])
        self.assertIsNone(S._framework_finding(fw))

    def test_framework_is_recorded_in_manifest_rules(self):
        rule = RM.MANIFEST_RULES["MANIFEST-FRAMEWORK"]
        self.assertEqual(rule["severity"], "info")
        self.assertEqual(rule["masvs"], "MASVS-RESILIENCE-1")
        self.assertTrue(rule.get("remediation"))
        self.assertTrue(rule.get("verify"))
        self.assertIn("framework", RM.rule_slot_keys())

    def test_framework_block_and_limitation_track_opacity(self):
        flutter = {"name": "flutter", "language": "Dart", "opaque": True,
                   "evidence": ["assets/flutter_assets"]}
        self.assertIn("**Framework:** flutter", R._framework_block(flutter))
        self.assertIn("application logic in Dart", R._framework_block(flutter))
        self.assertIn("Dart bytecode", R._framework_limit(flutter))
        for plain in ({"name": "java", "opaque": False},
                      {"name": "native", "opaque": False},
                      {"name": "unknown"}, {}):
            self.assertEqual(R._framework_block(plain), "")
            self.assertEqual(R._framework_limit(plain), "")

    def test_report_reads_framework_from_static_json_fallback(self):
        # `clean` may remove static.json but keeps inventory.json; the report
        # must fall back to whichever survives instead of losing the note.
        work = self.root / "work"
        pkg_dir = work / "com.example"
        pkg_dir.mkdir(parents=True)
        apk = self.root / "app.apk"
        (pkg_dir / "apk.path").write_text(str(apk))
        (pkg_dir / "inventory.json").write_text(json.dumps({"package": "com.example"}))
        # A surviving static.json carries the stage's findings list (the stage
        # writer always emits it) plus the framework block the fallback reads.
        (pkg_dir / "static.json").write_text(json.dumps({
            "findings": [],
            "framework": {"name": "flutter", "language": "Dart", "opaque": True,
                          "evidence": ["assets/flutter_assets"]}}))
        env = {"SECAUDIT_WORK_DIR": str(work),
               "SECAUDIT_REPORTS_DIR": str(self.root / "reports")}
        with mock.patch.dict(os.environ, env):
            self.assertEqual(R.run([apk]), 0)
        report = (self.root / "reports" / "com.example-report.md").read_text()
        self.assertIn("**Framework:** flutter", report)
        self.assertIn("Dart bytecode", report)


class TestPermissionGating(unittest.TestCase):
    """Reachability annotation and severity demotion for permission-gated APIs."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.CONFIG = {"scan": {"skip_thirdparty_paths": []}}
        self.temp_dir = tempfile.TemporaryDirectory()
        self.src = Path(self.temp_dir.name)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.temp_dir.cleanup()

    def test_sms_call_without_permission_demoted_to_info(self):
        (self.src / "SMSActivity.java").write_text(
            'class SMSActivity { void send() { android.telephony.SmsManager.getDefault().sendTextMessage("5551234", null, "msg", null, null); } }'
        )
        findings = S.scan_code(self.src)
        self.assertTrue(any(f.rule_id == "PRIV-SMS" for f in findings))
        S.annotate_permission_reachability(findings, declared_permissions=["android.permission.INTERNET"])
        sms_finding = next(f for f in findings if f.rule_id == "PRIV-SMS")
        self.assertEqual(sms_finding.severity, "info")
        self.assertEqual(sms_finding.reachability, "permission_not_declared")
        self.assertEqual(sms_finding.reachability_annotation, "(unreachable at runtime — no SEND_SMS declared)")

    def test_sms_call_with_permission_declared_unchanged(self):
        (self.src / "SMSActivity.java").write_text(
            'class SMSActivity { void send() { android.telephony.SmsManager.getDefault().sendTextMessage("5551234", null, "msg", null, null); } }'
        )
        findings = S.scan_code(self.src)
        S.annotate_permission_reachability(findings, declared_permissions=["android.permission.SEND_SMS"])
        sms_finding = next(f for f in findings if f.rule_id == "PRIV-SMS")
        self.assertEqual(sms_finding.severity, "high")
        self.assertFalse(sms_finding.reachability)
        self.assertFalse(sms_finding.reachability_annotation)

    def test_location_call_with_only_coarse_permission_not_gated(self):
        (self.src / "LocationActivity.java").write_text(
            'class LocationActivity { void locate(android.location.LocationManager lm) { lm.getLastKnownLocation("network"); } }'
        )
        findings = S.scan_code(self.src)
        self.assertTrue(any(f.rule_id == "PRIV-LOCATION" for f in findings))
        S.annotate_permission_reachability(findings, declared_permissions=["android.permission.ACCESS_COARSE_LOCATION"])
        loc_finding = next(f for f in findings if f.rule_id == "PRIV-LOCATION")
        self.assertEqual(loc_finding.severity, "medium")
        self.assertFalse(loc_finding.reachability)
        self.assertFalse(loc_finding.reachability_annotation)

    def test_location_call_without_permission_demoted_to_info(self):
        (self.src / "LocationActivity.java").write_text(
            'class LocationActivity { void locate(android.location.LocationManager lm) { lm.getLastKnownLocation("gps"); } }'
        )
        findings = S.scan_code(self.src)
        S.annotate_permission_reachability(findings, declared_permissions=[])
        loc_finding = next(f for f in findings if f.rule_id == "PRIV-LOCATION")
        self.assertEqual(loc_finding.severity, "info")
        self.assertEqual(loc_finding.reachability, "permission_not_declared")
        self.assertEqual(
            loc_finding.reachability_annotation,
            "(unreachable at runtime — no ACCESS_FINE_LOCATION or ACCESS_COARSE_LOCATION declared)",
        )

    def test_device_id_call_without_permission_demoted_to_info(self):
        (self.src / "DeviceActivity.java").write_text(
            'class DeviceActivity { void read(android.telephony.TelephonyManager tm) { tm.getDeviceId(); } }'
        )
        findings = S.scan_code(self.src)
        self.assertTrue(any(f.rule_id == "PRIV-DEVICE-ID" for f in findings))
        S.annotate_permission_reachability(findings, declared_permissions=[])
        dev_finding = next(f for f in findings if f.rule_id == "PRIV-DEVICE-ID")
        self.assertEqual(dev_finding.severity, "info")
        self.assertEqual(dev_finding.reachability, "permission_not_declared")
        self.assertEqual(dev_finding.reachability_annotation, "(unreachable at runtime — no READ_PHONE_STATE declared)")

    def test_declared_permission_without_code_call_produces_no_finding(self):
        (self.src / "EmptyActivity.java").write_text(
            'class EmptyActivity { void run() { int x = 42; } }'
        )
        findings = S.scan_code(self.src)
        S.annotate_permission_reachability(
            findings,
            declared_permissions=[
                "android.permission.SEND_SMS",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.READ_PHONE_STATE",
                "android.permission.SYSTEM_ALERT_WINDOW",
            ],
        )
        self.assertEqual(len(findings), 0)

    def test_overlay_window_without_permission_demoted_to_info(self):
        (self.src / "OverlayActivity.java").write_text(
            'class OverlayActivity { int type = android.view.WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY; }'
        )
        findings = S.scan_code(self.src)
        self.assertTrue(any(f.rule_id == "PLAT-OVERLAY-WINDOW" for f in findings))
        S.annotate_permission_reachability(findings, declared_permissions=[])
        overlay_finding = next(f for f in findings if f.rule_id == "PLAT-OVERLAY-WINDOW")
        self.assertEqual(overlay_finding.severity, "info")
        self.assertEqual(overlay_finding.reachability, "permission_not_declared")
        self.assertEqual(overlay_finding.reachability_annotation, "(unreachable at runtime — no SYSTEM_ALERT_WINDOW declared)")

    def test_permission_gated_lead_segregated_to_triage_annex_with_inline_annotation(self):
        work = self.src / "work"
        reports = self.src / "reports"
        slug_dir = work / "com.example.unreachable"
        slug_dir.mkdir(parents=True)
        reports.mkdir(parents=True)
        apk = self.src / "app.apk"
        (slug_dir / "apk.path").write_text(str(apk))
        (slug_dir / "inventory.json").write_text(json.dumps({"package": "com.example.unreachable"}))

        static_findings = [
            {
                "rule_id": "PRIV-DEVICE-ID",
                "title": "Persistent device identifier read (IMEI / phone number / SIM)",
                "severity": "info",
                "confidence": "potential",
                "evidence": "tm.getDeviceId()",
                "location": "Device.java:10",
                "reachability": "permission_not_declared",
                "reachability_annotation": "(unreachable at runtime — no READ_PHONE_STATE declared)",
                "source": "static",
            },
            {
                "rule_id": "CONF-1",
                "title": "Active Critical Defect",
                "severity": "critical",
                "confidence": "confirmed",
                "evidence": "hardcoded key",
                "location": "Security.java:12",
                "source": "static",
            },
        ]
        (slug_dir / "static.json").write_text(json.dumps({"findings": static_findings}))

        with mock.patch.dict(os.environ, {
            "SECAUDIT_WORK_DIR": str(work),
            "SECAUDIT_REPORTS_DIR": str(reports),
        }):
            out_path = R.render_app(apk).path
            report_text = out_path.read_text(encoding="utf-8")

            findings_section = report_text.split("## 4. Findings")[1].split("## 5. Methodology")[0]
            self.assertIn("Active Critical Defect", findings_section)
            self.assertNotIn("Persistent device identifier read", findings_section)

            self.assertIn("## Appendix B — Analyst triage (unverified leads)", report_text)
            appendix_section = report_text.split("## Appendix B — Analyst triage (unverified leads)")[1]
            self.assertIn("Persistent device identifier read", appendix_section)
            self.assertIn("(unreachable at runtime — no READ_PHONE_STATE declared)", appendix_section)
            self.assertNotIn("Active Critical Defect", appendix_section)

    def test_permission_gated_lead_rendered_inline_in_primary_when_include_potential(self):
        work = self.src / "work"
        reports = self.src / "reports"
        slug_dir = work / "com.example.unreachable"
        slug_dir.mkdir(parents=True)
        reports.mkdir(parents=True)
        apk = self.src / "app.apk"
        (slug_dir / "apk.path").write_text(str(apk))
        (slug_dir / "inventory.json").write_text(json.dumps({"package": "com.example.unreachable"}))

        static_findings = [
            {
                "rule_id": "PRIV-SMS",
                "title": "SMS send or inbox access",
                "severity": "info",
                "confidence": "likely",
                "evidence": "sendTextMessage()",
                "location": "SMS.java:10",
                "reachability": "permission_not_declared",
                "reachability_annotation": "(unreachable at runtime — no SEND_SMS declared)",
                "source": "static",
            },
        ]
        (slug_dir / "static.json").write_text(json.dumps({"findings": static_findings}))

        with mock.patch.dict(os.environ, {
            "SECAUDIT_WORK_DIR": str(work),
            "SECAUDIT_REPORTS_DIR": str(reports),
        }):
            out_path = R.render_app(apk, include_potential=True).path
            report_text = out_path.read_text(encoding="utf-8")

            findings_section = report_text.split("## 4. Findings")[1].split("## 5. Methodology")[0]
            self.assertIn("SMS send or inbox access (unreachable at runtime — no SEND_SMS declared)", findings_section)

    def test_annotate_permission_reachability_on_findings_and_dicts(self):
        finding_obj = RM.Finding(
            rule_id="PRIV-SMS",
            title="SMS send",
            severity="high",
            masvs="MASVS-PRIVACY-2",
            confidence="likely",
            evidence="sendTextMessage()",
        )
        finding_dict = {
            "rule_id": "PRIV-DEVICE-ID",
            "title": "Device ID",
            "severity": "medium",
            "confidence": "potential",
            "evidence": "getDeviceId()",
        }
        items = [finding_obj, finding_dict]
        S.annotate_permission_reachability(items, declared_permissions=[])
        self.assertEqual(finding_obj.severity, "info")
        self.assertEqual(finding_obj.reachability, "permission_not_declared")
        self.assertEqual(finding_obj.reachability_annotation, "(unreachable at runtime — no SEND_SMS declared)")
        self.assertEqual(finding_dict["severity"], "info")
        self.assertEqual(finding_dict["reachability"], "permission_not_declared")
        self.assertEqual(finding_dict["reachability_annotation"], "(unreachable at runtime — no READ_PHONE_STATE declared)")

    def test_extract_declared_permissions_from_manifest_and_badging(self):
        manifest_data = {
            "uses_permissions": ["android.permission.INTERNET", "android.permission.CAMERA"]
        }
        badging_data = {
            "lines": {
                "uses-permission": [
                    "name='android.permission.SEND_SMS'",
                    "name='android.permission.ACCESS_FINE_LOCATION'",
                ],
                "uses-permission:": [
                    "name='android.permission.READ_PHONE_STATE'",
                ],
            }
        }
        perms = S.extract_declared_permissions(manifest_data, badging_data)
        self.assertIn("android.permission.INTERNET", perms)
        self.assertIn("android.permission.CAMERA", perms)
        self.assertIn("android.permission.SEND_SMS", perms)
        self.assertIn("android.permission.ACCESS_FINE_LOCATION", perms)
        self.assertIn("android.permission.READ_PHONE_STATE", perms)

    def test_soft_gate_branch_preserves_severity_and_annotates(self):
        mock_requirements = {
            "TEST-SOFT-RULE": (("android.permission.RECORD_AUDIO",), "soft")
        }
        finding = RM.Finding(
            rule_id="TEST-SOFT-RULE",
            title="Audio Recording",
            severity="medium",
            masvs="MASVS-PRIVACY-1",
            confidence="likely",
            evidence="recordAudio()",
        )
        with mock.patch.dict(RC.PERMISSION_REQUIREMENTS, mock_requirements):
            S.annotate_permission_reachability([finding], declared_permissions=[])
            self.assertEqual(finding.severity, "medium")
            self.assertEqual(finding.reachability, "permission_not_declared")
            self.assertEqual(
                finding.reachability_annotation,
                "(unreachable at runtime — no RECORD_AUDIO declared)",
            )

    def test_unparsed_manifest_without_badging_skips_reachability_gating(self):
        finding = RM.Finding(
            rule_id="PRIV-SMS",
            title="SMS send",
            severity="high",
            masvs="MASVS-PRIVACY-2",
            confidence="likely",
            evidence="sendTextMessage()",
        )
        manifest_data = {"unparsed": True, "uses_permissions": []}
        badging_data = None
        perms = S.extract_declared_permissions(manifest_data, badging_data)
        self.assertEqual(len(perms), 0)

        if manifest_data.get("unparsed") and not perms:
            pass
        else:
            S.annotate_permission_reachability([finding], perms)
        self.assertEqual(finding.severity, "high")
        self.assertFalse(finding.reachability)

    def test_analyse_apk_permission_gating_end_to_end(self):
        work = self.src / "work"
        slug_dir = work / "com.example.synthetic"
        slug_dir.mkdir(parents=True)
        apktool_dir = slug_dir / "apktool"
        apktool_dir.mkdir(parents=True)
        jadx_dir = slug_dir / "jadx" / "sources" / "com" / "example"
        jadx_dir.mkdir(parents=True)

        manifest_xml = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.synthetic">
    <application android:label="SyntheticApp" />
</manifest>"""
        (apktool_dir / "AndroidManifest.xml").write_text(manifest_xml, encoding="utf-8")

        source_code = """package com.example;
class GatingActivity {
    void doCalls(android.telephony.SmsManager sms, android.location.LocationManager loc) {
        sms.sendTextMessage("5551234", null, "test", null, null);
        loc.getLastKnownLocation("gps");
    }
}"""
        (jadx_dir / "GatingActivity.java").write_text(source_code, encoding="utf-8")

        apk = self.src / "synthetic.apk"
        apk.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
        (slug_dir / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")

        inv_data = {
            "package": "com.example.synthetic",
            "cert": {"owner": "test"},
            "badging": {
                "lines": {
                    "uses-permission": [
                        "name='android.permission.ACCESS_COARSE_LOCATION'"
                    ]
                }
            },
        }
        (slug_dir / "inventory.json").write_text(json.dumps(inv_data), encoding="utf-8")

        with mock.patch.dict(os.environ, {"SECAUDIT_WORK_DIR": str(work)}), \
             mock.patch.object(S, "decode", return_value=apktool_dir):
            res = S.analyse_apk(apk, skip_decompile=True)
            findings = res.get("findings", [])
            by_id = {f["rule_id"]: f for f in findings if f.get("rule_id")}

            self.assertIn("PRIV-SMS", by_id)
            self.assertEqual(by_id["PRIV-SMS"].get("severity"), "info")
            self.assertEqual(by_id["PRIV-SMS"].get("reachability"), "permission_not_declared")
            self.assertIn("no SEND_SMS declared", by_id["PRIV-SMS"].get("reachability_annotation", ""))

            self.assertIn("PRIV-LOCATION", by_id)
            self.assertEqual(by_id["PRIV-LOCATION"].get("severity"), "medium")
            self.assertNotIn("reachability", by_id["PRIV-LOCATION"])

    def test_keytool_structural_sig_block_is_unverified_and_emits_no_modern_positive(self):
        from lib import inventory as INV
        from lib import static_manifest as SM

        apk = self.src / "structural.apk"
        apk.write_bytes(b"PK\x05\x06" + b"\x00" * 18)

        fake_proc = mock.Mock(
            returncode=0,
            stdout="Owner: CN=Test\nSHA256: AA:BB\n",
            stderr="",
        )
        with mock.patch.object(INV, "apksigner_bin", return_value=None), \
             mock.patch.object(INV, "keytool_bin", return_value="/usr/bin/keytool"), \
             mock.patch.object(INV.C, "run", return_value=fake_proc), \
             mock.patch.object(INV, "_has_structural_apk_signing_block", return_value=True):
            cert = INV._cert_info(apk)
        self.assertEqual(cert.get("verification"), "unverified_structural")
        self.assertFalse(cert.get("v1_only"))
        self.assertIsNone(SM._signing_scheme_finding({"cert": cert}))


class TestApkSizeCap(unittest.TestCase):
    """Archive-level APK size cap at the inventory stage entry.

    Above ``scan.max_apk_bytes`` the inventory result records the warning and
    processing continues; with ``scan.max_apk_bytes_strict`` the stage is
    refused before any tool runs (the pipeline contract records that
    pre-flight refusal ``not_run``, never ``error``).  Archives below the cap
    are processed exactly as before.
    """

    def setUp(self):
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
        self.td.cleanup()

    def _apk(self, name: str, size: int) -> Path:
        p = self.root / name
        p.write_bytes(b"PK\x03\x04" + b"0" * size)
        return p

    def _run_inventory(self, apk: Path, scan_cfg: dict) -> dict:
        with mock.patch.object(INV, "aapt_bin", return_value=None), \
             mock.patch.object(INV, "_cert_info", return_value={}):
            return INV.inventory(apk, cfg=C.Config({"scan": scan_cfg}))

    def test_below_the_cap_is_processed_unchanged(self):
        apk = self._apk("small.apk", 200)
        res = self._run_inventory(apk, {"max_apk_bytes": 1000})
        self.assertEqual(res["size_bytes"], apk.stat().st_size)
        self.assertNotIn("size_warnings", res)

    def test_above_the_cap_warns_and_continues(self):
        apk = self._apk("big.apk", 500)
        warns: list[str] = []
        with mock.patch.object(C, "warn", side_effect=lambda msg, **kw: warns.append(str(msg))):
            res = self._run_inventory(apk, {"max_apk_bytes": 100})
        self.assertEqual(res.get("size_warnings"), [
            f"APK size {apk.stat().st_size} bytes exceeds scan.max_apk_bytes 100 (big.apk)",
        ])
        # The warning is advisory: certificate metadata collection still ran
        # and the result artefact was written.
        self.assertIn("cert", res)
        self.assertTrue(list(self.work.rglob("inventory.json")))
        self.assertTrue(any("exceeds scan.max_apk_bytes" in w for w in warns))

    def test_strict_refusal_raises_stage_unavailable_before_any_tool_or_artefact(self):
        apk = self._apk("huge.apk", 500)
        cfg = C.Config({"scan": {"max_apk_bytes": 100, "max_apk_bytes_strict": True}})
        with mock.patch.object(INV, "aapt_bin", return_value=None), \
             mock.patch.object(INV, "_cert_info", return_value={}) as cert_mock:
            with self.assertRaises(C.StageUnavailable) as ctx:
                INV.inventory(apk, cfg=cfg)
        self.assertIn("scan.max_apk_bytes_strict", str(ctx.exception))
        cert_mock.assert_not_called()
        self.assertEqual(list(self.work.rglob("inventory.json")), [])


if __name__ == "__main__":
    unittest.main()
