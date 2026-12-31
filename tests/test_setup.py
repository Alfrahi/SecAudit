"""Unit tests for the non-destructive ``sec-audit setup`` command and helpers."""
from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_ROOT = Path(__file__).resolve().parent.parent
_AUDIT = _ROOT / "audit"
if str(_AUDIT) not in sys.path:
    sys.path.insert(0, str(_AUDIT))

import audit as CLI  # noqa: E402
from lib import common as C  # noqa: E402
from lib import device as D  # noqa: E402
from lib import frida_setup as FS  # noqa: E402
from lib import mobsf as M  # noqa: E402
from lib import zap as Z  # noqa: E402


def _capture(fn, *args, **kwargs) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fn(*args, **kwargs)
    return rc, buf.getvalue()


class TestSetupCommand(unittest.TestCase):
    """Tests for ``setup doctor``, ``setup env``, and ``setup services``."""

    def test_parser_setup_subactions_and_global_position(self):
        p = CLI.build_parser()
        for action in ("doctor", "env", "services"):
            a1 = p.parse_args(["--strict", "setup", action])
            a2 = p.parse_args(["setup", action, "--strict"])
            self.assertEqual(a1.cmd, "setup")
            self.assertEqual(a1.setup_action, action)
            self.assertTrue(a1.strict)
            self.assertEqual(a2.setup_action, action)
            self.assertTrue(a2.strict)

    def test_setup_doctor_all_pass(self):
        with tempfile.TemporaryDirectory() as td:
            fake_java = Path(td) / "java"
            fake_java.write_text("")
            fake_sdk = Path(td) / "sdk"
            fake_sdk.mkdir()
            fake_zap = Path(td) / "zap.sh"
            fake_zap.write_text("")
            cfg = {"device": {"emulator_default": "Root"}, "mobsf": {"enabled": True}}
            with (
                mock.patch.object(C, "java_bin", return_value=str(fake_java)),
                mock.patch.object(C, "get_android_sdk", return_value=fake_sdk),
                mock.patch.object(C, "which", side_effect=lambda b: f"/usr/bin/{b}"),
                mock.patch.object(C, "tool", return_value=str(fake_zap)),
                mock.patch.object(D, "emulator_status", return_value={
                    "emulator_bin": "/sdk/emulator",
                    "avds": ["Root"],
                    "target_avd": "Root",
                    "target_avd_found": True,
                    "devices": ["emulator-5554"],
                    "running_emulators": ["emulator-5554"],
                }),
                mock.patch.object(FS, "check_availability", return_value={
                    "frida_bin": "/venv/bin/frida",
                    "frida_bin_exists": True,
                    "module_importable": True,
                    "version": "16.5.0",
                    "error": "",
                    "cached_servers": ["frida-server-16.5.0-android-x86_64"],
                }),
                mock.patch.object(M, "check_reachability", return_value={
                    "enabled": True,
                    "reachable": True,
                    "api_url": "http://127.0.0.1:8000",
                }),
                mock.patch.object(Z, "check_reachability", return_value={
                    "host": "127.0.0.1",
                    "api_port": 8090,
                    "api_reachable": True,
                    "api_version": "2.15.0",
                }),
                mock.patch("lib.preflight.detect_tool_version", return_value="2.15.0"),
            ):
                rc, out = _capture(CLI._run_setup, "doctor", cfg)
            self.assertEqual(rc, 0)
            self.assertIn("[PASS] jdk", out)
            self.assertIn("[PASS] android_sdk", out)
            self.assertIn("[PASS] emulator_avd", out)
            self.assertIn("[PASS] docker", out)
            self.assertIn("[PASS] frida", out)
            self.assertIn("[PASS] mobsf_api", out)
            self.assertIn("[PASS] zap_api", out)
            self.assertIn("0 fail", out)

    def test_setup_doctor_missing_core_fails(self):
        cfg = {"device": {"emulator_default": "Root"}}
        with (
            mock.patch.object(C, "java_bin", return_value="/missing/java"),
            mock.patch.object(C, "get_android_sdk", return_value=None),
            mock.patch.object(C, "which", return_value=None),
            mock.patch.object(C, "tool", return_value="/missing/zap.sh"),
            mock.patch.object(D, "emulator_status", return_value={
                "emulator_bin": None,
                "avds": [],
                "target_avd": "Root",
                "target_avd_found": False,
                "devices": [],
                "running_emulators": [],
            }),
            mock.patch.object(FS, "check_availability", return_value={
                "frida_bin": "/venv/bin/frida",
                "frida_bin_exists": False,
                "module_importable": False,
                "version": "",
                "error": "No module named frida",
                "cached_servers": [],
            }),
            mock.patch.object(M, "check_reachability", return_value={
                "enabled": False,
                "reachable": False,
                "api_url": "",
            }),
            mock.patch.object(Z, "check_reachability", return_value={
                "host": "127.0.0.1",
                "api_port": 8090,
                "api_reachable": False,
                "api_version": "",
            }),
        ):
            rc, out = _capture(CLI._run_setup, "doctor", cfg)
        self.assertEqual(rc, 1)
        self.assertIn("[FAIL] jdk", out)
        self.assertIn("[FAIL] adb", out)
        self.assertIn("[FAIL] frida", out)

    def test_setup_env_reports_without_leaking_keys(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env").write_text("MOBSF_API_KEY=super-secret-value\n")
            apks = root / "apks"
            apks.mkdir()
            with (
                mock.patch.object(C, "ROOT", root),
                mock.patch.object(C, "apks_dir", return_value=apks),
                mock.patch.object(M, "check_reachability", return_value={
                    "enabled": True,
                    "api_key_env": "MOBSF_API_KEY",
                    "env_key_set": True,
                    "key_file": str(root / ".mobsf_key"),
                    "key_file_exists": False,
                    "pinned": True,
                    "digest_problem": "",
                }),
                mock.patch.object(Z, "check_reachability", return_value={
                    "api_key_env": "ZAP_API_KEY",
                    "env_key_set": False,
                    "key_file": str(root / ".zap_key"),
                    "key_file_exists": True,
                }),
            ):
                rc, out = _capture(CLI._run_setup, "env", {"device": {"preference": "emulator"}})
        self.assertEqual(rc, 0)
        self.assertIn("[PASS] .env", out)
        self.assertIn("[PASS] MOBSF_API_KEY", out)
        self.assertIn("[PASS] ZAP_API_KEY", out)
        self.assertIn("[PASS] mobsf.image_digest", out)
        self.assertNotIn("super-secret-value", out)

    def test_setup_env_missing_env_and_bad_digest(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with (
                mock.patch.object(C, "ROOT", root),
                mock.patch.object(C, "apks_dir", return_value=root / "missing-apks"),
                mock.patch.object(M, "check_reachability", return_value={
                    "enabled": True,
                    "api_key_env": "MOBSF_API_KEY",
                    "env_key_set": False,
                    "key_file": str(root / ".mobsf_key"),
                    "key_file_exists": False,
                    "pinned": False,
                    "digest_problem": "must start with sha256:",
                }),
                mock.patch.object(Z, "check_reachability", return_value={
                    "api_key_env": "ZAP_API_KEY",
                    "env_key_set": False,
                    "key_file": str(root / ".zap_key"),
                    "key_file_exists": False,
                }),
            ):
                rc, out = _capture(CLI._run_setup, "env", {})
        self.assertEqual(rc, 1)
        self.assertIn("[WARN] .env", out)
        self.assertIn("[FAIL] mobsf.image_digest", out)

    def test_setup_services_all_up(self):
        with (
            mock.patch.object(M, "check_reachability", return_value={
                "enabled": True,
                "container": "mobsf-audit",
                "container_state": "running",
                "api_url": "http://127.0.0.1:8000",
                "api_status": 200,
                "reachable": True,
            }),
            mock.patch.object(Z, "check_reachability", return_value={
                "host": "127.0.0.1",
                "api_port": 8090,
                "proxy_port": 8090,
                "api_reachable": True,
                "api_version": "2.15.0",
                "api_error": "",
                "proxy_reachable": True,
            }),
        ):
            rc, out = _capture(CLI._run_setup, "services", {})
        self.assertEqual(rc, 0)
        self.assertIn("[PASS] mobsf_container", out)
        self.assertIn("[PASS] mobsf_api", out)
        self.assertIn("[PASS] zap_api", out)
        self.assertIn("[PASS] zap_proxy", out)

    def test_setup_services_unreachable_fails(self):
        with (
            mock.patch.object(M, "check_reachability", return_value={
                "enabled": True,
                "container": "mobsf-audit",
                "container_state": "exited",
                "api_url": "http://127.0.0.1:8000",
                "api_status": 0,
                "reachable": False,
            }),
            mock.patch.object(Z, "check_reachability", return_value={
                "host": "127.0.0.1",
                "api_port": 8090,
                "proxy_port": 8090,
                "api_reachable": False,
                "api_version": "",
                "api_error": "connection refused",
                "proxy_reachable": False,
            }),
        ):
            rc, out = _capture(CLI._run_setup, "services", {})
        self.assertEqual(rc, 1)
        self.assertIn("./sec-audit mobsf start", out)
        self.assertIn("./sec-audit zap start", out)
        self.assertIn("[FAIL] mobsf_api", out)
        self.assertIn("[FAIL] zap_api", out)
        self.assertIn("[FAIL] zap_proxy", out)

    def test_device_emulator_status_helper(self):
        with (
            mock.patch.object(D, "_emulator_bin", return_value="/sdk/emulator"),
            mock.patch.object(D, "emulator_avds", return_value=["Root", "Pixel"]),
            mock.patch.object(D, "list_devices", return_value=[{"serial": "emulator-5554"}, {"serial": "usb1"}]),
            mock.patch.object(D, "is_emulator", side_effect=lambda s: s.startswith("emulator-")),
        ):
            st = D.emulator_status("Root")
        self.assertTrue(st["target_avd_found"])
        self.assertEqual(st["running_emulators"], ["emulator-5554"])
        with (
            mock.patch.object(D, "_emulator_bin", return_value=None),
            mock.patch.object(D, "emulator_avds", return_value=["Pixel"]),
            mock.patch.object(D, "list_devices", return_value=[]),
        ):
            st2 = D.emulator_status("Root")
        self.assertFalse(st2["target_avd_found"])

    def test_frida_check_availability_helper(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cache = root / ".frida"
            cache.mkdir(parents=True)
            (cache / "frida-server-16.5.0-android-x86_64").write_text("")
            fake_bin = root / "frida"
            fake_bin.write_text("")
            with (
                mock.patch.object(C, "ROOT", root),
                mock.patch.object(C, "venv_bin", return_value=str(fake_bin)),
                mock.patch.object(FS, "_installed_version", return_value="16.5.0"),
            ):
                info = FS.check_availability()
        self.assertTrue(info["frida_bin_exists"])
        self.assertTrue(info["module_importable"])
        self.assertEqual(info["cached_servers"], ["frida-server-16.5.0-android-x86_64"])

    def test_mobsf_check_reachability_helper(self):
        with tempfile.TemporaryDirectory() as td:
            kf = Path(td) / "mobsf.key"
            kf.write_text("dummy")
            cfg = {"mobsf": {"enabled": True, "container": "mobsf-test", "api_url": "http://127.0.0.1:8000", "api_key_env": "TEST_MOBSF_KEY_SETUP"}}
            with (
                mock.patch.dict(os.environ, {"TEST_MOBSF_KEY_SETUP": ""}, clear=False),
                mock.patch.object(M, "key_file", return_value=kf) as kf_mock,
                mock.patch.object(C, "which", return_value="/usr/bin/docker"),
                mock.patch.object(M, "_container_state", return_value="running"),
                mock.patch.object(M, "_api_status", return_value=200) as api_mock,
                mock.patch.object(M, "digest_problem", return_value=""),
                mock.patch.object(M, "is_pinned", return_value=True),
            ):
                info = M.check_reachability(cfg)
            kf_mock.assert_called_once_with(cfg=cfg)
            api_mock.assert_called_once_with(cfg=cfg)
        self.assertTrue(info["reachable"])
        self.assertTrue(info["key_file_exists"])
        self.assertFalse(info["env_key_set"])
        self.assertEqual(info["container_state"], "running")

    def test_zap_check_reachability_helper(self):
        with tempfile.TemporaryDirectory() as td:
            kf = Path(td) / "zap.key"
            kf.write_text("dummy")
            resp = mock.MagicMock(status_code=200)
            resp.json.return_value = {"version": "2.15.0"}
            cfg = {"zap": {"host": "127.0.0.1", "port": 8090, "proxy_port": 8090, "api_key_env": "TEST_ZAP_KEY_SETUP"}}
            with (
                mock.patch.dict(os.environ, {"TEST_ZAP_KEY_SETUP": "k"}, clear=False),
                mock.patch.object(Z, "key_file", return_value=kf),
                mock.patch.object(Z, "_get", return_value=resp) as get_mock,
                mock.patch.object(Z, "is_proxy_reachable", return_value=True),
            ):
                info = Z.check_reachability(cfg)
            get_mock.assert_called_once_with("/core/view/version/", cfg=cfg, timeout=5)
        self.assertTrue(info["api_reachable"])
        self.assertEqual(info["api_version"], "2.15.0")
        self.assertTrue(info["proxy_reachable"])
        self.assertTrue(info["env_key_set"])


class TestFridaSetupHardening(unittest.TestCase):
    """Regression tests for frida_setup validation, redirects, bounds, and cache safety."""

    def test_abi_and_version_validation(self):
        for raw, expected in (
            ("arm64-v8a", "arm64"),
            ("arm64-v8a\n", "arm64"),
            ("armeabi-v7a", "arm"),
            ("armeabi", "arm"),
            ("x86_64", "x86_64"),
            ("x86", "x86"),
            ("arm64", "arm64"),
            ("arm", "arm"),
        ):
            self.assertEqual(FS._normalise_abi(raw), expected)

        for bad_abi in (
            "../../../../tmp/evil",
            "arm64/../x86",
            "arm64;id",
            "riscv64",
            "arm64\nid",
            "mips/../../etc/passwd",
        ):
            with self.subTest(bad_abi=bad_abi):
                with self.assertRaises(ValueError):
                    FS._normalise_abi(bad_abi)
                with self.assertRaises(ValueError):
                    FS._asset_name("17.26.2", bad_abi)

        for bad_ver in (
            "",
            "latest",
            "17.26",
            "17.26.2.1",
            "17.26.2\n",
            "١٧.٢٦.٢",
            "17.26.2/../../evil",
            "17.26.2?x=1",
        ):
            with self.subTest(bad_ver=bad_ver):
                with self.assertRaises(ValueError):
                    FS._validate_version(bad_ver)
                with self.assertRaises(ValueError):
                    FS._asset_name(bad_ver, "arm64-v8a")
                with self.assertRaises(ValueError):
                    FS._published_sha256("frida-server-17.26.2-android-arm64.xz", bad_ver)

        for bad_asset in (
            "frida-server-17.26.2-android-../../../evil.xz",
            "frida-server-١٧.٢٦.٢-android-arm64.xz",
            "frida-server-17.26.2-android-arm64.xz\n",
        ):
            with self.subTest(bad_asset=bad_asset):
                with self.assertRaises(ValueError):
                    FS._published_sha256(bad_asset, "17.26.2")

    def test_server_path_rejects_hostile_abi_and_version(self):
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td) / ".frida"
            evil_abi = mock.MagicMock(returncode=0, stdout="../../../../tmp/evil\n", stderr="")
            with mock.patch.object(FS, "CACHE", cache), \
                 mock.patch.object(C, "run", return_value=evil_abi), \
                 mock.patch.object(FS, "_expected_sha256") as m_sha:
                self.assertIsNone(FS.server_path("emulator-5554", "17.26.2"))
            m_sha.assert_not_called()

            ok_abi = mock.MagicMock(returncode=0, stdout="arm64-v8a\n", stderr="")
            with mock.patch.object(FS, "CACHE", cache), \
                 mock.patch.object(C, "run", return_value=ok_abi), \
                 mock.patch.object(FS, "_expected_sha256") as m_sha:
                self.assertIsNone(FS.server_path("emulator-5554", "17.26.2/../../evil"))
            m_sha.assert_not_called()

    def test_https_only_redirect_handler(self):
        import urllib.request

        handler = FS._HttpsOnlyRedirectHandler()
        orig = urllib.request.Request(
            "https://github.com/frida/frida/releases/download/17.26.2/a.xz",
            headers={"Authorization": "Bearer secret", "Proxy-Authorization": "Basic x"},
        )
        for bad_target in (
            "http://github.com/frida/a.xz",
            "file:///etc/passwd",
            "ftp://example.com/a.xz",
            "https:///missing-host",
            "http://127.0.0.1/a.xz",
            " https://github.com/a.xz",
            "https://evil.com\\@github.com/a.xz",
            "https://github.com\r\nX-Injected: 1/a.xz",
            "https://github.com:abc/a.xz",
            "https://github.com:0/a.xz",
            "https://github.com:99999/a.xz",
        ):
            with self.subTest(bad_target=bad_target):
                with self.assertRaises(ValueError):
                    handler.redirect_request(orig, None, 302, "Found", {}, bad_target)

        orig.add_unredirected_header("Proxy-Authorization", "Basic y")
        cross = handler.redirect_request(
            orig, None, 302, "Found", {}, "https://objects.githubusercontent.com/a.xz",
        )
        self.assertIsNotNone(cross)
        assert cross is not None
        for mapping in (cross.headers, cross.unredirected_hdrs):
            self.assertFalse(
                any(k.lower() in {"authorization", "proxy-authorization"} for k in mapping),
                mapping,
            )

        same_port = handler.redirect_request(
            orig, None, 302, "Found", {}, "https://github.com:443/frida/frida/other.xz",
        )
        self.assertIsNotNone(same_port)
        assert same_port is not None
        self.assertTrue(any(k.lower() == "authorization" for k in same_port.headers))

        diff_port = handler.redirect_request(
            orig, None, 302, "Found", {}, "https://github.com:8443/frida/frida/other.xz",
        )
        self.assertIsNotNone(diff_port)
        assert diff_port is not None
        self.assertFalse(
            any(k.lower() in {"authorization", "proxy-authorization"} for k in diff_port.headers),
        )

        # Direct test for _strip_auth_headers covering both headers and unredirected_hdrs.
        direct_req = urllib.request.Request(
            "https://objects.githubusercontent.com/a.xz",
            headers={"Authorization": "Bearer secret", "Proxy-Authorization": "Basic x", "Accept": "*/*"},
        )
        direct_req.add_unredirected_header("Authorization", "Bearer unred")
        direct_req.add_unredirected_header("Proxy-Authorization", "Basic unred")
        FS._strip_auth_headers(direct_req)
        for mapping in (direct_req.headers, direct_req.unredirected_hdrs):
            self.assertFalse(
                any(k.lower() in {"authorization", "proxy-authorization"} for k in mapping),
                mapping,
            )
        self.assertEqual(direct_req.get_header("Accept"), "*/*")

        # Exercise http_error_302 entry point directly with a stub parent opener.
        import io as _io
        import urllib.error

        seen_reqs: list[urllib.request.Request] = []

        class _StubParent:
            def open(self, req, timeout=None):
                seen_reqs.append(req)
                return req

        handler.add_parent(_StubParent())
        orig.timeout = 10  # OpenerDirector normally attaches timeout before calling handlers.
        for loc in ("http://github.com/a.xz", "file:///etc/passwd", "https://github.com:0/a.xz"):
            with self.subTest(http_302_bad=loc):
                with self.assertRaises((ValueError, urllib.error.HTTPError)):
                    handler.http_error_302(orig, _io.BytesIO(b""), 302, "Found", {"location": loc})
        result_req = handler.http_error_302(
            orig,
            _io.BytesIO(b""),
            302,
            "Found",
            {"location": "https://objects.githubusercontent.com/a.xz"},
        )
        self.assertEqual(len(seen_reqs), 1)
        self.assertFalse(
            any(k.lower() in {"authorization", "proxy-authorization"} for k in result_req.headers),
        )

        for bad_url in ("http://github.com/a", "file:///etc/passwd", "https:///nohost"):
            with self.assertRaises(ValueError):
                FS._https_open(bad_url)

    def test_download_and_xz_decompression_enforce_byte_caps(self):
        import io
        import lzma

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dest = root / "archive.xz"
            oversized = b"A" * 5000

            class FakeResp:
                def __init__(self, data: bytes):
                    self._buf = io.BytesIO(data)

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    pass

                def read(self, n=-1):
                    return self._buf.read(n)

            with mock.patch.object(FS, "_https_open", return_value=FakeResp(oversized)):
                with self.assertRaises(ValueError):
                    FS._download("https://github.com/frida/a.xz", dest, max_bytes=1024)
            self.assertFalse(dest.exists())
            self.assertEqual(list(root.glob("*.tmp")), [])

            # High-ratio .xz bomb: 512 KiB of zeros compresses to <1 KiB.
            bomb_xz = root / "bomb.xz"
            bomb_xz.write_bytes(lzma.compress(b"\x00" * (512 * 1024)))
            self.assertLess(bomb_xz.stat().st_size, 4096)
            out_bin = root / "frida-server-17.26.2-android-arm64"
            with self.assertRaises(ValueError):
                FS._decompress_xz(bomb_xz, out_bin, max_bytes=4096)
            self.assertFalse(out_bin.exists())
            self.assertEqual(list(root.glob("*.tmp")), [])

    def test_symlink_cache_binary_and_sidecar_refused(self):
        import hashlib

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            cache = base / ".frida"
            cache.mkdir()
            outside = base / "outside-target"
            outside.write_bytes(b"do-not-touch")
            digest = hashlib.sha256(b"do-not-touch").hexdigest()

            binary = cache / "frida-server-17.26.2-android-arm64"
            binary.symlink_to(outside)
            abi = mock.MagicMock(returncode=0, stdout="arm64-v8a\n", stderr="")
            with mock.patch.object(FS, "CACHE", cache), \
                 mock.patch.object(C, "run", return_value=abi), \
                 mock.patch.object(FS, "_expected_sha256") as m_sha:
                self.assertIsNone(FS.server_path("emulator-5554", "17.26.2"))
            m_sha.assert_not_called()
            self.assertTrue(binary.is_symlink())
            self.assertEqual(outside.read_bytes(), b"do-not-touch")

            # Dangling symlink must also be refused.
            binary.unlink()
            binary.symlink_to(base / "does-not-exist")
            with mock.patch.object(FS, "CACHE", cache), \
                 mock.patch.object(C, "run", return_value=abi):
                self.assertIsNone(FS.server_path("emulator-5554", "17.26.2"))
            self.assertFalse((base / "does-not-exist").exists())
            binary.unlink()

            # Symlinked sidecar must never be read or overwritten.
            binary.write_bytes(b"legit-binary")
            sidecar_out = base / "outside-sidecar"
            sidecar_out.write_text(digest + "\n", encoding="ascii")
            primary = Path(str(binary) + ".sha256")
            primary.symlink_to(sidecar_out)
            self.assertIsNone(FS._read_cached_digest(binary))
            with self.assertRaises(ValueError):
                FS._write_digest_sidecar(binary, "a" * 64)
            self.assertEqual(sidecar_out.read_text(encoding="ascii"), digest + "\n")
            with mock.patch.object(FS, "CACHE", cache), \
                 mock.patch.object(C, "run", return_value=abi):
                self.assertIsNone(FS.server_path("emulator-5554", "17.26.2"))
            self.assertEqual(sidecar_out.read_text(encoding="ascii"), digest + "\n")
            primary.unlink()

            # Symlinked legacy sidecar must also be refused.
            legacy = binary.with_suffix(".sha256")
            legacy.symlink_to(sidecar_out)
            self.assertIsNone(FS._read_cached_digest(binary))
            with self.assertRaises(ValueError):
                FS._write_digest_sidecar(binary, "a" * 64)
            legacy.unlink()

            # Directory at cache binary path must be refused without deleting sidecars or downloading.
            binary.unlink()
            binary.mkdir()
            primary.write_text(digest + "\n", encoding="ascii")
            with mock.patch.object(FS, "CACHE", cache), \
                 mock.patch.object(C, "run", return_value=abi), \
                 mock.patch.object(FS, "_expected_sha256") as m_sha:
                self.assertIsNone(FS.server_path("emulator-5554", "17.26.2"))
            m_sha.assert_not_called()
            self.assertTrue(primary.exists())
            binary.rmdir()
            primary.unlink()

            # FIFO must fail immediately without blocking.
            if hasattr(os, "mkfifo"):
                fifo = cache / "pipe"
                os.mkfifo(fifo)
                with self.assertRaises(OSError):
                    FS._open_nofollow_read(fifo)
                fifo.unlink()

            # Symlinked CACHE directory must be refused without writing to outside dir.
            outside_cache = base / "outside-cache"
            outside_cache.mkdir()
            link_cache = base / "link-frida"
            link_cache.symlink_to(outside_cache)
            with mock.patch.object(FS, "CACHE", link_cache), \
                 mock.patch.object(C, "run", return_value=abi), \
                 mock.patch.object(FS, "_expected_sha256") as m_sha:
                self.assertIsNone(FS.server_path("emulator-5554", "17.26.2"))
            m_sha.assert_not_called()
            self.assertEqual(list(outside_cache.iterdir()), [])

            # Direct _download() must refuse a symlinked parent before opening network.
            with mock.patch.object(FS, "_https_open") as m_open:
                with self.assertRaises(ValueError):
                    FS._download("https://github.com/frida/a.xz", link_cache / "a.xz")
            m_open.assert_not_called()

    def test_server_path_verified_download_sets_executable_mode(self):
        import hashlib
        import io
        import lzma

        payload = b"\x7fELF-frida-server-test-binary"
        archive_bytes = lzma.compress(payload)
        archive_sha = hashlib.sha256(archive_bytes).hexdigest()
        binary_sha = hashlib.sha256(payload).hexdigest()

        class FakeResp:
            def __init__(self, data: bytes):
                self._buf = io.BytesIO(data)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def read(self, n=-1):
                return self._buf.read(n)

        with tempfile.TemporaryDirectory() as td:
            cache = Path(td) / ".frida"
            abi = mock.MagicMock(returncode=0, stdout="arm64-v8a\n", stderr="")
            with mock.patch.object(FS, "CACHE", cache), \
                 mock.patch.object(C, "run", return_value=abi), \
                 mock.patch.object(FS, "_expected_sha256", return_value=archive_sha), \
                 mock.patch.object(FS, "_https_open", return_value=FakeResp(archive_bytes)):
                out = FS.server_path("emulator-5554", "17.26.2")
            self.assertIsNotNone(out)
            assert out is not None
            self.assertEqual(out.read_bytes(), payload)
            self.assertEqual(out.stat().st_mode & 0o777, 0o755)
            sidecar = Path(str(out) + ".sha256")
            self.assertEqual(sidecar.read_text(encoding="ascii").strip(), binary_sha)
            self.assertEqual(sidecar.stat().st_mode & 0o777, 0o600)
            self.assertEqual(list(cache.glob("*.part")), [])
            self.assertEqual(list(cache.glob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
