"""Tests for the optional r2frida native runtime instrumentation plugin."""

from __future__ import annotations

import ast
import copy
import importlib.util
import io
import json
import os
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

import audit as CLI  # noqa: E402
from lib import common as C  # noqa: E402
from lib import coverage_engine as CE  # noqa: E402
from lib import r2frida_plugin as R2F  # noqa: E402
from lib import report_load as RL  # noqa: E402
from lib import report_render as RR  # noqa: E402
from lib import schema as SC  # noqa: E402
from lib.plugins import runner as PR  # noqa: E402


def _make_apk(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
    return path


class TestR2FridaPlugin(unittest.TestCase):
    """Contract, isolation, sandboxed invocation, parsing, and CLI tests for r2frida."""

    def setUp(self):
        self._old_cfg = copy.deepcopy(dict(C.CONFIG))
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.reports = self.root / "reports"
        self.work.mkdir()
        self.reports.mkdir()
        self.apk = _make_apk(self.root / "app.apk")

    def tearDown(self):
        C.CONFIG.clear()
        C.CONFIG.update(self._old_cfg)
        self.td.cleanup()

    def _cfg(self, extra: dict | None = None) -> dict:
        base = {
            "paths": {"work": str(self.work), "reports": str(self.reports)},
            "plugins": {"allow_network": False, "inherit_env": False},
            "analyzers": {
                "apkid": {"enabled": False},
                "osv_scanner": {"enabled": False},
                "semgrep": {"enabled": False},
                "androguard": {"enabled": False},
                "rizin": {"enabled": False},
                "exodus": {"enabled": False},
                "syft": {"enabled": False},
                "r2frida": {"enabled": True, "binary": "r2", "timeout_sec": 30},
            },
        }
        if extra:
            C._deep_merge(base, extra)
        return base

    def test_manifest_discovered_disabled_by_default_and_never_imported(self):
        manifests = PR.discover()
        self.assertIn("r2frida", manifests)
        m = manifests["r2frida"]
        self.assertEqual(m["name"], "r2frida")
        self.assertEqual(m["network"], "denied")
        self.assertTrue(m["offline"])
        self.assertEqual(m["config_key"], "analyzers.r2frida.enabled")
        self.assertEqual(m["artefact"], "findings.r2frida.json")
        self.assertIn("MIT", m["license"])

        res = PR.run_plugin(m, apk=self.apk, cfg={}, workdir=self.work / "com.example.off")
        self.assertEqual(res["status"], "not_run")
        self.assertFalse(R2F.is_enabled({"analyzers": {"r2frida": {"enabled": "false"}}}))
        self.assertFalse(R2F.is_enabled({"analyzers": {"r2frida": {"enabled": "2"}}}))
        self.assertTrue(R2F.is_enabled({"analyzers": {"r2frida": {"enabled": "true"}}}))

        # Never import r2pipe / radare2 bindings inside SecAudit
        for py_path in sorted((ROOT / "audit").rglob("*.py")):
            tree = ast.parse(py_path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0].lower()
                        self.assertNotIn(top, ("r2pipe", "r2frida"), str(py_path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0].lower()
                    self.assertNotIn(top, ("r2pipe", "r2frida"), str(py_path))

    def test_bin_target_uri_serial_and_package_validation(self):
        for bad_bin in ("-e", "--help", "r2\x00x", "r2\nid", "r2\u0443", "../../usr/bin/env"):
            with self.assertRaises(R2F.R2FridaStageError) as ctx:
                R2F.r2frida_bin({"analyzers": {"r2frida": {"binary": bad_bin}}})
            self.assertEqual(ctx.exception.outcome, "error", bad_bin)

        # CWD and relative PATH entries blocked even when executable exists locally
        cwd_fake = self.root / "r2"
        cwd_fake.write_text("#!/bin/sh\n", encoding="utf-8")
        cwd_fake.chmod(0o755)
        rel_dir = self.root / "relbin"
        rel_dir.mkdir()
        rel_fake = rel_dir / "r2"
        rel_fake.write_text("#!/bin/sh\n", encoding="utf-8")
        rel_fake.chmod(0o755)
        old_cwd = os.getcwd()
        try:
            os.chdir(self.root)
            with mock.patch.dict(os.environ, {"PATH": "/nonexistent-empty-bin:relbin::."}, clear=False), \
                 mock.patch("os.access", return_value=True):
                with self.assertRaises(R2F.R2FridaStageError) as cwd_miss:
                    R2F.r2frida_bin({"analyzers": {"r2frida": {"binary": "r2"}}})
                self.assertEqual(cwd_miss.exception.outcome, "unavailable")
            with mock.patch("shutil.which", return_value="relbin/r2"):
                with self.assertRaises(R2F.R2FridaStageError) as rel_miss:
                    R2F.r2frida_bin({"analyzers": {"r2frida": {"binary": "r2"}}})
                self.assertEqual(rel_miss.exception.outcome, "unavailable")
            with mock.patch("shutil.which", return_value="/usr/bin/r2"):
                self.assertEqual(R2F.r2frida_bin({"analyzers": {"r2frida": {"binary": "r2"}}}), "/usr/bin/r2")
        finally:
            os.chdir(old_cwd)

        # URI builder uses frida://[action]/usb/[device]/[target] and rejects remote/invalid targets
        self.assertEqual(R2F.build_frida_uri("com.example.app"), "frida://spawn/usb//com.example.app")
        self.assertEqual(
            R2F.build_frida_uri("com.example.app", mode="attach", device_id="emulator-5554"),
            "frida://attach/usb/emulator-5554/com.example.app",
        )
        for local_dev in ("127.0.0.1:5555", "localhost6:5555", "::1", "[::1]:5555"):
            self.assertEqual(
                R2F.build_frida_uri("com.example.app", device_id=local_dev),
                f"frida://spawn/usb/{local_dev}/com.example.app",
            )
        for bad_pkg in ("", "noperiod", "com.example;id", "com.example/../../x"):
            with self.assertRaises(R2F.R2FridaStageError):
                R2F.build_frida_uri(bad_pkg)
        for bad_ser in ("remote", "tcp:10.0.0.1:27042", "192.168.1.50:5555", "[fe80::1]:5555", "fe80::1", "[foo]", "bad/serial"):
            with self.assertRaises(R2F.R2FridaStageError):
                R2F.build_frida_uri("com.example.app", device_id=bad_ser)
        with self.assertRaises(R2F.R2FridaStageError):
            R2F.build_frida_uri("com.example.app", mode="eval")

    def test_sandbox_subprocess_isolation_timeout_cap_and_device_degradation(self):
        fake_proc = mock.MagicMock()
        fake_proc.pid = 717171
        fake_proc.stdout = io.BytesIO(b"")
        fake_proc.stderr = io.BytesIO(b"")
        fake_proc.wait.side_effect = [subprocess.TimeoutExpired(cmd=["r2"], timeout=5), -9]

        with mock.patch("subprocess.Popen", return_value=fake_proc) as mpopen, \
             mock.patch("lib.common.exec._kill_tree") as mkill:
            with self.assertRaises(R2F.R2FridaStageError) as ctx:
                R2F._run_r2frida("frida://spawn/usb//com.example.app", "/usr/bin/r2", 5.0, 1024, cfg=self._cfg())
            self.assertEqual(ctx.exception.outcome, "timeout")
            mkill.assert_called_once_with(fake_proc, None)
            cmd_arg = mpopen.call_args.args[0]
            self.assertIn("cfg.sandbox=true", cmd_arg)
            if os.name == "posix":
                self.assertTrue(mpopen.call_args.kwargs.get("start_new_session"))

        # Missing r2frida IO plugin / frida-server degrades cleanly even if stderr > 300 chars & has secrets
        unavail_proc = mock.MagicMock()
        unavail_proc.pid = 727272
        unavail_proc.stdout = io.BytesIO(b"")
        unavail_proc.stderr = io.BytesIO(
            (
                "Cannot open 'frida://spawn/usb//com.example.app' "
                + "ghp_abcdefghijklmnopqrstuvwxyz1234567890 "
                + "x" * 350
            ).encode("utf-8")
        )
        unavail_proc.returncode = 1
        unavail_proc.wait.return_value = 1
        with mock.patch("subprocess.Popen", return_value=unavail_proc):
            with self.assertRaises(R2F.R2FridaStageError) as uctx:
                R2F._run_r2frida("frida://spawn/usb//com.example.app", "/usr/bin/r2", 5.0, 1024, cfg=self._cfg())
            self.assertEqual(uctx.exception.outcome, "unavailable")
            self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz1234567890", str(uctx.exception))

        # Streaming overflow kills tree cleanly; signal death vs Popen PermissionError -> error
        big_proc = mock.MagicMock()
        big_proc.pid = 737373
        big_proc.stdout = io.BytesIO(b"{" + b"A" * 512)
        big_proc.stderr = io.BytesIO(b"")
        big_proc.returncode = 0
        big_proc.wait.return_value = 0
        with mock.patch("subprocess.Popen", return_value=big_proc), \
             mock.patch("lib.common.exec._kill_tree") as mkill_big:
            with self.assertRaises(R2F.R2FridaStageError) as cap_ctx:
                R2F._run_r2frida("frida://spawn/usb//com.example.app", "/usr/bin/r2", 5.0, 256, cfg=self._cfg())
            self.assertEqual(cap_ctx.exception.outcome, "error")
            mkill_big.assert_called()

        with mock.patch("subprocess.Popen", side_effect=PermissionError("denied")):
            with self.assertRaises(R2F.R2FridaStageError) as perm_ctx:
                R2F._run_r2frida("frida://spawn/usb//com.example.app", "/usr/bin/r2", 5.0, 1024, cfg=self._cfg())
            self.assertEqual(perm_ctx.exception.outcome, "error")

        # No connected device or missing adb degrades cleanly to unavailable
        wd = self.work / "com.example.nodev"
        wd.mkdir()
        C.write_json(wd / "inventory.json", {"package": "com.example.nodev"})
        with mock.patch.object(R2F, "r2frida_bin", return_value="/usr/bin/r2"):
            with self.assertRaises(R2F.R2FridaStageError) as dev_ctx:
                R2F.scan_apk(
                    self.apk,
                    cfg=self._cfg(),
                    workdir=wd,
                    device_lister=lambda: [],
                )
            self.assertEqual(dev_ctx.exception.outcome, "unavailable")

            def _missing_adb():
                raise FileNotFoundError("adb")

            with self.assertRaises(R2F.R2FridaStageError) as adb_ctx:
                R2F.scan_apk(
                    self.apk,
                    cfg=self._cfg(),
                    workdir=wd,
                    device_lister=_missing_adb,
                )
            self.assertEqual(adb_ctx.exception.outcome, "unavailable")

            # Remote-only unconfigured device degrades to unavailable (explicit remote serial raises error)
            with self.assertRaises(R2F.R2FridaStageError) as rem_auto:
                R2F.scan_apk(
                    self.apk,
                    cfg=self._cfg(),
                    workdir=wd,
                    device_lister=lambda: [{"serial": "10.0.0.1:5555", "raw": "device"}],
                )
            self.assertEqual(rem_auto.exception.outcome, "unavailable")

            # Multi-device selection skips remote targets, prefers emulator, and forwards mode=attach
            seen_uris: list[str] = []
            payload = json.dumps({"info": {"arch": "arm64", "os": "android", "pid": 9}, "libraries": [], "maps": []})
            R2F.scan_apk(
                self.apk,
                cfg=self._cfg({"analyzers": {"r2frida": {"mode": "attach"}}}),
                workdir=wd,
                runner=lambda uri, *_a: seen_uris.append(uri) or payload,
                device_lister=lambda: [
                    {"serial": "10.0.0.1:5555", "raw": "device"},
                    {"serial": "ZX1G22", "raw": "device"},
                    {"serial": "emulator-5554", "raw": "device"},
                ],
            )
            self.assertEqual(seen_uris[-1], "frida://attach/usb/emulator-5554/com.example.nodev")
            R2F.scan_apk(
                self.apk,
                cfg=self._cfg(),
                workdir=wd,
                runner=lambda uri, *_a: seen_uris.append(uri) or payload,
                device_lister=lambda: [
                    {"serial": "ZX1G22", "raw": "device"},
                    {"serial": "ZX1G23", "raw": "device"},
                ],
            )
            self.assertEqual(seen_uris[-1], "frida://spawn/usb/ZX1G22/com.example.nodev")

    def test_subprocess_env_delegates_to_child_env_and_strips_credentials(self):
        with mock.patch.dict(
            os.environ,
            {
                "MOBSF_API_KEY": "synthetic-mobsf",
                "DATABASE_URL": "synthetic-database-url",
                "AWS_SECRET_KEY_PROD": "synthetic-aws-secret",
                "MY_API_KEY_V2": "synthetic-api-key",
                "OPENAI_KEY_BACKUP": "synthetic-openai-key",
                "HOST_ONLY": "1",
                "PATH": "/usr/bin:/bin",
            },
        ):
            isolated = R2F._subprocess_env(self._cfg({"plugins": {"inherit_env": False}}))
            self.assertEqual(isolated.get("SECAUDIT_PLUGIN_ISOLATED"), "1")
            self.assertNotIn("HOST_ONLY", isolated)

            inherited = R2F._subprocess_env(self._cfg({"plugins": {"inherit_env": True}}))
            self.assertEqual(inherited.get("SECAUDIT_PLUGIN_ISOLATED"), "1")
            self.assertEqual(inherited.get("HOST_ONLY"), "1")
            for name in ("MOBSF_API_KEY", "DATABASE_URL",
                         "AWS_SECRET_KEY_PROD", "MY_API_KEY_V2",
                         "OPENAI_KEY_BACKUP"):
                self.assertNotIn(name, inherited)

            without_cfg = R2F._subprocess_env(None)
            self.assertEqual(without_cfg.get("SECAUDIT_PLUGIN_ISOLATED"), "1")
            self.assertNotIn("HOST_ONLY", without_cfg)

    def test_runtime_stream_parsing_self_filtering_redaction_and_truncation(self):
        wd = self.work / "com.example.app"
        wd.mkdir()
        (wd / "apk.path").write_text(str(self.apk), encoding="utf-8")
        C.write_json(wd / "inventory.json", {"package": "com.example.app", "sha256": "c" * 64})

        # Simulate ANSI-colored sequential r2 output with leading noise + \ij + \ilj (with perm) + \dmj
        stream = (
            "\x1b[33mWARNING: sample benign banner\x1b[0m\n"
            + "\x1b[32m" + json.dumps({"arch": "arm", "os": "android", "pid": 1337}) + "\x1b[0m\n"
            + json.dumps([
                {"name": "libapp.so", "path": "/data/app/~~abc==/com.example.app/lib/arm64/libapp.so", "base": "0x700000", "perm": "r-x"},
                {"name": "libapp.so", "path": "/data/app/~~abc==/com.example.app/lib/arm64/libapp.so", "base": "0x700000", "perm": "r-x"},
                {"name": "liblegacy.so", "path": "/data/data/com.example.app/lib/liblegacy.so", "base": "0x710000"},
                {"name": "libdrop.so", "path": "/data/user/0/com.example.app/files/libdrop.so", "base": "0x800000"},
                {"name": "libext.so", "path": "/storage/1234-5678/libext.so", "base": "0x810000"},
                {"name": "libmnt.so", "path": "/mnt/media_rw/usb0/libmnt.so", "base": "0x820000"},
                {"name": "libloc.so", "path": "/data/local/libloc.so", "base": "0x830000"},
                {"name": "libroot.so", "path": "/data/data/com.example.app/libroot.so", "base": "0x840000"},
                {"name": "libroot.so", "path": "/data/data/com.example.app/libroot.so", "base": "0x840000"},
                {"name": "libc.so", "path": "/system/lib64/libc.so", "base": "0x900000"},
                {"name": "frida-agent-64.so", "path": "/data/local/tmp/re.frida.server/frida-agent-64.so", "base": "0xa00000"},
                {"name": "frida-gadget.so", "path": "/data/app/com.example.app/lib/arm64/frida-gadget.so", "base": "0xa10000"},
            ]) + "\n"
            + json.dumps([
                {"name": "[anon:payload-ghp_abcdefghijklmnopqrstuvwxyz1234567890]", "addr": "0xb00000", "perm": "rwx"},
                {"name": "[anon:payload-ghp_abcdefghijklmnopqrstuvwxyz1234567890]", "addr": "0xb00000", "perm": "rwx"},
                {"name": "[anon:payload-ghp_abcdefghijklmnopqrstuvwxyz1234567890]", "addr": "0xb10000", "perm": "rwx"},
                {"name": "[anon:dalvik-jit-code-cache]", "addr": "0xc00000", "perm": "rwx"},
                {"name": "[anon:v8-wasm]", "addr": "0xc10000", "perm": "rwx"},
                {"name": "[anon:art-jit-buffer]", "addr": "0xc20000", "perm": "rwx"},
                {"name": "/data/app/lib/arm64/libapp.so", "addr": "0x700000", "perm": "r-x"},
            ])
        )

        with mock.patch.object(R2F, "r2frida_bin", return_value="/usr/bin/r2"):
            doc = R2F.scan_apk(
                self.apk,
                cfg=self._cfg(),
                workdir=wd,
                runner=lambda *_a: stream,
                device_lister=lambda: [{"serial": "emulator-5554", "raw": "device"}],
            )

        self.assertEqual(doc["engine"], "r2frida")
        self.assertEqual(doc["package"], "com.example.app")
        self.assertTrue(doc["offline"])
        self.assertEqual(doc["metadata"]["runtime_pid"], 1337)
        # Distinct counters: 5 mutable libs, 2 app libs, 2 distinct RWX addresses collapsed to 1 finding
        self.assertEqual(doc["metadata"]["mutable_lib_loads"], 5)
        self.assertEqual(doc["metadata"]["loaded_app_libs"], 2)
        self.assertEqual(doc["metadata"]["rwx_regions"], 2)
        dumped = json.dumps(doc)
        self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz1234567890", dumped)
        self.assertNotIn("frida-agent-64.so", dumped)
        self.assertNotIn("frida-gadget.so", dumped)
        self.assertNotIn("dalvik-jit-code-cache", dumped)
        self.assertNotIn("v8-wasm", dumped)
        self.assertNotIn("art-jit-buffer", dumped)
        self.assertNotIn("/system/lib64/libc.so", dumped)

        mutable_paths = {f["location"] for f in doc["findings"] if f["rule_id"] == R2F.RULE_MUTABLE_LOAD}
        self.assertEqual(
            mutable_paths,
            {
                "/data/user/0/com.example.app/files/libdrop.so",
                "/storage/1234-5678/libext.so",
                "/mnt/media_rw/usb0/libmnt.so",
                "/data/local/libloc.so",
                "/data/data/com.example.app/libroot.so",
            },
        )
        rwx_items = [f for f in doc["findings"] if f["rule_id"] == R2F.RULE_RWX_MEMORY]
        self.assertEqual(len(rwx_items), 1)
        self.assertTrue(rwx_items[0]["entity"]["id"].endswith(":rwx"))

        rids = [f["rule_id"] for f in doc["findings"]]
        self.assertEqual(set(rids), {R2F.RULE_MUTABLE_LOAD, R2F.RULE_RWX_MEMORY, R2F.RULE_LOADED_LIB})
        for f in doc["findings"]:
            SC.validate_finding(SC.from_plugin(f, engine="r2frida", artefact=R2F.ARTEFACT_NAME))

        # include_system_libs=True includes /system/lib64/libc.so without inflating loaded_app_libs
        parsed = R2F.parse_r2frida_json_stream(stream)
        sys_findings, sys_meta = R2F.findings_from_runtime(
            parsed, apk_name=self.apk.name, package="com.example.app", include_system=True,
        )
        self.assertTrue(any(f["location"] == "/system/lib64/libc.so" for f in sys_findings))
        self.assertEqual(sys_meta["loaded_app_libs"], 2)

        # Severity-sorted truncation & limit=0
        trunc_findings, trunc_meta = R2F.findings_from_runtime(
            parsed, apk_name=self.apk.name, package="com.example.app", limit=2,
        )
        self.assertTrue(trunc_meta["truncated"])
        self.assertEqual(len(trunc_findings), 2)
        self.assertEqual(trunc_findings[0]["severity"], "high")
        self.assertEqual(trunc_findings[-1]["rule_id"], R2F.TRUNCATED_RULE_ID)

        zero_findings, zero_meta = R2F.findings_from_runtime(
            parsed, apk_name=self.apk.name, package="com.example.app", limit=0,
        )
        self.assertEqual(zero_findings, [])
        self.assertTrue(zero_meta["truncated"])

    def test_engine_version_probe_parses_banner_and_degrades(self):
        # Banner on stdout — the normal r2 -v placement.
        script = self.root / "r2-stdout.sh"
        script.write_text("#!/bin/sh\necho 'radare2 5.9.8 0 @ linux-x86-64 git.5.9.8'\n", encoding="utf-8")
        script.chmod(0o755)
        self.assertEqual(R2F._engine_version(str(script), self._cfg()),
                         "radare2 5.9.8 0 @ linux-x86-64 git.5.9.8")

        # Some r2 builds print the banner on stderr; both streams are consulted.
        script_err = self.root / "r2-stderr.sh"
        script_err.write_text("#!/bin/sh\necho 'radare2 5.9.7' >&2\n", encoding="utf-8")
        script_err.chmod(0o755)
        self.assertEqual(R2F._engine_version(str(script_err), self._cfg()), "radare2 5.9.7")

        # A silent or failing engine records nothing ("" = not measured).
        script_silent = self.root / "r2-silent.sh"
        script_silent.write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
        script_silent.chmod(0o755)
        self.assertEqual(R2F._engine_version(str(script_silent), self._cfg()), "")
        self.assertEqual(R2F._engine_version(str(self.root / "no-such-binary"), self._cfg()), "")

        # Output whose first line is not a banner-sized line (padding beyond
        # the probe's retention head cap) is never recorded as a version: an
        # arbitrary prefix of unrelated output would be dishonest provenance.
        script_pad = self.root / "r2-padding.sh"
        script_pad.write_text(
            "#!/bin/sh\npython3 -c \"print('x' * 20000); print('radare2 5.9.9')\"\n",
            encoding="utf-8",
        )
        script_pad.chmod(0o755)
        self.assertEqual(R2F._engine_version(str(script_pad), self._cfg()), "")

    def test_engine_version_provenance_is_recorded_in_the_artefact(self):
        sample_out = json.dumps({
            "info": {"arch": "arm64", "os": "android", "pid": 7},
            "libraries": [],
            "maps": [],
        })

        def _scan(pkg: str, sha: str, version: str) -> dict:
            wd = self.work / pkg
            wd.mkdir()
            (wd / "apk.path").write_text(str(self.apk), encoding="utf-8")
            C.write_json(wd / "inventory.json", {"package": pkg, "sha256": sha})
            with mock.patch.object(R2F, "r2frida_bin", return_value="/usr/bin/r2"), \
                 mock.patch.object(R2F, "_engine_version", return_value=version):
                return R2F.scan_apk(
                    self.apk,
                    cfg=self._cfg(),
                    workdir=wd,
                    runner=lambda *_a: sample_out,
                    device_lister=lambda: [{"serial": "emulator-5554", "raw": "device"}],
                )

        banner = "radare2 5.9.8 0 @ linux-x86-64 git.5.9.8"
        doc = _scan("com.example.prov", "e" * 64, banner)
        self.assertEqual(doc["radare2_version"], banner)
        # The exact shape the plugin host forwards into the run manifest.
        self.assertEqual(doc["tool_versions"], {"radare2": banner})

        # An engine that refuses the probe records an honestly empty field and
        # no run-manifest version entry, never an empty version claim.
        doc2 = _scan("com.example.noprov", "f" * 64, "")
        self.assertEqual(doc2["radare2_version"], "")
        self.assertEqual(doc2["tool_versions"], {})

    def test_report_coverage_integration(self):
        wd = self.work / "com.example.cov"
        wd.mkdir()
        (wd / "apk.path").write_text(str(self.apk), encoding="utf-8")
        C.write_json(wd / "inventory.json", {"package": "com.example.cov", "sha256": "d" * 64})
        sample_out = json.dumps({
            "info": {"arch": "arm64", "os": "android", "pid": 42},
            "libraries": [{"name": "libapp.so", "path": "/data/app/com.example.cov/lib/arm64/libapp.so", "base": "0x1000"}],
            "maps": [],
        })
        with mock.patch.object(R2F, "r2frida_bin", return_value="/usr/bin/r2"):
            R2F.scan_apk(
                self.apk,
                cfg=self._cfg(),
                workdir=wd,
                runner=lambda *_a: sample_out,
                device_lister=lambda: [{"serial": "emulator-5554", "raw": "device"}],
            )

        loaded = RL.load_findings("com.example.cov", cfg=C.Config(self._cfg()))
        self.assertEqual(len([f for f in loaded if f["rule_id"] == R2F.RULE_LOADED_LIB]), 1)
        self.assertIn("r2frida", RR._PROVENANCE_ICONS)
        self.assertIn("r2frida", RR._SOURCE_DISPLAY_ORDER)
        badge = RR._format_source({"source": "r2frida", "sources": ["rizin", "r2frida"]})
        self.assertIn("r2frida", badge)
        self.assertEqual(CE.rule_stage("R2FRIDA-RWX-MEMORY"), "r2frida")

    def test_runner_contract_exit_codes_and_cli_integration(self):
        m = PR.discover()["r2frida"]
        wd = self.work / "com.example.cli"
        wd.mkdir()

        spec = importlib.util.spec_from_file_location(
            "r2frida_plugin_runner", ROOT / "audit" / "plugins" / "r2frida" / "runner.py"
        )
        runner_mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(runner_mod)

        for bad_cfg in ("", str(self.root / "missing.json")):
            with mock.patch.dict(os.environ, {"SECAUDIT_PLUGIN_CONFIG": bad_cfg}):
                with self.assertRaises(SystemExit) as cm:
                    runner_mod._load_plugin_config()
                self.assertEqual(cm.exception.code, 1)

        with mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(self.root / "escape")]), 1)

        with mock.patch.object(R2F, "scan_apk", side_effect=R2F.R2FridaStageError("no device", outcome="unavailable")), \
             mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 0)

        with mock.patch.object(R2F, "scan_apk", side_effect=R2F.R2FridaStageError("bad output", outcome="error")), \
             mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 1)

        with mock.patch.object(R2F, "scan_apk", side_effect=PermissionError("denied")), \
             mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 1)

        seen_caps: list[int] = []

        def _timeout_probe(*_a, **kw):
            seen_caps.append(kw.get("_timeout_cap"))
            raise R2F.R2FridaStageError("timed out", outcome="timeout")

        with mock.patch.object(R2F, "scan_apk", side_effect=_timeout_probe), \
             mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 124)
        self.assertTrue(seen_caps and seen_caps[0] < int(m["timeout_sec"]))

        cfg_file = self.root / "cfg.json"
        cfg_file.write_text(json.dumps(self._cfg({"analyzers": {"r2frida": {"enabled": False}}})), encoding="utf-8")
        with mock.patch("builtins.print") as mprint:
            self.assertEqual(CLI.main(["plugins", "--list", "--config", str(cfg_file)]), 0)
        listed = "\n".join(str(c.args[0]) for c in mprint.call_args_list if c.args)
        self.assertIn("r2frida", listed)

        cfg_file.write_text(
            json.dumps(self._cfg({"analyzers": {"r2frida": {"enabled": False, "binary": "/nonexistent/r2"}}})),
            encoding="utf-8",
        )
        self.assertEqual(
            CLI.main(["plugins", "--name", "r2frida", "--apk", str(self.apk), "--config", str(cfg_file)]),
            0,
        )
        self.assertFalse(C.CONFIG["analyzers"]["r2frida"]["enabled"])

        cfg_enabled = self._cfg({"analyzers": {"r2frida": {"enabled": True, "binary": "/nonexistent/r2"}}})
        cfg_file.write_text(json.dumps(cfg_enabled), encoding="utf-8")
        skip_others = [
            "--skip", "inventory", "--skip", "static", "--skip", "apkid",
            "--skip", "osv_scanner", "--skip", "semgrep", "--skip", "androguard",
            "--skip", "rizin", "--skip", "exodus", "--skip", "syft",
            "--skip", "sca", "--skip", "sbom", "--skip", "mobsf",
            "--skip", "dynamic", "--skip", "report",
        ]
        skip_apk = _make_apk(self.root / "cli_r2f.apk")
        self.assertEqual(
            CLI.main(["all", "--apk", str(skip_apk), "--config", str(cfg_file), *skip_others, "--skip", "r2frida"]),
            0,
        )
        wd_cli = C.workdir_for(skip_apk, cfg=C.load_config(str(cfg_file)))
        self.assertNotIn("r2frida", C.load_run_manifest(wd_cli))

        self.assertEqual(
            CLI.main(["all", "--apk", str(skip_apk), "--config", str(cfg_file), *skip_others]),
            0,
        )
        self.assertEqual(C.load_run_manifest(wd_cli)["r2frida"]["status"], "unavailable")


if __name__ == "__main__":
    unittest.main()
