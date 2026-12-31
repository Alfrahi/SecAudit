"""Tests for the optional analyst-mode Objection runtime exploration plugin."""

from __future__ import annotations

import ast
import copy
import importlib.util
import io
import json
import os
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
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
from lib import device as D  # noqa: E402
from lib import frida_setup as FS  # noqa: E402
from lib import objection_plugin as OBJ  # noqa: E402
from lib import report_load as RL  # noqa: E402
from lib import report_render as RR  # noqa: E402
from lib import schema as SC  # noqa: E402
from lib.plugins import runner as PR  # noqa: E402


def _make_apk(path: Path, entries: dict[str, bytes] | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as z:
        for name, payload in (entries or {"AndroidManifest.xml": b"\x03\x00\x08\x00"}).items():
            z.writestr(name, payload)
    return path


class TestObjectionPlugin(unittest.TestCase):
    """Contract, GPL-3.0 boundary, allowlist, transcript, live batch, and CLI tests."""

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
                "r2frida": {"enabled": False},
                "mitmproxy": {"enabled": False},
                "objection": {
                    "enabled": True,
                    "binary": "objection",
                    "mode": "attach",
                    "commands": list(OBJ.ALLOWED_COMMANDS),
                    "command_timeout_sec": 10,
                    "timeout_sec": 60,
                },
            },
            "budgets": {"objection": 60},
        }
        if extra:
            base = C._deep_merge(base, extra)
        return base

    def test_discovery_disabled_by_default_and_gpl_import_boundary(self):
        manifests = PR.discover()
        self.assertIn("objection", manifests)
        m = manifests["objection"]
        self.assertEqual(m["name"], "objection")
        self.assertEqual(m["config_key"], "analyzers.objection.enabled")
        self.assertEqual(m["artefact"], "findings.objection.json")
        self.assertIn("GPL-3.0", m["license"])
        self.assertTrue(m["offline"])
        self.assertEqual(m["network"], "denied")

        res = PR.run_plugin(m, apk=self.apk, cfg={}, workdir=self.work / "com.example.off")
        self.assertEqual(res["status"], PR.STATUS_NOT_RUN)
        self.assertFalse(OBJ.is_enabled({"analyzers": {"objection": {"enabled": "false"}}}))
        self.assertFalse(OBJ.is_enabled({"analyzers": {"objection": {"enabled": "2"}}}))
        self.assertTrue(OBJ.is_enabled({"analyzers": {"objection": {"enabled": "true"}}}))

        # GPL-3.0 strict subprocess boundary: objection must never be imported anywhere in SecAudit.
        py_files = (
            [AUDIT_DIR / "audit.py"]
            + sorted((AUDIT_DIR / "lib").rglob("*.py"))
            + sorted((AUDIT_DIR / "plugins").rglob("*.py"))
        )
        for py_path in py_files:
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotEqual(alias.name.split(".")[0], "objection", str(py_path))
                elif isinstance(node, ast.ImportFrom):
                    mod = (node.module or "").split(".")[0]
                    self.assertNotEqual(mod, "objection", str(py_path))

        # Ensure objection is never added to runtime dependencies
        req_text = (ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
        pyp_text = (ROOT / "pyproject.toml").read_text(encoding="utf-8").lower()
        self.assertNotIn("objection", req_text)
        self.assertNotIn("objection", pyp_text)

    def test_command_allowlist_mode_and_config_validation(self):
        # Allowlisted commands normalize whitespace/case cleanly
        self.assertEqual(OBJ.normalize_command("  Android   KeyStore   List "), "android keystore list")
        self.assertEqual(
            OBJ.configured_commands({"analyzers": {"objection": {"commands": ["env", "env", "memory list modules"]}}}),
            ["env", "memory list modules"],
        )

        # Mutating, bypass, patching, shell-injected, or non-list commands must be rejected
        for bad_cmd in (
            "android sslpinning disable",
            "android root disable",
            "android shell_exec id",
            "file download /data/data/x /tmp/y",
            "memory write 0x1000 00",
            "patchapk -s app.apk",
            "env; rm -rf /",
            "env\nid",
        ):
            with self.assertRaises(OBJ.ObjectionStageError) as ctx:
                OBJ.normalize_command(bad_cmd)
            self.assertEqual(ctx.exception.outcome, "error")

        with self.assertRaises(OBJ.ObjectionStageError) as ctx_type:
            OBJ.configured_commands({"analyzers": {"objection": {"commands": "env"}}})
        self.assertEqual(ctx_type.exception.outcome, "error")

        # validate_config warns on disallowed commands, invalid mode, or max_findings < 1
        with mock.patch.object(C, "warn"):
            warns = C.validate_config({
                "analyzers": {
                    "objection": {
                        "mode": "patchapk",
                        "commands": ["env", "android sslpinning disable"],
                        "max_findings": 0,
                    }
                }
            })
        self.assertTrue(any("objection.mode" in w for w in warns))
        self.assertTrue(any("objection.commands" in w for w in warns))
        self.assertTrue(any("objection.max_findings" in w for w in warns))
        self.assertEqual(
            C.validate_config({"analyzers": {"objection": {"mode": "spawn", "commands": ["env"], "max_findings": 50}}}),
            [],
        )
        # digit-string max_findings is accepted without warning (mirrors _positive_int)
        self.assertEqual(
            C.validate_config({"analyzers": {"objection": {"mode": "attach", "max_findings": "5"}}}),
            [],
        )
        with mock.patch.object(C, "warn") as m_warn:
            self.assertEqual(OBJ.configured_mode({"analyzers": {"objection": {"mode": "patchapk"}}}), "attach")
        m_warn.assert_called_once()

    def test_binary_resolution_env_isolation_and_cli_probe(self):
        with self.assertRaises(OBJ.ObjectionStageError) as ctx:
            OBJ.objection_bin({"analyzers": {"objection": {"binary": "bad\x00bin"}}})
        self.assertEqual(ctx.exception.outcome, "error")

        with self.assertRaises(OBJ.ObjectionStageError) as ctx:
            OBJ.objection_bin({"analyzers": {"objection": {"binary": "../objection"}}})
        self.assertEqual(ctx.exception.outcome, "error")

        with self.assertRaises(OBJ.ObjectionStageError) as ctx:
            OBJ.objection_bin({"analyzers": {"objection": {"binary": str(self.work)}}})
        self.assertEqual(ctx.exception.outcome, "error")

        with self.assertRaises(OBJ.ObjectionStageError) as ctx:
            OBJ.objection_bin({"analyzers": {"objection": {"binary": "/nonexistent/objection"}}})
        self.assertEqual(ctx.exception.outcome, "unavailable")

        with mock.patch.object(C, "which", return_value="/usr/bin/objection"), \
                mock.patch("os.access", return_value=True):
            self.assertEqual(OBJ.objection_bin(self._cfg()), "/usr/bin/objection")

        # Env isolation strips host credentials, proxies (when allow_network=False), and HOME
        with mock.patch.dict(
            os.environ,
            {
                "PATH": "/usr/bin",
                "HOME": "/home/realuser",
                "MOBSF_API_KEY": "mobsf-secret",
                "AWS_SECRET_ACCESS_KEY": "aws-secret",
                "HTTP_PROXY": "http://127.0.0.1:9999",
            },
            clear=True,
        ):
            iso = OBJ._subprocess_env(self._cfg({"plugins": {"inherit_env": False}}), tmpdir=self.root)
            self.assertNotIn("MOBSF_API_KEY", iso)
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", iso)
            self.assertNotIn("HTTP_PROXY", iso)
            self.assertTrue(iso["HOME"].endswith("objhome"))
            self.assertEqual(iso["SECAUDIT_PLUGIN_ISOLATED"], "1")

            inh = OBJ._subprocess_env(self._cfg({"plugins": {"inherit_env": True}}), tmpdir=self.root)
            self.assertIn("PATH", inh)
            self.assertNotIn("MOBSF_API_KEY", inh)
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", inh)
            self.assertNotIn("HTTP_PROXY", inh)

        # CLI probe detects version, legacy -g vs 1.12+ -n, and --spawn/--no-pause flags
        def fake_sub_run_111(cmd, **kwargs):
            if "--help" in cmd:
                return C.BoundedResult(0, "  -g, --gadget TEXT  Name", "", False, 0.01)
            return C.BoundedResult(0, "objection: 1.11.0\n", "", False, 0.01)

        with mock.patch.object(C, "run_bounded", side_effect=fake_sub_run_111):
            ver, flag, can_spawn, can_no_pause = OBJ._probe_cli_capabilities("/usr/bin/objection", cfg=self._cfg())
        self.assertEqual((ver, flag, can_spawn, can_no_pause), ("1.11.0", "-g", False, False))

        def fake_sub_run_112(cmd, **kwargs):
            if "--help" in cmd:
                return C.BoundedResult(
                    0,
                    "  -n, --name TEXT  Name\n  -s, --spawn\n  -p, --no-pause",
                    "",
                    False,
                    0.01,
                )
            return C.BoundedResult(0, "Objection version 1.12.5\n", "", False, 0.01)

        with mock.patch.object(C, "run_bounded", side_effect=fake_sub_run_112):
            ver12, flag12, spawn12, nopause12 = OBJ._probe_cli_capabilities("/usr/bin/objection", cfg=self._cfg())
        self.assertEqual((ver12, flag12, spawn12, nopause12), ("1.12.5", "-n", True, True))

        # timeout_sec accepts finite float budgets and warns when below minimum 5s
        self.assertEqual(OBJ.timeout_sec({"budgets": {"objection": 42.0}}), 42)
        with mock.patch.object(C, "warn") as m_to_warn:
            self.assertEqual(OBJ.timeout_sec({"analyzers": {"objection": {"timeout_sec": 3}}}), OBJ.DEFAULT_TIMEOUT_SEC)
        m_to_warn.assert_called_once()

    def test_parsers_and_offline_transcript_scan_with_report_and_coverage(self):
        pkg = "com.example.objapp"
        wd = self.work / pkg
        wd.mkdir(parents=True, exist_ok=True)
        C.write_json(wd / "inventory.json", {"package": pkg})

        # Direct 4-column, 3-column, tab-separated, headerless, double-space paths, and leading-zero decimals
        mods_4col = OBJ.parse_modules_output(
            "\x1b]0;objection\x07"
            "Name               Base        Size                  Path\n"
            "-----------------  ----------  --------------------  ------------------------------------------------\n"
            "libpatch.so        0x72000000  65536 (64.0 KiB)      /data/local/tmp/libpatch.so\n"
            "libc.so            0x73000000  0x1000                /apex/com.android.runtime/lib64/bionic/libc.so\n"
            "libspace.so        0x73500000  010                   /data/local/tmp/my  spaced/libspace.so\n"
        )
        self.assertEqual(mods_4col[0]["size_bytes"], 65536)
        self.assertEqual(mods_4col[0]["path"], "/data/local/tmp/libpatch.so")
        self.assertEqual(mods_4col[1]["size_bytes"], 4096)
        self.assertEqual(mods_4col[2]["size_bytes"], 10)
        self.assertEqual(mods_4col[2]["path"], "/data/local/tmp/my  spaced/libspace.so")

        mods_alt = OBJ.parse_modules_output(
            "0x70000000\t4096 (4.0 KiB)\t/data/local/tmp/legacy3.so\n"
            "libtab.so\t0x71000000\t0x2000\t/data/local/tmp/tab4.so\n"
        )
        self.assertEqual(len(mods_alt), 2)
        self.assertEqual(mods_alt[0]["size_bytes"], 4096)
        self.assertEqual(mods_alt[0]["path"], "/data/local/tmp/legacy3.so")
        self.assertEqual(mods_alt[1]["size_bytes"], 8192)
        self.assertEqual(mods_alt[1]["path"], "/data/local/tmp/tab4.so")

        raw_tok = "ghp_ObjectionLeakSecret123456"
        transcript = f"""
\x1b]0;({pkg})\x07\x1b[32m({pkg}) [usb] # env\x1b[0m
Name                 Path
-------------------  ------------------------------------------------
Documents Path       /data/user/0/{pkg}/files
External Cache       /storage/emulated/0/Android/data/{pkg}/cache?token={raw_tok}
OBB Directory        /storage/emulated/0/Android/obb/{pkg}

({pkg}) [usb] # android keystore list
Alias              Key    Certificate
-----------------  -----  -----------
AppMasterKey       True   False
ClientCertAlias    False  True

({pkg}) [usb] # android hooking list activities
- {pkg}.MainActivity
- {pkg}.SettingsActivity

({pkg}) [usb] # android hooking list services
Loaded 1 services
- {pkg}.SyncService

({pkg}) [usb] # memory list modules
Name               Base        Size                  Path
-----------------  ----------  --------------------  ------------------------------------------------
libpatch.so        0x72000000  65536 (64.0 KiB)      /data/local/tmp/libpatch.so
libnative-lib.so   0x74000000  565248 (552.0 KiB)    /data/app/{pkg}-1/lib/arm64/libnative-lib.so
libpriv.so         0x74800000  32768 (32.0 KiB)      /data/user/0/{pkg}/cache/libpriv.so
frida-agent-64.so  0x75000000  114688 (112.0 KiB)    /data/local/tmp/re.frida.server/frida-agent-64.so
frida-gadget.so    0x76000000  98304 (96.0 KiB)      /data/user/0/{pkg}/lib/frida-gadget.so
gum-js-loop        0x77000000  49152 (48.0 KiB)      /data/local/tmp/gum-js-loop.so
"""
        sess_path = wd / "dynamic" / "objection" / "session.log"
        sess_path.parent.mkdir(parents=True, exist_ok=True)
        sess_path.write_text(transcript, encoding="utf-8")

        res = OBJ.scan_apk(self.apk, wd, cfg=self._cfg())
        self.assertTrue(res["offline"])
        # Engine provenance rides the artefact in the forwarded str->str
        # shape; a transcript-sourced run has no version probe, and an
        # unknown version is honestly absent rather than an empty string.
        expected_tv = {"objection": res["objection_version"]} if res["objection_version"] else {}
        self.assertEqual(res["tool_versions"], expected_tv)
        self.assertEqual(
            res["commands_run"],
            [
                "android hooking list activities",
                "android hooking list services",
                "android keystore list",
                "env",
                "memory list modules",
            ],
        )

        art_text = (wd / OBJ.ARTEFACT_NAME).read_text(encoding="utf-8")
        sess_text = (wd / OBJ.SESSION_RECORD_REL).read_text(encoding="utf-8")
        self.assertNotIn(raw_tok, art_text)
        self.assertNotIn(raw_tok, sess_text)

        by_id = {f["rule_id"]: f for f in res["findings"]}
        self.assertEqual(
            set(by_id),
            {
                "OBJECTION-MUTABLE-MODULE-LOAD",
                "OBJECTION-APP-PRIVATE-MODULE-LOAD",
                "OBJECTION-SANDBOX-ENV",
                "OBJECTION-NATIVE-MODULE-LOADED",
                "OBJECTION-KEYSTORE-ALIASES",
                "OBJECTION-RUNTIME-COMPONENTS",
            },
        )
        self.assertEqual(by_id["OBJECTION-MUTABLE-MODULE-LOAD"]["severity"], "high")
        self.assertEqual(by_id["OBJECTION-MUTABLE-MODULE-LOAD"]["location"], "/data/local/tmp/libpatch.so")
        # App-private /data/user container library is informational (not high)
        self.assertEqual(by_id["OBJECTION-APP-PRIVATE-MODULE-LOAD"]["severity"], "info")
        self.assertEqual(by_id["OBJECTION-APP-PRIVATE-MODULE-LOAD"]["occurrences"], 1)
        # Frida agent/gadget/gum-js-loop excluded; /data/app module stays informational
        self.assertEqual(by_id["OBJECTION-NATIVE-MODULE-LOADED"]["occurrences"], 1)
        # Standard app-scoped Android/data + Android/obb paths remain info in `env`
        self.assertEqual(by_id["OBJECTION-SANDBOX-ENV"]["severity"], "info")

        # Shared external path outside Android/data|obb bumps OBJECTION-SANDBOX-ENV to low
        shared_env_findings, _ = OBJ.findings_from_observations(
            {"package": pkg, "env_dirs": {"PublicExports": "/sdcard/Exports"}},
            package=pkg,
            cfg=self._cfg(),
        )
        self.assertEqual(shared_env_findings[0]["severity"], "low")

        # Offline transcript honors configured `commands` subset and warns on ignored sections
        with mock.patch.object(C, "warn") as m_filter_warn:
            res_filtered = OBJ.scan_apk(
                self.apk,
                wd,
                cfg=self._cfg({"analyzers": {"objection": {"commands": ["env"]}}}),
            )
        self.assertEqual(res_filtered["commands_run"], ["env"])
        self.assertEqual({f["rule_id"] for f in res_filtered["findings"]}, {"OBJECTION-SANDBOX-ENV"})
        self.assertTrue(any("ignoring parsed transcript section" in str(c.args[0]) for c in m_filter_warn.call_args_list))

        # Re-run full transcript so report/coverage checks below see all findings
        res = OBJ.scan_apk(self.apk, wd, cfg=self._cfg())

        for f in res["findings"]:
            SC.validate_finding(SC.from_plugin(f, engine="objection", artefact=OBJ.ARTEFACT_NAME))

        with mock.patch.dict(C.CONFIG, self._cfg()):
            loaded = RL.load_findings(pkg, cfg=self._cfg())
        obj_loaded = [f for f in loaded if f.get("source") == "objection"]
        self.assertEqual(len(obj_loaded), len(res["findings"]))
        self.assertEqual(CE.rule_stage("OBJECTION-MUTABLE-MODULE-LOAD"), "objection")
        self.assertIn("objection", RR._PROVENANCE_ICONS)
        self.assertIn("objection", RR._SOURCE_DISPLAY_ORDER)
        badge = RR._format_source({"source": "objection", "sources": ["dynamic", "objection"]})
        self.assertIn("objection", badge)

        sample_wid = str(CE.MT.load_catalog("maswe_v1.json")["weaknesses"][0]["id"])
        with mock.patch.object(
            CE.MT,
            "rule_taxonomy",
            return_value={
                "OBJECTION-MUTABLE-MODULE-LOAD": {
                    "masvs": "MASVS-CODE-4",
                    "maswe": [sample_wid],
                    "mastg_tests": [],
                }
            },
        ):
            cov_ok = CE.evaluate_coverage(wd, loaded, package=pkg)
            w_ok = next(w for w in cov_ok["weaknesses"] if w["id"] == sample_wid)
            self.assertEqual(w_ok["status"], "partial")

    def test_session_file_safety_guards(self):
        wd = self.work / "com.example.safe"
        wd.mkdir(parents=True, exist_ok=True)
        C.write_json(wd / "inventory.json", {"package": "com.example.safe"})

        with self.assertRaises(OBJ.ObjectionStageError) as ctx:
            OBJ.scan_apk(
                self.apk,
                wd,
                cfg=self._cfg({"analyzers": {"objection": {"session_file": "https://evil.test/session.log"}}}),
            )
        self.assertEqual(ctx.exception.outcome, "error")

        # Outside-root literal paths like /etc/passwd must be rejected cleanly
        with self.assertRaises(OBJ.ObjectionStageError) as ctx:
            OBJ.scan_apk(
                self.apk,
                wd,
                cfg=self._cfg({"analyzers": {"objection": {"session_file": "/etc/passwd"}}}),
            )
        self.assertEqual(ctx.exception.outcome, "error")

        # Missing relative path confined to workdir/repo degrades to unavailable
        with self.assertRaises(OBJ.ObjectionStageError) as ctx:
            OBJ.scan_apk(
                self.apk,
                wd,
                cfg=self._cfg({"analyzers": {"objection": {"session_file": "missing_session.log"}}}),
            )
        self.assertEqual(ctx.exception.outcome, "unavailable")

        real_dir = wd / "real_dir"
        real_dir.mkdir()
        (real_dir / "session.log").write_text("", encoding="utf-8")
        sym_dir = wd / "sym_dir"
        sym_dir.symlink_to(real_dir)
        with self.assertRaises(OBJ.ObjectionStageError) as ctx:
            OBJ.scan_apk(
                self.apk,
                wd,
                cfg=self._cfg({"analyzers": {"objection": {"session_file": str(sym_dir / "session.log")}}}),
            )
        self.assertEqual(ctx.exception.outcome, "error")

        # Symlink outside workdir pointing into workdir must also be rejected lexically
        outside_link = self.root / "outside_link"
        outside_link.symlink_to(real_dir)
        with self.assertRaises(OBJ.ObjectionStageError) as ctx:
            OBJ.scan_apk(
                self.apk,
                wd,
                cfg=self._cfg({"analyzers": {"objection": {"session_file": str(outside_link / "session.log")}}}),
            )
        self.assertEqual(ctx.exception.outcome, "error")

        big_log = wd / "big.log"
        big_log.write_text("x" * 2048, encoding="utf-8")
        with self.assertRaises(OBJ.ObjectionStageError) as ctx:
            OBJ.scan_apk(
                self.apk,
                wd,
                cfg=self._cfg({"analyzers": {"objection": {"session_file": str(big_log), "max_file_bytes": 1024}}}),
            )
        self.assertEqual(ctx.exception.outcome, "error")

    def test_live_batch_execution_timeout_unavailable_and_lock(self):
        wd = self.work / "com.example.liveobj"
        wd.mkdir(parents=True, exist_ok=True)
        C.write_json(wd / "inventory.json", {"package": "com.example.liveobj"})

        # Build argv rejects remote/mutating flags and invalid package segments like com.example.0ne
        argv_spawn = OBJ.build_objection_argv(
            "/usr/bin/objection", "emulator-5554", "com.example.liveobj", "env", mode="spawn", name_flag="-n"
        )
        self.assertEqual(
            argv_spawn,
            ["/usr/bin/objection", "-S", "emulator-5554", "-s", "-p", "-n", "com.example.liveobj", "run", "env"],
        )
        self.assertNotIn("-N", argv_spawn)
        argv_no_p = OBJ.build_objection_argv(
            "/usr/bin/objection",
            "emulator-5554",
            "com.example.liveobj",
            "env",
            mode="spawn",
            name_flag="-n",
            supports_no_pause=False,
        )
        self.assertNotIn("-p", argv_no_p)
        with self.assertRaises(OBJ.ObjectionStageError):
            OBJ.build_objection_argv("/usr/bin/objection", "192.168.1.5:5555", "com.example.liveobj", "env")
        with self.assertRaises(OBJ.ObjectionStageError) as ctx_pkg:
            OBJ.build_objection_argv("/usr/bin/objection", "emulator-5554", "com.example.0ne", "env")
        self.assertEqual(ctx_pkg.exception.outcome, "error")

        # Empty commands in live mode short-circuits to not_run
        with self.assertRaises(OBJ.ObjectionStageError) as ctx_empty_cmds:
            OBJ.scan_apk(
                self.apk,
                wd,
                cfg=self._cfg({"analyzers": {"objection": {"commands": []}}}),
            )
        self.assertEqual(ctx_empty_cmds.exception.outcome, "not_run")

        # Legacy objection without --spawn rejects spawn mode cleanly
        with mock.patch.object(OBJ, "objection_bin", return_value="/usr/bin/objection"), \
                mock.patch.object(OBJ, "_probe_cli_capabilities", return_value=("1.11.0", "-g", False, False)):
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_nospawn:
                OBJ.scan_apk(
                    self.apk,
                    wd,
                    cfg=self._cfg({"analyzers": {"objection": {"mode": "spawn", "commands": ["env"]}}}),
                )
            self.assertEqual(ctx_nospawn.exception.outcome, "error")

        # Error vs unavailable classification distinguishes CLI bugs from missing frida runtime
        self.assertEqual(OBJ._classify_cli_failure("Class not found", "err").outcome, "error")
        self.assertEqual(
            OBJ._classify_cli_failure("Frida server or gadget is not running on the target!", "err").outcome,
            "unavailable",
        )

        # Live read-only batch execution across commands (including 4-column memory list modules)
        seen_cmds: list[list[str]] = []

        def fake_popen(cmd, **kwargs):
            seen_cmds.append(cmd)
            subcmd = " ".join(cmd[cmd.index("run") + 1 :])
            if subcmd == "env":
                out = "Documents Path     /data/user/0/com.example.liveobj/files\n"
            elif subcmd == "android keystore list":
                out = "Alias  Key  Certificate\nAppKey  True  False\n"
            elif subcmd == "memory list modules":
                out = (
                    "Name         Base        Size              Path\n"
                    "-----------  ----------  ----------------  -----------------------------\n"
                    "libpatch.so  0x72000000  65536 (64.0 KiB)  /data/local/tmp/libpatch.so\n"
                )
            else:
                out = ""
            proc = mock.MagicMock()
            proc.stdout = io.BytesIO(out.encode("utf-8"))
            proc.stderr = io.BytesIO(b"")
            proc.returncode = 0
            proc.wait.return_value = 0
            return proc

        cfg_live = self._cfg({
            "analyzers": {
                "objection": {
                    "mode": "spawn",
                    "commands": ["env", "android keystore list", "memory list modules"],
                }
            }
        })
        with mock.patch.object(OBJ, "objection_bin", return_value="/usr/bin/objection"), \
                mock.patch.object(OBJ, "_probe_cli_capabilities", return_value=("1.12.5", "-n", True, True)), \
                mock.patch.object(D, "list_devices", return_value=[{"serial": "192.168.1.9:5555"}, {"serial": "emulator-5554"}]), \
                mock.patch.object(D, "is_emulator", side_effect=lambda s: s.startswith("emulator-")), \
                mock.patch.object(OBJ, "_prepare_live_target", return_value={"installed_here": False, "launched_here": False}), \
                mock.patch("subprocess.Popen", side_effect=fake_popen):
            res = OBJ.scan_apk(self.apk, wd, cfg=cfg_live)
        self.assertFalse(res["offline"])
        self.assertEqual(res["objection_version"], "1.12.5")
        # First command spawns with -s -p; second command attaches without re-spawning
        self.assertIn("-s", seen_cmds[0])
        self.assertNotIn("-s", seen_cmds[1])
        self.assertEqual(
            {f["rule_id"] for f in res["findings"]},
            {"OBJECTION-SANDBOX-ENV", "OBJECTION-KEYSTORE-ALIASES", "OBJECTION-MUTABLE-MODULE-LOAD"},
        )

        # No local devices -> unavailable
        with mock.patch.object(OBJ, "objection_bin", return_value="/usr/bin/objection"), \
                mock.patch.object(OBJ, "_probe_cli_capabilities", return_value=("1.12.5", "-n", True, True)), \
                mock.patch.object(D, "list_devices", return_value=[]):
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_unavail:
                OBJ.scan_apk(self.apk, wd, cfg=cfg_live)
            self.assertEqual(ctx_unavail.exception.outcome, "unavailable")

        # Frida/objection connection error -> redacts full stderr and degrades to unavailable
        sec_val = "Bearer SuperSecretObjectionErr12345"

        def fake_popen_unavail(cmd, **kwargs):
            proc = mock.MagicMock()
            proc.stdout = io.BytesIO(b"")
            proc.stderr = io.BytesIO(f"{sec_val} {'y' * 350} Unable to connect to frida-server".encode("utf-8"))
            proc.returncode = 1
            proc.wait.return_value = 1
            return proc

        with mock.patch.object(OBJ, "objection_bin", return_value="/usr/bin/objection"), \
                mock.patch.object(OBJ, "_probe_cli_capabilities", return_value=("1.12.5", "-n", True, True)), \
                mock.patch.object(D, "list_devices", return_value=[{"serial": "emulator-5554"}]), \
                mock.patch.object(D, "is_emulator", return_value=True), \
                mock.patch.object(OBJ, "_prepare_live_target", return_value={"installed_here": False, "launched_here": False}), \
                mock.patch("subprocess.Popen", side_effect=fake_popen_unavail):
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_err:
                OBJ.scan_apk(self.apk, wd, cfg=cfg_live)
            self.assertEqual(ctx_err.exception.outcome, "unavailable")
            self.assertNotIn("SuperSecretObjectionErr12345", str(ctx_err.exception))

        # Timeout calls _kill_tree cleanly
        def fake_popen_timeout(cmd, **kwargs):
            proc = mock.MagicMock()
            proc.pid = 73737
            proc.stdout = io.BytesIO(b"")
            proc.stderr = io.BytesIO(b"")
            proc.wait.side_effect = [subprocess.TimeoutExpired(cmd, 1.0), 0]
            return proc

        with mock.patch.object(OBJ, "objection_bin", return_value="/usr/bin/objection"), \
                mock.patch.object(OBJ, "_probe_cli_capabilities", return_value=("1.12.5", "-n", True, True)), \
                mock.patch.object(D, "list_devices", return_value=[{"serial": "emulator-5554"}]), \
                mock.patch.object(D, "is_emulator", return_value=True), \
                mock.patch.object(OBJ, "_prepare_live_target", return_value={"installed_here": False, "launched_here": False}), \
                mock.patch("subprocess.Popen", side_effect=fake_popen_timeout), \
                mock.patch("lib.common.exec._kill_tree") as m_kill:
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_to:
                OBJ.scan_apk(self.apk, wd, cfg=cfg_live)
            self.assertEqual(ctx_to.exception.outcome, "timeout")
            m_kill.assert_called_once()

        # Single canonical lockfile must fail loudly on OSError rather than falling back to /tmp
        with mock.patch("os.open", side_effect=PermissionError("denied")):
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_lock_open:
                with OBJ._live_objection_guard(wd, wait_budget=0.2):
                    pass
            self.assertEqual(ctx_lock_open.exception.outcome, "error")

        # Cross-process flock blocks without deadlocking other in-process threads
        if os.name == "posix":
            import fcntl
            import threading
            import time

            lock_fd = os.open(wd.parent / ".objection-live.lock", os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                results: dict[str, tuple[str, float]] = {}

                def _worker(tag: str, budget_s: float) -> None:
                    t0 = time.monotonic()
                    try:
                        with OBJ._live_objection_guard(wd, wait_budget=budget_s):
                            results[tag] = ("acquired", time.monotonic() - t0)
                    except OBJ.ObjectionStageError as exc:
                        results[tag] = (exc.outcome, time.monotonic() - t0)

                t_long = threading.Thread(target=_worker, args=("long", 0.5))
                t_short = threading.Thread(target=_worker, args=("short", 0.1))
                t_long.start()
                time.sleep(0.03)
                t_short.start()
                t_short.join(timeout=2.0)
                t_long.join(timeout=2.0)
                self.assertEqual(results["short"][0], "timeout")
                self.assertLess(results["short"][1], 0.35)
                self.assertEqual(results["long"][0], "timeout")
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                os.close(lock_fd)

    def test_findings_redaction_mutable_libs_caps_and_schema(self):
        obs = {
            "package": "com.example.cap",
            "modules": [
                {"name": "libone.so", "base": "0x1000", "size": "0x2000", "path": "/data/local/tmp/libone.so"},
                {"name": "libtwo.so", "base": "0x3000", "size": "0x2000", "path": "/sdcard/libtwo.so"},
                {"name": "libpriv.so", "base": "0x4000", "size": "0x1000", "path": "/data/data/com.example.cap/lib/libpriv.so"},
                {"name": "libc.so", "base": "0x5000", "size": "0x2000", "path": "/system/lib64/libc.so"},
            ],
            "env_dirs": {"Files": "/data/user/0/com.example.cap/files"},
            "keystore_entries": [{"alias": "k1", "is_key": True, "is_certificate": False}],
            "activities": ["com.example.cap.A", "Not A Valid Banner!"],
            "services": [],
            "receivers": [],
        }
        # Generated Kotlin/Java component names (_ / $) kept while invalid banners filtered out
        self.assertEqual(
            OBJ.parse_component_list_output(
                "- com.example.cap.A\n"
                "- com.example.$Proxy0\n"
                "- com.example._Hidden\n"
                "Found 3\nrandom_no_dot\n[info] ignored.dot"
            ),
            ["com.example.cap.A", "com.example.$Proxy0", "com.example._Hidden"],
        )

        # max_findings=0 falls back to DEFAULT_MAX_FINDINGS; digit-string "2" is accepted as int 2
        uncapped, meta_zero = OBJ.findings_from_observations(
            obs,
            package="com.example.cap",
            cfg=self._cfg({"analyzers": {"objection": {"max_findings": 0}}}),
        )
        self.assertFalse(meta_zero["truncated"])
        self.assertEqual(len(uncapped), 6)
        str_res, meta_str = OBJ.findings_from_observations(
            obs,
            package="com.example.cap",
            cfg=self._cfg({"analyzers": {"objection": {"max_findings": "2"}}}),
        )
        self.assertEqual(len(str_res), 2)
        self.assertTrue(meta_str["truncated"])
        priv_finding = next(f for f in uncapped if f["rule_id"] == "OBJECTION-APP-PRIVATE-MODULE-LOAD")
        self.assertEqual(priv_finding["severity"], "info")

        capped, meta = OBJ.findings_from_observations(
            obs,
            package="com.example.cap",
            cfg=self._cfg({"analyzers": {"objection": {"max_findings": 2}}}),
        )
        self.assertEqual(len(capped), 2)
        self.assertTrue(meta["truncated"])
        self.assertEqual(meta["total_before_cap"], 6)
        for item in capped:
            self.assertEqual(item["severity"], "high")
            SC.validate_finding(SC.from_plugin(item, engine="objection", artefact=OBJ.ARTEFACT_NAME))

    def test_runner_contract_timeout_cap_and_cli_integration(self):
        m = PR.discover()["objection"]
        # plugin_timeout honors analyzers.objection.timeout_sec because manifest omits timeout_sec
        self.assertEqual(PR.plugin_timeout(m, cfg=C.Config({"analyzers": {"objection": {"timeout_sec": 42}}})), 42)

        runner_spec = importlib.util.spec_from_file_location(
            "objection_plugin_runner", ROOT / "audit" / "plugins" / "objection" / "runner.py"
        )
        runner_mod = importlib.util.module_from_spec(runner_spec)
        assert runner_spec and runner_spec.loader
        runner_spec.loader.exec_module(runner_mod)

        self.assertEqual(runner_mod._outer_timeout_cap(C.Config({"analyzers": {"objection": {"timeout_sec": 30}}})), 25)
        self.assertEqual(runner_mod._outer_timeout_cap(C.Config({"analyzers": {"objection": {"timeout_sec": 8}}})), 5)
        self.assertEqual(runner_mod._outer_timeout_cap(C.Config({"analyzers": {"objection": {"timeout_sec": 5}}})), 4)

        wd = self.work / "com.example.runner"
        wd.mkdir(parents=True, exist_ok=True)
        C.write_json(wd / "inventory.json", {"package": "com.example.runner"})
        with mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            with mock.patch.object(OBJ, "scan_apk", side_effect=OBJ.ObjectionStageError("unavailable", outcome="unavailable")):
                self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 0)
            with mock.patch.object(OBJ, "scan_apk", side_effect=OBJ.ObjectionStageError("timeout", outcome="timeout")):
                self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 124)
            with mock.patch.object(OBJ, "scan_apk", side_effect=OBJ.ObjectionStageError("disallowed", outcome="error")):
                self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 1)
            with mock.patch.object(OBJ, "scan_apk", side_effect=FileNotFoundError("objection")):
                self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 0)

        # End-to-end plugin host run with offline session.log inside workdir
        obj_dir = wd / "dynamic" / "objection"
        obj_dir.mkdir(parents=True, exist_ok=True)
        (obj_dir / "session.log").write_text(
            "(com.example.runner) [usb] # env\nDocuments Path     /data/user/0/com.example.runner/files\n",
            encoding="utf-8",
        )
        res_ok = PR.run_plugin(m, apk=self.apk, cfg=self._cfg({"analyzers": {"objection": {"enabled": True}}}), workdir=wd)
        self.assertEqual(res_ok["status"], PR.STATUS_OK)
        self.assertEqual(res_ok["findings"], 1)

        wd_empty = self.work / "com.example.empty"
        wd_empty.mkdir(parents=True, exist_ok=True)
        C.write_json(wd_empty / "inventory.json", {"package": "com.example.empty"})
        (wd_empty / "dynamic" / "objection").mkdir(parents=True, exist_ok=True)
        (wd_empty / "dynamic" / "objection" / "session.log").write_text("", encoding="utf-8")
        res_empty = PR.run_plugin(m, apk=self.apk, cfg=self._cfg({"analyzers": {"objection": {"enabled": True}}}), workdir=wd_empty)
        self.assertEqual(res_empty["status"], PR.STATUS_RAN_NO_FINDINGS)

        # CLI integration: plugins --list and all --skip objection
        apks_dir = self.root / "apks"
        apks_dir.mkdir(exist_ok=True)
        _make_apk(apks_dir / "sample.apk")
        cfg_file = self.root / "cfg.json"
        cfg_file.write_text(
            json.dumps(self._cfg({"paths": {"apks": str(apks_dir), "work": str(self.work), "reports": str(self.reports)}})),
            encoding="utf-8",
        )
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            self.assertEqual(CLI.main(["plugins", "--list", "--config", str(cfg_file)]), 0)
        self.assertIn("objection:", buf.getvalue())

        rc = CLI.main([
            "all",
            "--config", str(cfg_file),
            "--apk", str(apks_dir / "sample.apk"),
            "--skip", "inventory",
            "--skip", "static",
            "--skip", "apkid",
            "--skip", "sca",
            "--skip", "sbom",
            "--skip", "mobsf",
            "--skip", "objection",
            "--skip", "report",
        ])
        self.assertEqual(rc, 0)

    def test_prepare_live_target_bootstraps_frida_install_and_launch(self):
        # 0) Default prepare_target=False never mutates device when frida-server / app is not ready
        with mock.patch.object(FS, "is_running", return_value=False), \
                mock.patch.object(FS, "ensure_running") as m_fs_no_start:
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_no_prep_fs:
                OBJ._prepare_live_target(
                    "emulator-5554",
                    apk_path=self.apk,
                    package="com.example.app",
                    mode="attach",
                    cfg=self._cfg(),
                )
        self.assertEqual(ctx_no_prep_fs.exception.outcome, "unavailable")
        m_fs_no_start.assert_not_called()

        with mock.patch.object(FS, "is_running", return_value=True), \
                mock.patch.object(D, "pkg_installed", return_value=False), \
                mock.patch.object(D, "install") as m_no_inst_default:
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_no_prep_inst:
                OBJ._prepare_live_target(
                    "emulator-5554",
                    apk_path=self.apk,
                    package="com.example.app",
                    mode="attach",
                    cfg=self._cfg(),
                )
        self.assertEqual(ctx_no_prep_inst.exception.outcome, "unavailable")
        m_no_inst_default.assert_not_called()

        with mock.patch.object(FS, "is_running", return_value=True), \
                mock.patch.object(D, "pkg_installed", return_value=True), \
                mock.patch.object(D, "adb", return_value=SimpleNamespace(returncode=1, stdout="error: device offline\n", stderr="")):
            # Non-zero pidof returncode with noisy stdout must not be treated as running
            self.assertFalse(OBJ._is_target_running("emulator-5554", "com.example.app"))
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_no_prep_run:
                OBJ._prepare_live_target(
                    "emulator-5554",
                    apk_path=self.apk,
                    package="com.example.app",
                    mode="attach",
                    cfg=self._cfg(),
                )
        self.assertEqual(ctx_no_prep_run.exception.outcome, "unavailable")

        cfg_prep = self._cfg({"analyzers": {"objection": {"prepare_target": True}}})

        # 1) Exhausted deadline fails as timeout without starting frida-server/install/launch
        import time as _time
        with mock.patch.object(FS, "ensure_running") as m_fs_exp, \
                mock.patch.object(D, "install") as m_inst_exp:
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_exp:
                OBJ._prepare_live_target(
                    "emulator-5554",
                    apk_path=self.apk,
                    package="com.example.app",
                    mode="attach",
                    cfg=cfg_prep,
                    deadline=_time.monotonic() + 0.2,
                )
        self.assertEqual(ctx_exp.exception.outcome, "timeout")
        m_fs_exp.assert_not_called()
        m_inst_exp.assert_not_called()

        # 2) frida-server unavailable -> raises unavailable, respecting offline_only posture
        with mock.patch.object(FS, "ensure_running", return_value=False) as m_fs:
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_fs:
                OBJ._prepare_live_target(
                    "emulator-5554",
                    apk_path=self.apk,
                    package="com.example.app",
                    mode="attach",
                    cfg=cfg_prep,
                )
        self.assertEqual(ctx_fs.exception.outcome, "unavailable")
        m_fs.assert_called_once_with("emulator-5554", cfg=mock.ANY, offline_only=True, timeout=None)

        # 3) Not installed -> installs APK, then launches for attach mode
        adb_calls: list[tuple] = []

        def fake_adb(*args, **kwargs):
            adb_calls.append(args)
            if "pidof" in args:
                n_pidof = sum(1 for c in adb_calls if "pidof" in c)
                return SimpleNamespace(returncode=0, stdout="" if n_pidof == 1 else "12345\n", stderr="")
            if "monkey" in args:
                return SimpleNamespace(returncode=0, stdout="Events injected: 1\n", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(FS, "ensure_running", return_value=True), \
                mock.patch.object(D, "pkg_installed", return_value=False), \
                mock.patch.object(D, "install", return_value=True) as m_inst, \
                mock.patch.object(D, "adb", side_effect=fake_adb):
            meta = OBJ._prepare_live_target(
                "emulator-5554",
                apk_path=self.apk,
                package="com.example.app",
                mode="attach",
                cfg=cfg_prep,
            )
        m_inst.assert_called_once()
        self.assertEqual(
            meta,
            {"prepare_target": True, "installed_here": True, "existing_install_reused": False, "launched_here": True, "unfrozen_pids": []},
        )
        self.assertTrue(any("monkey" in c for c in adb_calls))

        # 4) Already installed & running in attach mode -> reuses install, does not launch
        with mock.patch.object(FS, "ensure_running", return_value=True), \
                mock.patch.object(D, "pkg_installed", return_value=True), \
                mock.patch.object(D, "install") as m_no_inst, \
                mock.patch.object(D, "adb", return_value=SimpleNamespace(returncode=0, stdout="999\n", stderr="")) as m_adb:
            meta_running = OBJ._prepare_live_target(
                "emulator-5554",
                apk_path=self.apk,
                package="com.example.app",
                mode="attach",
                cfg=cfg_prep,
            )
        m_no_inst.assert_not_called()
        self.assertEqual(
            meta_running,
            {"prepare_target": True, "installed_here": False, "existing_install_reused": True, "launched_here": False, "unfrozen_pids": []},
        )
        self.assertFalse(any("monkey" in c.args for c in m_adb.call_args_list))

        # 5) Spawn mode -> skips monkey launch even when not running
        with mock.patch.object(FS, "ensure_running", return_value=True), \
                mock.patch.object(D, "pkg_installed", return_value=True), \
                mock.patch.object(D, "adb") as m_adb_spawn:
            meta_spawn = OBJ._prepare_live_target(
                "emulator-5554",
                apk_path=self.apk,
                package="com.example.app",
                mode="spawn",
                cfg=cfg_prep,
            )
        m_adb_spawn.assert_not_called()
        self.assertEqual(
            meta_spawn,
            {"prepare_target": True, "installed_here": False, "existing_install_reused": True, "launched_here": False, "unfrozen_pids": []},
        )

        # 6) Failed monkey launch in attach mode -> unavailable
        with mock.patch.object(FS, "ensure_running", return_value=True), \
                mock.patch.object(D, "pkg_installed", return_value=True), \
                mock.patch.object(D, "adb", side_effect=[
                    SimpleNamespace(returncode=1, stdout="", stderr=""),
                    SimpleNamespace(returncode=1, stdout="", stderr="No activities found"),
                ]):
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_launch:
                OBJ._prepare_live_target(
                    "emulator-5554",
                    apk_path=self.apk,
                    package="com.example.app",
                    mode="attach",
                    cfg=cfg_prep,
                )
        self.assertEqual(ctx_launch.exception.outcome, "unavailable")

        # 7) validate_config rejects non-bool prepare_target
        warns = C.validate_config({"analyzers": {"objection": {"prepare_target": "yes"}}})
        self.assertTrue(any("objection.prepare_target" in w for w in warns))

    def test_prepare_live_target_handles_cached_apps_freezer(self):
        """Frozen cached-apps targets are detected, thawed (when permitted), or degrade cleanly."""
        cfg_prep = self._cfg({"analyzers": {"objection": {"prepare_target": True}}})
        cgroup_out = "4:memory:/\n3:cpuset:/background\n0::/uid_10263/pid_111\n"
        state = {"frozen": True}

        def fake_adb(*args, **kwargs):
            joined = " ".join(str(a) for a in args)
            if "pidof" in args:
                return SimpleNamespace(returncode=0, stdout="111\n", stderr="")
            if "cat" in args and "/proc/111/cgroup" in joined:
                return SimpleNamespace(returncode=0, stdout=cgroup_out, stderr="")
            if "cat" in args and "cgroup.events" in joined:
                out = "populated 1\nfrozen 1\n" if state["frozen"] else "populated 1\nfrozen 0\n"
                return SimpleNamespace(returncode=0, stdout=out, stderr="")
            if "unfreeze" in args or "monkey" in args:
                state["frozen"] = False
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        # 1) Frozen + prepare_target: am unfreeze + foreground relaunch, then proceeds
        with mock.patch.object(FS, "ensure_running", return_value=True), \
                mock.patch.object(D, "pkg_installed", return_value=True), \
                mock.patch.object(D, "adb", side_effect=fake_adb) as m_adb:
            meta = OBJ._prepare_live_target(
                "emulator-5554",
                apk_path=self.apk,
                package="com.example.app",
                mode="attach",
                cfg=cfg_prep,
            )
        self.assertEqual(
            meta,
            {"prepare_target": True, "installed_here": False, "existing_install_reused": True,
             "launched_here": False, "unfrozen_pids": ["111"]},
        )
        self.assertTrue(any("unfreeze" in c.args for c in m_adb.call_args_list))
        self.assertTrue(any("monkey" in c.args for c in m_adb.call_args_list))

        # 2) Frozen + prepare_target=False: unavailable with actionable message, zero device mutation
        state["frozen"] = True
        calls_no_prep: list[tuple] = []

        def fake_adb_no_prep(*args, **kwargs):
            calls_no_prep.append(args)
            return fake_adb(*args, **kwargs)

        with mock.patch.object(FS, "ensure_running", return_value=True), \
                mock.patch.object(FS, "is_running", return_value=True), \
                mock.patch.object(D, "pkg_installed", return_value=True), \
                mock.patch.object(D, "adb", side_effect=fake_adb_no_prep):
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_frozen:
                OBJ._prepare_live_target(
                    "emulator-5554",
                    apk_path=self.apk,
                    package="com.example.app",
                    mode="attach",
                    cfg=self._cfg(),
                )
        self.assertEqual(ctx_frozen.exception.outcome, "unavailable")
        self.assertIn("cached-apps freezer", str(ctx_frozen.exception))
        # Detection is read-only: the cgroup.events cat ran, but nothing mutated the device.
        self.assertTrue(any("cgroup.events" in " ".join(map(str, c)) for c in calls_no_prep))
        self.assertFalse(any("unfreeze" in c for c in calls_no_prep))
        self.assertFalse(any("monkey" in c for c in calls_no_prep))

        # 3) Still frozen after unfreeze -> unavailable
        state["frozen"] = True

        def fake_adb_stuck(*args, **kwargs):
            if "unfreeze" in args or "monkey" in args:
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            return fake_adb(*args, **kwargs)

        with mock.patch.object(FS, "ensure_running", return_value=True), \
                mock.patch.object(D, "pkg_installed", return_value=True), \
                mock.patch.object(D, "adb", side_effect=fake_adb_stuck):
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_stuck:
                OBJ._prepare_live_target(
                    "emulator-5554",
                    apk_path=self.apk,
                    package="com.example.app",
                    mode="attach",
                    cfg=cfg_prep,
                )
        self.assertEqual(ctx_stuck.exception.outcome, "unavailable")
        self.assertIn("still cgroup-frozen", str(ctx_stuck.exception))

        # 4) Unreadable cgroup state (no root) degrades to a normal run, never a crash
        def fake_adb_denied(*args, **kwargs):
            if "cat" in args:
                return SimpleNamespace(returncode=1, stdout="", stderr="Permission denied")
            return fake_adb(*args, **kwargs)

        state["frozen"] = True
        with mock.patch.object(FS, "ensure_running", return_value=True), \
                mock.patch.object(D, "pkg_installed", return_value=True), \
                mock.patch.object(D, "adb", side_effect=fake_adb_denied):
            meta_denied = OBJ._prepare_live_target(
                "emulator-5554",
                apk_path=self.apk,
                package="com.example.app",
                mode="attach",
                cfg=cfg_prep,
            )
        self.assertEqual(meta_denied["unfrozen_pids"], [])

        # 5) Spawn mode never touches the freezer path (fresh process is unfrozen)
        with mock.patch.object(FS, "ensure_running", return_value=True), \
                mock.patch.object(D, "pkg_installed", return_value=True), \
                mock.patch.object(D, "adb", side_effect=fake_adb) as m_adb_spawn:
            meta_spawn = OBJ._prepare_live_target(
                "emulator-5554",
                apk_path=self.apk,
                package="com.example.app",
                mode="spawn",
                cfg=cfg_prep,
            )
        m_adb_spawn.assert_not_called()
        self.assertEqual(meta_spawn["unfrozen_pids"], [])

        # 6) The residual frida-core frozen-attach failure classifies as unavailable
        frozen_err = (
            "objection exited 1: Traceback (most recent call last):\n"
            '  File "/x/.venv-analyzers/lib64/python3.13/site-packages/frida/__init__.py", '
            "line 240, in _invoke\\nraise error\\n"
            "frida.TimedOutError: unexpectedly timed out while waiting for stop from process with PID 13578"
        )
        exc = OBJ._classify_cli_failure(frozen_err, "objection exited 1")
        self.assertEqual(exc.outcome, "unavailable")
        self.assertEqual(OBJ._classify_cli_failure("some other CLI failure", "objection exited 1").outcome, "error")

        # 7) cgroup v1 / hybrid system (no 0:: unified-hierarchy line) -> freezer
        #    detection implicitly skipped, stage proceeds normally
        def fake_adb_v1(*args, **kwargs):
            if "cat" in args and "/proc/111/cgroup" in " ".join(str(a) for a in args):
                return SimpleNamespace(
                    returncode=0,
                    stdout="1:name=systemd:/user.slice\n2:memory:/bg\n",
                    stderr="",
                )
            return fake_adb(*args, **kwargs)

        state["frozen"] = True
        with mock.patch.object(FS, "ensure_running", return_value=True), \
                mock.patch.object(D, "pkg_installed", return_value=True), \
                mock.patch.object(D, "adb", side_effect=fake_adb_v1):
            meta_v1 = OBJ._prepare_live_target(
                "emulator-5554",
                apk_path=self.apk,
                package="com.example.app",
                mode="attach",
                cfg=cfg_prep,
            )
        self.assertEqual(meta_v1["unfrozen_pids"], [])

        # 8) cgroup.events read contract: only a successful read with the exact
        #    `frozen 0|1` line is trusted; failed reads and junk never parse
        with mock.patch.object(D, "adb", return_value=SimpleNamespace(
                returncode=1, stdout="cat: frozen 1: Permission denied", stderr="")):
            self.assertIsNone(OBJ._cgroup_frozen("emulator-5554", "/uid_1/pid_2"))
        with mock.patch.object(D, "adb", return_value=SimpleNamespace(
                returncode=0, stdout="frozen yes\n", stderr="")):
            self.assertIsNone(OBJ._cgroup_frozen("emulator-5554", "/uid_1/pid_2"))
        with mock.patch.object(D, "adb", return_value=SimpleNamespace(
                returncode=0, stdout="populated 1\nfrozen 0\n", stderr="")):
            self.assertIs(OBJ._cgroup_frozen("emulator-5554", "/uid_1/pid_2"), False)
        with mock.patch.object(D, "adb", return_value=SimpleNamespace(
                returncode=0, stdout="populated 1\nfrozen 1\n", stderr="")):
            self.assertIs(OBJ._cgroup_frozen("emulator-5554", "/uid_1/pid_2"), True)

    def test_stop_timeout_classified_beyond_detail_window(self):
        """The stop-timeout token is matched against full stderr, not only the 300-char tail."""
        token_line = "frida.TimedOutError: unexpectedly timed out while waiting for stop from process with PID 9"

        def fake_popen_factory(stderr_text):
            def fake_popen(cmd, **kwargs):
                proc = mock.MagicMock()
                proc.stdout = io.BytesIO(b"")
                proc.stderr = io.BytesIO(stderr_text.encode("utf-8"))
                proc.returncode = 1
                proc.wait.return_value = 1
                return proc
            return fake_popen

        argv = ["objection", "-S", "emulator-5554", "-n", "com.x", "run", "env"]

        # Token pushed out of the 300-char detail window by trailing output still
        # classifies as unavailable, and classify_src preserves the full source
        with mock.patch("subprocess.Popen", side_effect=fake_popen_factory(f"{token_line}\n{'y' * 400}")):
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_window:
                OBJ._run_single_command(argv, timeout=5, max_output=10000, cfg={"analyzers": {"objection": {}}})
        self.assertEqual(ctx_window.exception.outcome, "unavailable")
        self.assertNotIn("unexpectedly timed out", str(ctx_window.exception))
        self.assertIn("unexpectedly timed out", ctx_window.exception.classify_src)

        # The same stderr without the token stays a hard error
        with mock.patch("subprocess.Popen", side_effect=fake_popen_factory(f"some other failure\n{'y' * 400}")):
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_other:
                OBJ._run_single_command(argv, timeout=5, max_output=10000, cfg={"analyzers": {"objection": {}}})
        self.assertEqual(ctx_other.exception.outcome, "error")

    def test_live_run_recovers_after_refreeze(self):
        """A mid-batch cached-apps re-freeze is re-thawed once per command when permitted."""
        pkg = "com.example.objapp"
        wd = self.work / pkg
        wd.mkdir(parents=True, exist_ok=True)
        C.write_json(wd / "inventory.json", {"package": pkg})

        def make_popen_calls(calls, failure_stderr=None):
            failure_stderr = failure_stderr or (
                "objection: frida.TimedOutError: unexpectedly timed out while "
                "waiting for stop from process with PID 14780\n"
            )

            def fake_popen(cmd, **kwargs):
                proc = mock.MagicMock()
                if not calls:
                    proc.stdout = io.BytesIO(b"")
                    proc.stderr = io.BytesIO(failure_stderr.encode("utf-8"))
                    proc.returncode = 1
                    proc.wait.return_value = 1
                else:
                    proc.stdout = io.BytesIO(
                        b"Documents Path       /data/user/0/com.example.objapp/files\n"
                    )
                    proc.stderr = io.BytesIO(b"")
                    proc.returncode = 0
                    proc.wait.return_value = 0
                calls.append(cmd)
                return proc
            return fake_popen

        cfg_live = self._cfg({
            "analyzers": {
                "objection": {
                    "prepare_target": True,
                    "commands": ["env"],
                }
            }
        })
        # 1) Frozen detected on the retry check -> thaw + verify + retry succeeds
        calls: list = []
        with mock.patch.object(OBJ, "objection_bin", return_value="/usr/bin/objection"), \
                mock.patch.object(OBJ, "_probe_cli_capabilities", return_value=("1.12.5", "-n", True, True)), \
                mock.patch.object(D, "list_devices", return_value=[{"serial": "emulator-5554"}]), \
                mock.patch.object(D, "is_emulator", return_value=True), \
                mock.patch.object(
                    OBJ,
                    "_prepare_live_target",
                    return_value={"installed_here": False, "launched_here": False, "unfrozen_pids": []},
                ), \
                mock.patch.object(OBJ, "_frozen_target_pids", side_effect=[["14780"], []]), \
                mock.patch.object(OBJ, "_unfreeze_target", return_value=True) as m_unfreeze, \
                mock.patch.object(OBJ, "_launch_target_app", return_value=True), \
                mock.patch("subprocess.Popen", side_effect=make_popen_calls(calls)):
            res = OBJ.scan_apk(self.apk, wd, cfg=cfg_live)
        self.assertEqual(res["commands_run"], ["env"])
        self.assertEqual(calls[0], calls[1])  # the same argv was retried once
        m_unfreeze.assert_called_once()
        sess = C.read_json(wd / OBJ.SESSION_RECORD_REL)
        self.assertEqual(sess["live"]["refreeze_recoveries"], 1)

        # 1b) Token pushed beyond the 300-char detail window: classification and
        #     the recovery trigger must agree (exc.classify_src carries the token)
        calls_out: list = []
        with mock.patch.object(OBJ, "objection_bin", return_value="/usr/bin/objection"), \
                mock.patch.object(OBJ, "_probe_cli_capabilities", return_value=("1.12.5", "-n", True, True)), \
                mock.patch.object(D, "list_devices", return_value=[{"serial": "emulator-5554"}]), \
                mock.patch.object(D, "is_emulator", return_value=True), \
                mock.patch.object(
                    OBJ,
                    "_prepare_live_target",
                    return_value={"installed_here": False, "launched_here": False, "unfrozen_pids": []},
                ), \
                mock.patch.object(OBJ, "_frozen_target_pids", side_effect=[["14780"], []]), \
                mock.patch.object(OBJ, "_unfreeze_target", return_value=True), \
                mock.patch.object(OBJ, "_launch_target_app", return_value=True), \
                mock.patch("subprocess.Popen", side_effect=make_popen_calls(
                    calls_out,
                    failure_stderr=(
                        "objection: frida.TimedOutError: unexpectedly timed out while "
                        f"waiting for stop from process with PID 14780\n{'y' * 400}\n"
                    ),
                )):
            res_out = OBJ.scan_apk(self.apk, wd, cfg=cfg_live)
        self.assertEqual(res_out["commands_run"], ["env"])
        self.assertEqual(len(calls_out), 2)  # recovered despite the truncated message

        # 2) Without prepare_target the failure propagates; no recovery is attempted
        cfg_no_prep = self._cfg({"analyzers": {"objection": {"commands": ["env"]}}})
        calls2: list = []
        with mock.patch.object(OBJ, "objection_bin", return_value="/usr/bin/objection"), \
                mock.patch.object(OBJ, "_probe_cli_capabilities", return_value=("1.12.5", "-n", True, True)), \
                mock.patch.object(D, "list_devices", return_value=[{"serial": "emulator-5554"}]), \
                mock.patch.object(D, "is_emulator", return_value=True), \
                mock.patch.object(
                    OBJ,
                    "_prepare_live_target",
                    return_value={"installed_here": False, "launched_here": False, "unfrozen_pids": []},
                ), \
                mock.patch.object(OBJ, "_frozen_target_pids") as m_frozen, \
                mock.patch.object(OBJ, "_unfreeze_target") as m_unfreeze2, \
                mock.patch("subprocess.Popen", side_effect=make_popen_calls(calls2)):
            with self.assertRaises(OBJ.ObjectionStageError) as ctx_refreeze:
                OBJ.scan_apk(self.apk, wd, cfg=cfg_no_prep)
        self.assertEqual(ctx_refreeze.exception.outcome, "unavailable")
        self.assertEqual(len(calls2), 1)  # no retry
        m_frozen.assert_not_called()
        m_unfreeze2.assert_not_called()


class TestObjectionDeviceShellQuoting(unittest.TestCase):
    """The target package is untrusted APK-derived data: every adb shell
    command the plugin builds around it must carry it as one shlex.quote()
    wrapped token, so device-shell metacharacters in a crafted manifest can
    never split the command or append another one on the device."""

    HOSTILE = ("com.ex;id", "com.$(id)x", "com.ex`id`x", "com.ex and id",
               "com.ex&&id", "com.ex|id", "com.ex'id")

    def test_pidof_probe_quotes_hostile_package(self):
        for hostile in self.HOSTILE:
            with self.subTest(pkg=hostile):
                calls: list[list[str]] = []

                def fake_adb(*args, **kwargs):
                    calls.append(list(args))
                    return SimpleNamespace(returncode=0, stdout="12345\n", stderr="")

                with mock.patch.object(D, "adb", side_effect=fake_adb):
                    pids = OBJ._target_pids("emulator-5554", hostile)
                self.assertEqual(pids, ["12345"])
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][calls[0].index("pidof") + 1],
                                 shlex.quote(hostile))

    def test_unfreeze_quotes_hostile_package(self):
        for hostile in self.HOSTILE:
            with self.subTest(pkg=hostile):
                calls: list[list[str]] = []

                def fake_adb(*args, **kwargs):
                    calls.append(list(args))
                    return SimpleNamespace(returncode=0, stdout="", stderr="")

                with mock.patch.object(D, "adb", side_effect=fake_adb):
                    self.assertTrue(OBJ._unfreeze_target("emulator-5554", hostile))
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][calls[0].index("unfreeze") + 1],
                                 shlex.quote(hostile))

    def test_monkey_launch_quotes_hostile_package(self):
        for hostile in self.HOSTILE:
            with self.subTest(pkg=hostile):
                calls: list[list[str]] = []

                def fake_adb(*args, **kwargs):
                    calls.append(list(args))
                    if "monkey" in args:
                        return SimpleNamespace(returncode=0, stdout="", stderr="")
                    return SimpleNamespace(returncode=0, stdout="12345\n", stderr="")

                with mock.patch.object(D, "adb", side_effect=fake_adb):
                    self.assertTrue(OBJ._launch_target_app("emulator-5554", hostile))
                monkeys = [c for c in calls if "monkey" in c]
                self.assertEqual(len(monkeys), 1)
                self.assertEqual(monkeys[0][monkeys[0].index("-p") + 1],
                                 shlex.quote(hostile))


class TestEnvListLineSplit(unittest.TestCase):
    """Objection ``env`` row splitting stays linear on long lines."""

    def test_env_list_line_split_is_linear_and_matches_valid_forms(self):
        self.assertEqual(
            OBJ.parse_env_output(
                "Name Path\nFILES /data/data/com.x/files\nCACHE (external) /sdcard/cache\n"
            ),
            {"FILES": "/data/data/com.x/files", "CACHE (external)": "/sdcard/cache"},
        )
        self.assertEqual(OBJ._split_env_list_line("A  /x"), ("A", "/x"))
        self.assertEqual(OBJ._split_env_list_line("A B\t/x"), ("A B", "/x"))
        self.assertIsNone(OBJ._split_env_list_line("A/B /x"))
        for line in (
            "A" * 25000 + " no slash here",
            "A " * 12500 + "x",
            "A / x " * 4000,
        ):
            t0 = time.perf_counter()
            result = OBJ.parse_env_output(line)
            elapsed = time.perf_counter() - t0
            self.assertEqual(result, {})
            self.assertLess(elapsed, 0.050, f"env parse took {elapsed:.3f}s for {len(line)} chars")


if __name__ == "__main__":
    unittest.main()
