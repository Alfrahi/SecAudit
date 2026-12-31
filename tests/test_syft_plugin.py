"""Tests for the optional offline Syft SBOM/component inventory plugin."""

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
from lib import report_load as RL  # noqa: E402
from lib import report_render as RR  # noqa: E402
from lib import sbom as SB  # noqa: E402
from lib import schema as SC  # noqa: E402
from lib import syft_plugin as SY  # noqa: E402
from lib.plugins import runner as PR  # noqa: E402


def _make_apk(path: Path, entries: dict[str, bytes] | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as z:
        for name, payload in (entries or {"AndroidManifest.xml": b"\x03\x00\x08\x00"}).items():
            z.writestr(name, payload)
    return path


class TestSyftPlugin(unittest.TestCase):
    """Contract, isolation, streaming cap, SBOM validation, and CLI tests for Syft."""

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
                "syft": {"enabled": True, "binary": "syft", "timeout_sec": 30},
            },
        }
        if extra:
            C._deep_merge(base, extra)
        return base

    def test_manifest_discovered_disabled_by_default_and_never_imported(self):
        manifests = PR.discover()
        self.assertIn("syft", manifests)
        m = manifests["syft"]
        self.assertEqual(m["name"], "syft")
        self.assertEqual(m["network"], "denied")
        self.assertTrue(m["offline"])
        self.assertEqual(m["config_key"], "analyzers.syft.enabled")
        self.assertEqual(m["artefact"], "findings.syft.json")
        self.assertIn("Apache-2.0", m["license"])

        # Disabled by default -> not_run
        res = PR.run_plugin(m, apk=self.apk, cfg={}, workdir=self.work / "com.example.off")
        self.assertEqual(res["status"], "not_run")
        self.assertFalse(SY.is_enabled({"analyzers": {"syft": {"enabled": "false"}}}))
        self.assertFalse(SY.is_enabled({"analyzers": {"syft": {"enabled": "2"}}}))
        self.assertTrue(SY.is_enabled({"analyzers": {"syft": {"enabled": "true"}}}))

        # Never import syft Python module anywhere in audit/
        for py_path in sorted((ROOT / "audit").rglob("*.py")):
            tree = ast.parse(py_path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotEqual(alias.name.split(".")[0].lower(), "syft", str(py_path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotEqual(node.module.split(".")[0].lower(), "syft", str(py_path))

    def test_syft_bin_safety_and_env_isolation(self):
        for bad in ("-q", "--version", "syft\x00x", "syft\nid", "syft\u0443"):
            with self.assertRaises(SY.SyftStageError) as ctx:
                SY.syft_bin({"analyzers": {"syft": {"binary": bad}}})
            self.assertEqual(ctx.exception.outcome, "error")

        # Relative traversal escapes repo root
        with self.assertRaises(SY.SyftStageError) as esc:
            SY.syft_bin({"analyzers": {"syft": {"binary": "../../usr/bin/env"}}})
        self.assertEqual(esc.exception.outcome, "error")

        # Bare binary never resolves ./syft from CWD even when PATH has empty/dot segments
        cwd_fake = self.root / "syft"
        cwd_fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        cwd_fake.chmod(0o755)
        old_cwd = os.getcwd()
        try:
            os.chdir(self.root)
            with mock.patch.dict(os.environ, {"PATH": "/nonexistent-empty-bin::."}, clear=False):
                with self.assertRaises(SY.SyftStageError) as cwd_miss:
                    SY.syft_bin({"analyzers": {"syft": {"binary": "syft"}}})
                self.assertEqual(cwd_miss.exception.outcome, "unavailable")
            with mock.patch("shutil.which", return_value=None):
                with self.assertRaises(SY.SyftStageError) as miss:
                    SY.syft_bin({"analyzers": {"syft": {"binary": "syft"}}})
                self.assertEqual(miss.exception.outcome, "unavailable")
            with mock.patch("shutil.which", return_value="/usr/bin/syft"):
                self.assertEqual(SY.syft_bin({"analyzers": {"syft": {"binary": "syft"}}}), "/usr/bin/syft")
            with (
                mock.patch("shutil.which", side_effect=lambda name, **_kw: "/usr/bin/docker" if name == "docker" else None),
                mock.patch.object(C.subprocess, "run", return_value=subprocess.CompletedProcess(["docker"], 0, "sha256:abc\n", "")),
            ):
                self.assertEqual(
                    SY.syft_bin({"analyzers": {"syft": {"binary": "syft"}}}),
                    "docker:secaudit-analyzers:latest",
                )
            self.assertEqual(SY._sanitize_archive_loc("/in/target.apk", self.apk), self.apk.name)
            self.assertEqual(SY._sanitize_archive_loc("/in/target.apk!/lib/a.so", self.apk), "lib/a.so")
        finally:
            os.chdir(old_cwd)

        # Relative binary inside fake repo root resolves when executable
        fake_root = self.root / "repo"
        bin_file = fake_root / "tools" / "syft"
        bin_file.parent.mkdir(parents=True)
        bin_file.write_text("#!/bin/sh\n", encoding="utf-8")
        with mock.patch("os.access", return_value=True):
            self.assertEqual(
                SY.syft_bin({"analyzers": {"syft": {"binary": "tools/syft"}}}, _repo_root=fake_root),
                str(bin_file.resolve()),
            )

        # Subprocess env strips credentials and enforces offline update opt-out
        with mock.patch.dict(os.environ, {"MOBSF_API_KEY": "secret-val", "PATH": "/usr/bin"}, clear=False):
            min_env = SY._subprocess_env({"plugins": {"inherit_env": False}})
            self.assertNotIn("MOBSF_API_KEY", min_env)
            self.assertEqual(min_env["SECAUDIT_PLUGIN_ISOLATED"], "1")
            self.assertEqual(min_env["SYFT_CHECK_FOR_APP_UPDATE"], "false")
            self.assertEqual(min_env["DO_NOT_TRACK"], "1")

            full_env = SY._subprocess_env({"plugins": {"inherit_env": True}})
            self.assertNotIn("MOBSF_API_KEY", full_env)
            self.assertEqual(full_env["SECAUDIT_PLUGIN_ISOLATED"], "1")
            self.assertEqual(full_env["SYFT_CHECK_FOR_APP_UPDATE"], "false")

    def test_subprocess_timeout_streaming_cap_and_apk_guards(self):
        fake_proc = mock.MagicMock()
        fake_proc.pid = 424242
        fake_proc.stdout = io.BytesIO(b"")
        fake_proc.stderr = io.BytesIO(b"")
        fake_proc.wait.side_effect = [subprocess.TimeoutExpired(cmd=["syft"], timeout=5), -9]

        with mock.patch("subprocess.Popen", return_value=fake_proc) as mpopen, \
             mock.patch("lib.common.exec._kill_tree") as mkill:
            with self.assertRaises(SY.SyftStageError) as ctx:
                SY._run_syft(self.apk, "/usr/bin/syft", 5.0, 1024, cfg=self._cfg())
            self.assertEqual(ctx.exception.outcome, "timeout")
            mkill.assert_called_once_with(fake_proc, None)
            # Command must force local file:<apk> specifier
            cmd_arg = mpopen.call_args.args[0]
            self.assertTrue(any(str(a).startswith("file:") for a in cmd_arg))
            if os.name == "posix":
                self.assertTrue(mpopen.call_args.kwargs.get("start_new_session"))

        # Streaming cap kills oversized stdout immediately
        big_proc = mock.MagicMock()
        big_proc.pid = 515151
        big_proc.stdout = io.BytesIO(b"{" + b"A" * 512)
        big_proc.stderr = io.BytesIO(b"")
        big_proc.returncode = 0
        big_proc.wait.return_value = 0
        with mock.patch("subprocess.Popen", return_value=big_proc), \
             mock.patch("lib.common.exec._kill_tree") as mkill_big:
            with self.assertRaises(SY.SyftStageError) as cap_ctx:
                SY._run_syft(self.apk, "/usr/bin/syft", 5.0, 256, cfg=self._cfg())
            self.assertEqual(cap_ctx.exception.outcome, "error")
            mkill_big.assert_called()

        # Exact limit succeeds cleanly while verbose stderr drains cleanly with warning
        exact_payload = b'{"descriptor":{"version":"1.0"},"artifacts":[]}'
        exact_proc = mock.MagicMock()
        exact_proc.pid = 525252
        exact_proc.stdout = io.BytesIO(exact_payload)
        exact_proc.stderr = io.BytesIO(b"W" * (SY._MAX_STDERR_BYTES + 100))
        exact_proc.returncode = 0
        exact_proc.wait.return_value = 0
        with mock.patch("subprocess.Popen", return_value=exact_proc), \
             mock.patch("lib.common.warn") as mwarn_err:
            raw_exact = SY._run_syft(self.apk, "/usr/bin/syft", 5.0, len(exact_payload), cfg=self._cfg())
        self.assertEqual(raw_exact, exact_payload.decode("utf-8"))
        self.assertTrue(any("stderr" in str(c.args[0]) for c in mwarn_err.call_args_list if c.args))

        # Pipe read error surfaces cleanly instead of being silently swallowed
        broken_pipe = mock.MagicMock(spec=["read", "close"])
        broken_pipe.read.side_effect = OSError("broken pipe")
        bad_pipe_proc = mock.MagicMock()
        bad_pipe_proc.pid = 535353
        bad_pipe_proc.stdout = broken_pipe
        bad_pipe_proc.stderr = io.BytesIO(b"")
        bad_pipe_proc.returncode = 0
        bad_pipe_proc.wait.return_value = 0
        with mock.patch("subprocess.Popen", return_value=bad_pipe_proc):
            with self.assertRaises(SY.SyftStageError) as rerr_ctx:
                SY._run_syft(self.apk, "/usr/bin/syft", 5.0, 1024, cfg=self._cfg())
            self.assertEqual(rerr_ctx.exception.outcome, "error")
            self.assertIn("failed reading syft stdout", str(rerr_ctx.exception))

        # Signal death (-9) reported cleanly; Popen PermissionError -> error, FileNotFoundError -> unavailable
        sig_proc = mock.MagicMock()
        sig_proc.pid = 545454
        sig_proc.stdout = io.BytesIO(b"")
        sig_proc.stderr = io.BytesIO(b"")
        sig_proc.returncode = -9
        sig_proc.wait.return_value = -9
        with mock.patch("subprocess.Popen", return_value=sig_proc):
            with self.assertRaises(SY.SyftStageError) as sig_ctx:
                SY._run_syft(self.apk, "/usr/bin/syft", 5.0, 1024, cfg=self._cfg())
            self.assertEqual(sig_ctx.exception.outcome, "error")
            self.assertIn("signal 9", str(sig_ctx.exception))

        with mock.patch("subprocess.Popen", side_effect=FileNotFoundError("no such binary")):
            with self.assertRaises(SY.SyftStageError) as fnf_ctx:
                SY._run_syft(self.apk, "/usr/bin/syft", 5.0, 1024, cfg=self._cfg())
            self.assertEqual(fnf_ctx.exception.outcome, "unavailable")

        with mock.patch("subprocess.Popen", side_effect=PermissionError("permission denied")):
            with self.assertRaises(SY.SyftStageError) as perm_ctx:
                SY._run_syft(self.apk, "/usr/bin/syft", 5.0, 1024, cfg=self._cfg())
            self.assertEqual(perm_ctx.exception.outcome, "error")

        # Nonzero exit & empty / oversized APK guards
        err_proc = mock.MagicMock()
        err_proc.pid = 616161
        err_proc.stdout = io.BytesIO(b"")
        err_proc.stderr = io.BytesIO(b"fatal error")
        err_proc.returncode = 2
        err_proc.wait.return_value = 2
        with mock.patch("subprocess.Popen", return_value=err_proc):
            with self.assertRaises(SY.SyftStageError) as err_ctx:
                SY._run_syft(self.apk, "/usr/bin/syft", 5.0, 1024, cfg=self._cfg())
            self.assertEqual(err_ctx.exception.outcome, "error")

        empty_apk = self.root / "empty.apk"
        empty_apk.write_bytes(b"")
        with self.assertRaises(SY.SyftStageError) as emp_ctx:
            SY.scan_apk(empty_apk, cfg=self._cfg(), workdir=self.work / "com.example.empty")
        self.assertEqual(emp_ctx.exception.outcome, "error")

        with self.assertRaises(SY.SyftStageError) as big_apk_ctx:
            SY.scan_apk(
                self.apk,
                cfg=self._cfg({"analyzers": {"syft": {"max_apk_bytes": 10}}}),
                workdir=self.work / "com.example.bigapk",
            )
        self.assertEqual(big_apk_ctx.exception.outcome, "error")

    def test_syft_and_cyclonedx_parsing_dedupe_redaction_and_sbom_export(self):
        wd = self.work / "com.example.app"
        wd.mkdir()
        (wd / "apk.path").write_text(str(self.apk), encoding="utf-8")
        C.write_json(wd / "inventory.json", {"package": "com.example.app", "sha256": "a" * 64})

        payload = {
            "descriptor": {"name": "syft", "version": "1.57.2"},
            "artifacts": [
                {
                    "name": "okhttp",
                    "version": "4.12.0",
                    "type": "java-archive",
                    "language": "java",
                    "foundBy": "java-archive-cataloger",
                    "purl": "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0",
                    "cpes": ["cpe:2.3:a:squareup:okhttp:4.12.0:*:*:*:*:*:*:*"],
                    "licenses": [{"value": "Apache-2.0", "spdxExpression": "Apache-2.0"}],
                    "locations": [{"path": f"{self.apk.resolve()}!/assets/okhttp.jar"}],
                },
                {
                    # Duplicate same artifact in deeper host paths & Windows paths collapses cleanly
                    "name": "okhttp",
                    "version": "4.12.0",
                    "type": "java-archive",
                    "language": "java",
                    "purl": "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0",
                    "locations": [
                        {"path": "/var/tmp/syft-extract-123/classes.dex"},
                        {"path": "/home/alice/proj/build/helper.jar"},
                        {"path": "C:\\Users\\alice\\AppData\\Local\\Temp\\winlib.jar"},
                    ],
                },
                {
                    "name": "native-helper",
                    "version": "1.0.0",
                    "type": "npm",
                    "language": "javascript",
                    "foundBy": "javascript-package-cataloger",
                    "purl": "pkg:npm/%40scope/native-helper@1.0.0",
                    "licenses": [{"spdxExpression": "LGPL-2.1-only"}],
                    "locations": [{"path": "assets/www/package.json"}],
                },
                {
                    # Unversioned item with embedded secret gets likely confidence + redacted text
                    "name": "mystery-ghp_abcdefghijklmnopqrstuvwxyz1234567890",
                    "version": "",
                    "type": "binary",
                    "purl": "",
                    "locations": [{"path": "/assets/libfoo.so"}],
                },
            ],
        }

        with mock.patch.object(SY, "syft_bin", return_value="/usr/bin/syft"):
            doc = SY.scan_apk(
                self.apk,
                cfg=self._cfg(),
                workdir=wd,
                runner=lambda *_a: json.dumps(payload),
            )

        self.assertEqual(doc["engine"], "syft")
        self.assertTrue(doc["offline"])
        self.assertEqual(doc["syft_version"], "1.57.2")
        self.assertEqual(doc["tool_versions"], {"syft": "1.57.2"})
        self.assertEqual(doc["components_total"], 3)
        self.assertEqual(doc["cyclonedx_artefact"], SY.CDX_ARTEFACT_NAME)
        dumped = json.dumps(doc)
        self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz1234567890", dumped)
        for leak in ("/tmp/", "/var/tmp/", "syft-extract-123", "/home/alice", "C:\\Users", "C:/Users"):
            self.assertNotIn(leak, dumped)
        self.assertTrue((wd / SY.CDX_ARTEFACT_NAME).is_file())

        # Generated CycloneDX BOM passes schema validation cleanly and keeps non-Maven purls
        cdx_doc = C.read_json(wd / SY.CDX_ARTEFACT_NAME)
        self.assertEqual(SB.validate_cyclonedx(cdx_doc), [])
        purls = {comp.get("purl") for comp in cdx_doc.get("components", [])}
        self.assertIn("pkg:maven/com.squareup.okhttp3/okhttp@4.12.0", purls)
        self.assertIn("pkg:npm/%40scope/native-helper@1.0.0", purls)

        # Copyleft item (incl. LGPL) sorts first and sanitized locations are APK-relative/basenames
        by_dep = {f["dependency"]: f for f in doc["findings"]}
        self.assertIn("LGPL-2.1-only", by_dep["native-helper"]["extra"]["copyleft_licenses"])
        okhttp_files = [loc["file"] for loc in by_dep["com.squareup.okhttp3:okhttp"]["locations"]]
        self.assertEqual(okhttp_files, ["assets/okhttp.jar", "classes.dex", "helper.jar", "winlib.jar"])
        for f in doc["findings"]:
            SC.validate_finding(SC.from_plugin(f, engine="syft", artefact=SY.ARTEFACT_NAME))

        # Separate unmerged Maven `aar` component keeps group/artifact coordinates in SBOM deps
        _, aar_deps, _ = SY.parse_syft_output(
            json.dumps({
                "artifacts": [{
                    "name": "glide",
                    "version": "4.16.0",
                    "type": "aar",
                    "purl": "pkg:maven/com.github.bumptech.glide/glide@4.16.0",
                    "locations": [{"path": "assets/glide.aar"}],
                }]
            }),
            apk_path=self.apk,
        )
        self.assertEqual(aar_deps[0]["group"], "com.github.bumptech.glide")
        self.assertEqual(aar_deps[0]["artifact"], "glide")

        # CycloneDX fallback parser (including "expression" license), limit=0, and truncation notice
        cdx_raw = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "metadata": {"tools": [{"name": "syft", "version": "1.58.0"}]},
            "components": [
                {"name": "gson", "group": "com.google.code.gson", "version": "2.10.1",
                 "purl": "pkg:maven/com.google.code.gson/gson@2.10.1",
                 "licenses": [{"expression": "Apache-2.0"}]},
                {"name": "retrofit", "group": "com.squareup.retrofit2", "version": "2.9.0",
                 "purl": "pkg:maven/com.squareup.retrofit2/retrofit@2.9.0"},
                {"name": "moshi", "group": "com.squareup.moshi", "version": "1.15.0",
                 "purl": "pkg:maven/com.squareup.moshi/moshi@1.15.0"},
            ],
        }
        cdx_findings, _, cdx_meta = SY.parse_syft_output(json.dumps(cdx_raw), apk_path=self.apk, limit=2)
        self.assertEqual(cdx_meta["syft_version"], "1.58.0")
        self.assertEqual(len(cdx_findings), 2)
        self.assertTrue(cdx_meta["truncated"])
        self.assertEqual(cdx_findings[0]["extra"]["licenses"], ["Apache-2.0"])
        self.assertEqual(cdx_findings[-1]["rule_id"], SY.TRUNCATED_RULE_ID)

        # Failed findings write must NOT leave an orphaned sbom.syft.cdx.json
        with mock.patch.object(SY, "syft_bin", return_value="/usr/bin/syft"), \
             mock.patch("lib.common.write_json", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                SY.scan_apk(self.apk, cfg=self._cfg(), workdir=wd, runner=lambda *_a: json.dumps(payload))
        self.assertFalse((wd / SY.CDX_ARTEFACT_NAME).exists())

        # Restore artefact then verify unrecognized JSON format raises descriptive SyftStageError
        with self.assertRaises(SY.SyftStageError):
            SY.parse_syft_output(json.dumps({"unexpected": True}), apk_path=self.apk)
        with mock.patch.object(SY, "syft_bin", return_value="/usr/bin/syft"):
            SY.scan_apk(self.apk, cfg=self._cfg(), workdir=wd, runner=lambda *_a: json.dumps(payload))

        zero_findings, _, zero_meta = SY.parse_syft_output(json.dumps(cdx_raw), apk_path=self.apk, limit=0)
        self.assertEqual(zero_findings, [])
        self.assertTrue(zero_meta["truncated"])

        # Stale artefact removal on subsequent scan failure + OSError-safe inventory.json read
        self.assertTrue((wd / SY.ARTEFACT_NAME).is_file())
        with mock.patch.object(SY, "syft_bin", side_effect=SY.SyftStageError("missing", outcome="unavailable")):
            with self.assertRaises(SY.SyftStageError):
                SY.scan_apk(self.apk, cfg=self._cfg(), workdir=wd)
        self.assertFalse((wd / SY.ARTEFACT_NAME).exists())

        inv_dir = wd / "inventory.json"
        inv_dir.unlink()
        inv_dir.mkdir()
        with mock.patch.object(SY, "syft_bin", return_value="/usr/bin/syft"):
            doc_inv = SY.scan_apk(
                self.apk,
                cfg=self._cfg({"analyzers": {"syft": {"export_cyclonedx": False}}}),
                workdir=wd,
                runner=lambda *_a: json.dumps(payload),
            )
        self.assertEqual(doc_inv["cyclonedx_artefact"], "")
        self.assertFalse((wd / SY.CDX_ARTEFACT_NAME).exists())

    def test_report_coverage_runner_contract_and_cli_integration(self):
        wd = self.work / "com.example.rep"
        wd.mkdir()
        (wd / "apk.path").write_text(str(self.apk), encoding="utf-8")
        C.write_json(wd / "inventory.json", {"package": "com.example.rep", "sha256": "b" * 64})
        sample_out = json.dumps({
            "descriptor": {"name": "syft", "version": "1.57.2"},
            "artifacts": [{
                "name": "gson",
                "version": "2.10.1",
                "type": "java-archive",
                "purl": "pkg:maven/com.google.code.gson/gson@2.10.1",
                "locations": [{"path": "assets/gson.jar"}],
            }],
        })
        with mock.patch.object(SY, "syft_bin", return_value="/usr/bin/syft"):
            SY.scan_apk(self.apk, cfg=self._cfg(), workdir=wd, runner=lambda *_a: sample_out)

        loaded = RL.load_findings("com.example.rep", cfg=C.Config(self._cfg()))
        syft_loaded = [f for f in loaded if f["rule_id"] == SY.RULE_ID]
        self.assertEqual(len(syft_loaded), 1)
        self.assertIn("syft", RR._PROVENANCE_ICONS)
        self.assertIn("syft", RR._SOURCE_DISPLAY_ORDER)
        badge = RR._format_source({"source": "syft", "sources": ["sca", "syft"]})
        self.assertIn("syft", badge)
        self.assertEqual(CE.rule_stage("SYFT-COMPONENT"), "syft")

        # Runner contract exit codes + timeout cap
        m = PR.discover()["syft"]
        spec = importlib.util.spec_from_file_location(
            "syft_plugin_runner", ROOT / "audit" / "plugins" / "syft" / "runner.py"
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

        with mock.patch.object(SY, "scan_apk", side_effect=SY.SyftStageError("missing syft", outcome="unavailable")), \
             mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 0)

        with mock.patch.object(SY, "scan_apk", side_effect=SY.SyftStageError("bad output", outcome="error")), \
             mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 1)

        seen_caps: list[int | None] = []

        def _timeout_probe(*_a, **kw):
            seen_caps.append(kw.get("_timeout_cap"))
            raise SY.SyftStageError("timed out", outcome="timeout")

        with mock.patch.object(SY, "scan_apk", side_effect=_timeout_probe), \
             mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 124)
        self.assertTrue(seen_caps and seen_caps[0] is not None and seen_caps[0] < int(m["timeout_sec"]))

        # CLI: `plugins --list`, `all --skip syft`, and unskipped `all` -> unavailable when binary missing
        cfg_file = self.root / "cfg.json"
        cfg_file.write_text(json.dumps(self._cfg({"analyzers": {"syft": {"enabled": False}}})), encoding="utf-8")
        with mock.patch("builtins.print") as mprint:
            self.assertEqual(CLI.main(["plugins", "--list", "--config", str(cfg_file)]), 0)
        listed = "\n".join(str(c.args[0]) for c in mprint.call_args_list if c.args)
        self.assertIn("syft", listed)

        # Explicit --name syft with missing binary returns unavailable cleanly and preserves C.CONFIG
        cfg_file.write_text(
            json.dumps(self._cfg({"analyzers": {"syft": {"enabled": False, "binary": "/nonexistent/syft"}}})),
            encoding="utf-8",
        )
        self.assertEqual(
            CLI.main(["plugins", "--name", "syft", "--apk", str(self.apk), "--config", str(cfg_file)]),
            0,
        )
        self.assertFalse(C.CONFIG["analyzers"]["syft"]["enabled"])

        cfg_enabled = self._cfg({"analyzers": {"syft": {"enabled": True, "binary": "/nonexistent/syft"}}})
        cfg_file.write_text(json.dumps(cfg_enabled), encoding="utf-8")
        skip_others = [
            "--skip", "inventory", "--skip", "static", "--skip", "apkid",
            "--skip", "osv_scanner", "--skip", "semgrep", "--skip", "androguard",
            "--skip", "rizin", "--skip", "exodus", "--skip", "sca", "--skip", "sbom",
            "--skip", "mobsf", "--skip", "dynamic", "--skip", "report",
        ]
        skip_apk = _make_apk(self.root / "cli_syft.apk")
        self.assertEqual(
            CLI.main(["all", "--apk", str(skip_apk), "--config", str(cfg_file), *skip_others, "--skip", "syft"]),
            0,
        )
        wd_cli = C.workdir_for(skip_apk, cfg=C.load_config(str(cfg_file)))
        self.assertNotIn("syft", C.load_run_manifest(wd_cli))

        self.assertEqual(
            CLI.main(["all", "--apk", str(skip_apk), "--config", str(cfg_file), *skip_others]),
            0,
        )
        self.assertEqual(C.load_run_manifest(wd_cli)["syft"]["status"], "unavailable")


if __name__ == "__main__":
    unittest.main()
