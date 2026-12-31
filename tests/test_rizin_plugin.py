"""Unit and integration tests for the optional Rizin native binary plugin."""

from __future__ import annotations

import ast
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
AUDIT = ROOT / "audit"
if str(AUDIT) not in sys.path:
    sys.path.insert(0, str(AUDIT))

import audit as CLI  # noqa: E402
from lib import common as C  # noqa: E402
from lib import coverage_engine as CE  # noqa: E402
from lib import masvs_taxonomy as MT  # noqa: E402
from lib import report_load as RL  # noqa: E402
from lib import report_render as RR  # noqa: E402
from lib import rizin_plugin as RZ  # noqa: E402
from lib import schema as SC  # noqa: E402
from lib.plugins import runner as PR  # noqa: E402


def _make_apk(path: Path, entries: list[tuple[str, bytes, int | None]] | dict[str, bytes | tuple[bytes, int]]) -> None:
    """Create a synthetic APK ZIP file with optional duplicate names or external attributes."""
    items: list[tuple[str, bytes, int | None]] = []
    if isinstance(entries, dict):
        for name, spec in entries.items():
            if isinstance(spec, tuple):
                items.append((name, spec[0], spec[1]))
            else:
                items.append((name, spec, None))
    else:
        items = list(entries)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(path, "w") as zf:
            for name, data, ext_attr in items:
                if ext_attr is not None:
                    zi = zipfile.ZipInfo(name)
                    zi.external_attr = ext_attr
                    zf.writestr(zi, data)
                else:
                    zf.writestr(name, data)


class TestRizinPlugin(unittest.TestCase):
    """Verify isolation, safe ZIP extraction, symbol findings, and CLI integration."""

    def setUp(self) -> None:
        self._orig_config = C.CONFIG
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.work = self.root / "work"
        self.reports = self.root / "reports"
        self.work.mkdir()
        self.reports.mkdir()
        self.apk = self.root / "sample.apk"
        _make_apk(
            self.apk,
            {
                "AndroidManifest.xml": b"\x03\x00\x08\x00",
                "classes.dex": b"dex\n035\x00",
                "lib/arm64-v8a/libnative.so": b"\x7fELFnative-arm64",
                "lib/armeabi-v7a/libnative.so": b"\x7fELFnative-arm32",
                "lib/arm64-v8a/libbroken.so": b"not-an-elf-blob",
                "lib/arm64-v8a/libflutter.so": b"\x7fELFflutter-engine",
            },
        )

    def tearDown(self) -> None:
        C.CONFIG = self._orig_config
        self._tmp.cleanup()

    def _cfg(self, extra: dict | None = None) -> dict:
        base = {
            "paths": {
                "work": str(self.work),
                "reports": str(self.reports),
                "apks": str(self.root / "apks"),
            },
            "plugins": {"allow_network": False, "inherit_env": False},
            "analyzers": {
                "apkid": {"enabled": False},
                "osv_scanner": {"enabled": False},
                "semgrep": {"enabled": False},
                "androguard": {"enabled": False},
                "rizin": {"enabled": True, "binary": "rizin", "timeout_sec": 30},
            },
        }
        if extra:
            for k, v in extra.items():
                if isinstance(v, dict) and isinstance(base.get(k), dict):
                    base[k].update(v)
                else:
                    base[k] = v
        return base

    def test_manifest_discovered_disabled_by_default_and_no_lgpl_import(self):
        manifests = PR.discover()
        self.assertIn("rizin", manifests)
        m = manifests["rizin"]
        self.assertEqual(m["name"], "rizin")
        self.assertEqual(m["network"], "denied")
        self.assertTrue(m["offline"])
        self.assertEqual(m["config_key"], "analyzers.rizin.enabled")
        self.assertEqual(m["artefact"], "findings.rizin.json")
        self.assertIn("LGPL-3.0", m["license"])
        self.assertIn("bin.demangle=false", m["command"])

        entry = PR._resolve_entry(str(m["entry"]))
        self.assertTrue(entry.is_file())

        default_cfg = C.load_config()
        self.assertEqual(C.validate_config(default_cfg), [])
        self.assertFalse(RZ.is_enabled(default_cfg))
        self.assertFalse(RZ.is_enabled({"analyzers": {"rizin": {"enabled": "false"}}}))
        self.assertTrue(RZ.is_enabled({"analyzers": {"rizin": {"enabled": "true"}}}))

        # Never import rizin/rzpipe bindings anywhere in SecAudit host, libs, or plugins
        checked = (
            [AUDIT / "audit.py"]
            + sorted((AUDIT / "lib").rglob("*.py"))
            + sorted((AUDIT / "plugins").rglob("*.py"))
        )
        for py_path in checked:
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, ("rizin", "rzpipe"), str(py_path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, ("rizin", "rzpipe"), str(py_path))

    def test_rizin_bin_safety_and_no_cwd_probe(self):
        for bad in ("-e", "--version", "rizin\x00x", "rizin\nwhoami"):
            with self.assertRaises(RZ.RizinStageError):
                RZ.rizin_bin({"analyzers": {"rizin": {"binary": bad}}})

        cwd_fake = self.root / "rizin"
        cwd_fake.write_text("#!/bin/sh\n", encoding="utf-8")
        cwd_fake.chmod(0o755)
        old_cwd = os.getcwd()
        try:
            os.chdir(self.root)
            with mock.patch("shutil.which", return_value=None):
                with self.assertRaises(RZ.RizinStageError):
                    RZ.rizin_bin({"analyzers": {"rizin": {"binary": "rizin"}}})
            with mock.patch("shutil.which", return_value="/usr/bin/rizin"):
                self.assertEqual(
                    RZ.rizin_bin({"analyzers": {"rizin": {"binary": "rizin"}}}),
                    "/usr/bin/rizin",
                )
            with (
                mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/docker" if name == "docker" else None),
                mock.patch.object(C, "run_bounded", return_value=C.BoundedResult(0, "sha256:abc\n", "", False, 0.01)),
            ):
                self.assertEqual(
                    RZ.rizin_bin({"analyzers": {"rizin": {"binary": "rizin"}}}),
                    "docker:secaudit-analyzers:latest",
                )
            with self.assertRaises(ValueError):
                C.docker_analyzer_run_cmd("secaudit-analyzers:latest", ["rizin"], mounts=((self.root, "/in:extra"),))
            with self.assertRaises(ValueError):
                C.docker_analyzer_run_cmd("secaudit-analyzers:latest", ["rizin"], mounts=((self.root, "/in/../etc"),))
            with self.assertRaises(ValueError):
                C.docker_analyzer_run_cmd("secaudit-analyzers:latest", ["rizin"], mounts=("/tmp/a:b", "/in/target.so"))
            self.assertEqual(C.analyzer_container_image({"plugins": {"container_image": None}}), "")
            self.assertEqual(C.analyzer_container_image({"plugins": {"container_image": False}}), "")
            hcmd = C.docker_analyzer_run_cmd(
                "secaudit-analyzers:latest",
                ["rizin"],
                mounts=((self.apk, "/in/target.apk"),),
                container_name="rz-test",
            )
            self.assertIn("--cap-drop=ALL", hcmd)
            self.assertIn("--read-only", hcmd)
            self.assertIn("--pids-limit=64", hcmd)
            self.assertIn("--security-opt=no-new-privileges:true", hcmd)
            if hasattr(os, "getuid"):
                self.assertIn(f"{os.getuid()}:{os.getgid()}", hcmd)
        finally:
            os.chdir(old_cwd)

        with self.assertRaises(RZ.RizinStageError):
            RZ.rizin_bin({"analyzers": {"rizin": {"binary": "../../usr/bin/env"}}})

        fake_root = self.root / "repo"
        bin_file = fake_root / "tools" / "rizin"
        bin_file.parent.mkdir(parents=True)
        bin_file.write_text("#!/bin/sh\n", encoding="utf-8")
        with mock.patch.object(C, "ROOT", fake_root), \
             mock.patch("os.access", return_value=True):
            resolved = RZ.rizin_bin({"analyzers": {"rizin": {"binary": "tools/rizin"}}})
        self.assertEqual(resolved, str(bin_file.resolve()))

    def test_subprocess_env_isolation_timeout_kill_and_streaming_cap(self):
        with mock.patch.dict(
            os.environ,
            {
                "SECAUDIT_PLUGIN_ISOLATED": "1",
                "MOBSF_API_KEY": "secret-mobsf",
                "PYTHONPATH": "/tmp/evil-site",
                "PATH": "/usr/bin:/bin",
            },
            clear=True,
        ):
            iso = RZ._subprocess_env(self._cfg({"plugins": {"inherit_env": False}}))
            self.assertEqual(iso["SECAUDIT_PLUGIN_ISOLATED"], "1")
            self.assertNotIn("MOBSF_API_KEY", iso)
            self.assertNotIn("PYTHONPATH", iso)
            inh = RZ._subprocess_env(self._cfg({"plugins": {"inherit_env": True}}))
            self.assertNotIn("MOBSF_API_KEY", inh)
            self.assertEqual(inh["SECAUDIT_PLUGIN_ISOLATED"], "1")

        fake_proc = mock.MagicMock()
        fake_proc.pid = 77777
        fake_proc.stdout = io.BytesIO(b"")
        fake_proc.stderr = io.BytesIO(b"")
        fake_proc.wait.side_effect = [subprocess.TimeoutExpired(cmd=["rizin"], timeout=5), -9]

        with mock.patch("subprocess.Popen", return_value=fake_proc) as mpopen, \
             mock.patch("os.getpgid", return_value=77777), \
             mock.patch("os.killpg") as mkill:
            with self.assertRaises(RZ.RizinStageError) as ctx:
                RZ._run_rizin_on_so(
                    self.apk, "lib/arm64-v8a/libnative.so", "/usr/bin/rizin", 5.0, 1024, cfg=self._cfg()
                )
        self.assertEqual(ctx.exception.outcome, "timeout")
        self.assertTrue(mpopen.call_args.kwargs.get("start_new_session"))
        mkill.assert_called_once()

        # Non-POSIX fallback avoids AttributeError
        from lib.common import exec as _exec
        fake_nonposix = mock.MagicMock()
        with mock.patch("os.name", "nt"):
            _exec._kill_tree(fake_nonposix)
        fake_nonposix.kill.assert_called_once()

        # Streaming pipe cap kills runaway process once >= max_bytes is reached
        so_valid = self.root / "libok.so"
        so_valid.write_bytes(b"\x7fELFdummy")

        def _write_exact_or_larger_stdout(_cmd, **_kw):
            p = mock.MagicMock()
            p.pid = 88888
            p.stdout = io.BytesIO(b"{" + (b"x" * 255))  # 256 bytes == max_bytes (inclusive cap)
            p.stderr = io.BytesIO(b"")
            p.returncode = 0
            p.wait.return_value = 0
            return p

        with mock.patch("subprocess.Popen", side_effect=_write_exact_or_larger_stdout), \
             mock.patch("lib.common.exec._kill_tree") as mkill_cap:
            res_big = RZ._run_rizin_on_so(
                so_valid, "lib/arm64-v8a/libok.so", "/usr/bin/rizin", 5.0, 256, cfg=self._cfg()
            )
        self.assertIn("scanner_error", res_big)
        self.assertIn("max_output_bytes", res_big["scanner_error"])
        mkill_cap.assert_called_once()

        # Raw invalid UTF-8 bytes below max_bytes must not expand past max_bytes on re-encode
        def _write_invalid_utf8_under_cap(_cmd, **_kw):
            p = mock.MagicMock()
            p.pid = 88889
            p.stdout = io.BytesIO(b"\xff" * 120)  # 120 raw bytes < 256, but 360 UTF-8 bytes decoded
            p.stderr = io.BytesIO(b"")
            p.returncode = 0
            p.wait.return_value = 0
            return p

        with mock.patch("subprocess.Popen", side_effect=_write_invalid_utf8_under_cap):
            res_utf8 = RZ._run_rizin_on_so(
                so_valid, "lib/arm64-v8a/libok.so", "/usr/bin/rizin", 5.0, 256, cfg=self._cfg()
            )
        self.assertIn("scanner_error", res_utf8)
        self.assertNotIn("max_output_bytes", res_utf8["scanner_error"])

        # Stdout pipe read error surfaces explicitly instead of masquerading as malformed JSON
        broken_pipe = mock.MagicMock(spec=["read", "close"])
        broken_pipe.read.side_effect = OSError("broken pipe")
        bad_pipe_proc = mock.MagicMock()
        bad_pipe_proc.pid = 88890
        bad_pipe_proc.stdout = broken_pipe
        bad_pipe_proc.stderr = io.BytesIO(b"")
        bad_pipe_proc.returncode = 0
        bad_pipe_proc.wait.return_value = 0
        with mock.patch("subprocess.Popen", return_value=bad_pipe_proc):
            res_rerr = RZ._run_rizin_on_so(
                so_valid, "lib/arm64-v8a/libok.so", "/usr/bin/rizin", 5.0, 256, cfg=self._cfg()
            )
        self.assertIn("scanner_error", res_rerr)
        self.assertIn("failed reading rizin stdout", res_rerr["scanner_error"])

    def test_extract_native_libs_blocks_zip_slip_symlinks_dups_versioned_sdk_and_caps(self):
        self.assertTrue(RZ._is_thirdparty_so("libflutter.so"))
        self.assertTrue(RZ._is_thirdparty_so("libflutter.so.1"))
        self.assertTrue(RZ._is_thirdparty_so("libcronet.120.so"))
        self.assertFalse(RZ._is_thirdparty_so("libflutter_custom.so"))

        trap_apk = self.root / "trap.apk"
        _make_apk(
            trap_apk,
            [
                ("lib/arm64-v8a/../../evil.so", b"\x7fELF", None),
                ("lib/arm64-v8a/symlink.so", b"../etc/passwd", (stat.S_IFLNK | 0o777) << 16),
                ("lib/arm64-v8a/not_a_so.txt", b"ignore", None),
                ("lib/arm64-v8a/libflutter.so", b"\x7fELFflutter", None),
                ("lib/arm64-v8a/libcronet.120.so", b"\x7fELFcronet", None),
                ("lib/arm64-v8a/libflutter_custom.so", b"\x7fELFflutter-custom", None),
                ("lib/arm64-v8a/libapp_ok.so", b"\x7fELF-64-first", None),
                ("lib/arm64-v8a/libapp_ok.so", b"\x7fELF-64-dup", None),
                ("lib/armeabi-v7a/libapp_ok.so", b"\x7fELF-32", None),
                ("lib/arm64-v8a/libhuge.so", b"A" * 5000, None),
            ],
        )
        dest = self.root / "extract_dest"
        dest.mkdir()
        extracted, stats = RZ._extract_native_libs(
            trap_apk,
            dest,
            skip_thirdparty=True,
            per_file_cap=1024,
            total_cap=4096,
            lib_cap=5,
        )
        members = [m for _p, m, _abi in extracted]
        self.assertEqual(
            members,
            [
                "lib/arm64-v8a/libapp_ok.so",
                "lib/arm64-v8a/libflutter_custom.so",
                "lib/armeabi-v7a/libapp_ok.so",
            ],
        )
        self.assertEqual((dest / "lib/arm64-v8a/libapp_ok.so").read_bytes(), b"\x7fELF-64-first")
        self.assertEqual(stats["duplicate_zip_members"], 1)
        self.assertEqual(stats["libraries_discovered"], 6)
        self.assertEqual(stats["libraries_skipped_thirdparty"], 2)
        self.assertEqual(stats["libraries_skipped_cap"], 1)
        self.assertFalse((self.root / "evil.so").exists())
        self.assertFalse((dest / "lib/arm64-v8a/symlink.so").exists())

    def test_parse_rizin_json_stream_variants_and_banner_noise(self):
        stream = "WARN: banner line on stdout\n"
        stream += json.dumps({"core": {"version": "0.7.2"}, "bin": {"arch": "arm", "bits": 64, "stripped": True}})
        stream += "\n" + json.dumps([{"name": "sym.imp.strcpy@GLIBC_2.4"}]) + "\n"
        parsed = RZ.parse_rizin_json_stream(stream)
        self.assertEqual(parsed["info"]["core"]["version"], "0.7.2")
        self.assertEqual(parsed["info"]["bin"]["bits"], 64)
        self.assertEqual(parsed["imports"][0]["name"], "sym.imp.strcpy@GLIBC_2.4")

        combined = RZ.parse_rizin_json_stream(json.dumps({"bin": {"arch": "x86"}, "imports": [{"name": "popen"}]}))
        self.assertEqual(combined["info"]["bin"]["arch"], "x86")
        self.assertEqual(combined["imports"][0]["name"], "popen")
        self.assertEqual(RZ.parse_rizin_json_stream("   "), {})
        with self.assertRaises(json.JSONDecodeError):
            RZ.parse_rizin_json_stream("plain non-json text only")

    def test_findings_merge_multi_abi_drop_prng_noise_distinguish_scanner_errors_and_validate(self):
        wd = self.work / "com.example.nat"
        wd.mkdir(parents=True)
        C.write_json(wd / "inventory.json", {"package": "com.example.nat", "sha256": "cafebabe" * 8})

        analyses = [
            {
                "member": "lib/arm64-v8a/libnative.so",
                "abi": "arm64-v8a",
                "info": {
                    "core": {"version": "0.7.3"},
                    "bin": {"arch": "arm", "bits": 64, "nx": True, "pic": True, "canary": True, "relro": "full", "stripped": True},
                },
                "imports": [
                    {"name": "sym.imp.system"},
                    {"name": "strcpy"},
                    {"name": "EVP_md5"},
                    {"name": "rand"},     # ordinary non-crypto PRNG must NOT trigger weak-crypto finding
                    {"name": "srand"},
                    {"name": "dlopen"},
                    {"name": "ptrace"},
                ],
            },
            {
                "member": "lib/armeabi-v7a/libnative.so",
                "abi": "armeabi-v7a",
                "info": {"core": {"version": "0.7.3"}, "bin": {"arch": "arm", "bits": 32}},
                "imports": [{"name": "system"}],
            },
            {
                "member": "lib/arm64-v8a/libbroken.so",
                "abi": "arm64-v8a",
                "elf_error": "corrupt ELF near ghp_1234567890abcdef1234567890abcdef1234",
            },
            {
                "member": "lib/arm64-v8a/libbig.so",
                "abi": "arm64-v8a",
                "scanner_error": "rizin output reached max_output_bytes",
            },
        ]

        raw, meta = RZ.findings_from_analyses(analyses, "sample.apk", limit=50)
        self.assertEqual(meta["rizin_version"], "0.7.3")
        self.assertEqual(meta["parse_errors"], 2)
        self.assertEqual(len(meta["scanner_errors"]), 1)
        self.assertEqual(meta["libraries_unverified"], ["lib/arm64-v8a/libbig.so"])

        rule_ids = {f["rule_id"] for f in raw}
        self.assertEqual(
            rule_ids,
            {
                "RIZIN-COMMAND-EXEC-IMPORT",
                "RIZIN-BANNED-STRING-IMPORT",
                "RIZIN-WEAK-CRYPTO-IMPORT",
                "RIZIN-DYNAMIC-LOADER-IMPORT",
                "RIZIN-ANTI-DEBUG-IMPORT",
                "RIZIN-CORRUPT-ELF",
                # The scanner_error on libbig.so is a measurement gap, so the
                # run is never silently clean even though other libraries
                # produced import findings.
                "RIZIN-SCAN-INCOMPLETE",
            },
        )
        # scanner_error must NOT emit RIZIN-CORRUPT-ELF
        corrupt = [f for f in raw if f["rule_id"] == "RIZIN-CORRUPT-ELF"]
        self.assertEqual(len(corrupt), 1)
        self.assertEqual(corrupt[0]["entity"]["id"], "libbroken.so")

        incomplete = next(f for f in raw if f["rule_id"] == "RIZIN-SCAN-INCOMPLETE")
        self.assertIn("1 scanner error(s)", incomplete["evidence"])
        self.assertIn("libbig.so", incomplete["evidence"])

        # Only rand()/srand() without MD5/SHA1/DES/RC4 must emit 0 weak-crypto
        # findings.  The response carries no info block, so the run also
        # discloses that its output could not be characterized instead of
        # reading as a clean negative.
        prng_only, prng_meta = RZ.findings_from_analyses(
            [{"member": "lib/arm64-v8a/libui.so", "abi": "arm64-v8a", "imports": [{"name": "rand"}, {"name": "srand"}, {"name": "random"}]}],
            "sample.apk",
        )
        self.assertEqual([f["rule_id"] for f in prng_only], ["RIZIN-SCAN-INCOMPLETE"])
        self.assertEqual(prng_meta["libraries_unverified"], ["lib/arm64-v8a/libui.so"])

        # Multi-ABI system import merges into a single library finding with 2 ABI locations
        cmd_f = next(f for f in raw if f["rule_id"] == "RIZIN-COMMAND-EXEC-IMPORT")
        self.assertEqual(cmd_f["entity"], {"type": "library", "id": "libnative.so"})
        self.assertEqual(len(cmd_f["locations"]), 2)

        # Severity-prioritized truncation keeps high findings when limit is tight
        raw_trunc, meta_trunc = RZ.findings_from_analyses(analyses, "sample.apk", limit=3)
        self.assertTrue(meta_trunc["truncated"])
        trunc_rids = [r["rule_id"] for r in raw_trunc]
        self.assertIn("RIZIN-COMMAND-EXEC-IMPORT", trunc_rids)
        self.assertIn("RIZIN-FINDINGS-TRUNCATED", trunc_rids)

        # Full scan_apk uses uniform 5-arg callback and persists canonical redacted artefact
        seen_arities: list[int] = []

        def _fake_runner(*args):
            seen_arities.append(len(args))
            _so, member, _bin, _t, _cap = args
            if "libnative" in member:
                return analyses[0] if "arm64" in member else analyses[1]
            return analyses[2]

        with mock.patch.object(RZ, "rizin_bin", return_value="/usr/bin/rizin"):
            doc = RZ.scan_apk(self.apk, cfg=self._cfg(), workdir=wd, runner=_fake_runner)
        self.assertEqual(set(seen_arities), {5})

        artefact = wd / RZ.ARTEFACT_NAME
        self.assertTrue(artefact.is_file())
        raw_txt = artefact.read_text(encoding="utf-8")
        self.assertNotIn("1234567890abcdef1234567890abcdef1234", raw_txt)
        self.assertIn("ghp_[REDACTED]", raw_txt)
        self.assertEqual(doc["skipped_thirdparty_libs"], 1)
        # Engine provenance rides the artefact in the shallow str->str shape
        # the plugin host forwards into the run manifest; a host-binary run
        # records the engine version and no container identity.
        self.assertEqual(doc["tool_versions"], {"rizin": doc["rizin_version"]})

        for f in doc["findings"]:
            self.assertIn(f["confidence"], ("confirmed", "likely", "potential"))
            for mid in f["taxonomy"]["masvs"]:
                self.assertTrue(MT.is_valid_masvs(mid), f"Invalid MASVS id: {mid}")
            SC.validate_finding(SC.from_plugin(f, engine="rizin", artefact=RZ.ARTEFACT_NAME))

        loaded = RL.load_findings(wd, cfg=C.Config(self._cfg()))
        # The fake runner characterizes every library (info + imports), so the
        # persisted artefact is fully verified and emits no incompleteness
        # marker — only the direct call above, with its injected scanner error,
        # carries RIZIN-SCAN-INCOMPLETE.
        self.assertEqual({f["rule_id"] for f in loaded}, rule_ids - {"RIZIN-SCAN-INCOMPLETE"})
        self.assertIn("rizin", RR._PROVENANCE_ICONS)
        self.assertIn("rizin", RR._SOURCE_DISPLAY_ORDER)
        badge = RR._format_source({"source": "rizin", "sources": ["rizin"]})
        self.assertIn("rizin", badge)
        self.assertEqual(CE.rule_stage("RIZIN-COMMAND-EXEC-IMPORT"), "rizin")

    def test_scan_apk_records_sidecar_identity_when_rizin_runs_in_the_container(self):
        # A container-routed scan records the sidecar's image reference and
        # immutable image ID in the artefact's tool_versions, next to the
        # engine version — the record a report can cite as "what ran".
        wd = self.work / "com.example.nat"
        wd.mkdir(parents=True)
        C.write_json(wd / "inventory.json", {"package": "com.example.nat", "sha256": "cafebabe" * 8})

        def _fake_runner(_so, member, _bin, _t, _cap):
            return {"info": {"core": {"version": "0.7.3"}}, "imports": []}

        image_id = "sha256:" + "ab" * 32
        with (
            mock.patch.object(RZ, "rizin_bin", return_value="docker:secaudit-analyzers:latest"),
            mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/docker" if n == "docker" else None),
            mock.patch.object(C, "run_bounded",
                              return_value=C.BoundedResult(0, image_id + "\n", "", False, 0.01)),
        ):
            doc = RZ.scan_apk(self.apk, cfg=self._cfg(), workdir=wd, runner=_fake_runner)
        tv = doc["tool_versions"]
        self.assertEqual(tv["analyzer_container"], "secaudit-analyzers:latest")
        self.assertEqual(tv["analyzer_container_id"], image_id)
        self.assertEqual(tv["rizin"], "0.7.3")

        # The persisted artefact carries the same record (the run manifest's
        # plugin entry forwards exactly this shape).
        raw = json.loads((wd / RZ.ARTEFACT_NAME).read_text(encoding="utf-8"))
        self.assertEqual(raw["tool_versions"], tv)

    def test_scan_apk_pure_java_partial_timeout_preservation_and_full_timeout(self):
        java_apk = self.root / "purejava.apk"
        _make_apk(java_apk, {"AndroidManifest.xml": b"\x03", "classes.dex": b"dex\n035\x00"})
        wd = self.work / "com.example.java"
        wd.mkdir(parents=True)

        with mock.patch.object(RZ, "rizin_bin", return_value="/usr/bin/rizin"):
            doc = RZ.scan_apk(java_apk, cfg=self._cfg(), workdir=wd)
        self.assertEqual(doc["findings"], [])
        self.assertEqual(doc["metadata"]["libraries_discovered"], 0)
        self.assertTrue((wd / RZ.ARTEFACT_NAME).is_file())

        # Partial timeout: one slow .so times out while earlier .so results survive
        def _partial_timeout_runner(_so, member, _bin, _t, _cap):
            if "libbroken" in member:
                raise RZ.RizinStageError(f"rizin timed out analyzing {member}", outcome="timeout")
            return {"info": {"core": {"version": "0.7.3"}}, "imports": [{"name": "system"}]}

        with mock.patch.object(RZ, "rizin_bin", return_value="/usr/bin/rizin"):
            doc_partial = RZ.scan_apk(self.apk, cfg=self._cfg(), workdir=wd, runner=_partial_timeout_runner)
        self.assertTrue(doc_partial["findings"])
        self.assertEqual(doc_partial["metadata"]["timed_out_libraries"], ["lib/arm64-v8a/libbroken.so"])
        # The timed-out library is a measurement gap, not a clean negative.
        self.assertIn("RIZIN-SCAN-INCOMPLETE", {f["rule_id"] for f in doc_partial["findings"]})

        # All libraries timing out -> stage raises RizinStageError(outcome="timeout")
        def _all_timeout_runner(_so, member, _bin, _t, _cap):
            raise RZ.RizinStageError(f"rizin timed out analyzing {member}", outcome="timeout")

        with mock.patch.object(RZ, "rizin_bin", return_value="/usr/bin/rizin"):
            with self.assertRaises(RZ.RizinStageError) as ctx_all:
                RZ.scan_apk(self.apk, cfg=self._cfg(), workdir=wd, runner=_all_timeout_runner)
        self.assertEqual(ctx_all.exception.outcome, "timeout")

        # Stage budget exhausted before inspecting any library
        with mock.patch.object(RZ, "rizin_bin", return_value="/usr/bin/rizin"), \
             mock.patch("time.monotonic", side_effect=[100.0, 200.0]):
            with self.assertRaises(RZ.RizinStageError) as ctx:
                RZ.scan_apk(
                    self.apk,
                    cfg=self._cfg({"analyzers": {"rizin": {"enabled": True, "timeout_sec": 10}}}),
                    workdir=wd,
                )
        self.assertEqual(ctx.exception.outcome, "timeout")

    def test_output_conformance_characterized_empty_quiet_partial_explicit(self):
        # A fully characterized run (complete ij;iij structure per library with
        # engine-version evidence) may legitimately report zero findings and
        # stays quiet: an empty imports list is a genuine no-import negative.
        wd = self.work / "com.example.conform"
        wd.mkdir(parents=True)
        C.write_json(wd / "inventory.json", {"package": "com.example.conform", "sha256": "cafebabe" * 8})

        def _runner(_so, member, _bin, _t, _cap):
            return {
                "member": member,
                "abi": "arm64-v8a",
                "info": {"core": {"version": "0.7.4"}, "bin": {"arch": "arm", "bits": 64}},
                "imports": [],
            }

        with mock.patch.object(RZ, "rizin_bin", return_value="/usr/bin/rizin"):
            doc = RZ.scan_apk(self.apk, cfg=self._cfg(), workdir=wd, runner=_runner)
        self.assertEqual(doc["findings"], [])
        self.assertEqual(doc["metadata"]["libraries_unverified"], [])
        self.assertEqual(doc["metadata"]["rizin_version"], "0.7.4")

        raw, meta = RZ.findings_from_analyses(
            [
                {"member": "lib/arm64-v8a/libnoimports.so", "abi": "arm64-v8a",
                 "info": {"core": {"version": "0.7.4"}}, "imports": []},
            ],
            "sample.apk",
        )
        self.assertEqual(raw, [])
        self.assertEqual(meta["libraries_unverified"], [])

        # A scanner error on the only library must never read as a clean run:
        # the marker finding names the gap and metadata records the library.
        def _error_runner(_so, member, _bin, _t, _cap):
            return {"scanner_error": f"rizin exited 1 on {member}: parse failure"}

        with mock.patch.object(RZ, "rizin_bin", return_value="/usr/bin/rizin"):
            doc_err = RZ.scan_apk(self.apk, cfg=self._cfg(), workdir=wd, runner=_error_runner)
        markers = [f for f in doc_err["findings"] if f["rule_id"] == "RIZIN-SCAN-INCOMPLETE"]
        self.assertEqual(len(markers), 1)
        self.assertEqual(markers[0]["confidence"], "confirmed")
        self.assertIn("libnative.so", markers[0]["evidence"])
        # Three app libraries are extracted (the bundled flutter runtime is
        # third-party-skipped) and every one failed, so all are recorded.
        self.assertEqual(len(doc_err["metadata"]["libraries_unverified"]), 3)
        self.assertEqual(doc_err["metadata"]["parse_errors"], 3)
        self.assertEqual(
            [f["rule_id"] for f in doc_err["findings"]],
            ["RIZIN-SCAN-INCOMPLETE"],
        )
        for f in doc_err["findings"]:
            SC.validate_finding(SC.from_plugin(f, engine="rizin", artefact=RZ.ARTEFACT_NAME))

        # Partial output (imports list missing while the info block arrived)
        # is disclosed, not silently treated as a no-import negative.
        raw_partial, meta_partial = RZ.findings_from_analyses(
            [
                {"member": "lib/arm64-v8a/libpartial.so", "abi": "arm64-v8a",
                 "info": {"core": {"version": "0.7.4"}}},
            ],
            "sample.apk",
        )
        self.assertEqual([f["rule_id"] for f in raw_partial], ["RIZIN-SCAN-INCOMPLETE"])
        self.assertEqual(meta_partial["libraries_unverified"], ["lib/arm64-v8a/libpartial.so"])

        # A run with characterized structure but zero engine-version evidence
        # cannot claim a supported-version contract, so empty output stays
        # explicit instead of reading as clean.
        raw_nover, meta_nover = RZ.findings_from_analyses(
            [
                {"member": "lib/arm64-v8a/libnover.so", "abi": "arm64-v8a",
                 "info": {"bin": {"arch": "arm", "bits": 64}}, "imports": []},
            ],
            "sample.apk",
        )
        self.assertEqual([f["rule_id"] for f in raw_nover], ["RIZIN-SCAN-INCOMPLETE"])
        self.assertIn("no engine version evidence", raw_nover[0]["evidence"])
        self.assertEqual(meta_nover["rizin_version"], "")

        # An info block that carries no engine facts (neither the core nor the
        # bin block, nor any bin-level key) did not describe the inspected
        # file: the library counts as unverified even though the payload
        # parsed as JSON with an imports list.
        raw_factless, meta_factless = RZ.findings_from_analyses(
            [
                {"member": "lib/arm64-v8a/libfactless.so", "abi": "arm64-v8a",
                 "info": {"unrelated": "payload"}, "imports": []},
            ],
            "sample.apk",
        )
        self.assertEqual([f["rule_id"] for f in raw_factless], ["RIZIN-SCAN-INCOMPLETE"])
        self.assertEqual(
            meta_factless["libraries_unverified"], ["lib/arm64-v8a/libfactless.so"])

        # A bin block flattened directly into the info object (no "bin" key)
        # still carries engine facts and stays characterized per library; the
        # only disclosure is the run-level missing engine-version evidence.
        raw_flat, meta_flat = RZ.findings_from_analyses(
            [
                {"member": "lib/arm64-v8a/libflat.so", "abi": "arm64-v8a",
                 "info": {"arch": "arm", "bits": 64}, "imports": []},
            ],
            "sample.apk",
        )
        self.assertEqual(meta_flat["libraries_unverified"], [])
        self.assertIn("no engine version evidence", raw_flat[0]["evidence"])

        # Engine absent -> the stage is unavailable, never a fabricated result.
        cfg_missing = self._cfg({"analyzers": {"rizin": {"enabled": True, "binary": "/nonexistent/rizin-bin"}}})
        with self.assertRaises(RZ.RizinStageError) as ctx_absent:
            RZ.scan_apk(self.apk, cfg=cfg_missing, workdir=wd)
        self.assertEqual(ctx_absent.exception.outcome, "unavailable")

        # A library whose inspection times out produces no output at all: the
        # run discloses the gap instead of reading as a clean negative for
        # that library.
        def _partial_runner(_so, member, _bin, _t, _cap):
            if "libbroken" in member:
                raise RZ.RizinStageError(f"rizin timed out analyzing {member}", outcome="timeout")
            return {
                "member": member,
                "abi": "arm64-v8a",
                "info": {"core": {"version": "0.7.4"}, "bin": {"arch": "arm", "bits": 64}},
                "imports": [],
            }

        with mock.patch.object(RZ, "rizin_bin", return_value="/usr/bin/rizin"):
            doc_to = RZ.scan_apk(self.apk, cfg=self._cfg(), workdir=wd, runner=_partial_runner)
        to_markers = [f for f in doc_to["findings"] if f["rule_id"] == "RIZIN-SCAN-INCOMPLETE"]
        self.assertEqual(len(to_markers), 1)
        self.assertIn("timed out", to_markers[0]["evidence"])
        self.assertIn("libbroken.so", to_markers[0]["evidence"])
        self.assertEqual(doc_to["metadata"]["timed_out_libraries"], ["lib/arm64-v8a/libbroken.so"])

    def test_runner_outcomes_workdir_containment_and_public_cli_integration(self):
        import importlib.util

        m = PR.discover()["rizin"]
        wd = self.work / "com.example.missing"
        wd.mkdir(parents=True)

        spec = importlib.util.spec_from_file_location(
            "rizin_plugin_runner", ROOT / "audit" / "plugins" / "rizin" / "runner.py"
        )
        runner_mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(runner_mod)

        for bad_cfg in ("", str(self.root / "no_such_cfg.json")):
            with mock.patch.dict(os.environ, {"SECAUDIT_PLUGIN_CONFIG": bad_cfg}):
                with self.assertRaises(SystemExit) as cm:
                    runner_mod._load_plugin_config()
                self.assertEqual(cm.exception.code, 1)

        bad_json = self.root / "bad_cfg.json"
        bad_json.write_text("{invalid", encoding="utf-8")
        with mock.patch.dict(os.environ, {"SECAUDIT_PLUGIN_CONFIG": str(bad_json)}):
            with self.assertRaises(SystemExit) as cm2:
                runner_mod._load_plugin_config()
            self.assertEqual(cm2.exception.code, 1)

        with mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(self.root / "escape")]), 1)

        with mock.patch.object(
            RZ,
            "scan_apk",
            side_effect=RZ.RizinStageError("archive entry not found in malformed header", outcome="error"),
        ), mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 1)

        with mock.patch.object(
            RZ,
            "scan_apk",
            side_effect=RZ.RizinStageError("rizin binary not found on PATH", outcome="unavailable"),
        ), mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 0)

        seen_caps: list[int | None] = []

        def _cap_probe(*_a, **kw):
            seen_caps.append(kw.get("_timeout_cap"))
            raise RZ.RizinStageError("timed out", outcome="timeout")

        with mock.patch.object(RZ, "scan_apk", side_effect=_cap_probe), \
             mock.patch.object(runner_mod, "_load_plugin_config", return_value=C.Config(self._cfg())):
            self.assertEqual(runner_mod.main(["--apk", str(self.apk), "--workdir", str(wd)]), 124)
        self.assertTrue(seen_caps and seen_caps[0] is not None and seen_caps[0] < int(m["timeout_sec"]))

        # Public CLI tests using real flags (`plugins` and `all --skip ...`), zero private mocks
        cfg_file = self.root / "cfg.json"
        cfg_file.write_text(json.dumps(self._cfg({"analyzers": {"rizin": {"enabled": False}}})), encoding="utf-8")
        with mock.patch("builtins.print") as mprint:
            self.assertEqual(CLI.main(["plugins", "--list", "--config", str(cfg_file)]), 0)
        listed = "\n".join(str(c.args[0]) for c in mprint.call_args_list if c.args)
        self.assertIn("rizin", listed)

        cfg_missing_bin = self._cfg({"analyzers": {"rizin": {"enabled": True, "binary": "/nonexistent/rizin-bin"}}})
        cfg_file.write_text(json.dumps(cfg_missing_bin), encoding="utf-8")

        skip_others = [
            "--skip", "inventory", "--skip", "static", "--skip", "apkid",
            "--skip", "osv_scanner", "--skip", "semgrep", "--skip", "androguard",
            "--skip", "sca", "--skip", "sbom", "--skip", "mobsf",
            "--skip", "dynamic", "--skip", "report",
        ]
        # `all --skip rizin` produces no rizin run_manifest entry
        self.assertEqual(
            CLI.main(["all", "--apk", str(self.apk), "--config", str(cfg_file), *skip_others, "--skip", "rizin"]),
            0,
        )
        wd_cli = C.workdir_for(self.apk, cfg=C.load_config(str(cfg_file)))
        self.assertNotIn("rizin", C.load_run_manifest(wd_cli))

        # `all` without `--skip rizin` executes real plugin host -> records rizin=unavailable
        self.assertEqual(
            CLI.main(["all", "--apk", str(self.apk), "--config", str(cfg_file), *skip_others]),
            0,
        )
        self.assertEqual(C.load_run_manifest(wd_cli)["rizin"]["status"], "unavailable")

    def test_incomplete_scan_emits_partial_scan_health(self):
        from lib import artifact_health as AH

        apk = self.root / "inc.apk"
        _make_apk(apk, {"lib/arm64-v8a/libfoo.so": b"\x7fELF" + b"\x00" * 64})
        wd = self.root / "wd_inc"
        wd.mkdir(parents=True, exist_ok=True)
        cfg = self._cfg({"analyzers": {"rizin": {"enabled": True, "binary": "/usr/bin/rizin"}}})

        def _fake_runner(_so, _member, _bin, _timeout, _cap):
            return {"version": "", "info": {}, "imports": None, "error": "bad json output"}

        with mock.patch.object(RZ, "rizin_bin", return_value="/usr/bin/rizin"):
            doc = RZ.scan_apk(apk, cfg=cfg, workdir=wd, runner=_fake_runner)
        self.assertEqual(doc["scan_health"]["status"], "partial")
        self.assertTrue(AH.scan_health_reason(doc))
        self.assertTrue(
            any(f.get("rule_id") == "RIZIN-SCAN-INCOMPLETE" for f in doc["findings"])
        )


if __name__ == "__main__":
    unittest.main()
