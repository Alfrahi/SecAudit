"""Tests for the analyst-triggered deep-native plugins (capa / Ghidra headless).

Covers flagged-library selection from the ELF stage's static results, the
capa/Ghidra mapping layers (plugin-local rule ids, potential-confidence
ceiling, redaction), and the triple-gated plugin-host contract (config key +
analyst mode + env switch; never default-on).
"""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "audit"))
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from lib import common as C  # noqa: E402
from lib import deep_native as DN  # noqa: E402
from lib.plugins import runner as PR  # noqa: E402
from tests._exec_tmp import exec_tempdir  # noqa: E402


def _static_doc_with_flags() -> dict:
    return {
        "findings": [
            {"rule_id": "NATIVE-HARDENING-NO-PIE",
             "location": "lib/arm64-v8a/libflagged.so",
             "locations": [{"file": "lib/arm64-v8a/libflagged.so", "line": 0}]},
            {"rule_id": "NATIVE-JNI-EXPORT",
             "location": "lib/arm64-v8a/libflagged.so"},
            {"rule_id": "CRYPTO-ECB",
             "location": "com/example/Crypto.java:12"},
        ]
    }


class TestFlaggedLibraries(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.decode = self.base / "apktool" / "lib" / "arm64-v8a"
        self.decode.mkdir(parents=True)
        (self.decode / "libflagged.so").write_bytes(b"\x7fELF")
        (self.decode / "libplain.so").write_bytes(b"\x7fELF")

    def tearDown(self):
        self.tmp.cleanup()

    def test_flags_only_native_rule_locations(self):
        libs = DN.flagged_libraries(self.base, _static_doc_with_flags())
        self.assertEqual([p.name for p in libs], ["libflagged.so"])

    def test_falls_back_to_all_bundled_libraries_without_static(self):
        libs = DN.flagged_libraries(self.base, {})
        self.assertEqual(sorted(p.name for p in libs), ["libflagged.so", "libplain.so"])

    def test_cap_and_determinism(self):
        for i in range(5):
            sub = self.base / "apktool" / "lib" / f"abi{i}"
            sub.mkdir()
            (sub / f"lib{i}.so").write_bytes(b"\x7fELF")
        libs = DN.flagged_libraries(self.base, {}, max_libraries=3)
        self.assertEqual(len(libs), 3)
        self.assertEqual(libs, sorted(libs))

    def test_non_so_locations_are_ignored(self):
        doc = {"findings": [{"rule_id": "NATIVE-SECRET", "location": "com/example/A.java:3"}]}
        libs = DN.flagged_libraries(self.base, doc)
        # A static result with no resolvable .so flag keeps the "flagged only"
        # promise: no silent widening to the whole decode tree.
        self.assertEqual(libs, [])

    def test_traversal_locations_are_rejected(self):
        # Untrusted static.json must not point an analyzer outside the workdir.
        doc = {"findings": [{"rule_id": "NATIVE-HARDENING-NO-PIE",
                             "location": "../../../../etc/passwd.so"}]}
        libs = DN.flagged_libraries(self.base, doc)
        self.assertEqual(libs, [])
        doc = {"findings": [{"rule_id": "NATIVE-JNI-EXPORT",
                             "location": "/etc/passwd.so"}]}
        self.assertEqual(DN.flagged_libraries(self.base, doc), [])

    def test_symlinked_so_is_excluded_from_fallback_scan(self):
        with tempfile.TemporaryDirectory() as outside_td:
            outside = Path(outside_td)
            external_so = outside / "libexternal.so"
            external_so.write_bytes(b"\x7fELF")
            (self.decode / "libplain.so").unlink()
            (self.decode / "libplain.so").symlink_to(external_so)
            external_abi = outside / "abi"
            external_abi.mkdir()
            (external_abi / "libevil.so").write_bytes(b"\x7fELF")
            (self.base / "apktool" / "lib" / "abi-link").symlink_to(
                external_abi, target_is_directory=True)
            libs = DN.flagged_libraries(self.base, {})
            self.assertEqual([p.name for p in libs], ["libflagged.so"])
            self.assertTrue(all(p.is_relative_to(self.base.resolve()) for p in libs))

    def test_symlinked_flagged_so_is_excluded(self):
        with tempfile.TemporaryDirectory() as outside_td:
            external_so = Path(outside_td) / "libexternal.so"
            external_so.write_bytes(b"\x7fELF")
            (self.decode / "libplain.so").unlink()
            (self.decode / "libplain.so").symlink_to(external_so)
            doc = {"findings": [{"rule_id": "NATIVE-JNI-EXPORT",
                                 "location": "lib/arm64-v8a/libplain.so"}]}
            self.assertEqual(DN.flagged_libraries(self.base, doc), [])

            internal_target = self.base / "elsewhere" / "libtarget.so"
            internal_target.parent.mkdir(parents=True)
            internal_target.write_bytes(b"\x7fELF")
            (self.decode / "liblink.so").symlink_to(internal_target)
            doc = {"findings": [{"rule_id": "NATIVE-JNI-EXPORT",
                                 "location": "lib/arm64-v8a/liblink.so"}]}
            self.assertEqual(DN.flagged_libraries(self.base, doc), [])

    def test_dict_locations_are_used(self):
        doc = {"findings": [{"rule_id": "NATIVE-JNI-EXPORT",
                             "location": "",
                             "locations": [{"file": "lib/arm64-v8a/libflagged.so", "line": 0},
                                           "not-a-dict",
                                           {"no_file": True}]}]}
        libs = DN.flagged_libraries(self.base, doc)
        self.assertEqual([p.name for p in libs], ["libflagged.so"])


class TestCapaMapping(unittest.TestCase):
    def _capa_payload(self) -> dict:
        return {
            "rules": {
                "check for debugger via ptrace": {
                    "meta": {"description": "checks for a debugger"},
                    "matches": {"a": {}, "b": {}},
                },
                "execute a command via Runtime.exec": {
                    "meta": {"description": "executes commands"},
                    "matches": {"m1": {}},
                },
                "create TCP socket": {
                    "meta": {}, "matches": {"s1": {}},
                },
                "contains PDB path": {
                    "meta": {}, "matches": {"p1": {}},
                },
            }
        }

    def test_maps_curated_rules_and_counts_unmapped(self):
        lib = Path("lib/arm64-v8a/libflagged.so")
        findings, meta = DN.parse_capa_output(self._capa_payload(), lib)
        ids = sorted({f["rule_id"] for f in findings})
        self.assertIn("CAPA-ANTI-DEBUG-CAPABILITY", ids)
        self.assertIn("CAPA-COMMAND-EXEC-CAPABILITY", ids)
        self.assertIn("CAPA-NETWORK-CAPABILITY", ids)
        # "contains PDB path" has no curated mapping: counted, not emitted
        self.assertEqual(meta["unmapped"], 1)
        self.assertEqual(meta["mapped"], 3)
        self.assertEqual(meta["library"], lib.name)

    def test_findings_are_potential_with_full_prose(self):
        findings, _ = DN.parse_capa_output(self._capa_payload(), Path("lib/libx.so"))
        for f in findings:
            self.assertEqual(f["confidence"], "potential")
            self.assertTrue(f["rule_id"].startswith("CAPA-"))
            self.assertTrue(f.get("remediation"))
            self.assertTrue(f.get("verify"))
            self.assertTrue(f.get("masvs", "").startswith("MASVS-") or f["masvs"] == "")

    def test_execute_command_rule_is_high_severity(self):
        findings, _ = DN.parse_capa_output(self._capa_payload(), Path("lib/libx.so"))
        exec_f = next(f for f in findings if f["rule_id"] == "CAPA-COMMAND-EXEC-CAPABILITY")
        self.assertEqual(exec_f["severity"], "high")
        self.assertEqual(exec_f["occurrences"], 1)

    def test_secret_in_descriptions_is_redacted(self):
        payload = self._capa_payload()
        payload["rules"]["check for debugger via ptrace"]["meta"]["description"] = (
            'checks for a debugger putString("auth_token", "synthetic multi word secret value 12345")'
        )
        findings, _ = DN.parse_capa_output(payload, Path("lib/libx.so"))
        blob = json.dumps(findings)
        self.assertNotIn("synthetic multi word secret value 12345", blob)

    def test_unrecognized_shape_raises(self):
        with self.assertRaises(ValueError):
            DN.parse_capa_output({"unexpected": {}}, Path("lib/libx.so"))

    def test_truncated_flag_only_for_the_cap(self):
        payload = {"rules": {
            "execute a command via popen": {"meta": {}, "matches": {"m1": {}}},
            "contains PDB path": {"meta": {}, "matches": {}},
            "malformed": "not-a-dict",
        }}
        _, meta = DN.parse_capa_output(payload, Path("lib/libx.so"))
        # Unmatched and malformed rules do not set the truncation flag.
        self.assertFalse(meta["truncated"])
        self.assertEqual(meta["unmapped"], 1)
        self.assertEqual(meta["mapped"], 1)

    def test_confidence_ceiling(self):
        findings = [{"rule_id": "CAPA-A", "confidence": "likely"}]
        out = DN.enforce_confidence_ceiling(findings)
        self.assertEqual(out[0]["confidence"], "potential")


class TestGhidraMapping(unittest.TestCase):
    def _summary(self) -> dict:
        return {
            "library": "libflagged.so",
            "imports": [
                {"name": "dlopen"}, {"name": "dlsym"}, {"name": "system"},
                {"name": "pthread_create"},
            ],
            "exports": ["Java_com_example_Native_write", "JNI_OnLoad", "local_symbol"],
        }

    def test_maps_imports_and_jni_exports(self):
        findings, meta = DN._map_ghidra_summary(self._summary(), Path("libflagged.so"))
        ids = sorted({f["rule_id"] for f in findings})
        self.assertIn("GHIDRA-DYNAMIC-LOADER-IMPORT", ids)
        self.assertIn("GHIDRA-COMMAND-EXEC-IMPORT", ids)
        self.assertIn("GHIDRA-JNI-EXPORTS", ids)
        self.assertEqual(meta["imports_seen"], 4)
        jni = next(f for f in findings if f["rule_id"] == "GHIDRA-JNI-EXPORTS")
        self.assertEqual(jni["canonical_rule_id"], "NATIVE-JNI-EXPORT")
        self.assertEqual(jni["severity"], "info")

    def test_clean_library_maps_to_nothing(self):
        findings, meta = DN._map_ghidra_summary(
            {"library": "libclean.so", "imports": [{"name": "memcpy"}], "exports": []},
            Path("libclean.so"),
        )
        self.assertEqual(findings, [])
        self.assertEqual(meta["imports_seen"], 1)

    def test_potential_only_and_redacted(self):
        payload = self._summary()
        payload["imports"].append({"name": "system"})
        payload["library"] = 'libx.so putString("auth_token", "synthetic multi word secret value 12345")'
        findings, _ = DN._map_ghidra_summary(payload, Path(payload["library"]))
        blob = json.dumps(findings)
        self.assertNotIn("synthetic multi word secret value 12345", blob)
        for f in findings:
            self.assertEqual(f["confidence"], "potential")

    def test_malformed_import_entries_do_not_crash(self):
        payload = self._summary()
        payload["imports"] = ["dlopen", 42, None, {"name": "system"}, {"name": None}]
        findings, meta = DN._map_ghidra_summary(payload, Path("libflagged.so"))
        ids = sorted({f["rule_id"] for f in findings})
        self.assertIn("GHIDRA-DYNAMIC-LOADER-IMPORT", ids)
        self.assertIn("GHIDRA-COMMAND-EXEC-IMPORT", ids)
        # "dlopen" and "system" are usable names; the empty ones are dropped.
        self.assertEqual(meta["imports_seen"], 3)


class TestToolPathResolution(unittest.TestCase):
    """Configured analyzer paths must stay inside the repository root."""

    def test_relative_traversal_binary_is_rejected(self):
        # cand = C.ROOT / "../../.." is itself absolute, so the containment
        # check must apply to the resolved path, not the pre-resolved candidate.
        self.assertIsNone(DN._resolve_tool_path("../../../etc/capa"))

    def test_absolute_configured_binary_is_honoured(self):
        with exec_tempdir() as tmp:
            tool = Path(tmp) / "capa"
            tool.write_text("#!/bin/sh\n", encoding="utf-8")
            tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
            self.assertEqual(DN._resolve_tool_path(str(tool)), str(tool))
            self.assertIsNone(DN._resolve_tool_path(str(Path(tmp) / "nope")))

    def test_repo_relative_executable_resolves(self):
        # A vendored under-repo tool resolves when executable; a non-executable
        # file does not.
        self.assertIsNone(DN._resolve_tool_path("tools/apktool/apktool.jar"))
        self.assertIsNotNone(DN._resolve_tool_path("tools/jadx/bin/jadx"))

    def test_ghidra_home_without_binary_reports_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty_home = Path(tmp) / "ghidra"
            empty_home.mkdir()
            apk = Path(tmp) / "x.apk"
            apk.write_bytes(b"PK\x03\x04fake")
            cfg = C.Config({
                "paths": {"work": tmp},
                "analyzers": {"ghidra": {"enabled": True, "analyst_mode": True,
                                         "binary": "/nonexistent/analyzeHeadless",
                                         "ghidra_home": str(empty_home)}},
            })
            with mock.patch.dict(os.environ, {DN.EXPERIMENTAL_ENV: "1"}):
                with self.assertRaises(C.StageUnavailable) as ctx:
                    DN.scan_ghidra(apk, cfg=cfg, workdir=Path(tmp))
            self.assertIn("analyzeHeadless", str(ctx.exception))
            # Neither the launcher nor the configured home resolved to a binary.
            self.assertIsNone(DN._ghidra_launcher(cfg))


class TestDeepNativePluginHostContract(unittest.TestCase):
    """Triple gate: config key + analyst mode + env switch; never default-on."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.work_root = self.root / "work"
        self.work_root.mkdir(parents=True)
        self.work = self.work_root / "pkg.slug"
        self.work.mkdir(parents=True)
        self.apk = self.root / "sample.apk"
        self.apk.write_bytes(b"PK\x03\x04fake")
        self.base_cfg = {
            "paths": {"work": str(self.work_root)},
            "plugins": {"allow_network": False, "inherit_env": False},
        }

    def tearDown(self):
        self.tmp.cleanup()

    def _manifests(self):
        manifests = PR.discover()
        self.assertIn("capa", manifests)
        self.assertIn("ghidra", manifests)
        for name in ("capa", "ghidra"):
            self.assertTrue(PR.is_experimental(manifests[name]))
            self.assertTrue(manifests[name].get("analyst_mode"))
        return manifests

    def test_disabled_by_default(self):
        manifests = self._manifests()
        cfg = C.Config(self.base_cfg)
        for name in ("capa", "ghidra"):
            res = PR.run_plugin(manifests[name], apk=self.apk, cfg=cfg, workdir=self.work)
            self.assertEqual(res["status"], "not_run")
            self.assertEqual(res["reason"], "disabled by config")

    def test_config_alone_is_not_enough(self):
        manifests = self._manifests()
        cfg = C.Config({**self.base_cfg,
                        "analyzers": {"capa": {"enabled": True},
                                      "ghidra": {"enabled": True}}})
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(PR.EXPERIMENTAL_ENV, None)
            for name in ("capa", "ghidra"):
                res = PR.run_plugin(manifests[name], apk=self.apk, cfg=cfg, workdir=self.work)
                self.assertEqual(res["status"], "not_run")
                # The analyst-mode gate is evaluated first and named in the reason.
                self.assertIn(f"analyzers.{name}.analyst_mode", res["reason"])

    def test_analyst_mode_gate_blocks_and_names_the_switch(self):
        manifests = self._manifests()
        cfg = C.Config({**self.base_cfg,
                        "analyzers": {"capa": {"enabled": True},
                                      "ghidra": {"enabled": True}}})
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            for name in ("capa", "ghidra"):
                res = PR.run_plugin(manifests[name], apk=self.apk, cfg=cfg, workdir=self.work)
                self.assertEqual(res["status"], "not_run")
                self.assertIn(f"analyzers.{name}.analyst_mode", res["reason"])

    def test_full_gate_passes_and_missing_tool_is_unavailable(self):
        manifests = self._manifests()
        cfg = C.Config({**self.base_cfg,
                        "analyzers": {"capa": {"enabled": True, "analyst_mode": True,
                                               "binary": "/nonexistent/capa"},
                                      "ghidra": {"enabled": True, "analyst_mode": True,
                                                 "binary": "/nonexistent/analyzeHeadless"}}})
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            for name in ("capa", "ghidra"):
                res = PR.run_plugin(manifests[name], apk=self.apk, cfg=cfg, workdir=self.work)
                self.assertEqual(res["status"], "unavailable")
                self.assertIn("not found", res["reason"])

    def test_analyst_mode_off_blocks_scan_even_with_all_gates(self):
        cfg = C.Config({**self.base_cfg,
                        "analyzers": {"capa": {"enabled": True, "analyst_mode": False}}})
        with mock.patch.dict(os.environ, {DN.EXPERIMENTAL_ENV: "1"}):
            with self.assertRaises(DN.DeepNativeError):
                DN.scan_capa(self.apk, cfg=cfg, workdir=self.work)

    def test_experimental_env_alone_is_not_enough(self):
        cfg = C.Config({**self.base_cfg,
                        "analyzers": {"capa": {"enabled": False}}})
        with mock.patch.dict(os.environ, {DN.EXPERIMENTAL_ENV: "1"}):
            with self.assertRaises(C.StageUnavailable):
                DN.scan_capa(self.apk, cfg=cfg, workdir=self.work)


_FAKE_CAPA = '''#!/usr/bin/env python3
"""Fake capa binary: writes a synthetic capability report for the given .so."""
import json
import sys

out = None
args = sys.argv[1:]
for i, a in enumerate(args):
    if a == "--output" and i + 1 < len(args):
        out = args[i + 1]
rules = {
    "execute a command via popen": {"meta": {"description": "executes commands"},
                                    "matches": {"m1": {}}},
    "check for debugger": {"meta": {}, "matches": {"m1": {}, "m2": {}}},
    "contains PDB path": {"meta": {}, "matches": {"m1": {}}},
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump({"rules": rules}, fh)
'''


class TestCapaEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = exec_tempdir()
        self.root = Path(self.tmp.name)
        self.work_root = self.root / "work"
        self.work = self.work_root / "pkg.slug"
        self.work.mkdir(parents=True)
        self.apk = self.root / "sample.apk"
        self.apk.write_bytes(b"PK\x03\x04fake")
        # Synthetic decode tree with one flagged and one unflagged library.
        decode = self.work / "apktool" / "lib" / "arm64-v8a"
        decode.mkdir(parents=True)
        (decode / "libflagged.so").write_bytes(b"\x7fELF")
        (decode / "libplain.so").write_bytes(b"\x7fELF")
        (self.work / "static.json").write_text(json.dumps(_static_doc_with_flags()))
        self.fake_bin = self.root / "fake-capa"
        self.fake_bin.write_text(_FAKE_CAPA, encoding="utf-8")
        self.fake_bin.chmod(self.fake_bin.stat().st_mode | stat.S_IEXEC)
        self.cfg = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"capa": {"enabled": True, "analyst_mode": True,
                                   "binary": str(self.fake_bin), "timeout_sec": 60}},
        })

    def tearDown(self):
        self.tmp.cleanup()

    def test_scan_writes_canonical_redacted_artefact(self):
        with mock.patch.dict(os.environ, {DN.EXPERIMENTAL_ENV: "1"}):
            doc = DN.scan_capa(self.apk, cfg=self.cfg, workdir=self.work)
        self.assertEqual(doc["engine"], "capa")
        self.assertTrue(doc["analyst_mode"])
        self.assertEqual(doc["confidence_ceiling"], "potential")
        # Only the ELF-flagged library is analyzed, not the whole decode tree.
        self.assertEqual(doc["meta"]["libraries_flagged"], 1)
        ids = sorted({f["rule_id"] for f in doc["findings"]})
        self.assertIn("CAPA-COMMAND-EXEC-CAPABILITY", ids)
        self.assertIn("CAPA-ANTI-DEBUG-CAPABILITY", ids)
        # Unmapped rules are counted, never silently dropped.
        self.assertEqual(sum(m.get("unmapped", 0) for m in doc["meta"]["per_library"]), 1)
        for f in doc["findings"]:
            self.assertEqual(f["confidence"], "potential")
            self.assertEqual(f["location"], "libflagged.so")

    def test_failing_library_does_not_abort_the_scan(self):
        # A failing tool on one library records meta and continues for the rest.
        failing_bin = self.root / "failing-capa"
        failing_bin.write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")
        failing_bin.chmod(failing_bin.stat().st_mode | stat.S_IEXEC)
        # Flag two libraries: the fake binary writes to --output for one of them,
        # and the other "library" (the failing tool) errors; use a wrapper that
        # fails only for libplain.so.
        wrapper = self.root / "wrapper-capa"
        wrapper.write_text(
            "#!/bin/sh\n"
            "if echo \"$@\" | grep -q libplain.so; then exit 2; fi\n"
            f"exec {self.fake_bin} \"$@\"\n",
            encoding="utf-8",
        )
        wrapper.chmod(wrapper.stat().st_mode | stat.S_IEXEC)
        cfg = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"capa": {"enabled": True, "analyst_mode": True,
                                   "binary": str(wrapper), "timeout_sec": 60}},
        })
        with mock.patch.dict(os.environ, {DN.EXPERIMENTAL_ENV: "1"}):
            doc = DN.scan_capa(self.apk, cfg=cfg, workdir=self.work)
        self.assertEqual(doc["meta"]["libraries_flagged"], 1)
        self.assertEqual(doc["meta"]["libraries_analyzed"], 1)

    def test_all_libraries_failing_reports_unavailable(self):
        failing_bin = self.root / "failing-capa"
        failing_bin.write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")
        failing_bin.chmod(failing_bin.stat().st_mode | stat.S_IEXEC)
        cfg = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"capa": {"enabled": True, "analyst_mode": True,
                                   "binary": str(failing_bin), "timeout_sec": 60}},
        })
        with mock.patch.dict(os.environ, {DN.EXPERIMENTAL_ENV: "1"}):
            with self.assertRaises(C.StageUnavailable):
                DN.scan_capa(self.apk, cfg=cfg, workdir=self.work)

    def test_oversized_capa_output_is_refused(self):
        big_bin = self.root / "big-capa"
        big_bin.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "args = sys.argv[1:]\n"
            "out = args[args.index('--output') + 1]\n"
            "open(out, 'w').write('x' * 10000)\n",
            encoding="utf-8",
        )
        big_bin.chmod(0o755)
        cfg = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"capa": {"enabled": True, "analyst_mode": True,
                                   "binary": str(big_bin), "timeout_sec": 60,
                                   "max_output_bytes": 1024}},
        })
        with mock.patch.dict(os.environ, {DN.EXPERIMENTAL_ENV: "1"}):
            with self.assertRaises(DN.DeepNativeStageError) as ctx:
                DN.scan_capa(self.apk, cfg=cfg, workdir=self.work)
        self.assertIn("exceeded 1024 bytes", str(ctx.exception))

    def test_run_plugin_end_to_end(self):
        manifests = PR.discover()
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            res = PR.run_plugin(manifests["capa"], apk=self.apk, cfg=self.cfg, workdir=self.work)
        self.assertEqual(res["status"], "ok", res)
        self.assertEqual(res["findings"], 2)
        art = self.work / "findings.capa.json"
        self.assertTrue(art.is_file())
        blob = art.read_text(encoding="utf-8")
        self.assertNotIn("synthetic multi word secret", blob)

    def test_run_plugin_maps_all_libs_error_timeout_and_unavailable(self):
        manifests = PR.discover()
        m = manifests["capa"]

        # 1. Tool exits non-zero on all flagged libraries -> "error"
        crash_bin = self.root / "crash-capa"
        crash_bin.write_text("#!/bin/sh\necho 'capa crash' >&2\nexit 2\n", encoding="utf-8")
        crash_bin.chmod(0o755)
        cfg_crash = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"capa": {"enabled": True, "analyst_mode": True,
                                   "binary": str(crash_bin), "timeout_sec": 30}},
        })
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            res_err = PR.run_plugin(m, apk=self.apk, cfg=cfg_crash, workdir=self.work)
        self.assertEqual(res_err["status"], "error")
        self.assertEqual(res_err["returncode"], 1)

        # 2. Invalid JSON output on all flagged libraries -> "error"
        bad_json_bin = self.root / "badjson-capa"
        bad_json_bin.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "args = sys.argv[1:]\n"
            "out = args[args.index('--output') + 1]\n"
            "open(out, 'w').write('{not-json')\n",
            encoding="utf-8",
        )
        bad_json_bin.chmod(0o755)
        cfg_bad = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"capa": {"enabled": True, "analyst_mode": True,
                                   "binary": str(bad_json_bin), "timeout_sec": 30}},
        })
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            res_bad = PR.run_plugin(m, apk=self.apk, cfg=cfg_bad, workdir=self.work)
        self.assertEqual(res_bad["status"], "error")

        # 3. Every library times out -> "timeout"
        slow_bin = self.root / "slow-capa"
        slow_bin.write_text("#!/bin/sh\nsleep 5\n", encoding="utf-8")
        slow_bin.chmod(0o755)
        cfg_slow = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"capa": {"enabled": True, "analyst_mode": True,
                                   "binary": str(slow_bin), "timeout_sec": 1}},
        })
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            res_to = PR.run_plugin(m, apk=self.apk, cfg=cfg_slow, workdir=self.work)
        self.assertEqual(res_to["status"], "timeout")
        self.assertEqual(res_to["returncode"], 124)

        # 4. No flagged native libraries under workdir -> "unavailable"
        empty_work = self.work_root / "empty.slug"
        empty_work.mkdir(parents=True)
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            res_unavail = PR.run_plugin(m, apk=self.apk, cfg=self.cfg, workdir=empty_work)
        self.assertEqual(res_unavail["status"], "unavailable")


_FAKE_ANALYZE_HEADLESS = '''#!/usr/bin/env python3
"""Fake analyzeHeadless: mimics the headless CLI and writes a summary JSON.

The real analyzer runs `<project_dir> <name> -import <so> -scriptPath <dir>
-postScript SecAuditExports.py <out> -deleteProject`; the post-script writes
the summary.  This fake writes the summary directly to the path following the
post-script arguments.
"""
import json
import sys

args = sys.argv[1:]
out = None
for i, a in enumerate(args):
    if a == "SecAuditExports.py" and i + 1 < len(args):
        out = args[i + 1]
summary = {
    "library": "libflagged.so",
    "imports": [{"name": "system"}, {"name": "memcpy"}],
    "exports": ["Java_com_example_Native_write", "JNI_OnLoad"],
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(summary, fh)
'''


class TestGhidraEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = exec_tempdir()
        self.root = Path(self.tmp.name)
        self.work_root = self.root / "work"
        self.work = self.work_root / "pkg.slug"
        self.work.mkdir(parents=True)
        self.apk = self.root / "sample.apk"
        self.apk.write_bytes(b"PK\x03\x04fake")
        decode = self.work / "apktool" / "lib" / "arm64-v8a"
        decode.mkdir(parents=True)
        (decode / "libflagged.so").write_bytes(b"\x7fELF")
        (self.work / "static.json").write_text(json.dumps(_static_doc_with_flags()))
        # Fake analyzeHeadless that mimics the headless CLI contract and writes
        # the post-script summary JSON to the argument following -postScript's
        # script + one more argument.
        self.fake_bin = self.root / "fake-analyzeHeadless"
        self.fake_bin.write_text(_FAKE_ANALYZE_HEADLESS, encoding="utf-8")
        self.fake_bin.chmod(self.fake_bin.stat().st_mode | stat.S_IEXEC)
        self.cfg = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"ghidra": {"enabled": True, "analyst_mode": True,
                                     "binary": str(self.fake_bin), "timeout_sec": 60}},
        })

    def tearDown(self):
        self.tmp.cleanup()

    def test_scan_writes_canonical_artefact(self):
        with mock.patch.dict(os.environ, {DN.EXPERIMENTAL_ENV: "1"}):
            doc = DN.scan_ghidra(self.apk, cfg=self.cfg, workdir=self.work)
        self.assertEqual(doc["engine"], "ghidra")
        self.assertEqual(doc["meta"]["libraries_analyzed"], 1)
        ids = sorted({f["rule_id"] for f in doc["findings"]})
        self.assertIn("GHIDRA-COMMAND-EXEC-IMPORT", ids)
        self.assertIn("GHIDRA-JNI-EXPORTS", ids)
        for f in doc["findings"]:
            self.assertEqual(f["confidence"], "potential")

    def test_oversized_ghidra_output_is_refused(self):
        big_bin = self.root / "big-analyzeHeadless"
        big_bin.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "args = sys.argv[1:]\n"
            "out = args[args.index('SecAuditExports.py') + 1]\n"
            "open(out, 'w').write('x' * 10000)\n",
            encoding="utf-8",
        )
        big_bin.chmod(0o755)
        cfg = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"ghidra": {"enabled": True, "analyst_mode": True,
                                     "binary": str(big_bin), "timeout_sec": 60,
                                     "max_output_bytes": 1024}},
        })
        with mock.patch.dict(os.environ, {DN.EXPERIMENTAL_ENV: "1"}):
            with self.assertRaises(DN.DeepNativeStageError) as ctx:
                DN.scan_ghidra(self.apk, cfg=cfg, workdir=self.work)
        self.assertIn("exceeded 1024 bytes", str(ctx.exception))

    def test_child_env_uses_caller_config(self):
        # _run_tool must use the caller's config for the child environment, not
        # a fresh on-disk read: capture the env passed to the bounded executor.
        seen = {}

        def _spy(cmd, **kwargs):
            if kwargs.get("env") is not None:
                seen["env"] = kwargs["env"]
                seen["inherit"] = kwargs["env"].get("SECAUDIT_PLUGIN_ISOLATED")
            raise OSError("stop here")

        cfg = C.Config({
            "paths": {"work": str(self.work_root)},
            "plugins": {"inherit_env": True},
            "analyzers": {"ghidra": {"enabled": True, "analyst_mode": True,
                                     "binary": str(self.fake_bin), "timeout_sec": 60}},
        })
        with mock.patch.dict(os.environ, {DN.EXPERIMENTAL_ENV: "1"}), \
                mock.patch.object(C, "run_bounded", side_effect=_spy):
            try:
                DN.scan_ghidra(self.apk, cfg=cfg, workdir=self.work)
            except C.StageUnavailable:
                pass
        # inherit_env=true in the caller's cfg means the child inherits the
        # process environment (still credential-stripped, still carrying the
        # isolation marker) - proving the cfg reached the child.
        self.assertIn("env", seen)
        self.assertEqual(seen.get("inherit"), "1")

    def test_run_plugin_end_to_end(self):
        manifests = PR.discover()
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            res = PR.run_plugin(manifests["ghidra"], apk=self.apk, cfg=self.cfg, workdir=self.work)
        self.assertEqual(res["status"], "ok", res)
        art = self.work / "findings.ghidra.json"
        self.assertTrue(art.is_file())
        doc = C.read_json(art)
        self.assertTrue(doc["findings"])
        for f in doc["findings"]:
            self.assertEqual(f["confidence"], "potential")

    def test_run_plugin_maps_all_libs_error_and_corrupt_output(self):
        manifests = PR.discover()
        m = manifests["ghidra"]

        crash_bin = self.root / "crash-ghidra"
        crash_bin.write_text("#!/bin/sh\necho 'headless error' >&2\nexit 2\n", encoding="utf-8")
        crash_bin.chmod(0o755)
        cfg_crash = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"ghidra": {"enabled": True, "analyst_mode": True,
                                     "binary": str(crash_bin), "timeout_sec": 30}},
        })
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            res_err = PR.run_plugin(m, apk=self.apk, cfg=cfg_crash, workdir=self.work)
        self.assertEqual(res_err["status"], "error")
        self.assertEqual(res_err["returncode"], 1)

        corrupt_bin = self.root / "corrupt-ghidra"
        corrupt_bin.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "args = sys.argv[1:]\n"
            "out = args[args.index('SecAuditExports.py') + 1]\n"
            "open(out, 'w').write('{corrupt')\n",
            encoding="utf-8",
        )
        corrupt_bin.chmod(0o755)
        cfg_corrupt = C.Config({
            "paths": {"work": str(self.work_root)},
            "analyzers": {"ghidra": {"enabled": True, "analyst_mode": True,
                                     "binary": str(corrupt_bin), "timeout_sec": 30}},
        })
        with mock.patch.dict(os.environ, {PR.EXPERIMENTAL_ENV: "1"}):
            res_bad = PR.run_plugin(m, apk=self.apk, cfg=cfg_corrupt, workdir=self.work)
        self.assertEqual(res_bad["status"], "error")
