"""Tests for the uniform stage contract and the declarative pipeline registry (F4)."""
from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT), str(ROOT / "audit")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import audit as AUD  # noqa: E402
from lib import common as C  # noqa: E402
from lib import pipeline as PL  # noqa: E402


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.old_cfg = C.CONFIG.copy() if isinstance(C.CONFIG, C.Config) else dict(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir(parents=True)
        self.cfg = C.Config({
            "paths": {"work": str(self.work), "reports": str(self.root / "reports")},
        })

    def tearDown(self):
        C.CONFIG = C.Config(self.old_cfg)
        self.td.cleanup()

    def _apk(self, name: str = "app.apk") -> Path:
        apk = self.root / name
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", name.encode())
        return apk

    def _cfg_file(self) -> Path:
        """A config file pointing every path at the test's temporary work dir."""
        cfg_file = self.root / "cfg.json"
        cfg_file.write_text(json.dumps({
            "paths": {"work": str(self.work), "reports": str(self.root / "reports")},
            "mobsf": {"enabled": False},
        }), encoding="utf-8")
        return cfg_file

    def _wd_for(self, apk: Path, pkg: str) -> Path:
        wd = self.work / C.slugify(pkg)
        wd.mkdir(parents=True, exist_ok=True)
        (wd / "apk.path").write_text(str(apk.resolve()), encoding="utf-8")
        C.update_work_index(apk, wd, cfg=self.cfg)
        return wd


class TestStageRegistry(_Tmp):
    """The registry is the single source of stage metadata `all` consults."""

    def test_core_pipeline_order_matches_the_documented_run_order(self):
        self.assertEqual(
            [s.name for s in PL.CORE_STAGES],
            ["inventory", "static", "apkid", "sca", "sbom",
             "osv_scanner", "mobsf", "dynamic", "report"],
        )

    def test_platform_support_is_data_not_a_hand_wired_branch(self):
        for android_only in ("apkid", "sca"):
            spec = PL.stage_spec(android_only)
            self.assertTrue(spec.supports("android"))
            self.assertFalse(spec.supports("ios"), android_only)
            self.assertTrue(spec.supports("auto"))
        for both in ("inventory", "static", "sbom", "mobsf"):
            spec = PL.stage_spec(both)
            self.assertTrue(spec.supports("ios"), both)
            self.assertTrue(spec.supports("android"), both)

    def test_service_lock_device_and_with_dynamic_are_declared(self):
        self.assertTrue(PL.stage_spec("mobsf").service_lock)
        self.assertTrue(PL.stage_spec("dynamic").service_lock)
        self.assertTrue(PL.stage_spec("dynamic").device)
        self.assertTrue(PL.stage_spec("dynamic").with_dynamic)
        self.assertFalse(PL.stage_spec("static").service_lock)
        self.assertFalse(PL.stage_spec("report").with_dynamic)

    def test_build_pipeline_splices_optional_analyzers_before_mobsf(self):
        stages = PL.build_pipeline(["syft", "rizin", "mobsf", "osv_scanner"])
        names = [s.name for s in stages]
        self.assertEqual(
            names,
            ["inventory", "static", "apkid", "sca", "sbom", "osv_scanner",
             "rizin", "syft", "mobsf", "dynamic", "report"],
        )
        # A plugin that already owns a core slot is not duplicated.
        self.assertEqual(names.count("osv_scanner"), 1)
        self.assertEqual(names.count("mobsf"), 1)

    def test_build_pipeline_honours_manifest_platforms(self):
        # A plugin's iOS support comes from its manifest, never from a default
        # that quietly lets Android-only analyzers run against .ipa targets.
        manifests = {
            "osv_scanner": {"name": "osv_scanner", "stage": "osv_scanner",
                            "platforms": ["android", "ios"]},
            "rizin": {"name": "rizin", "stage": "rizin"},
        }
        stages = PL.build_pipeline(["rizin", "osv_scanner"], manifests)
        by_name = {spec.name: spec for spec in stages}
        self.assertTrue(by_name["osv_scanner"].supports("ios"))
        self.assertFalse(by_name["rizin"].supports("ios"))
        self.assertTrue(by_name["rizin"].supports("android"))
        # A bare name (no manifest) is Android-only, not Android+iOS.
        bare = PL.build_pipeline(["exodus"])
        self.assertFalse({s.name: s for s in bare}["exodus"].supports("ios"))

    def test_skip_keys_and_the_plugins_pseudo_skip(self):
        self.assertFalse(PL.is_skipped(PL.stage_spec("report"), ["apkid"]))
        self.assertTrue(PL.is_skipped(PL.stage_spec("mobsf"), ["mobsf"]))
        plugin = PL.plugin_spec({"name": "rizin"})
        self.assertTrue(PL.is_skipped(plugin, ["rizin"]))
        self.assertTrue(PL.is_skipped(plugin, ["plugins"]))
        self.assertFalse(PL.is_skipped(PL.stage_spec("report"), ["plugins"]))

    def test_plugin_spec_reads_platforms_from_the_manifest(self):
        both = PL.plugin_spec({"name": "syft", "stage": "syft", "platforms": ["android", "ios"]})
        self.assertEqual(both.manifest_stage(), "syft")
        self.assertTrue(both.supports("ios"))
        android_only = PL.plugin_spec({"name": "rizin"})
        self.assertFalse(android_only.supports("ios"))

    def test_serves_target_routes_by_suffix_and_platform_flag(self):
        osv = PL.plugin_spec({"name": "osv_scanner", "platforms": ["android", "ios"]})
        apk = self._apk()
        self.assertTrue(PL.serves_target(PL.stage_spec("sbom"), apk, "auto"))
        self.assertTrue(PL.serves_target(osv, apk, "auto"))
        # --platform ios forces the iOS route even for an .apk target.
        self.assertFalse(PL.serves_target(PL.stage_spec("apkid"), apk, "ios"))
        self.assertTrue(PL.serves_target(PL.stage_spec("apkid"), apk, "android"))
        ipa = self.root / "app.ipa"
        ipa.write_bytes(b"PK\x03\x04ipa")
        self.assertFalse(PL.serves_target(PL.stage_spec("apkid"), ipa, "auto"))
        self.assertTrue(PL.serves_target(PL.stage_spec("sbom"), ipa, "auto"))
        self.assertTrue(PL.serves_target(osv, ipa, "auto"))
        self.assertFalse(PL.serves_target(PL.plugin_spec({"name": "rizin"}), ipa, "auto"))


class TestRunStageContract(_Tmp):
    """`run_stage` is the one place a stage outcome becomes a manifest entry."""

    def test_success_passes_the_result_to_on_ok_and_returns_none(self):
        wd = self.work / "com.example.ok"
        seen = {}

        def _run():
            return {"package": "com.example.ok", "sha256": "a" * 64}

        def _on_ok(res, started):
            seen["res"] = res
            seen["started"] = started
            # The failure contract is uniform; the success entry stays the
            # stage's own because only it knows its artefacts.
            PL.record_stage_run(wd, "sbom", status="ok", started=started, cfg=self.cfg,
                                artefacts=["sbom.cdx.json"])

        rc = PL.run_stage(PL.stage_spec("sbom"), workdir=wd, cfg=self.cfg,
                          strict=False, run=_run, on_ok=_on_ok)
        self.assertIsNone(rc)
        self.assertEqual(seen["res"]["package"], "com.example.ok")
        self.assertGreaterEqual(seen["started"], 0.0)
        manifest = C.load_run_manifest(wd)
        self.assertEqual(manifest["sbom"]["status"], "ok")

    def test_failure_paths_are_recorded_without_a_callback(self):
        # Uniformity of the error contract: no stage has to remember to log it.
        wd = self.work / "com.example.no_callback"
        rc = PL.run_stage(PL.stage_spec("sbom"), workdir=wd, cfg=self.cfg, strict=True,
                          run=lambda: (_ for _ in ()).throw(C.StageUnavailable("no tool")))
        self.assertEqual(rc, 2)
        self.assertEqual(C.load_run_manifest(wd)["sbom"]["status"], "not_run")

    def test_stage_unavailable_is_not_run_and_strict_two(self):
        wd = self.work / "com.example.unavailable"
        for strict, expected in ((False, None), (True, 2)):
            with self.subTest(strict=strict):
                (wd / "sbom.status.json").unlink(missing_ok=True)
                rc = PL.run_stage(
                    PL.stage_spec("sbom"), workdir=wd, cfg=self.cfg, strict=strict,
                    run=lambda: (_ for _ in ()).throw(C.StageUnavailable("no spdx tool")),
                )
                self.assertEqual(rc, expected)
                entry = C.load_run_manifest(wd)["sbom"]
                self.assertEqual(entry["status"], "not_run")
                self.assertEqual(entry["reason"], "no spdx tool")

    def test_failure_is_error_with_a_redacted_reason_and_strict_two(self):
        wd = self.work / "com.example.failure"
        token = "ghp_" + "A" * 30
        with mock.patch.object(C, "warn") as warn:
            rc = PL.run_stage(
                PL.stage_spec("sbom"), workdir=wd, cfg=self.cfg, strict=True,
                run=lambda: (_ for _ in ()).throw(RuntimeError(f"leaked {token}")),
            )
        self.assertEqual(rc, 2)
        entry = C.load_run_manifest(wd)["sbom"]
        self.assertEqual(entry["status"], "error")
        self.assertIn("[REDACTED]", entry["reason"])
        self.assertNotIn("A" * 30, entry["reason"])
        self.assertTrue(warn.called)

    def test_workdir_callable_is_resolved_after_the_run(self):
        # inventory discovers the package while it runs: recording must land in
        # the resolved directory, not in the pre-run APK-stem fallback.
        apk = self._apk("loot.apk")
        calls = []

        def wd() -> Path:
            calls.append(1)
            return self._wd_for(apk, "com.example.loot")

        def _run():
            return {"package": "com.example.loot", "sha256": "b" * 64}

        rc = PL.run_stage(PL.stage_spec("inventory"), workdir=wd, cfg=self.cfg,
                          strict=False, run=_run,
                          on_ok=lambda _res, started: PL.record_stage_run(
                              wd(), "inventory", status="ok", started=started, cfg=self.cfg,
                              artefacts=["inventory.json"]))
        self.assertIsNone(rc)
        self.assertEqual(len(calls), 1, "resolved once, after the stage ran")
        manifest = C.load_run_manifest(self.work / "com.example.loot")
        self.assertEqual(manifest["inventory"]["status"], "ok")

    def test_sbom_not_run_is_a_strict_failure_like_every_other_stage(self):
        # Before the uniform contract, sbom's not_run path quietly returned 0
        # even under --strict, contrary to the documented mapping (README:
        # "--strict exits 2 when a stage cannot run at all").
        apk = self._apk()
        fake = type("Sb", (), {"export_sbom": staticmethod(
            lambda *_a, **_kw: (_ for _ in ()).throw(C.StageUnavailable("no spdx tool")))})
        with mock.patch.object(C, "err"):
            rc = AUD._run_sbom_stage(fake, apk, cfg=self.cfg, strict=True)
        self.assertEqual(rc, 2)
        entry = C.load_run_manifest(C.workdir_for(apk, cfg=self.cfg))["sbom"]
        self.assertEqual(entry["status"], "not_run")
        self.assertEqual(entry["reason"], "no spdx tool")

    def test_every_wrapper_uses_the_uniform_contract(self):
        """No wrapper may re-implement the error contract by hand."""
        source = (ROOT / "audit" / "audit.py").read_text(encoding="utf-8")
        for wrapper in ("_run_inventory_stage", "_run_static_stage", "_run_sbom_stage",
                        "_run_apkid_stage", "_run_optional_plugin_stage",
                        "_run_osv_scanner_stage"):
            start = source.index(f"def {wrapper}(")
            end = source.index("\ndef ", start + 1)
            body = source[start:end]
            self.assertNotIn("except C.StageUnavailable", body,
                             f"{wrapper} must delegate to the uniform contract")
            # Either it calls the contract itself, or it delegates to a wrapper
            # that does (osv_scanner forwards to the generic plugin stage).
            self.assertTrue("PL.run_" in body or "_run_optional_plugin_stage" in body,
                            f"{wrapper} must go through lib/pipeline.py")

    def test_osv_scanner_is_dispatched_through_its_own_wrapper_in_all(self):
        # The registry slot and the dispatch must agree: osv_scanner runs via
        # _run_osv_scanner_stage, not silently through the generic plugin stage.
        apk = self._apk("dispatch.apk")
        self._wd_for(apk, "com.example.dispatch")
        manifests = {"osv_scanner": {"name": "osv_scanner", "stage": "osv_scanner",
                                     "enabled": True,
                                     "artefact": "findings.osv_scanner.json"}}
        osv_calls: list[str] = []
        generic_calls: list[str] = []

        def _fake_osv(plugin_runner, apk, **kwargs):
            osv_calls.append(str(kwargs.get("manifest", {}).get("name")))
            return None

        def _fake_generic(plugin_runner, apk, **kwargs):
            generic_calls.append(str(kwargs.get("manifest", {}).get("name")))
            return None

        with mock.patch.object(AUD, "_run_osv_scanner_stage", _fake_osv), \
             mock.patch.object(AUD, "_run_optional_plugin_stage", _fake_generic), \
             mock.patch("lib.plugins.runner.discover", return_value=manifests), \
             mock.patch("lib.report.run", return_value=0), \
             mock.patch("lib.plugins.runner.is_enabled", return_value=True):
            AUD.main(["all", "--apk", str(apk), "--config", str(self._cfg_file()),
                      "--skip", "inventory", "--skip", "static", "--skip", "sca",
                      "--skip", "sbom", "--skip", "apkid", "--skip", "mobsf",
                      "--skip", "report"])
        self.assertEqual(osv_calls, ["osv_scanner"])
        self.assertEqual(generic_calls, [], "osv_scanner must not use the generic plugin stage")

    def test_osv_scanner_stays_its_own_wrapper(self):
        # osv_scanner owns a core slot with a named wrapper; renaming that
        # function must fail loudly rather than silently reroute the stage.
        spec = PL.stage_spec("osv_scanner")
        self.assertEqual(spec.wrapper, "_run_osv_scanner_stage")
        self.assertTrue(callable(getattr(AUD, spec.wrapper, None)))
        # Its body must not re-implement the contract either: it delegates.
        src = (ROOT / "audit" / "audit.py").read_text(encoding="utf-8")
        start = src.index("def _run_osv_scanner_stage(")
        body = src[start:src.index("\ndef ", start + 1)]
        self.assertNotIn("except C.StageUnavailable", body)
        self.assertIn("_run_optional_plugin_stage", body)


class TestRunPluginStageContract(_Tmp):
    """The plugin host's status vocabulary and the core contract stay one thing."""

    def test_ok_and_ran_no_findings_succeed(self):
        wd = self.work / "com.example.plugin"
        seen = []

        def _on_ok(res, started):
            seen.append(res["status"])
            PL.record_stage_run(wd, "exodus", status="ok", started=started, cfg=self.cfg,
                                artefacts=["findings.exodus.json"])

        for status in ("ok", "ran_no_findings"):
            with self.subTest(status=status):
                (wd / "exodus.status.json").unlink(missing_ok=True)
                rc = PL.run_plugin_stage(PL.plugin_spec({"name": "exodus"}), workdir=wd,
                                         cfg=self.cfg, strict=True,
                                         run=lambda: {"status": status, "findings": 3},
                                         on_ok=_on_ok)
                self.assertIsNone(rc)
                self.assertEqual(C.load_run_manifest(wd)["exodus"]["status"], "ok")
        self.assertEqual(seen, ["ok", "ran_no_findings"])

    def test_not_run_is_recorded_and_never_a_strict_failure(self):
        wd = self.work / "com.example.plugin"
        rc = PL.run_plugin_stage(PL.plugin_spec({"name": "exodus"}), workdir=wd,
                                 cfg=self.cfg, strict=True,
                                 run=lambda: {"status": "not_run", "reason": "disabled by config"})
        self.assertIsNone(rc)
        entry = C.load_run_manifest(wd)["exodus"]
        self.assertEqual(entry["status"], "not_run")
        self.assertEqual(entry["reason"], "disabled by config")

    def test_erroneous_status_kinds_are_recorded_verbatim_and_are_strict_failures(self):
        wd = self.work / "com.example.plugin"
        for status in ("unavailable", "error", "timeout", "denied_network"):
            with self.subTest(status=status):
                (wd / "exodus.status.json").unlink(missing_ok=True)
                rc = PL.run_plugin_stage(PL.plugin_spec({"name": "exodus"}), workdir=wd,
                                         cfg=self.cfg, strict=True,
                                         run=lambda: {"status": status, "reason": f"{status} reason"})
                self.assertEqual(rc, 2)
                entry = C.load_run_manifest(wd)["exodus"]
                self.assertEqual(entry["status"], status)

    def test_stage_unavailable_resolves_the_callable_workdir(self):
        # Every plugin wrapper passes a callable workdir: the not_run entry must
        # land in the resolved directory, not crash on Path(<function>).
        wd = self.work / "com.example.lazy"
        resolved = {"n": 0}

        def _wd() -> Path:
            resolved["n"] += 1
            return wd

        with mock.patch.object(C, "err"):
            rc = PL.run_plugin_stage(
                PL.plugin_spec({"name": "exodus"}), workdir=_wd, cfg=self.cfg, strict=True,
                run=lambda: (_ for _ in ()).throw(C.StageUnavailable("no binary")),
            )
        self.assertEqual(rc, 2)
        self.assertEqual(C.load_run_manifest(wd)["exodus"]["status"], "not_run")
        self.assertGreaterEqual(resolved["n"], 1)

    def test_a_raising_runner_is_an_error_not_a_crash(self):
        wd = self.work / "com.example.plugin"
        with mock.patch.object(C, "warn"):
            rc = PL.run_plugin_stage(PL.plugin_spec({"name": "exodus"}), workdir=wd,
                                     cfg=self.cfg, strict=True,
                                     run=lambda: (_ for _ in ()).throw(ValueError("boom")))
        self.assertEqual(rc, 2)
        self.assertEqual(C.load_run_manifest(wd)["exodus"]["status"], "error")

    def test_stage_unavailable_from_a_runner_is_not_run(self):
        wd = self.work / "com.example.plugin"
        with mock.patch.object(C, "err"):
            rc = PL.run_plugin_stage(
                PL.plugin_spec({"name": "exodus"}), workdir=wd, cfg=self.cfg, strict=True,
                run=lambda: (_ for _ in ()).throw(C.StageUnavailable("no binary")),
            )
        self.assertEqual(rc, 2)
        self.assertEqual(C.load_run_manifest(wd)["exodus"]["status"], "not_run")

    def test_network_isolation_posture_is_persisted_when_the_child_launched(self):
        # A denied-network child that reached the launch step carries its
        # namespace posture on the result; the contract must persist it into
        # the stage marker (and so into run_manifest.json), not just log it.
        wd = self.work / "com.example.plugin"

        def _on_ok(res, started):
            PL.record_stage_run(wd, "exodus", status=str(res["status"]),
                                started=started, cfg=self.cfg,
                                artefacts=["findings.exodus.json"],
                                network_isolation=res.get("network_isolation"))

        for status in ("ok", "ran_no_findings", "timeout", "error", "unavailable"):
            with self.subTest(status=status):
                (wd / "exodus.status.json").unlink(missing_ok=True)
                rc = PL.run_plugin_stage(
                    PL.plugin_spec({"name": "exodus"}), workdir=wd, cfg=self.cfg,
                    strict=False,
                    run=lambda: {"status": status, "reason": "whatever",
                                 "network_isolation": "convention-only"},
                    on_ok=_on_ok)
                self.assertIsNone(rc)
                entry = C.load_run_manifest(wd)["exodus"]
                self.assertEqual(entry["status"], status)
                self.assertEqual(entry["network_isolation"], "convention-only")

    def test_no_network_isolation_posture_when_the_child_never_launched(self):
        wd = self.work / "com.example.plugin"
        for status in ("not_run", "denied_network"):
            with self.subTest(status=status):
                (wd / "exodus.status.json").unlink(missing_ok=True)
                rc = PL.run_plugin_stage(
                    PL.plugin_spec({"name": "exodus"}), workdir=wd, cfg=self.cfg,
                    strict=False,
                    run=lambda: {"status": status, "reason": "no child"})
                self.assertIsNone(rc)
                entry = C.load_run_manifest(wd)["exodus"]
                self.assertNotIn("network_isolation", entry)

    def test_non_plugin_stage_markers_gain_no_network_isolation_key(self):
        wd = self.work / "com.example.plain"
        PL.record_stage_run(wd, "inventory", status="ok", started=time.monotonic(),
                            cfg=self.cfg, artefacts=["inventory.json"])
        marker = json.loads((wd / "inventory.status.json").read_text(encoding="utf-8"))
        self.assertNotIn("network_isolation", marker)
        PL.record_stage_run(wd, "sbom", status="ok", started=time.monotonic(),
                            cfg=self.cfg, artefacts=["sbom.cdx.json"],
                            network_isolation="netns")
        marker = json.loads((wd / "sbom.status.json").read_text(encoding="utf-8"))
        self.assertEqual(marker["network_isolation"], "netns")


class TestBatchStageContract(_Tmp):
    """`run_batch_stage` records per target and prefers an explicit failure."""

    def _run(self, fn):
        return PL.run_batch_stage(
            PL.stage_spec("mobsf"),
            cfg=self.cfg,
            strict=False,
            targets=list(self.apks),
            run=fn,
            rule=PL.MOBSF_RULE,
            started=0.0,
        )

    def setUp(self):
        super().setUp()
        # mobsf enabled, as in every real run that gets past the config gate.
        self.cfg.setdefault("mobsf", {})["enabled"] = True
        self.apks = [self._apk(f"app{i}.apk") for i in range(2)]
        self.wds = [self._wd_for(a, f"com.example.app{i}") for i, a in enumerate(self.apks)]

    def _write(self, wd: Path, name: str, doc) -> Path:
        p = wd / name
        C.write_json(p, doc)
        return p

    def test_fresh_artefacts_record_ok_for_every_target(self):
        def fn(paths, included):
            for entry in included:
                self._write(entry.workdir, "mobsf.json", {"findings": [], "generated_at": C.now_iso()})
            return 0

        rc, err_rc = self._run(fn)
        self.assertEqual((rc, err_rc), (0, None))
        for wd in self.wds:
            self.assertEqual(C.load_run_manifest(wd)["mobsf"]["status"], "ok")

    def test_tool_versions_are_recorded_on_ok_markers_only(self):
        # Engine provenance (e.g. the MobSF image reference and image ID)
        # lands on the markers that say a target was scanned; an error or
        # not_run claims no engine.
        facts = {"mobsf_image": "repo@sha256:" + "ab" * 32,
                 "mobsf_image_id": "sha256:" + "cd" * 64}

        def ok_fn(paths, included):
            for entry in included:
                self._write(entry.workdir, "mobsf.json", {"findings": [], "generated_at": C.now_iso()})
            return 0

        rc, err_rc = PL.run_batch_stage(
            PL.stage_spec("mobsf"), cfg=self.cfg, strict=False,
            targets=list(self.apks), run=ok_fn, rule=PL.MOBSF_RULE, started=0.0,
            tool_versions=facts,
        )
        self.assertEqual((rc, err_rc), (0, None))
        for wd in self.wds:
            self.assertEqual(C.load_run_manifest(wd)["mobsf"]["tool_versions"], facts)

        rc, _err = PL.run_batch_stage(
            PL.stage_spec("mobsf"), cfg=self.cfg, strict=False,
            targets=[self.apks[0]], run=lambda paths, included: 1,
            rule=PL.MOBSF_RULE, started=0.0,
            tool_versions=facts,
        )
        entry = C.load_run_manifest(self.wds[0])["mobsf"]
        self.assertEqual(entry["status"], "error")
        self.assertNotIn("tool_versions", entry)

    def test_single_target_rc_failure_is_error_even_with_a_fresh_artefact(self):
        # The single-target rule: with one target there is no other artefact to
        # blame, so a non-zero return code alone marks the run failed.
        def fn(paths, included):
            self._write(included[0].workdir, "mobsf.json", {"findings": [], "generated_at": C.now_iso()})
            return 1

        rc, err_rc = PL.run_batch_stage(
            PL.stage_spec("mobsf"), cfg=self.cfg, strict=False,
            targets=[self.apks[0]], run=fn, rule=PL.MOBSF_RULE, started=0.0,
        )
        self.assertEqual((rc, err_rc), (1, None))
        entry = C.load_run_manifest(self.wds[0])["mobsf"]
        self.assertEqual(entry["status"], "error")
        self.assertEqual(entry["reason"], "MobSF scan failed or unreachable")

    def test_batch_marks_only_the_targets_that_wrote_nothing(self):
        # A driver that declares its failures partitions the batch exactly:
        # the target it names is recorded with the declared reason (even with a
        # stale artefact), the target it does not name may still read ok.
        self._write(self.wds[1], "mobsf.json", {"findings": [], "stale": True})

        def fn(paths, included):
            self._write(included[0].workdir, "mobsf.json", {"findings": [], "generated_at": C.now_iso()})
            raise C.StageFailure("one scan failed",
                                 failures={str(self.apks[1]): "MobSF API unreachable"}, rc=1)

        rc, err_rc = self._run(fn)
        self.assertEqual((rc, err_rc), (1, None))
        self.assertEqual(C.load_run_manifest(self.wds[0])["mobsf"]["status"], "ok")
        entry = C.load_run_manifest(self.wds[1])["mobsf"]
        self.assertEqual(entry["status"], "error")
        self.assertEqual(entry["reason"], "MobSF API unreachable")

    def test_batch_rc_failure_without_naming_marks_every_included_target_error(self):
        # A stage-level non-zero rc with no target named means "at least one
        # target failed and none was named": the driver cannot vouch for any
        # target, and a fresh artefact no longer proves success (the dynamic
        # driver persists findings.json even when instrumentation crashed).
        # Every included target is recorded as failed and rc still propagates.
        def fn(paths, included):
            for entry in included:
                self._write(entry.workdir, "mobsf.json", {"findings": [], "generated_at": C.now_iso()})
            return 1

        with mock.patch.object(C, "warn") as warn:
            rc, err_rc = self._run(fn)
        self.assertEqual((rc, err_rc), (1, None))
        for wd in self.wds:
            entry = C.load_run_manifest(wd)["mobsf"]
            self.assertEqual(entry["status"], "error")
            self.assertEqual(entry["reason"], "MobSF scan failed or unreachable")
        self.assertTrue(warn.called, "the anonymous-failure fallback is announced")

    def test_driver_raised_stage_failure_names_exactly_the_failed_targets(self):
        # The preferred signal: a driver that both writes fresh artefacts and
        # raises StageFailure partitioning the batch - the named target errors,
        # the unnamed one keeps its ok.
        def fn(paths, included):
            for entry in included:
                self._write(entry.workdir, "mobsf.json", {"findings": [], "generated_at": C.now_iso()})
            raise C.StageFailure("one upload failed",
                                 failures={str(self.apks[1]): "upload rejected"}, rc=1)

        rc, err_rc = self._run(fn)
        self.assertEqual((rc, err_rc), (1, None))
        self.assertEqual(C.load_run_manifest(self.wds[0])["mobsf"]["status"], "ok")
        entry = C.load_run_manifest(self.wds[1])["mobsf"]
        self.assertEqual(entry["status"], "error")
        self.assertEqual(entry["reason"], "upload rejected")

    def test_declared_failure_matching_no_scanned_target_marks_every_target_error(self):
        # A driver bug the orchestrator must not pay for: declarations keyed by
        # a path that is not a scanned target match nothing, so the driver
        # vouched for nothing - every included target is recorded error and the
        # mismatch is warned about, instead of the unmatched key letting fresh
        # artefacts read as a completed run.
        def fn(paths, included):
            for entry in included:
                self._write(entry.workdir, "mobsf.json", {"findings": [], "generated_at": C.now_iso()})
            raise C.StageFailure("upload rejected",
                                 failures={"/not/a/scanned/target.apk": "upload rejected"}, rc=1)

        with mock.patch.object(C, "warn") as warn:
            rc, err_rc = self._run(fn)
        self.assertEqual((rc, err_rc), (1, None))
        for wd in self.wds:
            entry = C.load_run_manifest(wd)["mobsf"]
            self.assertEqual(entry["status"], "error")
            self.assertEqual(entry["reason"], "MobSF scan failed or unreachable")
        self.assertTrue(
            any("not a scanned target" in str(c.args[0] if c.args else "") for c in warn.call_args_list),
            "the unmatched declared key is surfaced, not swallowed",
        )

    def test_unchanged_artefact_is_error_not_a_silent_ok(self):
        self._write(self.wds[0], "mobsf.json", {"findings": [], "generated_at": "2020-01-01T00:00:00+0000"})

        rc, _err = PL.run_batch_stage(
            PL.stage_spec("mobsf"), cfg=self.cfg, strict=False,
            targets=[self.apks[0]], rule=PL.MOBSF_RULE, started=0.0,
            run=lambda paths, included: 0,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(C.load_run_manifest(self.wds[0])["mobsf"]["status"], "error")

    def test_sca_unreadable_report_records_error_not_ok(self):
        # A truncated/half-written dependency-check report is a scan failure,
        # not partial coverage: the fresh sca.json's self-declared
        # "unreadable report" state takes the error path ahead of the
        # partial marker, so a corrupt run can never read as a clean ok
        # with 0 findings (the false-absence the §1.1 row would show).
        def fn(paths, included):
            for entry in included:
                self._write(entry.workdir, "sca.json", {
                    "findings": [], "dependencies": [], "generated_at": C.now_iso(),
                    "db_state": "unreadable report: Expecting property name "
                                "enclosed in double quotes; osv: not run (offline/disabled)",
                })
            return 0

        rc, err_rc = PL.run_batch_stage(
            PL.stage_spec("sca"), cfg=self.cfg, strict=False,
            targets=list(self.apks), run=fn, rule=PL.SCA_RULE, started=0.0,
        )
        self.assertEqual((rc, err_rc), (0, None))
        for wd in self.wds:
            entry = C.load_run_manifest(wd)["sca"]
            self.assertEqual(entry["status"], "error")
            self.assertEqual(entry["reason"], "SCA failed or produced no fresh report")

    def test_sca_scan_with_no_identified_dependencies_records_partial_not_ok(self):
        # A dependency-check report whose every dependency lacks package
        # identifiers means the CVE matching did no work: the fresh sca.json
        # records "partial" with the db_state's own reason instead of a clean
        # "ok" that would read as "no vulnerable libraries bundled".
        def fn(paths, included):
            for entry in included:
                self._write(entry.workdir, "sca.json", {
                    "findings": [], "dependencies": [], "generated_at": C.now_iso(),
                    "db_state": "0/1 dependencies carry package identifiers; "
                                "osv: not run (offline/disabled)",
                })
            return 0

        rc, err_rc = PL.run_batch_stage(
            PL.stage_spec("sca"), cfg=self.cfg, strict=False,
            targets=list(self.apks), run=fn, rule=PL.SCA_RULE, started=0.0,
        )
        self.assertEqual((rc, err_rc), (0, None))
        for wd in self.wds:
            entry = C.load_run_manifest(wd)["sca"]
            self.assertEqual(entry["status"], "partial")
            self.assertEqual(
                entry["reason"],
                "dependency-check found no package identifiers "
                "(0/1 dependencies carry package identifiers)")
        # A fully usable db_state still records ok.
        def fn_ok(paths, included):
            for entry in included:
                self._write(entry.workdir, "sca.json", {
                    "findings": [], "dependencies": [], "generated_at": C.now_iso(),
                    "db_state": "2/2 dependencies carry package identifiers",
                })
            return 0

        PL.run_batch_stage(
            PL.stage_spec("sca"), cfg=self.cfg, strict=False,
            targets=list(self.apks), run=fn_ok, rule=PL.SCA_RULE, started=0.0,
        )
        for wd in self.wds:
            self.assertEqual(C.load_run_manifest(wd)["sca"]["status"], "ok")

    def test_config_gated_stage_is_not_run_not_error(self):
        self._write(self.wds[0], "mobsf.json", {"findings": [], "stale": True})
        cfg = C.Config({"paths": self.cfg["paths"], "mobsf": {"enabled": False}})
        rc, _err = PL.run_batch_stage(
            PL.stage_spec("mobsf"), cfg=cfg, strict=False,
            targets=[self.apks[0]], rule=PL.MOBSF_RULE, started=0.0,
            run=lambda paths, included: 0,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(C.load_run_manifest(self.wds[0])["mobsf"]["status"], "not_run")

    def test_explicit_stage_failure_beats_the_artefact_cross_check(self):
        def fn(paths, included):
            # A module that declares the failure *and* leaves a stale-looking
            # artefact: the declaration wins, and the disagreement is warned.
            self._write(included[0].workdir, "mobsf.json", {"findings": [], "stale": True})
            raise C.StageFailure("unreachable",
                                 failures={str(self.apks[0]): "MobSF API unreachable"},
                                 rc=1)

        with mock.patch.object(C, "warn") as warn:
            rc, err_rc = PL.run_batch_stage(
                PL.stage_spec("mobsf"), cfg=self.cfg, strict=False,
                targets=[self.apks[0]], rule=PL.MOBSF_RULE,
                # A realistic start: started=0.0 makes every run "exceed" the
                # runtime budget on a long-uptime host, so a budget warning
                # masked the assertion below on everything but a fresh
                # machine (a CI runner is young enough to expose it).
                started=time.monotonic(), run=fn,
            )
        self.assertEqual((rc, err_rc), (1, None))
        entry = C.load_run_manifest(self.wds[0])["mobsf"]
        self.assertEqual(entry["status"], "error")
        self.assertEqual(entry["reason"], "MobSF API unreachable")
        self.assertTrue(any("wrote a fresh artefact" in str(c.args)
                            for c in warn.call_args_list),
                        "the fresh-artefact disagreement is announced")

    def test_stage_failure_partition_matches_the_targets_it_names(self):
        def fn(paths, included):
            self._write(included[0].workdir, "mobsf.json", {"findings": [], "generated_at": C.now_iso()})
            raise C.StageFailure("one upload failed",
                                 failures={str(self.apks[1]): "upload rejected"}, rc=1)

        rc, err_rc = self._run(fn)
        self.assertEqual((rc, err_rc), (1, None))
        self.assertEqual(C.load_run_manifest(self.wds[0])["mobsf"]["status"], "ok")
        entry = C.load_run_manifest(self.wds[1])["mobsf"]
        self.assertEqual(entry["status"], "error")
        self.assertEqual(entry["reason"], "upload rejected")

    def test_selected_target_is_not_run_and_strict_two(self):
        def _select(entry: PL.BatchTarget) -> tuple[bool, str | None]:
            if entry.target == self.apks[0]:
                return False, "first.apk refused"
            return True, None

        with mock.patch.object(C, "warn") as warn:
            rc, err_rc = PL.run_batch_stage(
                PL.stage_spec("mobsf"), cfg=self.cfg, strict=True,
                targets=list(self.apks), rule=PL.MOBSF_RULE, started=0.0,
                run=lambda paths, included: 0, select=_select,
            )
        self.assertEqual((rc, err_rc), (0, 2))
        self.assertEqual(C.load_run_manifest(self.wds[0])["mobsf"]["status"], "not_run")
        self.assertEqual(C.load_run_manifest(self.wds[0])["mobsf"]["reason"], "first.apk refused")
        self.assertTrue(warn.called)

    def test_unresolvable_target_records_error_instead_of_crashing_the_stage(self):
        # A corrupt .aab used to abort the whole stage with a traceback.
        broken = self.root / "broken.aab"
        broken.write_bytes(b"not-a-zip")
        with self.assertRaises(zipfile.BadZipFile):
            PL.effective_target(broken, cfg=self.cfg)

        def fn(paths, included):
            return 0

        with mock.patch.object(C, "warn") as warn:
            rc, err_rc = PL.run_batch_stage(
                PL.stage_spec("sca"), cfg=self.cfg, strict=True,
                targets=[broken, self.apks[0]], rule=PL.SCA_RULE, started=0.0,
                run=fn, resolve=True,
            )
        self.assertEqual((rc, err_rc), (0, 2))
        wd = C.workdir_for(broken, cfg=self.cfg)
        self.assertEqual(C.load_run_manifest(wd)["sca"]["status"], "error")
        self.assertTrue(warn.called)

    def test_stage_unavailable_marks_every_target_not_run(self):
        def fn(paths, included):
            raise C.StageUnavailable("docker missing")

        with mock.patch.object(C, "err"):
            rc, err_rc = PL.run_batch_stage(
                PL.stage_spec("mobsf"), cfg=self.cfg, strict=True,
                targets=list(self.apks), rule=PL.MOBSF_RULE, started=0.0, run=fn,
            )
        self.assertEqual((rc, err_rc), (2, 2))
        for wd in self.wds:
            entry = C.load_run_manifest(wd)["mobsf"]
            self.assertEqual(entry["status"], "not_run")
            self.assertEqual(entry["reason"], "docker missing")

    def test_sca_rule_reads_the_artefacts_own_failure_state(self):
        # A real SCA run always rewrites sca.json, so the db_state it carries is
        # what decides the status on an otherwise-successful run - a target whose
        # artefact self-declares "no report" is an error even though the file is
        # fresh.  (On a failed run the driver now raises StageFailure naming the
        # target; an anonymous non-zero rc marks every target failed.)
        def fn(paths, included):
            self._write(included[0].workdir, "sca.json", {"db_state": "no report; osv: not run"})
            self._write(included[1].workdir, "sca.json", {"db_state": "ok; osv: not run"})
            return 0

        rc, _err = PL.run_batch_stage(
            PL.stage_spec("sca"), cfg=self.cfg, strict=False,
            targets=list(self.apks), rule=PL.SCA_RULE, started=0.0, run=fn,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(C.load_run_manifest(self.wds[0])["sca"]["status"], "error")
        self.assertEqual(C.load_run_manifest(self.wds[1])["sca"]["status"], "ok")

    def test_dynamic_rule_requires_an_existing_work_directory(self):
        def fn(paths, included):
            return 1

        rc, _err = PL.run_batch_stage(
            PL.stage_spec("dynamic"), cfg=self.cfg, strict=False,
            targets=[self.apks[0]], rule=PL.DYNAMIC_RULE, started=0.0, run=fn,
        )
        self.assertEqual(rc, 1)
        self.assertEqual(C.load_run_manifest(self.wds[0])["dynamic"]["status"], "error")


class TestMobsfEngineFactsPassthrough(_Tmp):
    """`_run_mobsf_stage` collects engine facts once, only for enabled runs."""

    def setUp(self):
        super().setUp()
        self.cfg.setdefault("mobsf", {})["enabled"] = True
        self.apks = [self._apk("app.apk")]
        self.wds = [self._wd_for(self.apks[0], "com.example.app")]

    @staticmethod
    def _mod(facts=None, error: Exception | None = None):
        """A stub mobsf module whose engine_facts is instrumented."""
        calls: list = []

        class _Mod:
            @staticmethod
            def engine_facts(cfg=None):
                calls.append(cfg)
                if error is not None:
                    raise error
                return dict(facts or {})

            @staticmethod
            def run(paths, cfg=None, deadline=None):
                # like mobsf.run(): disabled config writes nothing
                if not bool((C.as_config(cfg).get("mobsf") or {}).get("enabled", False)):
                    return 0
                for wd in (Path(C.workdir_for(p, cfg=cfg)) for p in paths):
                    C.write_json(wd / "mobsf.json",
                                 {"findings": [], "generated_at": C.now_iso()})
                return 0

        return _Mod, calls

    def test_facts_are_collected_and_recorded_on_the_ok_marker(self):
        facts = {"mobsf_image": "repo@sha256:" + "ab" * 32}
        mod, calls = self._mod(facts=facts)
        rc, err_rc = AUD._run_mobsf_stage(mod, list(self.apks), cfg=self.cfg, strict=False)
        self.assertEqual((rc, err_rc), (0, None))
        self.assertEqual([type(c) for c in calls], [type(self.cfg)],
                         "engine_facts receives the stage config")
        entry = C.load_run_manifest(self.wds[0])["mobsf"]
        self.assertEqual(entry["status"], "ok")
        self.assertEqual(entry["tool_versions"], facts)

    def test_disabled_stage_collects_no_facts(self):
        self.cfg["mobsf"]["enabled"] = False
        mod, calls = self._mod(facts={"mobsf_image": "repo"})
        rc, err_rc = AUD._run_mobsf_stage(mod, list(self.apks), cfg=self.cfg, strict=False)
        self.assertEqual((rc, err_rc), (0, None))
        self.assertEqual(calls, [], "a disabled stage claims no engine")
        entry = C.load_run_manifest(self.wds[0])["mobsf"]
        self.assertEqual(entry["status"], "not_run")
        self.assertNotIn("tool_versions", entry)

    def test_fact_collection_failure_never_fails_the_scan(self):
        mod, calls = self._mod(error=RuntimeError("docker exploded"))
        with mock.patch.object(C, "warn") as warn:
            rc, err_rc = AUD._run_mobsf_stage(mod, list(self.apks), cfg=self.cfg, strict=False)
        self.assertEqual((rc, err_rc), (0, None))
        self.assertTrue(any("engine facts" in str(c.args[0] if c.args else "")
                            for c in warn.call_args_list))
        entry = C.load_run_manifest(self.wds[0])["mobsf"]
        self.assertEqual(entry["status"], "ok")
        self.assertNotIn("tool_versions", entry)


class TestDynamicBatchWrapper(_Tmp):
    """`_run_dynamic_stage` merges each platform half's declared failures."""

    def _targets(self):
        apk = self._apk("app.apk")
        ipa = self.root / "app.ipa"
        ipa.write_bytes(b"PK\x03\x04ipa")
        wd_apk = self._wd_for(apk, "com.example.app")
        wd_ipa = self._wd_for(ipa, "com.example.iosapp")
        return apk, ipa, wd_apk, wd_ipa

    def _run(self, dyn_mod, targets, *, strict=False):
        import types

        with mock.patch("lib.ios.run_ios_dynamic", side_effect=self.ios_effect):
            return AUD._run_dynamic_stage(
                types.SimpleNamespace(run=dyn_mod), targets, pkg=None, duration=None,
                opts=None, via_proxy=False, cfg=self.cfg, strict=strict,
            )

    def test_proxy_options_are_forwarded_to_the_ios_driver_and_warned(self):
        # The iOS stage has no passive proxy implementation: the requested
        # options must be forwarded (so the runtime record can carry
        # requested-but-not-applied) and warned about, never silently dropped.
        import types

        apk, ipa, wd_apk, wd_ipa = self._targets()
        seen_kwargs = {}

        def ios_ok(paths, **kwargs):
            seen_kwargs.update(kwargs)
            out = wd_ipa / "dynamic"
            out.mkdir(parents=True, exist_ok=True)
            C.write_json(out / "findings.json", {"findings": [], "generated_at": C.now_iso()})
            return 0

        with mock.patch("lib.ios.run_ios_dynamic", side_effect=ios_ok):
            rc, err_rc = AUD._run_dynamic_stage(
                types.SimpleNamespace(run=lambda paths, **kw: 0), [ipa], pkg=None,
                duration=None, opts=None, via_proxy=True, cfg=self.cfg, strict=False,
                proxy_engine="mitmproxy",
            )
        self.assertEqual((rc, err_rc), (0, None))
        self.assertTrue(seen_kwargs.get("via_proxy"))
        self.assertEqual(seen_kwargs.get("proxy_engine"), "mitmproxy")

    def test_mixed_batch_ios_unavailable_names_ios_targets_and_keeps_android_results(self):
        apk, ipa, wd_apk, wd_ipa = self._targets()

        def android_ok(paths, **kwargs):
            out = wd_apk / "dynamic"
            out.mkdir(parents=True, exist_ok=True)
            C.write_json(out / "findings.json", {"findings": [], "generated_at": C.now_iso()})
            return 0

        self.ios_effect = C.StageUnavailable("no USB iOS device")
        rc, err_rc = self._run(android_ok, [apk, ipa])
        self.assertEqual((rc, err_rc), (1, None))
        self.assertEqual(C.load_run_manifest(wd_apk)["dynamic"]["status"], "ok")
        entry = C.load_run_manifest(wd_ipa)["dynamic"]
        self.assertEqual(entry["status"], "error")
        self.assertIn("iOS dynamic unavailable", entry["reason"])
        self.assertIn("no USB iOS device", entry["reason"])

    def test_pure_ios_unavailable_keeps_the_documented_not_run_strict_contract(self):
        _apk, ipa, _wd_apk, wd_ipa = self._targets()
        self.ios_effect = C.StageUnavailable("no USB iOS device")

        def never_run(paths, **kwargs):
            self.fail("a pure-iOS batch must not reach the Android driver")

        rc, err_rc = self._run(never_run, [ipa], strict=True)
        self.assertEqual((rc, err_rc), (2, 2))
        entry = C.load_run_manifest(wd_ipa)["dynamic"]
        self.assertEqual(entry["status"], "not_run")
        self.assertEqual(entry["reason"], "no USB iOS device")

    def test_anonymous_android_declaration_and_ios_failure_name_both_platforms(self):
        apk, ipa, wd_apk, wd_ipa = self._targets()

        def android_anonymous(paths, **kwargs):
            raise C.StageFailure("Android batch failed without naming a target",
                                 failures={}, rc=1)

        self.ios_effect = C.StageFailure(
            "iOS dynamic analysis failed for 1 target(s)",
            failures={str(ipa): "instrumentation failed: agent crashed"}, rc=1,
        )
        rc, err_rc = self._run(android_anonymous, [apk, ipa])
        self.assertEqual((rc, err_rc), (1, None))
        android_entry = C.load_run_manifest(wd_apk)["dynamic"]
        self.assertEqual(android_entry["status"], "error")
        self.assertIn("Android batch failed without naming a target", android_entry["reason"])
        ios_entry = C.load_run_manifest(wd_ipa)["dynamic"]
        self.assertEqual(ios_entry["status"], "error")
        self.assertIn("agent crashed", ios_entry["reason"])

    def test_named_android_failure_and_anonymous_ios_declaration_do_not_mask_each_other(self):
        # Each platform's declaration is tracked on its own: the Android driver
        # names its failed target, and the iOS driver's anonymous declaration
        # (no failures mapping) still names the iOS target instead of letting
        # it read ok behind the Android driver's named failure.
        apk, ipa, wd_apk, wd_ipa = self._targets()

        def android_named(paths, **kwargs):
            out = wd_apk / "dynamic"
            out.mkdir(parents=True, exist_ok=True)
            C.write_json(out / "findings.json", {"findings": [], "generated_at": C.now_iso()})
            raise C.StageFailure("dynamic analysis failed for 1 target(s)",
                                 failures={str(apk): "instrumentation failed: frida refused"},
                                 rc=1)

        self.ios_effect = C.StageFailure(
            "iOS dynamic analysis failed for 0 target(s)", failures={}, rc=1,
        )
        rc, err_rc = self._run(android_named, [apk, ipa])
        self.assertEqual((rc, err_rc), (1, None))
        android_entry = C.load_run_manifest(wd_apk)["dynamic"]
        self.assertEqual(android_entry["status"], "error")
        self.assertIn("frida refused", android_entry["reason"])
        ios_entry = C.load_run_manifest(wd_ipa)["dynamic"]
        self.assertEqual(ios_entry["status"], "error")
        self.assertEqual(
            ios_entry["reason"],
            "iOS dynamic analysis failed: iOS dynamic analysis failed for 0 target(s)",
        )

    def test_custom_hook_options_reach_both_platform_drivers(self):
        import types

        apk, ipa, wd_apk, wd_ipa = self._targets()
        seen = {}

        def android_ok(paths, **kwargs):
            seen["android"] = kwargs
            out = wd_apk / "dynamic"
            out.mkdir(parents=True, exist_ok=True)
            C.write_json(out / "findings.json", {"findings": []})
            return 0

        def ios_ok(paths, **kwargs):
            seen["ios"] = kwargs
            out = wd_ipa / "dynamic"
            out.mkdir(parents=True, exist_ok=True)
            C.write_json(out / "findings.json", {"findings": []})
            return 0

        with mock.patch("lib.ios.run_ios_dynamic", side_effect=ios_ok):
            rc, err_rc = AUD._run_dynamic_stage(
                types.SimpleNamespace(run=android_ok), [apk, ipa], pkg=None,
                duration=None, opts=None, via_proxy=False, cfg=self.cfg, strict=False,
                custom_hooks=["/tmp/x.js"],
            )
        self.assertEqual((rc, err_rc), (0, None))
        self.assertEqual(seen["android"].get("custom_hooks"), ["/tmp/x.js"])
        self.assertEqual(seen["ios"].get("custom_hooks"), ["/tmp/x.js"])

    def test_custom_hook_provenance_lands_on_the_run_manifest(self):
        # The dynamic stage's manifest entry carries the confined, hashed
        # custom-hook records read from the persisted findings document — on
        # ok and on declared-failure outcomes alike, so a failed run still
        # names the scripts it loaded.
        apk, _ipa, wd_apk, _wd_ipa = self._targets()
        provenance = [{"name": "c.js", "path": "/hooks/c.js", "sha256": "ab" * 32,
                       "bytes": 4}]

        def run_with_hooks(paths, **kwargs):
            out = wd_apk / "dynamic"
            out.mkdir(parents=True, exist_ok=True)
            C.write_json(out / "findings.json", {
                "findings": [],
                "runtime": {"custom_hooks": provenance},
            })
            return 0

        import types

        with mock.patch("lib.ios.run_ios_dynamic", side_effect=lambda *a, **k: 0):
            rc, err_rc = AUD._run_dynamic_stage(
                types.SimpleNamespace(run=run_with_hooks), [apk], pkg=None,
                duration=None, opts=None, via_proxy=False, cfg=self.cfg, strict=False,
                custom_hooks=["/hooks/c.js"],
            )
        self.assertEqual((rc, err_rc), (0, None))
        entry = C.load_run_manifest(wd_apk)["dynamic"]
        self.assertEqual(entry["status"], "ok")
        self.assertEqual(entry["custom_hooks"], provenance)

        # A declared failure keeps the provenance on the record.
        def run_fail(paths, **kwargs):
            out = wd_apk / "dynamic"
            out.mkdir(parents=True, exist_ok=True)
            C.write_json(out / "findings.json", {
                "findings": [],
                "runtime": {"custom_hooks": provenance},
            })
            raise C.StageFailure("dynamic analysis failed for 1 target(s)",
                                 failures={str(apk): "frida refused"}, rc=1)

        with mock.patch("lib.ios.run_ios_dynamic", side_effect=lambda *a, **k: 0):
            rc, err_rc = AUD._run_dynamic_stage(
                types.SimpleNamespace(run=run_fail), [apk], pkg=None,
                duration=None, opts=None, via_proxy=False, cfg=self.cfg, strict=False,
                custom_hooks=["/hooks/c.js"],
            )
        self.assertEqual((rc, err_rc), (1, None))
        failed_entry = C.load_run_manifest(wd_apk)["dynamic"]
        self.assertEqual(failed_entry["status"], "error")
        self.assertEqual(failed_entry["custom_hooks"], provenance)

    def test_manifest_entry_omits_custom_hooks_when_none_were_loaded(self):
        apk, _ipa, wd_apk, _wd_ipa = self._targets()

        def run_plain(paths, **kwargs):
            out = wd_apk / "dynamic"
            out.mkdir(parents=True, exist_ok=True)
            C.write_json(out / "findings.json", {"findings": []})
            return 0

        import types

        with mock.patch("lib.ios.run_ios_dynamic", side_effect=lambda *a, **k: 0):
            rc, err_rc = AUD._run_dynamic_stage(
                types.SimpleNamespace(run=run_plain), [apk], pkg=None,
                duration=None, opts=None, via_proxy=False, cfg=self.cfg, strict=False,
            )
        self.assertEqual((rc, err_rc), (0, None))
        entry = C.load_run_manifest(wd_apk)["dynamic"]
        self.assertNotIn("custom_hooks", entry)

    def test_stale_artefact_provenance_is_never_attributed_to_this_run(self):
        # A run that failed before persisting leaves the *previous* run's
        # findings document in place; its custom-hook records describe the
        # earlier session, so a failed entry with a stale artefact must not
        # carry them.
        apk, _ipa, wd_apk, _wd_ipa = self._targets()
        out = wd_apk / "dynamic"
        out.mkdir(parents=True, exist_ok=True)
        C.write_json(out / "findings.json", {
            "findings": [],
            "runtime": {"custom_hooks": [
                {"name": "old.js", "path": "/h/old.js", "sha256": "aa" * 32, "bytes": 4},
            ]},
        })

        def run_never_persists(paths, **kwargs):
            raise C.StageFailure("dynamic analysis failed for 1 target(s)",
                                 failures={str(apk): "frida refused"}, rc=1)

        import types

        with mock.patch("lib.ios.run_ios_dynamic", side_effect=lambda *a, **k: 0):
            rc, err_rc = AUD._run_dynamic_stage(
                types.SimpleNamespace(run=run_never_persists), [apk], pkg=None,
                duration=None, opts=None, via_proxy=False, cfg=self.cfg, strict=False,
                custom_hooks=["/h/new.js"],
            )
        self.assertEqual((rc, err_rc), (1, None))
        entry = C.load_run_manifest(wd_apk)["dynamic"]
        self.assertEqual(entry["status"], "error")
        self.assertNotIn("custom_hooks", entry)

    def test_provenance_reader_extracts_only_the_provenance_fields(self):
        wd = self.work / "com.example.reader"
        wd.mkdir(parents=True)
        C.write_json(wd / "dynamic" / "findings.json", {
            "findings": [],
            "runtime": {"custom_hooks": [
                {"name": "a.js", "path": "/h/a.js", "sha256": "cd" * 32, "bytes": 9,
                 "content": "SHOULD-NOT-LEAK"},
                {"name": "nohash.js", "path": "/h/b.js"},
                "not-a-dict",
            ]},
        })
        entry = PL.BatchTarget(target=None, workdir=wd, effective=None, artefact="")
        rows = AUD._dynamic_custom_hook_provenance(entry)
        self.assertEqual(rows, [{"name": "a.js", "path": "/h/a.js",
                                 "sha256": "cd" * 32, "bytes": 9}])
        # No artefact / no runtime block -> None (manifests stay byte-identical).
        C.write_json(wd / "dynamic" / "findings.json", {"findings": []})
        self.assertIsNone(AUD._dynamic_custom_hook_provenance(entry))
        empty_entry = PL.BatchTarget(target=None, workdir=self.work / "missing",
                                     effective=None, artefact="")
        self.assertIsNone(AUD._dynamic_custom_hook_provenance(empty_entry))


class TestPluginManifestPlatformParity(_Tmp):
    """The manifests now declare platform support; it must match the old set."""

    def test_declared_ios_plugins_match_the_previous_hardcoded_list(self):
        from lib.plugins import runner

        manifests = runner.discover()
        ios_capable = {
            name for name, mf in manifests.items()
            if "ios" in {str(p).strip().lower() for p in (mf.get("platforms") or [])}
        }
        self.assertEqual(ios_capable, {"osv_scanner", "syft", "mitmproxy"})

    def test_undeclared_plugin_is_android_only(self):
        self.assertFalse(PL.plugin_spec({"name": "rizin"}).supports("ios"))
        self.assertTrue(PL.plugin_spec({"name": "rizin"}).supports("android"))


class TestPipelineCLIWiring(_Tmp):
    """`audit.py` keeps its wrapper names and the registry decides the routing."""

    def test_all_consults_the_registry_for_skip_and_platform(self):
        calls: list[str] = []

        def fake_stage(name):
            def _wrapper(*args, **kwargs):
                calls.append(name)
                return None
            return _wrapper

        inventory = self._apk("wired.apk")
        self._wd_for(inventory, "com.example.wired")
        patchers = [
            mock.patch.object(AUD, f"_run_{name}_stage", fake_stage(name))
            for name in ("inventory", "static", "apkid", "sca", "sbom")
        ]
        for p in patchers:
            p.start()
        try:
            with mock.patch("lib.report.run", return_value=0), \
                 mock.patch("lib.dynamic.run", return_value=0), \
                 mock.patch("lib.plugins.runner.discover", return_value={}):
                rc = AUD.main(["all", "--apk", str(inventory), "--config",
                               str(self._cfg_file()), "--skip", "apkid", "--skip", "sca"])
        finally:
            for p in patchers:
                p.stop()
        self.assertEqual(rc, 0)
        # apkid and sca are skipped; mobsf is disabled by the test config, so
        # the registry reports it and nothing else runs.
        self.assertEqual(calls, ["inventory", "static", "sbom"])
        self.assertEqual(
            C.load_run_manifest(C.workdir_for(inventory, cfg=dict(self.cfg)))["mobsf"]["status"],
            "not_run",
        )

    def test_platform_command_uses_the_registry_not_a_bespoke_list(self):
        source = (ROOT / "audit" / "audit.py").read_text(encoding="utf-8")
        self.assertNotIn("_IOS_SUPPORTED_PLUGINS", source)
        self.assertIn("PL.serves_target", source)

    def test_preflight_does_not_import_stage_modules(self):
        # The preflight property lives at the dispatch site: only common and
        # pipeline are imported at module level, stages stay lazy.
        source = (ROOT / "audit" / "audit.py").read_text(encoding="utf-8")
        module_level = source.split("def build_parser(")[0]
        self.assertIn("from lib import common as C", module_level)
        self.assertIn("from lib import pipeline as PL", module_level)
        for stage in ("static", "dynamic", "mobsf", "sca", "report", "inventory"):
            self.assertNotIn(f"from lib import {stage}", module_level)


class TestStageDeadlineContract(_Tmp):
    """The per-target deadline flows into stages and its expiry is explicit."""

    def test_run_stage_hands_one_absolute_deadline_to_accepting_callables(self):
        # The deadline is derived from budgets.<stage> once per stage run and
        # passed as a keyword only to callables that declare the parameter;
        # pre-existing zero-arg callables keep their exact signature.
        seen: list[C.StageDeadline | None] = []
        wd = self.work / "com.example.deadline"
        C.Config(dict(self.cfg, budgets={"sbom": 25}))
        cfg = C.Config({**self.cfg, "budgets": {"sbom": 25}})

        def _run(deadline=None):
            seen.append(deadline)
            return {}

        rc = PL.run_stage(PL.stage_spec("sbom"), workdir=wd, cfg=cfg,
                          strict=False, run=_run,
                          on_ok=lambda _res, _started: None)
        self.assertIsNone(rc)
        self.assertEqual(len(seen), 1)
        self.assertIsInstance(seen[0], C.StageDeadline)
        self.assertEqual(seen[0].budget, 25.0)
        self.assertIsNotNone(seen[0].at)

    def test_run_stage_leaves_zero_arg_callables_untouched(self):
        seen: list = []
        wd = self.work / "com.example.nodeadline"

        def _run():
            seen.append(1)
            return {}

        rc = PL.run_stage(PL.stage_spec("sbom"), workdir=wd, cfg=self.cfg,
                          strict=False, run=_run,
                          on_ok=lambda _res, _started: None)
        self.assertIsNone(rc)
        self.assertEqual(seen, [1])

    def test_stage_timeout_records_timeout_status_distinct_from_error(self):
        # The budget expired mid-work: the manifest says ``timeout`` (the
        # orchestrator vocabulary already carries it for plugins), not
        # ``error`` and never a clean ``ok``.
        for strict, expected in ((False, None), (True, 2)):
            with self.subTest(strict=strict):
                wd = self.work / "com.example.timedout"
                (wd / "sbom.status.json").unlink(missing_ok=True)
                token = "ghp_" + "B" * 30
                with mock.patch.object(C, "warn"):
                    rc = PL.run_stage(
                        PL.stage_spec("sbom"), workdir=wd, cfg=self.cfg, strict=strict,
                        run=lambda deadline=None: (_ for _ in ()).throw(
                            C.StageTimeout(f"stage deadline exceeded while scanning ({token})")),
                    )
                self.assertEqual(rc, expected)
                entry = C.load_run_manifest(wd)["sbom"]
                self.assertEqual(entry["status"], "timeout")
                self.assertIn("[REDACTED]", entry["reason"])
                self.assertNotIn("B" * 30, entry["reason"])
                self.assertTrue(entry["budget_exceeded"])

    def test_batch_stage_timeout_names_only_the_interrupted_target(self):
        # A driver that raised StageTimeout naming one target partitions the
        # batch: the named target records ``timeout``, the target it did not
        # name (fresh artefact, vouched for) records ``ok``.
        apk_ok = self._apk("t-ok.apk")
        apk_dead = self._apk("t-dead.apk")
        wd_ok = self._wd_for(apk_ok, "com.example.tok")
        wd_dead = self._wd_for(apk_dead, "com.example.tdead")

        def fn(paths, included, deadline=None):
            C.write_json(wd_ok / "mobsf.json", {"findings": [], "generated_at": C.now_iso()})
            raise C.StageTimeout(
                "stage deadline exceeded during the MobSF scan",
                failures={str(apk_dead): "stage deadline exceeded during the MobSF scan"},
            )

        rc, _err = PL.run_batch_stage(
            PL.stage_spec("mobsf"), cfg=self.cfg, strict=False,
            targets=[apk_ok, apk_dead], run=fn, rule=PL.MOBSF_RULE, started=0.0,
        )
        self.assertEqual(rc, 124)
        self.assertEqual(C.load_run_manifest(wd_ok)["mobsf"]["status"], "ok")
        dead = C.load_run_manifest(wd_dead)["mobsf"]
        self.assertEqual(dead["status"], "timeout")
        self.assertIn("stage deadline exceeded", dead["reason"])

    def test_batch_stage_timeout_preserves_co_occurring_per_target_errors(self):
        apk_ok = self._apk("mix-ok.apk")
        apk_err = self._apk("mix-err.apk")
        apk_to = self._apk("mix-to.apk")
        wd_ok = self._wd_for(apk_ok, "com.example.mixok")
        wd_err = self._wd_for(apk_err, "com.example.mixerr")
        wd_to = self._wd_for(apk_to, "com.example.mixto")

        def fn(paths, included, deadline=None):
            C.write_json(wd_ok / "mobsf.json", {"findings": [], "generated_at": C.now_iso()})
            raise C.StageTimeout(
                "MobSF stage deadline exceeded for 1 target(s)",
                failures={str(apk_to): "stage deadline exceeded before upload"},
                errors={str(apk_err): "mix-err.apk: MobSF upload failed"},
            )

        rc, _err = PL.run_batch_stage(
            PL.stage_spec("mobsf"), cfg=self.cfg, strict=False,
            targets=[apk_ok, apk_err, apk_to], run=fn, rule=PL.MOBSF_RULE, started=0.0,
        )
        self.assertEqual(rc, 124)
        self.assertEqual(C.load_run_manifest(wd_ok)["mobsf"]["status"], "ok")
        self.assertEqual(C.load_run_manifest(wd_err)["mobsf"]["status"], "error")
        self.assertEqual(C.load_run_manifest(wd_to)["mobsf"]["status"], "timeout")

    def test_batch_stage_anonymous_timeout_vouches_for_no_target(self):
        # An anonymous StageTimeout names nothing: no target may read as a
        # completed scan behind it, so every included target records timeout.
        apk1 = self._apk("anon1.apk")
        apk2 = self._apk("anon2.apk")
        wd1 = self._wd_for(apk1, "com.example.anon1")
        wd2 = self._wd_for(apk2, "com.example.anon2")
        for wd in (wd1, wd2):
            C.write_json(wd / "mobsf.json", {"findings": [], "generated_at": C.now_iso()})

        with mock.patch.object(C, "warn"):
            rc, _err = PL.run_batch_stage(
                PL.stage_spec("mobsf"), cfg=self.cfg, strict=False,
                targets=[apk1, apk2],
                run=lambda paths, included, deadline=None: (
                    (_ for _ in ()).throw(C.StageTimeout("stage deadline exceeded mid-batch"))
                ),
                rule=PL.MOBSF_RULE, started=0.0,
            )
        self.assertEqual(rc, 124)
        for wd in (wd1, wd2):
            self.assertEqual(C.load_run_manifest(wd)["mobsf"]["status"], "timeout")

    def test_batch_stage_hands_the_deadline_to_accepting_runners(self):
        seen: list[C.StageDeadline | None] = []
        apk = self._apk("dl.apk")
        self._wd_for(apk, "com.example.dl")
        C.write_json(self.work / "com.example.dl" / "mobsf.json",
                     {"findings": [], "generated_at": C.now_iso()})

        def fn(paths, included, deadline=None):
            seen.append(deadline)
            return 0

        PL.run_batch_stage(
            PL.stage_spec("mobsf"), cfg=self.cfg, strict=False,
            targets=[apk], run=fn, rule=PL.MOBSF_RULE, started=0.0,
        )
        self.assertEqual(len(seen), 1)
        self.assertIsInstance(seen[0], C.StageDeadline)

    def test_plugin_stage_records_stage_timeout_verbatim(self):
        wd = self.work / "com.example.plugintimeout"
        with mock.patch.object(C, "warn"):
            rc = PL.run_plugin_stage(
                PL.plugin_spec({"name": "exodus"}), workdir=wd,
                cfg=self.cfg, strict=True,
                run=lambda: (_ for _ in ()).throw(C.StageTimeout("plugin deadline hit")),
            )
        self.assertEqual(rc, 2)
        self.assertEqual(C.load_run_manifest(wd)["exodus"]["status"], "timeout")

    def test_stage_deadline_per_target_restamps_the_configured_budget(self):
        # Batch modules re-stamp per target from the configured budget, so the
        # first target can never spend the later targets' budgets.
        import time as _time
        spent = C.StageDeadline(budget=30.0, at=_time.monotonic() - 300.0)
        fresh = spent.per_target()
        self.assertEqual(fresh.budget, 30.0)
        self.assertGreaterEqual(fresh.remaining(), 29.0)
        self.assertFalse(fresh.expired())

    def test_batch_stage_fails_closed_on_non_int_and_bool_return_values(self):
        cfg_on = C.Config({**self.cfg, "mobsf": {"enabled": True}})
        for idx, bad_rc in enumerate((None, True, False, "ok", {"rc": 0})):
            with self.subTest(bad_rc=bad_rc):
                apk = self._apk(f"badrc-{idx}.apk")
                wd = self._wd_for(apk, f"com.example.badrc{idx}")
                with mock.patch.object(C, "warn"):
                    rc, _err = PL.run_batch_stage(
                        PL.stage_spec("mobsf"),
                        cfg=cfg_on,
                        strict=False,
                        targets=[apk],
                        run=lambda paths, included, _r=bad_rc: _r,
                        rule=PL.MOBSF_RULE,
                        started=0.0,
                    )
                self.assertEqual(rc, 1)
                self.assertEqual(C.load_run_manifest(wd)["mobsf"]["status"], "error")

    def test_run_apkid_stage_records_error_when_artefact_missing(self):
        apk = self._apk("apkid-miss.apk")
        wd = self._wd_for(apk, "com.example.apkidmiss")
        manifest = {"name": "apkid", "stage": "apkid", "artefact": "findings.apkid.json"}
        runner = mock.MagicMock()
        runner.run_plugin.return_value = {"status": "ok", "findings": []}
        with mock.patch.object(C, "warn"):
            err_rc = AUD._run_apkid_stage(
                runner, apk, cfg=self.cfg, strict=True, manifest=manifest,
            )
        self.assertEqual(err_rc, 2)
        entry = C.load_run_manifest(wd)["apkid"]
        self.assertEqual(entry["status"], "error")
        self.assertIn("missing", entry["reason"])
