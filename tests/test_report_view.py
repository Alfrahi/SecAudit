"""Report view model: one shared per-app population, the report envelope,
run-manifest provenance, and the deterministic SBOM/report mode."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_DIR = ROOT / "audit"
for p in (str(ROOT), str(AUDIT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from lib import common as C
from lib import report as R
from lib import report_view as RV
from lib import sbom as SB
from lib.plugins import runner as PR


def _seed_population(work: Path, pkg: str) -> Path:
    """A mixed finding population on disk: defect, lead, positive, sdk, refuted, suppressed."""
    app_work = work / pkg
    app_work.mkdir(parents=True)
    apk = work.parent / "app.apk"
    apk.write_bytes(b"PK...")
    (app_work / "apk.path").write_text(str(apk))
    C.write_json(app_work / "inventory.json", {"package": pkg, "sha256": "abc"})
    C.write_json(app_work / "static.json", {
        "package": pkg,
        "findings": [
            {"rule_id": "NET-CLEARTEXT", "title": "Cleartext HTTP",
             "severity": "high", "confidence": "likely",
             "masvs": "MASVS-NETWORK-1", "evidence": "http://api.example.test",
             "location": "com/example/A.java:1"},
            {"rule_id": "MANIFEST-PINNING", "title": "Certificate pinning configured",
             "severity": "info", "confidence": "confirmed",
             "masvs": "MASVS-NETWORK-2", "evidence": "pin-set configured",
             "location": "res/xml/network_security_config.xml"},
            {"rule_id": "MANIFEST-EXPORTED", "title": "Exported SDK receiver",
             "severity": "medium", "confidence": "potential",
             "masvs": "MASVS-PLATFORM-1", "evidence": "exported SDK receiver",
             "location": "AndroidManifest.xml:20", "origin": "sdk",
             "sdk_package": "com.analytics.sdk"},
            {"rule_id": "NET-TRUST-ALL", "title": "Permissive TrustManager",
             "severity": "high", "confidence": "likely",
             "masvs": "MASVS-NETWORK-3", "evidence": "Custom TrustManager",
             "location": "com/example/Pin.java:3",
             "arbitration": {"state": "refuted_by_observation"}},
            {"rule_id": "SECRET-HARDCODED", "title": "Hardcoded credential",
             "severity": "critical", "confidence": "confirmed",
             "masvs": "MASVS-CRYPTO-1", "evidence": "password=hunter2",
             "location": "com/example/L.java:9"},
            {"rule_id": "CRYPTO-STATIC-KEY", "title": "Static encryption key",
             "severity": "medium", "confidence": "potential",
             "masvs": "MASVS-CRYPTO-2", "evidence": "AES key constant",
             "location": "com/example/K.java:4"},
        ],
    })
    return apk


class _TempConfig(unittest.TestCase):
    def setUp(self):
        C.load_config()
        self._orig_config = copy.deepcopy(C.CONFIG)
        self.td = tempfile.TemporaryDirectory()
        self.p = Path(self.td.name)
        self.work = self.p / "work"
        self.reports = self.p / "reports"
        self.work.mkdir()
        self.reports.mkdir()
        env = {"SECAUDIT_WORK_DIR": str(self.work), "SECAUDIT_REPORTS_DIR": str(self.reports)}
        self._env = mock.patch.dict("os.environ", env)
        self._env.start()
        C.CONFIG.setdefault("paths", {})["work"] = str(self.work)
        C.CONFIG.setdefault("paths", {})["reports"] = str(self.reports)

    def tearDown(self):
        self._env.stop()
        self.td.cleanup()
        C.CONFIG.clear()
        C.CONFIG.update(self._orig_config)


class TestViewModelEquivalence(_TempConfig):
    """Every output format consumes the same immutable per-app population."""

    def test_json_doc_and_render_app_share_the_view_model_populations(self):
        apk = _seed_population(self.work, "com.example.mixed")

        res = R.render_app(apk, fmt="json")
        doc = json.loads(res.path.read_text(encoding="utf-8"))
        built = R.build_json_report_doc(apk, cfg=C.CONFIG)
        vm = RV.build_view_model(apk, cfg=C.CONFIG)

        # The buckets in the JSON report are exactly the view model's buckets.
        self.assertEqual([f["rule_id"] for f in doc["findings"]],
                         [f["rule_id"] for f in vm.primary])
        self.assertEqual([f["rule_id"] for f in built["findings"]],
                         [f["rule_id"] for f in vm.primary])
        self.assertEqual([f["rule_id"] for f in built["leads"]],
                         [f["rule_id"] for f in vm.potential_leads])
        self.assertEqual([f["rule_id"] for f in built["positives"]],
                         [f["rule_id"] for f in vm.positives])
        self.assertEqual([f["rule_id"] for f in built["sdk_findings"]],
                         [f["rule_id"] for f in vm.sdk_findings])
        self.assertEqual([f["rule_id"] for f in built["refuted_findings"]],
                         [f["rule_id"] for f in vm.refuted])
        self.assertEqual([f["rule_id"] for f in built["suppressed"]],
                         [f["rule_id"] for f in vm.suppressed])
        # Same score and score basis from the same list, whatever rendered it.
        self.assertEqual(doc["metadata"]["score"], vm.score)
        self.assertEqual(built["metadata"]["score"], vm.score)
        self.assertEqual(doc["metadata"]["rating"], vm.rating)
        self.assertEqual(doc["metadata"]["score_basis"], built["metadata"]["score_basis"])

    def test_all_formats_show_the_same_defect_population(self):
        apk = _seed_population(self.work, "com.example.formats")
        vm = RV.build_view_model(apk, cfg=C.CONFIG)

        res_md = R.render_app(apk, fmt="markdown")
        md = res_md.path.read_text(encoding="utf-8")
        sec1 = md.split("## 1. Summary", 1)[1].split("### 1.1", 1)[0]
        # One primary defect (the refuted one is downgraded out of §1; the
        # positive control is never a defect; the sdk finding is a labelled
        # extra bucket) — matching vm.primary everywhere it is counted.
        self.assertIn(f"| Critical | {sum(1 for f in vm.primary if f.get('severity') == 'critical')} |", sec1)
        self.assertIn("| Heuristic leads (Appendix B) | 1 |", sec1)
        self.assertIn("| Third-party SDK findings | 1 |", sec1)
        self.assertIn("| Evidence arbitration (downgraded) | 1 |", sec1)

        res_sarif = R.render_app(apk, fmt="sarif")
        sarif = json.loads(res_sarif.path.read_text(encoding="utf-8"))
        sarif_rules = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
        self.assertIn("NET-CLEARTEXT", sarif_rules)
        self.assertIn("CRYPTO-STATIC-KEY", sarif_rules)  # Appendix-B lead rides SARIF too

        res_html = R.render_app(apk, fmt="html")
        html = res_html.path.read_text(encoding="utf-8")
        self.assertIn(str(vm.score), html)

    def test_history_doc_uses_the_same_buckets_as_the_report(self):
        apk = _seed_population(self.work, "com.example.history")
        vm = RV.build_view_model(apk, cfg=C.CONFIG)
        doc = R.build_history_doc(apk, cfg=C.CONFIG)
        self.assertEqual(doc["metadata"], {"pkg": vm.slug})
        self.assertEqual([f["rule_id"] for f in doc["findings"]],
                         [f["rule_id"] for f in vm.primary])
        self.assertEqual([f["rule_id"] for f in doc["leads"]],
                         [f["rule_id"] for f in vm.potential_leads])
        self.assertEqual([f["rule_id"] for f in doc["sdk_findings"]],
                         [f["rule_id"] for f in vm.sdk_findings])
        self.assertEqual([f["rule_id"] for f in doc["refuted_findings"]],
                         [f["rule_id"] for f in vm.refuted])
        self.assertEqual([f["rule_id"] for f in doc["positives"]],
                         [f["rule_id"] for f in vm.positives])

    def test_view_model_is_immutable(self):
        apk = _seed_population(self.work, "com.example.frozen")
        vm = RV.build_view_model(apk, cfg=C.CONFIG)
        with self.assertRaises(AttributeError):
            vm.score = 0
        with self.assertRaises(AttributeError):
            vm.primary.append({})


class TestReportEnvelope(_TempConfig):
    """Document-level provenance, independent of the finding schema version."""

    def _doc(self, pkg: str) -> dict:
        apk = _seed_population(self.work, pkg)
        return json.loads(R.render_app(apk, fmt="json").path.read_text(encoding="utf-8"))

    def test_envelope_names_producer_config_and_target(self):
        doc = self._doc("com.example.envelope")
        env = doc["report"]
        self.assertEqual(env["kind"], "secaudit-app-report")
        self.assertEqual(env["schema_version"], RV.REPORT_ENVELOPE_VERSION)
        self.assertEqual(env["producer"]["name"], "SecAudit")
        self.assertEqual(env["producer"]["version"], C.package_version())
        # The envelope's own version is a document-format constant, separate
        # from the finding schema the findings declare.
        self.assertIn("finding_schema_version", env)
        for key in ("config_sha256", "rules_sha256", "catalog_sha256"):
            self.assertRegex(env[key], r"^[0-9a-f]{64}$")
        # The target identity rides the envelope exactly as the report
        # metadata records it (one identity, not a re-derivation).
        self.assertEqual(env["target"], doc["metadata"]["target_identity"])
        self.assertEqual(env["package"], "com.example.envelope")
        self.assertIn(env["platform"], ("android", "ios"))

    def test_envelope_runs_with_an_empty_revision(self):
        # A plain non-repository copy records revision "" and never a fake
        # dirty flag: the pair (revision, dirty) is honest about what is known.
        doc = self._doc("com.example.envelope2")
        env = doc["report"]
        self.assertIsInstance(env["producer"]["source_dirty"], bool)

    def test_envelope_matches_the_run_identity(self):
        apk = _seed_population(self.work, "com.example.envelope3")
        doc = R.build_json_report_doc(apk, cfg=C.CONFIG)
        env = doc["report"]
        run = doc["metadata"]["run_identity"]
        self.assertEqual(env["run_id"], run["run_id"])
        self.assertEqual(env["producer"]["version"], run["toolkit_version"])
        self.assertEqual(env["producer"]["source_revision"], run["source_revision"])
        self.assertEqual(env["producer"]["source_dirty"], run["source_dirty"])
        self.assertEqual(env["config_sha256"], run["config_sha256"])

    def test_old_snapshot_without_envelope_still_compares(self):
        apk = _seed_population(self.work, "com.example.compare")
        cur = R.build_json_report_doc(apk, cfg=C.CONFIG)
        prev = copy.deepcopy(cur)
        # A snapshot rendered before the envelope existed: no report block at
        # all, and the old metadata shape.
        prev.pop("report", None)
        diff = R.compare_reports(cur, prev)
        self.assertEqual(diff.get("new"), [])
        self.assertEqual(diff.get("fixed"), [])
        self.assertEqual(diff.get("regressed"), [])

    def test_envelope_is_never_report_metadata(self):
        doc = self._doc("com.example.envelope4")
        self.assertNotIn("report_envelope", doc["metadata"])

    def test_envelope_is_identical_across_drivers_in_compact_mode(self):
        # Deterministic-report mode pins generated_at: the two drivers render
        # in separate calls, and on the default wall clock a second-boundary
        # tick between them would flake this comparison.
        apk = _seed_population(self.work, "com.example.envelope5")
        pinned = C.Config({**C.CONFIG, "report": {"deterministic": True, "source_date_epoch": 1700000000}})
        rendered = json.loads(
            R.render_app(apk, fmt="json", compact_json=True, cfg=pinned).path.read_text(encoding="utf-8"))
        built = R.build_json_report_doc(apk, cfg=pinned, compact_json=True)
        self.assertIn("report", rendered)
        self.assertIn("report", built)
        self.assertEqual(rendered["report"], built["report"])


class TestRunManifestProvenance(unittest.TestCase):
    """The run manifest names toolkit/VCS/config/rule provenance without secrets."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.wd = Path(self.td.name) / "com.test"
        self.wd.mkdir()
        self.cfg = C.Config({
            "sbom": {"deterministic": True},
            "_secrets": {"ZAP_API_KEY": "zap-secret-abc"},
            "paths": {"work": str(self.td.name) + "/work", "reports": "reports"},
            "tools": {"jadx": str(self.td.name) + "/opt/jadx/bin/jadx"},
            "zap": {"api_key_env": "ZAP_API_KEY", "port": 8090},
        })

    def tearDown(self):
        self.td.cleanup()

    def _manifest(self) -> dict:
        from lib.common import stage as ST
        ST.record_stage_status(self.wd, "inventory", "ok", artefacts=[], cfg=self.cfg)
        return json.loads((self.wd / "run_manifest.json").read_text(encoding="utf-8"))

    def test_provenance_block_records_toolkit_config_rules_catalogue(self):
        doc = self._manifest()
        prov = doc["provenance"]
        self.assertEqual(prov["toolkit"]["name"], "SecAudit")
        self.assertEqual(prov["toolkit"]["version"], C.package_version())
        for key in ("rules_sha256", "catalog_sha256"):
            self.assertRegex(prov[key], r"^[0-9a-f]{64}$")
        # Config provenance is both a digest and a sanitized snapshot.
        self.assertRegex(prov["config"]["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(prov["config"]["snapshot"]["sbom"], {"deterministic": True})
        self.assertEqual(prov["config"]["snapshot"]["zap"]["port"], 8090)
        # The run identity agrees with the provenance block (one source).
        self.assertEqual(doc["assessment"]["run"]["toolkit_version"],
                         prov["toolkit"]["version"])

    def test_snapshot_carries_the_vcs_dirty_flag(self):
        doc = self._manifest()
        run = doc["assessment"]["run"]
        self.assertIn("source_dirty", run)
        self.assertIsInstance(run["source_dirty"], bool)
        self.assertIn("source_revision", run)
        self.assertIsInstance(run["source_revision"], str)
        # The dirty flag is meaningful only together with a known revision:
        # unknown provenance records the empty revision and the flag stays
        # off, never reading as a clean claim.
        if not run["source_revision"]:
            self.assertFalse(run["source_dirty"])

    def test_vcs_dirty_flag_tracks_the_toolkit_checkout(self):
        """All three provenance states, driven by a real fixture repository."""
        from lib import assessment_context as AC

        repo = Path(self.td.name) / "toolkit-repo"
        repo.mkdir()

        def _git(*argv: str) -> None:
            subprocess.run(
                ["git", "-C", str(repo), *argv],
                check=True,
                capture_output=True,
                env={**os.environ,
                     "GIT_AUTHOR_NAME": "t",
                     "GIT_AUTHOR_EMAIL": "t@example.invalid",
                     "GIT_COMMITTER_NAME": "t",
                     "GIT_COMMITTER_EMAIL": "t@example.invalid",
                     # A fixture repo must not inherit machine git config.
                     "GIT_CONFIG_GLOBAL": os.devnull,
                     "GIT_CONFIG_SYSTEM": os.devnull},
            )

        def _manifest_with_root(root: Path) -> dict:
            old_root = C.ROOT
            old_cache = dict(AC._RUN_CACHE)
            AC._RUN_CACHE.clear()
            C.ROOT = root
            AC._source_revision.cache_clear()
            AC._source_dirty.cache_clear()
            try:
                return self._manifest()
            finally:
                C.ROOT = old_root
                AC._source_revision.cache_clear()
                AC._source_dirty.cache_clear()
                AC._RUN_CACHE.clear()
                AC._RUN_CACHE.update(old_cache)

        _git("init", "-q")
        (repo / "marker.txt").write_text("committed\n", encoding="utf-8")
        _git("add", "marker.txt")
        _git("-c", "commit.gpgsign=false", "commit", "-q", "-m", "fixture")

        # A clean checkout: known revision, honestly not dirty.
        clean = _manifest_with_root(repo)["assessment"]["run"]
        self.assertRegex(clean["source_revision"], r"^[0-9a-f]{7,40}$")
        self.assertFalse(clean["source_dirty"])

        # Uncommitted changes flip the flag without changing the revision.
        (repo / "marker.txt").write_text("edited\n", encoding="utf-8")
        dirty = _manifest_with_root(repo)["assessment"]["run"]
        self.assertEqual(dirty["source_revision"], clean["source_revision"])
        self.assertTrue(dirty["source_dirty"])

        # A root git cannot resolve: revision "" is the unknown signal and
        # the flag stays off — unknown provenance never reads as clean.
        unknown = _manifest_with_root(Path(self.td.name) / "no-such-root")["assessment"]["run"]
        self.assertEqual(unknown["source_revision"], "")
        self.assertFalse(unknown["source_dirty"])

    def test_snapshot_has_no_secrets_or_host_paths(self):
        doc = self._manifest()
        raw = json.dumps(doc)
        self.assertNotIn("zap-secret-abc", raw)
        self.assertNotIn("_secrets", raw)
        self.assertNotIn(str(self.td.name) + "/work", raw)
        self.assertNotIn(str(self.td.name) + "/opt", raw)
        # The overridden tool location is recorded as "a path was configured",
        # never as the location itself.
        self.assertEqual(doc["provenance"]["config"]["snapshot"]["tools"]["jadx"], "<path>")

    def test_snapshot_digest_matches_the_sanitized_config(self):
        from lib import assessment_context as AC
        doc = self._manifest()
        snap = doc["provenance"]["config"]["snapshot"]
        expected = AC.config_digest(snap)
        self.assertEqual(doc["provenance"]["config"]["sha256"], expected)


class TestDeterministicOutput(_TempConfig):
    """Deterministic SBOM/report mode: pinned bytes; timestamped default."""

    _DEPS = [
        {"group": "com.example", "artifact": "lib-a", "version": "1.0",
         "fileName": "lib-a.jar", "sha1": "a" * 40},
        {"group": "com.example", "artifact": "lib-b", "version": "2.0",
         "fileName": "lib-b.jar", "sha1": "b" * 40},
    ]

    def _build(self, deterministic: bool, epoch: int | None = None,
               env_epoch: str | None = None):
        env = {"SOURCE_DATE_EPOCH": env_epoch} if env_epoch is not None else {}
        with mock.patch.dict(os.environ, env, clear=False):
            os.environ.pop("SOURCE_DATE_EPOCH", None)
            if env_epoch is not None:
                os.environ["SOURCE_DATE_EPOCH"] = env_epoch
            cfg = {"sbom": {"deterministic": deterministic,
                            **({"source_date_epoch": epoch} if epoch is not None else {})}}
            det, pinned = SB._sbom_reproducibility(cfg)
            fp = SB._fingerprint_payload(self._DEPS, "app", "1.0", "b" * 64)
            ts = C.fixed_utc_now(pinned) if (det and pinned is not None) else None
            ns = (
                "https://secaudit.local/sbom/app/fp-"
                + __import__("hashlib").sha256(fp.encode()).hexdigest()[:32]
            ) if det else None
            cdx = SB.build_cyclonedx(
                self._DEPS, name="app", version="1.0", apk_sha256="b" * 64,
                timestamp=ts, serial_number=SB._deterministic_serial(fp) if det else None,
            )
            spdx = SB.build_spdx(
                self._DEPS, name="app", version="1.0", apk_sha256="b" * 64,
                created=ts, document_namespace=ns,
            )
        return (
            json.dumps(cdx, sort_keys=True),
            json.dumps(spdx, sort_keys=True),
            cdx,
            spdx,
        )

    def test_fixed_epoch_produces_identical_bytes(self):
        a = self._build(True, epoch=1700000000)
        b = self._build(True, epoch=1700000000)
        c = self._build(True, env_epoch="1700000000")
        self.assertEqual(a, b)
        # SOURCE_DATE_EPOCH and the explicit config pin agree.
        self.assertEqual(a[0], c[0])
        self.assertEqual(a[1], c[1])
        cdx, spdx = a[2], a[3]
        self.assertTrue(cdx["serialNumber"].startswith("urn:uuid:"))
        self.assertEqual(cdx["metadata"]["timestamp"], "2023-11-14T22:13:20Z")
        self.assertEqual(spdx["creationInfo"]["created"], "2023-11-14T22:13:20Z")
        self.assertIn("fp-", spdx["documentNamespace"])

    def test_deterministic_documents_still_validate(self):
        a = self._build(True, epoch=1700000000)
        self.assertEqual(SB.validate_cyclonedx(a[2]), [])
        self.assertEqual(SB.validate_spdx(a[3]), [])

    def test_default_mode_stays_timestamped(self):
        a = self._build(False)
        b = self._build(False)
        cdx_a, cdx_b = a[2], b[2]
        # Fresh RFC-4122 serial and namespace per generation, wall-clock time.
        self.assertNotEqual(cdx_a["serialNumber"], cdx_b["serialNumber"])
        self.assertEqual(cdx_a["serialNumber"].count("-"), 4)
        self.assertNotEqual(cdx_a["metadata"]["timestamp"], "2023-11-14T22:13:20Z")
        self.assertTrue(cdx_a["metadata"]["timestamp"].endswith("Z"))
        self.assertNotIn("fp-", cdx_a.get("metadata", {}).get("name", ""))
        self.assertNotIn("fp-", a[3] and json.loads(a[1])["documentNamespace"])

    def test_deterministic_mode_without_a_pin_keeps_the_wall_clock(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SOURCE_DATE_EPOCH", None)
            det, pinned = SB._sbom_reproducibility({"sbom": {"deterministic": True}})
            self.assertTrue(det)
            self.assertIsNone(pinned)

    def test_epoch_resolution_env_wins_and_zero_is_unset(self):
        with mock.patch.dict(os.environ, {"SOURCE_DATE_EPOCH": "1700000000"}):
            self.assertEqual(C.source_date_epoch({}, section="report"), 1700000000.0)
            self.assertEqual(
                C.source_date_epoch({"report": {"source_date_epoch": 1}}, section="report"),
                1700000000.0)
        with mock.patch.dict(os.environ, {"SOURCE_DATE_EPOCH": ""}):
            self.assertIsNone(C.source_date_epoch({}, section="report"))
            self.assertEqual(
                C.source_date_epoch({"report": {"source_date_epoch": 1700000000}},
                                    section="report"),
                1700000000.0)
            self.assertIsNone(
                C.source_date_epoch({"report": {"source_date_epoch": 0}}, section="report"))
            self.assertIsNone(
                C.source_date_epoch({"report": {"source_date_epoch": "garbage"}},
                                    section="report"))
            # Every spelling of zero is unset, negative values are malformed.
            for raw in ("0", "0.0", "+0", "-5"):
                with mock.patch.dict(os.environ, {"SOURCE_DATE_EPOCH": raw}):
                    self.assertIsNone(C.source_date_epoch({}, section="report"))

    def test_deterministic_report_timestamps_are_pinned(self):
        apk = _seed_population(self.work, "com.example.reproducible")
        cfg = C.Config({**C.CONFIG, "report": {"deterministic": True,
                                               "source_date_epoch": 1700000000}})
        built = R.build_json_report_doc(apk, cfg=cfg)
        self.assertEqual(built["metadata"]["generated_at"], "2023-11-14T22:13:20+0000")
        # The rendered markdown carries the same pinned timestamp...
        md = R.render_app(apk, cfg=cfg, fmt="markdown").path.read_text(encoding="utf-8")
        self.assertIn("**Assessed:** 2023-11-14T22:13:20+0000", md)
        # ...and so does the SUMMARY line the report stage writes.
        rc = R.run([apk], fail_on=None, cfg=cfg)
        self.assertEqual(rc, 0)
        summary = (self.reports / "SUMMARY.md").read_text(encoding="utf-8")
        self.assertIn("Generated 2023-11-14T22:13:20+0000.", summary)
        default = R.build_json_report_doc(apk, cfg=C.CONFIG)
        self.assertNotEqual(default["metadata"]["generated_at"], "2023-11-14T22:13:20+0000")

    def test_schema_validation_still_refuses_invalid_documents(self):
        # An unparseable serial violates the schema's urn-uuid pattern; a
        # wrong SPDX version is not SPDX-2.3.  Validation gates the write in
        # deterministic mode exactly as in the default mode.
        bad_cdx = {"bomFormat": "CycloneDX", "specVersion": "1.5",
                   "serialNumber": "not-a-uuid"}
        self.assertTrue(SB.validate_cyclonedx(bad_cdx))
        bad_spdx = {"spdxVersion": "SPDX-9.9"}
        self.assertTrue(SB.validate_spdx(bad_spdx))


class TestPluginEngineProvenance(unittest.TestCase):
    """Optional plugins can name engine/DB versions; the manifest records them."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.work = self.root / "work"
        self.work.mkdir(parents=True)
        self.apk = self.root / "app.apk"
        self.apk.write_bytes(b"PK\x03\x04dummy")

    def tearDown(self):
        self.td.cleanup()

    def _make_plugin(self, name: str, artefact_body: str) -> dict:
        proot = self.root / "plugins" / name
        proot.mkdir(parents=True, exist_ok=True)
        (proot / "runner.py").write_text(
            "import argparse, json, sys\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--apk'); p.add_argument('--workdir')\n"
            "a = p.parse_args()\n"
            + artefact_body + "\n",
            encoding="utf-8",
        )
        manifest = {
            "name": name,
            "entry": "plugins/%s/runner.py" % name,
            "artefact": "findings.%s.json" % name,
            "stage": name,
            "config_key": "analyzers.%s.enabled" % name,
            "network": "denied",
        }
        PR.validate_manifest(manifest, source=name, plugins_root=self.root)
        return manifest

    def test_host_forwards_artefact_tool_versions(self):
        m = self._make_plugin(
            "versplug",
            "open(f'{a.workdir}/findings.versplug.json','w').write(json.dumps({"
            "'engine':'versplug',"
            "'tool_versions': {'versplug': '9.9.1', 'corpus': '2026.12'},"
            "'findings': [{'rule_id':'X','title':'F','severity':'info'}]}))",
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"versplug": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["tool_versions"], {"corpus": "2026.12", "versplug": "9.9.1"})

    def test_host_ignores_malformed_tool_versions(self):
        m = self._make_plugin(
            "badplug",
            "open(f'{a.workdir}/findings.badplug.json','w').write(json.dumps({"
            "'engine':'badplug',"
            "'tool_versions': {'engine': ['not', 'a', 'version'], '': 'x'},"
            "'findings': []}))",
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"badplug": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        self.assertEqual(res["status"], "ran_no_findings")
        self.assertNotIn("tool_versions", res)

    def test_recorded_stage_marker_carries_the_versions(self):
        from lib import pipeline as PL

        m = self._make_plugin(
            "markplug",
            "open(f'{a.workdir}/findings.markplug.json','w').write(json.dumps({"
            "'engine':'markplug','tool_versions': {'markplug': '1.2.3'},"
            "'findings': []}))",
        )
        res = PR.run_plugin(m, apk=self.apk,
                            cfg={"analyzers": {"markplug": {"enabled": True}}},
                            workdir=self.work, plugins_root=self.root)
        cfg = C.Config({"analyzers": {"markplug": {"enabled": True}}})
        PL.record_stage_run(self.work, "markplug", status="ok", started=0.0,
                            cfg=cfg, artefacts=[m["artefact"]],
                            tool_versions=res.get("tool_versions"))
        entry = C.load_run_manifest(self.work)["markplug"]
        self.assertEqual(entry["tool_versions"], {"markplug": "1.2.3"})
