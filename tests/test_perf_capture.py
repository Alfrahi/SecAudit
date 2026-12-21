"""Tests for the fixed-host performance capture and gate.

``scripts/perf_capture.py`` measures cold/warm pipeline distributions per app
family declared in ``tests/performance/manifest.json`` and gates a fresh
capture against a committed baseline.  These tests pin: the manifest schema
(fail-closed validation), the percentile/distribution math, cold/warm and
MobSF separation, the host/toolchain identity capture, the gate's three
regression rules (proposed p95 threshold, new-timeout-always-blocks, absolute
budget), the re-capture-not-regression posture on identity mismatches, the
"not armed" pre-baseline behaviour, and the no-host-paths/no-secrets
sanitisation of the committed document.
"""
from __future__ import annotations

import contextlib
import io
import json
import statistics
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT), str(ROOT / "audit")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import scripts.perf_capture as PFC  # noqa: E402
from lib import common as C  # noqa: E402
from scripts.observe_snapshot import SnapshotUnavailable  # noqa: E402

WORKFLOW = ROOT / ".github" / "workflows" / "perf-snapshot.yml"


def _sha(tmp_root: Path, name: str, payload: bytes) -> str:
    """Create ``tmp_root/apks/<name>`` and return its sha256 pin."""
    apk = tmp_root / "apks" / name
    apk.parent.mkdir(parents=True, exist_ok=True)
    apk.write_bytes(payload)
    import hashlib
    return hashlib.sha256(payload).hexdigest()


def _manifest_doc(*, measured_slug: str = "com.example.measured",
                  pending: bool = True, cold: int = 2, warm: int = 2) -> dict:
    """A synthetic but schema-complete manifest document."""
    return {
        "schema": PFC.SCHEMA_MANIFEST,
        "description": "synthetic measurement plan for tests",
        "reset_procedure": [
            "clean --yes --apk <apk> --work-dir <work-dir>",
            "delete <work-dir>/<package>/dynamic",
        ],
        "iterations": {"cold": cold, "warm": warm},
        "mobsf": {
            "cold_warm_separated": True,
            "note": "warm-cache caveat",
        },
        "dynamic": {"default": "excluded", "note": "device-less pipeline"},
        "proposals": {"p95_regression_fraction": 0.2, "note": "proposed"},
        "families": [
            {
                "name": "synthetic",
                "role": "calibration",
                "status": "measured",
                "stages": ["inventory", "static", "report"],
                "characteristics": ["synthetic"],
                "apps": [
                    {
                        "apk": "apks/synthetic.apk",
                        "sha256": "PLACEHOLDER",
                        "package": measured_slug,
                        "build": {"builder": "test", "target_sdk": 30},
                    }
                ],
            },
            *([] if not pending else [{
                "name": "production-scale",
                "role": "production-scale",
                "status": "pending",
                "stages": ["inventory", "static", "report"],
                "characteristics": ["multidex"],
                "apps": [],
            }]),
        ],
    }


def _write_manifest(tmp_root: Path, doc: dict) -> Path:
    path = tmp_root / "tests" / "performance" / "manifest.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    C.write_json(path, doc)
    return path


def _run_record(stages: dict | None = None, *, total: float = 10.0,
                rss: int | None = 2048, disk: int = 8192,
                scan: dict | None = None, smali: bool = False) -> dict:
    stages = stages if stages is not None else {
        "inventory": {"duration": 0.5, "status": "ok"},
        "static": {"duration": 6.0, "status": "ok"},
        "report": {"duration": 1.0, "status": "ok"},
    }
    return {
        "duration_sec": total,
        "total_duration_sec": total,
        "stages": stages,
        "peak_rss_kb": rss,
        "rss_samples": 5,
        "work_disk": {"bytes": disk, "files": 10},
        "scan_bytes": scan if scan is not None else {
            "crossplatform_scanned_bytes": None,
            "crossplatform_opaque_bytes": None,
            "crossplatform_total_bytes": None,
            "native_libraries_scanned": None,
        },
        "smali_fallback": smali,
    }


class TestPercentiles(unittest.TestCase):
    def test_p95_linear_interpolation(self):
        # Five samples: p95 sits between the fourth and fifth, not at the
        # max - a single outlier must not define the threshold bound.
        self.assertAlmostEqual(PFC.percentile([1, 2, 3, 4, 5], 0.95), 4.8)
        self.assertAlmostEqual(PFC.percentile([10, 20], 0.95), 19.5)

    def test_p50_matches_statistics_median(self):
        for values in ([3.0, 1.0, 2.0], [4.0, 1.0], [7.0], list(range(1, 30))):
            self.assertEqual(
                PFC.percentile(values, 0.5), float(statistics.median(values))
            )

    def test_empty_and_non_numeric(self):
        self.assertIsNone(PFC.percentile([], 0.5))
        self.assertIsNone(PFC.percentile(None, 0.5))
        # Booleans are not durations even though bool subclasses int.
        self.assertIsNone(PFC.percentile([True, False], 0.5))

    def test_single_sample_and_bounds(self):
        self.assertEqual(PFC.percentile([5.0], 0.95), 5.0)
        self.assertEqual(PFC.percentile([1, 2, 3], 0.0), 1.0)
        self.assertEqual(PFC.percentile([1, 2, 3], 1.0), 3.0)
        with self.assertRaises(ValueError):
            PFC.percentile([1], 1.5)

    def test_dist_shape(self):
        dist = PFC._dist([1.0, 2.0, 7.0])
        self.assertEqual(dist, {"p50": 2.0, "p95": 6.5, "max": 7.0})
        self.assertEqual(PFC._dist([]), {"p50": None, "p95": None, "max": None})


class ManifestTestBase(unittest.TestCase):
    """Base with a patched ROOT (tmp tree), a pinned APK and a valid manifest."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp_root = Path(tmp.name)
        self._root_patch = mock.patch.object(PFC, "ROOT", self.tmp_root)
        self._root_patch.start()
        self.addCleanup(self._root_patch.stop)
        self.slug = "com.example.measured"
        self.sha = _sha(self.tmp_root, "synthetic.apk", b"synthetic-apk-bytes")
        self.manifest_path = _write_manifest(
            self.tmp_root, _manifest_doc(measured_slug=self.slug)
        )
        # Replace the placeholder pin with the real digest of the tmp APK.
        doc = C.read_json(self.manifest_path)
        doc["families"][0]["apps"][0]["sha256"] = self.sha
        C.write_json(self.manifest_path, doc)

    def _manifest(self, doc: dict) -> Path:
        return _write_manifest(self.tmp_root, doc)


class TestManifestValidation(ManifestTestBase):
    def test_valid_manifest_loads_and_normalises(self):
        doc = PFC.load_manifest(self.manifest_path)
        self.assertEqual([f["name"] for f in doc["families"]],
                         ["synthetic", "production-scale"])
        self.assertEqual(doc["families"][0]["apps"][0]["sha256"], self.sha)
        self.assertEqual(doc["iterations"], {"cold": 2, "warm": 2})

    def test_real_manifest_is_valid_and_pins_the_four_fixtures(self):
        # The base class points ROOT at the tmp tree; the real manifest
        # resolves its pinned APKs against the real repository.
        with mock.patch.object(PFC, "ROOT", ROOT):
            real = PFC.load_manifest(PFC.MANIFEST_PATH)
        names = [f["name"] for f in real["families"]]
        self.assertIn("calibration-fixtures", names)
        self.assertEqual(real["iterations"], {"cold": 5, "warm": 5})
        measured = next(f for f in real["families"] if f["status"] == "measured")
        self.assertEqual(len(measured["apps"]), 4)
        self.assertTrue(
            any(f["name"] == "production-scale" and f["status"] == "pending"
                for f in real["families"]),
            "the production-scale family must stay honestly unmeasured",
        )

    def test_schema_name_is_refused(self):
        doc = C.read_json(self.manifest_path)
        doc["schema"] = "performance-manifest-v0"
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            PFC.load_manifest(self._manifest(doc))
        self.assertIn("schema", str(ctx.exception))

    def test_missing_manifest_is_unusable(self):
        with self.assertRaises(PFC.PerfUnavailable):
            PFC.load_manifest(self.tmp_root / "nope.json")

    def test_iterations_must_be_positive_integers(self):
        for bad in (0, -1, True, "5", 2.5, None):
            doc = C.read_json(self.manifest_path)
            doc["iterations"]["cold"] = bad
            with self.assertRaises(PFC.PerfUnavailable):
                PFC.load_manifest(self._manifest(doc))

    def test_mobsf_separation_is_required(self):
        doc = C.read_json(self.manifest_path)
        doc["mobsf"]["cold_warm_separated"] = False
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            PFC.load_manifest(self._manifest(doc))
        self.assertIn("cold_warm_separated", str(ctx.exception))

    def test_reset_procedure_is_required(self):
        doc = C.read_json(self.manifest_path)
        doc["reset_procedure"] = []
        with self.assertRaises(PFC.PerfUnavailable):
            PFC.load_manifest(self._manifest(doc))

    def test_unknown_stage_names_are_refused(self):
        doc = C.read_json(self.manifest_path)
        doc["families"][0]["stages"] = ["inventory", "statiq"]
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            PFC.load_manifest(self._manifest(doc))
        self.assertIn("statiq", str(ctx.exception))

    def test_sha256_pin_must_match_the_real_bytes(self):
        doc = C.read_json(self.manifest_path)
        doc["families"][0]["apps"][0]["sha256"] = "f" * 64
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            PFC.load_manifest(self._manifest(doc))
        self.assertIn("sha256 pin does not describe", str(ctx.exception))

    def test_measured_family_requires_its_apk_on_disk(self):
        (self.tmp_root / "apks" / "synthetic.apk").unlink()
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            PFC.load_manifest(self.manifest_path)
        self.assertIn("pinned APK is missing", str(ctx.exception))

    def test_measured_family_requires_app_metadata(self):
        doc = C.read_json(self.manifest_path)
        doc["families"][0]["apps"] = []
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            PFC.load_manifest(self._manifest(doc))
        self.assertIn("declares no apps", str(ctx.exception))

    def test_pending_family_may_reference_no_apps(self):
        doc = C.read_json(self.manifest_path)
        self.assertEqual(doc["families"][1]["apps"], [])
        PFC.load_manifest(self.manifest_path)  # must not raise

    def test_absolute_and_traversing_paths_are_refused(self):
        for bad in ("/etc/passwd", "../escape.apk", "~/secret.apk"):
            doc = C.read_json(self.manifest_path)
            doc["families"][0]["apps"][0]["apk"] = bad
            with self.assertRaises(PFC.PerfUnavailable):
                PFC.load_manifest(self._manifest(doc))

    def test_credential_shaped_keys_are_refused(self):
        doc = C.read_json(self.manifest_path)
        doc["api_key"] = "value"
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            PFC.load_manifest(self._manifest(doc))
        self.assertIn("credential-shaped key", str(ctx.exception))

    def test_duplicate_family_names_are_refused(self):
        doc = C.read_json(self.manifest_path)
        doc["families"][1] = dict(doc["families"][0])
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            PFC.load_manifest(self._manifest(doc))
        self.assertIn("twice", str(ctx.exception))


class TestAggregation(unittest.TestCase):
    def test_distributions_rates_and_scan_bytes(self):
        runs = [
            _run_record({
                "inventory": {"duration": 1.0, "status": "ok"},
                "static": {"duration": 10.0, "status": "ok"},
                "report": {"duration": 2.0, "status": "ok"},
            }, total=13.0, rss=1000, disk=5000,
                scan={"crossplatform_scanned_bytes": 100,
                      "crossplatform_opaque_bytes": 0,
                      "crossplatform_total_bytes": 200,
                      "native_libraries_scanned": None}),
            _run_record({
                "inventory": {"duration": 2.0, "status": "ok"},
                "static": {"duration": 20.0, "status": "ok"},
                "report": {"duration": 3.0, "status": "partial"},
            }, total=25.0, rss=3000, disk=9000,
                scan={"crossplatform_scanned_bytes": 300,
                      "crossplatform_opaque_bytes": 40,
                      "crossplatform_total_bytes": 400,
                      "native_libraries_scanned": 2}),
            _run_record({
                "inventory": {"duration": 1.5, "status": "ok"},
                "static": {"duration": 15.0, "status": "ok"},
                "report": {"duration": 4.0, "status": "ok"},
            }, total=20.5, rss=2000, disk=7000,
                scan={"crossplatform_scanned_bytes": 200,
                      "crossplatform_opaque_bytes": None,
                      "crossplatform_total_bytes": 300,
                      "native_libraries_scanned": None}),
        ]
        agg = PFC.aggregate_runs(runs, label="t")
        self.assertEqual(agg["runs"], 3)
        # static durations 10/20/15 -> p50 15, p95 19.5 (linear), max 20
        self.assertEqual(agg["stages"]["static"]["durations"],
                         {"p50": 15.0, "p95": 19.5, "max": 20.0})
        self.assertEqual(agg["stages"]["report"]["worst_status"], "partial")
        self.assertEqual(agg["stages"]["static"]["worst_status"], "ok")
        # totals 13/25/20.5 -> p50 20.5, p95 24.35, max 25
        self.assertEqual(agg["total_duration_sec"]["p50"], 20.5)
        self.assertEqual(agg["total_duration_sec"]["max"], 25.0)
        self.assertEqual(agg["peak_rss_kb"]["max"], 3000)
        self.assertEqual(agg["work_disk_bytes"]["max"], 9000)
        self.assertEqual(agg["rates"], {"timeout": 0, "partial": 1,
                                        "error": 0, "smali_fallback": 0})
        # Scan bytes median over the runs that recorded them.
        self.assertEqual(agg["scan_bytes"]["crossplatform_scanned_bytes"], 200)
        self.assertEqual(agg["scan_bytes"]["native_libraries_scanned"], 2.0)
        self.assertEqual(agg["scan_bytes"]["crossplatform_opaque_bytes"], 20.0)

    def test_scan_bytes_never_recorded_stay_null_not_zero(self):
        runs = [
            _run_record(scan={"native_libraries_scanned": None}),
            _run_record(scan={"native_libraries_scanned": None}),
        ]
        agg = PFC.aggregate_runs(runs, label="t")
        self.assertIsNone(agg["scan_bytes"]["native_libraries_scanned"])

    def test_rate_counts_are_per_run_not_per_stage(self):
        runs = [
            _run_record({
                "static": {"duration": 1.0, "status": "timeout"},
                "report": {"duration": 1.0, "status": "error"},
            }, total=2.0),
            _run_record({
                "static": {"duration": 1.0, "status": "ok"},
                "report": {"duration": 1.0, "status": "ok"},
            }, total=2.0),
            _run_record({
                "static": {"duration": 1.0, "status": "ok"},
                "report": {"duration": 1.0, "status": "ok"},
            }, total=2.0, smali=True),
        ]
        agg = PFC.aggregate_runs(runs, label="t")
        self.assertEqual(agg["rates"], {"timeout": 1, "partial": 0,
                                        "error": 1, "smali_fallback": 1})
        self.assertEqual(agg["stages"]["static"]["worst_status"], "timeout")

    def test_flapping_stage_warns_and_median_skips_missing(self):
        logs: list[str] = []
        runs = [
            _run_record({"static": {"duration": 1.0, "status": "ok"},
                         "extra": {"duration": 5.0, "status": "ok"}}, total=6.0),
            _run_record({"static": {"duration": 2.0, "status": "ok"}}, total=2.0),
            _run_record({"static": {"duration": 3.0, "status": "ok"}}, total=3.0),
        ]
        agg = PFC.aggregate_runs(runs, label="t", log=logs.append)
        self.assertTrue(any("present in only 1/3 runs" in ln for ln in logs))
        self.assertEqual(agg["stages"]["extra"]["durations"]["p50"], 5.0)

    def test_empty_runs_are_unusable(self):
        with self.assertRaises(PFC.PerfUnavailable):
            PFC.aggregate_runs([], label="t")


class TestCapture(ManifestTestBase):
    """capture(): the cold/warm plan, separation, identity and sanitisation."""

    def setUp(self):
        super().setUp()
        self.calls: list[tuple[str, bool]] = []
        self.measure = self._fake_measure()

    def _fake_measure(self, *, total: float = 10.0):
        counter = {"n": 0}

        def measure(apk, slug, *, work_dir, reports_dir, reset, log=print):
            counter["n"] += 1
            self.calls.append((slug, reset))
            # Asymmetric so the median is distinguishable from mean and last.
            t = total + counter["n"] * 0.5
            return _run_record(total=t, rss=1000 * counter["n"], disk=1000 * counter["n"])

        return measure

    def _capture(self, **kwargs):
        logs: list[str] = []
        defaults = dict(
            manifest_path=self.manifest_path,
            out_path=self.tmp_root / "out" / "baseline.json",
            work_dir=self.tmp_root / "work",
            reports_dir=self.tmp_root / "reports",
            captured_at="2026-12-22T00:00:00Z",
            host={"cores": 4, "cpu": "Test CPU", "ram_gb": 8.0,
                  "kernel": "test-kernel", "system": "Test OS", "python": "3.13.0"},
            tools={"apktool": "1.0", "jadx": "1.0"},
            measure=self.measure,
            log=logs.append,
        )
        defaults.update(kwargs)
        doc = PFC.capture(**defaults)
        return doc, logs

    def test_cold_warm_plan_and_reset_separation(self):
        doc, logs = self._capture()
        family = doc["families"]["synthetic"]
        self.assertEqual(self.calls, [
            (self.slug, True), (self.slug, True),  # cold runs reset
            (self.slug, False), (self.slug, False),  # warm runs do not
        ])
        self.assertEqual(family["cold"]["runs"], 2)
        self.assertEqual(family["warm"]["runs"], 2)
        # MobSF-style separation is structural: cold and warm never mix.
        self.assertIn("cold", family)
        self.assertIn("warm", family)
        self.assertEqual(family["dynamic"], "excluded")
        # The pending family is recorded honestly unmeasured.
        self.assertEqual(doc["families"]["production-scale"]["status"], "pending")
        self.assertIn("gate not armed", doc["families"]["production-scale"]["reason"])

    def test_medians_distinguish_from_mean_and_last(self):
        doc, _ = self._capture()
        family = doc["families"]["synthetic"]
        # 4 runs (2 cold + 2 warm share the counter): totals 10.5/11.0/11.5/12.0.
        self.assertEqual(family["cold"]["total_duration_sec"]["p50"], 10.75)
        self.assertEqual(family["warm"]["total_duration_sec"]["p50"], 11.75)
        self.assertEqual(family["cold"]["peak_rss_kb"]["max"], 2000)

    def test_identity_and_manifest_digest_recorded(self):
        doc, _ = self._capture()
        self.assertEqual(doc["host"]["cpu"], "Test CPU")
        self.assertEqual(doc["tools"], {"apktool": "1.0", "jadx": "1.0"})
        self.assertEqual(doc["iterations"], {"cold": 2, "warm": 2})
        self.assertEqual(doc["schema"], PFC.SCHEMA_BASELINE)
        import hashlib
        self.assertEqual(
            doc["manifest_sha256"],
            hashlib.sha256(self.manifest_path.read_bytes()).hexdigest(),
        )
        self.assertTrue(doc["gate"]["proposed"])
        self.assertEqual(doc["gate"]["p95_regression_fraction"], 0.2)

    def test_iteration_override_is_recorded(self):
        doc, _ = self._capture(iterations={"cold": 1, "warm": 1})
        self.assertEqual(doc["iterations"], {"cold": 1, "warm": 1})
        self.assertEqual(doc["families"]["synthetic"]["cold"]["runs"], 1)
        self.assertEqual(len(self.calls), 2)

    def test_missing_apk_is_unusable(self):
        (self.tmp_root / "apks" / "synthetic.apk").unlink()
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            self._capture()
        self.assertIn("pinned APK is missing", str(ctx.exception))

    def test_measure_returning_no_record_is_unusable(self):
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            self._capture(measure=lambda *a, **k: None)
        self.assertIn("no measurement record", str(ctx.exception))

    def test_written_document_has_no_host_paths_or_secrets(self):
        doc, _ = self._capture()
        text = json.dumps(C.read_json(self.tmp_root / "out" / "baseline.json"))
        self.assertNotIn(str(self.tmp_root), text)
        self.assertNotIn(str(ROOT), text)
        self.assertNotIn("api_key", text)
        # Every documented scan-byte field exists, null when unmeasured.
        family = doc["families"]["synthetic"]
        self.assertIn("scan_bytes", family["cold"])

    def test_host_path_in_identity_is_refused(self):
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            self._capture(host={"cores": 4, "cpu": f"{ROOT}/cpu", "ram_gb": 8.0,
                                "kernel": "k", "system": "s", "python": "3"})
        self.assertIn("absolute path", str(ctx.exception))

    def test_credential_shaped_identity_key_is_refused(self):
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            self._capture(tools={"jadx": "1.0", "NVD_API_KEY": "secret"})
        self.assertIn("credential-shaped key", str(ctx.exception))


WRAPPER_TEMPLATE = """#!/usr/bin/env python3
import json, sys, time
from pathlib import Path
args = sys.argv[1:]
wd = Path(args[args.index("--work-dir") + 1])
slug = "@SLUG@"
d = wd / slug
d.mkdir(parents=True, exist_ok=True)
(d / "run_manifest.json").write_text(json.dumps({
    "schema_version": "1.0", "package_slug": slug,
    "stages": {
        "inventory": {"status": "ok", "duration_sec": 0.4, "budget_exceeded": False},
        "static": {"status": "ok", "duration_sec": 6.0, "budget_exceeded": False},
    },
@TOTAL_LINE@}))
(d / "static.json").write_text(json.dumps({
    "package": slug,
    "coverage": {"fallback": "jadx",
                 "native_scan": {"libraries_scanned": @LIBS@}},
}))
time.sleep(@SLEEP@)
sys.exit(@RC@)
"""


class TestRunMeasurement(ManifestTestBase):
    """_measure_pipeline_run() against a fake pipeline wrapper."""

    def setUp(self):
        super().setUp()
        self.work = self.tmp_root / "work"
        self.reports = self.tmp_root / "reports"
        self.apk = self.tmp_root / "apks" / "synthetic.apk"

    def _write_wrapper(self, *, sleep: float = 0.4, rc: int = 0,
                       drop_total: bool = False, libs: str = "1"):
        total_line = ('    "note": "no total recorded",'
                      if drop_total else '    "total_duration_sec": 6.4,')
        wrapper = self.tmp_root / "sec-audit"
        wrapper.write_text(
            WRAPPER_TEMPLATE
            .replace("@SLUG@", self.slug)
            .replace("@TOTAL_LINE@", total_line)
            .replace("@LIBS@", libs)
            .replace("@SLEEP@", str(sleep))
            .replace("@RC@", str(rc)),
            encoding="utf-8",
        )
        wrapper.chmod(0o755)

    def _measure(self, *, reset: bool = False):
        logs: list[str] = []
        record = PFC._measure_pipeline_run(
            self.apk, self.slug, work_dir=self.work, reports_dir=self.reports,
            reset=reset, log=logs.append,
        )
        return record, logs

    @unittest.skipUnless(PFC.PROC_AVAILABLE, "/proc unavailable")
    def test_measures_stages_rss_disk_and_scan_bytes(self):
        self._write_wrapper()
        record, logs = self._measure()
        self.assertEqual(set(record["stages"]), {"inventory", "static"})
        self.assertEqual(record["total_duration_sec"], 6.4)
        self.assertGreater(record["duration_sec"], 0.0)
        self.assertGreater(record["peak_rss_kb"], 0)
        self.assertGreaterEqual(record["rss_samples"], 1)
        self.assertGreater(record["work_disk"]["bytes"], 0)
        self.assertGreater(record["work_disk"]["files"], 0)
        self.assertEqual(record["scan_bytes"]["native_libraries_scanned"], 1)
        self.assertEqual(record["scan_bytes"]["crossplatform_scanned_bytes"], None)
        self.assertFalse(record["smali_fallback"])

    def test_reset_is_forwarded(self):
        self._write_wrapper()
        with mock.patch.object(PFC.OBS, "_reset_fixture_state") as reset:
            self._measure(reset=True)
        reset.assert_called_once()
        self.assertEqual(reset.call_args.args[0], self.slug)
        self.assertEqual(reset.call_args.args[1], self.work)

    def test_reset_failure_is_unusable(self):
        self._write_wrapper()
        with mock.patch.object(
            PFC.OBS, "_reset_fixture_state",
            side_effect=SnapshotUnavailable("clean --yes failed (rc=1)"),
        ):
            with self.assertRaises(PFC.PerfUnavailable) as ctx:
                self._measure(reset=True)
        self.assertIn("clean --yes failed", str(ctx.exception))

    def test_nonzero_pipeline_exit_is_unusable(self):
        self._write_wrapper(rc=7)
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            self._measure()
        self.assertIn("exited 7", str(ctx.exception))

    def test_invocation_timeout_kills_and_is_unusable(self):
        self._write_wrapper(sleep=8.0)
        with mock.patch.object(PFC, "RUN_TIMEOUT_SEC", 0.5):
            with self.assertRaises(PFC.PerfUnavailable) as ctx:
                self._measure()
        self.assertIn("exceeded 0.5s", str(ctx.exception))
        self.assertIn("unusable run", str(ctx.exception))

    def test_missing_total_duration_is_unusable(self):
        self._write_wrapper(drop_total=True)
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            self._measure()
        self.assertIn("no total_duration_sec", str(ctx.exception))

    def test_corrupt_scan_byte_field_is_unusable(self):
        # The wrapper itself writes the corrupt coverage field, so the run's
        # own artefact is what fails validation.
        self._write_wrapper(libs='"many"')
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            self._measure()
        self.assertIn("native_libraries_scanned", str(ctx.exception))

    def test_missing_wrapper_is_unusable(self):
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            self._measure()
        self.assertIn("could not be executed", str(ctx.exception))






# ---------------------------------------------------------------------------
# Gate tests: a schema-valid synthetic baseline document helper

def _dist(p50: float, p95: float | None = None, max_: float | None = None) -> dict:
    return {
        "p50": p50,
        "p95": p50 if p95 is None else p95,
        "max": p50 if max_ is None else max_,
    }


def _mode_entry(*, static_p95: float = 6.0, total_p95: float = 11.0,
                rates: dict | None = None, stages: dict | None = None) -> dict:
    if stages is None:
        stages = {
            "static": {"durations": _dist(5.0, static_p95, static_p95 + 0.5),
                       "worst_status": "ok"},
            "report": {"durations": _dist(1.0, 2.0, 2.5), "worst_status": "ok"},
        }
    return {
        "runs": 5,
        "stages": stages,
        "total_duration_sec": _dist(total_p95 - 1.0, total_p95, total_p95 + 1.0),
        "peak_rss_kb": _dist(1000, 1500, 1500),
        "work_disk_bytes": _dist(1000, 2000, 2000),
        "scan_bytes": {"crossplatform_scanned_bytes": None,
                       "crossplatform_opaque_bytes": None,
                       "crossplatform_total_bytes": None,
                       "native_libraries_scanned": 1},
        "rates": rates or {"timeout": 0, "partial": 0, "error": 0,
                           "smali_fallback": 0},
    }


def _baseline_doc(**over) -> dict:
    doc = {
        "schema": PFC.SCHEMA_BASELINE,
        "captured_at": "2026-12-22T00:00:00Z",
        "manifest_sha256": "a" * 64,
        "manifest_iterations": {"cold": 5, "warm": 5},
        "iterations": {"cold": 5, "warm": 5},
        "host": {"cores": 4, "cpu": "Test CPU", "ram_gb": 8.0,
                 "kernel": "test-kernel", "system": "Test OS", "python": "3.13.0"},
        "tools": {"apktool": "1.0", "jadx": "1.0"},
        "gate": {"p95_regression_fraction": 0.2, "proposed": True},
        "mobsf": {"cold_warm_separated": True, "note": "warm-cache caveat"},
        "dynamic": "excluded",
        "families": {
            "synthetic": {
                "status": "measured",
                "role": "calibration",
                "apps": {"com.example.measured": {
                    "apk": "apks/synthetic.apk", "sha256": "b" * 64}},
                "dynamic": "excluded",
                "cold": _mode_entry(),
                "warm": _mode_entry(),
            },
        },
    }
    doc.update(over)
    return doc


class TestBaselineValidation(unittest.TestCase):
    def test_helper_document_is_schema_valid(self):
        PFC.validate_baseline(_baseline_doc())

    def test_pending_family_needs_a_reason(self):
        doc = _baseline_doc(families={"production-scale": {"status": "pending"}})
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            PFC.validate_baseline(doc)
        self.assertIn("must say why", str(ctx.exception))

    def test_measured_family_needs_both_modes(self):
        doc = _baseline_doc()
        del doc["families"]["synthetic"]["warm"]
        with self.assertRaises(PFC.PerfUnavailable):
            PFC.validate_baseline(doc)

    def test_unknown_worst_status_is_refused(self):
        doc = _baseline_doc()
        doc["families"]["synthetic"]["cold"]["stages"]["static"]["worst_status"] = "bogus"
        with self.assertRaises(PFC.PerfUnavailable) as ctx:
            PFC.validate_baseline(doc)
        self.assertIn("known status vocabulary", str(ctx.exception))

    def test_null_rss_distributions_are_valid(self):
        doc = _baseline_doc()
        doc["families"]["synthetic"]["cold"]["peak_rss_kb"] = _dist(None, None, None)
        PFC.validate_baseline(doc)


class TestGate(unittest.TestCase):
    def test_identical_documents_are_clean(self):
        base = _baseline_doc()
        fresh = json.loads(json.dumps(base))
        self.assertEqual(PFC.gate_unusable(fresh, base), [])
        self.assertEqual(PFC.gate_regressions(fresh, base, budgets={}), [])
        self.assertEqual(PFC.gate_notes(fresh, base), [])

    def test_identity_mismatch_requests_recapture_not_regression(self):
        base = _baseline_doc()
        fresh = json.loads(json.dumps(base))
        fresh["host"]["cpu"] = "Other CPU"
        unusable = PFC.gate_unusable(fresh, base)
        self.assertEqual(len(unusable), 1)
        self.assertIn("re-capture", unusable[0])
        # An identity mismatch is never allowed to read as a duration
        # regression: the comparison must not run at all.
        self.assertEqual(PFC.gate_regressions(fresh, base, budgets={}), [])

    def test_tool_mismatch_requests_recapture(self):
        base = _baseline_doc()
        fresh = json.loads(json.dumps(base))
        fresh["tools"]["jadx"] = "2.0"
        unusable = PFC.gate_unusable(fresh, base)
        self.assertTrue(any("tools" in line for line in unusable), unusable)

    def test_manifest_plan_change_requests_recapture(self):
        base = _baseline_doc()
        fresh = json.loads(json.dumps(base))
        fresh["manifest_sha256"] = "c" * 64
        unusable = PFC.gate_unusable(fresh, base)
        self.assertTrue(any("manifest_sha256" in line for line in unusable), unusable)

    def test_iteration_count_mismatch_requests_recapture(self):
        base = _baseline_doc()
        fresh = json.loads(json.dumps(base))
        fresh["iterations"] = {"cold": 1, "warm": 1}
        unusable = PFC.gate_unusable(fresh, base)
        self.assertTrue(any("iterations" in line for line in unusable), unusable)

    def test_baseline_measured_family_missing_from_fresh(self):
        base = _baseline_doc()
        fresh = json.loads(json.dumps(base))
        fresh["families"]["synthetic"] = {"status": "pending",
                                          "reason": "not captured"}
        unusable = PFC.gate_unusable(fresh, base)
        self.assertTrue(any("re-capture" in line for line in unusable), unusable)

    def test_p95_beyond_proposed_fraction_is_a_reviewed_regression(self):
        base = _baseline_doc()
        fresh = json.loads(json.dumps(base))
        # baseline static p95 6.0 -> bound 7.2; 7.3 fires, 7.2 does not.
        for mode in ("cold", "warm"):
            fresh["families"]["synthetic"][mode]["stages"]["static"]["durations"] = \
                _dist(5.0, 7.3, 8.0)
        regs = PFC.gate_regressions(fresh, base, budgets={})
        self.assertEqual(len(regs), 2, regs)
        for reg in regs:
            self.assertIn("proposed threshold", reg)
            self.assertIn("7.3s exceeds 6s + 20%", reg)
        fresh["families"]["synthetic"]["cold"]["stages"]["static"]["durations"] = \
            _dist(5.0, 7.2, 8.0)
        regs = PFC.gate_regressions(fresh, base, budgets={})
        self.assertEqual(len(regs), 1, regs)
        self.assertIn("warm", regs[0])

    def test_faster_or_equal_p95_is_never_a_regression(self):
        base = _baseline_doc()
        fresh = json.loads(json.dumps(base))
        for mode in ("cold", "warm"):
            fresh["families"]["synthetic"][mode]["stages"]["static"]["durations"] = \
                _dist(2.0, 3.0, 3.0)
        self.assertEqual(PFC.gate_regressions(fresh, base, budgets={}), [])

    def test_total_p95_is_gated(self):
        base = _baseline_doc()
        fresh = json.loads(json.dumps(base))
        for mode in ("cold", "warm"):
            fresh["families"]["synthetic"][mode]["total_duration_sec"] = \
                _dist(20.0, 14.0, 15.0)
        regs = PFC.gate_regressions(fresh, base, budgets={})
        self.assertEqual(len(regs), 2, regs)
        self.assertTrue(all("total p95" in r for r in regs), regs)

    def test_new_timeout_always_blocks(self):
        base = _baseline_doc()
        fresh = json.loads(json.dumps(base))
        for mode in ("cold", "warm"):
            fresh["families"]["synthetic"][mode]["rates"]["timeout"] = 1
        regs = PFC.gate_regressions(fresh, base, budgets={})
        self.assertEqual(len(regs), 2, regs)
        self.assertTrue(all("a new timeout always blocks" in r for r in regs), regs)

    def test_baseline_timeout_does_not_block_a_clean_fresh_run(self):
        base = _baseline_doc()
        for mode in ("cold", "warm"):
            base["families"]["synthetic"][mode]["rates"]["timeout"] = 1
        fresh = json.loads(json.dumps(base))
        self.assertEqual(PFC.gate_regressions(fresh, base, budgets={}), [])

    def test_absolute_budget_violation_blocks_below_the_relative_bound(self):
        base = _baseline_doc()
        fresh = json.loads(json.dumps(base))
        # fresh static p95 7.1: under the 7.2 relative bound, over the 7.0
        # budget - the absolute rule must still fire.
        for mode in ("cold", "warm"):
            fresh["families"]["synthetic"][mode]["stages"]["static"]["durations"] = \
                _dist(5.0, 7.1, 8.0)
        regs = PFC.gate_regressions(fresh, base, budgets={"static": 7.0})
        self.assertEqual(len(regs), 2, regs)
        self.assertTrue(all("config budget" in r for r in regs), regs)

    def test_pending_to_measured_is_a_note_not_a_regression(self):
        base = _baseline_doc()
        base["families"]["production-scale"] = {
            "status": "pending", "role": "production-scale",
            "reason": "no measured capture - gate not armed"}
        fresh = json.loads(json.dumps(base))
        measured = json.loads(json.dumps(base["families"]["synthetic"]))
        fresh["families"]["production-scale"] = measured
        self.assertEqual(PFC.gate_regressions(fresh, base, budgets={}), [])
        notes = PFC.gate_notes(fresh, base)
        self.assertTrue(any("production-scale" in n and "arm the gate" in n
                            for n in notes), notes)

    def test_fresh_only_stage_and_family_are_notes(self):
        base = _baseline_doc()
        fresh = json.loads(json.dumps(base))
        for mode in ("cold", "warm"):
            fresh["families"]["synthetic"][mode]["stages"]["sbom"] = {
                "durations": _dist(1.0, 1.5, 2.0), "worst_status": "ok"}
        fresh["families"]["extra-family"] = {"status": "pending", "reason": "r"}
        notes = PFC.gate_notes(fresh, base)
        self.assertTrue(any("sbom appears only in the fresh capture" in n
                            for n in notes), notes)
        self.assertTrue(any("extra-family" in n for n in notes), notes)
        self.assertEqual(PFC.gate_regressions(fresh, base, budgets={}), [])

    def test_gate_routes_unusable_before_regressions(self):
        base = _baseline_doc()
        fresh = json.loads(json.dumps(base))
        fresh["host"]["cpu"] = "Other CPU"
        for mode in ("cold", "warm"):
            fresh["families"]["synthetic"][mode]["stages"]["static"]["durations"] = \
                _dist(5.0, 99.0, 99.0)
        # Identity mismatches are exit-2 material: the printer routes them to
        # re-capture before any threshold comparison, so a foreign host can
        # never read as a regression.
        rc = PFC._print_gate(fresh, base, budgets={})
        self.assertEqual(rc, PFC.EXIT_RECAPTURE)


class MainTestBase(ManifestTestBase):
    """main() flows with the synthetic manifest and a fake measure seam."""

    def setUp(self):
        super().setUp()
        self.counter = {"n": 0}

        def measure(apk, slug, *, work_dir, reports_dir, reset, log=print):
            self.counter["n"] += 1
            return _run_record(total=10.0 + self.counter["n"] * 0.25)

        self.measure = measure
        self.work = self.tmp_root / "work"
        self.reports = self.tmp_root / "reports"
        self.out_path = self.tmp_root / "out" / "fresh.json"
        self.baseline_path = self.tmp_root / "committed" / "baseline.json"

    def _main(self, *argv):
        out = io.StringIO()
        call = [
            "--manifest", str(self.manifest_path),
            "--work-dir", str(self.work),
            "--reports-dir", str(self.reports),
            *argv,
        ]
        patches = [
            mock.patch.object(PFC, "_measure_pipeline_run",
                              side_effect=self.measure),
            mock.patch.object(PFC, "host_identity",
                              return_value={"cores": 4, "cpu": "Test CPU",
                                            "ram_gb": 8.0, "kernel": "test-kernel",
                                            "system": "Test OS", "python": "3.13.0"}),
            mock.patch.object(PFC, "tool_versions",
                              return_value={"apktool": "1.0", "jadx": "1.0"}),
            mock.patch.object(C, "work_dir", return_value=self.work),
            mock.patch.object(C, "reports_dir", return_value=self.reports),
        ]
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            with contextlib.redirect_stdout(out):
                rc = PFC.main(call)
        return rc, out.getvalue()

    def _commit_baseline(self) -> dict:
        rc, _ = self._main("--out", str(self.out_path))
        assert rc == 0
        baseline = C.read_json(self.out_path)
        self.baseline_path.parent.mkdir(parents=True, exist_ok=True)
        C.write_json(self.baseline_path, baseline)
        return baseline


class TestMainFlows(MainTestBase):
    def test_capture_writes_the_document(self):
        rc, out = self._main("--out", str(self.out_path))
        self.assertEqual(rc, 0)
        doc = C.read_json(self.out_path)
        self.assertEqual(doc["schema"], PFC.SCHEMA_BASELINE)
        self.assertEqual(doc["families"]["synthetic"]["status"], "measured")
        self.assertIn("perf baseline written", out)
        self.assertIn("synthetic cold: 2 runs", out)

    def test_check_identical_documents_is_clean(self):
        self._commit_baseline()
        rc, out = self._main("--check", str(self.out_path), str(self.baseline_path))
        self.assertEqual(rc, 0)
        self.assertIn("OK: no performance regressions", out)

    def test_check_without_baseline_is_not_armed(self):
        self._commit_baseline()
        rc, out = self._main("--check", str(self.out_path),
                             str(self.tmp_root / "nope.json"))
        self.assertEqual(rc, 0)
        self.assertIn("gate not armed", out)

    def test_check_with_missing_fresh_is_unusable(self):
        self._commit_baseline()
        rc, out = self._main("--check", str(self.tmp_root / "missing.json"),
                             str(self.baseline_path))
        self.assertEqual(rc, PFC.EXIT_RECAPTURE)

    def test_check_with_corrupt_fresh_is_unusable(self):
        self._commit_baseline()
        bad = self.tmp_root / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        rc, out = self._main("--check", str(bad), str(self.baseline_path))
        self.assertEqual(rc, PFC.EXIT_RECAPTURE)
        self.assertIn("error:", out)

    def test_check_blocks_on_a_p95_regression(self):
        self._commit_baseline()
        fresh = C.read_json(self.out_path)
        for mode in ("cold", "warm"):
            fresh["families"]["synthetic"][mode]["stages"]["static"]["durations"] = \
                _dist(5.0, 99.0, 99.0)
        C.write_json(self.out_path, fresh)
        rc, out = self._main("--check", str(self.out_path), str(self.baseline_path))
        self.assertEqual(rc, PFC.EXIT_REGRESSION)
        self.assertIn("proposed threshold", out)

    def test_check_blocks_on_a_new_timeout(self):
        self._commit_baseline()
        fresh = C.read_json(self.out_path)
        for mode in ("cold", "warm"):
            fresh["families"]["synthetic"][mode]["rates"]["timeout"] = 1
        C.write_json(self.out_path, fresh)
        rc, out = self._main("--check", str(self.out_path), str(self.baseline_path))
        self.assertEqual(rc, PFC.EXIT_REGRESSION)
        self.assertIn("a new timeout always blocks", out)

    def test_check_refuses_a_foreign_host(self):
        self._commit_baseline()
        fresh = C.read_json(self.out_path)
        fresh["host"]["cpu"] = "Other CPU"
        C.write_json(self.out_path, fresh)
        rc, out = self._main("--check", str(self.out_path), str(self.baseline_path))
        self.assertEqual(rc, PFC.EXIT_RECAPTURE)
        self.assertIn("re-capture", out)
        self.assertNotIn("regression:", out)

    def test_against_gate_on_capture(self):
        self._commit_baseline()
        # A second capture with identical fakes: the counter continues, so
        # durations differ slightly but stay far below the threshold.
        rc, out = self._main("--out", str(self.out_path),
                             "--against", str(self.baseline_path))
        self.assertEqual(rc, 0)
        self.assertIn("OK: no performance regressions", out)

    def test_against_gate_without_a_baseline_is_not_armed(self):
        rc, out = self._main("--out", str(self.out_path),
                             "--against", str(self.baseline_path))
        self.assertEqual(rc, 0)
        self.assertIn("gate not armed", out)

    def test_fraction_override_is_honoured(self):
        self._commit_baseline()
        fresh = C.read_json(self.out_path)
        for mode in ("cold", "warm"):
            fresh["families"]["synthetic"][mode]["stages"]["static"]["durations"] = \
                _dist(5.0, 6.9, 7.0)
        C.write_json(self.out_path, fresh)
        rc, out = self._main("--check", str(self.out_path), str(self.baseline_path),
                             "--fraction", "0.05")
        self.assertEqual(rc, PFC.EXIT_REGRESSION)

    def test_invalid_fraction_is_unusable(self):
        self._commit_baseline()
        rc, out = self._main("--check", str(self.out_path), str(self.baseline_path),
                             "--fraction", "1.5")
        self.assertEqual(rc, PFC.EXIT_RECAPTURE)


class TestWorkflowPolicy(unittest.TestCase):
    """perf-snapshot.yml: scheduled/manual only, fixed runner, no secrets,
    no error suppression, and it wires the fresh operational snapshots in."""

    def setUp(self):
        self.assertTrue(WORKFLOW.exists(), f"{WORKFLOW} must exist")
        self.text = WORKFLOW.read_text(encoding="utf-8")
        self.head = self.text.split("jobs:", 1)[0]

    def test_is_scheduled_and_manual_only_never_push_gated(self):
        self.assertIn("workflow_dispatch:", self.head)
        self.assertIn("schedule:", self.head)
        self.assertIn("cron:", self.head)
        for banned in ("push:", "pull_request:", "[push]", "[pull_request]"):
            self.assertNotIn(banned, self.head, banned)

    def test_runs_on_the_fixed_self_hosted_runner(self):
        self.assertIn("runs-on: [self-hosted, perf]", self.text)

    def test_is_least_privilege_and_blocking(self):
        self.assertIn("permissions:\n  contents: read", self.text)
        self.assertNotIn("continue-on-error", self.text)
        self.assertNotIn("${{ secrets.", self.text)
        # It provisions nothing from the pre-provisioned workspace and keeps
        # no checkout credentials (same posture as device-smoke).
        self.assertIn("persist-credentials: false", self.text)
        self.assertIn("clean: false", self.text)
        self.assertIn("ref: main", self.text)

    def test_wires_the_fresh_snapshots_and_the_gate(self):
        self.assertIn("scripts/observe_snapshot.py", self.text)
        self.assertIn("scripts/perf_capture.py", self.text)
        self.assertIn("preflight", self.text)

    def test_uploads_only_review_artifacts(self):
        self.assertIn("actions/upload-artifact@", self.text)
        # Pinned action SHA with a version comment, like every other action.
        self.assertRegex(
            self.text, r"uses: actions/upload-artifact@[0-9a-f]{40}\s+# v\d"
        )
        self.assertNotIn("reports/SUMMARY", self.text)

    def test_documented_fixed_host_points_at_the_workflow(self):
        runbook = (ROOT / "RUNBOOK.md").read_text(encoding="utf-8")
        self.assertIn("perf-snapshot.yml", runbook)
        readme = (ROOT / "audit" / "README.md").read_text(encoding="utf-8")
        self.assertIn("perf_capture.py", readme)


if __name__ == "__main__":
    unittest.main()
