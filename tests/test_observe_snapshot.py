"""Tests for the observability snapshot gate (P11).

``scripts/observe_snapshot.py`` turns the four fixtures' pipeline artifacts
into one deterministic committed snapshot and re-checks it for regressions.
These tests pin the derivation (statuses/durations/counts, volatile fields
excluded, byte determinism), every documented regression rule, the exit-code
contract, and the shape of the committed baseline itself.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT), str(ROOT / "audit")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from lib import common as C  # noqa: E402
from scripts import observe_snapshot as OBS  # noqa: E402

FIXTURES = (
    ("f-a.apk", "org.fix.a"),
    ("f-b.apk", "org.fix.b"),
)

STAGES = {
    "inventory": {"status": "ok", "duration_sec": 0.4, "budget_exceeded": False},
    "static": {
        "status": "ok",
        "duration_sec": 45.6,
        "budget_exceeded": False,
        "tool_versions": {"jadx": "1.5.6", "apktool": "3.0.3"},
        "recorded_at": "2026-01-01T00:00:00+0000",
    },
    "report": {"status": "ok", "duration_sec": 2.51, "budget_exceeded": True},
}

FINDINGS = [
    {"rule_id": "R-1", "severity": "critical", "confidence": "confirmed", "source": "static"},
    {"rule_id": "R-2", "severity": "high", "confidence": "likely", "source": "static"},
    {"rule_id": "R-3", "severity": "low", "confidence": "potential", "source": "mobsf"},
]


class SnapshotTestBase(unittest.TestCase):
    """Base with a tmp tree holding synthetic artifacts for two fixtures."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.work = base / "work"
        self.reports = base / "reports"
        self.apks = base / "apks"
        self.baseline = base / "baseline.json"
        self.apk_of = {slug: name for name, slug in FIXTURES}
        # main() reads the module-level FIXTURES at call time; substitute the
        # synthetic pair so main-level tests never touch the real artifacts.
        patcher = mock.patch.object(OBS, "FIXTURES", FIXTURES)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name, slug in FIXTURES:
            self._write_fixture(slug, apk_bytes=f"apk-{slug}".encode())

    def _write_fixture(self, slug: str, *, apk_bytes: bytes | None = None, stages=None,
                       findings=None, total: float = 48.5):
        apk = self.apks / self.apk_of[slug]
        apk.parent.mkdir(parents=True, exist_ok=True)
        if apk_bytes is not None:
            apk.write_bytes(apk_bytes)
        manifest = {
            "schema_version": "1.0",
            "package_slug": slug,
            "stages": json.loads(json.dumps(stages if stages is not None else STAGES)),
            "total_duration_sec": total,
            "updated_at": "2026-01-01T00:00:00+0000",
        }
        C.write_json(self.work / slug / "run_manifest.json", manifest)
        C.write_json(
            self.reports / f"{slug}-findings.json",
            json.loads(json.dumps(findings if findings is not None else FINDINGS)),
        )

    def _snapshot(self, **kwargs):
        return OBS.build_snapshot(
            self.work, self.reports, fixtures=FIXTURES, apks_dir=self.apks, **kwargs
        )


class TestBuildSnapshot(SnapshotTestBase):
    def test_shape_and_values(self):
        """Stages are int-rounded with the over-budget flag; counts aggregate."""
        snap = self._snapshot()
        self.assertEqual(snap["schema_version"], "1.0")
        fx = snap["fixtures"]["org.fix.a"]
        self.assertEqual(
            fx["stages"],
            {
                "inventory": {"status": "ok", "duration_sec": 0, "over_budget": False},
                "static": {"status": "ok", "duration_sec": 46, "over_budget": False},
                "report": {"status": "ok", "duration_sec": 3, "over_budget": True},
            },
        )
        self.assertEqual(fx["total_duration_sec"], 48)
        self.assertEqual(fx["tools"], {"apktool": "3.0.3", "jadx": "1.5.6"})
        apk_hash = hashlib.sha256(b"apk-org.fix.a").hexdigest()
        self.assertEqual(fx["apk_sha256"], apk_hash)
        self.assertEqual(
            fx["findings"],
            {
                "total": 3,
                "by_severity": {
                    "critical": 1, "high": 1, "medium": 0, "low": 1, "info": 0,
                },
                "by_confidence": {"confirmed": 1, "likely": 1, "potential": 1},
                "by_source": {"mobsf": 1, "static": 2},
            },
        )

    def test_volatile_fields_do_not_leak(self):
        """recorded_at/updated_at and host paths must not reach the snapshot."""
        snap = self._snapshot()
        text = json.dumps(snap)
        self.assertNotIn("recorded_at", text)
        self.assertNotIn("updated_at", text)
        self.assertNotIn(str(self.work), text)
        self.assertNotIn(str(self.reports), text)

    def test_deterministic_bytes(self):
        """The same artifacts always render the same snapshot bytes."""
        first, second = self.baseline.parent / "s1.json", self.baseline.parent / "s2.json"
        C.write_json(first, self._snapshot(), sort_keys=True)
        C.write_json(second, self._snapshot(), sort_keys=True)
        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_missing_artifacts_raise(self):
        """A partial capture must refuse to build, never silently shrink."""
        (self.work / "org.fix.a" / "run_manifest.json").unlink()
        with self.assertRaises(OBS.SnapshotUnavailable):
            self._snapshot()
        self._write_fixture("org.fix.a")
        (self.reports / "org.fix.b-findings.json").unlink()
        with self.assertRaises(OBS.SnapshotUnavailable):
            self._snapshot()
        C.write_json(self.reports / "org.fix.b-findings.json", FINDINGS)
        (self.apks / self.apk_of["org.fix.b"]).unlink()
        with self.assertRaises(OBS.SnapshotUnavailable):
            self._snapshot()

    def test_non_dict_findings_and_missing_fields_count_as_unknown(self):
        """Defensive counting: schema violations surface, never crash."""
        findings = [
            {"severity": "high", "confidence": "confirmed", "source": "static"},
            "not-a-dict",
            {},
        ]
        self._write_fixture("org.fix.a", findings=findings)
        counts = self._snapshot()["fixtures"]["org.fix.a"]["findings"]
        self.assertEqual(counts["total"], 3)
        self.assertEqual(counts["by_severity"]["high"], 1)
        self.assertEqual(counts["by_severity"]["unknown"], 2)
        self.assertEqual(counts["by_confidence"]["unknown"], 2)
        self.assertEqual(counts["by_source"]["unknown"], 2)

    def test_null_and_non_string_field_values_degrade_to_unknown(self):
        """A JSON null (key present) or non-string value must never reach
        Counter/sorted() as a mixed-type key - it buckets as "unknown"."""
        findings = [
            {"severity": None, "confidence": ["likely"], "source": 5},
            {"severity": "high", "confidence": "confirmed", "source": "static"},
        ]
        self._write_fixture("org.fix.a", findings=findings)
        counts = self._snapshot()["fixtures"]["org.fix.a"]["findings"]
        self.assertEqual(counts["total"], 2)
        self.assertEqual(counts["by_severity"]["unknown"], 1)
        self.assertEqual(counts["by_severity"]["high"], 1)
        self.assertEqual(counts["by_confidence"]["unknown"], 1)
        self.assertEqual(counts["by_confidence"]["confirmed"], 1)
        self.assertEqual(counts["by_source"]["unknown"], 1)
        self.assertEqual(counts["by_source"]["static"], 1)
        # The snapshot must also serialize: sort_keys over mixed buckets.
        json.dumps(self._snapshot(), sort_keys=True)

    def test_non_numeric_durations_are_unusable_input(self):
        """A corrupt (non-numeric) duration raises SnapshotUnavailable - the
        documented exit-2 path, never a TypeError."""
        stages = {"static": {"status": "ok", "duration_sec": "45", "budget_exceeded": False}}
        self._write_fixture("org.fix.a", stages=stages)
        with self.assertRaises(OBS.SnapshotUnavailable):
            self._snapshot()
        self._write_fixture("org.fix.a", total="48.5")
        with self.assertRaises(OBS.SnapshotUnavailable):
            self._snapshot()

    def test_apk_path_that_is_a_directory_is_unusable_input(self):
        """exists() is true for a directory; sha256_file would raise
        IsADirectoryError - the snapshot must refuse it as input instead."""
        apk = self.apks / self.apk_of["org.fix.a"]
        apk.unlink()
        apk.mkdir()
        self.addCleanup(apk.rmdir)
        with self.assertRaises(OBS.SnapshotUnavailable):
            self._snapshot()

    def test_tool_version_conflict_records_both_stages(self):
        """Two stages reporting different versions for one tool must not
        silently let the alphabetically-last stage win."""
        stages = {
            "sca": {"status": "ok", "duration_sec": 1, "budget_exceeded": False,
                    "tool_versions": {"jadx": "2.0"}},
            "static": {"status": "ok", "duration_sec": 1, "budget_exceeded": False,
                       "tool_versions": {"jadx": "1.5.6"}},
        }
        self._write_fixture("org.fix.a", stages=stages)
        tools = self._snapshot()["fixtures"]["org.fix.a"]["tools"]
        self.assertEqual(tools["jadx"], {"sca": "2.0", "static": "1.5.6"})


def _mini(slug: str, *, status="ok", duration=0, over_budget=False, sha="sha-a",
          findings=None, stages=None):
    """A hand-built fixture snapshot entry for pure regressions()/notes() tests."""
    if stages is None:
        stages = {
            "static": {
                "status": status,
                "duration_sec": duration,
                "over_budget": over_budget,
            }
        }
    return {
        "apk_sha256": sha,
        "tools": {"jadx": "1.5.6"},
        "total_duration_sec": duration,
        "stages": stages,
        "findings": findings
        if findings is not None
        else {
            "total": 1,
            "by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
            "by_confidence": {"confirmed": 1, "likely": 0, "potential": 0},
            "by_source": {"static": 1},
        },
    }


def _pair(**base_kw):
    return {slug: _mini(slug, **base_kw) for _, slug in FIXTURES}


class TestRegressions(unittest.TestCase):
    def test_identical_snapshots_are_clean(self):
        base = {"schema_version": "1.0", "fixtures": _pair(duration=45)}
        self.assertEqual(OBS.regressions(base, json.loads(json.dumps(base))), [])

    def test_status_regression_is_ranked(self):
        slug = "org.fix.a"

        def snap(status):
            return {"fixtures": {slug: _mini(slug, status=status)}}

        regs = OBS.regressions(snap("ok"), snap("error"))
        self.assertEqual(len(regs), 1)
        self.assertIn("status regressed 'ok' -> 'error'", regs[0])
        self.assertEqual(OBS.regressions(snap("error"), snap("ok")), [])
        self.assertTrue(OBS.regressions(snap("ok"), snap("partial")))
        self.assertEqual(OBS.regressions(snap("partial"), snap("ok")), [])
        self.assertEqual(OBS.regressions(snap("ran_no_findings"), snap("ok")), [])
        # An unseen status ranks worst: the gate fails closed.
        self.assertTrue(OBS.regressions(snap("error"), snap("exploded")))

    def test_missing_stage_is_regression(self):
        slug = "org.fix.a"
        base = {"fixtures": {slug: _mini(slug, stages={
            "static": {"status": "ok", "duration_sec": 1, "over_budget": False},
            "sca": {"status": "ok", "duration_sec": 1, "over_budget": False},
        })}}
        fresh = {"fixtures": {slug: _mini(slug)}}
        regs = OBS.regressions(base, fresh)
        self.assertEqual(regs, [f"{slug}: stage sca missing from the fresh run"])

    def test_missing_fixture_is_regression(self):
        base = {"fixtures": _pair(duration=1)}
        fresh = {"fixtures": {"org.fix.a": _mini("org.fix.a", duration=1)}}
        self.assertEqual(
            OBS.regressions(base, fresh),
            ["org.fix.b: fixture missing from the fresh snapshot"],
        )

    def test_malformed_snapshots_fail_closed(self):
        self.assertEqual(OBS.regressions({}, {}), ["snapshot structure invalid (missing fixtures map)"])

    def test_corrupt_baseline_numbers_fail_closed_without_crashing(self):
        """A hand-edited baseline (string durations, null count keys) must
        coerce (non-numeric duration reads as 0 -> the floor applies) and
        never raise - mixed-type count keys must sort safely too."""
        slug = "org.fix.a"
        corrupt = {"fixtures": {slug: {
            "apk_sha256": "s",
            "tools": {},
            "total_duration_sec": "45",
            "stages": {"static": {"status": "ok", "duration_sec": "45", "over_budget": False}},
            "findings": {"total": 1, "by_severity": {None: 1, "high": 2},
                         "by_confidence": {}, "by_source": {}},
        }}}
        fresh = {"fixtures": {slug: _mini(slug, duration=11)}}
        regs = OBS.regressions(corrupt, fresh)
        # "45" reads as 0, so the 10s floor governs: 11s fails closed.
        self.assertTrue(any("stage static duration 11s exceeds max(0s x 2, floor 10s) = 10s" in r for r in regs), regs)
        self.assertTrue(any("by_severity" in r for r in regs), regs)

    def test_over_budget_flip_is_regression(self):
        slug = "org.fix.a"
        base = {"fixtures": {slug: _mini(slug, duration=100)}}
        fresh = {"fixtures": {slug: _mini(slug, duration=100, over_budget=True)}}
        self.assertEqual(
            OBS.regressions(base, fresh),
            [f"{slug}: stage static now exceeds its budget"],
        )
        self.assertEqual(OBS.regressions(fresh, base), [])

    def test_duration_gate(self):
        slug = "org.fix.a"
        cases = [
            (45, 100, True),   # beyond 2x
            (45, 90, False),   # exactly 2x is not a regression
            (45, 46, False),   # noise
            (0, 10, False),    # the floor protects near-zero warm stages
            (0, 11, True),
            (3, 7, False),     # below max(2x, floor)
            (3, 13, True),
            (100, 50, False),  # faster is never a regression
        ]
        for b_dur, f_dur, expect in cases:
            base = {"fixtures": {slug: _mini(slug, duration=b_dur)}}
            fresh = {"fixtures": {slug: _mini(slug, duration=f_dur)}}
            regs = OBS.regressions(base, fresh)
            self.assertEqual(bool(regs), expect, f"{b_dur} -> {f_dur}: {regs}")

    def test_duration_message_names_the_effective_bound(self):
        """When the floor dominates, the message must say so - not imply 2x fired."""
        slug = "org.fix.a"
        base = {"fixtures": {slug: _mini(slug, duration=3)}}
        fresh = {"fixtures": {slug: _mini(slug, duration=13)}}
        regs = OBS.regressions(base, fresh)
        self.assertTrue(
            any("exceeds max(3s x 2, floor 10s) = 10s" in r for r in regs), regs
        )

    def test_total_duration_gate(self):
        """total_duration_sec is a captured metric, so it is gated - with an
        aggregate floor that scales with the fresh stage count."""
        slug = "org.fix.a"
        base = {"fixtures": {slug: _mini(slug, duration=5)}}
        fresh = {"fixtures": {slug: _mini(slug, duration=5)}}
        fresh["fixtures"][slug]["total_duration_sec"] = 30
        regs = OBS.regressions(base, fresh)
        self.assertTrue(
            any("total duration 30s exceeds max(5s x 2, floor 10s x 1 stages) = 10s" in r
                for r in regs),
            regs,
        )
        fresh["fixtures"][slug]["total_duration_sec"] = 10
        self.assertEqual(OBS.regressions(base, fresh), [])

    def test_total_floor_scales_so_uniform_slowdown_stays_noise(self):
        """A uniform same-host slowdown that every per-stage floor absorbs
        must not trip the total gate: 7 stages x ~1s (total 8s) slowed 2.5x
        stays under floor 10s x 7 stages."""
        stages = {f"s{i}": {"status": "ok", "duration_sec": 1, "over_budget": False}
                  for i in range(7)}
        mini = {"apk_sha256": "s", "tools": {}, "total_duration_sec": 8,
                "stages": dict(stages),
                "findings": {"total": 1, "by_severity": {"high": 1},
                             "by_confidence": {}, "by_source": {}}}
        slow = dict(mini, total_duration_sec=20,
                    stages={k: dict(v, duration_sec=2.5) for k, v in stages.items()})
        self.assertEqual(OBS.regressions({"fixtures": {"o": mini}}, {"fixtures": {"o": slow}}), [])
        # A gross aggregate regression still fires: 10x blows past 70s.
        gross = dict(mini, total_duration_sec=80,
                     stages={k: dict(v, duration_sec=10) for k, v in stages.items()})
        regs = OBS.regressions({"fixtures": {"o": mini}}, {"fixtures": {"o": gross}})
        self.assertTrue(any("total duration 80s exceeds max(8s x 2, floor 10s x 7 stages) = 70s" in r
                            for r in regs), regs)

    def test_unknown_baseline_status_fails_closed(self):
        """A baseline status outside the vocabulary must not silently disable
        the status gate for that stage - it is reported explicitly."""
        slug = "org.fix.a"
        base = {"fixtures": {slug: _mini(slug)}}
        base["fixtures"][slug]["stages"]["static"]["status"] = None
        for fresh_status in ("ok", "error"):
            fresh = {"fixtures": {slug: _mini(slug, status=fresh_status)}}
            regs = OBS.regressions(base, fresh)
            self.assertEqual(
                [r for r in regs if "status" in r],
                [f"{slug}: stage static baseline status None is not in the known vocabulary"],
                regs,
            )

    def test_count_changes_fail_in_both_directions(self):
        slug = "org.fix.a"
        base_findings = _mini(slug)["findings"]

        def snap_with(findings):
            return {"fixtures": {slug: _mini(slug, findings=findings)}}

        base = {"fixtures": {slug: _mini(slug)}}
        bumped = json.loads(json.dumps(base_findings))
        bumped["by_severity"]["high"] += 1
        regs = OBS.regressions(base, snap_with(bumped))
        self.assertTrue(
            any(
                "by_severity changed" in r and r.split(" -> ")[-1].count("high=2") == 1
                for r in regs
            ),
            regs,
        )
        dropped = json.loads(json.dumps(base_findings))
        dropped["total"] = 0
        dropped["by_severity"]["high"] = 0
        regs = OBS.regressions(base, snap_with(dropped))
        self.assertTrue(any("total changed: 1 -> 0" in r for r in regs))
        sourced = json.loads(json.dumps(base_findings))
        sourced["by_source"] = {"static": 1, "mobsf": 1}
        regs = OBS.regressions(base, snap_with(sourced))
        self.assertTrue(any("by_source" in r for r in regs))
        conf = json.loads(json.dumps(base_findings))
        conf["by_confidence"]["confirmed"] = 0
        conf["by_confidence"]["likely"] = 1
        regs = OBS.regressions(base, snap_with(conf))
        self.assertTrue(any("by_confidence" in r for r in regs))

    def test_apk_hash_change_is_regression(self):
        slug = "org.fix.a"
        base = {"fixtures": {slug: _mini(slug, sha="old")}}
        fresh = {"fixtures": {slug: _mini(slug, sha="new")}}
        self.assertEqual(
            OBS.regressions(base, fresh),
            [f"{slug}: fixture APK content changed (sha256 differs)"],
        )

    def test_tool_change_is_note_not_regression(self):
        slug = "org.fix.a"
        base = {"fixtures": {slug: _mini(slug)}}
        fresh_fx = _mini(slug)
        fresh_fx["tools"] = {"jadx": "1.5.7", "apktool": "3.0.3"}
        fresh = {"fixtures": {slug: fresh_fx}}
        self.assertEqual(OBS.regressions(base, fresh), [])
        self.assertEqual(
            OBS.notes(base, fresh),
            [f"{slug}: tool apktool newly reported (3.0.3)",
             f"{slug}: tool jadx version 1.5.6 -> 1.5.7"],
        )

    def test_fresh_only_stage_is_note(self):
        slug = "org.fix.a"
        base = {"fixtures": {slug: _mini(slug)}}
        fresh = {"fixtures": {slug: _mini(slug, stages={
            "static": {"status": "ok", "duration_sec": 0, "over_budget": False},
            "sbom": {"status": "ok", "duration_sec": 0, "over_budget": False},
        })}}
        self.assertEqual(OBS.regressions(base, fresh), [])
        self.assertEqual(
            OBS.notes(base, fresh),
            [f"{slug}: stage sbom appears only in the fresh run (addition)"],
        )


class TestMain(SnapshotTestBase):
    def _run(self, *extra):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = OBS.main([
                "--baseline", str(self.baseline),
                "--work-dir", str(self.work),
                "--reports-dir", str(self.reports),
                "--apks-dir", str(self.apks),
                *extra,
            ])
        return rc, out.getvalue()

    def test_capture_then_check_roundtrip(self):
        """Capture writes the file; --check is 0 clean, 3 on regression."""
        rc, out = self._run()
        self.assertEqual(rc, 0)
        self.assertTrue(self.baseline.exists())
        rc, out = self._run("--check")
        self.assertEqual(rc, 0)
        self.assertIn("OK: no regressions", out)

        manifest = C.read_json(self.work / "org.fix.a" / "run_manifest.json")
        manifest["stages"]["report"]["status"] = "error"
        C.write_json(self.work / "org.fix.a" / "run_manifest.json", manifest)
        findings = C.read_json(self.reports / "org.fix.a-findings.json")
        findings.append({"rule_id": "R-9", "severity": "high", "confidence": "likely",
                         "source": "static"})
        C.write_json(self.reports / "org.fix.a-findings.json", findings)
        rc, out = self._run("--check")
        self.assertEqual(rc, 3)
        self.assertIn("status regressed 'ok' -> 'error'", out)
        self.assertIn("finding counts total changed: 3 -> 4", out)

    def test_check_without_baseline_returns_2(self):
        rc, out = self._run("--check")
        self.assertEqual(rc, 2)
        self.assertIn("baseline missing or unreadable", out)

    def test_check_with_foreign_schema_version_returns_2(self):
        """A baseline written by another schema must be refused (exit 2),
        never structurally compared - the fail-open hole is closed."""
        self._run()
        baseline = C.read_json(self.baseline)
        baseline["schema_version"] = "9.9"
        C.write_json(self.baseline, baseline)
        rc, out = self._run("--check")
        self.assertEqual(rc, 2)
        self.assertIn("schema_version '9.9' is not '1.0'", out)

    def test_capture_with_missing_artifacts_returns_2(self):
        for name, slug in FIXTURES:
            (self.work / slug / "run_manifest.json").unlink()
        rc, out = self._run()
        self.assertEqual(rc, 2)
        self.assertIn("error:", out)
        self.assertFalse(self.baseline.exists())

    def test_capture_warns_when_overwriting_foreign_schema(self):
        """Capture may overwrite any baseline, but a foreign-schema one must
        be called out (version skew is otherwise silently laundered)."""
        C.write_json(self.baseline, {"schema_version": "9.9", "fixtures": {}})
        rc, out = self._run()
        self.assertEqual(rc, 0)
        self.assertIn("warning: overwriting baseline with schema_version '9.9'", out)
        self.assertNotIn("changed vs previous baseline", out)

    def test_baseline_path_that_is_a_directory_returns_2(self):
        """The APK guard's twin: a directory at the baseline path must be
        unusable input (exit 2) in both modes, never an os.replace crash."""
        baseline_dir = self.baseline.parent / "baseline-dir"
        baseline_dir.mkdir()
        self.addCleanup(baseline_dir.rmdir)
        for mode in ([], ["--check"]):
            rc, out = self._run(*mode, "--baseline", str(baseline_dir))
            self.assertEqual(rc, 2, out)
            self.assertIn("baseline path is not a file", out)

    def test_capture_notes_unshaped_previous_baseline(self):
        """A present-but-corrupt previous baseline is never silently ignored:
        no fixtures map, an empty object, or a non-object JSON value."""
        for corrupt in ({"schema_version": "1.0"}, {}, [1, 2]):
            C.write_json(self.baseline, corrupt)
            rc, out = self._run()
            self.assertEqual(rc, 0)
            self.assertIn("unreadable/unshaped", out, repr(corrupt))

    def test_capture_reports_changes_vs_previous(self):
        self._run()
        manifest = C.read_json(self.work / "org.fix.a" / "run_manifest.json")
        manifest["stages"]["static"]["tool_versions"]["jadx"] = "1.5.7"
        C.write_json(self.work / "org.fix.a" / "run_manifest.json", manifest)
        rc, out = self._run()
        self.assertEqual(rc, 0)
        self.assertIn("note: org.fix.a: tool jadx version 1.5.6 -> 1.5.7", out)


class TestCommittedBaseline(unittest.TestCase):
    def test_committed_baseline_shape(self):
        """The committed snapshot exists, covers the four fixtures, is sane."""
        path = ROOT / "tests" / "observe" / "baseline.json"
        self.assertTrue(path.exists(), "tests/observe/baseline.json must be committed")
        baseline = C.read_json(path)
        self.assertEqual(baseline["schema_version"], OBS.SCHEMA_VERSION)
        self.assertEqual(
            set(baseline["fixtures"]), {slug for _, slug in OBS.FIXTURES}
        )
        for slug, fx in baseline["fixtures"].items():
            self.assertRegex(fx["apk_sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(fx["stages"], f"{slug}: no stages captured")
            self.assertIn("report", fx["stages"])
            self.assertEqual(fx["stages"]["report"]["status"], "ok")
            self.assertGreaterEqual(fx["findings"]["total"], 0)
            for key in ("by_severity", "by_confidence", "by_source"):
                self.assertIsInstance(fx["findings"][key], dict)
        # The committed baseline must describe the real fixture bytes: the
        # FIXTURES APK<->slug mapping is pinned by recomputing each hash, so
        # a reordered or renamed fixture cannot pass while describing the
        # wrong APK (the sha comparison alone stays self-consistently wrong).
        for apk_name, slug in OBS.FIXTURES:
            apk_path = ROOT / "apks" / apk_name
            self.assertTrue(
                apk_path.exists(),
                f"fixture APK missing: {apk_path} (the four synthetic APKs are tracked in git)",
            )
            digest = hashlib.sha256(apk_path.read_bytes()).hexdigest()
            self.assertEqual(
                baseline["fixtures"][slug]["apk_sha256"], digest,
                f"{slug}: baseline does not describe apks/{apk_name}",
            )
        # Every stage `all` must run recorded a healthy status: a baseline
        # captured with the MobSF container down (or tools unfetched) would
        # otherwise degrade silently - status improvements are never
        # regressions, so a bad baseline launders a worse world.  sca is
        # legitimately `partial` on the synthetic fixtures and is exempt.
        for slug, fx in baseline["fixtures"].items():
            for stage in ("inventory", "static", "apkid", "sbom", "mobsf"):
                self.assertEqual(
                    fx["stages"].get(stage, {}).get("status"), "ok",
                    f"{slug}: stage {stage} is not ok in the committed baseline",
                )
        # Duration plausibility: the documented capture runs from a cold tree,
        # so the stages that necessarily do real work (a cold apktool/jadx
        # decompile; a dependency-check JVM run) cannot plausibly be
        # sub-second - a warm-cache capture (the documented procedure skipped)
        # records 0s here and would produce false duration regressions on the
        # first cold check.  mobsf may legitimately be 0s (the MobSF server
        # reuses its own previous scan of the same APK).
        for slug, fx in baseline["fixtures"].items():
            for stage in ("static", "sca"):
                self.assertGreaterEqual(
                    fx["stages"][stage]["duration_sec"], 1,
                    f"{slug}: stage {stage} is sub-second in the committed baseline "
                    "- captured from a warm tree, not per the documented procedure",
                )


if __name__ == "__main__":
    unittest.main()
