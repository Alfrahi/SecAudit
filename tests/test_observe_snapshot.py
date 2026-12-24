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
import subprocess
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
        for _name, slug in FIXTURES:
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

    @staticmethod
    def _with_mobsf(slug: str, mobsf_dur: float) -> dict:
        """A snapshot entry whose mobsf stage carries ``mobsf_dur`` beside six
        1s stages (total = mobsf_dur + 6), so the aggregate total floor
        (10s x 7 stages) never masks the per-stage mobsf assertion."""
        stages = {name: {"status": "ok", "duration_sec": 1, "over_budget": False}
                  for name in ("inventory", "static", "apkid", "sbom", "report", "sca")}
        stages["mobsf"] = {"status": "ok", "duration_sec": mobsf_dur, "over_budget": False}
        return _mini(slug, duration=mobsf_dur + 6, stages=stages)

    def test_mobsf_floor_covers_a_cold_scan_after_a_cached_baseline(self):
        """MobSF re-serves its own previous scan of the same APK, so a capture
        against a warm container can baseline the mobsf stage near 0s; the
        elevated per-stage floor must keep the first genuinely cold scan (a
        recreated container, empty scan cache) from reading as a regression."""
        slug = "org.fix.a"
        base = {"fixtures": {slug: self._with_mobsf(slug, 0)}}
        self.assertEqual(
            OBS.regressions(base, {"fixtures": {slug: self._with_mobsf(slug, 16)}}), [])
        regs = OBS.regressions(base, {"fixtures": {slug: self._with_mobsf(slug, 31)}})
        self.assertTrue(
            any("stage mobsf duration 31s exceeds max(0s x 2, floor 30s) = 30s" in r
                for r in regs),
            regs,
        )

    def test_mobsf_bound_still_scales_with_a_cold_baseline(self):
        """With a genuinely cold mobsf baseline the 2x factor governs: the
        elevated floor only dominates while the baseline is cache-warm."""
        slug = "org.fix.a"
        base = {"fixtures": {slug: self._with_mobsf(slug, 16)}}
        self.assertEqual(
            OBS.regressions(base, {"fixtures": {slug: self._with_mobsf(slug, 32)}}), [])
        regs = OBS.regressions(base, {"fixtures": {slug: self._with_mobsf(slug, 33)}})
        self.assertTrue(
            any("stage mobsf duration 33s exceeds max(16s x 2, floor 30s) = 32s" in r
                for r in regs),
            regs,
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
        for _name, slug in FIXTURES:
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
        # first cold check.  mobsf may legitimately be near 0s (the MobSF
        # server reuses its own previous scan of the same APK): the duration
        # gate floors mobsf at 30s, so such a baseline still admits one cold
        # scan (a recreated container, empty scan cache) without tripping.
        for slug, fx in baseline["fixtures"].items():
            for stage in ("static", "sca"):
                self.assertGreaterEqual(
                    fx["stages"][stage]["duration_sec"], 1,
                    f"{slug}: stage {stage} is sub-second in the committed baseline "
                    "- captured from a warm tree, not per the documented procedure",
                )
        # The committed perf baseline (same file, perf key): the observation
        # floor must exist and be healthy by the same rules as the snapshot.
        perf = baseline.get("perf")
        self.assertIsInstance(perf, dict, "perf baseline missing - run "
                              "scripts/observe_snapshot.py --perf")
        self.assertEqual(perf["runs"], OBS.PERF_RUNS)
        self.assertEqual(perf["budget_fraction"], OBS.BUDGET_FRACTION)
        self.assertRegex(perf["captured_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(set(perf["fixtures"]), {slug for _, slug in OBS.FIXTURES})
        # The perf mobsf medians are cache-hit re-scans: the reset reclaims
        # the work tree but not MobSF's server-side scan cache, so the cold
        # MobSF cost is only attested by the snapshot's mobsf row above (the
        # gate's elevated mobsf floor covers one cold pass either way).
        for slug, fx in perf["fixtures"].items():
            self.assertEqual(set(fx["statuses"]), set(fx["stages"]))
            for stage in ("inventory", "static", "apkid", "sbom", "mobsf"):
                self.assertEqual(
                    fx["statuses"].get(stage), "ok",
                    f"{slug}: perf stage {stage} is not ok in the committed "
                    "baseline (captured with the environment degraded)",
                )
            for stage in ("static", "sca"):
                self.assertGreaterEqual(
                    fx["stages"][stage], 1,
                    f"{slug}: perf stage {stage} median is sub-second - the "
                    "capture was warm, not per the documented cold procedure",
                )


class TestPerfBaseline(SnapshotTestBase):
    """--perf: the median-of-runs performance baseline under the ``perf`` key.

    Pins the aggregation (median over per-run manifest durations, worst
    status, totals collected per run), the mutual preservation of the
    ``fixtures`` and ``perf`` sections across both capture modes, the budget
    flagging contract (ran stages only, strictly over the fraction), and the
    fail-closed --check shape validation.
    """

    # Three genuinely different runs, each series asymmetric so the median
    # (the middle run) is distinguishable from BOTH the mean and the last
    # run: report is 20/19/27 (median 20, mean 22, last 27) and the totals
    # are 60.0/60.5/65.5 (median 60.5, mean 62.0, last 65.5).
    RUN_SPECS = [
        {"inventory": 10.0, "static": 30.0, "report": 20.0},
        {"inventory": 10.5, "static": 31.0, "report": 19.0},
        {"inventory": 9.5, "static": 29.0, "report": 27.0},
    ]
    MEDIAN_STAGES = {"inventory": 10.0, "static": 30.0, "report": 20.0}

    def _fake_pipeline(self, runs_spec, rc=0, counters=None):
        """Build an _run_pipeline mock that writes per-run manifests.

        ``runs_spec``: slug -> list of per-run ``{stage: duration}`` maps
        (all stages status ``ok`` unless the map is ``{stage: (dur, status)}``).
        """
        counters = counters if counters is not None else {slug: 0 for _, slug in FIXTURES}
        slug_of = {name: slug for name, slug in FIXTURES}

        def fake_pipeline(apk, work_dir=None, reports_dir=None):
            slug = slug_of[apk.name]
            spec = runs_spec[slug]
            i = min(counters[slug], len(spec) - 1)
            counters[slug] += 1
            stages = {}
            total = 0.0
            for name, val in spec[i].items():
                dur, status = val if isinstance(val, tuple) else (val, "ok")
                stages[name] = {"status": status, "duration_sec": dur,
                                "budget_exceeded": False}
                total += dur
            self._write_fixture(slug, stages=stages, total=total)
            return (rc, "pipeline output\n" * 3 if rc else "")

        return fake_pipeline

    def _perf_main(self, *extra, runs_spec=None, rc=0, baseline=True,
                   captured_at=None):
        if baseline:
            # --perf requires the committed operational snapshot to exist.
            self._run()
        runs_spec = runs_spec or {
            slug: list(self.RUN_SPECS) for _, slug in FIXTURES
        }
        patches = [
            mock.patch.object(OBS, "_reset_fixture_state"),
            mock.patch.object(OBS, "_run_pipeline",
                              side_effect=self._fake_pipeline(runs_spec, rc=rc)),
            mock.patch.object(OBS, "host_class",
                              return_value={"cores": 4, "cpu": "Test CPU",
                                            "ram_gb": 8.0}),
        ]
        if captured_at is not None:
            patches.append(mock.patch.object(OBS, "_utc_now",
                                             return_value=captured_at))
        with contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            rc, out = self._run("--perf", *extra)
        return rc, out

    # -- pure helpers -------------------------------------------------------

    def test_median_odd_even_and_empty(self):
        self.assertEqual(OBS.median([3.0, 1.0, 2.0]), 2.0)
        self.assertEqual(OBS.median([4.0, 1.0]), 2.5)
        self.assertIsNone(OBS.median([]))
        self.assertIsNone(OBS.median(None))
        # Booleans are not durations even though bool subclasses int.
        self.assertIsNone(OBS.median([True, False]))

    def test_float_sec_coercion(self):
        self.assertEqual(OBS._float_sec(None, "s", "f"), 0.0)
        self.assertEqual(OBS._float_sec(1.6, "s", "f"), 1.6)
        with self.assertRaises(OBS.SnapshotUnavailable):
            OBS._float_sec("soon", "s", "f")
        with self.assertRaises(OBS.SnapshotUnavailable):
            OBS._float_sec(True, "s", "f")

    def test_host_class_shape(self):
        host = OBS.host_class()
        self.assertIsInstance(host["cores"], int)
        self.assertGreaterEqual(host["cores"], 0)
        self.assertIsInstance(host["cpu"], str)
        self.assertTrue(host["cpu"])
        self.assertTrue(host["ram_gb"] is None or
                        isinstance(host["ram_gb"], (int, float)))

    # -- aggregation --------------------------------------------------------

    def test_perf_capture_records_medians_and_preserves_fixtures(self):
        self._run()  # the operational snapshot --perf requires
        before = C.read_json(self.baseline)["fixtures"]
        rc, out = self._perf_main()
        self.assertEqual(rc, 0)
        baseline = C.read_json(self.baseline)
        perf = baseline["perf"]
        self.assertEqual(before, baseline["fixtures"])  # snapshot untouched
        self.assertEqual(perf["runs"], 3)
        self.assertEqual(perf["budget_fraction"], 0.5)
        self.assertEqual(perf["host"], {"cores": 4, "cpu": "Test CPU", "ram_gb": 8.0})
        self.assertRegex(perf["captured_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        for _, slug in FIXTURES:
            fx = perf["fixtures"][slug]
            # The middle run wins: report is 20/19/27 -> 20, not the mean
            # (22) or the last run (27); the total median is 60.5, not the
            # mean (62.0) or the last run (65.5).
            self.assertEqual(fx["stages"], dict(self.MEDIAN_STAGES))
            self.assertEqual(fx["total_duration_sec"], 60.5)
            self.assertEqual(fx["statuses"],
                             {"inventory": "ok", "static": "ok", "report": "ok"})
        self.assertIn("perf baseline written", out)
        self.assertIn("perf: run 3/3 org.fix.b", out)

    def test_perf_capture_is_deterministic_for_fixed_meta(self):
        """Same artifacts + fixed captured_at/host -> identical perf bytes."""
        self._perf_main(captured_at="2026-12-17T00:00:00Z")
        first = C.read_json(self.baseline)["perf"]
        self._perf_main(captured_at="2026-12-17T00:00:00Z")
        second = C.read_json(self.baseline)["perf"]
        self.assertEqual(first, second)

    def test_status_flap_warns_and_records_worst(self):
        spec = {slug: [
            {k: (v, "ok") for k, v in self.RUN_SPECS[0].items()},
            {k: (v, "error") for k, v in self.RUN_SPECS[0].items()},
            {k: (v, "ok") for k, v in self.RUN_SPECS[0].items()},
        ] for _, slug in FIXTURES}
        rc, out = self._perf_main(runs_spec=spec)
        self.assertEqual(rc, 0)
        baseline = C.read_json(self.baseline)
        for _, slug in FIXTURES:
            fx = baseline["perf"]["fixtures"][slug]
            self.assertEqual(fx["statuses"]["static"], "error")
        self.assertIn("status flapped across runs", out)

    def test_extra_run_only_stages_are_recorded(self):
        """A stage the committed snapshot does not know yet is recorded, not
        an error (mirrors --check's note-not-failure stance on additions)."""
        spec = {slug: [
            {**self.RUN_SPECS[0], "newstage": 5.0},
        ] * 3 for _, slug in FIXTURES}
        rc, out = self._perf_main(runs_spec=spec)
        self.assertEqual(rc, 0)
        for _, slug in FIXTURES:
            self.assertEqual(
                C.read_json(self.baseline)["perf"]["fixtures"][slug]["stages"]["newstage"],
                5.0,
            )

    # -- fail-closed contract ------------------------------------------------

    def test_reset_fixture_state_drops_everything_clean_keeps(self):
        """The reset implements the documented capture procedure: dynamic/
        (which `clean` deliberately preserves), the *.status.json markers and
        run_manifest.json must all go - otherwise preserved dynamic findings
        from an older run leak into the report stage's output."""
        slug = FIXTURES[0][1]
        base = self.work / slug
        dyn = base / "dynamic"
        dyn.mkdir(parents=True, exist_ok=True)
        (dyn / "findings.json").write_text("[]", encoding="utf-8")
        (base / "inventory.status.json").write_text("{}", encoding="utf-8")
        (base / "run_manifest.json").write_text("{}", encoding="utf-8")
        with mock.patch.object(OBS.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stdout="")
            OBS._reset_fixture_state(slug, self.work, self.apks / FIXTURES[0][0])
        run.assert_called_once()
        self.assertIn("clean", run.call_args.args[0])
        self.assertFalse(dyn.exists())
        self.assertFalse((base / "inventory.status.json").exists())
        self.assertFalse((base / "run_manifest.json").exists())

    def test_reset_fixture_state_drops_markers_even_without_dynamic(self):
        """dynamic/ absent (the common case: `all` never runs dynamic) must
        not skip the marker/manifest drops - orphan markers survive `clean`
        deliberately and would be globbed into the fresh manifest as stages
        that "ran"."""
        slug = FIXTURES[0][1]
        base = self.work / slug
        base.mkdir(parents=True, exist_ok=True)
        (base / "dynamic.status.json").write_text("{}", encoding="utf-8")
        (base / "run_manifest.json").write_text("{}", encoding="utf-8")
        with mock.patch.object(OBS.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stdout="")
            OBS._reset_fixture_state(slug, self.work, self.apks / FIXTURES[0][0])
        self.assertFalse((base / "dynamic.status.json").exists())
        self.assertFalse((base / "run_manifest.json").exists())
        self.assertFalse((base / "dynamic").exists())

    def test_reset_fixture_state_refuses_a_failed_clean(self):
        """A failed clean would make the next run measure a warm/stale state
        and commit it as the cold observation floor - unusable input."""
        slug = FIXTURES[0][1]
        (self.work / slug / "dynamic").mkdir(parents=True, exist_ok=True)
        with mock.patch.object(OBS.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess(
                [], 1, stdout="clean: disk full\n")
            with self.assertRaises(OBS.SnapshotUnavailable) as ctx:
                OBS._reset_fixture_state(slug, self.work, self.apks / FIXTURES[0][0])
        self.assertIn("clean --yes failed (rc=1)", str(ctx.exception))
        self.assertIn("disk full", str(ctx.exception))
        # ...and nothing was reset - the stale state stays untouched.
        self.assertTrue((self.work / slug / "dynamic").exists())

    def test_reset_fixture_state_converts_a_hung_clean_to_unusable(self):
        with mock.patch.object(OBS.subprocess, "run") as run:
            run.side_effect = subprocess.TimeoutExpired(cmd=[], timeout=1)
            with self.assertRaises(OBS.SnapshotUnavailable) as ctx:
                OBS._reset_fixture_state(FIXTURES[0][1], self.work, self.apks / FIXTURES[0][0])
        self.assertIn("exceeded", str(ctx.exception))

    # -- child invocations are pinned to the parent's trees (M1) -------------

    def test_reset_and_pipeline_forward_the_resolved_trees(self):
        """The child invocations must resolve the SAME work/reports trees the
        parent reads: without the flags a custom --work-dir makes the parent
        read a tree the child never wrote (exit 2 after real pipeline work)
        while clean --yes wipes the default tree."""
        slug = FIXTURES[0][1]
        with mock.patch.object(OBS.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stdout="")
            OBS._reset_fixture_state(slug, self.work, self.apks / FIXTURES[0][0])
        clean_argv = run.call_args.args[0]
        self.assertIn("--work-dir", clean_argv)
        self.assertEqual(
            clean_argv[clean_argv.index("--work-dir") + 1], str(self.work))
        # The measured APK is named so its decode-cache entry is cleared even
        # when the parent's --apks-dir differs from the child's resolution.
        self.assertIn("--apk", clean_argv)
        self.assertEqual(
            clean_argv[clean_argv.index("--apk") + 1],
            str(self.apks / FIXTURES[0][0]))
        apk = self.apks / FIXTURES[0][0]
        with mock.patch.object(OBS.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stdout="")
            OBS._run_pipeline(apk, self.work, self.reports)
        all_argv = run.call_args.args[0]
        for flag, tree in (("--work-dir", self.work),
                           ("--reports-dir", self.reports)):
            self.assertIn(flag, all_argv)
            self.assertEqual(all_argv[all_argv.index(flag) + 1], str(tree))

    def test_main_resolves_default_trees_like_the_pipeline(self):
        """Without explicit flags the parent resolves work/reports through the
        same seam as the child (env/config/fallback) and hands the resolved
        trees to the capture; explicit flags bypass the seam."""
        out = io.StringIO()
        with mock.patch.object(C, "work_dir", return_value=Path("/x")) as wd, \
             mock.patch.object(C, "reports_dir", return_value=Path("/y")) as rd, \
             mock.patch.object(OBS, "run_perf_capture", return_value={}) as rpc, \
             contextlib.redirect_stdout(out):
            rc = OBS.main(["--baseline", str(self.baseline), "--perf"])
        self.assertEqual(rc, 0)
        wd.assert_called_once()
        rd.assert_called_once()
        self.assertEqual(rpc.call_args.kwargs["work_dir"], Path("/x"))
        self.assertEqual(rpc.call_args.kwargs["reports_dir"], Path("/y"))
        with mock.patch.object(C, "work_dir", return_value=Path("/x")) as wd, \
             mock.patch.object(OBS, "run_perf_capture", return_value={}) as rpc, \
             contextlib.redirect_stdout(out):
            rc = OBS.main(["--baseline", str(self.baseline), "--perf",
                           "--work-dir", str(self.work),
                           "--reports-dir", str(self.reports)])
        self.assertEqual(rc, 0)
        wd.assert_not_called()
        self.assertEqual(rpc.call_args.kwargs["work_dir"], self.work)
        # Capture and --check keep the static repo defaults: the seam mkdirs
        # probe-writes and seeds fallback copies - side effects a read-only
        # gate must not take while reading.
        with mock.patch.object(C, "work_dir",
                               side_effect=AssertionError("seam consulted")) as wd, \
             mock.patch.object(C, "reports_dir",
                               side_effect=AssertionError("seam consulted")) as rd:
            rc, _ = self._run()
        self.assertEqual(rc, 0)
        rc, _ = self._run("--check")
        self.assertEqual(rc, 0)

    # -- corrupt shapes fail closed, never crash (L1) ------------------------

    def test_non_string_status_in_a_manifest_is_unusable(self):
        """A corrupt manifest ("status": ["ok"]) must exit 2, not crash with
        TypeError: unhashable type on the rank lookup."""
        self._run()
        slug_of = {name: slug for name, slug in FIXTURES}

        def fake_pipeline(apk, work_dir=None, reports_dir=None):
            self._write_fixture(slug_of[apk.name], stages={
                "report": {"status": ["ok"], "duration_sec": 1.0,
                           "budget_exceeded": False}}, total=1.0)
            return (0, "")

        with mock.patch.object(OBS, "_reset_fixture_state"), \
             mock.patch.object(OBS, "_run_pipeline",
                               side_effect=fake_pipeline):
            rc, out = self._run("--perf")
        self.assertEqual(rc, 2)
        self.assertIn("not in the known vocabulary", out)

    def test_non_string_status_in_a_committed_baseline_is_unusable(self):
        """A hand-edited perf section with a list status must fail closed
        (exit 2), not crash the validator on an unhashable `in` check."""
        self._run()
        rc, _ = self._perf_main()
        self.assertEqual(rc, 0)
        baseline = C.read_json(self.baseline)
        baseline["perf"]["fixtures"]["org.fix.a"]["statuses"]["report"] = ["ok"]
        C.write_json(self.baseline, baseline)
        rc, out = self._run("--check")
        self.assertEqual(rc, 2)
        self.assertIn("perf section malformed", out)

    # -- failed deletions fail closed (L2) ------------------------------------

    def test_reset_fixture_state_refuses_a_failed_deletion(self):
        """A dynamic/ that cannot be removed must fail the capture: stale
        findings would otherwise re-render into a run committed as the cold
        floor - the exact leak the reset exists to prevent."""
        slug = FIXTURES[0][1]
        (self.work / slug / "dynamic").mkdir(parents=True, exist_ok=True)
        with mock.patch.object(OBS.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stdout="")
            with mock.patch.object(OBS.shutil, "rmtree",
                                   side_effect=PermissionError(13, "denied")):
                with self.assertRaises(OBS.SnapshotUnavailable) as ctx:
                    OBS._reset_fixture_state(slug, self.work, self.apks / FIXTURES[0][0])
        self.assertIn("reset failed", str(ctx.exception))
        self.assertIn("denied", str(ctx.exception))

    # -- a missing/non-executable wrapper fails closed (L3) -------------------

    def test_missing_wrapper_is_unusable_not_a_traceback(self):
        with mock.patch.object(OBS.subprocess, "run",
                               side_effect=FileNotFoundError(2, "sec-audit")):
            with self.assertRaises(OBS.SnapshotUnavailable) as ctx:
                OBS._reset_fixture_state(FIXTURES[0][1], self.work, self.apks / FIXTURES[0][0])
        self.assertIn("could not be executed", str(ctx.exception))

    # -- child output decoding must not escape the exit-2 contract (L-decode) -

    def test_invalid_utf8_from_the_child_does_not_crash(self):
        """Tool output on a hostile APK can carry invalid UTF-8: strict
        decoding inside communicate() would raise UnicodeDecodeError past
        every handler (traceback, exit 1) - replacement chars instead."""
        fake_root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: subprocess.run(
            ["rm", "-rf", str(fake_root)], check=False))
        script = fake_root / "sec-audit"
        script.write_text("#!/bin/sh\nprintf '\\xff\\xfe ok\\n'\n",
                          encoding="utf-8")
        script.chmod(0o755)
        with mock.patch.object(OBS, "ROOT", fake_root):
            rc, output = OBS._run_sec_audit(["clean", "--yes"], FIXTURES[0][1])
        self.assertEqual(rc, 0)
        self.assertIn("ok", output)
        self.assertNotIn("\udcff", output)  # decoded with errors="replace"

    # -- unknown-but-string statuses fail closed at capture time --------------

    def test_unknown_status_vocabulary_is_rejected_at_capture(self):
        """A corrupt-but-string status ("ok ") must fail the capture: committing
        it would brick every later --check on a section the capture itself
        reported as success."""
        self._run()
        slug_of = {name: slug for name, slug in FIXTURES}

        def fake_pipeline(apk, work_dir=None, reports_dir=None):
            self._write_fixture(slug_of[apk.name], stages={
                "report": {"status": "ok ", "duration_sec": 1.0,
                           "budget_exceeded": False}}, total=1.0)
            return (0, "")

        with mock.patch.object(OBS, "_reset_fixture_state"), \
             mock.patch.object(OBS, "_run_pipeline",
                               side_effect=fake_pipeline):
            rc, out = self._run("--perf")
        self.assertEqual(rc, 2)
        self.assertIn("not in the known vocabulary", out)

    # -- budget_lines hardening ----------------------------------------------

    def test_budget_lines_tolerate_unhashable_statuses(self):
        """A list status must degrade to the not-ran note, not crash the
        helper on an unhashable frozenset lookup."""
        perf = self._perf_section(
            {"mobsf": 0.0}, statuses={"mobsf": ["ok"]})
        lines = OBS.budget_lines(perf, {"mobsf": 900})
        self.assertEqual([ln for ln in lines if ln.startswith("flag:")], [])
        self.assertTrue(any("status ['ok']" in ln for ln in lines), lines)

    def test_perf_and_check_are_mutually_exclusive(self):
        """--perf --check must not silently run the ~5-minute capture and
        exit green while never consulting the gate."""
        with self.assertRaises(SystemExit) as ctx:
            self._run("--perf", "--check")
        self.assertEqual(ctx.exception.code, 2)
        self.assertFalse(self.baseline.exists())

    def test_runs_gate_is_scoped_to_perf_mode(self):
        """--runs is meaningless without --perf: it must not put surprising
        exit codes on the read-only paths."""
        self._run()
        rc, _ = self._run("--check", "--runs", "0")
        self.assertEqual(rc, 0)

    def test_budget_output_is_not_double_prefixed(self):
        """The lines from budget_lines are self-labeled flag:/note:; main
        prints them verbatim instead of stacking a second prefix."""
        rc, out = self._perf_main()
        self.assertEqual(rc, 0)
        self.assertIn("note: no ran stage exceeds 50%", out)
        self.assertNotIn("budget: note:", out)
        self.assertNotIn("budget: flag:", out)

    def test_budget_lines_honor_a_passed_fraction(self):
        """The fraction is a parameter: a section recorded at a different
        threshold must be flagged at its own, not the module constant's."""
        perf = self._perf_section({"report": 26.0})
        flags = [ln for ln in OBS.budget_lines(perf, {"report": 100},
                                               fraction=0.25)
                 if ln.startswith("flag:")]
        self.assertEqual(
            flags,
            ["flag: org.fix.a stage report median 26s is 26% of its 100s "
             "budget (> 25%)"])

    def test_perf_capture_requires_existing_baseline(self):
        rc, out = self._perf_main(baseline=False)
        self.assertEqual(rc, 2)
        self.assertIn("no usable operational snapshot", out)
        # ...and without a snapshot at all the file must not be created perf-only.
        self.assertFalse(self.baseline.exists())

    def test_perf_capture_requires_a_run_to_carry_every_attested_stage(self):
        """The baseline stage set per fixture is derived from the committed
        snapshot: a run whose manifest is missing one attested stage is
        unusable input - a partial capture would silently describe stages
        that never ran."""
        self._run()
        spec = {slug: [
            {k: v for k, v in self.RUN_SPECS[0].items() if k != "report"},
        ] * 3 for _, slug in FIXTURES}
        rc, out = self._perf_main(runs_spec=spec, baseline=False)
        self.assertEqual(rc, 2)
        self.assertIn("missing baseline stage(s): report", out)

    def test_missing_total_duration_sec_is_unusable(self):
        """_sync_consolidated_manifest omits total_duration_sec when no stage
        entry carried a duration: a silently-0.0 total median would understate
        the cold floor the same way a missing stage duration would."""
        self._run()
        slug_of = {name: slug for name, slug in FIXTURES}

        def fake_pipeline(apk, work_dir=None, reports_dir=None):
            # All attested stages present with durations - only the total is
            # missing, so the total check is what fires.
            self._write_fixture(slug_of[apk.name], stages={
                name: {"status": "ok", "duration_sec": 1.0,
                       "budget_exceeded": False}
                for name in ("inventory", "static", "report")})
            path = self.work / slug_of[apk.name] / "run_manifest.json"
            manifest = C.read_json(path)
            manifest.pop("total_duration_sec", None)
            C.write_json(path, manifest)
            return (0, "")

        with mock.patch.object(OBS, "_reset_fixture_state"), \
             mock.patch.object(OBS, "_run_pipeline",
                               side_effect=fake_pipeline):
            rc, out = self._run("--perf")
        self.assertEqual(rc, 2)
        self.assertIn("has no total_duration_sec", out)

    def test_snapshot_attesting_dynamic_does_not_dead_end_the_capture(self):
        """--perf observes the device-less pipeline: a dynamic stage attested
        in the operational snapshot (captured after a --with-dynamic run) is
        exempt from the per-run requirement instead of failing every capture
        with 'missing baseline stage(s): dynamic'."""
        self._run()
        baseline = C.read_json(self.baseline)
        for fx in baseline["fixtures"].values():
            fx["stages"]["dynamic"] = {"status": "ok", "duration_sec": 30,
                                       "budget_exceeded": False}
        C.write_json(self.baseline, baseline)
        rc, out = self._perf_main(baseline=False)
        self.assertEqual(rc, 0)
        for _, slug in FIXTURES:
            self.assertNotIn("dynamic",
                             C.read_json(self.baseline)["perf"]["fixtures"][slug]["stages"])

    def test_perf_capture_requires_every_fixture_slug(self):
        """A snapshot that does not cover every fixture is refused (naming
        the gap), never silently observed as a subset."""
        self._run()
        baseline = C.read_json(self.baseline)
        del baseline["fixtures"]["org.fix.b"]
        C.write_json(self.baseline, baseline)
        rc, out = self._perf_main(baseline=False)
        self.assertEqual(rc, 2)
        self.assertIn("does not cover org.fix.b", out)

    def test_perf_capture_rejects_runs_below_one(self):
        """Programmatic runs=0 would write an empty perf section reported as
        success (the CLI gates 1..9; the direct call fails closed too)."""
        self._run()
        with mock.patch.object(OBS, "_reset_fixture_state"), \
             self.assertRaises(OBS.SnapshotUnavailable) as ctx:
            OBS.run_perf_capture(self.baseline, runs=0, work_dir=self.work,
                                 reports_dir=self.reports, apks_dir=self.apks)
        self.assertIn("runs must be an integer in 1..9", str(ctx.exception))

    def test_perf_capture_rejects_boolean_runs(self):
        """bool is an int subclass: runs=True would run once and commit
        "runs": true - a section the gate then rejects.  Both flags fail
        closed at the capture, not only at --check."""
        self._run()
        for bad in (True, False):
            with mock.patch.object(OBS, "_reset_fixture_state"), \
                 self.assertRaises(OBS.SnapshotUnavailable) as ctx:
                OBS.run_perf_capture(self.baseline, runs=bad,
                                     work_dir=self.work,
                                     reports_dir=self.reports,
                                     apks_dir=self.apks)
            self.assertIn("runs must be an integer in 1..9", str(ctx.exception))

    def test_perf_capture_rejects_runs_above_the_cap(self):
        """The 1..9 cap is enforced in the capture itself, not only in the
        CLI: a programmatic runs=100 must not launch an unexpectedly long
        capture."""
        self._run()
        with mock.patch.object(OBS, "_reset_fixture_state"), \
             self.assertRaises(OBS.SnapshotUnavailable) as ctx:
            OBS.run_perf_capture(self.baseline, runs=10, work_dir=self.work,
                                 reports_dir=self.reports, apks_dir=self.apks)
        self.assertIn("runs must be an integer in 1..9", str(ctx.exception))

    def test_missing_duration_on_a_ran_stage_is_unusable(self):
        """A missing duration_sec would be silently coerced to 0.0s - the
        fastest possible time - understating the cold observation floor.
        Fail closed, mirroring the status vocabulary check."""
        self._run()
        slug_of = {name: slug for name, slug in FIXTURES}

        def fake_pipeline(apk, work_dir=None, reports_dir=None):
            self._write_fixture(slug_of[apk.name], stages={
                "report": {"status": "ok", "budget_exceeded": False}},
                total=0.0)
            return (0, "")

        with mock.patch.object(OBS, "_reset_fixture_state"), \
             mock.patch.object(OBS, "_run_pipeline",
                               side_effect=fake_pipeline):
            rc, out = self._run("--perf")
        self.assertEqual(rc, 2)
        self.assertIn("has no duration_sec", out)

    def test_presence_flapping_extra_stage_warns(self):
        """An extra stage that appears in only some runs is medianed over
        just those runs - the warning must fire (a 1-sample median must not
        pass silently)."""
        spec = {slug: [
            {**self.RUN_SPECS[0], "flap": 5.0},
            dict(self.RUN_SPECS[1]),
            dict(self.RUN_SPECS[2]),
        ] for _, slug in FIXTURES}
        rc, out = self._perf_main(runs_spec=spec)
        self.assertEqual(rc, 0)
        self.assertIn("present in only 1/3 runs", out)

    def test_nonzero_pipeline_exit_is_unusable(self):
        rc, out = self._perf_main(rc=1)
        self.assertEqual(rc, 2)
        self.assertIn("exited 1", out)
        self.assertIn("pipeline output", out)

    def test_runs_out_of_range_returns_2(self):
        rc, out = self._perf_main("--runs", "0")
        self.assertEqual(rc, 2)
        self.assertIn("--runs must be between 1 and 9", out)

    def test_validate_perf_section_rejects_invalid_budget_fraction(self):
        """A fraction outside (0, 1] flags everything or nothing - a
        meaningless threshold an operator could mistake for coverage."""
        self._perf_main()
        for bad in (1.5, 0, -0.5, True, "half", None):
            baseline = C.read_json(self.baseline)
            baseline["perf"]["budget_fraction"] = bad
            C.write_json(self.baseline, baseline)
            rc, out = self._run("--check")
            self.assertEqual(rc, 2, f"fraction {bad!r} was accepted")
            self.assertIn("perf section malformed", out)
            self.assertIn("must be a number in (0, 1]", out)

    def test_check_rejects_runs_above_the_cap_in_a_committed_section(self):
        """Validator parity with capture time: a hand-edited runs=1000 would
        describe a capture the tool cannot reproduce."""
        self._perf_main()
        baseline = C.read_json(self.baseline)
        baseline["perf"]["runs"] = 1000
        C.write_json(self.baseline, baseline)
        rc, out = self._run("--check")
        self.assertEqual(rc, 2)
        self.assertIn("not an integer in 1..9", out)

    def test_check_rejects_a_perf_section_missing_fixtures(self):
        """Validator parity with capture time: a subset silently limits the
        budget comparison to the covered fixtures."""
        self._perf_main()
        baseline = C.read_json(self.baseline)
        del baseline["perf"]["fixtures"]["org.fix.b"]
        C.write_json(self.baseline, baseline)
        rc, out = self._run("--check")
        self.assertEqual(rc, 2)
        self.assertIn("does not cover org.fix.b", out)

    def test_check_rejects_statuses_that_do_not_cover_stages(self):
        """A hand-edited perf section whose statuses map omits a stage would
        make budget_lines misreport a ran stage as 'did not run' - the
        validator refuses the shape (the capture always writes both)."""
        rc, _ = self._perf_main()
        self.assertEqual(rc, 0)
        baseline = C.read_json(self.baseline)
        del baseline["perf"]["fixtures"]["org.fix.a"]["statuses"]["report"]
        C.write_json(self.baseline, baseline)
        rc, out = self._run("--check")
        self.assertEqual(rc, 2)
        self.assertIn("does not cover every stage", out)

    def test_check_validates_optional_perf_section(self):
        rc, out = self._perf_main()
        self.assertEqual(rc, 0)
        # A perf capture leaves post-`all` artifacts for every fixture; the
        # operational snapshot is re-captured from them before --check (the
        # documented refresh order).
        rc, _ = self._run()
        self.assertEqual(rc, 0)
        rc, out = self._run("--check")
        self.assertEqual(rc, 0)
        self.assertIn("OK: no regressions", out)
        # A structurally corrupt perf section is unusable input, never silence.
        baseline = C.read_json(self.baseline)
        baseline["perf"]["fixtures"]["org.fix.a"]["statuses"]["static"] = "bogus"
        C.write_json(self.baseline, baseline)
        rc, out = self._run("--check")
        self.assertEqual(rc, 2)
        self.assertIn("perf section malformed", out)

    def test_check_without_perf_stays_compatible(self):
        """A pre-P14 baseline (no perf key) still passes --check: the section
        is additive and optional."""
        self._run()
        rc, out = self._run("--check")
        self.assertEqual(rc, 0)

    def test_snapshot_capture_preserves_perf(self):
        """The operational snapshot capture must not discard the perf baseline
        (and --perf preserves `fixtures` - covered by the medians test)."""
        rc, _ = self._perf_main()
        self.assertEqual(rc, 0)
        rc, _ = self._run()
        self.assertEqual(rc, 0)
        baseline = C.read_json(self.baseline)
        self.assertIn("perf", baseline)
        self.assertEqual(baseline["perf"]["runs"], 3)

    # -- budget flagging -----------------------------------------------------

    def _perf_section(self, stages, statuses=None, slug="org.fix.a"):
        return {
            "budget_fraction": 0.5,
            "captured_at": "2026-12-17T00:00:00Z",
            "host": {"cores": 4, "cpu": "Test CPU", "ram_gb": 8.0},
            "runs": 3,
            "fixtures": {slug: {
                "stages": stages,
                "statuses": statuses or {k: "ok" for k in stages},
                "total_duration_sec": sum(stages.values()),
            }},
        }

    def test_budget_lines_flag_only_strictly_over_the_fraction(self):
        perf = self._perf_section({"report": 51.0, "static": 50.0, "sbom": 0.0})
        lines = OBS.budget_lines(perf, {"report": 100, "static": 100, "sbom": 100})
        flags = [ln for ln in lines if ln.startswith("flag:")]
        self.assertEqual(len(flags), 1, lines)
        self.assertIn("org.fix.a stage report median 51s is 51%", flags[0])
        self.assertIn("(> 50%)", flags[0])
        # exactly 50% is not "exceeds"
        self.assertFalse(any("stage static" in ln and ln.startswith("flag:")
                             for ln in lines))
        self.assertFalse(any(ln.startswith("flag:") and "sbom" in ln for ln in lines))

    def test_budget_lines_skip_stages_that_did_not_run(self):
        """A non-ran status must never read as a fast stage: no flag, a note
        that names the status instead."""
        perf = self._perf_section(
            {"mobsf": 0.0}, statuses={"mobsf": "unavailable"})
        lines = OBS.budget_lines(perf, {"mobsf": 900})
        self.assertEqual([ln for ln in lines if ln.startswith("flag:")], [])
        self.assertTrue(any("status 'unavailable'" in ln for ln in lines), lines)

    def test_budget_lines_note_missing_budgets_and_clean_sweeps(self):
        perf = self._perf_section({"report": 1.0, "mystery": 2.0, "zero": 3.0})
        lines = OBS.budget_lines(perf, {"report": 300, "mystery": None,
                                        "zero": 0})
        # A missing budget is no ceiling - and a zero budget is not a
        # meaningful ceiling either (it would render as inf%).
        self.assertTrue(any("stage mystery has no usable config budget" in ln
                            for ln in lines))
        self.assertTrue(any("stage zero has no usable config budget" in ln
                            for ln in lines), lines)
        self.assertFalse(any("inf%" in ln for ln in lines))
        self.assertTrue(any("no ran stage exceeds 50%" in ln for ln in lines), lines)

    def test_budget_lines_without_perf_section_fail_closed(self):
        self.assertEqual(OBS.budget_lines({}, {}),
                         ["perf section missing or unreadable - nothing to compare"])


if __name__ == "__main__":
    unittest.main()
