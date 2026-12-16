#!/usr/bin/env python3
"""Observability snapshot over the four fixture APKs (phase-over-phase drift).

Reads, for each fixture, the stage statuses/durations recorded in
``work/<slug>/run_manifest.json`` and the finding counts derived from the
rendered findings JSON (``reports/<slug>-findings.json``, written by every
``report`` run regardless of ``--format``), and writes one deterministic
committed snapshot (default ``tests/observe/baseline.json``).

``--check`` re-derives the snapshot from the current artifacts and fails
(exit 3) when a metric regresses beyond the documented thresholds:

- a stage status regresses on the fixed rank ``ok``/``ran_no_findings`` <
  ``partial`` < ``not_run``/``unavailable`` < ``error``/``timeout``/
  ``denied_network`` (an unknown status ranks worst - fail closed, and a
  baseline status outside the vocabulary is reported explicitly);
- a baseline stage is missing from the fresh run;
- a stage flipped ``over_budget`` false -> true;
- a stage duration exceeds ``max(DURATION_FACTOR x baseline,
  DURATION_FLOOR_SEC)``, or the fixture's total duration exceeds
  ``max(DURATION_FACTOR x baseline, DURATION_FLOOR_SEC x stage count)`` - the
  aggregate floor scales so a uniform same-host slowdown stays within the
  noise the per-stage floors absorb;
- finding counts (total, by severity, by confidence, by source) differ at
  all - the fixtures are pinned, so any delta is drift needing review;
- a fixture APK's sha256 changed (the snapshot no longer describes the
  same inputs).

Tool-version changes and stages that only the fresh run has are reported as
notes, never failures: tool upgrades are walked through the toolchain
runbook (audit/README.md, "Upgrading the fetched toolchain") and new stages
are additions.

Exit codes mirror ``scripts/compare_runs.py``: 0 clean, 3 regressions, 2
unusable input (missing/corrupt artifacts or baseline).

Deterministic by construction: sorted keys, integer seconds, no timestamps,
no host paths - the same artifacts always render the same bytes, so a diff
of the committed file across phases is meaningful.  Capture must start from
a clean tree (``./sec-audit clean``): a warm-cache run can only be faster
than the baseline, so it never trips the duration gate, while a warm
baseline would trip it on the first cold check.
"""
from __future__ import annotations

import argparse
import os
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
venv_py = ROOT / ".venv" / "bin" / "python"
if (
    __name__ == "__main__"
    and venv_py.exists()
    and os.environ.get("SECAUDIT_VENV_REEXEC") != "1"
    and Path(sys.executable).resolve() != venv_py.resolve()
):
    # Hardened form (same as migrate_baseline.py since cbd8358): a
    # non-executable venv python or a failed execv must exit with a message,
    # not raise PermissionError/OSError from module scope.
    if not os.access(venv_py, os.X_OK):
        print(f"error: virtualenv python is not executable: {venv_py}", file=sys.stderr)
        sys.exit(1)
    os.environ["SECAUDIT_VENV_REEXEC"] = "1"
    try:
        os.execv(str(venv_py), [str(venv_py)] + sys.argv)
    except OSError as exc:
        print(f"error: failed to execute {venv_py}: {exc}", file=sys.stderr)
        sys.exit(1)

if str(ROOT / "audit") not in sys.path:
    sys.path.insert(0, str(ROOT / "audit"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib import common as C  # noqa: E402

SCHEMA_VERSION = "1.0"
DEFAULT_BASELINE = ROOT / "tests" / "observe" / "baseline.json"
DURATION_FACTOR = 2.0
DURATION_FLOOR_SEC = 10

# (apk filename under apks/, package slug under work/ and reports/) - the same
# four synthetic fixtures the golden reports and the precision harness pin.
FIXTURES: tuple[tuple[str, str], ...] = (
    ("sec-fixture-vuln.apk", "com.secaudit.fixture"),
    ("sec-fixture-clean.apk", "com.secaudit.fixture.clean"),
    ("sec-fixture-v1only.apk", "com.secaudit.fixture.v1only"),
    ("sec-fixture-obfuscated.apk", "com.secaudit.fixture.obfuscated"),
)

SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("confirmed", "likely", "potential")

# Regression rank per stage status (the pipeline's plugin status vocabulary:
# ok | ran_no_findings | not_run | unavailable | error | timeout |
# denied_network, plus the batch-only ``partial``).  An unseen status ranks
# worst: a gate must fail closed on vocabulary it does not know.
_STATUS_WORST = 3
STATUS_RANK: dict[str, int] = {
    "ok": 0,
    "ran_no_findings": 0,
    "partial": 1,
    "not_run": 2,
    "unavailable": 2,
    "error": _STATUS_WORST,
    "timeout": _STATUS_WORST,
    "denied_network": _STATUS_WORST,
}


class SnapshotUnavailable(Exception):
    """A fixture's artifacts are missing or corrupt; no snapshot can be built."""


def _int_sec(value, slug: str, field: str) -> int:
    """Coerce a manifest duration to integer seconds (None -> 0).

    A non-numeric duration means the manifest is corrupt - that is unusable
    input (exit 2), never a crash.
    """
    if value is None:
        return 0
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(round(value))
    raise SnapshotUnavailable(f"{slug}: {field} is not a number: {value!r}")


def _num_or_zero(value) -> float:
    """Baseline-side coercion: a corrupt number reads as 0 (fail closed)."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value
    return 0


def _finding_counts(findings: list) -> dict:
    """Aggregate a rendered findings list into deterministic count maps."""

    def _keys(key: str) -> Counter:
        # Coerce every value to a string bucket: a JSON null (key present,
        # value None) or any non-string value must degrade to "unknown",
        # never reach Counter/sorted() as a mixed-type key.
        buckets: Counter = Counter()
        for f in findings:
            value = f.get(key) if isinstance(f, dict) else None
            buckets[value if isinstance(value, str) else "unknown"] += 1
        return buckets

    sev = _keys("severity")
    conf = _keys("confidence")
    src = _keys("source")

    def _padded(counter: Counter, vocab: tuple[str, ...]) -> dict:
        out = {k: counter.get(k, 0) for k in vocab}
        for k in sorted(counter, key=str):
            if k not in out:
                out[k] = counter[k]
        return out

    return {
        "total": len(findings),
        "by_severity": _padded(sev, SEVERITIES),
        "by_confidence": _padded(conf, CONFIDENCES),
        "by_source": dict(sorted(src.items(), key=lambda kv: str(kv[0]))),
    }


def build_snapshot(
    work_dir: Path | str,
    reports_dir: Path | str,
    fixtures: tuple[tuple[str, str], ...] | None = None,
    apks_dir: Path | str | None = None,
) -> dict:
    """Derive the snapshot dict from the pipeline artifacts of ``fixtures``.

    ``fixtures`` defaults to the module-level :data:`FIXTURES` (read at call
    time so tests can substitute a synthetic set).  Raises
    :class:`SnapshotUnavailable` when any fixture lacks its run manifest,
    rendered findings JSON or APK file - a partial capture would silently
    compare against a baseline for stages that never ran.
    """
    fixtures = FIXTURES if fixtures is None else fixtures
    work_dir = Path(work_dir)
    reports_dir = Path(reports_dir)
    apks = Path(apks_dir) if apks_dir is not None else ROOT / "apks"
    snapshot: dict = {"schema_version": SCHEMA_VERSION, "fixtures": {}}
    for apk_name, slug in fixtures:
        apk = apks / apk_name
        manifest = C.read_json(work_dir / slug / "run_manifest.json")
        if not isinstance(manifest, dict) or not isinstance(manifest.get("stages"), dict):
            raise SnapshotUnavailable(
                f"{slug}: run_manifest.json missing or unreadable under {work_dir / slug}"
            )
        findings = C.read_json(reports_dir / f"{slug}-findings.json")
        if not isinstance(findings, list):
            raise SnapshotUnavailable(
                f"{slug}: {reports_dir / f'{slug}-findings.json'} missing or not a findings "
                "list (run the report stage first)"
            )
        if not apk.is_file():
            raise SnapshotUnavailable(f"{slug}: fixture APK not found: {apk}")
        stages: dict = {}
        tools: dict = {}
        owners: dict = {}
        for name in sorted(manifest["stages"]):
            entry = manifest["stages"][name]
            if not isinstance(entry, dict):
                continue
            stages[name] = {
                "status": entry.get("status"),
                "duration_sec": _int_sec(entry.get("duration_sec"), slug, f"stage {name} duration_sec"),
                "over_budget": bool(entry.get("budget_exceeded")),
            }
            versions = entry.get("tool_versions")
            if isinstance(versions, dict):
                for tool in sorted(versions):
                    ver = versions[tool]
                    if tool not in tools:
                        tools[tool] = ver
                        owners[tool] = name
                    elif tools[tool] != ver:
                        # Two stages disagree about one tool: record both
                        # instead of letting the alphabetically-last stage
                        # silently win - the disagreement is exactly the
                        # drift this snapshot exists to surface.
                        prior = tools[tool]
                        merged = dict(prior) if isinstance(prior, dict) else {owners[tool]: prior}
                        merged[name] = ver
                        tools[tool] = dict(sorted(merged.items()))
        snapshot["fixtures"][slug] = {
            "apk_sha256": C.sha256_file(apk),
            "tools": dict(sorted(tools.items())),
            "total_duration_sec": _int_sec(
                manifest.get("total_duration_sec"), slug, "total_duration_sec"
            ),
            "stages": stages,
            "findings": _finding_counts(findings),
        }
    return snapshot


def _fmt_counts(value) -> str:
    if isinstance(value, dict):
        return ", ".join(f"{k}={v}" for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))) or "(none)"
    return str(value)


def _fmt_tool(value) -> str:
    """Render a tool version (or a stage-disagreement map) readably."""
    if isinstance(value, dict):
        return "{" + ", ".join(f"{k}: {v}" for k, v in value.items()) + "}"
    return str(value)


def _status_rank(status) -> int:
    return STATUS_RANK.get(status, _STATUS_WORST + 1)


def regressions(baseline: dict, fresh: dict) -> list[str]:
    """Return human-readable regressions of ``fresh`` against ``baseline``."""
    regs: list[str] = []
    base_fx = baseline.get("fixtures") if isinstance(baseline, dict) else None
    fresh_fx = fresh.get("fixtures") if isinstance(fresh, dict) else None
    if not isinstance(base_fx, dict) or not isinstance(fresh_fx, dict):
        regs.append("snapshot structure invalid (missing fixtures map)")
        return regs
    for slug in sorted(base_fx):
        base = base_fx[slug] if isinstance(base_fx[slug], dict) else {}
        cur = fresh_fx.get(slug)
        if not isinstance(cur, dict):
            regs.append(f"{slug}: fixture missing from the fresh snapshot")
            continue
        if base.get("apk_sha256") != cur.get("apk_sha256"):
            regs.append(f"{slug}: fixture APK content changed (sha256 differs)")
        base_st = base.get("stages") if isinstance(base.get("stages"), dict) else {}
        cur_st = cur.get("stages") if isinstance(cur.get("stages"), dict) else {}
        for name in sorted(base_st):
            b = base_st[name] if isinstance(base_st[name], dict) else {}
            f = cur_st.get(name)
            if not isinstance(f, dict):
                regs.append(f"{slug}: stage {name} missing from the fresh run")
                continue
            if _status_rank(b.get("status")) > _STATUS_WORST:
                # A baseline status outside the vocabulary would outrank
                # everything and silently disable the gate for this stage -
                # surface it instead of comparing against an unreadable rank.
                regs.append(
                    f"{slug}: stage {name} baseline status {b.get('status')!r} "
                    "is not in the known vocabulary"
                )
            elif _status_rank(f.get("status")) > _status_rank(b.get("status")):
                regs.append(
                    f"{slug}: stage {name} status regressed "
                    f"{b.get('status')!r} -> {f.get('status')!r}"
                )
            if not b.get("over_budget") and f.get("over_budget"):
                regs.append(f"{slug}: stage {name} now exceeds its budget")
            b_dur = _num_or_zero(b.get("duration_sec"))
            f_dur = _num_or_zero(f.get("duration_sec"))
            bound = max(b_dur * DURATION_FACTOR, DURATION_FLOOR_SEC)
            if f_dur > bound:
                regs.append(
                    f"{slug}: stage {name} duration {f_dur:g}s exceeds "
                    f"max({b_dur:g}s x {DURATION_FACTOR:g}, floor {DURATION_FLOOR_SEC:g}s) = {bound:g}s"
                )
        b_total = _num_or_zero(base.get("total_duration_sec"))
        f_total = _num_or_zero(cur.get("total_duration_sec"))
        # The aggregate floor scales with the fresh stage count: a uniform
        # same-host slowdown must stay within the noise the per-stage floors
        # absorb, instead of tripping the total gate the per-stage gates
        # deliberately stayed silent on.
        total_floor = DURATION_FLOOR_SEC * max(1, len(cur_st))
        total_bound = max(b_total * DURATION_FACTOR, total_floor)
        if f_total > total_bound:
            regs.append(
                f"{slug}: total duration {f_total:g}s exceeds "
                f"max({b_total:g}s x {DURATION_FACTOR:g}, floor {DURATION_FLOOR_SEC:g}s x "
                f"{max(1, len(cur_st))} stages) = {total_bound:g}s"
            )
        base_fi = base.get("findings") if isinstance(base.get("findings"), dict) else {}
        cur_fi = cur.get("findings") if isinstance(cur.get("findings"), dict) else {}
        for key in ("total", "by_severity", "by_confidence", "by_source"):
            if base_fi.get(key) != cur_fi.get(key):
                regs.append(
                    f"{slug}: finding counts {key} changed: "
                    f"{_fmt_counts(base_fi.get(key))} -> {_fmt_counts(cur_fi.get(key))}"
                )
    return regs


def notes(baseline: dict, fresh: dict) -> list[str]:
    """Non-failing drift: tool-version changes and fresh-only additions."""
    out: list[str] = []
    base_fx = baseline.get("fixtures") if isinstance(baseline, dict) else {}
    fresh_fx = fresh.get("fixtures") if isinstance(fresh, dict) else {}
    if not isinstance(base_fx, dict) or not isinstance(fresh_fx, dict):
        return out
    for slug in sorted(set(fresh_fx) - set(base_fx)):
        out.append(f"{slug}: fixture appears only in the fresh snapshot (addition)")
    for slug in sorted(set(base_fx) & set(fresh_fx)):
        base, cur = base_fx[slug], fresh_fx[slug]
        if not isinstance(base, dict) or not isinstance(cur, dict):
            continue
        base_tools = base.get("tools") if isinstance(base.get("tools"), dict) else {}
        cur_tools = cur.get("tools") if isinstance(cur.get("tools"), dict) else {}
        for tool in sorted(set(base_tools) | set(cur_tools), key=str):
            b_v, c_v = base_tools.get(tool), cur_tools.get(tool)
            if b_v == c_v:
                continue
            if b_v is None:
                out.append(f"{slug}: tool {tool} newly reported ({_fmt_tool(c_v)})")
            elif c_v is None:
                out.append(f"{slug}: tool {tool} no longer reported")
            else:
                out.append(f"{slug}: tool {tool} version {_fmt_tool(b_v)} -> {_fmt_tool(c_v)}")
        base_st = base.get("stages") if isinstance(base.get("stages"), dict) else {}
        cur_st = cur.get("stages") if isinstance(cur.get("stages"), dict) else {}
        for name in sorted(set(cur_st) - set(base_st)):
            out.append(f"{slug}: stage {name} appears only in the fresh run (addition)")
    return out


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: capture (default) or ``--check`` the snapshot."""
    parser = argparse.ArgumentParser(
        description=(
            "Write or check the committed observability snapshot over the four "
            "fixture APKs (statuses/durations from run_manifest.json, finding "
            "counts from the rendered findings JSON)."
        )
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare current artifacts against the baseline instead of rewriting it",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_BASELINE,
        help="snapshot path (written in capture mode, compared in --check)",
    )
    parser.add_argument("--work-dir", type=Path, default=ROOT / "work")
    parser.add_argument("--reports-dir", type=Path, default=ROOT / "reports")
    parser.add_argument(
        "--apks-dir",
        type=Path,
        default=None,
        help="override the fixture APK directory (default: <repo>/apks)",
    )
    args = parser.parse_args(argv)

    if args.baseline.exists() and not args.baseline.is_file():
        print(f"error: baseline path is not a file: {args.baseline}")
        return 2

    try:
        fresh = build_snapshot(args.work_dir, args.reports_dir, apks_dir=args.apks_dir)
    except SnapshotUnavailable as exc:
        print(f"error: {exc}")
        return 2

    if not args.check:
        previous = C.read_json(args.baseline) if args.baseline.exists() else None
        C.write_json(args.baseline, fresh, sort_keys=True)
        print(f"snapshot written: {args.baseline}")
        for slug in sorted(fresh["fixtures"]):
            fx = fresh["fixtures"][slug]
            print(
                f"  {slug}: {len(fx['stages'])} stages, "
                f"{fx['findings']['total']} findings, {fx['total_duration_sec']}s"
            )
        if previous is not None:
            if (
                not isinstance(previous, dict)
                or not previous
                or not isinstance(previous.get("fixtures"), dict)
            ):
                print(
                    "  note: previous baseline is present but unreadable/unshaped "
                    "- not comparing"
                )
            elif previous.get("schema_version") != SCHEMA_VERSION:
                print(
                    f"  warning: overwriting baseline with schema_version "
                    f"{previous.get('schema_version')!r} (not comparing)"
                )
            else:
                for note in notes(previous, fresh):
                    print(f"  note: {note}")
                for reg in regressions(previous, fresh):
                    print(f"  changed vs previous baseline: {reg}")
        return 0

    baseline = C.read_json(args.baseline)
    if not isinstance(baseline, dict) or not isinstance(baseline.get("fixtures"), dict):
        print(
            f"error: baseline missing or unreadable: {args.baseline} "
            "(capture it first: python scripts/observe_snapshot.py)"
        )
        return 2
    if baseline.get("schema_version") != SCHEMA_VERSION:
        print(
            f"error: baseline schema_version {baseline.get('schema_version')!r} "
            f"is not {SCHEMA_VERSION!r} - re-capture it: "
            "python scripts/observe_snapshot.py"
        )
        return 2
    regs = regressions(baseline, fresh)
    for note in notes(baseline, fresh):
        print(f"note: {note}")
    for reg in regs:
        print(f"regression: {reg}")
    if regs:
        print(f"FAIL: {len(regs)} regression(s) against {args.baseline}")
        return 3
    print(f"OK: no regressions against {args.baseline}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
