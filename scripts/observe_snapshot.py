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
  STAGE_DURATION_FLOORS.get(stage, DURATION_FLOOR_SEC))``, or the fixture's
  total duration exceeds ``max(DURATION_FACTOR x baseline,
  DURATION_FLOOR_SEC x stage count)`` - the aggregate floor scales so a
  uniform same-host slowdown stays within the noise the per-stage floors
  absorb;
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

``--perf`` records the performance baseline instead: it runs every fixture
``PERF_RUNS`` times (run-major: run 1 over all fixtures, then run 2, ...) from
the documented cold state and writes, under the baseline's ``perf`` key, the
median per-stage wall-clock per fixture plus a UTC timestamp and a host-class
note (cores/CPU/RAM) so numbers stay comparable across hosts and phases.  The
section is additive and optional: the operational snapshot above keeps its
``schema_version``, capture and ``--check`` both preserve ``perf`` across
rewrites, and ``--check`` validates only its shape - the medians are the
observation floor, never a gate.  After capture the script prints a ``budget:``
line for every ran stage whose median exceeds ``BUDGET_FRACTION`` of its
``config.json`` budget (the enforcement ceiling).

Deterministic by construction: sorted keys, integer seconds, no timestamps,
no host paths - the same artifacts always render the same bytes, so a diff
of the committed file across phases is meaningful.  (The ``perf`` section is
the one deliberate exception: its timestamp and host note exist so perf
numbers can be attributed to an environment; everything else about it is
deterministic.)  Capture must start from a clean tree (``./sec-audit clean``):
a warm-cache run can only be faster than the baseline, so it never trips the
duration gate, while a warm baseline would trip it on the first cold check.
"""
from __future__ import annotations

import argparse
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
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

# Per-stage minimum duration floors.  MobSF re-serves its own previous scan
# of the same APK, so a capture against a warm MobSF container can
# legitimately record the mobsf stage near 0s; under the generic floor that
# baseline would bound mobsf at 10s and the first genuinely cold scan (a
# recreated container, empty scan cache) would read as a regression it is
# not.  The elevated floor gives the stage room for one cold pass on top of
# the 2x factor, the way the aggregate floor scales with the stage count.
STAGE_DURATION_FLOORS: dict[str, int] = {"mobsf": 30}

# --- Performance baseline (--perf: budget observation) ---------------------
# config.json "budgets" are the *enforcement ceiling* (the pipeline refuses
# stages that exceed them); the perf section recorded under this key is the
# *observation floor* — what this host actually took, as the median wall-clock
# of PERF_RUNS cold `all --apk` invocations per fixture.  It is deliberately
# not a gate: --check validates its shape but never compares its numbers.
PERF_RUNS = 3
BUDGET_FRACTION = 0.5
PERF_RUN_TIMEOUT_SEC = 3600

# A stage "ran" when its status says work was actually done; only ran stages
# are eligible for budget flagging (a not_run stage's 0s must never read as a
# fast stage).
RAN_STATUSES = frozenset({"ok", "ran_no_findings", "partial"})

# Stages the perf capture never runs: `--perf` observes the device-less
# pipeline (`all` without --with-dynamic), so a dynamic stage attested in the
# operational snapshot (captured after a --with-dynamic run) is exempt from
# the per-run stage requirement - requiring it would dead-end every capture
# with no flag to satisfy it.  If a run does carry it, it is still recorded.
PERF_UNRUN_STAGES = frozenset({"dynamic"})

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
    # A non-string (or unknown) status ranks worst: a gate must fail closed
    # on vocabulary it does not know - and never crash on unhashable JSON
    # values (a list/dict status would raise TypeError on the dict lookup).
    if not isinstance(status, str):
        return _STATUS_WORST + 1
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
            floor = STAGE_DURATION_FLOORS.get(name, DURATION_FLOOR_SEC)
            bound = max(b_dur * DURATION_FACTOR, floor)
            if f_dur > bound:
                regs.append(
                    f"{slug}: stage {name} duration {f_dur:g}s exceeds "
                    f"max({b_dur:g}s x {DURATION_FACTOR:g}, floor {floor:g}s) = {bound:g}s"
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


# ---------------------------------------------------------------------------
# Performance baseline (--perf)

def _float_sec(value, slug: str, field: str) -> float:
    """Coerce a manifest duration to float seconds (None -> 0.0).

    Same contract as :func:`_int_sec`: a non-numeric duration is unusable
    input, never a crash.
    """
    if value is None:
        return 0.0
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    raise SnapshotUnavailable(f"{slug}: {field} is not a number: {value!r}")


def median(values) -> float | None:
    """Median of a numeric list; ``None`` when empty (statistics.median)."""
    values = [v for v in (values or []) if isinstance(v, (int, float))
              and not isinstance(v, bool)]
    if not values:
        return None
    return float(statistics.median(values))


def _utc_now() -> str:
    """UTC ISO-8601 timestamp for the perf section's ``captured_at``."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def host_class() -> dict:
    """Best-effort host description (cores/CPU/RAM) so perf numbers are
    comparable across hosts and phases.  Read-only, no new dependencies;
    anything unreadable degrades to a placeholder instead of failing."""
    cores = os.cpu_count() or 0
    cpu = ""
    ram_gb = None
    if sys.platform.startswith("linux"):
        # /proc is Linux-only; other platforms degrade to the placeholders
        # below instead of probing paths that cannot exist.
        try:
            for line in Path("/proc/cpuinfo").read_text(
                    encoding="utf-8", errors="replace").splitlines():
                if line.startswith("model name"):
                    cpu = line.partition(":")[2].strip()
                    break
        except OSError:
            pass
        try:
            for line in Path("/proc/meminfo").read_text(
                    encoding="utf-8", errors="replace").splitlines():
                if line.startswith("MemTotal:"):
                    ram_gb = round(int(line.split()[1]) / (1024 * 1024), 1)
                    break
        except (OSError, ValueError, IndexError):
            pass
    if not cpu:
        cpu = platform.machine() or "unknown"
    return {"cores": cores, "cpu": cpu, "ram_gb": ram_gb}


def _manifest_stage_times(manifest, slug: str) -> dict[str, dict]:
    """Per-stage ``{"duration": float, "status": str}`` from a run manifest."""
    if not isinstance(manifest, dict) or not isinstance(manifest.get("stages"), dict):
        raise SnapshotUnavailable(
            f"{slug}: run_manifest.json missing or unreadable (stage times)"
        )
    out: dict[str, dict] = {}
    for name in sorted(manifest["stages"]):
        entry = manifest["stages"][name]
        if not isinstance(entry, dict):
            continue
        status = entry.get("status")
        if not isinstance(status, str) or status not in STATUS_RANK:
            # A non-string status (a corrupt manifest, e.g. "status": ["ok"])
            # or an unknown-but-string status must fail closed at capture
            # time: committing either would brick every later --check on a
            # section the capture itself reported as success.
            raise SnapshotUnavailable(
                f"{slug}: stage {name} status is not in the known "
                f"vocabulary: {status!r}"
            )
        duration = entry.get("duration_sec")
        if duration is None:
            # A missing duration on a ran stage would be silently coerced to
            # 0.0 - the fastest possible time - understating the cold
            # observation floor the same way a not_run stage's 0s must not
            # read as a fast stage.  Fail closed, mirroring the status check.
            raise SnapshotUnavailable(
                f"{slug}: stage {name} has no duration_sec - unusable manifest"
            )
        out[name] = {
            "duration": _float_sec(duration, slug, f"stage {name} duration_sec"),
            "status": status,
        }
    return out


def _worst_status(statuses: list) -> str | None:
    """Worst status across runs on the documented rank (unknown ranks worst)."""
    worst = None
    for s in statuses:
        if worst is None or _status_rank(s) > _status_rank(worst):
            worst = s
    return worst


def _run_sec_audit(argv: list[str], slug: str) -> tuple[int, str]:
    """One ``sec-audit`` invocation; returns (exit code, combined output).

    A timeout is unusable input, never a traceback (the documented exit-2
    contract).  Failures are returned, not raised, so each caller can name
    what it was trying to do.
    """
    try:
        proc = subprocess.run(
            [str(ROOT / "sec-audit"), *argv],
            cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace", timeout=PERF_RUN_TIMEOUT_SEC,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise SnapshotUnavailable(
            f"{slug}: sec-audit {' '.join(argv)} exceeded "
            f"{PERF_RUN_TIMEOUT_SEC}s - unusable run"
        ) from None
    except OSError as exc:
        # A missing wrapper (pruned checkout) or a lost exec bit must exit
        # with a message like the module's own venv re-exec guard, not a
        # traceback.
        raise SnapshotUnavailable(
            f"{slug}: sec-audit {' '.join(argv)} could not be executed: {exc}"
        ) from exc
    return proc.returncode, proc.stdout or ""


def _reset_fixture_state(slug: str, work_dir: Path, apk: Path) -> None:
    """Cold-start state for one pipeline invocation (the documented capture
    procedure): reclaim intermediates, then drop everything ``clean``
    deliberately keeps (``dynamic/`` and the per-stage status markers) so the
    manifest and the rendered findings describe exactly one ``all``
    invocation - without this, preserved dynamic findings from an older
    dynamic run leak into the report stage's output.  ``clean`` is pointed at
    the measured APK so its decode-cache entry is cleared even when the
    parent's ``--apks-dir`` differs from the child's own resolution (a stale
    cache entry would be measured warm).  A failed ``clean`` or a failed
    deletion means the next run would measure a warm/stale state and commit
    it as the cold observation floor: unusable input, never a silently-fast
    median."""
    rc, output = _run_sec_audit(
        ["clean", "--yes", "--apk", str(apk), "--work-dir", str(work_dir)], slug)
    if rc != 0:
        tail = "\n".join(output.splitlines()[-10:])
        raise SnapshotUnavailable(
            f"{slug}: clean --yes failed (rc={rc}); the next run would not "
            f"be cold:\n{tail}"
        )
    base = Path(work_dir) / slug
    try:
        shutil.rmtree(base / "dynamic")
    except FileNotFoundError:
        pass  # dynamic/ absent on a first capture (or already dropped)
    except OSError as exc:
        # A surviving dynamic/ would re-render stale findings into a run
        # committed as the cold floor - the exact leak the docstring warns
        # about; a PermissionError must not escape as a traceback either.
        raise SnapshotUnavailable(f"{slug}: reset failed: {exc}") from exc
    # The marker/manifest drops must run whether or not dynamic/ existed:
    # orphan markers (an earlier `all --with-dynamic`, a removed stage)
    # survive `clean` deliberately and would be globbed into the fresh
    # manifest as stages that "ran".  missing_ok suppresses FileNotFoundError
    # at the source, so this guard only catches real failures.
    try:
        for stale in sorted(base.glob("*.status.json")):
            stale.unlink(missing_ok=True)
        (base / "run_manifest.json").unlink(missing_ok=True)
    except OSError as exc:
        raise SnapshotUnavailable(f"{slug}: reset failed: {exc}") from exc


def _run_pipeline(apk: Path, work_dir: Path, reports_dir: Path) -> tuple[int, str]:
    """One ``all --apk`` invocation; returns (exit code, combined output).

    The child is pinned to the parent's work/reports trees: without the
    flags it would resolve them independently (env/config/unwritable
    fallback) and the parent would read a tree the child never wrote.
    """
    return _run_sec_audit(
        ["all", "--apk", str(apk), "--work-dir", str(work_dir),
         "--reports-dir", str(reports_dir)],
        apk.stem,
    )


def run_perf_capture(
    baseline_path: Path,
    *,
    runs: int = PERF_RUNS,
    work_dir: Path | str,
    reports_dir: Path | str,
    apks_dir: Path | str | None = None,
    captured_at: str | None = None,
    host: dict | None = None,
    log=print,
) -> dict:
    """Run every fixture ``runs`` times and record the median stage wall-clock
    under the baseline's ``perf`` key.

    Run-major order (run 1 over all fixtures, then run 2, ...) keeps every
    fixture at the same cache-warmth position.  Every stage recorded in the
    committed operational snapshot must appear in every run's manifest - a
    partial capture would silently describe stages that never ran.  The
    child invocations are pinned to the same ``work_dir``/``reports_dir`` the
    parent reads.  Raises :class:`SnapshotUnavailable` on unusable input;
    the operational snapshot (``fixtures``) is preserved untouched.
    """
    baseline_path = Path(baseline_path)
    baseline = C.read_json(baseline_path)
    if (
        not isinstance(baseline, dict)
        or not isinstance(baseline.get("fixtures"), dict)
        or baseline.get("schema_version") != SCHEMA_VERSION
    ):
        raise SnapshotUnavailable(
            f"{baseline_path}: no usable operational snapshot - capture it "
            "first: python scripts/observe_snapshot.py"
        )
    if not isinstance(runs, int) or isinstance(runs, bool) or not 1 <= runs <= 9:
        # bool is an int subclass: runs=True would run once and commit
        # "runs": true - a section the gate then rejects as malformed.  The
        # 1..9 cap matches the CLI: a programmatic runs=100 must not launch
        # an unexpectedly long capture either.
        raise SnapshotUnavailable(f"runs must be an integer in 1..9 (got {runs!r})")
    # A snapshot that does not cover every fixture would silently observe a
    # subset while claiming the full baseline (its stages would not even be
    # attested for the uncovered ones) - refuse, naming the gap.
    missing_slugs = [slug for _, slug in FIXTURES if slug not in baseline["fixtures"]]
    if missing_slugs:
        raise SnapshotUnavailable(
            f"{baseline_path}: operational snapshot does not cover "
            f"{', '.join(missing_slugs)} - re-capture it first"
        )
    work_dir = Path(work_dir)
    reports_dir = Path(reports_dir)
    apks = Path(apks_dir) if apks_dir is not None else ROOT / "apks"
    base_stages = {
        slug: set(baseline["fixtures"][slug].get("stages") or {})
        if isinstance(baseline["fixtures"][slug], dict) else set()
        for slug in baseline["fixtures"]
    }

    seen: dict[str, list[dict]] = {slug: [] for _, slug in FIXTURES}
    totals_seen: dict[str, list[float]] = {slug: [] for _, slug in FIXTURES}
    for i in range(1, runs + 1):
        for apk_name, slug in FIXTURES:
            apk = apks / apk_name
            if not apk.is_file():
                raise SnapshotUnavailable(f"{slug}: fixture APK not found: {apk}")
            _reset_fixture_state(slug, work_dir, apk)
            rc, output = _run_pipeline(apk, work_dir, reports_dir)
            if rc != 0:
                tail = "\n".join((output or "").splitlines()[-30:])
                raise SnapshotUnavailable(
                    f"{slug}: `all --apk {apk_name}` exited {rc}; last output:\n{tail}"
                )
            # One read per run: the next run overwrites this manifest, so the
            # totals must be collected here, not after the loop.
            manifest = C.read_json(work_dir / slug / "run_manifest.json")
            times = _manifest_stage_times(manifest, slug)
            missing = sorted(
                (base_stages.get(slug, set()) - PERF_UNRUN_STAGES) - set(times))
            if missing:
                raise SnapshotUnavailable(
                    f"{slug}: run {i}/{runs} is missing baseline stage(s): "
                    f"{', '.join(missing)}"
                )
            seen[slug].append(times)
            total = (manifest.get("total_duration_sec")
                     if isinstance(manifest, dict) else None)
            if total is None:
                # _sync_consolidated_manifest omits the key when no stage
                # entry carried a duration: a silently-0.0 total median would
                # understate the cold floor the same way a missing stage
                # duration would.
                raise SnapshotUnavailable(
                    f"{slug}: manifest has no total_duration_sec - unusable "
                    "manifest")
            totals_seen[slug].append(_float_sec(total, slug, "total_duration_sec"))
            log(f"perf: run {i}/{runs} {slug}: {len(times)} stages, "
                f"{totals_seen[slug][-1]:g}s")

    perf: dict = {
        "budget_fraction": BUDGET_FRACTION,
        "captured_at": captured_at or _utc_now(),
        "fixtures": {},
        "host": dict(sorted((host if host is not None else host_class()).items())),
        "runs": runs,
    }
    for _, slug in FIXTURES:
        run_list = seen[slug]
        stages: dict = {}
        statuses: dict = {}
        for name in sorted(set().union(*(set(r) for r in run_list))):
            durations = [r[name]["duration"] for r in run_list if name in r]
            run_statuses = [r[name]["status"] for r in run_list if name in r]
            if len(durations) < len(run_list):
                # A stage that flaps in and out of the manifests gets a
                # median over only the runs that contain it - a 1-sample
                # median must not pass silently.
                log(f"perf: warning {slug}: stage {name} present in only "
                    f"{len(durations)}/{len(run_list)} runs")
            if len(set(map(str, run_statuses))) > 1:
                log(f"perf: warning {slug}: stage {name} status flapped across "
                    f"runs: {run_statuses}")
            med = median(durations)
            if med is None:
                # Unreachable today (the union guarantees at least one run),
                # but a silent 0.0 median would be the fastest possible time
                # - fail closed instead, per the module's own rule.
                raise SnapshotUnavailable(
                    f"{slug}: stage {name} has no durations across runs")
            stages[name] = round(med, 2)
            statuses[name] = _worst_status(run_statuses)
        totals = totals_seen[slug]
        total_med = median(totals)
        if total_med is None:
            raise SnapshotUnavailable(
                f"{slug}: no total durations collected across runs")
        perf["fixtures"][slug] = {
            "stages": stages,
            "statuses": statuses,
            "total_duration_sec": round(total_med, 2),
        }

    merged = dict(baseline)
    merged["perf"] = perf
    C.write_json(baseline_path, merged, sort_keys=True)
    log(f"perf baseline written: {baseline_path} (perf key; fixtures preserved)")
    return perf


def budget_lines(perf: dict, budgets: dict, fraction: float = BUDGET_FRACTION) -> list[str]:
    """Flag every ran stage whose recorded median exceeds ``fraction`` of its
    ``config.json`` budget; note everything skipped and why."""
    out: list[str] = []
    fx = perf.get("fixtures") if isinstance(perf, dict) else None
    if not isinstance(fx, dict):
        return ["perf section missing or unreadable - nothing to compare"]
    if not isinstance(budgets, dict):
        budgets = {}
    for slug in sorted(fx):
        entry = fx[slug] if isinstance(fx[slug], dict) else {}
        stages = entry.get("stages") if isinstance(entry.get("stages"), dict) else {}
        statuses = entry.get("statuses") if isinstance(entry.get("statuses"), dict) else {}
        for name in sorted(stages):
            med = _num_or_zero(stages.get(name))
            status = statuses.get(name)
            if not isinstance(status, str) or status not in RAN_STATUSES:
                # isinstance first: an unhashable JSON status (a list/dict)
                # must degrade to the not-ran note, not crash the helper.
                out.append(f"note: {slug} stage {name} not flagged "
                           f"(median {med:g}s, status {status!r} - did not run)")
                continue
            budget = budgets.get(name)
            if (not isinstance(budget, (int, float)) or isinstance(budget, bool)
                    or budget <= 0):
                # A missing budget is no ceiling - and a zero/negative one is
                # not a meaningful ceiling either (it would render as inf%).
                out.append(f"note: {slug} stage {name} has no usable config "
                           f"budget (got {budget!r}; median {med:g}s)")
                continue
            if med > fraction * budget:
                pct = med / budget * 100.0
                out.append(
                    f"flag: {slug} stage {name} median {med:g}s is {pct:.0f}% "
                    f"of its {budget:g}s budget (> {fraction:.0%})"
                )
    if not any(line.startswith("flag:") for line in out):
        out.append(f"note: no ran stage exceeds {fraction:.0%} of its config budget")
    return out


def validate_perf_section(perf) -> None:
    """Shape-check an optional committed ``perf`` section (fail closed).

    The medians are never compared - this only refuses a structurally corrupt
    section so ``--check`` cannot silently ignore drift in the file it reads.
    """
    if perf is None:
        return
    if not isinstance(perf, dict):
        raise SnapshotUnavailable("perf section is not an object")
    if not isinstance(perf.get("captured_at"), str) or not perf["captured_at"]:
        raise SnapshotUnavailable("perf.captured_at is missing or not a string")
    if not isinstance(perf.get("host"), dict):
        raise SnapshotUnavailable("perf.host is missing or not an object")
    runs = perf.get("runs")
    if not isinstance(runs, int) or isinstance(runs, bool) or not 1 <= runs <= 9:
        # Same cap as run_perf_capture: a hand-edited runs=1000 would make
        # the recorded section describe a capture the tool cannot reproduce.
        raise SnapshotUnavailable("perf.runs is not an integer in 1..9")
    frac = perf.get("budget_fraction")
    if (not isinstance(frac, (int, float)) or isinstance(frac, bool)
            or not 0 < frac <= 1):
        # A fraction outside (0, 1] is a meaningless threshold (flag
        # everything or nothing) that an operator could mistake for coverage.
        raise SnapshotUnavailable(
            "perf.budget_fraction must be a number in (0, 1]")
    fx = perf.get("fixtures")
    if not isinstance(fx, dict) or not fx:
        raise SnapshotUnavailable("perf.fixtures is missing or empty")
    missing_slugs = [slug for _, slug in FIXTURES if slug not in fx]
    if missing_slugs:
        # Parity with capture-time validation: a subset would silently limit
        # the budget comparison to the covered fixtures.
        raise SnapshotUnavailable(
            f"perf.fixtures does not cover {', '.join(missing_slugs)}")
    for slug in sorted(fx):
        entry = fx[slug] if isinstance(fx[slug], dict) else None
        stages = entry.get("stages") if isinstance(entry, dict) else None
        statuses = entry.get("statuses") if isinstance(entry, dict) else None
        if not isinstance(stages, dict) or not all(
                isinstance(v, (int, float)) and not isinstance(v, bool)
                for v in stages.values()):
            raise SnapshotUnavailable(f"perf.fixtures[{slug}].stages is malformed")
        if not isinstance(statuses, dict) or not all(
                isinstance(s, str) and s in STATUS_RANK
                for s in statuses.values()):
            # isinstance first: an unhashable JSON value (a list/dict status)
            # must fail closed here, not crash the validator whose purpose is
            # to turn corrupt shapes into a fail-closed exit 2.
            raise SnapshotUnavailable(
                f"perf.fixtures[{slug}].statuses has an unknown status")
        if not set(statuses) >= set(stages):
            # The capture always writes both maps; a stage missing from
            # statuses would be misreported as "did not run" by budget_lines.
            raise SnapshotUnavailable(
                f"perf.fixtures[{slug}].statuses does not cover every stage")
        total = entry.get("total_duration_sec") if isinstance(entry, dict) else None
        if not isinstance(total, (int, float)) or isinstance(total, bool):
            raise SnapshotUnavailable(
                f"perf.fixtures[{slug}].total_duration_sec is not a number")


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
        "--perf",
        action="store_true",
        help=(
            "record the performance baseline: run every fixture --runs times "
            f"(default {PERF_RUNS}) and write the median stage wall-clock "
            "under the baseline's perf key"
        ),
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=PERF_RUNS,
        help=f"pipeline runs per fixture in --perf mode (default {PERF_RUNS})",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_BASELINE,
        help="snapshot path (written in capture mode, compared in --check)",
    )
    parser.add_argument("--work-dir", type=Path, default=None,
                        help="work tree (default: resolved like the pipeline "
                             "itself - SECAUDIT_WORK_DIR, config paths.work, "
                             "<repo>/work, /tmp fallback when unwritable)")
    parser.add_argument("--reports-dir", type=Path, default=None,
                        help="reports tree (default: resolved like the "
                             "pipeline itself)")
    parser.add_argument(
        "--apks-dir",
        type=Path,
        default=None,
        help="override the fixture APK directory (default: <repo>/apks)",
    )
    args = parser.parse_args(argv)

    if args.perf and args.check:
        # --perf is a ~5-minute artifact-mutating capture; --check is a
        # read-only gate.  Silently running the capture and exiting green
        # (never consulting the gate) would be the worst of both.
        parser.error("--perf and --check are mutually exclusive")

    # In --perf mode the parent must read the tree the child writes: resolve
    # unset trees exactly like the pipeline child will (env → config → repo
    # default → /tmp fallback).  Capture and --check keep the static repo
    # defaults: those modes are read-only w.r.t. tree resolution, and the
    # seam creates dirs / seeds a fallback copy / aborts on foreign-owned
    # dirs - none of which a gate should do as a side effect of reading.
    if args.work_dir is None:
        args.work_dir = C.work_dir() if args.perf else ROOT / "work"
    if args.reports_dir is None:
        args.reports_dir = C.reports_dir() if args.perf else ROOT / "reports"

    if args.baseline.exists() and not args.baseline.is_file():
        print(f"error: baseline path is not a file: {args.baseline}")
        return 2
    if args.perf and (args.runs < 1 or args.runs > 9):
        # --runs is meaningless without --perf: gating it there would put
        # surprising exit codes on the read-only paths.
        print(f"error: --runs must be between 1 and 9 (got {args.runs})")
        return 2

    if args.perf:
        try:
            perf = run_perf_capture(
                args.baseline, runs=args.runs,
                work_dir=args.work_dir, reports_dir=args.reports_dir,
                apks_dir=args.apks_dir,
            )
        except SnapshotUnavailable as exc:
            print(f"error: {exc}")
            return 2
        budgets = {}
        try:
            loaded = C.load_config()
            if isinstance(loaded.get("budgets"), dict):
                budgets = loaded["budgets"]
        except Exception as exc:  # noqa: BLE001 - observation must not crash
            print(f"note: config budgets unreadable ({exc}) - no budget comparison")
        # Flag at the fraction the section itself records (validated in
        # (0, 1] by --check), not silently at the module constant.
        fraction = perf.get("budget_fraction", BUDGET_FRACTION)
        if (not isinstance(fraction, (int, float)) or isinstance(fraction, bool)
                or not 0 < fraction <= 1):
            fraction = BUDGET_FRACTION
        for line in budget_lines(perf, budgets, fraction=fraction):
            print(line)  # already self-labeled flag:/note:
        return 0

    try:
        fresh = build_snapshot(args.work_dir, args.reports_dir, apks_dir=args.apks_dir)
    except SnapshotUnavailable as exc:
        print(f"error: {exc}")
        return 2

    if not args.check:
        previous = C.read_json(args.baseline) if args.baseline.exists() else None
        if isinstance(previous, dict) and isinstance(previous.get("perf"), dict):
            # The perf baseline is captured by a separate, much longer run:
            # rewriting the operational snapshot must not discard it (and a
            # --perf capture preserves `fixtures` the same way).
            fresh["perf"] = previous["perf"]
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
    try:
        validate_perf_section(baseline.get("perf"))
    except SnapshotUnavailable as exc:
        print(f"error: baseline perf section malformed: {exc}")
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
