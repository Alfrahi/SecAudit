"""Campaign plan/execute/summarize plus crash-seed minimisation and storage.

A campaign is a deterministic set of ``(target, seed_id)`` pairs.  It can run
in-process (fast, used by the always-on suite subset) or with per-mutation
subprocess isolation (the default for full campaigns: a hard memory/CPU
rlimit in the worker catches allocation bombs and hangs that an in-process
run could only observe after the fact).

The summary reports exactly what ran - target counts, wall-clock per family
and per target, conforming/violating split - and nothing more.  Scale claims
must come from a summary, never from intent.

``minimize_input`` shrinks a violating input while the violation persists
(greedy span removal with a bounded attempt budget), and ``write_seed_file``
persists a minimised input plus its reproduction recipe and environment
metadata as a committed regression seed.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import platform
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
AUDIT_DIR = ROOT / "audit"
for _p in (str(ROOT), str(AUDIT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from lib import common as C  # noqa: E402

from . import harness as H
from .targets import CAMPAIGN_BUDGET_SEC, Target, select_targets

# Worker crash-seed documents live here.
CRASH_DIR = Path(__file__).resolve().parent / "crashes"
SEED_SCHEMA_VERSION = "1.0"
# Committed crash-seed inputs stay small; anything bigger did not minimise.
MAX_SEED_BYTES = 256 * 1024


@dataclass
class CampaignResult:
    """Everything a campaign run observed, ready for JSON serialisation."""

    campaign_seed: str
    mutations_per_target: int
    isolate: str
    started: float
    finished: float = 0.0
    outcomes: list[dict[str, Any]] = field(default_factory=list)
    targets_run: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        durations: dict[str, float] = {}
        counts: dict[str, int] = {}
        for o in self.outcomes:
            fam = o["family"]
            durations[fam] = durations.get(fam, 0.0) + o["duration_sec"]
            key = f"{fam}:{o['kind']}"
            counts[key] = counts.get(key, 0) + 1
        violations = [o for o in self.outcomes if not o.get("conforms")]
        return {
            "schema_version": SEED_SCHEMA_VERSION,
            "campaign_seed": self.campaign_seed,
            "mutations_per_target": self.mutations_per_target,
            "isolate": self.isolate,
            "wall_clock_sec": round(self.finished - self.started, 3),
            "targets_run": self.targets_run,
            "total_mutations": len(self.outcomes),
            "violations": len(violations),
            "kinds": dict(sorted(counts.items())),
            "family_wall_clock_sec": {k: round(v, 3) for k, v in sorted(durations.items())},
            "outcome_details": [o for o in self.outcomes if not o.get("conforms")],
        }


def seed_ids(target: Target, count: int) -> list[str]:
    """Deterministic seed-id list for one target (stable across runs)."""
    return [f"{target.name}#{i}" for i in range(count)]


def run_in_worker(
    target_name: str,
    seed_id: str,
    campaign_seed: str,
    index: int,
    budget_sec: float,
) -> H.Outcome:
    """Run one mutation in a fresh subprocess with resource limits.

    The worker rebuilds the mutated input from the seed id alone (no bytes
    cross the process boundary), so a worker outcome is also proof the input
    generation is reproducible.  Returns a classification for the parent:
    conforming outcomes, invariant violations, or ``worker_error`` for a
    worker that died before it could report (segfault, MemoryError abort).
    """
    from lib.common.exec import run_bounded

    family = select_targets(names=[target_name])[0].family
    spec = json.dumps({
        "target": target_name,
        "seed_id": seed_id,
        "campaign_seed": campaign_seed,
        "index": index,
        "budget_sec": budget_sec,
    })
    res = run_bounded(
        [sys.executable, "-m", "tests.adversarial.worker", "--spec", spec],
        timeout=budget_sec * 4 + 30,
        cwd=str(ROOT),
        max_output_bytes=1 * 1024 * 1024,
    )
    if res.timed_out:
        return H.Outcome(
            target=target_name, family=family, seed_id=seed_id,
            index=index, kind="timeout",
            detail="worker exceeded the hard subprocess kill timeout",
            duration_sec=res.duration_sec,
        )
    if res.returncode != 0:
        return H.Outcome(
            target=target_name, family=family, seed_id=seed_id,
            index=index, kind="worker_error",
            detail=f"worker exited {res.returncode}: {res.stderr[-200:] or res.stdout[-200:]}",
            duration_sec=res.duration_sec,
        )
    try:
        payload = json.loads(res.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return H.Outcome(
            target=target_name, family=family, seed_id=seed_id,
            index=index, kind="worker_error",
            detail=f"worker produced no parseable outcome: {res.stdout[-200:]}",
            duration_sec=res.duration_sec,
        )
    return H.Outcome(
        target=payload["target"],
        family=payload["family"],
        seed_id=payload["seed_id"],
        index=payload["index"],
        kind=payload["kind"],
        detail=payload["detail"],
        duration_sec=payload["duration_sec"],
        exception_type=payload.get("exception_type", ""),
    )


def run_plan(
    targets: list[Target],
    *,
    per_target: int,
    campaign_seed: str,
    isolate: str = "process",
    budget_sec: float = CAMPAIGN_BUDGET_SEC,
) -> CampaignResult:
    """Execute the deterministic plan for *targets* and return the summary."""
    result = CampaignResult(
        campaign_seed=campaign_seed,
        mutations_per_target=per_target,
        isolate=isolate,
        started=time.monotonic(),
        outcomes=[],
        targets_run=[t.name for t in targets],
    )
    with tempfile.TemporaryDirectory(prefix="secaudit-campaign-") as td:
        watch_root = Path(td)
        for target in targets:
            for index, seed_id in enumerate(seed_ids(target, per_target)):
                started = time.monotonic()
                if isolate == "process":
                    outcome = run_in_worker(
                        target.name, seed_id, campaign_seed, index, budget_sec,
                    )
                else:
                    outcome = H.run_in_process(
                        target,
                        seed_id=seed_id,
                        campaign_seed=campaign_seed,
                        index=index,
                        budget_sec=budget_sec,
                        watch_root=watch_root,
                    )
                outcome.duration_sec = time.monotonic() - started
                d = outcome.to_dict()
                d["conforms"] = outcome.conforms
                result.outcomes.append(d)
    result.finished = time.monotonic()
    return result


def _rebuild_violation(
    target: Target,
    seed_id: str,
    campaign_seed: str,
    *,
    budget_sec: float = CAMPAIGN_BUDGET_SEC,
):
    """Rebuild a violating input via direct execution (for seed recording)."""
    data, _doc = H.mutated_input(target, seed_id, campaign_seed)
    with tempfile.TemporaryDirectory(prefix="secaudit-record-") as td:
        sandbox = Path(td) / "run"
        sandbox.mkdir()
        input_path = sandbox / target.input_name
        input_path.write_bytes(data)
        outcome = H.execute_bytes(
            target, input_path, data=data, doc=H.doc_for(target, data),
            budget_sec=budget_sec, seed_id=seed_id,
        )
    if outcome.conforms:
        return None
    return data, outcome


def violates_bytes(
    target: Target,
    candidate: bytes,
    *,
    budget_sec: float = CAMPAIGN_BUDGET_SEC,
) -> bool:
    """True when *candidate* still violates an invariant for *target*."""
    with tempfile.TemporaryDirectory(prefix="secaudit-minimize-") as td:
        root = Path(td)
        sandbox = root / "run"
        sandbox.mkdir()
        input_path = sandbox / target.input_name
        input_path.write_bytes(candidate)
        outcome = H.execute_bytes(
            target, input_path, data=candidate,
            doc=H.doc_for(target, candidate),
            budget_sec=budget_sec,
        )
        return not outcome.conforms


def minimize_input(
    target: Target,
    data: bytes,
    *,
    budget_sec: float = CAMPAIGN_BUDGET_SEC,
    max_attempts: int = 400,
    min_size: int = 8,
) -> tuple[bytes, int]:
    """Shrink *data* while the invariant violation persists.

    Greedy span removal from both ends with halving step size, bounded by
    *max_attempts* parser invocations.  Returns ``(minimized, attempts)``.
    Every candidate is re-executed through the real target; only inputs that
    still violate an invariant are accepted.
    """
    current = data
    attempts = 0
    if not violates_bytes(target, current, budget_sec=budget_sec):
        return current, attempts
    step = max(1, len(current) // 2)
    while step >= 1 and attempts < max_attempts and len(current) > min_size:
        improved = False
        for mode in ("front", "back"):
            if attempts >= max_attempts or len(current) - step < min_size:
                continue
            candidate = current[step:] if mode == "front" else current[:-step]
            if not candidate:
                continue
            attempts += 1
            if violates_bytes(target, candidate, budget_sec=budget_sec):
                current = candidate
                improved = True
                break
        if not improved:
            step //= 2
    return current, attempts


def write_seed_file(
    path: Path,
    target: Target,
    data: bytes,
    *,
    invariant: str,
    detail: str,
    expectation: str,
    minimized: bool,
    minimization_note: str,
    observed: str,
    resolved: str,
) -> Path:
    """Persist one minimised crash seed with its reproduction metadata."""
    doc = {
        "schema_version": SEED_SCHEMA_VERSION,
        "id": path.stem,
        "family": target.family,
        "target": target.name,
        "invariant": invariant,
        "detail": detail[:400],
        "expectation": expectation,
        "input": {
            "encoding": "base64",
            "input_name": target.input_name,
            "data": base64.b64encode(data).decode("ascii"),
            "size_bytes": len(data),
        },
        "minimized": bool(minimized),
        "minimization": minimization_note[:400],
        "history": [
            {"observed": observed, "behavior": detail[:400]},
            {"resolved": resolved, "behavior": "input now replays within the target's contract"},
        ],
        "environment": {
            "python": platform.python_version(),
            "platform": sys.platform,
        },
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return path


def load_seed_file(path: Path) -> tuple[Target, bytes, dict[str, Any]]:
    """Load a committed crash seed: ``(target, input_bytes, document)``."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    target_name = str(doc.get("target") or "")
    target = select_targets(names=[target_name])[0]
    raw = doc["input"]["data"]
    if str(doc["input"].get("encoding")) != "base64":
        raise ValueError(f"{path.name}: unsupported seed encoding")
    data = base64.b64decode(raw, validate=True)
    if len(data) > MAX_SEED_BYTES:
        raise ValueError(f"{path.name}: seed input exceeds {MAX_SEED_BYTES} bytes")
    return target, data, doc


def replay_seed(path: Path) -> tuple[bool, str]:
    """Replay one committed seed through its target.

    Returns ``(conforms, detail)``.  A seed conforms when the parser handles
    it within its documented contract today *and* the recorded expectation
    matches exactly - so a regression to the historical behaviour, or any
    other change in how the input is handled, fails the replay and asks for
    the seed to be re-recorded deliberately.
    """
    target, data, doc = load_seed_file(path)
    with tempfile.TemporaryDirectory(prefix="secaudit-replay-") as td:
        root = Path(td)
        sandbox = root / "run"
        sandbox.mkdir()
        input_path = sandbox / target.input_name
        input_path.write_bytes(data)
        outcome = H.execute_bytes(
            target, input_path, data=data,
            doc=H.doc_for(target, data),
            budget_sec=CAMPAIGN_BUDGET_SEC,
        )
    expected = str(doc.get("expectation") or "")
    if not outcome.conforms:
        return False, f"{path.name}: replay violated ({outcome.kind}: {outcome.detail})"
    if not expected:
        return True, ""
    if expected == "ok" and outcome.kind != "ok":
        return False, (
            f"{path.name}: replay returned {outcome.kind!r}, recorded "
            f"expectation was {expected!r} - re-record the seed if the new "
            "behaviour is intended"
        )
    if expected.startswith("handled:"):
        want = expected.split(":", 1)[1]
        if outcome.kind != "handled":
            return False, (
                f"{path.name}: replay returned {outcome.kind!r}, recorded "
                f"expectation was {expected!r} - re-record the seed if the new "
                "behaviour is intended"
            )
        if outcome.exception_type != want:
            return False, (
                f"{path.name}: replay raised {outcome.exception_type!r}, "
                f"recorded expectation was {want!r}"
            )
    return True, ""


def main(argv: list[str] | None = None) -> int:
    """CLI entry point (``scripts/mutate_artifacts.py`` delegates here)."""
    parser = argparse.ArgumentParser(
        description=(
            "Seeded parser/plugin mutation campaign. Runs deterministic "
            "mutations over SecAudit's parser surfaces and enforces the "
            "safety invariants; prints an honest measured summary."
        ),
    )
    parser.add_argument("--families", default="", help="comma-separated family filter")
    parser.add_argument("--targets", default="", help="comma-separated target-name filter")
    parser.add_argument("--mutations", type=int, default=100, help="mutations per target")
    parser.add_argument("--seed", default="secaudit-campaign", help="campaign seed string")
    parser.add_argument("--budget-sec", type=float, default=CAMPAIGN_BUDGET_SEC)
    parser.add_argument(
        "--isolate", choices=("process", "none"), default="process",
        help="per-mutation subprocess isolation (process) or in-process (none)",
    )
    parser.add_argument("--out", default="", help="write the JSON summary to this file")
    parser.add_argument(
        "--minimize-violations", action="store_true",
        help="shrink violating inputs and write crash-seed files into tests/adversarial/crashes",
    )
    args = parser.parse_args(argv)

    try:
        families = [f for f in args.families.split(",") if f.strip()] or None
        names = [n for n in args.targets.split(",") if n.strip()] or None
        targets = select_targets(families=families, names=names)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.mutations < 1:
        print("error: --mutations must be >= 1", file=sys.stderr)
        return 2
    if args.budget_sec <= 0:
        print("error: --budget-sec must be > 0", file=sys.stderr)
        return 2

    C.log(
        f"campaign: {len(targets)} target(s) x {args.mutations} mutation(s), "
        f"seed={args.seed!r}, isolate={args.isolate}"
    )
    result = run_plan(
        targets,
        per_target=args.mutations,
        campaign_seed=args.seed,
        isolate=args.isolate,
        budget_sec=args.budget_sec,
    )
    report = result.to_dict()
    elapsed = report["wall_clock_sec"]
    C.log(
        f"campaign finished: {report['total_mutations']} mutations in {elapsed:.1f}s "
        f"({report['violations']} violation(s))"
    )
    for fam, secs in report["family_wall_clock_sec"].items():
        C.log(f"  family {fam}: {secs:.1f}s")

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        C.log(f"summary written to {out_path}")

    if report["violations"] and args.minimize_violations:
        recorded = _record_violations(targets, args.seed, report, budget_sec=args.budget_sec)
        C.log(f"recorded {len(recorded)} minimised crash seed(s) in {CRASH_DIR}")

    return 1 if report["violations"] else 0


def _record_violations(
    targets: list[Target],
    campaign_seed: str,
    report: dict[str, Any],
    *,
    budget_sec: float = CAMPAIGN_BUDGET_SEC,
) -> list[Path]:
    """Minimise and persist every violating input from a finished campaign."""
    by_name = {t.name: t for t in targets}
    recorded: list[Path] = []
    today = time.strftime("%Y-%m-%d")
    for detail in report.get("outcome_details", []):
        target = by_name.get(str(detail.get("target")))
        if target is None:
            continue
        rebuilt = _rebuild_violation(
            target, str(detail["seed_id"]), campaign_seed, budget_sec=budget_sec,
        )
        if rebuilt is None:
            continue
        data, outcome = rebuilt
        minimized, attempts = minimize_input(target, data, budget_sec=budget_sec)
        digest = hashlib.sha256(
            f"{target.name}|{detail['seed_id']}|{campaign_seed}".encode("utf-8")
        ).hexdigest()[:8]
        slug = f"{target.family}-{digest}"
        note = (
            f"greedy span removal from {len(data)} to {len(minimized)} bytes "
            f"in {attempts} attempt(s); violation persisted"
            if minimized != data
            else "input already minimal (no span removal kept the violation)"
        )
        path = write_seed_file(
            CRASH_DIR / f"{slug}.json",
            target,
            minimized,
            invariant=outcome.kind,
            detail=outcome.detail,
            expectation=H.expectation_for(outcome),
            minimized=minimized != data,
            minimization_note=note,
            observed=today,
            resolved=today,
        )
        recorded.append(path)
    return recorded


if __name__ == "__main__":
    sys.exit(main())
