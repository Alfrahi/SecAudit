"""Subprocess worker for isolated campaign mutations.

Invoked by the campaign runner as::

    python -m tests.adversarial.worker --spec '<json>'

The worker rebuilds the mutated input from the spec alone (target, seed id,
campaign seed), applies resource limits (address space, CPU seconds, file
size) so an allocation bomb or pathological loop dies inside the worker
instead of the host, runs one in-process mutation, and prints exactly one
JSON outcome line on stdout.  Any worker death (segfault, MemoryError abort,
kill) is observed by the parent as a non-zero exit and classified as
``worker_error``.
"""
from __future__ import annotations

import argparse
import json
import resource
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AUDIT_DIR = ROOT / "audit"
for _p in (str(ROOT), str(AUDIT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from . import harness as H  # noqa: E402
from .targets import select_targets  # noqa: E402

# Address-space ceiling for one worker: far above anything a bounded parser
# needs for a small mutated input, far below what an unbounded allocation
# would need to harm the host.
DEFAULT_RLIMIT_AS_BYTES = 2 * 1024 * 1024 * 1024
# Core dumps are never useful here and can be enormous.
RLIMIT_CORE_BYTES = 0
# Files a parser may write inside its sandbox.
RLIMIT_FSIZE_BYTES = 256 * 1024 * 1024


def apply_resource_limits(
    rlimit_as_bytes: int = DEFAULT_RLIMIT_AS_BYTES,
    cpu_seconds: int | None = None,
) -> None:
    """Install the worker's memory/CPU/file-size ceilings."""
    resource.setrlimit(resource.RLIMIT_CORE, (RLIMIT_CORE_BYTES, RLIMIT_CORE_BYTES))
    resource.setrlimit(resource.RLIMIT_FSIZE, (RLIMIT_FSIZE_BYTES, RLIMIT_FSIZE_BYTES))
    if cpu_seconds is not None and cpu_seconds > 0:
        # A CPU ceiling backstops the wall-clock timeout against a mutation
        # that burns time without making progress (the parent still hard-kills).
        try:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
        except (ValueError, OSError):
            pass
    try:
        resource.setrlimit(resource.RLIMIT_AS, (rlimit_as_bytes, rlimit_as_bytes))
    except (ValueError, OSError):
        # Some runtimes refuse address-space limits; the subprocess timeout
        # still bounds the worker, so proceed without the AS ceiling.
        pass


def run(spec: dict) -> dict:
    """Execute one mutation described by *spec* and return its outcome dict."""
    targets = select_targets(names=[str(spec["target"])])
    target = targets[0]
    outcome = H.run_in_process(
        target,
        seed_id=str(spec["seed_id"]),
        campaign_seed=str(spec["campaign_seed"]),
        index=int(spec.get("index") or 0),
        budget_sec=float(spec.get("budget_sec") or 10.0),
    )
    return outcome.to_dict()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", required=True, help="JSON mutation spec")
    parser.add_argument(
        "--rlimit-as", type=int, default=DEFAULT_RLIMIT_AS_BYTES,
        help="address-space limit in bytes (0 disables)",
    )
    args = parser.parse_args(argv)
    try:
        spec = json.loads(args.spec)
    except ValueError:
        print("error: --spec is not valid JSON", file=sys.stderr)
        return 2
    budget = float(spec.get("budget_sec") or 10.0)
    if args.rlimit_as > 0:
        apply_resource_limits(args.rlimit_as, cpu_seconds=int(budget * 4) + 10)
    payload = run(spec)
    sys.stdout.write(json.dumps(payload) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
