#!/usr/bin/env python3
"""Differential regression CLI: compare two SecAudit JSON reports by finding_id.

Usage:
    .venv/bin/python scripts/compare_runs.py CURRENT.json PREVIOUS.json
    .venv/bin/python scripts/compare_runs.py CURRENT.json PREVIOUS.json \\
        --out diff.json --fail-on-regressed

Exit codes:
    0  no regressions (or --fail-on-regressed not requested)
    3  regressions found (new or worsened findings) with --fail-on-regressed
    2  unusable input (missing file, not a SecAudit report, package mismatch)

The output is deterministic for identical inputs, so it can be wired into CI
as a reproducible version-to-version regression gate.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C  # noqa: E402
from lib import continuous as CT  # noqa: E402
from lib import report as R  # noqa: E402

EXIT_OK = 0
EXIT_ERROR = 2
EXIT_REGRESSION = 3


def _load_report(path: Path) -> dict:
    if not path.is_file():
        C.die(f"report not found or not a file: {path}")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        C.die(f"cannot read report {path}: {exc}")
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        C.die(f"not a SecAudit JSON report (no 'findings' list): {path}")
    return doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare two SecAudit JSON reports by finding_id.",
    )
    parser.add_argument("current", help="current run's JSON report")
    parser.add_argument("previous", help="previous run's JSON report")
    parser.add_argument("--out", default=None,
                        help="write the diff document to this JSON path")
    parser.add_argument("--fail-on-regressed", action="store_true",
                        help="exit with status 3 if any finding is new or worsened")
    parser.add_argument("--summary-out", default=None,
                        help="append the human-readable summary to this file (CI step summary); "
                             "one writer per file - do not share a path across parallel jobs")
    args = parser.parse_args(argv)

    cur_doc = _load_report(Path(args.current))
    prev_doc = _load_report(Path(args.previous))

    diff = R.compare_reports(cur_doc, prev_doc)
    cur_pkg = str(diff.get("current_package") or "").strip()
    prev_pkg = str(diff.get("previous_package") or "").strip()
    if cur_pkg and prev_pkg and cur_pkg != prev_pkg:
        C.die(f"package mismatch: current={cur_pkg!r} previous={prev_pkg!r}")

    text = R.format_compare_text(diff)
    print(text)
    if args.summary_out:
        summary = Path(args.summary_out)
        if str(summary).strip():
            try:
                summary.parent.mkdir(parents=True, exist_ok=True)
                with open(summary, "a", encoding="utf-8") as fh:
                    fh.write(text + "\n")
            except OSError as exc:
                C.warn(f"could not append to summary file {summary}: {exc}")
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(diff, indent=2, sort_keys=True), encoding="utf-8")
        print(f"diff written: {out}")

    if args.fail_on_regressed:
        regressions = CT.regression_findings(diff)
        if regressions:
            print(f"REGRESSIONS: {len(regressions)} new or worsened finding(s)")
            for item in regressions[:20]:
                fid = item.get("finding_id") or ""
                rid = item.get("rule_id") or ""
                print(f"  - [{fid}] {rid}")
            return EXIT_REGRESSION
        print("no regressions")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
