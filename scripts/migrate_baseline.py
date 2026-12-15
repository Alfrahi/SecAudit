#!/usr/bin/env python3
"""Migrate a legacy rule-wide baseline.json (v1) to instance-scoped v2."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
venv_py = ROOT / ".venv" / "bin" / "python"
if (
    __name__ == "__main__"
    and venv_py.exists()
    and os.environ.get("SECAUDIT_VENV_REEXEC") != "1"
    and Path(sys.executable).resolve() != venv_py.resolve()
):
    # Script-execution convenience only: re-exec into the repo venv when the
    # script is run directly with some other interpreter.  The __main__ guard
    # is load-bearing - tests import this module (test_report.py), and an
    # import-time execv silently replaced the whole process (a pytest run
    # under a non-venv interpreter re-executed into the venv python
    # mid-collection, discarding its own output).  Same contract as
    # check_config_defaults.py / precision_harness.py; the env sentinel stops
    # *this script's* re-exec loop when venv_py itself resolves elsewhere
    # (not every script's guard carries the sentinel - the __main__ scope is
    # the part that matters for imports).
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
from lib import report as R  # noqa: E402


def _collect_work_findings(work_dir: Path, cfg: C.Config | None = None) -> dict[str, list[dict]]:
    """Load per-package findings from existing work directories."""
    by_pkg: dict[str, list[dict]] = {}
    if not work_dir.is_dir():
        return by_pkg
    for d in sorted(work_dir.iterdir()):
        if not d.is_dir():
            continue
        inv = C.read_json(d / "inventory.json") or {}
        pkg = str(inv.get("package") or d.name)
        all_f = C.read_json(d / "findings.all.json")
        if isinstance(all_f, list) and all_f:
            by_pkg[pkg] = all_f
            continue
        loaded = R.load_findings(d.name, cfg=cfg)
        if loaded:
            by_pkg[pkg] = loaded
    return by_pkg


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Migrate SecAudit baseline.json from rule-wide v1 to finding_id-scoped v2."
    )
    parser.add_argument(
        "--baseline",
        default=str(C.baseline_path()),
        help="Path to input baseline JSON file (default: audit/baseline.json)",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Output path (default: print to stdout unless --in-place is set)",
    )
    parser.add_argument(
        "--in-place",
        action="store_true",
        help="Overwrite the input baseline file in place",
    )
    parser.add_argument(
        "--work-dir",
        default=None,
        help="Work directory containing per-app findings for finding_id resolution",
    )
    parser.add_argument(
        "--expires",
        default="",
        help="Default YYYY-MM-DD expiry date for migrated entries",
    )
    parser.add_argument(
        "--expires-days",
        type=int,
        default=90,
        help="Days from today for default expiry when --expires is omitted (default: 90)",
    )
    args = parser.parse_args(argv)

    cfg = C.load_config()
    if args.work_dir:
        cfg.setdefault("paths", {})["work"] = args.work_dir
        os.environ["SECAUDIT_WORK_DIR"] = args.work_dir

    src_path = Path(args.baseline)
    if not src_path.is_file():
        C.err(f"baseline file not found: {src_path}")
        return 1

    raw_data = C.read_json(src_path)
    if not isinstance(raw_data, dict):
        C.err(f"invalid baseline JSON in {src_path}")
        return 1

    work = Path(args.work_dir) if args.work_dir else C.work_dir(cfg=cfg)
    findings_by_pkg = _collect_work_findings(work, cfg=cfg)
    migrated = R.migrate_baseline(
        raw_data,
        findings=findings_by_pkg,
        default_expires=args.expires,
        expires_days=args.expires_days,
    )
    rendered = json.dumps(migrated, indent=2) + "\n"

    if args.in_place:
        src_path.write_text(rendered, encoding="utf-8")
        C.ok(f"migrated baseline written to {src_path} ({len(migrated['suppressions'])} entry/entries)")
    elif args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        C.ok(f"migrated baseline written to {out_path} ({len(migrated['suppressions'])} entry/entries)")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
