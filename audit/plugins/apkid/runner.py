#!/usr/bin/env python3
"""Standalone plugin runner for APKiD subprocess triage (GPL-3.0 external tool).

Delegates strictly to ``lib.apkid`` so APKiD runs as an external subprocess with
no GPL-3.0 Python modules imported into SecAudit.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

AUDIT_DIR = Path(__file__).resolve().parents[2]
if str(AUDIT_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_DIR))

from lib import apkid  # noqa: E402
from lib import common as C  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run APKiD packer/tracker triage plugin via external subprocess.",
    )
    parser.add_argument("--apk", required=True, help="Path to target APK file")
    parser.add_argument("--workdir", default=None, help="Optional work directory override")
    args = parser.parse_args(argv)

    cfg = C.load_config()
    try:
        apkid.scan_apk(Path(args.apk), cfg=cfg, workdir=args.workdir)
    except C.StageUnavailable as exc:
        C.warn(f"apkid: {exc}")
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
