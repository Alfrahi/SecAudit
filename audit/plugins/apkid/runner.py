#!/usr/bin/env python3
"""Standalone plugin runner for APKiD subprocess triage (GPL-3.0 external tool).

Delegates strictly to ``lib.apkid`` so APKiD runs as an external subprocess with
no GPL-3.0 Python modules imported into SecAudit.

Exit codes follow the plugin-host contract:
- ``0`` with artefact: scan succeeded (``ok`` / ``ran_no_findings``).
- ``0`` without artefact: ``apkid`` binary absent (``unavailable``).
- ``124``: APKiD timed out internally (``timeout``).
- ``1``: APKiD invocation/parse/config error (``error``).
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

AUDIT_DIR = Path(__file__).resolve().parents[2]
if str(AUDIT_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_DIR))

from lib import apkid  # noqa: E402
from lib import common as C  # noqa: E402


def _load_plugin_config() -> C.Config:
    cfg_file = os.environ.get("SECAUDIT_PLUGIN_CONFIG")
    if cfg_file is not None:
        p = Path(cfg_file)
        if not cfg_file.strip() or not p.is_file():
            sys.stderr.write(f"apkid: plugin config file not found: {cfg_file}\n")
            raise SystemExit(1)
        data = C.read_json(p)
        if not isinstance(data, dict):
            sys.stderr.write(f"apkid: invalid plugin config JSON in {cfg_file}\n")
            raise SystemExit(1)
        return C.Config(data)
    return C.load_config()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run APKiD packer/tracker triage plugin via external subprocess.",
    )
    parser.add_argument("--apk", required=True, help="Path to target APK file")
    parser.add_argument("--workdir", default=None, help="Optional work directory override")
    args = parser.parse_args(argv)

    cfg = _load_plugin_config()
    try:
        apkid.scan_apk(Path(args.apk), cfg=cfg, workdir=args.workdir)
    except C.StageUnavailable as exc:
        sys.stderr.write(f"apkid: {exc}\n")
        msg = str(exc)
        if not apkid.apkid_bin(cfg) or "not found on PATH" in msg:
            return 0
        if "timed out" in msg.lower():
            return 124
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
