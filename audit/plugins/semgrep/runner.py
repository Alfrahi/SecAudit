#!/usr/bin/env python3
"""Standalone plugin runner for Semgrep subprocess static analysis (local rules only).

Delegates strictly to ``lib.semgrep_plugin`` so Semgrep (LGPL-2.1-or-later)
runs as an external subprocess with no Semgrep Python modules imported into
SecAudit and no Semgrep Registry rules fetched.

Exit codes follow the plugin-host contract:
- ``0`` with artefact: scan succeeded (``ok`` / ``ran_no_findings``).
- ``0`` without artefact: ``semgrep`` binary or decompiled/decoded sources absent
  (``unavailable``). Direct invocation while disabled in config also exits ``0``
  without an artefact (when launched through the plugin host, ``is_enabled`` is
  checked upfront and recorded as ``not_run``).
- ``124``: Semgrep timed out (``timeout``).
- ``1``: invalid output, forbidden remote config, or invocation error (``error``).
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

AUDIT_DIR = Path(__file__).resolve().parents[2]
if str(AUDIT_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_DIR))

from lib import common as C  # noqa: E402
from lib import semgrep_plugin  # noqa: E402


def _load_plugin_config() -> C.Config:
    cfg_file = os.environ.get("SECAUDIT_PLUGIN_CONFIG")
    if cfg_file is not None:
        p = Path(cfg_file)
        if not cfg_file.strip() or not p.is_file():
            sys.stderr.write(f"semgrep: plugin config file not found: {cfg_file}\n")
            raise SystemExit(1)
        data = C.read_json(p)
        if not isinstance(data, dict):
            sys.stderr.write(f"semgrep: invalid plugin config JSON in {cfg_file}\n")
            raise SystemExit(1)
        return C.Config(data)
    return C.load_config()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Semgrep local-rules plugin via external subprocess.",
    )
    parser.add_argument("--apk", required=True, help="Path to target APK file")
    parser.add_argument("--workdir", default=None, help="Optional work directory override")
    args = parser.parse_args(argv)

    cfg = _load_plugin_config()
    try:
        semgrep_plugin.scan_apk(Path(args.apk), cfg=cfg, workdir=args.workdir)
    except C.StageUnavailable as exc:
        sys.stderr.write(f"semgrep: {exc}\n")
        msg = str(exc).lower()
        if "timed out" in msg:
            return 124
        if (
            "not found" in msg
            or "no decoded or decompiled" in msg
            or "disabled by config" in msg
            or "no yaml rules" in msg
            or "must not be empty" in msg
        ):
            return 0
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
