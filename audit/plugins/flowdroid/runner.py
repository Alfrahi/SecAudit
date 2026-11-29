#!/usr/bin/env python3
"""Standalone plugin runner for the optional experimental FlowDroid taint plugin.

Delegates strictly to ``lib.flowdroid_plugin`` so FlowDroid (LGPL-2.1) runs as
an isolated external subprocess with no LGPL code bundled or imported.

Exit codes follow the plugin-host contract:
- ``0`` with artefact: scan succeeded (``ok`` / ``ran_no_findings``).
- ``0`` without artefact: FlowDroid binary/jar absent, plugin disabled in
  config, or the experimental env gate not set (``unavailable`` / ``not_run``).
- ``124``: FlowDroid timed out (``timeout``).
- ``1``: corrupt APK, malformed output, or invocation error (``error``).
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
from lib import flowdroid_plugin  # noqa: E402


def _validated_workdir(raw_workdir: str | None, cfg: C.Config) -> Path | None:
    """Validate optional ``--workdir`` stays within the configured work root."""
    if raw_workdir is None:
        return None
    work_root = C.work_dir(cfg=cfg).resolve()
    resolved = Path(raw_workdir).resolve()
    if resolved != work_root and work_root not in resolved.parents:
        raise ValueError(f"workdir escapes configured work directory ({work_root})")
    return resolved

# Exit-code contract for this entry point:
#   0  = scan succeeded (artefact written), or an honest environmental skip
#       (disabled by config / experimental gate / tool not found), which the
#       host classifies from the artefact itself.
#   1  = local error (bad flowspec, invalid tool output, invocation failure).
#   124 = the taint analysis timed out.
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_TIMEOUT = 124


def _load_plugin_config() -> C.Config:
    cfg_file = os.environ.get("SECAUDIT_PLUGIN_CONFIG")
    if cfg_file is not None:
        p = Path(cfg_file)
        if not cfg_file.strip() or not p.is_file():
            sys.stderr.write(f"flowdroid: plugin config file not found: {cfg_file}\n")
            raise SystemExit(1)
        data = C.read_json(p)
        if not isinstance(data, dict):
            sys.stderr.write(f"flowdroid: invalid plugin config JSON in {cfg_file}\n")
            raise SystemExit(1)
        return C.Config(data)
    return C.load_config()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the experimental FlowDroid taint plugin via external subprocess.",
    )
    parser.add_argument("--apk", required=True, help="Path to target APK file")
    parser.add_argument("--workdir", default=None, help="Optional work directory override")
    args = parser.parse_args(argv)

    cfg = _load_plugin_config()
    try:
        wd = _validated_workdir(args.workdir, cfg)
    except ValueError as exc:
        sys.stderr.write(f"flowdroid: {exc}\n")
        return EXIT_ERROR
    try:
        flowdroid_plugin.scan_apk(Path(args.apk), cfg=cfg, workdir=wd)
    except flowdroid_plugin.FlowspecError as exc:
        # A malformed/invalid flowspec is a local configuration error, not a
        # missing external tool: classify it as error, never unavailable.
        sys.stderr.write(f"flowdroid: {exc}\n")
        return EXIT_ERROR
    except C.StageUnavailable as exc:
        sys.stderr.write(f"flowdroid: {exc}\n")
        if "timed out" in str(exc).lower():
            return EXIT_TIMEOUT
        return EXIT_OK
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
