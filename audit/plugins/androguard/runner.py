#!/usr/bin/env python3
"""Standalone plugin runner for Androguard offline APK/DEX/ARSC analysis.

Delegates strictly to ``lib.androguard_plugin`` so Androguard (Apache-2.0) runs
inside an isolated subprocess with no ``androguard`` imports in the SecAudit host
process.

Exit codes follow the plugin-host contract:
- ``0`` with artefact: inspection succeeded (``ok`` / ``ran_no_findings``).
- ``0`` without artefact: ``androguard`` package or configured Python absent
  (``unavailable``). Direct invocation while disabled in config also exits ``0``
  without an artefact.
- ``124``: Androguard timed out (``timeout``).
- ``1``: invalid output, corrupt input, path escape, or invocation error (``error``).
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

AUDIT_DIR = Path(__file__).resolve().parents[2]
if str(AUDIT_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_DIR))

from lib import androguard_plugin  # noqa: E402
from lib import common as C  # noqa: E402

_MANIFEST_PATH = Path(__file__).resolve().with_name("plugin.json")
_TIMEOUT_HEADROOM_SEC = 5


def _load_plugin_config() -> C.Config:
    cfg_file = os.environ.get("SECAUDIT_PLUGIN_CONFIG")
    if cfg_file is not None:
        p = Path(cfg_file)
        if not cfg_file.strip() or not p.is_file():
            sys.stderr.write(f"androguard: plugin config file not found: {cfg_file}\n")
            raise SystemExit(1)
        data = C.read_json(p)
        if not isinstance(data, dict):
            sys.stderr.write(f"androguard: invalid plugin config JSON in {cfg_file}\n")
            raise SystemExit(1)
        return C.Config(data)
    return C.load_config()


def _validated_workdir(raw_workdir: str | None, cfg: C.Config) -> Path | None:
    """Validate optional ``--workdir`` stays within configured work root."""
    if raw_workdir is None:
        return None
    work_root = C.work_dir(cfg=cfg).resolve()
    resolved = Path(raw_workdir).resolve()
    if resolved != work_root and work_root not in resolved.parents:
        raise androguard_plugin.AndroguardStageError(
            f"workdir escapes configured work directory ({work_root})",
            outcome="error",
        )
    return resolved


def _outer_timeout_cap() -> int | None:
    """Return inner timeout cap strictly below the outer manifest timeout when available."""
    try:
        manifest = C.read_json(_MANIFEST_PATH)
        if isinstance(manifest, dict):
            outer = manifest.get("timeout_sec")
            if isinstance(outer, (int, float)) and not isinstance(outer, bool) and outer > 10:
                return max(5, int(outer) - _TIMEOUT_HEADROOM_SEC)
    except Exception:
        pass
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Androguard offline inspection via isolated subprocess.",
    )
    parser.add_argument("--apk", required=True, help="Path to target APK file")
    parser.add_argument("--workdir", default=None, help="Optional work directory override")
    args = parser.parse_args(argv)

    cfg = _load_plugin_config()
    try:
        wd = _validated_workdir(args.workdir, cfg)
        androguard_plugin.scan_apk(
            Path(args.apk),
            cfg=cfg,
            workdir=wd,
            _timeout_cap=_outer_timeout_cap(),
        )
    except C.StageUnavailable as exc:
        sys.stderr.write(f"androguard: {exc}\n")
        outcome = getattr(exc, "outcome", "")
        if outcome == "timeout":
            return 124
        if outcome == "unavailable":
            return 0
        if outcome == "error":
            return 1
        msg = str(exc).lower()
        if "timed out" in msg:
            return 124
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
