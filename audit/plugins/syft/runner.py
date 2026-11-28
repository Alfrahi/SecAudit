#!/usr/bin/env python3
"""Standalone plugin runner for Syft offline SBOM and component inventory analysis.

Delegates strictly to ``lib.syft_plugin`` so Syft (Apache-2.0) runs as an
isolated external subprocess with no network calls and bounded stdout/stderr.

Exit codes follow the plugin-host contract:
- ``0`` with artefact: scan succeeded (``ok`` / ``ran_no_findings``).
- ``0`` without artefact: ``syft`` binary absent or disabled in config (``unavailable``).
- ``124``: Syft timed out (``timeout``).
- ``1``: corrupt output, oversized APK/output, path escape, or invocation error (``error``).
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
from lib import syft_plugin  # noqa: E402

_MANIFEST_PATH = Path(__file__).resolve().with_name("plugin.json")
_TIMEOUT_HEADROOM_SEC = 5


def _load_plugin_config() -> C.Config:
    cfg_file = os.environ.get("SECAUDIT_PLUGIN_CONFIG")
    if cfg_file is not None:
        p = Path(cfg_file)
        if not cfg_file.strip() or not p.is_file():
            sys.stderr.write(f"syft: plugin config file not found: {cfg_file}\n")
            raise SystemExit(1)
        data = C.read_json(p)
        if not isinstance(data, dict):
            sys.stderr.write(f"syft: invalid plugin config JSON in {cfg_file}\n")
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
        raise syft_plugin.SyftStageError(
            f"workdir escapes configured work directory ({work_root})",
            outcome="error",
        )
    return resolved


def _outer_timeout_cap() -> int:
    """Return inner timeout cap strictly below the outer manifest timeout when available."""
    try:
        manifest = C.read_json(_MANIFEST_PATH)
        if isinstance(manifest, dict):
            outer = manifest.get("timeout_sec")
            if isinstance(outer, (int, float)) and not isinstance(outer, bool) and outer > 10:
                return max(5, int(outer) - _TIMEOUT_HEADROOM_SEC)
    except Exception as exc:
        sys.stderr.write(f"syft: could not read plugin.json timeout ({exc}); using default cap\n")
    return max(5, syft_plugin.DEFAULT_TIMEOUT_SEC - _TIMEOUT_HEADROOM_SEC)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Syft offline SBOM/component inventory plugin via external subprocess.",
    )
    parser.add_argument("--apk", required=True, help="Path to target APK file")
    parser.add_argument("--workdir", default=None, help="Optional work directory override")
    args = parser.parse_args(argv)

    cfg = _load_plugin_config()
    try:
        wd = _validated_workdir(args.workdir, cfg)
        syft_plugin.scan_apk(
            Path(args.apk),
            cfg=cfg,
            workdir=wd,
            _timeout_cap=_outer_timeout_cap(),
        )
    except C.StageUnavailable as exc:
        sys.stderr.write(f"syft: {exc}\n")
        outcome = getattr(exc, "outcome", "")
        if outcome == "timeout":
            return 124
        if outcome == "unavailable":
            return 0
        if outcome == "error":
            return 1
        if "timed out" in str(exc).lower():
            return 124
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
