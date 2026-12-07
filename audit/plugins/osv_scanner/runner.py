#!/usr/bin/env python3
"""Standalone plugin runner for offline OSV-Scanner SBOM analysis.

Delegates strictly to ``lib.osv_scanner`` so ``osv-scanner`` runs as an
external subprocess in offline mode behind the configured offline-DB
measurement gate.

Exit codes follow the plugin-host contract:
- ``0`` with artefact: scan succeeded (``ok`` / ``ran_no_findings``).
- ``0`` without artefact: binary or offline DB unavailable (``unavailable``).
- ``124``: ``osv-scanner`` timed out (``timeout``).
- ``1``: invalid output, config, or invocation error (``error``).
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
from lib import osv_scanner  # noqa: E402

_MANIFEST_PATH = Path(__file__).resolve().with_name("plugin.json")
_TIMEOUT_HEADROOM_SEC = 5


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


def _load_plugin_config() -> C.Config:
    cfg_file = os.environ.get("SECAUDIT_PLUGIN_CONFIG")
    if cfg_file is not None:
        p = Path(cfg_file)
        if not cfg_file.strip() or not p.is_file():
            sys.stderr.write(f"osv_scanner: plugin config file not found: {cfg_file}\n")
            raise SystemExit(1)
        data = C.read_json(p)
        if not isinstance(data, dict):
            sys.stderr.write(f"osv_scanner: invalid plugin config JSON in {cfg_file}\n")
            raise SystemExit(1)
        return C.Config(data)
    return C.load_config()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run offline OSV-Scanner SBOM plugin via external subprocess.",
    )
    parser.add_argument("--apk", required=True, help="Path to target APK file")
    parser.add_argument("--workdir", default=None, help="Optional work directory override")
    args = parser.parse_args(argv)

    cfg = _load_plugin_config()
    try:
        osv_scanner.scan_apk(Path(args.apk), cfg=cfg, workdir=args.workdir, _timeout_cap=_outer_timeout_cap())
    except C.StageUnavailable as exc:
        sys.stderr.write(f"osv_scanner: {exc}\n")
        return C.plugin_exit_code(exc)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
