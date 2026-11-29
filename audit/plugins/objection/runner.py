"""Standalone plugin runner for optional analyst-mode Objection inspection.

Delegates strictly to ``lib.objection_plugin`` so external ``objection``
(GPL-3.0-only) executes exclusively via subprocess without ever being imported
into the SecAudit host or runner process.

Plugin runner contract:
- ``0`` with ``findings.objection.json``: read-only inspection or transcript
  analysis succeeded (``ok`` when >= 1 finding, ``ran_no_findings`` when empty).
- ``0`` without artefact: ``objection``/Frida/device/transcript unavailable or
  disabled in config.
- ``124``: timeout exceeded.
- ``1``: fatal configuration, disallowed command, or subprocess error.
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
from lib import objection_plugin  # noqa: E402

_TIMEOUT_HEADROOM_SEC = 5


def _load_plugin_config() -> C.Config:
    cfg_path = os.environ.get("SECAUDIT_PLUGIN_CONFIG", "").strip()
    if cfg_path:
        cfg_file = Path(cfg_path)
        if not cfg_file.exists():
            sys.stderr.write(f"objection: plugin config file not found: {cfg_file}\n")
            raise SystemExit(1)
        data = C.read_json(cfg_file)
        if not isinstance(data, dict):
            sys.stderr.write(f"objection: invalid plugin config JSON in {cfg_file}\n")
            raise SystemExit(1)
        return C.Config(data)
    return C.load_config()


def _outer_timeout_cap(cfg: C.Config | dict | None = None) -> int:
    """Leave headroom before plugin_runner's outer kill timer."""
    if cfg is not None:
        timeout = objection_plugin.timeout_sec(cfg)
        return max(1, min(timeout - 1, max(5, timeout - _TIMEOUT_HEADROOM_SEC)))
    manifest_path = Path(__file__).resolve().with_name("plugin.json")
    try:
        mdata = C.read_json(manifest_path)
        if isinstance(mdata, dict) and isinstance(mdata.get("timeout_sec"), (int, float)):
            timeout = max(1, int(mdata["timeout_sec"]))
            return max(1, min(timeout - 1, max(5, timeout - _TIMEOUT_HEADROOM_SEC)))
    except Exception as exc:
        sys.stderr.write(f"objection: could not read plugin.json timeout ({exc}); using default cap\n")
    timeout = objection_plugin.DEFAULT_TIMEOUT_SEC
    return max(1, min(timeout - 1, max(5, timeout - _TIMEOUT_HEADROOM_SEC)))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="objection-runner",
        description="Run read-only Objection runtime inspection or offline transcript analysis.",
    )
    parser.add_argument("--apk", required=True, help="Path to target APK file")
    parser.add_argument("--workdir", required=True, help="Per-app work directory")
    args = parser.parse_args(argv)

    cfg = _load_plugin_config()
    try:
        objection_plugin.scan_apk(
            Path(args.apk),
            Path(args.workdir),
            cfg=cfg,
            max_timeout=_outer_timeout_cap(cfg),
        )
        return 0
    except objection_plugin.ObjectionStageError as exc:
        sys.stderr.write(f"objection: {exc}\n")
        if exc.outcome in ("unavailable", "not_run"):
            return 0
        if exc.outcome == "timeout":
            return 124
        return 1
    except FileNotFoundError as exc:
        sys.stderr.write(f"objection: missing tool or file: {C.redact(str(exc))}\n")
        return 0
    except OSError as exc:
        sys.stderr.write(f"objection: OS error: {C.redact(str(exc))}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
