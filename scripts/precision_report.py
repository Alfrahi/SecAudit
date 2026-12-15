#!/usr/bin/env python3
"""Run precision and findings distribution reporting across target applications."""
from __future__ import annotations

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
    # Script-execution convenience only; the __main__ guard keeps the execv
    # out of imports (same contract as check_config_defaults.py /
    # precision_harness.py / migrate_baseline.py, including its access
    # check and clean exec failure message).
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

from lib import precision

if __name__ == "__main__":
    os.chdir(ROOT)  # script-only: importing this module must not move the CWD
    sys.exit(precision.main())
