#!/usr/bin/env python3
"""Run the precision and recall harness across labelled fixture expectations."""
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
    os.environ["SECAUDIT_VENV_REEXEC"] = "1"
    os.execv(str(venv_py), [str(venv_py)] + sys.argv)

if str(ROOT / "audit") not in sys.path:
    sys.path.insert(0, str(ROOT / "audit"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib import precision_harness

if __name__ == "__main__":
    sys.exit(precision_harness.main())
