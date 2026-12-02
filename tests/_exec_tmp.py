"""Test-only helper for creating temporary directories on exec-capable filesystems."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent


def _supports_exec(directory: Path) -> bool:
    """Return True when a chmod +x probe inside ``directory`` passes ``os.access(..., os.X_OK)``."""
    probe = directory / ".exec_probe"
    try:
        probe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        probe.chmod(0o700)
        return os.access(probe, os.X_OK)
    except OSError:
        return False
    finally:
        try:
            probe.unlink(missing_ok=True)
        except OSError:
            pass


def exec_tempdir() -> tempfile.TemporaryDirectory[str]:
    """Create a ``TemporaryDirectory`` on a filesystem that permits file execution.

    Probes the ambient ``tempfile`` default directory first (honouring ``TMPDIR``
    when executable).  If that filesystem is mounted ``noexec``, falls back cleanly
    to an exec-capable parent directory so mock executables pass ``os.X_OK``.
    """
    td = tempfile.TemporaryDirectory()
    if _supports_exec(Path(td.name)):
        return td
    td.cleanup()

    candidates = [
        Path("/var/tmp"),
        _REPO_ROOT / ".pytest_cache",
        Path.home() / ".cache",
    ]
    for cand in candidates:
        try:
            cand.mkdir(parents=True, exist_ok=True)
            td_cand = tempfile.TemporaryDirectory(dir=cand)
        except OSError:
            continue
        if _supports_exec(Path(td_cand.name)):
            return td_cand
        td_cand.cleanup()

    raise RuntimeError(
        "No exec-capable temporary directory found; set TMPDIR to a filesystem without noexec"
    )
