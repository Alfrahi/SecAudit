"""work/ hygiene: reclaim disk without losing audit results.

The apktool/jadx trees are large and only exist to speed up re-runs; every
artefact `report` needs (inventory.json, static.json, sca.json, mobsf.json,
findings.all.json, dynamic/findings.json, dynamic/zap/, apk.path markers) is a
*file*, so deleting the bulk directories never destroys a completed
assessment - `report` keeps working and the next `static`/`sca` re-creates what
it needs.  The only things removed from dynamic/ are scratch files (events.json)
that findings.json was derived from.
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

from . import common as C

# Per-package directories that are pure intermediates.  `dynamic/` is NOT
# among them: it holds results (findings.json, zap/zap_passive.json) that
# report.load_findings() reads, so only its scratch file is removed (see
# DYNAMIC_SCRATCH).  The SCA stage's extracted APK copy, its unpacked jars and
# Dependency-Check's work directories are re-created on the next `sca` run, so
# they are reclaimable too.
RECLAIMABLE = ("apktool", "jadx", "mobsf", "dc-apk", "jars", "dc-jars")

# Files inside dynamic/ that only exist to derive findings.json.
DYNAMIC_SCRATCH = ("events.json",)


def _dir_size(path: Path) -> int:
    total = 0
    if not path.is_dir():
        return 0
    for p in path.rglob("*"):
        try:
            if p.is_file():
                total += p.stat().st_size
        except OSError:
            continue
    return total


def confirm(prompt: str) -> bool:
    """Interactive confirmation; non-interactive callers must pass --yes."""
    if not sys.__stdin__.isatty():
        return False
    try:
        return input(prompt).strip().lower() in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        return False


def clean_dir(workdir: Path) -> int:
    """Delete reclaimable subdirectories of one package directory."""
    freed = 0
    for name in RECLAIMABLE:
        d = workdir / name
        if d.is_dir():
            freed += _dir_size(d)
            shutil.rmtree(d, ignore_errors=True)
            if d.exists():
                C.warn(f"could not fully remove {d}")
    # Scratch files only: everything else under dynamic/ is a result.
    for name in DYNAMIC_SCRATCH:
        f = workdir / "dynamic" / name
        if f.is_file():
            freed += f.stat().st_size
            f.unlink(missing_ok=True)
    return freed


def size_of(workdir: Path) -> int:
    return (sum(_dir_size(workdir / name) for name in RECLAIMABLE)
            + sum((workdir / "dynamic" / name).stat().st_size
                  for name in DYNAMIC_SCRATCH
                  if (workdir / "dynamic" / name).is_file()))


def targets(apks: list[Path], cfg: C.Config | dict | None = None) -> list[Path]:
    """Package directories to clean: given APKs, else everything under work/."""
    c = C.as_config(cfg)
    wd = C.work_dir(cfg=c)
    if apks:
        return [d for d in (C.workdir_for(apk, cfg=c) for apk in apks) if d.is_dir()]
    if not wd.exists():
        return []
    return [d for d in sorted(wd.iterdir()) if d.is_dir()]


def run(apks: list[Path], yes: bool = False, cfg: C.Config | dict | None = None) -> int:
    c = C.as_config(cfg)
    dirs = targets(apks, cfg=c)
    if not dirs:
        C.info(f"nothing to clean under {C.work_dir(cfg=c)}")
        return 0
    reclaimable = [d for d in dirs if size_of(d)]
    if not reclaimable:
        C.info("no intermediate artefacts to reclaim "
               f"({', '.join(d.name for d in dirs)} hold only results)")
        return 0
    total = sum(size_of(d) for d in reclaimable)
    if not yes and not confirm(
            f"delete {total / 1e6:.1f} MB of apktool/jadx/dynamic output from "
            f"{', '.join(d.name for d in reclaimable)}? [y/N] "):
        C.warn("aborted; pass --yes to skip the prompt")
        return 1
    freed = 0
    for d in reclaimable:
        freed += clean_dir(d)
    C.ok(f"reclaimed {freed / 1e6:.1f} MB under {C.work_dir(cfg=c)}")
    return 0
