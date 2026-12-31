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
    if path.is_symlink() or not path.is_dir():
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
    """Delete reclaimable subdirectories of one package directory.

    A symlinked package directory, reclaimable subdirectory, ``dynamic/``
    directory, or scratch file is skipped rather than followed: the symlink
    target may live outside the work tree, and deleting through it would
    remove files this stage does not own.
    """
    if workdir.is_symlink():
        C.warn("skipping symlinked work directory during clean")
        return 0
    freed = 0
    for name in RECLAIMABLE:
        d = workdir / name
        if d.is_symlink():
            C.warn(f"skipping symlinked reclaimable directory {name} during clean")
            continue
        if d.is_dir():
            freed += _dir_size(d)
            shutil.rmtree(d, ignore_errors=True)
            if d.exists():
                C.warn(f"could not fully remove {d}")
    # Scratch files only: everything else under dynamic/ is a result.
    dynamic_dir = workdir / "dynamic"
    if not dynamic_dir.is_symlink():
        for name in DYNAMIC_SCRATCH:
            f = dynamic_dir / name
            if f.is_symlink():
                C.warn(f"skipping symlinked dynamic scratch file {name} during clean")
                continue
            if f.is_file():
                freed += f.stat().st_size
                f.unlink(missing_ok=True)
    return freed


def size_of(workdir: Path) -> int:
    if workdir.is_symlink():
        return 0
    dynamic_dir = workdir / "dynamic"
    scratch = 0
    if not dynamic_dir.is_symlink():
        scratch = sum((dynamic_dir / name).stat().st_size
                      for name in DYNAMIC_SCRATCH
                      if not (dynamic_dir / name).is_symlink()
                      and (dynamic_dir / name).is_file())
    return sum(_dir_size(workdir / name) for name in RECLAIMABLE) + scratch


def targets(apks: list[Path], cfg: C.Config | dict | None = None) -> list[Path]:
    """Package directories to clean: given APKs, else non-dot dirs under work/."""
    c = C.as_config(cfg)
    wd = C.work_dir(cfg=c)
    if apks:
        return [d for d in (C.workdir_for(apk, cfg=c, update_index=False) for apk in apks)
                if not d.is_symlink() and d.is_dir()]
    if not wd.exists():
        return []
    return [d for d in sorted(wd.iterdir())
            if not d.is_symlink() and d.is_dir() and not d.name.startswith(".")]


def cache_size_of(
    work_root: Path | None = None,
    *,
    sha256s: set[str] | None = None,
    cfg: C.Config | dict | None = None,
) -> int:
    """Return total reclaimable bytes held in ``work/.cache`` (all or matching APKs)."""
    root = (Path(work_root) / ".cache") if work_root is not None else C.cache_dir(cfg=cfg)
    if not root.is_dir():
        return 0
    if sha256s is None:
        return _dir_size(root)
    targets_sha = {s.strip().lower() for s in sha256s if s}
    if not targets_sha:
        return 0
    total = 0
    for d in root.iterdir():
        if not d.is_dir() or d.name.startswith("."):
            continue
        meta = C.read_json(d / "meta.json")
        entry_sha = str((meta or {}).get("apk_sha256") or "").strip().lower()
        prefix_match = any(d.name.startswith(t[:16] + "_") for t in targets_sha)
        if entry_sha in targets_sha or (meta is None and prefix_match):
            total += _dir_size(d)
    return total


def clean_cache(
    work_root: Path | None = None,
    *,
    sha256s: set[str] | None = None,
    cfg: C.Config | dict | None = None,
) -> int:
    """Clear ``work/.cache`` (all when ``sha256s`` is None, else matching APKs)."""
    cache_root = (Path(work_root) / ".cache") if work_root is not None else C.cache_dir(cfg=cfg)
    return C.clear_cache(cache_root, apk_sha256s=sha256s, cfg=cfg)


def run(apks: list[Path], yes: bool = False, cfg: C.Config | dict | None = None) -> int:
    c = C.as_config(cfg)
    wd = C.work_dir(cfg=c)
    dirs = targets(apks, cfg=c)
    clear_all_cache = not apks
    target_shas: set[str] = set()
    if apks:
        for apk in apks:
            apk_p = Path(apk)
            if apk_p.is_file():
                try:
                    target_shas.add(C.sha256_file(apk_p))
                except OSError:
                    pass
            _raw_inv = C.read_json(C.workdir_for(apk_p, cfg=c, update_index=False) / "inventory.json")
            inv = _raw_inv if isinstance(_raw_inv, dict) else {}
            if inv.get("sha256"):
                target_shas.add(str(inv["sha256"]))
    cache_bytes = cache_size_of(wd, sha256s=None if clear_all_cache else target_shas, cfg=c)
    if not dirs and cache_bytes == 0:
        C.info(f"nothing to clean under {wd}")
        return 0
    reclaimable = [d for d in dirs if size_of(d)]
    if not reclaimable and cache_bytes == 0:
        C.info("no intermediate artefacts to reclaim "
               f"({', '.join(d.name for d in dirs)} hold only results)")
        return 0
    total = sum(size_of(d) for d in reclaimable) + cache_bytes
    scope_names = [d.name for d in reclaimable]
    if cache_bytes > 0:
        scope_names.append(".cache")
    if not yes and not confirm(
            f"delete {total / 1e6:.1f} MB of apktool/jadx/dynamic output from "
            f"{', '.join(scope_names)}? [y/N] "):
        C.warn("aborted; pass --yes to skip the prompt")
        return 1
    freed = 0
    for d in reclaimable:
        freed += clean_dir(d)
    if cache_bytes > 0:
        freed += clean_cache(wd, sha256s=None if clear_all_cache else target_shas, cfg=c)
    C.ok(f"reclaimed {freed / 1e6:.1f} MB under {wd}")
    return 0
