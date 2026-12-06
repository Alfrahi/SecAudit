"""Filesystem paths, work-index resolution, and per-APK work directories."""
from __future__ import annotations

import atexit
import os
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .config import Config


ROOT = Path(__file__).resolve().parents[3]
LIB = Path(__file__).resolve().parents[1]
AUDIT = Path(__file__).resolve().parents[2]


def P(rel: str) -> Path:
    """Resolve a path relative to project root."""
    from .. import common as C
    p = Path(rel)
    return p if p.is_absolute() else C.ROOT / p


def apks_dir(cfg: Config | dict | None = None) -> Path:
    from .. import common as C
    c = C.as_config(cfg)
    return C.P(c.get("paths.apks", "apks"))


def _is_writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path, prefix=".write_test_", delete=True):
            pass
        return True
    except (OSError, PermissionError):
        return False


_FALLBACK_DIRS: dict[str, Path] = {}
_TEMP_DIRS: set[Path] = set()


@contextmanager
def temp_dir(prefix: str = "secaudit-tmp-"):
    """Create a private (mode 0700) temporary directory and clean it up on exit."""
    d = Path(tempfile.mkdtemp(prefix=prefix, dir=tempfile.gettempdir()))
    _TEMP_DIRS.add(d)
    try:
        yield d
    finally:
        _TEMP_DIRS.discard(d)
        shutil.rmtree(d, ignore_errors=True)


def cleanup_temp_dirs(include_empty_fallbacks: bool = True) -> int:
    """Clean up process-owned ephemeral SecAudit temporary directories safely.

    Removes registered scratch directories in ``_TEMP_DIRS`` (never following
    symlinks).  Fallback ``work``/``reports`` directories in ``_FALLBACK_DIRS``
    are only removed when ``include_empty_fallbacks`` is true and the directory
    is empty, so generated reports and artefacts in unwritable-workspace
    environments are preserved and other concurrent processes are never touched.
    """
    removed = 0
    for path in list(_TEMP_DIRS):
        _TEMP_DIRS.discard(path)
        if path.exists() and not path.is_symlink():
            shutil.rmtree(path, ignore_errors=True)
            if not path.exists():
                removed += 1

    if include_empty_fallbacks:
        for kind, path in list(_FALLBACK_DIRS.items()):
            try:
                if path.is_dir() and not path.is_symlink() and not any(path.iterdir()):
                    path.rmdir()
                    _FALLBACK_DIRS.pop(kind, None)
                    removed += 1
            except OSError:
                pass

    return removed


atexit.register(cleanup_temp_dirs)


def _check_dir_ownership(path: Path) -> None:
    from .. import common as C
    if path.exists() and hasattr(os, "getuid"):
        uid = os.getuid()
        if uid != 0:
            try:
                stat_info = path.stat()
                if stat_info.st_uid != uid:
                    C.die(f"refusing to use foreign-owned directory: {path} "
                          f"(owned by UID {stat_info.st_uid}, current UID {uid})")
            except OSError:
                pass


def _resolve_fallback_dir(kind: str, original: Path) -> Path:
    from .. import common as C
    if kind in _FALLBACK_DIRS:
        return _FALLBACK_DIRS[kind]

    tmp = tempfile.gettempdir()
    fallback = Path(tempfile.mkdtemp(prefix=f"secaudit-{kind}-", dir=tmp))
    try:
        os.chmod(fallback, 0o700)
    except OSError:
        pass
    C.warn(f"unwritable {kind} directory '{original}', falling back to '{fallback}' (mode 0700)")

    if original.exists() and not (fallback / ".seeded").exists():
        try:
            for item in original.iterdir():
                dest = fallback / item.name
                if not dest.exists():
                    if item.is_dir():
                        shutil.copytree(str(item), str(dest))
                    else:
                        shutil.copy2(str(item), str(dest))
            (fallback / ".seeded").touch()
        except Exception:
            pass

    _FALLBACK_DIRS[kind] = fallback
    return fallback


def work_dir(cfg: Config | dict | None = None) -> Path:
    from .. import common as C
    env_path = os.environ.get("SECAUDIT_WORK_DIR")
    if env_path:
        d = Path(env_path)
    else:
        c = C.as_config(cfg)
        d = C.P(c.get("paths.work", "work"))

    if d.exists():
        C._check_dir_ownership(d)

    if C._is_writable(d):
        return d

    return C._resolve_fallback_dir("work", d)


def reports_dir(cfg: Config | dict | None = None) -> Path:
    from .. import common as C
    env_path = os.environ.get("SECAUDIT_REPORTS_DIR")
    if env_path:
        d = Path(env_path)
    else:
        c = C.as_config(cfg)
        d = C.P(c.get("paths.reports", "reports"))

    if d.exists():
        C._check_dir_ownership(d)

    if C._is_writable(d):
        return d

    return C._resolve_fallback_dir("reports", d)


def _is_safe_slug(slug: str) -> bool:
    """Validate that a directory slug is a single non-dot path component."""
    if not isinstance(slug, str) or not slug:
        return False
    if "/" in slug or "\\" in slug or slug in (".", "..") or slug.startswith("."):
        return False
    return True


def work_index_path(
    workdir: Path | str | None = None,
    *,
    cfg: Config | dict | None = None,
) -> Path:
    """Return path to ``work/index.json`` mapping resolved APK paths to package slugs."""
    from .. import common as C
    wd = Path(workdir) if workdir is not None else C.work_dir(cfg=cfg)
    return wd / "index.json"


def _read_work_index_unlocked(index_file: Path) -> dict[str, str]:
    from .. import common as C
    data = C.read_json(index_file)
    if not isinstance(data, dict):
        return {}
    raw_entries = data.get("entries") if isinstance(data.get("entries"), dict) else None
    if raw_entries is None:
        if "version" in data or "entries" in data:
            return {}
        raw_entries = data
    out: dict[str, str] = {}
    for k, v in raw_entries.items():
        if isinstance(k, str) and isinstance(v, str) and k and _is_safe_slug(v):
            out[k] = v
    return out


def load_work_index(
    workdir: Path | str | None = None,
    *,
    cfg: Config | dict | None = None,
) -> dict[str, str]:
    """Read ``work/index.json`` safely, returning ``{}`` when absent or corrupt."""
    from .. import common as C
    index_file = C.work_index_path(workdir, cfg=cfg)
    if not index_file.is_file():
        return {}
    return _read_work_index_unlocked(index_file)


def update_work_index(
    apk: Path | str,
    target_dir: Path | str,
    *,
    workdir: Path | str | None = None,
    cfg: Config | dict | None = None,
) -> Path | None:
    """Record ``resolved_apk_path -> slug`` in ``work/index.json`` atomically."""
    from .. import common as C
    slug = Path(target_dir).name
    if not _is_safe_slug(slug):
        return None
    wd = Path(workdir) if workdir is not None else C.work_dir(cfg=cfg)
    wd.mkdir(parents=True, exist_ok=True)
    index_file = wd / "index.json"
    apk_p = str(Path(apk).resolve())
    with C._locked_op(wd / ".index.lock", C._INDEX_LOCK):
        entries = _read_work_index_unlocked(index_file) if index_file.is_file() else {}
        entries[apk_p] = slug
        C._atomic_write_json(
            index_file,
            {"version": 1, "entries": dict(sorted(entries.items())), "updated_at": C.now_iso()},
        )
    return index_file


def remove_work_index_entry(
    apk: Path | str | None = None,
    *,
    slug: str | None = None,
    workdir: Path | str | None = None,
    cfg: Config | dict | None = None,
) -> None:
    """Remove stale entry/entries matching ``apk`` or ``slug`` from ``work/index.json``."""
    from .. import common as C
    wd = Path(workdir) if workdir is not None else C.work_dir(cfg=cfg)
    index_file = wd / "index.json"
    if not index_file.is_file():
        return
    apk_p = str(Path(apk).resolve()) if apk is not None else None
    with C._locked_op(wd / ".index.lock", C._INDEX_LOCK):
        entries = _read_work_index_unlocked(index_file)
        if not entries:
            return
        updated = {
            k: v for k, v in entries.items()
            if (apk_p is None or k != apk_p) and (slug is None or v != slug)
        }
        if len(updated) != len(entries):
            C._atomic_write_json(
                index_file,
                {"version": 1, "entries": dict(sorted(updated.items())), "updated_at": C.now_iso()},
            )


def workdir_for(apk, cfg: Config | dict | None = None, *, update_index: bool = True) -> Path:
    """Canonical per-APK work directory.

    Looks up ``work/index.json`` first for O(1) resolution when a verified
    ``apk.path`` mapping is present, and falls back cleanly to on-disk
    ``apk.path`` markers, ``inventory.json`` package metadata, and stem
    resolution when the index is absent, corrupt, unverified, or stale.
    """
    from .. import common as C
    apk_path_obj = Path(apk).resolve()
    apk_p = str(apk_path_obj)
    wd = C.work_dir(cfg=cfg)
    if wd.exists():
        try:
            rel_parts = apk_path_obj.relative_to(wd.resolve()).parts
        except ValueError:
            rel_parts = ()
        if (
            len(rel_parts) == 3
            and _is_safe_slug(rel_parts[0])
            and (
                (rel_parts[1] == "aab_extract" and (apk_path_obj.parent / "aab_meta.json").is_file())
                or (rel_parts[1] == "gadget" and (apk_path_obj.parent / "gadget.json").is_file())
            )
        ):
            return wd / rel_parts[0]
    if not wd.exists():
        return wd / C.slugify(Path(apk).stem)

    # 0. O(1) index lookup (verified against apk.path marker ownership)
    index_entries = C.load_work_index(wd, cfg=cfg)
    indexed_slug = index_entries.get(apk_p)
    if indexed_slug and _is_safe_slug(indexed_slug):
        cand = wd / indexed_slug
        marker = cand / "apk.path"
        if cand.is_dir() and marker.is_file():
            try:
                if marker.read_text(errors="replace").strip() == apk_p:
                    return cand
            except OSError:
                pass

    # 1. explicit apk.path markers
    for d in sorted(wd.iterdir()):
        if not d.is_dir() or d.name.startswith("."):
            continue
        marker = d / "apk.path"
        if marker.is_file():
            try:
                marker_txt = marker.read_text(errors="replace").strip()
            except OSError:
                continue
            if marker_txt == apk_p:
                if update_index:
                    try:
                        C.update_work_index(apk, d, workdir=wd, cfg=cfg)
                    except OSError:
                        pass
                return d

    # 2. inventory in a stem dir telling us the package
    stem = C.slugify(Path(apk).stem)
    for cand in (wd / stem,):
        inv = C.read_json(cand / "inventory.json")
        if inv and inv.get("package"):
            pkg_dir = wd / C.slugify(inv["package"])
            if (pkg_dir / "static.json").exists() or (pkg_dir / "findings.all.json").exists():
                return pkg_dir
            if pkg_dir.exists():
                return pkg_dir

    # 3. a dir whose inventory package slug matches the stem
    for d in sorted(wd.iterdir()):
        if not d.is_dir() or d.name.startswith("."):
            continue
        inv = C.read_json(d / "inventory.json")
        if inv and inv.get("package") and (C.slugify(inv["package"]) == stem or d.name == stem):
            return d

    # 4. stem dir if it holds anything
    if (wd / stem).exists():
        return wd / stem
    return wd / stem
