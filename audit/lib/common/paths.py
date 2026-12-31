"""Filesystem paths, work-index resolution, and per-APK work directories."""
from __future__ import annotations

import atexit
import errno
import os
import secrets
import shutil
import stat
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
_DECLINED_REASONS: set[str] = set()


def _decline(target: Path, reason: str) -> None:
    """Report a refused temporary-directory candidate once per process.

    ``configure_tmp_dir`` runs on every ``temp_dir()`` call, so a persistent
    refusal (a symlinked or foreign-owned ``.tmp``, an unusable explicit
    ``TMPDIR``) must not spam the log: the first decline per candidate and
    reason is reported and the rest stay silent.
    """
    from .. import common as C
    key = f"{target}:{reason}"
    if key in _DECLINED_REASONS:
        return
    _DECLINED_REASONS.add(key)
    C.warn(f"not using {target} as the temporary directory ({reason}); "
           f"falling back to the default temporary location")


def tmp_dir() -> Path:
    """Return the project-local temporary directory (``<repo>/.tmp``)."""
    from .. import common as C
    return C.ROOT / ".tmp"


def _is_system_tmp(value: str | None) -> bool:
    if not value:
        return True
    norm = os.path.normpath(value)
    if os.name != "nt" and norm.startswith("//") and not norm.startswith("///"):
        norm = norm[1:]
    return norm == "/tmp"


def _probe_writable_fd(dir_fd: int) -> bool:
    """Create and unlink a unique probe file directly inside ``dir_fd``."""
    name = f".write_test_{os.getpid()}_{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        probe_fd = os.open(name, flags, 0o600, dir_fd=dir_fd)
    except OSError:
        return False
    try:
        os.close(probe_fd)
    finally:
        try:
            os.unlink(name, dir_fd=dir_fd)
        except OSError:
            pass
    return True


_CHMOD_SUPPORTS_FD = os.chmod in os.supports_fd


def _chmod_fd_0700(fd: int) -> None:
    """Tighten an open directory descriptor to mode 0700 without path lookup."""
    if _CHMOD_SUPPORTS_FD:
        os.chmod(fd, 0o700)
    else:
        os.fchmod(fd, 0o700)


def _candidate_is_writable_dir(path: str) -> bool:
    """True when ``path`` is an existing directory accepting a write probe.

    Unlike :func:`_is_writable` this never creates anything: an explicit
    operator-provided directory is validated as-is so a not-yet-mounted
    ``TMPDIR`` is declined instead of being silently materialised elsewhere.
    String-based ``os.path`` probing keeps the check independent of the
    ``pathlib`` path flavour selected for the current platform.
    """
    if not os.path.isdir(path):
        return False
    try:
        fd, probe = tempfile.mkstemp(prefix=".write_test_", dir=path)
        try:
            os.close(fd)
        finally:
            os.unlink(probe)
        return True
    except OSError:
        return False


def configure_tmp_dir(base: Path | None = None) -> Path | None:
    """Point ``tempfile`` and ``TMPDIR``/``TEMP``/``TMP`` at ``<repo>/.tmp``.

    An explicit non-``/tmp`` ``TMPDIR`` (``TEMP``/``TMP`` on Windows) is
    honoured when it is an existing writable directory and otherwise declined
    so the hardened project directory is attempted instead. ``<repo>/.tmp`` is
    created with mode 0700; an existing directory is adopted only when it is a
    directory owned by the current user carrying no group/other permission
    bits — a permissive directory owned by the current user is tightened to
    0700, and anything foreign-owned or otherwise unsecurable is refused
    (``chmod`` cannot take access away from a foreign owner, so such a
    directory can never be made safe). Every refusal is reported once via
    :func:`_decline` so operators can observe that temporary files fall back
    to the default location. Windows ignores mkdir modes and synthesizes
    permissive stat bits for directories regardless of ACLs, so permission
    enforcement is POSIX-only; there, ACL inheritance governs.
    """
    from .. import common as C
    if base is None:
        # POSIX honours TMPDIR; Windows documents only TEMP/TMP (checked in CRT
        # order) — an explicit system temp location is never overridden.
        override_vars = ("TMPDIR", "TEMP", "TMP") if os.name == "nt" else ("TMPDIR",)
        for var in override_vars:
            current = os.environ.get(var)
            if not _is_system_tmp(current):
                candidate = Path(str(current))
                if _candidate_is_writable_dir(str(current)):
                    return candidate
                _decline(candidate, f"explicit {var} is not an existing writable directory")
                break
    target = Path(base) if base is not None else tmp_dir()
    if os.name != "nt" and hasattr(os, "O_NOFOLLOW"):
        created = False
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            os.mkdir(target, 0o700)
            created = True
        except FileExistsError:
            pass
        except OSError as exc:
            _decline(target, f"it cannot be created: {exc}")
            return None
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
        try:
            fd = os.open(target, flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP or (exc.errno == errno.ENOTDIR and os.path.islink(target)):
                _decline(target, "it is a symlink")
            elif exc.errno == errno.ENOTDIR:
                _decline(target, "it exists and is not a directory")
            else:
                _decline(target, f"it cannot be inspected: {exc}")
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode):
                _decline(target, "it exists and is not a directory")
                return None
            uid = os.getuid() if hasattr(os, "getuid") else -1
            if uid != -1 and st.st_uid != uid:
                _decline(target, f"it is owned by UID {st.st_uid}, current UID {uid}")
                return None
            if created or (st.st_mode & 0o077):
                try:
                    _chmod_fd_0700(fd)
                except OSError as exc:
                    _decline(target, f"it cannot be secured: {exc}")
                    return None
                try:
                    if os.fstat(fd).st_mode & 0o077:
                        _decline(target, "it still exposes group/other permission bits")
                        return None
                except OSError as exc:
                    _decline(target, f"it cannot be re-inspected: {exc}")
                    return None
            if os.open in os.supports_dir_fd and os.unlink in os.supports_dir_fd:
                writable = _probe_writable_fd(fd)
            else:
                writable = C._is_writable(target)
        finally:
            os.close(fd)
        if not writable:
            _decline(target, "it is not writable")
            return None
    else:
        if target.is_symlink():
            _decline(target, "it is a symlink")
            return None
        try:
            st = target.stat()
        except FileNotFoundError:
            st = None
        except OSError as exc:
            _decline(target, f"it cannot be inspected: {exc}")
            return None
        if st is not None:
            if not target.is_dir():
                _decline(target, "it exists and is not a directory")
                return None
        else:
            try:
                target.mkdir(parents=True, exist_ok=True, mode=0o700)
            except OSError as exc:
                _decline(target, f"it cannot be created: {exc}")
                return None
        if not C._is_writable(target):
            _decline(target, "it is not writable")
            return None
    target_str = str(target)
    os.environ["TMPDIR"] = target_str
    os.environ["TEMP"] = target_str
    os.environ["TMP"] = target_str
    tempfile.tempdir = target_str
    return target


def _mkdtemp_in(parent: str, prefix: str) -> Path:
    """``mkdtemp`` under ``parent``, degrading to tempfile's own default.

    The configured parent is validated when it is selected, but it can vanish
    mid-run (``git clean`` while a stage is executing). A failed creation must
    not abort the stage: the stale ``tempfile.tempdir`` pointer is dropped so
    tempfile re-resolves its candidates from the environment — a vanished
    candidate fails tempfile's own writability check and the next one is used.
    """
    try:
        return Path(tempfile.mkdtemp(prefix=prefix, dir=parent))
    except OSError:
        _decline(Path(parent), "it became unusable for mkdtemp mid-run")
        saved = tempfile.tempdir
        try:
            tempfile.tempdir = None
            return Path(tempfile.mkdtemp(prefix=prefix))
        finally:
            if saved != parent:
                tempfile.tempdir = saved


@contextmanager
def temp_dir(prefix: str = "secaudit-tmp-"):
    """Create a private (mode 0700) temporary directory and clean it up on exit."""
    base = configure_tmp_dir()
    parent = str(base) if base is not None else tempfile.gettempdir()
    d = _mkdtemp_in(parent, prefix)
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


def open_nofollow_regular(
    path: Path | str,
    flags: int,
    mode: int = 0o600,
    *,
    verify_owner: bool = False,
) -> int:
    """Open a regular file without following symlinks and optionally verify ownership.

    Preserves portability on platforms without ``os.O_NOFOLLOW`` by checking
    ``stat.S_ISREG(os.fstat(fd).st_mode)`` on the opened descriptor. When
    ``os.O_TRUNC`` is requested, truncation is deferred until after the
    regular-file and ownership checks succeed so foreign or special files are
    never truncated before being rejected. When opening for write on POSIX,
    ``os.fchmod(fd, mode)`` enforces the requested permission bits.
    """
    defer_trunc = bool(flags & getattr(os, "O_TRUNC", 0))
    nonblock_flag = getattr(os, "O_NONBLOCK", 0)
    caller_nonblock = bool(flags & nonblock_flag)
    open_flags = (flags & ~getattr(os, "O_TRUNC", 0)) | getattr(os, "O_NOFOLLOW", 0) | nonblock_flag
    fd = os.open(str(path), open_flags, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"refusing non-regular file: {path}")
        if verify_owner and hasattr(os, "getuid"):
            uid = os.getuid()
            if st.st_uid != uid:
                raise PermissionError(
                    errno.EPERM,
                    f"refusing foreign-owned file: {path} (owned by UID {st.st_uid}, current UID {uid})",
                )
        if nonblock_flag and not caller_nonblock:
            try:
                import fcntl as _fcntl
                cur_fl = _fcntl.fcntl(fd, _fcntl.F_GETFL)
                if cur_fl & nonblock_flag:
                    _fcntl.fcntl(fd, _fcntl.F_SETFL, cur_fl & ~nonblock_flag)
            except (ImportError, OSError):
                pass
        if (flags & (os.O_WRONLY | os.O_RDWR)) != 0 and hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        if defer_trunc:
            os.ftruncate(fd, 0)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    return fd


def _check_dir_ownership(path: Path) -> None:
    from .. import common as C
    if not hasattr(os, "getuid"):
        return
    uid = os.getuid()
    if uid == 0:
        return
    try:
        stat_info = path.lstat()
        if stat_info.st_uid != uid:
            C.die(f"refusing to use foreign-owned directory: {path} "
                  f"(owned by UID {stat_info.st_uid}, current UID {uid})")
        if stat.S_ISLNK(stat_info.st_mode):
            target_info = path.stat()
            if target_info.st_uid != uid:
                C.die(f"refusing to use symlink pointing to foreign-owned directory: {path} "
                      f"(owned by UID {target_info.st_uid}, current UID {uid})")
    except FileNotFoundError:
        pass
    except OSError as exc:
        C.warn(f"could not verify ownership of directory {C.redact(str(path))}: "
               f"{type(exc).__name__}: {C.redact(str(exc))}")


def _resolve_fallback_dir(kind: str, original: Path) -> Path:
    from .. import common as C
    if kind in _FALLBACK_DIRS:
        return _FALLBACK_DIRS[kind]

    base = configure_tmp_dir()
    tmp = str(base) if base is not None else tempfile.gettempdir()
    fallback = _mkdtemp_in(tmp, f"secaudit-{kind}-")
    try:
        os.chmod(fallback, 0o700)
    except OSError:
        pass
    C.warn(f"unwritable {kind} directory '{original}', falling back to '{fallback}' (mode 0700)")

    if original.exists() and not original.is_symlink() and not (fallback / ".seeded").exists():
        try:
            for item in original.iterdir():
                if item.is_symlink():
                    continue
                dest = fallback / item.name
                if not dest.exists():
                    if item.is_dir():
                        shutil.copytree(str(item), str(dest), symlinks=True)
                    else:
                        shutil.copy2(str(item), str(dest))
            (fallback / ".seeded").touch()
        except (OSError, shutil.Error) as exc:
            C.warn(f"could not seed fallback {kind} directory '{C.redact(str(fallback))}' "
                   f"from '{C.redact(str(original))}': {type(exc).__name__}: {C.redact(str(exc))}")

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
    resolution when the index is absent, corrupt, unverified, or stale.  A
    fallback resolution with verified ownership is written back into the
    index (when ``update_index`` is set) so the next lookup hits the O(1)
    path instead of rescanning ``work/``.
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

    def _marker_names_apk(d: Path) -> bool:
        """True when ``d``'s ``apk.path`` marker names this APK."""
        marker = d / "apk.path"
        if not marker.is_file():
            return False
        try:
            return marker.read_text(errors="replace").strip() == apk_p
        except OSError:
            return False

    # The stem dir and its inventory are resolved lazily (step 2) so the
    # common marker-hit path never pays for the JSON read; the helper below
    # reads this holder instead of closing over a not-yet-assigned local.
    stem = C.slugify(Path(apk).stem)
    stem_state: dict[str, Path | dict[str, object] | None] = {"dir": None, "inv": None}

    def _backfill_index(
        d: Path,
        claimed_pkg: str | None,
        *,
        marker_verified: bool = False,
        inv: dict[str, object] | None = None,
    ) -> None:
        """Record a fallback resolution in the index once ownership is verified.

        Only a safe-slug directory carrying this APK's ``apk.path`` marker, or
        whose own ``inventory.json`` declares exactly the package the
        resolution was derived from, is written into the index.  Unverifiable
        claims are skipped: the O(1) lookup re-verifies every entry against
        the marker, so a wrong entry could never mis-resolve, but minting one
        would still poison the shared index for other readers.  ``inv`` may
        carry an inventory already read for ``d`` so verification does not
        re-read the same file.
        """
        if not update_index or not _is_safe_slug(d.name):
            return
        verified = marker_verified or _marker_names_apk(d)
        if not verified and claimed_pkg:
            if d == stem_state["dir"] and isinstance(stem_state["inv"], dict):
                verified = str(stem_state["inv"].get("package") or "") == claimed_pkg
            elif isinstance(inv, dict):
                verified = str(inv.get("package") or "") == claimed_pkg
            else:
                read_inv = C.read_json(d / "inventory.json")
                verified = isinstance(read_inv, dict) and str(read_inv.get("package") or "") == claimed_pkg
        if not verified:
            return
        try:
            C.update_work_index(apk, d, workdir=wd, cfg=cfg)
        except OSError:
            pass

    # 0. O(1) index lookup (verified against apk.path marker ownership)
    index_entries = C.load_work_index(wd, cfg=cfg)
    indexed_slug = index_entries.get(apk_p)
    if indexed_slug and _is_safe_slug(indexed_slug):
        cand = wd / indexed_slug
        if cand.is_dir() and _marker_names_apk(cand):
            return cand

    # One bounded directory listing shared by every fallback scan below; the
    # previous implementation re-walked ``wd.iterdir()`` once per step.
    try:
        scan_dirs = [
            d for d in sorted(wd.iterdir())
            if d.is_dir() and not d.name.startswith(".")
        ]
    except OSError:
        scan_dirs = []

    # 1. explicit apk.path markers
    for d in scan_dirs:
        if _marker_names_apk(d):
            # Ownership is already proven by the match above; skip re-reading.
            _backfill_index(d, claimed_pkg=None, marker_verified=True)
            return d

    # 2. inventory in a stem dir telling us the package
    stem_dir = wd / stem
    if stem_dir.is_dir():
        stem_state["dir"] = stem_dir
        stem_state["inv"] = C.read_json(stem_dir / "inventory.json")
    stem_inv = stem_state["inv"]
    if isinstance(stem_inv, dict) and stem_inv.get("package"):
        stem_pkg = str(stem_inv["package"])
        pkg_dir = wd / C.slugify(stem_pkg)
        if pkg_dir.exists():
            _backfill_index(pkg_dir, claimed_pkg=stem_pkg)
            return pkg_dir

    # 3. a dir whose inventory package slug matches the stem
    inv: dict[str, object] | None
    for d in scan_dirs:
        if d == stem_dir:
            # Reuse the stem inventory already read in step 2 instead of
            # re-reading the same file (the double-read the old scan paid).
            if not (isinstance(stem_inv, dict) and stem_inv.get("package")):
                continue
            inv = stem_inv
        else:
            raw_inv = C.read_json(d / "inventory.json")
            inv = raw_inv if isinstance(raw_inv, dict) else None
        if inv and inv.get("package") and (
            C.slugify(str(inv["package"])) == stem or d.name == stem
        ):
            # The inventory that justified this resolution belongs to the
            # resolved directory itself, so the ownership claim is consistent.
            _backfill_index(d, claimed_pkg=str(inv["package"]), inv=inv)
            return d

    # 4. stem dir if it holds anything
    if (wd / stem).exists():
        return wd / stem
    return wd / stem
