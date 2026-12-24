"""Standalone project temp-directory bootstrap shared by the pre-toolchain scripts.

Deliberately dependency-free (stdlib only, no ``lib`` import): ``fetch_tools``
and ``build_wheelhouse`` must run before the project environment is
trustworthy and on any interpreter the library's floor does not guarantee, so
they cannot import ``audit/lib/common``. This mirrors the normative semantics
of ``lib.common.paths.configure_tmp_dir`` — honour an explicit non-``/tmp``
``TMPDIR`` only when it is an existing writable directory; otherwise create
``<repo>/.tmp`` with mode 0700, adopt an existing directory only when it is
owned by the current user and carries no group/other permission bits
(tightening a permissive directory we own, refusing anything foreign-owned or
otherwise unsecurable), and report every refusal once on stderr so a silent
fallback to the system temp location is observable.
"""
from __future__ import annotations

import errno
import os
import secrets
import stat
import sys
import tempfile
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_DECLINED: set[str] = set()


def _decline(target: Path, reason: str) -> None:
    """Report a refused candidate once per process, without env side effects."""
    key = f"{target}:{reason}"
    if key in _DECLINED:
        return
    _DECLINED.add(key)
    print(
        f"warning: not using {target} as the temporary directory ({reason}); "
        f"falling back to the default temporary location",
        file=sys.stderr,
    )


def _is_system_tmp(value: str | None) -> bool:
    if not value:
        return True
    norm = os.path.normpath(value)
    if os.name != "nt" and norm.startswith("//") and not norm.startswith("///"):
        norm = norm[1:]
    return norm == "/tmp"


def _candidate_is_writable_dir(path: str) -> bool:
    """True when ``path`` is an existing directory accepting a write probe."""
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


def _is_writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path, prefix=".write_test_", delete=True):
            pass
        return True
    except OSError:
        return False


def configure_project_tmp(root: Path | None = None) -> Path | None:
    """Point ``tempfile`` and ``TMPDIR``/``TEMP``/``TMP`` at ``<repo>/.tmp``."""
    root = Path(root) if root is not None else _ROOT
    override_vars = ("TMPDIR", "TEMP", "TMP") if os.name == "nt" else ("TMPDIR",)
    for var in override_vars:
        current = os.environ.get(var)
        if not _is_system_tmp(current):
            candidate = Path(str(current))
            if _candidate_is_writable_dir(str(current)):
                return candidate
            _decline(candidate, f"explicit {var} is not an existing writable directory")
            break
    target = root / ".tmp"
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
                writable = _is_writable(target)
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
        if not _is_writable(target):
            _decline(target, "it is not writable")
            return None
    target_str = str(target)
    os.environ["TMPDIR"] = target_str
    os.environ["TEMP"] = target_str
    os.environ["TMP"] = target_str
    tempfile.tempdir = target_str
    return target
