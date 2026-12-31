"""Cross-process/thread locks and the content-addressed artefact cache."""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import shutil
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType

from .config import Config
from .misc import read_json
from .paths import open_nofollow_regular

fcntl: ModuleType | None
try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None


_MANIFEST_LOCK = threading.RLock()
_INDEX_LOCK = threading.RLock()
_CACHE_LOCK = threading.RLock()
_HELD_FILE_LOCKS = threading.local()


@contextmanager
def _locked_op(lock_path: Path | None, thread_lock: threading.RLock):
    """Acquire a re-entrant in-process RLock and optional POSIX advisory file lock."""
    with thread_lock:
        if lock_path is None or fcntl is None:
            yield
            return
        lp = Path(lock_path)
        if lp.is_symlink():
            raise OSError(errno.ELOOP, f"refusing symlinked lockfile: {lp}")
        resolved = str(lp.resolve())
        held = getattr(_HELD_FILE_LOCKS, "paths", None)
        if held is None:
            held = set()
            _HELD_FILE_LOCKS.paths = held
        if resolved in held:
            yield
            return
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_fd = open_nofollow_regular(lock_path, os.O_CREAT | os.O_RDWR, 0o600, verify_owner=True)
        try:
            fh = os.fdopen(lock_fd, "a+", encoding="utf-8")
        except BaseException:
            try:
                os.close(lock_fd)
            except OSError:
                pass
            raise
        with fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            held.add(resolved)
            try:
                yield
            finally:
                held.discard(resolved)
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


@contextmanager
def cache_lock(cache_root: Path | None = None, *, cfg: Config | dict | None = None):
    """Synchronize cache reads/writes/evictions across threads and processes."""
    from .. import common as C
    root = Path(cache_root) if cache_root is not None else C.cache_dir(cfg=cfg)
    lock_file = root.parent / ".cache.lock"
    with _locked_op(lock_file, _CACHE_LOCK):
        yield


def _atomic_write_json(path: Path, data) -> Path:
    """Atomically write JSON to ``path`` via a sibling temp file."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, default=str)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=f".{target.name}.tmp.",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.replace(str(tmp_path), str(target))
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return target


def cache_config(cfg: Config | dict | None = None) -> dict[str, int | bool]:
    """Return normalized cache settings (enabled, incremental_enabled, max_entries, max_bytes)."""
    from .. import common as C
    c = C.as_config(cfg)
    raw = c.get("cache")
    if not isinstance(raw, dict):
        raw = {}
    enabled = raw.get("enabled", True)
    enabled = bool(enabled) if isinstance(enabled, bool) else True
    incremental_enabled = raw.get("incremental_enabled", False) is True

    def _non_neg_int(val, default: int) -> int:
        if isinstance(val, bool) or val is None:
            return default
        try:
            parsed = int(val)
            return parsed if parsed >= 0 else default
        except (TypeError, ValueError):
            return default

    return {
        "enabled": enabled,
        "incremental_enabled": incremental_enabled,
        "max_entries": _non_neg_int(raw.get("max_entries"), 20),
        "max_bytes": _non_neg_int(raw.get("max_bytes"), 2147483648),
    }


def should_use_incremental(cfg: Config | dict | None = None) -> bool:
    """Return True only when both ``cache.enabled`` and ``cache.incremental_enabled`` are True."""
    cc = cache_config(cfg=cfg)
    return bool(cc["enabled"]) and bool(cc["incremental_enabled"])


def is_incremental_hit(
    static_doc: object,
    *,
    apk_sha256: str,
    cache_key: str,
    scan_config_digest: str,
    inv_digest: str = "",
) -> bool:
    """Return True when an existing ``static.json`` matches the current APK and scan inputs.

    Rejects missing/empty hashes, malformed documents, interrupted scans, and
    any mismatch in ``cache.key``, ``cache.scan_config_digest``, or
    ``cache.inv_digest`` so stale results can never be served across runs.
    """
    if not isinstance(static_doc, dict) or not isinstance(static_doc.get("findings"), list):
        return False
    sha_now = str(apk_sha256 or "").strip().lower()
    if not sha_now:
        return False
    doc_hash = str(static_doc.get("hash") or "").strip().lower()
    if doc_hash != sha_now:
        return False
    coverage = static_doc.get("coverage")
    if isinstance(coverage, dict) and coverage.get("interrupted"):
        return False
    cache_block = static_doc.get("cache")
    if not isinstance(cache_block, dict):
        return False
    if not cache_key or cache_block.get("key") != cache_key:
        return False
    if cache_block.get("reason") == "skip_decompile":
        return False
    if not scan_config_digest or cache_block.get("scan_config_digest") != scan_config_digest:
        return False
    if not inv_digest or cache_block.get("inv_digest") != inv_digest:
        return False
    return True


def cache_dir(cfg: Config | dict | None = None) -> Path:
    """Return the content-addressed artefact cache root ``work/.cache``."""
    from .. import common as C
    return C.work_dir(cfg=cfg) / ".cache"


def compute_cache_key(
    *,
    apk_sha256: str,
    tool_versions: dict[str, str] | None = None,
    analyzer_version: str = "",
    extra: dict | None = None,
) -> str:
    """Build content-addressed cache key from APK SHA-256, tool versions, and analyzer version."""
    sha_norm = str(apk_sha256 or "").strip().lower()
    payload: dict = {
        "apk_sha256": sha_norm,
        "tool_versions": {str(k): str(v) for k, v in sorted((tool_versions or {}).items())},
        "analyzer_version": str(analyzer_version or "").strip(),
    }
    if extra is not None:
        payload["extra"] = extra
    composite = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    prefix = re.sub(r"[^0-9a-f]", "", sha_norm)[:16] or "unknown"
    return f"{prefix}_{composite[:24]}"


def _cache_tree_size(path: Path) -> int:
    total = 0
    if not path.is_dir():
        return 0
    for item in path.rglob("*"):
        try:
            if item.is_file() and not item.is_symlink():
                total += item.stat().st_size
        except OSError:
            continue
    return total


def touch_cache_entry(entry_dir: Path) -> None:
    """Update LRU last-accessed metadata on an existing cache entry."""
    from .. import common as C
    entry = Path(entry_dir)
    if entry.is_symlink() or not entry.is_dir():
        return
    meta_path = entry / "meta.json"
    with C.cache_lock(entry.parent):
        if entry.is_symlink() or not entry.is_dir():
            return
        meta = C.read_json(meta_path)
        now_ns = C._next_lru_ns(entry.parent)
        if isinstance(meta, dict):
            meta["last_accessed_at"] = C.now_iso()
            meta["last_accessed_ns"] = now_ns
            C._atomic_write_json(meta_path, meta)
        try:
            if os.utime in os.supports_follow_symlinks:
                os.utime(entry, None, follow_symlinks=False)
            elif not entry.is_symlink():
                os.utime(entry, None)
        except OSError:
            pass


def _next_lru_ns(cache_root: Path) -> int:
    """Return a strictly increasing nanosecond timestamp across entries in ``cache_root``."""
    from .. import common as C
    now_ns = time.time_ns()
    max_seen = 0
    if cache_root.is_dir():
        for d in cache_root.iterdir():
            if d.is_symlink() or not d.is_dir() or d.name.startswith("."):
                continue
            meta = C.read_json(d / "meta.json")
            if isinstance(meta, dict) and isinstance(meta.get("last_accessed_ns"), int):
                if meta["last_accessed_ns"] > max_seen:
                    max_seen = meta["last_accessed_ns"]
    return max(now_ns, max_seen + 1)


def _evict_cache_lru_unlocked(
    root: Path,
    *,
    max_entries: int,
    max_bytes: int,
    preserve: set[str] | None = None,
) -> list[str]:
    if not root.is_dir():
        return []
    keep_keys = set(preserve or ())
    records: list[tuple[int, str, int, Path]] = []
    for d in sorted(root.iterdir()):
        if d.is_symlink() or not d.is_dir() or d.name.startswith("."):
            continue
        meta = read_json(d / "meta.json")
        if isinstance(meta, dict) and isinstance(meta.get("last_accessed_ns"), int):
            atime_ns = meta["last_accessed_ns"]
        else:
            try:
                atime_ns = d.stat().st_mtime_ns
            except OSError:
                atime_ns = 0
        if isinstance(meta, dict) and isinstance(meta.get("size_bytes"), int) and meta["size_bytes"] >= 0:
            sz = meta["size_bytes"]
        else:
            sz = _cache_tree_size(d)
        records.append((atime_ns, d.name, sz, d))

    records.sort(key=lambda r: (r[0], r[1]))
    total_count = len(records)
    total_bytes = sum(r[2] for r in records)
    evicted: list[str] = []

    for _, name, sz, path in records:
        if total_count <= max_entries and total_bytes <= max_bytes:
            break
        if name in keep_keys:
            continue
        if path.is_symlink():
            continue
        trash = root / f".tmp_evict_{name}_{os.getpid()}_{threading.get_ident()}"
        try:
            os.replace(str(path), str(trash))
            shutil.rmtree(trash, ignore_errors=True)
        except OSError:
            if not path.is_symlink():
                shutil.rmtree(path, ignore_errors=True)
        evicted.append(name)
        total_count -= 1
        total_bytes = max(0, total_bytes - sz)
    return evicted


def evict_cache_lru(
    cache_root: Path | None = None,
    *,
    cfg: Config | dict | None = None,
    preserve: set[str] | None = None,
) -> list[str]:
    """Enforce configured LRU entry count and byte caps under ``work/.cache``."""
    from .. import common as C
    cc = C.cache_config(cfg=cfg)
    root = Path(cache_root) if cache_root is not None else C.cache_dir(cfg=cfg)
    with C.cache_lock(root, cfg=cfg):
        return _evict_cache_lru_unlocked(
            root,
            max_entries=int(cc["max_entries"]),
            max_bytes=int(cc["max_bytes"]),
            preserve=preserve,
        )


def clear_cache(
    cache_root: Path | None = None,
    *,
    apk_sha256s: set[str] | None = None,
    cfg: Config | dict | None = None,
) -> int:
    """Delete cached entries (all when ``apk_sha256s`` is None, or matching APKs) and return freed bytes."""
    from .. import common as C
    root = Path(cache_root) if cache_root is not None else C.cache_dir(cfg=cfg)
    if not root.is_dir():
        return 0
    freed = 0
    with C.cache_lock(root, cfg=cfg):
        if apk_sha256s is None:
            freed = _cache_tree_size(root)
            shutil.rmtree(root, ignore_errors=True)
            return freed
        targets = {s.strip().lower() for s in apk_sha256s if s}
        if not targets:
            return 0
        for d in sorted(root.iterdir()):
            if d.is_symlink() or not d.is_dir() or d.name.startswith("."):
                continue
            meta = C.read_json(d / "meta.json")
            entry_sha = str((meta or {}).get("apk_sha256") or "").strip().lower()
            prefix_match = any(d.name.startswith(t[:16] + "_") for t in targets)
            if entry_sha in targets or (meta is None and prefix_match):
                freed += _cache_tree_size(d)
                shutil.rmtree(d, ignore_errors=True)
    return freed
