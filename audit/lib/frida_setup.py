"""Install / start frida-server on a local emulator or device.

The frida-server binary is downloaded once from the official GitHub releases
and cached under .frida/ - it is only ever used on devices we own.

Downloads are HTTPS-only and are verified against the SHA-256 digest published
by GitHub's release API (or a checksum configured in config.json) before the
archive is decompressed.  A missing checksum is a hard failure: an unverified
root-level binary is worse than no dynamic analysis.
"""
from __future__ import annotations

import hashlib
import json
import lzma
import os
import re
import stat
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

from . import common as C
from . import device as D

CACHE = C.ROOT / ".frida"
RELEASE = "https://github.com/frida/frida/releases/download/{ver}/{asset}"
RELEASE_API = "https://api.github.com/repos/frida/frida/releases/tags/{ver}"

# Streaming bounds for frida-server downloads and .xz decompression.
# Real archives are ~15-25 MiB and extracted binaries are ~50-115 MiB; these
# ceilings leave headroom while aborting runaway downloads and decompression bombs.
CHUNK_BYTES = 64 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_BINARY_BYTES = 256 * 1024 * 1024
MAX_SIDECAR_BYTES = 1024
_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")

ABI_ALIASES = {
    "arm64-v8a": "arm64",
    "armeabi-v7a": "arm",
    "armeabi": "arm",
    "x86_64": "x86_64",
    "x86": "x86",
}
ALLOWED_ABIS = frozenset(ABI_ALIASES.values())
_ASSET_RE = re.compile(
    r"frida-server-[0-9]+\.[0-9]+\.[0-9]+-android-(?:"
    + "|".join(sorted(re.escape(a) for a in ALLOWED_ABIS))
    + r")\.xz"
)


def _safe_token(value: object, *, limit: int = 64) -> str:
    """Format an untrusted token safely for warnings/errors without control chars."""
    text = C.redact(str(value or ""))
    cleaned = "".join(ch if 32 <= ord(ch) <= 126 else "?" for ch in text)
    if len(cleaned) > limit:
        cleaned = cleaned[:limit] + "..."
    return cleaned


def _validate_version(version: str) -> str:
    """Validate a Frida version strictly as ``MAJOR.MINOR.PATCH``."""
    if not isinstance(version, str) or not _VERSION_RE.fullmatch(version):
        raise ValueError(f"invalid frida-server version: {_safe_token(version)!r}")
    return version


def _normalise_abi(abi: str) -> str:
    """Map Android ABI names to allowed Frida release asset architecture names."""
    raw = (abi or "").strip().lower()
    mapped = ABI_ALIASES.get(raw, raw)
    if mapped not in ALLOWED_ABIS:
        raise ValueError(f"unsupported Android ABI: {_safe_token(raw)!r}")
    return mapped


def _asset_name(version: str, abi: str) -> str:
    ver = _validate_version(version)
    arch = _normalise_abi(abi)
    return f"frida-server-{ver}-android-{arch}.xz"


def _validate_asset_name(asset: str) -> str:
    if not isinstance(asset, str) or not _ASSET_RE.fullmatch(asset):
        raise ValueError(f"invalid frida-server asset name: {_safe_token(asset)!r}")
    return asset


def _ensure_cache_path(path: Path, cache_root: Path) -> Path:
    """Verify ``path`` is a direct child inside non-symlink ``cache_root``."""
    if cache_root.is_symlink() or path.parent.is_symlink():
        raise ValueError(f"refusing symlinked frida cache directory: {_safe_token(path.parent.name)}")
    resolved_root = cache_root.resolve()
    if path.is_symlink():
        raise ValueError(f"refusing symlink in frida cache: {_safe_token(path.name)}")
    resolved = path.resolve(strict=False)
    if resolved == resolved_root or not resolved.is_relative_to(resolved_root):
        raise ValueError(f"refusing path outside frida cache: {_safe_token(path.name)}")
    if resolved.parent != resolved_root:
        raise ValueError(f"refusing nested path in frida cache: {_safe_token(path.name)}")
    return path


def _open_nofollow_read(path: Path) -> int:
    """Open an existing regular file read-only without following symlinks or blocking on FIFOs."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"refusing non-regular file: {_safe_token(path.name)}")
    except Exception:
        os.close(fd)
        raise
    return fd


def _fdopen_read(path: Path):
    """Open ``path`` via ``_open_nofollow_read`` and close raw fd if ``fdopen`` fails."""
    fd = _open_nofollow_read(path)
    try:
        return os.fdopen(fd, "rb")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _atomic_write(dest: Path, writer, *, mode: int = 0o600) -> None:
    """Atomically write ``dest`` via a private temp file in ``dest.parent``."""
    if dest.parent.is_symlink():
        raise ValueError(f"refusing symlinked frida cache directory: {_safe_token(dest.parent.name)}")
    cache_root = dest.parent.resolve()
    _ensure_cache_path(dest, cache_root)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{dest.name}.",
        suffix=".tmp",
        dir=str(dest.parent),
    )
    tmp_path = Path(tmp_name)
    closed = False
    try:
        with os.fdopen(fd, "wb") as fh:
            closed = True
            writer(fh)
            fh.flush()
            if hasattr(os, "fchmod"):
                os.fchmod(fh.fileno(), mode)
            os.fsync(fh.fileno())
        if not hasattr(os, "fchmod"):
            os.chmod(tmp_path, mode)
        # Re-check immediately before replace so a pre-existing symlink is never targeted.
        _ensure_cache_path(dest, cache_root)
        os.replace(tmp_path, dest)
    except BaseException:
        if not closed:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def _copy_bounded(src, dst, *, max_bytes: int, label: str) -> int:
    """Copy from binary stream ``src`` to ``dst``, aborting if output exceeds ``max_bytes``."""
    if max_bytes < 1:
        raise ValueError(f"invalid byte cap for {label}: {max_bytes}")
    total = 0
    while True:
        remaining = max_bytes - total
        to_read = min(CHUNK_BYTES, remaining + 1)
        chunk = src.read(to_read)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(
                f"{label} exceeded maximum allowed size ({max_bytes} bytes)"
            )
        dst.write(chunk)
    return total


def _sidecar_path(binary: Path) -> Path:
    """Canonical digest sidecar.

    Appending keeps the version/ABI portion of the filename intact; using
    ``Path.with_suffix`` would replace e.g. ``.2-android-arm64``.
    """
    return Path(str(binary) + ".sha256")


def _legacy_sidecar_path(binary: Path) -> Path:
    """Compatibility path for callers that documented ``with_suffix('.sha256')``."""
    return binary.with_suffix(".sha256")


def _sidecar_paths(binary: Path) -> set[Path]:
    return {_sidecar_path(binary), _legacy_sidecar_path(binary)}


def _read_cached_digest(binary: Path) -> str | None:
    if binary.parent.is_symlink():
        return None
    cache_root = binary.parent.resolve()
    for sidecar in (_sidecar_path(binary), _legacy_sidecar_path(binary)):
        try:
            _ensure_cache_path(sidecar, cache_root)
            with _fdopen_read(sidecar) as fh:
                raw = fh.read(MAX_SIDECAR_BYTES)
        except (OSError, ValueError):
            continue
        text = raw.decode("ascii", errors="replace")
        parts = text.split()
        token = parts[0] if parts else ""
        digest = _normalise_sha(token)
        if digest:
            return digest
    return None


def _cache_verified(binary: Path) -> bool:
    digest = _read_cached_digest(binary)
    return bool(digest) and _verify_sha256(binary, digest)


def _write_digest_sidecar(binary: Path, digest: str) -> None:
    payload = (digest + "\n").encode("ascii")
    primary = _sidecar_path(binary)
    _atomic_write(primary, lambda fh: fh.write(payload), mode=0o600)
    legacy = _legacy_sidecar_path(binary)
    if legacy != primary:
        _atomic_write(legacy, lambda fh: fh.write(payload), mode=0o600)


def _normalise_sha(value: str | None) -> str | None:
    if not value:
        return None
    digest = str(value).strip().lower()
    if digest.startswith("sha256:"):
        digest = digest.split(":", 1)[1]
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        return None
    return digest


def _validate_https_url(url: str, *, allow_relative: bool = False) -> urllib.parse.SplitResult:
    """Validate URL syntax and enforce HTTPS scheme with valid hostname/port."""
    if not isinstance(url, str) or not url:
        raise ValueError("refusing empty or non-string download URL")
    if url != url.strip() or "\\" in url or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError("refusing malformed download URL")
    parsed = urllib.parse.urlsplit(url)
    # Validate port strictly (raises ValueError on non-numeric or out-of-range ports).
    port = parsed.port
    if port is not None and port < 1:
        raise ValueError(f"refusing invalid download port: {port}")
    if parsed.scheme:
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            raise ValueError(
                f"refusing non-HTTPS URL: {_safe_token(parsed.scheme or '<none>')}"
            )
    elif not allow_relative:
        raise ValueError("refusing non-HTTPS download: <none>")
    return parsed


def _origin(parsed: urllib.parse.SplitResult) -> tuple[str, str, int]:
    port = 443 if parsed.port is None else parsed.port
    return (parsed.scheme.lower(), (parsed.hostname or "").lower(), port)


def _strip_auth_headers(req: urllib.request.Request) -> None:
    """Remove Authorization / Proxy-Authorization case-insensitively from all header dicts."""
    sensitive = {"authorization", "proxy-authorization"}
    for mapping in (req.headers, req.unredirected_hdrs):
        for key in list(mapping):
            if key.lower() in sensitive:
                del mapping[key]


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject non-HTTPS/malformed redirects and strip auth headers cross-origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_https_url(newurl, allow_relative=True)
        target = urllib.parse.urljoin(req.full_url, newurl)
        parsed = _validate_https_url(target, allow_relative=False)
        redirected = super().redirect_request(req, fp, code, msg, headers, target)
        if redirected is None:
            return None
        orig = _validate_https_url(req.full_url, allow_relative=False)
        if _origin(orig) != _origin(parsed):
            _strip_auth_headers(redirected)
        return redirected


def _https_open(url: str, timeout: int = 60):
    _validate_https_url(url, allow_relative=False)
    req = urllib.request.Request(url, headers={"User-Agent": "sec-audit/1.0"})
    opener = urllib.request.build_opener(_HttpsOnlyRedirectHandler())
    return opener.open(req, timeout=timeout)


def _download(
    url: str,
    dest: Path,
    *,
    timeout: int = 60,
    max_bytes: int = MAX_ARCHIVE_BYTES,
) -> None:
    if dest.parent.is_symlink():
        raise ValueError(f"refusing symlinked frida cache directory: {_safe_token(dest.parent.name)}")
    _ensure_cache_path(dest, dest.parent.resolve())
    dest.parent.mkdir(parents=True, exist_ok=True)
    with _https_open(url, timeout=timeout) as response:
        _atomic_write(
            dest,
            lambda fh: _copy_bounded(
                response,
                fh,
                max_bytes=max_bytes,
                label="frida-server download",
            ),
            mode=0o600,
        )


def _decompress_xz(
    archive: Path,
    dest: Path,
    *,
    max_bytes: int = MAX_BINARY_BYTES,
) -> None:
    with _fdopen_read(archive) as raw_fh, lzma.open(raw_fh, "rb") as src:
        _atomic_write(
            dest,
            lambda fh: _copy_bounded(
                src,
                fh,
                max_bytes=max_bytes,
                label="frida-server decompression",
            ),
            mode=0o755,
        )


def _download_text(url: str, timeout: int = 30, max_bytes: int = 65536) -> str:
    with _https_open(url, timeout=timeout) as response:
        return response.read(max_bytes).decode("utf-8", errors="replace")


def _sha256_nofollow(path: Path) -> str:
    """Compute SHA-256 of a regular file without following symlinks."""
    digest = hashlib.sha256()
    with _fdopen_read(path) as fh:
        while True:
            chunk = fh.read(CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _verify_sha256(path: Path, expected: str | None) -> bool:
    expected = _normalise_sha(expected)
    if not expected:
        return False
    try:
        return _sha256_nofollow(path).lower() == expected
    except OSError:
        return False


def _configured_sha256(asset: str, cfg: C.Config | dict | None = None) -> str | None:
    frida_cfg = C.as_config(cfg).get("frida", {})
    checksums = frida_cfg.get("checksums") or {}
    raw = checksums.get(asset) if isinstance(checksums, dict) else None
    return _normalise_sha(raw or os.environ.get("SECAUDIT_FRIDA_SHA256"))


def _published_sha256(asset: str, version: str) -> str | None:
    """Fetch the release checksum without trusting an unverified download."""
    ver = _validate_version(version)
    safe_asset = _validate_asset_name(asset)
    # Some releases publish a sibling .sha256 file.
    try:
        url = RELEASE.format(ver=ver, asset=safe_asset + ".sha256")
        token = _download_text(url).split()[0]
        digest = _normalise_sha(token)
        if digest:
            return digest
    except Exception:
        pass

    # GitHub's API exposes a digest for every release asset.
    try:
        data = json.loads(_download_text(RELEASE_API.format(ver=ver)))
        for item in data.get("assets", []):
            if item.get("name") == safe_asset:
                digest = _normalise_sha(item.get("digest"))
                if digest:
                    return digest
    except Exception:
        pass
    return None


def _expected_sha256(asset: str, version: str, cfg: C.Config | dict | None = None) -> str | None:
    configured = _configured_sha256(asset, cfg=cfg)
    if configured:
        return configured
    published = _published_sha256(asset, version)
    if published:
        C.warn(f"frida-server SHA-256 for {asset} was fetched over the network; "
               "pin it via config.json: frida.checksums or SECAUDIT_FRIDA_SHA256")
        return published
    return None


def _step_timeout(default: int, deadline: float | None) -> int | None:
    if deadline is None:
        return default
    rem = deadline - time.monotonic()
    if rem <= 0:
        return None
    return max(1, min(default, int(rem)))


def is_running(serial: str, *, timeout: int = 30) -> bool:
    p = C.run(["adb", "-s", serial, "shell", "pidof", "frida-server"], timeout=max(1, int(timeout)))
    return p.returncode == 0 and bool((p.stdout or "").strip())


def server_path(
    serial: str,
    version: str | None = None,
    cfg: C.Config | dict | None = None,
    *,
    offline_only: bool = False,
    timeout: float | None = None,
) -> Path | None:
    deadline = (time.monotonic() + float(timeout)) if timeout is not None else None
    step_t = _step_timeout(60, deadline)
    if step_t is None:
        return None
    abi_proc = C.run(
        ["adb", "-s", serial, "shell", "getprop", "ro.product.cpu.abi"],
        timeout=step_t,
    )
    try:
        abi = _normalise_abi((abi_proc.stdout or "").strip() or "x86_64")
        ver = _validate_version(version or _installed_version())
        asset = _asset_name(ver, abi)
    except ValueError as exc:
        C.warn(f"refusing frida-server setup: {exc}")
        return None
    name = asset[:-3]  # strip .xz
    if CACHE.is_symlink():
        C.warn("refusing symlinked frida cache directory")
        return None
    cache_root = CACHE.resolve()
    out = CACHE / name
    try:
        _ensure_cache_path(out, cache_root)
        for sidecar in _sidecar_paths(out):
            _ensure_cache_path(sidecar, cache_root)
    except ValueError as exc:
        C.warn(f"refusing frida-server cache access: {exc}")
        return None

    try:
        out_st = os.lstat(out)
    except FileNotFoundError:
        out_st = None
    except OSError as exc:
        C.warn(f"refusing frida-server cache access: {_safe_token(exc)}")
        return None
    if out_st is not None and not stat.S_ISREG(out_st.st_mode):
        C.warn(f"refusing non-regular frida-server cache entry: {_safe_token(out.name)}")
        return None

    if out_st is not None:
        if _cache_verified(out):
            return out
        C.warn(f"cached frida-server {out.name} failed SHA-256 verification; "
               "discarding it and re-downloading")
        for stale in _sidecar_paths(out) | {out}:
            try:
                _ensure_cache_path(stale, cache_root)
                stale.unlink()
            except (OSError, ValueError):
                pass

    if offline_only:
        C.warn(f"frida-server {name} not cached in {CACHE}; offline mode refuses network download")
        return None

    CACHE.mkdir(parents=True, exist_ok=True)
    expected = _expected_sha256(asset, ver, cfg=cfg)
    if not expected:
        C.warn(f"no SHA-256 digest available for {asset}; refusing to download "
               "an unverified frida-server. Configure frida.checksums in "
               "config.json or SECAUDIT_FRIDA_SHA256.")
        return None

    url = RELEASE.format(ver=ver, asset=asset)
    if CACHE.is_symlink() or CACHE.resolve() != cache_root:
        C.warn("refusing symlinked or relocated frida cache directory")
        return None
    arch_fd, arch_tmp = tempfile.mkstemp(prefix=f".{asset}.", suffix=".part", dir=str(CACHE))
    os.close(arch_fd)
    archive = Path(arch_tmp)
    wrote_out = False
    C.log(f"downloading frida-server {ver} ({abi})")
    try:
        _download(url, archive)
        if not _verify_sha256(archive, expected):
            C.warn(f"checksum mismatch for {asset}; download discarded")
            return None
        _decompress_xz(archive, out)
        wrote_out = True
        binary_digest = _sha256_nofollow(out)
        _write_digest_sidecar(out, binary_digest)
        C.ok(f"frida-server {ver} verified (archive sha256 {expected[:16]}..., "
             f"binary sha256 {binary_digest[:16]}...)")
        return out
    except Exception as exc:
        C.warn(f"frida-server download failed: {_safe_token(exc, limit=240)}")
        if wrote_out:
            try:
                _ensure_cache_path(out, cache_root)
                out.unlink()
            except (OSError, ValueError):
                pass
        return None
    finally:
        try:
            archive.unlink()
        except OSError:
            pass


def _installed_version() -> str:
    try:
        import frida

        return frida.__version__
    except Exception:
        return "17.26.2"


def ensure_running(
    serial: str,
    version: str | None = None,
    cfg: C.Config | dict | None = None,
    *,
    offline_only: bool = False,
    timeout: float | None = None,
) -> bool:
    deadline = (time.monotonic() + float(timeout)) if timeout is not None else None
    t_pid = _step_timeout(30, deadline)
    if t_pid is None:
        return False
    # Check if already running before touching cache or network.
    if is_running(serial, timeout=t_pid):
        return True
    rem_srv = (deadline - time.monotonic()) if deadline is not None else None
    if rem_srv is not None and rem_srv <= 0:
        return False
    bin_ = server_path(serial, version, cfg=cfg, offline_only=offline_only, timeout=rem_srv)
    if not bin_:
        return False
    t_push = _step_timeout(300, deadline)
    if t_push is None:
        return False
    pushed = D.adb("-s", serial, "push", str(bin_), "/data/local/tmp/frida-server",
                   timeout=t_push)
    if pushed.returncode != 0:
        C.warn(f"failed to push frida-server: "
               f"{C.redact((pushed.stderr or pushed.stdout)[-300:])}")
        return False
    t_chmod = _step_timeout(60, deadline)
    if t_chmod is None:
        return False
    D.adb("-s", serial, "shell", "chmod", "755", "/data/local/tmp/frida-server",
          timeout=t_chmod)
    # userdebug builds let us run as root via `su` or after `adb root`
    for pre in ("su 0", "su root", ""):
        t_start = _step_timeout(8, deadline)
        if t_start is None:
            return False
        cmd = f"{pre} /data/local/tmp/frida-server -D".strip()
        C.run(["adb", "-s", serial, "shell", cmd], timeout=t_start)
        t_check = _step_timeout(30, deadline)
        if t_check is None:
            return False
        p = C.run(["adb", "-s", serial, "shell", "pidof", "frida-server"], timeout=t_check)
        if p.returncode == 0 and (p.stdout or "").strip():
            C.ok(f"frida-server running on {serial} (pid {p.stdout.strip().split()[0]})")
            return True
    C.warn("could not start frida-server; install it manually and retry")
    return False


def check_availability() -> dict:
    """Report local Frida CLI, Python module, version, and cached frida-server binaries."""
    frida_bin = C.venv_bin("frida")
    bin_exists = Path(frida_bin).exists()
    module_ok = False
    version = ""
    error = ""
    try:
        import frida  # noqa: F401

        module_ok = True
        version = _installed_version()
    except Exception as exc:
        error = str(exc)
    cached_servers: list[str] = []
    cache_dir = C.ROOT / ".frida"
    if cache_dir.is_dir():
        cached_servers = sorted(p.name for p in cache_dir.glob("frida-server*") if p.is_file())
    return {
        "frida_bin": frida_bin,
        "frida_bin_exists": bin_exists,
        "module_importable": module_ok,
        "version": version,
        "error": error,
        "cached_servers": cached_servers,
    }
