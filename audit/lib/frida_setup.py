"""Install / start frida-server on a local emulator or device.

The frida-server binary is downloaded once from the official GitHub releases
and cached under .frida/ - it is only ever used on devices we own.

Downloads are HTTPS-only and are verified against the SHA-256 digest published
by GitHub's release API (or a checksum configured in config.json) before the
archive is decompressed.  A missing checksum is a hard failure: an unverified
root-level binary is worse than no dynamic analysis.
"""
from __future__ import annotations

import json
import lzma
import os
import shutil
import time
import urllib.parse
import urllib.request
from pathlib import Path

from . import common as C
from . import device as D

CACHE = C.ROOT / ".frida"
RELEASE = "https://github.com/frida/frida/releases/download/{ver}/{asset}"
RELEASE_API = "https://api.github.com/repos/frida/frida/releases/tags/{ver}"


ABI_ALIASES = {
    "arm64-v8a": "arm64",
    "armeabi-v7a": "arm",
    "armeabi": "arm",
    "x86_64": "x86_64",
    "x86": "x86",
}


def _normalise_abi(abi: str) -> str:
    """Map Android ABI names to the names used in Frida release assets."""
    raw = (abi or "").strip().lower()
    return ABI_ALIASES.get(raw, raw)


def _asset_name(version: str, abi: str) -> str:
    return f"frida-server-{version}-android-{_normalise_abi(abi)}.xz"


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
    for sidecar in (_sidecar_path(binary), _legacy_sidecar_path(binary)):
        try:
            text = sidecar.read_text(encoding="ascii", errors="replace")
        except OSError:
            continue
        token = text.split()[0] if text.split() else ""
        digest = _normalise_sha(token)
        if digest:
            return digest
    return None


def _cache_verified(binary: Path) -> bool:
    digest = _read_cached_digest(binary)
    return bool(digest) and _verify_sha256(binary, digest)


def _write_digest_sidecar(binary: Path, digest: str) -> None:
    primary = _sidecar_path(binary)
    primary.write_text(digest + "\n", encoding="ascii")
    legacy = _legacy_sidecar_path(binary)
    if legacy != primary:
        legacy.write_text(digest + "\n", encoding="ascii")


def _normalise_sha(value: str | None) -> str | None:
    if not value:
        return None
    digest = str(value).strip().lower()
    if digest.startswith("sha256:"):
        digest = digest.split(":", 1)[1]
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        return None
    return digest


def _https_open(url: str, timeout: int = 60):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"refusing non-HTTPS download: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "sec-audit/1.0"})
    return urllib.request.urlopen(req, timeout=timeout)


def _download(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with _https_open(url) as response, open(dest, "wb") as fh:
        shutil.copyfileobj(response, fh)


def _download_text(url: str, timeout: int = 30, max_bytes: int = 65536) -> str:
    with _https_open(url, timeout=timeout) as response:
        return response.read(max_bytes).decode("utf-8", errors="replace")


def _verify_sha256(path: Path, expected: str | None) -> bool:
    expected = _normalise_sha(expected)
    return bool(expected) and C.sha256_file(path).lower() == expected


def _configured_sha256(asset: str, cfg: C.Config | dict | None = None) -> str | None:
    frida_cfg = C.as_config(cfg).get("frida", {})
    checksums = frida_cfg.get("checksums") or {}
    raw = checksums.get(asset) if isinstance(checksums, dict) else None
    return _normalise_sha(raw or os.environ.get("SECAUDIT_FRIDA_SHA256"))


def _published_sha256(asset: str, version: str) -> str | None:
    """Fetch the release checksum without trusting an unverified download."""
    # Some releases publish a sibling .sha256 file.
    try:
        url = RELEASE.format(ver=version, asset=asset + ".sha256")
        token = _download_text(url).split()[0]
        digest = _normalise_sha(token)
        if digest:
            return digest
    except Exception:
        pass

    # GitHub's API exposes a digest for every release asset.
    try:
        data = json.loads(_download_text(RELEASE_API.format(ver=version)))
        for item in data.get("assets", []):
            if item.get("name") == asset:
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
    abi = _normalise_abi((abi_proc.stdout or "").strip() or "x86_64")
    ver = version or _installed_version()
    asset = _asset_name(ver, abi)
    name = asset[:-3]  # strip .xz
    out = CACHE / name
    if out.exists():
        if _cache_verified(out):
            return out
        C.warn(f"cached frida-server {out.name} failed SHA-256 verification; "
               "discarding it and re-downloading")
        for stale in _sidecar_paths(out) | {out}:
            try:
                stale.unlink()
            except OSError:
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
    archive = CACHE / f".{asset}.part"
    extracted = CACHE / f".{name}.part"
    C.log(f"downloading frida-server {ver} ({abi})")
    try:
        _download(url, archive)
        if not _verify_sha256(archive, expected):
            C.warn(f"checksum mismatch for {asset}; download discarded")
            return None
        with lzma.open(archive, "rb") as src, open(extracted, "wb") as dst:
            shutil.copyfileobj(src, dst)
        os.chmod(extracted, 0o755)
        os.replace(extracted, out)
        binary_digest = C.sha256_file(out)
        _write_digest_sidecar(out, binary_digest)
        C.ok(f"frida-server {ver} verified (archive sha256 {expected[:16]}..., "
             f"binary sha256 {binary_digest[:16]}...)")
        return out
    except Exception as exc:
        C.warn(f"frida-server download failed: {exc}")
        try:
            out.unlink()
        except OSError:
            pass
        return None
    finally:
        for partial in (archive, extracted):
            try:
                partial.unlink()
            except FileNotFoundError:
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
