#!/usr/bin/env python3
"""Materialise the analyzer toolchain (tools/) from a SHA-256-verified archive.

tools/ is not tracked in git: the repository pins one release archive in
audit/toolchain.json (version, URL, sha256) and this script installs it.
Fail-closed by design - the digest is verified before anything is extracted
and a non-HTTPS URL is refused - mirroring the verify-then-install pattern of
Dockerfile.analyzers.

Usage:
    python scripts/fetch_tools.py                  # download the pinned release asset
    python scripts/fetch_tools.py --archive FILE   # verify + install a local copy
                                                   # (offline bootstrap; no network)
    python scripts/fetch_tools.py --mirror LABEL   # download from a manifest-listed
                                                   # secondary copy (same archive)
    python scripts/fetch_tools.py --url URL        # download from an ad-hoc HTTPS copy
    python scripts/fetch_tools.py --dest DIR       # install under another root

The digest in audit/toolchain.json is the single trust anchor: every source
(the pinned URL, a manifest-listed mirror, an ad-hoc --url copy, or a local
--archive file) is verified against that one digest, so a secondary copy can
restore the toolchain after the primary release disappears but can never
substitute different content. Mirrors are declared in the manifest's
"mirrors" list ([{"label": ..., "url": "https://..."}], same archive bytes;
typically an off-host copy recorded after the fresh-clone drill).

Release assets on a private repository need a token: set
SECAUDIT_TOOLCHAIN_TOKEN (in CI this is secrets.GITHUB_TOKEN).

Re-running over an existing tools/ overwrites the archive's files and keeps
anything else already there (e.g. the dependency-check NVD cache), so a
refresh never forces a CVE re-download.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sys
import tarfile
import tempfile
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "audit" / "toolchain.json"
CHUNK = 1 << 20

# Per-socket-operation budget passed to urlopen: it bounds each blocking
# connect or read call individually, never the total transfer time - the
# size cap below bounds that.
DEFAULT_TIMEOUT_SEC = 30.0
# Refusal ceiling for --timeout: one day per blocking call is already far
# beyond anything a stalled-mirror budget means, and values the C time
# conversion cannot represent (huge finite floats) must fail validation
# instead of raising inside the socket layer.
MAX_TIMEOUT_SEC = 86400.0
# Hard ceiling on total downloaded bytes. The pinned archive is ~345 MiB
# compressed (a 406 MB tree of 240 files), so this leaves several times the
# real size of headroom while still stopping a misbehaving mirror long
# before it can exhaust the disk holding the installation.
DEFAULT_MAX_DOWNLOAD_BYTES = 2 << 30


def _load_manifest(path: Path) -> dict:
    """Read and shape-check the toolchain manifest (fail-closed)."""
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        sys.exit(f"error: manifest not found: {path}")
    except json.JSONDecodeError as exc:
        sys.exit(f"error: malformed manifest {path}: {exc}")
    if not isinstance(manifest, dict):
        sys.exit(f"error: manifest {path} must be a JSON object")
    for key in ("version", "url", "sha256"):
        if not isinstance(manifest.get(key), str) or not manifest[key]:
            sys.exit(f"error: manifest {path} is missing a non-empty '{key}' string")
    mirrors = manifest.get("mirrors", [])
    if not isinstance(mirrors, list):
        sys.exit(f"error: manifest {path}: 'mirrors' must be a list")
    seen_labels: set[str] = set()
    for entry in mirrors:
        if not isinstance(entry, dict):
            sys.exit(f"error: manifest {path}: every mirror must be an object")
        label = str(entry.get("label") or "").strip()
        url = str(entry.get("url") or "").strip()
        if not label or not url:
            sys.exit(
                f"error: manifest {path}: every mirror needs a non-empty 'label' and 'url'")
        if label in seen_labels:
            sys.exit(f"error: manifest {path}: duplicate mirror label {label!r}")
        seen_labels.add(label)
        if not url.startswith("https://"):
            sys.exit(f"error: manifest {path}: mirror {label!r} is not HTTPS: {url}")
    return manifest


def _sha256(path: Path) -> str:
    """Stream a file through SHA-256 without loading it into memory."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _url_host(url: str) -> str:
    """The ``host[:port]`` of a URL, never carrying any userinfo credentials."""
    host_port = (urlsplit(url).netloc or "").rpartition("@")[2]
    return host_port or "(unknown host)"


def _fmt_bytes(n: int) -> str:
    """Render a byte count in binary units for messages and --help text."""
    if n < 1024:
        return f"{n} B"
    value = float(n)
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        value /= 1024
        if value < 1024 or unit == "TiB":
            return f"{value:.1f} {unit}"
    return f"{n} B"


def _safe_exc_text(exc: BaseException) -> str:
    """A bounded, one-line rendering of an exception for console messages.

    Parts of a transport exception can echo server-controlled bytes (a
    malformed status line, an error string from a hostile peer); control
    characters are masked and the rendering truncated before it reaches the
    console.
    """
    masked = "".join(ch if ch.isprintable() else "?" for ch in str(exc))
    return " ".join(masked.split())[:200]


def _redact_url_userinfo(url: str) -> str:
    """A URL safe to echo to output: any ``user:password@`` authority is masked.

    An ad-hoc ``--url`` copy may carry credentials in its authority
    component; the request needs them, the console line does not.  The
    host[:port] part is reused verbatim from the raw netloc (last ``@``
    separates userinfo) so IPv6 brackets and ports survive untouched.
    """
    parts = urlsplit(url)
    if "@" not in (parts.netloc or ""):
        return url
    host_port = parts.netloc.rpartition("@")[2]
    return urlunsplit((parts.scheme, f"[REDACTED]@{host_port}",
                       parts.path, parts.query, parts.fragment))


def _raw_port_text(netloc: str) -> str | None:
    """The port text of an authority, or None when no port is written.

    Userinfo is dropped at the last ``@``; a bracketed IPv6 literal keeps
    its brackets so only a ``:port`` after the closing bracket counts.
    """
    host_port = netloc.rpartition("@")[2]
    if host_port.startswith("["):
        closing = host_port.find("]")
        remainder = host_port[closing + 1:] if closing != -1 else ""
        return remainder[1:] if remainder.startswith(":") else None
    return host_port.rpartition(":")[2] if ":" in host_port else None


def _validate_https_url(url: str, *, allow_relative: bool = False):
    """Shape-check a URL and require the HTTPS scheme with a valid port.

    Refusals name only the offending scheme or port, never the URL itself,
    so a caller echoing the message cannot leak userinfo credentials.
    ``allow_relative`` permits a scheme-less redirect target (resolved
    against the request URL by the caller, then re-validated strictly).
    """
    if not isinstance(url, str) or not url:
        raise ValueError("refusing empty or non-string download URL")
    if url != url.strip() or "\\" in url or any(
            ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError("refusing malformed download URL")
    try:
        parsed = urlsplit(url)
        # Accessing .port/.hostname raises ValueError for non-numeric or
        # out-of-range ports and bad brackets on current interpreters, but
        # the explicit range check below does not rely on exactly where a
        # given version draws that line.
        port = parsed.port
        hostname = parsed.hostname
    except ValueError:
        raise ValueError("refusing download URL with an invalid port") from None
    raw_port = _raw_port_text(parsed.netloc or "")
    if raw_port:
        if not (raw_port.isascii() and raw_port.isdigit()):
            raise ValueError("refusing download URL with an invalid port")
        if not 1 <= int(raw_port) <= 65535:
            raise ValueError(f"refusing invalid download port: {raw_port}")
    elif port is not None and not 1 <= port <= 65535:
        raise ValueError(f"refusing invalid download port: {port}")
    if parsed.scheme:
        if parsed.scheme.lower() != "https" or not hostname:
            raise ValueError(f"refusing non-HTTPS URL: {parsed.scheme.lower()}")
    elif not allow_relative:
        raise ValueError("refusing non-HTTPS download: <none>")
    return parsed


def _origin(parsed) -> tuple[str, str, int]:
    """The (scheme, host, port) origin triple, with the HTTPS default port."""
    port = 443 if parsed.port is None else parsed.port
    return (parsed.scheme.lower(), (parsed.hostname or "").lower(), port)


def _strip_auth_headers(req: Request) -> None:
    """Remove credential headers case-insensitively from every header dict.

    ``Request`` capitalizes header names (``Proxy-Authorization`` becomes
    ``Proxy-authorization``), so an exact-case ``remove_header`` would miss
    entries; both the sent headers and the unredirected headers are swept.
    """
    sensitive = {"authorization", "proxy-authorization"}
    for mapping in (req.headers, req.unredirected_hdrs):
        for key in list(mapping):
            if key.lower() in sensitive:
                del mapping[key]


class _HttpsOnlyRedirectHandler(HTTPRedirectHandler):
    """Refuse non-HTTPS redirects and strip credentials across origins."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_https_url(newurl, allow_relative=True)
        target = urljoin(req.full_url, newurl)
        parsed_target = _validate_https_url(target)
        redirected = super().redirect_request(req, fp, code, msg, headers, target)
        if redirected is None:
            return None
        parsed_orig = _validate_https_url(req.full_url)
        if _origin(parsed_orig) != _origin(parsed_target):
            _strip_auth_headers(redirected)
        return redirected


def _open_download(req: Request, timeout: float):
    """Open a download request through the HTTPS-only redirect opener."""
    return build_opener(_HttpsOnlyRedirectHandler()).open(req, timeout=timeout)


def _download(url: str, dest: Path, timeout: float = DEFAULT_TIMEOUT_SEC,
              max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES) -> None:
    """Download the archive over HTTPS (token-authenticated when configured).

    ``timeout`` is the per-socket-operation budget the opener enforces on every
    blocking connect or read call: a mirror that stalls for longer than that
    aborts the transfer instead of hanging the bootstrap.  It is not a total
    transfer budget - ``max_bytes`` is the hard ceiling on total bytes that
    bounds transfer duration and disk growth together.  On every abort path
    (timeout, HTTP error, connection failure, size-cap exceedance) the partial
    file is removed.
    """
    if not url.startswith("https://"):
        sys.exit(f"error: refusing non-HTTPS toolchain URL: {_redact_url_userinfo(url)}")
    try:
        _validate_https_url(url)
    except ValueError as exc:
        sys.exit(
            f"error: refusing malformed HTTPS toolchain URL: {_safe_exc_text(exc)} "
            f"({_redact_url_userinfo(url)})")
    headers = {"User-Agent": "secaudit-fetch-tools/1.0", "Accept": "application/octet-stream"}
    token = os.environ.get("SECAUDIT_TOOLCHAIN_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    host = _url_host(url)
    timeout_msg = (
        f"error: download from {host} timed out: a connect or read call made no "
        f"progress for {timeout:g}s - the mirror stalled or the network path is "
        "dead (the size cap, not this timeout, bounds the total transfer)")
    print(f"downloading {_redact_url_userinfo(url)}")
    completed = False
    try:
        with _open_download(Request(url, headers=headers), timeout=timeout) as resp:
            try:
                out = dest.open("wb")
            except OSError as exc:
                sys.exit(f"error: writing the download to {dest} failed: {exc}")
            # The sink is closed explicitly (not via a with) so a failure on
            # the final buffered flush is reported as the local-write class
            # instead of blaming the mirror.  When an abort is already in
            # flight, its original error is preserved: the close failure is
            # only warned about, and the partial file is removed regardless.
            flushed = False
            try:
                total = 0
                while True:
                    chunk = resp.read(CHUNK)
                    if not chunk:
                        break
                    try:
                        out.write(chunk)
                    except OSError as exc:
                        sys.exit(
                            f"error: writing the download to {dest} failed: {exc}")
                    total += len(chunk)
                    if total > max_bytes:
                        sys.exit(
                            f"error: download from {host} exceeded the "
                            f"{_fmt_bytes(max_bytes)} size cap (received at least "
                            f"{_fmt_bytes(total)}) - transfer aborted before the "
                            "digest check")
                    if total and total % (64 << 20) < CHUNK:
                        print(f"  ... {total >> 20} MiB")
                flushed = True
            finally:
                try:
                    out.close()
                except Exception as exc:  # any close failure, not just OSError
                    if flushed:
                        sys.exit(
                            f"error: writing the download to {dest} failed: {exc}")
                    print(f"warning: could not flush the partial download {dest}: "
                          f"{exc}", file=sys.stderr)
        completed = True
    except HTTPError as exc:
        sys.exit(
            f"error: download from {host} failed: HTTP {exc.code} "
            f"{_safe_exc_text(exc.reason)} ({_redact_url_userinfo(url)})")
    except HTTPException as exc:
        # A malformed or truncated response (bad status line, incomplete
        # body): a mirror-side transport failure, not a digest problem.
        sys.exit(
            f"error: download from {host} failed: {_safe_exc_text(exc)} "
            f"({_redact_url_userinfo(url)})")
    except URLError as exc:
        if isinstance(exc.reason, TimeoutError):
            sys.exit(timeout_msg)
        sys.exit(
            f"error: download from {host} failed: {_safe_exc_text(exc.reason or exc)} "
            f"({_redact_url_userinfo(url)})")
    except TimeoutError:
        sys.exit(timeout_msg)
    except OSError as exc:
        sys.exit(
            f"error: download from {host} failed: {_safe_exc_text(exc)} "
            f"({_redact_url_userinfo(url)})")
    except ValueError as exc:
        # The redirect handler refused a malformed or non-HTTPS target.
        sys.exit(
            f"error: download from {host} failed: {_safe_exc_text(exc)} "
            f"({_redact_url_userinfo(url)})")
    finally:
        if not completed:
            try:
                dest.unlink(missing_ok=True)
            except OSError as unlink_exc:
                print(f"warning: could not remove the partial download {dest}: "
                      f"{unlink_exc}", file=sys.stderr)
    print(f"downloaded {total >> 10} KiB from {host}")


def _extract(archive: Path, dest: Path) -> Path:
    """Extract the archive (members rooted at tools/) and restore exec bits."""
    try:
        with tarfile.open(archive, "r:gz") as tf:
            members = tf.getmembers()
            for member in members:
                name = Path(member.name)
                if name.is_absolute() or ".." in name.parts:
                    sys.exit(f"error: refusing unsafe archive member: {member.name}")
                if member.issym() or member.islnk():
                    sys.exit(f"error: refusing link archive member: {member.name}")
                if not (member.isfile() or member.isdir()):
                    # Device nodes, FIFOs, and any other non-regular entry are
                    # refused on every interpreter, including ones whose
                    # extraction filter would otherwise let them through.
                    sys.exit(f"error: refusing non-regular archive member: {member.name}")
                if member.name.rstrip("/") != "tools" and not member.name.startswith("tools/"):
                    sys.exit(f"error: unexpected archive member outside tools/: {member.name}")
            try:
                # The "data" filter refuses special files and strips setuid
                # bits while keeping owner-exec bits; pre-3.11.4
                # interpreters fall back to plain extraction, safe because
                # every member was checked above and the archive digest was
                # already verified.
                tf.extractall(dest, filter="data")
            except TypeError:
                tf.extractall(dest)
    except (tarfile.TarError, EOFError) as exc:
        sys.exit(
            f"error: refusing to extract archive: {_safe_exc_text(exc)}")
    tools = dest / "tools"
    for path in tools.rglob("*"):
        # Insurance for interpreters whose tarfile does not restore modes: the
        # wrapper scripts and bin/ entrypoints must stay executable.
        # Symlinks are skipped, never followed, so a planted link inside an
        # existing tools/ tree cannot redirect the chmod outside it. That
        # includes a symlinked ancestor directory: on interpreters whose
        # rglob descends into linked directories, a plain file reached
        # through the link must not be chmodded either.
        if tools.is_symlink() or path.is_symlink() or not path.is_file():
            continue
        rel_parts = path.relative_to(tools).parts
        if any(tools.joinpath(*rel_parts[:depth]).is_symlink()
               for depth in range(1, len(rel_parts))):
            continue
        if path.suffix == ".sh" or path.parent.name == "bin":
            path.chmod(path.stat().st_mode | 0o111)
    return tools


def _mirror_url(manifest: dict, label: str, manifest_path: Path) -> str:
    """The URL of a manifest-listed mirror, failing closed on an unknown label."""
    mirrors = manifest.get("mirrors") or []
    for entry in mirrors:
        if str(entry.get("label") or "").strip() == label:
            return str(entry["url"]).strip()
    known = ", ".join(sorted(str(e.get("label") or "").strip()
                             for e in mirrors if isinstance(e, dict))) or "(none listed)"
    sys.exit(
        f"error: no toolchain mirror labelled {label!r} in {manifest_path} "
        f"(known: {known}) - the pinned primary URL remains the default source")


def _configure_project_tmp() -> None:
    """Delegate to the shared bootstrap helper (see ``scripts/_project_tmp.py``)."""
    _scripts_dir = str(Path(__file__).resolve().parent)
    if _scripts_dir not in sys.path:
        sys.path.insert(0, _scripts_dir)
    from _project_tmp import configure_project_tmp

    configure_project_tmp(ROOT)


def main(argv: list[str] | None = None) -> int:
    """Verify then install the pinned toolchain; exit non-zero on any failure."""
    _configure_project_tmp()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--archive", type=Path, default=None,
                        help="verify and install this local archive instead of downloading")
    parser.add_argument("--mirror", default=None, metavar="LABEL",
                        help="download from the manifest mirror with this label "
                             "(the digest pin still decides whether it installs)")
    parser.add_argument("--url", default=None, metavar="URL",
                        help="download from this HTTPS URL instead of the pinned one "
                             "(ad-hoc secondary copy; the digest pin still decides "
                             "whether it installs)")
    parser.add_argument("--dest", type=Path, default=ROOT,
                        help="installation root (default: the repository root)")
    parser.add_argument("--manifest", type=Path, default=MANIFEST,
                        help="toolchain manifest to verify against")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SEC, metavar="SECONDS",
                        help="per-socket-operation download timeout: each blocking "
                             "connect or read call aborts after this long, so a stalled "
                             "mirror cannot hang the bootstrap. This is NOT a total "
                             "transfer budget - the size cap bounds that. "
                             f"(default: {DEFAULT_TIMEOUT_SEC:g})")
    parser.add_argument("--max-download-bytes", type=int,
                        default=DEFAULT_MAX_DOWNLOAD_BYTES, metavar="BYTES",
                        help="hard ceiling on total downloaded bytes; the transfer "
                             "aborts and the partial file is removed once exceeded. "
                             f"(default: {_fmt_bytes(DEFAULT_MAX_DOWNLOAD_BYTES)} "
                             f"({DEFAULT_MAX_DOWNLOAD_BYTES} bytes) - comfortably above "
                             "the pinned archive's real ~345 MiB compressed size)")
    args = parser.parse_args(argv)

    chosen = [flag for flag in (args.archive, args.mirror, args.url) if flag is not None]
    if len(chosen) > 1:
        sys.exit("error: --archive, --mirror and --url are mutually exclusive - pick one source")

    if not math.isfinite(args.timeout) or not 0 < args.timeout <= MAX_TIMEOUT_SEC:
        sys.exit(f"error: --timeout must be a positive number of seconds "
                 f"(at most {MAX_TIMEOUT_SEC:g}): {args.timeout}")
    if args.max_download_bytes <= 0:
        sys.exit("error: --max-download-bytes must be a positive number of bytes: "
                 f"{args.max_download_bytes}")

    manifest = _load_manifest(args.manifest)
    expected = manifest["sha256"].lower()
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        sys.exit(f"error: manifest sha256 is not a lowercase hex digest: {expected}")

    tmp: Path | None = None
    if args.archive is not None:
        if not args.archive.is_file():
            sys.exit(f"error: archive not found: {args.archive}")
        source = args.archive
        print(f"verifying local archive {source}")
    else:
        if args.mirror is not None:
            url = _mirror_url(manifest, args.mirror, args.manifest)
        elif args.url is not None:
            url = args.url.strip()
        else:
            url = manifest["url"]
        # The download temp file lives inside the installation root: a
        # misbehaving mirror can then never fill a filesystem other than the
        # one the verified archive must occupy.
        try:
            args.dest.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            sys.exit(f"error: cannot create the download directory {args.dest}: {exc}")
        try:
            fd, tmpname = tempfile.mkstemp(prefix="secaudit-toolchain-", suffix=".tar.gz",
                                           dir=args.dest)
        except OSError as exc:
            sys.exit(f"error: cannot create the download temp file in {args.dest}: {exc}")
        os.close(fd)
        tmp = source = Path(tmpname)
        # Belt-and-braces cleanup around the whole download call: it covers
        # the refusals _download raises before its own guarded region (the
        # empty temp file must not survive) and is idempotent with the
        # removal _download already performs on transfer aborts.
        downloaded = False
        try:
            _download(url, source, timeout=args.timeout, max_bytes=args.max_download_bytes)
            downloaded = True
        finally:
            if not downloaded:
                try:
                    source.unlink(missing_ok=True)
                except OSError as unlink_exc:
                    print(f"warning: could not remove the partial download {source}: "
                          f"{unlink_exc}", file=sys.stderr)

    try:
        actual = _sha256(source)
        if actual != expected:
            sys.exit(
                "error: toolchain digest mismatch - refusing to install\n"
                f"  expected {expected}\n  actual   {actual}"
            )
        print(f"sha256 verified ({manifest['version']}): {actual[:16]}...")
        if (args.dest / "tools").exists():
            print("existing tools/ found; extracting over it (extra files are kept)")
        tools = _extract(source, args.dest)
    finally:
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError as unlink_exc:
                print(f"warning: could not remove the downloaded archive {tmp}: "
                      f"{unlink_exc}", file=sys.stderr)

    count = sum(1 for p in tools.rglob("*") if p.is_file())
    print(f"installed {count} files under {tools}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
