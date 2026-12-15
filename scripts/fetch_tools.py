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
    python scripts/fetch_tools.py --dest DIR       # install under another root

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
import os
import sys
import tarfile
import tempfile
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "audit" / "toolchain.json"
CHUNK = 1 << 20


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
    return manifest


def _sha256(path: Path) -> str:
    """Stream a file through SHA-256 without loading it into memory."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download(url: str, dest: Path) -> None:
    """Download the archive over HTTPS (token-authenticated when configured)."""
    if not url.startswith("https://"):
        sys.exit(f"error: refusing non-HTTPS toolchain URL: {url}")
    headers = {"User-Agent": "secaudit-fetch-tools/1.0", "Accept": "application/octet-stream"}
    token = os.environ.get("SECAUDIT_TOOLCHAIN_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    print(f"downloading {url}")
    try:
        with urlopen(Request(url, headers=headers)) as resp, dest.open("wb") as out:
            total = 0
            while True:
                chunk = resp.read(CHUNK)
                if not chunk:
                    break
                out.write(chunk)
                total += len(chunk)
                if total and total % (64 << 20) < CHUNK:
                    print(f"  ... {total >> 20} MiB")
    except OSError as exc:
        sys.exit(f"error: download failed: {exc}")
    print(f"downloaded {total >> 10} KiB")


def _extract(archive: Path, dest: Path) -> Path:
    """Extract the archive (members rooted at tools/) and restore exec bits."""
    with tarfile.open(archive, "r:gz") as tf:
        members = tf.getmembers()
        for member in members:
            name = Path(member.name)
            if name.is_absolute() or ".." in name.parts:
                sys.exit(f"error: refusing unsafe archive member: {member.name}")
            if member.issym() or member.islnk():
                sys.exit(f"error: refusing link archive member: {member.name}")
            if member.name.rstrip("/") != "tools" and not member.name.startswith("tools/"):
                sys.exit(f"error: unexpected archive member outside tools/: {member.name}")
        try:
            # "tar" filter keeps the stored modes (our archive carries the exec
            # bits) while still blocking traversal; pre-3.11.4 interpreters fall
            # back to plain extraction, safe because every member was checked
            # above and the archive digest was already verified.
            tf.extractall(dest, filter="tar")
        except TypeError:
            tf.extractall(dest)
    tools = dest / "tools"
    for path in tools.rglob("*"):
        # Insurance for interpreters whose tarfile does not restore modes: the
        # wrapper scripts and bin/ entrypoints must stay executable.
        if path.is_file() and (path.suffix == ".sh" or path.parent.name == "bin"):
            path.chmod(path.stat().st_mode | 0o111)
    return tools


def main(argv: list[str] | None = None) -> int:
    """Verify then install the pinned toolchain; exit non-zero on any failure."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--archive", type=Path, default=None,
                        help="verify and install this local archive instead of downloading")
    parser.add_argument("--dest", type=Path, default=ROOT,
                        help="installation root (default: the repository root)")
    parser.add_argument("--manifest", type=Path, default=MANIFEST,
                        help="toolchain manifest to verify against")
    args = parser.parse_args(argv)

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
        fd, tmpname = tempfile.mkstemp(prefix="secaudit-toolchain-", suffix=".tar.gz")
        os.close(fd)
        tmp = source = Path(tmpname)
        _download(manifest["url"], source)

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
            tmp.unlink(missing_ok=True)

    count = sum(1 for p in tools.rglob("*") if p.is_file())
    print(f"installed {count} files under {tools}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
