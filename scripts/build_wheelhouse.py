#!/usr/bin/env python3
"""Build and verify the offline hash-validated wheelhouse.

The repository's normal install path stays the pinned requirement files
constrained by ``constraints.txt``; this script adds a *high-assurance*
surface next to it:

* ``build`` (networked, monthly with the lock regeneration) downloads the
  pinned dependency closure into a wheelhouse directory, cross-checks every
  downloaded artifact's SHA-256 against the digest PyPI reports for it, and
  writes ``wheelhouse/manifest.json`` plus ``requirements-hashes.txt`` —
  the hashed requirements file ``pip install --require-hashes`` consumes.
* ``verify`` (fully offline) validates a wheelhouse against that hashed
  file: every recorded hash must match exactly one artifact in the
  directory, the directory must contain nothing unknown, the manifest (when
  present) must agree with the hashed file, and the hashed pin set must be
  identical to the ``constraints.txt`` closure — a version bump that forgot
  the hashed surface fails here instead of installing floating wheels.

The offline install itself is then:

    pip install --no-index --find-links wheelhouse/ \\
        --require-hashes -r requirements-hashes.txt

``--require-hashes`` makes pip refuse any artifact whose digest is not the
recorded one, so a same-version republish or a mirror swap cannot install.
The wheelhouse directory and the artifacts are platform- and
interpreter-specific (the hashes cover the artifact set the generating
environment resolved); regenerate with the same ``build`` command for
another interpreter/platform class.

Exit status: 0 clean, 1 verification/generation failure, 2 unusable input.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_HASHES = ROOT / "requirements-hashes.txt"
DEFAULT_CONSTRAINTS = ROOT / "constraints.txt"
DEFAULT_WHEELHOUSE = ROOT / "wheelhouse"
CHUNK = 1 << 20

# Bounded wheelhouse reads for verification: hashing streams, but the caps
# keep the scan itself bounded and let an accidental multi-gigabyte or
# foreign directory fail loudly instead of silently scanning for minutes.
# Generous by design: the real closure is a few hundred MB.
MAX_WHEELHOUSE_FILES = 500
MAX_WHEELHOUSE_BYTES = 4 << 30

MANIFEST_SCHEMA = "secaudit-wheelhouse-manifest-v1"
_HASH_RE = re.compile(r"^--hash=sha256:([0-9a-f]{64})$")
_PIN_RE = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)==(?P<ver>[^\s]+)$")
# Wheel (PEP 427) and sdist filenames: name-version[-...].ext
_FILENAME_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*?)-(?P<ver>[0-9][^-]*)"
    r"(?:-[A-Za-z0-9._+]+)*\.(?P<ext>whl|tar\.gz|zip)$"
)


def _sha256(path: Path) -> str:
    """Stream a file through SHA-256 without loading it into memory."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _norm(name: str) -> str:
    """Normalize a distribution name the way pip does (PEP 503)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _logical_lines(text: str) -> list[str]:
    """Join pip-style backslash continuations into one logical line each."""
    out: list[str] = []
    pending = ""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if line.endswith("\\"):
            pending += " " + line[:-1].strip()
            continue
        out.append((pending + " " + line.strip()).strip())
        pending = ""
    if pending.strip():
        out.append(pending.strip())
    return out


def _load_hashed(path: Path) -> dict[str, dict]:
    """Parse a hashed requirements file into ``{name: {version, hashes}}``.

    Every non-comment line must be a ``name==version`` pin carrying at least
    one ``--hash=sha256:<64 lowercase hex>`` — a hash-less pin defeats the
    surface and is refused rather than quietly installed unverified.  Both
    the single-line shape this script emits and pip's backslash-continuation
    shape parse.
    """
    if not path.is_file():
        raise SystemExit(f"error: hashed requirements not found: {path}")
    pins: dict[str, dict] = {}
    current: str | None = None
    for line in _logical_lines(path.read_text(encoding="utf-8")):
        line = line.strip()
        if not line:
            continue
        if line.startswith("--hash="):
            if current is None:
                raise SystemExit(f"error: {path}: continuation hash without a pin line")
            candidates = [line]
        else:
            parts = line.split()
            pin = _PIN_RE.match(parts[0])
            if not pin or not all(p.startswith("--hash=") for p in parts[1:]):
                raise SystemExit(
                    f"error: {path}: expected 'name==version --hash=sha256:…', got {line!r}")
            current = _norm(pin.group("name"))
            if current in pins:
                raise SystemExit(
                    f"error: {path}: duplicate pin for {current!r} - a hashed "
                    "lock must name each distribution exactly once")
            pins[current] = {"version": pin.group("ver"), "hashes": set()}
            candidates = parts[1:]
        for h in candidates:
            m = _HASH_RE.match(h)
            if not m:
                raise SystemExit(
                    f"error: {path}: {current}: only --hash=sha256:<64 lowercase hex> "
                    f"is accepted, got {h!r}")
            pins[current]["hashes"].add(m.group(1))
        if not pins[current]["hashes"]:
            raise SystemExit(f"error: {path}: {current}: pin carries no sha256 hash")
    if not pins:
        raise SystemExit(f"error: {path}: no hashed pins found")
    return pins


def _load_constraint_pins(path: Path) -> dict[str, str]:
    """The name==version closure from the constraints file (comments stripped)."""
    if not path.is_file():
        raise SystemExit(f"error: constraints file not found: {path}")
    pins: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        m = _PIN_RE.match(line) if line else None
        if m:
            pins[_norm(m.group("name"))] = m.group("ver")
    if not pins:
        raise SystemExit(f"error: {path}: no name==version pins found")
    return pins


def _wheelhouse_digests(dest: Path) -> dict[str, str]:
    """SHA-256 every file in the wheelhouse within the bounded scan.

    A symlinked entry is refused, never skipped: ``--find-links`` would
    follow it at install time, so a directory carrying one is not the plain
    artifact set the hashed lock describes.
    """
    if not dest.is_dir():
        raise SystemExit(f"error: wheelhouse directory not found: {dest}")
    for entry in sorted(dest.iterdir()):
        if entry.is_symlink():
            raise SystemExit(
                f"error: {entry.name}: symlinked entry in the wheelhouse - "
                "not part of the plain artifact set; remove it and rebuild")
    files = sorted(p for p in dest.iterdir() if p.is_file())
    if not files:
        raise SystemExit(f"error: wheelhouse directory is empty: {dest}")
    if len(files) > MAX_WHEELHOUSE_FILES:
        raise SystemExit(
            f"error: wheelhouse holds {len(files)} files (scan cap {MAX_WHEELHOUSE_FILES}); "
            "refusing to verify an unbounded directory")
    total = 0
    digests: dict[str, str] = {}
    for f in files:
        try:
            size = f.stat().st_size
        except OSError as exc:
            raise SystemExit(f"error: cannot stat {f}: {exc}") from exc
        total += size
        if total > MAX_WHEELHOUSE_BYTES:
            raise SystemExit(
                f"error: wheelhouse exceeds the {MAX_WHEELHOUSE_BYTES} byte scan cap "
                f"at {f.name}; refusing to verify an unbounded directory")
        digests[f.name] = _sha256(f)
    return digests


def _require_https(url: str) -> None:
    if not url.startswith("https://"):
        raise SystemExit(f"error: refusing non-HTTPS index URL: {url}")


def _run_pip(argv: list[str]) -> None:
    """Run a pip command, exiting with pip's failure clearly reported."""
    try:
        res = subprocess.run(argv)
    except OSError as exc:
        raise SystemExit(f"error: cannot run pip: {exc}") from exc
    if res.returncode != 0:
        raise SystemExit(f"error: pip exited {res.returncode}; wheelhouse not built")


def cmd_build(args: argparse.Namespace) -> int:
    """Download the pinned closure, cross-check digests, write manifest + hashes."""
    dest: Path = args.dest
    try:
        dest.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SystemExit(f"error: cannot create wheelhouse directory {dest}: {exc}") from exc
    requirements = [Path(p) for p in args.requirements]
    constraints: Path = args.constraints
    hashes_out: Path = args.hashes_out
    for req in requirements:
        if not req.is_file():
            raise SystemExit(f"error: requirements file not found: {req}")

    # An explicit index and an ambient PIP_INDEX_URL must both be HTTPS:
    # the hashed surface is only as trustworthy as the channel it came from.
    if args.index_url:
        _require_https(args.index_url)
    if os.environ.get("PIP_INDEX_URL", ""):
        _require_https(os.environ["PIP_INDEX_URL"])

    req_args: list[str] = []
    for req in requirements:
        req_args += ["-r", str(req)]
    index_args = ["--index-url", args.index_url] if args.index_url else []

    # 1. Resolve with a dry-run report: pip records the SHA-256 PyPI serves
    #    for every artifact it selected.  Nothing is installed.
    with tempfile.TemporaryDirectory(prefix="secaudit-wheelhouse-") as td:
        report = Path(td) / "resolve-report.json"
        _run_pip([
            sys.executable, "-m", "pip", "install", "--dry-run",
            "--ignore-installed", "--report", str(report),
            *req_args, "-c", str(constraints), *index_args,
        ])
        try:
            data = json.loads(report.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SystemExit(f"error: pip resolve report unusable: {exc}") from exc
        pypi_hashes: dict[tuple[str, str], str] = {}
        for item in data.get("install", []):
            meta = item.get("metadata") or {}
            dl = item.get("download_info") or {}
            sha = (dl.get("archive_info") or {}).get("hashes", {}).get("sha256", "")
            name, ver = str(meta.get("name") or ""), str(meta.get("version") or "")
            if name and ver and re.fullmatch(r"[0-9a-f]{64}", sha or ""):
                pypi_hashes[(_norm(name), ver)] = sha
        if not pypi_hashes:
            raise SystemExit("error: resolve report carried no artifact hashes")

    # 2. Download the exact same resolution into the wheelhouse.
    download_args = ["download", "-d", str(dest), *req_args, "-c", str(constraints), *index_args]
    if args.quiet:
        download_args.insert(1, "-q")
    _run_pip([sys.executable, "-m", "pip", *download_args])

    # 3. Cross-check: every downloaded artifact's locally computed digest
    #    must equal the digest PyPI reported for that name+version.  A
    #    mismatch means the file is not what the index metadata described;
    #    nothing is recorded and the manifest is not written.
    artifacts: dict[str, dict] = {}
    pins: dict[str, dict] = {}
    for f in sorted(dest.iterdir()):
        if not f.is_file() or f.is_symlink() or f.name == "manifest.json":
            continue
        m = _FILENAME_RE.match(f.name)
        if not m:
            print(f"warning: skipping unrecognized wheelhouse file: {f.name}")
            continue
        name, ver = _norm(m.group("name")), m.group("ver")
        local = _sha256(f)
        recorded = pypi_hashes.get((name, ver))
        if recorded is None:
            raise SystemExit(
                f"error: {f.name} is not in the resolved closure; wheelhouse not built")
        if local != recorded:
            raise SystemExit(
                f"error: digest mismatch for {f.name}\n"
                f"  index metadata {recorded}\n  local file     {local}\n"
                "refusing to record it - the artifact is not what the index described")
        artifacts[f.name] = {"name": name, "version": ver, "sha256": local}
        entry = pins.setdefault(name, {"version": ver, "hashes": set()})
        if entry["version"] != ver:
            raise SystemExit(
                f"error: wheelhouse holds two versions of {name} "
                f"({entry['version']}, {ver}); the hashed lock needs exactly one")
        entry["hashes"].add(local)

    missing = sorted(
        _norm(n) for n in map(_norm, _load_constraint_pins(constraints))
        if _norm(n) not in pins)
    if missing:
        raise SystemExit(
            "error: constraints pins missing from the wheelhouse: "
            + ", ".join(missing))

    # 4. Write the manifest and the hashed requirements file.
    manifest = {
        "schema": MANIFEST_SCHEMA,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "constraints": str(constraints.name),
        "artifacts": dict(sorted(artifacts.items())),
    }
    try:
        (dest / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except OSError as exc:
        raise SystemExit(f"error: cannot write {dest / 'manifest.json'}: {exc}") from exc

    lines = [
        "# Hash-validated dependency lock (high-assurance install surface).",
        "#",
        "# Every pin from the constraints.txt closure carries the SHA-256 of the exact",
        "# artifact it was resolved to, so `pip install --require-hashes` refuses a",
        "# same-version republish, a mirror swap, or any other artifact substitution",
        "# that a name==version lock still accepts. This file is ADDITIONAL to",
        "# constraints.txt (which stays the documented, resolution-shaped lock) and",
        "# must carry the identical name==version pin set -",
        "# tests/test_wheelhouse.py fails when the two drift apart.",
        "#",
        "# Regeneration (networked, monthly with the lock regeneration - RUNBOOK,",
        '# "Monthly dependency review"):',
        "#   python scripts/build_wheelhouse.py build --dest wheelhouse",
        "# which downloads the pinned closure, cross-checks every artifact digest",
        "# against the index-reported hash, and rewrites this file plus",
        "# wheelhouse/manifest.json.",
        "#",
        "# Offline install (no network, every artifact digest-verified):",
        "#   pip install --no-index --find-links wheelhouse/ \\",
        "#       --require-hashes -r requirements-hashes.txt",
        "#",
        "# Scope note: the recorded hashes cover the artifact set the generating",
        "# environment resolved (its CPython version and platform); regenerate with",
        "# the same command for another interpreter/platform class.",
        f"# Generated {manifest['generated_at']} from {constraints.name}.",
    ]
    for name in sorted(pins):
        hashes = " ".join(f"--hash=sha256:{h}" for h in sorted(pins[name]["hashes"]))
        lines.append(f"{name}=={pins[name]['version']} {hashes}")
    try:
        hashes_out.parent.mkdir(parents=True, exist_ok=True)
        hashes_out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    except OSError as exc:
        raise SystemExit(f"error: cannot write {hashes_out}: {exc}") from exc

    try:
        in_wheelhouse = hashes_out.resolve().parent == dest.resolve()
    except OSError:
        in_wheelhouse = False
    if in_wheelhouse:
        print(f"warning: the hashed lock lives inside the wheelhouse ({hashes_out}); "
              f"`verify` refuses a directory holding any non-artifact file - keep "
              f"{hashes_out.name} outside {dest} (the default is the repository root)")
    print(f"built wheelhouse: {len(artifacts)} artifact(s) in {dest}")
    print(f"wrote {hashes_out} ({len(pins)} hashed pins)")
    print("offline install:")
    print(f"  pip install --no-index --find-links {dest}/ "
          f"--require-hashes -r {hashes_out}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Verify a wheelhouse against the hashed lock; fully offline."""
    pins = _load_hashed(args.hashes)
    constraint_pins = _load_constraint_pins(args.constraints)

    # Parity first: the hashed surface must name exactly the constraints
    # closure.  Either side drifting means an install path exists that the
    # hashed lock does not cover (or hashes artifacts that are no longer
    # pinned) - both are failures, never warnings.
    problems: list[str] = []
    for name, ver in sorted(constraint_pins.items()):
        if name not in pins:
            problems.append(f"{name}=={ver}: pinned in {args.constraints.name} "
                            f"but absent from {args.hashes.name}")
        elif pins[name]["version"] != ver:
            problems.append(f"{name}: {args.hashes.name} hashes {pins[name]['version']} "
                            f"but {args.constraints.name} pins {ver}")
    for name, entry in sorted(pins.items()):
        if name not in constraint_pins:
            problems.append(f"{name}=={entry['version']}: hashed in {args.hashes.name} "
                            f"but not pinned in {args.constraints.name}")
    if problems:
        for p in problems:
            print(f"DRIFT {p}")
        print(f"error: hashed lock and {args.constraints.name} disagree; "
              "regenerate both (RUNBOOK: monthly dependency review)")
        return 1

    digests = _wheelhouse_digests(args.wheelhouse)
    by_digest = {h: fname for fname, h in digests.items()}

    # The manifest, when present, must agree with the hashed file surface:
    # it is the build-time record of what the wheelhouse was generated from.
    manifest_path = args.wheelhouse / "manifest.json"
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: manifest {manifest_path} unreadable: {exc}")
            return 1
        if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
            print(f"error: manifest {manifest_path} has an unknown schema; rebuild the wheelhouse")
            return 1
        recorded = manifest.get("artifacts")
        if not isinstance(recorded, dict):
            print(f"error: manifest {manifest_path} carries no artifacts table")
            return 1
        for fname, meta in sorted(recorded.items()):
            if not isinstance(meta, dict) or not re.fullmatch(
                    r"[0-9a-f]{64}", str(meta.get("sha256") or "")):
                print(f"error: manifest entry {fname!r} carries no usable sha256")
                return 1
            if digests.get(str(fname)) != meta.get("sha256"):
                print(f"error: manifest digest for {fname!r} does not match the wheelhouse file")
                return 1

    # Every recorded hash must name exactly one file in the wheelhouse, and
    # every file must be a recorded hash: a tampered artifact fails as an
    # unknown file plus a missing hash, a truncated wheelhouse fails as a
    # missing hash, and an smuggled-in extra artifact fails as unknown.
    failures: list[str] = []
    for name in sorted(pins):
        for h in sorted(pins[name]["hashes"]):
            if h not in by_digest:
                failures.append(f"{name}=={pins[name]['version']}: "
                                f"no artifact with sha256:{h} in {args.wheelhouse}")
    known = {h for entry in pins.values() for h in entry["hashes"]}
    for fname, h in sorted(digests.items()):
        if fname == "manifest.json":
            continue
        if h not in known:
            failures.append(f"{fname}: file in {args.wheelhouse} matches no recorded hash "
                            "(unknown or tampered artifact)")
    if failures:
        for f in failures:
            print(f"FAIL {f}")
        print("error: wheelhouse does not match the hashed lock; "
              "rebuild it (python scripts/build_wheelhouse.py build)")
        return 1

    artifact_files = sum(1 for fname in digests if fname != "manifest.json")
    print(f"verified {args.wheelhouse}: {len(pins)} hashed pin(s), "
          f"{artifact_files} artifact file(s), all digests match")
    return 0


def _configure_project_tmp() -> None:
    """Delegate to the shared bootstrap helper (see ``scripts/_project_tmp.py``)."""
    _scripts_dir = str(Path(__file__).resolve().parent)
    if _scripts_dir not in sys.path:
        sys.path.insert(0, _scripts_dir)
    from _project_tmp import configure_project_tmp

    configure_project_tmp(ROOT)


def main(argv: list[str] | None = None) -> int:
    _configure_project_tmp()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser(
        "build", help="download the pinned closure and emit the hashed lock (networked)")
    p_build.add_argument("--dest", type=Path, default=DEFAULT_WHEELHOUSE,
                         help="wheelhouse directory (default: <repo>/wheelhouse)")
    p_build.add_argument("--requirements", nargs="+",
                         default=["requirements.txt", "requirements-dev.txt"],
                         help="requirement files to resolve (default: the venv mirror)")
    p_build.add_argument("--constraints", type=Path, default=DEFAULT_CONSTRAINTS,
                         help="constraints file pinning the closure (default: constraints.txt)")
    p_build.add_argument("--index-url", default=None,
                         help="explicit PyPI-compatible index (HTTPS only)")
    p_build.add_argument("--hashes-out", type=Path, default=DEFAULT_HASHES,
                         help="where to write the hashed requirements file")
    p_build.add_argument("--quiet", action="store_true", help="quiet pip download output")

    p_verify = sub.add_parser(
        "verify", help="verify a wheelhouse against the hashed lock (offline)")
    p_verify.add_argument("--wheelhouse", type=Path, default=DEFAULT_WHEELHOUSE,
                          help="wheelhouse directory to verify (default: <repo>/wheelhouse)")
    p_verify.add_argument("--hashes", type=Path, default=DEFAULT_HASHES,
                          help="hashed requirements file (default: requirements-hashes.txt)")
    p_verify.add_argument("--constraints", type=Path, default=DEFAULT_CONSTRAINTS,
                          help="constraints file the hashed pins must mirror")

    args = parser.parse_args(argv)
    if args.cmd == "build":
        return cmd_build(args)
    return cmd_verify(args)


if __name__ == "__main__":
    sys.exit(main())
