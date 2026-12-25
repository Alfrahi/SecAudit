#!/usr/bin/env python3
"""Check exact dependency-pin synchronization across the top-level pin surfaces.

The repository keeps its dependency pins duplicated on purpose: the pins are
mirrored by hand between ``pyproject.toml`` and the ``requirements*.txt``
files (Dependabot bumps only the requirement files, so a merged update PR
must carry the matching ``pyproject.toml`` bump in the same change), and the
hashed offline lock ``requirements-hashes.txt`` must carry every top-level
pin at the identical version.  A bump that lands on one surface without the
others drifts silently: CI installs through ``-c constraints.txt`` so the
lock wins, while a different version is what the edited surface now declares.

The gate asserted here (and in CI, right after the config-defaults drift
step) is:

* ``requirements.txt`` and the ``[project] dependencies`` list pin exactly
  the same distributions at exactly the same versions (both directions);
* every ``requirements-dev.txt`` pin appears in the ``dev`` extra with the
  identical version (the extra deliberately pins pytest's transitives the
  requirements file omits, so it is a subset check, not equality);
* every ``test``-extra pin appears in the ``dev`` extra with the identical
  version, and any distribution named in more than one pyproject list
  carries one identical version everywhere;
* every pin from all four surfaces appears in ``requirements-hashes.txt``
  with the identical version, and each hashed pin still carries at least
  one ``--hash=sha256:`` digest (a hand-edited lock that lost its hashes
  would install unverified);
* no surface lists the same distribution twice — a duplicate pin masks
  which version the installer resolves.

``constraints.txt`` is deliberately out of scope here: its parity with
``requirements-hashes.txt`` is the ``tests/test_wheelhouse.py`` contract,
and its top-level-pin parity is pinned by
``tests/test_lint_config.py::TestSupplyChainMeta``.  The same tests keep
``requirements-pip-audit.txt`` out of scope — it pins the CI scanner
environment, not the project venv.

Everything is stdlib-only (``tomllib`` needs Python >= 3.11, the documented
floor), so the check runs anywhere the suite runs, before any venv exists.

Exit status: 0 clean, 1 drift found, 2 unusable input.
"""
from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# PEP 503 name normalization: case-insensitive, runs of -, _ and . collapse
# to a single dash.  Without it, ``prompt_toolkit`` (pyproject.toml,
# constraints.txt) and ``prompt-toolkit`` (requirements-hashes.txt) read as
# two distributions and every comparison false-positives.
_NAME_NORMALIZE_RE = re.compile(r"[-_.]+")

# ``name`` / ``name[extras]`` followed by an exact ``==version`` pin, after a
# PEP 508 environment marker has been stripped.  Version is compared
# verbatim: the mirrored files are generated in pairs, so even a spelling
# difference that PEP 440 would call equal is worth surfacing as drift.
_PIN_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?:\[[^\]]*\])?"
    r"\s*==\s*(?P<version>.+?)\s*$"
)

# One 64-hex sha256 digest on a hashed-lock pin line.
_SHA256_RE = re.compile(r"--hash=sha256:([0-9a-f]{64})\b")


def _norm(name: str) -> str:
    """PEP 503-normalize a distribution name for cross-file comparison."""
    return _NAME_NORMALIZE_RE.sub("-", name).lower()


def _split_requirement(raw: str) -> tuple[str, str] | None:
    """Split one requirement string into ``(name, version)``.

    Returns ``None`` when the entry is not an exact ``==`` pin.  Environment
    markers, extras and surrounding parentheses/quotes are tolerated and
    stripped; the bare name is what gets compared.
    """
    text = raw.split(";", 1)[0].strip()
    if text.startswith("(") and text.endswith(")"):
        text = text[1:-1].strip()
    match = _PIN_RE.match(text)
    if match is None:
        return None
    return match.group("name"), match.group("version").strip().strip("'\"")


class _Unusable(Exception):
    """Raised when a pin surface is missing or unreadable (exit status 2)."""


def _read_lines(path: Path) -> list[str]:
    """Read ``path`` and return its comment-stripped, backslash-joined lines.

    Trailing-backslash continuations are joined first (pip's own line
    continuation), then inline ``#`` comments are stripped.  Blank and
    whitespace-only lines are dropped.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise _Unusable(f"cannot read {path}: {exc}") from exc
    text = text.replace("\\\n", " ")
    out: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def _add_pin(
    pins: dict[str, tuple[str, str]],
    label: str,
    name: str,
    version: str,
    issues: list[str],
) -> None:
    """Record one parsed pin, flagging a redefinition of the same name.

    pip resolves a duplicated requirement to whichever entry it meets last,
    so a duplicate silently hides the other version from every reader of
    the file; drift must surface here instead.
    """
    key = _norm(name)
    if key in pins:
        issues.append(
            f"{label}: duplicate pin for {name!r} "
            f"({pins[key][1]} and {version} both listed)"
        )
        return
    pins[key] = (name, version)


def _parse_requirements(path: Path, label: str, issues: list[str]) -> dict[str, tuple[str, str]]:
    """Parse a plain pin list (requirements.txt / requirements-dev.txt).

    Every non-comment line must be an exact ``name==version`` pin: the mirror
    contract has no room for range specifiers, editable installs or options,
    which would resolve differently per environment and defeat the lock.
    """
    pins: dict[str, tuple[str, str]] = {}
    for line in _read_lines(path):
        parsed = _split_requirement(line)
        if parsed is None:
            issues.append(
                f"{label}: not an exact 'name==version' pin: {line!r} — "
                "this surface must stay a plain pin list"
            )
            continue
        _add_pin(pins, label, parsed[0], parsed[1], issues)
    return pins


def _parse_pyproject(path: Path, issues: list[str]) -> dict[str, dict[str, tuple[str, str]]]:
    """Parse the three mirrored lists out of ``[project]`` in pyproject.toml.

    Returns ``{"dependencies": …, "test": …, "dev": …}``; an absent
    ``[project.optional-dependencies]`` table parses as two empty lists (a
    valid, if unusual, configuration).
    """
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise _Unusable(f"cannot read {path}: {exc}") from exc
    project = doc.get("project")
    if not isinstance(project, dict):
        raise _Unusable(f"{path}: no [project] table")
    lists: dict[str, dict[str, tuple[str, str]]] = {}
    extras = project.get("optional-dependencies")
    extras = extras if isinstance(extras, dict) else {}
    for key, entries in (
        ("dependencies", project.get("dependencies", [])),
        ("test", extras.get("test", [])),
        ("dev", extras.get("dev", [])),
    ):
        pins: dict[str, tuple[str, str]] = {}
        label = f"pyproject.toml {key}"
        for raw in entries:
            if not isinstance(raw, str):
                issues.append(f"{label}: non-string requirement entry {raw!r}")
                continue
            parsed = _split_requirement(raw)
            if parsed is None:
                issues.append(
                    f"{label}: requirement {raw!r} is not an exact "
                    "'name==version' pin — the mirror contract pins every "
                    "entry exactly"
                )
                continue
            _add_pin(pins, label, parsed[0], parsed[1], issues)
        lists[key] = pins
    return lists


def _parse_hashes(path: Path, issues: list[str]) -> dict[str, tuple[str, str]]:
    """Parse the hashed lock: ``name==version --hash=sha256:<64 hex> …``.

    Only the name/version half feeds the parity checks; the digest half is
    verified for presence so a hand-edited lock cannot silently drop the
    artifact binding (full digest verification against a wheelhouse is the
    offline verifier's job, not this script's).
    """
    pins: dict[str, tuple[str, str]] = {}
    for line in _read_lines(path):
        req_part = line.split("--hash=", 1)[0].strip()
        parsed = _split_requirement(req_part)
        if parsed is None:
            issues.append(
                f"{path.name}: not an exact 'name==version' pin: {line!r}"
            )
            continue
        if _SHA256_RE.search(line) is None:
            issues.append(
                f"{path.name}: pin {parsed[0]}=={parsed[1]} carries no "
                "--hash=sha256 digest — it would install unverified"
            )
        _add_pin(pins, path.name, parsed[0], parsed[1], issues)
    return pins


def _load_surfaces(root: Path, issues: list[str]) -> dict[str, object]:
    """Load every pin surface; hard failures (exit 2) abort here."""
    pyproject = _parse_pyproject(root / "pyproject.toml", issues)
    surfaces: dict[str, object] = dict(pyproject)
    for path, key in (
        (root / "requirements.txt", "requirements"),
        (root / "requirements-dev.txt", "requirements-dev"),
        (root / "requirements-hashes.txt", "hashes"),
    ):
        if key == "hashes":
            pins = _parse_hashes(path, issues)
        else:
            pins = _parse_requirements(path, path.name, issues)
        if not pins:
            raise _Unusable(f"{path}: no dependency pins found")
        surfaces[key] = pins
    return surfaces


def _check_exact(
    got: dict[str, tuple[str, str]],
    want: dict[str, tuple[str, str]],
    got_label: str,
    want_label: str,
    fix_hint: str,
    issues: list[str],
) -> None:
    """Flag every missing, extra or version-mismatched pin between two surfaces.

    Used where the mirror contract is *equality*: both directions are
    inspected, so a pin dropped from either side is drift.
    """
    for key in sorted(set(got) - set(want)):
        name, version = got[key]
        issues.append(f"{got_label} pins {name}=={version} but {want_label} does not — {fix_hint}")
    for key in sorted(set(want) - set(got)):
        name, version = want[key]
        issues.append(f"{want_label} pins {name}=={version} but {got_label} does not — {fix_hint}")
    for key in sorted(set(got) & set(want)):
        if got[key][1] != want[key][1]:
            issues.append(
                f"version drift for {got[key][0]}: {got_label} pins "
                f"{got[key][1]}, {want_label} pins {want[key][1]} — {fix_hint}"
            )


def _check_subset(
    got: dict[str, tuple[str, str]],
    want: dict[str, tuple[str, str]],
    got_label: str,
    want_label: str,
    fix_hint: str,
    issues: list[str],
) -> None:
    """Flag pins of ``got`` that ``want`` lacks or holds at another version.

    Used where the mirror contract is a *subset* (requirements-dev.txt and
    the test extra deliberately omit pins the dev extra carries), so only
    the missing/mismatched direction is drift.
    """
    for key in sorted(set(got) - set(want)):
        name, version = got[key]
        issues.append(f"{got_label} pins {name}=={version} but {want_label} does not — {fix_hint}")
    for key in sorted(set(got) & set(want)):
        if got[key][1] != want[key][1]:
            issues.append(
                f"version drift for {got[key][0]}: {got_label} pins "
                f"{got[key][1]}, {want_label} pins {want[key][1]} — {fix_hint}"
            )


def _check_pyproject_internal(
    lists: dict[str, dict[str, tuple[str, str]]], issues: list[str]
) -> None:
    """Require one identical version per distribution across pyproject lists.

    The extras exist to pin the same versions as the core dependencies (and
    each other); a bump applied to one list but not the others would make
    the chosen version depend on which extra an install requested.
    """
    owners: dict[str, list[tuple[str, str, str]]] = {}
    for label, pins in lists.items():
        for key, (name, version) in pins.items():
            owners.setdefault(key, []).append((label, name, version))
    for key in sorted(owners):
        entries = owners[key]
        versions = {version for _label, _name, version in entries}
        if len(versions) > 1:
            detail = ", ".join(f"{label} pins {version}" for label, _name, version in entries)
            issues.append(
                f"pyproject.toml pins conflicting versions for {entries[0][1]}: "
                f"{detail} — every list naming the distribution must pin one "
                "identical version"
            )


def _check_parity(surfaces: dict[str, object]) -> list[str]:
    """Run every mirror rule; return one human-readable issue per drift."""
    deps = surfaces["dependencies"]
    test = surfaces["test"]
    dev = surfaces["dev"]
    req = surfaces["requirements"]
    req_dev = surfaces["requirements-dev"]
    hashes = surfaces["hashes"]
    issues: list[str] = []

    _check_exact(
        req, deps,
        "requirements.txt", "pyproject.toml [project] dependencies",
        "a Dependabot bump must carry the matching pyproject.toml bump in "
        "the same change (the pin sets mirror the venv by hand)",
        issues,
    )
    _check_subset(
        req_dev, dev,
        "requirements-dev.txt", "pyproject.toml dev extra",
        "a Dependabot bump must carry the matching pyproject.toml bump in "
        "the same change (the pin sets mirror the venv by hand)",
        issues,
    )
    _check_subset(
        test, dev,
        "pyproject.toml test extra", "pyproject.toml dev extra",
        "keep the test extra's pins aligned with the dev extra it is "
        "installed alongside",
        issues,
    )
    _check_pyproject_internal(
        {"dependencies": deps, "test": test, "dev": dev}, issues
    )

    # The hashed offline lock is a superset of the top-level pins (it also
    # carries the resolved transitives), so every pin from the four surfaces
    # must reappear in it at the identical version — otherwise the
    # --require-hashes install path resolves a different closure than the
    # documented one.
    top_level: dict[str, list[tuple[str, str, str]]] = {}
    for label, pins in (
        ("requirements.txt", req),
        ("requirements-dev.txt", req_dev),
        ("pyproject.toml dependencies", deps),
        ("pyproject.toml test extra", test),
        ("pyproject.toml dev extra", dev),
    ):
        for key, (name, version) in pins.items():
            top_level.setdefault(key, []).append((label, name, version))
    for key in sorted(top_level):
        label, name, version = top_level[key][0]
        if key not in hashes:
            issues.append(
                f"requirements-hashes.txt lacks {name}=={version} (pinned by "
                f"{label}) — regenerate the hashed lock together with the pin "
                "files (RUNBOOK: monthly dependency review)"
            )
        elif hashes[key][1] != version:
            issues.append(
                f"version drift for {name}: {label} pins "
                f"{version}, requirements-hashes.txt pins "
                f"{hashes[key][1]} — regenerate the hashed lock together "
                "with the pin files (RUNBOOK: monthly dependency review)"
            )
    return issues


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check dependency-pin synchronization across pyproject.toml, "
        "requirements.txt, requirements-dev.txt and requirements-hashes.txt."
    )
    parser.add_argument(
        "--root",
        default=str(ROOT),
        help="repository root holding the pin files (default: this checkout)",
    )
    args = parser.parse_args(argv)

    root = Path(args.root)
    issues: list[str] = []
    try:
        surfaces = _load_surfaces(root, issues)
    except _Unusable as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    issues.extend(_check_parity(surfaces))
    if issues:
        for issue in issues:
            print(f"ERROR: {issue}", file=sys.stderr)
        print(
            f"\n{len(issues)} dependency-pin drift issue(s) across the "
            "pyproject.toml / requirements*.txt surfaces.",
            file=sys.stderr,
        )
        return 1
    print(
        "OK: dependency pins are synchronized across pyproject.toml, "
        "requirements.txt, requirements-dev.txt and requirements-hashes.txt "
        f"({len(surfaces['hashes'])} hashed closure pin(s))."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
