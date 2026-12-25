"""Tests for the dependency-pin parity check (scripts/check_dep_pins.py).

The four top-level pin surfaces (pyproject.toml dependencies + test/dev
extras, requirements.txt, requirements-dev.txt, requirements-hashes.txt)
are mirrored by hand, so nothing but a mechanical check keeps them in step:
these tests pin the shipped repository as clean, and every drift mode the
check must catch — a pin missing from one surface, a version bump applied
to one surface only, a duplicate pin, a hashed lock line that lost its
digest, a non-``==`` requirement — on synthetic trees.  Everything runs
offline; no network, no pip, no venv required (the script is stdlib-only).
"""
from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT), str(ROOT / "audit")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts import check_dep_pins as CDP  # noqa: E402


def _run_main(args: list[str]) -> tuple[int, str, str]:
    """Run the checker's main() capturing stdout/stderr; return (code, out, err)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = CDP.main(args)
    return code, out.getvalue(), err.getvalue()


# A minimal but complete pin surface: requirements.txt mirrors [project]
# dependencies exactly, requirements-dev.txt is a subset of the dev extra
# (which deliberately pins pytest's transitives the file omits), and the
# hashed lock carries every pin of all four surfaces with a digest.
_SYNTH_HASH = "a" * 64


def _synth_hashes(pins: list[tuple[str, str]]) -> str:
    return "".join(f"{name}=={ver} --hash=sha256:{_SYNTH_HASH}\n" for name, ver in pins)


_SYNTH_PYPROJECT = (
    '[project]\n'
    'name = "synth"\n'
    'dependencies = [\n'
    '    "alpha==1.0.0",\n'
    '    "beta-pkg==2.1",\n'
    ']\n'
    '\n'
    '[project.optional-dependencies]\n'
    'test = [\n'
    '    "iniconfig==2.3.1",\n'
    '    "pytest==9.2.0",\n'
    ']\n'
    'dev = [\n'
    '    "coverage==7.18.0",\n'
    '    "iniconfig==2.3.1",\n'
    '    "mypy==1.18.2",\n'
    '    "pytest==9.2.0",\n'
    ']\n'
)
_SYNTH_REQ = "alpha==1.0.0\nbeta-pkg==2.1\n"
_SYNTH_REQ_DEV = "coverage==7.18.0\nmypy==1.18.2\n"
_SYNTH_HASHES = _synth_hashes([
    ("alpha", "1.0.0"), ("beta-pkg", "2.1"), ("coverage", "7.18.0"),
    ("iniconfig", "2.3.1"), ("mypy", "1.18.2"), ("pytest", "9.2.0"),
])


class _SyntheticRootBase(unittest.TestCase):
    """Base fixture: a repository root whose four pin files are overridable."""

    def make_root(self, **overrides: str | None) -> Path:
        """Write the synthetic pin files; override any file, or drop it (None)."""
        files = {
            "pyproject.toml": overrides.get("pyproject", _SYNTH_PYPROJECT),
            "requirements.txt": overrides.get("requirements", _SYNTH_REQ),
            "requirements-dev.txt": overrides.get("requirements_dev", _SYNTH_REQ_DEV),
            "requirements-hashes.txt": overrides.get("hashes", _SYNTH_HASHES),
        }
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for name, text in files.items():
            if text is not None:
                (root / name).write_text(text, encoding="utf-8")
        return root

    def check(self, root: Path) -> tuple[int, str, str]:
        return _run_main(["--root", str(root)])


class TestShippedRepository(unittest.TestCase):
    """The committed pin surfaces must pass the parity check."""

    def test_shipped_pins_are_synchronized(self):
        code, out, err = _run_main([])
        self.assertEqual(code, 0, f"unexpected drift in the shipped pins:\n{err}")
        self.assertIn("OK", out)


class TestCleanSyntheticTree(_SyntheticRootBase):
    """The synthetic baseline is consistent, so it must exit 0."""

    def test_consistent_tree_passes(self):
        code, out, err = self.check(self.make_root())
        self.assertEqual(code, 0, f"unexpected drift:\n{err}")
        self.assertIn("OK", out)

    def test_name_normalization_equates_the_pypi_spellings(self):
        # pip-name case and the -/_/. runs differ between the generated
        # surfaces in the real repo (prompt_toolkit vs prompt-toolkit,
        # Pygments vs pygments); PEP 503 normalization must equate them.
        req = "Alpha==1.0.0\nbeta_pkg==2.1\n"
        hashes = _synth_hashes([
            ("alpha", "1.0.0"), ("beta-pkg", "2.1"), ("coverage", "7.18.0"),
            ("iniconfig", "2.3.1"), ("mypy", "1.18.2"), ("pytest", "9.2.0"),
        ])
        code, _out, err = self.check(self.make_root(requirements=req, hashes=hashes))
        self.assertEqual(code, 0, f"spelling-only differences must not drift:\n{err}")

    def test_markers_extras_and_comments_do_not_confuse_the_parser(self):
        req = (
            "# comment\n"
            "alpha==1.0.0  # inline note\n"
            "beta-pkg[extra]==2.1 ; python_version < '4'\n"
            "\n"
        )
        code, _out, err = self.check(self.make_root(requirements=req))
        self.assertEqual(code, 0, f"decorated-but-pinned lines must parse:\n{err}")


class TestDriftIsCaught(_SyntheticRootBase):
    """Every drift mode must fail with a named, actionable diff."""

    def test_missing_pin_is_caught(self):
        code, _out, err = self.check(self.make_root(requirements="alpha==1.0.0\n"))
        self.assertEqual(code, 1)
        self.assertIn("beta-pkg==2.1", err)
        self.assertIn("pyproject.toml [project] dependencies pins beta-pkg==2.1 "
                      "but requirements.txt does not", err)

    def test_extra_pin_is_caught(self):
        code, _out, err = self.check(
            self.make_root(requirements="alpha==1.0.0\nbeta-pkg==2.1\ndelta==4.0\n"))
        self.assertEqual(code, 1)
        self.assertIn("requirements.txt pins delta==4.0", err)

    def test_version_mismatch_is_caught(self):
        code, _out, err = self.check(
            self.make_root(requirements="alpha==1.0.0\nbeta-pkg==2.2\n"))
        self.assertEqual(code, 1)
        self.assertIn("version drift for beta-pkg", err)
        self.assertIn("requirements.txt pins 2.2", err)
        self.assertIn("pyproject.toml [project] dependencies pins 2.1", err)

    def test_requirements_dev_missing_from_dev_extra_is_caught(self):
        pyproject = _SYNTH_PYPROJECT.replace('    "mypy==1.18.2",\n', "")
        code, _out, err = self.check(self.make_root(pyproject=pyproject))
        self.assertEqual(code, 1)
        self.assertIn("requirements-dev.txt pins mypy==1.18.2", err)
        self.assertIn("pyproject.toml dev extra does not", err)

    def test_requirements_dev_version_mismatch_is_caught(self):
        code, _out, err = self.check(
            self.make_root(requirements_dev="coverage==7.18.0\nmypy==1.19.0\n"))
        self.assertEqual(code, 1)
        self.assertIn("version drift for mypy", err)

    def test_test_extra_drifting_from_dev_extra_is_caught(self):
        # test ⊆ dev with identical versions: a pytest bump applied to the
        # test extra but not the dev extra is drift the next install would
        # resolve differently depending on which extra was requested.
        pyproject = _SYNTH_PYPROJECT.replace(
            'test = [\n    "iniconfig==2.3.1",\n    "pytest==9.2.0",\n]',
            'test = [\n    "iniconfig==2.3.1",\n    "pytest==9.9.0",\n]')
        code, _out, err = self.check(self.make_root(pyproject=pyproject))
        self.assertEqual(code, 1)
        self.assertIn("version drift for pytest", err)
        self.assertIn("test extra", err)
        self.assertIn("dev extra", err)

    def test_hashed_lock_missing_pin_is_caught(self):
        hashes = _SYNTH_HASHES.replace("alpha==1.0.0 --hash=sha256:" + _SYNTH_HASH + "\n", "")
        code, _out, err = self.check(self.make_root(hashes=hashes))
        self.assertEqual(code, 1)
        self.assertIn("requirements-hashes.txt lacks alpha==1.0.0", err)

    def test_hashed_lock_version_mismatch_is_caught(self):
        hashes = _SYNTH_HASHES.replace("mypy==1.18.2", "mypy==1.19.0")
        code, _out, err = self.check(self.make_root(hashes=hashes))
        self.assertEqual(code, 1)
        self.assertIn("version drift for mypy", err)
        self.assertIn("requirements-hashes.txt pins 1.19.0", err)

    def test_duplicate_pin_is_caught(self):
        # A duplicated requirement silently resolves to whichever entry pip
        # meets last, masking the other version; the checker must refuse it.
        code, _out, err = self.check(
            self.make_root(requirements="alpha==1.0.0\nbeta-pkg==2.1\nbeta-pkg==2.2\n"))
        self.assertEqual(code, 1)
        self.assertIn("duplicate pin", err)
        self.assertIn("beta-pkg", err)

    def test_duplicate_pin_across_equivalent_spellings_is_caught(self):
        code, _out, err = self.check(
            self.make_root(requirements="alpha==1.0.0\nbeta-pkg==2.1\nBeta_Pkg==2.2\n"))
        self.assertEqual(code, 1)
        self.assertIn("duplicate pin", err)

    def test_non_exact_pin_is_caught(self):
        code, _out, err = self.check(
            self.make_root(requirements="alpha==1.0.0\nbeta-pkg>=2.1\n"))
        self.assertEqual(code, 1)
        self.assertIn("not an exact 'name==version' pin", err)

    def test_hashed_pin_losing_its_digest_is_caught(self):
        hashes = _SYNTH_HASHES.replace(
            "alpha==1.0.0 --hash=sha256:" + _SYNTH_HASH,
            "alpha==1.0.0")
        code, _out, err = self.check(self.make_root(hashes=hashes))
        self.assertEqual(code, 1)
        self.assertIn("carries no --hash=sha256 digest", err)

    def test_pyproject_requirement_without_pin_is_caught(self):
        pyproject = _SYNTH_PYPROJECT.replace('"alpha==1.0.0",', '"alpha>=1.0.0",')
        code, _out, err = self.check(self.make_root(pyproject=pyproject))
        self.assertEqual(code, 1)
        self.assertIn("not an exact 'name==version' pin", err)
        self.assertIn("pyproject.toml dependencies", err)


class TestUnusableInput(_SyntheticRootBase):
    """A missing or empty surface is unusable input, not drift (exit 2)."""

    def test_missing_file_exits_2(self):
        code, _out, err = self.check(self.make_root(requirements=None))
        self.assertEqual(code, 2)
        self.assertIn("requirements.txt", err)

    def test_empty_pin_surface_exits_2(self):
        code, _out, err = self.check(self.make_root(requirements="# nothing\n"))
        self.assertEqual(code, 2)
        self.assertIn("no dependency pins found", err)

    def test_unparsable_pyproject_exits_2(self):
        code, _out, err = self.check(self.make_root(pyproject="not [valid toml"))
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)


if __name__ == "__main__":
    unittest.main()
