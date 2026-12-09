"""Tests for the lint and type-check gate (F6).

The repo had no ruff/mypy configuration and no CI job for either, so nothing
verified the ~72% of type hints that exist or caught undefined names. These
tests pin the gate: the rule set stays conservative, every exemption is
load-bearing (lifting it must produce real findings), the CI job runs both
tools, and the tree is actually clean.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT), str(ROOT / "audit")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

PYPROJECT = ROOT / "pyproject.toml"
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
REQUIREMENTS_DEV = ROOT / "requirements-dev.txt"
GITIGNORE = ROOT / ".gitignore"
CORE_FILES = (
    "audit/lib/schema.py",
    "audit/lib/plugins/runner.py",
    "audit/lib/correlate.py",
)


def _load() -> dict:
    return tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))


def _tool(name: str) -> list[str] | None:
    """Resolve a lint tool: the project venv first, then ``PATH``.

    Both tools are optional for running the *suite* (they gate the tree, not
    the audit), so a caller must resolve before invoking and skip when neither
    location has the binary - a bare ``"ruff"`` on ``PATH`` alone misses the
    common ``.venv/bin/python -m pytest`` case without an activated venv.
    """
    venv_bin = ROOT / ".venv" / "bin" / name
    if venv_bin.exists():
        return [str(venv_bin)]
    found = shutil.which(name)
    return [found] if found else None


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=600)


class TestRuffConfiguration(unittest.TestCase):
    """The rule selection, its exclusions, and why each one exists."""

    # These tests invoke ruff to prove each exemption is load-bearing, so they
    # need the binary the same way the live gates below do.
    @classmethod
    def setUpClass(cls):
        cls.ruff_bin = _tool("ruff")

    def setUp(self):
        if self.ruff_bin is None:
            self.skipTest("ruff not installed")
        cfg = _load()
        self.ruff = cfg["tool"]["ruff"]
        self.lint = self.ruff["lint"]
        self.ignores = self.lint["extend-per-file-ignores"]

    def test_selects_only_the_conservative_core(self):
        # E4/E7/E9 + F + W: undefined names, unused imports and variables,
        # shadowed stdlib redefinitions, ambiguous `l`/`O`/`I` names, trailing
        # whitespace. Adding a rule code here is a deliberate widening.
        self.assertEqual(self.lint["select"], ["E4", "E7", "E9", "F", "W"])

    def test_line_length_stays_deferred_with_a_reason(self):
        # The tree has no line-length discipline; E501 alone reports thousands,
        # so it is deferred rather than exempted.
        self.assertIn("E501", self.lint["ignore"])
        self.assertNotIn("E501", self.lint["select"])

    def test_the_ghidra_jython_scripts_are_excluded_because_a_host_injects_names(self):
        self.assertIn("audit/plugins/ghidra/scripts", self.ruff["extend-exclude"])
        # Non-vacuity: unexcluded, that script reports undefined names (Ghidra
        # injects them at runtime, so the exclusion is not cosmetic).
        r = _run([*self.ruff_bin, "check", "--isolated", "--select", "F821",
                  "audit/plugins/ghidra/scripts/SecAuditExports.py"])
        self.assertIn("Undefined name", r.stdout)

    def test_the_plugins_facade_is_exempt_from_unused_import(self):
        # lib/plugins/__init__.py re-exports the runner surface the way
        # lib/common/__init__.py does; trimming it is separate work.
        self.assertIn("audit/lib/plugins/__init__.py", self.ignores)
        self.assertIn("F401", self.ignores["audit/lib/plugins/__init__.py"])
        r = _run([*self.ruff_bin, "check", "--isolated", "--select", "F401",
                  "audit/lib/plugins/__init__.py"])
        self.assertIn("imported but unused", r.stdout)

    def test_the_scripts_and_tests_bootstrap_is_exempt_from_import_placement(self):
        # Both trees put sys.path bootstrap code above their imports, so the
        # imports are necessarily below top-level code.
        for pattern in ("scripts/*.py", "tests/*.py"):
            self.assertIn("E402", self.ignores[pattern])
        r = _run([*self.ruff_bin, "check", "--isolated", "--select", "E402",
                  "scripts/check_rule_corpus.py"])
        self.assertIn("Module level import not at top of file", r.stdout)


class TestMypyConfiguration(unittest.TestCase):
    def setUp(self):
        self.mypy = _load()["tool"]["mypy"]

    def test_targets_the_correctness_core_and_nothing_else_yet(self):
        # The validator, the plugin host and the cross-engine correlator are
        # the modules whose mistakes are silent. Extending the list is a
        # promotion: add a module when it is clean, not before.
        self.assertEqual(
            list(self.mypy["files"]),
            [
                "audit/lib/schema.py",
                "audit/lib/plugins/runner.py",
                "audit/lib/correlate.py",
            ],
        )
        for rel in self.mypy["files"]:
            self.assertTrue((ROOT / rel).exists(), rel)

    def test_followed_imports_stay_quiet_so_the_report_is_about_the_core(self):
        self.assertEqual(self.mypy["follow_imports"], "silent")
        self.assertTrue(self.mypy["ignore_missing_imports"])


class TestLintToolchainPins(unittest.TestCase):
    """The pins live in pyproject's dev extra and requirements-dev.txt alike."""

    def test_both_pin_the_same_versions(self):
        cfg = _load()
        dev_extra = cfg["project"]["optional-dependencies"]["dev"]
        pins = {line.split("==")[0]: line.split("==")[1]
                for line in REQUIREMENTS_DEV.read_text(encoding="utf-8").split()
                if "==" in line}
        for tool in ("ruff", "mypy", "pytest"):
            self.assertIn(f"{tool}=={pins[tool]}", dev_extra, f"{tool} missing/free-floating in the dev extra")

    def test_the_pinned_tools_are_the_pinned_versions(self):
        # Each tool is checked independently: one missing tool must not stop the
        # other's installed version from being verified, and a tool installed
        # only in .venv still counts (this suite runs under .venv/bin/python).
        pins = {"ruff": "0.14.9", "mypy": "1.18.2"}
        found = []
        for tool, version in pins.items():
            binary = _tool(tool)
            if binary is None:
                continue
            r = _run([*binary, "--version"])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(version, r.stdout, f"{tool} version drifted from the pin")
            found.append(tool)
        if not found:
            self.skipTest("no lint tool installed")


class TestToolCachesAreIgnoredAndUntracked(unittest.TestCase):
    def test_both_tool_caches_are_ignored(self):
        ignored = GITIGNORE.read_text(encoding="utf-8")
        self.assertIn(".ruff_cache/", ignored)
        self.assertIn(".mypy_cache/", ignored)

    def test_no_tool_cache_is_tracked_by_git(self):
        r = subprocess.run(
            ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, timeout=120
        )
        tracked = r.stdout.splitlines()
        for cache in (".ruff_cache/", ".mypy_cache/"):
            self.assertEqual([p for p in tracked if cache in p], [], f"{cache} is tracked")


class TestCiRunsBothGates(unittest.TestCase):
    """Text assertions: no YAML parser in the runtime dependency set."""

    def setUp(self):
        self.text = CI_WORKFLOW.read_text(encoding="utf-8")

    def test_a_lint_job_runs_ruff_and_mypy(self):
        self.assertIn("lint:", self.text)
        self.assertIn("Lint & Types", self.text)
        self.assertIn("ruff check .", self.text)
        self.assertIn("python -m mypy", self.text)

    def test_neither_gate_is_advisory(self):
        # No `continue-on-error` in CI: the precision harness test pins the same
        # invariant, so a non-blocking gate cannot creep back in.
        self.assertNotIn("continue-on-error: true", self.text)

    def test_the_lint_job_needs_nothing_so_it_reports_first(self):
        head = self.text.split("lint:", 1)[1]
        self.assertIn("needs: []", head[:200])


@unittest.skipUnless(_tool("ruff"), "ruff not installed")
class TestTreeIsRuffClean(unittest.TestCase):
    def test_the_whole_repository_passes_the_configured_rules(self):
        r = _run([*_tool("ruff"), "check", "--no-cache", "."])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("All checks passed", r.stdout + r.stderr)


@unittest.skipUnless(
    shutil.which("mypy") or (ROOT / ".venv" / "bin" / "mypy").exists(),
    "mypy not installed",
)
class TestCoreIsMypyClean(unittest.TestCase):
    def test_the_correctness_core_has_no_type_errors(self):
        cmd = _tool("mypy")
        assert cmd is not None  # the class-level guard just proved otherwise
        r = _run([*cmd, "--no-pretty"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Success", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
