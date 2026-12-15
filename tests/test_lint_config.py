"""Tests for the lint and type-check gate (F6).

The repo had no ruff/mypy configuration and no CI job for either, so nothing
verified the ~72% of type hints that exist or caught undefined names. These
tests pin the gate: the rule set stays conservative, every exemption is
load-bearing (lifting it must produce real findings), the CI job runs both
tools, and the tree is actually clean. The supply-chain class and the
coverage-ratchet class pin the .github ownership files and the CI coverage
floor the same way (text assertions; no YAML parser in the runtime
dependency set).
"""
from __future__ import annotations

import json
import re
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
PIP_AUDIT_WORKFLOW = ROOT / ".github" / "workflows" / "pip-audit.yml"
PIP_AUDIT_PIN = ROOT / "requirements-pip-audit.txt"
DEPENDABOT = ROOT / ".github" / "dependabot.yml"
CODEOWNERS = ROOT / ".github" / "CODEOWNERS"
SECURITY_MD = ROOT / ".github" / "SECURITY.md"
REQUIREMENTS = ROOT / "requirements.txt"
REQUIREMENTS_DEV = ROOT / "requirements-dev.txt"
GITIGNORE = ROOT / ".gitignore"
TOOLCHAIN_MANIFEST = ROOT / "audit" / "toolchain.json"
FETCH_SCRIPT = ROOT / "scripts" / "fetch_tools.py"
README_MD = ROOT / "audit" / "README.md"
AGENTS_MD = ROOT / "AGENTS.md"
RUNBOOK_MD = ROOT / "RUNBOOK.md"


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
        # The modules whose mistakes are silent: the validator, the plugin
        # host, the cross-engine correlator, the subprocess seam, the
        # redaction leaf, the untrusted AAB parser and the pipeline
        # orchestrator contract. Extending the list is a promotion: add a
        # module when it is clean as-is, not before.
        self.assertEqual(
            list(self.mypy["files"]),
            [
                "audit/lib/schema.py",
                "audit/lib/plugins/runner.py",
                "audit/lib/correlate.py",
                "audit/lib/common/exec.py",
                "audit/lib/common/redact.py",
                "audit/lib/aab.py",
                "audit/lib/pipeline.py",
            ],
        )
        for rel in self.mypy["files"]:
            self.assertTrue((ROOT / rel).exists(), rel)

    def test_no_promoted_module_blanket_ignores_types(self):
        # A promotion is earned by clean code, not by suppressing the check:
        # no module-level `# mypy: ignore-errors` directive (which would
        # defeat the promotion entirely), and any per-line `# type: ignore`
        # must carry a precise error code (the config's warn_unused_ignores
        # catches stale ones; a docstring merely mentioning the literal does
        # not trip this today — no promoted module contains one).
        for rel in self.mypy["files"]:
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("# mypy: ignore-errors", text, rel)
            for line in text.splitlines():
                if "# type: ignore" in line:
                    self.assertRegex(line, r"# type: ignore\[[a-z,-]+\]")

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


class TestSupplyChainMeta(unittest.TestCase):
    """The .github supply-chain/ownership files (P04).

    Text assertions again: PyYAML is not in the runtime dependency set, and
    GitHub parses these files itself on push. What is worth pinning here is
    the *policy*: what Dependabot watches, that the pip-audit schedule stays
    out of the push path, fails closed, runs least-privilege with a pinned
    scanner, that SECURITY.md keeps its scope statement and a private
    reporting channel, and that the documented requirements <-> pyproject
    pin mirror is real rather than just documented.
    """

    def setUp(self):
        self.dependabot = DEPENDABOT.read_text(encoding="utf-8")
        self.pip_audit = PIP_AUDIT_WORKFLOW.read_text(encoding="utf-8")
        self.security = SECURITY_MD.read_text(encoding="utf-8")

    def test_dependabot_watches_the_pinned_surfaces_monthly(self):
        # Monthly on purpose: the owner is low-activity on GitHub, so update
        # PRs batch once a month. The pip-audit workflow stays weekly and is
        # the fast detector; Dependabot is the slower fix-delivery path.
        self.assertIn("version: 2", self.dependabot)
        for ecosystem in ("pip", "github-actions"):
            self.assertIn(f'package-ecosystem: "{ecosystem}"', self.dependabot)
        self.assertEqual(self.dependabot.count('interval: "monthly"'), 2)
        self.assertNotIn('interval: "weekly"', self.dependabot)

    def test_dependabot_comment_keeps_the_pyproject_sync_rule_visible(self):
        # A Dependabot pip PR touches requirements*.txt only; pyproject.toml
        # pins mirror the venv by hand, so the rule must sit beside the config.
        self.assertIn("pyproject.toml", self.dependabot)

    def test_pip_audit_is_scheduled_not_push_gated(self):
        # The advisory scan must not gate pushes/PRs (ci.yml is unchanged by
        # design) and must stay manually runnable. The list and bracket
        # trigger spellings are checked too: `on: [push]` and a `- push`
        # entry carry neither the "push:" nor "pull_request:" substring.
        self.assertNotIn("push:", self.pip_audit)
        self.assertNotIn("pull_request:", self.pip_audit)
        head = self.pip_audit.split("jobs:", 1)[0]
        for banned in ("[push]", "[pull_request]"):
            self.assertNotIn(banned, head)
        self.assertNotRegex(head, r"(?m)^\s*-\s*(push|pull_request)\s*$")
        self.assertNotRegex(head, r"(?m)^\s*(push|pull_request)\s*:")
        self.assertIn("workflow_dispatch:", self.pip_audit)
        self.assertRegex(self.pip_audit, r"cron:")

    def test_pip_audit_is_blocking_fail_closed_and_covers_all_pin_files(self):
        # Line-anchored, and value-aware: an explicit `continue-on-error:
        # false` is the default and harmless, so only a non-false value
        # (true, 1, a dynamic expression) fails this test.
        self.assertNotRegex(
            self.pip_audit, r"(?mi)^\s*continue-on-error\s*:\s*(?!false\b)\S+")
        # -S/--strict: a dependency that fails to resolve or collect fails
        # the audit instead of being skipped, so a partial scan never passes.
        # The third scan self-audits the scanner's own pin file.
        self.assertIn("pip-audit -S -r requirements.txt", self.pip_audit)
        self.assertIn("pip-audit -S -r requirements-dev.txt", self.pip_audit)
        self.assertIn("pip-audit -S -r requirements-pip-audit.txt", self.pip_audit)

    def test_pip_audit_installs_the_pinned_scanner(self):
        # The gate's own tool is pinned like every other tool in the repo; a
        # floating `pip install pip-audit` would let a bad PyPI release move
        # the pass/fail baseline without any repository change. The pip
        # bootstrap upgrade is dropped for the same reason: the runner's
        # bundled pip is sufficient, and upgrading it would float an
        # unpinned package into the job ahead of the pinned scanner.
        self.assertNotRegex(self.pip_audit, r"(?m)^\s*pip install pip-audit\b")
        # Line-anchored: the comment explaining the dropped bootstrap says
        # "--upgrade pip", and a substring check would match that prose.
        self.assertNotRegex(
            self.pip_audit, r"(?m)^\s*python -m pip install --upgrade pip\b")
        self.assertIn("pip install -r requirements-pip-audit.txt", self.pip_audit)
        pin_lines = [ln.strip() for ln in PIP_AUDIT_PIN.read_text(encoding="utf-8").splitlines()
                     if ln.strip() and not ln.lstrip().startswith("#")]
        self.assertEqual(len(pin_lines), 1, "exactly one scanner pin expected")
        self.assertRegex(pin_lines[0], r"^pip-audit==\d+\.\d+(\.\d+)?$")

    def test_pip_audit_runs_least_privilege(self):
        # Read-only checkout is all the job needs (it reports and fails, it
        # never opens issues or PRs); escalation is a deliberate, visible edit.
        self.assertIn("contents: read", self.pip_audit)
        self.assertNotIn("contents: write", self.pip_audit)

    def test_pip_audit_pins_its_actions_by_sha_like_ci(self):
        # Same convention as ci.yml so the github-actions Dependabot stream
        # covers this workflow too: a 40-hex SHA plus a version comment
        # (YAML requires whitespace before a comment, hence \s+ not \s*).
        for line in self.pip_audit.splitlines():
            if "uses:" in line:
                self.assertRegex(line, r"uses: \S+@[0-9a-f]{40}\s+# v\d")

    def test_security_policy_states_scope_and_a_private_reporting_channel(self):
        lowered = self.security.lower()
        self.assertIn("in secaudit itself", lowered)
        # The apps under audit are the toolkit's *output*, never a disclosure
        # target; the policy must keep saying so.
        self.assertIn("apps under audit", lowered)
        # The channel must be the private one and must steer reporters away
        # from public issues. Whether the owner has flipped the repository
        # setting is not observable from a checkout — the doc points at it.
        self.assertIn("reporting a vulnerability", lowered)
        self.assertIn("private vulnerability reporting", lowered)
        self.assertIn("do not open a public github issue", lowered)

    def test_requirements_pins_mirror_pyproject(self):
        # AGENTS.md: the two pin sets mirror the venv. Dependabot bumps only
        # requirements*.txt, so this is the test that keeps the documented
        # sync rule true: every == pin in the requirement files must appear
        # with the identical version in pyproject.toml. Subset, not equality:
        # pyproject additionally pins pytest's transitives (iniconfig,
        # packaging, pluggy) that requirements-dev.txt deliberately omits.
        # requirements-pip-audit.txt is deliberately out of scope — it pins
        # the CI scanner, not the project venv.
        def pins(path):
            out = {}
            for line in path.read_text(encoding="utf-8").splitlines():
                # Strip an inline comment before partitioning, so a future
                # `pkg==1.0  # note` parses as version "1.0" instead of a
                # confusing false-positive drift failure.
                line = line.split("#", 1)[0].strip()
                if "==" in line:
                    name, _, version = line.partition("==")
                    out[name.strip().lower()] = version.strip()
            return out

        project = _load()["project"]
        deps = {d.split("==")[0].lower(): d.split("==")[1]
                for d in project["dependencies"] if "==" in d}
        dev = {d.split("==")[0].lower(): d.split("==")[1]
               for d in project["optional-dependencies"]["dev"] if "==" in d}
        for req_file, mirror, label in (
            (REQUIREMENTS, deps, "[project] dependencies"),
            (REQUIREMENTS_DEV, dev, "dev extra"),
        ):
            for name, version in pins(req_file).items():
                self.assertEqual(
                    mirror.get(name), version,
                    f"{req_file.name} pins {name}=={version} but pyproject.toml "
                    f"{label} does not — a Dependabot bump must carry the "
                    "matching pyproject.toml bump in the same change",
                )

    def test_codeowners_routes_every_review_to_one_owner(self):
        # Exactly one default rule covering the whole tree; a handle change
        # is a deliberate, visible edit to this file.
        rules = [ln.strip() for ln in CODEOWNERS.read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.lstrip().startswith("#")]
        self.assertEqual(rules, ["* @Alfrahi"])


@unittest.skipUnless(_tool("ruff"), "ruff not installed")
class TestTreeIsRuffClean(unittest.TestCase):
    def test_the_whole_repository_passes_the_configured_rules(self):
        r = _run([*_tool("ruff"), "check", "--no-cache", "."])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("All checks passed", r.stdout + r.stderr)


class TestToolchainFetch(unittest.TestCase):
    """tools/ is fetched, not tracked: pin the manifest, the fail-closed
    fetch script, the CI wiring, and the documented bring-up path."""

    TOOLS_JOBS = ("test", "coverage", "smoke")
    NO_TOOLS_JOBS = ("lint", "differential")

    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(TOOLCHAIN_MANIFEST.read_text(encoding="utf-8"))
        cls.fetch_script = FETCH_SCRIPT.read_text(encoding="utf-8")
        cls.ci = CI_WORKFLOW.read_text(encoding="utf-8")

    def _job_block(self, job: str) -> str:
        match = re.search(rf"(?ms)^  {job}:\n.*?(?=^  \w+:\n|\Z)", self.ci)
        self.assertIsNotNone(match, f"job '{job}' not found in ci.yml")
        return match.group(0)

    def test_manifest_pins_an_https_release_archive_with_a_digest(self):
        self.assertEqual(sorted(self.manifest), ["sha256", "url", "version"])
        self.assertTrue(self.manifest["url"].startswith("https://"))
        self.assertIn("/releases/download/", self.manifest["url"])
        digest = self.manifest["sha256"]
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, digest.lower())
        int(digest, 16)  # hex

    def test_fetch_script_is_fail_closed(self):
        # Digest before extraction, HTTPS-only downloads, and the manifest as
        # the single source of the pinned archive.
        self.assertIn("toolchain.json", self.fetch_script)
        self.assertIn('startswith("https://")', self.fetch_script)
        self.assertIn("digest mismatch", self.fetch_script)
        self.assertIn("sha256", self.fetch_script)
        self.assertIn("extractall", self.fetch_script)

    def test_ci_fetches_the_toolchain_in_exactly_the_jobs_that_need_it(self):
        for job in self.TOOLS_JOBS:
            block = self._job_block(job)
            self.assertIn("python scripts/fetch_tools.py", block, job)
            self.assertIn("SECAUDIT_TOOLCHAIN_TOKEN", block, job)
        for job in self.NO_TOOLS_JOBS:
            self.assertNotIn("fetch_tools", self._job_block(job), job)

    def test_ignore_and_docs_point_at_the_fetch_path(self):
        self.assertRegex(GITIGNORE.read_text(encoding="utf-8"), r"(?m)^tools/$")
        for doc in (README_MD, AGENTS_MD, RUNBOOK_MD):
            self.assertIn("fetch_tools.py", doc.read_text(encoding="utf-8"), doc.name)


class TestCoverageRatchet(unittest.TestCase):
    """The suite-coverage floor is a ratchet (P06): ``fail_under`` may move
    up when coverage measurably improves, never down, and the CI coverage
    job must rely on the pyproject floor rather than an explicit override.
    Without this class a future commit could quietly lower the floor or
    restore ``--fail-under=0`` and nothing in the suite would notice."""

    # Bump upward only, together with pyproject [tool.coverage.report]:
    # a downward move must fail here exactly like it fails the CI job.
    # This constant is deliberately NOT derived from pyproject at test
    # time — that would make the assertion vacuous (fail_under >= fail_under
    # is always true) and the ratchet unenforced. A pyproject value raised
    # without bumping this constant leaves the ratchet intact; only this
    # constant's height decides which future downward moves are caught.
    FLOOR = 83.67

    def test_fail_under_never_moves_below_the_ratchet(self):
        report = _load()["tool"]["coverage"]["report"]
        self.assertGreaterEqual(report["fail_under"], self.FLOOR)

    def test_ci_coverage_job_relies_on_the_pyproject_floor(self):
        # Text-based block extraction, like TestToolchainFetch._job_block on
        # the same file: no YAML parser in the runtime dependency set. The
        # anchor is the literal job name at 2-space indentation; renaming,
        # re-indenting or restructuring jobs in ci.yml must update this
        # regex AND TestToolchainFetch's (a mismatch fails loudly here via
        # assertIsNotNone, never silently).
        match = re.search(
            r"(?ms)^  coverage:\n.*?(?=^  \w+:\n|\Z)",
            CI_WORKFLOW.read_text(encoding="utf-8"),
        )
        self.assertIsNotNone(match, "coverage job not found in ci.yml")
        block = match.group(0)
        # No explicit --fail-under override: the floor lives in pyproject.
        self.assertNotIn("--fail-under", block)
        # The floor is actually enforced and measured from the real suite.
        self.assertIn("coverage run -m pytest", block)
        self.assertIn("coverage report", block)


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
