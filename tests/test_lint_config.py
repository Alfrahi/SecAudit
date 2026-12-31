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

import ast
import json
import re
import shutil
import subprocess
import sys
import tempfile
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
DEVICE_SMOKE_WORKFLOW = ROOT / ".github" / "workflows" / "device-smoke.yml"
PIP_AUDIT_PIN = ROOT / "requirements-pip-audit.txt"
DEPENDABOT = ROOT / ".github" / "dependabot.yml"
CODEOWNERS = ROOT / ".github" / "CODEOWNERS"
SECURITY_MD = ROOT / ".github" / "SECURITY.md"
REQUIREMENTS = ROOT / "requirements.txt"
REQUIREMENTS_DEV = ROOT / "requirements-dev.txt"
CONSTRAINTS = ROOT / "constraints.txt"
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
        # E4/E7/E9 + F + W + B (bugbear) + high-signal S (security) rules.
        # Adding or removing a rule code here is a deliberate change.
        self.assertEqual(
            self.lint["select"],
            [
                "E4", "E7", "E9", "F", "W",
                "B",
                "S101", "S102", "S103", "S201", "S202", "S301", "S302", "S306",
                "S307", "S310", "S314", "S324", "S501", "S502", "S506", "S602",
                "S604", "S605", "S701",
            ],
        )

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
        # redaction leaf, the untrusted AAB parser, the pipeline orchestrator
        # contract, the report scoring/arbitration/baseline core, the
        # exporters, the format renderers and the report load/view path, the
        # manifest analysis, the coverage machinery, the secret classifier,
        # the path resolver, the tool resolver, the log leaf and the misc
        # helpers. Extending the list is a promotion: add a module when it is
        # clean as-is, not before.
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
                "audit/lib/common/baseline.py",
                "audit/lib/secrets.py",
                "audit/lib/common/paths.py",
                "audit/lib/common/tools.py",
                "audit/lib/common/log.py",
                "audit/lib/common/misc.py",
                "audit/lib/quality_metrics.py",
                "audit/lib/assessment_context.py",
                "audit/lib/artifact_health.py",
                "audit/lib/exporters/base.py",
                "audit/lib/exporters/defectdojo.py",
                "audit/lib/exporters/jira.py",
                "audit/lib/exporters/github_issues.py",
                "audit/lib/report_score.py",
                "audit/lib/report_arbitrate.py",
                "audit/lib/report_common.py",
                "audit/lib/common/config.py",
                "audit/lib/common/stage.py",
                "audit/lib/common/cache.py",
                "audit/lib/osv.py",
                "audit/lib/versioning.py",
                "audit/lib/coverage.py",
                "audit/lib/coverage_dynamic.py",
                "audit/lib/coverage_engine.py",
                "audit/lib/report_load.py",
                "audit/lib/report_render_common.py",
                "audit/lib/report_render_html.py",
                "audit/lib/report_render_json.py",
                "audit/lib/report_render_md.py",
                "audit/lib/report_render_pdf.py",
                "audit/lib/report_render_sarif.py",
                "audit/lib/report_view.py",
                "audit/lib/static_manifest.py",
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
        pins = {"ruff": "0.17.7", "mypy": "1.18.2"}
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
        self.ci = CI_WORKFLOW.read_text(encoding="utf-8")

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
        # The third scan self-audits the scanner's own pin file; the fourth
        # audits the transitive lock exactly as installed — --no-deps skips
        # resolution, so the pinned closure itself is what gets queried.
        self.assertIn("pip-audit -S -r requirements.txt", self.pip_audit)
        self.assertIn("pip-audit -S -r requirements-dev.txt", self.pip_audit)
        self.assertIn("pip-audit -S -r requirements-pip-audit.txt", self.pip_audit)
        self.assertIn(
            "pip-audit -S --no-deps -r constraints.txt", self.pip_audit,
            "the locked transitive set must be audited with --no-deps so "
            "the exact installed closure is scanned, not a re-resolution of "
            "it")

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

        # The transitive lock must carry every venv pin at the identical
        # version, so `-c constraints.txt` can never silently resolve a
        # top-level pin away from its requirement file. Same deliberate
        # scope as the pyproject mirror: requirements-pip-audit.txt pins
        # the CI scanner environment, not the project venv this lock
        # freezes, and stays out.
        constraints = pins(CONSTRAINTS)
        self.assertTrue(constraints, "constraints.txt locks no versions")
        for req_file in (REQUIREMENTS, REQUIREMENTS_DEV):
            for name, version in pins(req_file).items():
                self.assertEqual(
                    constraints.get(name), version,
                    f"{req_file.name} pins {name}=={version} but "
                    f"constraints.txt locks {name}=="
                    f"{constraints.get(name)!r} — regenerate the transitive "
                    "lock in the same change (RUNBOOK: monthly dependency "
                    "review)",
                )
        # The dev extra pins pytest's transitives (iniconfig, packaging,
        # pluggy) that requirements-dev.txt deliberately omits; they sit in
        # the lock only as resolved transitives, so that seam is checked
        # here too — a bump on either side without regenerating the lock
        # must fail exactly like a requirements bump would.
        for name, version in dev.items():
            self.assertEqual(
                constraints.get(name), version,
                f"pyproject.toml dev extra pins {name}=={version} but "
                f"constraints.txt locks {name}=={constraints.get(name)!r} — "
                "regenerate the transitive lock in the same change (RUNBOOK: "
                "monthly dependency review)",
            )
        # The lock is a pip freeze, so every non-comment line must be a
        # plain name==version pin: no URLs, markers or options, which pip
        # would either reject in a constraints file or resolve loosely.
        for raw in CONSTRAINTS.read_text(encoding="utf-8").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            self.assertRegex(
                line, r"^[A-Za-z0-9][A-Za-z0-9._-]*==\S+$",
                f"constraints.txt carries a non-pin line: {line!r} — the "
                "file must stay a plain pip freeze (header comments only)",
            )

    def test_ci_installs_resolve_through_the_transitive_lock(self):
        # The lock only constrains what CI actually installs if every pip
        # install of a requirement file carries -c constraints.txt; an
        # install step added without the flag would quietly float the
        # transitive set again while the lock file still exists. The
        # match counter keeps the check non-vacuous: if the install-step
        # spelling ever stops matching this pattern, the test must fail
        # loudly rather than silently scan nothing.
        matched = 0
        for raw in self.ci.splitlines():
            line = raw.split("#", 1)[0].strip()
            if "pip install" in line and "requirements" in line:
                matched += 1
                self.assertIn(
                    "-c constraints.txt", line,
                    f"unconstrained CI install step: {line!r} — pip installs "
                    "of the requirement files must resolve through "
                    "constraints.txt",
                )
        self.assertGreaterEqual(
            matched, 7,
            "expected the seven CI install steps to match this check (one per "
            "job plus the two wrapper-venv bootstraps) — if the spelling "
            "changed, update the pattern and re-verify every install still "
            "resolves through constraints.txt",
        )

    def test_codeowners_routes_every_review_to_one_owner(self):
        # Exactly one default rule covering the whole tree; a handle change
        # is a deliberate, visible edit to this file.
        rules = [ln.strip() for ln in CODEOWNERS.read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.lstrip().startswith("#")]
        self.assertEqual(rules, ["* @Alfrahi"])


class TestDeviceSmokeArtifactScoping(unittest.TestCase):
    """The nightly self-hosted device smoke uploads fixture-scoped evidence
    only.

    The runner's persistent workspace is allowed to accumulate outputs from
    earlier runs (RUNBOOK §9), and a self-hosted emulator host may also audit
    real client apps.  Unbounded artifact globs (`work/*/`, a bare
    `reports/`) would sweep that unrelated output into GitHub artifacts, so
    every upload path must name the synthetic fixture packages, the aggregate
    SUMMARY.md must stay off the artifact, and the step must keep its shape:
    an `if: always()` artifact step (never error suppression) inside a
    least-privilege workflow that never gates pushes/PRs.
    """

    # The four synthetic fixture APKs share this package prefix
    # (com.secaudit.fixture, .clean, .v1only, .obfuscated); work directories
    # are named after these slugs and rendered report files carry the slug
    # as their filename prefix (<slug>-report.<ext>).  The prefix is
    # reserved by the fixture sources under audit/fixtures/, so the wildcard
    # scoping cannot name a real engagement's package.
    FIXTURE_PREFIX = "com.secaudit.fixture"
    SCOPED_PATH_PATTERNS = (
        r"work/com\.secaudit\.fixture\*/run_manifest\.json",
        r"work/com\.secaudit\.fixture\*/dynamic/",
        r"reports/com\.secaudit\.fixture\*\.(?:md|json|html|sarif)",
    )

    def setUp(self):
        self.text = DEVICE_SMOKE_WORKFLOW.read_text(encoding="utf-8")

    def _upload_step(self, text: str) -> str:
        match = re.search(
            r"(?ms)^      - name: Upload .*?(?=^      - |\Z)", text)
        self.assertIsNotNone(
            match, "artifact upload step not found in device-smoke.yml")
        return match.group(0)

    def _upload_paths(self, text: str) -> list[str]:
        # Blank and whitespace-only lines are consumed too — neither
        # terminates a YAML block scalar, so a gap of either shape inside it
        # cannot hide a later path line from the scoping assertions.
        match = re.search(
            r"(?m)^          path: \|\n((?:            .+\n|[ \t]*\n)+)",
            self._upload_step(text))
        self.assertIsNotNone(match, "upload-artifact path block not found")
        return [ln.strip() for ln in match.group(1).splitlines() if ln.strip()]

    def test_every_artifact_path_is_scoped_to_the_fixture_packages(self):
        paths = self._upload_paths(self.text)
        self.assertTrue(paths, "the artifact path list must not be empty")
        for path in paths:
            self.assertTrue(
                any(re.fullmatch(p, path) for p in self.SCOPED_PATH_PATTERNS),
                f"unscoped artifact path {path!r} — every upload path must "
                f"name the {self.FIXTURE_PREFIX} fixture packages",
            )
        # The unbounded spellings must stay gone; a bare `reports/` line is
        # the dangerous one — it re-uploads everything the persistent
        # workspace has accumulated, whatever it is.
        joined = "\n".join(paths)
        self.assertNotIn("work/*/", joined)
        self.assertNotRegex(joined, r"(?m)^reports/$")

    def test_the_aggregate_summary_is_never_uploaded(self):
        # SUMMARY.md gathers whatever is present on the workspace rather than
        # naming a fixture, so it cannot be part of a per-fixture artifact
        # contract; the fixture-prefixed report files are the upload surface.
        self.assertNotRegex(
            "\n".join(self._upload_paths(self.text)), r"(?m)^reports/SUMMARY\.md$")

    def test_the_extractor_surfaces_paths_hidden_behind_a_blank_line(self):
        # Non-vacuity: neither a truly empty line nor a whitespace-only line
        # inside the block scalar may end the capture — an unscoped path
        # planted below either gap has to appear in the extracted list and
        # fail the scoping assertions, exactly as it would fail the live
        # check.
        gaps = ("\n", "          \t\n", "            \n")
        for gap in gaps:
            mutated = self.text.replace(
                "            reports/com.secaudit.fixture*.md\n",
                gap + "            reports/\n"
                "            reports/com.secaudit.fixture*.md\n",
            )
            self.assertIsNot(mutated, self.text)
            paths = self._upload_paths(mutated)
            offenders = [p for p in paths
                         if not any(re.fullmatch(pat, p)
                                    for pat in self.SCOPED_PATH_PATTERNS)]
            self.assertIn("reports/", offenders, f"gap {gap!r} hid the path")
            self.assertIn("reports/com.secaudit.fixture*.md", paths)

    def test_the_dynamic_run_targets_a_fixture_apk(self):
        # The upload scoping is only honest while the run itself targets a
        # fixture: retargeted at any other app, every fixture glob would
        # match nothing and the artifact would silently come up empty
        # (if-no-files-found: warn), voiding the triage-evidence contract
        # while the scoping assertions above still pass.
        self.assertRegex(self.text, r"--apk apks/sec-fixture-[\w-]+\.apk")

    def test_the_upload_stays_an_always_artifact_step(self):
        # `if: always()` lands triage evidence on red runs while the job
        # still fails; the documenting comment must stay so the step can
        # never be quietly re-read as error suppression.
        step = self._upload_step(self.text)
        self.assertIn("if: always()", step)
        self.assertIn("artifact step, not error suppression", self.text)
        self.assertIn("actions/upload-artifact@", step)
        self.assertIn("if-no-files-found: warn", step)

    def test_the_workflow_stays_least_privilege_and_off_the_push_path(self):
        self.assertIn("contents: read", self.text)
        self.assertNotIn("contents: write", self.text)
        # Trigger checks over the pre-jobs head, mirroring
        # test_pip_audit_is_scheduled_not_push_gated: list and bracket
        # spellings carry neither substring, so both shapes are checked.
        head = self.text.split("jobs:", 1)[0]
        self.assertNotIn("push:", head)
        self.assertNotIn("pull_request:", head)
        for banned in ("[push]", "[pull_request]"):
            self.assertNotIn(banned, head)
        self.assertNotRegex(head, r"(?m)^\s*-\s*(push|pull_request)\s*$")
        self.assertNotRegex(head, r"(?m)^\s*(push|pull_request)\s*:")
        self.assertIn("workflow_dispatch:", head)
        self.assertRegex(head, r"cron:")

    def test_checkout_keeps_the_persistent_workspace_intact(self):
        # clean: false protects the pre-provisioned tools/.venv/.env; without
        # credential persistence a dispatched arbitrary ref can never run
        # with workspace credentials available.
        self.assertIn("clean: false", self.text)
        self.assertIn("persist-credentials: false", self.text)

    def test_actions_are_sha_pinned_with_a_version_comment(self):
        for line in self.text.splitlines():
            if "uses:" in line:
                self.assertRegex(line, r"uses: \S+@[0-9a-f]{40}\s+# v\d")


class TestSecretScanningInCi(unittest.TestCase):
    """The CI secret-scanning surface (gitleaks).

    The repository deliberately carries secret-shaped content — the
    detection-rule and redaction-pattern sources, the vendored catalogue
    extracts, and the synthetic fixtures/tests with invented credentials —
    so CI's gitleaks jobs pair the fully-enabled default rule set with a
    paths-only allowlist for exactly that content. Pushes and PRs scan
    their commit range; a weekly scheduled job rescans the entire history.
    These tests pin the policy the same text-assertion way as the
    supply-chain class: the allowlist stays paths-only and anchored, the
    action and its scanner version are pinned, the schedule never reruns
    the core matrix, and both jobs stay blocking and least-privilege.
    """

    GITLEAKS_CONFIG = ROOT / ".gitleaks.toml"

    # The deliberate synthetic-secret content, as exact path patterns.
    # Widening this set mutes the default rules for whole paths, so it is
    # a security-relevant act that must fail here until done deliberately.
    ALLOWED_PATHS = {
        r"^audit/lib/rules_code\.py$",
        r"^audit/lib/rules/",
        r"^audit/lib/ios/rules_ios\.py$",
        r"^audit/lib/common/redact\.py$",
        r"^audit/lib/secrets\.py$",
        r"^audit/lib/catalog/",
        r"^audit/fixtures/",
        r"^apks/",
        r"^tests/",
    }

    def setUp(self):
        self.ci = CI_WORKFLOW.read_text(encoding="utf-8")
        self.config = self.GITLEAKS_CONFIG.read_text(encoding="utf-8")

    def _job_block(self, job: str) -> str:
        match = re.search(rf"(?ms)^  {job}:\n.*?(?=^  \w+:\n|\Z)", self.ci)
        self.assertIsNotNone(match, f"job '{job}' not found in ci.yml")
        return match.group(0)

    def test_the_config_extends_the_default_rules_without_disabling_anything(self):
        # The default rule set (including generic-api-key) stays fully on:
        # the extension is allowlist-only. A [[rules]] table here would mean
        # local rule definitions replacing or shadowing upstream rules.
        self.assertIn("[extend]", self.config)
        self.assertIn("useDefault = true", self.config)
        self.assertNotIn("[[rules]]", self.config)

    def test_the_allowlist_is_exactly_the_deliberate_synthetic_content(self):
        # Path patterns only (no regex allowlists over finding content) and
        # every pattern anchored at the start, so an entry cannot silently
        # match paths it was not written for.
        match = re.search(r"(?ms)^paths = \[\n(.*?)^\]", self.config)
        self.assertIsNotNone(match, "allowlist paths table not found")
        entries = set(re.findall(r"'''(.*?)'''", match.group(1)))
        self.assertEqual(entries, self.ALLOWED_PATHS)
        for entry in entries:
            self.assertTrue(entry.startswith("^"), entry)

    def test_the_push_scan_runs_on_pushes_and_pull_requests(self):
        block = self._job_block("gitleaks")
        self.assertIn("if: github.event_name != 'schedule'", block)
        # gitleaks scans `git log` ranges, so the checkout must be deep.
        self.assertIn("fetch-depth: 0", block)
        # The action is SHA-pinned with a version comment like every other
        # action, and the downloaded scanner binary is version-pinned (a
        # floating scanner could move the pass/fail baseline).
        self.assertRegex(
            block, r"uses: gitleaks/gitleaks-action@[0-9a-f]{40}\s+# v\d")
        version = re.search(r'GITLEAKS_VERSION:\s*"([^"]+)"', block)
        self.assertIsNotNone(version, "GITLEAKS_VERSION must be pinned")
        self.assertRegex(version.group(1), r"^\d+\.\d+\.\d+$")
        self.assertIn("GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}", block)

    def test_the_weekly_full_history_scan_is_schedule_gated(self):
        head = self.ci.split("permissions:", 1)[0]
        self.assertIn("schedule:", head)
        self.assertRegex(head, r"cron:")
        block = self._job_block("gitleaks_history")
        self.assertIn("if: github.event_name == 'schedule'", block)
        self.assertIn("fetch-depth: 0", block)
        self.assertRegex(
            block, r"uses: gitleaks/gitleaks-action@[0-9a-f]{40}\s+# v\d")

    def test_scheduled_runs_do_not_rerun_the_core_matrix(self):
        # Only the full-history scan runs on the schedule trigger; the five
        # core jobs opt out explicitly so the weekly cron cannot silently
        # relaunch the whole matrix.
        for job in ("test", "lint", "coverage", "smoke", "differential"):
            self.assertIn(
                "if: github.event_name != 'schedule'", self._job_block(job), job)

    def test_both_scan_jobs_stay_blocking_and_least_privilege(self):
        for job in ("gitleaks", "gitleaks_history"):
            block = self._job_block(job)
            self.assertNotIn("continue-on-error", block, job)
            # The workflow token is read-only and gets no write surface:
            # PR comments would need a pull-requests write permission the
            # workflow deliberately does not grant.
            self.assertIn('GITLEAKS_ENABLE_COMMENTS: "false"', block, job)
        self.assertIn("permissions:\n  contents: read", self.ci)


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
        self.assertEqual(sorted(self.manifest), ["mirrors", "sha256", "url", "version"])
        self.assertTrue(self.manifest["url"].startswith("https://"))
        self.assertIn("/releases/download/", self.manifest["url"])
        digest = self.manifest["sha256"]
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, digest.lower())
        int(digest, 16)  # hex
        # Mirrors are secondary copies of the SAME pinned archive (the
        # digest, not the source, decides what installs); every listed one
        # must be HTTPS and labelled.
        mirrors = self.manifest["mirrors"]
        self.assertIsInstance(mirrors, list)
        for entry in mirrors:
            self.assertTrue(str(entry["url"]).startswith("https://"), entry)
            self.assertTrue(str(entry["label"]).strip(), entry)

    def test_fetch_script_is_fail_closed(self):
        # Digest before extraction, HTTPS-only downloads, and the manifest as
        # the single source of the pinned archive. The secondary restore
        # paths (--mirror / --url) are also digest-verified: the manifest
        # digest is the one trust anchor, whatever the source.
        self.assertIn("toolchain.json", self.fetch_script)
        self.assertIn('startswith("https://")', self.fetch_script)
        self.assertIn("digest mismatch", self.fetch_script)
        self.assertIn("sha256", self.fetch_script)
        self.assertIn("extractall", self.fetch_script)
        for flag in ("--mirror", "--url", "--archive"):
            self.assertIn(flag, self.fetch_script, flag)
        self.assertIn("mutually exclusive", self.fetch_script)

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


class TestAnalyzerSidecarProvenance(unittest.TestCase):
    """The analyzer sidecar's build and runtime provenance.

    Dockerfile.analyzers builds the sidecar (secaudit-analyzers) locally, so
    its base image is digest-pinned at build time (FROM tag@digest) and the
    resulting image is pinned at run time by plugins.container_image_digest
    (the image ID docker reports).  Together they close both mutable-image
    surfaces: a rebuilt base changes the build, and a rebuilt image is
    refused at run time until the pin is bumped deliberately.
    """

    DOCKERFILE = ROOT / "Dockerfile.analyzers"
    CONFIG = ROOT / "audit" / "config.json"

    def setUp(self):
        self.text = self.DOCKERFILE.read_text(encoding="utf-8")

    def test_the_base_image_is_digest_pinned_in_every_stage(self):
        self.assertRegex(self.text, r"(?m)^ARG BASE_IMAGE=\S+$")
        digest_arg = re.search(r"(?m)^ARG BASE_IMAGE_DIGEST=(sha256:[0-9a-f]{64})$", self.text)
        self.assertIsNotNone(
            digest_arg, "BASE_IMAGE_DIGEST must pin a sha256:<64 lowercase hex> index digest")
        froms = [ln for ln in self.text.splitlines() if ln.startswith("FROM ")]
        self.assertTrue(froms, "no FROM lines found")
        for ln in froms:
            self.assertIn("@${BASE_IMAGE_DIGEST}", ln,
                          f"stage FROM is not digest-pinned: {ln!r}")
        # No unpinned FROM survives: every FROM is exactly the pinned ref.
        for ln in froms:
            self.assertNotRegex(ln, r"FROM \$\{BASE_IMAGE\}($|\s)", ln)

    def test_the_sidecar_pin_config_surface_exists(self):
        cfg = json.loads(self.CONFIG.read_text(encoding="utf-8"))
        self.assertIn("container_image_digest", cfg["plugins"])
        self.assertIsInstance(cfg["plugins"]["container_image_digest"], str)
        sys.path.insert(0, str(ROOT / "audit"))
        from lib.common.config import KNOWN_CONFIG_SCHEMA, default_config
        self.assertIn("container_image_digest", KNOWN_CONFIG_SCHEMA["plugins"])
        self.assertIn("container_image_digest", default_config()["plugins"])


class TestAllInOneDockerfile(unittest.TestCase):
    """Static provenance and hardening invariants for the root Dockerfile."""

    DOCKERFILE = ROOT / "Dockerfile"
    DOCKERIGNORE = ROOT / ".dockerignore"

    def setUp(self):
        self.text = self.DOCKERFILE.read_text(encoding="utf-8")
        self.ignore_lines = {
            ln.strip()
            for ln in self.DOCKERIGNORE.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")
        }

    def test_base_image_is_digest_pinned_in_every_stage(self):
        self.assertRegex(self.text, r"(?m)^ARG BASE_IMAGE=\S+$")
        self.assertNotRegex(self.text, r"(?m)^ARG BASE_IMAGE=\S+:latest$")
        digest_arg = re.search(
            r"(?m)^ARG BASE_IMAGE_DIGEST=(sha256:[0-9a-f]{64})$", self.text
        )
        self.assertIsNotNone(
            digest_arg,
            "BASE_IMAGE_DIGEST must pin a sha256:<64 lowercase hex> index digest",
        )
        froms = [ln for ln in self.text.splitlines() if ln.startswith("FROM ")]
        self.assertGreaterEqual(len(froms), 3, "expected a multi-stage build")
        for ln in froms:
            self.assertIn("@${BASE_IMAGE_DIGEST}", ln,
                          f"stage FROM is not digest-pinned: {ln!r}")
            self.assertNotRegex(ln, r"FROM \$\{BASE_IMAGE\}($|\s)", ln)

    def test_toolchain_uses_verified_fetch_script_and_non_root_runtime(self):
        self.assertIn("scripts/fetch_tools.py", self.text)
        self.assertIn("audit/toolchain.json", self.text)
        self.assertIn("--require-hashes", self.text)
        self.assertIn("requirements-hashes.txt", self.text)
        self.assertRegex(self.text, r"(?m)^USER\s+(?!root\b|0\b)\S+$")
        self.assertIn("SECAUDIT_WORK_DIR=\"/data/work\"", self.text)
        self.assertIn("SECAUDIT_REPORTS_DIR=\"/data/reports\"", self.text)
        self.assertIn("ENTRYPOINT [\"/app/.venv/bin/python\", \"/app/audit/audit.py\"]", self.text)
        self.assertNotRegex(self.text, r"(?m)^(ARG|ENV)\s+.*TOKEN\b")

    def test_dockerignore_excludes_secrets_outputs_and_caches(self):
        for pattern in (
            ".git",
            ".env",
            ".env.*",
            "*.key",
            "*.pem",
            ".mobsf",
            ".zap",
            "work",
            "reports",
            "TMP",
            "__pycache__",
            "**/__pycache__",
        ):
            self.assertIn(pattern, self.ignore_lines, f"missing .dockerignore entry: {pattern}")


class TestScriptVenvReexecGuards(unittest.TestCase):
    """Several scripts re-exec into the repo venv when run with a foreign
    interpreter.  That convenience is only safe as *script* execution: the
    guard must be ``__main__``-scoped, because the suite imports some of
    these modules (test_report.py imports migrate_baseline, test_config_defaults
    imports check_config_defaults, test_golden_reports imports
    regen_golden_reports), and an import-time execv silently replaces the
    whole host process - a pytest run under a non-venv interpreter
    re-executed into the venv python mid-collection, discarding its own
    output (found while screening the P09 Python matrix).  The sweep below
    is AST-based so it judges every call, not the first line that happens
    to mention ``os.execv``: **any script that calls ``os.exec*`` must do so
    from the body of a module-level ``if __name__ == "__main__":``
    statement** - calls at module level, in module-level functions, or in
    an ``else`` branch of a ``__name__`` comparison are all offenders, and
    the test must be a real ``==`` conjunction (``!=`` fires on import;
    an ``or``-chain can be true at import; ``"__main__" == __name__`` is
    accepted).  A call inside a function that happens to be defined under
    the guard is accepted - it cannot fire at import time.  Out of scope:
    indirect spellings that alias the function (``f = os.execv``) or fetch
    it dynamically (``getattr(os, "execv")``) are invisible to any
    name-based rule; none exist today."""

    SCRIPTS = ROOT / "scripts"
    EXEC_FUNCS = {"execv", "execve", "execvp", "execvpe"}

    def _unguarded_execv_calls(self, path: Path) -> list[int]:
        """Line numbers of ``os.exec*`` calls outside a ``__main__`` body.

        The guard is judged on the AST: the call's enclosing module-level
        statement must be an ``if`` whose test is an ``and``-chain with at
        least one ``__name__ == "__main__"`` comparison (Eq, either operand
        order - ``!=`` is the import-time hijack shape itself, and an
        ``or``-chain can be true at import), and the call must sit in that
        ``if``'s body (not its ``else``).
        """
        tree = ast.parse(path.read_text(encoding="utf-8"))
        os_aliases, os_func_aliases = {"os"}, set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "os":
                        os_aliases.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module == "os":
                for alias in node.names:
                    if alias.name in self.EXEC_FUNCS:
                        os_func_aliases.add(alias.asname or alias.name)

        def is_exec_call(call: ast.Call) -> bool:
            func = call.func
            if isinstance(func, ast.Attribute) and func.attr in self.EXEC_FUNCS:
                return isinstance(func.value, ast.Name) and func.value.id in os_aliases
            if isinstance(func, ast.Name):
                return func.id in os_func_aliases
            return False

        def is_main_eq(cmp: ast.Compare) -> bool:
            # Exactly one Eq whose operands are `__name__` and "__main__"
            # in either order; chained or non-Eq comparisons never count.
            def name(n: ast.AST) -> bool:
                return isinstance(n, ast.Name) and n.id == "__name__"

            def main(n: ast.AST) -> bool:
                return isinstance(n, ast.Constant) and n.value == "__main__"

            if len(cmp.ops) != 1 or not isinstance(cmp.ops[0], ast.Eq):
                return False
            left, right = cmp.left, cmp.comparators[0]
            return (name(left) and main(right)) or (main(left) and name(right))

        def conjuncts(node: ast.AST) -> list[ast.AST]:
            # Flatten `and`-chains only: an `or` operand can be true at
            # import, so it must stand (or fall) on its own as a guard.
            if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
                out: list[ast.AST] = []
                for value in node.values:
                    out.extend(conjuncts(value))
                return out
            return [node]

        def names_main(test: ast.AST) -> bool:
            return any(isinstance(c, ast.Compare) and is_main_eq(c)
                       for c in conjuncts(test))

        unguarded: list[int] = []
        for stmt in tree.body:
            calls = [c for c in ast.walk(stmt)
                     if isinstance(c, ast.Call) and is_exec_call(c)]
            if not calls:
                continue
            body_end = max((child.end_lineno or 0) for child in stmt.body) \
                if isinstance(stmt, ast.If) and stmt.body else 0
            for call in calls:
                guarded = (isinstance(stmt, ast.If) and names_main(stmt.test)
                           and stmt.body[0].lineno <= call.lineno <= body_end)
                if not guarded:
                    unguarded.append(call.lineno)
        return unguarded

    def test_every_execv_call_sits_in_a_main_guard(self):
        offenders = []
        for path in sorted(self.SCRIPTS.glob("*.py")):
            for lineno in self._unguarded_execv_calls(path):
                offenders.append(f"{path.relative_to(ROOT)}:{lineno}")
        self.assertEqual(offenders, [])

    def test_the_sweep_catches_the_shapes_that_broke_it(self):
        # Non-vacuity: each spelling that defeated the previous line-based
        # heuristic must be an offender here.  The helper is called directly
        # on the probe path, so the file lives in a TemporaryDirectory -
        # never in the tracked scripts/ tree (a killed worker would else
        # leave an untracked file behind and confuse the next sweep run).
        planted = {
            "module-level call": (
                'import os\nos.execv("/bin/true", ["/bin/true"])\n', [2]),
            "module-level function": (
                'import os\ndef helper():\n'
                '    os.execv("/bin/true", ["/bin/true"])\n', [3]),
            "after an unrelated __main__ guard": (
                'import os\nif __name__ == "__main__":\n    main()\n\n'
                'def helper():\n    os.execv("/bin/true", ["/bin/true"])\n', [6]),
            "else branch of a __name__ test": (
                'import os\nif __name__ != "__main__":\n    pass\nelse:\n'
                '    os.execv("/bin/true", ["/bin/true"])\n', [5]),
            "NotEq body fires on every import": (
                'import os\nif __name__ != "__main__":\n'
                '    os.execv("/bin/true", ["/bin/true"])\n', [3]),
            "or-chain can be true at import": (
                'import os, sys\nif sys.flags.verbose or __name__ == "__main__":\n'
                '    os.execv("/bin/true", ["/bin/true"])\n', [3]),
            "from os import execv": (
                'from os import execv\nexecv("/bin/true", ["/bin/true"])\n', [2]),
            "second call unguarded": (
                'import os\nif __name__ == "__main__":\n'
                '    os.execv("/bin/true", ["/bin/true"])\n'
                'os.execv("/bin/true", ["/bin/true"])\n', [4]),
        }
        with tempfile.TemporaryDirectory() as td:
            probe = Path(td) / "probe.py"
            for name, (src, expected) in planted.items():
                probe.write_text(src, encoding="utf-8")
                self.assertEqual(self._unguarded_execv_calls(probe), expected, name)
            # And the safe spellings are not flagged: a guarded call, a
            # guard spelled without spaces, the operands reversed, a
            # docstring mention, and a function defined under the guard.
            for name, src in {
                "guarded call": (
                    'import os\nif __name__ == "__main__":\n'
                    '    os.execv("/bin/true", ["/bin/true"])\n'),
                "guard without spaces": (
                    'import os\nif(__name__ == "__main__"):\n'
                    '    os.execv("/bin/true", ["/bin/true"])\n'),
                "operands reversed": (
                    'import os\nif "__main__" == __name__:\n'
                    '    os.execv("/bin/true", ["/bin/true"])\n'),
                "and-chain with extra conditions": (
                    'import os\nif __name__ == "__main__" and os.environ.get("X"):\n'
                    '    os.execv("/bin/true", ["/bin/true"])\n'),
                "function defined under the guard": (
                    'import os\nif __name__ == "__main__":\n    def run():\n'
                    '        os.execv("/bin/true", ["/bin/true"])\n'),
                "docstring mention only": (
                    '"""this module never calls os.execv"""\nimport os\n'),
            }.items():
                probe.write_text(src, encoding="utf-8")
                self.assertEqual(self._unguarded_execv_calls(probe), [], name)

    def test_the_suite_imports_stay_in_process(self):
        # Behavioural half of the pin: importing the script modules the
        # suite imports must not os.execv.  The printed path is compared
        # VERBATIM against sys.executable - that is the discriminating
        # comparison: on this host the venv python and the system python
        # realpath() to the same binary, so a realpath round-trip cannot
        # see a code-preserving re-exec (verified), while the verbatim
        # strings differ the moment the child is a different interpreter.
        # A returncode-only check is weaker still: it only caught the
        # re-exec by accident (the old argv shape dropped the -c payload).
        # Non-vacuous only when the running interpreter is not the repo
        # venv python (e.g. a 3.11/3.12 screening run with .venv present);
        # under the venv python and on CI (no .venv) a guard could not
        # fire either.
        for mod in ("scripts.migrate_baseline", "scripts.check_config_defaults",
                    "scripts.regen_golden_reports", "scripts.observe_snapshot",
                    "scripts.perf_capture"):
            r = _run([sys.executable, "-c",
                      f"import {mod}; import sys; print(sys.executable)"])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(r.stdout.strip(), sys.executable,
                             f"importing {mod} re-executed the interpreter")


class TestCiPythonMatrix(unittest.TestCase):
    """The docs claim the ``requires-python`` floor is proven, not claimed
    (P09): the test job's matrix must cover the pyproject lower bound and
    stay ``fail-fast: false`` so every version's result is visible in one
    run.  Without this pin the docs could silently stop being true the same
    way the other CI facts would (text assertions; no YAML parser in the
    runtime dependency set - the job-block regex follows TestToolchainFetch,
    and a job rename must update both)."""

    def _test_job_block(self) -> str:
        ci = CI_WORKFLOW.read_text(encoding="utf-8")
        match = re.search(r"(?ms)^  test:\n.*?(?=^  \w+:\n|\Z)", ci)
        self.assertIsNotNone(match, "test job not found in ci.yml")
        return match.group(0)

    def test_the_matrix_proves_the_pyproject_floor(self):
        requires = str(_load()["project"]["requires-python"])
        floor_match = re.search(r">=3\.(\d+)", requires)
        self.assertIsNotNone(floor_match, f"unparsable requires-python: {requires}")
        floor = f"3.{floor_match.group(1)}"
        matrix = re.search(r'python-version:\s*\[([^\]]+)\]', self._test_job_block())
        self.assertIsNotNone(matrix, "test job has no python-version matrix")
        versions = [v.strip().strip("\"'") for v in matrix.group(1).split(",")]
        self.assertIn(floor, versions,
                      f"the pyproject floor {floor} must stay in the CI matrix")
        self.assertIn("3.13", versions,
                      "the version the other jobs pin must stay in the matrix")

    def test_the_matrix_stays_fail_fast_false(self):
        # A version-specific failure is fixed in code, never hidden by
        # cancelling the remaining legs after the first one fails.
        self.assertIn("fail-fast: false", self._test_job_block())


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


class TestCiJdkPin(unittest.TestCase):
    """Every CI job that invokes Java tools pins and prints JDK 21.

    The toolkit resolves its Java tools via ``JAVA_HOME`` first (RUNBOOK §8),
    so an unpinned runner default silently moves the toolchain every image
    bump: the test job's static canaries and fixture-pipeline tests invoke
    apktool/jadx, the coverage job measures the same suite, and the smoke job
    builds the fixtures with aapt2/d8/apksigner. The differential, lint and
    secret-scan jobs invoke none and deliberately pin none; the device-smoke
    job's JDK is host-provisioned (RUNBOOK §9) and is printed, not installed.
    """

    JAVA_JOBS = ("test", "coverage", "smoke")
    NO_JAVA_JOBS = ("lint", "differential", "gitleaks", "gitleaks_history")

    def setUp(self):
        self.ci = CI_WORKFLOW.read_text(encoding="utf-8")

    def _job_block(self, job: str) -> str:
        match = re.search(rf"(?ms)^  {job}:\n.*?(?=^  \w+:\n|\Z)", self.ci)
        self.assertIsNotNone(match, f"job '{job}' not found in ci.yml")
        return match.group(0)

    def test_every_java_tool_job_pins_jdk_21_via_the_sha_pinned_action(self):
        for job in self.JAVA_JOBS:
            block = self._job_block(job)
            self.assertIn("Set up JDK 21", block, job)
            self.assertIn('distribution: "temurin"', block, job)
            self.assertRegex(
                block, r'java-version: "21"',
                f"{job} must pin the JDK major version explicitly",
            )
            self.assertRegex(
                block,
                r"uses: actions/setup-java@[0-9a-f]{40}\s+# v\d",
                f"{job}'s setup-java action must be SHA-pinned with a version comment",
            )

    def test_every_java_tool_job_prints_the_resolved_jdk(self):
        for job in self.JAVA_JOBS:
            block = self._job_block(job)
            self.assertIn("Print the resolved JDK", block, job)
            self.assertRegex(block, r"(?m)^\s+run: java -version\s*$", job)

    def test_jobs_without_java_tools_pin_no_jdk(self):
        # Keeping the pin off the jobs that need none is the point of the
        # mapping: a silent widening hides which jobs actually touch Java.
        for job in self.NO_JAVA_JOBS:
            self.assertNotIn("setup-java", self._job_block(job), job)

    def test_the_device_smoke_job_prints_but_never_provisions_the_jdk(self):
        text = DEVICE_SMOKE_WORKFLOW.read_text(encoding="utf-8")
        # The self-hosted runner's JDK is part of the pre-provisioned
        # workspace (RUNBOOK §9); the workflow must keep provisioning
        # nothing and only make the Java version visible in the log.
        self.assertNotIn("setup-java", text)
        self.assertIn("Print the provisioned JDK", text)
        self.assertIn("java -version", text)
        self.assertIn("provisions nothing", text)

    def test_all_ci_actions_stay_sha_pinned_with_a_version_comment(self):
        for line in self.ci.splitlines():
            if "uses:" in line:
                self.assertRegex(
                    line, r"uses: \S+@[0-9a-f]{40}\s+# v\d",
                    f"unpinned action in ci.yml: {line.strip()!r}",
                )


def _readme_prose() -> str:
    """The README with whitespace normalized, so prose pins assert content
    and stay insensitive to paragraph rewrapping."""
    return " ".join(README_MD.read_text(encoding="utf-8").split())


class TestDocsMatchImplementation(unittest.TestCase):
    """Documentation hygiene: the prose describing behaviour and tracked files
    stays aligned with both — the tracked fixture sidecar population, the
    runtime budget semantics (warn and mark, never refuse a finished stage),
    the package metadata (both platforms, static version identity), the inert
    config keys the validator warns about, and the absence of host-specific
    timing promises in the opt-in smoke tests."""

    def test_tracked_fixture_sidecars_match_the_documented_count(self):
        r = subprocess.run(
            ["git", "ls-files", "apks/"], cwd=ROOT, capture_output=True, text=True, timeout=120
        )
        tracked = r.stdout.splitlines()
        sidecars = sorted(p for p in tracked if p.endswith(".idsig"))
        apks = sorted(p for p in tracked if p.endswith(".apk"))
        self.assertEqual(
            sidecars,
            [
                "apks/sec-fixture-clean.apk.idsig",
                "apks/sec-fixture-obfuscated.apk.idsig",
                "apks/sec-fixture-vuln.apk.idsig",
            ],
        )
        self.assertIn("apks/sec-fixture-v1only.apk", apks)
        self.assertNotIn("apks/sec-fixture-v1only.apk.idsig", tracked)
        # The documented statement names the same population: three sidecars,
        # and the v1-only fixture carries none.
        readme = _readme_prose()
        self.assertIn("`.idsig` sidecars of three of them", readme)
        self.assertNotIn("and their `.idsig`", readme)

    def test_budget_documentation_describes_warn_and_mark_not_refusal(self):
        readme = _readme_prose()
        # A stage that merely finished slower than its budget is never
        # refused: the deadline cuts work short (timeout), a slow-but-complete
        # stage records ok with the over-budget warning and budget_exceeded.
        self.assertNotIn("pipeline refuses stages that exceed", readme)
        self.assertIn("work the deadline actually cuts short records `timeout`", readme)
        self.assertIn("never a refusal", readme)

    def test_package_metadata_describes_both_platforms_and_unified_version(self):
        project = _load()["project"]
        description = project["description"].lower()
        self.assertIn("android", description)
        self.assertIn("ios", description)
        # The release policy: the pyproject version is static package
        # metadata kept equal to the runtime TOOLKIT_VERSION constant
        # (releases are CalVer tags), enforced by the parity test. A
        # non-empty literal must stay so provenance always has a version
        # to record.
        self.assertTrue(str(project["version"]).strip())
        readme = _readme_prose()
        self.assertIn("static package metadata", readme)
        self.assertIn("one source of truth", readme)
        self.assertIn("TOOLKIT_VERSION", readme)
        self.assertIn("parity test", readme)
        self.assertIn("CalVer-style tags", readme)

    def test_inert_config_keys_are_documented(self):
        from lib.common.config import INERT_CONFIG_KEYS

        readme = README_MD.read_text(encoding="utf-8")
        start = readme.index("Five additional keys are accepted")
        end = readme.index("Two mirror-relationships", start)
        paragraph = readme[start:end]
        for section, key in sorted(INERT_CONFIG_KEYS):
            self.assertIn(f"`{section}.{key}`", paragraph, (section, key))
        # The quoted warning text matches what the validator actually emits,
        # and a key with real effect is never listed as inert.
        self.assertIn("is documented but inert (has no effect)", paragraph)
        self.assertNotIn("`mobsf.container`", paragraph)

    def test_smoke_docstrings_carry_no_timing_promises(self):
        smoke = (ROOT / "tests" / "test_fixture_smoke.py").read_text(encoding="utf-8")
        self.assertRegex(smoke, r"Opt-in via SECAUDIT_SMOKE=1")
        self.assertNotRegex(
            smoke, r"~\d+(\.\d+)?\s*(min(ute)?s?|seconds?|ms|milliseconds?)\b",
            "host-specific timing promises rot; describe the cost structurally instead",
        )
