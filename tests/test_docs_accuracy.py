"""Doc-accuracy guard for the rule-authoring guide.

The guide at ``docs/RULE-AUTHORING.md`` is only useful while every module
path it names still exists and every domain module under
``audit/lib/rules/`` is still mentioned in it. These tests pin both halves:
path-like backtick spans in the guide must resolve to real files or
directories, and every rule-domain module file (excluding the package
``__init__`` and caches) must be named by its repo-relative path.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
GUIDE = ROOT / "docs" / "RULE-AUTHORING.md"
RULES_DIR = ROOT / "audit" / "lib" / "rules"

_BACKTICK_SPAN = re.compile(r"`([^`\n]+)`")
_PATH_SUFFIXES = (".py", ".json", ".md", ".toml", ".sh", ".yml", ".yaml")
# Characters that mark a span as code/prose rather than a plain path:
# globs and placeholders (``*``, ``<...>``), calls and indexing
# (``()``, ``[]``), quoted literals, alternation, and prose punctuation.
_NON_PATH_CHARS = frozenset('*<>[](){}\'"|')


def _referenced_paths(text: str) -> set[str]:
    """Return the repo-relative paths named in backtick spans.

    A span counts as a path reference when it contains no whitespace, no
    glob/placeholder/code characters, and either ends with a source-file
    suffix or a trailing slash (a directory). Leading ``./`` (used for
    script invocations) is stripped so `./scripts/x.py` resolves like
    `scripts/x.py`.
    """
    paths: set[str] = set()
    for span in _BACKTICK_SPAN.findall(text):
        candidate = span.strip()
        if not candidate or any(ch.isspace() for ch in candidate):
            continue
        if _NON_PATH_CHARS & set(candidate):
            continue
        if candidate.startswith(("http://", "https://", "/", "~")):
            continue
        if candidate.startswith("./"):
            candidate = candidate[2:]
        if candidate.endswith(_PATH_SUFFIXES) or candidate.endswith("/"):
            paths.add(candidate)
    return paths


class TestDocsAccuracy(unittest.TestCase):
    """The rule-authoring guide must name only paths that exist."""

    def test_guide_exists(self):
        self.assertTrue(GUIDE.is_file(), f"missing guide: {GUIDE}")

    def test_referenced_paths_exist(self):
        referenced = _referenced_paths(GUIDE.read_text(encoding="utf-8"))
        self.assertTrue(referenced, "guide names no paths; extraction is broken")
        missing = sorted(p for p in referenced if not (ROOT / p).exists())
        self.assertEqual(
            missing, [], "guide references paths that do not exist")

    def test_fail_on_regression_exit_precedence_is_documented(self):
        readme = re.sub(r"\s+", " ", (ROOT / "audit" / "README.md").read_text(encoding="utf-8"))
        agents = re.sub(r"\s+", " ", (ROOT / "AGENTS.md").read_text(encoding="utf-8"))
        self.assertIn("takes precedence over the report's own exit `1`", readme)
        self.assertIn("exit `3` is decided after the report stage returns", agents)
        self.assertIn("replaces rc `1`", agents)

    def test_every_rules_module_is_mentioned(self):
        text = GUIDE.read_text(encoding="utf-8")
        modules = sorted(
            p for p in RULES_DIR.glob("*.py") if p.name != "__init__.py")
        self.assertTrue(modules, "no rules domain modules found")
        unmentioned = [
            str(p.relative_to(ROOT)) for p in modules
            if str(p.relative_to(ROOT)) not in text
        ]
        self.assertEqual(
            unmentioned, [],
            "rules domain modules not mentioned in the guide")


if __name__ == "__main__":
    unittest.main()
