"""Suite-measurement helpers shared by the area test files.

The documented test counts in README.md/AGENTS.md are measured from the
live suite at test time, so the counting logic has to live somewhere both
``test_suite_meta.py`` and ``test_core_common.py`` can import it from;
this is that place.  It is deliberately not a ``test_*.py`` module -
unittest discovery must not collect helpers as tests.
"""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Every opt-in gate variable that skips a test in the baseline fast suite.
# The iOS device pair gates one conjunction: a test is opted in only when
# both the device flag and the gadget .ipa path are supplied.
_OPT_IN_SKIP_MARKERS = (
    "SECAUDIT_SMOKE",
    "SECAUDIT_DEVICE",
    "SECAUDIT_FLOWDROID_LIVE",
    "SECAUDIT_IOS_DEVICE",
    "SECAUDIT_IOS_IPA",
    "--requires-device",
)


def _is_test_class(node) -> bool:
    """True for a class the test runners collect: ``Test*``-named classes and
    anything deriving (directly or through a custom base) from TestCase."""
    return node.name.startswith("Test") or any(
        "TestCase" in ast.dump(base) for base in node.bases)


def _decorator_name(dec: ast.AST) -> str | None:
    """The called decorator's function name, whether it was imported directly
    (``@skip``, an ``ast.Name``) or reached through a module attribute
    (``@unittest.skip``, an ``ast.Attribute``)."""
    func = getattr(dec, "func", dec)
    return getattr(func, "attr", getattr(func, "id", None))


def _is_baseline_skip_decorator(dec: ast.AST) -> bool:
    """True for a decorator that skips a test in the baseline fast suite: an
    unconditional ``skip``, or a ``skipUnless`` gated on the smoke/device
    opt-ins.  ``skipIf`` is deliberately not treated as a baseline skip: its
    condition skips the test when it is *true*, so an opt-in marker there
    means "skip during the opt-in run", not in the baseline.  The count is
    derived statically from these decorators, so it does not depend on the
    ambient environment; runtime skip markers cannot be used instead, because
    unittest evaluates them once at module import and an outer opt-in run has
    already fixed them by the time any test executes.
    """
    name = _decorator_name(dec)
    if name == "skipUnless":
        return any(m in ast.dump(dec) for m in _OPT_IN_SKIP_MARKERS)
    return name == "skip"


def _baseline_skip_count(tests_dir: Path | None = None) -> int:
    """Count tests that skip in the baseline fast suite."""
    base_dir = Path(tests_dir) if tests_dir else (ROOT / "tests")
    count = 0
    for mod_path in sorted(base_dir.rglob("test_*.py")):
        tree = ast.parse(mod_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef) or not _is_test_class(node):
                continue
            class_skipped = any(_is_baseline_skip_decorator(dec)
                                for dec in node.decorator_list)
            for item in node.body:
                if not (isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                        and item.name.startswith("test")):
                    continue
                if class_skipped:
                    count += 1
                    continue
                for dec in item.decorator_list:
                    if _is_baseline_skip_decorator(dec):
                        count += 1
                        break
    return count


def _suite_test_counts() -> tuple[int, int, int]:
    """Return (passed, skipped, collected) for the tests/ suite.

    ``collected`` comes from the unittest loader (what actually runs);
    ``skipped`` is the baseline fast-suite skip count - opt-in smokes, the
    device test and any unconditional skip - derived from the source-level
    decorators rather than runtime markers, so an ambient ``SECAUDIT_SMOKE=1``
    run reports the same numbers.  ``passed`` is ``collected - skipped``,
    which equals the true passed count exactly when nothing fails or errors.
    """
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(ROOT / "tests"), top_level_dir=str(ROOT))

    def _flat(s):
        for t in s:
            if isinstance(t, unittest.TestSuite):
                yield from _flat(t)
            else:
                yield t

    collected = sum(1 for _ in _flat(suite))
    skipped = _baseline_skip_count()
    return collected - skipped, skipped, collected


def _shadowed_test_methods(tests_dir: Path | None = None) -> list[str]:
    """Report test methods whose definition is silently overridden.

    Two cases are reported: a name defined twice in the same class, and a
    subclass redefining a ``test*`` method that one of its (transitively
    named) bases already defines.  In both cases the loader runs only the last
    definition, leaving the earlier payload dead.  The check is per class over
    directly named bases, so helper classes, module-level functions, nested
    test files and unrelated same-named classes cannot produce false
    positives, and one shadowed method cannot cancel another out.
    """
    base_dir = Path(tests_dir) if tests_dir else (ROOT / "tests")
    classes: list[tuple[Path, ast.ClassDef]] = []
    all_classes: list[ast.ClassDef] = []
    test_names: dict[str, set[str]] = {}
    for mod_path in sorted(base_dir.rglob("test_*.py")):
        tree = ast.parse(mod_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            # Every class is registered as a potential base; only classes the
            # runners collect are checked for shadowed definitions.
            names = {item.name for item in node.body
                     if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                     and item.name.startswith("test")}
            if names:
                test_names.setdefault(node.name, set()).update(names)
            all_classes.append(node)
            if _is_test_class(node):
                classes.append((mod_path, node))

    def _defined(node: ast.ClassDef) -> list[str]:
        return [item.name for item in node.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                and item.name.startswith("test")]

    def _base_names(node: ast.ClassDef) -> set[str]:
        names = set()
        for base in node.bases:
            name = base.attr if isinstance(base, ast.Attribute) else getattr(base, "id", None)
            if name:
                names.add(name)
        return names

    # Propagate inherited names across directly named bases until a fixed
    # point, so a chain that adds no methods of its own (Grandparent ->
    # Parent -> Child) still exposes Grandparent's names to Child.  Every
    # class propagates, not only collected test classes, because the
    # intermediate link may itself be a plain fixture base.
    changed = True
    while changed:
        changed = False
        for node in all_classes:
            for base in _base_names(node):
                inherited = test_names.get(base)
                if not inherited:
                    continue
                merged = test_names.setdefault(node.name, set())
                before = len(merged)
                merged.update(inherited)
                if len(merged) > before:
                    changed = True

    duplicates: list[str] = []
    for mod_path, node in classes:
        defined = _defined(node)
        for name in sorted({n for n in defined if defined.count(n) > 1}):
            duplicates.append(f"{mod_path.relative_to(base_dir)}:{node.name}:{name}")
        inherited: set[str] = set()
        for base in _base_names(node):
            inherited |= test_names.get(base, set())
        for name in sorted(inherited.intersection(defined)):
            duplicates.append(
                f"{mod_path.relative_to(base_dir)}:{node.name}:{name} (overrides base)")
    return duplicates
