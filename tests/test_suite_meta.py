"""The helpers that measure the suite itself: documented test counts, baseline skip accounting, and shadowed test methods."""

import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_DIR = ROOT / "audit"
for p in (str(ROOT), str(AUDIT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)
from tests._suite_meta import _baseline_skip_count, _shadowed_test_methods  # noqa: E402


class TestSuiteMetadataHelpers(unittest.TestCase):
    """Unit tests for the count/shadow helpers behind the doc-count test."""

    def _write(self, root: Path, name: str, src: str) -> None:
        (root / name).write_text(src, encoding="utf-8")

    def test_baseline_skip_count_counts_opt_in_and_unconditional(self):
        import textwrap

        src = textwrap.dedent('''
            import unittest


            class TestPlain(unittest.TestCase):
                def test_runs(self):
                    pass

                @unittest.skip("not ready")
                def test_unconditional(self):
                    pass

                @unittest.skipUnless(os.environ.get("SECAUDIT_SMOKE") == "1", "smoke only")
                def test_smoke(self):
                    pass


            @unittest.skipUnless(os.environ.get("SECAUDIT_DEVICE") == "1", "device only")
            class TestDeviceClass(unittest.TestCase):
                def test_a(self):
                    pass

                def test_b(self):
                    pass
            ''')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, "test_synth.py", src)
            # unconditional: 1, smoke method: 1, device-gated class: 2
            self.assertEqual(_baseline_skip_count(root), 4)

    def test_baseline_skip_count_inspects_test_named_classes_without_testcase_base(self):
        import textwrap

        src = textwrap.dedent('''
            class TestCustomBase(object):
                def test_one(self):
                    pass
            ''')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, "test_synth.py", src)
            self.assertEqual(_baseline_skip_count(root), 0)

    def test_shadowed_test_methods_detects_duplicates_and_overrides(self):
        import textwrap

        base_src = textwrap.dedent('''
            import unittest


            class BaseFixture(unittest.TestCase):
                def test_one(self):
                    pass
            ''')
        child_src = textwrap.dedent('''
            import unittest


            class TestChild(BaseFixture):
                def test_two(self):
                    pass

                def test_two(self):
                    pass

                def test_one(self):
                    pass


            class TestClean(unittest.TestCase):
                def test_ok(self):
                    pass
            ''')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, "test_base.py", base_src)
            self._write(root, "test_child.py", child_src)
            found = _shadowed_test_methods(root)
        self.assertIn("test_child.py:TestChild:test_two", found)
        self.assertIn("test_child.py:TestChild:test_one (overrides base)", found)
        self.assertNotIn("test_base.py:BaseFixture:test_one", found)

    def test_baseline_skip_count_counts_directly_imported_decorators(self):
        import textwrap

        src = textwrap.dedent('''
            from unittest import skip, skipUnless


            class TestDirectImports(unittest.TestCase):
                @skipUnless(os.environ.get("SECAUDIT_SMOKE") == "1", "smoke only")
                def test_smoke(self):
                    pass

                @skip("not ready")
                def test_unconditional(self):
                    pass
            ''')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, "test_synth.py", src)
            self.assertEqual(_baseline_skip_count(root), 2)

    def test_baseline_skip_count_ignores_skip_if_opt_in_markers(self):
        # skipIf(condition) skips when the condition is TRUE: an opt-in marker
        # there means "skip during the opt-in run", so it is not a baseline
        # skip and must not be counted.
        import textwrap

        src = textwrap.dedent('''
            import unittest


            class TestSmokeExcluded(unittest.TestCase):
                @unittest.skipIf(os.environ.get("SECAUDIT_SMOKE") == "1", "fast suite only")
                def test_fast_only(self):
                    pass
            ''')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, "test_synth.py", src)
            self.assertEqual(_baseline_skip_count(root), 0)

    def test_shadowed_test_methods_resolves_transitive_bases(self):
        import textwrap

        grandparent = textwrap.dedent('''
            import unittest


            class Grandparent(unittest.TestCase):
                def test_shared(self):
                    pass
            ''')
        middle = textwrap.dedent('''
            import unittest


            class Parent(Grandparent):
                def test_own(self):
                    pass
            ''')
        child = textwrap.dedent('''
            import unittest


            class TestChild(Parent):
                def test_own(self):
                    pass

                def test_shared(self):
                    pass
            ''')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, "test_grandparent.py", grandparent)
            self._write(root, "test_middle.py", middle)
            self._write(root, "test_child.py", child)
            found = _shadowed_test_methods(root)
        self.assertIn("test_child.py:TestChild:test_shared (overrides base)", found)

    def test_shadowed_test_methods_ignores_helper_and_mock_classes(self):
        import textwrap

        src = textwrap.dedent('''
            import unittest


            class TestReal(unittest.TestCase):
                def test_ok(self):
                    pass


            class FakeBackend:
                def test_one(self):
                    pass

                def test_one(self):
                    pass
            ''')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, "test_synth.py", src)
            self.assertEqual(_shadowed_test_methods(root), [])


if __name__ == "__main__":
    unittest.main()
