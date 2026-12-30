"""Tests for the rule-regex safety lint (scripts/check_rule_regex.py).

The lint is the mechanical guard over rule-table pattern shapes: no rule
regex may carry a catastrophic-backtracking shape (nested unbounded
quantifiers, ambiguous alternation under unbounded repetition) unless it is
listed in the reviewed-safe allowlist with a justification.  These tests pin
the parser's acceptance of the syntax the rule tables use, both detection
directions for every flagged shape family, the allowlist contract (entries
must name a live rule id and carry a non-empty reason), and that the real
corpus passes.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT), str(ROOT / "audit")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts import check_rule_regex as CRR  # noqa: E402


def _kinds(pattern: str) -> set[str]:
    """The finding kinds the lint reports for one pattern."""
    return {kind for kind, _ in CRR.check_pattern(pattern)}


def _class_node(pattern: str) -> "CRR._Node":
    """The first character-class node of a parsed pattern."""
    for node in CRR._iter_nodes(CRR._parse_pattern(pattern)):
        if node.kind == "class":
            return node
    raise AssertionError(f"no class node in {pattern!r}")


class TestLintDetectsBadShapes(unittest.TestCase):
    """Every flagged shape family fires on its documented bad examples."""

    def test_nested_unbounded_quantifier_shapes_are_flagged(self):
        for pattern in (
            r"(a+)+",
            r"(a*)*b",
            r"(.*)*",
            r"(?:\w+\s*)+",
            r"(?:\s*\w+)+",
            r"((a+)+)",
            r"(?:0x[0-9a-fA-F]+|-?\d+){3,}",
            r"(?:\d{4,})+",
        ):
            with self.subTest(pattern=pattern):
                self.assertIn("nested-unbounded-quantifiers", _kinds(pattern))

    def test_unbounded_min_repeat_form_is_flagged(self):
        # {n,} is the same unbounded defect as * and +
        self.assertIn("nested-unbounded-quantifiers", _kinds(r"(?:a+){3,}"))

    def test_large_bounded_repeat_over_unbounded_body_is_flagged(self):
        # (a+){0,999}b explodes the same way once the input reaches the
        # bound; the loop bound stops mattering long before the scan does.
        for pattern in (r"(a+){0,999}b", r"(?:\w+){0,2000}"):
            with self.subTest(pattern=pattern):
                self.assertIn("nested-unbounded-quantifiers", _kinds(pattern))

    def test_corpus_style_bounded_windows_stay_clean(self):
        # The corpus's bounded lookaround windows carry no unbounded
        # quantifier in their bodies: a large outer bound alone is harmless.
        self.assertEqual(_kinds(
            r"(?:(?!@Override|public)[\s\S]){0,400}?\b\1\s*\.\s*proceed\s*\("),
            set())

    def test_ambiguous_alternation_shapes_are_flagged(self):
        for pattern in (
            r"(a|ab)+",
            r"(?:https?|http)*",
            r"(?:foo|foobar)+",
            r"(?:a|a)+",
        ):
            with self.subTest(pattern=pattern):
                self.assertIn("ambiguous-alternation-branches", _kinds(pattern))

    def test_nullable_branch_under_unbounded_repetition_is_flagged(self):
        self.assertIn("nullable-alternation-branch", _kinds(r"(?:x|)+"))

    def test_alternation_inside_a_bounded_group_is_still_flagged(self):
        # ((a|aa))+ is the same defect as (?:a|aa)+: the bounded wrapper
        # group must not shield the shared-prefix alternation from review.
        for pattern in (r"((a|aa))+b", r"(?:(?:a|aa))+b"):
            with self.subTest(pattern=pattern):
                self.assertIn("ambiguous-alternation-branches", _kinds(pattern))

    def test_nullable_branch_inside_a_bounded_group_is_still_flagged(self):
        self.assertIn("nullable-alternation-branch", _kinds(r"((x|))+"))

    def test_class_body_wide_escape_models_wide_like_the_shorthand(self):
        # \S inside a class body is the same wide alphabet as the bare \S
        # shorthand: it must fall into _class_charset's wide/control escape
        # branch, never into a concrete {..'S'..} literal set.
        for pattern in (r"[\s\S]", r"[\S]"):
            with self.subTest(pattern=pattern):
                self.assertIsNone(CRR._class_charset(_class_node(pattern)))
        # The genuinely literal spellings keep their concrete sets.
        self.assertEqual(CRR._class_charset(_class_node(r"[S]")), frozenset("S"))
        self.assertEqual(CRR._class_charset(_class_node(r"[\s]")),
                         frozenset(" \t\n\r\f\v"))

    def test_class_form_and_shorthand_form_get_identical_verdicts(self):
        # The class spelling of a wide class must be flagged exactly like
        # its regex-equivalent shorthand — the missed shapes time out real
        # re on long inputs ((?:[\s\S]{0,4}x)*y over the [\s\S]-vs-x
        # ambiguity, (?:[\s\S]|x)+ over the shared 'x' lead).
        twins = (
            (r"(?:[\s\S]{0,4}x)*y", r"(?:\S{0,4}x)*y"),
            (r"(?:[\s\S]|x)+", r"(?:\S|x)+"),
        )
        for class_form, shorthand_form in twins:
            with self.subTest(pattern=class_form):
                self.assertTrue(_kinds(class_form))
                self.assertEqual(_kinds(class_form), _kinds(shorthand_form))

    def test_large_bounded_group_alternation_is_flagged(self):
        # A bounded-but-large repetition is treated as unbounded here, same
        # as check 1: (?:a|aa){150}b is the same defect as its wrapped twin
        # ((a|aa)){150}b (flagged via check 3's mirror) — and times out
        # real re on "a"*175 + "!".
        for pattern, kind in (
            (r"(?:a|aa){150}b", "ambiguous-alternation-branches"),
            (r"(?:x|){150}b", "nullable-alternation-branch"),
        ):
            with self.subTest(pattern=pattern):
                self.assertIn(kind, _kinds(pattern))

    def test_variable_width_body_under_unbounded_repetition_is_flagged(self):
        # A bounded but variable-width element multiplies the ways the input
        # can be cut into iterations: (?:a{0,3})*b over a long a-run is
        # exponential.  The fixed-width twins in the clean list below stay
        # linear and must not be flagged.
        for pattern in (
            r"(?:a{0,3})*b",
            r"(?:[\s\S]{0,4}?)*z",
            r"(?:a{2,3})*",
            r"(?:a\w{0,10}b)*",
        ):
            with self.subTest(pattern=pattern):
                self.assertIn("variable-width-loop-body", _kinds(pattern))

    def test_large_bounded_repeat_over_variable_width_body_is_flagged(self):
        # An exact-count {N} quantifier over a variable-width body multiplies
        # a width choice per slot: (?:a{0,3}){150}b is catastrophic at a
        # handful of input characters.
        for pattern in (r"(?:a{0,3}){150}b", r"(?:[\s\S]{0,4}){200}b"):
            with self.subTest(pattern=pattern):
                self.assertIn("variable-width-loop-body", _kinds(pattern))

    def test_adjacent_nullable_width_one_elements_are_flagged(self):
        # Each of a? and b? is individually harmless, but the pair composes
        # into Fibonacci tilings: (?:a?b?)*c is exponential.
        self.assertIn("variable-width-loop-body", _kinds(r"(?:a?b?)*c"))

    def test_case_insensitive_patterns_are_reviewed_conservatively(self):
        # (?i)(?:A[a]{0,3})*c is exponential because A and a both match a;
        # the case-sensitive twin is genuinely clean.
        self.assertTrue(_kinds(r"(?i)(?:A[a]{0,3})*c"))
        self.assertEqual(_kinds(r"(?:A[a]{0,3})*c"), set())

    def test_table_level_ignorecase_flag_drives_conservative_review(self):
        # The lint sees the compiled re.IGNORECASE flag through the collected
        # table rows, not only inline (?i) groups.
        self.assertTrue(CRR._CASE_INSENSITIVE_RE.search(r"(?i)x"))
        self.assertTrue(CRR._CASE_INSENSITIVE_RE.search(r"(?im:foo)"))
        self.assertFalse(CRR._CASE_INSENSITIVE_RE.search(r"(?-i:AKIA[0-9A-Z]{16})"))

    def test_fixed_width_loop_bodies_stay_clean(self):
        # A body that always consumes the same number of characters has
        # exactly one decomposition per position: linear, not flagged.
        for pattern in (
            r"(?:ab)*",
            r"(?:a{2})*",
            r"(?:a{3})*",
            r"(?:\w{2})*",
        ):
            with self.subTest(pattern=pattern):
                self.assertEqual(_kinds(pattern), set())

    def test_boundary_pinned_variable_bodies_stay_clean(self):
        # A variable-width element followed by a disjoint mandatory literal
        # pins every iteration boundary: safe, not flagged.
        for pattern in (r"(?:a{0,2}b)*", r"(?:ab?)*", r"(?:a?b)*", r"(?:xa{0,3})*"):
            with self.subTest(pattern=pattern):
                self.assertEqual(_kinds(pattern), set())


class TestLintPassesSafeShapes(unittest.TestCase):
    """Bounded and boundary-pinned shapes stay clean."""

    def test_bounded_repetitions_do_not_backtrack_past_their_bound(self):
        for pattern in (
            r"[\s\S]{0,400}?",
            r"(?:\d{4})+",
            r"(?:a+){0,3}",
            r"(?:a+){,3}",
            r"[^)]{0,200}(?:(?:final|@\w{0,40})\s+){0,4}",
        ):
            with self.subTest(pattern=pattern):
                self.assertEqual(_kinds(pattern), set())

    def test_single_quantifiers_and_fixed_bodies_are_clean(self):
        for pattern in (
            r"a+",
            r"\d{4}-\d{4}",
            r"(?:ab)*",
            r".*.*",
            r"\b(?:AES|DES)/(?:ECB|None)\b",
        ):
            with self.subTest(pattern=pattern):
                self.assertEqual(_kinds(pattern), set())

    def test_disjoint_alternation_branches_are_clean(self):
        for pattern in (r"(?:foo|bar)+", r"(?:a|b){0,3}", r"(?:ab|cd)+"):
            with self.subTest(pattern=pattern):
                self.assertEqual(_kinds(pattern), set())

    def test_small_bounded_ambiguous_alternations_stay_clean(self):
        # The same shared-prefix and nullable shapes as the flagged list
        # stay clean under a small bound, where the iteration count caps
        # the backtrack depth: only a bound reaching _LARGE_BOUNDED_REPETITION
        # is treated as unbounded.
        for pattern in (r"(?:a|b){0,3}", r"(?:a|aa){0,3}b", r"(?:x|){2}b"):
            with self.subTest(pattern=pattern):
                self.assertEqual(_kinds(pattern), set())

    def test_catastrophic_shape_inside_a_lookaround_is_flagged(self):
        # A lookaround never consumes, but its body backtracks at every
        # start position — (?=(a+)+b)x is exponential, so lookaround bodies
        # are reviewed like any other subtree.
        self.assertIn("nested-unbounded-quantifiers", _kinds(r"(?=(a+)+b)x"))

    def test_mere_unbounded_quantifier_inside_a_loop_look_is_clean(self):
        # (?=.*x) re-evaluates per iteration start: quadratic overall — the
        # same documented family as sibling .*. .* — but the look consumes
        # nothing, so it cannot smear one iteration into the next and stays
        # linear per start position.  Only a nested-quantifier GROUP inside
        # a lookaround is catastrophic there (pinned above).
        self.assertEqual(_kinds(r"(?:(?=.*x)ab)*"), set())
        self.assertEqual(_kinds(r"(?:(?=\da+)b)+"), set())

    def test_safe_lookaround_uses_stay_clean(self):
        for pattern in (
            r"(?!foo)bar+",
            r"(?<=\w)\d+",
            r"(?:(?!@Override|public)[\s\S]){0,400}?\b\1\s*\.\s*proceed\s*\(",
        ):
            with self.subTest(pattern=pattern):
                self.assertEqual(_kinds(pattern), set())

    def test_alternation_without_unbounded_repetition_is_clean(self):
        # Prefix overlap only blows up under unbounded repetition.
        self.assertEqual(_kinds(r"(?:https?|http)://"), set())


class TestAllowlistContract(unittest.TestCase):
    """Allowlist entries name live rule ids and carry a real justification."""

    def test_every_entry_names_a_live_rule_id(self):
        patterns = CRR._collect_patterns()
        known = {rid for _, rid, _, _ in patterns}
        stale = sorted(set(CRR.ALLOWLIST) - known)
        self.assertEqual(stale, [], f"stale allowlist entries: {stale}")

    def test_every_entry_carries_a_nonempty_reason(self):
        for rid, reason in CRR.ALLOWLIST.items():
            with self.subTest(rule=rid):
                self.assertIsInstance(reason, str)
                self.assertGreater(len(reason.strip()), 20)

    def test_allowlisted_rule_is_suppressed(self):
        # A flagged shape vanishes from main()'s findings once its rule id is
        # allowlisted; main() reports exit 1 for the same finding unlisted.
        rid = "TEST-RULE"
        patterns = [("code", rid, r"(a+)+", False)]
        with mock.patch.object(CRR, "_collect_patterns", return_value=patterns):
            with mock.patch.dict(CRR.ALLOWLIST, {rid: "reviewed-safe: test entry"},
                                 clear=True):
                self.assertEqual(CRR.main([]), 0)
        with mock.patch.object(CRR, "_collect_patterns", return_value=patterns):
            with mock.patch.dict(CRR.ALLOWLIST, clear=True):
                self.assertEqual(CRR.main([]), 1)

    def test_stale_allowlist_entry_fails_closed(self):
        patterns = [("code", "OTHER-RULE", r"(?:ab)*", False)]
        with mock.patch.object(CRR, "_collect_patterns", return_value=patterns):
            with mock.patch.dict(CRR.ALLOWLIST, {"GONE-RULE": "no longer present"}):
                self.assertEqual(CRR.main([]), 2)

    def test_atomic_groups_are_reviewed_not_swallowed(self):
        # (?>...) is valid Python 3.11+ syntax: its body is reviewed like any
        # group's (an ambiguous alternation inside one is flagged), and a
        # fixed-width atomic body stays clean.
        self.assertIn("ambiguous-alternation-branches", _kinds(r"(?>a|ab)+x"))
        self.assertEqual(_kinds(r"(?>ab)*x"), set())

    def test_deeply_nested_pattern_fails_closed_not_crashed(self):
        # A valid but deeply nested pattern must come back as a parse
        # failure (exit 2 territory), never an uncaught RecursionError.
        kinds = _kinds("(" * 300 + "a+" + ")" * 300)
        self.assertEqual(kinds, {"parse-failure"})

    def test_parse_failure_fails_closed_and_is_never_allowlisted(self):
        # A pattern the parser cannot represent is a lint failure (exit 2),
        # not an allowlist-suppressible finding: the lint must not pass
        # silently over a shape it could not review.
        patterns = [("code", "SOME-RULE", r"(a+)+", False)]
        with mock.patch.object(
                CRR, "check_pattern",
                return_value=[("parse-failure", "broken")]), \
             mock.patch.object(CRR, "_collect_patterns", return_value=patterns), \
             mock.patch.dict(CRR.ALLOWLIST, {"SOME-RULE": "reviewed-safe: test entry"},
                             clear=True):
            self.assertEqual(CRR.main([]), 2)


class TestCorpusPasses(unittest.TestCase):
    """The committed rule tables are clean under the lint."""

    def test_every_committed_pattern_is_clean_or_allowlisted(self):
        findings = []
        for table, rid, pattern, ci in CRR._collect_patterns():
            if rid in CRR.ALLOWLIST:
                continue
            for kind, detail in CRR.check_pattern(pattern, case_insensitive=ci):
                findings.append(f"{rid} [{table}] {kind}: {detail}")
        self.assertEqual(findings, [])

    def test_allowlisted_rules_are_actually_flagged(self):
        # An entry only earns its place by suppressing a real finding.
        for rid in CRR.ALLOWLIST:
            flagged = [
                (table, pattern)
                for table, r, pattern, ci in CRR._collect_patterns()
                if r == rid and CRR.check_pattern(pattern, case_insensitive=ci)
            ]
            with self.subTest(rule=rid):
                self.assertTrue(
                    flagged,
                    f"allowlist entry for {rid} suppresses nothing; drop it",
                )


class TestQuadraticOverlapChecks(unittest.TestCase):
    """Check 4 catches lazy-prefix/alternation/suffix and overlapping-tail shapes."""

    def test_old_secret_assign_and_cleartext_shapes_are_flagged(self):
        old_sa = (
            r'(?i)\\?"?\s*([A-Za-z0-9_.-]*?(?:api[_-]?key|apikey|secret|password)'
            r'(?:[_-][A-Za-z0-9_.-]*|(?![A-Za-z])))\s*[:=]\s*"([^"\\]{8,})"'
        )
        old_nc = r'"(?:http|ws)://(?!localhost)[A-Za-z0-9._-]{3,}[^"]*"'
        self.assertIn("lazy-prefix-alternation-suffix", _kinds(old_sa))
        self.assertIn("overlapping-unbounded-tail", _kinds(old_nc))

    def test_atomic_group_and_complements_stay_clean(self):
        self.assertEqual(
            _kinds(r'"(?i:http|ws)://(?!localhost)(?>[A-Za-z0-9._-]{3,})[^"\r\n]*"'),
            set(),
        )
        self.assertIn(
            "overlapping-unbounded-tail",
            _kinds(r'"(?i:http|ws)://(?!localhost)(?:[A-Za-z0-9._-]{3,})[^"\r\n]*"'),
        )
        self.assertIn("overlapping-unbounded-tail", _kinds(r"(?i)[a-z]+[A-Z]+x"))
        self.assertIn("lazy-prefix-alternation-suffix", _kinds(r"[a-z]*?(?:foo|bar)(?:_[a-z]*)"))
        self.assertIn("lazy-prefix-alternation-suffix", _kinds(r"[a-z]*?(?:foo|bar)(?:[0-9]*[a-z]*)"))
        self.assertEqual(_kinds(r"(?i)[a-z]*?(?:foo|bar)(?:=[0-9]*)"), set())
        self.assertEqual(_kinds(r"[a-z]+[^a-z]*"), set())
        self.assertEqual(_kinds(r"\s+\S+"), set())
        self.assertEqual(_kinds(r".*.*"), set())

    def test_class_suffix_after_alternation_flagged_unbounded_clean_when_bounded(self):
        # Check 4 covers bare class suffixes as well as group suffixes: an
        # unbounded identifier tail after a keyword alternation can split
        # the same characters three ways.  Bounding prefix and suffix (the
        # fix applied to the flagged rule patterns) stays clean.
        self.assertIn(
            "lazy-prefix-alternation-suffix",
            _kinds(r"[A-Za-z0-9_]*(?:password|token)[A-Za-z0-9_]*"),
        )
        self.assertIn(
            "lazy-prefix-alternation-suffix",
            _kinds(r'"[^"]*(?:password|token)[^"]*"'),
        )
        self.assertEqual(
            _kinds(r"[A-Za-z0-9_]{0,128}(?:password|token)[A-Za-z0-9_]{0,128}"),
            set(),
        )
        self.assertEqual(
            _kinds(r'"[^"]{0,512}(?:password|token)[^"]{0,512}"'),
            set(),
        )


class TestRuleRegexReDoSTripwire(unittest.TestCase):
    """Wall-clock tripwire over every compiled code, native, and smali rule regex."""

    def test_all_compiled_rules_stay_bounded_on_adversarial_inputs(self):
        import time

        from lib import rules_code as RC

        full_inputs = [
            ("password_rep", 'String blob = "' + ("password_" * 6000) + '";'),
            ("pw_trailing_ws", "password" + (" " * 500) + "x"),
            ("pw_colon_ws", "password: " + (" " * 5000) + "x"),
            ("api_key_rep", 'const-string v0, "' + ("api_key_" * 2000) + '"'),
            ("unclosed_http", '"http://foo.example' + ("a" * 50000)),
            ("subdomain_dots", '"http://' + ("a." * 25000)),
            ("subdomain_labels", '"http://' + (("a" * 63 + ".") * 1000)),
            ("ws_spaces", '"' + (" \t" * 10000) + 'password"'),
            ("quotes", ('""' * 10000) + "secret"),
            ("digits", "0x" + ("1" * 20000)),
        ]
        # CRYPTO-GCM-IV-REUSE and NET-TRUST-ALL formerly scanned
        # quadratically on the 50 KB word/dot runs below; their receiver
        # and identifier prefixes are now anchored/bounded, so every rule
        # runs the full corpus.
        budget_sec = 1.0
        for table_name, table in (
            ("code", RC.COMPILED),
            ("native", RC.NATIVE_COMPILED),
            ("smali", RC.SMALI_COMPILED),
        ):
            for rule in table:
                pat = rule.get("regex_c")
                if pat is None:
                    continue
                rid = rule["id"]
                for label, sample in full_inputs:
                    with self.subTest(table=table_name, rule=rid, input=label):
                        t0 = time.monotonic()
                        pat.search(sample)
                        elapsed = time.monotonic() - t0
                        self.assertLess(
                            elapsed, budget_sec,
                            f"{rid} [{table_name}] took {elapsed:.3f}s on {label} (budget {budget_sec}s)",
                        )


if __name__ == "__main__":
    unittest.main()
