#!/usr/bin/env python3
r"""Lint rule-table regexes for catastrophic-backtracking shapes.

The static engine applies every rule regex with Python's ``re`` module to
arbitrarily large decompiled sources, so a pattern that lets one match
attempt backtrack exponentially can stall the whole scan stage on a single
machine-generated file.  Rule regexes are otherwise only safety-reviewed by
hand; this script makes the review mechanical.

The script walks every rule-table pattern — code rules, native-library
rules, smali fallback rules, and any manifest rule regex — with a small
in-repo parser (no external dependencies) and flags three shape families:

1. Unbounded repetition of an unbounded body: an unbounded quantifier
   (``*``, ``+`` or ``{n,}`` alike — and any bounded repetition of 100 or
   more, ``(a+){0,999}b``) applied to a group whose body contains another
   unbounded quantifier over a consumable subject.  The iteration
   boundaries of the outer loop become ambiguous and backtracking can
   explode exponentially with input length.
   Flagged (bad): ``(a+)+``, ``(a*)*b``, ``(.*)*``, ``(?:\w+\s*)+``,
   ``(?:0x[0-9a-fA-F]+|-?\d+){3,}``, ``(a+){0,999}b``.
   Not flagged (good): ``a+`` (one quantifier over a class is linear),
   ``[\s\S]{0,400}?`` (bounded repetition with a fixed-width body cannot
   backtrack past its bound),
   ``(?:ab)*`` (the repeated body holds no unbounded quantifier),
   ``\d{4}-\d{4}`` (fixed-width fields pin their own boundaries).

2. Ambiguous alternation under unbounded repetition: inside an unboundedly
   repeated group, two branches that can both start with the same character
   (the shared prefix multiplies the ways an iteration boundary can split
   the input, even when every branch has bounded length), or a branch that
   can match empty (the engine then walks empty iterations).  Alternations
   wrapped in bounded groups are analysed too (``((a|aa))+`` ≡ ``(?:a|aa)+``),
   and like check 1 a bounded repetition of 100 or more is treated as
   unbounded (``(?:a|aa){150}b``).
   Flagged (bad): ``(a|ab)+``, ``(?:x|)+``, ``(?:https?|http)*``,
   ``(?:a|aa){150}b``.
   Not flagged (good): ``(?:foo|bar)+`` (disjoint leading characters),
   ``(?:a|b){0,3}`` (bounded context cannot loop).

3. Variable-width body under unbounded (or bounded-but-large) repetition:
   a bounded but variable-width element (``a{0,3}``, ``[\s\S]{0,4}?``) that
   can absorb the same characters its neighbours can start with multiplies
   the ways the input can be cut into iterations, and so do two adjacent
   nullable width-1 elements (``(?:a?b?)*c``).  A fixed-width body
   (``(?:ab)*``) has exactly one decomposition per position and stays
   linear.
   Flagged (bad): ``(?:a{0,3})*b``, ``(?:[\s\S]{0,4}?)*z``, ``(?:a?b?)*c``,
   ``(?:a{0,3}){150}b``, ``(?:[\s\S]{0,4}){200}b``.
   Not flagged (good): ``(?:a{0,2}b)*`` and ``(?:ab?)*`` (a disjoint
   mandatory element pins every iteration boundary), ``(?:a{2})*``.

Case-insensitive patterns (an inline ``(?i)``-style flag, or a rule table
compiling with ``re.IGNORECASE``) are reviewed in the conservative
unknown-overlaps-anything direction: ``A`` and ``a`` both match ``a``, so
no concrete leading-character set can be trusted.

Lookaround bodies are parsed and reviewed like any other subtree: they
never consume, but their own backtracking runs at every start position, so
``(?=(a+)+b)x`` is as catastrophic as ``(a+)+b``.

Documented limitations, accepted to keep the heuristic conservative and
readable: sibling (non-nested) unbounded quantifiers such as ``.*.*`` are
quadratic at worst, not exponential, and are not flagged.  Bounded
outer repetitions are treated as unbounded once the bound reaches 100
(``{n,m}`` below that stays clean because the iteration count — and with
it the backtrack depth — is capped).  A pattern the
conservative heuristic flags but a manual review proves safe — for example
an unbounded loop whose iteration boundaries are pinned by a mandatory
literal separator — is recorded in the allowlist below with its rule id and
the reason it cannot backtrack catastrophically.  Every allowlist entry
must name a rule id that still exists in a rule table; a stale entry fails
the lint.

Exit codes: 0 = every pattern clean or allowlisted; 1 = unallowlisted
finding(s); 2 = the lint itself could not run (unreadable rule table,
pattern parse failure, or a stale allowlist entry).
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
venv_py = ROOT / ".venv" / "bin" / "python"
if __name__ == "__main__" and venv_py.exists() and Path(sys.executable).resolve() != venv_py.resolve():
    os.execv(str(venv_py), [str(venv_py)] + sys.argv)

if str(ROOT / "audit") not in sys.path:
    sys.path.insert(0, str(ROOT / "audit"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib import rules_code as RC  # noqa: E402
from lib import rules_manifest as RM  # noqa: E402


# --------------------------------------------------------------------------
# Pattern parser
# --------------------------------------------------------------------------

class _Node:
    """One parsed regex atom together with the quantifier applied to it.

    ``qmin``/``qmax`` are the repetition bounds applied to this node, with
    ``qmax=None`` meaning unbounded (``*``, ``+``, ``{n,}``).  ``start``/
    ``end`` locate the node within ``src`` so findings can quote it.  Groups
    carry one child (an alternation node); alternations carry their branch
    sequences; leaves carry neither.
    """

    __slots__ = ("kind", "qmin", "qmax", "child", "branches", "src", "start", "end", "atomic")

    def __init__(self, kind: str, qmin: int = 1, qmax: int | None = 1,
                 child: "_Node | None" = None,
                 branches: "list[list[_Node]] | None" = None,
                 src: str = "", start: int = 0, end: int = 0,
                 atomic: bool = False):
        self.kind = kind  # group | alt | lit | class | dot | anchor | look | backref
        self.qmin = qmin
        self.qmax = qmax
        self.child = child
        self.branches = branches
        self.src = src
        self.start = start
        self.end = end
        self.atomic = atomic

    def text(self) -> str:
        """The node's original source text."""
        return self.src[self.start:self.end]


class _ParseError(ValueError):
    """A pattern the parser cannot represent (the lint fails closed on it)."""


# An inline case-insensitive flag group: (?i), (?i:...), (?im), (?im:...).
# (?-i:...) scopes case-SENSITIVITY back on and is deliberately not matched.
_CASE_INSENSITIVE_RE = re.compile(r"\(\?[a-z]*i[a-z-]*[:)]")


class _Parser:
    """Recursive-descent parser over the Python ``re`` syntax subset the
    rule tables use.  It does not need to be a complete ``re`` grammar — a
    pattern it cannot parse fails the lint loudly (exit 2) rather than
    silently passing an unreviewed shape."""

    def __init__(self, pattern: str):
        self.p = pattern
        self.i = 0

    # -- helpers ----------------------------------------------------------
    def _peek(self) -> str:
        return self.p[self.i] if self.i < len(self.p) else ""

    def _take(self) -> str:
        ch = self._peek()
        self.i += 1
        return ch

    def _expect(self, ch: str) -> None:
        if self._take() != ch:
            raise _ParseError(f"expected {ch!r} at offset {self.i - 1} in {self.p!r}")

    # -- grammar ----------------------------------------------------------
    def parse(self) -> _Node:
        alt = self._parse_alt()
        if self.i != len(self.p):
            raise _ParseError(f"trailing input at offset {self.i} in {self.p!r}")
        return alt

    def _parse_alt(self) -> _Node:
        branches = [self._parse_seq()]
        while self._peek() == "|":
            self._take()
            branches.append(self._parse_seq())
        return _Node("alt", branches=branches, src=self.p, start=0, end=len(self.p))

    def _parse_seq(self) -> list[_Node]:
        items: list[_Node] = []
        while self.i < len(self.p) and self._peek() not in "|)":
            items.append(self._parse_item())
        return items

    def _parse_item(self) -> _Node:
        node = self._parse_atom()
        return self._parse_quantifier(node)

    def _parse_quantifier(self, node: _Node) -> _Node:
        ch = self._peek()
        qmin: int | None = 1
        qmax: int | None = 1
        if ch == "*":
            self._take()
            qmin, qmax = 0, None
        elif ch == "+":
            self._take()
            qmin, qmax = 1, None
        elif ch == "?":
            self._take()
            qmin, qmax = 0, 1
        elif ch == "{":
            bounds = self._parse_braces()
            if bounds is not None:
                qmin, qmax = bounds
        if (qmin, qmax) != (1, 1):
            # Lazy (?) and possessive (+) suffixes change exploration order,
            # never the repetition bounds, so both are accepted and ignored.
            if self._peek() and self._peek() in "?+":
                self._take()
        node.qmin = qmin
        node.qmax = qmax
        return node

    def _parse_braces(self) -> "tuple[int, int | None] | None":
        # '{' at this position is a quantifier only when it closes as
        # {n}, {n,}, {n,m} or {,m}; otherwise it is a literal brace.
        save = self.i
        self._take()  # consume '{'
        digits: list[str] = []
        while self._peek().isdigit():
            digits.append(self._take())
        lo: int | None = int("".join(digits)) if digits else None
        hi: int | None = lo
        if self._peek() == ",":
            self._take()
            hi_digits: list[str] = []
            while self._peek().isdigit():
                hi_digits.append(self._take())
            hi = int("".join(hi_digits)) if hi_digits else None
        if self._peek() != "}":
            self.i = save
            return None
        self._take()  # consume '}'
        if lo is None:
            if hi is None:
                self.i = save  # '{}' or '{,}': not a quantifier in re
                return None
            lo = 0  # '{,m}' is the {0,m} form
        return lo, hi

    def _parse_atom(self) -> _Node:
        start = self.i
        ch = self._take()
        if ch == "(":
            return self._parse_group(start)
        if ch == "[":
            return self._parse_class(start)
        if ch == ".":
            return _Node("dot", src=self.p, start=start, end=self.i)
        if ch == "\\":
            return self._parse_escape(start)
        if ch in "^$":
            return _Node("anchor", src=self.p, start=start, end=self.i)
        if ch in "*+?":
            raise _ParseError(f"nothing to repeat at offset {start} in {self.p!r}")
        if ch == ")":
            raise _ParseError(f"unbalanced parenthesis at offset {start} in {self.p!r}")
        return _Node("lit", src=self.p, start=start, end=self.i)

    def _parse_group(self, start: int) -> _Node:
        # '(' already consumed.  Dispatch on the group prefix; comments
        # vanish, lookarounds parse their body as a real (zero-width)
        # subtree so catastrophic shapes inside them are still reviewed,
        # and everything else parses its body as a nested alternation.
        if self._peek() == "?":
            self._take()
            ch = self._peek()
            if ch == "#":  # (?#...) comment
                while self._peek() and self._peek() != ")":
                    self._take()
                self._expect(")")
                return _Node("anchor", src=self.p, start=start, end=self.i)
            if ch in "=!":  # lookahead
                self._take()
                child = self._parse_alt()
                self._expect(")")
                return _Node("look", child=child, src=self.p, start=start, end=self.i)
            if self.p[self.i:self.i + 2] == "<=" or self.p[self.i:self.i + 2] == "<!":
                # lookbehind: two-character prefix
                self._take()
                self._take()
                child = self._parse_alt()
                self._expect(")")
                return _Node("look", child=child, src=self.p, start=start, end=self.i)
            if ch == "P" or ch == "<":
                if ch == "P":
                    self._take()
                    if self._peek() == "=":  # (?P=name) backreference
                        self._take()
                        while self._peek() and self._peek() != ")":
                            self._take()
                        self._expect(")")
                        return _Node("backref", src=self.p, start=start, end=self.i)
                    if self.p[self.i:self.i + 1] == "<":  # (?P<name>...)
                        self._take()
                else:  # (?<name>...)
                    self._take()
                while self._peek() and self._peek() != ">":
                    self._take()
                self._expect(">")
                # fall through: a named capture group body follows
            elif ch == ">":
                # atomic group (Python 3.11+): its body never backtracks
                # out of the group, but it backtracks internally and its
                # width/leading analysis is the same as any group's, so it
                # is reviewed as one rather than passed unreviewed.
                self._take()
                child = self._parse_alt()
                self._expect(")")
                return _Node("group", child=child, src=self.p,
                             start=start, end=self.i, atomic=True)
            elif ch == ":":
                self._take()
                # fall through: a non-capturing group body follows
            else:
                # inline flags: (?i), (?i:...), (?-ms:...) — consume the
                # flag letters, then either a ')' or a group body follows.
                while self._peek() and self._peek() not in "):":
                    self._take()
                if self._peek() == ")":
                    self._take()
                    return _Node("anchor", src=self.p, start=start, end=self.i)
                self._take()  # consume ':' and fall through
        child = self._parse_alt()
        self._expect(")")
        return _Node("group", child=child, src=self.p, start=start, end=self.i)

    def _parse_class(self, start: int) -> _Node:
        # '[' already consumed; ']' directly after (or after '^') is literal.
        if self._peek() == "^":
            self._take()
        if self._peek() == "]":
            self._take()
        while self.i < len(self.p) and self._peek() != "]":
            ch = self._take()
            if ch == "\\":
                if self.i >= len(self.p):
                    raise _ParseError(f"dangling escape in class in {self.p!r}")
                self._take()
        if self._peek() != "]":
            raise _ParseError(f"unterminated character class in {self.p!r}")
        self._take()
        return _Node("class", src=self.p, start=start, end=self.i)

    def _parse_escape(self, start: int) -> _Node:
        # '\\' already consumed.
        ch = self._take()
        if ch in "dDwWsS":
            return _Node("class", src=self.p, start=start, end=self.i)
        if ch in "bBAZzG":
            return _Node("anchor", src=self.p, start=start, end=self.i)
        if ch.isdigit():  # \1..\99 backreference (\0 is an octal literal)
            if self._peek().isdigit():
                self._take()
            return _Node("backref", src=self.p, start=start, end=self.i)
        if ch == "g":  # \g<name> / \g<n> backreference
            if self._peek() == "<":
                while self._peek() and self._peek() != ">":
                    self._take()
                self._expect(">")
            return _Node("backref", src=self.p, start=start, end=self.i)
        if ch == "N":  # \N{NAME}
            if self._peek() == "{":
                while self._peek() and self._peek() != "}":
                    self._take()
                self._expect("}")
            return _Node("lit", src=self.p, start=start, end=self.i)
        if ch == "":
            raise _ParseError(f"dangling escape at end of {self.p!r}")
        return _Node("lit", src=self.p, start=start, end=self.i)

    def src(self, node: _Node) -> str:
        """The node's original source text."""
        return self.p[node.start:node.end]


_PARSER_CACHE: "dict[str, _Node]" = {}


def _parse_pattern(pattern: str) -> _Node:
    """Parse a pattern once and reuse the tree across checks."""
    tree = _PARSER_CACHE.get(pattern)
    if tree is None:
        tree = _Parser(pattern).parse()
        _PARSER_CACHE[pattern] = tree
    return tree


# --------------------------------------------------------------------------
# Width model and checks
# --------------------------------------------------------------------------

def _seq_width(items: "list[_Node]") -> "tuple[int, int | None]":
    """(min, max) match length of a branch sequence, None meaning unbounded.

    Each element's intrinsic width is scaled by its own quantifier: ``a?``
    alone makes a sequence nullable, ``a{0,3}`` makes it variable-width —
    ignoring that would hide exactly the shapes the checks exist for.
    """
    lo, hi = 0, 0
    for it in items:
        wmin, wmax = _quantified_width(it)
        lo += wmin
        if hi is not None:
            hi = None if wmax is None else hi + wmax
    return lo, hi


def _node_width(node: _Node) -> "tuple[int, int | None]":
    if node.kind == "group" and node.child is not None:
        return _alt_width(node.child)
    if node.kind == "alt":
        return _alt_width(node)
    if node.kind in ("anchor", "look"):
        return 0, 0
    if node.kind == "backref":
        # A backreference consumes whatever its group matched: unknown width.
        return 0, None
    return 1, 1  # lit, class, dot


def _quantified_width(el: _Node) -> "tuple[int, int | None]":
    """(min, max) match length of an element including its quantifier."""
    swmin, swmax = _node_width(el)
    lo = swmin * el.qmin
    if swmax is None or el.qmax is None:
        return lo, None
    return lo, swmax * el.qmax


def _alt_width(alt: _Node) -> "tuple[int, int | None]":
    lo: int | None = None
    hi: int | None = None
    for idx, branch in enumerate(alt.branches or []):
        wmin, wmax = _seq_width(branch)
        lo = wmin if idx == 0 else min(lo, wmin)
        if idx == 0:
            hi = wmax
        elif hi is not None and wmax is not None:
            hi = max(hi, wmax)
        else:
            hi = None
    return (lo or 0), hi


def _iter_nodes(node: _Node, descend_looks: bool = True):
    """Yield every node in the subtree, including the node itself.

    Lookaround bodies are descended into by default (they never consume,
    but their own backtracking runs at every start position, so a
    catastrophic shape inside a lookahead is reviewed like any other);
    ``descend_looks=False`` stops at them for analyses about what the
    enclosing loop's iterations can consume."""
    yield node
    if node.kind in ("group", "look") and node.child is not None:
        if node.kind == "look" and not descend_looks:
            return
        yield from _iter_nodes(node.child, descend_looks)
    elif node.kind == "alt" and node.branches is not None:
        for branch in node.branches:
            for item in branch:
                yield from _iter_nodes(item, descend_looks)


def _body_has_unbounded_quantifier(node: _Node) -> bool:
    """True when the subtree contains an unbounded quantifier over a
    consumable subject — the nested shape that makes an outer loop's
    iteration boundaries ambiguous.  Lookaround contents do not count here:
    they consume nothing, so they cannot smear one iteration into the next
    (a catastrophic shape inside a lookaround is still flagged, but by the
    root-level walk reviewing the lookaround's own subtree)."""
    for sub in _iter_nodes(node, descend_looks=False):
        if sub.qmax is not None:
            continue
        if sub.kind in ("lit", "class", "dot", "backref"):
            return True
        if sub.kind == "group":
            _, wmax = _node_width(sub)
            if wmax is None or wmax > 0:
                return True
    return False


# Outer repetitions above this bound are treated as unbounded for checks 1
# and 2: a bounded-but-large loop over an unbounded body — ``(a+){0,999}b``
# — has the same ambiguous-iteration explosion once the input reaches the
# bound, and the same holds for an ambiguous alternation under a
# bounded-but-large loop (``(?:a|aa){150}b`` ≡ ``(?:a|aa)+`` at the bound).
# The corpus's bounded windows (``{0,400}`` lookaround consumers and the
# like) carry no unbounded quantifier in their bodies and stay clean.
_LARGE_BOUNDED_REPETITION = 100


def _check_nested_unbounded(root: _Node) -> "list[tuple[str, str]]":
    r"""Check 1: an unbounded (or bounded-but-large) quantifier over a group
    whose body contains another unbounded quantifier (``(a+)+``, ``(.*)*``,
    ``(\w+\s*)+``, ``(?:x|y\d+){3,}``, ``(a+){0,999}b``).  ``*``, ``+`` and
    ``{n,}`` are the same defect."""
    out: "list[tuple[str, str]]" = []
    for node in _iter_nodes(root):
        if node.kind != "group":
            continue
        if node.qmax is not None and node.qmax < _LARGE_BOUNDED_REPETITION:
            continue
        if node.child is not None and _body_has_unbounded_quantifier(node.child):
            out.append((
                "nested-unbounded-quantifiers",
                f"unbounded group quantifier over a body containing another "
                f"unbounded quantifier: {node.text()!r}",
            ))
    return out


# Leading-character sets: a frozenset of concrete characters, or None when
# the set is unknown/wide (dot, negated or complement classes, backrefs) and
# therefore treated as overlapping with anything.
_CHARSET_CAP = 512


def _class_charset(node: _Node) -> "frozenset[str] | None":
    """Concrete leading characters of a class-like node, None if unknown."""
    src = node.text()
    if not src.startswith("["):
        if src == ".":
            return None
        if src == "\\d":  # shorthand classes with known alphabets
            return frozenset("0123456789")
        if src == "\\w":
            return frozenset("abcdefghijklmnopqrstuvwxyz"
                             "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
        if src == "\\s":
            return frozenset(" \t\n\r\f\v")
        return None  # \D \W \S and anything else: wide
    body = src[1:-1]
    if body.startswith("^"):
        return None
    chars: "set[str]" = set()
    i = 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            i += 2
            if nxt == "d":
                chars.update("0123456789")
            elif nxt == "w":
                chars.update("abcdefghijklmnopqrstuvwxyz"
                             "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
            elif nxt == "s":
                chars.update(" \t\n\r\f\v")
            elif nxt in "DSWnNrRtFxX0bBvVauU":  # wide or control: give up
                return None
            else:
                chars.add(nxt)
            continue
        if i + 2 < len(body) and body[i + 1] == "-":
            lo, hi = ch, body[i + 2]
            i += 3
            if ord(hi) - ord(lo) > _CHARSET_CAP or ord(lo) > ord(hi):
                return None
            chars.update(chr(c) for c in range(ord(lo), ord(hi) + 1))
            continue
        chars.add(ch)
        i += 1
    if len(chars) > _CHARSET_CAP:
        return None
    return frozenset(chars)


def _branch_leading_chars(branch: "list[_Node]",
                          case_insensitive: bool = False) -> "frozenset[str] | None":
    """Leading characters a branch can start with, None if unknown.

    Zero-width assertions are skipped; a nullable leading element lets the
    scan continue to the next element (its characters are still possible
    first characters).  Under case-insensitivity every concrete set is
    unknown (``A`` and ``a`` both match ``a``), so the conservative
    unknown-overlaps-anything direction applies wholesale."""
    if case_insensitive:
        return None
    chars: "set[str]" = set()
    for item in branch:
        if item.kind in ("anchor", "look"):
            continue
        if item.kind == "backref":
            return None
        if item.kind == "group" and item.child is not None:
            got: "frozenset[str] | None" = set()
            nullable = False
            for br in item.child.branches or []:
                wmin, _ = _seq_width(br)
                if wmin == 0:
                    nullable = True
                bc = _branch_leading_chars(br, case_insensitive)
                if bc is None:
                    got = None
                elif got is not None:
                    got = set(got) | set(bc)
            if got is None:
                return None
            chars.update(got)
            if not nullable and item.qmin >= 1:
                return frozenset(chars)
            continue
        cs: "frozenset[str] | None"
        if item.kind == "lit":
            src = item.text()
            if len(src) == 1:
                cs = frozenset(src)
            elif src.startswith("\\") and len(src) == 2:
                cs = frozenset(src[1])
            else:  # \xhh, \N{...}, multi-char escapes: unknown
                cs = None
        else:
            cs = _class_charset(item)
        if cs is None:
            return None
        chars.update(cs)
        if item.qmin >= 1:
            return frozenset(chars)
        # quantified 0 times: keep scanning for further leading characters
    return frozenset(chars) if chars else frozenset()


def _check_ambiguous_alternation(root: _Node,
                                 case_insensitive: bool = False) -> "list[tuple[str, str]]":
    """Check 2: inside an unboundedly repeated group, alternation branches
    that can both start with the same character (``(a|ab)+`` — the shared
    prefix multiplies the ways an iteration boundary can split the input,
    even when every branch has bounded length), or a branch that can match
    empty (``(?:x|)+`` — the engine walks empty iterations).  Alternations
    wrapped in bounded groups are analysed too: ``((a|aa))+`` is the same
    defect as ``(?:a|aa)+``, and like check 1 a bounded repetition of
    ``_LARGE_BOUNDED_REPETITION`` or more is treated as unbounded
    (``(?:a|aa){150}b``)."""
    out: "list[tuple[str, str]]" = []
    for node in _iter_nodes(root):
        if node.kind != "group" or (node.qmax is not None
                                    and node.qmax < _LARGE_BOUNDED_REPETITION):
            continue
        if node.child is None:
            continue
        for alt in _iter_nodes(node.child):
            if alt.kind != "alt" or len(alt.branches or []) < 2:
                continue
            branches = alt.branches
            for br in branches:
                wmin, _ = _seq_width(br)
                if wmin == 0:
                    out.append((
                        "nullable-alternation-branch",
                        f"branch that can match empty inside an unboundedly "
                        f"repeated group: {node.text()!r}",
                    ))
                    break
            infos = [_branch_leading_chars(br, case_insensitive)
                     for br in branches]
            stop = False
            for i in range(len(infos)):
                if stop:
                    break
                for j in range(i + 1, len(infos)):
                    ci, cj = infos[i], infos[j]
                    if ci is None or cj is None:
                        overlap = True  # unknown/wide: assume the worst
                    else:
                        overlap = bool(ci & cj)
                    if overlap:
                        out.append((
                            "ambiguous-alternation-branches",
                            f"alternation branches sharing a leading "
                            f"character inside an unboundedly repeated "
                            f"group: {node.text()!r}",
                        ))
                        stop = True
                        break
    return out


def _element_leading_chars(el: _Node,
                           case_insensitive: bool = False) -> "frozenset[str] | None":
    """Leading characters of one sequence element (group-aware)."""
    if case_insensitive:
        return None
    if el.kind == "group" and el.child is not None:
        got: "set[str] | None" = set()
        for br in el.child.branches or []:
            bc = _branch_leading_chars(br, case_insensitive)
            if bc is None:
                return None
            got = set(got or set()) | set(bc)
        return frozenset(got) if got is not None else None
    if el.kind == "lit":
        src = el.text()
        if len(src) == 1:
            return frozenset(src)
        if src.startswith("\\") and len(src) == 2:
            return frozenset(src[1])
        return None
    return _class_charset(el)


def _check_variable_width_loop(root: _Node,
                               case_insensitive: bool = False) -> "list[tuple[str, str]]":
    r"""Check 3: an unbounded loop whose body holds a bounded but
    variable-width element (``a{0,3}``, ``[\s\S]{0,4}?``) that can absorb the
    same characters its neighbours can start with.  A fixed-width body
    (``(?:ab)*``) has exactly one decomposition per position and stays
    linear; a variable one multiplies the ways the input can be cut into
    iterations.  ``(?:a{0,3})*b`` over a long ``a``-run is exponential."""
    out: "list[tuple[str, str]]" = []
    for node in _iter_nodes(root):
        if node.kind != "group" or node.child is None:
            continue
        if node.qmax is not None and node.qmax < _LARGE_BOUNDED_REPETITION:
            continue
        for branch in node.child.branches or []:
            head = _branch_leading_chars(branch)
            for idx, el in enumerate(branch):
                wmin, wmax = _quantified_width(el)
                if wmax is None or wmax < 2 or wmax <= wmin:
                    # Not a variable-width element — but two adjacent
                    # nullable width-1 elements compose into the same
                    # Fibonacci-tiling ambiguity: (?:a?b?)*c is exponential
                    # even though a? and b? are each individually harmless.
                    if idx + 1 < len(branch):
                        nmin, nmax = _quantified_width(branch[idx + 1])
                        if (wmax is not None and wmin == 0 and wmax <= 1
                                and nmax is not None and nmin == 0 and nmax <= 1):
                            out.append((
                                "variable-width-loop-body",
                                f"adjacent nullable width-1 elements "
                                f"{el.text()!r}{branch[idx + 1].text()!r} "
                                f"inside an unboundedly repeated group: "
                                f"{node.text()!r}",
                            ))
                            break
                    continue
                lead = _element_leading_chars(el, case_insensitive)
                target: "frozenset[str] | None" = None
                for nxt in branch[idx + 1:]:
                    nmin, _ = _quantified_width(nxt)
                    if nmin > 0:
                        target = _element_leading_chars(nxt, case_insensitive)
                        break
                if target is None:
                    target = head  # across the iteration boundary
                if lead is None or target is None or (lead & target):
                    out.append((
                        "variable-width-loop-body",
                        f"bounded variable-width element {el.text()!r} inside "
                        f"an unboundedly repeated group: {node.text()!r}",
                    ))
                    break
    return out


_WS_CHARS = frozenset(" \t\n\r\f\v")
_COMPLEMENT_PAIRS = frozenset({
    (r"\s", r"\S"), (r"\S", r"\s"),
    (r"\d", r"\D"), (r"\D", r"\d"),
    (r"\w", r"\W"), (r"\W", r"\w"),
})


def _fold_charset(chars: "frozenset[str] | None",
                  case_insensitive: bool) -> "frozenset[str] | None":
    """Case-fold a concrete charset when ``case_insensitive`` is True."""
    if chars is None or not case_insensitive:
        return chars
    return frozenset(c.lower() for c in chars)


def _negated_class_excluded(node: _Node,
                            case_insensitive: bool = False) -> "frozenset[str] | None":
    """Characters explicitly excluded by a negated class ``[^...]``, or None."""
    src = node.text()
    if not (src.startswith("[^") and src.endswith("]")):
        return None
    inner = "[" + src[2:]
    fake = _Node("class", src=inner, start=0, end=len(inner))
    return _fold_charset(_class_charset(fake), case_insensitive)


def _class_pair_overlaps(left: _Node, right: _Node,
                         case_insensitive: bool = False) -> bool:
    """Return True when two class nodes can match a common character."""
    if (left.text(), right.text()) in _COMPLEMENT_PAIRS:
        return False
    l_set = _fold_charset(_class_charset(left), case_insensitive)
    r_set = _fold_charset(_class_charset(right), case_insensitive)
    if l_set is not None and r_set is not None:
        return bool(l_set & r_set)
    # Check disjoint positive vs negated class (e.g. `[a-z]+[^a-z]*`).
    if l_set is not None and r_set is None:
        r_excl = _negated_class_excluded(right, case_insensitive)
        if r_excl is not None and l_set <= r_excl:
            return False
    if r_set is not None and l_set is None:
        l_excl = _negated_class_excluded(left, case_insensitive)
        if l_excl is not None and r_set <= l_excl:
            return False
    return True


def _unwrap_unbounded_class(node: _Node) -> "_Node | None":
    """Return the underlying unbounded class node, skipping non-atomic wrappers."""
    if node.atomic:
        return None
    if node.kind == "class" and node.qmax is None:
        return node
    if (node.kind == "group" and node.child is not None
            and len(node.child.branches or []) == 1):
        br = node.child.branches[0]
        if len(br) == 1 and br[0].kind == "class":
            inner = br[0]
            if node.qmax is None or inner.qmax is None:
                return inner
    return None


def _suffix_overlaps_prefix(prefix_cls: _Node, suf: _Node,
                            case_insensitive: bool = False) -> bool:
    """True when an unbounded suffix shares characters with prefix.

    Covers group suffixes (e.g. ``(?:[_-][A-Za-z0-9_.-]*)``) and bare class
    suffixes (``[A-Za-z0-9_]*`` after a keyword alternation): both let the
    same characters be split between prefix, alternation, and suffix in
    quadratically many ways on adversarial input.  Bounded suffixes stay
    clean — the fix for a flagged rule is a bound, not an allowlist entry.
    """
    p_set = _fold_charset(_class_charset(prefix_cls), case_insensitive)
    if suf.kind == "class":
        return (suf.qmax is None
                and _class_pair_overlaps(prefix_cls, suf, case_insensitive))
    if suf.kind != "group" or suf.child is None:
        return False
    for br in suf.child.branches or []:
        if not br:
            continue
        # Inspect leading char and any unbounded class inside the branch body
        # (so `(?:[_-][A-Za-z0-9_.-]*)` is caught while `(?:=[a-z]*)` only
        # overlaps when `=` or `[a-z]` overlaps the prefix).
        first = br[0]
        if first.kind == "class" and first.qmax is None:
            if _class_pair_overlaps(prefix_cls, first, case_insensitive):
                return True
            if first.qmin >= 1:
                continue
        f_lead = _element_leading_chars(first, False)
        if case_insensitive and f_lead is not None:
            f_lead = _fold_charset(f_lead, True)
        for el in br:
            if el.kind == "class" and el.qmax is None and _class_pair_overlaps(prefix_cls, el, case_insensitive):
                return True
        if suf.qmax is None and (p_set is None or f_lead is None or bool(p_set & f_lead)):
            return True
    return False


def _check_quadratic_overlap(root: _Node,
                             case_insensitive: bool = False) -> "list[tuple[str, str]]":
    """Check 4: sibling unbounded quantifiers that can backtrack quadratically.

    Flags two concrete shapes:
    - Adjacent non-atomic unbounded character classes (including single-class
      non-atomic groups) where a non-whitespace class is immediately followed
      by an overlapping unbounded class (e.g. ``[A-Za-z0-9._-]{3,}[^"]*``).
      Bare ``.*.*``, exact shorthand complements (``\\s+\\S+``, ``\\d+\\D+``,
      ``\\w+\\W+``), and disjoint negated pairs (``[a-z]+[^a-z]*``) stay clean.
    - A non-whitespace unbounded prefix class immediately before a keyword
      alternation group and an unbounded suffix over the same alphabet (e.g.
      ``[A-Za-z0-9_.-]*?(?:key|secret)(?:[_-][A-Za-z0-9_.-]*)``).
    Atomic groups ``(?>...)`` never backtrack out into a following sibling and
    are excluded as the left-hand side of a pair.
    """
    out: "list[tuple[str, str]]" = []
    for node in _iter_nodes(root):
        if node.kind != "alt" or node.branches is None:
            continue
        for branch in node.branches:
            for i in range(len(branch) - 1):
                cur = branch[i]
                cur_cls = _unwrap_unbounded_class(cur)
                if cur_cls is None:
                    continue
                c_set = _fold_charset(_class_charset(cur_cls), case_insensitive)
                if c_set is not None and c_set <= _WS_CHARS:
                    continue
                nxt = branch[i + 1]
                # Adjacent overlapping unbounded character classes.
                if (nxt.kind == "class" and nxt.qmax is None
                        and _class_pair_overlaps(cur_cls, nxt, case_insensitive)):
                    out.append((
                        "overlapping-unbounded-tail",
                        f"adjacent overlapping unbounded classes "
                        f"{cur.text()!r}{nxt.text()!r} can backtrack quadratically",
                    ))
                # Unbounded identifier/content prefix + alternation group + unbounded suffix.
                if (i + 2 < len(branch)
                        and nxt.kind == "group" and nxt.child is not None
                        and len(nxt.child.branches or []) >= 2):
                    suf = branch[i + 2]
                    suf_unbounded = suf.qmax is None or _body_has_unbounded_quantifier(suf)
                    if suf_unbounded and _suffix_overlaps_prefix(cur_cls, suf, case_insensitive):
                        out.append((
                            "lazy-prefix-alternation-suffix",
                            f"unbounded prefix {cur.text()!r}, alternation group, "
                            f"and unbounded suffix {suf.text()!r} can backtrack quadratically",
                        ))
    return out


def check_pattern(pattern: str,
                  case_insensitive: bool | None = None) -> "list[tuple[str, str]]":
    """Run every check over one pattern; returns (kind, detail) findings.

    ``case_insensitive`` defaults to auto-detecting an inline ``(?i)``-style
    flag in the pattern; callers that compile the pattern with the
    ``re.IGNORECASE`` flag pass it explicitly."""
    if case_insensitive is None:
        case_insensitive = bool(_CASE_INSENSITIVE_RE.search(pattern))
    try:
        tree = _parse_pattern(pattern)
    except _ParseError as exc:
        return [("parse-failure", str(exc))]
    except RecursionError:
        # Deeply nested (but valid) patterns fail closed like any other
        # pattern the parser cannot represent, instead of crashing the lint.
        return [("parse-failure",
                 f"pattern nested too deeply to review: {pattern[:80]!r}")]
    findings = _check_nested_unbounded(tree)
    findings += _check_ambiguous_alternation(tree, case_insensitive)
    findings += _check_variable_width_loop(tree, case_insensitive)
    findings += _check_quadratic_overlap(tree, case_insensitive)
    return findings


# --------------------------------------------------------------------------
# Rule-table collection and allowlist
# --------------------------------------------------------------------------

def _collect_patterns() -> "list[tuple[str, str, str, bool]]":
    """Every rule-table pattern as (table, rule id, pattern, case-insensitive).

    The last element records whether the pattern matches without case
    distinction: either the table compiles it with ``re.IGNORECASE`` or the
    pattern carries an inline ``(?i)``-style flag.  Case-folded leading
    characters make concrete set analysis unsound, so such patterns are
    reviewed in the conservative unknown-overlaps-anything direction.

    Manifest rules decide by predicate over parsed payloads rather than by
    regex, so their entries carry no ``regex`` key today; the walk includes
    them so a future manifest regex lands under the same review."""
    patterns: "list[tuple[str, str, str, bool]]" = []
    for rule in RC.RULES:
        patterns.append(("code", rule["id"], rule["regex"],
                         bool(_CASE_INSENSITIVE_RE.search(rule["regex"]))))
    for rule in RC.NATIVE_RULES:
        if rule.get("regex"):
            flags = rule.get("flags", re.MULTILINE)
            ci = bool(flags & re.IGNORECASE) or bool(
                _CASE_INSENSITIVE_RE.search(rule["regex"]))
            patterns.append(("native", rule["id"], rule["regex"], ci))
    for rule in RC.SMALI_RULES:
        patterns.append(("smali", rule["id"], rule["regex"],
                         bool(_CASE_INSENSITIVE_RE.search(rule["regex"]))))
    for rule in RM.MANIFEST_RULES.values():
        if rule.get("regex"):
            patterns.append(("manifest", rule["id"], rule["regex"],
                             bool(_CASE_INSENSITIVE_RE.search(rule["regex"]))))
    return patterns


# Patterns the conservative heuristic flags that a manual review proved
# safe.  Keys are rule ids; values are the reason the flagged shape cannot
# backtrack catastrophically.  Every key must name a rule id that still
# exists in a rule table (a stale entry fails the lint).
ALLOWLIST: "dict[str, str]" = {
    "KT-STATIC-IV": (
        "The {3,} byteArrayOf element loop is pinned by the literal comma "
        "separator: the hex/decimal digit runs and the surrounding \\s* "
        "cannot span a ',', so iteration boundaries are unambiguous and "
        "backtracking stays linear.  The leading-character overlap between "
        "the 0x… and decimal alternation branches resolves within one "
        "token — the branch is abandoned at the first character of the "
        "opposing shape."
    ),
    "WEB-SSL-ERROR": (
        "Flagged only for the alternation inside the bounded window's "
        "zero-width guard (?:(?!@Override|public|private|protected|fun|"
        "\\bclass\\b)[\\s\\S]){0,400}?.  The lookahead consumes nothing and "
        "its branches are quantifier-free literals, so every iteration "
        "still consumes exactly one character and each lookahead "
        "evaluation costs at most branches x branch length at one "
        "position: no input is split inside the look, so the shared 'p' "
        "prefix of public/private/protected cannot multiply "
        "iteration-boundary decompositions.  Measured on the isolated "
        "window over adversarial non-matching input: linear (46 ms at "
        "4000 chars) while the consuming twin (?:pp|p){0,400}?END is "
        "exponential (373 ms at 32 chars)."
    ),
    "WEB-HTTPAUTH-PROCEED": (
        "Same reviewed-safe shape as WEB-SSL-ERROR: the flagged "
        "alternation lives inside the {0,400}? window's zero-width "
        "negative lookahead, its branches are quantifier-free literals, "
        "and every iteration consumes exactly one character, so the "
        "per-start-position work is linear in the window cap (measured "
        "46 ms at 4000 adversarial chars for that window shape) instead "
        "of exponential like the consuming twin."
    ),
    "WEB-INTENT-SCHEME": (
        "Flagged only for the alternation inside the smali window's "
        "zero-width guard (?:(?!\\.end method|setComponent\\(null\\)|"
        "setSelector\\(null\\)|CATEGORY_BROWSABLE)[\\s\\S]){0,500}?.  The "
        "lookahead consumes nothing and its branches are quantifier-free "
        "literals, so each iteration consumes exactly one character and "
        "the look costs a bounded amount per position; measured linear "
        "(86 ms at 5000 adversarial chars) for this window shape."
    ),
    "IPC-IMPLICIT-SERVICE-INTENT": (
        "Same reviewed-safe shape as WEB-INTENT-SCHEME: the flagged "
        "alternation lives inside the smali window's zero-width negative "
        "lookahead (?:(?!\\.end method|setPackage|setComponent|setClass)"
        "[\\s\\S]){0,220}?, its branches are quantifier-free literals, and "
        "every iteration consumes exactly one character — the shared "
        "'s'/'set' prefixes cannot multiply decompositions of consumed "
        "input, and the smaller {0,220}? cap keeps the per-start-position "
        "work linear."
    ),
}


def main(argv: list[str] | None = None) -> int:
    """Run the regex-safety lint and return the process exit code."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.parse_args(argv)
    try:
        patterns = _collect_patterns()
    except Exception as exc:  # unreadable table or import-time failure
        print(f"error: could not collect rule patterns: {exc}", file=sys.stderr)
        return 2
    findings: list[str] = []
    parse_failures: list[str] = []
    stale: list[str] = []
    known_ids = {rid for _, rid, _, _ in patterns}
    for rid in sorted(ALLOWLIST):
        if rid not in known_ids:
            stale.append(rid)
    for table, rid, pattern, ci in patterns:
        for kind, detail in check_pattern(pattern, case_insensitive=ci):
            if kind == "parse-failure":
                # A pattern the parser cannot represent is a lint failure,
                # never an allowlist-suppressible finding: the lint must not
                # pass silently over a shape it could not review.
                parse_failures.append(f"{rid} [{table}]: {detail}")
                continue
            entry = ALLOWLIST.get(rid)
            if entry is not None:
                continue
            findings.append(f"{rid} [{table}] {kind}: {detail}")
    if parse_failures:
        for line in parse_failures:
            print(f"error: pattern parse failure: {line}", file=sys.stderr)
        return 2
    if stale:
        for rid in stale:
            print(f"error: allowlist entry names unknown rule id: {rid}", file=sys.stderr)
        return 2
    if findings:
        print(f"{len(findings)} rule regex finding(s):")
        for line in findings:
            print(f"  {line}")
        print("fix the pattern to an equivalent bounded shape, or add an "
              "allowlist entry with a justification in scripts/check_rule_regex.py")
        return 1
    print(f"ok: {len(patterns)} rule regexes checked, "
          f"{len(ALLOWLIST)} allowlisted as reviewed-safe")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
