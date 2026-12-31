"""Focused component-to-sink flow evidence for Android decompiled sources.

Joins the component reachability graph's externally reachable components with a
method-scoped scan of their decompiled classes: an untrusted input read (intent
extra, deep-link URI/data, query parameter) whose value reaches a dangerous
sink call in the *same method* is recorded as a flow occurrence with the
source read, the sink call, the entity (component class + method) and both
file/line locations preserved.  One bounded level of same-class indirection
is added on top of that: a source read in a caller method that is passed to a
same-class helper whose parameters reach a sink (computed from
intra-procedural facts only, in a per-class pre-pass) is recorded as a
summary-derived occurrence anchored at the callee's sink site, with the
caller -> callee -> sink chain preserved on the occurrence.  Summaries are
capped (at most 64 methods per innermost class and 512 summary facts in
total for one model) and are consumed at depth 1 only — a summary never
feeds another summary, so a two-helper chain stays silent.

Every emitted finding carries ``potential`` confidence only.  The provenance
is heuristic — same-method identifier/argument containment, plus the
one-level summary containment above, with no aliasing, no cross-class or
reflection tracking and no value-shape reasoning — so it corroborates
the surrounding evidence and never promotes confidence or claims
exploitability on its own.

Deliberate boundaries (flow evidence, not a taint engine):

- one method body at a time, plus the one-level same-class summaries
  described above: no cross-class, reflection, callback-resolution or
  file-wide inference beyond the documented summary consumption, and no
  file-scoped suppression between sibling classes;
- tainted values are tracked across bounded multi-hop intra-procedural
  copy/transform assignments (default up to 4 hops, cycle-safe) plus by the
  inline read expression itself when it appears directly inside a sink
  argument;
- summary facts are derived from the same bounded assignment walk used
  intra-procedurally, seeding each callee parameter as an origin: a
  parameter reaching a sink catalog call yields a param->sink fact, a
  parameter reaching a straight-line ``return`` yields a param->return
  fact (the returned value re-enters the caller as an ordinary expression,
  so the caller's intra-procedural propagation already carries it to a
  caller-local sink and no separate summary emission is minted for it),
  and a parameter whose only paths to a sink are blocked by the
  scheme/host validation guard below yields a param->sanitized fact that
  suppresses consumption for that sink.  No name-based sanitizer trust is
  granted: "sanitized" means exactly the validation guard (and, for SQL,
  the first-argument-only inspection) the intra-procedural pass already
  models.  Calls are matched to summaries by method name and arity within
  the same innermost class only, ambiguous same-name/same-arity overloads
  are dropped, vararg parameters never seed a summary, and brace-less
  (expression-body) methods are not summarized because the span machinery
  only sees braced bodies;
- an assignment whose value is a lambda never mints a propagation hop: a
  variable referenced only inside a deferred lambda body is *captured* for
  later execution, not copied into the holder at assignment time (the same
  deferred-execution treatment as sink-argument callbacks);
- sinks are a fixed conservative catalog (WebView URL/data loads, dynamic JS
  evaluation, SQL execution, command execution, ``Intent.parseUri`` and
  key/IV material constructors);
- for SQL execution only the first (query-text) argument is inspected, so a
  parameterized query that binds the tainted value via ``selectionArgs``
  stays silent;
- a scheme/host check on a tainted value along any hop edge or before the
  sink suppresses that path when the check sits in the consumer's own
  anonymous-class nesting context (a check inside a callback body executes
  later, on a different invocation, and does not guard a straight-line
  sink), mirroring the deep-link validation modeling.

The flow model is persisted in ``static.json`` under ``focused_flows`` and the
occurrences are grouped into ``CHAIN-*`` findings whose ``code_flows`` render
as SARIF ``codeFlows``.

A second, separately gated consumer of the same bounded primitives lives at the
end of this module: an opt-in intra-procedural taint engine
(``scan.taint_analysis``) that rules opt into per rule entry.  It answers one
question for a rule match — does untrusted input reach the enclosing call or
statement within the same method — and is additive evidence only: it never
suppresses a regex finding, never promotes confidence, and degrades to the
regex-only result on any engine error.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from . import common as C
from . import rules_code as RC
from . import rules_manifest as RM
from . import schema as SC
from . import static_ast as SAST
from .static_scan_code import _strip_inline_arg_lambdas
from .static_common import (
    _JavaKotlinContextIndex,
    _blank_comments_and_strings,
    _evidence_locations_cap,
    _matching_brace,
    _matching_paren,
    _mk,
    _strip_comments_preserve_lines,
)
from .static_graph import _collect_scope_spans
from .static_webview import _class_decl_spans, _class_keys

FLOWS_SCHEMA_VERSION = "1.2"

_INPUT_SINK_RULE = "CHAIN-EXPORTED-INPUT-SINK"
_KEY_MATERIAL_RULE = "CHAIN-UNTRUSTED-KEY-MATERIAL"

# Reachability verdicts whose callers are constrained enough (same UID only,
# same-signer apps, platform/privileged store apps) that their input is not
# treated as untrusted flow evidence.
_EXCLUDED_REACHABILITIES = frozenset({"internal", "same_signer", "privileged"})

_MAX_FLOW_OCCURRENCES = 200
_MAX_CODE_FLOW_STEPS = 60
_MAX_ENTRYPOINTS = 4
_MAX_ASSIGN_PREFIX_CHARS = 300
DEFAULT_MAX_FLOW_HOPS = 4
_MAX_TAINT_FACTS_PER_METHOD = 512
_MAX_SUMMARIES_PER_CLASS = 64
_MAX_SUMMARY_FACTS = 512

# Untrusted input read sites: intent extras, deep-link URI data and query
# parameters.  Kept tight to input-channel getters so ordinary getters
# (settings, resources, cursors) never seed a taint.
_UNTRUSTED_READ_RE = re.compile(
    r'\bget[A-Za-z0-9_]*Extra\s*\('
    r'|\bgetExtras\s*\(\s*\)'
    r'|\bgetDataString\s*\(\s*\)'
    r'|\bgetData\s*\(\s*\)'
    r'|\bgetQueryParameter\s*\('
)

# Assignment tail immediately before an untrusted read: ``Type var = <read>``,
# ``val/var var = <read>`` or ``field = <read>``.  Applied to the statement
# prefix so an unrelated ``=`` in a sibling statement cannot capture.  The
# ``=`` must be a plain assignment: a comparison (``u == read``,
# ``u != read``) names no assignment target.
_ASSIGN_TAIL_RE = re.compile(
    r'(?:(?:final\s+)?[A-Za-z_][A-Za-z0-9_.<>\[\]?]*\s+([A-Za-z_][A-Za-z0-9_]*)'
    r'|(?:val|var)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*[^=\n]+)?'
    r'|([A-Za-z_][A-Za-z0-9_]*))\s*(?<![=!<>])=(?![=>])[^=]*$'
)

# (sink_kind, severity, call pattern, argument scope).  ``first`` inspects
# only the leading argument — the SQL/parseUri text — while ``all`` inspects
# the whole argument list.
_SINK_CATALOG: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    (
        "webview_load",
        "medium",
        re.compile(r'\b(?:loadUrl|postUrl|loadDataWithBaseURL|loadData)\s*\('),
        "all",
    ),
    ("js_injection", "medium", re.compile(r'\bevaluateJavascript\s*\('), "all"),
    ("sql_execution", "high", re.compile(r'\b(?:rawQuery|execSQL)\s*\('), "first"),
    (
        "command_exec",
        "high",
        re.compile(
            r'\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\('
            r'|\bnew\s+ProcessBuilder\s*\('
        ),
        "all",
    ),
    ("intent_parse", "high", re.compile(r'\bIntent\s*\.\s*parseUri\s*\('), "first"),
)

_KEY_MATERIAL_RE = re.compile(
    r'\bnew\s+(?:[a-z0-9_.]+\.)?(?:SecretKeySpec|IvParameterSpec|GCMParameterSpec|PBEKeySpec)\s*\('
)

# Anonymous class bodies (``new Foo(...) { ... }``, Kotlin ``object : Foo() { ... }``)
# that appear inside a sink's argument list: a value referenced only inside such a
# body is consumed there, not by the enclosing sink call.
_ANON_BODY_DECL_RE = re.compile(
    r'\bnew\s+[A-Za-z_$][\w$.]*(?:\s*<[^(){};]*>)?\s*\([^()]*(?:\([^()]*\)[^()]*)*\)\s*\{'
    r'|\bobject\s*:\s*[A-Za-z_$][\w$.]*(?:<[^(){};]*>)?(?:\s*\([^()]*\))?\s*\{'
)


def _anon_body_ranges(text: str) -> list[tuple[int, int]]:
    """Half-open offsets of every anonymous class body in *text* (nesting included).

    Declarations are located on a string-blanked copy (offset-preserving), so
    a ``)`` inside a constructor-argument literal cannot end the argument
    list early; the body braces are then balanced on the original text,
    which is quote-aware.
    """
    structural = _blank_comments_and_strings(text)
    ranges: list[tuple[int, int]] = []
    for m in _ANON_BODY_DECL_RE.finditer(structural):
        brace = m.end() - 1
        close = _matching_brace(text, brace)
        if close == -1:
            close = len(text) - 1
        ranges.append((brace, close + 1))
    return ranges


def _innermost_range(ranges: list[tuple[int, int]], pos: int) -> tuple[int, int] | None:
    """Innermost (smallest) range containing *pos*, or ``None`` when outside all."""
    best: tuple[int, int] | None = None
    for r in ranges:
        if r[0] <= pos < r[1] and (best is None or r[0] > best[0]):
            best = r
    return best


_VAL_CALL_RE = re.compile(
    r'(?:\?\.|\.)\s*(?:getScheme|getHost|getAuthority)\s*\('
    r'|(?:\?\.|\.)\s*startsWith\s*\(\s*"(?:https?)://"'
)


def _var_ref_pattern(var: str) -> re.Pattern[str]:
    """Match references to local/field ``var`` (including ``this.var``), excluding other members/calls."""
    v = re.escape(var)
    return re.compile(rf'(?:(?<!\.)|\bthis\s*\.\s*)(?P<v>\b{v}\b)(?!\s*\()')


def _is_non_this_member(blanked: str, pos: int) -> bool:
    """True when ``pos`` is preceded by ``.`` on a receiver other than ``this`` or ``Outer.this``."""
    j = pos
    while j > 0 and blanked[j - 1].isspace():
        j -= 1
    if j <= 0 or blanked[j - 1] != ".":
        return False
    k = j - 1
    while k > 0 and blanked[k - 1].isspace():
        k -= 1
    return not bool(re.search(r'\bthis$', blanked[max(0, k - 8):k]))


def _receiver_span_before_dot(blanked: str, lower: int, dot_pos: int) -> int:
    """Walk backward from ``dot_pos`` to the start of the receiver expression."""
    i = dot_pos
    while i > lower:
        while i > lower and blanked[i - 1].isspace():
            i -= 1
        if i <= lower:
            break
        ch = blanked[i - 1]
        if ch in ")]":
            close_ch = ch
            open_ch = "(" if ch == ")" else "["
            depth = 1
            i -= 1
            while i > lower and depth > 0:
                c = blanked[i - 1]
                if c == close_ch:
                    depth += 1
                elif c == open_ch:
                    depth -= 1
                i -= 1
            continue
        if ch == "!" and i - 2 >= lower and blanked[i - 2] == "!":
            if i - 3 >= lower and (blanked[i - 3].isalnum() or blanked[i - 3] in "_)]"):
                i -= 2
                continue
            break
        if ch.isalnum() or ch in "_$.?":
            if ch == "?" and not (i < len(blanked) and blanked[i] == "."):
                break
            i -= 1
            continue
        break
    return i


def _validated_between(
    var: str,
    window: str,
    *,
    window_start: int,
    blanked: str,
    anon_ranges: list[tuple[int, int]],
    sink_ctx: tuple[int, int] | None,
    val_calls: list[tuple[int, tuple[int, int] | None]] | None = None,
) -> bool:
    """True when *window* inspects a scheme/host on *var*'s own receiver chain.

    Both the call and the variable reference must sit in the sink's own
    anonymous-class nesting context: a check inside a callback body executes
    later, on a different invocation, and does not guard a straight-line
    sink.  String literals are excluded from the variable reference so an
    extra key or SQL fragment that happens to contain the identifier cannot
    read as a validation of the value, and a scheme check on an unrelated
    variable in the same window never suppresses *var*.
    """
    var_re = _var_ref_pattern(var)
    if val_calls is not None:
        win_end = window_start + len(window)
        candidates = [
            pos for pos, ctx in val_calls
            if window_start <= pos < win_end and ctx == sink_ctx
        ]
    else:
        candidates = [
            window_start + cm.start()
            for cm in _VAL_CALL_RE.finditer(window)
            if _innermost_range(anon_ranges, window_start + cm.start()) == sink_ctx
        ]
    for call_abs in candidates:
        recv_start = _receiver_span_before_dot(blanked, window_start, call_abs)
        for vm in var_re.finditer(blanked, recv_start, call_abs):
            pos = vm.start("v")
            if blanked[pos:pos + len(var)] != var:
                continue
            if _is_non_this_member(blanked, pos):
                continue
            if _innermost_range(anon_ranges, pos) != sink_ctx:
                continue
            return True
    return False


def _empty_model() -> dict[str, Any]:
    return {
        "schema_version": FLOWS_SCHEMA_VERSION,
        "components_analyzed": 0,
        "flows": [],
        "summary": {
            "flows": 0,
            "by_sink_kind": {},
            "by_rule_id": {},
            "truncated": False,
            "same_class_summaries": 0,
            "same_class_summary_facts": 0,
            "same_class_summaries_truncated": False,
        },
    }


def _qualified_components(component_graph: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Map normalized component class id -> graph node for externally reachable components."""
    if not isinstance(component_graph, dict):
        return {}
    qualified: dict[str, dict[str, Any]] = {}
    for node in component_graph.get("components") or []:
        if not isinstance(node, dict):
            continue
        if not node.get("effective_exported"):
            continue
        if str(node.get("reachability") or "").strip() in _EXCLUDED_REACHABILITIES:
            continue
        cid = str(node.get("id") or "").strip()
        if not cid:
            continue
        qualified[cid] = node
    return qualified


def _statement_prefix(masked: str, span_start: int, read_start: int) -> str:
    """Statement text before an untrusted read, bounded to one statement."""
    lo = span_start
    stmt = max(masked.rfind(ch, lo, read_start) for ch in (";", "{", "}"))
    start = max(lo, stmt + 1)
    return masked[start:read_start][-_MAX_ASSIGN_PREFIX_CHARS:]


_CHAIN_ASSIGN_TAIL_RE = re.compile(
    r'(?:(?:final\s+)?[A-Za-z_][A-Za-z0-9_.<>\[\]?]*\s+([A-Za-z_][A-Za-z0-9_]*)'
    r'|(?:val|var)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*[^=\n]+)?'
    r'|(?:this\s*\.\s*)?([A-Za-z_][A-Za-z0-9_]*))\s*(?<![=!<>])=(?![=>])\s*$'
)


_BARE_THIS_DOT_SUFFIX_RE = re.compile(r'\bthis\s*\.\s*$')


def _strip_assign_receiver(cur: str, ident_pos: int, *, is_non_this: bool) -> str:
    """Strip ``this.``, multi-level ``Outer.Inner.this.``, or a non-``this`` receiver chain."""
    prefix = cur[:ident_pos]
    m_this = _BARE_THIS_DOT_SUFFIX_RE.search(prefix)
    if m_this:
        pos = m_this.start()
        while pos > 0:
            j = pos
            while j > 0 and prefix[j - 1].isspace():
                j -= 1
            if j <= 0 or prefix[j - 1] != ".":
                break
            k = j - 1
            while k > 0 and prefix[k - 1].isspace():
                k -= 1
            end_ident = k
            while k > 0 and (prefix[k - 1].isalnum() or prefix[k - 1] in "_$"):
                k -= 1
            if k == end_ident or prefix[k].isdigit():
                break
            pos = k
        return prefix[:pos]
    if not is_non_this:
        return prefix
    dot_pos = len(prefix)
    while dot_pos > 0 and prefix[dot_pos - 1].isspace():
        dot_pos -= 1
    if dot_pos > 0 and prefix[dot_pos - 1] == ".":
        recv_start = _receiver_span_before_dot(prefix, 0, dot_pos - 1)
        return prefix[:recv_start]
    return prefix


def _assign_match_target(m: re.Match[str]) -> tuple[str, int]:
    for idx in (1, 2, 3):
        val = m.group(idx)
        if val is not None:
            return val, m.start(idx)
    raise AssertionError("assignment pattern matched without target group")


def _tainted_vars_for(masked: str, span_start: int, read_start: int) -> list[str]:
    """Identifiers assigned (including strict chained ``a = b = read``) before ``read_start``.

    Skips non-``this`` member targets (e.g. ``helper.u = read()``) while still
    advancing across the full receiver chain so outer chained targets (``a`` in
    ``String a = obj.inner.b = read()``) remain tracked.
    """
    prefix = _blank_comments_and_strings(_statement_prefix(masked, span_start, read_start))
    m = _ASSIGN_TAIL_RE.search(prefix)
    if not m:
        return []
    targets: list[str] = []
    name, pos = _assign_match_target(m)
    non_this = _is_non_this_member(prefix, pos)
    if not non_this:
        targets.append(name)
    cur = _strip_assign_receiver(prefix, pos, is_non_this=non_this)
    for _ in range(7):
        mc = _CHAIN_ASSIGN_TAIL_RE.search(cur)
        if not mc:
            break
        name, pos = _assign_match_target(mc)
        non_this = _is_non_this_member(cur, pos)
        if not non_this:
            targets.append(name)
        cur = _strip_assign_receiver(cur, pos, is_non_this=non_this)
    return targets


def _read_call_text(text: str, match_start: int, limit: int = 200) -> str:
    """Redacted text of the read call whose name starts at ``match_start``."""
    open_p = text.find("(", match_start)
    if open_p == -1:
        return C.redact(text[match_start:match_start + 80])[:limit]
    close_p = _matching_paren(text, open_p)
    end = close_p + 1 if close_p != -1 else min(len(text), open_p + limit)
    return C.redact(text[match_start:end].strip())[:limit]


def _collect_taint_seeds(
    masked: str,
    m_start: int,
    m_end: int,
    source_re: re.Pattern[str],
    *,
    blanked: str | None = None,
) -> tuple[dict[str, list[dict[str, Any]]], list[tuple[int, int, str]]]:
    """Seed taint facts for one method body from *source_re* read sites.

    Returns ``(var_reads, inline_reads)`` with method-body-relative offsets:
    variables assigned from an untrusted read become named taint origins,
    while a read with no assignment target (spelled directly inside a sink
    argument) is returned as an inline read.  A seed's ``end`` is the end of
    the whole read call, so the validation window between read and sink
    excludes the read's own arguments (an extra key literal, for example).
    Matches are searched on the string-blanked view so literals cannot seed
    taint; text snippets and line numbers come from *masked*, which preserves
    source lines and raw read text.
    """
    body = masked[m_start:m_end]
    search_body = (
        blanked[m_start:m_end]
        if blanked is not None
        else SAST.prepare_views(body, masked=body)[1]
    )
    var_reads: dict[str, list[dict[str, Any]]] = {}
    inline_reads: list[tuple[int, int, str]] = []
    for rm in source_re.finditer(search_body):
        read_text = _read_call_text(body, rm.start())
        read_line = masked.count("\n", 0, m_start + rm.start()) + 1
        open_p = search_body.find("(", rm.start())
        close_p = _matching_paren(search_body, open_p) if open_p != -1 else -1
        call_end = (close_p + 1) if close_p != -1 else rm.end()
        vars_assigned = _tainted_vars_for(masked, m_start, m_start + rm.start())
        if vars_assigned:
            for var in vars_assigned:
                var_reads.setdefault(var, []).append({
                    "start": rm.start(), "end": call_end, "line": read_line, "read": read_text,
                })
        else:
            inline_reads.append((rm.start(), call_end, read_text))
    return var_reads, inline_reads


def _entrypoints_of(node: dict[str, Any]) -> list[str]:
    eps = [str(e) for e in (node.get("entrypoints") or []) if str(e).strip()]
    return eps[:_MAX_ENTRYPOINTS]


def _first_arg_end(body: str, open_p: int, close_p: int) -> int:
    """End offset (exclusive) of the first top-level argument inside a call."""
    depth = 0
    in_quote = ""
    escaped = False
    for i in range(open_p + 1, close_p):
        ch = body[i]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = ""
            continue
        if ch in ('"', "'"):
            in_quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            return i
    return close_p


def _ctx_encloses(outer: tuple[int, int] | None, inner: tuple[int, int] | None) -> bool:
    """True when a binding declared in ``outer`` is visible inside ``inner``."""
    if outer is None:
        return True
    if inner is None:
        return False
    return outer[0] <= inner[0] and inner[1] <= outer[1]


def _rhs_without_lambda_bodies(rhs_blanked: str) -> str:
    """Blank deferred lambda-body regions in an assignment RHS fragment.

    A variable referenced only inside a lambda body is *captured* for later
    execution — the assignment copies the lambda object, not the variable's
    value — so such a reference must never mint a propagation edge
    (``Runnable r = () -> log(a);`` is not a copy of ``a`` into ``r``).
    Reuses the sink-argument treatment of expression lambdas so top-level
    references in the same RHS (e.g. ``list.map(x -> x) + a``) stay visible.
    """
    return _strip_inline_arg_lambdas(rhs_blanked)


def _propagate_taint_facts(
    body: str,
    blanked: str,
    anon_ranges: list[tuple[int, int]],
    rel: str,
    var_reads: dict[str, list[dict[str, Any]]],
    *,
    max_hops: int,
    max_statements: int | None = None,
    val_calls: list[tuple[int, tuple[int, int] | None]] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Propagate taint facts across bounded intra-procedural assignments.

    Performs breadth-first propagation up to ``max_hops`` hops using per-chain
    visited sets so self-assignments and cyclic variable swaps terminate safely.
    Every edge checks ``_validated_between`` in the assignment's anonymous-class
    nesting context and enforces lexical visibility so callback-local variables
    never leak to the enclosing scope. Facts are deduplicated per assignment site
    ``(var, origin_line, origin_var, assign_start, assign_ctx)`` keeping the
    shortest hop count so diamond graphs stay bounded while later unvalidated
    re-taints remain reachable.  ``max_statements`` optionally caps how many
    statements of the method body are scanned for assignment extraction
    (``None`` keeps the extractor's own default bound).
    """
    if isinstance(max_hops, bool) or not isinstance(max_hops, int) or max_hops < 0:
        raise ValueError(f"max_hops must be a non-negative int, got {max_hops!r}")
    if max_statements is not None and (
        isinstance(max_statements, bool) or not isinstance(max_statements, int) or max_statements < 0
    ):
        raise ValueError(
            f"max_statements must be a non-negative int or None, got {max_statements!r}"
        )
    facts_by_var: dict[str, list[dict[str, Any]]] = {}
    best_hops: dict[tuple[str, int, str, int, tuple[int, int] | None], int] = {}
    seed_ranges: set[tuple[str, int, int]] = set()
    frontier: list[dict[str, Any]] = []

    for var, reads in var_reads.items():
        for info in reads:
            seed_ctx = _innermost_range(anon_ranges, int(info["start"]))
            fact: dict[str, Any] = {
                "var": var,
                "origin_var": var,
                "line": info["line"],
                "read": info["read"],
                "start": info["start"],
                "end": info["end"],
                "ctx": seed_ctx,
                "is_decl": False,
                "scope_end": -1,
                "hops": 0,
                "visited": frozenset((var,)),
                "chain": (),
            }
            facts_by_var.setdefault(var, []).append(fact)
            best_hops[(var, int(info["line"]), var, int(info["start"]), seed_ctx)] = 0
            seed_ranges.add((var, int(info["start"]), int(info["end"])))
            frontier.append(fact)

    hop_cap = max_hops
    if hop_cap == 0 or not frontier:
        return facts_by_var

    assign_kwargs: dict[str, Any] = {}
    if max_statements is not None:
        assign_kwargs["max_statements"] = max_statements
    assignments = SAST.extract_assignments(
        body, 0, len(body), premasked=body, preblanked=blanked, skip_nested_types=False,
        **assign_kwargs,
    )
    if not assignments:
        return facts_by_var

    # Annotate seed facts with their declaration scope_end so block-/lambda-local
    # untrusted reads cannot leak past their closing brace.
    for a in assignments:
        for f in facts_by_var.get(a.target, ()):
            if f["hops"] == 0 and a.start <= f["start"] and f["end"] <= a.end:
                f["is_decl"] = a.is_declaration
                f["scope_end"] = a.scope_end

    line_index = SAST.LineIndex(body)
    assign_entries: list[tuple[SAST.Assignment, str, tuple[int, int] | None]] = []
    for a in assignments:
        # Skip assignments whose RHS already produced a hop-0 seed read.
        is_seed = any(
            sv == a.target and a.start <= s_start and s_end <= a.end
            for sv, s_start, s_end in seed_ranges
        )
        if is_seed:
            continue
        rhs_start = a.end - len(a.expr)
        # Lambda bodies are blanked before the reference scan: a variable that
        # is only captured by a deferred lambda never becomes a value copy.
        rhs_blanked = _rhs_without_lambda_bodies(blanked[max(a.start, rhs_start):a.end])
        assign_ctx = _innermost_range(anon_ranges, a.start)
        assign_entries.append((a, rhs_blanked, assign_ctx))

    var_ref_cache: dict[str, re.Pattern[str]] = {}
    total_facts = len(frontier)
    while frontier and total_facts < _MAX_TAINT_FACTS_PER_METHOD:
        next_frontier: list[dict[str, Any]] = []
        for src in frontier:
            if src["hops"] >= hop_cap:
                continue
            s_var = src["var"]
            v_re = var_ref_cache.get(s_var)
            if v_re is None:
                v_re = _var_ref_pattern(s_var)
                var_ref_cache[s_var] = v_re
            for a, rhs_blanked, assign_ctx in assign_entries:
                if total_facts >= _MAX_TAINT_FACTS_PER_METHOD:
                    break
                if src["end"] > a.start:
                    continue
                if src["is_decl"] and src["scope_end"] != -1 and a.start > src["scope_end"]:
                    continue
                if not _ctx_encloses(src["ctx"], assign_ctx):
                    continue
                if a.target in src["visited"]:
                    continue
                if not any(
                    not _is_non_this_member(rhs_blanked, vm.start("v"))
                    for vm in v_re.finditer(rhs_blanked)
                ):
                    continue
                if val_calls is None or val_calls:
                    if _validated_between(
                        s_var,
                        body[src["end"]:a.start],
                        window_start=src["end"],
                        blanked=blanked,
                        anon_ranges=anon_ranges,
                        sink_ctx=assign_ctx,
                        val_calls=val_calls,
                    ):
                        continue
                new_hops = src["hops"] + 1
                dedup_key = (a.target, int(src["line"]), str(src["origin_var"]), a.start, assign_ctx)
                prev_best = best_hops.get(dedup_key)
                if prev_best is not None and prev_best <= new_hops:
                    continue
                best_hops[dedup_key] = new_hops
                step_line = line_index.line_of(a.start)
                step_entry = {
                    "file": rel,
                    "line": step_line,
                    "var": a.target,
                    "from_var": s_var,
                    "expr": C.redact(a.expr.strip())[:160],
                }
                derived: dict[str, Any] = {
                    "var": a.target,
                    "origin_var": src["origin_var"],
                    "line": src["line"],
                    "read": src["read"],
                    "start": a.start,
                    "end": a.end,
                    "ctx": assign_ctx,
                    "is_decl": a.is_declaration,
                    "scope_end": a.scope_end,
                    "hops": new_hops,
                    "visited": src["visited"] | {a.target},
                    "chain": src["chain"] + (step_entry,),
                }
                facts_by_var.setdefault(a.target, []).append(derived)
                next_frontier.append(derived)
                total_facts += 1
        frontier = next_frontier

    return facts_by_var


def _param_default_free(decl: str) -> str:
    """Parameter declaration text before any top-level default value."""
    depth = 0
    quote = ""
    escaped = False
    for i, ch in enumerate(decl):
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "=" and depth == 0:
            nxt = decl[i + 1] if i + 1 < len(decl) else ""
            prv = decl[i - 1] if i > 0 else ""
            if nxt not in ("=", ">") and prv not in ("!", "<", ">"):
                return decl[:i]
    return decl


def _strip_trailing_bracket_pairs(text: str) -> str:
    """Drop a contiguous trailing run of ``[]`` pairs (optional whitespace inside).

    Linear scan from the end: pairs must be adjacent (``[][]``), matching the
    repeated-group shape this replaces; a whitespace-separated earlier pair is
    left in place, and text without a trailing pair is returned unchanged.
    """
    end = len(text)
    while end > 0 and text[end - 1].isspace():
        end -= 1
    start = end
    while start > 0 and text[start - 1] == "]":
        j = start - 1
        while j > 0 and text[j - 1].isspace():
            j -= 1
        if j <= 0 or text[j - 1] != "[":
            break
        start = j - 1
    return text[:start] if start < end else text


def _summary_param_info(decl: str) -> dict[str, Any]:
    """Name, vararg flag and normalized type signature for one parameter declaration."""
    vararg = bool(re.search(r"\.\.\.", decl) or re.search(r"\bvararg\b", decl))
    cleaned = _param_default_free(SAST._strip_annotations_balanced(decl).strip()).strip()
    name: str | None = None
    type_part = cleaned
    m_kt = re.match(
        r"^(?:(?:public|private|protected|internal|final|val|var|lateinit|const)\s+)*"
        r"([A-Za-z_][\w$]*)\s*:",
        cleaned,
    )
    if m_kt:
        name = m_kt.group(1)
        type_part = cleaned[m_kt.end():]
    else:
        java_form = _strip_trailing_bracket_pairs(cleaned)
        idents = list(re.finditer(r"[A-Za-z_$][\w$]*", java_form))
        if len(idents) >= 2:
            last = idents[-1]
            name = last.group(0)
            type_part = java_form[:last.start()] + " " + java_form[last.end():]
        elif idents:
            type_part = java_form
    type_sig = re.sub(r"\s+", " ", type_part).strip()
    type_sig = re.sub(r"\b(?:final|vararg)\b\s*", "", type_sig).strip()
    type_sig = type_sig.replace("...", "").strip()
    return {"name": name, "vararg": vararg, "type_sig": type_sig}


def _reaching_origins(
    facts_by_var: dict[str, list[dict[str, Any]]],
    body: str,
    blanked: str,
    anon_ranges: list[tuple[int, int]],
    val_calls: list[tuple[int, tuple[int, int] | None]],
    spans: list[tuple[int, int]],
    *,
    limit_end: int,
    sink_ctx: tuple[int, int] | None,
) -> tuple[dict[tuple[int, str], tuple[str, dict[str, Any]]], set[tuple[int, str]]]:
    """Best reaching fact and validated origins for vars referenced in *spans*.

    Mirrors the intra-procedural sink selection: a reference counts only in
    ``sink_ctx``, a fact must end at or before ``limit_end``, stay lexically
    visible at the sink, and not be separated from it by a scheme/host
    validation in the same nesting context.
    """
    best: dict[tuple[int, str], tuple[str, dict[str, Any]]] = {}
    validated: set[tuple[int, str]] = set()
    for var, facts in facts_by_var.items():
        var_re = _var_ref_pattern(var)
        referenced = False
        for a, b in spans:
            for vm in var_re.finditer(blanked, a, b):
                pos = vm.start("v")
                if blanked[pos:pos + len(var)] != var:
                    continue
                if _is_non_this_member(blanked, pos):
                    continue
                if _innermost_range(anon_ranges, pos) != sink_ctx:
                    continue
                referenced = True
                break
            if referenced:
                break
        if not referenced:
            continue
        for info in facts:
            if info["end"] > limit_end:
                continue
            if info["is_decl"] and info["scope_end"] != -1 and limit_end > info["scope_end"]:
                continue
            if not _ctx_encloses(info["ctx"], sink_ctx):
                continue
            origin_key = (int(info["line"]), str(info["origin_var"]))
            if val_calls and _validated_between(
                var,
                body[int(info["end"]):limit_end],
                window_start=int(info["end"]),
                blanked=blanked,
                anon_ranges=anon_ranges,
                sink_ctx=sink_ctx,
                val_calls=val_calls,
            ):
                validated.add(origin_key)
                continue
            prev = best.get(origin_key)
            if prev is None or int(info["hops"]) < int(prev[1]["hops"]):
                best[origin_key] = (var, info)
    return best, validated


def _is_same_class_call(blanked: str, pos: int) -> bool:
    """True for a bare or ``this.``-qualified call at *pos* (not a receiver call)."""
    j = pos - 1
    while j >= 0 and blanked[j].isspace():
        j -= 1
    if j >= 0 and blanked[j] == ".":
        k = j - 1
        if k >= 0 and blanked[k] == "?":
            k -= 1
        while k >= 0 and blanked[k].isspace():
            k -= 1
        end = k + 1
        while k >= 0 and (blanked[k].isalnum() or blanked[k] in "_$"):
            k -= 1
        return blanked[k + 1:end] == "this"
    end = j + 1
    while j >= 0 and (blanked[j].isalnum() or blanked[j] in "_$"):
        j -= 1
    return blanked[j + 1:end] != "new"


def _iter_sink_calls(body: str) -> list[tuple[str, str, re.Match[str], list[tuple[int, int]], str]]:
    """All catalog sink matches in *body* with their argument spans."""
    out: list[tuple[str, str, re.Match[str], list[tuple[int, int]], str]] = []
    for kind, severity, pattern, scope in _SINK_CATALOG:
        for sm in pattern.finditer(body):
            open_p = body.find("(", sm.end() - 1)
            if open_p == -1:
                continue
            close_p = _matching_paren(body, open_p)
            if close_p == -1:
                continue
            if scope == "first":
                spans = [(open_p + 1, _first_arg_end(body, open_p, close_p))]
            else:
                spans = [(open_p + 1, close_p)]
            if not any(body[a:b].strip() for a, b in spans):
                continue
            out.append((kind, severity, sm, spans, C.redact(sm.group(0).strip())[:80]))
    for sm in _KEY_MATERIAL_RE.finditer(body):
        open_p = body.find("(", sm.end() - 1)
        if open_p == -1:
            continue
        close_p = _matching_paren(body, open_p)
        if close_p == -1:
            continue
        out.append((
            "key_material", "medium", sm, [(open_p + 1, close_p)],
            C.redact(sm.group(0).strip())[:80],
        ))
    return out


def _build_method_summary(
    masked: str,
    raw_text: str,
    rel: str,
    method_span: tuple[int, int],
    ctx: _JavaKotlinContextIndex,
    param_infos: list[dict[str, Any]],
    *,
    method_name: str,
    max_hops: int,
    facts_used: list[int],
) -> dict[str, Any]:
    """Intra-procedural param->sink/return/sanitized facts for one method.

    Parameters seed the same bounded assignment walk the intra-procedural
    pass uses; no other method's summary is consulted here, so summaries
    never compose.  ``facts_used`` is a one-element shared counter enforcing
    the model-wide summary-fact cap.
    """
    summary: dict[str, Any] = {
        "name": method_name,
        "arity": len(param_infos),
        "param_names": [p.get("name") for p in param_infos],
        "param_types": [p.get("type_sig") or "" for p in param_infos],
        "sink_facts": [],
        "return_facts": [],
        "sanitized_facts": [],
        "truncated": False,
    }
    origin_index: dict[str, int] = {}
    var_reads: dict[str, list[dict[str, Any]]] = {}
    m_start, m_end = method_span
    header_line = raw_text.count("\n", 0, m_start) + 1
    for idx, pinfo in enumerate(param_infos):
        pname = pinfo.get("name")
        if not pname or pinfo.get("vararg") or pname in origin_index:
            continue
        origin_index[pname] = idx
        var_reads[pname] = [{
            "start": 0, "end": 0, "line": header_line, "read": f"parameter {pname}",
        }]
    if not var_reads:
        return summary
    if facts_used[0] >= _MAX_SUMMARY_FACTS:
        summary["truncated"] = True
        return summary
    body = masked[m_start:m_end]
    blanked = _blank_comments_and_strings(body)
    if not _iter_sink_calls(body) and not re.search(r"\breturn\b", blanked):
        return summary
    anon_ranges = _anon_body_ranges(body)
    val_calls = [
        (cm.start(), _innermost_range(anon_ranges, cm.start()))
        for cm in _VAL_CALL_RE.finditer(body)
    ]
    facts_by_var = _propagate_taint_facts(
        body, blanked, anon_ranges, rel, var_reads,
        max_hops=max_hops, val_calls=val_calls,
    )
    m_start_line_offset = raw_text.count("\n", 0, m_start)
    if m_start_line_offset:
        for facts in facts_by_var.values():
            for fact in facts:
                if fact["chain"]:
                    fact["chain"] = tuple(
                        {**step, "line": int(step["line"]) + m_start_line_offset}
                        for step in fact["chain"]
                    )

    sink_candidates: dict[tuple[int, str, int], dict[str, Any]] = {}
    sanitized_candidates: dict[tuple[int, str, int], dict[str, Any]] = {}
    for kind, severity, sm, spans, call_name in _iter_sink_calls(body):
        sink_rel = sm.start()
        sink_abs = m_start + sink_rel
        sink_line = raw_text.count("\n", 0, sink_abs) + 1
        _, method_ctx, smali_ctx = ctx.at(sink_abs)
        sink_ctx = _innermost_range(anon_ranges, sink_rel)
        best, validated = _reaching_origins(
            facts_by_var, body, blanked, anon_ranges, val_calls, spans,
            limit_end=sink_rel, sink_ctx=sink_ctx,
        )
        for (_oline, _ovar), (_var, info) in best.items():
            pidx = origin_index.get(str(info["origin_var"]))
            if pidx is None:
                continue
            key = (pidx, kind, sink_line)
            prev = sink_candidates.get(key)
            if prev is None or int(info["hops"]) < int(prev["hops"]):
                sink_candidates[key] = {
                    "param_index": pidx,
                    "param_name": str(info["origin_var"]),
                    "sink_kind": kind,
                    "severity": severity,
                    "sink_file": rel,
                    "sink_line": sink_line,
                    "sink_call": call_name,
                    "sink_method": method_ctx or "",
                    "sink_smali_class": smali_ctx or "",
                    "snippet": C.redact(_line_text(raw_text, sink_abs))[:300],
                    "hops": int(info["hops"]),
                    "chain": list(info["chain"]),
                }
        for (oline, ovar) in validated:
            if (oline, ovar) in best:
                continue
            pidx = origin_index.get(ovar)
            if pidx is None:
                continue
            sanitized_candidates[(pidx, kind, sink_line)] = {
                "param_index": pidx,
                "param_name": ovar,
                "sink_kind": kind,
                "sink_file": rel,
                "sink_line": sink_line,
            }

    return_candidates: dict[tuple[int, int], dict[str, Any]] = {}
    is_kotlin = rel.endswith(".kt")
    for rm in re.finditer(r"\breturn\b", blanked):
        if _innermost_range(anon_ranges, rm.start()) is not None:
            continue
        expr_end = len(body) - 1 if body.endswith("}") else len(body)
        i = rm.end()
        while i < len(body):
            if _innermost_range(anon_ranges, i) is None:
                if blanked[i] == ";":
                    expr_end = i
                    break
                if is_kotlin and blanked[i] == "\n":
                    prev_seg = blanked[rm.end():i].rstrip()
                    if prev_seg and prev_seg[-1] not in "+-*/%.,([{?:=":
                        expr_end = i
                        break
            i += 1
        ret_line = raw_text.count("\n", 0, m_start + rm.start()) + 1
        best, _validated = _reaching_origins(
            facts_by_var, body, blanked, anon_ranges, val_calls,
            [(rm.end(), expr_end)], limit_end=rm.start(), sink_ctx=None,
        )
        for (_oline, _ovar), (_var, info) in best.items():
            pidx = origin_index.get(str(info["origin_var"]))
            if pidx is None:
                continue
            key = (pidx, ret_line)
            prev = return_candidates.get(key)
            if prev is None or int(info["hops"]) < int(prev["hops"]):
                return_candidates[key] = {
                    "param_index": pidx,
                    "param_name": str(info["origin_var"]),
                    "line": ret_line,
                    "hops": int(info["hops"]),
                }

    def _spend(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
        kept: list[dict[str, Any]] = []
        for cand in candidates:
            if facts_used[0] >= _MAX_SUMMARY_FACTS:
                summary["truncated"] = True
                continue
            facts_used[0] += 1
            kept.append(cand)
        return kept

    summary["sink_facts"] = _spend([
        sink_candidates[k] for k in sorted(sink_candidates, key=lambda k: (k[2], k[0], k[1]))
    ])
    summary["return_facts"] = _spend([
        return_candidates[k] for k in sorted(return_candidates, key=lambda k: (k[1], k[0]))
    ])
    summary["sanitized_facts"] = _spend([
        sanitized_candidates[k] for k in sorted(sanitized_candidates, key=lambda k: (k[2], k[0], k[1]))
    ])
    return summary


def _method_occurrences(
    masked: str,
    raw_text: str,
    rel: str,
    method_span: tuple[int, int],
    node: dict[str, Any],
    ctx: _JavaKotlinContextIndex,
    seen: set[tuple[Any, ...]],
    *,
    max_hops: int = DEFAULT_MAX_FLOW_HOPS,
    summaries: dict[tuple[str, int], list[dict[str, Any]]] | None = None,
    caller_method: str = "",
    caller_arity: int = -1,
) -> list[dict[str, Any]]:
    """Flow occurrences for one method body of one externally reachable component.

    Intra-procedural occurrences plus, when *summaries* for the caller's
    innermost class are supplied, one-level summary-derived occurrences for
    calls to same-class helpers whose parameters reach a sink.
    """
    m_start, m_end = method_span
    body = masked[m_start:m_end]
    m_start_line_offset = raw_text.count("\n", 0, m_start)

    # Taint seeds: variables assigned from an untrusted read, plus the inline
    # read call sites themselves (for reads spelled directly inside a sink
    # argument).  A seed's ``end`` is the end of the whole read call, so the
    # validation window between read and sink excludes the read's own
    # arguments (an extra key literal, for example).
    var_reads, inline_reads = _collect_taint_seeds(masked, m_start, m_end, _UNTRUSTED_READ_RE)

    occurrences: list[dict[str, Any]] = []
    if not var_reads and not inline_reads:
        return occurrences

    # Reference scoping: a string-blanked copy (a variable name inside a
    # literal is not a reference) and the anonymous-class body ranges.  A
    # reference counts for a sink only in the sink's own nesting context —
    # a value used inside a callback body passed *as* a sink argument is
    # consumed by the callback, not by the enclosing call.
    blanked = _blank_comments_and_strings(body)
    anon_ranges = _anon_body_ranges(body)
    val_calls = [
        (cm.start(), _innermost_range(anon_ranges, cm.start()))
        for cm in _VAL_CALL_RE.finditer(body)
    ]
    facts_by_var = _propagate_taint_facts(
        body, blanked, anon_ranges, rel, var_reads,
        max_hops=max_hops, val_calls=val_calls,
    )
    if m_start_line_offset:
        for facts in facts_by_var.values():
            for fact in facts:
                if fact["chain"]:
                    fact["chain"] = tuple(
                        {**step, "line": int(step["line"]) + m_start_line_offset}
                        for step in fact["chain"]
                    )

    def _emit(kind: str, severity: str, sm: re.Match, spans: list[tuple[int, int]], call_name: str) -> None:
        """Record one flow occurrence per taint source reaching this sink."""
        sink_rel = sm.start()
        sink_abs = m_start + sink_rel
        sink_line = raw_text.count("\n", 0, sink_abs) + 1
        _, method_ctx, smali_ctx = ctx.at(sink_abs)
        snippet = C.redact(_line_text(raw_text, sink_abs))[:300]
        sink_ctx = _innermost_range(anon_ranges, sink_rel)
        sources: list[dict[str, Any]] = []
        best_by_origin: dict[tuple[int, str], dict[str, Any]] = {}
        for var, facts in facts_by_var.items():
            var_re = _var_ref_pattern(var)
            referenced = False
            for a, b in spans:
                for vm in var_re.finditer(blanked, a, b):
                    pos = vm.start("v")
                    if blanked[pos:pos + len(var)] != var:
                        continue
                    if _is_non_this_member(blanked, pos):
                        continue
                    if _innermost_range(anon_ranges, pos) != sink_ctx:
                        continue
                    referenced = True
                    break
                if referenced:
                    break
            if not referenced:
                continue
            # Select the latest reaching fact per provenance origin that
            # precedes the sink and is not separated by a scheme/host check.
            for info in facts:
                if info["end"] > sink_rel:
                    continue
                if info["is_decl"] and info["scope_end"] != -1 and sink_rel > info["scope_end"]:
                    continue
                if not _ctx_encloses(info["ctx"], sink_ctx):
                    continue
                if val_calls and _validated_between(
                    var,
                    body[info["end"]:sink_rel],
                    window_start=info["end"],
                    blanked=blanked,
                    anon_ranges=anon_ranges,
                    sink_ctx=sink_ctx,
                    val_calls=val_calls,
                ):
                    continue
                origin_key = (int(info["line"]), str(info["origin_var"]))
                prev = best_by_origin.get(origin_key)
                if prev is None or int(info["hops"]) < int(prev["hops"]):
                    best_by_origin[origin_key] = info
        for info in best_by_origin.values():
            sources.append({
                "var": info["origin_var"],
                "line": info["line"],
                "read": info["read"],
                "hops": int(info["hops"]),
                "chain": list(info["chain"]),
            })
        for read_start, read_end, read_text in inline_reads:
            if not any(a <= read_start and read_end <= b for a, b in spans):
                continue
            if _innermost_range(anon_ranges, read_start) != sink_ctx:
                continue
            sources.append({
                "var": "",
                "line": raw_text.count("\n", 0, m_start + read_start) + 1,
                "read": read_text,
                "hops": 0,
                "chain": [],
            })
        for src in sources:
            key = (rel, sink_line, kind, src.get("line"), str(src.get("var") or ""))
            if key in seen:
                continue
            seen.add(key)
            occ: dict[str, Any] = {
                "rule_id": _INPUT_SINK_RULE if kind != "key_material" else _KEY_MATERIAL_RULE,
                "component": str(node.get("name") or node.get("id") or ""),
                "cls": str(node.get("id") or ""),
                "smali_class": SC.to_smali_class(str(node.get("id") or "")),
                "reachability": str(node.get("reachability") or ""),
                "entrypoints": _entrypoints_of(node),
                "sink_kind": kind,
                "severity": severity,
                "input": {"file": rel, "line": src["line"], "var": src.get("var") or "", "read": src["read"]},
                "sink": {
                    "file": rel,
                    "line": sink_line,
                    "method": method_ctx or "",
                    "smali_class": smali_ctx or "",
                    "call": call_name,
                },
                "file": rel,
                "line": sink_line,
                "snippet": snippet,
                "confidence": "potential",
            }
            if int(src.get("hops") or 0) > 0:
                occ["hops"] = int(src["hops"])
                occ["chain"] = list(src.get("chain") or [])
            occurrences.append(occ)

    for kind, severity, pattern, scope in _SINK_CATALOG:
        for sm in pattern.finditer(body):
            # Every catalog pattern ends at the call's open parenthesis, so
            # the argument scan starts there (never at an earlier nested
            # call such as Runtime.getRuntime(...).
            open_p = body.find("(", sm.end() - 1)
            if open_p == -1:
                continue
            close_p = _matching_paren(body, open_p)
            if close_p == -1:
                continue
            if scope == "first":
                spans = [(open_p + 1, _first_arg_end(body, open_p, close_p))]
            else:
                spans = [(open_p + 1, close_p)]
            if not any(body[a:b].strip() for a, b in spans):
                continue
            _emit(kind, severity, sm, spans, C.redact(sm.group(0).strip())[:80])

    for sm in _KEY_MATERIAL_RE.finditer(body):
        open_p = body.find("(", sm.end() - 1)
        if open_p == -1:
            continue
        close_p = _matching_paren(body, open_p)
        if close_p == -1:
            continue
        _emit("key_material", "medium", sm, [(open_p + 1, close_p)], C.redact(sm.group(0).strip())[:80])

    if summaries:
        # One-level same-class consumption: a call to a helper in the same
        # innermost class whose summary sinks a parameter emits an occurrence
        # anchored at the callee's sink site when the corresponding caller
        # argument carries a tainted fact (or an inline untrusted read) that
        # is not separated from the call by a validation guard.  Summaries
        # are never consulted while building other summaries, and a call to
        # the caller's own signature (direct recursion) is skipped.
        for (callee_name, arity), callee_summaries in sorted(summaries.items()):
            if len(occurrences) >= _MAX_FLOW_OCCURRENCES:
                break
            if not callee_name or arity <= 0:
                continue
            if callee_name == caller_method and arity == caller_arity:
                continue
            usable = [s for s in callee_summaries if s.get("sink_facts")]
            if not usable:
                continue
            call_re = re.compile(rf"\b{re.escape(callee_name)}\s*\(")
            for cm in call_re.finditer(blanked):
                if len(occurrences) >= _MAX_FLOW_OCCURRENCES:
                    break
                if not _is_same_class_call(blanked, cm.start()):
                    continue
                open_p = cm.end() - 1
                if open_p < 0 or blanked[open_p] != "(":
                    open_p = blanked.find("(", cm.start())
                if open_p == -1:
                    continue
                close_p = _matching_paren(body, open_p)
                if close_p == -1:
                    continue
                raw_spans = SAST._split_top_level_commas(blanked, open_p + 1, close_p)
                spans = [
                    (a, b) for a, b in raw_spans if blanked[a:b].strip()
                ]
                if len(spans) != arity:
                    continue
                call_ctx = _innermost_range(anon_ranges, cm.start())
                caller_line = raw_text.count("\n", 0, m_start + cm.start()) + 1
                _, caller_ctx_method, _ = ctx.at(m_start + cm.start())
                caller_display = caller_method or caller_ctx_method or ""
                for callee_summary in usable:
                    if len(occurrences) >= _MAX_FLOW_OCCURRENCES:
                        break
                    param_names = list(callee_summary.get("param_names") or [])
                    arg_by_param: dict[int, tuple[int, int]] = {}
                    for pos_idx, (a, b) in enumerate(spans):
                        named = re.match(r"\s*([A-Za-z_][\w$]*)\s*=(?![=>])", blanked[a:b])
                        eff = pos_idx
                        if named and named.group(1) in param_names:
                            eff = param_names.index(named.group(1))
                        arg_by_param.setdefault(eff, (a, b))
                    for fact in callee_summary.get("sink_facts") or []:
                        if len(occurrences) >= _MAX_FLOW_OCCURRENCES:
                            break
                        pidx = int(fact.get("param_index", -1))
                        arg_span = arg_by_param.get(pidx)
                        if arg_span is None:
                            continue
                        sources: list[dict[str, Any]] = []
                        best, _validated = _reaching_origins(
                            facts_by_var, body, blanked, anon_ranges, val_calls,
                            [arg_span], limit_end=cm.start(), sink_ctx=call_ctx,
                        )
                        for (_oline, _ovar), (_var, info) in best.items():
                            sources.append({
                                "var": str(info["origin_var"]),
                                "line": int(info["line"]),
                                "read": info["read"],
                                "hops": int(info["hops"]),
                                "chain": list(info["chain"]),
                            })
                        for read_start, read_end, read_text in inline_reads:
                            if not (arg_span[0] <= read_start and read_end <= arg_span[1]):
                                continue
                            if _innermost_range(anon_ranges, read_start) != call_ctx:
                                continue
                            sources.append({
                                "var": "",
                                "line": raw_text.count("\n", 0, m_start + read_start) + 1,
                                "read": read_text,
                                "hops": 0,
                                "chain": [],
                            })
                        for src in sources:
                            key = (
                                rel, fact.get("sink_line"), fact.get("sink_kind"),
                                src.get("line"), str(src.get("var") or ""),
                                cm.start(), callee_name,
                            )
                            if key in seen:
                                continue
                            seen.add(key)
                            occ: dict[str, Any] = {
                                "rule_id": (
                                    _KEY_MATERIAL_RULE
                                    if fact.get("sink_kind") == "key_material"
                                    else _INPUT_SINK_RULE
                                ),
                                "component": str(node.get("name") or node.get("id") or ""),
                                "cls": str(node.get("id") or ""),
                                "smali_class": SC.to_smali_class(str(node.get("id") or "")),
                                "reachability": str(node.get("reachability") or ""),
                                "entrypoints": _entrypoints_of(node),
                                "sink_kind": str(fact.get("sink_kind") or ""),
                                "severity": str(fact.get("severity") or "medium"),
                                "input": {
                                    "file": rel,
                                    "line": src["line"],
                                    "var": src.get("var") or "",
                                    "read": src["read"],
                                },
                                "sink": {
                                    "file": str(fact.get("sink_file") or rel),
                                    "line": fact.get("sink_line"),
                                    "method": str(fact.get("sink_method") or ""),
                                    "smali_class": str(fact.get("sink_smali_class") or ""),
                                    "call": str(fact.get("sink_call") or ""),
                                },
                                "file": str(fact.get("sink_file") or rel),
                                "line": fact.get("sink_line"),
                                "snippet": str(fact.get("snippet") or ""),
                                "confidence": "potential",
                                "hops": int(src.get("hops") or 0) + 1 + int(fact.get("hops") or 0),
                                "flow_scope": "same_class_helper",
                                "via": "same_class_summary",
                                "helper_chain": [{
                                    "caller_method": caller_display,
                                    "caller_file": rel,
                                    "caller_line": caller_line,
                                    "callee_method": callee_name,
                                    "callee_file": str(fact.get("sink_file") or rel),
                                    "callee_line": fact.get("sink_line"),
                                    "param_index": pidx,
                                    "param_name": str(fact.get("param_name") or ""),
                                    "sink_kind": str(fact.get("sink_kind") or ""),
                                    "sink_call": str(fact.get("sink_call") or ""),
                                    "chain_at": len(src.get("chain") or []),
                                }],
                            }
                            src_chain = list(src.get("chain") or [])
                            fact_chain = list(fact.get("chain") or [])
                            if src_chain or fact_chain:
                                occ["chain"] = src_chain + fact_chain
                            occurrences.append(occ)

    return occurrences


def _line_text(raw_text: str, pos: int) -> str:
    start = raw_text.rfind("\n", 0, pos) + 1
    end = raw_text.find("\n", pos)
    return (raw_text[start:end if end > 0 else None]).strip()


def build_focused_flows(
    src_root: Path | str | None,
    *,
    app_package: str = "",
    extra_skip: list[str] | None = None,
    include_sdk_sources: bool = False,
    component_graph: dict[str, Any] | None = None,
    max_hops: int = DEFAULT_MAX_FLOW_HOPS,
) -> dict[str, Any]:
    """Collect method-scoped untrusted-input -> sink flows for reachable components.

    Only classes whose declaration matches an externally reachable component
    from *component_graph* are analyzed, so a helper class with the same
    pattern but no manifest component produces no flow evidence.
    """
    if isinstance(max_hops, bool) or not isinstance(max_hops, int) or max_hops < 0:
        raise ValueError(f"max_hops must be a non-negative int, got {max_hops!r}")
    qualified = _qualified_components(component_graph)
    if not qualified or not src_root:
        return _empty_model()
    root = Path(src_root)
    if not root.exists():
        return _empty_model()

    skip = list(extra_skip or [])
    simple_names = sorted({s for s in (cid.rsplit(".", 1)[-1] for cid in qualified) if s})
    if not simple_names:
        return _empty_model()
    simple_word_re = re.compile(r"\b(?:" + "|".join(re.escape(s) for s in simple_names) + r")\b")

    flows: list[dict[str, Any]] = []
    truncated = False
    analyzed_classes = 0
    summary_methods_total = 0
    summary_facts_used: list[int] = [0]
    summaries_truncated = False
    files = sorted(
        p for p in root.rglob("*")
        if p.is_file() and not p.is_symlink() and p.suffix in (".java", ".kt")
        and p.name not in ("R.java", "BuildConfig.java") and not p.name.startswith("R$")
    )
    for f in files:
        if len(flows) >= _MAX_FLOW_OCCURRENCES:
            truncated = True
            break
        rel = f.relative_to(root).as_posix()
        origin, _sdk_pkg = RC.classify_path(rel, app_package=app_package, extra=skip)
        if origin == "platform":
            continue
        if origin == "sdk" and not include_sdk_sources:
            continue
        try:
            raw_text = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if not simple_word_re.search(raw_text):
            continue
        masked = _strip_comments_preserve_lines(raw_text)
        structural = re.sub(
            r"(?m)^\s*(?:import|package)\b[^\n]*",
            lambda m: " " * len(m.group(0)),
            _blank_comments_and_strings(raw_text),
        )
        spans = _class_decl_spans(structural)
        if not spans:
            continue
        # Class attribution keys on the *file's* declared package (the same
        # rule the WebView model uses): a component may live in any
        # subpackage of the manifest package, so keying on the manifest
        # package itself would miss nearly every real app's classes.
        pkg_m = re.search(r"^\s*package\s+([A-Za-z_][A-Za-z0-9_.]*)", masked, re.MULTILINE)
        file_pkg = pkg_m.group(1) if pkg_m else ""
        decl_keys = _class_keys(spans, file_pkg)
        qual_by_span = [
            (start_off, end_off, key)
            for (start_off, end_off, _sl, _el, _simple, _depth), (_idx, key)
            in zip(spans, decl_keys, strict=True)
        ]
        wanted = {key: qualified[key] for (_so, _eo, key) in qual_by_span if key in qualified}
        if not wanted:
            continue
        analyzed_classes += len(wanted)
        method_spans, type_spans = _collect_scope_spans(structural)
        if not method_spans:
            continue
        ctx = _JavaKotlinContextIndex(raw_text, rel)

        def _best_key(span_start: int) -> tuple[int, str] | None:
            found: tuple[int, str] | None = None
            for so, eo, key in qual_by_span:
                if so <= span_start < eo and key in wanted and (found is None or so > found[0]):
                    found = (so, key)
            return found

        def _innermost_type(span_start: int) -> tuple[int, int] | None:
            found_type: tuple[int, int] | None = None
            for ts, te in type_spans:
                if ts <= span_start < te and (found_type is None or ts > found_type[0]):
                    found_type = (ts, te)
            return found_type

        # Per-class summary pre-pass: intra-procedural facts only, grouped by
        # innermost type span, capped per class and model-wide.
        summaries_by_type: dict[tuple[int, int], dict[tuple[str, int], list[dict[str, Any]]]] = {}
        caller_info_by_open: dict[int, tuple[str, int]] = {}
        per_type_counts: dict[tuple[int, int], int] = {}
        frame_by_open = {
            fr.open_pos: fr
            for fr in SAST.build_scope_index(raw_text, preblanked=structural).methods
        }
        for ms, me in sorted(method_spans):
            frame = frame_by_open.get(ms)
            if frame is None:
                continue
            decls: list[str] = []
            if frame.params_start >= 0:
                decls = SAST.extract_param_list(
                    raw_text, frame.params_start - 1,
                    premasked=masked, preblanked=structural,
                ) or []
            caller_info_by_open[ms] = (frame.name or "", len(decls))
            if _best_key(ms) is None:
                continue
            type_span = _innermost_type(ms)
            if type_span is None:
                continue
            if per_type_counts.get(type_span, 0) >= _MAX_SUMMARIES_PER_CLASS:
                summaries_truncated = True
                continue
            per_type_counts[type_span] = per_type_counts.get(type_span, 0) + 1
            summary_methods_total += 1
            param_infos = [_summary_param_info(d) for d in decls]
            built = _build_method_summary(
                masked, raw_text, rel, (ms, me), ctx, param_infos,
                method_name=frame.name or "", max_hops=max_hops,
                facts_used=summary_facts_used,
            )
            if built.get("truncated"):
                summaries_truncated = True
            by_sig = summaries_by_type.setdefault(type_span, {})
            by_sig.setdefault((built["name"], int(built["arity"])), []).append(built)
        for by_sig in summaries_by_type.values():
            for sig, lst in list(by_sig.items()):
                if len(lst) <= 1:
                    continue
                type_sigs = {tuple(s.get("param_types") or ()) for s in lst}
                if len(type_sigs) > 1:
                    # Ambiguous overloads (same name+arity, different types):
                    # arity-only matching could pick the wrong overload.
                    del by_sig[sig]
                else:
                    by_sig[sig] = lst[:1]

        seen: set[tuple[Any, ...]] = set()
        for m_start, m_end in method_spans:
            best = _best_key(m_start)
            if best is None:
                continue
            node = wanted[best[1]]
            type_span = _innermost_type(m_start)
            caller_name, caller_arity = caller_info_by_open.get(m_start, ("", -1))
            type_summaries = summaries_by_type.get(type_span) if type_span else None
            flows.extend(
                _method_occurrences(
                    masked, raw_text, rel, (m_start, m_end), node, ctx, seen,
                    max_hops=max_hops, summaries=type_summaries,
                    caller_method=caller_name, caller_arity=caller_arity,
                )
            )
            if len(flows) >= _MAX_FLOW_OCCURRENCES:
                truncated = True
                break

    flows = flows[:_MAX_FLOW_OCCURRENCES]
    by_kind: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for o in flows:
        by_kind[str(o.get("sink_kind") or "")] = by_kind.get(str(o.get("sink_kind") or ""), 0) + 1
        by_rule[str(o.get("rule_id") or "")] = by_rule.get(str(o.get("rule_id") or ""), 0) + 1
    return C.redact_data({
        "schema_version": FLOWS_SCHEMA_VERSION,
        "components_analyzed": analyzed_classes,
        "flows": flows,
        "summary": {
            "flows": len(flows),
            "by_sink_kind": dict(sorted(by_kind.items())),
            "by_rule_id": dict(sorted(by_rule.items())),
            "truncated": truncated,
            "same_class_summaries": summary_methods_total,
            "same_class_summary_facts": summary_facts_used[0],
            "same_class_summaries_truncated": summaries_truncated,
        },
    })


def _code_flow_steps(group: list[dict[str, Any]], limit: int = _MAX_CODE_FLOW_STEPS) -> list[dict[str, Any]]:
    """Source->sink step pairs for SARIF ``codeFlows``, one pair per occurrence."""
    steps: list[dict[str, Any]] = []
    if limit <= 0:
        return steps
    for occ in group:
        if len(steps) >= limit - 1 and limit > 1:
            break
        src = occ.get("input") or {}
        snk = occ.get("sink") or {}
        read = str(src.get("read") or "")
        prefix = f"variable {src.get('var')}: " if src.get("var") else ""
        steps.append({
            "file": str(src.get("file") or ""),
            "line": src.get("line"),
            "detail": f"untrusted input read: {prefix}{read}",
        })
        chain_list = [h for h in (occ.get("chain") or []) if isinstance(h, dict)]
        helper_chain = occ.get("helper_chain") or []
        helper = (
            helper_chain[0]
            if helper_chain and isinstance(helper_chain[0], dict)
            else None
        )
        try:
            helper_at = int(helper.get("chain_at")) if helper else -1
        except (TypeError, ValueError):
            helper_at = -1
        ordered_steps: list[dict[str, Any]] = []

        def _helper_step() -> dict[str, Any]:
            return {
                "file": str((helper or {}).get("caller_file") or src.get("file") or ""),
                "line": (helper or {}).get("caller_line"),
                "detail": (
                    "same-class helper call: "
                    f"{(helper or {}).get('caller_method') or '?'} -> "
                    f"{(helper or {}).get('callee_method') or '?'} "
                    f"(param {(helper or {}).get('param_index')} "
                    f"{(helper or {}).get('param_name') or ''} -> "
                    f"{(helper or {}).get('sink_kind') or occ.get('sink_kind')} sink)"
                ),
            }

        for hop_idx, hop in enumerate(chain_list):
            if helper is not None and hop_idx == helper_at:
                ordered_steps.append(_helper_step())
            from_v = str(hop.get("from_var") or "")
            to_v = str(hop.get("var") or "")
            expr = str(hop.get("expr") or "")
            ordered_steps.append({
                "file": str(hop.get("file") or src.get("file") or ""),
                "line": hop.get("line"),
                "detail": f"propagated {from_v} -> {to_v}: {expr}" if expr else f"propagated {from_v} -> {to_v}",
            })
        if helper is not None and helper_at >= len(chain_list):
            ordered_steps.append(_helper_step())
        for ordered in ordered_steps:
            if len(steps) >= limit - 1:
                break
            steps.append(ordered)
        steps.append({
            "file": str(snk.get("file") or occ.get("file") or ""),
            "line": occ.get("line"),
            "detail": (
                f"sink: {snk.get('call') or occ.get('sink_kind')}"
                + (f" in {snk.get('method')}" if snk.get("method") else "")
            ),
        })
        if len(steps) >= limit:
            break
    return steps[:limit]


def flow_findings(flows: dict[str, Any] | None, cfg: C.Config | dict | None = None) -> list[RM.Finding]:
    """Group flow occurrences into potential-confidence ``CHAIN-*`` findings.

    Grouping is (rule id, component class, sink kind) so each finding carries
    one sink family with its own severity; occurrences keep their per-site
    method/entity and the source read, and ``code_flows`` preserves the
    source->sink pairs for SARIF.
    """
    out: list[RM.Finding] = []
    if not isinstance(flows, dict):
        return out
    occurrences = [o for o in (flows.get("flows") or []) if isinstance(o, dict)]
    if not occurrences:
        return out
    cap = _evidence_locations_cap(cfg=C.as_config(cfg))
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for occ in occurrences:
        key = (
            str(occ.get("rule_id") or _INPUT_SINK_RULE),
            str(occ.get("cls") or ""),
            str(occ.get("sink_kind") or ""),
        )
        groups.setdefault(key, []).append(occ)

    for (rule_id, cls, sink_kind), group in sorted(groups.items()):
        head = group[0]
        loc_entries = []
        for occ in group[:cap]:
            src = occ.get("input") or {}
            snk = occ.get("sink") or {}
            entry: dict[str, Any] = {
                "file": str(occ.get("file") or ""),
                "line": occ.get("line"),
                "sink_kind": str(occ.get("sink_kind") or sink_kind),
                "cls": str(occ.get("cls") or cls),
                "method": str((snk or {}).get("method") or ""),
                "input_line": src.get("line"),
                "input_read": str(src.get("read") or ""),
            }
            if occ.get("snippet"):
                entry["snippet"] = str(occ.get("snippet"))
            if occ.get("helper_chain"):
                entry["helper_chain"] = occ.get("helper_chain")
                entry["flow_scope"] = "same_class_helper"
            loc_entries.append(entry)
        first = loc_entries[0] if loc_entries else {}
        location = ""
        if first.get("file"):
            location = f"{first['file']}:{first['line']}" if first.get("line") else str(first["file"])
        reach = str(head.get("reachability") or "")
        component = str(head.get("component") or cls)
        eps = [str(e) for e in (head.get("entrypoints") or []) if str(e).strip()][:_MAX_ENTRYPOINTS]
        severity = C.max_sev([str(o.get("severity") or "info") for o in group]) or "medium"
        evidence = (
            f"{len(group)} untrusted-input flow occurrence(s) from externally reachable "
            f"component {component} (reachability {reach or 'unknown'}) into {sink_kind} sink(s); "
            "method-scoped static provenance, unvalidated — potential until confirmed"
        )
        if eps:
            evidence += f"; entrypoints: {', '.join(eps)}"
        helper_occs = [o for o in group if o.get("helper_chain")]
        if helper_occs:
            chain_texts: list[str] = []
            for occ in helper_occs:
                for hc in (occ.get("helper_chain") or []):
                    if not isinstance(hc, dict):
                        continue
                    text = (
                        f"{hc.get('caller_method') or '?'} -> "
                        f"{hc.get('callee_method') or '?'} -> "
                        f"{hc.get('sink_call') or hc.get('sink_kind') or sink_kind}"
                    )
                    if text not in chain_texts:
                        chain_texts.append(text)
            chain_suffix = "; ".join(chain_texts[:3])
            evidence += (
                f"; {len(helper_occs)} occurrence(s) via one-level same-class helper "
                f"summary (helper chain: {chain_suffix})"
            )
        if helper_occs and len(helper_occs) < len(group):
            flow_scope = "same_method_and_same_class_helper"
            annotation = (
                f"(source: untrusted input read in {component}; sink: {sink_kind} call in the same method "
                "or reached through a same-class helper call (caller -> callee -> sink); "
                "flow evidence uses bounded intra-procedural propagation plus one-level same-class "
                "summaries and does not track aliasing across calls/objects)"
            )
        elif helper_occs:
            flow_scope = "same_class_helper"
            annotation = (
                f"(source: untrusted input read in {component}; sink: {sink_kind} call reached through "
                "a same-class helper call (caller -> callee -> sink); "
                "flow evidence uses bounded intra-procedural propagation plus one-level same-class "
                "summaries and does not track aliasing across calls/objects)"
            )
        else:
            flow_scope = "same_method"
            annotation = (
                f"(source: untrusted input read in {component}; sink: {sink_kind} call in the same method; "
                "flow evidence uses bounded intra-procedural propagation and does not track aliasing across calls/objects)"
            )
        extra: dict[str, Any] = {
            "occurrences": len(group),
            "locations": loc_entries,
            "locations_truncated": len(group) > cap,
            "cls": cls,
            "smali_class": str(head.get("smali_class") or SC.to_smali_class(cls)),
            "component": component,
            "sink_kind": sink_kind,
            "code_flows": _code_flow_steps(group),
            "flow_scope": flow_scope,
        }
        if eps:
            extra["entrypoints"] = eps
        first_input = head.get("input") or {}
        if first_input:
            extra["input"] = {
                "file": str(first_input.get("file") or ""),
                "line": first_input.get("line"),
                "var": str(first_input.get("var") or ""),
                "read": str(first_input.get("read") or ""),
            }
        out.append(_mk(
            rule_id,
            "potential",
            evidence,
            severity=severity,
            location=location,
            snippet=str(head.get("snippet") or ""),
            reachability=reach,
            reachability_annotation=annotation,
            extra=extra,
        ))
    return out


# --------------------------------------------------------------------------
# Opt-in intra-procedural taint engine (config-gated, rule opt-in)
#
# The focused component-to-sink model above is component-boundary flow
# *evidence*; this engine answers a narrower question for individual rules
# that opt in (a ``"taint": True`` key on the rule table entry): does
# untrusted input reach the call (or statement) a rule match sits in, within
# the enclosing method, without an intervening scheme/host validation?  It is
# disabled by default (``scan.taint_analysis.enabled``), strictly additive
# (it never suppresses a regex finding and never promotes confidence), and
# fail-open: an engine error must degrade to the regex-only result, never
# abort the stage.  The source and sink identification is deliberately kept
# separate from the focused-flow tables above so enabling the engine cannot
# change the ``CHAIN-*`` model.
# --------------------------------------------------------------------------

DEFAULT_TAINT_MAX_HOPS = 5
DEFAULT_TAINT_MAX_STATEMENTS = 200
_MAX_TAINT_PATH_STEPS = 24
_TAINT_CALL_LOOKBACK = 4000
_TAINT_STMT_WINDOW = 800

# Engine sources: the focused-flow untrusted reads plus parameter and file
# reads.  Kept separate from ``_UNTRUSTED_READ_RE`` so the focused
# component-to-sink flow model is unchanged by the engine.
_TAINT_SOURCE_RE = re.compile(
    r'\bget[A-Za-z0-9_]*Extra\s*\('
    r'|\bgetExtras\s*\(\s*\)'
    r'|\bgetDataString\s*\(\s*\)'
    r'|\bgetData\s*\(\s*\)'
    r'|\bgetQueryParameter\s*\('
    r'|\bgetParameter\s*\('
    r'|\bopenFileInput\s*\('
    r'|\bopenInputStream\s*\('
)

# Engine sink scopes: the focused-flow sink catalog (same calls, same
# first-argument-only inspection for SQL text) plus log output and key/IV
# material constructors.  Derived from ``_SINK_CATALOG`` so both engines agree
# on the shared sink vocabulary and its argument scoping.
_TAINT_SINK_SCOPES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    *[(kind, pattern, scope) for kind, _sev, pattern, scope in _SINK_CATALOG],
    ("log_output", re.compile(r'\bLog\s*\.\s*(?:v|d|i|w|e|wtf)\s*\('), "all"),
    ("key_material", _KEY_MATERIAL_RE, "all"),
)


def taint_engine_settings(cfg: C.Config | dict | None = None) -> dict[str, Any] | None:
    """Effective ``scan.taint_analysis`` settings, or ``None`` when disabled.

    The engine is opt-in: a missing section or ``enabled: false`` disables it
    and every caller must treat ``None`` as "taint analysis off, regex-only
    behaviour".  Bound values that are not non-negative ints fall back to the
    documented defaults instead of raising, so a typo'd config value can never
    abort the static stage.
    """
    c = C.as_config(cfg)
    section = c.get("scan.taint_analysis")
    if not isinstance(section, dict) or section.get("enabled", False) is not True:
        return None
    hops = section.get("max_hops")
    if isinstance(hops, bool) or not isinstance(hops, int) or hops < 0:
        hops = DEFAULT_TAINT_MAX_HOPS
    stmts = section.get("max_statements")
    if isinstance(stmts, bool) or not isinstance(stmts, int) or stmts < 0:
        stmts = DEFAULT_TAINT_MAX_STATEMENTS
    return {"enabled": True, "max_hops": hops, "max_statements": stmts}


def _head_start(blanked_body: str, open_rel: int) -> int:
    """Start offset of the call-name chain immediately before an open parenthesis.

    Consumes a preceding ``.name`` chain (``Log.d(``, ``db.rawQuery(``),
    ``name(...)`` receiver-call segments (``Runtime.getRuntime().exec(``) —
    each consumed group stops at its own ``(``, so the walk can never step
    into an enclosing argument list — and a preceding standalone ``new``
    keyword (constructor sinks), so the head text matches the same catalog
    patterns the focused-flow model matches against whole bodies.
    """
    i = open_rel
    while i > 0 and blanked_body[i - 1].isspace():
        i -= 1
    end = i
    while i > 0 and (blanked_body[i - 1].isalnum() or blanked_body[i - 1] in "_$"):
        i -= 1
    if i == end:
        return open_rel
    for _ in range(8):
        j = i
        while j > 0 and blanked_body[j - 1].isspace():
            j -= 1
        if j <= 0 or blanked_body[j - 1] != ".":
            break
        k = j - 1
        while k > 0 and blanked_body[k - 1].isspace():
            k -= 1
        if k > 0 and blanked_body[k - 1] == ")":
            # ``.name(...)`` receiver call: consume the balanced group and the
            # callee name before it, then keep walking.
            p_close = k - 1
            depth = 0
            p_open = p_close
            floor2 = max(0, p_close - _TAINT_CALL_LOOKBACK)
            while p_open >= floor2:
                ch2 = blanked_body[p_open]
                if ch2 == ")":
                    depth += 1
                elif ch2 == "(":
                    depth -= 1
                    if depth == 0:
                        break
                p_open -= 1
            if p_open < floor2 or depth != 0:
                break
            while p_open > 0 and blanked_body[p_open - 1].isspace():
                p_open -= 1
            name_end = p_open
            while p_open > 0 and (blanked_body[p_open - 1].isalnum() or blanked_body[p_open - 1] in "_$"):
                p_open -= 1
            if p_open == name_end:
                break
            i = p_open
            continue
        seg_end = j - 1
        k2 = seg_end
        while k2 > 0 and (blanked_body[k2 - 1].isalnum() or blanked_body[k2 - 1] in "_$"):
            k2 -= 1
        if k2 == seg_end:
            break
        i = k2
    # A standalone ``new`` keyword belongs to the head (constructor sinks).
    j = i
    while j > 0 and blanked_body[j - 1].isspace():
        j -= 1
    if (
        j >= 3
        and blanked_body[j - 3:j] == "new"
        and (j == 3 or not (blanked_body[j - 4].isalnum() or blanked_body[j - 4] in "_$"))
    ):
        i = j - 3
    return i


def _sink_scope_for_head(head_text: str) -> tuple[str, str]:
    """``(sink kind, argument scope)`` for a call-head text, or ``("", "all")``."""
    for kind, pattern, scope in _TAINT_SINK_SCOPES:
        if pattern.search(head_text):
            return kind, scope
    return "", "all"


def _enclosing_paren(blanked_body: str, pos: int) -> int | None:
    """Offset of the innermost unmatched ``(`` before *pos* within the lookback bound.

    The scan is linear and bounded so a pathological statement cannot turn one
    match's context computation into an unbounded walk.
    """
    depth = 0
    lo = max(0, pos - _TAINT_CALL_LOOKBACK)
    i = pos - 1
    while i >= lo:
        ch = blanked_body[i]
        if ch == ")":
            depth += 1
        elif ch == "(":
            if depth == 0:
                return i
            depth -= 1
        i -= 1
    return None


def _match_sink_window(
    blanked_body: str,
    match_start: int,
    match_end: int,
) -> tuple[list[tuple[int, int]], int, str, str]:
    """Reference window for a rule match: its sink call's arguments or its statement.

    Returns ``(spans, limit, sink_kind, sink_call)``.  ``limit`` is the offset
    taint facts must be established before (the sink call head, or the
    statement start for non-call matches); ``sink_call`` is the redacted head
    text of an identified catalog sink (``""`` otherwise).  A match that ends
    at a call parenthesis is treated as (part of) that call's head; otherwise
    the innermost enclosing call wins; with neither, the enclosing statement
    is the window.
    """
    open_rel: int | None = None
    k = match_end - 1
    while k >= match_start and blanked_body[k].isspace():
        k -= 1
    if k >= match_start and blanked_body[k] == "(":
        open_rel = k
    else:
        j = match_end
        while j < len(blanked_body) and blanked_body[j].isspace():
            j += 1
        if j < len(blanked_body) and blanked_body[j] == "(":
            open_rel = j
        else:
            open_rel = _enclosing_paren(blanked_body, match_start)
    if open_rel is not None:
        close_rel = _matching_paren(blanked_body, open_rel)
        if close_rel != -1:
            head = _head_start(blanked_body, open_rel)
            kind, scope = _sink_scope_for_head(blanked_body[head:open_rel + 1])
            call_text = blanked_body[head:open_rel].strip()
            # Never fall through to the enclosing statement window for a
            # matched call: an empty or literal-only argument list carries no
            # taint, while still preserving its sink identity.
            if not blanked_body[open_rel + 1:close_rel].strip():
                return [], head, kind, call_text
            if scope == "first":
                spans = [(open_rel + 1, _first_arg_end(blanked_body, open_rel, close_rel))]
            else:
                spans = [(open_rel + 1, close_rel)]
            return spans, head, kind, call_text
    stmt_start = 0
    for ch in (";", "{", "}"):
        stmt_start = max(stmt_start, blanked_body.rfind(ch, 0, match_start) + 1)
    stmt_end = blanked_body.find(";", match_end)
    if stmt_end == -1 or stmt_end - match_end > _TAINT_STMT_WINDOW:
        stmt_end = min(len(blanked_body), match_end + _TAINT_STMT_WINDOW)
    return [(stmt_start, stmt_end)], stmt_start, "", ""


def _sink_desc(
    sink_kind: str,
    sink_call: str,
    blanked_body: str,
    head_rel: int,
    line_offset: int,
) -> dict[str, Any]:
    """Identified sink descriptor for a taint context result (empty when not cataloged)."""
    if not sink_kind:
        return {}
    return {
        "kind": sink_kind,
        "call": (sink_call or "")[:80],
        "line": line_offset + SAST.line_number_at(blanked_body, max(0, head_rel)),
    }


def taint_context_for_match(
    text: str,
    method_span: tuple[int, int],
    match_start: int,
    match_end: int,
    *,
    premasked: str | None = None,
    preblanked: str | None = None,
    rel: str = "",
    max_hops: int = DEFAULT_TAINT_MAX_HOPS,
    max_statements: int = DEFAULT_TAINT_MAX_STATEMENTS,
) -> dict[str, Any] | None:
    """Taint context for one rule match inside one method body.

    Answers, for the enclosing sink call (or statement) of the match: does
    untrusted input reach it within this method, without an intervening
    scheme/host validation?  Returns ``None`` when the match sits outside the
    method span or the method seeds no taint (no untrusted read); otherwise a
    dict with ``is_tainted``, the best (fewest-hop) ``source``, the
    step-by-step ``taint_path`` (source read plus every propagation
    assignment), the identified ``sink`` (empty when the call is not in the
    engine sink catalog), ``hops`` and ``path_truncated``.  Propagation is
    bounded by ``max_hops`` and ``max_statements``; offsets are file-absolute,
    line numbers 1-based, and every text field is redacted.
    """
    if isinstance(max_hops, bool) or not isinstance(max_hops, int) or max_hops < 0:
        raise ValueError(f"max_hops must be a non-negative int, got {max_hops!r}")
    if isinstance(max_statements, bool) or not isinstance(max_statements, int) or max_statements < 0:
        raise ValueError(
            f"max_statements must be a non-negative int, got {max_statements!r}"
        )
    masked, blanked = SAST.prepare_views(text, masked=premasked, blanked=preblanked)
    m_start, m_end = method_span
    if not (0 <= m_start < m_end <= len(masked)):
        return None
    if not (m_start <= match_start < m_end and m_start < match_end <= m_end):
        return None
    var_reads, inline_reads = _collect_taint_seeds(
        masked, m_start, m_end, _TAINT_SOURCE_RE, blanked=blanked,
    )
    if not var_reads and not inline_reads:
        return None
    body = masked[m_start:m_end]
    blanked_body = blanked[m_start:m_end]
    spans, limit_rel, sink_kind, sink_call = _match_sink_window(
        blanked_body, match_start - m_start, match_end - m_start,
    )
    line_offset = masked.count("\n", 0, m_start)
    if not spans:
        return {
            "is_tainted": False,
            "hops": 0,
            "source": {},
            "taint_path": [],
            "sink": _sink_desc(sink_kind, sink_call, blanked_body, limit_rel, line_offset),
            "path_truncated": False,
        }
    anon_ranges = _anon_body_ranges(body)
    val_calls = [
        (cm.start(), _innermost_range(anon_ranges, cm.start()))
        for cm in _VAL_CALL_RE.finditer(body)
    ]
    facts_by_var = _propagate_taint_facts(
        body, blanked_body, anon_ranges, rel, var_reads,
        max_hops=max_hops, max_statements=max_statements, val_calls=val_calls,
    )
    if line_offset:
        for facts in facts_by_var.values():
            for fact in facts:
                if fact["chain"]:
                    fact["chain"] = tuple(
                        {**step, "line": int(step["line"]) + line_offset}
                        for step in fact["chain"]
                    )
    sink_ctx = _innermost_range(anon_ranges, limit_rel)
    best, _validated = _reaching_origins(
        facts_by_var, body, blanked_body, anon_ranges, val_calls, spans,
        limit_end=limit_rel, sink_ctx=sink_ctx,
    )
    sources: list[dict[str, Any]] = []
    for (_oline, _ovar), (_var, info) in sorted(best.items()):
        sources.append({
            "var": str(info["origin_var"]),
            "line": int(info["line"]),
            "read": str(info["read"]),
            "hops": int(info["hops"]),
            "chain": list(info["chain"]),
        })
    for read_start, read_end, read_text in inline_reads:
        if not any(a <= read_start and read_end <= b for a, b in spans):
            continue
        if _innermost_range(anon_ranges, read_start) != sink_ctx:
            continue
        sources.append({
            "var": "",
            "line": masked.count("\n", 0, m_start + read_start) + 1,
            "read": read_text,
            "hops": 0,
            "chain": [],
        })
    if not sources:
        return {
            "is_tainted": False,
            "hops": 0,
            "source": {},
            "taint_path": [],
            "sink": _sink_desc(sink_kind, sink_call, blanked_body, limit_rel, line_offset),
            "path_truncated": False,
        }
    best_src = min(sources, key=lambda s: (int(s["hops"]), int(s["line"]), str(s["read"])))
    path: list[dict[str, Any]] = [{
        "step": "source",
        "var": str(best_src["var"]),
        "line": int(best_src["line"]),
        "read": str(best_src["read"]),
    }]
    for hop in best_src["chain"]:
        path.append({
            "step": "propagate",
            "from_var": str(hop.get("from_var") or ""),
            "var": str(hop.get("var") or ""),
            "line": int(hop.get("line") or 0),
            "expr": str(hop.get("expr") or ""),
        })
    truncated = len(path) > _MAX_TAINT_PATH_STEPS
    return {
        "is_tainted": True,
        "hops": int(best_src["hops"]),
        "source": {
            "var": str(best_src["var"]),
            "line": int(best_src["line"]),
            "read": str(best_src["read"]),
        },
        "taint_path": path[:_MAX_TAINT_PATH_STEPS],
        "sink": _sink_desc(sink_kind, sink_call, blanked_body, limit_rel, line_offset),
        "path_truncated": truncated,
    }
