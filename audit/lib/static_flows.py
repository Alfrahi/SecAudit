"""Focused component-to-sink flow evidence for Android decompiled sources.

Joins the component reachability graph's externally reachable components with a
method-scoped scan of their decompiled classes: an untrusted input read (intent
extra, deep-link URI/data, query parameter) whose value reaches a dangerous
sink call in the *same method* is recorded as a flow occurrence with the
source read, the sink call, the entity (component class + method) and both
file/line locations preserved.

Every emitted finding carries ``potential`` confidence only.  The provenance
is heuristic — same-method identifier/argument containment with no aliasing,
no interprocedural tracking and no value-shape reasoning — so it corroborates
the surrounding evidence and never promotes confidence or claims
exploitability on its own.

Deliberate boundaries (flow evidence, not a taint engine):

- one method body at a time: no cross-method, cross-class or file-wide
  inference, and no file-scoped suppression between sibling classes;
- tainted values are tracked across bounded multi-hop intra-procedural
  copy/transform assignments (default up to 4 hops, cycle-safe) plus by the
  inline read expression itself when it appears directly inside a sink
  argument;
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

FLOWS_SCHEMA_VERSION = "1.1"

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
        "summary": {"flows": 0, "by_sink_kind": {}, "by_rule_id": {}, "truncated": False},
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
    re-taints remain reachable.
    """
    if isinstance(max_hops, bool) or not isinstance(max_hops, int) or max_hops < 0:
        raise ValueError(f"max_hops must be a non-negative int, got {max_hops!r}")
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

    assignments = SAST.extract_assignments(
        body, 0, len(body), premasked=body, preblanked=blanked, skip_nested_types=False,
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
) -> list[dict[str, Any]]:
    """Flow occurrences for one method body of one externally reachable component."""
    m_start, m_end = method_span
    body = masked[m_start:m_end]
    m_start_line_offset = raw_text.count("\n", 0, m_start)

    # Taint seeds: variables assigned from an untrusted read, plus the inline
    # read call sites themselves (for reads spelled directly inside a sink
    # argument).  A seed's ``end`` is the end of the whole read call, so the
    # validation window between read and sink excludes the read's own
    # arguments (an extra key literal, for example).
    var_reads: dict[str, list[dict[str, Any]]] = {}
    inline_reads: list[tuple[int, int, str]] = []
    for rm in _UNTRUSTED_READ_RE.finditer(body):
        read_text = _read_call_text(body, rm.start())
        read_line = raw_text.count("\n", 0, m_start + rm.start()) + 1
        open_p = body.find("(", rm.start())
        close_p = _matching_paren(body, open_p) if open_p != -1 else -1
        call_end = (close_p + 1) if close_p != -1 else rm.end()
        vars_assigned = _tainted_vars_for(masked, m_start, m_start + rm.start())
        if vars_assigned:
            for var in vars_assigned:
                var_reads.setdefault(var, []).append({
                    "start": rm.start(), "end": call_end, "line": read_line, "read": read_text,
                })
        else:
            inline_reads.append((rm.start(), call_end, read_text))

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
        method_spans, _type_spans = _collect_scope_spans(structural)
        if not method_spans:
            continue
        ctx = _JavaKotlinContextIndex(raw_text, rel)
        seen: set[tuple[Any, ...]] = set()
        for m_start, m_end in method_spans:
            best: tuple[int, str] | None = None
            for so, eo, key in qual_by_span:
                if so <= m_start < eo and key in wanted and (best is None or so > best[0]):
                    best = (so, key)
            if best is None:
                continue
            node = wanted[best[1]]
            flows.extend(
                _method_occurrences(
                    masked, raw_text, rel, (m_start, m_end), node, ctx, seen, max_hops=max_hops,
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
        for hop in (occ.get("chain") or []):
            if not isinstance(hop, dict):
                continue
            if len(steps) >= limit - 1:
                break
            from_v = str(hop.get("from_var") or "")
            to_v = str(hop.get("var") or "")
            expr = str(hop.get("expr") or "")
            steps.append({
                "file": str(hop.get("file") or src.get("file") or ""),
                "line": hop.get("line"),
                "detail": f"propagated {from_v} -> {to_v}: {expr}" if expr else f"propagated {from_v} -> {to_v}",
            })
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
            "flow_scope": "same_method",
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
