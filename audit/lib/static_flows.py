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
- tainted values are tracked one hop by identifier (a value reassigned
  through a second variable is not followed) plus by the inline read
  expression itself when it appears directly inside a sink argument;
- sinks are a fixed conservative catalog (WebView URL/data loads, dynamic JS
  evaluation, SQL execution, command execution, ``Intent.parseUri`` and
  key/IV material constructors);
- for SQL execution only the first (query-text) argument is inspected, so a
  parameterized query that binds the tainted value via ``selectionArgs``
  stays silent;
- a scheme/host check on the tainted value between the read and the sink
  suppresses the occurrence when the check sits in the sink's own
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

FLOWS_SCHEMA_VERSION = "1.0"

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
    r'(?:(?:final\s+)?[A-Za-z_][A-Za-z0-9_.<>\[\]?]*\s+|(?:val|var)\s+)?'
    r'([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=\n]+)?\s*(?<![=!<>])=(?![=>])[^=]*$'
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


def _validation_re(var: str) -> tuple[re.Pattern[str], re.Pattern[str]]:
    """Compile the scheme/host-call and variable-reference patterns.

    The check may run on the value itself (``u.getScheme()``) or on an
    expression that contains it (``Uri.parse(u).getScheme()``), so the window
    must carry both a scheme/host inspection and a reference to the variable.
    """
    v = re.escape(var)
    call_re = re.compile(
        r'\.\s*(?:getScheme|getHost|getAuthority)\s*\('
        r'|\bstartsWith\s*\(\s*"(?:https?)://"'
    )
    return call_re, re.compile(rf'\b{v}\b')


def _validated_between(
    var: str,
    window: str,
    *,
    window_start: int,
    blanked: str,
    anon_ranges: list[tuple[int, int]],
    sink_ctx: tuple[int, int] | None,
) -> bool:
    """True when *window* both inspects a scheme/host and references *var*.

    Both the inspection and the reference must sit in the sink's own
    anonymous-class nesting context: a check inside a callback body executes
    later, on a different invocation, and does not guard a straight-line
    sink.  String literals are excluded from the variable reference so an
    extra key or SQL fragment that happens to contain the identifier cannot
    read as a validation of the value.
    """
    call_re, var_re = _validation_re(var)
    calls = any(
        _innermost_range(anon_ranges, window_start + cm.start()) == sink_ctx
        for cm in call_re.finditer(window)
    )
    if not calls:
        return False
    for vm in var_re.finditer(window):
        pos = window_start + vm.start()
        if blanked[pos:pos + len(var)] != var:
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


def _tainted_var_for(masked: str, span_start: int, read_start: int) -> str:
    """Identifier assigned from the untrusted read ending at ``read_start``, if any.

    The statement prefix is matched with its string literals blanked: an
    ``=`` inside a literal (a SQL fragment such as ``WHERE a='``) must not
    read as the assignment operator.
    """
    prefix = _blank_comments_and_strings(_statement_prefix(masked, span_start, read_start))
    m = _ASSIGN_TAIL_RE.search(prefix)
    return m.group(1) if m else ""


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


def _method_occurrences(
    masked: str,
    raw_text: str,
    rel: str,
    method_span: tuple[int, int],
    node: dict[str, Any],
    ctx: _JavaKotlinContextIndex,
    seen: set[tuple[Any, ...]],
) -> list[dict[str, Any]]:
    """Flow occurrences for one method body of one externally reachable component."""
    m_start, m_end = method_span
    body = masked[m_start:m_end]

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
        var = _tainted_var_for(masked, m_start, m_start + rm.start())
        if var:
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

    def _emit(kind: str, severity: str, sm: re.Match, spans: list[tuple[int, int]], call_name: str) -> None:
        """Record one flow occurrence per taint source reaching this sink."""
        sink_rel = sm.start()
        sink_abs = m_start + sink_rel
        sink_line = raw_text.count("\n", 0, sink_abs) + 1
        _, method_ctx, smali_ctx = ctx.at(sink_abs)
        snippet = C.redact(_line_text(raw_text, sink_abs))[:300]
        sink_ctx = _innermost_range(anon_ranges, sink_rel)
        sources: list[dict[str, Any]] = []
        for var, reads in var_reads.items():
            var_re = re.compile(rf'\b{re.escape(var)}\b')
            referenced = False
            for a, b in spans:
                for vm in var_re.finditer(body[a:b]):
                    pos = a + vm.start()
                    if blanked[pos:pos + len(var)] != var:
                        continue
                    if _innermost_range(anon_ranges, pos) != sink_ctx:
                        continue
                    referenced = True
                    break
                if referenced:
                    break
            if not referenced:
                continue
            # The latest read that precedes the sink and is not separated
            # from it by a scheme/host check on that variable.  A read
            # positioned after the sink cannot feed it in straight-line
            # code, so it is not flow provenance.  The read itself may sit
            # at any nesting level: a listener legally captures a variable
            # from the enclosing method.
            chosen: dict[str, Any] | None = None
            for info in reads:
                if info["end"] > sink_rel:
                    continue
                if _validated_between(
                    var,
                    body[info["end"]:sink_rel],
                    window_start=info["end"],
                    blanked=blanked,
                    anon_ranges=anon_ranges,
                    sink_ctx=sink_ctx,
                ):
                    continue
                chosen = info
            if chosen is None:
                continue
            sources.append({"var": var, "line": chosen["line"], "read": chosen["read"]})
        for read_start, read_end, read_text in inline_reads:
            if not any(a <= read_start and read_end <= b for a, b in spans):
                continue
            if _innermost_range(anon_ranges, read_start) != sink_ctx:
                continue
            sources.append({
                "var": "",
                "line": raw_text.count("\n", 0, m_start + read_start) + 1,
                "read": read_text,
            })
        for src in sources:
            key = (rel, sink_line, kind, src.get("line"), str(src.get("var") or ""))
            if key in seen:
                continue
            seen.add(key)
            occurrences.append({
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
            })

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
) -> dict[str, Any]:
    """Collect method-scoped untrusted-input -> sink flows for reachable components.

    Only classes whose declaration matches an externally reachable component
    from *component_graph* are analyzed, so a helper class with the same
    pattern but no manifest component produces no flow evidence.
    """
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
            in zip(spans, decl_keys)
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
            flows.extend(_method_occurrences(masked, raw_text, rel, (m_start, m_end), node, ctx, seen))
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
    for occ in group:
        src = occ.get("input") or {}
        snk = occ.get("sink") or {}
        read = str(src.get("read") or "")
        prefix = f"variable {src.get('var')}: " if src.get("var") else ""
        steps.append({
            "file": str(src.get("file") or ""),
            "line": src.get("line"),
            "detail": f"untrusted input read: {prefix}{read}",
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
            "flow evidence is method-scoped and does not track aliasing across statements)"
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
