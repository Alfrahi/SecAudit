"""Bounded, stdlib-only structural helpers for Java/Kotlin decompiled source.

Provides iterative (non-recursive) brace/paren matching, method header and body
extraction, enclosing-method lookup, and statement-level assignment extraction
without fixed 120-char / 300-char / 400-char regex windows.

String, char, text-block, and comment awareness is delegated to
``static_common._blank_comments_and_strings`` and
``static_common._strip_comments_preserve_lines`` so byte offsets and 1-based
line numbers remain exact relative to the original source text.
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass

from .static_common import (
    _BRACE_OR_SEMI_RE,
    _JAVA_COMMENT_OR_STR_RE,
    _KT_FUN_RE,
    _blank_comments_and_strings,
    _classify_open_brace,
    _split_top_level_args,
    _strip_comments_preserve_lines,
)

DEFAULT_MAX_SCAN_CHARS = 500_000
DEFAULT_MAX_DEPTH = 64
DEFAULT_MAX_STATEMENTS = 2000
DEFAULT_MAX_ASSIGNMENTS = 512

_HEADER_PREFIX_BACK_CHARS = 400
_METHOD_NAME_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)\s*\(')
_IDENT_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
_KT_DECL_PREFIX_RE = re.compile(
    r'^\s*(?:(?:public|private|protected|internal|override|open|final|abstract|const|lateinit|suspend|inline)\s+|@[\w.]+(?::[\w.]+)?(?:\([^()]*\))?\s+)*'
    r'(?:val|var)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*[^=\n]+)?\s*$'
)
_PLAIN_LHS_RE = re.compile(
    r'^\s*(?:this\s*\.\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*$'
)
_JAVA_MODIFIERS = frozenset({
    "public", "private", "protected", "internal", "final", "static", "abstract",
    "synchronized", "strictfp", "native", "override", "open", "suspend", "inline",
    "operator", "infix", "tailrec", "external", "const", "lateinit", "transient",
    "volatile", "data", "sealed",
})
_CONTINUATION_START_RE = re.compile(
    r'^(?:\.|\?\.|\?:|\?|===|!==|==|!=|<=|>=|<|>|\+|&&|\|\||&|\||\^|,|\)|\]|\}|:|(?:and|or|xor)\b)'
)
_CONTINUATION_END_RE = re.compile(
    r'(?:=|==|!=|<=|>=|<|>|(?<!\+)\+|(?<!-)-|\*|/|%|&|\||\?:|\?|:|(?<!\!)!|\.|\?\.|\(|\[|,)\s*$'
)
_ANON_OR_LAMBDA_HEAD_RE = re.compile(
    r'(?:\bnew\s+[A-Za-z_$][\w$.]*(?:\s*<[^(){};<>]*>)?\s*\([^()]*\)'
    r'|\bobject\s*:\s*[A-Za-z_$][\w$.]*(?:\s*<[^(){};<>]*>)?(?:\s*\([^()]*\))?)\s*$'
)
_LAMBDA_HEADER_KEYWORDS = frozenset({
    "if", "else", "for", "while", "switch", "case", "catch", "try", "finally",
    "synchronized", "do", "when", "static", "new", "class", "interface", "enum",
    "object", "fun", "return", "throw", "assert", "default",
})
_METHOD_HEADER_BAD_KW_RE = re.compile(
    r'\b(?:if|else|for|while|do|switch|when|try|catch|finally|return|throw|val|var|new|break|continue|synchronized|class|interface|enum|object|fun)\b'
)
_KT_RETURN_TYPE_HEAD_RE = re.compile(r':\s*')
_ANN_HEAD_RE = re.compile(r'@[A-Za-z_][A-Za-z0-9_.]*(?::[A-Za-z_][A-Za-z0-9_.]*)?')
_CASE_LABEL_HEAD_RE = re.compile(r'^(case|default)\b')
_BRACELESS_CTRL_HEAD_RE = re.compile(r'^(?:\}\s*)?(?:else\s+)?(?:if|for|while)\s*\(')
_BRACELESS_ELSE_RE = re.compile(r'^(?:\}\s*)?else\s+(?!if\b)')
_BRACELESS_DO_RE = re.compile(r'^(?:\}\s*)?do\s+')
_BRACELESS_PENDING_END_RE = re.compile(r'^(?:\}\s*)?(?:else|do)$')
_CONTINUES_BRACELESS_RE = re.compile(r'^(?:else|catch|finally)\b')
_NEW_KW_RE = re.compile(r'\bnew\s*$')
_NEW_ARRAY_TYPE_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$.<>,? \t\r\n[]")
_SWITCH_WHEN_PREFIX_RE = re.compile(r'(?:^|[\s}=(;])(?:switch|when)\s*$')
_SWITCH_WHEN_PAREN_RE = re.compile(r'(?:^|[\s}=(;])(?:switch|when)\s*\(')
_DECL_SKIP_KEYWORDS = frozenset({
    "if", "else", "for", "while", "switch", "case", "when", "try", "catch",
    "finally", "do", "return", "throw", "assert", "new", "package", "import",
    "class", "interface", "enum", "object", "fun",
})


@dataclass(frozen=True, slots=True)
class BalancedSpan:
    """Offsets of a matched delimiter pair inside the source text."""

    open_pos: int
    close_pos: int
    depth_reached: int
    truncated: bool = False
    depth_exceeded: bool = False


@dataclass(frozen=True, slots=True)
class MethodSpan:
    """Offsets and 1-based line bounds of a Java/Kotlin method declaration."""

    name: str
    header_start: int
    params_start: int
    params_end: int
    body_start: int
    body_end: int
    start_line: int
    end_line: int
    is_expression_body: bool = False
    truncated: bool = False
    depth_exceeded: bool = False


@dataclass(frozen=True, slots=True)
class Assignment:
    """One statement-level assignment extracted from a balanced code span."""

    target: str
    expr: str
    start: int
    end: int
    stmt_start: int
    line: int
    is_declaration: bool
    is_compound: bool
    lhs_text: str
    depth: int = 0
    scope_end: int = -1


@dataclass(frozen=True, slots=True)
class ScopedFrame:
    """One balanced brace scope recorded by :func:`build_scope_index`."""

    kind: str
    name: str
    open_pos: int
    close_pos: int
    header_start: int = -1
    params_start: int = -1
    params_end: int = -1
    name_pos: int = -1
    start_line: int = 0
    end_line: int = 0


@dataclass(frozen=True, slots=True)
class ScopeIndex:
    """Single-pass enclosing method/class index for one source file."""

    methods: tuple[ScopedFrame, ...]
    classes: tuple[ScopedFrame, ...]
    overflow_regions: tuple[tuple[int, int], ...]


class LineIndex:
    """O(log n) offset-to-1-based-line mapper preserving exact newline counts."""

    __slots__ = ("_newlines",)

    def __init__(self, text: str) -> None:
        newlines: list[int] = []
        pos = text.find("\n")
        while pos != -1:
            newlines.append(pos)
            pos = text.find("\n", pos + 1)
        self._newlines = newlines

    def line_of(self, offset: int) -> int:
        if offset <= 0:
            return 1
        return bisect.bisect_right(self._newlines, offset - 1) + 1


def line_number_at(text: str, offset: int) -> int:
    """Return the 1-based line number containing byte offset ``offset``."""
    if offset <= 0:
        return 1
    return text.count("\n", 0, offset) + 1


def prepare_views(
    text: str,
    *,
    masked: str | None = None,
    blanked: str | None = None,
) -> tuple[str, str]:
    """Return ``(comment_masked, comment_and_string_blanked)`` offset-preserving views."""
    m = masked if masked is not None else _strip_comments_preserve_lines(text)
    b = blanked if blanked is not None else _blank_comments_and_strings(text)
    return m, b


def find_matching_delimiter(
    text: str,
    open_pos: int,
    open_ch: str,
    close_ch: str,
    *,
    max_scan: int = DEFAULT_MAX_SCAN_CHARS,
    max_depth: int = DEFAULT_MAX_DEPTH,
    preblanked: str | None = None,
) -> BalancedSpan | None:
    """Find the delimiter balancing ``open_ch`` at ``open_pos`` iteratively.

    Scans the comment- and string-blanked view so strings, char literals, Java
    text blocks, and comments never affect balance counts. Returns ``None``
    when ``open_pos`` does not hold ``open_ch`` or no matching closer exists
    within ``max_scan`` characters and ``max_depth`` nesting levels.
    """
    blanked = preblanked if preblanked is not None else _blank_comments_and_strings(text)
    n = len(blanked)
    if open_pos < 0 or open_pos >= n or blanked[open_pos] != open_ch:
        return None
    if max_scan < 1 or max_depth < 1:
        return None
    limit = min(n, open_pos + max_scan)
    depth = 0
    peak = 0
    for i in range(open_pos, limit):
        ch = blanked[i]
        if ch == open_ch:
            depth += 1
            if depth > peak:
                peak = depth
            if depth > max_depth:
                return BalancedSpan(
                    open_pos=open_pos,
                    close_pos=-1,
                    depth_reached=peak,
                    truncated=False,
                    depth_exceeded=True,
                )
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return BalancedSpan(
                    open_pos=open_pos,
                    close_pos=i,
                    depth_reached=peak,
                    truncated=False,
                    depth_exceeded=False,
                )
    return BalancedSpan(
        open_pos=open_pos,
        close_pos=-1,
        depth_reached=peak,
        truncated=(limit < n),
        depth_exceeded=False,
    )


def extract_balanced_brace(
    text: str,
    open_pos: int,
    *,
    max_scan: int = DEFAULT_MAX_SCAN_CHARS,
    max_depth: int = DEFAULT_MAX_DEPTH,
    preblanked: str | None = None,
) -> BalancedSpan | None:
    """Return balanced ``{ ... }`` span starting at ``open_pos``."""
    return find_matching_delimiter(
        text, open_pos, "{", "}",
        max_scan=max_scan, max_depth=max_depth, preblanked=preblanked,
    )


def extract_balanced_paren(
    text: str,
    open_pos: int,
    *,
    max_scan: int = DEFAULT_MAX_SCAN_CHARS,
    max_depth: int = DEFAULT_MAX_DEPTH,
    preblanked: str | None = None,
) -> BalancedSpan | None:
    """Return balanced ``( ... )`` span starting at ``open_pos``."""
    return find_matching_delimiter(
        text, open_pos, "(", ")",
        max_scan=max_scan, max_depth=max_depth, preblanked=preblanked,
    )


def _split_generic_params(param_text: str) -> list[str]:
    """Split method parameter declarations at depth 0, respecting generic ``<...>``."""
    args: list[str] = []
    cur: list[str] = []
    depth = 0
    angle = 0
    in_default = False
    in_quote = ""
    escaped = False
    for ch in param_text:
        if in_quote:
            cur.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = ""
            continue
        if ch in ('"', "'"):
            in_quote = ch
            cur.append(ch)
        elif ch in ("(", "[", "{"):
            depth += 1
            cur.append(ch)
        elif ch in (")", "]", "}"):
            if depth > 0:
                depth -= 1
            cur.append(ch)
        elif ch == "=" and depth == 0 and angle == 0:
            in_default = True
            cur.append(ch)
        elif ch == "<" and depth == 0 and not in_default:
            angle += 1
            cur.append(ch)
        elif ch == ">" and depth == 0 and not in_default and angle > 0:
            angle -= 1
            cur.append(ch)
        elif ch == "," and depth == 0 and angle == 0:
            args.append("".join(cur).strip())
            cur = []
            in_default = False
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail or args:
        args.append(tail)
    return args


def extract_param_list(
    text: str,
    open_paren: int,
    *,
    premasked: str | None = None,
    preblanked: str | None = None,
    max_scan: int = DEFAULT_MAX_SCAN_CHARS,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> list[str] | None:
    """Extract top-level parameter declarations inside ``( ... )``."""
    masked, blanked = prepare_views(text, masked=premasked, blanked=preblanked)
    span = extract_balanced_paren(
        text, open_paren, max_scan=max_scan, max_depth=max_depth, preblanked=blanked,
    )
    if span is None or span.close_pos == -1:
        return None
    inner = masked[span.open_pos + 1:span.close_pos].strip()
    if not inner:
        return []
    parts = _split_generic_params(inner) if "<" in inner else _split_top_level_args(inner)
    return [arg.strip() for arg in parts if arg.strip()]


def _strip_annotations_balanced(text: str) -> str:
    """Remove Java/Kotlin annotations (including balanced nested argument parens)."""
    if "@" not in text:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    trunc_seen = False
    while i < n:
        if text[i] == "@":
            m_ann = _ANN_HEAD_RE.match(text, i)
            if m_ann:
                j = m_ann.end()
                ws = j
                while ws < n and text[ws].isspace():
                    ws += 1
                if ws < n and text[ws] == "(" and not trunc_seen:
                    span = extract_balanced_paren(
                        text, ws, max_scan=min(n - ws, 4096), preblanked=text,
                    )
                    if span is not None and span.close_pos != -1:
                        # Leave Kotlin annotated function types (`@Ann () -> Unit`) intact.
                        if text[span.close_pos + 1:].lstrip().startswith("->"):
                            j = m_ann.end()
                        else:
                            j = span.close_pos + 1
                    else:
                        if span is not None and (span.truncated or span.depth_exceeded):
                            trunc_seen = True
                        j = ws + 1
                out.append(" ")
                i = j
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _ends_with_new_array(header_r: str) -> bool:
    """Linear check for ``new Type[...]`` at the end of ``header_r`` (no regex backtracking)."""
    if not header_r.endswith("]"):
        return False
    if "@" in header_r:
        header_r = _strip_annotations_balanced(header_r).rstrip()
    i = len(header_r)
    brackets = 0
    while i > 0:
        while i > 0 and header_r[i - 1].isspace():
            i -= 1
        if i <= 0 or header_r[i - 1] != "]":
            break
        j = i - 1
        while j > 0 and header_r[j - 1].isspace():
            j -= 1
        if j <= 0 or header_r[j - 1] != "[":
            break
        brackets += 1
        i = j - 1
    if brackets == 0:
        return False
    type_end = i
    while i > 0 and header_r[i - 1] in _NEW_ARRAY_TYPE_CHARS:
        i -= 1
    seg = header_r[i:type_end].strip()
    if not seg:
        return False
    m_new = re.search(r'\bnew\s+(\S.*)$', seg)
    if m_new:
        return bool(m_new.group(1).strip())
    return bool(_NEW_KW_RE.search(header_r[max(0, i - 16):i]))


def _is_valid_kt_simple_type(text: str) -> bool:
    """True when ``text`` is a Kotlin type name (optionally qualified/generic/nullable)."""
    s = text.strip()
    if not s:
        return False
    out: list[str] = []
    angle = bracket = paren = 0
    for idx, ch in enumerate(s):
        if ch == "<":
            angle += 1
        elif ch == ">" and (idx == 0 or s[idx - 1] != "-"):
            if angle == 0:
                return False
            angle -= 1
        elif ch == "[" and angle == 0:
            bracket += 1
        elif ch == "]" and angle == 0:
            if bracket == 0:
                return False
            bracket -= 1
        elif ch == "(" and angle == 0:
            paren += 1
        elif ch == ")" and angle == 0:
            if paren == 0:
                return False
            paren -= 1
        elif angle == 0 and bracket == 0 and paren == 0:
            out.append(ch)
    if angle != 0 or bracket != 0 or paren != 0:
        return False
    base = "".join(out).strip()
    return bool(re.fullmatch(
        r'[A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*\s*\??',
        base,
    ))


def _find_top_level_receiver_dot(body: str) -> int:
    """Return index of ``.(`` outside ``<>``, ``[]``, and ``()``, or ``-1``."""
    angle = bracket = paren = 0
    for i in range(len(body) - 1):
        ch = body[i]
        if ch == "<":
            angle += 1
        elif ch == ">" and angle > 0 and (i == 0 or body[i - 1] != "-"):
            angle -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "." and body[i + 1] == "(" and angle == 0 and bracket == 0 and paren == 0:
            return i
    return -1


def _is_kt_return_type(between: str, _depth: int = 0) -> bool:
    """True when ``between`` after ``)`` is a Kotlin ``: ReturnType`` clause."""
    if _depth > 8:
        return False
    s = between.strip()
    if _depth == 0:
        if not _KT_RETURN_TYPE_HEAD_RE.match(s):
            return False
        s = s[1:]
    body = _strip_annotations_balanced(s).strip()
    if not body:
        return False
    while body:
        m_susp = re.match(r'^suspend\s+', body)
        if m_susp:
            body = body[m_susp.end():].strip()
            continue
        if body.startswith("(") and body.endswith(")"):
            span = extract_balanced_paren(body, 0, preblanked=body)
            if span is not None and span.close_pos == len(body) - 1:
                body = body[1:-1].strip()
                continue
        if body.endswith("?"):
            inner_nb = body[:-1].rstrip()
            if inner_nb.endswith(")"):
                return _is_kt_return_type(inner_nb, _depth=_depth + 1)
        break
    if not body:
        return False
    if body.startswith("("):
        p_span = extract_balanced_paren(body, 0, preblanked=body)
        if p_span is None or p_span.close_pos == -1:
            return False
        rest = body[p_span.close_pos + 1:].lstrip()
        if rest.startswith("->"):
            return _is_kt_return_type(rest[2:], _depth=_depth + 1)
        return False
    # Handle receiver function type `String.() -> Unit` or `Map<String, (Int) -> Unit>.(String) -> Unit`.
    recv_dot = _find_top_level_receiver_dot(body)
    if recv_dot != -1:
        recv = body[:recv_dot].strip()
        if _is_valid_kt_simple_type(recv):
            return _is_kt_return_type(body[recv_dot + 1:], _depth=_depth + 1)
    return _is_valid_kt_simple_type(body)


def _strip_case_label_prefix(text: str) -> str:
    """Strip a leading ``case <expr>:`` or ``default:`` label, respecting ternary ``?:``."""
    m = _CASE_LABEL_HEAD_RE.match(text)
    if not m:
        return text
    if m.group(1) == "default":
        j = m.end()
        while j < len(text) and text[j].isspace():
            j += 1
        if j < len(text) and text[j] == ":":
            j += 1
            while j < len(text) and text[j].isspace():
                j += 1
            return text[j:]
        return text
    paren = bracket = q_depth = 0
    for i in range(m.end(), len(text)):
        ch = text[i]
        if ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif paren == 0 and bracket == 0:
            if ch == "?":
                q_depth += 1
            elif ch == ":":
                if q_depth > 0:
                    q_depth -= 1
                else:
                    j = i + 1
                    while j < len(text) and text[j].isspace():
                        j += 1
                    return text[j:]
    return text


def _is_switch_when_header(header: str) -> bool:
    """True when ``header`` opens a Java ``switch`` or Kotlin ``when`` block/expression."""
    h = header.strip()
    if not h:
        return False
    if _SWITCH_WHEN_PREFIX_RE.search(h):
        return True
    last_open = -1
    for m in _SWITCH_WHEN_PAREN_RE.finditer(h):
        last_open = m.end() - 1
    if last_open == -1:
        return False
    span = extract_balanced_paren(h, last_open, preblanked=h)
    return span is not None and span.close_pos == len(h) - 1


def _is_for_header_open(blanked: str, open_pos: int) -> bool:
    """True when the paren group opening at ``open_pos`` is a ``for (`` header.

    Only the ``for`` keyword carries initialization/update assignments in a
    header (``for (byte[] iv = {…}; …; …)``); ``while``/``if``/``switch``/
    ``try``-with-resources headers and call arguments never do.
    """
    j = open_pos
    while j > 0 and blanked[j - 1].isspace():
        j -= 1
    if j < 3 or blanked[j - 3:j] != "for":
        return False
    return j == 3 or not (blanked[j - 4].isalnum() or blanked[j - 4] == "_")


def _expr_body_end(
    blanked: str,
    start: int,
    max_scan: int,
    max_depth: int,
    *,
    masked: str | None = None,
) -> tuple[int, bool, bool]:
    """Locate the end offset of a Kotlin single-expression method body."""
    tail_view = masked if masked is not None else blanked
    n = len(blanked)
    limit = min(n, start + max_scan)
    paren = 0
    bracket = 0
    brace = 0
    for i in range(start, limit):
        ch = blanked[i]
        if ch == "(":
            paren += 1
            if paren > max_depth:
                return -1, False, True
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
            if bracket > max_depth:
                return -1, False, True
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == "{":
            brace += 1
            if brace > max_depth:
                return -1, False, True
        elif ch == "}":
            if brace > 0:
                brace -= 1
            elif paren == 0 and bracket == 0:
                return i, False, False
        elif ch == ";" and paren == 0 and bracket == 0 and brace == 0:
            return i, False, False
        elif ch == "\n" and paren == 0 and bracket == 0 and brace == 0:
            prev_seg = _bounded_line_tail(tail_view, start, i)
            if prev_seg and not _CONTINUATION_END_RE.search(prev_seg):
                if not _next_line_starts_continuation(blanked, i, limit):
                    return i, False, False
    return limit, (limit < n), False


def extract_method_body(
    text: str,
    name_start: int,
    *,
    premasked: str | None = None,
    preblanked: str | None = None,
    max_scan: int = DEFAULT_MAX_SCAN_CHARS,
    max_depth: int = DEFAULT_MAX_DEPTH,
    allow_expression_body: bool = False,
) -> MethodSpan | None:
    """Extract the balanced parameter list and body of the method at ``name_start``.

    ``body_start`` and ``body_end`` delimit the interior of ``{ ... }`` (so
    ``text[span.body_start:span.body_end]`` is the body without outer braces),
    or the trimmed expression range when ``is_expression_body`` is True.
    Returns ``None`` for abstract/interface declarations ending in ``;`` before
    a body brace, or when the signature/body cannot be parsed safely.
    """
    masked, blanked = prepare_views(text, masked=premasked, blanked=preblanked)
    n = len(blanked)
    if name_start < 0 or name_start >= n:
        return None
    m_name = _METHOD_NAME_RE.match(blanked, name_start)
    if m_name is None:
        return None
    name = m_name.group(1)
    open_p = m_name.end() - 1
    p_span = extract_balanced_paren(
        text, open_p, max_scan=max_scan, max_depth=max_depth, preblanked=blanked,
    )
    if p_span is None:
        return None
    if p_span.close_pos == -1:
        return MethodSpan(
            name=name,
            header_start=name_start,
            params_start=open_p + 1,
            params_end=-1,
            body_start=-1,
            body_end=-1,
            start_line=line_number_at(text, name_start),
            end_line=line_number_at(text, n),
            truncated=p_span.truncated,
            depth_exceeded=p_span.depth_exceeded,
        )

    # Scan past optional `throws ...` or Kotlin `: ReturnType` (including
    # annotations or generic type arguments) until `{`, `;`, or `=`.
    scan_limit = min(n, p_span.close_pos + 1 + min(max_scan, 4096))
    angle = 0
    paren = 0
    brace_pos = -1
    eq_pos = -1
    for i in range(p_span.close_pos + 1, scan_limit):
        ch = blanked[i]
        if ch == "<":
            angle += 1
        elif ch == ">" and angle > 0 and (i == 0 or blanked[i - 1] != "-"):
            angle -= 1
        elif ch == "(":
            paren += 1
        elif ch == ")":
            if paren > 0:
                paren -= 1
            else:
                # An unmatched closer after the parameter list means this is a
                # call site (e.g. inside `if (... && call(...))`), not a declaration.
                return None
        elif angle == 0 and paren == 0:
            if ch == ";":
                return None
            if ch == "{":
                between = blanked[p_span.close_pos + 1:i]
                if _METHOD_HEADER_BAD_KW_RE.search(between):
                    return None
                brace_pos = i
                break
            if ch == "=":
                prev_ch = blanked[i - 1] if i > 0 else ""
                nxt = blanked[i + 1] if i + 1 < n else ""
                if nxt in ("=", ">") or prev_ch in ("=", "!", "<", ">", "+", "-", "*", "/", "%", "&", "|", "^"):
                    continue
                between = blanked[p_span.close_pos + 1:i].strip()
                if _METHOD_HEADER_BAD_KW_RE.search(between):
                    return None
                if between and not _is_kt_return_type(between):
                    return None
                eq_pos = i
                break
            elif ch == "}":
                return None

    start_line = line_number_at(text, name_start)
    if brace_pos != -1:
        b_span = extract_balanced_brace(
            text, brace_pos, max_scan=max_scan, max_depth=max_depth, preblanked=blanked,
        )
        if b_span is None:
            return None
        if b_span.close_pos == -1:
            return MethodSpan(
                name=name,
                header_start=name_start,
                params_start=open_p + 1,
                params_end=p_span.close_pos,
                body_start=brace_pos + 1,
                body_end=-1,
                start_line=start_line,
                end_line=line_number_at(text, n),
                truncated=b_span.truncated,
                depth_exceeded=b_span.depth_exceeded,
            )
        return MethodSpan(
            name=name,
            header_start=name_start,
            params_start=open_p + 1,
            params_end=p_span.close_pos,
            body_start=brace_pos + 1,
            body_end=b_span.close_pos,
            start_line=start_line,
            end_line=line_number_at(text, b_span.close_pos),
            truncated=False,
            depth_exceeded=False,
        )

    if allow_expression_body and eq_pos != -1:
        expr_start = eq_pos + 1
        while expr_start < n and blanked[expr_start].isspace():
            expr_start += 1
        end_pos, truncated, depth_exceeded = _expr_body_end(
            blanked, expr_start, max_scan, max_depth, masked=masked,
        )
        if end_pos == -1:
            return MethodSpan(
                name=name,
                header_start=name_start,
                params_start=open_p + 1,
                params_end=p_span.close_pos,
                body_start=expr_start,
                body_end=-1,
                start_line=start_line,
                end_line=line_number_at(text, n),
                is_expression_body=True,
                truncated=truncated,
                depth_exceeded=depth_exceeded,
            )
        expr_end = end_pos
        while expr_end > expr_start and masked[expr_end - 1].isspace():
            expr_end -= 1
        return MethodSpan(
            name=name,
            header_start=name_start,
            params_start=open_p + 1,
            params_end=p_span.close_pos,
            body_start=expr_start,
            body_end=expr_end,
            start_line=start_line,
            end_line=line_number_at(text, max(expr_start, expr_end - 1)),
            is_expression_body=True,
            truncated=truncated,
            depth_exceeded=depth_exceeded,
        )

    return None


def _find_method_header_start(blanked: str, open_brace: int) -> tuple[int, int, int]:
    """Return ``(header_start, params_start, params_end)`` before ``open_brace``."""
    lo = max(0, open_brace - _HEADER_PREFIX_BACK_CHARS)
    stmt = max(
        blanked.rfind(";", lo, open_brace),
        blanked.rfind("{", lo, open_brace),
        blanked.rfind("}", lo, open_brace),
    )
    header_start = stmt + 1 if stmt != -1 else lo
    while header_start < open_brace and blanked[header_start].isspace():
        header_start += 1
    header = blanked[header_start:open_brace]
    # Scan forward at paren depth 0 so Kotlin function return types
    # (`fun enc(iv: ByteArray): (String) -> Unit {`) and annotations
    # (`@Deprecated("x")`) do not masquerade as the parameter list.
    paren = 0
    cur_open = -1
    last_param: tuple[int, int] = (-1, -1)
    idx = 0
    hlen = len(header)
    while idx < hlen:
        ch = header[idx]
        if ch == "(":
            if paren == 0:
                cur_open = idx
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
            if paren == 0 and cur_open != -1:
                before = header[:cur_open].rstrip()
                is_ann = bool(re.search(r'@[\w.]+(?::[\w.]+)?$', before))
                if not is_ann:
                    last_param = (header_start + cur_open + 1, header_start + idx)
                cur_open = -1
        elif paren == 0:
            if ch == ":" and last_param != (-1, -1):
                break
            if ch == ":" and idx + 1 < hlen and (header[idx + 1].isalpha() or header[idx + 1] == "_"):
                if re.search(r'@[A-Za-z_][A-Za-z0-9_.]*$', header[:idx]):
                    idx += 1
                    continue
            if header.startswith("throws", idx) and (
                idx == 0 or not (header[idx - 1].isalnum() or header[idx - 1] == "_")
            ):
                after_idx = idx + 6
                if after_idx >= hlen or not (header[after_idx].isalnum() or header[after_idx] == "_"):
                    break
        idx += 1
    if last_param != (-1, -1):
        return header_start, last_param[0], last_param[1]
    return header_start, -1, -1


def _method_name_pos(blanked: str, header_start: int, open_brace: int, name: str) -> int:
    """Offset of the declared method name inside its header, or ``-1``."""
    if not name:
        return -1
    matches = list(re.finditer(rf'\b{re.escape(name)}\s*\(', blanked[header_start:open_brace]))
    if not matches:
        return -1
    return header_start + matches[-1].start()


def build_scope_index(
    text: str,
    *,
    preblanked: str | None = None,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> ScopeIndex:
    """Build a single-pass enclosing method/class index for one source file.

    The scan is iterative and depth-bounded. Braces that exceed ``max_depth``
    are tracked as overflow regions instead of aborting the whole file, so an
    unrelated deeply nested sibling method cannot hide later shallow scopes;
    offsets inside an overflow region still resolve conservatively as ``None``.
    """
    blanked = preblanked if preblanked is not None else _blank_comments_and_strings(text)
    methods: list[ScopedFrame] = []
    classes: list[ScopedFrame] = []
    overflow_regions: list[tuple[int, int]] = []
    # (kind, name, open_pos, header_start, params_start, params_end)
    stack: list[tuple[str, str, int, int, int, int]] = []
    overflow_depth = 0
    overflow_start = -1
    stmt_start = 0
    line_index = LineIndex(text)

    for m in _BRACE_OR_SEMI_RE.finditer(blanked):
        i = m.start()
        ch = m.group(0)
        if ch == "{":
            if overflow_depth > 0 or len(stack) >= max_depth:
                if overflow_depth == 0:
                    overflow_start = i
                overflow_depth += 1
                stmt_start = i + 1
                continue
            header = blanked[max(stmt_start, i - _HEADER_PREFIX_BACK_CHARS):i]
            kind, name = _classify_open_brace(header)
            if kind == "method" and stack and stack[-1][0] in ("method", "block"):
                if not _KT_FUN_RE.search(header):
                    kind = "block"
            header_start = params_start = params_end = -1
            if kind == "method":
                header_start, params_start, params_end = _find_method_header_start(blanked, i)
            stack.append((kind, name or "", i, header_start, params_start, params_end))
            stmt_start = i + 1
        elif ch == "}":
            if overflow_depth > 0:
                overflow_depth -= 1
                if overflow_depth == 0:
                    overflow_regions.append((overflow_start, i))
                stmt_start = i + 1
                continue
            if stack:
                kind, name, open_pos, header_start, params_start, params_end = stack.pop()
                if kind == "method":
                    name_pos = _method_name_pos(blanked, header_start, open_pos, name)
                    line_anchor = name_pos if name_pos >= 0 else open_pos
                    methods.append(ScopedFrame(
                        kind=kind,
                        name=name,
                        open_pos=open_pos,
                        close_pos=i,
                        header_start=header_start,
                        params_start=params_start,
                        params_end=params_end,
                        name_pos=name_pos,
                        start_line=line_index.line_of(line_anchor),
                        end_line=line_index.line_of(i),
                    ))
                elif kind in ("class", "anon"):
                    classes.append(ScopedFrame(
                        kind=kind,
                        name=name,
                        open_pos=open_pos,
                        close_pos=i,
                        start_line=line_index.line_of(open_pos),
                        end_line=line_index.line_of(i),
                    ))
            stmt_start = i + 1
        else:
            stmt_start = i + 1
    if overflow_depth > 0:
        overflow_regions.append((overflow_start, max(overflow_start, len(blanked) - 1)))
    return ScopeIndex(
        methods=tuple(methods),
        classes=tuple(classes),
        overflow_regions=tuple(overflow_regions),
    )


def _scope_usable(
    text: str, pos: int, max_scan: int, max_depth: int, scope_index: ScopeIndex | None,
    preblanked: str | None,
) -> ScopeIndex | None:
    if pos < 0 or pos >= len(text) or max_scan < 1 or max_depth < 1:
        return None
    if scope_index is None:
        scope_index = build_scope_index(text, preblanked=preblanked, max_depth=max_depth)
    for start, end in scope_index.overflow_regions:
        if start <= pos <= end:
            return None
    return scope_index


def _frame_to_method_span(frame: ScopedFrame) -> MethodSpan:
    return MethodSpan(
        name=frame.name,
        header_start=frame.header_start,
        params_start=frame.params_start,
        params_end=frame.params_end,
        body_start=frame.open_pos + 1,
        body_end=frame.close_pos,
        start_line=frame.start_line,
        end_line=frame.end_line,
    )


def method_chain_from_index(index: ScopeIndex, pos: int) -> list[MethodSpan]:
    """Enclosing method spans from innermost to outermost at offset ``pos``."""
    frames = [
        f for f in index.methods
        if f.open_pos < pos <= f.close_pos
    ]
    frames.sort(key=lambda f: f.open_pos, reverse=True)
    return [_frame_to_method_span(f) for f in frames]


def extract_enclosing_method_chain(
    text: str,
    pos: int,
    *,
    premasked: str | None = None,
    preblanked: str | None = None,
    max_scan: int = DEFAULT_MAX_SCAN_CHARS,
    max_depth: int = DEFAULT_MAX_DEPTH,
    scope_index: ScopeIndex | None = None,
) -> list[MethodSpan]:
    """Return enclosing balanced method spans from innermost to outermost.

    Walks the enclosing method scopes across anonymous classes/lambdas so a
    value declared in an outer method stays visible to a callback-local use.
    """
    _masked, blanked = prepare_views(text, masked=premasked, blanked=preblanked)
    index = _scope_usable(text, pos, max_scan, max_depth, scope_index, blanked)
    if index is None:
        return []
    return method_chain_from_index(index, pos)


def extract_enclosing_method(
    text: str,
    pos: int,
    *,
    premasked: str | None = None,
    preblanked: str | None = None,
    max_scan: int = DEFAULT_MAX_SCAN_CHARS,
    max_depth: int = DEFAULT_MAX_DEPTH,
    scope_index: ScopeIndex | None = None,
) -> MethodSpan | None:
    """Return the innermost balanced method span enclosing offset ``pos``."""
    chain = extract_enclosing_method_chain(
        text, pos, premasked=premasked, preblanked=preblanked,
        max_scan=max_scan, max_depth=max_depth, scope_index=scope_index,
    )
    return chain[0] if chain else None


def extract_enclosing_class_span(
    text: str,
    pos: int,
    *,
    preblanked: str | None = None,
    max_scan: int = DEFAULT_MAX_SCAN_CHARS,
    max_depth: int = DEFAULT_MAX_DEPTH,
    include_anon: bool = True,
    scope_index: ScopeIndex | None = None,
) -> tuple[int, int] | None:
    """Return ``(body_start, body_end)`` of the innermost class/object enclosing ``pos``.

    With ``include_anon=False`` anonymous classes are skipped and the nearest
    named enclosing class is returned.
    """
    blanked = preblanked if preblanked is not None else _blank_comments_and_strings(text)
    index = _scope_usable(text, pos, max_scan, max_depth, scope_index, blanked)
    if index is None:
        return None
    frames = [
        f for f in index.classes
        if f.open_pos < pos <= f.close_pos and (include_anon or f.kind == "class")
    ]
    if not frames:
        return None
    frames.sort(key=lambda f: f.open_pos, reverse=True)
    inner = frames[0]
    return (inner.open_pos + 1, inner.close_pos)


def find_top_level_assignment_op(blanked_stmt: str) -> tuple[int, bool] | None:
    """Return ``(eq_pos, is_compound)`` for the first top-level assignment operator.

    Ignores comparisons (``==``, ``!=``, ``<=``, ``>=``), arrows (``->``,
    ``=>``), and ``=`` nested inside ``()``, ``[]``, or ``{}``.
    """
    paren = 0
    bracket = 0
    brace = 0
    n = len(blanked_stmt)
    for i, ch in enumerate(blanked_stmt):
        if ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}" and brace > 0:
            brace -= 1
        elif ch == "=" and paren == 0 and bracket == 0 and brace == 0:
            prev_ch = blanked_stmt[i - 1] if i > 0 else ""
            next_ch = blanked_stmt[i + 1] if i + 1 < n else ""
            if next_ch in ("=", ">") or prev_ch in ("=", "!", "<", ">"):
                continue
            if prev_ch in ("+", "-", "*", "/", "%", "&", "|", "^"):
                return i - 1, True
            return i, False
    return None


def _parse_assignment_lhs(
    lhs_blanked: str,
    *,
    inherited_decl: bool = False,
) -> tuple[str, bool] | None:
    """Parse assignment LHS into ``(identifier, is_declaration)``, or ``None``."""
    stripped = lhs_blanked.strip()
    if not stripped:
        return None
    m_kt = _KT_DECL_PREFIX_RE.match(stripped)
    if m_kt:
        name = m_kt.group(1)
        return (name, True) if name not in _DECL_SKIP_KEYWORDS else None
    m_plain = _PLAIN_LHS_RE.match(stripped)
    if m_plain:
        name = m_plain.group(1)
        return (name, False) if name not in _DECL_SKIP_KEYWORDS else None
    if inherited_decl:
        m_bare_arr = re.fullmatch(r'([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[\s*\])+', stripped)
        if m_bare_arr:
            name = m_bare_arr.group(1)
            return (name, True) if name not in _DECL_SKIP_KEYWORDS else None
    # Strip leading annotations (balanced nested parens) and Java modifiers
    # without nested backtracking quantifiers.
    work = _strip_annotations_balanced(stripped).strip()
    while work:
        m_word = re.match(r'^([A-Za-z_][A-Za-z0-9_]*)\s+', work)
        if m_word and m_word.group(1) in _JAVA_MODIFIERS:
            work = work[m_word.end():]
            continue
        break
    if not work:
        return None
    # Split off the final identifier (allowing spaced C-style `byte iv []`);
    # what remains must be a type token (never a control keyword or operator).
    m_c = re.match(r'^(.+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[\s*\])+$', work)
    if m_c:
        type_part, name = m_c.group(1).strip(), m_c.group(2)
    else:
        parts = work.rsplit(None, 1)
        if len(parts) != 2:
            return None
        type_part, name = parts[0].strip(), parts[1].strip()
    if not _IDENT_RE.match(name) or name in _DECL_SKIP_KEYWORDS:
        return None
    if any(ch in type_part for ch in ("(", ")", ";", "{", "}", "!", "&", "|", "=", ":")):
        return None
    first_tok = re.split(r'[<.\[\s,?]', type_part, maxsplit=1)[0]
    if not first_tok or first_tok in _DECL_SKIP_KEYWORDS:
        return None
    return (name, True)


def _trim_bounds(view: str, start: int, end: int) -> tuple[int, int]:
    """Trim whitespace from ``[start, end)`` using the string-preserving view."""
    s, e = start, end
    while s < e and view[s].isspace():
        s += 1
    while e > s and view[e - 1].isspace():
        e -= 1
    return s, e


_GENERIC_ANGLE_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.,?[]$@* \t\r\n<>")


def _looks_like_generic_open(blanked: str, pos: int, end: int) -> bool:
    """True when ``<`` at ``pos`` opens a balanced generic type argument list."""
    depth = 1
    limit = min(end, pos + 1024)
    j = pos + 1
    while j < limit:
        ch = blanked[j]
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
            if depth == 0:
                return True
        elif ch == "@":
            m_ann = _ANN_HEAD_RE.match(blanked, j)
            if not m_ann:
                return False
            j = m_ann.end()
            while j < limit and blanked[j].isspace():
                j += 1
            if j < limit and blanked[j] == "(":
                span = extract_balanced_paren(blanked, j, max_scan=min(end - j, 512), preblanked=blanked)
                if span is None or span.close_pos == -1:
                    return False
                j = span.close_pos + 1
            continue
        elif ch not in _GENERIC_ANGLE_CHARS:
            return False
        j += 1
    return False


def _split_top_level_commas(blanked: str, start: int, end: int) -> list[tuple[int, int]]:
    """Split ``blanked[start:end]`` at commas outside (), [], {}, and generic <>."""
    parts: list[tuple[int, int]] = []
    lo = start
    paren = bracket = brace = angle = 0
    for i in range(start, end):
        ch = blanked[i]
        if ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}" and brace > 0:
            brace -= 1
        elif ch == "<" and paren == 0 and bracket == 0 and brace == 0:
            if angle > 0 or _looks_like_generic_open(blanked, i, end):
                angle += 1
        elif ch == ">" and angle > 0 and paren == 0 and bracket == 0 and brace == 0:
            angle -= 1
        elif ch == "," and paren == 0 and bracket == 0 and brace == 0 and angle == 0:
            parts.append((lo, i))
            lo = i + 1
    parts.append((lo, end))
    return parts


def _peel_chained_rhs(
    masked: str, blanked: str, expr_start: int, expr_end: int,
) -> tuple[list[tuple[str, str]], str]:
    """Peel ``a = b = expr`` chains into inner ``(target, lhs_text)`` pairs.

    Returns the inner targets (outermost assignment excluded) and the final
    right-hand-side expression text.
    """
    inner: list[tuple[str, str]] = []
    cur_start, cur_end = expr_start, expr_end
    for _ in range(8):
        sub = blanked[cur_start:cur_end]
        op = find_top_level_assignment_op(sub)
        if op is None:
            break
        rel_op, is_compound = op
        if is_compound:
            break
        lhs_end = cur_start + rel_op
        lhs_blanked = blanked[cur_start:lhs_end]
        parsed = _parse_assignment_lhs(lhs_blanked)
        if parsed is None or parsed[1]:
            break
        nxt = lhs_end + 1
        while nxt < cur_end and masked[nxt].isspace():
            nxt += 1
        if nxt >= cur_end:
            break
        inner.append((parsed[0], masked[cur_start:lhs_end].strip()))
        cur_start = nxt
    es, ee = _trim_bounds(masked, cur_start, cur_end)
    return inner, masked[es:ee]


def _strip_braceless_ctrl_prefixes(text: str) -> tuple[str, int]:
    """Strip one or more leading braceless control headers (``if``/``else``/``for``/``while``/``do``)."""
    cur = text
    count = 0
    while count < 16:
        m_bctrl = _BRACELESS_CTRL_HEAD_RE.match(cur)
        if m_bctrl:
            open_p = m_bctrl.end() - 1
            p_span = extract_balanced_paren(cur, open_p, preblanked=cur)
            if p_span is None or p_span.close_pos == -1:
                break
            cur = cur[p_span.close_pos + 1:].lstrip()
            count += 1
            continue
        m_belse = _BRACELESS_ELSE_RE.match(cur)
        if m_belse:
            cur = cur[m_belse.end():].lstrip()
            count += 1
            continue
        m_bdo = _BRACELESS_DO_RE.match(cur)
        if m_bdo:
            cur = cur[m_bdo.end():].lstrip()
            count += 1
            continue
        break
    return cur, count


def _is_pending_braceless_header(text: str) -> bool:
    """True when ``text`` ends with a braceless control header awaiting its next-line body."""
    s = _strip_case_label_prefix(text.strip()).strip()
    if not s:
        return False
    rem, count = _strip_braceless_ctrl_prefixes(s)
    if not rem:
        return count > 0
    return bool(_BRACELESS_PENDING_END_RE.match(rem))


def _last_arg_header_start(blanked: str, lo: int, hi: int) -> int:
    """Find start of the current call-argument header before ``hi`` ignoring nested ``()``/``[]``."""
    p = b = 0
    for idx in range(hi - 1, lo - 1, -1):
        ch = blanked[idx]
        if ch == ")":
            p += 1
        elif ch == "(":
            if p == 0:
                return idx + 1
            p -= 1
        elif ch == "]":
            b += 1
        elif ch == "[":
            if b == 0:
                return idx + 1
            b -= 1
        elif ch in (",", ";") and p == 0 and b == 0:
            return idx + 1
    return lo


def _record_assignment_part(
    masked: str,
    blanked: str,
    s: int,
    e: int,
    stmt_start: int,
    line_index: LineIndex | None,
    out: list[Assignment],
    max_assignments: int,
    depth: int,
    *,
    inherited_decl: bool = False,
    inherited_lhs: str = "",
) -> bool:
    """Record one assignment (plus any chained targets) from trimmed ``[s, e)``."""
    op = find_top_level_assignment_op(blanked[s:e])
    if op is None:
        return False
    rel_op, is_compound = op
    lhs_end = s + rel_op
    eq_end = lhs_end + (2 if is_compound else 1)
    lhs_blanked = _strip_case_label_prefix(blanked[s:lhs_end])
    eff_depth = depth
    eff_scope_end = -1
    lhs_blanked, stripped_count = _strip_braceless_ctrl_prefixes(lhs_blanked)
    stripped_braceless = stripped_count > 0
    if stripped_braceless:
        eff_depth = depth + stripped_count
        eff_scope_end = e
    parsed = _parse_assignment_lhs(lhs_blanked, inherited_decl=inherited_decl)
    if parsed is None:
        return False
    target, is_decl = parsed
    if inherited_decl:
        is_decl = True
    lhs_text_lo = (lhs_end - len(lhs_blanked)) if stripped_braceless else s
    lhs_text = masked[lhs_text_lo:lhs_end].strip()
    if inherited_decl and inherited_lhs:
        lhs_text = f"{inherited_lhs} , {lhs_text}"
    expr_start = eq_end
    while expr_start < e and masked[expr_start].isspace():
        expr_start += 1
    inner, expr_text = _peel_chained_rhs(masked, blanked, expr_start, e)
    if not expr_text or len(out) >= max_assignments:
        return False
    line = line_index.line_of(s) if line_index is not None else 0
    out.append(Assignment(
        target=target,
        expr=expr_text,
        start=s,
        end=e,
        stmt_start=stmt_start,
        line=line,
        is_declaration=is_decl,
        is_compound=is_compound,
        lhs_text=lhs_text,
        depth=eff_depth,
        scope_end=eff_scope_end,
    ))
    for inner_target, inner_lhs in inner:
        if len(out) >= max_assignments:
            break
        out.append(Assignment(
            target=inner_target,
            expr=expr_text,
            start=s,
            end=e,
            stmt_start=stmt_start,
            line=line,
            is_declaration=False,
            is_compound=False,
            lhs_text=inner_lhs,
            depth=eff_depth,
            scope_end=eff_scope_end,
        ))
    return is_decl


def _record_assignment(
    masked: str,
    blanked: str,
    stmt_start: int,
    stmt_end: int,
    line_index: LineIndex | None,
    out: list[Assignment],
    max_assignments: int,
    depth: int = 0,
) -> None:
    if len(out) >= max_assignments:
        return
    # Trim with the string-preserving view so literal-only RHS expressions
    # (`String d = "only";`, `String b = "prefix " + a;`) keep their content.
    s, e = _trim_bounds(masked, stmt_start, stmt_end)
    if s >= e:
        return
    parts = _split_top_level_commas(blanked, s, e)
    first_decl = False
    inherited_lhs = ""
    for idx, (ps, pe) in enumerate(parts):
        if len(out) >= max_assignments:
            return
        if idx > 0 and not first_decl:
            break
        ss, ee = _trim_bounds(masked, ps, pe)
        if ss >= ee:
            continue
        part_decl = _record_assignment_part(
            masked, blanked, ss, ee, stmt_start, line_index, out,
            max_assignments, depth,
            inherited_decl=idx > 0 and first_decl,
            inherited_lhs=inherited_lhs,
        )
        if idx == 0:
            first_decl = part_decl
            if first_decl and len(parts) > 1:
                op = find_top_level_assignment_op(blanked[ss:ee])
                if op is not None:
                    inherited_lhs = masked[ss:ss + op[0]].strip()
            elif not first_decl and len(parts) > 1:
                bare_lhs = _strip_case_label_prefix(blanked[ss:ee])
                parsed_bare = _parse_assignment_lhs(bare_lhs)
                if parsed_bare is not None and parsed_bare[1]:
                    first_decl = True
                    inherited_lhs = masked[ss:ee].strip()


def _bounded_line_tail(blanked: str, lo: int, nl: int, limit: int = 24) -> str:
    """Last non-whitespace code fragment before newline ``nl`` without slicing the line."""
    k = nl
    while k > lo and blanked[k - 1] in " \t\r":
        k -= 1
    if k <= lo:
        return ""
    return blanked[max(lo, k - limit):k]


def _next_line_starts_continuation(blanked: str, nl: int, hi: int, limit: int = 16) -> bool:
    """True when the next non-blank line starts with a continuation token."""
    j = nl + 1
    stop = min(hi, j + 4096)
    while j < stop and blanked[j].isspace():
        j += 1
    if j >= stop or j >= hi:
        return False
    return bool(_CONTINUATION_START_RE.match(blanked[j:min(hi, j + limit)]))


def extract_assignments(
    text: str,
    span_start: int = 0,
    span_end: int | None = None,
    *,
    premasked: str | None = None,
    preblanked: str | None = None,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_assignments: int = DEFAULT_MAX_ASSIGNMENTS,
    max_statements: int = DEFAULT_MAX_STATEMENTS,
    skip_nested_types: bool = False,
    include_lines: bool = True,
) -> list[Assignment]:
    """Extract statement-level assignments in ``text[span_start:span_end]``.

    Handles both semicolon-terminated Java statements and newline-terminated
    Kotlin statements, preserves exact source offsets and 1-based line numbers,
    and optionally skips nested class / anonymous-class / lambda bodies so
    locals inside inner callbacks do not shadow the enclosing scope. The
    initialization and update sections of a ``for (...)`` header are flushed
    as assignments when the header closes (try-with-resources headers are not
    unwound). Pass ``include_lines=False`` when callers only need offsets to
    avoid building a file-wide line index.
    """
    masked, blanked = prepare_views(text, masked=premasked, blanked=preblanked)
    n = len(blanked)
    lo = max(0, span_start)
    hi = n if span_end is None else min(n, span_end)
    if lo >= hi or max_depth < 1 or max_assignments < 1:
        return []

    line_index = LineIndex(text) if include_lines else None
    out: list[Assignment] = []
    stmt_start = lo
    paren = 0
    bracket = 0
    # Top-level paren group currently open (``hdr_open``) and the positions of
    # its inner ``;`` separators — together they locate a ``for`` header's
    # initialization/update sections so they can be flushed as assignments.
    hdr_open = -1
    hdr_semis: list[int] = []
    # ``(out_start, for_close_paren, stack_len)`` for ``for``-header entries
    # awaiting their loop body's closing offset so declarations cannot leak past
    # the loop scope.
    pending_fors: list[tuple[int, int, int]] = []
    # (skip_nested, assign_expr, counts_block, paren_base, bracket_base, out_start, is_switch, saved_stmt_start)
    brace_stack: list[tuple[bool, bool, bool, int, int, int, bool, int]] = []
    skip_depth = 0
    overflow_skip = 0
    assign_brace_depth = 0
    block_depth = 0
    stmts_seen = 0

    def _cur_bases() -> tuple[int, int]:
        if brace_stack:
            return brace_stack[-1][3], brace_stack[-1][4]
        return 0, 0

    def _stamp_scope_end(start_idx: int, close_pos: int) -> None:
        for k in range(start_idx, len(out)):
            a = out[k]
            if a.scope_end == -1:
                out[k] = Assignment(
                    target=a.target,
                    expr=a.expr,
                    start=a.start,
                    end=a.end,
                    stmt_start=a.stmt_start,
                    line=a.line,
                    is_declaration=a.is_declaration,
                    is_compound=a.is_compound,
                    lhs_text=a.lhs_text,
                    depth=a.depth,
                    scope_end=close_pos,
                )

    def _flush_span(s_pos: int, e_pos: int, depth: int) -> None:
        nonlocal stmts_seen
        if skip_depth == 0 and stmts_seen < max_statements and len(out) < max_assignments:
            stmts_seen += 1
            _record_assignment(
                masked, blanked, s_pos, e_pos, line_index,
                out, max_assignments, depth,
            )

    def _flush(end_pos: int, depth: int) -> None:
        _flush_span(stmt_start, end_pos, depth)

    def _continues_braceless_stmt(pos: int) -> bool:
        j = pos
        stop = min(hi, j + 4096)
        while j < stop and blanked[j].isspace():
            j += 1
        if j >= stop or j >= hi:
            return False
        return bool(_CONTINUES_BRACELESS_RE.match(blanked[j:min(hi, j + 16)]))

    def _stamp_pending_fors(
        end_pos: int, *, closing_brace: bool = False, at_base: bool = True,
    ) -> None:
        while pending_fors:
            _out_start, _close_p, s_len = pending_fors[-1]
            if closing_brace and s_len > len(brace_stack):
                _stamp_scope_end(pending_fors.pop()[0], end_pos)
            elif at_base and s_len == len(brace_stack) and not _continues_braceless_stmt(end_pos + 1):
                _stamp_scope_end(pending_fors.pop()[0], end_pos)
            else:
                break

    tb_spans: list[tuple[int, int]] = []
    if '"""' in masked[lo:hi]:
        for m_tb in _JAVA_COMMENT_OR_STR_RE.finditer(masked, lo, hi):
            if m_tb.group(0).startswith('"""'):
                tb_spans.append((m_tb.start(), m_tb.end()))
    tb_idx = 0
    i = lo
    while i < hi and len(out) < max_assignments and stmts_seen < max_statements:
        while tb_idx < len(tb_spans) and i >= tb_spans[tb_idx][1]:
            tb_idx += 1
        if tb_idx < len(tb_spans) and tb_spans[tb_idx][0] <= i < tb_spans[tb_idx][1]:
            i = tb_spans[tb_idx][1]
            tb_idx += 1
            continue
        ch = blanked[i]
        p_base, b_base = _cur_bases()
        if ch == "(":
            paren += 1
            if paren == p_base + 1 and assign_brace_depth == 0:
                hdr_open = i
                hdr_semis = []
        elif ch == ")" and paren > 0:
            paren -= 1
            if paren == p_base and hdr_open != -1:
                if (
                    assign_brace_depth == 0 and skip_depth == 0
                    and _is_for_header_open(blanked, hdr_open)
                ):
                    # Flush the header's initialization and update sections
                    # (``for (byte[] iv = {…}; …; iv = grow(iv))``) so header
                    # declarations are visible to assignment consumers.
                    if hdr_semis:
                        before_hdr = len(out)
                        _flush_span(hdr_open + 1, hdr_semis[0], block_depth)
                        if len(hdr_semis) > 1:
                            _flush_span(hdr_semis[1] + 1, i, block_depth)
                        if len(out) > before_hdr:
                            pending_fors.append((before_hdr, i, len(brace_stack)))
                hdr_open = -1
                hdr_semis = []
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == "{":
            if overflow_skip > 0:
                overflow_skip += 1
                i += 1
                continue
            if len(brace_stack) >= max_depth:
                if skip_depth > 0:
                    overflow_skip = 1
                    i += 1
                    continue
                break
            in_switch = bool(brace_stack and brace_stack[-1][6])
            header_lo = max(stmt_start, i - _HEADER_PREFIX_BACK_CHARS)
            if paren > p_base:
                cut = _last_arg_header_start(blanked, header_lo, i)
                header = blanked[cut:i]
            else:
                header = blanked[header_lo:i]
            is_switch_head = _is_switch_when_header(header)
            is_nested_body = (not is_switch_head) and _is_nested_type_or_lambda_open(
                blanked,
                cut if paren > p_base else header_lo,
                i,
                in_switch_or_when=(False if paren > p_base else in_switch),
            )
            stmt_prefix_blank = blanked[stmt_start:i]
            hdr_r = header.rstrip()
            is_array_init = (not is_switch_head) and (
                _ends_with_new_array(hdr_r)
                or (
                    hdr_r.endswith("=")
                    and "->" not in header
                    and bool(re.search(r'\[\s*\]', stmt_prefix_blank))
                )
            )
            entering_skip = False
            if skip_nested_types and is_nested_body and not is_array_init:
                entering_skip = True
            if is_switch_head:
                entering_assign_brace = False
            elif assign_brace_depth > 0:
                entering_assign_brace = True
            elif is_nested_body and not is_array_init:
                # Flush assignment header (e.g. `Runnable r = new Runnable() {`)
                # before entering the body so assignments inside the body stay
                # visible when `skip_nested_types=False`.
                if paren == p_base and bracket == b_base:
                    _flush(i, block_depth)
                entering_assign_brace = False
            elif paren == p_base and bracket == b_base:
                entering_assign_brace = find_top_level_assignment_op(stmt_prefix_blank) is not None
            else:
                entering_assign_brace = is_array_init
            is_static_init = (
                block_depth == 0
                and paren == p_base
                and bracket == b_base
                and not entering_assign_brace
                and header.strip() == "static"
            )
            counts_block = (
                paren == p_base
                and bracket == b_base
                and not entering_assign_brace
                and not is_static_init
            )
            saved_stmt = stmt_start if (
                (paren > p_base or bracket > b_base) and not entering_assign_brace
                or (assign_brace_depth > 0 and is_nested_body and not is_array_init)
            ) else -1
            frame_out_start = len(out)
            if (
                not entering_assign_brace
                and pending_fors
                and pending_fors[-1][2] == len(brace_stack)
                and not blanked[pending_fors[-1][1] + 1:i].strip()
            ):
                frame_out_start = pending_fors.pop()[0]
            brace_stack.append((
                entering_skip, entering_assign_brace, counts_block,
                paren if not entering_assign_brace else p_base,
                bracket if not entering_assign_brace else b_base,
                frame_out_start,
                is_switch_head,
                saved_stmt,
            ))
            if entering_skip:
                skip_depth += 1
            if entering_assign_brace:
                assign_brace_depth += 1
            else:
                if counts_block:
                    block_depth += 1
                stmt_start = i + 1
        elif ch == "}":
            if overflow_skip > 0:
                overflow_skip -= 1
                i += 1
                continue
            was_skip = was_assign_brace = was_block = False
            frame_out_start = len(out)
            saved_stmt = -1
            if brace_stack:
                was_skip, was_assign_brace, was_block, _pb, _bb, frame_out_start, _sw, saved_stmt = brace_stack.pop()
                if was_skip and skip_depth > 0:
                    skip_depth -= 1
                if was_assign_brace and assign_brace_depth > 0:
                    assign_brace_depth -= 1
            flush_depth = block_depth
            if was_block and block_depth > 0:
                block_depth -= 1
            np_base, nb_base = _cur_bases()
            if saved_stmt != -1:
                stmt_start = saved_stmt
            elif was_skip:
                stmt_start = i + 1
            elif not was_assign_brace and assign_brace_depth == 0 and paren == np_base and bracket == nb_base:
                _flush(i, flush_depth)
                stmt_start = i + 1
            if not was_assign_brace:
                _stamp_scope_end(frame_out_start, i)
                _stamp_pending_fors(
                    i,
                    closing_brace=True,
                    at_base=(paren == np_base and bracket == nb_base),
                )
        elif ch == ";" and paren == p_base and bracket == b_base and assign_brace_depth == 0:
            _flush(i, block_depth)
            _stamp_pending_fors(i)
            stmt_start = i + 1
        elif ch == ";" and paren > p_base and hdr_open != -1:
            # A ``;`` inside a paren group can only be a ``for`` header
            # separator (Java/Kotlin expressions never contain ``;``).
            hdr_semis.append(i)
        elif ch == "\n" and paren == p_base and bracket == b_base and assign_brace_depth == 0:
            # Use `masked` (strings preserved) so a literal ending a line
            # (`val a = "https://..."`) never reads as ending with `=` or `+`.
            prev_seg = _bounded_line_tail(masked, stmt_start, i)
            if (
                prev_seg
                and not _CONTINUATION_END_RE.search(prev_seg)
                and not _is_pending_braceless_header(blanked[stmt_start:i])
            ):
                if not _next_line_starts_continuation(blanked, i, hi):
                    _flush(i, block_depth)
                    _stamp_pending_fors(i)
                    stmt_start = i + 1
        i += 1

    p_base, b_base = _cur_bases()
    if i == hi and stmt_start < hi and paren == p_base and bracket == b_base and assign_brace_depth == 0:
        _flush(hi, block_depth)

    return out


def _is_kotlin_lambda_header(header: str, *, in_switch_or_when: bool = False) -> bool:
    """True when a block header looks like a Kotlin lambda expression body."""
    h = header.rstrip()
    if not h:
        return False
    if h.endswith("->"):
        trimmed = _strip_case_label_prefix(h.lstrip())
        if re.search(r'(?:^|[\s{;])(?:case\b|default\b)', h) and trimmed == h.lstrip():
            return False
        if trimmed != h.lstrip():
            # Inside `switch`, `case cond ? 1 : 2: Runnable r = () -> {` or
            # `case "X": Runnable r = flag ? noop : () -> {` is a lambda.
            return bool(re.search(r'(?<![=!<>])=(?![=>])|\breturn\b', trimmed))
        if h.lstrip().startswith(":"):
            return True
        if in_switch_or_when:
            return bool(re.search(r'(?<![=!<>])=(?![=>])|\breturn\b', h))
        return True
    if h.endswith("="):
        return True
    if re.search(r'(?:^|[\s=(,;{])return\s*$', h):
        return True
    if h.endswith("]"):
        # Indexed Kotlin trailing lambda: `handlers[0] { ... }` (never `new T[]`).
        if not _ends_with_new_array(h):
            depth = 0
            open_b = -1
            for idx in range(len(h) - 1, -1, -1):
                ch = h[idx]
                if ch == "]":
                    depth += 1
                elif ch == "[":
                    depth -= 1
                    if depth == 0:
                        open_b = idx
                        break
            if open_b > 0:
                before = h[:open_b].rstrip()
                m_callee = re.search(r'([A-Za-z_][A-Za-z0-9_]*)$', before)
                if m_callee and m_callee.group(1) not in _LAMBDA_HEADER_KEYWORDS:
                    return True
    if h.endswith(")"):
        # A trailing-lambda call such as `runCatching { ... }`, `list.forEach { ... }`,
        # or `view.post { ... }`: locate the matching opening paren and inspect the
        # callable immediately before it.
        depth = 0
        open_p = -1
        for idx in range(len(h) - 1, -1, -1):
            ch = h[idx]
            if ch == ")":
                depth += 1
            elif ch == "(":
                depth -= 1
                if depth == 0:
                    open_p = idx
                    break
        if open_p < 0:
            return False
        before = h[:open_p].rstrip()
        m_callee = re.search(r'([A-Za-z_][A-Za-z0-9_]*)$', before)
        if not m_callee or m_callee.group(1) in _LAMBDA_HEADER_KEYWORDS:
            return False
        return True
    m_ident = re.search(r'([A-Za-z_][A-Za-z0-9_]*)\s*$', h)
    if not m_ident:
        return False
    ident = m_ident.group(1)
    if ident in _LAMBDA_HEADER_KEYWORDS:
        return False
    prefix = h[:m_ident.start()].rstrip()
    if prefix and prefix[-1] not in "=.,;{}(&|!?:+-*/%<>":
        return False
    return True


def _is_nested_type_or_lambda_open(
    blanked: str,
    stmt_start: int,
    open_brace: int,
    *,
    in_switch_or_when: bool = False,
) -> bool:
    """True when ``{`` opens a nested class, anonymous class, or lambda body."""
    header = blanked[max(stmt_start, open_brace - _HEADER_PREFIX_BACK_CHARS):open_brace]
    kind, _ = _classify_open_brace(header)
    if kind in ("class", "anon", "method"):
        return True
    if _ANON_OR_LAMBDA_HEAD_RE.search(header):
        return True
    return _is_kotlin_lambda_header(header, in_switch_or_when=in_switch_or_when)
